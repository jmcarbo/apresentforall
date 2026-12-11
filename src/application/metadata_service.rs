use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::application::ports::UrlMetadataFetcher;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::rules::{extract_http_url_from_share_text, validate_http_url};

const PER_USER_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_EXTRACTIONS_PER_USER_WINDOW: usize = 30;
const MAX_CONCURRENT_PER_USER: usize = 3;
const MAX_TRACKED_RATE_LIMIT_USERS: usize = 1024;

pub struct MetadataService {
    fetcher: Arc<dyn UrlMetadataFetcher>,
    rate_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    user_semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl MetadataService {
    pub fn new(fetcher: Arc<dyn UrlMetadataFetcher>) -> Self {
        Self {
            fetcher,
            rate_windows: Mutex::new(HashMap::new()),
            user_semaphores: Mutex::new(HashMap::new()),
        }
    }

    pub async fn extract_from_url(
        &self,
        raw_url: &str,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        if raw_url.len() > crate::domain::rules::MAX_SHARE_TEXT_LEN {
            return Err(DomainError::ValidationError(
                "url input is too long".to_owned(),
            ));
        }
        let candidate = extract_http_url_from_share_text(raw_url);
        let parsed = validate_http_url(&candidate, "url")?;
        self.fetcher.fetch_metadata(&parsed).await
    }

    pub async fn extract_from_url_for_user(
        &self,
        user_id: &UserId,
        raw_url: &str,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        if raw_url.len() > crate::domain::rules::MAX_SHARE_TEXT_LEN {
            return Err(DomainError::ValidationError(
                "url input is too long".to_owned(),
            ));
        }
        let candidate = extract_http_url_from_share_text(raw_url);
        let parsed = validate_http_url(&candidate, "url")?;

        let user_sem = self.acquire_user_rate_and_semaphore(user_id)?;
        let _user_permit = user_sem.try_acquire_owned().map_err(|_| {
            DomainError::RateLimited(
                "Too many concurrent link lookups for your account; please wait a moment."
                    .to_owned(),
            )
        })?;

        self.fetcher.fetch_metadata(&parsed).await
    }

    fn acquire_user_rate_and_semaphore(
        &self,
        user_id: &UserId,
    ) -> Result<Arc<Semaphore>, DomainError> {
        let now = Instant::now();
        let key = user_id.as_str().to_owned();

        {
            let mut windows = self
                .rate_windows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if windows.len() >= MAX_TRACKED_RATE_LIMIT_USERS && !windows.contains_key(&key) {
                windows.retain(|_, q| {
                    while let Some(&front) = q.front() {
                        if now.duration_since(front) >= PER_USER_RATE_WINDOW {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                    !q.is_empty()
                });
            }
            let queue = windows.entry(key.clone()).or_default();
            while let Some(&front) = queue.front() {
                if now.duration_since(front) >= PER_USER_RATE_WINDOW {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            if queue.len() >= MAX_EXTRACTIONS_PER_USER_WINDOW {
                return Err(DomainError::RateLimited(
                    "Too many link lookups in a short time; please wait a minute before trying again."
                        .to_owned(),
                ));
            }
            queue.push_back(now);
        }

        let mut sems = self
            .user_semaphores
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if sems.len() >= MAX_TRACKED_RATE_LIMIT_USERS && !sems.contains_key(&key) {
            sems.retain(|_, sem| sem.available_permits() < MAX_CONCURRENT_PER_USER);
        }
        let sem = sems
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PER_USER)))
            .clone();
        Ok(sem)
    }
}
