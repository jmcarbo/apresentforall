//! Application use-case service for Surprise-Shield-safe Global & Faceted Search.
//!
//! STRUCTURAL PRIVACY INVARIANT:
//! `SearchService` intentionally holds ZERO reference to `BudgetRepository` or
//! `MailActivityRepository`, making budget or private mail-log disclosure
//! structurally impossible at compile time.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::application::ports::{GroupLock, GroupRepository, PresentRepository, UserRepository};
use crate::domain::entities::{Present, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::search::{
    GlobalSearchView, SearchQuery, SearchSnapshotGroup, execute_global_search,
};

const DEFAULT_MAX_REQUESTS_PER_WINDOW: usize = 120;
const DEFAULT_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_RATE_LIMIT_USERS: usize = 1024;
const DEFAULT_MAX_CONCURRENT_SEARCHES: usize = 16;
const DEFAULT_MAX_CONCURRENT_PER_USER: usize = 4;

struct InFlightUserGuard<'a> {
    in_flight: &'a Mutex<HashMap<String, usize>>,
    key: String,
}

impl Drop for InFlightUserGuard<'_> {
    fn drop(&mut self) {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.key) {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

pub struct SearchService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    rate_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    in_flight_per_user: Mutex<HashMap<String, usize>>,
    global_concurrency: Semaphore,
    max_requests_per_window: usize,
    rate_window: Duration,
    max_concurrent_per_user: usize,
}

impl SearchService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        users: Arc<dyn UserRepository>,
        group_lock: Arc<dyn GroupLock>,
    ) -> Self {
        Self {
            groups,
            presents,
            users,
            group_lock,
            rate_windows: Mutex::new(HashMap::new()),
            in_flight_per_user: Mutex::new(HashMap::new()),
            global_concurrency: Semaphore::new(DEFAULT_MAX_CONCURRENT_SEARCHES),
            max_requests_per_window: DEFAULT_MAX_REQUESTS_PER_WINDOW,
            rate_window: DEFAULT_RATE_WINDOW,
            max_concurrent_per_user: DEFAULT_MAX_CONCURRENT_PER_USER,
        }
    }

    pub fn with_rate_limit(mut self, max_requests_per_window: usize, rate_window: Duration) -> Self {
        self.max_requests_per_window = max_requests_per_window.max(1);
        self.rate_window = rate_window;
        self
    }

    fn acquire_user_in_flight(&self, actor: &UserId) -> Result<InFlightUserGuard<'_>, DomainError> {
        let mut map = self
            .in_flight_per_user
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(actor.as_str()).copied().unwrap_or(0) >= self.max_concurrent_per_user {
            return Err(DomainError::RateLimited(
                "Too many concurrent search requests; please wait a moment and try again."
                    .to_owned(),
            ));
        }
        let key = actor.as_str().to_owned();
        *map.entry(key.clone()).or_insert(0) += 1;
        Ok(InFlightUserGuard {
            in_flight: &self.in_flight_per_user,
            key,
        })
    }

    fn enforce_rate_limit(&self, actor: &UserId) -> Result<(), DomainError> {
        let now = Instant::now();
        let mut map = self
            .rate_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS && !map.contains_key(actor.as_str()) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= self.rate_window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        let entry = map.entry(actor.as_str().to_owned()).or_default();
        while let Some(&front) = entry.front() {
            if now.saturating_duration_since(front) >= self.rate_window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= self.max_requests_per_window {
            return Err(DomainError::RateLimited(
                "Too many search requests; please wait a moment and try again.".to_owned(),
            ));
        }
        entry.push_back(now);
        Ok(())
    }

    /// Executes a Surprise-Shield-safe global faceted search across all circles
    /// `actor` belongs to (or a single authorized circle when `query.group_id` is set).
    ///
    /// Uniform oracle defense: malformed, non-existent, or unauthorized `query.group_id`
    /// values all return identical `DomainError::NotFound`.
    pub async fn search(
        &self,
        actor: &UserId,
        query: &SearchQuery,
    ) -> Result<GlobalSearchView, DomainError> {
        self.enforce_rate_limit(actor)?;
        let _global_permit = self.global_concurrency.try_acquire().map_err(|_| {
            DomainError::RateLimited(
                "Search is temporarily busy; please wait a moment and try again.".to_owned(),
            )
        })?;
        let _user_in_flight_guard = self.acquire_user_in_flight(actor)?;

        // Pre-validate group_id format without leaking existence.
        if let Some(ref gid) = query.group_id
            && !gid.is_valid()
        {
            return Err(DomainError::NotFound);
        }

        let (authorized_groups, presents_by_group) = super::group_snapshot::member_snapshot(
            actor,
            query.group_id.as_ref(),
            self.groups.as_ref(),
            self.presents.as_ref(),
            self.group_lock.as_ref(),
        ).await?;

        // Strictly present-independent batched user hydration:
        //    Hydrate ONLY active members of authorized groups. Never inspect `present.claimed_by`
        //    here so neither shielded wishes, dangling targets, nor departed non-members can ever
        //    trigger user-file I/O or leak profile display names.
        let mut needed_user_ids: BTreeSet<UserId> = BTreeSet::new();
        for group in &authorized_groups {
            for uid in &group.member_ids {
                needed_user_ids.insert(uid.clone());
            }
        }

        let users_map: HashMap<UserId, User> = if needed_user_ids.is_empty() {
            HashMap::new()
        } else {
            let ids_vec: Vec<UserId> = needed_user_ids.into_iter().collect();
            self.users
                .find_many_by_ids(&ids_vec)
                .await?
                .into_iter()
                .map(|u| (u.id.clone(), u))
                .collect()
        };

        // Execute pure Surprise-Shield-safe domain search & facet aggregation
        let empty_slice: &[Present] = &[];
        let snapshots: Vec<SearchSnapshotGroup<'_>> = authorized_groups
            .iter()
            .map(|group| SearchSnapshotGroup {
                group,
                presents: presents_by_group
                    .get(&group.id)
                    .map(Vec::as_slice)
                    .unwrap_or(empty_slice),
            })
            .collect();

        Ok(execute_global_search(&snapshots, actor, &users_map, query))
    }
}
