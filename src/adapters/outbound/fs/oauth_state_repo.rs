use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::application::ports::{Clock, OAuthStateRepository};
use crate::domain::entities::OAuthPendingState;
use crate::domain::errors::DomainError;

const DEFAULT_MAX_PENDING_STATES: usize = 10_000;

/// Short-lived in-memory server-side store for OAuth 2.0 PKCE `state -> code_verifier`.
/// Guarantees one-time consumption on callback, keeps `code_verifier` strictly server-side,
/// uses an injected `Clock`, and bounds memory to `max_entries`.
pub struct InMemoryOAuthStateRepository {
    states: Mutex<HashMap<String, OAuthPendingState>>,
    clock: Arc<dyn Clock>,
    max_entries: usize,
}

impl InMemoryOAuthStateRepository {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_capacity_limit(clock, DEFAULT_MAX_PENDING_STATES)
    }

    pub fn with_capacity_limit(clock: Arc<dyn Clock>, max_entries: usize) -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            clock,
            max_entries: max_entries.max(1),
        }
    }
}

#[async_trait]
impl OAuthStateRepository for InMemoryOAuthStateRepository {
    async fn save(&self, pending: &OAuthPendingState) -> Result<(), DomainError> {
        let mut map = self.states.lock().await;
        let now = self.clock.now();
        map.retain(|_, v| !v.is_expired(now));

        if !map.contains_key(&pending.state) && map.len() >= self.max_entries {
            // Evict the entry with the earliest expiration timestamp to bound memory usage.
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        map.insert(pending.state.clone(), pending.clone());
        Ok(())
    }

    async fn take(&self, state: &str) -> Result<Option<OAuthPendingState>, DomainError> {
        let mut map = self.states.lock().await;
        let now = self.clock.now();
        let entry = map.remove(state);
        map.retain(|_, v| !v.is_expired(now));
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Duration, Utc};

    use super::*;

    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    #[tokio::test]
    async fn bounds_capacity_and_evicts_oldest_entry() {
        let now = Utc::now();
        let repo = InMemoryOAuthStateRepository::with_capacity_limit(Arc::new(FixedClock(now)), 2);

        repo.save(&OAuthPendingState {
            state: "s1".to_owned(),
            code_verifier: "v1".to_owned(),
            expires_at: now + Duration::minutes(1),
        })
        .await
        .unwrap();
        repo.save(&OAuthPendingState {
            state: "s2".to_owned(),
            code_verifier: "v2".to_owned(),
            expires_at: now + Duration::minutes(5),
        })
        .await
        .unwrap();
        repo.save(&OAuthPendingState {
            state: "s3".to_owned(),
            code_verifier: "v3".to_owned(),
            expires_at: now + Duration::minutes(10),
        })
        .await
        .unwrap();

        // s1 (earliest expiry) must have been evicted
        assert!(repo.take("s1").await.unwrap().is_none());
        assert!(repo.take("s2").await.unwrap().is_some());
        assert!(repo.take("s3").await.unwrap().is_some());
    }
}
