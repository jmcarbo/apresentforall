use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;

use crate::application::ports::{GroupLock, GroupLockGuard};
use crate::domain::ids::GroupId;

/// In-memory per-group exclusive coordination lock serializing cross-aggregate
/// `(Group, Present, BudgetPlan)` transactions within the same group.
#[derive(Default)]
pub struct InMemoryGroupLock {
    locks: Mutex<HashMap<GroupId, Arc<AsyncMutex<()>>>>,
}

impl InMemoryGroupLock {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl GroupLock for InMemoryGroupLock {
    async fn lock(&self, group_id: &GroupId) -> GroupLockGuard {
        let group_mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.entry(group_id.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let owned = group_mutex.lock_owned().await;
        GroupLockGuard::new(owned)
    }
}
