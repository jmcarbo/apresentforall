use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;

use crate::application::ports::{GroupLock, GroupLockGuard};
use crate::domain::ids::GroupId;

/// In-memory per-group exclusive coordination lock serializing cross-aggregate
/// `(Group, Present, BudgetPlan)` transactions within the same group.
///
/// Stores `Weak<AsyncMutex<()>>` entries so idle/deleted groups are automatically
/// reclaimed once all holders and waiters drop their guards (bounding memory on
/// small Fly.io VMs).
#[derive(Default)]
pub struct InMemoryGroupLock {
    locks: Mutex<HashMap<GroupId, Weak<AsyncMutex<()>>>>,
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
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(group_id).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(AsyncMutex::new(()));
                map.insert(group_id.clone(), Arc::downgrade(&created));
                created
            }
        };
        let owned = group_mutex.lock_owned().await;
        GroupLockGuard::new(owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reclaims_dropped_group_lock_entries() {
        let lock_table = InMemoryGroupLock::new();
        let g1 = GroupId::new("grp-1");
        let g2 = GroupId::new("grp-2");

        {
            let _guard = lock_table.lock(&g1).await;
            let map = lock_table.locks.lock().unwrap();
            assert_eq!(map.len(), 1);
            assert!(map.get(&g1).and_then(Weak::upgrade).is_some());
        }

        // Acquiring a lock for a second group prunes the dead entry for g1.
        let _guard2 = lock_table.lock(&g2).await;
        let map = lock_table.locks.lock().unwrap();
        assert_eq!(map.len(), 1);
        assert!(!map.contains_key(&g1));
        assert!(map.contains_key(&g2));
    }
}
