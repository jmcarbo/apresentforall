use std::collections::HashMap;
use std::sync::Arc;

use crate::application::ports::{GroupLock, GroupRepository, PresentRepository, UserRepository};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, UserId};
use crate::domain::rules::compute_group_status;
use crate::domain::views::GroupStatusView;

/// Cohesive read-only use-case service for the privacy-preserving Group Status overview.
///
/// STRUCTURAL PRIVACY INVARIANT:
/// Intentionally holds ZERO reference to `BudgetRepository`, making individual budget
/// disclosure structurally impossible at compile time.
pub struct GroupStatusService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
}

impl GroupStatusService {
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
        }
    }

    pub async fn get_group_status(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<GroupStatusView, DomainError> {
        // Hold the per-group lock while snapshotting `group` and `presents` so concurrent
        // subgroup assignment + claim mutations cannot produce a torn Surprise-Shield read.
        let (group, presents) = {
            let _guard = self.group_lock.read_lock(group_id).await;
            let group = self
                .groups
                .find_by_id(group_id)
                .await?
                .ok_or(DomainError::NotFound)?;

            if !group.is_member(actor) {
                return Err(DomainError::NotGroupMember);
            }

            let presents = self.presents.list_by_group(group_id).await?;
            (group, presents)
        };

        let users = self.users.find_many_by_ids(&group.member_ids).await?;
        let users_map = users
            .into_iter()
            .map(|u| (u.id.clone(), u))
            .collect::<HashMap<_, _>>();

        compute_group_status(&group, actor, &users_map, &presents)
    }
}
