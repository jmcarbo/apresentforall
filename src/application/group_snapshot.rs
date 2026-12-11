use std::collections::{BTreeSet, HashMap};

use crate::application::ports::{GroupLock, GroupRepository, PresentRepository};
use crate::domain::entities::{Group, Present};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, UserId};

/// Read memberships and wishes together so an import, deletion or membership
/// change cannot mix two versions of the same group in a search or data export.
pub(super) async fn member_snapshot(
    actor: &UserId,
    requested_group: Option<&GroupId>,
    groups: &dyn GroupRepository,
    presents: &dyn PresentRepository,
    locks: &dyn GroupLock,
) -> Result<(Vec<Group>, HashMap<GroupId, Vec<Present>>), DomainError> {
    let ids: BTreeSet<_> = groups
        .list_for_user(actor)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
    if requested_group.is_some_and(|id| !ids.contains(id)) {
        return Err(DomainError::NotFound);
    }
    if ids.is_empty() {
        return Ok((Vec::new(), HashMap::new()));
    }

    // All callers acquire shared locks in ascending order, then recheck membership.
    let ids: Vec<_> = ids.into_iter().collect();
    let mut guards = Vec::with_capacity(ids.len());
    for id in &ids {
        guards.push(locks.read_lock(id).await);
    }
    let mut authorized = groups.find_many_by_ids(&ids).await?;
    authorized.retain(|group| group.is_member(actor));
    let active_ids = authorized
        .iter()
        .map(|g| g.id.clone())
        .collect::<std::collections::HashSet<_>>();
    if requested_group.is_some_and(|id| !active_ids.contains(id)) {
        return Err(DomainError::NotFound);
    }
    let wishes = presents.list_by_groups(&active_ids).await?;
    drop(guards);

    let mut by_group: HashMap<GroupId, Vec<Present>> = HashMap::new();
    for present in wishes {
        by_group
            .entry(present.group_id.clone())
            .or_default()
            .push(present);
    }
    Ok((authorized, by_group))
}
