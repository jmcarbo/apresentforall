use std::sync::Arc;

use crate::application::ports::{Clock, GroupRepository, IdGenerator, UserRepository};
use crate::domain::entities::Group;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, InviteCode, UserId};
use crate::domain::rules::{
    ensure_group_member_limit, ensure_user_group_limit, validate_group_description,
    validate_group_name,
};
use crate::domain::views::{GroupDetailView, GroupSummaryView, MemberSummaryView};

const MAX_INVITE_CODE_ATTEMPTS: usize = 10;

pub struct GroupService {
    groups: Arc<dyn GroupRepository>,
    users: Arc<dyn UserRepository>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
}

impl GroupService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        users: Arc<dyn UserRepository>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            groups,
            users,
            id_gen,
            clock,
        }
    }

    pub async fn create_group(
        &self,
        actor: &UserId,
        name: &str,
        description: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_group_name(name)?;
        let valid_description = validate_group_description(description)?;
        let current_groups = self.groups.list_for_user(actor).await?;
        ensure_user_group_limit(current_groups.len())?;
        let invite_code = self.generate_unique_invite_code().await?;
        let now = self.clock.now();

        let group = Group {
            id: self.id_gen.next_group_id(),
            name: valid_name,
            description: valid_description,
            invite_code,
            created_by: actor.clone(),
            member_ids: vec![actor.clone()],
            created_at: now,
        };

        self.groups.create(&group).await?;
        self.hydrate_group_detail(&group).await
    }

    pub async fn join_group(
        &self,
        actor: &UserId,
        raw_invite_code: &str,
    ) -> Result<GroupDetailView, DomainError> {
        let normalized = InviteCode::new(raw_invite_code).normalized();
        if normalized.as_str().is_empty() {
            return Err(DomainError::ValidationError(
                "invite code must not be empty".to_owned(),
            ));
        }

        let existing = self
            .groups
            .find_by_invite_code(&normalized)
            .await?
            .ok_or(DomainError::NotFound)?;

        if !existing.is_member(actor) {
            let current_groups = self.groups.list_for_user(actor).await?;
            ensure_user_group_limit(current_groups.len())?;
        }

        let actor_id = actor.clone();
        let updated = self
            .groups
            .mutate_group(
                &existing.id,
                Box::new(move |group| {
                    ensure_group_member_limit(group, &actor_id)?;
                    group.add_member(actor_id);
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated).await
    }

    pub async fn list_my_groups(
        &self,
        actor: &UserId,
    ) -> Result<Vec<GroupSummaryView>, DomainError> {
        let mut groups = self.groups.list_for_user(actor).await?;
        groups.sort_by_key(|g| std::cmp::Reverse(g.created_at));

        Ok(groups
            .into_iter()
            .map(|g| GroupSummaryView {
                member_count: g.member_ids.len(),
                id: g.id,
                name: g.name,
                description: g.description,
                invite_code: g.invite_code,
                created_by: g.created_by,
                created_at: g.created_at,
            })
            .collect())
    }

    pub async fn get_group_detail(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<GroupDetailView, DomainError> {
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        self.hydrate_group_detail(&group).await
    }

    async fn generate_unique_invite_code(&self) -> Result<InviteCode, DomainError> {
        for _ in 0..MAX_INVITE_CODE_ATTEMPTS {
            let candidate = self.id_gen.next_invite_code();
            if self.groups.find_by_invite_code(&candidate).await?.is_none() {
                return Ok(candidate);
            }
        }
        Err(DomainError::StorageError(
            "failed to generate unique invite code".to_owned(),
        ))
    }

    async fn hydrate_group_detail(&self, group: &Group) -> Result<GroupDetailView, DomainError> {
        let users = self.users.find_many_by_ids(&group.member_ids).await?;
        let mut members: Vec<MemberSummaryView> = users.iter().map(MemberSummaryView::from).collect();
        members.sort_by_key(|m| m.name.to_lowercase());

        Ok(GroupDetailView {
            id: group.id.clone(),
            name: group.name.clone(),
            description: group.description.clone(),
            invite_code: group.invite_code.clone(),
            created_by: group.created_by.clone(),
            member_count: group.member_ids.len(),
            members,
            created_at: group.created_at,
        })
    }
}
