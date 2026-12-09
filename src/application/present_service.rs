use std::collections::HashMap;
use std::sync::Arc;

use crate::application::ports::{
    Clock, GroupRepository, IdGenerator, PresentRepository, UserRepository,
};
use crate::domain::entities::{Group, Present, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, PresentId, UserId};
use crate::domain::rules::{
    apply_claim, apply_edit_present, apply_mark_purchased, apply_unclaim,
    ensure_group_present_limit, project_for_buyer, project_for_group_member, project_for_recipient,
    validate_present_input,
};
use crate::domain::views::{
    BuyingPresentView, GroupPresentView, MemberSummaryView, MemberWishlistView,
    RecipientPresentView,
};

pub struct PresentService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    users: Arc<dyn UserRepository>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
}

impl PresentService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        users: Arc<dyn UserRepository>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            groups,
            presents,
            users,
            id_gen,
            clock,
        }
    }

    pub async fn add_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: &str,
        description: &str,
        url: &str,
        image_url: Option<&str>,
    ) -> Result<RecipientPresentView, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let input = validate_present_input(name, description, url, image_url)?;
        let existing_presents = self.presents.list_by_group(group_id).await?;
        ensure_group_present_limit(existing_presents.len())?;
        let now = self.clock.now();

        let present = Present {
            id: self.id_gen.next_present_id(),
            group_id: group.id,
            recipient_id: actor.clone(),
            name: input.name,
            description: input.description,
            url: input.url,
            image_url: input.image_url,
            claimed_by: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        };

        self.presents.create(&present).await?;
        project_for_recipient(&present, actor)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn edit_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
        name: &str,
        description: &str,
        url: &str,
        image_url: Option<&str>,
    ) -> Result<RecipientPresentView, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let input = validate_present_input(name, description, url, image_url)?;
        let now = self.clock.now();
        let actor_owned = actor.clone();

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| {
                    apply_edit_present(present, &actor_owned, &group, input, now)
                }),
            )
            .await?;

        project_for_recipient(&updated, actor)
    }

    pub async fn delete_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
    ) -> Result<(), DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let present = self
            .presents
            .find_by_id(present_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if present.group_id != group.id {
            return Err(DomainError::NotFound);
        }
        if &present.recipient_id != actor {
            return Err(DomainError::Forbidden);
        }

        self.presents.delete(present_id).await
    }

    /// Returns the authenticated user's own wishlist in this group.
    /// Strictly uses `RecipientPresentView` so buyer/claim/purchase info is NEVER exposed.
    pub async fn get_my_wishlist(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<Vec<RecipientPresentView>, DomainError> {
        let _group = self.require_group_membership(actor, group_id).await?;
        let mut presents = self.presents.list_by_group(group_id).await?;
        presents.retain(|p| &p.recipient_id == actor);
        presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

        presents
            .iter()
            .map(|p| project_for_recipient(p, actor))
            .collect()
    }

    /// Returns wishlists of all OTHER members in the group (never including `actor`),
    /// with full buyer/claim visibility so members avoid buying duplicate gifts.
    pub async fn get_others_wishlists(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<Vec<MemberWishlistView>, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let users_map = self.load_group_users_map(&group).await?;
        let all_presents = self.presents.list_by_group(group_id).await?;

        let mut presents_by_recipient: HashMap<UserId, Vec<Present>> = HashMap::new();
        for present in all_presents {
            if &present.recipient_id != actor {
                presents_by_recipient
                    .entry(present.recipient_id.clone())
                    .or_default()
                    .push(present);
            }
        }

        let mut other_members: Vec<&User> = group
            .member_ids
            .iter()
            .filter(|id| *id != actor)
            .filter_map(|id| users_map.get(id))
            .collect();
        other_members.sort_by_key(|u| u.name.to_lowercase());

        let mut result = Vec::with_capacity(other_members.len());
        for member in other_members {
            let mut member_presents = presents_by_recipient
                .remove(&member.id)
                .unwrap_or_default();
            member_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

            let mut projected = Vec::with_capacity(member_presents.len());
            for present in &member_presents {
                let claimed_by_name = present
                    .claimed_by
                    .as_ref()
                    .and_then(|uid| users_map.get(uid))
                    .map(|u| u.name.clone());

                projected.push(project_for_group_member(
                    present,
                    actor,
                    &group,
                    member.name.clone(),
                    claimed_by_name,
                )?);
            }

            result.push(MemberWishlistView {
                user: MemberSummaryView::from(member),
                presents: projected,
            });
        }

        Ok(result)
    }

    /// Returns all presents in this group currently claimed by `actor`.
    pub async fn get_my_buying(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<Vec<BuyingPresentView>, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let users_map = self.load_group_users_map(&group).await?;
        let all_presents = self.presents.list_by_group(group_id).await?;

        let mut mine: Vec<Present> = all_presents
            .into_iter()
            .filter(|p| p.claimed_by.as_ref() == Some(actor) && &p.recipient_id != actor)
            .collect();
        mine.sort_by_key(|p| std::cmp::Reverse(p.claimed_at));

        let mut views = Vec::with_capacity(mine.len());
        for present in &mine {
            let recipient = users_map.get(&present.recipient_id);
            let recipient_name = recipient
                .map(|u| u.name.clone())
                .unwrap_or_else(|| "Unknown".to_owned());
            let recipient_avatar = recipient.and_then(|u| u.avatar_url.clone());

            views.push(project_for_buyer(
                present,
                actor,
                &group,
                recipient_name,
                recipient_avatar,
            )?);
        }

        Ok(views)
    }

    /// Atomically claims a present for `actor`. Concurrent claims are serialized at the repository.
    pub async fn claim_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
    ) -> Result<GroupPresentView, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let now = self.clock.now();
        let actor_owned = actor.clone();
        let group_for_mutation = group.clone();

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| {
                    apply_claim(present, &actor_owned, &group_for_mutation, now)
                }),
            )
            .await?;

        self.project_single_for_group_member(&updated, actor, &group)
            .await
    }

    /// Atomically releases a claim owned by `actor`.
    pub async fn unclaim_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
    ) -> Result<GroupPresentView, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let actor_owned = actor.clone();
        let group_for_mutation = group.clone();

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| apply_unclaim(present, &actor_owned, &group_for_mutation)),
            )
            .await?;

        self.project_single_for_group_member(&updated, actor, &group)
            .await
    }

    /// Atomically toggles `purchased` on a present claimed by `actor`.
    pub async fn mark_purchased(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
        purchased: bool,
    ) -> Result<GroupPresentView, DomainError> {
        let group = self.require_group_membership(actor, group_id).await?;
        let actor_owned = actor.clone();
        let group_for_mutation = group.clone();

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| {
                    apply_mark_purchased(present, &actor_owned, &group_for_mutation, purchased)
                }),
            )
            .await?;

        self.project_single_for_group_member(&updated, actor, &group)
            .await
    }

    async fn require_group_membership(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<Group, DomainError> {
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        Ok(group)
    }

    async fn load_group_users_map(
        &self,
        group: &Group,
    ) -> Result<HashMap<UserId, User>, DomainError> {
        let users = self.users.find_many_by_ids(&group.member_ids).await?;
        Ok(users.into_iter().map(|u| (u.id.clone(), u)).collect())
    }

    async fn project_single_for_group_member(
        &self,
        present: &Present,
        actor: &UserId,
        group: &Group,
    ) -> Result<GroupPresentView, DomainError> {
        let users_map = self.load_group_users_map(group).await?;
        let recipient_name = users_map
            .get(&present.recipient_id)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned());
        let claimed_by_name = present
            .claimed_by
            .as_ref()
            .and_then(|uid| users_map.get(uid))
            .map(|u| u.name.clone());

        project_for_group_member(present, actor, group, recipient_name, claimed_by_name)
    }
}
