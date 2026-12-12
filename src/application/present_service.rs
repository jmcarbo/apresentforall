use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use crate::application::mail_service::MailService;
use crate::application::ports::{
    Clock, GroupLock, GroupRepository, IdGenerator, PresentRepository, UserRepository,
};
use crate::domain::entities::{Group, MailEventKind, Present, RecipientTarget, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, ManagedPersonId, PresentId, SubgroupId, UserId};
use crate::domain::rules::{
    ClaimAction, apply_claim_action, apply_edit_present, apply_mark_purchased, apply_unclaim,
    build_managed_person_view, build_subgroup_view, can_manage_present, ensure_group_present_limit,
    is_present_recipient, project_for_buyer, project_for_group_member, project_for_recipient,
    project_for_recipient_wishlist, resolve_target_avatar_url, validate_present_input,
    validate_present_target_for_add,
};
use crate::domain::views::{
    GroupPresentView, ManagedPersonWishlistView, MemberSummaryView, MemberWishlistView,
    MyBuyingView, MyWishlistView, OthersWishlistsView, RecipientPresentView, SubgroupWishlistView,
};

// Check under the group lock, before inspecting any claim or purchase state.
fn check_expected_target(
    present: &Present,
    expected: Option<&RecipientTarget>,
) -> Result<(), DomainError> {
    if expected.is_some_and(|target| *target != present.effective_target()) {
        return Err(DomainError::Conflict(
            "The wish recipient changed. Please refresh.".to_owned(),
        ));
    }
    Ok(())
}

pub struct PresentService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    mail: Option<Arc<MailService>>,
}

impl PresentService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        users: Arc<dyn UserRepository>,
        group_lock: Arc<dyn GroupLock>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            groups,
            presents,
            users,
            group_lock,
            id_gen,
            clock,
            mail: None,
        }
    }

    pub fn with_mail_service(mut self, mail: Arc<MailService>) -> Self {
        self.mail = Some(mail);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: &str,
        description: &str,
        url: &str,
        image_url: Option<&str>,
        price_cents: Option<u64>,
        target: Option<RecipientTarget>,
    ) -> Result<RecipientPresentView, DomainError> {
        let input = validate_present_input(name, description, url, image_url, price_cents)?;
        let _group_guard = self.group_lock.lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;

        let resolved_target = target.unwrap_or_else(|| RecipientTarget::AccountUser(actor.clone()));
        validate_present_target_for_add(&resolved_target, actor, &group)?;

        let existing_presents = self.presents.list_by_group(group_id).await?;
        ensure_group_present_limit(existing_presents.len())?;
        let now = self.clock.now();

        let recipient_id = match &resolved_target {
            RecipientTarget::AccountUser(uid) => uid.clone(),
            RecipientTarget::ManagedPerson(_) | RecipientTarget::Subgroup(_) => actor.clone(),
        };

        let present = Present {
            id: self.id_gen.next_present_id(),
            group_id: group.id.clone(),
            recipient_id,
            recipient_target: Some(resolved_target),
            created_by: Some(actor.clone()),
            name: input.name,
            description: input.description,
            url: input.url,
            image_url: input.image_url,
            price_cents: input.price_cents,
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        };

        // A grouped wish is visible only if this fresh ID exists in this circle.
        // Persist its notifications first, so even a crash immediately after
        // create cannot strand a committed wish without its accepted deliveries.
        // Keep the lock in the task through the blocking rename, even if the
        // request is cancelled while create is in flight.
        let presents = self.presents.clone();
        let mail = self.mail.clone();
        let author = actor.clone();
        let (_group_guard, group, present) = tokio::spawn(async move {
            let guard = _group_guard;
            if let Some(mail) = mail {
                let immediate = mail.prepare_wish_added(&group, &author, &present).await;
                presents.create(&present).await?;
                mail.spawn_immediate(&group, &author, MailEventKind::WishAdded, immediate);
            } else {
                presents.create(&present).await?;
            }
            Ok::<_, DomainError>((guard, group, present))
        })
        .await
        .map_err(|err| DomainError::StorageError(format!("wish creation task failed: {err}")))??;
        let users_map = self.load_group_users_map(&group).await?;
        let target_name = resolve_target_name(&present, &group, &users_map);
        project_for_recipient(&present, actor, &group, target_name)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn edit_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
        expected: Option<RecipientTarget>,
        name: &str,
        description: &str,
        url: &str,
        image_url: Option<&str>,
        price_cents: Option<u64>,
        target: Option<RecipientTarget>,
    ) -> Result<RecipientPresentView, DomainError> {
        let input = validate_present_input(name, description, url, image_url, price_cents)?;
        let _group_guard = self.group_lock.lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;
        let now = self.clock.now();
        let actor_owned = actor.clone();
        let group_for_mutation = group.clone();

        let previous_snapshot = Arc::new(StdMutex::new(None::<Present>));
        let previous_capture = Arc::clone(&previous_snapshot);

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| {
                    if present.group_id != group_for_mutation.id {
                        return Err(DomainError::NotFound);
                    }
                    if !can_manage_present(present, &actor_owned, &group_for_mutation) {
                        return Err(DomainError::Forbidden);
                    }
                    check_expected_target(present, expected.as_ref())?;
                    let before = present.clone();
                    apply_edit_present(
                        present,
                        &actor_owned,
                        &group_for_mutation,
                        input,
                        target,
                        now,
                    )?;
                    if let Ok(mut guard) = previous_capture.lock() {
                        *guard = Some(before);
                    }
                    Ok(())
                }),
            )
            .await?;

        if let Some(ref mail) = self.mail
            && let Ok(mut guard) = previous_snapshot.lock()
            && let Some(previous) = guard.take()
            && previous.claimed_by.is_some()
        {
            mail.spawn_notify_claimed_wish_edited(
                group.clone(),
                actor.clone(),
                previous,
                updated.clone(),
            );
        }

        let users_map = self.load_group_users_map(&group).await?;
        let target_name = resolve_target_name(&updated, &group, &users_map);
        project_for_recipient(&updated, actor, &group, target_name)
    }

    pub async fn delete_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
        expected: Option<RecipientTarget>,
    ) -> Result<(), DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;
        let present = self
            .presents
            .find_by_id(present_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if present.group_id != group.id {
            return Err(DomainError::NotFound);
        }
        if !can_manage_present(&present, actor, &group) {
            return Err(DomainError::Forbidden);
        }

        check_expected_target(&present, expected.as_ref())?;
        self.presents.delete(present_id).await?;

        if let Some(ref mail) = self.mail
            && present.claimed_by.is_some()
        {
            mail.spawn_notify_claimed_wish_removed(group, actor.clone(), present);
        }

        Ok(())
    }

    /// Returns the authenticated user's own wishlist and (if in a subgroup) their subgroup's
    /// shared wishlist in this group.
    /// Strictly uses `RecipientPresentView` so buyer/claim/purchase info is NEVER exposed.
    pub async fn get_my_wishlist(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<MyWishlistView, DomainError> {
        let (group, all_presents) = self.wishlist_snapshot(actor, group_id).await?;
        let users_map = self.load_group_users_map(&group).await?;

        let my_sg_id = group.user_subgroup_id(actor).cloned();
        let my_subgroup = my_sg_id
            .as_ref()
            .and_then(|sg_id| group.find_subgroup(sg_id))
            .map(|sg| build_subgroup_view(sg, &group));

        let mut own_presents = Vec::new();
        let mut subgroup_presents = Vec::new();

        for present in all_presents {
            match present.effective_target() {
                RecipientTarget::AccountUser(ref uid) if uid == actor => {
                    own_presents.push(present);
                }
                RecipientTarget::Subgroup(ref sg_id) if my_sg_id.as_ref() == Some(sg_id) => {
                    subgroup_presents.push(present);
                }
                _ => {}
            }
        }

        own_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));
        subgroup_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

        let reveal_own_claims = group.can_reveal_own_claims(actor);

        let projected_own = own_presents
            .iter()
            .map(|p| {
                let target_name = resolve_target_name(p, &group, &users_map);
                project_for_recipient_wishlist(p, actor, &group, target_name, &users_map)
            })
            .collect::<Result<Vec<_>, _>>()?;

        let projected_subgroup = subgroup_presents
            .iter()
            .map(|p| {
                let target_name = resolve_target_name(p, &group, &users_map);
                project_for_recipient_wishlist(p, actor, &group, target_name, &users_map)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(MyWishlistView {
            currency: group.currency,
            reveal_own_claims,
            presents: projected_own,
            subgroup_presents: projected_subgroup,
            my_subgroup,
        })
    }

    /// Returns wishlists of all OTHER members, ALL non-login managed people, and all OTHER
    /// subgroups (never including `actor` or `actor`'s own subgroup), with full buyer/claim
    /// visibility so members avoid buying duplicate gifts.
    pub async fn get_others_wishlists(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<OthersWishlistsView, DomainError> {
        let (group, all_presents) = self.wishlist_snapshot(actor, group_id).await?;
        let users_map = self.load_group_users_map(&group).await?;
        let actor_subgroup_id = group.user_subgroup_id(actor);

        let mut presents_by_user: HashMap<UserId, Vec<Present>> = HashMap::new();
        let mut presents_by_person: HashMap<ManagedPersonId, Vec<Present>> = HashMap::new();
        let mut presents_by_subgroup: HashMap<SubgroupId, Vec<Present>> = HashMap::new();

        for present in all_presents {
            match present.effective_target() {
                RecipientTarget::AccountUser(uid) if &uid != actor => {
                    presents_by_user.entry(uid).or_default().push(present);
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    presents_by_person.entry(mp_id).or_default().push(present);
                }
                RecipientTarget::Subgroup(sg_id) if actor_subgroup_id != Some(&sg_id) => {
                    presents_by_subgroup.entry(sg_id).or_default().push(present);
                }
                _ => {}
            }
        }

        // 1. Other account members
        let mut other_members: Vec<&User> = group
            .member_ids
            .iter()
            .filter(|id| *id != actor)
            .filter_map(|id| users_map.get(id))
            .collect();
        other_members.sort_by_key(|u| u.name.to_lowercase());

        let mut members = Vec::with_capacity(other_members.len());
        for member in other_members {
            let mut member_presents = presents_by_user.remove(&member.id).unwrap_or_default();
            member_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

            let projected = project_group_present_list(
                &member_presents,
                actor,
                &group,
                &member.name,
                &users_map,
            )?;

            members.push(MemberWishlistView {
                user: MemberSummaryView::from_user_in_group(member, &group),
                presents: projected,
            });
        }

        // 2. Managed (non-login) people — visible to all group members!
        let mut sorted_persons = group.managed_persons.iter().collect::<Vec<_>>();
        sorted_persons.sort_by_key(|mp| mp.name.to_lowercase());

        let mut managed_persons = Vec::with_capacity(sorted_persons.len());
        for person in sorted_persons {
            let mut person_presents = presents_by_person.remove(&person.id).unwrap_or_default();
            person_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

            let projected = project_group_present_list(
                &person_presents,
                actor,
                &group,
                &person.name,
                &users_map,
            )?;

            managed_persons.push(ManagedPersonWishlistView {
                person: build_managed_person_view(person, &group),
                presents: projected,
            });
        }

        // 3. Other subgroups (strictly excluding actor's own subgroup -> Surprise Shield!)
        let mut other_subgroups = group
            .subgroups
            .iter()
            .filter(|sg| actor_subgroup_id != Some(&sg.id))
            .collect::<Vec<_>>();
        other_subgroups.sort_by_key(|sg| sg.name.to_lowercase());

        let mut subgroups = Vec::with_capacity(other_subgroups.len());
        for sg in other_subgroups {
            let mut sg_presents = presents_by_subgroup.remove(&sg.id).unwrap_or_default();
            sg_presents.sort_by_key(|p| std::cmp::Reverse(p.created_at));

            let projected =
                project_group_present_list(&sg_presents, actor, &group, &sg.name, &users_map)?;

            subgroups.push(SubgroupWishlistView {
                subgroup: build_subgroup_view(sg, &group),
                presents: projected,
            });
        }

        Ok(OthersWishlistsView {
            currency: group.currency,
            members,
            managed_persons,
            subgroups,
        })
    }

    /// Returns all presents in this group currently claimed by `actor`.
    pub async fn get_my_buying(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<MyBuyingView, DomainError> {
        let (group, all_presents) = self.wishlist_snapshot(actor, group_id).await?;
        let users_map = self.load_group_users_map(&group).await?;

        let mut mine: Vec<Present> = all_presents
            .into_iter()
            .filter(|p| !is_present_recipient(p, actor, &group) && p.is_buyer(actor))
            .collect();
        mine.sort_by_key(|p| std::cmp::Reverse(p.claimed_at));

        let mut views = Vec::with_capacity(mine.len());
        for present in &mine {
            let target_name = resolve_target_name(present, &group, &users_map);
            let recipient_avatar = resolve_target_avatar_url(present, &group, &users_map);

            views.push(project_for_buyer(
                present,
                actor,
                &group,
                target_name,
                recipient_avatar,
                Some(&users_map),
            )?);
        }

        Ok(MyBuyingView {
            currency: group.currency,
            presents: views,
        })
    }

    /// Atomically claims a present for `actor`. Concurrent claims and subgroup reassignments
    /// are serialized per-group via `GroupLock` and at the repository level.
    pub async fn claim_present(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
    ) -> Result<GroupPresentView, DomainError> {
        self.claim_present_for_target(actor, group_id, present_id, None, ClaimAction::Solo)
            .await
    }

    pub async fn claim_present_for_target(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        present_id: &PresentId,
        expected: Option<RecipientTarget>,
        action: ClaimAction,
    ) -> Result<GroupPresentView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;
        let now = self.clock.now();
        let actor_owned = actor.clone();
        let group_for_mutation = group.clone();

        let updated = self
            .presents
            .mutate_present(
                present_id,
                Box::new(move |present| {
                    if present.group_id != group_for_mutation.id {
                        return Err(DomainError::NotFound);
                    }
                    check_expected_target(present, expected.as_ref())?;
                    apply_claim_action(present, &actor_owned, &group_for_mutation, now, action)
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
        let _group_guard = self.group_lock.lock(group_id).await;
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

        if let Some(ref mail) = self.mail
            && updated.claimed_by.is_none()
        {
            mail.notify_claim_released(&group, actor, &updated).await;
        }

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
        let _group_guard = self.group_lock.lock(group_id).await;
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

    /// Read family membership and buyer assignments together so a concurrent
    /// reassignment cannot expose a group's new buyers to a recipient.
    async fn wishlist_snapshot(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<(Group, Vec<Present>), DomainError> {
        let _guard = self.group_lock.read_lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;
        let presents = self.presents.list_by_group(group_id).await?;
        Ok((group, presents))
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
        let target_name = resolve_target_name(present, group, &users_map);
        let recipient_avatar = resolve_target_avatar_url(present, group, &users_map);

        project_for_group_member(
            present,
            actor,
            group,
            target_name,
            recipient_avatar,
            &users_map,
        )
    }
}

fn resolve_target_name(
    present: &Present,
    group: &Group,
    users_map: &HashMap<UserId, User>,
) -> String {
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => users_map
            .get(&uid)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
        RecipientTarget::ManagedPerson(mp_id) => group
            .find_managed_person(&mp_id)
            .map(|mp| mp.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
        RecipientTarget::Subgroup(sg_id) => group
            .find_subgroup(&sg_id)
            .map(|sg| sg.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
    }
}

fn project_group_present_list(
    presents: &[Present],
    actor: &UserId,
    group: &Group,
    target_name: &str,
    users_map: &HashMap<UserId, User>,
) -> Result<Vec<GroupPresentView>, DomainError> {
    let mut projected = Vec::with_capacity(presents.len());
    for present in presents {
        let recipient_avatar = resolve_target_avatar_url(present, group, users_map);

        projected.push(project_for_group_member(
            present,
            actor,
            group,
            target_name.to_owned(),
            recipient_avatar,
            users_map,
        )?);
    }
    Ok(projected)
}
