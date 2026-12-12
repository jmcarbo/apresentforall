use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};

use crate::application::mail_service::{
    InFlightInviteGuard, MAIL_NOT_CONFIGURED_MESSAGE, MailService,
};
use crate::application::ports::{
    AvatarRepository, BudgetRepository, Clock, GroupLock, GroupRepository, IdGenerator,
    PresentRepository, UserRepository,
};
use crate::domain::entities::{
    Group, MailDeliveryStatus, ManagedPerson, PendingMember, RecipientTarget, Subgroup,
    SubgroupAssignmentTarget, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, ManagedPersonId, PendingMemberId, SubgroupId, UserId,
};
use crate::domain::rules::{
    apply_set_admin_reveal_own_claims, apply_set_member_admin, build_group_detail_view,
    can_assign_member_to_subgroup, compute_delete_group_preview, derive_display_name_from_email,
    ensure_assign_subgroup_oracle_safe, ensure_can_delete_group, ensure_group_admin,
    ensure_group_managed_person_limit, ensure_group_member_limit,
    ensure_group_pending_member_limit, ensure_group_subgroup_limit,
    ensure_pending_invite_resend_cooldown, ensure_user_group_limit, validate_currency,
    validate_delete_group_confirmation, validate_group_description, validate_group_name,
    validate_managed_person_coppa, validate_notes, validate_optional_email, validate_optional_note,
    validate_person_name, validate_required_email, validate_subgroup_name,
};
use crate::domain::views::{
    AdminAddMemberResultView, GroupDeletePreviewView, GroupDeleteResultView, GroupDetailView,
    GroupSummaryView, ResendPendingInviteResultView,
};

const MAX_INVITE_CODE_ATTEMPTS: usize = 10;

/// Promotes the first avatar attached to `matched` pending member invitations into
/// `group.member_avatars[uid]` when `uid` does not already have a group-scoped avatar,
/// and returns any remaining/displaced pending avatar IDs to delete from disk after commit.
fn promote_or_collect_pending_avatars(
    group: &mut Group,
    uid: &UserId,
    matched: &[PendingMember],
) -> Vec<AvatarId> {
    let mut promoted: Option<AvatarId> = None;
    let mut discarded: BTreeSet<AvatarId> = BTreeSet::new();
    for pm in matched {
        if let Some(ref aid) = pm.avatar_id {
            if promoted.is_none() && !group.member_avatars.contains_key(uid) {
                group.member_avatars.insert(uid.clone(), aid.clone());
                promoted = Some(aid.clone());
            } else if promoted.as_ref() != Some(aid) {
                discarded.insert(aid.clone());
            }
        }
    }
    if let Some(live) = group.member_avatars.get(uid) {
        discarded.remove(live);
    }
    discarded.into_iter().collect()
}

pub struct GroupService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    mail: Option<Arc<MailService>>,
    avatars: Option<Arc<dyn AvatarRepository>>,
    storage_cipher: Option<Arc<dyn crate::application::ports::StorageCipher>>,
}

impl GroupService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        budgets: Arc<dyn BudgetRepository>,
        users: Arc<dyn UserRepository>,
        group_lock: Arc<dyn GroupLock>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            groups,
            presents,
            budgets,
            users,
            group_lock,
            id_gen,
            clock,
            mail: None,
            avatars: None,
            storage_cipher: None,
        }
    }

    pub fn with_mail_service(mut self, mail: Arc<MailService>) -> Self {
        self.mail = Some(mail);
        self
    }

    pub fn with_avatar_repo(mut self, avatars: Arc<dyn AvatarRepository>) -> Self {
        self.avatars = Some(avatars);
        self
    }

    pub fn with_storage_cipher(
        mut self,
        cipher: Arc<dyn crate::application::ports::StorageCipher>,
    ) -> Self {
        self.storage_cipher = Some(cipher);
        self
    }

    pub async fn create_group(
        &self,
        actor: &UserId,
        name: &str,
        description: Option<&str>,
        currency: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_group_name(name)?;
        let valid_description = validate_group_description(description)?;
        let valid_currency = validate_currency(currency)?;
        let current_groups = self.groups.list_for_user(actor).await?;
        ensure_user_group_limit(current_groups.len())?;
        let invite_code = self.generate_unique_invite_code().await?;
        let now = self.clock.now();

        let group = Group {
            id: self.id_gen.next_group_id(),
            name: valid_name,
            description: valid_description,
            currency: valid_currency,
            invite_code,
            created_by: actor.clone(),
            member_ids: vec![actor.clone()],
            admin_ids: vec![actor.clone()],
            pending_members: Vec::new(),
            admin_reveal_own_claims: BTreeSet::new(),
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: now,
        };

        self.groups.create(&group).await?;
        self.hydrate_group_detail(&group, actor).await
    }

    /// Updates a circle's name, description, and/or currency (group admins only).
    pub async fn update_group(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: Option<&str>,
        description: Option<&str>,
        currency: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let name_owned = name.map(str::to_owned);
        let desc_owned = description.map(str::to_owned);
        let currency_owned = currency.map(str::to_owned);

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    ensure_group_admin(group, &actor_id)?;
                    if let Some(ref raw_name) = name_owned {
                        group.name = validate_group_name(raw_name)?;
                    }
                    if let Some(ref raw_desc) = desc_owned {
                        group.description = validate_group_description(Some(raw_desc))?;
                    }
                    if let Some(ref raw_currency) = currency_owned {
                        group.currency = validate_currency(Some(raw_currency))?;
                    }
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Promotes or demotes a group member's admin role (group admins only; creator cannot be demoted).
    pub async fn set_member_admin(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        target_user_id: &UserId,
        make_admin: bool,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let target_id = target_user_id.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    apply_set_member_admin(group, &actor_id, &target_id, make_admin)
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Toggles the authenticated admin's own Surprise Shield override (`reveal_own_claims`).
    /// Strictly per-admin: never affects any other member or co-admin.
    pub async fn set_admin_reveal_own_claims(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        reveal: bool,
    ) -> Result<(GroupDetailView, bool), DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    let _ = apply_set_admin_reveal_own_claims(group, &actor_id, reveal)?;
                    Ok(())
                }),
            )
            .await?;

        let effective = updated.can_reveal_own_claims(actor);
        let detail = self.hydrate_group_detail(&updated, actor).await?;
        Ok((detail, effective))
    }

    /// Directly adds an existing registered user to the circle by email, or creates a
    /// pre-configured `PendingMember` invitation that auto-joins when they sign in with Google.
    #[allow(clippy::too_many_arguments)]
    pub async fn admin_add_member(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        raw_email: &str,
        name: Option<&str>,
        subgroup_id: Option<&SubgroupId>,
        make_admin: bool,
        send_invite_email: bool,
    ) -> Result<AdminAddMemberResultView, DomainError> {
        let group_guard = self.group_lock.lock(group_id).await;

        let existing_group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&existing_group, actor)?;

        let valid_email = validate_required_email(raw_email)?;
        let valid_name = match name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => validate_person_name(explicit)?,
            None => derive_display_name_from_email(&valid_email),
        };
        if let Some(sg_id) = subgroup_id
            && existing_group.find_subgroup(sg_id).is_none()
        {
            return Err(DomainError::ValidationError(format!(
                "subgroup '{sg_id}' does not exist in this group"
            )));
        }

        if let Some(target_user) = self.users.find_by_email(&valid_email).await? {
            if existing_group.is_member(&target_user.id) {
                return Err(DomainError::Conflict(
                    "This person is already a member of this circle.".to_owned(),
                ));
            }

            let target_groups = self.groups.list_for_user(&target_user.id).await?;
            ensure_user_group_limit(target_groups.len())?;

            let actor_id = actor.clone();
            let target_uid = target_user.id.clone();
            let sg_opt = subgroup_id.cloned();
            let email_cleanup = valid_email.clone();
            let discarded_avatars: Arc<Mutex<Vec<AvatarId>>> = Arc::new(Mutex::new(Vec::new()));
            let discarded_capture = Arc::clone(&discarded_avatars);

            let updated = self
                .groups
                .mutate_group(
                    group_id,
                    Box::new(move |group| {
                        ensure_group_admin(group, &actor_id)?;
                        if group.is_member(&target_uid) {
                            return Err(DomainError::Conflict(
                                "This person is already a member of this circle.".to_owned(),
                            ));
                        }
                        ensure_group_member_limit(group, &target_uid)?;
                        if let Some(ref sg_id) = sg_opt
                            && group.find_subgroup(sg_id).is_none()
                        {
                            return Err(DomainError::ValidationError(format!(
                                "subgroup '{sg_id}' does not exist in this group"
                            )));
                        }
                        group.add_member(target_uid.clone());
                        if let Some(sg_id) = sg_opt {
                            group.member_subgroups.insert(target_uid.clone(), sg_id);
                        }
                        if make_admin
                            && target_uid != group.created_by
                            && !group.admin_ids.iter().any(|id| id == &target_uid)
                        {
                            group.admin_ids.push(target_uid.clone());
                        }
                        let (matched, remaining): (Vec<PendingMember>, Vec<PendingMember>) =
                            group
                                .pending_members
                                .drain(..)
                                .partition(|pm| pm.email.eq_ignore_ascii_case(&email_cleanup));
                        let to_delete =
                            promote_or_collect_pending_avatars(group, &target_uid, &matched);
                        group.pending_members = remaining;
                        if let Ok(mut slot) = discarded_capture.lock() {
                            *slot = to_delete;
                        }
                        Ok(())
                    }),
                )
                .await?;

            if let Some(ref avatars) = self.avatars {
                let to_delete = discarded_avatars
                    .lock()
                    .ok()
                    .map(|mut s| std::mem::take(&mut *s))
                    .unwrap_or_default();
                if !to_delete.is_empty()
                    && let Err(err) = avatars.delete_many(&to_delete).await
                {
                    tracing::warn!(error = %err, "failed to delete discarded pending avatars on admin_add_member");
                }
            }

            // Acquire in-flight invite guard BEFORE releasing `group_lock` so concurrent
            // resends or re-adds cannot race past the cooldown window.
            let best_effort_guard = self.try_reserve_best_effort_invite(
                send_invite_email,
                group_id,
                &valid_email,
                Some(&target_user.name),
            );

            // Release the per-group lock BEFORE performing external network I/O (Resend email)
            // and detail hydration so slow mail delivery never blocks concurrent circle operations.
            drop(group_guard);

            let invite_email_sent = if let Some(guard) = best_effort_guard {
                let sent_at_opt = self
                    .send_best_effort_invite_with_guard(
                        actor,
                        group_id,
                        &valid_email,
                        Some(&target_user.name),
                        &guard,
                    )
                    .await;
                if let Some(sent_at) = sent_at_opt {
                    guard.record_sent(sent_at);
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let detail = self.hydrate_group_detail(&updated, actor).await?;
            return Ok(AdminAddMemberResultView {
                outcome: "member_added".to_owned(),
                group: detail,
                added_user_id: Some(target_user.id),
                pending_member_id: None,
                invite_email_sent,
            });
        }

        if existing_group
            .pending_members
            .iter()
            .any(|pm| pm.email.eq_ignore_ascii_case(&valid_email))
        {
            return Err(DomainError::Conflict(
                "An invitation for this email is already pending.".to_owned(),
            ));
        }

        let pending_id = self.id_gen.next_pending_member_id();
        let now = self.clock.now();
        let actor_id = actor.clone();
        let sg_opt = subgroup_id.cloned();
        let pending_email = valid_email.clone();
        let pending_name = valid_name.clone();
        let pending_id_for_closure = pending_id.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    ensure_group_admin(group, &actor_id)?;
                    if group
                        .pending_members
                        .iter()
                        .any(|pm| pm.email.eq_ignore_ascii_case(&pending_email))
                    {
                        return Err(DomainError::Conflict(
                            "An invitation for this email is already pending.".to_owned(),
                        ));
                    }
                    ensure_group_pending_member_limit(group.pending_members.len())?;
                    if let Some(ref sg_id) = sg_opt
                        && group.find_subgroup(sg_id).is_none()
                    {
                        return Err(DomainError::ValidationError(format!(
                            "subgroup '{sg_id}' does not exist in this group"
                        )));
                    }
                    group.pending_members.push(PendingMember {
                        id: pending_id_for_closure,
                        email: pending_email,
                        name: pending_name,
                        subgroup_id: sg_opt,
                        make_admin,
                        avatar_id: None,
                        added_by: actor_id,
                        created_at: now,
                        last_invited_at: None,
                        invite_sent_count: 0,
                    });
                    Ok(())
                }),
            )
            .await?;

        // Reserve in-flight invite slot BEFORE dropping `group_lock` so no concurrent
        // `resend_pending_member_invite` can slip between member creation and initial send.
        let best_effort_guard = self.try_reserve_best_effort_invite(
            send_invite_email,
            group_id,
            &valid_email,
            Some(&valid_name),
        );

        // Release the per-group lock BEFORE performing external network I/O (Resend email)
        // and detail hydration so slow mail delivery never blocks concurrent circle operations.
        drop(group_guard);

        let (invite_email_sent, final_group) = if let Some(guard) = best_effort_guard {
            let sent_at_opt = self
                .send_best_effort_invite_with_guard(
                    actor,
                    group_id,
                    &valid_email,
                    Some(&valid_name),
                    &guard,
                )
                .await;
            if let Some(sent_at) = sent_at_opt {
                guard.record_sent(sent_at);
                let persisted = match self
                    .record_pending_invite_sent(group_id, &pending_id, sent_at)
                    .await
                {
                    Ok(g) => g,
                    Err(err) => {
                        tracing::warn!(
                            group_id = %group_id,
                            pending_id = %pending_id,
                            error = %err,
                            "failed to persist initial pending invite metadata after best-effort send"
                        );
                        updated
                    }
                };
                drop(guard);
                (true, persisted)
            } else {
                drop(guard);
                (false, updated)
            }
        } else {
            (false, updated)
        };

        let detail = self.hydrate_group_detail(&final_group, actor).await?;
        Ok(AdminAddMemberResultView {
            outcome: "pending_created".to_owned(),
            group: detail,
            added_user_id: None,
            pending_member_id: Some(pending_id),
            invite_email_sent,
        })
    }

    /// Verifies that `actor` is an admin of `group_id` without exposing sub-resource existence.
    /// Used by HTTP handlers before validating optional request bodies so unauthorized callers
    /// always receive `403` rather than `400` / `415`.
    pub async fn ensure_admin(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<(), DomainError> {
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&group, actor)
    }

    /// Resends an invitation email to a waiting-for-sign-in pending member (group admins only).
    ///
    /// Uses a 3-phase protocol so `group_lock` is NEVER held across external Resend HTTP I/O,
    /// while `MailService`'s single-mutex atomic `InviteSendLimiter` and persisted `last_invited_at`
    /// prevent duplicate sends, co-admin spam, cross-endpoint bypasses, and delete-and-recreate bypasses.
    pub async fn resend_pending_member_invite(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        pending_id: &PendingMemberId,
        note: Option<&str>,
    ) -> Result<ResendPendingInviteResultView, DomainError> {
        // Phase 1: Validate, authorize (oracle-safe), check cooldown, and atomically reserve in-flight slot.
        let group_guard = self.group_lock.lock(group_id).await;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&group, actor)?;

        let clean_note = validate_optional_note(note)?;

        if !pending_id.is_valid() {
            return Err(DomainError::NotFound);
        }
        let pending = group
            .find_pending_member(pending_id)
            .ok_or(DomainError::NotFound)?;

        let pending_email = validate_required_email(&pending.email)?;
        let pending_name = pending.name.clone();

        // Defensive stale-entry check: refuse if the invited email already belongs to an active member.
        if let Some(existing_user) = self.users.find_by_email(&pending_email).await?
            && group.is_member(&existing_user.id)
        {
            return Err(DomainError::Conflict(
                "This person has already joined this circle.".to_owned(),
            ));
        }

        let mail = self.mail.as_ref().ok_or_else(|| {
            DomainError::ValidationError(MAIL_NOT_CONFIGURED_MESSAGE.to_owned())
        })?;
        mail.ensure_configured()?;

        let now = self.clock.now();
        ensure_pending_invite_resend_cooldown(pending, now)?;
        let in_flight_guard =
            mail.try_begin_group_invite(group_id, &pending_email, &pending_name, now)?;

        // Release per-group lock BEFORE performing external Resend HTTP I/O.
        drop(group_guard);

        // Phase 2: Send email via MailService (per-actor rate limit, template escaping, activity log).
        // Any error exits early, dropping `in_flight_guard` without updating cooldown/timestamps
        // so admins can immediately retry after transient upstream failures.
        let (delivery, sent_at) = mail
            .send_group_invite_with_guard(
                actor,
                group_id,
                &pending_email,
                Some(&pending_name),
                clean_note.as_deref(),
                &in_flight_guard,
            )
            .await?;

        // Phase 3: Persist invite metadata and handle TOCTOU races (concurrent claim/removal).
        // Keep `in_flight_guard` alive until AFTER both limiter cooldown and persisted metadata
        // commit with the exact same `sent_at` timestamp, closing any release-to-cooldown gap.
        let final_group = if delivery.status == MailDeliveryStatus::Sent {
            in_flight_guard.record_sent(sent_at);
            self.record_pending_invite_sent(group_id, pending_id, sent_at)
                .await?
        } else {
            self.groups
                .find_by_id(group_id)
                .await?
                .ok_or(DomainError::NotFound)?
        };

        drop(in_flight_guard);

        if !final_group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        let group_detail = self.hydrate_group_detail(&final_group, actor).await?;
        Ok(ResendPendingInviteResultView {
            delivery,
            group: group_detail,
        })
    }

    /// Removes a pending member invitation (and any attached pending avatar blob) from the circle
    /// (group admins only).
    pub async fn remove_pending_member(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        pending_id: &PendingMemberId,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let pid = pending_id.clone();
        let removed_avatar: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let removed_capture = Arc::clone(&removed_avatar);

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    ensure_group_admin(group, &actor_id)?;
                    let pos = group
                        .pending_members
                        .iter()
                        .position(|pm| pm.id == pid)
                        .ok_or(DomainError::NotFound)?;
                    let removed = group.pending_members.remove(pos);
                    if let Ok(mut slot) = removed_capture.lock() {
                        *slot = removed.avatar_id;
                    }
                    Ok(())
                }),
            )
            .await?;

        if let Some(ref avatars) = self.avatars
            && let Some(aid) = removed_avatar.lock().ok().and_then(|mut s| s.take())
            && let Err(err) = avatars.delete(&aid).await
        {
            tracing::warn!(avatar_id = %aid, error = %err, "failed to delete removed pending-member avatar");
        }

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Auto-claims any pending circle invitations matching `user.email` right after Google OAuth2
    /// sign-in, preserving pre-assigned subgroup, admin role, and any admin-set pending avatar
    /// while keeping `reveal_own_claims` strictly hidden (`false`) by default.
    pub async fn claim_pending_memberships_for_user(
        &self,
        user: &User,
    ) -> Result<usize, DomainError> {
        let Ok(Some(normalized_email)) = validate_optional_email(Some(&user.email)) else {
            return Ok(0);
        };

        let all_groups = self.groups.list_all().await?;
        let candidate_ids: Vec<GroupId> = all_groups
            .into_iter()
            .filter(|g| {
                g.pending_members
                    .iter()
                    .any(|pm| pm.email.eq_ignore_ascii_case(&normalized_email))
            })
            .map(|g| g.id)
            .collect();

        if candidate_ids.is_empty() {
            return Ok(0);
        }

        let mut claimed_count = 0usize;
        for group_id in candidate_ids {
            let _group_guard = self.group_lock.lock(&group_id).await;
            let Some(fresh) = self.groups.find_by_id(&group_id).await? else {
                continue;
            };
            if !fresh
                .pending_members
                .iter()
                .any(|pm| pm.email.eq_ignore_ascii_case(&normalized_email))
            {
                continue;
            }
            if !fresh.is_member(&user.id) {
                let current_groups = self.groups.list_for_user(&user.id).await?;
                if ensure_user_group_limit(current_groups.len()).is_err() {
                    tracing::warn!(
                        user_id = %user.id,
                        group_id = %group_id,
                        "skipping pending membership claim because user reached MAX_GROUPS_PER_USER"
                    );
                    continue;
                }
            }

            let has_pending_subgroup = fresh.pending_members.iter().any(|pm| {
                pm.email.eq_ignore_ascii_case(&normalized_email) && pm.subgroup_id.is_some()
            });
            let group_presents = if has_pending_subgroup {
                self.presents.list_by_group(&group_id).await?
            } else {
                Vec::new()
            };

            let uid = user.id.clone();
            let email_match = normalized_email.clone();
            let newly_added = Arc::new(AtomicBool::new(false));
            let newly_added_flag = Arc::clone(&newly_added);
            let discarded_avatars: Arc<Mutex<Vec<AvatarId>>> = Arc::new(Mutex::new(Vec::new()));
            let discarded_capture = Arc::clone(&discarded_avatars);

            let mutate_res = self
                .groups
                .mutate_group(
                    &group_id,
                    Box::new(move |group| {
                        let (matched, remaining): (Vec<PendingMember>, Vec<PendingMember>) =
                            group
                                .pending_members
                                .drain(..)
                                .partition(|pm| pm.email.eq_ignore_ascii_case(&email_match));
                        if matched.is_empty() {
                            group.pending_members = remaining;
                            return Ok(());
                        }

                        if !group.is_member(&uid) {
                            if let Err(err) = ensure_group_member_limit(group, &uid) {
                                // Restore pending entries if the group is full (zero avatar changes)
                                group.pending_members = remaining;
                                group.pending_members.extend(matched);
                                return Err(err);
                            }
                            if group.add_member(uid.clone()) {
                                newly_added_flag.store(true, Ordering::SeqCst);
                            }
                        }

                        if !group.member_subgroups.contains_key(&uid)
                            && let Some(sg_id) = matched
                                .iter()
                                .find_map(|pm| pm.subgroup_id.as_ref())
                                .filter(|sg_id| group.find_subgroup(sg_id).is_some())
                                .cloned()
                            && can_assign_member_to_subgroup(&uid, Some(&sg_id), &group_presents)
                                .is_ok()
                        {
                            group.member_subgroups.insert(uid.clone(), sg_id);
                        }

                        if matched.iter().any(|pm| pm.make_admin)
                            && uid != group.created_by
                            && !group.admin_ids.iter().any(|id| id == &uid)
                        {
                            group.admin_ids.push(uid.clone());
                        }

                        let to_delete = promote_or_collect_pending_avatars(group, &uid, &matched);
                        if let Ok(mut slot) = discarded_capture.lock() {
                            *slot = to_delete;
                        }

                        // Always leave group.admin_reveal_own_claims untouched (hidden by default)
                        group.pending_members = remaining;
                        Ok(())
                    }),
                )
                .await;

            match mutate_res {
                Ok(updated) => {
                    if let Some(ref avatars) = self.avatars {
                        let to_delete = discarded_avatars
                            .lock()
                            .ok()
                            .map(|mut s| std::mem::take(&mut *s))
                            .unwrap_or_default();
                        if !to_delete.is_empty()
                            && let Err(err) = avatars.delete_many(&to_delete).await
                        {
                            tracing::warn!(
                                group_id = %group_id,
                                error = %err,
                                "failed to delete discarded pending avatars during claim"
                            );
                        }
                    }
                    if newly_added.load(Ordering::SeqCst) {
                        claimed_count += 1;
                        if let Some(ref mail) = self.mail {
                            mail.notify_member_joined(&updated, user).await;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        user_id = %user.id,
                        group_id = %group_id,
                        error = %err,
                        "failed to claim pending membership during login"
                    );
                }
            }
        }

        Ok(claimed_count)
    }

    fn try_reserve_best_effort_invite(
        &self,
        send_invite_email: bool,
        group_id: &GroupId,
        recipient_email: &str,
        recipient_name: Option<&str>,
    ) -> Option<InFlightInviteGuard> {
        if !send_invite_email {
            return None;
        }
        let mail = self.mail.as_ref()?;
        if !mail.status().configured {
            return None;
        }
        let label = recipient_name.unwrap_or("this person");
        match mail.try_begin_group_invite(group_id, recipient_email, label, self.clock.now()) {
            Ok(guard) => Some(guard),
            Err(_) => {
                tracing::info!(
                    group_id = %group_id,
                    "best-effort invite email skipped due to invite cooldown or in-flight send"
                );
                None
            }
        }
    }

    async fn send_best_effort_invite_with_guard(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        recipient_email: &str,
        recipient_name: Option<&str>,
        guard: &InFlightInviteGuard,
    ) -> Option<DateTime<Utc>> {
        let mail = self.mail.as_ref()?;
        match mail
            .send_group_invite_with_guard(
                actor,
                group_id,
                recipient_email,
                recipient_name,
                None,
                guard,
            )
            .await
        {
            Ok((delivery, sent_at)) if delivery.status == MailDeliveryStatus::Sent => Some(sent_at),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(
                    group_id = %group_id,
                    error = %err,
                    "best-effort invite email failed after admin member addition"
                );
                None
            }
        }
    }

    async fn record_pending_invite_sent(
        &self,
        group_id: &GroupId,
        pending_id: &PendingMemberId,
        sent_at: DateTime<Utc>,
    ) -> Result<Group, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let existing = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if existing.find_pending_member(pending_id).is_none() {
            // Pending member was concurrently removed or auto-claimed on sign-in during email I/O;
            // skip disk mutation and return the fresh group without re-inserting a ghost entry.
            return Ok(existing);
        }
        let pid = pending_id.clone();
        self.groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if let Some(pm) = group.pending_members.iter_mut().find(|pm| pm.id == pid) {
                        pm.last_invited_at = Some(sent_at);
                        pm.invite_sent_count = pm.invite_sent_count.saturating_add(1);
                    }
                    Ok(())
                }),
            )
            .await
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

        let _group_guard = self.group_lock.lock(&existing.id).await;

        let fresh = self
            .groups
            .find_by_id(&existing.id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if !fresh.is_member(actor) {
            let current_groups = self.groups.list_for_user(actor).await?;
            ensure_user_group_limit(current_groups.len())?;
        }

        let joining_user = self.users.find_by_id(actor).await.ok().flatten();
        let joining_email = joining_user
            .as_ref()
            .and_then(|u| validate_optional_email(Some(&u.email)).ok().flatten());

        let actor_id = actor.clone();
        let newly_added = Arc::new(AtomicBool::new(false));
        let newly_added_flag = Arc::clone(&newly_added);
        let discarded_avatars: Arc<Mutex<Vec<AvatarId>>> = Arc::new(Mutex::new(Vec::new()));
        let discarded_capture = Arc::clone(&discarded_avatars);
        let updated = self
            .groups
            .mutate_group(
                &fresh.id,
                Box::new(move |group| {
                    ensure_group_member_limit(group, &actor_id)?;
                    if group.add_member(actor_id.clone()) {
                        newly_added_flag.store(true, Ordering::SeqCst);
                    }
                    if let Some(ref email) = joining_email {
                        let (matched, remaining): (Vec<PendingMember>, Vec<PendingMember>) = group
                            .pending_members
                            .drain(..)
                            .partition(|pm| pm.email.eq_ignore_ascii_case(email));
                        let to_delete =
                            promote_or_collect_pending_avatars(group, &actor_id, &matched);
                        group.pending_members = remaining;
                        if let Ok(mut slot) = discarded_capture.lock() {
                            *slot = to_delete;
                        }
                    }
                    Ok(())
                }),
            )
            .await?;

        if let Some(ref avatars) = self.avatars {
            let to_delete = discarded_avatars
                .lock()
                .ok()
                .map(|mut s| std::mem::take(&mut *s))
                .unwrap_or_default();
            if !to_delete.is_empty()
                && let Err(err) = avatars.delete_many(&to_delete).await
            {
                tracing::warn!(error = %err, "failed to delete discarded pending avatars on join_group");
            }
        }

        if newly_added.load(Ordering::SeqCst)
            && let Some(ref mail) = self.mail
            && let Some(joined_user) = joining_user
        {
            mail.notify_member_joined(&updated, &joined_user).await;
        }

        self.hydrate_group_detail(&updated, actor).await
    }

    pub async fn list_my_groups(
        &self,
        actor: &UserId,
    ) -> Result<Vec<GroupSummaryView>, DomainError> {
        let mut groups = self.groups.list_for_user(actor).await?;
        groups.sort_by_key(|g| std::cmp::Reverse(g.created_at));

        Ok(groups
            .into_iter()
            .map(|g| {
                let is_creator = g.is_creator(actor);
                let is_admin = g.is_admin(actor);
                let reveal_own_claims = g.can_reveal_own_claims(actor);
                GroupSummaryView {
                    member_count: g.member_ids.len(),
                    pending_member_count: g.pending_members.len(),
                    subgroup_count: g.subgroups.len(),
                    managed_person_count: g.managed_persons.len(),
                    id: g.id,
                    name: g.name,
                    description: g.description,
                    currency: g.currency,
                    invite_code: g.invite_code,
                    created_by: g.created_by,
                    is_creator,
                    is_admin,
                    reveal_own_claims,
                    created_at: g.created_at,
                }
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

        self.hydrate_group_detail(&group, actor).await
    }

    /// Computes a Surprise-Shield-safe deletion impact preview for the circle organizer.
    pub async fn preview_delete_group(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<GroupDeletePreviewView, DomainError> {
        let _group_guard = self.group_lock.read_lock(group_id).await;
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        ensure_can_delete_group(&group, actor)?;

        let presents = self.presents.list_by_group(group_id).await?;
        compute_delete_group_preview(&group, actor, &presents)
    }

    /// Permanently deletes a group and all of its dependent presents and private budgets
    /// under the per-group coordination lock.
    ///
    /// SECURITY & CRASH-SAFETY INVARIANTS:
    /// 1. Acquires `GroupLock` FIRST to serialize against concurrent claims, wish edits/adds,
    ///    budget writes, subgroup assignments, joins, and duplicate delete requests.
    /// 2. Enforces `ensure_can_delete_group` BEFORE `validate_delete_group_confirmation` so
    ///    unauthorized users always get `403` and can never probe confirmation text.
    /// 3. Deletes pending mail, presents, budgets, and all group-owned avatars BEFORE deleting
    ///    the group file so a partial I/O failure can never leave invisible orphaned files on disk.
    /// 4. Returns `GroupDeleteResultView` with zero buyer/claim counts (Surprise Shield).
    pub async fn delete_group(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        confirm_name: &str,
    ) -> Result<GroupDeleteResultView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        ensure_can_delete_group(&group, actor)?;
        validate_delete_group_confirmation(&group, confirm_name)?;

        let deleted_subgroups = group.subgroups.len();
        let deleted_managed_persons = group.managed_persons.len();
        let group_name = group.name.clone();
        let members_for_mail = if self.mail.is_some() {
            self.users
                .find_many_by_ids(&group.member_ids)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        // Delete dependent aggregates BEFORE removing the group file
        if let Some(mail) = &self.mail {
            mail.discard_group(group_id).await?;
        }
        let deleted_presents = self.presents.delete_by_group(group_id).await?;
        let deleted_budgets = self.budgets.delete_by_group(group_id).await?;
        let group_avatar_ids = group.all_group_avatar_ids();
        let deleted_avatars = if let Some(ref avatars) = self.avatars {
            avatars.delete_many(&group_avatar_ids).await?
        } else {
            0
        };
        let had_group_key = self
            .storage_cipher
            .as_ref()
            .and_then(|c| c.group_key_info(group_id))
            .is_some();
        self.groups.delete(group_id).await?;
        let group_key_shredded = had_group_key
            && self
                .storage_cipher
                .as_ref()
                .is_some_and(|c| c.group_key_info(group_id).is_none());

        if let Some(ref mail) = self.mail {
            mail.spawn_notify_group_deleted(group.clone(), actor.clone(), members_for_mail);
        }

        Ok(GroupDeleteResultView {
            group_id: group.id,
            group_name,
            deleted_presents,
            deleted_budgets,
            deleted_subgroups,
            deleted_managed_persons,
            deleted_avatars,
            group_key_shredded,
        })
    }

    /// Updates or clears a member's optional contact email within `group_id`.
    /// Restricted to the member themselves OR any group admin (`group.is_admin(actor)`).
    pub async fn update_member_contact_email(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        target_user_id: &UserId,
        email: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_email = validate_optional_email(email)?;
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let target_id = target_user_id.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    if !group.is_member(&target_id) {
                        return Err(DomainError::NotFound);
                    }
                    if actor_id != target_id && !group.is_admin(&actor_id) {
                        return Err(DomainError::Forbidden);
                    }
                    match valid_email {
                        Some(e) => {
                            group.member_contact_emails.insert(target_id, e);
                        }
                        None => {
                            group.member_contact_emails.remove(&target_id);
                        }
                    }
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_managed_person(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: &str,
        email: Option<&str>,
        notes: Option<&str>,
        subgroup_id: Option<&SubgroupId>,
        is_minor: bool,
        parental_consent_attested: bool,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_person_name(name)?;
        let valid_email = validate_optional_email(email)?;
        validate_managed_person_coppa(is_minor, valid_email.as_deref(), parental_consent_attested)?;
        let valid_notes = validate_notes(notes)?;
        let effective_parental_consent = is_minor && parental_consent_attested;
        let _group_guard = self.group_lock.lock(group_id).await;
        let person_id = self.id_gen.next_managed_person_id();
        let now = self.clock.now();
        let actor_id = actor.clone();
        let sg_opt = subgroup_id.cloned();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    ensure_group_managed_person_limit(group.managed_persons.len())?;
                    if let Some(ref sg_id) = sg_opt
                        && group.find_subgroup(sg_id).is_none()
                    {
                        return Err(DomainError::ValidationError(format!(
                            "subgroup '{sg_id}' does not exist in this group"
                        )));
                    }

                    group.managed_persons.push(ManagedPerson {
                        id: person_id,
                        name: valid_name,
                        email: valid_email,
                        notes: valid_notes,
                        subgroup_id: sg_opt,
                        is_minor,
                        parental_consent_attested: effective_parental_consent,
                        avatar_id: None,
                        created_by: actor_id,
                        created_at: now,
                    });
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_managed_person(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        person_id: &ManagedPersonId,
        name: &str,
        email: Option<&str>,
        notes: Option<&str>,
        subgroup_id: Option<&SubgroupId>,
        is_minor: bool,
        parental_consent_attested: bool,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_person_name(name)?;
        let valid_email = validate_optional_email(email)?;
        validate_managed_person_coppa(is_minor, valid_email.as_deref(), parental_consent_attested)?;
        let valid_notes = validate_notes(notes)?;
        let effective_parental_consent = is_minor && parental_consent_attested;
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let pid = person_id.clone();
        let sg_opt = subgroup_id.cloned();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    if let Some(ref sg_id) = sg_opt
                        && group.find_subgroup(sg_id).is_none()
                    {
                        return Err(DomainError::ValidationError(format!(
                            "subgroup '{sg_id}' does not exist in this group"
                        )));
                    }
                    let person = group
                        .managed_persons
                        .iter_mut()
                        .find(|mp| mp.id == pid)
                        .ok_or(DomainError::NotFound)?;

                    person.name = valid_name;
                    person.email = valid_email;
                    person.notes = valid_notes;
                    person.subgroup_id = sg_opt;
                    person.is_minor = is_minor;
                    person.parental_consent_attested = effective_parental_consent;
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Atomically deletes a managed person under the per-group coordination lock,
    /// deleting all dependent presents and avatar blob BEFORE committing the `Group` removal
    /// so an I/O failure can never leave orphaned claimed presents or orphaned avatar files.
    pub async fn delete_managed_person(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        person_id: &ManagedPersonId,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }
        let existing_person = group
            .find_managed_person(person_id)
            .ok_or(DomainError::NotFound)?;
        let person_avatar_id = existing_person.avatar_id.clone();

        // Delete dependent presents & avatar blob FIRST before removing person from Group
        self.presents
            .delete_by_target(group_id, &RecipientTarget::ManagedPerson(person_id.clone()))
            .await?;
        if let (Some(avatars), Some(aid)) = (&self.avatars, &person_avatar_id) {
            avatars.delete(aid).await?;
        }

        let actor_id = actor.clone();
        let pid = person_id.clone();
        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let before = group.managed_persons.len();
                    group.managed_persons.retain(|mp| mp.id != pid);
                    if group.managed_persons.len() == before {
                        return Err(DomainError::NotFound);
                    }
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    pub async fn create_subgroup(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: &str,
        description: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_subgroup_name(name)?;
        let valid_description = validate_group_description(description)?;
        let _group_guard = self.group_lock.lock(group_id).await;
        let subgroup_id = self.id_gen.next_subgroup_id();
        let now = self.clock.now();
        let actor_id = actor.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    ensure_group_subgroup_limit(group.subgroups.len())?;

                    group.subgroups.push(Subgroup {
                        id: subgroup_id,
                        name: valid_name,
                        description: valid_description,
                        avatar_id: None,
                        created_by: actor_id,
                        created_at: now,
                    });
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    pub async fn update_subgroup(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        subgroup_id: &SubgroupId,
        name: &str,
        description: Option<&str>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_subgroup_name(name)?;
        let valid_description = validate_group_description(description)?;
        let _group_guard = self.group_lock.lock(group_id).await;
        let actor_id = actor.clone();
        let sg_id = subgroup_id.clone();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let sg = group
                        .subgroups
                        .iter_mut()
                        .find(|s| s.id == sg_id)
                        .ok_or(DomainError::NotFound)?;

                    sg.name = valid_name;
                    sg.description = valid_description;
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Atomically deletes a subgroup under the per-group coordination lock,
    /// deleting dependent subgroup presents and purging dangling `subgroup_budgets` keys
    /// BEFORE committing the `Group` removal.
    pub async fn delete_subgroup(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        subgroup_id: &SubgroupId,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }
        let subgroup = group
            .find_subgroup(subgroup_id)
            .ok_or(DomainError::NotFound)?;

        // Clean up dependent presents and persisted budget subgroup keys FIRST
        self.presents
            .delete_by_target(group_id, &RecipientTarget::Subgroup(subgroup_id.clone()))
            .await?;
        self.budgets
            .remove_subgroup_key(group_id, subgroup_id)
            .await?;

        let actor_id = actor.clone();
        let sg_id = subgroup_id.clone();
        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let before = group.subgroups.len();
                    group.subgroups.retain(|s| s.id != sg_id);
                    if group.subgroups.len() == before {
                        return Err(DomainError::NotFound);
                    }
                    group.member_subgroups.retain(|_, v| v != &sg_id);
                    for mp in &mut group.managed_persons {
                        if mp.subgroup_id.as_ref() == Some(&sg_id) {
                            mp.subgroup_id = None;
                        }
                    }
                    for pm in &mut group.pending_members {
                        if pm.subgroup_id.as_ref() == Some(&sg_id) {
                            pm.subgroup_id = None;
                        }
                    }
                    Ok(())
                }),
            )
            .await?;

        if let (Some(avatars), Some(id)) = (&self.avatars, &subgroup.avatar_id)
            && let Err(err) = avatars.delete(id).await
        {
            tracing::warn!(avatar_id = %id, error = %err, "failed to delete removed subgroup avatar");
        }
        self.hydrate_group_detail(&updated, actor).await
    }

    /// Assigns (or unassigns when `subgroup_id` is `None`) an `AccountUser` or `ManagedPerson`
    /// under the per-group coordination lock.
    ///
    /// SECURITY INVARIANTS:
    /// 1. Oracle resistance: checks `ensure_assign_subgroup_oracle_safe` BEFORE checking claims
    ///    so a member of `sg_id` cannot pull another user into `sg_id` to probe who claimed a gift.
    /// 2. Anti-self-claim: serialized with claims and joins via `GroupLock` so
    ///    `p.is_buyer(u) => !is_present_recipient(p, u, group)` can NEVER be violated.
    pub async fn assign_to_subgroup(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        target: SubgroupAssignmentTarget,
        subgroup_id: Option<&SubgroupId>,
    ) -> Result<GroupDetailView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let existing_group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !existing_group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        if let Some(sg_id) = subgroup_id
            && existing_group.find_subgroup(sg_id).is_none()
        {
            return Err(DomainError::ValidationError(format!(
                "subgroup '{sg_id}' does not exist in this group"
            )));
        }

        if let SubgroupAssignmentTarget::AccountUser(ref target_uid) = target {
            // CRITICAL ORACLE GUARD: check BEFORE inspecting any claim state!
            ensure_assign_subgroup_oracle_safe(actor, target_uid, subgroup_id, &existing_group)?;

            if !existing_group.is_member(target_uid) {
                return Err(DomainError::NotFound);
            }

            if subgroup_id.is_some() {
                let group_presents = self.presents.list_by_group(group_id).await?;
                can_assign_member_to_subgroup(target_uid, subgroup_id, &group_presents)?;
            }
        }

        let actor_id = actor.clone();
        let sg_opt = subgroup_id.cloned();

        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    if let Some(ref sg_id) = sg_opt
                        && group.find_subgroup(sg_id).is_none()
                    {
                        return Err(DomainError::ValidationError(format!(
                            "subgroup '{sg_id}' does not exist in this group"
                        )));
                    }

                    match target {
                        SubgroupAssignmentTarget::AccountUser(uid) => {
                            if !group.is_member(&uid) {
                                return Err(DomainError::NotFound);
                            }
                            match sg_opt {
                                Some(sg_id) => {
                                    group.member_subgroups.insert(uid, sg_id);
                                }
                                None => {
                                    group.member_subgroups.remove(&uid);
                                }
                            }
                        }
                        SubgroupAssignmentTarget::ManagedPerson(mp_id) => {
                            let person = group
                                .managed_persons
                                .iter_mut()
                                .find(|mp| mp.id == mp_id)
                                .ok_or(DomainError::NotFound)?;
                            person.subgroup_id = sg_opt;
                        }
                    }

                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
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

    async fn hydrate_group_detail(
        &self,
        group: &Group,
        actor: &UserId,
    ) -> Result<GroupDetailView, DomainError> {
        let users = self.users.find_many_by_ids(&group.member_ids).await?;
        let creator_name = match users.iter().find(|u| u.id == group.created_by) {
            Some(creator) => creator.name.clone(),
            None => self
                .users
                .find_by_id(&group.created_by)
                .await?
                .map(|u| u.name)
                .unwrap_or_else(|| "Unknown".to_owned()),
        };

        let key = self.storage_cipher.as_ref().and_then(|c| c.group_key_info(&group.id));
        Ok(build_group_detail_view(group, actor, &users, creator_name).with_key_info(key))
    }
}
