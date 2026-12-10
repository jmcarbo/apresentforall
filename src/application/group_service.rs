use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::application::mail_service::MailService;
use crate::application::ports::{
    BudgetRepository, Clock, GroupLock, GroupRepository, IdGenerator, PresentRepository,
    UserRepository,
};
use crate::domain::entities::{
    Group, ManagedPerson, RecipientTarget, Subgroup, SubgroupAssignmentTarget,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, InviteCode, ManagedPersonId, SubgroupId, UserId};
use crate::domain::rules::{
    build_managed_person_view, build_subgroup_view, can_assign_member_to_subgroup,
    compute_delete_group_preview, ensure_assign_subgroup_oracle_safe, ensure_can_delete_group,
    ensure_group_managed_person_limit, ensure_group_member_limit, ensure_group_subgroup_limit,
    ensure_user_group_limit, validate_currency, validate_delete_group_confirmation,
    validate_group_description, validate_group_name, validate_notes, validate_optional_email,
    validate_person_name, validate_subgroup_name,
};
use crate::domain::views::{
    GroupDeletePreviewView, GroupDeleteResultView, GroupDetailView, GroupSummaryView,
    MemberSummaryView,
};

const MAX_INVITE_CODE_ATTEMPTS: usize = 10;

pub struct GroupService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    mail: Option<Arc<MailService>>,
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
        }
    }

    pub fn with_mail_service(mut self, mail: Arc<MailService>) -> Self {
        self.mail = Some(mail);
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
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            created_at: now,
        };

        self.groups.create(&group).await?;
        self.hydrate_group_detail(&group, actor).await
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

        let actor_id = actor.clone();
        let newly_added = Arc::new(AtomicBool::new(false));
        let newly_added_flag = Arc::clone(&newly_added);
        let updated = self
            .groups
            .mutate_group(
                &fresh.id,
                Box::new(move |group| {
                    ensure_group_member_limit(group, &actor_id)?;
                    if group.add_member(actor_id) {
                        newly_added_flag.store(true, Ordering::SeqCst);
                    }
                    Ok(())
                }),
            )
            .await?;

        if newly_added.load(Ordering::SeqCst)
            && let Some(ref mail) = self.mail
            && let Ok(Some(joined_user)) = self.users.find_by_id(actor).await
        {
            mail.spawn_notify_member_joined(updated.clone(), joined_user);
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
                let is_creator = g.created_by == *actor;
                GroupSummaryView {
                    member_count: g.member_ids.len(),
                    subgroup_count: g.subgroups.len(),
                    managed_person_count: g.managed_persons.len(),
                    id: g.id,
                    name: g.name,
                    description: g.description,
                    currency: g.currency,
                    invite_code: g.invite_code,
                    created_by: g.created_by,
                    is_creator,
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
    /// 3. Deletes dependent presents and budgets BEFORE deleting the group file so a partial
    ///    I/O failure can never leave invisible orphaned files on disk.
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
        let deleted_presents = self.presents.delete_by_group(group_id).await?;
        let deleted_budgets = self.budgets.delete_by_group(group_id).await?;
        self.groups.delete(group_id).await?;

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
        })
    }

    /// Updates or clears a member's optional contact email within `group_id`.
    /// Restricted strictly to the member themselves OR the circle creator (`group.created_by`).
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
                    if actor_id != target_id && actor_id != group.created_by {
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

    pub async fn add_managed_person(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        name: &str,
        email: Option<&str>,
        notes: Option<&str>,
        subgroup_id: Option<&SubgroupId>,
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_person_name(name)?;
        let valid_email = validate_optional_email(email)?;
        let valid_notes = validate_notes(notes)?;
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
    ) -> Result<GroupDetailView, DomainError> {
        let valid_name = validate_person_name(name)?;
        let valid_email = validate_optional_email(email)?;
        let valid_notes = validate_notes(notes)?;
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
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Atomically deletes a managed person under the per-group coordination lock,
    /// deleting all dependent presents BEFORE committing the `Group` removal so an I/O
    /// failure can never leave orphaned claimed presents.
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
        if group.find_managed_person(person_id).is_none() {
            return Err(DomainError::NotFound);
        }

        // Delete dependent presents FIRST before removing person from Group
        self.presents
            .delete_by_target(group_id, &RecipientTarget::ManagedPerson(person_id.clone()))
            .await?;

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
        if group.find_subgroup(subgroup_id).is_none() {
            return Err(DomainError::NotFound);
        }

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
                    Ok(())
                }),
            )
            .await?;

        self.hydrate_group_detail(&updated, actor).await
    }

    /// Assigns (or unassigns when `subgroup_id` is `None`) an `AccountUser` or `ManagedPerson`
    /// under the per-group coordination lock.
    ///
    /// SECURITY INVARIANTS:
    /// 1. Oracle resistance: checks `ensure_assign_subgroup_oracle_safe` BEFORE checking claims
    ///    so a member of `sg_id` cannot pull another user into `sg_id` to probe who claimed a gift.
    /// 2. Anti-self-claim: serialized with `PresentService::claim_present` via `GroupLock` so
    ///    `claimed_by(p) == Some(u) => !is_present_recipient(p, u, group)` can NEVER be violated.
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

        let mut members: Vec<MemberSummaryView> = users
            .iter()
            .map(|u| MemberSummaryView::from_user_in_group(u, group))
            .collect();
        members.sort_by_key(|m| m.name.to_lowercase());

        let mut subgroups = group
            .subgroups
            .iter()
            .map(|sg| build_subgroup_view(sg, group))
            .collect::<Vec<_>>();
        subgroups.sort_by_key(|sg| sg.name.to_lowercase());

        let mut managed_persons = group
            .managed_persons
            .iter()
            .map(|mp| build_managed_person_view(mp, group))
            .collect::<Vec<_>>();
        managed_persons.sort_by_key(|mp| mp.name.to_lowercase());

        Ok(GroupDetailView {
            id: group.id.clone(),
            name: group.name.clone(),
            description: group.description.clone(),
            currency: group.currency.clone(),
            invite_code: group.invite_code.clone(),
            created_by: group.created_by.clone(),
            creator_name,
            is_creator: group.created_by == *actor,
            member_count: group.member_ids.len(),
            members,
            subgroups,
            managed_persons,
            created_at: group.created_at,
        })
    }
}
