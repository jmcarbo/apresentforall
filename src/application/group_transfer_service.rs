use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use crate::application::ports::{
    AvatarRepository, BudgetRepository, Clock, GroupLock, GroupRepository, IdGenerator,
    PresentRepository, StorageCipher, UserRepository,
};
use crate::domain::entities::{Group, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, InviteCode, UserId};
use crate::domain::rules::{
    build_group_detail_view, ensure_can_delete_group, ensure_group_admin, ensure_user_group_limit,
};
use crate::domain::transfer::{
    GroupExportDocument, GroupImportResult, GroupMetadataOverrides, ImportIdAllocator,
    ImportStrategy, MetadataUpdateMode, UnregisteredMemberStrategy, ValidatedExportDocument,
    build_export_filename, build_group_export, plan_create_new_import, plan_merge_import,
    plan_wipe_import, validate_export_document,
};
use crate::domain::views::GroupDetailView;

const MAX_INVITE_CODE_ATTEMPTS: usize = 10;
const RATE_WINDOW_SECS: i64 = 600; // 10 minutes
const MAX_TRACKED_RATE_LIMIT_USERS: usize = 1024;

pub const MAX_GROUP_EXPORTS_PER_WINDOW: usize = 30;
pub const MAX_GROUP_IMPORTS_PER_WINDOW: usize = 20;

/// Application service orchestrating portable Group Export and Import (Create New, Merge, Wipe).
///
/// SECURITY & PRIVACY INVARIANTS:
/// - Structurally does NOT hold `MailService` — import NEVER triggers outbound emails.
/// - Enforces co-member-scoped email resolution (NEVER calls global `find_by_email`), preventing
///   cross-user account enumeration and forced enrollment of strangers.
/// - Serializes per-group mutations under `GroupLock` with rollback on storage failure.
pub struct GroupTransferService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    avatars: Option<Arc<dyn AvatarRepository>>,
    storage_cipher: Option<Arc<dyn StorageCipher>>,
    export_rate_limits: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
    import_rate_limits: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
}

impl GroupTransferService {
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
            avatars: None,
            storage_cipher: None,
            export_rate_limits: Mutex::new(HashMap::new()),
            import_rate_limits: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_storage_cipher(mut self, cipher: Arc<dyn StorageCipher>) -> Self {
        self.storage_cipher = Some(cipher);
        self
    }

    pub fn with_avatar_repo(mut self, avatars: Arc<dyn AvatarRepository>) -> Self {
        self.avatars = Some(avatars);
        self
    }

    /// Pre-flight authorization check for `POST /api/groups/{group_id}/import` called BEFORE
    /// reading/parsing the request body so non-members and non-admins always receive `403`/`404`
    /// rather than `400`/`413`/`415`/`429`.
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

    /// Pre-flight import rate limit check called by HTTP handlers BEFORE buffering or parsing a
    /// potentially 4 MiB JSON body (paired with `*_prechecked` so requests are never double-counted).
    pub fn check_import_rate_limit(&self, actor: &UserId) -> Result<(), DomainError> {
        self.check_rate_limit(
            &self.import_rate_limits,
            actor,
            MAX_GROUP_IMPORTS_PER_WINDOW,
            "Too many group imports. Please wait a few minutes and try again.",
        )
    }

    /// Exports a group's portable JSON document and safe ASCII download filename (group admins only).
    /// Unconditionally omits all claim, purchase, budget, invite code, OAuth, and avatar data.
    pub async fn export_group(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<(GroupExportDocument, String), DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&group, actor)?;

        self.check_rate_limit(
            &self.export_rate_limits,
            actor,
            MAX_GROUP_EXPORTS_PER_WINDOW,
            "Too many group exports. Please wait a few minutes and try again.",
        )?;

        let member_users = self.users.find_many_by_ids(&group.member_ids).await?;
        let presents = self.presents.list_by_group(group_id).await?;
        let now = self.clock.now();

        let doc = build_group_export(&group, actor, &member_users, &presents, now)?;
        let filename = build_export_filename(&group.name);
        Ok((doc, filename))
    }

    /// Imports a group backup document into a brand-new circle owned by `actor`.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_new_group(
        &self,
        actor: &UserId,
        doc: &GroupExportDocument,
        overrides: &GroupMetadataOverrides,
        unregistered_strategy: UnregisteredMemberStrategy,
        dry_run: bool,
    ) -> Result<GroupImportResult, DomainError> {
        self.check_import_rate_limit(actor)?;
        self.import_new_group_prechecked(actor, doc, overrides, unregistered_strategy, dry_run)
            .await
    }

    /// Variant of `import_new_group` for HTTP handlers that already ran `check_import_rate_limit`
    /// before buffering the request body.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_new_group_prechecked(
        &self,
        actor: &UserId,
        doc: &GroupExportDocument,
        overrides: &GroupMetadataOverrides,
        unregistered_strategy: UnregisteredMemberStrategy,
        dry_run: bool,
    ) -> Result<GroupImportResult, DomainError> {
        let validated = validate_export_document(doc)?;
        let actor_user = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        let actor_groups = self.groups.list_for_user(actor).await?;
        ensure_user_group_limit(actor_groups.len())?;

        let (allowed_users_by_email, user_group_counts) = self
            .load_co_member_resolution_context(&actor_user, &actor_groups, None, &validated)
            .await?;

        let new_group_id = self.id_gen.next_group_id();
        let invite_code = if dry_run {
            self.id_gen.next_invite_code()
        } else {
            self.generate_unique_invite_code().await?
        };
        let now = self.clock.now();

        let next_sg = || self.id_gen.next_subgroup_id();
        let next_mp = || self.id_gen.next_managed_person_id();
        let next_pm = || self.id_gen.next_pending_member_id();
        let next_pr = || self.id_gen.next_present_id();
        let alloc = ImportIdAllocator {
            next_subgroup_id: &next_sg,
            next_managed_person_id: &next_mp,
            next_pending_member_id: &next_pm,
            next_present_id: &next_pr,
        };

        let planned = plan_create_new_import(
            &actor_user,
            new_group_id,
            invite_code,
            &validated,
            overrides,
            unregistered_strategy,
            &allowed_users_by_email,
            &user_group_counts,
            &alloc,
            now,
        )?;

        if dry_run {
            return Ok(GroupImportResult {
                dry_run: true,
                group: None,
                summary: planned.summary,
                warnings: planned.warnings,
            });
        }

        // Once the group file exists, concurrent deletion could shred the key
        // while the import is still writing its presents.
        let _guard = self.group_lock.lock(&planned.group.id).await;
        self.groups.create(&planned.group).await?;
        if let Err(err) = self.presents.create_many(&planned.new_presents).await {
            // Roll back newly created group so partial state is never left on disk.
            self.groups.delete(&planned.group.id).await?;
            return Err(err);
        }

        let detail = self.hydrate_group_detail(&planned.group, actor).await?;
        Ok(GroupImportResult {
            dry_run: false,
            group: Some(detail),
            summary: planned.summary,
            warnings: planned.warnings,
        })
    }

    /// Imports a group backup document into an existing circle using `Merge` (admin) or `Wipe` (creator only).
    #[allow(clippy::too_many_arguments)]
    pub async fn import_into_existing_group(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        strategy: ImportStrategy,
        metadata_mode: Option<MetadataUpdateMode>,
        overrides: &GroupMetadataOverrides,
        unregistered_strategy: UnregisteredMemberStrategy,
        confirm_group_name: Option<&str>,
        dry_run: bool,
        doc: &GroupExportDocument,
    ) -> Result<GroupImportResult, DomainError> {
        self.import_into_existing_group_inner(
            actor,
            group_id,
            strategy,
            metadata_mode,
            overrides,
            unregistered_strategy,
            confirm_group_name,
            dry_run,
            doc,
            false,
        )
        .await
    }

    /// Variant of `import_into_existing_group` for HTTP handlers that already ran
    /// `ensure_admin` and `check_import_rate_limit` before buffering the request body.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_into_existing_group_prechecked(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        strategy: ImportStrategy,
        metadata_mode: Option<MetadataUpdateMode>,
        overrides: &GroupMetadataOverrides,
        unregistered_strategy: UnregisteredMemberStrategy,
        confirm_group_name: Option<&str>,
        dry_run: bool,
        doc: &GroupExportDocument,
    ) -> Result<GroupImportResult, DomainError> {
        self.import_into_existing_group_inner(
            actor,
            group_id,
            strategy,
            metadata_mode,
            overrides,
            unregistered_strategy,
            confirm_group_name,
            dry_run,
            doc,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn import_into_existing_group_inner(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        strategy: ImportStrategy,
        metadata_mode: Option<MetadataUpdateMode>,
        overrides: &GroupMetadataOverrides,
        unregistered_strategy: UnregisteredMemberStrategy,
        confirm_group_name: Option<&str>,
        dry_run: bool,
        doc: &GroupExportDocument,
        rate_limit_checked: bool,
    ) -> Result<GroupImportResult, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;

        let existing_group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        // Enforce authorization BEFORE rate limit, confirmation check, or document validation
        // so non-admins and co-admins attempting wipe always receive 403.
        match strategy {
            ImportStrategy::Merge => ensure_group_admin(&existing_group, actor)?,
            ImportStrategy::Wipe => ensure_can_delete_group(&existing_group, actor)?,
        }

        if !rate_limit_checked {
            self.check_import_rate_limit(actor)?;
        }

        let validated = validate_export_document(doc)?;
        let actor_user = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        let existing_presents = self.presents.list_by_group(group_id).await?;
        let actor_groups = self.groups.list_for_user(actor).await?;
        let (allowed_users_by_email, user_group_counts) = self
            .load_co_member_resolution_context(
                &actor_user,
                &actor_groups,
                Some(&existing_group),
                &validated,
            )
            .await?;

        let now = self.clock.now();
        let next_sg = || self.id_gen.next_subgroup_id();
        let next_mp = || self.id_gen.next_managed_person_id();
        let next_pm = || self.id_gen.next_pending_member_id();
        let next_pr = || self.id_gen.next_present_id();
        let alloc = ImportIdAllocator {
            next_subgroup_id: &next_sg,
            next_managed_person_id: &next_mp,
            next_pending_member_id: &next_pm,
            next_present_id: &next_pr,
        };

        let mut planned = match strategy {
            ImportStrategy::Merge => {
                let effective_meta_mode = metadata_mode.unwrap_or(MetadataUpdateMode::KeepExisting);
                plan_merge_import(
                    &existing_group,
                    &existing_presents,
                    &actor_user,
                    &validated,
                    effective_meta_mode,
                    overrides,
                    unregistered_strategy,
                    &allowed_users_by_email,
                    &user_group_counts,
                    &alloc,
                    now,
                )?
            }
            ImportStrategy::Wipe => {
                let effective_meta_mode = metadata_mode.unwrap_or(MetadataUpdateMode::UseExported);
                plan_wipe_import(
                    &existing_group,
                    &existing_presents,
                    &actor_user,
                    &validated,
                    effective_meta_mode,
                    overrides,
                    unregistered_strategy,
                    confirm_group_name,
                    dry_run,
                    &allowed_users_by_email,
                    &user_group_counts,
                    &alloc,
                    now,
                )?
            }
        };

        if dry_run {
            return Ok(GroupImportResult {
                dry_run: true,
                group: None,
                summary: planned.summary,
                warnings: planned.warnings,
            });
        }

        // Persist updated Group snapshot FIRST, rolling back to `existing_group` if present persistence fails.
        let target_group_state = planned.group.clone();
        let committed_group = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    *group = target_group_state;
                    Ok(())
                }),
            )
            .await?;

        match strategy {
            ImportStrategy::Merge => {
                if let Err(err) = self.presents.create_many(&planned.new_presents).await {
                    let rollback_state = existing_group;
                    let _ = self
                        .groups
                        .mutate_group(
                            group_id,
                            Box::new(move |group| {
                                *group = rollback_state;
                                Ok(())
                            }),
                        )
                        .await;
                    return Err(err);
                }

                if let Some(ref avatars) = self.avatars
                    && !planned.displaced_pending_avatars.is_empty()
                    && let Err(err) = avatars.delete_many(&planned.displaced_pending_avatars).await
                {
                    tracing::warn!(
                        error = %err,
                        "failed to clean up displaced pending avatars after group merge import"
                    );
                }
            }
            ImportStrategy::Wipe => {
                match self
                    .presents
                    .replace_group_presents(group_id, &planned.new_presents)
                    .await
                {
                    Ok(removed_count) => {
                        planned.summary.wiped_presents = removed_count;
                    }
                    Err(err) => {
                        // Old presents remain 100% intact because replace_group_presents rolls back new writes first.
                        let rollback_state = existing_group;
                        let _ = self
                            .groups
                            .mutate_group(
                                group_id,
                                Box::new(move |group| {
                                    *group = rollback_state;
                                    Ok(())
                                }),
                            )
                            .await;
                        return Err(err);
                    }
                }

                // Wipe stale per-group budgets now that group & presents are committed.
                // PRIVACY: Never surface the deleted budget count in the API response (matches GroupDeleteResult).
                if let Err(err) = self.budgets.delete_by_group(group_id).await {
                    tracing::warn!(
                        error = %err,
                        "failed to delete old group budgets after wipe import"
                    );
                }

                // Delete old group-owned avatars AFTER commit (any failure is cleaned by periodic orphan GC).
                if planned.old_group_avatars.is_empty() {
                    planned.summary.wiped_avatars = 0;
                } else if let Some(ref avatars) = self.avatars {
                    match avatars.delete_many(&planned.old_group_avatars).await {
                        Ok(deleted_avatars) => {
                            planned.summary.wiped_avatars = deleted_avatars;
                        }
                        Err(err) => {
                            planned.summary.wiped_avatars = 0;
                            tracing::warn!(
                                error = %err,
                                "failed to delete old group avatars after wipe import"
                            );
                        }
                    }
                } else {
                    planned.summary.wiped_avatars = 0;
                }
            }
        }

        let detail = self.hydrate_group_detail(&committed_group, actor).await?;
        Ok(GroupImportResult {
            dry_run: false,
            group: Some(detail),
            summary: planned.summary,
            warnings: planned.warnings,
        })
    }

    /// Loads ONLY `actor` and users who already share at least one group with `actor` (or belong
    /// to `target_group`), keyed by normalized lowercase email, along with their current group
    /// membership counts for `MAX_GROUPS_PER_USER` enforcement.
    ///
    /// PRIVACY INVARIANT: Never calls global `find_by_email`, making cross-user account
    /// enumeration and forced enrollment of strangers structurally impossible.
    async fn load_co_member_resolution_context(
        &self,
        actor: &User,
        actor_groups: &[Group],
        target_group: Option<&Group>,
        doc: &ValidatedExportDocument,
    ) -> Result<(HashMap<String, User>, HashMap<UserId, usize>), DomainError> {
        let mut allowed_ids: BTreeSet<UserId> = BTreeSet::new();
        allowed_ids.insert(actor.id.clone());
        for g in actor_groups {
            for uid in &g.member_ids {
                allowed_ids.insert(uid.clone());
            }
        }
        if let Some(target) = target_group {
            for uid in &target.member_ids {
                allowed_ids.insert(uid.clone());
            }
        }

        let id_vec: Vec<UserId> = allowed_ids.into_iter().collect();
        let allowed_users = self.users.find_many_by_ids(&id_vec).await?;

        let mut by_email: HashMap<String, User> = HashMap::with_capacity(allowed_users.len() + 1);
        for u in allowed_users {
            by_email.insert(u.email.trim().to_ascii_lowercase(), u);
        }
        // Actor always wins its own normalized email key.
        by_email.insert(actor.email.trim().to_ascii_lowercase(), actor.clone());

        // Collect candidate co-members referenced in the import document so we only fetch
        // group counts for users we might actually enroll.
        let mut referenced_user_ids: BTreeSet<UserId> = BTreeSet::new();
        for m in &doc.members {
            if let Some(u) = by_email.get(&m.email) {
                referenced_user_ids.insert(u.id.clone());
            }
        }
        for pm in &doc.pending_members {
            if let Some(u) = by_email.get(&pm.email) {
                referenced_user_ids.insert(u.id.clone());
            }
        }

        let mut group_counts: HashMap<UserId, usize> = HashMap::new();
        if !referenced_user_ids.is_empty() {
            let all_groups = self.groups.list_all().await?;
            for uid in referenced_user_ids {
                let count = all_groups.iter().filter(|g| g.is_member(&uid)).count();
                group_counts.insert(uid, count);
            }
        }

        Ok((by_email, group_counts))
    }

    fn check_rate_limit(
        &self,
        store: &Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
        user_id: &UserId,
        max_per_window: usize,
        message: &str,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let window = ChronoDuration::seconds(RATE_WINDOW_SECS);
        let mut map = store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS && !map.contains_key(user_id) {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|ts| now.signed_duration_since(*ts) >= window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS
                && let Some(lru_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
            {
                map.remove(&lru_key);
            }
        }

        let bucket = map.entry(user_id.clone()).or_default();
        while bucket
            .front()
            .is_some_and(|ts| now.signed_duration_since(*ts) >= window)
        {
            bucket.pop_front();
        }
        if bucket.len() >= max_per_window {
            return Err(DomainError::RateLimited(message.to_owned()));
        }
        bucket.push_back(now);
        Ok(())
    }

    async fn generate_unique_invite_code(&self) -> Result<InviteCode, DomainError> {
        for _ in 0..MAX_INVITE_CODE_ATTEMPTS {
            let candidate = self.id_gen.next_invite_code();
            if self.groups.find_by_invite_code(&candidate).await?.is_none() {
                return Ok(candidate);
            }
        }
        Err(DomainError::StorageError(
            "failed to generate a unique invite code".to_owned(),
        ))
    }

    async fn hydrate_group_detail(
        &self,
        group: &Group,
        viewer: &UserId,
    ) -> Result<GroupDetailView, DomainError> {
        let member_users = self.users.find_many_by_ids(&group.member_ids).await?;
        let creator_name = member_users
            .iter()
            .find(|u| u.id == group.created_by)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Group Organizer".to_owned());
        let key = self.storage_cipher.as_ref().and_then(|c| c.group_key_info(&group.id));
        Ok(build_group_detail_view(group, viewer, &member_users, creator_name).with_key_info(key))
    }
}
