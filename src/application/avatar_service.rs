use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use crate::application::ports::{
    AvatarRepository, Clock, GroupLock, GroupRepository, IdGenerator, StoredAvatar, UserRepository,
};
use crate::domain::avatar::{
    MAX_AVATAR_STORAGE_BYTES, MAX_TOTAL_AVATARS, validate_and_strip_avatar,
};
use crate::domain::entities::{Group, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{AvatarId, GroupId, ManagedPersonId, PendingMemberId, SubgroupId, UserId};
use crate::domain::rules::{build_group_detail_view, ensure_group_admin};
use crate::domain::views::GroupDetailView;

/// Bounded sliding-window upload rate limit per authenticated user.
const MAX_AVATAR_UPLOADS_PER_WINDOW: usize = 30;
const AVATAR_RATE_WINDOW_SECS: i64 = 600; // 10 minutes
const MAX_TRACKED_RATE_LIMIT_USERS: usize = 1024;

pub struct AvatarService {
    avatars: Arc<dyn AvatarRepository>,
    users: Arc<dyn UserRepository>,
    groups: Arc<dyn GroupRepository>,
    group_lock: Arc<dyn GroupLock>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    storage_cipher: Option<Arc<dyn crate::application::ports::StorageCipher>>,
    rate_limits: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
}

impl AvatarService {
    pub fn new(
        avatars: Arc<dyn AvatarRepository>,
        users: Arc<dyn UserRepository>,
        groups: Arc<dyn GroupRepository>,
        group_lock: Arc<dyn GroupLock>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            avatars,
            users,
            groups,
            group_lock,
            id_gen,
            clock,
            storage_cipher: None,
            rate_limits: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_storage_cipher(
        mut self,
        cipher: Arc<dyn crate::application::ports::StorageCipher>,
    ) -> Self {
        self.storage_cipher = Some(cipher);
        self
    }

    fn check_upload_rate_limit(&self, user_id: &UserId) -> Result<(), DomainError> {
        let now = self.clock.now();
        let window = ChronoDuration::seconds(AVATAR_RATE_WINDOW_SECS);
        let mut map = self
            .rate_limits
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
            // Deterministically evict the least-recently-active user bucket if still at capacity.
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
        if bucket.len() >= MAX_AVATAR_UPLOADS_PER_WINDOW {
            return Err(DomainError::RateLimited(
                "Too many avatar uploads. Please wait a few minutes and try again.".to_owned(),
            ));
        }
        bucket.push_back(now);
        Ok(())
    }

    /// Uploads or replaces the signed-in user's own custom avatar (self-only).
    pub async fn upload_my_avatar(
        &self,
        actor: &UserId,
        raw_bytes: &[u8],
    ) -> Result<User, DomainError> {
        self.check_upload_rate_limit(actor)?;
        let sanitized = validate_and_strip_avatar(raw_bytes)?;

        let existing = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::NotFound)?;

        let new_id = self.id_gen.next_avatar_id();
        // Atomically check storage quotas (crediting any replaced avatar) and write new blob FIRST
        // so concurrent readers never observe a dangling URL.
        self.avatars
            .save_within_quota(
                &new_id,
                sanitized.format,
                &sanitized.bytes,
                existing.custom_avatar_id.as_ref(),
                MAX_TOTAL_AVATARS,
                MAX_AVATAR_STORAGE_BYTES,
            )
            .await?;

        let now = self.clock.now();
        let new_id_for_mutate = new_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated = match self
            .users
            .mutate_user(
                actor,
                Box::new(move |user| {
                    let prev = user.custom_avatar_id.replace(new_id_for_mutate);
                    user.updated_at = now;
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await
        {
            Ok(user) => user,
            Err(err) => {
                // Roll back the newly written blob so failed updates leave zero orphans.
                let _ = self.avatars.delete(&new_id).await;
                return Err(err);
            }
        };

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && prev != new_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete replaced user avatar");
        }

        Ok(updated)
    }

    /// Deletes the signed-in user's custom uploaded avatar (reverts to Google OAuth fallback or initials).
    pub async fn delete_my_avatar(&self, actor: &UserId) -> Result<User, DomainError> {
        let now = self.clock.now();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated = self
            .users
            .mutate_user(
                actor,
                Box::new(move |user| {
                    let prev = user.custom_avatar_id.take();
                    if prev.is_some() {
                        user.updated_at = now;
                    }
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await?;

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete removed user avatar");
        }

        Ok(updated)
    }

    /// Uploads or replaces a group-scoped avatar for a signed-in member within `group_id`.
    /// Strictly restricted to group admins (`group.is_admin(actor)`), and NEVER mutates the
    /// target member's global `User::custom_avatar_id` (preserving cross-group isolation).
    pub async fn upload_member_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        target_user_id: &UserId,
        raw_bytes: &[u8],
    ) -> Result<GroupDetailView, DomainError> {
        self.check_upload_rate_limit(actor)?;
        let sanitized = validate_and_strip_avatar(raw_bytes)?;

        let _lock = self.group_lock.lock(group_id).await;
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        // Oracle-safe ordering: verify admin role BEFORE probing target membership.
        ensure_group_admin(&group, actor)?;
        if !group.is_member(target_user_id) {
            return Err(DomainError::NotFound);
        }

        let existing_group_avatar = group.member_group_avatar_id(target_user_id).cloned();
        let new_id = self.id_gen.next_avatar_id();
        self.avatars
            .save_within_quota(
                &new_id,
                sanitized.format,
                &sanitized.bytes,
                existing_group_avatar.as_ref(),
                MAX_TOTAL_AVATARS,
                MAX_AVATAR_STORAGE_BYTES,
            )
            .await?;

        let actor_clone = actor.clone();
        let target_clone = target_user_id.clone();
        let new_id_clone = new_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = match self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    ensure_group_admin(g, &actor_clone)?;
                    if !g.is_member(&target_clone) {
                        return Err(DomainError::NotFound);
                    }
                    let prev = g.member_avatars.insert(target_clone, new_id_clone);
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await
        {
            Ok(g) => g,
            Err(err) => {
                let _ = self.avatars.delete(&new_id).await;
                return Err(err);
            }
        };

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && prev != new_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete replaced group member avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Removes a group-scoped avatar for a signed-in member within `group_id` (reverts to their
    /// own custom avatar, Google OAuth photo, or initials).
    /// Allowed for any group admin OR the member themselves (GDPR Art. 17/21 right to object).
    pub async fn delete_member_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        target_user_id: &UserId,
    ) -> Result<GroupDetailView, DomainError> {
        let _lock = self.group_lock.lock(group_id).await;
        let actor_clone = actor.clone();
        let target_clone = target_user_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    if !g.is_member(&actor_clone) {
                        return Err(DomainError::NotGroupMember);
                    }
                    if actor_clone != target_clone && !g.is_admin(&actor_clone) {
                        return Err(DomainError::Forbidden);
                    }
                    if !g.is_member(&target_clone) {
                        return Err(DomainError::NotFound);
                    }
                    let prev = g.member_avatars.remove(&target_clone);
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await?;

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete removed group member avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Uploads or replaces a pending (not-yet-logged-in) invited member's avatar within `group_id`.
    /// Strictly restricted to group admins (`group.is_admin(actor)`). Automatically promoted to
    /// `Group::member_avatars` when the invitee signs in or joins the circle.
    pub async fn upload_pending_member_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        pending_id: &PendingMemberId,
        raw_bytes: &[u8],
    ) -> Result<GroupDetailView, DomainError> {
        self.check_upload_rate_limit(actor)?;
        let sanitized = validate_and_strip_avatar(raw_bytes)?;

        let _lock = self.group_lock.lock(group_id).await;
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&group, actor)?;
        let pending = group
            .find_pending_member(pending_id)
            .ok_or(DomainError::NotFound)?;

        let new_id = self.id_gen.next_avatar_id();
        self.avatars
            .save_within_quota(
                &new_id,
                sanitized.format,
                &sanitized.bytes,
                pending.avatar_id.as_ref(),
                MAX_TOTAL_AVATARS,
                MAX_AVATAR_STORAGE_BYTES,
            )
            .await?;

        let actor_clone = actor.clone();
        let pid_clone = pending_id.clone();
        let new_id_clone = new_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = match self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    ensure_group_admin(g, &actor_clone)?;
                    let pm = g
                        .pending_members
                        .iter_mut()
                        .find(|m| m.id == pid_clone)
                        .ok_or(DomainError::NotFound)?;
                    let prev = pm.avatar_id.replace(new_id_clone);
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await
        {
            Ok(g) => g,
            Err(err) => {
                let _ = self.avatars.delete(&new_id).await;
                return Err(err);
            }
        };

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && prev != new_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete replaced pending-member avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Removes a pending invited member's custom avatar within `group_id` (group admins only).
    pub async fn delete_pending_member_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        pending_id: &PendingMemberId,
    ) -> Result<GroupDetailView, DomainError> {
        let _lock = self.group_lock.lock(group_id).await;
        let actor_clone = actor.clone();
        let pid_clone = pending_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    ensure_group_admin(g, &actor_clone)?;
                    let pm = g
                        .pending_members
                        .iter_mut()
                        .find(|m| m.id == pid_clone)
                        .ok_or(DomainError::NotFound)?;
                    let prev = pm.avatar_id.take();
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await?;

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete removed pending-member avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Uploads or replaces a non-login managed person's avatar within `group_id`.
    /// Any member of `group_id` may upload; if `is_minor == true`, `parental_consent_attested` MUST be true.
    pub async fn upload_managed_person_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        person_id: &ManagedPersonId,
        raw_bytes: &[u8],
    ) -> Result<GroupDetailView, DomainError> {
        self.check_upload_rate_limit(actor)?;
        let sanitized = validate_and_strip_avatar(raw_bytes)?;

        let _lock = self.group_lock.lock(group_id).await;
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }
        let person = group
            .find_managed_person(person_id)
            .ok_or(DomainError::NotFound)?;
        if person.is_minor && !person.parental_consent_attested {
            return Err(DomainError::ValidationError(
                "Parental or guardian consent attestation is required before uploading a photo for a minor profile.".to_owned(),
            ));
        }

        let new_id = self.id_gen.next_avatar_id();
        self.avatars
            .save_within_quota(
                &new_id,
                sanitized.format,
                &sanitized.bytes,
                person.avatar_id.as_ref(),
                MAX_TOTAL_AVATARS,
                MAX_AVATAR_STORAGE_BYTES,
            )
            .await?;

        let actor_clone = actor.clone();
        let pid_clone = person_id.clone();
        let new_id_clone = new_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = match self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    if !g.is_member(&actor_clone) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let mp = g
                        .managed_persons
                        .iter_mut()
                        .find(|m| m.id == pid_clone)
                        .ok_or(DomainError::NotFound)?;
                    if mp.is_minor && !mp.parental_consent_attested {
                        return Err(DomainError::ValidationError(
                            "Parental or guardian consent attestation is required before uploading a photo for a minor profile.".to_owned(),
                        ));
                    }
                    let prev = mp.avatar_id.replace(new_id_clone);
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await
        {
            Ok(g) => g,
            Err(err) => {
                let _ = self.avatars.delete(&new_id).await;
                return Err(err);
            }
        };

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && prev != new_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete replaced managed-person avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Removes a non-login managed person's custom avatar within `group_id`.
    pub async fn delete_managed_person_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        person_id: &ManagedPersonId,
    ) -> Result<GroupDetailView, DomainError> {
        let _lock = self.group_lock.lock(group_id).await;
        let actor_clone = actor.clone();
        let pid_clone = person_id.clone();
        let old_id_slot: Arc<Mutex<Option<AvatarId>>> = Arc::new(Mutex::new(None));
        let old_id_capture = Arc::clone(&old_id_slot);

        let updated_group = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |g| {
                    if !g.is_member(&actor_clone) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let mp = g
                        .managed_persons
                        .iter_mut()
                        .find(|m| m.id == pid_clone)
                        .ok_or(DomainError::NotFound)?;
                    let prev = mp.avatar_id.take();
                    if let Ok(mut slot) = old_id_capture.lock() {
                        *slot = prev;
                    }
                    Ok(())
                }),
            )
            .await?;

        let old_id = old_id_slot.lock().ok().and_then(|mut s| s.take());
        if let Some(prev) = old_id
            && let Err(err) = self.avatars.delete(&prev).await
        {
            tracing::warn!(avatar_id = %prev, error = %err, "failed to delete removed managed-person avatar");
        }

        self.hydrate_group_detail(&updated_group, actor).await
    }

    /// Any circle member can edit a family. Passing `None` removes its photo without
    /// touching the avatars of people assigned to it.
    pub async fn set_subgroup_avatar(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        subgroup_id: &SubgroupId,
        raw_bytes: Option<&[u8]>,
    ) -> Result<GroupDetailView, DomainError> {
        let sanitized = if let Some(bytes) = raw_bytes {
            self.check_upload_rate_limit(actor)?;
            Some(validate_and_strip_avatar(bytes)?)
        } else {
            None
        };

        // Serialize quota credit and blob cleanup with family edits, deletion and import.
        let _lock = self.group_lock.lock(group_id).await;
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
        let old_id = subgroup.avatar_id.as_ref();
        let new_id = if let Some(image) = sanitized {
            let id = self.id_gen.next_avatar_id();
            self.avatars
                .save_within_quota(
                    &id,
                    image.format,
                    &image.bytes,
                    old_id,
                    MAX_TOTAL_AVATARS,
                    MAX_AVATAR_STORAGE_BYTES,
                )
                .await?;
            Some(id)
        } else {
            None
        };

        let actor_id = actor.clone();
        let sg_id = subgroup_id.clone();
        let replacement = new_id.clone();
        let updated = self
            .groups
            .mutate_group(
                group_id,
                Box::new(move |group| {
                    if !group.is_member(&actor_id) {
                        return Err(DomainError::NotGroupMember);
                    }
                    let subgroup = group
                        .subgroups
                        .iter_mut()
                        .find(|sg| sg.id == sg_id)
                        .ok_or(DomainError::NotFound)?;
                    subgroup.avatar_id = replacement;
                    Ok(())
                }),
            )
            .await;

        // Only retire the previous blob after commit. Roll back the upload on failure.
        let unused = if updated.is_ok() {
            old_id
        } else {
            new_id.as_ref()
        };
        if let Some(id) = unused
            && old_id != new_id.as_ref()
            && let Err(err) = self.avatars.delete(id).await
        {
            tracing::warn!(avatar_id = %id, error = %err, "failed to delete unused subgroup avatar");
        }
        self.hydrate_group_detail(&updated?, actor).await
    }

    /// Serves an avatar strictly to an authenticated viewer who owns it, shares at least one
    /// circle with the avatar's owner, or belongs to the circle owning a group-scoped member,
    /// pending-member, managed-person, or subgroup avatar.
    /// Returns uniform `DomainError::NotFound` for unauthorized/cross-group probes (zero IDOR oracle).
    pub async fn get_avatar_for_viewer(
        &self,
        viewer: &User,
        avatar_id: &AvatarId,
    ) -> Result<StoredAvatar, DomainError> {
        if !avatar_id.is_canonical() {
            return Err(DomainError::NotFound);
        }

        let mut authorized = viewer.custom_avatar_id.as_ref() == Some(avatar_id);

        if !authorized {
            let viewer_groups = self.groups.list_for_user(&viewer.id).await?;
            let mut co_member_ids: BTreeSet<UserId> = BTreeSet::new();

            for g in &viewer_groups {
                if !g.is_member(&viewer.id) {
                    continue;
                }
                if g.contains_avatar_id(avatar_id) {
                    authorized = true;
                    break;
                }
                for uid in &g.member_ids {
                    if uid != &viewer.id {
                        co_member_ids.insert(uid.clone());
                    }
                }
            }

            if !authorized && !co_member_ids.is_empty() {
                let ids_vec: Vec<UserId> = co_member_ids.into_iter().collect();
                let co_members = self.users.find_many_by_ids(&ids_vec).await?;
                if co_members
                    .iter()
                    .any(|u| u.custom_avatar_id.as_ref() == Some(avatar_id))
                {
                    authorized = true;
                }
            }
        }

        if !authorized {
            return Err(DomainError::NotFound);
        }

        self.avatars
            .find(avatar_id)
            .await?
            .ok_or(DomainError::NotFound)
    }

    /// Maintenance garbage collector: removes any unreferenced avatar files older than `max_age`
    /// (e.g. left behind by a crash between blob save and entity commit).
    pub async fn prune_orphaned_avatars(&self, max_age: Duration) -> Result<usize, DomainError> {
        let delta = ChronoDuration::from_std(max_age).unwrap_or_else(|_| ChronoDuration::zero());
        let cutoff = self.clock.now() - delta;
        let candidates = self.avatars.list_ids_older_than(cutoff).await?;
        if candidates.is_empty() {
            return Ok(0);
        }

        let mut live_ids: BTreeSet<AvatarId> = BTreeSet::new();
        for aid in self.users.list_all_custom_avatar_ids().await? {
            live_ids.insert(aid);
        }
        for group in self.groups.list_all().await? {
            live_ids.extend(group.all_group_avatar_ids());
        }

        let orphans: Vec<AvatarId> = candidates
            .into_iter()
            .filter(|id| !live_ids.contains(id))
            .collect();
        if orphans.is_empty() {
            return Ok(0);
        }
        self.avatars.delete_many(&orphans).await
    }

    async fn hydrate_group_detail(
        &self,
        group: &Group,
        viewer: &UserId,
    ) -> Result<GroupDetailView, DomainError> {
        let member_users = self.users.find_many_by_ids(&group.member_ids).await?;
        let creator_name = match member_users.iter().find(|u| u.id == group.created_by) {
            Some(creator) => creator.name.clone(),
            None => self
                .users
                .find_by_id(&group.created_by)
                .await?
                .map(|u| u.name)
                .unwrap_or_else(|| "Unknown".to_owned()),
        };
        let key = self.storage_cipher.as_ref().and_then(|c| c.group_key_info(&group.id));
        Ok(build_group_detail_view(group, viewer, &member_users, creator_name).with_key_info(key))
    }
}
