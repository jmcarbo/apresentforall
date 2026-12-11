use async_trait::async_trait;
use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::avatar::AvatarFormat;
use crate::domain::entities::{
    BudgetPlan, ConsentRecord, ExtractedPresentMetadata, Group, MailActivityRecord,
    MailPreferences, OAuthPendingState, OAuthUserProfile, Present, RecipientTarget, Session, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, MailActivityId, ManagedPersonId, PendingMemberId, PresentId,
    SessionId, SubgroupId, UserId,
};

pub type PresentMutator = Box<dyn FnOnce(&mut Present) -> Result<(), DomainError> + Send>;
pub type GroupMutator = Box<dyn FnOnce(&mut Group) -> Result<(), DomainError> + Send>;
pub type UserMutator = Box<dyn FnOnce(&mut User) -> Result<(), DomainError> + Send>;

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, DomainError>;
    async fn find_by_google_sub(&self, google_sub: &str) -> Result<Option<User>, DomainError>;
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError>;
    async fn find_many_by_ids(&self, ids: &[UserId]) -> Result<Vec<User>, DomainError>;
    async fn save(&self, user: &User) -> Result<(), DomainError>;
    /// Atomically reads, applies a pure domain mutation under an exclusive write lock,
    /// and persists the updated `User` before releasing the lock.
    async fn mutate_user(&self, id: &UserId, mutate: UserMutator) -> Result<User, DomainError>;
    /// Atomically creates or updates a user keyed by `google_sub` under a write lock,
    /// preventing duplicate user files on concurrent first-time OAuth callbacks while
    /// preserving any user-uploaded `custom_avatar_id`.
    async fn upsert_by_google_sub(
        &self,
        profile: &OAuthUserProfile,
        new_user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<User, DomainError>;
    /// Lists all `custom_avatar_id` values currently referenced by persisted users (for orphan GC).
    async fn list_all_custom_avatar_ids(&self) -> Result<Vec<AvatarId>, DomainError>;
    /// Atomically reads and deletes a user under the exclusive write lock, returning the
    /// final persisted snapshot so callers can clean up dependent blobs without a race.
    async fn delete_and_return(&self, id: &UserId) -> Result<Option<User>, DomainError>;
    async fn delete(&self, id: &UserId) -> Result<(), DomainError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAvatar {
    pub id: AvatarId,
    pub format: AvatarFormat,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarFileMeta {
    pub id: AvatarId,
    pub format: AvatarFormat,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AvatarStorageStats {
    pub file_count: usize,
    pub total_bytes: u64,
}

#[async_trait]
pub trait AvatarRepository: Send + Sync {
    async fn save(
        &self,
        id: &AvatarId,
        format: AvatarFormat,
        bytes: &[u8],
    ) -> Result<(), DomainError>;
    /// Atomically checks storage quotas (accounting for an optional `replacing` avatar that
    /// will be removed on commit) and writes the new avatar blob under a single exclusive lock.
    async fn save_within_quota(
        &self,
        id: &AvatarId,
        format: AvatarFormat,
        bytes: &[u8],
        replacing: Option<&AvatarId>,
        max_files: usize,
        max_bytes: u64,
    ) -> Result<(), DomainError>;
    async fn find(&self, id: &AvatarId) -> Result<Option<StoredAvatar>, DomainError>;
    async fn metadata(&self, id: &AvatarId) -> Result<Option<AvatarFileMeta>, DomainError>;
    async fn stats(&self) -> Result<AvatarStorageStats, DomainError>;
    async fn delete(&self, id: &AvatarId) -> Result<bool, DomainError>;
    async fn delete_many(&self, ids: &[AvatarId]) -> Result<usize, DomainError>;
    async fn list_ids_older_than(&self, cutoff: DateTime<Utc>)
        -> Result<Vec<AvatarId>, DomainError>;
}

#[async_trait]
pub trait GroupRepository: Send + Sync {
    async fn find_by_id(&self, id: &GroupId) -> Result<Option<Group>, DomainError>;
    async fn find_many_by_ids(&self, ids: &[GroupId]) -> Result<Vec<Group>, DomainError>;
    async fn find_by_invite_code(&self, code: &InviteCode) -> Result<Option<Group>, DomainError>;
    async fn list_for_user(&self, user_id: &UserId) -> Result<Vec<Group>, DomainError>;
    async fn list_all(&self) -> Result<Vec<Group>, DomainError>;
    async fn create(&self, group: &Group) -> Result<(), DomainError>;
    async fn mutate_group(
        &self,
        id: &GroupId,
        mutate: GroupMutator,
    ) -> Result<Group, DomainError>;
    async fn delete(&self, id: &GroupId) -> Result<(), DomainError>;
}

#[async_trait]
pub trait PresentRepository: Send + Sync {
    async fn find_by_id(&self, id: &PresentId) -> Result<Option<Present>, DomainError>;
    async fn list_by_group(&self, group_id: &GroupId) -> Result<Vec<Present>, DomainError>;
    /// Lists all presents belonging to any group in `group_ids` in a single batch read.
    async fn list_by_groups(
        &self,
        group_ids: &std::collections::HashSet<GroupId>,
    ) -> Result<Vec<Present>, DomainError>;
    async fn create(&self, present: &Present) -> Result<(), DomainError>;
    /// Persists multiple new presents under a single write lock, rolling back any
    /// already-written files in the batch if a later write fails.
    async fn create_many(&self, presents: &[Present]) -> Result<(), DomainError>;
    /// Atomically replaces all presents belonging to `group_id` with `new_presents`
    /// under a single write lock: writes all new files first (rolling them back on failure
    /// so old presents remain intact), then deletes all previously existing presents for
    /// `group_id` and returns the count removed.
    async fn replace_group_presents(
        &self,
        group_id: &GroupId,
        new_presents: &[Present],
    ) -> Result<usize, DomainError>;
    /// Atomically reads, applies a pure domain mutation under an exclusive lock,
    /// and persists the updated `Present` before releasing the lock.
    async fn mutate_present(
        &self,
        id: &PresentId,
        mutate: PresentMutator,
    ) -> Result<Present, DomainError>;
    async fn delete(&self, id: &PresentId) -> Result<(), DomainError>;
    /// Deletes all presents in `group_id` whose `effective_target()` matches `target`
    /// and returns the count removed.
    async fn delete_by_target(
        &self,
        group_id: &GroupId,
        target: &RecipientTarget,
    ) -> Result<usize, DomainError>;
    /// Deletes all presents belonging to `group_id` and returns the count removed.
    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError>;
    /// Lists all presents across all groups currently claimed by `user_id`.
    async fn list_by_claimer(&self, user_id: &UserId) -> Result<Vec<Present>, DomainError>;
    /// Releases all active claims held by `user_id` within `group_id` (clearing `claimed_by`,
    /// `claimed_at`, and `purchased` without modifying `updated_at`), returning the count released.
    async fn release_claims_by_user(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<usize, DomainError>;
    /// Replaces dangling creator/placeholder references to `old_creator` on surviving presents
    /// in `group_id` with `replacement` (without modifying `updated_at`), returning the count updated.
    async fn scrub_creator_in_group(
        &self,
        group_id: &GroupId,
        old_creator: &UserId,
        replacement: &UserId,
    ) -> Result<usize, DomainError>;
}

#[async_trait]
pub trait BudgetRepository: Send + Sync {
    async fn find(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<Option<BudgetPlan>, DomainError>;
    async fn save(&self, plan: &BudgetPlan) -> Result<(), DomainError>;
    /// Removes `subgroup_id` from `subgroup_budgets` in all persisted budget plans for `group_id`
    /// and returns the number of budget plans updated.
    async fn remove_subgroup_key(
        &self,
        group_id: &GroupId,
        subgroup_id: &SubgroupId,
    ) -> Result<usize, DomainError>;
    /// Deletes all persisted budget plans for `group_id` and removes its empty directory,
    /// returning the count of deleted budget plans.
    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError>;
    /// Lists all persisted budget plans belonging to `user_id` across all groups.
    async fn list_by_user(&self, user_id: &UserId) -> Result<Vec<BudgetPlan>, DomainError>;
    /// Deletes all persisted budget plans belonging to `user_id` across all groups,
    /// returning the count deleted.
    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError>;
}

/// Opaque RAII guard returned by `GroupLock::lock`.
/// Dropping this guard releases the exclusive per-group coordination lock.
pub struct GroupLockGuard {
    _guard: Box<dyn Send + Sync>,
}

impl GroupLockGuard {
    pub fn new<G: Send + Sync + 'static>(guard: G) -> Self {
        Self {
            _guard: Box::new(guard),
        }
    }
}

/// Per-group reader/writer coordination lock serializing cross-aggregate `(Group, Present, BudgetPlan)`
/// mutations within the same group while allowing concurrent read-only snapshots.
#[async_trait]
pub trait GroupLock: Send + Sync {
    async fn lock(&self, group_id: &GroupId) -> GroupLockGuard;

    async fn read_lock(&self, group_id: &GroupId) -> GroupLockGuard {
        self.lock(group_id).await
    }
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, DomainError>;
    async fn save(&self, session: &Session) -> Result<(), DomainError>;
    async fn delete(&self, id: &SessionId) -> Result<(), DomainError>;
    /// Lists all non-expired sessions (`expires_at > now`) belonging to `user_id`.
    async fn list_active_for_user(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Session>, DomainError>;
    /// Deletes all persisted sessions whose `expires_at <= now` and returns the count removed.
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, DomainError>;
    /// Deletes all persisted sessions belonging to `user_id` and returns the count removed.
    async fn delete_all_for_user(&self, user_id: &UserId) -> Result<usize, DomainError>;
}

#[async_trait]
pub trait ConsentRepository: Send + Sync {
    async fn find(&self, subject_key: &str) -> Result<Option<ConsentRecord>, DomainError>;
    async fn save(&self, record: &ConsentRecord) -> Result<(), DomainError>;
    async fn delete(&self, subject_key: &str) -> Result<bool, DomainError>;
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, DomainError>;
}

#[async_trait]
pub trait OAuthStateRepository: Send + Sync {
    async fn save(&self, pending: &OAuthPendingState) -> Result<(), DomainError>;
    /// Atomically retrieves and removes a pending OAuth state (one-time use).
    async fn take(&self, state: &str) -> Result<Option<OAuthPendingState>, DomainError>;
}

#[async_trait]
pub trait OAuthGateway: Send + Sync {
    fn build_authorization_url(&self, state: &str, code_challenge: &str)
        -> Result<String, DomainError>;

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<OAuthUserProfile, DomainError>;
}

#[async_trait]
pub trait UrlMetadataFetcher: Send + Sync {
    async fn fetch_metadata(&self, url: &Url) -> Result<ExtractedPresentMetadata, DomainError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundEmail {
    pub to: String,
    pub subject: String,
    pub html: String,
    pub text: String,
    pub idempotency_key: String,
    pub tags: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailSendReceipt {
    pub provider: String,
    pub provider_message_id: String,
}

#[async_trait]
pub trait EmailGateway: Send + Sync {
    fn is_configured(&self) -> bool;
    fn provider_name(&self) -> &'static str;
    fn sender_address(&self) -> Option<&str>;
    async fn send(&self, email: &OutboundEmail) -> Result<EmailSendReceipt, DomainError>;
}

#[async_trait]
pub trait MailPreferencesRepository: Send + Sync {
    async fn find(&self, user_id: &UserId) -> Result<Option<MailPreferences>, DomainError>;
    async fn save(&self, prefs: &MailPreferences) -> Result<(), DomainError>;
    async fn delete(&self, user_id: &UserId) -> Result<(), DomainError>;
}

#[async_trait]
pub trait MailActivityRepository: Send + Sync {
    async fn append(&self, record: &MailActivityRecord) -> Result<(), DomainError>;
    async fn list_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> Result<Vec<MailActivityRecord>, DomainError>;
    async fn delete_by_user(&self, user_id: &UserId) -> Result<(), DomainError>;
}

pub trait IdGenerator: Send + Sync {
    fn next_user_id(&self) -> UserId;
    fn next_group_id(&self) -> GroupId;
    fn next_present_id(&self) -> PresentId;
    fn next_managed_person_id(&self) -> ManagedPersonId;
    fn next_subgroup_id(&self) -> SubgroupId;
    fn next_session_id(&self) -> SessionId;
    fn next_invite_code(&self) -> InviteCode;
    fn next_mail_activity_id(&self) -> MailActivityId;
    fn next_pending_member_id(&self) -> PendingMemberId;
    fn next_avatar_id(&self) -> AvatarId;
    fn next_secret_token(&self) -> String;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}
