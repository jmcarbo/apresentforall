use async_trait::async_trait;
use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::avatar::AvatarFormat;
use crate::domain::entities::{
    BudgetPlan, ConsentRecord, ExtractedPresentMetadata, Group, MailActivityRecord, MailBatch,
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
    /// Lists all presents across all groups where `user_id` is the lead or a co-buyer.
    async fn list_by_claimer(&self, user_id: &UserId) -> Result<Vec<Present>, DomainError>;
    /// Removes `user_id` from all purchases within `group_id` and returns the count affected.
    /// On erasure, preserve other buyers and their purchase status. Never change `updated_at`.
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

/// A failed directory sync does not undo a successful rename. Keep the
/// published version in memory, but do not claim that it is durable.
#[must_use]
pub enum MailOutboxWrite {
    Durable,
    Published(DomainError),
}

impl MailOutboxWrite {
    pub fn require_durable(self) -> Result<(), DomainError> {
        match self {
            Self::Durable => Ok(()),
            Self::Published(err) => Err(err),
        }
    }
}

#[async_trait]
pub trait MailOutboxRepository: Send + Sync {
    /// Recover pending deliveries at startup, before any notification workers run.
    fn load(&self) -> Result<Vec<MailBatch>, DomainError>;
    /// Return an error only if the replacement was not published.
    async fn save(&self, batch: &MailBatch) -> Result<MailOutboxWrite, DomainError>;
    async fn delete(&self, id: &MailActivityId) -> Result<(), DomainError>;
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

/// Synchronous storage encryption port invoked inside `spawn_blocking` by filesystem adapters.
/// Supports both instance-scoped collections and per-group isolated PQ keyrings with crypto-shredding.
pub trait StorageCipher: Send + Sync {
    fn mode(&self) -> crate::domain::pqc::PqEncryptionMode;
    fn overhead_bytes(&self) -> usize;
    fn is_encrypted_blob(&self, data: &[u8]) -> bool;

    /// Encrypts `plaintext` under the active X-Wing keypair for `scope` (lazily provisioning a
    /// per-group keyring on first write for `KeyScope::Group`).
    fn encrypt(
        &self,
        scope: &crate::domain::pqc::KeyScope,
        rel_path: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DomainError>;

    /// Decrypts `stored` and enforces `expected_scope` (allowing legacy plaintext or pre-migration
    /// Instance-scoped envelopes ONLY in `PqHybrid` mode; strictly enforcing `expected_scope` in
    /// `PqHybridStrict`).
    fn decrypt(
        &self,
        expected_scope: &crate::domain::pqc::KeyScope,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<Vec<u8>, DomainError>;

    /// Decrypts `stored` by resolving `kid_raw` -> `KeyScope` (used by flat `presents/` scans where
    /// `group_id` lives inside the decrypted `Present`), distinguishing live decryptions, legacy
    /// plaintexts, and crypto-shredded groups.
    fn decrypt_resolve_scope(
        &self,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<crate::domain::pqc::ResolvedDecryption, DomainError>;

    /// Fast O(1) header peek returning the authoritative `KeyScope` for `stored`'s `kid_raw`
    /// without performing ML-KEM decapsulation (`None` if plaintext or unknown/shredded key).
    fn peek_envelope_scope(&self, stored: &[u8]) -> Option<crate::domain::pqc::KeyScope>;

    /// Crypto-shreds a deleted group's per-group PQ keyring: zeroizes cached secret keys, removes
    /// all `kid_raw` index entries for `group_id`, overwrites & unlinks `pq_keys/groups/<gid>.json`,
    /// and fsyncs the directory. Idempotent; returns `Ok(true)` iff a group keyring was shredded.
    fn shred_group_key(&self, group_id: &GroupId) -> Result<bool, DomainError>;

    /// Returns strictly non-secret public metadata (`key_id`, `sha256:` fingerprint) for `group_id`
    /// if a per-group keyring already exists (never lazily creates a key on read!).
    fn group_key_info(&self, group_id: &GroupId) -> Option<crate::domain::pqc::PqGroupKeyInfoView>;

    /// Returns true if `stored` should be migrated/re-encrypted under `expected_scope`'s active key.
    fn needs_reencryption(
        &self,
        expected_scope: &crate::domain::pqc::KeyScope,
        stored: &[u8],
        reencrypt_retired: bool,
    ) -> bool;

    /// Records whether startup/runtime verification confirmed zero legacy plaintext files remain.
    fn set_migration_complete(&self, complete: bool);

    /// Returns strictly non-secret public cryptographic posture metadata.
    fn posture(&self) -> crate::domain::pqc::PqCryptoPostureView;
}

/// Opaque RAII concurrency permit returned by `PqExportSealer::try_acquire_slot`.
/// Dropping this permit releases the bounded server-wide Argon2id export slot.
pub struct PqExportPermit {
    _permit: Box<dyn std::any::Any + Send + Sync>,
}

impl PqExportPermit {
    pub fn new<P: std::any::Any + Send + Sync + 'static>(permit: P) -> Self {
        Self {
            _permit: Box::new(permit),
        }
    }
}

/// Asynchronous port sealing GDPR Art. 20 DSAR exports into offline-portable post-quantum bundles
/// (offloading Argon2id + X-Wing + XChaCha20-Poly1305 work onto `spawn_blocking` with bounded concurrency).
#[async_trait]
pub trait PqExportSealer: Send + Sync {
    /// Non-blocking attempt to acquire a bounded concurrency slot BEFORE performing DSAR disk I/O.
    /// Fails fast with `DomainError::RateLimited` when saturated.
    fn try_acquire_slot(&self) -> Result<PqExportPermit, DomainError>;

    async fn seal_dsar_export(
        &self,
        permit: PqExportPermit,
        plaintext_json: zeroize::Zeroizing<Vec<u8>>,
        exported_at: DateTime<Utc>,
        params: crate::domain::pqc::PqExportSealParams,
    ) -> Result<crate::domain::pqc::PqEncryptedExportBundleView, DomainError>;
}
