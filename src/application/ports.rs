use async_trait::async_trait;
use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::entities::{
    BudgetPlan, ConsentRecord, ExtractedPresentMetadata, Group, OAuthPendingState,
    OAuthUserProfile, Present, RecipientTarget, Session, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{
    GroupId, InviteCode, ManagedPersonId, PresentId, SessionId, SubgroupId, UserId,
};

pub type PresentMutator = Box<dyn FnOnce(&mut Present) -> Result<(), DomainError> + Send>;
pub type GroupMutator = Box<dyn FnOnce(&mut Group) -> Result<(), DomainError> + Send>;

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, DomainError>;
    async fn find_by_google_sub(&self, google_sub: &str) -> Result<Option<User>, DomainError>;
    async fn find_many_by_ids(&self, ids: &[UserId]) -> Result<Vec<User>, DomainError>;
    async fn save(&self, user: &User) -> Result<(), DomainError>;
    /// Atomically creates or updates a user keyed by `google_sub` under a write lock,
    /// preventing duplicate user files on concurrent first-time OAuth callbacks.
    async fn upsert_by_google_sub(
        &self,
        profile: &OAuthUserProfile,
        new_user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<User, DomainError>;
    async fn delete(&self, id: &UserId) -> Result<(), DomainError>;
}

#[async_trait]
pub trait GroupRepository: Send + Sync {
    async fn find_by_id(&self, id: &GroupId) -> Result<Option<Group>, DomainError>;
    async fn find_by_invite_code(&self, code: &InviteCode) -> Result<Option<Group>, DomainError>;
    async fn list_for_user(&self, user_id: &UserId) -> Result<Vec<Group>, DomainError>;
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
    async fn create(&self, present: &Present) -> Result<(), DomainError>;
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
    /// Releases all active claims held by `user_id` in `group_id` (`claimed_by = None`,
    /// `claimed_at = None`, `purchased = false`) WITHOUT modifying `updated_at`, returning
    /// the number of presents released.
    async fn release_claims_by_user(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<usize, DomainError>;
    /// Deletes all presents belonging to `group_id` and returns the count removed.
    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError>;
    /// Scrubs `created_by` (and placeholder `recipient_id` on `ManagedPerson`/`Subgroup`
    /// presents) matching `user_id` in `group_id` WITHOUT modifying `updated_at`.
    async fn scrub_creator_in_group(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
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
    async fn list_by_user(&self, user_id: &UserId) -> Result<Vec<BudgetPlan>, DomainError>;
    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError>;
    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError>;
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

/// Per-group exclusive coordination lock serializing cross-aggregate `(Group, Present, BudgetPlan)`
/// transactions within the same group without leaking concurrency primitives into the domain layer.
#[async_trait]
pub trait GroupLock: Send + Sync {
    async fn lock(&self, group_id: &GroupId) -> GroupLockGuard;
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, DomainError>;
    async fn save(&self, session: &Session) -> Result<(), DomainError>;
    async fn delete(&self, id: &SessionId) -> Result<(), DomainError>;
    /// Lists all persisted sessions belonging to `user_id`.
    async fn list_by_user(&self, user_id: &UserId) -> Result<Vec<Session>, DomainError>;
    /// Deletes all persisted sessions whose `expires_at <= now` and returns the count removed.
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, DomainError>;
    /// Deletes all persisted sessions belonging to `user_id` and returns the count removed.
    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError>;
}

#[async_trait]
pub trait ConsentRepository: Send + Sync {
    async fn find_by_user(&self, user_id: &UserId) -> Result<Option<ConsentRecord>, DomainError>;
    async fn save(&self, record: &ConsentRecord) -> Result<(), DomainError>;
    /// Deletes the persisted consent record for `user_id` and returns the count removed (0 or 1).
    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError>;
    /// Deletes persisted consent records older than `max_age_days` relative to `now`
    /// and returns the count removed.
    async fn prune_expired(
        &self,
        now: DateTime<Utc>,
        max_age_days: i64,
    ) -> Result<usize, DomainError>;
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

pub trait IdGenerator: Send + Sync {
    fn next_user_id(&self) -> UserId;
    fn next_group_id(&self) -> GroupId;
    fn next_present_id(&self) -> PresentId;
    fn next_managed_person_id(&self) -> ManagedPersonId;
    fn next_subgroup_id(&self) -> SubgroupId;
    fn next_session_id(&self) -> SessionId;
    fn next_invite_code(&self) -> InviteCode;
    fn next_secret_token(&self) -> String;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}
