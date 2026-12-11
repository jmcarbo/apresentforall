use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, MailActivityId, ManagedPersonId, PendingMemberId, PresentId,
    SessionId, SubgroupId, UserId,
};

pub fn default_currency() -> String {
    "EUR".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub custom_avatar_id: Option<AvatarId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl User {
    /// Custom self-hosted avatar takes precedence over the Google OAuth picture fallback.
    pub fn effective_avatar_url(&self) -> Option<String> {
        self.custom_avatar_id
            .as_ref()
            .map(AvatarId::public_url)
            .or_else(|| self.avatar_url.clone())
    }

    pub fn has_custom_avatar(&self) -> bool {
        self.custom_avatar_id.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum RecipientTarget {
    AccountUser(UserId),
    ManagedPerson(ManagedPersonId),
    Subgroup(SubgroupId),
}

impl RecipientTarget {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::AccountUser(_) => "account_user",
            Self::ManagedPerson(_) => "managed_person",
            Self::Subgroup(_) => "subgroup",
        }
    }

    pub fn id_str(&self) -> &str {
        match self {
            Self::AccountUser(id) => id.as_str(),
            Self::ManagedPerson(id) => id.as_str(),
            Self::Subgroup(id) => id.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", content = "target_id", rename_all = "snake_case")]
pub enum SubgroupAssignmentTarget {
    AccountUser(UserId),
    ManagedPerson(ManagedPersonId),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPerson {
    pub id: ManagedPersonId,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub subgroup_id: Option<SubgroupId>,
    #[serde(default)]
    pub is_minor: bool,
    #[serde(default)]
    pub parental_consent_attested: bool,
    #[serde(default)]
    pub avatar_id: Option<AvatarId>,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
}

impl ManagedPerson {
    pub fn effective_avatar_url(&self) -> Option<String> {
        self.avatar_id.as_ref().map(AvatarId::public_url)
    }

    pub fn has_custom_avatar(&self) -> bool {
        self.avatar_id.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subgroup {
    pub id: SubgroupId,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub avatar_id: Option<AvatarId>,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
}

impl Subgroup {
    pub fn effective_avatar_url(&self) -> Option<String> {
        self.avatar_id.as_ref().map(AvatarId::public_url)
    }

    pub fn has_custom_avatar(&self) -> bool {
        self.avatar_id.is_some()
    }

    pub fn avatar_source(&self) -> AvatarSource {
        if self.has_custom_avatar() {
            AvatarSource::Custom
        } else {
            AvatarSource::None
        }
    }
}

/// Indicates which layer supplies a member's effective displayed avatar in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvatarSource {
    /// Group-scoped photo set by a group admin (takes precedence inside this group only).
    Group,
    /// User's own uploaded profile photo (`/api/me/avatar`).
    Custom,
    /// Fallback photo URL from Google OAuth.
    Oauth,
    /// No photo set; renders initials fallback.
    #[default]
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMember {
    pub id: PendingMemberId,
    pub email: String,
    pub name: String,
    #[serde(default)]
    pub subgroup_id: Option<SubgroupId>,
    #[serde(default)]
    pub make_admin: bool,
    #[serde(default)]
    pub avatar_id: Option<AvatarId>,
    pub added_by: UserId,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_invited_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub invite_sent_count: u32,
}

impl PendingMember {
    pub fn effective_avatar_url(&self) -> Option<String> {
        self.avatar_id.as_ref().map(AvatarId::public_url)
    }

    pub fn has_custom_avatar(&self) -> bool {
        self.avatar_id.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_currency")]
    pub currency: String,
    pub invite_code: InviteCode,
    pub created_by: UserId,
    pub member_ids: Vec<UserId>,
    #[serde(default)]
    pub admin_ids: Vec<UserId>,
    #[serde(default)]
    pub pending_members: Vec<PendingMember>,
    #[serde(default)]
    pub admin_reveal_own_claims: BTreeSet<UserId>,
    #[serde(default)]
    pub subgroups: Vec<Subgroup>,
    #[serde(default)]
    pub managed_persons: Vec<ManagedPerson>,
    #[serde(default)]
    pub member_subgroups: BTreeMap<UserId, SubgroupId>,
    #[serde(default)]
    pub member_contact_emails: BTreeMap<UserId, String>,
    #[serde(default)]
    pub member_avatars: BTreeMap<UserId, AvatarId>,
    pub created_at: DateTime<Utc>,
}

impl Group {
    pub fn is_member(&self, user_id: &UserId) -> bool {
        self.member_ids.iter().any(|id| id == user_id)
    }

    pub fn is_creator(&self, user_id: &UserId) -> bool {
        self.created_by == *user_id
    }

    pub fn is_admin(&self, user_id: &UserId) -> bool {
        self.is_member(user_id)
            && (self.created_by == *user_id || self.admin_ids.iter().any(|id| id == user_id))
    }

    pub fn can_reveal_own_claims(&self, user_id: &UserId) -> bool {
        self.is_admin(user_id) && self.admin_reveal_own_claims.contains(user_id)
    }

    /// Adds a member if not already present. Returns `true` if newly added.
    pub fn add_member(&mut self, user_id: UserId) -> bool {
        if self.is_member(&user_id) {
            false
        } else {
            self.member_ids.push(user_id);
            true
        }
    }

    pub fn find_subgroup(&self, subgroup_id: &SubgroupId) -> Option<&Subgroup> {
        self.subgroups.iter().find(|sg| &sg.id == subgroup_id)
    }

    pub fn find_managed_person(&self, person_id: &ManagedPersonId) -> Option<&ManagedPerson> {
        self.managed_persons.iter().find(|mp| &mp.id == person_id)
    }

    pub fn find_pending_member(&self, id: &PendingMemberId) -> Option<&PendingMember> {
        self.pending_members.iter().find(|pm| &pm.id == id)
    }

    pub fn user_subgroup_id(&self, user_id: &UserId) -> Option<&SubgroupId> {
        self.member_subgroups.get(user_id)
    }

    pub fn member_group_avatar_id(&self, user_id: &UserId) -> Option<&AvatarId> {
        if self.is_member(user_id) {
            self.member_avatars.get(user_id)
        } else {
            None
        }
    }

    pub fn has_member_group_avatar(&self, user_id: &UserId) -> bool {
        self.member_group_avatar_id(user_id).is_some()
    }

    /// Resolves the effective avatar URL for a signed-in member inside this circle:
    /// group-scoped admin override > user's own uploaded custom avatar > Google OAuth picture.
    pub fn effective_member_avatar_url(&self, user: &User) -> Option<String> {
        self.member_group_avatar_id(&user.id)
            .map(AvatarId::public_url)
            .or_else(|| user.effective_avatar_url())
    }

    /// Resolves the active avatar source layer for a signed-in member inside this circle.
    pub fn effective_member_avatar_source(&self, user: &User) -> AvatarSource {
        if self.has_member_group_avatar(&user.id) {
            AvatarSource::Group
        } else if user.has_custom_avatar() {
            AvatarSource::Custom
        } else if user.avatar_url.is_some() {
            AvatarSource::Oauth
        } else {
            AvatarSource::None
        }
    }

    /// Returns `true` if `avatar_id` is actively referenced by this group (any subgroup,
    /// managed person, active member's group-scoped override, or pending member invitation).
    pub fn contains_avatar_id(&self, avatar_id: &AvatarId) -> bool {
        self.managed_persons
            .iter()
            .any(|mp| mp.avatar_id.as_ref() == Some(avatar_id))
            || self
                .subgroups
                .iter()
                .any(|sg| sg.avatar_id.as_ref() == Some(avatar_id))
            || self
                .member_avatars
                .iter()
                .any(|(uid, aid)| aid == avatar_id && self.is_member(uid))
            || self
                .pending_members
                .iter()
                .any(|pm| pm.avatar_id.as_ref() == Some(avatar_id))
    }

    /// Returns the deduplicated list of ALL avatar IDs owned by this group for cleanup & orphan GC.
    pub fn all_group_avatar_ids(&self) -> Vec<AvatarId> {
        let mut ids: BTreeSet<AvatarId> = BTreeSet::new();
        ids.extend(self.subgroups.iter().filter_map(|sg| sg.avatar_id.clone()));
        for mp in &self.managed_persons {
            if let Some(ref aid) = mp.avatar_id {
                ids.insert(aid.clone());
            }
        }
        for aid in self.member_avatars.values() {
            ids.insert(aid.clone());
        }
        for pm in &self.pending_members {
            if let Some(ref aid) = pm.avatar_id {
                ids.insert(aid.clone());
            }
        }
        ids.into_iter().collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Present {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    #[serde(default)]
    pub recipient_target: Option<RecipientTarget>,
    #[serde(default)]
    pub created_by: Option<UserId>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    #[serde(default)]
    pub price_cents: Option<u64>,
    pub claimed_by: Option<UserId>,
    pub claimed_at: Option<DateTime<Utc>>,
    pub purchased: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Present {
    /// Resolves the canonical recipient target, defaulting legacy records (where
    /// `recipient_target` is `None`) to `RecipientTarget::AccountUser(self.recipient_id)`.
    pub fn effective_target(&self) -> RecipientTarget {
        self.recipient_target
            .clone()
            .unwrap_or_else(|| RecipientTarget::AccountUser(self.recipient_id.clone()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPlan {
    pub group_id: GroupId,
    pub user_id: UserId,
    #[serde(default)]
    pub total_budget_cents: Option<u64>,
    #[serde(default)]
    pub subgroup_budgets: BTreeMap<SubgroupId, u64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetStatus {
    Under,
    Near,
    Over,
    Unbudgeted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Session {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthPendingState {
    pub state: String,
    pub code_verifier: String,
    pub expires_at: DateTime<Utc>,
}

impl OAuthPendingState {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthUserProfile {
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedPresentMetadata {
    /// The store was unavailable. Only details inferred from the submitted URL are present.
    #[serde(default)]
    pub link_only: bool,
    pub url: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub image_url: Option<String>,
    pub site_name: Option<String>,
    #[serde(default)]
    pub price_cents: Option<u64>,
    #[serde(default)]
    pub currency: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPresentInput {
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
}

/// Per-user email notification preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailPreferences {
    pub user_id: UserId,
    pub all_emails_enabled: bool,
    pub notify_invites_and_membership: bool,
    pub notify_wishlist_updates: bool,
    pub notify_gift_coordination: bool,
    pub notify_circle_lifecycle: bool,
    pub updated_at: DateTime<Utc>,
}

impl MailPreferences {
    /// Default opt-in preferences for a user who has not customized settings yet.
    pub fn default_for(user_id: UserId, now: DateTime<Utc>) -> Self {
        Self {
            user_id,
            all_emails_enabled: true,
            notify_invites_and_membership: true,
            notify_wishlist_updates: true,
            notify_gift_coordination: true,
            notify_circle_lifecycle: true,
            updated_at: now,
        }
    }
}

/// All supported gifting email event kinds (manual and automatic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailEventKind {
    CircleInvite,
    ShoppingListSummary,
    WishlistReminder,
    TestEmail,
    MemberJoined,
    WishAdded,
    ClaimedWishEdited,
    ClaimedWishRemoved,
    ClaimReleased,
    GroupDeleted,
}

impl MailEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CircleInvite => "circle_invite",
            Self::ShoppingListSummary => "shopping_list_summary",
            Self::WishlistReminder => "wishlist_reminder",
            Self::TestEmail => "test_email",
            Self::MemberJoined => "member_joined",
            Self::WishAdded => "wish_added",
            Self::ClaimedWishEdited => "claimed_wish_edited",
            Self::ClaimedWishRemoved => "claimed_wish_removed",
            Self::ClaimReleased => "claim_released",
            Self::GroupDeleted => "group_deleted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailDirection {
    SentByMe,
    DeliveredToMe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailDeliveryStatus {
    Sent,
    SkippedDisabled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ReminderScope {
    AllMembers,
    ZeroWishes,
    Member(UserId),
    ManagedPerson(ManagedPersonId),
}

/// Per-user owned email activity log record.
///
/// SURPRISE SHIELD INVARIANT: Records are stored strictly under `owner_user_id`.
/// Buyer-only notifications (`ClaimedWishEdited`, `ClaimedWishRemoved`) and `ClaimReleased`
/// alerts are NEVER appended to the present recipient's activity log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailActivityRecord {
    pub id: MailActivityId,
    pub owner_user_id: UserId,
    #[serde(default)]
    pub group_id: Option<GroupId>,
    #[serde(default)]
    pub group_name: Option<String>,
    pub event_kind: MailEventKind,
    pub direction: MailDirection,
    pub recipient_email: String,
    #[serde(default)]
    pub recipient_name: Option<String>,
    pub subject: String,
    pub status: MailDeliveryStatus,
    pub provider: String,
    #[serde(default)]
    pub provider_message_id: Option<String>,
    #[serde(default)]
    pub error_summary: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Persisted ePrivacy / GDPR / CPRA consent audit record keyed by `subject_key`
/// (`user:<user_id>` for authenticated accounts or `anon:<consent_id>` for visitors).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub subject_key: String,
    pub necessary: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_applied: bool,
    pub locale: String,
    pub policy_version: String,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ConsentRecord {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    pub fn effective_allows_preferences(&self, now: DateTime<Utc>) -> bool {
        !self.is_expired(now) && !self.gpc_applied && self.preferences
    }

    pub fn effective_allows_external_media(&self, now: DateTime<Utc>) -> bool {
        !self.is_expired(now) && !self.gpc_applied && self.external_media
    }
}
