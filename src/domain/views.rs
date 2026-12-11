use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::{
    AvatarSource, BudgetPlan, BudgetStatus, ConsentRecord, Group, MailActivityRecord,
    MailDeliveryStatus, MailPreferences, User,
};
use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, ManagedPersonId, PendingMemberId, PresentId, SubgroupId, UserId,
};
use crate::domain::pqc::PqCryptoPostureView;

/// Projection of a present for its recipient (individual or subgroup co-member).
///
/// PRIVACY INVARIANT:
/// - For all non-admins and all admins with `reveal_own_claims == false` (the default),
///   `claimed_by_id`, `claimed_by_name`, and `purchased` are strictly `None` and omitted
///   from serialized JSON (`skip_serializing_if = "Option::is_none"`).
/// - Only when a group admin explicitly enables `reveal_own_claims` for themselves in this
///   circle may `project_for_recipient_wishlist` populate those three optional fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub target_kind: String,
    pub target_id: String,
    pub target_name: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by_id: Option<UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purchased: Option<bool>,
    #[serde(default)]
    pub created_by_me: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedBuyerView {
    pub id: UserId,
    pub name: String,
    pub share_cents: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPurchaseView {
    /// Lead first, then contributors in joining order.
    pub buyers: Vec<SharedBuyerView>,
    pub is_lead: bool,
    pub my_share_cents: Option<u64>,
}

/// Projection of a present for OTHER members of the same group (never a recipient).
/// Exposes who claimed the present and whether it has been purchased so members avoid double-buying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub recipient_name: String,
    #[serde(default)]
    pub recipient_avatar_url: Option<String>,
    pub target_kind: String,
    pub target_id: String,
    pub target_name: String,
    pub subgroup_id: Option<SubgroupId>,
    pub subgroup_name: Option<String>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
    pub claimed_by_id: Option<UserId>,
    pub claimed_by_name: Option<String>,
    pub claimed_by_me: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_purchase: Option<SharedPurchaseView>,
    pub purchased: bool,
    #[serde(default)]
    pub can_manage: bool,
    #[serde(default)]
    pub created_by_me: bool,
    pub created_at: DateTime<Utc>,
}

/// Projection of a present claimed by the authenticated buyer ("My Shopping List").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuyingPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub recipient_name: String,
    pub recipient_avatar_url: Option<String>,
    pub target_kind: String,
    pub target_id: String,
    pub target_name: String,
    pub subgroup_id: Option<SubgroupId>,
    pub subgroup_name: Option<String>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_purchase: Option<SharedPurchaseView>,
    pub purchased: bool,
    pub claimed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSummaryView {
    pub id: UserId,
    pub name: String,
    pub email: String,
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub has_custom_avatar: bool,
    #[serde(default)]
    pub has_group_avatar: bool,
    #[serde(default)]
    pub avatar_source: AvatarSource,
    pub contact_email: Option<String>,
    pub subgroup_id: Option<SubgroupId>,
    pub is_admin: bool,
    pub is_creator: bool,
}

impl MemberSummaryView {
    pub fn from_user_in_group(user: &User, group: &Group) -> Self {
        Self {
            id: user.id.clone(),
            name: user.name.clone(),
            email: user.email.clone(),
            avatar_url: group.effective_member_avatar_url(user),
            has_custom_avatar: user.has_custom_avatar(),
            has_group_avatar: group.has_member_group_avatar(&user.id),
            avatar_source: group.effective_member_avatar_source(user),
            contact_email: group.member_contact_emails.get(&user.id).cloned(),
            subgroup_id: group.member_subgroups.get(&user.id).cloned(),
            is_admin: group.is_admin(&user.id),
            is_creator: group.is_creator(&user.id),
        }
    }
}

impl From<&User> for MemberSummaryView {
    fn from(user: &User) -> Self {
        let avatar_source = if user.has_custom_avatar() {
            AvatarSource::Custom
        } else if user.avatar_url.is_some() {
            AvatarSource::Oauth
        } else {
            AvatarSource::None
        };
        Self {
            id: user.id.clone(),
            name: user.name.clone(),
            email: user.email.clone(),
            avatar_url: user.effective_avatar_url(),
            has_custom_avatar: user.has_custom_avatar(),
            has_group_avatar: false,
            avatar_source,
            contact_email: None,
            subgroup_id: None,
            is_admin: false,
            is_creator: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMemberView {
    pub id: PendingMemberId,
    pub email: String,
    pub name: String,
    pub subgroup_id: Option<SubgroupId>,
    pub subgroup_name: Option<String>,
    pub make_admin: bool,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub has_custom_avatar: bool,
    pub added_by: UserId,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_invited_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub invite_sent_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgroupView {
    pub id: SubgroupId,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub has_custom_avatar: bool,
    pub member_user_ids: Vec<UserId>,
    pub managed_person_ids: Vec<ManagedPersonId>,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPersonView {
    pub id: ManagedPersonId,
    pub name: String,
    pub email: Option<String>,
    pub notes: String,
    pub subgroup_id: Option<SubgroupId>,
    pub subgroup_name: Option<String>,
    pub is_minor: bool,
    pub parental_consent_attested: bool,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub has_custom_avatar: bool,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummaryView {
    pub id: GroupId,
    pub name: String,
    pub description: String,
    pub currency: String,
    pub invite_code: InviteCode,
    pub created_by: UserId,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub member_count: usize,
    pub pending_member_count: usize,
    pub subgroup_count: usize,
    pub managed_person_count: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDetailView {
    pub id: GroupId,
    pub name: String,
    pub description: String,
    pub currency: String,
    pub invite_code: InviteCode,
    pub created_by: UserId,
    pub creator_name: String,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub member_count: usize,
    pub members: Vec<MemberSummaryView>,
    pub pending_members: Vec<PendingMemberView>,
    pub subgroups: Vec<SubgroupView>,
    pub managed_persons: Vec<ManagedPersonView>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_key_fingerprint: Option<String>,
}

impl GroupDetailView {
    pub fn with_key_info(mut self, key: Option<crate::domain::pqc::PqGroupKeyInfoView>) -> Self {
        if let Some(info) = key {
            self.pqc_key_id = Some(info.key_id);
            self.pqc_key_fingerprint = Some(info.public_key_fingerprint);
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAddMemberResultView {
    pub outcome: String,
    pub group: GroupDetailView,
    pub added_user_id: Option<UserId>,
    pub pending_member_id: Option<PendingMemberId>,
    pub invite_email_sent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendPendingInviteResultView {
    pub delivery: MailDeliveryResultView,
    pub group: GroupDetailView,
}

/// Safe deletion impact preview for the circle organizer.
///
/// SURPRISE SHIELD INVARIANT:
/// Claims and purchases on ANY present where `is_present_recipient(present, actor, group)`
/// is true (both personal wishes and shared wishes for `actor`'s own subgroup) are NEVER
/// counted in `my_active_claims_count` or `visible_other_claims_count`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDeletePreviewView {
    pub group_id: GroupId,
    pub group_name: String,
    pub member_count: usize,
    pub managed_person_count: usize,
    pub subgroup_count: usize,
    pub present_count: usize,
    pub my_active_claims_count: usize,
    pub visible_other_claims_count: usize,
}

/// Summary returned after permanently deleting a group.
///
/// PRIVACY INVARIANT: By construction, this type has ZERO fields for claim, buyer,
/// or purchase counts so deleting a circle NEVER leaks after-the-fact whether anyone
/// had claimed the organizer's wishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDeleteResultView {
    pub group_id: GroupId,
    pub group_name: String,
    pub deleted_presents: usize,
    pub deleted_budgets: usize,
    pub deleted_subgroups: usize,
    pub deleted_managed_persons: usize,
    #[serde(default)]
    pub deleted_avatars: usize,
    #[serde(default)]
    pub group_key_shredded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberWishlistView {
    pub user: MemberSummaryView,
    pub presents: Vec<GroupPresentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPersonWishlistView {
    pub person: ManagedPersonView,
    pub presents: Vec<GroupPresentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgroupWishlistView {
    pub subgroup: SubgroupView,
    pub presents: Vec<GroupPresentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyWishlistView {
    pub currency: String,
    pub reveal_own_claims: bool,
    pub presents: Vec<RecipientPresentView>,
    pub subgroup_presents: Vec<RecipientPresentView>,
    pub my_subgroup: Option<SubgroupView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OthersWishlistsView {
    pub currency: String,
    pub members: Vec<MemberWishlistView>,
    pub managed_persons: Vec<ManagedPersonWishlistView>,
    pub subgroups: Vec<SubgroupWishlistView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyBuyingView {
    pub currency: String,
    pub presents: Vec<BuyingPresentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetBucketView {
    pub subgroup_id: SubgroupId,
    pub subgroup_name: String,
    pub budget_cents: Option<u64>,
    pub committed_cents: u64,
    pub purchased_cents: u64,
    pub remaining_cents: Option<i64>,
    pub item_count: usize,
    pub unpriced_item_count: usize,
    pub status: BudgetStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnassignedSpendView {
    pub committed_cents: u64,
    pub purchased_cents: u64,
    pub item_count: usize,
    pub unpriced_item_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSummaryView {
    pub group_id: GroupId,
    pub currency: String,
    pub total_budget_cents: Option<u64>,
    pub total_committed_cents: u64,
    pub total_purchased_cents: u64,
    pub total_remaining_cents: Option<i64>,
    pub total_status: BudgetStatus,
    pub total_item_count: usize,
    pub unpriced_item_count: usize,
    pub subgroups: Vec<BudgetBucketView>,
    pub unassigned: UnassignedSpendView,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailStatusView {
    pub configured: bool,
    pub provider: String,
    pub from_address: Option<String>,
    pub app_public_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDeliveryResultView {
    pub status: MailDeliveryStatus,
    pub provider: String,
    pub provider_message_id: Option<String>,
    pub recipient_email: String,
    pub subject: String,
    pub error_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailBatchDeliveryResultView {
    pub attempted: usize,
    pub sent: usize,
    pub skipped: usize,
    pub failed: usize,
    pub results: Vec<MailDeliveryResultView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentStatusView {
    pub has_choice: bool,
    pub necessary: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_signal_detected: bool,
    pub gpc_applied: bool,
    pub locale: String,
    pub policy_version: String,
    pub updated_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub ttl_days: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieDisclosureView {
    pub name: String,
    pub category: String,
    pub purpose: String,
    pub retention: String,
    pub http_only: bool,
    pub same_site: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalNoticeView {
    pub locale: String,
    pub supported_locales: Vec<String>,
    pub operator_name: String,
    pub operator_address: String,
    pub contact_email: String,
    pub dpo_email: Option<String>,
    pub register_info: Option<String>,
    pub vat_id: Option<String>,
    pub jurisdiction: String,
    pub privacy_policy_version: String,
    pub operator_configured: bool,
    pub hosting_region: Option<String>,
    pub mail_subprocessor_enabled: bool,
    pub mail_subprocessor_name: Option<String>,
    pub mail_retention_max_entries: usize,
    pub consent_ttl_days: i64,
    pub cookies: Vec<CookieDisclosureView>,
    #[serde(default = "PqCryptoPostureView::disabled")]
    pub pqc: PqCryptoPostureView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarProfileView {
    pub id: UserId,
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub oauth_avatar_url: Option<String>,
    #[serde(default)]
    pub custom_avatar_id: Option<AvatarId>,
    #[serde(default)]
    pub custom_avatar_url: Option<String>,
    #[serde(default)]
    pub custom_avatar_content_type: Option<String>,
    #[serde(default)]
    pub custom_avatar_size_bytes: Option<usize>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarGroupMembershipView {
    pub group_id: GroupId,
    pub group_name: String,
    pub currency: String,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub subgroup_id: Option<SubgroupId>,
    pub subgroup_name: Option<String>,
    pub contact_email: Option<String>,
    #[serde(default)]
    pub group_avatar_id: Option<AvatarId>,
    #[serde(default)]
    pub group_avatar_url: Option<String>,
    #[serde(default)]
    pub group_avatar_content_type: Option<String>,
    #[serde(default)]
    pub group_avatar_size_bytes: Option<usize>,
    pub group_created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarManagedPersonView {
    pub group_id: GroupId,
    pub group_name: String,
    pub person: ManagedPersonView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarSubgroupView {
    pub group_id: GroupId,
    pub group_name: String,
    pub subgroup: SubgroupView,
}

/// Sanitized session metadata for GDPR Art. 15 DSAR export.
/// SECURITY INVARIANT: Intentionally omits the opaque `SessionId` cookie token value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSessionView {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// GDPR Art. 15 / Art. 20 portable data export.
///
/// CRITICAL PRIVACY INVARIANT (GDPR Art. 15(4) — rights and freedoms of others):
/// `my_wishes` MUST ALWAYS be projected with blind `project_for_recipient(...)` so
/// `claimed_by_id`, `claimed_by_name`, and `purchased` are strictly `None` (omitted from JSON)
/// on both personal and subgroup wishes, EVEN IF the user had `admin_reveal_own_claims` enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarExportView {
    pub exported_at: DateTime<Utc>,
    pub policy_version: String,
    pub profile: DsarProfileView,
    pub consent: Option<ConsentRecord>,
    pub active_sessions: Vec<ExportedSessionView>,
    pub mail_preferences: MailPreferences,
    pub mail_activity: Vec<MailActivityRecord>,
    pub groups: Vec<DsarGroupMembershipView>,
    pub my_wishes: Vec<RecipientPresentView>,
    pub my_claims: Vec<BuyingPresentView>,
    pub my_budgets: Vec<BudgetPlan>,
    pub created_managed_persons: Vec<DsarManagedPersonView>,
    pub created_subgroups: Vec<DsarSubgroupView>,
}

/// Summary returned after permanent account erasure (GDPR Art. 17).
///
/// PRIVACY INVARIANT: Contains ZERO fields revealing whether other members claimed
/// or purchased any of the erased user's wishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountErasureResultView {
    pub erased_user_id: UserId,
    pub sessions_revoked: usize,
    pub claims_released: usize,
    pub presents_deleted: usize,
    pub groups_left: usize,
    pub groups_deleted: usize,
    pub budgets_deleted: usize,
    pub consents_deleted: usize,
    pub mail_preferences_deleted: bool,
    pub mail_activity_deleted: bool,
    #[serde(default)]
    pub avatars_deleted: usize,
}

/// Visibility state of circle-wide non-recipient gift coordination coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinationVisibility {
    /// Zero wishes exist from other people in this circle yet.
    NoEligibleWishes,
    /// Fewer than `MIN_COORDINATION_AGGREGATE_WISHES` (3) non-recipient wishes exist;
    /// aggregate claim coverage is suppressed to avoid singling out individual gifts.
    SuppressedSmallSample,
    /// Sufficient non-recipient wishes (`>= 3`) exist to show circle-wide aggregate coverage.
    Aggregated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingActionSeverity {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingActionKind {
    GroupNeedsMembers,
    ViewerMissingWishes,
    MembersMissingWishes,
    ManagedPersonsMissingWishes,
    PendingMembersWaiting,
    EmptySubgroups,
    SubgroupsMissingWishes,
    UnassignedPeople,
    ViewerWishesMissingPrice,
    OthersWishesMissingPrice,
    UnclaimedOthersWishes,
}

/// Frontend tab hint for one-click navigation from a missing action card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusActionTab {
    MyWishlist,
    OthersWishlists,
    PeopleFamilies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingActionTargetKind {
    AccountUser,
    ManagedPerson,
    PendingMember,
    Subgroup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingActionTargetView {
    pub kind: MissingActionTargetKind,
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subgroup_name: Option<String>,
}

/// Privacy-safe missing action highlight.
///
/// PRIVACY INVARIANT:
/// - All kinds except `UnclaimedOthersWishes` are 100% independent of `claimed_by` and `purchased`.
/// - `UnclaimedOthersWishes` is emitted ONLY when `coordination.visibility == Aggregated`
///   (`eligible_wish_count >= 3`) AND `unclaimed_wish_count > 0`, counts strictly non-recipient
///   wishes (`!is_present_recipient(p, viewer, group)`), NEVER reads `purchased`, and ALWAYS has
///   `affected_targets.is_empty()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingActionView {
    pub kind: MissingActionKind,
    pub severity: MissingActionSeverity,
    pub suggested_tab: StatusActionTab,
    pub count: usize,
    pub title: String,
    pub description: String,
    pub affected_targets: Vec<MissingActionTargetView>,
}

/// Signed-in member wishlist readiness row.
/// PRIVACY INVARIANT: Structurally contains ZERO claim, buyer, purchase, email, or budget fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberStatusView {
    pub id: UserId,
    pub name: String,
    pub avatar_url: Option<String>,
    pub subgroup_id: Option<SubgroupId>,
    pub is_admin: bool,
    pub is_creator: bool,
    pub is_viewer: bool,
    pub wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub has_wishes: bool,
}

/// Non-login managed person (e.g., child) wishlist readiness row.
/// PRIVACY INVARIANT: Structurally contains ZERO claim, buyer, purchase, email, or budget fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPersonStatusView {
    pub id: ManagedPersonId,
    pub name: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub is_minor: bool,
    pub subgroup_id: Option<SubgroupId>,
    pub wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub has_wishes: bool,
}

/// Pending invited member status row (waiting to sign in with Google).
/// PRIVACY INVARIANT: Omits email address and all claim/purchase/budget fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMemberStatusView {
    pub id: PendingMemberId,
    pub name: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub subgroup_id: Option<SubgroupId>,
    pub make_admin: bool,
}

/// Per-subgroup (family) structural and wishlist readiness breakdown.
/// PRIVACY INVARIANT: Structurally contains ZERO claim, buyer, purchase, or budget fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgroupStatusView {
    pub id: SubgroupId,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub is_viewer_subgroup: bool,
    pub member_count: usize,
    pub managed_person_count: usize,
    pub active_people_count: usize,
    pub pending_member_count: usize,
    pub active_people_with_wishes_count: usize,
    pub active_people_without_wishes_count: usize,
    pub wishlist_readiness_percent: Option<u8>,
    pub member_wish_count: usize,
    pub managed_person_wish_count: usize,
    pub shared_wish_count: usize,
    pub total_wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub price_coverage_percent: Option<u8>,
    pub wishlist_total_value_cents: u64,
    pub wishlist_average_value_cents: Option<u64>,
    pub is_empty: bool,
    pub has_wishes: bool,
    pub members: Vec<MemberStatusView>,
    pub managed_persons: Vec<ManagedPersonStatusView>,
    pub pending_members: Vec<PendingMemberStatusView>,
}

/// Structural and wishlist readiness breakdown for people not assigned to any subgroup.
/// PRIVACY INVARIANT: Structurally contains ZERO claim, buyer, purchase, or budget fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnassignedStatusView {
    pub member_count: usize,
    pub managed_person_count: usize,
    pub active_people_count: usize,
    pub pending_member_count: usize,
    pub active_people_with_wishes_count: usize,
    pub active_people_without_wishes_count: usize,
    pub wishlist_readiness_percent: Option<u8>,
    pub member_wish_count: usize,
    pub managed_person_wish_count: usize,
    pub shared_wish_count: usize,
    pub total_wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub price_coverage_percent: Option<u8>,
    pub wishlist_total_value_cents: u64,
    pub wishlist_average_value_cents: Option<u64>,
    pub members: Vec<MemberStatusView>,
    pub managed_persons: Vec<ManagedPersonStatusView>,
    pub pending_members: Vec<PendingMemberStatusView>,
}

/// Group-wide structural, wishlist readiness, and public wishlist price coverage totals.
/// PRIVACY INVARIANT: 100% independent of `claimed_by`, `purchased`, and `BudgetPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStatusTotalsView {
    pub member_count: usize,
    pub managed_person_count: usize,
    pub active_people_count: usize,
    pub pending_member_count: usize,
    pub subgroup_count: usize,
    pub empty_subgroup_count: usize,
    pub subgroups_without_wishes_count: usize,
    pub assigned_active_people_count: usize,
    pub unassigned_active_people_count: usize,
    pub active_people_with_wishes_count: usize,
    pub active_people_without_wishes_count: usize,
    pub wishlist_readiness_percent: Option<u8>,
    pub invite_acceptance_percent: Option<u8>,
    pub subgroup_assignment_percent: Option<u8>,
    pub member_wish_count: usize,
    pub managed_person_wish_count: usize,
    pub shared_wish_count: usize,
    pub total_wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub price_coverage_percent: Option<u8>,
    pub wishlist_total_value_cents: u64,
    pub wishlist_average_value_cents: Option<u64>,
    pub wishlist_min_price_cents: Option<u64>,
    pub wishlist_max_price_cents: Option<u64>,
}

/// Strictly aggregated circle-wide gift coordination progress for non-recipient wishes.
///
/// PRIVACY INVARIANTS:
/// - Excludes ALL presents where `is_present_recipient(p, viewer, group)` (personal AND subgroup,
///   even if `viewer` is an admin with `reveal_own_claims == true`).
/// - NEVER reads `Present::purchased` (zero bought-gift disclosure).
/// - NEVER reads buyer identity (`UserId` inside `claimed_by`).
/// - Suppresses `claimed_wish_count`, `unclaimed_wish_count`, and `coverage_percent` to `None`
///   (and omits those JSON keys) whenever `eligible_wish_count < MIN_COORDINATION_AGGREGATE_WISHES` (3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinationOverviewView {
    pub visibility: CoordinationVisibility,
    pub min_aggregate_threshold: usize,
    pub eligible_wish_count: usize,
    pub shielded_own_wish_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_wish_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unclaimed_wish_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<u8>,
}

/// Complete privacy-preserving Group Status projection for `GET /api/groups/{group_id}/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStatusView {
    pub group_id: GroupId,
    pub group_name: String,
    pub group_description: String,
    pub currency: String,
    pub viewer_is_admin: bool,
    pub viewer_is_creator: bool,
    pub totals: GroupStatusTotalsView,
    pub coordination: CoordinationOverviewView,
    pub subgroups: Vec<SubgroupStatusView>,
    pub unassigned: UnassignedStatusView,
    pub missing_actions: Vec<MissingActionView>,
    pub missing_action_count: usize,
    pub high_priority_action_count: usize,
}

