use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::{
    BudgetPlan, BudgetStatus, ConsentRecord, Group, MailActivityRecord, MailDeliveryStatus,
    MailPreferences, User,
};
use crate::domain::ids::{
    GroupId, InviteCode, ManagedPersonId, PendingMemberId, PresentId, SubgroupId, UserId,
};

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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Projection of a present for OTHER members of the same group (never a recipient).
/// Exposes who claimed the present and whether it has been purchased so members avoid double-buying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub recipient_name: String,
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
    pub purchased: bool,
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
    pub purchased: bool,
    pub claimed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSummaryView {
    pub id: UserId,
    pub name: String,
    pub email: String,
    pub avatar_url: Option<String>,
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
            avatar_url: user.avatar_url.clone(),
            contact_email: group.member_contact_emails.get(&user.id).cloned(),
            subgroup_id: group.member_subgroups.get(&user.id).cloned(),
            is_admin: group.is_admin(&user.id),
            is_creator: group.is_creator(&user.id),
        }
    }
}

impl From<&User> for MemberSummaryView {
    fn from(user: &User) -> Self {
        Self {
            id: user.id.clone(),
            name: user.name.clone(),
            email: user.email.clone(),
            avatar_url: user.avatar_url.clone(),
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
    pub added_by: UserId,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubgroupView {
    pub id: SubgroupId,
    pub name: String,
    pub description: String,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAddMemberResultView {
    pub outcome: String,
    pub group: GroupDetailView,
    pub added_user_id: Option<UserId>,
    pub pending_member_id: Option<PendingMemberId>,
    pub invite_email_sent: bool,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarProfileView {
    pub id: UserId,
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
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
}
