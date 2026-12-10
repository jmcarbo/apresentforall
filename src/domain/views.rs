use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::{
    BudgetPlan, BudgetStatus, ConsentRecord, Group, ManagedPerson, User,
};
use crate::domain::ids::{GroupId, InviteCode, ManagedPersonId, PresentId, SubgroupId, UserId};

/// Strictly blind projection of a present for its recipient (individual or subgroup co-member).
///
/// PRIVACY INVARIANT: By construction, this type has NO fields for
/// `claimed_by`, `claimed_by_name`, `claimed_at`, `is_claimed`, or `purchased`.
/// It is impossible for a recipient to observe buyer state through this view.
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
        }
    }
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
    pub guardian_confirmed: bool,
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
    pub member_count: usize,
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
    pub member_count: usize,
    pub members: Vec<MemberSummaryView>,
    pub subgroups: Vec<SubgroupView>,
    pub managed_persons: Vec<ManagedPersonView>,
    pub created_at: DateTime<Utc>,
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

/// Per-group membership metadata included in a user's GDPR Art. 15/20 data export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedGroupMembershipView {
    pub group_id: GroupId,
    pub group_name: String,
    pub currency: String,
    pub my_contact_email: Option<String>,
    pub my_subgroup_id: Option<SubgroupId>,
    pub my_subgroup_name: Option<String>,
    pub is_creator: bool,
}

/// Safe metadata projection of an active session for GDPR Art. 15/20 data export.
/// SECURITY INVARIANT: Intentionally omits the opaque `SessionId` bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSessionMetadataView {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// GDPR Art. 15 & Art. 20 portable user data export view.
///
/// PRIVACY INVARIANT (GDPR Art. 15(4) Surprise Shield):
/// `my_wishes` strictly uses `RecipientPresentView` for BOTH personal wishes and
/// own-subgroup shared wishes, guaranteeing ZERO buyer, claim, or purchase leakage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDataExportView {
    pub exported_at: DateTime<Utc>,
    pub policy_version: String,
    pub profile: User,
    pub consent: Option<ConsentRecord>,
    pub groups: Vec<GroupSummaryView>,
    pub group_memberships: Vec<ExportedGroupMembershipView>,
    pub active_sessions: Vec<ExportedSessionMetadataView>,
    pub my_wishes: Vec<RecipientPresentView>,
    pub my_buying_commitments: Vec<BuyingPresentView>,
    pub my_private_budgets: Vec<BudgetPlan>,
    pub managed_persons_created_by_me: Vec<ManagedPerson>,
}

/// Summary of records deleted or released during GDPR Art. 17 right-to-erasure account deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountErasureSummaryView {
    pub released_claims: usize,
    pub deleted_presents: usize,
    pub removed_from_groups: usize,
    pub deleted_budgets: usize,
    pub deleted_sessions: usize,
    pub deleted_consents: usize,
}
