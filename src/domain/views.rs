use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::User;
use crate::domain::ids::{GroupId, InviteCode, PresentId, UserId};

/// Strictly blind projection of a present for its recipient.
///
/// PRIVACY INVARIANT: By construction, this type has NO fields for
/// `claimed_by`, `claimed_by_name`, `claimed_at`, `is_claimed`, or `purchased`.
/// It is impossible for a recipient to observe buyer state through this view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Projection of a present for OTHER members of the same group (never the recipient).
/// Exposes who claimed the present and whether it has been purchased so members avoid double-buying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPresentView {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient_id: UserId,
    pub recipient_name: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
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
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub purchased: bool,
    pub claimed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSummaryView {
    pub id: UserId,
    pub name: String,
    pub email: String,
    pub avatar_url: Option<String>,
}

impl From<&User> for MemberSummaryView {
    fn from(user: &User) -> Self {
        Self {
            id: user.id.clone(),
            name: user.name.clone(),
            email: user.email.clone(),
            avatar_url: user.avatar_url.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummaryView {
    pub id: GroupId,
    pub name: String,
    pub description: String,
    pub invite_code: InviteCode,
    pub created_by: UserId,
    pub member_count: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDetailView {
    pub id: GroupId,
    pub name: String,
    pub description: String,
    pub invite_code: InviteCode,
    pub created_by: UserId,
    pub member_count: usize,
    pub members: Vec<MemberSummaryView>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberWishlistView {
    pub user: MemberSummaryView,
    pub presents: Vec<GroupPresentView>,
}
