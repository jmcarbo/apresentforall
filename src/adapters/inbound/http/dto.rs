use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{LegalOperatorConfig, sanitize_deploy_repo_url};
use crate::domain::entities::{
    BudgetPlan, BudgetStatus, ConsentRecord, ExtractedPresentMetadata, ManagedPerson,
    RecipientTarget, SubgroupAssignmentTarget, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{ManagedPersonId, SubgroupId, UserId};
use crate::domain::views::{
    AccountErasureSummaryView, BudgetBucketView, BudgetSummaryView, BuyingPresentView,
    ExportedGroupMembershipView, ExportedSessionMetadataView, GroupDetailView, GroupPresentView,
    GroupSummaryView, ManagedPersonView, ManagedPersonWishlistView, MemberSummaryView,
    MemberWishlistView, MyBuyingView, MyWishlistView, OthersWishlistsView, RecipientPresentView,
    SubgroupView, SubgroupWishlistView, UnassignedSpendView, UserDataExportView,
};

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlySecretSpecDto {
    pub name: &'static str,
    pub scope: &'static str,
    pub description: &'static str,
}

/// Public, non-secret Fly.io deployment metadata exposed by `GET /api/deploy/fly-info`.
/// Intentionally stores only a boolean `oauth_configured` flag and NEVER secret values.
#[derive(Debug, Clone, Serialize)]
pub struct FlyDeployInfoDto {
    pub repo_url: String,
    pub workflow_url: String,
    pub default_app_name: String,
    pub default_region: String,
    pub volume_name: &'static str,
    pub volume_mount: &'static str,
    pub health_path: &'static str,
    pub running_on_fly: bool,
    pub fly_app_name: Option<String>,
    pub oauth_configured: bool,
    pub required_secrets: Vec<FlySecretSpecDto>,
}

impl FlyDeployInfoDto {
    pub fn new(
        deploy_repo_url: &str,
        fly_app_name: Option<String>,
        fly_region: Option<String>,
        oauth_configured: bool,
    ) -> Self {
        let repo_url = sanitize_deploy_repo_url(Some(deploy_repo_url));
        let workflow_url = format!("{repo_url}/actions/workflows/fly-deploy.yml");
        let running_on_fly = fly_app_name.is_some();
        let default_app_name = fly_app_name
            .clone()
            .unwrap_or_else(|| "apresentforall".to_owned());
        let default_region = fly_region.unwrap_or_else(|| "iad".to_owned());

        Self {
            repo_url,
            workflow_url,
            default_app_name,
            default_region,
            volume_name: "apfa_data",
            volume_mount: "/data",
            health_path: "/api/health",
            running_on_fly,
            fly_app_name,
            oauth_configured,
            required_secrets: vec![
                FlySecretSpecDto {
                    name: "FLY_API_TOKEN",
                    scope: "GitHub Actions",
                    description: "Fly.io API deploy token used by the GitHub Actions workflow.",
                },
                FlySecretSpecDto {
                    name: "GOOGLE_CLIENT_ID",
                    scope: "Fly.io / GitHub Actions",
                    description: "Google OAuth 2.0 Web Application Client ID.",
                },
                FlySecretSpecDto {
                    name: "GOOGLE_CLIENT_SECRET",
                    scope: "Fly.io / GitHub Actions",
                    description: "Google OAuth 2.0 Web Application Client Secret.",
                },
            ],
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserDto {
    pub id: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
}

impl From<User> for UserDto {
    fn from(u: User) -> Self {
        Self {
            id: u.id.into_string(),
            email: u.email,
            name: u.name,
            avatar_url: u.avatar_url,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberSummaryDto {
    pub id: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub contact_email: Option<String>,
    pub subgroup_id: Option<String>,
}

impl From<MemberSummaryView> for MemberSummaryDto {
    fn from(m: MemberSummaryView) -> Self {
        Self {
            id: m.id.into_string(),
            email: m.email,
            name: m.name,
            avatar_url: m.avatar_url,
            contact_email: m.contact_email,
            subgroup_id: m.subgroup_id.map(IntoString::into_string),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SubgroupDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub member_user_ids: Vec<String>,
    pub managed_person_ids: Vec<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl From<SubgroupView> for SubgroupDto {
    fn from(sg: SubgroupView) -> Self {
        Self {
            id: sg.id.into_string(),
            name: sg.name,
            description: sg.description,
            member_user_ids: sg
                .member_user_ids
                .into_iter()
                .map(IntoString::into_string)
                .collect(),
            managed_person_ids: sg
                .managed_person_ids
                .into_iter()
                .map(IntoString::into_string)
                .collect(),
            created_by: sg.created_by.into_string(),
            created_at: sg.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ManagedPersonDto {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub notes: String,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub is_minor: bool,
    pub guardian_confirmed: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl From<ManagedPersonView> for ManagedPersonDto {
    fn from(mp: ManagedPersonView) -> Self {
        Self {
            id: mp.id.into_string(),
            name: mp.name,
            email: mp.email,
            notes: mp.notes,
            subgroup_id: mp.subgroup_id.map(IntoString::into_string),
            subgroup_name: mp.subgroup_name,
            is_minor: mp.is_minor,
            guardian_confirmed: mp.guardian_confirmed,
            created_by: mp.created_by.into_string(),
            created_at: mp.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JoinGroupRequest {
    pub invite_code: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberEmailRequest {
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertManagedPersonRequest {
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub subgroup_id: Option<String>,
    #[serde(default)]
    pub is_minor: bool,
    #[serde(default)]
    pub guardian_confirmed: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpsertSubgroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AssignSubgroupRequest {
    pub target_kind: String,
    pub target_id: String,
    #[serde(default)]
    pub subgroup_id: Option<String>,
}

impl AssignSubgroupRequest {
    pub fn resolve_target(&self) -> Result<SubgroupAssignmentTarget, DomainError> {
        let trimmed_id = self.target_id.trim();
        if trimmed_id.is_empty() {
            return Err(DomainError::ValidationError(
                "target_id must not be empty".to_owned(),
            ));
        }

        match self.target_kind.trim().to_ascii_lowercase().as_str() {
            "account_user" => Ok(SubgroupAssignmentTarget::AccountUser(UserId::new(
                trimmed_id,
            ))),
            "managed_person" => Ok(SubgroupAssignmentTarget::ManagedPerson(
                ManagedPersonId::new(trimmed_id),
            )),
            _ => Err(DomainError::ValidationError(
                "target_kind must be 'account_user' or 'managed_person'".to_owned(),
            )),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupSummaryDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub currency: String,
    pub invite_code: String,
    pub created_by: String,
    pub member_count: usize,
    pub subgroup_count: usize,
    pub managed_person_count: usize,
    pub created_at: DateTime<Utc>,
}

impl From<GroupSummaryView> for GroupSummaryDto {
    fn from(g: GroupSummaryView) -> Self {
        Self {
            id: g.id.into_string(),
            name: g.name,
            description: g.description,
            currency: g.currency,
            invite_code: g.invite_code.into_string(),
            created_by: g.created_by.into_string(),
            member_count: g.member_count,
            subgroup_count: g.subgroup_count,
            managed_person_count: g.managed_person_count,
            created_at: g.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupDetailDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub currency: String,
    pub invite_code: String,
    pub created_by: String,
    pub member_count: usize,
    pub members: Vec<MemberSummaryDto>,
    pub subgroups: Vec<SubgroupDto>,
    pub managed_persons: Vec<ManagedPersonDto>,
    pub created_at: DateTime<Utc>,
}

impl From<GroupDetailView> for GroupDetailDto {
    fn from(g: GroupDetailView) -> Self {
        Self {
            id: g.id.into_string(),
            name: g.name,
            description: g.description,
            currency: g.currency,
            invite_code: g.invite_code.into_string(),
            created_by: g.created_by.into_string(),
            member_count: g.member_count,
            members: g.members.into_iter().map(MemberSummaryDto::from).collect(),
            subgroups: g.subgroups.into_iter().map(SubgroupDto::from).collect(),
            managed_persons: g
                .managed_persons
                .into_iter()
                .map(ManagedPersonDto::from)
                .collect(),
            created_at: g.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupsListResponse {
    pub groups: Vec<GroupSummaryDto>,
}

#[derive(Debug, Serialize)]
pub struct GroupResponse {
    pub group: GroupDetailDto,
}

#[derive(Debug, Deserialize)]
pub struct ExtractUrlRequest {
    pub url: String,
}

#[derive(Debug, Serialize)]
pub struct ExtractUrlResponse {
    pub url: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub image_url: Option<String>,
    pub site_name: Option<String>,
    pub price_cents: Option<u64>,
    pub currency: Option<String>,
}

impl From<ExtractedPresentMetadata> for ExtractUrlResponse {
    fn from(m: ExtractedPresentMetadata) -> Self {
        Self {
            url: m.url,
            name: m.name,
            description: m.description,
            image_url: m.image_url,
            site_name: m.site_name,
            price_cents: m.price_cents,
            currency: m.currency,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PresentTargetRequest {
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertPresentRequest {
    pub name: String,
    pub description: String,
    pub url: String,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub price_cents: Option<i64>,
    #[serde(default)]
    pub target: Option<PresentTargetRequest>,
    #[serde(default)]
    pub target_kind: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
}

impl UpsertPresentRequest {
    pub fn resolve_price_cents(&self) -> Result<Option<u64>, DomainError> {
        match self.price_cents {
            None => Ok(None),
            Some(v) if v < 0 => Err(DomainError::ValidationError(
                "price_cents must be non-negative".to_owned(),
            )),
            Some(v) => Ok(Some(v as u64)),
        }
    }

    pub fn resolve_target(&self) -> Result<Option<RecipientTarget>, DomainError> {
        let pair = if let Some(ref t) = self.target {
            Some((t.kind.as_str(), t.id.as_str()))
        } else {
            match (self.target_kind.as_deref(), self.target_id.as_deref()) {
                (Some(k), Some(id)) => Some((k, id)),
                (None, None) => None,
                _ => {
                    return Err(DomainError::ValidationError(
                        "target_kind and target_id must both be provided together".to_owned(),
                    ));
                }
            }
        };

        let Some((kind, id)) = pair else {
            return Ok(None);
        };
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err(DomainError::ValidationError(
                "target id must not be empty".to_owned(),
            ));
        }

        match kind.trim().to_ascii_lowercase().as_str() {
            "account_user" => Ok(Some(RecipientTarget::AccountUser(UserId::new(trimmed_id)))),
            "managed_person" => Ok(Some(RecipientTarget::ManagedPerson(ManagedPersonId::new(
                trimmed_id,
            )))),
            "subgroup" => Ok(Some(RecipientTarget::Subgroup(SubgroupId::new(trimmed_id)))),
            _ => Err(DomainError::ValidationError(
                "target kind must be one of account_user, managed_person, or subgroup".to_owned(),
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MarkPurchasedRequest {
    pub purchased: bool,
}

#[derive(Debug, Deserialize)]
pub struct SetBudgetRequest {
    #[serde(default)]
    pub total_budget_cents: Option<i64>,
    #[serde(default)]
    pub subgroup_budgets: BTreeMap<String, i64>,
}

impl SetBudgetRequest {
    pub fn resolve(self) -> Result<(Option<u64>, BTreeMap<SubgroupId, u64>), DomainError> {
        let total = match self.total_budget_cents {
            None => None,
            Some(v) if v < 0 => {
                return Err(DomainError::ValidationError(
                    "total_budget_cents must be non-negative".to_owned(),
                ));
            }
            Some(v) => Some(v as u64),
        };

        let mut subgroups = BTreeMap::new();
        for (sg_id, amount) in self.subgroup_budgets {
            if amount < 0 {
                return Err(DomainError::ValidationError(
                    "subgroup budget amounts must be non-negative".to_owned(),
                ));
            }
            subgroups.insert(SubgroupId::new(sg_id), amount as u64);
        }

        Ok((total, subgroups))
    }
}

/// Strictly blind HTTP DTO for a recipient viewing their own present.
/// Contains ZERO claim, buyer, or purchase fields.
#[derive(Debug, Serialize)]
pub struct RecipientPresentDto {
    pub id: String,
    pub group_id: String,
    pub recipient_id: String,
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

impl From<RecipientPresentView> for RecipientPresentDto {
    fn from(v: RecipientPresentView) -> Self {
        Self {
            id: v.id.into_string(),
            group_id: v.group_id.into_string(),
            recipient_id: v.recipient_id.into_string(),
            target_kind: v.target_kind,
            target_id: v.target_id,
            target_name: v.target_name,
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
            price_cents: v.price_cents,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupPresentDto {
    pub id: String,
    pub group_id: String,
    pub recipient_id: String,
    pub recipient_name: String,
    pub target_kind: String,
    pub target_id: String,
    pub target_name: String,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
    pub claimed_by_id: Option<String>,
    pub claimed_by_name: Option<String>,
    pub claimed_by_me: bool,
    pub purchased: bool,
    pub created_at: DateTime<Utc>,
}

impl From<GroupPresentView> for GroupPresentDto {
    fn from(v: GroupPresentView) -> Self {
        Self {
            id: v.id.into_string(),
            group_id: v.group_id.into_string(),
            recipient_id: v.recipient_id.into_string(),
            recipient_name: v.recipient_name,
            target_kind: v.target_kind,
            target_id: v.target_id,
            target_name: v.target_name,
            subgroup_id: v.subgroup_id.map(IntoString::into_string),
            subgroup_name: v.subgroup_name,
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
            price_cents: v.price_cents,
            claimed_by_id: v.claimed_by_id.map(IntoString::into_string),
            claimed_by_name: v.claimed_by_name,
            claimed_by_me: v.claimed_by_me,
            purchased: v.purchased,
            created_at: v.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BuyingPresentDto {
    pub id: String,
    pub group_id: String,
    pub recipient_id: String,
    pub recipient_name: String,
    pub recipient_avatar_url: Option<String>,
    pub target_kind: String,
    pub target_id: String,
    pub target_name: String,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
    pub purchased: bool,
    pub claimed_at: DateTime<Utc>,
}

impl From<BuyingPresentView> for BuyingPresentDto {
    fn from(v: BuyingPresentView) -> Self {
        Self {
            id: v.id.into_string(),
            group_id: v.group_id.into_string(),
            recipient_id: v.recipient_id.into_string(),
            recipient_name: v.recipient_name,
            recipient_avatar_url: v.recipient_avatar_url,
            target_kind: v.target_kind,
            target_id: v.target_id,
            target_name: v.target_name,
            subgroup_id: v.subgroup_id.map(IntoString::into_string),
            subgroup_name: v.subgroup_name,
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
            price_cents: v.price_cents,
            purchased: v.purchased,
            claimed_at: v.claimed_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MemberWishlistDto {
    pub user: MemberSummaryDto,
    pub presents: Vec<GroupPresentDto>,
}

impl From<MemberWishlistView> for MemberWishlistDto {
    fn from(v: MemberWishlistView) -> Self {
        Self {
            user: MemberSummaryDto::from(v.user),
            presents: v.presents.into_iter().map(GroupPresentDto::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ManagedPersonWishlistDto {
    pub person: ManagedPersonDto,
    pub presents: Vec<GroupPresentDto>,
}

impl From<ManagedPersonWishlistView> for ManagedPersonWishlistDto {
    fn from(v: ManagedPersonWishlistView) -> Self {
        Self {
            person: ManagedPersonDto::from(v.person),
            presents: v.presents.into_iter().map(GroupPresentDto::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SubgroupWishlistDto {
    pub subgroup: SubgroupDto,
    pub presents: Vec<GroupPresentDto>,
}

impl From<SubgroupWishlistView> for SubgroupWishlistDto {
    fn from(v: SubgroupWishlistView) -> Self {
        Self {
            subgroup: SubgroupDto::from(v.subgroup),
            presents: v.presents.into_iter().map(GroupPresentDto::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RecipientWishlistResponse {
    pub currency: String,
    pub presents: Vec<RecipientPresentDto>,
    pub subgroup_presents: Vec<RecipientPresentDto>,
    pub my_subgroup: Option<SubgroupDto>,
}

impl From<MyWishlistView> for RecipientWishlistResponse {
    fn from(v: MyWishlistView) -> Self {
        Self {
            currency: v.currency,
            presents: v
                .presents
                .into_iter()
                .map(RecipientPresentDto::from)
                .collect(),
            subgroup_presents: v
                .subgroup_presents
                .into_iter()
                .map(RecipientPresentDto::from)
                .collect(),
            my_subgroup: v.my_subgroup.map(SubgroupDto::from),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RecipientPresentResponse {
    pub present: RecipientPresentDto,
}

#[derive(Debug, Serialize)]
pub struct GroupPresentResponse {
    pub present: GroupPresentDto,
}

#[derive(Debug, Serialize)]
pub struct OthersWishlistsResponse {
    pub currency: String,
    pub members: Vec<MemberWishlistDto>,
    pub managed_persons: Vec<ManagedPersonWishlistDto>,
    pub subgroups: Vec<SubgroupWishlistDto>,
}

impl From<OthersWishlistsView> for OthersWishlistsResponse {
    fn from(v: OthersWishlistsView) -> Self {
        Self {
            currency: v.currency,
            members: v.members.into_iter().map(MemberWishlistDto::from).collect(),
            managed_persons: v
                .managed_persons
                .into_iter()
                .map(ManagedPersonWishlistDto::from)
                .collect(),
            subgroups: v
                .subgroups
                .into_iter()
                .map(SubgroupWishlistDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BuyingListResponse {
    pub currency: String,
    pub presents: Vec<BuyingPresentDto>,
}

impl From<MyBuyingView> for BuyingListResponse {
    fn from(v: MyBuyingView) -> Self {
        Self {
            currency: v.currency,
            presents: v.presents.into_iter().map(BuyingPresentDto::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BudgetBucketDto {
    pub subgroup_id: String,
    pub subgroup_name: String,
    pub budget_cents: Option<u64>,
    pub committed_cents: u64,
    pub purchased_cents: u64,
    pub remaining_cents: Option<i64>,
    pub item_count: usize,
    pub unpriced_item_count: usize,
    pub status: BudgetStatus,
}

impl From<BudgetBucketView> for BudgetBucketDto {
    fn from(b: BudgetBucketView) -> Self {
        Self {
            subgroup_id: b.subgroup_id.into_string(),
            subgroup_name: b.subgroup_name,
            budget_cents: b.budget_cents,
            committed_cents: b.committed_cents,
            purchased_cents: b.purchased_cents,
            remaining_cents: b.remaining_cents,
            item_count: b.item_count,
            unpriced_item_count: b.unpriced_item_count,
            status: b.status,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct UnassignedSpendDto {
    pub committed_cents: u64,
    pub purchased_cents: u64,
    pub item_count: usize,
    pub unpriced_item_count: usize,
}

impl From<UnassignedSpendView> for UnassignedSpendDto {
    fn from(u: UnassignedSpendView) -> Self {
        Self {
            committed_cents: u.committed_cents,
            purchased_cents: u.purchased_cents,
            item_count: u.item_count,
            unpriced_item_count: u.unpriced_item_count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BudgetSummaryDto {
    pub group_id: String,
    pub currency: String,
    pub total_budget_cents: Option<u64>,
    pub total_committed_cents: u64,
    pub total_purchased_cents: u64,
    pub total_remaining_cents: Option<i64>,
    pub total_status: BudgetStatus,
    pub total_item_count: usize,
    pub unpriced_item_count: usize,
    pub unpriced_claimed_count: usize,
    pub subgroups: Vec<BudgetBucketDto>,
    pub unassigned: UnassignedSpendDto,
    pub updated_at: Option<DateTime<Utc>>,
}

impl From<BudgetSummaryView> for BudgetSummaryDto {
    fn from(b: BudgetSummaryView) -> Self {
        Self {
            group_id: b.group_id.into_string(),
            currency: b.currency,
            total_budget_cents: b.total_budget_cents,
            total_committed_cents: b.total_committed_cents,
            total_purchased_cents: b.total_purchased_cents,
            total_remaining_cents: b.total_remaining_cents,
            total_status: b.total_status,
            total_item_count: b.total_item_count,
            unpriced_item_count: b.unpriced_item_count,
            unpriced_claimed_count: b.unpriced_item_count,
            subgroups: b.subgroups.into_iter().map(BudgetBucketDto::from).collect(),
            unassigned: UnassignedSpendDto::from(b.unassigned),
            updated_at: b.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BudgetResponse {
    pub budget: BudgetSummaryDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct LegalOperatorDto {
    pub name: String,
    pub address: String,
    pub contact_email: String,
    pub dpo_email: Option<String>,
    pub jurisdiction: String,
    pub hosting_region: Option<String>,
    pub operator_configured: bool,
}

impl LegalOperatorDto {
    pub fn from_config(cfg: &LegalOperatorConfig, hosting_region: Option<String>) -> Self {
        Self {
            name: cfg.operator_name.clone(),
            address: cfg.operator_address.clone(),
            contact_email: cfg.contact_email.clone(),
            dpo_email: cfg.dpo_email.clone(),
            jurisdiction: cfg.jurisdiction.clone(),
            hosting_region,
            operator_configured: cfg.is_configured(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CookieDisclosureDto {
    pub name: &'static str,
    pub category: &'static str,
    pub purpose: &'static str,
    pub retention: &'static str,
    pub http_only: bool,
    pub same_site: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ComplianceInfoResponse {
    pub policy_version: &'static str,
    pub supported_locales: &'static [&'static str],
    pub suggested_locale: &'static str,
    pub gpc_detected: bool,
    pub hosting_region: Option<String>,
    pub operator_configured: bool,
    pub operator: LegalOperatorDto,
    pub cookies: Vec<CookieDisclosureDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRecordDto {
    pub policy_version: String,
    pub essential: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_honored: bool,
    pub locale: String,
    pub recorded_at: DateTime<Utc>,
}

impl ConsentRecordDto {
    pub fn to_domain(&self) -> ConsentRecord {
        ConsentRecord {
            user_id: None,
            policy_version: self.policy_version.clone(),
            essential: self.essential,
            preferences: self.preferences,
            external_media: self.external_media,
            gpc_honored: self.gpc_honored,
            locale: self.locale.clone(),
            recorded_at: self.recorded_at,
        }
    }
}

impl From<ConsentRecord> for ConsentRecordDto {
    fn from(c: ConsentRecord) -> Self {
        Self {
            policy_version: c.policy_version,
            essential: c.essential,
            preferences: c.preferences,
            external_media: c.external_media,
            gpc_honored: c.gpc_honored,
            locale: c.locale,
            recorded_at: c.recorded_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GetConsentResponse {
    pub consent: Option<ConsentRecordDto>,
    pub gpc_detected: bool,
}

#[derive(Debug, Deserialize)]
pub struct SaveConsentRequest {
    pub preferences: bool,
    pub external_media: bool,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub explicit_user_choice: bool,
}

#[derive(Debug, Serialize)]
pub struct SaveConsentResponse {
    pub consent: ConsentRecordDto,
}

#[derive(Debug, Serialize)]
pub struct ExportedUserProfileDto {
    pub id: String,
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<User> for ExportedUserProfileDto {
    fn from(u: User) -> Self {
        Self {
            id: u.id.into_string(),
            google_sub: u.google_sub,
            email: u.email,
            name: u.name,
            avatar_url: u.avatar_url,
            created_at: u.created_at,
            updated_at: u.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ExportedGroupMembershipDto {
    pub group_id: String,
    pub group_name: String,
    pub currency: String,
    pub my_contact_email: Option<String>,
    pub my_subgroup_id: Option<String>,
    pub my_subgroup_name: Option<String>,
    pub is_creator: bool,
}

impl From<ExportedGroupMembershipView> for ExportedGroupMembershipDto {
    fn from(m: ExportedGroupMembershipView) -> Self {
        Self {
            group_id: m.group_id.into_string(),
            group_name: m.group_name,
            currency: m.currency,
            my_contact_email: m.my_contact_email,
            my_subgroup_id: m.my_subgroup_id.map(IntoString::into_string),
            my_subgroup_name: m.my_subgroup_name,
            is_creator: m.is_creator,
        }
    }
}

/// Safe session metadata DTO for GDPR export (never exposes opaque session tokens).
#[derive(Debug, Serialize)]
pub struct ExportedSessionMetadataDto {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl From<ExportedSessionMetadataView> for ExportedSessionMetadataDto {
    fn from(s: ExportedSessionMetadataView) -> Self {
        Self {
            created_at: s.created_at,
            expires_at: s.expires_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ExportedBudgetPlanDto {
    pub group_id: String,
    pub user_id: String,
    pub total_budget_cents: Option<u64>,
    pub subgroup_budgets: BTreeMap<String, u64>,
    pub updated_at: DateTime<Utc>,
}

impl From<BudgetPlan> for ExportedBudgetPlanDto {
    fn from(p: BudgetPlan) -> Self {
        Self {
            group_id: p.group_id.into_string(),
            user_id: p.user_id.into_string(),
            total_budget_cents: p.total_budget_cents,
            subgroup_budgets: p
                .subgroup_budgets
                .into_iter()
                .map(|(k, v)| (k.into_string(), v))
                .collect(),
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ExportedManagedPersonDto {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub notes: String,
    pub subgroup_id: Option<String>,
    pub is_minor: bool,
    pub guardian_confirmed: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl From<ManagedPerson> for ExportedManagedPersonDto {
    fn from(mp: ManagedPerson) -> Self {
        Self {
            id: mp.id.into_string(),
            name: mp.name,
            email: mp.email,
            notes: mp.notes,
            subgroup_id: mp.subgroup_id.map(IntoString::into_string),
            is_minor: mp.is_minor,
            guardian_confirmed: mp.guardian_confirmed,
            created_by: mp.created_by.into_string(),
            created_at: mp.created_at,
        }
    }
}

/// Dedicated HTTP DTO for `GET /api/me/data-export` decoupling wire format from domain structs.
/// Strictly uses `RecipientPresentDto` for `my_wishes` (GDPR Art. 15(4) Surprise Shield).
#[derive(Debug, Serialize)]
pub struct UserDataExportDto {
    pub exported_at: DateTime<Utc>,
    pub policy_version: String,
    pub profile: ExportedUserProfileDto,
    pub consent: Option<ConsentRecordDto>,
    pub groups: Vec<GroupSummaryDto>,
    pub group_memberships: Vec<ExportedGroupMembershipDto>,
    pub active_sessions: Vec<ExportedSessionMetadataDto>,
    pub my_wishes: Vec<RecipientPresentDto>,
    pub my_buying_commitments: Vec<BuyingPresentDto>,
    pub my_private_budgets: Vec<ExportedBudgetPlanDto>,
    pub managed_persons_created_by_me: Vec<ExportedManagedPersonDto>,
}

impl From<UserDataExportView> for UserDataExportDto {
    fn from(v: UserDataExportView) -> Self {
        Self {
            exported_at: v.exported_at,
            policy_version: v.policy_version,
            profile: ExportedUserProfileDto::from(v.profile),
            consent: v.consent.map(ConsentRecordDto::from),
            groups: v.groups.into_iter().map(GroupSummaryDto::from).collect(),
            group_memberships: v
                .group_memberships
                .into_iter()
                .map(ExportedGroupMembershipDto::from)
                .collect(),
            active_sessions: v
                .active_sessions
                .into_iter()
                .map(ExportedSessionMetadataDto::from)
                .collect(),
            my_wishes: v
                .my_wishes
                .into_iter()
                .map(RecipientPresentDto::from)
                .collect(),
            my_buying_commitments: v
                .my_buying_commitments
                .into_iter()
                .map(BuyingPresentDto::from)
                .collect(),
            my_private_budgets: v
                .my_private_budgets
                .into_iter()
                .map(ExportedBudgetPlanDto::from)
                .collect(),
            managed_persons_created_by_me: v
                .managed_persons_created_by_me
                .into_iter()
                .map(ExportedManagedPersonDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EraseAccountRequest {
    pub confirm: String,
}

#[derive(Debug, Serialize)]
pub struct AccountErasureSummaryDto {
    pub released_claims: usize,
    pub deleted_presents: usize,
    pub removed_from_groups: usize,
    pub deleted_budgets: usize,
    pub deleted_sessions: usize,
    pub deleted_consents: usize,
}

impl From<AccountErasureSummaryView> for AccountErasureSummaryDto {
    fn from(s: AccountErasureSummaryView) -> Self {
        Self {
            released_claims: s.released_claims,
            deleted_presents: s.deleted_presents,
            removed_from_groups: s.removed_from_groups,
            deleted_budgets: s.deleted_budgets,
            deleted_sessions: s.deleted_sessions,
            deleted_consents: s.deleted_consents,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EraseAccountResponse {
    pub erased: AccountErasureSummaryDto,
}

trait IntoString {
    fn into_string(self) -> String;
}

impl<T: ToString> IntoString for T {
    fn into_string(self) -> String {
        self.to_string()
    }
}
