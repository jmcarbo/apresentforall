use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::sanitize_deploy_repo_url;
use crate::domain::entities::{
    AvatarSource, BudgetPlan, BudgetStatus, ConsentRecord, ExtractedPresentMetadata,
    MailActivityRecord, MailDeliveryStatus, MailDirection, MailEventKind, MailGrouping, MailPreferences,
    RecipientTarget, ReminderScope, SubgroupAssignmentTarget, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{ManagedPersonId, SubgroupId, UserId};
use crate::domain::transfer::{
    GroupExportDocument, GroupImportResult, GroupImportSummary, ImportStrategy, ImportWarning,
    ImportWarningCode, MetadataUpdateMode, UnregisteredMemberStrategy,
};
use crate::domain::views::{
    AccountErasureResultView, AdminAddMemberResultView, BudgetBucketView, BudgetSummaryView,
    BuyingPresentView, ConsentStatusView, CookieDisclosureView, CoordinationOverviewView,
    CoordinationVisibility, DsarExportView, DsarGroupMembershipView, DsarManagedPersonView,
    DsarProfileView, DsarSubgroupView, ExportedSessionView, GroupDeletePreviewView,
    GroupDeleteResultView, GroupDetailView, GroupPresentView, GroupStatusTotalsView,
    GroupStatusView, GroupSummaryView, LegalNoticeView, MailBatchDeliveryResultView,
    MailDeliveryResultView, MailStatusView, ManagedPersonStatusView, ManagedPersonView,
    ManagedPersonWishlistView, MemberStatusView, MemberSummaryView, MemberWishlistView,
    MissingActionKind, MissingActionSeverity, MissingActionTargetKind, MissingActionTargetView,
    MissingActionView, MyBuyingView, MyWishlistView, OthersWishlistsView,
    PendingMemberStatusView, PendingMemberView, RecipientPresentView,
    ResendPendingInviteResultView, SharedPurchaseView, StatusActionTab, SubgroupStatusView, SubgroupView,
    SubgroupWishlistView, UnassignedSpendView, UnassignedStatusView,
};
use crate::domain::search::{
    GlobalSearchView, RawSearchQuery, SearchAppliedFiltersView, SearchClaimStatus,
    SearchEntityFacetView, SearchEntityKind, SearchFacetsView, SearchGroupBy, SearchGroupFacetView,
    SearchMatchedField, SearchNavigationTab, SearchNavigationView, SearchPriceBucket,
    SearchPriceBucketFacetView, SearchQuery, SearchResultGroupView, SearchResultItemView,
    SearchSort, SearchStatusFacetView, SearchStatusFilter, parse_search_query,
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
/// Intentionally stores only boolean configured flags and NEVER secret values.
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
    pub mail_configured: bool,
    pub mail_provider: String,
    pub pqc_enabled: bool,
    pub pqc_mode: String,
    pub required_secrets: Vec<FlySecretSpecDto>,
    pub optional_secrets: Vec<FlySecretSpecDto>,
}

impl FlyDeployInfoDto {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        deploy_repo_url: &str,
        fly_app_name: Option<String>,
        fly_region: Option<String>,
        oauth_configured: bool,
        mail_configured: bool,
        mail_provider: String,
        pqc_enabled: bool,
        pqc_mode: String,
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
            mail_configured,
            mail_provider,
            pqc_enabled,
            pqc_mode,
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
            optional_secrets: vec![
                FlySecretSpecDto {
                    name: "PQ_MASTER_KEY",
                    scope: "Fly.io / GitHub Actions",
                    description: "32-byte base64url/hex master secret enabling NIST FIPS 203 ML-KEM-768 + X25519 post-quantum encryption at rest and per-group crypto-shredding.",
                },
                FlySecretSpecDto {
                    name: "RESEND_API_KEY",
                    scope: "Fly.io / GitHub Actions",
                    description: "Resend API key enabling circle invites, shopping lists, reminders, and automatic gifting alerts.",
                },
                FlySecretSpecDto {
                    name: "MAIL_FROM",
                    scope: "Fly.io / GitHub Actions",
                    description: "Verified Resend sender address (e.g. A Present For All <gifts@yourdomain.com>).",
                },
                FlySecretSpecDto {
                    name: "MAIL_REPLY_TO",
                    scope: "Fly.io / GitHub Actions",
                    description: "Optional Reply-To email address for outgoing notifications.",
                },
                FlySecretSpecDto {
                    name: "APP_PUBLIC_URL",
                    scope: "Fly.io / GitHub Actions",
                    description: "Public HTTPS origin used for links inside outgoing emails.",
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
    #[serde(default)]
    pub has_custom_avatar: bool,
}

impl From<User> for UserDto {
    fn from(u: User) -> Self {
        let avatar_url = u.effective_avatar_url();
        let has_custom_avatar = u.has_custom_avatar();
        Self {
            id: u.id.into_string(),
            email: u.email,
            name: u.name,
            avatar_url,
            has_custom_avatar,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberSummaryDto {
    pub id: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub has_custom_avatar: bool,
    #[serde(default)]
    pub has_group_avatar: bool,
    #[serde(default)]
    pub avatar_source: AvatarSource,
    pub contact_email: Option<String>,
    pub subgroup_id: Option<String>,
    pub is_admin: bool,
    pub is_creator: bool,
}

impl From<MemberSummaryView> for MemberSummaryDto {
    fn from(m: MemberSummaryView) -> Self {
        Self {
            id: m.id.into_string(),
            email: m.email,
            name: m.name,
            avatar_url: m.avatar_url,
            has_custom_avatar: m.has_custom_avatar,
            has_group_avatar: m.has_group_avatar,
            avatar_source: m.avatar_source,
            contact_email: m.contact_email,
            subgroup_id: m.subgroup_id.map(IntoString::into_string),
            is_admin: m.is_admin,
            is_creator: m.is_creator,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PendingMemberDto {
    pub id: String,
    pub email: String,
    pub name: String,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub make_admin: bool,
    pub avatar_url: Option<String>,
    pub has_custom_avatar: bool,
    pub added_by: String,
    pub created_at: DateTime<Utc>,
    pub last_invited_at: Option<DateTime<Utc>>,
    pub invite_sent_count: u32,
}

impl From<PendingMemberView> for PendingMemberDto {
    fn from(pm: PendingMemberView) -> Self {
        Self {
            id: pm.id.into_string(),
            email: pm.email,
            name: pm.name,
            subgroup_id: pm.subgroup_id.map(IntoString::into_string),
            subgroup_name: pm.subgroup_name,
            make_admin: pm.make_admin,
            avatar_url: pm.avatar_url,
            has_custom_avatar: pm.has_custom_avatar,
            added_by: pm.added_by.into_string(),
            created_at: pm.created_at,
            last_invited_at: pm.last_invited_at,
            invite_sent_count: pm.invite_sent_count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SubgroupDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub has_custom_avatar: bool,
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
            avatar_url: sg.avatar_url,
            has_custom_avatar: sg.has_custom_avatar,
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
    pub parental_consent_attested: bool,
    pub avatar_url: Option<String>,
    pub has_custom_avatar: bool,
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
            parental_consent_attested: mp.parental_consent_attested,
            avatar_url: mp.avatar_url,
            has_custom_avatar: mp.has_custom_avatar,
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
pub struct DeleteGroupRequest {
    pub confirm_name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateGroupRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminAddMemberRequest {
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub subgroup_id: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub send_invite_email: bool,
}

#[derive(Debug, Deserialize)]
pub struct SetMemberAdminRequest {
    pub is_admin: bool,
}

#[derive(Debug, Deserialize)]
pub struct SetAdminSurpriseShieldRequest {
    pub reveal_own_claims: bool,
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
    pub parental_consent_attested: bool,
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
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub member_count: usize,
    pub pending_member_count: usize,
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
            is_creator: g.is_creator,
            is_admin: g.is_admin,
            reveal_own_claims: g.reveal_own_claims,
            member_count: g.member_count,
            pending_member_count: g.pending_member_count,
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
    pub creator_name: String,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub member_count: usize,
    pub members: Vec<MemberSummaryDto>,
    pub pending_members: Vec<PendingMemberDto>,
    pub subgroups: Vec<SubgroupDto>,
    pub managed_persons: Vec<ManagedPersonDto>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_key_fingerprint: Option<String>,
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
            creator_name: g.creator_name,
            is_creator: g.is_creator,
            is_admin: g.is_admin,
            reveal_own_claims: g.reveal_own_claims,
            member_count: g.member_count,
            members: g.members.into_iter().map(MemberSummaryDto::from).collect(),
            pending_members: g
                .pending_members
                .into_iter()
                .map(PendingMemberDto::from)
                .collect(),
            subgroups: g.subgroups.into_iter().map(SubgroupDto::from).collect(),
            managed_persons: g
                .managed_persons
                .into_iter()
                .map(ManagedPersonDto::from)
                .collect(),
            created_at: g.created_at,
            pqc_key_id: g.pqc_key_id,
            pqc_key_fingerprint: g.pqc_key_fingerprint,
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

#[derive(Debug, Serialize)]
pub struct AdminAddMemberResponse {
    pub outcome: String,
    pub group: GroupDetailDto,
    pub added_user_id: Option<String>,
    pub pending_member_id: Option<String>,
    pub invite_email_sent: bool,
}

impl From<AdminAddMemberResultView> for AdminAddMemberResponse {
    fn from(r: AdminAddMemberResultView) -> Self {
        Self {
            outcome: r.outcome,
            group: GroupDetailDto::from(r.group),
            added_user_id: r.added_user_id.map(IntoString::into_string),
            pending_member_id: r.pending_member_id.map(IntoString::into_string),
            invite_email_sent: r.invite_email_sent,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendPendingInviteRequest {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ResendPendingInviteResponse {
    pub delivery: MailDeliveryResultDto,
    pub group: GroupDetailDto,
}

impl From<ResendPendingInviteResultView> for ResendPendingInviteResponse {
    fn from(r: ResendPendingInviteResultView) -> Self {
        Self {
            delivery: MailDeliveryResultDto::from(r.delivery),
            group: GroupDetailDto::from(r.group),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AdminSurpriseShieldResponse {
    pub group: GroupDetailDto,
    pub reveal_own_claims: bool,
}

#[derive(Debug, Serialize)]
pub struct GroupDeletePreviewDto {
    pub group_id: String,
    pub group_name: String,
    pub member_count: usize,
    pub managed_person_count: usize,
    pub subgroup_count: usize,
    pub present_count: usize,
    pub my_active_claims_count: usize,
    pub visible_other_claims_count: usize,
}

impl From<GroupDeletePreviewView> for GroupDeletePreviewDto {
    fn from(v: GroupDeletePreviewView) -> Self {
        Self {
            group_id: v.group_id.into_string(),
            group_name: v.group_name,
            member_count: v.member_count,
            managed_person_count: v.managed_person_count,
            subgroup_count: v.subgroup_count,
            present_count: v.present_count,
            my_active_claims_count: v.my_active_claims_count,
            visible_other_claims_count: v.visible_other_claims_count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupDeletePreviewResponse {
    pub preview: GroupDeletePreviewDto,
}

/// Strictly non-spoiler HTTP DTO returned after deleting a group.
/// Contains ZERO claim, buyer, or purchase count fields.
#[derive(Debug, Serialize)]
pub struct GroupDeleteResultDto {
    pub group_id: String,
    pub group_name: String,
    pub deleted_presents: usize,
    pub deleted_budgets: usize,
    pub deleted_subgroups: usize,
    pub deleted_managed_persons: usize,
    pub deleted_avatars: usize,
    pub group_key_shredded: bool,
}

impl From<GroupDeleteResultView> for GroupDeleteResultDto {
    fn from(v: GroupDeleteResultView) -> Self {
        Self {
            group_id: v.group_id.into_string(),
            group_name: v.group_name,
            deleted_presents: v.deleted_presents,
            deleted_budgets: v.deleted_budgets,
            deleted_subgroups: v.deleted_subgroups,
            deleted_managed_persons: v.deleted_managed_persons,
            deleted_avatars: v.deleted_avatars,
            group_key_shredded: v.group_key_shredded,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupDeleteResultResponse {
    pub deleted: GroupDeleteResultDto,
}

#[derive(Debug, Deserialize)]
pub struct ExtractUrlRequest {
    pub url: String,
}

#[derive(Debug, Serialize)]
pub struct ExtractUrlResponse {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub link_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_date: Option<chrono::NaiveDate>,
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
            link_only: m.link_only,
            catalog_date: m.catalog_date,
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
        let has_flat = self.target_kind.is_some() || self.target_id.is_some();
        if self.target.is_some() && has_flat {
            return Err(DomainError::ValidationError(
                "provide either target or target_kind/target_id, not both".to_owned(),
            ));
        }

        if let Some(t) = &self.target {
            return parse_target(&t.kind, &t.id).map(Some);
        }
        optional_target(self.target_kind.as_deref(), self.target_id.as_deref())
    }
}

/// The recipient displayed when a member began editing, deleting or claiming.
#[derive(Debug, Deserialize)]
pub struct ExpectedTargetQuery {
    expected_target_kind: Option<String>,
    expected_target_id: Option<String>,
}

impl ExpectedTargetQuery {
    pub fn resolve(&self) -> Result<Option<RecipientTarget>, DomainError> {
        optional_target(
            self.expected_target_kind.as_deref(),
            self.expected_target_id.as_deref(),
        )
    }
}

fn optional_target(
    kind: Option<&str>,
    id: Option<&str>,
) -> Result<Option<RecipientTarget>, DomainError> {
    match (kind, id) {
        (Some(k), Some(id)) => parse_target(k, id).map(Some),
        (None, None) => Ok(None),
        _ => Err(DomainError::ValidationError(
            "target_kind and target_id must both be provided together".to_owned(),
        )),
    }
}

fn parse_target(kind: &str, id: &str) -> Result<RecipientTarget, DomainError> {
    let trimmed_id = id.trim();
    if trimmed_id.is_empty() {
        return Err(DomainError::ValidationError(
            "target id must not be empty".to_owned(),
        ));
    }

    match kind.trim().to_ascii_lowercase().as_str() {
        "account_user" => Ok(RecipientTarget::AccountUser(UserId::new(trimmed_id))),
        "managed_person" => Ok(RecipientTarget::ManagedPerson(ManagedPersonId::new(
            trimmed_id,
        ))),
        "subgroup" => Ok(RecipientTarget::Subgroup(SubgroupId::new(trimmed_id))),
        _ => Err(DomainError::ValidationError(
            "target kind must be one of account_user, managed_person, or subgroup".to_owned(),
        )),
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

/// HTTP DTO for a recipient viewing their own present.
///
/// PRIVACY INVARIANT:
/// `claimed_by_id`, `claimed_by_name`, and `purchased` are `None` (and omitted completely
/// from serialized JSON via `skip_serializing_if = "Option::is_none"`) for all non-admins
/// and all hidden admins. They are populated ONLY when an admin explicitly opts in to
/// `reveal_own_claims` for themselves in this circle.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_by_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_by_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purchased: Option<bool>,
    pub created_by_me: bool,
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
            claimed_by_id: v.claimed_by_id.map(IntoString::into_string),
            claimed_by_name: v.claimed_by_name,
            purchased: v.purchased,
            created_by_me: v.created_by_me,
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
    pub claimed_by_id: Option<String>,
    pub claimed_by_name: Option<String>,
    pub claimed_by_me: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_purchase: Option<SharedPurchaseView>,
    pub purchased: bool,
    pub can_manage: bool,
    pub created_by_me: bool,
    pub created_at: DateTime<Utc>,
}

impl From<GroupPresentView> for GroupPresentDto {
    fn from(v: GroupPresentView) -> Self {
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
            claimed_by_id: v.claimed_by_id.map(IntoString::into_string),
            claimed_by_name: v.claimed_by_name,
            claimed_by_me: v.claimed_by_me,
            shared_purchase: v.shared_purchase,
            purchased: v.purchased,
            can_manage: v.can_manage,
            created_by_me: v.created_by_me,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_purchase: Option<SharedPurchaseView>,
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
            shared_purchase: v.shared_purchase,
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
    pub reveal_own_claims: bool,
    pub presents: Vec<RecipientPresentDto>,
    pub subgroup_presents: Vec<RecipientPresentDto>,
    pub my_subgroup: Option<SubgroupDto>,
}

impl From<MyWishlistView> for RecipientWishlistResponse {
    fn from(v: MyWishlistView) -> Self {
        Self {
            currency: v.currency,
            reveal_own_claims: v.reveal_own_claims,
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

#[derive(Debug, Serialize)]
pub struct MailStatusDto {
    pub configured: bool,
    pub provider: String,
    pub from_address: Option<String>,
    pub app_public_url: String,
}

impl From<MailStatusView> for MailStatusDto {
    fn from(v: MailStatusView) -> Self {
        Self {
            configured: v.configured,
            provider: v.provider,
            from_address: v.from_address,
            app_public_url: v.app_public_url,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MailStatusResponse {
    pub mail: MailStatusDto,
}

#[derive(Debug, Serialize)]
pub struct MailPreferencesDto {
    pub user_id: String,
    pub all_emails_enabled: bool,
    pub notify_invites_and_membership: bool,
    pub notify_wishlist_updates: bool,
    pub notify_gift_coordination: bool,
    pub notify_circle_lifecycle: bool,
    pub grouping: MailGrouping,
    pub updated_at: DateTime<Utc>,
}

impl From<MailPreferences> for MailPreferencesDto {
    fn from(p: MailPreferences) -> Self {
        Self {
            user_id: p.user_id.into_string(),
            all_emails_enabled: p.all_emails_enabled,
            notify_invites_and_membership: p.notify_invites_and_membership,
            notify_wishlist_updates: p.notify_wishlist_updates,
            notify_gift_coordination: p.notify_gift_coordination,
            notify_circle_lifecycle: p.notify_circle_lifecycle,
            grouping: p.grouping,
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MailPreferencesResponse {
    pub preferences: MailPreferencesDto,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMailPreferencesRequest {
    pub all_emails_enabled: bool,
    pub notify_invites_and_membership: bool,
    pub notify_wishlist_updates: bool,
    pub notify_gift_coordination: bool,
    pub notify_circle_lifecycle: bool,
    pub grouping: Option<MailGrouping>,
}

#[derive(Debug, Serialize)]
pub struct MailActivityDto {
    pub id: String,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub event_kind: MailEventKind,
    pub direction: MailDirection,
    pub recipient_email: String,
    pub recipient_name: Option<String>,
    pub subject: String,
    pub status: MailDeliveryStatus,
    pub provider: String,
    pub provider_message_id: Option<String>,
    pub error_summary: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<MailActivityRecord> for MailActivityDto {
    fn from(r: MailActivityRecord) -> Self {
        Self {
            id: r.id.into_string(),
            group_id: r.group_id.map(IntoString::into_string),
            group_name: r.group_name,
            event_kind: r.event_kind,
            direction: r.direction,
            recipient_email: r.recipient_email,
            recipient_name: r.recipient_name,
            subject: r.subject,
            status: r.status,
            provider: r.provider,
            provider_message_id: r.provider_message_id,
            error_summary: r.error_summary,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MailActivityResponse {
    pub activity: Vec<MailActivityDto>,
}

#[derive(Debug, Serialize)]
pub struct MailDeliveryResultDto {
    pub status: MailDeliveryStatus,
    pub provider: String,
    pub provider_message_id: Option<String>,
    pub recipient_email: String,
    pub subject: String,
    pub error_summary: Option<String>,
}

impl From<MailDeliveryResultView> for MailDeliveryResultDto {
    fn from(v: MailDeliveryResultView) -> Self {
        Self {
            status: v.status,
            provider: v.provider,
            provider_message_id: v.provider_message_id,
            recipient_email: v.recipient_email,
            subject: v.subject,
            error_summary: v.error_summary,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MailDeliveryResponse {
    pub delivery: MailDeliveryResultDto,
}

#[derive(Debug, Serialize)]
pub struct MailBatchDeliveryResultDto {
    pub attempted: usize,
    pub sent: usize,
    pub skipped: usize,
    pub failed: usize,
    pub results: Vec<MailDeliveryResultDto>,
}

impl From<MailBatchDeliveryResultView> for MailBatchDeliveryResultDto {
    fn from(v: MailBatchDeliveryResultView) -> Self {
        Self {
            attempted: v.attempted,
            sent: v.sent,
            skipped: v.skipped,
            failed: v.failed,
            results: v
                .results
                .into_iter()
                .map(MailDeliveryResultDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MailBatchDeliveryResponse {
    pub batch: MailBatchDeliveryResultDto,
}

#[derive(Debug, Deserialize)]
pub struct SendInviteEmailRequest {
    pub email: String,
    #[serde(default)]
    pub recipient_name: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SendWishlistReminderRequest {
    pub scope: String,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl SendWishlistReminderRequest {
    pub fn resolve_scope(&self) -> Result<ReminderScope, DomainError> {
        match self.scope.trim().to_ascii_lowercase().as_str() {
            "all_members" => Ok(ReminderScope::AllMembers),
            "zero_wishes" => Ok(ReminderScope::ZeroWishes),
            "member" => {
                let id = self
                    .target_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::ValidationError(
                            "target_id is required when scope is 'member'".to_owned(),
                        )
                    })?;
                Ok(ReminderScope::Member(UserId::new(id)))
            }
            "managed_person" => {
                let id = self
                    .target_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::ValidationError(
                            "target_id is required when scope is 'managed_person'".to_owned(),
                        )
                    })?;
                Ok(ReminderScope::ManagedPerson(ManagedPersonId::new(id)))
            }
            _ => Err(DomainError::ValidationError(
                "scope must be one of all_members, zero_wishes, member, or managed_person"
                    .to_owned(),
            )),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CookieDisclosureDto {
    pub name: String,
    pub category: String,
    pub purpose: String,
    pub retention: String,
    pub http_only: bool,
    pub same_site: String,
}

impl From<CookieDisclosureView> for CookieDisclosureDto {
    fn from(c: CookieDisclosureView) -> Self {
        Self {
            name: c.name,
            category: c.category,
            purpose: c.purpose,
            retention: c.retention,
            http_only: c.http_only,
            same_site: c.same_site,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct LegalNoticeDto {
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
    pub cookies: Vec<CookieDisclosureDto>,
    pub pqc: crate::domain::pqc::PqCryptoPostureView,
}

impl From<LegalNoticeView> for LegalNoticeDto {
    fn from(v: LegalNoticeView) -> Self {
        Self {
            locale: v.locale,
            supported_locales: v.supported_locales,
            operator_name: v.operator_name,
            operator_address: v.operator_address,
            contact_email: v.contact_email,
            dpo_email: v.dpo_email,
            register_info: v.register_info,
            vat_id: v.vat_id,
            jurisdiction: v.jurisdiction,
            privacy_policy_version: v.privacy_policy_version,
            operator_configured: v.operator_configured,
            hosting_region: v.hosting_region,
            mail_subprocessor_enabled: v.mail_subprocessor_enabled,
            mail_subprocessor_name: v.mail_subprocessor_name,
            mail_retention_max_entries: v.mail_retention_max_entries,
            consent_ttl_days: v.consent_ttl_days,
            cookies: v.cookies.into_iter().map(CookieDisclosureDto::from).collect(),
            pqc: v.pqc,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PqCryptoPostureResponse {
    pub pqc: crate::domain::pqc::PqCryptoPostureView,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportEncryptedRequest {
    pub mode: crate::domain::pqc::PqExportMode,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub recipient_public_key_b64: Option<String>,
}

impl Drop for ExportEncryptedRequest {
    fn drop(&mut self) {
        if let Some(ref mut passphrase) = self.passphrase {
            zeroize::Zeroize::zeroize(passphrase);
        }
    }
}

impl std::fmt::Debug for ExportEncryptedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportEncryptedRequest")
            .field("mode", &self.mode)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field(
                "recipient_public_key_b64",
                &self.recipient_public_key_b64.as_ref().map(|s| s.len()),
            )
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct ConsentStatusDto {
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

impl From<ConsentStatusView> for ConsentStatusDto {
    fn from(c: ConsentStatusView) -> Self {
        Self {
            has_choice: c.has_choice,
            necessary: c.necessary,
            preferences: c.preferences,
            external_media: c.external_media,
            gpc_signal_detected: c.gpc_signal_detected,
            gpc_applied: c.gpc_applied,
            locale: c.locale,
            policy_version: c.policy_version,
            updated_at: c.updated_at,
            expires_at: c.expires_at,
            ttl_days: c.ttl_days,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ConsentResponse {
    pub consent: ConsentStatusDto,
}

#[derive(Debug, Deserialize)]
pub struct UpdateConsentRequest {
    #[serde(default)]
    pub preferences: bool,
    #[serde(default)]
    pub external_media: bool,
    #[serde(default)]
    pub locale: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ConsentRecordDto {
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

impl From<ConsentRecord> for ConsentRecordDto {
    fn from(r: ConsentRecord) -> Self {
        Self {
            subject_key: r.subject_key,
            necessary: r.necessary,
            preferences: r.preferences,
            external_media: r.external_media,
            gpc_applied: r.gpc_applied,
            locale: r.locale,
            policy_version: r.policy_version,
            updated_at: r.updated_at,
            expires_at: r.expires_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarProfileDto {
    pub id: String,
    pub google_sub: String,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub oauth_avatar_url: Option<String>,
    pub custom_avatar_id: Option<String>,
    pub custom_avatar_url: Option<String>,
    pub custom_avatar_content_type: Option<String>,
    pub custom_avatar_size_bytes: Option<usize>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<DsarProfileView> for DsarProfileDto {
    fn from(p: DsarProfileView) -> Self {
        Self {
            id: p.id.into_string(),
            google_sub: p.google_sub,
            email: p.email,
            name: p.name,
            avatar_url: p.avatar_url,
            oauth_avatar_url: p.oauth_avatar_url,
            custom_avatar_id: p.custom_avatar_id.map(IntoString::into_string),
            custom_avatar_url: p.custom_avatar_url,
            custom_avatar_content_type: p.custom_avatar_content_type,
            custom_avatar_size_bytes: p.custom_avatar_size_bytes,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarGroupMembershipDto {
    pub group_id: String,
    pub group_name: String,
    pub currency: String,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims: bool,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub contact_email: Option<String>,
    pub group_avatar_id: Option<String>,
    pub group_avatar_url: Option<String>,
    pub group_avatar_content_type: Option<String>,
    pub group_avatar_size_bytes: Option<usize>,
    pub group_created_at: DateTime<Utc>,
}

impl From<DsarGroupMembershipView> for DsarGroupMembershipDto {
    fn from(g: DsarGroupMembershipView) -> Self {
        Self {
            group_id: g.group_id.into_string(),
            group_name: g.group_name,
            currency: g.currency,
            is_creator: g.is_creator,
            is_admin: g.is_admin,
            reveal_own_claims: g.reveal_own_claims,
            subgroup_id: g.subgroup_id.map(IntoString::into_string),
            subgroup_name: g.subgroup_name,
            contact_email: g.contact_email,
            group_avatar_id: g.group_avatar_id.map(IntoString::into_string),
            group_avatar_url: g.group_avatar_url,
            group_avatar_content_type: g.group_avatar_content_type,
            group_avatar_size_bytes: g.group_avatar_size_bytes,
            group_created_at: g.group_created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarManagedPersonDto {
    pub group_id: String,
    pub group_name: String,
    pub person: ManagedPersonDto,
}

impl From<DsarManagedPersonView> for DsarManagedPersonDto {
    fn from(mp: DsarManagedPersonView) -> Self {
        Self {
            group_id: mp.group_id.into_string(),
            group_name: mp.group_name,
            person: ManagedPersonDto::from(mp.person),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarSubgroupDto {
    pub group_id: String,
    pub group_name: String,
    pub subgroup: SubgroupDto,
}

impl From<DsarSubgroupView> for DsarSubgroupDto {
    fn from(sg: DsarSubgroupView) -> Self {
        Self {
            group_id: sg.group_id.into_string(),
            group_name: sg.group_name,
            subgroup: SubgroupDto::from(sg.subgroup),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarBudgetPlanDto {
    pub group_id: String,
    pub total_budget_cents: Option<u64>,
    pub subgroup_budgets: BTreeMap<String, u64>,
    pub updated_at: DateTime<Utc>,
}

impl From<BudgetPlan> for DsarBudgetPlanDto {
    fn from(b: BudgetPlan) -> Self {
        Self {
            group_id: b.group_id.into_string(),
            total_budget_cents: b.total_budget_cents,
            subgroup_budgets: b
                .subgroup_budgets
                .into_iter()
                .map(|(k, v)| (k.into_string(), v))
                .collect(),
            updated_at: b.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ExportedSessionDto {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl From<ExportedSessionView> for ExportedSessionDto {
    fn from(s: ExportedSessionView) -> Self {
        Self {
            created_at: s.created_at,
            expires_at: s.expires_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DsarExportDto {
    pub exported_at: DateTime<Utc>,
    pub policy_version: String,
    pub profile: DsarProfileDto,
    pub consent: Option<ConsentRecordDto>,
    pub active_sessions: Vec<ExportedSessionDto>,
    pub mail_preferences: MailPreferencesDto,
    pub mail_activity: Vec<MailActivityDto>,
    pub groups: Vec<DsarGroupMembershipDto>,
    pub my_wishes: Vec<RecipientPresentDto>,
    pub my_claims: Vec<BuyingPresentDto>,
    pub my_budgets: Vec<DsarBudgetPlanDto>,
    pub created_managed_persons: Vec<DsarManagedPersonDto>,
    pub created_subgroups: Vec<DsarSubgroupDto>,
}

impl From<DsarExportView> for DsarExportDto {
    fn from(e: DsarExportView) -> Self {
        Self {
            exported_at: e.exported_at,
            policy_version: e.policy_version,
            profile: DsarProfileDto::from(e.profile),
            consent: e.consent.map(ConsentRecordDto::from),
            active_sessions: e
                .active_sessions
                .into_iter()
                .map(ExportedSessionDto::from)
                .collect(),
            mail_preferences: MailPreferencesDto::from(e.mail_preferences),
            mail_activity: e
                .mail_activity
                .into_iter()
                .map(MailActivityDto::from)
                .collect(),
            groups: e
                .groups
                .into_iter()
                .map(DsarGroupMembershipDto::from)
                .collect(),
            my_wishes: e
                .my_wishes
                .into_iter()
                .map(RecipientPresentDto::from)
                .collect(),
            my_claims: e
                .my_claims
                .into_iter()
                .map(BuyingPresentDto::from)
                .collect(),
            my_budgets: e
                .my_budgets
                .into_iter()
                .map(DsarBudgetPlanDto::from)
                .collect(),
            created_managed_persons: e
                .created_managed_persons
                .into_iter()
                .map(DsarManagedPersonDto::from)
                .collect(),
            created_subgroups: e
                .created_subgroups
                .into_iter()
                .map(DsarSubgroupDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EraseAccountRequest {
    pub confirm: String,
}

#[derive(Debug, Serialize)]
pub struct AccountErasureResultDto {
    pub erased_user_id: String,
    pub sessions_revoked: usize,
    pub claims_released: usize,
    pub presents_deleted: usize,
    pub groups_left: usize,
    pub groups_deleted: usize,
    pub budgets_deleted: usize,
    pub consents_deleted: usize,
    pub mail_preferences_deleted: bool,
    pub mail_activity_deleted: bool,
    pub avatars_deleted: usize,
}

impl From<AccountErasureResultView> for AccountErasureResultDto {
    fn from(r: AccountErasureResultView) -> Self {
        Self {
            erased_user_id: r.erased_user_id.into_string(),
            sessions_revoked: r.sessions_revoked,
            claims_released: r.claims_released,
            presents_deleted: r.presents_deleted,
            groups_left: r.groups_left,
            groups_deleted: r.groups_deleted,
            budgets_deleted: r.budgets_deleted,
            consents_deleted: r.consents_deleted,
            mail_preferences_deleted: r.mail_preferences_deleted,
            mail_activity_deleted: r.mail_activity_deleted,
            avatars_deleted: r.avatars_deleted,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EraseAccountResponse {
    pub erased: AccountErasureResultDto,
}

#[derive(Debug, Serialize)]
pub struct MissingActionTargetDto {
    pub kind: MissingActionTargetKind,
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subgroup_name: Option<String>,
}

impl From<MissingActionTargetView> for MissingActionTargetDto {
    fn from(v: MissingActionTargetView) -> Self {
        Self {
            kind: v.kind,
            id: v.id,
            name: v.name,
            subgroup_name: v.subgroup_name,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MissingActionDto {
    pub kind: MissingActionKind,
    pub severity: MissingActionSeverity,
    pub suggested_tab: StatusActionTab,
    pub count: usize,
    pub title: String,
    pub description: String,
    pub affected_targets: Vec<MissingActionTargetDto>,
}

impl From<MissingActionView> for MissingActionDto {
    fn from(v: MissingActionView) -> Self {
        Self {
            kind: v.kind,
            severity: v.severity,
            suggested_tab: v.suggested_tab,
            count: v.count,
            title: v.title,
            description: v.description,
            affected_targets: v
                .affected_targets
                .into_iter()
                .map(MissingActionTargetDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MemberStatusDto {
    pub id: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub subgroup_id: Option<String>,
    pub is_admin: bool,
    pub is_creator: bool,
    pub is_viewer: bool,
    pub wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub has_wishes: bool,
}

impl From<MemberStatusView> for MemberStatusDto {
    fn from(v: MemberStatusView) -> Self {
        Self {
            id: v.id.to_string(),
            name: v.name,
            avatar_url: v.avatar_url,
            subgroup_id: v.subgroup_id.map(|id| id.to_string()),
            is_admin: v.is_admin,
            is_creator: v.is_creator,
            is_viewer: v.is_viewer,
            wish_count: v.wish_count,
            priced_wish_count: v.priced_wish_count,
            unpriced_wish_count: v.unpriced_wish_count,
            has_wishes: v.has_wishes,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ManagedPersonStatusDto {
    pub id: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub is_minor: bool,
    pub subgroup_id: Option<String>,
    pub wish_count: usize,
    pub priced_wish_count: usize,
    pub unpriced_wish_count: usize,
    pub has_wishes: bool,
}

impl From<ManagedPersonStatusView> for ManagedPersonStatusDto {
    fn from(v: ManagedPersonStatusView) -> Self {
        Self {
            id: v.id.to_string(),
            name: v.name,
            avatar_url: v.avatar_url,
            is_minor: v.is_minor,
            subgroup_id: v.subgroup_id.map(|id| id.to_string()),
            wish_count: v.wish_count,
            priced_wish_count: v.priced_wish_count,
            unpriced_wish_count: v.unpriced_wish_count,
            has_wishes: v.has_wishes,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PendingMemberStatusDto {
    pub id: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub subgroup_id: Option<String>,
    pub make_admin: bool,
}

impl From<PendingMemberStatusView> for PendingMemberStatusDto {
    fn from(v: PendingMemberStatusView) -> Self {
        Self {
            id: v.id.to_string(),
            name: v.name,
            avatar_url: v.avatar_url,
            subgroup_id: v.subgroup_id.map(|id| id.to_string()),
            make_admin: v.make_admin,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SubgroupStatusDto {
    pub id: String,
    pub name: String,
    pub description: String,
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
    pub members: Vec<MemberStatusDto>,
    pub managed_persons: Vec<ManagedPersonStatusDto>,
    pub pending_members: Vec<PendingMemberStatusDto>,
}

impl From<SubgroupStatusView> for SubgroupStatusDto {
    fn from(v: SubgroupStatusView) -> Self {
        Self {
            id: v.id.into_string(),
            name: v.name,
            description: v.description,
            avatar_url: v.avatar_url,
            is_viewer_subgroup: v.is_viewer_subgroup,
            member_count: v.member_count,
            managed_person_count: v.managed_person_count,
            active_people_count: v.active_people_count,
            pending_member_count: v.pending_member_count,
            active_people_with_wishes_count: v.active_people_with_wishes_count,
            active_people_without_wishes_count: v.active_people_without_wishes_count,
            wishlist_readiness_percent: v.wishlist_readiness_percent,
            member_wish_count: v.member_wish_count,
            managed_person_wish_count: v.managed_person_wish_count,
            shared_wish_count: v.shared_wish_count,
            total_wish_count: v.total_wish_count,
            priced_wish_count: v.priced_wish_count,
            unpriced_wish_count: v.unpriced_wish_count,
            price_coverage_percent: v.price_coverage_percent,
            wishlist_total_value_cents: v.wishlist_total_value_cents,
            wishlist_average_value_cents: v.wishlist_average_value_cents,
            is_empty: v.is_empty,
            has_wishes: v.has_wishes,
            members: v.members.into_iter().map(MemberStatusDto::from).collect(),
            managed_persons: v
                .managed_persons
                .into_iter()
                .map(ManagedPersonStatusDto::from)
                .collect(),
            pending_members: v
                .pending_members
                .into_iter()
                .map(PendingMemberStatusDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct UnassignedStatusDto {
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
    pub members: Vec<MemberStatusDto>,
    pub managed_persons: Vec<ManagedPersonStatusDto>,
    pub pending_members: Vec<PendingMemberStatusDto>,
}

impl From<UnassignedStatusView> for UnassignedStatusDto {
    fn from(v: UnassignedStatusView) -> Self {
        Self {
            member_count: v.member_count,
            managed_person_count: v.managed_person_count,
            active_people_count: v.active_people_count,
            pending_member_count: v.pending_member_count,
            active_people_with_wishes_count: v.active_people_with_wishes_count,
            active_people_without_wishes_count: v.active_people_without_wishes_count,
            wishlist_readiness_percent: v.wishlist_readiness_percent,
            member_wish_count: v.member_wish_count,
            managed_person_wish_count: v.managed_person_wish_count,
            shared_wish_count: v.shared_wish_count,
            total_wish_count: v.total_wish_count,
            priced_wish_count: v.priced_wish_count,
            unpriced_wish_count: v.unpriced_wish_count,
            price_coverage_percent: v.price_coverage_percent,
            wishlist_total_value_cents: v.wishlist_total_value_cents,
            wishlist_average_value_cents: v.wishlist_average_value_cents,
            members: v.members.into_iter().map(MemberStatusDto::from).collect(),
            managed_persons: v
                .managed_persons
                .into_iter()
                .map(ManagedPersonStatusDto::from)
                .collect(),
            pending_members: v
                .pending_members
                .into_iter()
                .map(PendingMemberStatusDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupStatusTotalsDto {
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

impl From<GroupStatusTotalsView> for GroupStatusTotalsDto {
    fn from(v: GroupStatusTotalsView) -> Self {
        Self {
            member_count: v.member_count,
            managed_person_count: v.managed_person_count,
            active_people_count: v.active_people_count,
            pending_member_count: v.pending_member_count,
            subgroup_count: v.subgroup_count,
            empty_subgroup_count: v.empty_subgroup_count,
            subgroups_without_wishes_count: v.subgroups_without_wishes_count,
            assigned_active_people_count: v.assigned_active_people_count,
            unassigned_active_people_count: v.unassigned_active_people_count,
            active_people_with_wishes_count: v.active_people_with_wishes_count,
            active_people_without_wishes_count: v.active_people_without_wishes_count,
            wishlist_readiness_percent: v.wishlist_readiness_percent,
            invite_acceptance_percent: v.invite_acceptance_percent,
            subgroup_assignment_percent: v.subgroup_assignment_percent,
            member_wish_count: v.member_wish_count,
            managed_person_wish_count: v.managed_person_wish_count,
            shared_wish_count: v.shared_wish_count,
            total_wish_count: v.total_wish_count,
            priced_wish_count: v.priced_wish_count,
            unpriced_wish_count: v.unpriced_wish_count,
            price_coverage_percent: v.price_coverage_percent,
            wishlist_total_value_cents: v.wishlist_total_value_cents,
            wishlist_average_value_cents: v.wishlist_average_value_cents,
            wishlist_min_price_cents: v.wishlist_min_price_cents,
            wishlist_max_price_cents: v.wishlist_max_price_cents,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CoordinationOverviewDto {
    pub visibility: CoordinationVisibility,
    pub min_aggregate_threshold: usize,
    pub eligible_wish_count: usize,
    pub shielded_own_wish_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_wish_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unclaimed_wish_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<u8>,
}

impl From<CoordinationOverviewView> for CoordinationOverviewDto {
    fn from(v: CoordinationOverviewView) -> Self {
        Self {
            visibility: v.visibility,
            min_aggregate_threshold: v.min_aggregate_threshold,
            eligible_wish_count: v.eligible_wish_count,
            shielded_own_wish_count: v.shielded_own_wish_count,
            claimed_wish_count: v.claimed_wish_count,
            unclaimed_wish_count: v.unclaimed_wish_count,
            coverage_percent: v.coverage_percent,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupStatusDto {
    pub group_id: String,
    pub group_name: String,
    pub group_description: String,
    pub currency: String,
    pub viewer_is_admin: bool,
    pub viewer_is_creator: bool,
    pub totals: GroupStatusTotalsDto,
    pub coordination: CoordinationOverviewDto,
    pub subgroups: Vec<SubgroupStatusDto>,
    pub unassigned: UnassignedStatusDto,
    pub missing_actions: Vec<MissingActionDto>,
    pub missing_action_count: usize,
    pub high_priority_action_count: usize,
}

impl From<GroupStatusView> for GroupStatusDto {
    fn from(v: GroupStatusView) -> Self {
        Self {
            group_id: v.group_id.into_string(),
            group_name: v.group_name,
            group_description: v.group_description,
            currency: v.currency,
            viewer_is_admin: v.viewer_is_admin,
            viewer_is_creator: v.viewer_is_creator,
            totals: GroupStatusTotalsDto::from(v.totals),
            coordination: CoordinationOverviewDto::from(v.coordination),
            subgroups: v
                .subgroups
                .into_iter()
                .map(SubgroupStatusDto::from)
                .collect(),
            unassigned: UnassignedStatusDto::from(v.unassigned),
            missing_actions: v
                .missing_actions
                .into_iter()
                .map(MissingActionDto::from)
                .collect(),
            missing_action_count: v.missing_action_count,
            high_priority_action_count: v.high_priority_action_count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupStatusResponse {
    pub status: GroupStatusDto,
}

/* ==========================================================================
   Global & Faceted Search DTOs (Wire-Level Surprise Shield Omission)
   ========================================================================== */

pub const SEARCH_MAX_RAW_QUERY_STRING_BYTES: usize = 4096;

#[derive(Debug, Default)]
pub struct GlobalSearchQueryParams {
    pub q: Option<String>,
    pub entity: Option<String>,
    pub group_id: Option<String>,
    pub status: Option<String>,
    pub has_price: Option<String>,
    pub min_price_cents: Option<String>,
    pub max_price_cents: Option<String>,
    pub group_by: Option<String>,
    pub sort: Option<String>,
    pub limit: Option<String>,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly decodes `application/x-www-form-urlencoded` bytes (`+` -> space, `%XX` -> byte),
/// rejecting truncated/non-hex `%` escapes and invalid UTF-8 sequences with HTTP 400.
fn strict_form_decode(raw: &str) -> Result<String, DomainError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(DomainError::ValidationError(
                        "malformed percent-encoding in search query".to_owned(),
                    ));
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                    DomainError::ValidationError(
                        "malformed percent-encoding in search query".to_owned(),
                    )
                })?;
                let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                    DomainError::ValidationError(
                        "malformed percent-encoding in search query".to_owned(),
                    )
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        DomainError::ValidationError("invalid UTF-8 in search query parameter".to_owned())
    })
}

impl GlobalSearchQueryParams {
    /// Parses a raw URL query string into `GlobalSearchQueryParams`, returning uniform
    /// JSON `DomainError::ValidationError` instead of Axum plain-text `QueryRejection`.
    /// - Rejects malformed percent-escapes (`%ZZ`, truncated `%2`) and invalid UTF-8 (`%FF`).
    /// - Rejects unknown query parameters (preventing silent filter typos like `entities=`).
    /// - Merges repeated `entity` keys cleanly while rejecting duplicate single-valued keys.
    pub fn from_raw_query_string(raw_qs: Option<&str>) -> Result<Self, DomainError> {
        let Some(qs) = raw_qs else {
            return Ok(Self::default());
        };
        if qs.len() > SEARCH_MAX_RAW_QUERY_STRING_BYTES {
            return Err(DomainError::ValidationError(
                "search query string exceeds maximum allowed length".to_owned(),
            ));
        }

        let mut params = Self::default();
        let mut entity_parts: Vec<String> = Vec::new();
        let mut saw_entity_param = false;
        let mut saw_empty_entity = false;
        let set_unique =
            |slot: &mut Option<String>, val: String, name: &str| -> Result<(), DomainError> {
                if slot.is_some() {
                    return Err(DomainError::ValidationError(format!(
                        "duplicate query parameter '{name}'"
                    )));
                }
                *slot = Some(val);
                Ok(())
            };

        for segment in qs.split('&') {
            if segment.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = match segment.split_once('=') {
                Some((k, v)) => (k, v),
                None => (segment, ""),
            };
            let key = strict_form_decode(raw_key)?;
            let val = strict_form_decode(raw_val)?;
            match key.as_str() {
                "q" => set_unique(&mut params.q, val, "q")?,
                "entity" => {
                    saw_entity_param = true;
                    if val.trim().is_empty() {
                        saw_empty_entity = true;
                    } else {
                        for item in val.split(',') {
                            let trimmed = item.trim();
                            if trimmed.is_empty() {
                                return Err(DomainError::ValidationError(
                                    "entity filter contains an empty item".to_owned(),
                                ));
                            }
                            let lower = trimmed.to_ascii_lowercase();
                            if !entity_parts.iter().any(|existing| existing == &lower) {
                                entity_parts.push(lower);
                            }
                        }
                    }
                }
                "group_id" => set_unique(&mut params.group_id, val, "group_id")?,
                "status" => set_unique(&mut params.status, val, "status")?,
                "has_price" => set_unique(&mut params.has_price, val, "has_price")?,
                "min_price_cents" => {
                    set_unique(&mut params.min_price_cents, val, "min_price_cents")?
                }
                "max_price_cents" => {
                    set_unique(&mut params.max_price_cents, val, "max_price_cents")?
                }
                "group_by" => set_unique(&mut params.group_by, val, "group_by")?,
                "sort" => set_unique(&mut params.sort, val, "sort")?,
                "limit" => set_unique(&mut params.limit, val, "limit")?,
                _ => {
                    return Err(DomainError::ValidationError(
                        "unknown search query parameter".to_owned(),
                    ));
                }
            }
        }
        if saw_empty_entity && !entity_parts.is_empty() {
            return Err(DomainError::ValidationError(
                "entity filter contains an empty item".to_owned(),
            ));
        }
        if saw_entity_param && !entity_parts.is_empty() {
            params.entity = Some(entity_parts.join(","));
        }
        Ok(params)
    }

    pub fn into_domain_query(self) -> Result<SearchQuery, DomainError> {
        parse_search_query(RawSearchQuery {
            q: self.q,
            entity: self.entity,
            group_id: self.group_id,
            status: self.status,
            has_price: self.has_price,
            min_price_cents: self.min_price_cents,
            max_price_cents: self.max_price_cents,
            group_by: self.group_by,
            sort: self.sort,
            limit: self.limit,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct SearchNavigationDto {
    pub group_id: String,
    pub tab: SearchNavigationTab,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present_id: Option<String>,
}

impl From<SearchNavigationView> for SearchNavigationDto {
    fn from(v: SearchNavigationView) -> Self {
        Self {
            group_id: v.group_id.into_string(),
            tab: v.tab,
            target_kind: v.target_kind,
            target_id: v.target_id,
            present_id: v.present_id,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct FamilyAvatarDto {
    pub name: String,
    pub avatar_url: Option<String>,
    pub kind: String,
}

#[derive(Debug, Serialize)]
pub struct SearchResultItemDto {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub family_avatars: Vec<FamilyAvatarDto>,
    pub result_key: String,
    pub entity_kind: SearchEntityKind,
    pub id: String,
    pub group_id: String,
    pub group_name: String,
    pub currency: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_source: Option<AvatarSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subgroup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subgroup_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_minor: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_admin: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_pending: Option<bool>,
    /// Wire-level Surprise Shield: strictly omitted on `my_wish`, `group`, `person`, `subgroup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_status: Option<SearchClaimStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by_me: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purchased: Option<bool>,
    pub score: u32,
    pub matched_fields: Vec<SearchMatchedField>,
    pub updated_at: DateTime<Utc>,
    pub navigation: SearchNavigationDto,
}

impl From<SearchResultItemView> for SearchResultItemDto {
    fn from(v: SearchResultItemView) -> Self {
        Self {
            family_avatars: v.family_avatars
                .into_iter()
                .map(|person| FamilyAvatarDto {
                    name: person.name,
                    avatar_url: person.avatar_url,
                    kind: person.kind,
                })
                .collect(),
            result_key: v.result_key,
            entity_kind: v.entity_kind,
            id: v.id,
            group_id: v.group_id.into_string(),
            group_name: v.group_name,
            currency: v.currency,
            title: v.title,
            subtitle: v.subtitle,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
            avatar_url: v.avatar_url,
            avatar_source: v.avatar_source,
            price_cents: v.price_cents,
            target_kind: v.target_kind,
            target_id: v.target_id,
            target_name: v.target_name,
            subgroup_id: v.subgroup_id,
            subgroup_name: v.subgroup_name,
            is_minor: v.is_minor,
            is_admin: v.is_admin,
            is_pending: v.is_pending,
            claim_status: v.claim_status,
            claimed_by_id: v.claimed_by_id.map(IntoString::into_string),
            claimed_by_name: v.claimed_by_name,
            claimed_by_me: v.claimed_by_me,
            purchased: v.purchased,
            score: v.score,
            matched_fields: v.matched_fields,
            updated_at: v.updated_at,
            navigation: SearchNavigationDto::from(v.navigation),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchResultGroupDto {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_kind: Option<SearchEntityKind>,
    pub total_matches: usize,
    pub returned_count: usize,
    pub item_indices: Vec<usize>,
}

impl From<SearchResultGroupView> for SearchResultGroupDto {
    fn from(v: SearchResultGroupView) -> Self {
        Self {
            key: v.key,
            label: v.label,
            group_id: v.group_id.map(IntoString::into_string),
            entity_kind: v.entity_kind,
            total_matches: v.total_matches,
            returned_count: v.returned_count,
            item_indices: v.item_indices,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchEntityFacetDto {
    pub entity_kind: SearchEntityKind,
    pub count: usize,
}

impl From<SearchEntityFacetView> for SearchEntityFacetDto {
    fn from(v: SearchEntityFacetView) -> Self {
        Self {
            entity_kind: v.entity_kind,
            count: v.count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchGroupFacetDto {
    pub group_id: String,
    pub group_name: String,
    pub currency: String,
    pub count: usize,
}

impl From<SearchGroupFacetView> for SearchGroupFacetDto {
    fn from(v: SearchGroupFacetView) -> Self {
        Self {
            group_id: v.group_id.into_string(),
            group_name: v.group_name,
            currency: v.currency,
            count: v.count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchStatusFacetDto {
    pub status: SearchClaimStatus,
    pub count: usize,
}

impl From<SearchStatusFacetView> for SearchStatusFacetDto {
    fn from(v: SearchStatusFacetView) -> Self {
        Self {
            status: v.status,
            count: v.count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchPriceBucketFacetDto {
    pub bucket: SearchPriceBucket,
    pub min_cents: Option<u64>,
    pub max_cents: Option<u64>,
    pub count: usize,
}

impl From<SearchPriceBucketFacetView> for SearchPriceBucketFacetDto {
    fn from(v: SearchPriceBucketFacetView) -> Self {
        Self {
            bucket: v.bucket,
            min_cents: v.min_cents,
            max_cents: v.max_cents,
            count: v.count,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchFacetsDto {
    pub by_entity: Vec<SearchEntityFacetDto>,
    pub by_group: Vec<SearchGroupFacetDto>,
    pub by_status: Vec<SearchStatusFacetDto>,
    pub price_buckets: Vec<SearchPriceBucketFacetDto>,
}

impl From<SearchFacetsView> for SearchFacetsDto {
    fn from(v: SearchFacetsView) -> Self {
        Self {
            by_entity: v
                .by_entity
                .into_iter()
                .map(SearchEntityFacetDto::from)
                .collect(),
            by_group: v
                .by_group
                .into_iter()
                .map(SearchGroupFacetDto::from)
                .collect(),
            by_status: v
                .by_status
                .into_iter()
                .map(SearchStatusFacetDto::from)
                .collect(),
            price_buckets: v
                .price_buckets
                .into_iter()
                .map(SearchPriceBucketFacetDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SearchAppliedFiltersDto {
    pub entities: Vec<SearchEntityKind>,
    pub group_id: Option<String>,
    pub status: SearchStatusFilter,
    pub has_price: Option<bool>,
    pub min_price_cents: Option<u64>,
    pub max_price_cents: Option<u64>,
    pub group_by: SearchGroupBy,
    pub sort: SearchSort,
    pub limit: usize,
}

impl From<SearchAppliedFiltersView> for SearchAppliedFiltersDto {
    fn from(v: SearchAppliedFiltersView) -> Self {
        Self {
            entities: v.entities,
            group_id: v.group_id.map(IntoString::into_string),
            status: v.status,
            has_price: v.has_price,
            min_price_cents: v.min_price_cents,
            max_price_cents: v.max_price_cents,
            group_by: v.group_by,
            sort: v.sort,
            limit: v.limit,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GlobalSearchResponseDto {
    pub query: String,
    pub applied_filters: SearchAppliedFiltersDto,
    pub total_matches: usize,
    pub truncated: bool,
    pub results: Vec<SearchResultItemDto>,
    pub groups: Vec<SearchResultGroupDto>,
    pub facets: SearchFacetsDto,
}

impl From<GlobalSearchView> for GlobalSearchResponseDto {
    fn from(v: GlobalSearchView) -> Self {
        Self {
            query: v.query,
            applied_filters: SearchAppliedFiltersDto::from(v.applied_filters),
            total_matches: v.total_matches,
            truncated: v.truncated,
            results: v
                .results
                .into_iter()
                .map(SearchResultItemDto::from)
                .collect(),
            groups: v
                .groups
                .into_iter()
                .map(SearchResultGroupDto::from)
                .collect(),
            facets: SearchFacetsDto::from(v.facets),
        }
    }
}

/* ==========================================================================
   Group Export / Import DTOs (PR #21)
   ========================================================================== */

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportNewGroupRequest {
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub group_description: Option<String>,
    #[serde(default)]
    pub group_currency: Option<String>,
    #[serde(default)]
    pub unregistered_member_strategy: UnregisteredMemberStrategy,
    #[serde(default)]
    pub dry_run: bool,
    pub data: GroupExportDocument,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportExistingGroupRequest {
    pub strategy: ImportStrategy,
    #[serde(default)]
    pub metadata_mode: Option<MetadataUpdateMode>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub group_description: Option<String>,
    #[serde(default)]
    pub group_currency: Option<String>,
    #[serde(default)]
    pub unregistered_member_strategy: UnregisteredMemberStrategy,
    #[serde(default)]
    pub confirm_group_name: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    pub data: GroupExportDocument,
}

#[derive(Debug, Serialize)]
pub struct ImportWarningDto {
    pub code: ImportWarningCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

impl From<ImportWarning> for ImportWarningDto {
    fn from(w: ImportWarning) -> Self {
        Self {
            code: w.code,
            message: w.message,
            subject: w.subject,
            count: w.count,
        }
    }
}

/// Public summary of a group import operation.
///
/// PRIVACY INVARIANT (matches `GroupDeleteResultDto`): structurally omits all claim, buyer,
/// purchase, and private budget counts so neither Merge nor Wipe leaks other members' private
/// planning data.
#[derive(Debug, Serialize)]
pub struct GroupImportSummaryDto {
    pub target_mode: String,
    pub strategy: Option<String>,
    pub group_name: String,
    pub subgroups_created: usize,
    pub subgroups_matched: usize,
    pub members_added: usize,
    pub members_existing: usize,
    pub members_imported_as_pending: usize,
    pub members_imported_as_managed_persons: usize,
    pub pending_members_created: usize,
    pub pending_members_existing: usize,
    pub managed_persons_created: usize,
    pub managed_persons_matched: usize,
    pub presents_created: usize,
    pub presents_skipped_duplicate: usize,
    pub presents_skipped_unregistered: usize,
    pub wiped_presents: usize,
    pub wiped_subgroups: usize,
    pub wiped_managed_persons: usize,
    pub wiped_pending_members: usize,
    pub wiped_members_removed: usize,
    pub wiped_avatars: usize,
}

impl From<GroupImportSummary> for GroupImportSummaryDto {
    fn from(s: GroupImportSummary) -> Self {
        Self {
            target_mode: s.target_mode,
            strategy: s.strategy,
            group_name: s.group_name,
            subgroups_created: s.subgroups_created,
            subgroups_matched: s.subgroups_matched,
            members_added: s.members_added,
            members_existing: s.members_existing,
            members_imported_as_pending: s.members_imported_as_pending,
            members_imported_as_managed_persons: s.members_imported_as_managed_persons,
            pending_members_created: s.pending_members_created,
            pending_members_existing: s.pending_members_existing,
            managed_persons_created: s.managed_persons_created,
            managed_persons_matched: s.managed_persons_matched,
            presents_created: s.presents_created,
            presents_skipped_duplicate: s.presents_skipped_duplicate,
            presents_skipped_unregistered: s.presents_skipped_unregistered,
            wiped_presents: s.wiped_presents,
            wiped_subgroups: s.wiped_subgroups,
            wiped_managed_persons: s.wiped_managed_persons,
            wiped_pending_members: s.wiped_pending_members,
            wiped_members_removed: s.wiped_members_removed,
            wiped_avatars: s.wiped_avatars,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ImportGroupResponse {
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupDetailDto>,
    pub summary: GroupImportSummaryDto,
    pub warnings: Vec<ImportWarningDto>,
}

impl From<GroupImportResult> for ImportGroupResponse {
    fn from(r: GroupImportResult) -> Self {
        Self {
            dry_run: r.dry_run,
            group: r.group.map(GroupDetailDto::from),
            summary: GroupImportSummaryDto::from(r.summary),
            warnings: r.warnings.into_iter().map(ImportWarningDto::from).collect(),
        }
    }
}

trait IntoString {
    fn into_string(self) -> String;
}

impl<T: ToString> IntoString for T {
    fn into_string(self) -> String {
        self.to_string()
    }
}
