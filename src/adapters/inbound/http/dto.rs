use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::sanitize_deploy_repo_url;
use crate::domain::entities::{ExtractedPresentMetadata, User};
use crate::domain::views::{
    BuyingPresentView, GroupDetailView, GroupPresentView, GroupSummaryView, MemberSummaryView,
    MemberWishlistView, RecipientPresentView,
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

impl From<MemberSummaryView> for UserDto {
    fn from(m: MemberSummaryView) -> Self {
        Self {
            id: m.id.into_string(),
            email: m.email,
            name: m.name,
            avatar_url: m.avatar_url,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JoinGroupRequest {
    pub invite_code: String,
}

#[derive(Debug, Serialize)]
pub struct GroupSummaryDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub invite_code: String,
    pub created_by: String,
    pub member_count: usize,
    pub created_at: DateTime<Utc>,
}

impl From<GroupSummaryView> for GroupSummaryDto {
    fn from(g: GroupSummaryView) -> Self {
        Self {
            id: g.id.into_string(),
            name: g.name,
            description: g.description,
            invite_code: g.invite_code.into_string(),
            created_by: g.created_by.into_string(),
            member_count: g.member_count,
            created_at: g.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GroupDetailDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub invite_code: String,
    pub created_by: String,
    pub member_count: usize,
    pub members: Vec<UserDto>,
    pub created_at: DateTime<Utc>,
}

impl From<GroupDetailView> for GroupDetailDto {
    fn from(g: GroupDetailView) -> Self {
        Self {
            id: g.id.into_string(),
            name: g.name,
            description: g.description,
            invite_code: g.invite_code.into_string(),
            created_by: g.created_by.into_string(),
            member_count: g.member_count,
            members: g.members.into_iter().map(UserDto::from).collect(),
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
}

impl From<ExtractedPresentMetadata> for ExtractUrlResponse {
    fn from(m: ExtractedPresentMetadata) -> Self {
        Self {
            url: m.url,
            name: m.name,
            description: m.description,
            image_url: m.image_url,
            site_name: m.site_name,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpsertPresentRequest {
    pub name: String,
    pub description: String,
    pub url: String,
    #[serde(default)]
    pub image_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MarkPurchasedRequest {
    pub purchased: bool,
}

/// Strictly blind HTTP DTO for a recipient viewing their own present.
/// Contains ZERO claim, buyer, or purchase fields.
#[derive(Debug, Serialize)]
pub struct RecipientPresentDto {
    pub id: String,
    pub group_id: String,
    pub recipient_id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<RecipientPresentView> for RecipientPresentDto {
    fn from(v: RecipientPresentView) -> Self {
        Self {
            id: v.id.into_string(),
            group_id: v.group_id.into_string(),
            recipient_id: v.recipient_id.into_string(),
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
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
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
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
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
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
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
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
            name: v.name,
            description: v.description,
            url: v.url,
            image_url: v.image_url,
            purchased: v.purchased,
            claimed_at: v.claimed_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MemberWishlistDto {
    pub user: UserDto,
    pub presents: Vec<GroupPresentDto>,
}

impl From<MemberWishlistView> for MemberWishlistDto {
    fn from(v: MemberWishlistView) -> Self {
        Self {
            user: UserDto::from(v.user),
            presents: v.presents.into_iter().map(GroupPresentDto::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RecipientWishlistResponse {
    pub presents: Vec<RecipientPresentDto>,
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
    pub members: Vec<MemberWishlistDto>,
}

#[derive(Debug, Serialize)]
pub struct BuyingListResponse {
    pub presents: Vec<BuyingPresentDto>,
}

trait IntoString {
    fn into_string(self) -> String;
}

impl<T: ToString> IntoString for T {
    fn into_string(self) -> String {
        self.to_string()
    }
}
