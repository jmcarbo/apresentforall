pub mod csrf;
pub mod dto;
pub mod error;
pub mod extractors;
pub mod handlers;

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::header::{HeaderName, HeaderValue};
use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

use crate::adapters::inbound::http::csrf::{OriginTuple, csrf_protect};
use crate::adapters::inbound::http::dto::FlyDeployInfoDto;
use crate::adapters::inbound::http::error::ApiErrorBody;
use crate::adapters::inbound::http::handlers::{
    auth, avatars, budgets, compliance, deploy, group_transfer, groups, health, mail, presents,
    search,
};
use crate::application::auth_service::AuthService;
use crate::application::avatar_service::AvatarService;
use crate::application::budget_service::BudgetService;
use crate::application::compliance_service::ComplianceService;
use crate::application::group_service::GroupService;
use crate::application::group_status_service::GroupStatusService;
use crate::application::group_transfer_service::GroupTransferService;
use crate::application::mail_service::MailService;
use crate::application::metadata_service::MetadataService;
use crate::application::present_service::PresentService;
use crate::application::search_service::SearchService;
use crate::domain::avatar::MAX_AVATAR_BYTES;
use crate::domain::rules::ClaimAction;

const CONTENT_SECURITY_POLICY_PROD: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const CONTENT_SECURITY_POLICY_DEV: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https: http:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const PERMISSIONS_POLICY: &str =
    "camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()";

#[derive(Clone)]
pub struct AppState {
    pub auth_service: Arc<AuthService>,
    pub avatar_service: Arc<AvatarService>,
    pub group_service: Arc<GroupService>,
    pub group_status_service: Arc<GroupStatusService>,
    pub group_transfer_service: Arc<GroupTransferService>,
    pub present_service: Arc<PresentService>,
    pub budget_service: Arc<BudgetService>,
    pub metadata_service: Arc<MetadataService>,
    pub mail_service: Arc<MailService>,
    pub compliance_service: Arc<ComplianceService>,
    pub search_service: Arc<SearchService>,
    pub cookie_secure: bool,
    pub allow_private_scrape_urls: bool,
    pub allowed_origin: Option<OriginTuple>,
    pub fly_deploy_info: Arc<FlyDeployInfoDto>,
}

pub fn build_router(state: AppState, static_dir: PathBuf) -> Router {
    let avatar_upload_routes = Router::new()
        .route("/me/avatar", put(avatars::upload_my_avatar))
        .route(
            "/groups/{group_id}/members/{user_id}/avatar",
            put(avatars::upload_member_avatar),
        )
        .route(
            "/groups/{group_id}/pending-members/{pending_id}/avatar",
            put(avatars::upload_pending_member_avatar),
        )
        .route(
            "/groups/{group_id}/managed-persons/{person_id}/avatar",
            put(avatars::upload_managed_person_avatar),
        )
        .route(
            "/groups/{group_id}/subgroups/{subgroup_id}/avatar",
            put(avatars::upload_subgroup_avatar),
        )
        .layer(DefaultBodyLimit::max(MAX_AVATAR_BYTES));

    let resend_invite_routes = Router::new()
        .route(
            "/groups/{group_id}/pending-members/{pending_id}/resend-invite",
            post(groups::resend_pending_member_invite),
        )
        .layer(DefaultBodyLimit::max(8 * 1024));

    let pqc_export_routes = Router::new()
        .route(
            "/compliance/export-encrypted",
            post(compliance::export_my_data_encrypted),
        )
        .layer(DefaultBodyLimit::max(16 * 1024));
    // Body size (MAX_GROUP_IMPORT_BODY_BYTES = 4 MiB) is enforced inside the import handlers via
    // `axum::body::to_bytes` AFTER authz, Content-Type (415), and rate-limit (429) checks so
    // unauthorized/rate-limited callers never buffer 4 MiB into RAM.
    let group_import_routes = Router::new()
        .route("/groups/import", post(group_transfer::import_new_group))
        .route(
            "/groups/{group_id}/import",
            post(group_transfer::import_into_existing_group),
        )
        .layer(DefaultBodyLimit::disable());

    let api_routes = Router::new()
        .merge(avatar_upload_routes)
        .merge(resend_invite_routes)
        .merge(pqc_export_routes)
        .merge(group_import_routes)
        .route("/health", get(health::health))
        .route("/security/pqc", get(compliance::get_pqc_status))
        .route("/deploy/fly-info", get(deploy::fly_info))
        .route("/me", get(auth::me))
        .route("/search", get(search::global_search))
        .route("/me/avatar", delete(avatars::delete_my_avatar))
        .route("/avatars/{avatar_id}", get(avatars::get_avatar))
        .route("/groups", get(groups::list_groups).post(groups::create_group))
        .route("/groups/join", post(groups::join_group))
        .route(
            "/groups/{group_id}",
            get(groups::get_group)
                .patch(groups::update_group)
                .delete(groups::delete_group),
        )
        .route(
            "/groups/{group_id}/export",
            get(group_transfer::export_group),
        )
        .route(
            "/groups/{group_id}/status",
            get(groups::get_group_status),
        )
        .route(
            "/groups/{group_id}/delete-preview",
            get(groups::preview_delete_group),
        )
        .route("/groups/{group_id}/members", post(groups::admin_add_member))
        .route(
            "/groups/{group_id}/members/{user_id}/admin",
            put(groups::set_member_admin),
        )
        .route(
            "/groups/{group_id}/members/{user_id}/avatar",
            delete(avatars::delete_member_avatar),
        )
        .route(
            "/groups/{group_id}/pending-members/{pending_id}",
            delete(groups::remove_pending_member),
        )
        .route(
            "/groups/{group_id}/pending-members/{pending_id}/avatar",
            delete(avatars::delete_pending_member_avatar),
        )
        .route(
            "/groups/{group_id}/admin/surprise-shield",
            put(groups::set_admin_reveal_own_claims),
        )
        .route(
            "/groups/{group_id}/members/{user_id}/email",
            put(groups::update_member_email),
        )
        .route(
            "/groups/{group_id}/managed-persons",
            post(groups::add_managed_person),
        )
        .route(
            "/groups/{group_id}/managed-persons/{person_id}",
            put(groups::update_managed_person).delete(groups::delete_managed_person),
        )
        .route(
            "/groups/{group_id}/managed-persons/{person_id}/avatar",
            delete(avatars::delete_managed_person_avatar),
        )
        .route(
            "/groups/{group_id}/subgroups",
            post(groups::create_subgroup),
        )
        .route(
            "/groups/{group_id}/subgroups/assign",
            put(groups::assign_to_subgroup),
        )
        .route(
            "/groups/{group_id}/subgroups/{subgroup_id}",
            put(groups::update_subgroup).delete(groups::delete_subgroup),
        )
        .route(
            "/groups/{group_id}/subgroups/{subgroup_id}/avatar",
            delete(avatars::delete_subgroup_avatar),
        )
        .route(
            "/groups/{group_id}/my-budget",
            get(budgets::get_my_budget).put(budgets::set_my_budget),
        )
        .route("/presents/extract-url", post(presents::extract_url))
        .route(
            "/groups/{group_id}/my-wishlist",
            get(presents::get_my_wishlist),
        )
        .route("/groups/{group_id}/presents", post(presents::add_present))
        .route(
            "/groups/{group_id}/presents/{present_id}",
            put(presents::edit_present).delete(presents::delete_present),
        )
        .route(
            "/groups/{group_id}/others-wishlists",
            get(presents::get_others_wishlists),
        )
        .route("/groups/{group_id}/my-buying", get(presents::get_my_buying))
        .route(
            "/groups/{group_id}/presents/{present_id}/claim",
            post(presents::claim_present)
                .layer(Extension(ClaimAction::Solo))
                .delete(presents::unclaim_present),
        )
        .route(
            "/groups/{group_id}/presents/{present_id}/share",
            post(presents::claim_present).layer(Extension(ClaimAction::StartShared)),
        )
        .route(
            "/groups/{group_id}/presents/{present_id}/join",
            post(presents::claim_present).layer(Extension(ClaimAction::JoinShared)),
        )
        .route(
            "/groups/{group_id}/presents/{present_id}/purchase",
            post(presents::mark_purchased),
        )
        .route("/mail/status", get(mail::get_mail_status))
        .route(
            "/mail/preferences",
            get(mail::get_mail_preferences).put(mail::update_mail_preferences),
        )
        .route("/mail/activity", get(mail::list_mail_activity))
        .route("/mail/test", post(mail::send_test_email))
        .route(
            "/groups/{group_id}/mail/invite",
            post(mail::send_group_invite),
        )
        .route(
            "/groups/{group_id}/mail/shopping-list",
            post(mail::send_shopping_list),
        )
        .route(
            "/groups/{group_id}/mail/reminder",
            post(mail::send_wishlist_reminder),
        )
        .route("/compliance/legal-notice", get(compliance::get_legal_notice))
        .route(
            "/compliance/consent",
            get(compliance::get_consent).put(compliance::put_consent),
        )
        .route("/compliance/export", get(compliance::export_my_data))
        .route("/compliance/account", delete(compliance::erase_my_account))
        .fallback(api_not_found)
        .layer(middleware::from_fn_with_state(state.clone(), csrf_protect))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        ));

    let auth_routes = Router::new()
        .route("/google", get(auth::google_login))
        .route("/google/callback", get(auth::google_callback))
        .route("/logout", post(auth::logout))
        .layer(middleware::from_fn_with_state(state.clone(), csrf_protect))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        ));

    let index_file = static_dir.join("index.html");
    let static_service = ServeDir::new(static_dir).fallback(ServeFile::new(index_file));

    let cookie_secure = state.cookie_secure;
    let csp = if state.allow_private_scrape_urls {
        CONTENT_SECURITY_POLICY_DEV
    } else {
        CONTENT_SECURITY_POLICY_PROD
    };

    let router = Router::new()
        .nest("/api", api_routes)
        .nest("/auth", auth_routes)
        .fallback_service(static_service)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(csp),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static(PERMISSIONS_POLICY),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-cache"),
        ));

    if cookie_secure {
        router.layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ))
    } else {
        router
    }
}

async fn api_not_found() -> (axum::http::StatusCode, Json<ApiErrorBody>) {
    (
        axum::http::StatusCode::NOT_FOUND,
        Json(ApiErrorBody {
            error: "not_found",
            message: "API endpoint not found".to_owned(),
        }),
    )
}
