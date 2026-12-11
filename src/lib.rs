pub mod adapters;
pub mod application;
pub mod config;
pub mod domain;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;

use crate::adapters::inbound::http::csrf::OriginTuple;
use crate::adapters::inbound::http::dto::FlyDeployInfoDto;
use crate::adapters::inbound::http::{AppState, build_router};
use crate::adapters::outbound::fs::budget_repo::FileBudgetRepository;
use crate::adapters::outbound::fs::group_lock::InMemoryGroupLock;
use crate::adapters::outbound::fs::group_repo::FileGroupRepository;
use crate::adapters::outbound::fs::mail_activity_repo::FileMailActivityRepository;
use crate::adapters::outbound::fs::mail_prefs_repo::FileMailPreferencesRepository;
use crate::adapters::outbound::fs::oauth_state_repo::InMemoryOAuthStateRepository;
use crate::adapters::outbound::fs::present_repo::FilePresentRepository;
use crate::adapters::outbound::fs::session_repo::FileSessionRepository;
use crate::adapters::outbound::fs::storage::cleanup_stale_temp_files;
use crate::adapters::outbound::fs::user_repo::FileUserRepository;
use crate::adapters::outbound::mail::DisabledEmailGateway;
use crate::adapters::outbound::mail::resend::ResendEmailGateway;
use crate::adapters::outbound::oauth::google::GoogleOAuthGateway;
use crate::adapters::outbound::scraper::http_scraper::HttpUrlMetadataFetcher;
use crate::adapters::outbound::system::{SystemClock, UuidIdGenerator};
use crate::application::auth_service::AuthService;
use crate::application::budget_service::BudgetService;
use crate::application::group_service::GroupService;
use crate::application::group_status_service::GroupStatusService;
use crate::application::mail_service::MailService;
use crate::application::metadata_service::MetadataService;
use crate::application::ports::EmailGateway;
use crate::application::present_service::PresentService;
use crate::config::{AppConfig, MailProviderKind};
use crate::domain::errors::DomainError;

/// Age threshold after which orphaned `.tmp-*` crash files are safe to sweep.
pub const STALE_TEMP_FILE_MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Periodic storage maintenance interval (6 hours) to keep small persistent volumes clean.
pub const STORAGE_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMaintenanceReport {
    pub stale_temp_files_removed: usize,
    pub expired_sessions_pruned: usize,
}

pub struct AppRuntime {
    pub router: Router,
    pub auth_service: Arc<AuthService>,
}

/// Composition root returning both the Axum `Router` and service handles needed
/// for startup and periodic storage maintenance.
pub fn build_app_runtime(config: &AppConfig) -> Result<AppRuntime, DomainError> {
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let user_repo = Arc::new(FileUserRepository::new(&config.data_dir)?);
    let group_repo = Arc::new(FileGroupRepository::new(&config.data_dir)?);
    let present_repo = Arc::new(FilePresentRepository::new(&config.data_dir)?);
    let budget_repo = Arc::new(FileBudgetRepository::new(&config.data_dir)?);
    let session_repo = Arc::new(FileSessionRepository::new(&config.data_dir)?);
    let mail_prefs_repo = Arc::new(FileMailPreferencesRepository::new(&config.data_dir)?);
    let mail_activity_repo = Arc::new(FileMailActivityRepository::new(&config.data_dir)?);
    let oauth_state_repo = Arc::new(InMemoryOAuthStateRepository::new(clock.clone()));
    let group_lock = Arc::new(InMemoryGroupLock::new());

    let oauth_gateway = Arc::new(GoogleOAuthGateway::new(config.google_oauth.clone())?);
    let url_fetcher = Arc::new(HttpUrlMetadataFetcher::new(config.allow_private_scrape_urls)?);

    let email_gateway: Arc<dyn EmailGateway> = match config.mail.provider {
        MailProviderKind::Resend if config.mail.is_resend_ready() => {
            let api_key = config.mail.resend_api_key.clone().unwrap_or_default();
            let from_address = config.mail.from_address.clone().unwrap_or_default();
            Arc::new(ResendEmailGateway::new(
                api_key,
                config.mail.resend_api_base_url.clone(),
                from_address,
                config.mail.reply_to.clone(),
                config.mail.allow_local_endpoint,
            )?)
        }
        MailProviderKind::Resend => {
            tracing::warn!(
                "MAIL_PROVIDER=resend is set, but RESEND_API_KEY or MAIL_FROM is missing/invalid; falling back to disabled email mode"
            );
            Arc::new(DisabledEmailGateway)
        }
        MailProviderKind::Disabled => Arc::new(DisabledEmailGateway),
    };

    let mail_service = Arc::new(MailService::new(
        email_gateway.clone(),
        mail_prefs_repo,
        mail_activity_repo,
        group_repo.clone(),
        present_repo.clone(),
        budget_repo.clone(),
        user_repo.clone(),
        id_gen.clone(),
        clock.clone(),
        config.mail.app_public_url.clone(),
    ));

    let auth_service = Arc::new(AuthService::new(
        user_repo.clone(),
        session_repo,
        oauth_state_repo,
        oauth_gateway,
        id_gen.clone(),
        clock.clone(),
    ));

    let group_service = Arc::new(
        GroupService::new(
            group_repo.clone(),
            present_repo.clone(),
            budget_repo.clone(),
            user_repo.clone(),
            group_lock.clone(),
            id_gen.clone(),
            clock.clone(),
        )
        .with_mail_service(mail_service.clone()),
    );

    let group_status_service = Arc::new(GroupStatusService::new(
        group_repo.clone(),
        present_repo.clone(),
        user_repo.clone(),
    ));

    let present_service = Arc::new(
        PresentService::new(
            group_repo.clone(),
            present_repo.clone(),
            user_repo,
            group_lock.clone(),
            id_gen,
            clock.clone(),
        )
        .with_mail_service(mail_service.clone()),
    );

    let budget_service = Arc::new(BudgetService::new(
        group_repo,
        present_repo,
        budget_repo,
        group_lock,
        clock,
    ));

    let metadata_service = Arc::new(MetadataService::new(url_fetcher));

    let oauth_configured = !config.google_oauth.client_id.trim().is_empty()
        && !config.google_oauth.client_secret.trim().is_empty();
    let fly_deploy_info = Arc::new(FlyDeployInfoDto::new(
        &config.deploy_repo_url,
        config.fly_app_name.clone(),
        config.fly_region.clone(),
        oauth_configured,
        email_gateway.is_configured(),
        email_gateway.provider_name().to_owned(),
    ));

    let state = AppState {
        auth_service: auth_service.clone(),
        group_service,
        group_status_service,
        present_service,
        budget_service,
        metadata_service,
        mail_service,
        cookie_secure: config.cookie_secure,
        allowed_origin: OriginTuple::from_url_str(&config.google_oauth.redirect_uri),
        fly_deploy_info,
    };

    let router = build_router(state, config.static_dir.clone());
    Ok(AppRuntime {
        router,
        auth_service,
    })
}

/// Composition root wiring all Hexagonal ports, adapters, and application services.
pub fn build_app(config: &AppConfig) -> Result<Router, DomainError> {
    Ok(build_app_runtime(config)?.router)
}

/// Executes one storage maintenance pass: sweeps orphaned `.tmp-*` crash files older than
/// `STALE_TEMP_FILE_MAX_AGE` and prunes expired session files.
pub async fn run_storage_maintenance(
    data_dir: &Path,
    auth_service: &AuthService,
) -> Result<StorageMaintenanceReport, DomainError> {
    let dir = data_dir.to_path_buf();
    let stale_temp_files_removed = tokio::task::spawn_blocking(move || {
        cleanup_stale_temp_files(&dir, STALE_TEMP_FILE_MAX_AGE)
    })
    .await
    .map_err(|e| DomainError::StorageError(format!("storage maintenance task join error: {e}")))??;

    let expired_sessions_pruned = auth_service.prune_expired_sessions().await?;

    Ok(StorageMaintenanceReport {
        stale_temp_files_removed,
        expired_sessions_pruned,
    })
}
