pub mod adapters;
pub mod application;
pub mod config;
pub mod domain;

use std::sync::Arc;

use axum::Router;

use crate::adapters::inbound::http::csrf::OriginTuple;
use crate::adapters::inbound::http::{AppState, build_router};
use crate::adapters::outbound::fs::group_repo::FileGroupRepository;
use crate::adapters::outbound::fs::oauth_state_repo::InMemoryOAuthStateRepository;
use crate::adapters::outbound::fs::present_repo::FilePresentRepository;
use crate::adapters::outbound::fs::session_repo::FileSessionRepository;
use crate::adapters::outbound::fs::user_repo::FileUserRepository;
use crate::adapters::outbound::oauth::google::GoogleOAuthGateway;
use crate::adapters::outbound::scraper::http_scraper::HttpUrlMetadataFetcher;
use crate::adapters::outbound::system::{SystemClock, UuidIdGenerator};
use crate::application::auth_service::AuthService;
use crate::application::group_service::GroupService;
use crate::application::metadata_service::MetadataService;
use crate::application::present_service::PresentService;
use crate::config::AppConfig;
use crate::domain::errors::DomainError;

/// Composition root wiring all Hexagonal ports, adapters, and application services.
pub fn build_app(config: &AppConfig) -> Result<Router, DomainError> {
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let user_repo = Arc::new(FileUserRepository::new(&config.data_dir)?);
    let group_repo = Arc::new(FileGroupRepository::new(&config.data_dir)?);
    let present_repo = Arc::new(FilePresentRepository::new(&config.data_dir)?);
    let session_repo = Arc::new(FileSessionRepository::new(&config.data_dir)?);
    let oauth_state_repo = Arc::new(InMemoryOAuthStateRepository::new(clock.clone()));

    let oauth_gateway = Arc::new(GoogleOAuthGateway::new(config.google_oauth.clone())?);
    let url_fetcher = Arc::new(HttpUrlMetadataFetcher::new(config.allow_private_scrape_urls)?);

    let auth_service = Arc::new(AuthService::new(
        user_repo.clone(),
        session_repo,
        oauth_state_repo,
        oauth_gateway,
        id_gen.clone(),
        clock.clone(),
    ));

    let group_service = Arc::new(GroupService::new(
        group_repo.clone(),
        user_repo.clone(),
        id_gen.clone(),
        clock.clone(),
    ));

    let present_service = Arc::new(PresentService::new(
        group_repo,
        present_repo,
        user_repo,
        id_gen,
        clock,
    ));

    let metadata_service = Arc::new(MetadataService::new(url_fetcher));

    let state = AppState {
        auth_service,
        group_service,
        present_service,
        metadata_service,
        cookie_secure: config.google_oauth.uses_https_redirect(),
        allowed_origin: OriginTuple::from_url_str(&config.google_oauth.redirect_uri),
    };

    Ok(build_router(state, config.static_dir.clone()))
}
