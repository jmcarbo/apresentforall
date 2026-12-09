use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::error::ApiError;
use crate::domain::entities::User;
use crate::domain::errors::DomainError;
use crate::domain::ids::SessionId;

pub const SESSION_COOKIE_NAME: &str = "apfa_session";
pub const OAUTH_STATE_COOKIE_NAME: &str = "apfa_oauth_state";

/// Axum extractor that validates the HttpOnly `apfa_session` cookie and loads the authenticated `User`.
pub struct AuthenticatedUser(pub User);

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let session_cookie = jar
            .get(SESSION_COOKIE_NAME)
            .ok_or(ApiError(DomainError::Unauthorized))?;

        let session_id = SessionId::new(session_cookie.value());
        let user = state
            .auth_service
            .get_authenticated_user(&session_id)
            .await
            .map_err(ApiError)?;

        Ok(Self(user))
    }
}
