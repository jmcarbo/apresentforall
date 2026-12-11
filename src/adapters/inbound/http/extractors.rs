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
pub const CONSENT_ID_COOKIE_NAME: &str = "apfa_consent_id";

/// Validates an anonymous consent cookie identifier (strictly 32 ASCII hex chars,
/// matching `Uuid::new_v4().simple()`).
pub fn is_valid_consent_id(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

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

/// Axum extractor that loads the authenticated `User` if a valid session cookie is present,
/// or yields `None` for anonymous visitors without rejecting the request.
pub struct OptionalAuthenticatedUser(pub Option<User>);

impl FromRequestParts<AppState> for OptionalAuthenticatedUser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(session_cookie) = jar.get(SESSION_COOKIE_NAME) else {
            return Ok(Self(None));
        };

        let session_id = SessionId::new(session_cookie.value());
        match state.auth_service.get_authenticated_user(&session_id).await {
            Ok(user) => Ok(Self(Some(user))),
            Err(_) => Ok(Self(None)),
        }
    }
}

/// Axum extractor detecting the W3C Global Privacy Control (`Sec-GPC: 1`) request header.
pub struct GpcSignal(pub bool);

impl<S: Send + Sync> FromRequestParts<S> for GpcSignal {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let active = parts
            .headers
            .get("sec-gpc")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "1");
        Ok(Self(active))
    }
}
