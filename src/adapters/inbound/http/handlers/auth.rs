use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;
use time::Duration;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::UserDto;
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::{
    AuthenticatedUser, OAUTH_STATE_COOKIE_NAME, SESSION_COOKIE_NAME,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::SessionId;

#[derive(Debug, Deserialize)]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

pub async fn google_login(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    let start = state.auth_service.begin_google_login().await?;

    let location = HeaderValue::from_str(&start.authorization_url).map_err(|e| {
        ApiError(DomainError::ExternalServiceError(format!(
            "invalid authorization redirect URL: {e}"
        )))
    })?;

    let state_cookie = Cookie::build((OAUTH_STATE_COOKIE_NAME, start.state))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::minutes(10))
        .build();

    Ok((
        StatusCode::FOUND,
        jar.add(state_cookie),
        [(header::LOCATION, location)],
    ))
}

pub async fn google_callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<OAuthCallbackQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let clear_state_cookie = Cookie::build((OAUTH_STATE_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    if let Some(oauth_err) = query.error {
        tracing::warn!(oauth_error = %oauth_err, "OAuth provider returned authorization error");
        return Ok((
            StatusCode::FOUND,
            jar.add(clear_state_cookie),
            [(
                header::LOCATION,
                HeaderValue::from_static("/?auth_error=oauth_denied"),
            )],
        ));
    }

    let code = query.code.ok_or_else(|| {
        ApiError(DomainError::ValidationError(
            "missing 'code' query parameter".to_owned(),
        ))
    })?;
    let query_state = query.state.ok_or_else(|| {
        ApiError(DomainError::ValidationError(
            "missing 'state' query parameter".to_owned(),
        ))
    })?;
    let cookie_state = jar
        .get(OAUTH_STATE_COOKIE_NAME)
        .map(|c| c.value().to_owned())
        .ok_or(ApiError(DomainError::Unauthorized))?;

    let (user, session) = match state
        .auth_service
        .complete_google_callback(&code, &query_state, &cookie_state)
        .await
    {
        Ok(pair) => pair,
        Err(DomainError::ExternalServiceError(msg)) if msg.contains("email_unverified") => {
            tracing::warn!(error = %msg, "rejecting OAuth login with unverified Google email");
            return Ok((
                StatusCode::FOUND,
                jar.add(clear_state_cookie),
                [(
                    header::LOCATION,
                    HeaderValue::from_static("/?auth_error=email_unverified"),
                )],
            ));
        }
        Err(err) => return Err(ApiError(err)),
    };

    if let Err(err) = state
        .group_service
        .claim_pending_memberships_for_user(&user)
        .await
    {
        tracing::warn!(
            user_id = %user.id,
            error = %err,
            "best-effort pending membership claim failed after OAuth callback"
        );
    }

    let session_cookie = Cookie::build((SESSION_COOKIE_NAME, session.id.to_string()))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::days(14))
        .build();

    Ok((
        StatusCode::FOUND,
        jar.add(clear_state_cookie).add(session_cookie),
        [(header::LOCATION, HeaderValue::from_static("/"))],
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        let session_id = SessionId::new(cookie.value());
        state.auth_service.logout(&session_id).await?;
    }

    let clear_cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    Ok((jar.add(clear_cookie), StatusCode::NO_CONTENT))
}

pub async fn me(AuthenticatedUser(user): AuthenticatedUser) -> Json<UserDto> {
    Json(UserDto::from(user))
}
