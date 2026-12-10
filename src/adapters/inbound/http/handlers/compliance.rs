use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::Duration;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    AccountErasureSummaryDto, ComplianceInfoResponse, ConsentRecordDto, CookieDisclosureDto,
    EraseAccountRequest, EraseAccountResponse, GetConsentResponse, LegalOperatorDto,
    SaveConsentRequest, SaveConsentResponse, UserDataExportDto,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::{
    AuthenticatedUser, CONSENT_COOKIE_NAME, OAUTH_STATE_COOKIE_NAME, OptionalAuthenticatedUser,
    SESSION_COOKIE_NAME,
};
use crate::config::{POLICY_VERSION, SUPPORTED_LOCALES, negotiate_locale};
use crate::domain::errors::DomainError;

const CONSENT_COOKIE_MAX_AGE_SECS: i64 = 15_552_000; // 180 days

fn is_gpc_active(headers: &HeaderMap) -> bool {
    headers
        .get("sec-gpc")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1")
}

fn accept_language_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
}

fn encode_consent_cookie(dto: &ConsentRecordDto) -> Result<String, DomainError> {
    let json = serde_json::to_vec(dto).map_err(|e| {
        DomainError::StorageError(format!("failed to serialize consent cookie: {e}"))
    })?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

fn decode_consent_cookie(jar: &CookieJar) -> Option<ConsentRecordDto> {
    let cookie = jar.get(CONSENT_COOKIE_NAME)?;
    let raw = cookie.value().trim();
    if raw.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    serde_json::from_slice::<ConsentRecordDto>(&bytes).ok()
}

fn cookie_disclosures() -> Vec<CookieDisclosureDto> {
    vec![
        CookieDisclosureDto {
            name: SESSION_COOKIE_NAME,
            category: "essential",
            purpose: "Maintains your authenticated login session.",
            retention: "14 days",
            http_only: true,
            same_site: "Lax",
        },
        CookieDisclosureDto {
            name: OAUTH_STATE_COOKIE_NAME,
            category: "essential",
            purpose: "Protects Google OAuth 2.0 PKCE login against CSRF attacks.",
            retention: "10 minutes",
            http_only: true,
            same_site: "Lax",
        },
        CookieDisclosureDto {
            name: CONSENT_COOKIE_NAME,
            category: "essential",
            purpose: "Remembers your privacy, cookie, and locale consent choices.",
            retention: "180 days",
            http_only: false,
            same_site: "Lax",
        },
    ]
}

/// `GET /api/compliance/info` — public read-only compliance, legal notice, cookie inventory,
/// hosting region, GPC detection, and locale negotiation metadata.
pub async fn compliance_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let gpc_detected = is_gpc_active(&headers);
    let suggested_locale = negotiate_locale(accept_language_header(&headers));
    let hosting_region = state.fly_region.clone();
    let operator_configured = state.legal_config.is_configured();

    let body = ComplianceInfoResponse {
        policy_version: POLICY_VERSION,
        supported_locales: SUPPORTED_LOCALES,
        suggested_locale,
        gpc_detected,
        hosting_region: hosting_region.clone(),
        operator_configured,
        operator: LegalOperatorDto::from_config(state.legal_config.as_ref(), hosting_region),
        cookies: cookie_disclosures(),
    };

    (
        StatusCode::OK,
        [(
            header::VARY,
            HeaderValue::from_static("Accept-Language, Sec-GPC"),
        )],
        Json(body),
    )
}

/// `GET /api/compliance/consent` — returns the caller's valid consent record
/// (from `FileConsentRepository` if authenticated, falling back to `apfa_consent` cookie).
/// Records older than 180 days or matching an older `policy_version` return `consent: null`.
pub async fn get_consent(
    State(state): State<AppState>,
    OptionalAuthenticatedUser(maybe_user): OptionalAuthenticatedUser,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    let gpc_detected = is_gpc_active(&headers);

    let valid_cookie_consent = || {
        decode_consent_cookie(&jar)
            .filter(|dto| state.compliance_service.is_consent_current(&dto.to_domain()))
    };

    let consent = if let Some(user) = maybe_user {
        match state.compliance_service.get_my_consent(&user.id).await? {
            Some(record) => Some(ConsentRecordDto::from(record)),
            None => valid_cookie_consent(),
        }
    } else {
        valid_cookie_consent()
    };

    Ok((
        StatusCode::OK,
        [(header::VARY, HeaderValue::from_static("Sec-GPC"))],
        Json(GetConsentResponse {
            consent,
            gpc_detected,
        }),
    ))
}

/// `POST /api/compliance/consent` — records cookie/privacy consent for both visitors (cookie)
/// and authenticated users (cookie + `FileConsentRepository` audit file), honoring `Sec-GPC: 1`.
pub async fn save_consent(
    State(state): State<AppState>,
    OptionalAuthenticatedUser(maybe_user): OptionalAuthenticatedUser,
    headers: HeaderMap,
    jar: CookieJar,
    Json(payload): Json<SaveConsentRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let gpc_active = is_gpc_active(&headers);
    let raw_locale = payload
        .locale
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| negotiate_locale(accept_language_header(&headers)));

    let record = if let Some(user) = maybe_user {
        state
            .compliance_service
            .save_my_consent(
                &user.id,
                payload.preferences,
                payload.external_media,
                raw_locale,
                gpc_active,
                payload.explicit_user_choice,
            )
            .await?
    } else {
        state.compliance_service.build_visitor_consent(
            payload.preferences,
            payload.external_media,
            raw_locale,
            gpc_active,
            payload.explicit_user_choice,
        )
    };

    let dto = ConsentRecordDto::from(record);
    let encoded = encode_consent_cookie(&dto)?;

    let consent_cookie = Cookie::build((CONSENT_COOKIE_NAME, encoded))
        .http_only(false)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(CONSENT_COOKIE_MAX_AGE_SECS))
        .build();

    Ok((
        StatusCode::OK,
        jar.add(consent_cookie),
        [(header::VARY, HeaderValue::from_static("Sec-GPC"))],
        Json(SaveConsentResponse { consent: dto }),
    ))
}

/// `GET /api/me/data-export` — GDPR Art. 15 & Art. 20 portable JSON download.
/// Enforces Surprise Shield (GDPR Art. 15(4)): recipient wishes carry ZERO claim/buyer info.
pub async fn export_my_data(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<impl IntoResponse, ApiError> {
    let export = state.compliance_service.export_my_data(&user.id).await?;

    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"apresentforall-my-data.json\""),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(UserDataExportDto::from(export)),
    ))
}

/// `DELETE /api/me/account` — GDPR Art. 17 right to erasure.
/// Requires explicit confirmation `{ "confirm": "DELETE" }`, releases all active claims,
/// erases user wishes, budgets, consents, sessions, and user profile, and clears cookies.
pub async fn erase_my_account(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    jar: CookieJar,
    Json(payload): Json<EraseAccountRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if payload.confirm != "DELETE" {
        return Err(ApiError(DomainError::ValidationError(
            "Account deletion requires confirm to equal \"DELETE\"".to_owned(),
        )));
    }

    let summary = state.compliance_service.erase_my_account(&user.id).await?;

    let clear_session = Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    let clear_consent = Cookie::build((CONSENT_COOKIE_NAME, ""))
        .http_only(false)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    Ok((
        StatusCode::OK,
        jar.add(clear_session).add(clear_consent),
        Json(EraseAccountResponse {
            erased: AccountErasureSummaryDto::from(summary),
        }),
    ))
}
