use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;
use time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    AccountErasureResultDto, ConsentResponse, ConsentStatusDto, DsarExportDto, EraseAccountRequest,
    EraseAccountResponse, ExportEncryptedRequest, LegalNoticeDto, PqCryptoPostureResponse,
    UpdateConsentRequest,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::{
    AuthenticatedUser, CONSENT_ID_COOKIE_NAME, GpcSignal, OptionalAuthenticatedUser,
    SESSION_COOKIE_NAME, is_valid_consent_id,
};
use crate::application::compliance_service::{anon_consent_subject_key, user_consent_subject_key};
use crate::domain::errors::DomainError;
use crate::domain::pqc::{PQC_MAX_EXPORT_PLAINTEXT_BYTES, PqExportMode, PqExportSealParams};
use crate::domain::rules::CONSENT_TTL_DAYS;

const CONSENT_COOKIE_MAX_AGE_SECS: i64 = CONSENT_TTL_DAYS * 24 * 60 * 60;

#[derive(Debug, Default, Deserialize)]
pub struct LegalNoticeQuery {
    #[serde(default)]
    pub locale: Option<String>,
}

fn accept_language_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
}

fn extract_anon_consent_id(jar: &CookieJar) -> Option<String> {
    jar.get(CONSENT_ID_COOKIE_NAME)
        .map(|c| c.value().trim())
        .filter(|v| is_valid_consent_id(v))
        .map(str::to_owned)
}

/// `GET /api/security/pqc` — public, strictly non-secret post-quantum cryptographic posture.
pub async fn get_pqc_status(State(state): State<AppState>) -> impl IntoResponse {
    let pqc = state.compliance_service.get_pqc_posture();
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(PqCryptoPostureResponse { pqc }),
    )
}

/// `GET /api/compliance/legal-notice` — public legal disclosures, Impressum, Resend sub-processor
/// disclosure, cookie inventory, retention limits, post-quantum encryption posture, and locales.
pub async fn get_legal_notice(
    State(state): State<AppState>,
    Query(query): Query<LegalNoticeQuery>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let view = state
        .compliance_service
        .get_legal_notice(accept_language_header(&headers), query.locale.as_deref());

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::VARY, HeaderValue::from_static("Accept-Language")),
        ],
        Json(LegalNoticeDto::from(view)),
    )
}

/// `GET /api/compliance/consent` — returns the effective consent status for the caller
/// (`user:<user_id>` when signed in, falling back to `anon:<apfa_consent_id>` cookie).
/// Missing or expired (> 180 days) records default strictly to DENY; `Sec-GPC: 1` always
/// suppresses non-essential consent categories.
pub async fn get_consent(
    State(state): State<AppState>,
    OptionalAuthenticatedUser(maybe_user): OptionalAuthenticatedUser,
    GpcSignal(gpc_signal): GpcSignal,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    let anon_key = extract_anon_consent_id(&jar).map(|id| anon_consent_subject_key(&id));
    let (primary, fallback) = match maybe_user {
        Some(user) => (Some(user_consent_subject_key(&user.id)), anon_key),
        None => (anon_key, None),
    };

    let status = state
        .compliance_service
        .get_consent(
            primary.as_deref(),
            fallback.as_deref(),
            gpc_signal,
            accept_language_header(&headers),
        )
        .await?;

    Ok((
        StatusCode::OK,
        [(header::VARY, HeaderValue::from_static("Sec-GPC"))],
        Json(ConsentResponse {
            consent: ConsentStatusDto::from(status),
        }),
    ))
}

/// `PUT /api/compliance/consent` — persists explicit privacy/cookie preferences under a 180-day
/// CNIL TTL, enforcing `Sec-GPC: 1` override unconditionally. For anonymous visitors, sets an
/// HttpOnly/SameSite=Lax `apfa_consent_id` cookie linking to their server-side audit record.
pub async fn put_consent(
    State(state): State<AppState>,
    OptionalAuthenticatedUser(maybe_user): OptionalAuthenticatedUser,
    GpcSignal(gpc_signal): GpcSignal,
    headers: HeaderMap,
    jar: CookieJar,
    Json(payload): Json<UpdateConsentRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let (subject_key, updated_jar) = if let Some(user) = maybe_user {
        let updated_jar = if let Some(anon_id) = extract_anon_consent_id(&jar) {
            state
                .compliance_service
                .delete_consent(&anon_consent_subject_key(&anon_id))
                .await?;
            let clear_anon_cookie = Cookie::build((CONSENT_ID_COOKIE_NAME, ""))
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(state.cookie_secure)
                .path("/")
                .max_age(Duration::seconds(0))
                .build();
            jar.add(clear_anon_cookie)
        } else {
            jar
        };
        (user_consent_subject_key(&user.id), updated_jar)
    } else {
        let existing_id = match extract_anon_consent_id(&jar) {
            Some(candidate)
                if state
                    .compliance_service
                    .consent_exists(&anon_consent_subject_key(&candidate))
                    .await? =>
            {
                Some(candidate)
            }
            _ => None,
        };
        let consent_id = existing_id.unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        let cookie = Cookie::build((CONSENT_ID_COOKIE_NAME, consent_id.clone()))
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(state.cookie_secure)
            .path("/")
            .max_age(Duration::seconds(CONSENT_COOKIE_MAX_AGE_SECS))
            .build();
        (anon_consent_subject_key(&consent_id), jar.add(cookie))
    };

    let status = state
        .compliance_service
        .save_consent(
            &subject_key,
            payload.preferences,
            payload.external_media,
            payload.locale.as_deref(),
            accept_language_header(&headers),
            gpc_signal,
        )
        .await?;

    Ok((
        StatusCode::OK,
        updated_jar,
        [(header::VARY, HeaderValue::from_static("Sec-GPC"))],
        Json(ConsentResponse {
            consent: ConsentStatusDto::from(status),
        }),
    ))
}

/// `GET /api/compliance/export` — GDPR Art. 15 / Art. 20 portable JSON data export.
/// Strictly enforces GDPR Art. 15(4) Surprise Shield blindness on all personal and subgroup wishes.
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
                HeaderValue::from_static(
                    "attachment; filename=\"apresentforall-data-export.json\"",
                ),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(DsarExportDto::from(export)),
    ))
}

// Enforce the offline bundle limit during serialization, before starting
// the expensive KDF or allocating an unbounded copy of the user's data.
#[derive(Default)]
struct ExportBuffer(Zeroizing<Vec<u8>>);

impl std::io::Write for ExportBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > PQC_MAX_EXPORT_PLAINTEXT_BYTES - self.0.len() {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `POST /api/compliance/export-encrypted` — GDPR Art. 15 / Art. 20 offline-portable Post-Quantum
/// Hybrid Encrypted data export (`.pqc.json`), preserving Art. 15(4) Surprise Shield blindness.
/// Strictly enforces mutual exclusivity between `passphrase` and `recipient_public_key_b64`.
pub async fn export_my_data_encrypted(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(mut payload): Json<ExportEncryptedRequest>,
) -> Result<impl IntoResponse, ApiError> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;

    let params = match (
        payload.mode,
        payload.passphrase.is_some(),
        payload.recipient_public_key_b64.is_some(),
    ) {
        (PqExportMode::Passphrase, true, false) => {
            let passphrase = payload.passphrase.take().unwrap_or_default();
            PqExportSealParams::Passphrase(passphrase)
        }
        (PqExportMode::RecipientPublicKey, false, true) => {
            let pk_b64 = payload.recipient_public_key_b64.take().unwrap_or_default();
            let trimmed = pk_b64.trim();
            let decoded = BASE64_STD.decode(trimmed.as_bytes()).map_err(|_| {
                ApiError(DomainError::ValidationError(
                    "recipient_public_key_b64 must be valid standard base64.".to_owned(),
                ))
            })?;
            PqExportSealParams::RecipientPublicKey(decoded)
        }
        (PqExportMode::Passphrase, _, true) | (PqExportMode::RecipientPublicKey, true, _) => {
            return Err(ApiError(DomainError::ValidationError(
                "Supply either 'passphrase' (mode=passphrase) or 'recipient_public_key_b64' (mode=recipient_public_key), never both.".to_owned(),
            )));
        }
        _ => {
            return Err(ApiError(DomainError::ValidationError(
                "Missing required sealing credential for the selected post-quantum export mode."
                    .to_owned(),
            )));
        }
    };

    let (permit, export_view) = state
        .compliance_service
        .prepare_encrypted_export(&user.id, &params)
        .await?;
    let exported_at = export_view.exported_at;
    // Serialize the exact canonical `DsarExportDto` schema matching `GET /api/compliance/export`.
    let mut buffer = ExportBuffer::default();
    serde_json::to_writer_pretty(&mut buffer, &DsarExportDto::from(export_view)).map_err(|e| {
        if e.io_error_kind() == Some(std::io::ErrorKind::FileTooLarge) {
            ApiError(DomainError::ValidationError(
                "Export exceeds the offline tool's 32 MiB bundle limit.".to_owned(),
            ))
        } else {
            ApiError(DomainError::StorageError(
                "failed to serialize DSAR export JSON".to_owned(),
            ))
        }
    })?;

    let bundle = state
        .compliance_service
        .seal_prepared_export(permit, buffer.0, exported_at, params)
        .await?;

    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static(
                    "attachment; filename=\"apresentforall-data-export.pqc.json\"",
                ),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(bundle),
    ))
}

/// `DELETE /api/compliance/account` — GDPR Art. 17 right to erasure.
/// Requires exact confirmation `"DELETE MY ACCOUNT"`, revokes all sessions immediately, erases
/// all personal data, transfers creator ownership or garbage-collects empty groups, and clears
/// both `apfa_session` and `apfa_consent_id` cookies with `Max-Age=0`.
pub async fn erase_my_account(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    jar: CookieJar,
    Json(payload): Json<EraseAccountRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let anon_key = extract_anon_consent_id(&jar).map(|id| anon_consent_subject_key(&id));

    let result = state
        .compliance_service
        .erase_my_account(&user.id, &payload.confirm, anon_key.as_deref())
        .await?;

    let clear_session = Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    let clear_consent = Cookie::build((CONSENT_ID_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .path("/")
        .max_age(Duration::seconds(0))
        .build();

    Ok((
        StatusCode::OK,
        jar.add(clear_session).add(clear_consent),
        Json(EraseAccountResponse {
            erased: AccountErasureResultDto::from(result),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn encrypted_export_stops_serializing_at_the_bundle_limit() {
        let mut buffer = ExportBuffer::default();
        buffer.0.resize(PQC_MAX_EXPORT_PLAINTEXT_BYTES - 1, 0);
        buffer.write_all(b"x").unwrap();
        let err = serde_json::to_writer_pretty(&mut buffer, "y").unwrap_err();
        assert_eq!(err.io_error_kind(), Some(std::io::ErrorKind::FileTooLarge));
        assert_eq!(buffer.0.len(), PQC_MAX_EXPORT_PLAINTEXT_BYTES);
    }
}
