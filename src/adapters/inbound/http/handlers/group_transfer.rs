use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::is_json_content_type;
use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    ImportExistingGroupRequest, ImportGroupResponse, ImportNewGroupRequest,
};
use crate::adapters::inbound::http::error::{ApiError, ApiErrorBody};
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;
use crate::domain::transfer::{GroupMetadataOverrides, MAX_GROUP_IMPORT_BODY_BYTES};

fn payload_too_large_response() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(ApiErrorBody {
            error: "payload_too_large",
            message: "Import file is too large (maximum 4 MiB).".to_owned(),
        }),
    )
        .into_response()
}

fn is_length_limit_error(err: &axum::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.to_string().contains("length limit exceeded") {
            return true;
        }
        cur = e.source();
    }
    false
}

async fn read_bounded_import_body(headers: &HeaderMap, body: Body) -> Result<axum::body::Bytes, Response> {
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > MAX_GROUP_IMPORT_BODY_BYTES
    {
        return Err(payload_too_large_response());
    }

    to_bytes(body, MAX_GROUP_IMPORT_BODY_BYTES).await.map_err(|err| {
        if is_length_limit_error(&err) {
            payload_too_large_response()
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(ApiErrorBody {
                    error: "bad_request",
                    message: "Could not read import request body.".to_owned(),
                }),
            )
                .into_response()
        }
    })
}

fn unsupported_media_type_response() -> Response {
    (
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        Json(ApiErrorBody {
            error: "unsupported_media_type",
            message: "Expected Content-Type: application/json".to_owned(),
        }),
    )
        .into_response()
}

/// `GET /api/groups/{group_id}/export` — exports a Surprise-Shield-safe portable JSON document
/// of the circle (group admins only).
pub async fn export_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (doc, filename) = state
        .group_transfer_service
        .export_group(&user.id, &GroupId::new(group_id))
        .await?;

    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .unwrap_or_else(|_| {
            HeaderValue::from_static("attachment; filename=\"apresentforall-group-export.json\"")
        });

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(doc),
    ))
}

/// `POST /api/groups/import` — creates a brand-new gift circle from a portable JSON backup
/// (keeping the exported name or renaming via optional `group_name` override).
/// Enforces Content-Type and rate limit BEFORE buffering up to 4 MiB of body bytes.
pub async fn import_new_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<ImportGroupResponse>), Response> {
    if !is_json_content_type(&headers) {
        return Err(unsupported_media_type_response());
    }
    state
        .group_transfer_service
        .check_import_rate_limit(&user.id)
        .map_err(|e| ApiError(e).into_response())?;

    let bytes = read_bounded_import_body(&headers, body).await?;
    let payload: ImportNewGroupRequest = serde_json::from_slice(&bytes).map_err(|_| {
        ApiError(DomainError::ValidationError(
            "Invalid JSON group import request.".to_owned(),
        ))
        .into_response()
    })?;

    let overrides = GroupMetadataOverrides {
        name: payload.group_name,
        description: payload.group_description,
        currency: payload.group_currency,
    };

    let result = state
        .group_transfer_service
        .import_new_group_prechecked(
            &user.id,
            &payload.data,
            &overrides,
            payload.unregistered_member_strategy,
            payload.dry_run,
        )
        .await
        .map_err(|e| ApiError(e).into_response())?;

    let status = if result.dry_run {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(ImportGroupResponse::from(result))))
}

/// `POST /api/groups/{group_id}/import` — imports a portable JSON backup into an existing circle
/// (`strategy: "merge"` for admins, or `strategy: "wipe"` for the circle creator with exact
/// confirmation). Enforces admin authorization, Content-Type, and rate limit BEFORE buffering
/// up to 4 MiB of body bytes.
pub async fn import_into_existing_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<ImportGroupResponse>, Response> {
    let gid = GroupId::new(group_id);
    // 1. Enforce admin authorization BEFORE reading any bytes so non-members/non-admins
    //    always receive 403/404 rather than 400/413/415/429.
    state
        .group_transfer_service
        .ensure_admin(&user.id, &gid)
        .await
        .map_err(|e| ApiError(e).into_response())?;

    // 2. Enforce Content-Type before buffering bytes.
    if !is_json_content_type(&headers) {
        return Err(unsupported_media_type_response());
    }

    // 3. Enforce per-user sliding-window rate limit before buffering up to 4 MiB.
    state
        .group_transfer_service
        .check_import_rate_limit(&user.id)
        .map_err(|e| ApiError(e).into_response())?;

    // 4. Buffer bounded body (max 4 MiB) and parse strict JSON payload.
    let bytes = read_bounded_import_body(&headers, body).await?;
    let payload: ImportExistingGroupRequest = serde_json::from_slice(&bytes).map_err(|_| {
        ApiError(DomainError::ValidationError(
            "Invalid JSON group import request.".to_owned(),
        ))
        .into_response()
    })?;

    let overrides = GroupMetadataOverrides {
        name: payload.group_name,
        description: payload.group_description,
        currency: payload.group_currency,
    };

    let result = state
        .group_transfer_service
        .import_into_existing_group_prechecked(
            &user.id,
            &gid,
            payload.strategy,
            payload.metadata_mode,
            &overrides,
            payload.unregistered_member_strategy,
            payload.confirm_group_name.as_deref(),
            payload.dry_run,
            &payload.data,
        )
        .await
        .map_err(|e| ApiError(e).into_response())?;

    Ok(Json(ImportGroupResponse::from(result)))
}
