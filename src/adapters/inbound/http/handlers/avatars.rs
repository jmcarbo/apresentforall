use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{GroupDetailDto, GroupResponse, UserDto};
use crate::adapters::inbound::http::error::{ApiError, ApiErrorBody};
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::avatar::validate_avatar_content_type_header;
use crate::domain::ids::{AvatarId, GroupId, ManagedPersonId, PendingMemberId, SubgroupId, UserId};

fn map_bytes_rejection(err: BytesRejection) -> Response {
    let status = err.status();
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ApiErrorBody {
                error: "payload_too_large",
                message: "Avatar image must be at most 512 KiB.".to_owned(),
            }),
        )
            .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(ApiErrorBody {
                error: "bad_request",
                message: "Could not read uploaded avatar image.".to_owned(),
            }),
        )
            .into_response()
    }
}

#[allow(clippy::result_large_err)]
fn extract_avatar_upload(
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Bytes, Response> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    if let Err(err) = validate_avatar_content_type_header(content_type) {
        return Err(ApiError(err).into_response());
    }
    body.map_err(map_bytes_rejection)
}

pub async fn upload_my_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let bytes = match extract_avatar_upload(&headers, body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    match state.avatar_service.upload_my_avatar(&user.id, &bytes).await {
        Ok(updated) => (StatusCode::OK, Json(UserDto::from(updated))).into_response(),
        Err(err) => ApiError(err).into_response(),
    }
}

pub async fn delete_my_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<UserDto>, ApiError> {
    let updated = state.avatar_service.delete_my_avatar(&user.id).await?;
    Ok(Json(UserDto::from(updated)))
}

pub async fn upload_member_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, target_user_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let bytes = match extract_avatar_upload(&headers, body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    match state
        .avatar_service
        .upload_member_avatar(
            &user.id,
            &GroupId::new(group_id),
            &UserId::new(target_user_id),
            &bytes,
        )
        .await
    {
        Ok(group) => (
            StatusCode::OK,
            Json(GroupResponse {
                group: GroupDetailDto::from(group),
            }),
        )
            .into_response(),
        Err(err) => ApiError(err).into_response(),
    }
}

pub async fn delete_member_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, target_user_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .avatar_service
        .delete_member_avatar(
            &user.id,
            &GroupId::new(group_id),
            &UserId::new(target_user_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn upload_pending_member_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, pending_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let bytes = match extract_avatar_upload(&headers, body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    match state
        .avatar_service
        .upload_pending_member_avatar(
            &user.id,
            &GroupId::new(group_id),
            &PendingMemberId::new(pending_id),
            &bytes,
        )
        .await
    {
        Ok(group) => (
            StatusCode::OK,
            Json(GroupResponse {
                group: GroupDetailDto::from(group),
            }),
        )
            .into_response(),
        Err(err) => ApiError(err).into_response(),
    }
}

pub async fn delete_pending_member_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, pending_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .avatar_service
        .delete_pending_member_avatar(
            &user.id,
            &GroupId::new(group_id),
            &PendingMemberId::new(pending_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn upload_managed_person_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, person_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let bytes = match extract_avatar_upload(&headers, body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    match state
        .avatar_service
        .upload_managed_person_avatar(
            &user.id,
            &GroupId::new(group_id),
            &ManagedPersonId::new(person_id),
            &bytes,
        )
        .await
    {
        Ok(group) => (
            StatusCode::OK,
            Json(GroupResponse {
                group: GroupDetailDto::from(group),
            }),
        )
            .into_response(),
        Err(err) => ApiError(err).into_response(),
    }
}

pub async fn delete_managed_person_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, person_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .avatar_service
        .delete_managed_person_avatar(
            &user.id,
            &GroupId::new(group_id),
            &ManagedPersonId::new(person_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn upload_subgroup_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, subgroup_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<GroupResponse>, Response> {
    let bytes = extract_avatar_upload(&headers, body)?;
    let group = state
        .avatar_service
        .set_subgroup_avatar(
            &user.id,
            &GroupId::new(group_id),
            &SubgroupId::new(subgroup_id),
            Some(&bytes),
        )
        .await
        .map_err(|err| ApiError(err).into_response())?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn delete_subgroup_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, subgroup_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .avatar_service
        .set_subgroup_avatar(
            &user.id,
            &GroupId::new(group_id),
            &SubgroupId::new(subgroup_id),
            None,
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn get_avatar(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(avatar_id): Path<String>,
) -> Result<Response, ApiError> {
    let stored = state
        .avatar_service
        .get_avatar_for_viewer(&user, &AvatarId::new(avatar_id))
        .await?;

    let mut resp = (StatusCode::OK, stored.bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(stored.format.mime_type()),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    Ok(resp)
}
