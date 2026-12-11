use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    AdminAddMemberRequest, AdminAddMemberResponse, AdminSurpriseShieldResponse,
    AssignSubgroupRequest, CreateGroupRequest, DeleteGroupRequest, GroupDeletePreviewDto,
    GroupDeletePreviewResponse, GroupDeleteResultDto, GroupDeleteResultResponse, GroupDetailDto,
    GroupResponse, GroupStatusDto, GroupStatusResponse, GroupSummaryDto, GroupsListResponse,
    JoinGroupRequest, ResendPendingInviteRequest, ResendPendingInviteResponse,
    SetAdminSurpriseShieldRequest, SetMemberAdminRequest, UpdateGroupRequest,
    UpdateMemberEmailRequest, UpsertManagedPersonRequest, UpsertSubgroupRequest,
};
use crate::adapters::inbound::http::error::{ApiError, ApiErrorBody};
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, ManagedPersonId, PendingMemberId, SubgroupId, UserId};

pub async fn list_groups(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<GroupsListResponse>, ApiError> {
    let groups = state.group_service.list_my_groups(&user.id).await?;
    Ok(Json(GroupsListResponse {
        groups: groups.into_iter().map(GroupSummaryDto::from).collect(),
    }))
}

pub async fn create_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(payload): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    let group = state
        .group_service
        .create_group(
            &user.id,
            &payload.name,
            payload.description.as_deref(),
            payload.currency.as_deref(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupResponse {
            group: GroupDetailDto::from(group),
        }),
    ))
}

pub async fn join_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(payload): Json<JoinGroupRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .join_group(&user.id, &payload.invite_code)
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn get_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .get_group_detail(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn get_group_status(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<GroupStatusResponse>, ApiError> {
    let status = state
        .group_status_service
        .get_group_status(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(GroupStatusResponse {
        status: GroupStatusDto::from(status),
    }))
}

pub async fn update_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<UpdateGroupRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .update_group(
            &user.id,
            &GroupId::new(group_id),
            payload.name.as_deref(),
            payload.description.as_deref(),
            payload.currency.as_deref(),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn admin_add_member(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<AdminAddMemberRequest>,
) -> Result<(StatusCode, Json<AdminAddMemberResponse>), ApiError> {
    let sg_id = payload
        .subgroup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SubgroupId::new);

    let result = state
        .group_service
        .admin_add_member(
            &user.id,
            &GroupId::new(group_id),
            &payload.email,
            payload.name.as_deref(),
            sg_id.as_ref(),
            payload.is_admin,
            payload.send_invite_email,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(AdminAddMemberResponse::from(result)),
    ))
}

pub async fn set_member_admin(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, target_user_id)): Path<(String, String)>,
    Json(payload): Json<SetMemberAdminRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .set_member_admin(
            &user.id,
            &GroupId::new(group_id),
            &UserId::new(target_user_id),
            payload.is_admin,
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn remove_pending_member(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, pending_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .remove_pending_member(
            &user.id,
            &GroupId::new(group_id),
            &PendingMemberId::new(pending_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    let lower = essence.to_ascii_lowercase();
    if lower == "application/json" {
        return true;
    }
    lower
        .strip_prefix("application/")
        .and_then(|rest| rest.strip_suffix("+json"))
        .is_some_and(|prefix| {
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        })
}

fn map_resend_body_rejection(err: BytesRejection) -> Response {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ApiErrorBody {
                error: "payload_too_large",
                message: "Request body is too large.".to_owned(),
            }),
        )
            .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(ApiErrorBody {
                error: "bad_request",
                message: "Could not read request body.".to_owned(),
            }),
        )
            .into_response()
    }
}

pub async fn resend_pending_member_invite(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, pending_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<ResendPendingInviteResponse>, Response> {
    let gid = GroupId::new(group_id);
    // Enforce admin authorization BEFORE validating optional body / Content-Type / JSON
    // so non-members and non-admins always receive 403 rather than 400 / 413 / 415.
    state
        .group_service
        .ensure_admin(&user.id, &gid)
        .await
        .map_err(|e| ApiError(e).into_response())?;

    let bytes = body.map_err(map_resend_body_rejection)?;
    let payload: ResendPendingInviteRequest = if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        ResendPendingInviteRequest::default()
    } else {
        if !is_json_content_type(&headers) {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(ApiErrorBody {
                    error: "unsupported_media_type",
                    message: "Expected Content-Type: application/json".to_owned(),
                }),
            )
                .into_response());
        }
        serde_json::from_slice(&bytes).map_err(|_| {
            ApiError(DomainError::ValidationError(
                "Invalid JSON request body".to_owned(),
            ))
            .into_response()
        })?
    };

    let result = state
        .group_service
        .resend_pending_member_invite(
            &user.id,
            &gid,
            &PendingMemberId::new(pending_id),
            payload.note.as_deref(),
        )
        .await
        .map_err(|e| ApiError(e).into_response())?;
    Ok(Json(ResendPendingInviteResponse::from(result)))
}

pub async fn set_admin_reveal_own_claims(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<SetAdminSurpriseShieldRequest>,
) -> Result<Json<AdminSurpriseShieldResponse>, ApiError> {
    let (group, reveal_own_claims) = state
        .group_service
        .set_admin_reveal_own_claims(&user.id, &GroupId::new(group_id), payload.reveal_own_claims)
        .await?;
    Ok(Json(AdminSurpriseShieldResponse {
        group: GroupDetailDto::from(group),
        reveal_own_claims,
    }))
}

pub async fn preview_delete_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<GroupDeletePreviewResponse>, ApiError> {
    let preview = state
        .group_service
        .preview_delete_group(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(GroupDeletePreviewResponse {
        preview: GroupDeletePreviewDto::from(preview),
    }))
}

pub async fn delete_group(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<DeleteGroupRequest>,
) -> Result<Json<GroupDeleteResultResponse>, ApiError> {
    let deleted = state
        .group_service
        .delete_group(&user.id, &GroupId::new(group_id), &payload.confirm_name)
        .await?;
    Ok(Json(GroupDeleteResultResponse {
        deleted: GroupDeleteResultDto::from(deleted),
    }))
}

pub async fn update_member_email(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, target_user_id)): Path<(String, String)>,
    Json(payload): Json<UpdateMemberEmailRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .update_member_contact_email(
            &user.id,
            &GroupId::new(group_id),
            &UserId::new(target_user_id),
            payload.email.as_deref(),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn add_managed_person(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<UpsertManagedPersonRequest>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    let sg_id = payload
        .subgroup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SubgroupId::new);

    let group = state
        .group_service
        .add_managed_person(
            &user.id,
            &GroupId::new(group_id),
            &payload.name,
            payload.email.as_deref(),
            payload.notes.as_deref(),
            sg_id.as_ref(),
            payload.is_minor,
            payload.parental_consent_attested,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupResponse {
            group: GroupDetailDto::from(group),
        }),
    ))
}

pub async fn update_managed_person(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, person_id)): Path<(String, String)>,
    Json(payload): Json<UpsertManagedPersonRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let sg_id = payload
        .subgroup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SubgroupId::new);

    let group = state
        .group_service
        .update_managed_person(
            &user.id,
            &GroupId::new(group_id),
            &ManagedPersonId::new(person_id),
            &payload.name,
            payload.email.as_deref(),
            payload.notes.as_deref(),
            sg_id.as_ref(),
            payload.is_minor,
            payload.parental_consent_attested,
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn delete_managed_person(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, person_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .delete_managed_person(
            &user.id,
            &GroupId::new(group_id),
            &ManagedPersonId::new(person_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn create_subgroup(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<UpsertSubgroupRequest>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    let group = state
        .group_service
        .create_subgroup(
            &user.id,
            &GroupId::new(group_id),
            &payload.name,
            payload.description.as_deref(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupResponse {
            group: GroupDetailDto::from(group),
        }),
    ))
}

pub async fn update_subgroup(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, subgroup_id)): Path<(String, String)>,
    Json(payload): Json<UpsertSubgroupRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .update_subgroup(
            &user.id,
            &GroupId::new(group_id),
            &SubgroupId::new(subgroup_id),
            &payload.name,
            payload.description.as_deref(),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn delete_subgroup(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, subgroup_id)): Path<(String, String)>,
) -> Result<Json<GroupResponse>, ApiError> {
    let group = state
        .group_service
        .delete_subgroup(
            &user.id,
            &GroupId::new(group_id),
            &SubgroupId::new(subgroup_id),
        )
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}

pub async fn assign_to_subgroup(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<AssignSubgroupRequest>,
) -> Result<Json<GroupResponse>, ApiError> {
    let target = payload.resolve_target()?;
    let sg_id = payload
        .subgroup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SubgroupId::new);

    let group = state
        .group_service
        .assign_to_subgroup(&user.id, &GroupId::new(group_id), target, sg_id.as_ref())
        .await?;
    Ok(Json(GroupResponse {
        group: GroupDetailDto::from(group),
    }))
}
