use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    AssignSubgroupRequest, CreateGroupRequest, DeleteGroupRequest, GroupDeletePreviewDto,
    GroupDeletePreviewResponse, GroupDeleteResultDto, GroupDeleteResultResponse, GroupDetailDto,
    GroupResponse, GroupSummaryDto, GroupsListResponse, JoinGroupRequest, UpdateMemberEmailRequest,
    UpsertManagedPersonRequest, UpsertSubgroupRequest,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::ids::{GroupId, ManagedPersonId, SubgroupId, UserId};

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
