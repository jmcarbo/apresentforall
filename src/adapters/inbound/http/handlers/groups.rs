use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    CreateGroupRequest, GroupDetailDto, GroupResponse, GroupSummaryDto, GroupsListResponse,
    JoinGroupRequest,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::ids::GroupId;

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
        .create_group(&user.id, &payload.name, payload.description.as_deref())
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
