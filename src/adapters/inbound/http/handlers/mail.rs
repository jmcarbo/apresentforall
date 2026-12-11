use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    MailActivityDto, MailActivityResponse, MailBatchDeliveryResponse, MailBatchDeliveryResultDto,
    MailDeliveryResponse, MailDeliveryResultDto, MailPreferencesDto, MailPreferencesResponse,
    MailStatusDto, MailStatusResponse, SendInviteEmailRequest, SendWishlistReminderRequest,
    UpdateMailPreferencesRequest,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::ids::GroupId;

#[derive(Debug, Deserialize)]
pub struct MailActivityQuery {
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn get_mail_status(
    State(state): State<AppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
) -> Result<Json<MailStatusResponse>, ApiError> {
    let status = state.mail_service.status();
    Ok(Json(MailStatusResponse {
        mail: MailStatusDto::from(status),
    }))
}

pub async fn get_mail_preferences(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<MailPreferencesResponse>, ApiError> {
    let prefs = state.mail_service.get_preferences(&user.id).await?;
    Ok(Json(MailPreferencesResponse {
        preferences: MailPreferencesDto::from(prefs),
    }))
}

pub async fn update_mail_preferences(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(payload): Json<UpdateMailPreferencesRequest>,
) -> Result<Json<MailPreferencesResponse>, ApiError> {
    let prefs = state
        .mail_service
        .update_preferences(
            &user.id,
            payload.all_emails_enabled,
            payload.notify_invites_and_membership,
            payload.notify_wishlist_updates,
            payload.notify_gift_coordination,
            payload.notify_circle_lifecycle,
            payload.grouping,
        )
        .await?;
    Ok(Json(MailPreferencesResponse {
        preferences: MailPreferencesDto::from(prefs),
    }))
}

pub async fn list_mail_activity(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<MailActivityQuery>,
) -> Result<Json<MailActivityResponse>, ApiError> {
    let records = state
        .mail_service
        .list_activity(&user.id, query.limit.unwrap_or(30))
        .await?;
    Ok(Json(MailActivityResponse {
        activity: records.into_iter().map(MailActivityDto::from).collect(),
    }))
}

pub async fn send_test_email(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<MailDeliveryResponse>, ApiError> {
    let result = state.mail_service.send_test_email(&user.id).await?;
    Ok(Json(MailDeliveryResponse {
        delivery: MailDeliveryResultDto::from(result),
    }))
}

pub async fn send_group_invite(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<SendInviteEmailRequest>,
) -> Result<Json<MailDeliveryResponse>, ApiError> {
    let result = state
        .mail_service
        .send_group_invite(
            &user.id,
            &GroupId::new(group_id),
            &payload.email,
            payload.recipient_name.as_deref(),
            payload.note.as_deref(),
        )
        .await?;
    Ok(Json(MailDeliveryResponse {
        delivery: MailDeliveryResultDto::from(result),
    }))
}

pub async fn send_shopping_list(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<MailDeliveryResponse>, ApiError> {
    let result = state
        .mail_service
        .send_shopping_list(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(MailDeliveryResponse {
        delivery: MailDeliveryResultDto::from(result),
    }))
}

pub async fn send_wishlist_reminder(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<SendWishlistReminderRequest>,
) -> Result<Json<MailBatchDeliveryResponse>, ApiError> {
    let scope = payload.resolve_scope()?;
    let batch = state
        .mail_service
        .send_wishlist_reminder(
            &user.id,
            &GroupId::new(group_id),
            scope,
            payload.note.as_deref(),
        )
        .await?;
    Ok(Json(MailBatchDeliveryResponse {
        batch: MailBatchDeliveryResultDto::from(batch),
    }))
}
