use axum::{Extension, Json};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{
    BuyingListResponse, ExpectedTargetQuery, ExtractUrlRequest, ExtractUrlResponse,
    GroupPresentDto, GroupPresentResponse, MarkPurchasedRequest, OthersWishlistsResponse,
    RecipientPresentDto, RecipientPresentResponse, RecipientWishlistResponse, UpsertPresentRequest,
};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::ids::{GroupId, PresentId};
use crate::domain::rules::ClaimAction;

pub async fn extract_url(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(payload): Json<ExtractUrlRequest>,
) -> Result<Json<ExtractUrlResponse>, ApiError> {
    let extracted = state
        .metadata_service
        .extract_from_url_for_user(&user.id, &payload.url)
        .await?;
    Ok(Json(ExtractUrlResponse::from(extracted)))
}

pub async fn get_my_wishlist(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<RecipientWishlistResponse>, ApiError> {
    let wishlist = state
        .present_service
        .get_my_wishlist(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(RecipientWishlistResponse::from(wishlist)))
}

pub async fn add_present(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<UpsertPresentRequest>,
) -> Result<(StatusCode, Json<RecipientPresentResponse>), ApiError> {
    let price_cents = payload.resolve_price_cents()?;
    let target = payload.resolve_target()?;
    let present = state
        .present_service
        .add_present(
            &user.id,
            &GroupId::new(group_id),
            &payload.name,
            &payload.description,
            &payload.url,
            payload.image_url.as_deref(),
            price_cents,
            target,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(RecipientPresentResponse {
            present: RecipientPresentDto::from(present),
        }),
    ))
}

pub async fn edit_present(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(expected): Query<ExpectedTargetQuery>,
    Path((group_id, present_id)): Path<(String, String)>,
    Json(payload): Json<UpsertPresentRequest>,
) -> Result<Json<RecipientPresentResponse>, ApiError> {
    let price_cents = payload.resolve_price_cents()?;
    let target = payload.resolve_target()?;
    let present = state
        .present_service
        .edit_present(
            &user.id,
            &GroupId::new(group_id),
            &PresentId::new(present_id),
            expected.resolve()?,
            &payload.name,
            &payload.description,
            &payload.url,
            payload.image_url.as_deref(),
            price_cents,
            target,
        )
        .await?;
    Ok(Json(RecipientPresentResponse {
        present: RecipientPresentDto::from(present),
    }))
}

pub async fn delete_present(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(expected): Query<ExpectedTargetQuery>,
    Path((group_id, present_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    state
        .present_service
        .delete_present(
            &user.id,
            &GroupId::new(group_id),
            &PresentId::new(present_id),
            expected.resolve()?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_others_wishlists(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<OthersWishlistsResponse>, ApiError> {
    let wishlists = state
        .present_service
        .get_others_wishlists(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(OthersWishlistsResponse::from(wishlists)))
}

pub async fn get_my_buying(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<BuyingListResponse>, ApiError> {
    let buying = state
        .present_service
        .get_my_buying(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(BuyingListResponse::from(buying)))
}

pub async fn claim_present(
    Extension(action): Extension<ClaimAction>,
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(expected): Query<ExpectedTargetQuery>,
    Path((group_id, present_id)): Path<(String, String)>,
) -> Result<Json<GroupPresentResponse>, ApiError> {
    let present = state
        .present_service
        .claim_present_for_target(
            &user.id,
            &GroupId::new(group_id),
            &PresentId::new(present_id),
            expected.resolve()?,
            action,
        )
        .await?;
    Ok(Json(GroupPresentResponse {
        present: GroupPresentDto::from(present),
    }))
}

pub async fn unclaim_present(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, present_id)): Path<(String, String)>,
) -> Result<Json<GroupPresentResponse>, ApiError> {
    let present = state
        .present_service
        .unclaim_present(
            &user.id,
            &GroupId::new(group_id),
            &PresentId::new(present_id),
        )
        .await?;
    Ok(Json(GroupPresentResponse {
        present: GroupPresentDto::from(present),
    }))
}

pub async fn mark_purchased(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path((group_id, present_id)): Path<(String, String)>,
    Json(payload): Json<MarkPurchasedRequest>,
) -> Result<Json<GroupPresentResponse>, ApiError> {
    let present = state
        .present_service
        .mark_purchased(
            &user.id,
            &GroupId::new(group_id),
            &PresentId::new(present_id),
            payload.purchased,
        )
        .await?;
    Ok(Json(GroupPresentResponse {
        present: GroupPresentDto::from(present),
    }))
}
