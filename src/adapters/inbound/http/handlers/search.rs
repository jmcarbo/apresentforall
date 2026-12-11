use axum::Json;
use axum::extract::{RawQuery, State};

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{GlobalSearchQueryParams, GlobalSearchResponseDto};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;

pub async fn global_search(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<GlobalSearchResponseDto>, ApiError> {
    let params = GlobalSearchQueryParams::from_raw_query_string(raw_qs.as_deref())?;
    let query = params.into_domain_query()?;
    let view = state.search_service.search(&user.id, &query).await?;
    Ok(Json(GlobalSearchResponseDto::from(view)))
}
