use axum::Json;
use axum::extract::{Path, State};

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::{BudgetResponse, BudgetSummaryDto, SetBudgetRequest};
use crate::adapters::inbound::http::error::ApiError;
use crate::adapters::inbound::http::extractors::AuthenticatedUser;
use crate::domain::ids::GroupId;

pub async fn get_my_budget(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
) -> Result<Json<BudgetResponse>, ApiError> {
    let summary = state
        .budget_service
        .get_my_budget(&user.id, &GroupId::new(group_id))
        .await?;
    Ok(Json(BudgetResponse {
        budget: BudgetSummaryDto::from(summary),
    }))
}

pub async fn set_my_budget(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(group_id): Path<String>,
    Json(payload): Json<SetBudgetRequest>,
) -> Result<Json<BudgetResponse>, ApiError> {
    let (total_budget_cents, subgroup_budgets) = payload.resolve()?;
    let summary = state
        .budget_service
        .set_my_budget(
            &user.id,
            &GroupId::new(group_id),
            total_budget_cents,
            subgroup_budgets,
        )
        .await?;
    Ok(Json(BudgetResponse {
        budget: BudgetSummaryDto::from(summary),
    }))
}
