use axum::Json;
use axum::extract::State;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::dto::FlyDeployInfoDto;

/// Read-only public Fly.io deployment metadata endpoint.
/// Never exposes credentials or secret values.
pub async fn fly_info(State(state): State<AppState>) -> Json<FlyDeployInfoDto> {
    Json((*state.fly_deploy_info).clone())
}
