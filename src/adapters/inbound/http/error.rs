use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::domain::errors::DomainError;

#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: &'static str,
    pub message: String,
}

pub struct ApiError(pub DomainError);

impl From<DomainError> for ApiError {
    fn from(value: DomainError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self.0 {
            DomainError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required".to_owned(),
            ),
            DomainError::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "You do not have permission to perform this action".to_owned(),
            ),
            DomainError::SelfActionForbidden => (
                StatusCode::FORBIDDEN,
                "self_action_forbidden",
                "Recipients cannot claim, unclaim, or mark their own presents as purchased"
                    .to_owned(),
            ),
            DomainError::NotGroupMember => (
                StatusCode::FORBIDDEN,
                "not_group_member",
                "You are not a member of this group".to_owned(),
            ),
            DomainError::NotClaimer => (
                StatusCode::FORBIDDEN,
                "not_claimer",
                "Only the member who claimed this present can perform this action".to_owned(),
            ),
            DomainError::AlreadyClaimed => (
                StatusCode::CONFLICT,
                "already_claimed",
                "This present has already been claimed by another member".to_owned(),
            ),
            DomainError::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Requested resource was not found".to_owned(),
            ),
            DomainError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg),
            DomainError::ValidationError(msg) => (StatusCode::BAD_REQUEST, "validation_error", msg),
            DomainError::RateLimited(msg) => (StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg),
            DomainError::MetadataUnavailable { code, message } => {
                tracing::debug!(error_code = code, message = %message, "metadata unavailable");
                (StatusCode::BAD_GATEWAY, code, message)
            }
            DomainError::ExternalServiceError(msg) => {
                tracing::warn!(error = %msg, "external service error");
                (
                    StatusCode::BAD_GATEWAY,
                    "external_service_error",
                    "An upstream service request failed. Please try again.".to_owned(),
                )
            }
            DomainError::StorageError(msg) => {
                tracing::error!(error = %msg, "storage error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal storage error".to_owned(),
                )
            }
        };

        (
            status,
            Json(ApiErrorBody {
                error: code,
                message,
            }),
        )
            .into_response()
    }
}
