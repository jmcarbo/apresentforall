use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("authentication required")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("recipients cannot claim, unclaim, or mark their own presents as purchased")]
    SelfActionForbidden,

    #[error("present is already claimed by another member")]
    AlreadyClaimed,

    #[error("only the member who claimed this present can perform this action")]
    NotClaimer,

    #[error("user is not a member of this group")]
    NotGroupMember,

    #[error("resource not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("validation error: {0}")]
    ValidationError(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("metadata unavailable ({code}): {message}")]
    MetadataUnavailable {
        code: &'static str,
        message: String,
    },

    #[error("external service error: {0}")]
    ExternalServiceError(String),

    #[error("storage error: {0}")]
    StorageError(String),
}
