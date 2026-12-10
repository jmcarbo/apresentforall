pub mod resend;

use async_trait::async_trait;

use crate::application::ports::{EmailGateway, EmailSendReceipt, OutboundEmail};
use crate::domain::errors::DomainError;

/// Graceful no-op outbound adapter used when no email provider is configured or mail is disabled.
#[derive(Debug, Default, Clone)]
pub struct DisabledEmailGateway;

#[async_trait]
impl EmailGateway for DisabledEmailGateway {
    fn is_configured(&self) -> bool {
        false
    }

    fn provider_name(&self) -> &'static str {
        "disabled"
    }

    fn sender_address(&self) -> Option<&str> {
        None
    }

    async fn send(&self, _email: &OutboundEmail) -> Result<EmailSendReceipt, DomainError> {
        Err(DomainError::ValidationError(
            "Email delivery is not configured on this server. Set RESEND_API_KEY and MAIL_FROM to enable email sending.".to_owned(),
        ))
    }
}
