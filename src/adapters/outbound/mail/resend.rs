use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};

use crate::application::ports::{EmailGateway, EmailSendReceipt, OutboundEmail};
use crate::config::{
    is_allowed_resend_base_url, is_valid_resend_api_key, sanitize_mail_from, sanitize_reply_to,
};
use crate::domain::errors::DomainError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const MIN_RETRY_DELAY: Duration = Duration::from_millis(250);
const MAX_RETRY_DELAY: Duration = Duration::from_millis(2000);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ResendTag {
    name: String,
    value: String,
}

#[derive(Serialize)]
struct ResendEmailPayload<'a> {
    from: &'a str,
    to: [&'a str; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<&'a str>,
    subject: &'a str,
    html: &'a str,
    text: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<ResendTag>,
}

#[derive(Deserialize)]
struct ResendEmailResponse {
    id: String,
}

#[derive(Deserialize)]
struct ResendErrorResponse {
    message: Option<String>,
    name: Option<String>,
}

/// Outbound Resend REST API email gateway (`POST {base_url}/emails`).
///
/// SECURITY & RELIABILITY PROPERTIES:
/// - Disables HTTP redirects (`Policy::none()`) so `Authorization: Bearer <key>` is never forwarded.
/// - Bounds connect timeout (3s), total timeout (8s), and response body size (64 KiB).
/// - Validates API key strictly as printable ASCII without control characters, redacts it in
///   `Debug`, and never includes it in error strings or logs.
/// - Asserts CR/LF-free `to`, `subject`, and `idempotency_key` at the gateway boundary.
/// - Sends `Idempotency-Key` and retries at most once on transient 429/502/503/504 responses
///   (honoring numeric `Retry-After` clamped to 250ms..=2000ms on 429) with the identical
///   `Idempotency-Key` to prevent duplicate deliveries.
pub struct ResendEmailGateway {
    client: reqwest::Client,
    api_key: String,
    endpoint_url: String,
    from_address: String,
    reply_to: Option<String>,
}

impl fmt::Debug for ResendEmailGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendEmailGateway")
            .field("api_key", &"[REDACTED]")
            .field("endpoint_url", &self.endpoint_url)
            .field("from_address", &self.from_address)
            .field("reply_to", &self.reply_to)
            .finish()
    }
}

impl ResendEmailGateway {
    pub fn new(
        api_key: String,
        base_url: String,
        from_address: String,
        reply_to: Option<String>,
        allow_local_endpoint: bool,
    ) -> Result<Self, DomainError> {
        let trimmed_key = api_key.trim().to_owned();
        if !is_valid_resend_api_key(&trimmed_key) {
            return Err(DomainError::ValidationError(
                "RESEND_API_KEY is missing or contains invalid characters".to_owned(),
            ));
        }

        let clean_base = base_url.trim().trim_end_matches('/').to_owned();
        if !is_allowed_resend_base_url(&clean_base, allow_local_endpoint) {
            return Err(DomainError::ValidationError(
                "RESEND_API_BASE_URL is not allowed".to_owned(),
            ));
        }

        let valid_from = sanitize_mail_from(&from_address).ok_or_else(|| {
            DomainError::ValidationError("MAIL_FROM must be a valid sender address".to_owned())
        })?;

        let valid_reply_to = match reply_to {
            Some(ref r) if !r.trim().is_empty() => Some(sanitize_reply_to(r).ok_or_else(|| {
                DomainError::ValidationError(
                    "MAIL_REPLY_TO must be a valid email address".to_owned(),
                )
            })?),
            _ => None,
        };

        let tls_config = crate::adapters::outbound::crypto::tls_pq::build_pq_tls_client_config()?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .user_agent("apresentforall/0.1")
            .build()
            .map_err(|e| {
                DomainError::ExternalServiceError(format!("failed to build mail HTTP client: {e}"))
            })?;

        Ok(Self {
            client,
            api_key: trimmed_key,
            endpoint_url: format!("{clean_base}/emails"),
            from_address: valid_from,
            reply_to: valid_reply_to,
        })
    }

    async fn send_once(&self, email: &OutboundEmail) -> Result<EmailSendReceipt, SendAttemptError> {
        // Defense-in-depth header injection boundary guard
        if contains_crlf(&email.to)
            || contains_crlf(&email.subject)
            || contains_crlf(&email.idempotency_key)
        {
            return Err(SendAttemptError {
                retryable: false,
                retry_delay: MIN_RETRY_DELAY,
                validation_error: true,
                message: "outbound email header fields must not contain CR or LF".to_owned(),
            });
        }

        let tags = email
            .tags
            .iter()
            .filter_map(|(k, v)| {
                let name = sanitize_resend_tag(k);
                let value = sanitize_resend_tag(v);
                if name.is_empty() || value.is_empty() {
                    None
                } else {
                    Some(ResendTag { name, value })
                }
            })
            .collect();

        let payload = ResendEmailPayload {
            from: &self.from_address,
            to: [&email.to],
            reply_to: self.reply_to.as_deref(),
            subject: &email.subject,
            html: &email.html,
            text: &email.text,
            tags,
        };

        let mut response = self
            .client
            .post(&self.endpoint_url)
            .bearer_auth(&self.api_key)
            .header("Idempotency-Key", &email.idempotency_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                let retryable = e.is_timeout() || e.is_connect();
                SendAttemptError {
                    retryable,
                    retry_delay: MIN_RETRY_DELAY,
                    validation_error: false,
                    message: format!("Resend HTTP transport error: {}", sanitize_transport_err(&e)),
                }
            })?;

        let status = response.status();
        let retry_delay = if status == StatusCode::TOO_MANY_REQUESTS {
            parse_retry_after_delay(response.headers())
        } else {
            MIN_RETRY_DELAY
        };

        let body_bytes = read_bounded_body(&mut response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|e| SendAttemptError {
                retryable: false,
                retry_delay: MIN_RETRY_DELAY,
                validation_error: false,
                message: format!("Resend response read error: {e}"),
            })?;
        let body_text = String::from_utf8_lossy(&body_bytes);

        if status.is_success() {
            let parsed: ResendEmailResponse =
                serde_json::from_str(&body_text).map_err(|e| SendAttemptError {
                    retryable: false,
                    retry_delay: MIN_RETRY_DELAY,
                    validation_error: false,
                    message: format!("Resend returned unexpected JSON body: {e}"),
                })?;
            return Ok(EmailSendReceipt {
                provider: "resend".to_owned(),
                provider_message_id: parsed.id,
            });
        }

        let retryable = matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        );

        let detail = serde_json::from_str::<ResendErrorResponse>(&body_text)
            .ok()
            .and_then(|err| match (err.name, err.message) {
                (Some(n), Some(m)) => Some(format!("{n}: {m}")),
                (None, Some(m)) => Some(m),
                (Some(n), None) => Some(n),
                (None, None) => None,
            })
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));

        Err(SendAttemptError {
            retryable,
            retry_delay,
            validation_error: false,
            message: format!(
                "Resend API rejected request (status {}): {}",
                status.as_u16(),
                truncate_error(&detail, 180)
            ),
        })
    }
}

#[async_trait]
impl EmailGateway for ResendEmailGateway {
    fn is_configured(&self) -> bool {
        true
    }

    fn provider_name(&self) -> &'static str {
        "resend"
    }

    fn sender_address(&self) -> Option<&str> {
        Some(&self.from_address)
    }

    async fn send(&self, email: &OutboundEmail) -> Result<EmailSendReceipt, DomainError> {
        match self.send_once(email).await {
            Ok(receipt) => Ok(receipt),
            Err(first_err) if first_err.retryable => {
                tracing::warn!(
                    error = %first_err.message,
                    idempotency_key = %email.idempotency_key,
                    retry_delay_ms = first_err.retry_delay.as_millis() as u64,
                    "Resend transient error; retrying once with same Idempotency-Key"
                );
                tokio::time::sleep(first_err.retry_delay).await;
                self.send_once(email).await.map_err(|e| e.into_domain_error())
            }
            Err(err) => Err(err.into_domain_error()),
        }
    }
}

struct SendAttemptError {
    retryable: bool,
    retry_delay: Duration,
    validation_error: bool,
    message: String,
}

impl SendAttemptError {
    fn into_domain_error(self) -> DomainError {
        if self.validation_error {
            DomainError::ValidationError(self.message)
        } else {
            DomainError::ExternalServiceError(self.message)
        }
    }
}

async fn read_bounded_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| sanitize_transport_err(&e))?
    {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(buf)
}

fn parse_retry_after_delay(headers: &reqwest::header::HeaderMap) -> Duration {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| Duration::from_secs(secs).clamp(MIN_RETRY_DELAY, MAX_RETRY_DELAY))
        .unwrap_or(MIN_RETRY_DELAY)
}

fn contains_crlf(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

fn sanitize_resend_tag(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(256)
        .collect()
}

fn sanitize_transport_err(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "request timed out".to_owned()
    } else if err.is_connect() {
        "connection failed".to_owned()
    } else if err.is_redirect() {
        "unexpected redirect rejected".to_owned()
    } else {
        "network failure".to_owned()
    }
}

fn is_email_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '<' | '>' | '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}'
        )
}

fn push_scrubbed_token(out: &mut String, token: &str) {
    let core = token.trim_matches(|c: char| matches!(c, '.' | '!' | '?'));
    let looks_like_email = core
        .split_once('@')
        .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.') && !domain.contains('@'));
    if looks_like_email {
        out.push_str("[REDACTED_EMAIL]");
    } else {
        out.push_str(token);
    }
}

fn scrub_email_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_idx = 0usize;
    for (idx, ch) in input.char_indices() {
        if is_email_delimiter(ch) {
            if idx > last_idx {
                push_scrubbed_token(&mut out, &input[last_idx..idx]);
            }
            out.push(ch);
            last_idx = idx + ch.len_utf8();
        }
    }
    if last_idx < input.len() {
        push_scrubbed_token(&mut out, &input[last_idx..]);
    }
    out
}

fn truncate_error(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let scrubbed = scrub_email_tokens(&cleaned);
    if scrubbed.chars().count() <= max_chars {
        scrubbed
    } else {
        scrubbed
            .chars()
            .take(max_chars)
            .collect::<String>()
            .trim()
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    use super::*;

    #[test]
    fn retry_after_header_is_clamped_between_250ms_and_2000ms() {
        let mut headers = HeaderMap::new();
        assert_eq!(parse_retry_after_delay(&headers), Duration::from_millis(250));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(parse_retry_after_delay(&headers), Duration::from_millis(250));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("1"));
        assert_eq!(parse_retry_after_delay(&headers), Duration::from_millis(1000));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("60"));
        assert_eq!(parse_retry_after_delay(&headers), Duration::from_millis(2000));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("not-a-number"));
        assert_eq!(parse_retry_after_delay(&headers), Duration::from_millis(250));
    }

    #[test]
    fn gateway_rejects_control_and_non_ascii_api_keys_and_crlf_headers() {
        assert!(ResendEmailGateway::new(
            "bad\x00key".to_owned(),
            "https://api.resend.com".to_owned(),
            "gifts@example.com".to_owned(),
            None,
            false,
        )
        .is_err());

        assert!(ResendEmailGateway::new(
            "bad-key-é".to_owned(),
            "https://api.resend.com".to_owned(),
            "gifts@example.com".to_owned(),
            None,
            false,
        )
        .is_err());

        // CRLF injection in from_address and reply_to must be rejected on construction
        assert!(ResendEmailGateway::new(
            "re_valid_key".to_owned(),
            "https://api.resend.com".to_owned(),
            "gifts@example.com\r\nBcc: evil@attacker.test".to_owned(),
            None,
            false,
        )
        .is_err());

        assert!(ResendEmailGateway::new(
            "re_valid_key".to_owned(),
            "https://api.resend.com".to_owned(),
            "gifts@example.com".to_owned(),
            Some("reply@example.com\nX-Evil: 1".to_owned()),
            false,
        )
        .is_err());
    }

    #[tokio::test]
    async fn gateway_send_rejects_crlf_in_to_subject_and_idempotency_key() {
        let gateway = ResendEmailGateway::new(
            "re_valid_key".to_owned(),
            "http://127.0.0.1:9".to_owned(),
            "gifts@example.com".to_owned(),
            None,
            true,
        )
        .expect("valid gateway");

        for (to, subject, idem) in [
            ("victim@example.com\r\nBcc: evil@test.com", "Subject", "idem-1"),
            ("victim@example.com", "Subject\r\nBcc: evil@test.com", "idem-2"),
            ("victim@example.com", "Subject", "idem-3\r\nX-Injected: yes"),
        ] {
            let err = gateway
                .send(&OutboundEmail {
                    to: to.to_owned(),
                    subject: subject.to_owned(),
                    html: "<p>Hello</p>".to_owned(),
                    text: "Hello".to_owned(),
                    idempotency_key: idem.to_owned(),
                    tags: Vec::new(),
                })
                .await
                .expect_err("CRLF must fail validation before network send");
            assert!(
                matches!(err, DomainError::ValidationError(_)),
                "expected ValidationError, got {err:?}"
            );
        }
    }

    #[test]
    fn truncate_error_redacts_email_tokens() {
        let out = truncate_error(
            r#"Suppression list matched <secret.user@example.com>, alice@example.com,bob@test.org and ["carol@a.co","dave@b.co"]; mailto:eve@c.org."#,
            240,
        );
        for raw in [
            "secret.user@example.com",
            "alice@example.com",
            "bob@test.org",
            "carol@a.co",
            "dave@b.co",
            "eve@c.org",
        ] {
            assert!(!out.contains(raw), "leaked email {raw} in: {out}");
        }
        assert!(out.contains("[REDACTED_EMAIL]"));
    }
}
