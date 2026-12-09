use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use url::Url;

use crate::adapters::inbound::http::AppState;
use crate::adapters::inbound::http::error::ApiErrorBody;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginTuple {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl OriginTuple {
    pub fn from_url_str(raw: &str) -> Option<Self> {
        let parsed = Url::parse(raw.trim()).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        let port = parsed.port_or_known_default()?;
        Some(Self { scheme, host, port })
    }
}

/// CSRF protection middleware for mutating cookie-authenticated requests (`POST`, `PUT`, `PATCH`, `DELETE`).
///
/// Enforces:
/// 1. Presence of a non-empty `X-Requested-With` custom header (non-simple CORS request).
/// 2. If `Sec-Fetch-Site` is present, it MUST be `same-origin`.
/// 3. If `Origin` is present, it MUST match the request's `Host` or the configured app origin.
pub async fn csrf_protect(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if is_mutating_method(req.method())
        && !is_csrf_valid(
            req.headers(),
            state.allowed_origin.as_ref(),
            state.cookie_secure,
        )
    {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiErrorBody {
                error: "csrf_rejected",
                message: "Cross-site request blocked".to_owned(),
            }),
        )
            .into_response();
    }

    next.run(req).await
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn is_csrf_valid(
    headers: &HeaderMap,
    allowed_origin: Option<&OriginTuple>,
    cookie_secure: bool,
) -> bool {
    // 1. Require non-empty X-Requested-With custom header
    let has_xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    if !has_xrw {
        return false;
    }

    // 2. If Sec-Fetch-Site is present, require same-origin
    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return false;
        };
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return false;
        }
    }

    // 3. If Origin is present, verify it matches request Host or configured app origin
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let Ok(origin_str) = origin_val.to_str() else {
            return false;
        };
        let Some(origin) = OriginTuple::from_url_str(origin_str) else {
            return false;
        };

        let matches_configured = allowed_origin.is_some_and(|allowed| allowed == &origin);
        let matches_host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|host_hdr| origin_matches_host_header(&origin, host_hdr, cookie_secure));

        if !matches_configured && !matches_host {
            return false;
        }
    }

    true
}

fn origin_matches_host_header(origin: &OriginTuple, host_header: &str, cookie_secure: bool) -> bool {
    if cookie_secure && origin.scheme != "https" {
        return false;
    }
    let synthetic = format!("{}://{}", origin.scheme, host_header.trim());
    OriginTuple::from_url_str(&synthetic).is_some_and(|host_tuple| &host_tuple == origin)
}
