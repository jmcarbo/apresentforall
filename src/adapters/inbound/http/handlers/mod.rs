use axum::http::{HeaderMap, header};

pub mod auth;
pub mod avatars;
pub mod budgets;
pub mod compliance;
pub mod deploy;
pub mod group_transfer;
pub mod groups;
pub mod health;
pub mod mail;
pub mod presents;
pub mod search;

pub(crate) fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    let lower = essence.to_ascii_lowercase();
    if lower == "application/json" {
        return true;
    }
    lower
        .strip_prefix("application/")
        .and_then(|rest| rest.strip_suffix("+json"))
        .is_some_and(|prefix| {
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        })
}
