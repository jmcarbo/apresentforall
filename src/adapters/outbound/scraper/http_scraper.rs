use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, LOCATION, USER_AGENT};
use scraper::{Html, Selector};
use serde_json::Value;
use url::{Host, Url};

use crate::application::ports::UrlMetadataFetcher;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::errors::DomainError;
use crate::domain::rules::{MAX_PRICE_CENTS, validate_http_url};

const PER_HOP_TIMEOUT_SECS: u64 = 8;
const OVERALL_FETCH_TIMEOUT_SECS: u64 = 12;
const MAX_BODY_BYTES: usize = 1_048_576; // 1 MB
const MAX_REDIRECTS: usize = 5;
const MAX_EXTRACTED_NAME_LEN: usize = 200;
const MAX_EXTRACTED_DESC_LEN: usize = 1000;
const BOT_USER_AGENT: &str =
    "Mozilla/5.0 (compatible; APresentForAllBot/1.0; +https://apresentforall.local)";

/// Marker error returned from `SsrfSafeResolver` when DNS resolves to a forbidden address.
#[derive(Debug)]
struct SsrfBlockedError(String);

impl fmt::Display for SsrfBlockedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for SsrfBlockedError {}

/// Single-resolution SSRF-safe DNS resolver injected directly into `reqwest`.
///
/// Eliminates DNS rebinding TOCTOU: resolves DNS exactly once, validates every returned
/// IP address against `is_forbidden_ip`, and hands only verified `SocketAddr`s to reqwest.
struct SsrfSafeResolver {
    allow_private_urls: bool,
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private_urls;
        let host = name.as_str().to_owned();

        Box::pin(async move {
            if !allow_private && is_forbidden_hostname(&host) {
                return Err(Box::new(SsrfBlockedError(
                    "private or loopback hostnames are not allowed".to_owned(),
                )) as Box<dyn StdError + Send + Sync>);
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn StdError + Send + Sync>)?
                .collect();

            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS resolution returned no addresses",
                )) as Box<dyn StdError + Send + Sync>);
            }

            if !allow_private {
                for addr in &resolved {
                    if is_forbidden_ip(addr.ip()) {
                        return Err(Box::new(SsrfBlockedError(
                            "URL resolves to a forbidden private, loopback, or link-local IP address"
                                .to_owned(),
                        )) as Box<dyn StdError + Send + Sync>);
                    }
                }
            }

            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

pub struct HttpUrlMetadataFetcher {
    http: reqwest::Client,
    allow_private_urls: bool,
}

impl HttpUrlMetadataFetcher {
    pub fn new(allow_private_urls: bool) -> Result<Self, DomainError> {
        let resolver = Arc::new(SsrfSafeResolver { allow_private_urls });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(PER_HOP_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(resolver)
            .build()
            .map_err(|e| {
                DomainError::ExternalServiceError(format!(
                    "failed to initialize scraper HTTP client: {e}"
                ))
            })?;

        Ok(Self {
            http,
            allow_private_urls,
        })
    }

    /// Pre-validates URL scheme, forbidden hostnames (including trailing-dot FQDNs),
    /// and literal IP addresses (which hyper connects to without invoking `dns::Resolve`).
    fn validate_url_precheck(&self, url: &Url) -> Result<(), DomainError> {
        validate_http_url(url.as_str(), "url")?;

        if self.allow_private_urls {
            return Ok(());
        }

        let host = url.host().ok_or_else(|| {
            DomainError::ValidationError("url must contain a valid host".to_owned())
        })?;

        match host {
            Host::Ipv4(v4) => {
                if is_forbidden_ip(IpAddr::V4(v4)) {
                    return Err(DomainError::ValidationError(
                        "private, loopback, or link-local IP addresses are not allowed".to_owned(),
                    ));
                }
            }
            Host::Ipv6(v6) => {
                if is_forbidden_ip(IpAddr::V6(v6)) {
                    return Err(DomainError::ValidationError(
                        "private, loopback, or link-local IP addresses are not allowed".to_owned(),
                    ));
                }
            }
            Host::Domain(domain) => {
                if is_forbidden_hostname(domain) {
                    return Err(DomainError::ValidationError(
                        "private or loopback URLs are not allowed".to_owned(),
                    ));
                }
            }
        }

        Ok(())
    }

    async fn fetch_with_redirects(&self, url: &Url) -> Result<ExtractedPresentMetadata, DomainError> {
        let mut current_url = url.clone();

        for hop in 0..=MAX_REDIRECTS {
            self.validate_url_precheck(&current_url)?;

            let mut response = self
                .http
                .get(current_url.clone())
                .header(USER_AGENT, BOT_USER_AGENT)
                .header(
                    ACCEPT,
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                )
                .send()
                .await
                .map_err(map_reqwest_error)?;

            if response.status().is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(DomainError::ExternalServiceError(
                        "too many redirects while fetching URL".to_owned(),
                    ));
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        DomainError::ExternalServiceError(
                            "redirect response missing Location header".to_owned(),
                        )
                    })?;
                current_url = current_url.join(location).map_err(|e| {
                    DomainError::ExternalServiceError(format!("invalid redirect URL: {e}"))
                })?;
                continue;
            }

            if !response.status().is_success() {
                return Err(DomainError::ExternalServiceError(format!(
                    "target page returned HTTP {}",
                    response.status()
                )));
            }

            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| {
                DomainError::ExternalServiceError(format!("failed reading response body: {e}"))
            })? {
                let remaining = MAX_BODY_BYTES.saturating_sub(bytes.len());
                if remaining == 0 {
                    break;
                }
                if chunk.len() <= remaining {
                    bytes.extend_from_slice(&chunk);
                } else {
                    bytes.extend_from_slice(&chunk[..remaining]);
                    break;
                }
            }

            let html = String::from_utf8_lossy(&bytes);
            return Ok(extract_metadata_from_html(&html, &current_url));
        }

        Err(DomainError::ExternalServiceError(
            "failed to resolve URL after redirects".to_owned(),
        ))
    }
}

fn map_reqwest_error(err: reqwest::Error) -> DomainError {
    let mut source: Option<&(dyn StdError + 'static)> = Some(&err);
    while let Some(cur) = source {
        if let Some(ssrf) = cur.downcast_ref::<SsrfBlockedError>() {
            return DomainError::ValidationError(ssrf.0.clone());
        }
        source = cur.source();
    }
    DomainError::ExternalServiceError(format!("failed to fetch URL: {err}"))
}

#[async_trait]
impl UrlMetadataFetcher for HttpUrlMetadataFetcher {
    async fn fetch_metadata(&self, url: &Url) -> Result<ExtractedPresentMetadata, DomainError> {
        tokio::time::timeout(
            Duration::from_secs(OVERALL_FETCH_TIMEOUT_SECS),
            self.fetch_with_redirects(url),
        )
        .await
        .map_err(|_| {
            DomainError::ExternalServiceError(
                "timed out while fetching product URL metadata".to_owned(),
            )
        })?
    }
}

/// Checks whether a hostname is a local/private reserved name, stripping trailing FQDN dots first.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    normalized.is_empty()
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
}

/// Pure HTML metadata extractor supporting JSON-LD Product, OpenGraph, Twitter Cards,
/// standard HTML tags, and URL slug fallback.
pub fn extract_metadata_from_html(html: &str, base_url: &Url) -> ExtractedPresentMetadata {
    let document = Html::parse_document(html);

    let json_ld = extract_json_ld_product(&document);

    let og_title = meta_content(&document, "property", "og:title")
        .or_else(|| meta_content(&document, "name", "og:title"));
    let og_desc = meta_content(&document, "property", "og:description")
        .or_else(|| meta_content(&document, "name", "og:description"));
    let og_image = meta_content(&document, "property", "og:image")
        .or_else(|| meta_content(&document, "name", "og:image"));
    let og_site_name = meta_content(&document, "property", "og:site_name")
        .or_else(|| meta_content(&document, "name", "og:site_name"));

    let tw_title = meta_content(&document, "name", "twitter:title")
        .or_else(|| meta_content(&document, "property", "twitter:title"));
    let tw_desc = meta_content(&document, "name", "twitter:description")
        .or_else(|| meta_content(&document, "property", "twitter:description"));
    let tw_image = meta_content(&document, "name", "twitter:image")
        .or_else(|| meta_content(&document, "property", "twitter:image"));

    let html_title = first_text(&document, "title");
    let meta_desc = meta_content(&document, "name", "description");
    let h1_text = first_text(&document, "h1");
    let first_p = first_substantial_paragraph(&document);

    let og_price = meta_content(&document, "property", "product:price:amount")
        .or_else(|| meta_content(&document, "name", "product:price:amount"))
        .or_else(|| meta_content(&document, "property", "og:price:amount"))
        .or_else(|| meta_content(&document, "name", "og:price:amount"));
    let og_currency = meta_content(&document, "property", "product:price:currency")
        .or_else(|| meta_content(&document, "name", "product:price:currency"))
        .or_else(|| meta_content(&document, "property", "og:price:currency"))
        .or_else(|| meta_content(&document, "name", "og:price:currency"));

    let raw_name = json_ld
        .name
        .or(og_title)
        .or(tw_title)
        .or(html_title)
        .or(h1_text)
        .or_else(|| fallback_name_from_url(base_url));

    let raw_description = json_ld
        .description
        .or(og_desc)
        .or(tw_desc)
        .or(meta_desc)
        .or(first_p);

    let raw_image = json_ld.image.or(og_image).or(tw_image);

    let resolved_image = raw_image.and_then(|img| resolve_http_image_url(&img, base_url));

    let price_cents = json_ld
        .price_cents
        .or_else(|| og_price.as_deref().and_then(parse_price_to_cents));

    let currency = json_ld
        .currency
        .or_else(|| og_currency.as_deref().and_then(normalize_currency));

    let site_name = og_site_name
        .or_else(|| {
            base_url
                .host_str()
                .map(|h| h.trim_start_matches("www.").to_owned())
        })
        .map(|s| truncate_clean(&s, 120));

    ExtractedPresentMetadata {
        url: base_url.to_string(),
        name: raw_name.map(|s| truncate_clean(&s, MAX_EXTRACTED_NAME_LEN)),
        description: raw_description.map(|s| truncate_clean(&s, MAX_EXTRACTED_DESC_LEN)),
        image_url: resolved_image,
        site_name,
        price_cents,
        currency,
    }
}

#[derive(Default)]
struct JsonLdProduct {
    name: Option<String>,
    description: Option<String>,
    image: Option<String>,
    price_cents: Option<u64>,
    currency: Option<String>,
}

fn extract_json_ld_product(document: &Html) -> JsonLdProduct {
    let Ok(selector) = Selector::parse(r#"script[type="application/ld+json"]"#) else {
        return JsonLdProduct::default();
    };

    for el in document.select(&selector) {
        let raw_json: String = el.text().collect();
        let trimmed = raw_json.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(trimmed)
            && let Some(product) = find_product_in_json_ld(&value)
        {
            return product;
        }
    }

    JsonLdProduct::default()
}

fn find_product_in_json_ld(value: &Value) -> Option<JsonLdProduct> {
    match value {
        Value::Array(items) => items.iter().find_map(find_product_in_json_ld),
        Value::Object(map) => {
            if is_product_type(map.get("@type")) {
                let name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(clean_non_empty);
                let description = map
                    .get("description")
                    .and_then(Value::as_str)
                    .and_then(clean_non_empty);
                let image = map.get("image").and_then(extract_json_ld_image);
                let (price_cents, currency) = map
                    .get("offers")
                    .map(extract_json_ld_offers)
                    .unwrap_or((None, None));

                if name.is_some()
                    || description.is_some()
                    || image.is_some()
                    || price_cents.is_some()
                {
                    return Some(JsonLdProduct {
                        name,
                        description,
                        image,
                        price_cents,
                        currency,
                    });
                }
            }

            if let Some(graph) = map.get("@graph") {
                return find_product_in_json_ld(graph);
            }
            None
        }
        _ => None,
    }
}

fn extract_json_ld_offers(val: &Value) -> (Option<u64>, Option<String>) {
    match val {
        Value::Object(obj) => {
            let price = obj
                .get("price")
                .or_else(|| obj.get("lowPrice"))
                .and_then(parse_json_price_value);
            let currency = obj
                .get("priceCurrency")
                .and_then(Value::as_str)
                .and_then(normalize_currency);
            if price.is_some() || currency.is_some() {
                return (price, currency);
            }
            if let Some(nested) = obj.get("offers") {
                return extract_json_ld_offers(nested);
            }
            (None, None)
        }
        Value::Array(arr) => {
            let mut best_currency = None;
            for item in arr {
                let (p, c) = extract_json_ld_offers(item);
                if p.is_some() {
                    return (p, c.or(best_currency));
                }
                if best_currency.is_none() {
                    best_currency = c;
                }
            }
            (None, best_currency)
        }
        _ => (None, None),
    }
}

fn parse_json_price_value(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => parse_price_to_cents(&n.to_string()),
        Value::String(s) => parse_price_to_cents(s),
        _ => None,
    }
}

/// Parses a human-formatted or numeric price string into integer minor units (cents),
/// supporting both US (`49.99`, `1,299.50`) and European (`49,99`, `1.299,50`) formats.
pub fn parse_price_to_cents(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('-') {
        return None;
    }

    let first_digit = trimmed.find(|c: char| c.is_ascii_digit())?;
    let last_digit = trimmed.rfind(|c: char| c.is_ascii_digit())?;
    let span = &trimmed[first_digit..=last_digit];

    if !span
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | ' ' | '\u{00a0}'))
    {
        return None;
    }

    let compact: String = span
        .chars()
        .filter(|c| !matches!(c, ' ' | '\u{00a0}'))
        .collect();

    let dot_count = compact.matches('.').count();
    let comma_count = compact.matches(',').count();

    let (int_str, frac_str): (String, &str) = match (dot_count > 0, comma_count > 0) {
        (true, true) => {
            let last_dot = compact.rfind('.')?;
            let last_comma = compact.rfind(',')?;
            let (dec_idx, thousands_sep) = if last_dot > last_comma {
                (last_dot, ',')
            } else {
                (last_comma, '.')
            };
            let int_part = &compact[..dec_idx];
            let frac_part = &compact[dec_idx + 1..];
            if frac_part.is_empty()
                || frac_part.contains('.')
                || frac_part.contains(',')
                || !frac_part.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let cleaned_int: String = int_part.chars().filter(|c| *c != thousands_sep).collect();
            if cleaned_int.is_empty() || !cleaned_int.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (cleaned_int, frac_part)
        }
        (true, false) => {
            if dot_count > 1 {
                let parts: Vec<&str> = compact.split('.').collect();
                if parts.iter().any(|p| p.is_empty())
                    || parts[1..].iter().any(|p| p.len() != 3)
                {
                    return None;
                }
                (parts.concat(), "")
            } else {
                let (int_part, frac_part) = compact.split_once('.')?;
                if int_part.is_empty() || frac_part.is_empty() {
                    return None;
                }
                (int_part.to_owned(), frac_part)
            }
        }
        (false, true) => {
            if comma_count > 1 {
                let parts: Vec<&str> = compact.split(',').collect();
                if parts.iter().any(|p| p.is_empty())
                    || parts[1..].iter().any(|p| p.len() != 3)
                {
                    return None;
                }
                (parts.concat(), "")
            } else {
                let (int_part, frac_part) = compact.split_once(',')?;
                if int_part.is_empty() || frac_part.is_empty() {
                    return None;
                }
                if frac_part.len() == 3 {
                    // US thousands separator e.g. "1,299"
                    (format!("{int_part}{frac_part}"), "")
                } else if frac_part.len() <= 2 {
                    // European decimal comma e.g. "49,99" or "49,9"
                    (int_part.to_owned(), frac_part)
                } else {
                    return None;
                }
            }
        }
        (false, false) => (compact, ""),
    };

    let major: u64 = int_str.parse().ok()?;
    let mut minor: u64 = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<u64>().ok()?.checked_mul(10)?,
        2 => frac_str.parse::<u64>().ok()?,
        _ => {
            let first_two: u64 = frac_str[..2].parse().ok()?;
            let third = frac_str.as_bytes()[2] - b'0';
            if third >= 5 {
                first_two + 1
            } else {
                first_two
            }
        }
    };

    let mut total_major = major;
    if minor >= 100 {
        total_major = total_major.checked_add(1)?;
        minor -= 100;
    }

    let total_cents = total_major.checked_mul(100)?.checked_add(minor)?;
    if total_cents > MAX_PRICE_CENTS {
        return None;
    }
    Some(total_cents)
}

fn normalize_currency(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "€" => return Some("EUR".to_owned()),
        "$" => return Some("USD".to_owned()),
        "£" => return Some("GBP".to_owned()),
        _ => {}
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.len() == 3 && upper.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(upper)
    } else {
        None
    }
}

fn is_product_type(val: Option<&Value>) -> bool {
    match val {
        Some(Value::String(s)) => s.eq_ignore_ascii_case("Product"),
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("Product"))),
        _ => false,
    }
}

fn extract_json_ld_image(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => clean_non_empty(s),
        Value::Array(arr) => arr.iter().find_map(extract_json_ld_image),
        Value::Object(obj) => obj
            .get("url")
            .or_else(|| obj.get("contentUrl"))
            .and_then(Value::as_str)
            .and_then(clean_non_empty),
        _ => None,
    }
}

fn meta_content(document: &Html, attr_name: &str, attr_value: &str) -> Option<String> {
    let selector = Selector::parse("meta").ok()?;
    for el in document.select(&selector) {
        let matches = el
            .value()
            .attr(attr_name)
            .is_some_and(|v| v.eq_ignore_ascii_case(attr_value));
        if matches
            && let Some(content) = el.value().attr("content").and_then(clean_non_empty)
        {
            return Some(content);
        }
    }
    None
}

fn first_text(document: &Html, selector_str: &str) -> Option<String> {
    let selector = Selector::parse(selector_str).ok()?;
    for el in document.select(&selector) {
        let joined: String = el.text().collect();
        if let Some(clean) = clean_non_empty(&joined) {
            return Some(clean);
        }
    }
    None
}

fn first_substantial_paragraph(document: &Html) -> Option<String> {
    let selector = Selector::parse("p").ok()?;
    for el in document.select(&selector) {
        let joined: String = el.text().collect();
        if let Some(clean) = clean_non_empty(&joined)
            && clean.chars().count() >= 30
        {
            return Some(clean);
        }
    }
    None
}

fn resolve_http_image_url(candidate: &str, base_url: &Url) -> Option<String> {
    let resolved = base_url.join(candidate.trim()).ok()?;
    match resolved.scheme() {
        "http" | "https" if resolved.host_str().is_some() => Some(resolved.into()),
        _ => None,
    }
}

fn fallback_name_from_url(url: &Url) -> Option<String> {
    let segment = url
        .path_segments()?
        .rev()
        .find(|s| !s.trim().is_empty())?;
    let stripped = segment
        .trim_end_matches(".html")
        .trim_end_matches(".htm")
        .trim_end_matches(".php");
    let words: Vec<String> = stripped
        .split(['-', '_', '+'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect();

    if words.is_empty() {
        url.host_str().map(ToOwned::to_owned)
    } else {
        Some(words.join(" "))
    }
}

fn clean_non_empty(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        collapsed.chars().take(max_chars).collect()
    }
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || octets[0] == 0 // 0.0.0.0/8
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF Protocol Assignments 192.0.0.0/24
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) // Benchmarking 198.18.0.0/15
        || octets[0] >= 240 // Reserved 240.0.0.0/4
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }

    // IPv4-mapped IPv6 addresses (::ffff:0:0/96)
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }

    // Deprecated IPv4-compatible IPv6 addresses (::/96, e.g. ::127.0.0.1)
    if let Some(compat) = v6.to_ipv4() {
        return is_forbidden_ipv4(compat);
    }

    let segs = v6.segments();

    // NAT64 well-known prefix (64:ff9b::/96): inspect embedded IPv4 in the final 32 bits
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_ipv4(embedded);
    }

    // NAT64 local-use prefix (64:ff9b:1::/48)
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    // Unique local addresses (fc00::/7)
    let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
    // Link-local unicast (fe80::/10)
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    // Deprecated site-local (fec0::/10)
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    // 6to4 (2002::/16) — can embed private IPv4 relays
    let is_6to4 = segs[0] == 0x2002;
    // Teredo tunneling (2001::/32)
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    // Discard-only prefix (100::/64)
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    // Documentation prefix (2001:db8::/32)
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;

    is_nat64_local
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_6to4
        || is_teredo
        || is_discard
        || is_documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_json_ld_product_with_highest_priority() {
        let html = r#"
        <html>
          <head>
            <title>Fallback Title</title>
            <meta property="og:title" content="OG Title" />
            <meta property="og:site_name" content="BestShop" />
            <script type="application/ld+json">
              {
                "@context": "https://schema.org",
                "@type": "Product",
                "name": "Mechanical Keyboard 75%",
                "description": "Hot-swappable aluminum tactile keyboard.",
                "image": "/images/kb75.png"
              }
            </script>
          </head>
          <body><h1>Header</h1></body>
        </html>
        "#;
        let url = Url::parse("https://shop.example.com/items/kb75").unwrap();
        let meta = extract_metadata_from_html(html, &url);

        assert_eq!(meta.name.as_deref(), Some("Mechanical Keyboard 75%"));
        assert_eq!(
            meta.description.as_deref(),
            Some("Hot-swappable aluminum tactile keyboard.")
        );
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://shop.example.com/images/kb75.png")
        );
        assert_eq!(meta.site_name.as_deref(), Some("BestShop"));
    }

    #[test]
    fn extracts_opengraph_and_rejects_javascript_image() {
        let html = r#"
        <html>
          <head>
            <meta property="og:title" content="Pour-Over Coffee Kettle" />
            <meta property="og:description" content="Precision gooseneck stainless kettle." />
            <meta property="og:image" content="javascript:alert(1)" />
          </head>
        </html>
        "#;
        let url = Url::parse("https://coffee.example.com/kettle").unwrap();
        let meta = extract_metadata_from_html(html, &url);

        assert_eq!(meta.name.as_deref(), Some("Pour-Over Coffee Kettle"));
        assert_eq!(
            meta.description.as_deref(),
            Some("Precision gooseneck stainless kettle.")
        );
        assert_eq!(meta.image_url, None);
    }

    #[test]
    fn extracts_meta_description_and_url_slug_fallback() {
        let html = r#"
        <html>
          <head>
            <meta name="description" content="Cozy merino wool hiking socks for winter trails." />
          </head>
          <body></body>
        </html>
        "#;
        let url = Url::parse("https://outdoors.example.com/gear/merino-wool-socks.html").unwrap();
        let meta = extract_metadata_from_html(html, &url);

        assert_eq!(meta.name.as_deref(), Some("Merino Wool Socks"));
        assert_eq!(
            meta.description.as_deref(),
            Some("Cozy merino wool hiking socks for winter trails.")
        );
        assert_eq!(meta.site_name.as_deref(), Some("outdoors.example.com"));
    }

    #[test]
    fn ssrf_blocks_private_loopback_nat64_and_special_ipv4_ipv6_ranges() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.1",
            "198.18.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "2001:db8::1",
        ];
        for ip in blocked {
            assert!(
                is_forbidden_ip(ip.parse().unwrap()),
                "expected {ip} to be blocked"
            );
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "64:ff9b::93.184.216.34",
        ];
        for ip in allowed {
            assert!(
                !is_forbidden_ip(ip.parse().unwrap()),
                "expected {ip} to be allowed"
            );
        }
    }

    #[test]
    fn ssrf_blocks_trailing_dot_fqdn_hostnames() {
        for bad in [
            "localhost",
            "localhost.",
            "LOCALHOST..",
            "sub.localhost.",
            "printer.local.",
            "metadata.google.internal.",
        ] {
            assert!(
                is_forbidden_hostname(bad),
                "expected hostname {bad} to be blocked"
            );
        }

        assert!(!is_forbidden_hostname("shop.example.com"));
        assert!(!is_forbidden_hostname("shop.example.com."));
    }

    #[test]
    fn parses_prices_in_us_european_and_symbol_formats() {
        assert_eq!(parse_price_to_cents("49.99"), Some(4999));
        assert_eq!(parse_price_to_cents("49,99"), Some(4999));
        assert_eq!(parse_price_to_cents("49.9"), Some(4990));
        assert_eq!(parse_price_to_cents("49,9"), Some(4990));
        assert_eq!(parse_price_to_cents("50"), Some(5000));
        assert_eq!(parse_price_to_cents("$1,299.50"), Some(129_950));
        assert_eq!(parse_price_to_cents("€ 1.299,50"), Some(129_950));
        assert_eq!(parse_price_to_cents("1,299"), Some(129_900));
        assert_eq!(parse_price_to_cents("£19.95"), Some(1995));
        assert_eq!(parse_price_to_cents("-10.00"), None);
        assert_eq!(parse_price_to_cents("free"), None);
        assert_eq!(parse_price_to_cents(""), None);
    }

    #[test]
    fn extracts_price_and_currency_from_json_ld_offers_and_meta_tags() {
        let jsonld_single = r#"
        <html><head>
          <script type="application/ld+json">
            {
              "@context": "https://schema.org",
              "@type": "Product",
              "name": "Espresso Grinder",
              "offers": {
                "@type": "Offer",
                "price": 129.95,
                "priceCurrency": "eur"
              }
            }
          </script>
        </head></html>"#;
        let url = Url::parse("https://shop.example.com/grinder").unwrap();
        let meta = extract_metadata_from_html(jsonld_single, &url);
        assert_eq!(meta.price_cents, Some(12_995));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));

        let jsonld_array = r#"
        <html><head>
          <script type="application/ld+json">
            {
              "@context": "https://schema.org",
              "@type": "Product",
              "name": "Camping Tent",
              "offers": [
                { "@type": "Offer", "price": "249,50", "priceCurrency": "EUR" },
                { "@type": "Offer", "price": "279.00", "priceCurrency": "EUR" }
              ]
            }
          </script>
        </head></html>"#;
        let meta_arr = extract_metadata_from_html(jsonld_array, &url);
        assert_eq!(meta_arr.price_cents, Some(24_950));
        assert_eq!(meta_arr.currency.as_deref(), Some("EUR"));

        let og_meta = r#"
        <html><head>
          <meta property="og:title" content="Lego Train" />
          <meta property="product:price:amount" content="79.99" />
          <meta property="product:price:currency" content="USD" />
        </head></html>"#;
        let meta_og = extract_metadata_from_html(og_meta, &url);
        assert_eq!(meta_og.price_cents, Some(7_999));
        assert_eq!(meta_og.currency.as_deref(), Some("USD"));

        let og_price_alt = r#"
        <html><head>
          <meta property="og:title" content="Wool Scarf" />
          <meta property="og:price:amount" content="34,00" />
          <meta property="og:price:currency" content="GBP" />
        </head></html>"#;
        let meta_alt = extract_metadata_from_html(og_price_alt, &url);
        assert_eq!(meta_alt.price_cents, Some(3_400));
        assert_eq!(meta_alt.currency.as_deref(), Some("GBP"));
    }
}
