use std::sync::LazyLock;

use scraper::{Html, Selector};
use serde_json::Value;
use url::Url;

use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_PRICE_CENTS;

pub const MAX_EXTRACTED_NAME_LEN: usize = 200;
pub const MAX_EXTRACTED_DESC_LEN: usize = 1000;
pub const MAX_EXTRACTED_SITE_LEN: usize = 120;
pub const MAX_IMAGE_URL_LEN: usize = 2048;

static SEL_JSON_LD: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse(r#"script[type="application/ld+json"]"#).ok());
static SEL_META: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("meta").ok());
static SEL_TITLE: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("title").ok());
static SEL_H1: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("h1").ok());
static SEL_P: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("p").ok());

/// Pure generic HTML metadata extractor supporting JSON-LD Product, OpenGraph, Twitter Cards,
/// standard HTML tags, and URL slug fallback.
pub fn extract_generic_metadata(document: &Html, base_url: &Url) -> ExtractedPresentMetadata {
    let json_ld = extract_json_ld_product(document);

    let og_title = meta_content(document, "property", "og:title")
        .or_else(|| meta_content(document, "name", "og:title"));
    let og_desc = meta_content(document, "property", "og:description")
        .or_else(|| meta_content(document, "name", "og:description"));
    let og_image = meta_content(document, "property", "og:image")
        .or_else(|| meta_content(document, "name", "og:image"));
    let og_site_name = meta_content(document, "property", "og:site_name")
        .or_else(|| meta_content(document, "name", "og:site_name"));

    let tw_title = meta_content(document, "name", "twitter:title")
        .or_else(|| meta_content(document, "property", "twitter:title"));
    let tw_desc = meta_content(document, "name", "twitter:description")
        .or_else(|| meta_content(document, "property", "twitter:description"));
    let tw_image = meta_content(document, "name", "twitter:image")
        .or_else(|| meta_content(document, "property", "twitter:image"));

    let html_title = first_text_by_selector(document, SEL_TITLE.as_ref());
    let meta_desc = meta_content(document, "name", "description");
    let h1_text = first_text_by_selector(document, SEL_H1.as_ref());
    let first_p = first_substantial_paragraph(document);

    let og_price = meta_content(document, "property", "product:price:amount")
        .or_else(|| meta_content(document, "name", "product:price:amount"))
        .or_else(|| meta_content(document, "property", "og:price:amount"))
        .or_else(|| meta_content(document, "name", "og:price:amount"));
    let og_currency = meta_content(document, "property", "product:price:currency")
        .or_else(|| meta_content(document, "name", "product:price:currency"))
        .or_else(|| meta_content(document, "property", "og:price:currency"))
        .or_else(|| meta_content(document, "name", "og:price:currency"));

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
        .map(|s| truncate_clean(&s, MAX_EXTRACTED_SITE_LEN));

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
    let Some(selector) = SEL_JSON_LD.as_ref() else {
        return JsonLdProduct::default();
    };

    for el in document.select(selector) {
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
/// supporting both US (`49.99`, `1,299.50`) and European (`49,99`, `1.299,50`, `1.299 €`) formats.
pub fn parse_price_to_cents(raw: &str) -> Option<u64> {
    let european_hint = raw.contains('€') || raw.to_ascii_uppercase().contains("EUR");
    parse_price_to_cents_with_locale(raw, european_hint)
}

/// Locale-aware variant of `parse_price_to_cents`.
///
/// When `prefer_european_thousands` is `true`, a single dot followed by exactly 3 digits
/// (such as `"1.299"` in Spanish/European Amazon prices) is interpreted as a thousands
/// separator (`129_900` cents) rather than a 3-decimal fractional number.
pub fn parse_price_to_cents_with_locale(
    raw: &str,
    prefer_european_thousands: bool,
) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('-') || trimmed.contains('%') {
        return None;
    }

    let first_digit = trimmed.find(|c: char| c.is_ascii_digit())?;
    let last_digit = trimmed.rfind(|c: char| c.is_ascii_digit())?;
    let span = &trimmed[first_digit..=last_digit];

    if !span.chars().all(|c| {
        c.is_ascii_digit() || matches!(c, '.' | ',' | ' ' | '\u{00a0}' | '\u{2009}' | '\u{202f}')
    }) {
        return None;
    }

    let compact: String = span
        .chars()
        .filter(|c| !matches!(c, ' ' | '\u{00a0}' | '\u{2009}' | '\u{202f}'))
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
                if prefer_european_thousands && frac_part.len() == 3 {
                    (format!("{int_part}{frac_part}"), "")
                } else {
                    (int_part.to_owned(), frac_part)
                }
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

pub fn normalize_currency(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "€" => return Some("EUR".to_owned()),
        "$" | "US$" | "USD$" => return Some("USD".to_owned()),
        "£" => return Some("GBP".to_owned()),
        _ => {}
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.len() == 3 && upper.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Some(upper);
    }
    // Also detect embedded currency markers in price text like "25,67 €" or "$53.99"
    if trimmed.contains('€') || upper.contains("EUR") {
        return Some("EUR".to_owned());
    }
    if trimmed.contains('£') || upper.contains("GBP") {
        return Some("GBP".to_owned());
    }
    if trimmed.contains('$') || upper.contains("USD") {
        return Some("USD".to_owned());
    }
    None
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

pub fn meta_content(document: &Html, attr_name: &str, attr_value: &str) -> Option<String> {
    let selector = SEL_META.as_ref()?;
    for el in document.select(selector) {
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

pub fn first_text_by_selector(document: &Html, selector: Option<&Selector>) -> Option<String> {
    let selector = selector?;
    for el in document.select(selector) {
        let joined: String = el.text().collect();
        if let Some(clean) = clean_non_empty(&joined) {
            return Some(clean);
        }
    }
    None
}

fn first_substantial_paragraph(document: &Html) -> Option<String> {
    let selector = SEL_P.as_ref()?;
    for el in document.select(selector) {
        let joined: String = el.text().collect();
        if let Some(clean) = clean_non_empty(&joined)
            && clean.chars().count() >= 30
        {
            return Some(clean);
        }
    }
    None
}

pub fn resolve_http_image_url(candidate: &str, base_url: &Url) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let resolved = base_url.join(trimmed).ok()?;
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return None;
    }
    let href = resolved.as_str();
    if href.len() > MAX_IMAGE_URL_LEN {
        return None;
    }
    match resolved.scheme() {
        "http" | "https" if resolved.host_str().is_some() => Some(resolved.into()),
        _ => None,
    }
}

pub fn fallback_name_from_url(url: &Url) -> Option<String> {
    let segment = url
        .path_segments()?
        .rev()
        .find(|s| !s.trim().is_empty())?;
    humanize_url_slug(segment).or_else(|| url.host_str().map(ToOwned::to_owned))
}

pub fn humanize_url_slug(segment: &str) -> Option<String> {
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
        None
    } else {
        Some(words.join(" "))
    }
}

pub fn clean_non_empty(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

/// Collapses whitespace and truncates cleanly at a word boundary when exceeding `max_chars`.
pub fn truncate_clean(s: &str, max_chars: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let clipped: String = collapsed.chars().take(max_chars).collect();
    if let Some(last_space) = clipped.rfind(' ')
        && last_space >= max_chars / 2
    {
        return clipped[..last_space]
            .trim_end_matches([' ', ',', ';', ':', '-', '·'])
            .to_owned();
    }
    clipped
}
