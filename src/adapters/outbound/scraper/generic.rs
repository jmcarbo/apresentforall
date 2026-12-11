use std::collections::HashMap;
use std::sync::LazyLock;

use scraper::{ElementRef, Html, Node, Selector};
use serde_json::Value;
use url::Url;

use super::asics::ProductLink;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::{MAX_PRICE_CENTS, MAX_URL_LEN};

pub const MAX_EXTRACTED_NAME_LEN: usize = 200;
pub const MAX_EXTRACTED_DESC_LEN: usize = 1000;
pub const MAX_EXTRACTED_SITE_LEN: usize = 120;
pub const MAX_IMAGE_URL_LEN: usize = MAX_URL_LEN;

const MAX_JSON_LD_SCRIPTS: usize = 8;
const MAX_JSON_LD_BYTES: usize = 64 * 1024;
const MAX_SCAN_ELEMENTS: usize = 150;
const MAX_NODE_TEXT_BYTES: usize = 4 * 1024;
const MAX_JSON_LD_DEPTH: usize = 12;

static SEL_JSON_LD: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse(r#"script[type="application/ld+json"]"#).ok());
static SEL_META: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("meta").ok());
static SEL_TITLE: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("title").ok());
static SEL_H1: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("h1").ok());
static SEL_P: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("p").ok());
static SEL_ITEMPROP_PRICE: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse(r#"[itemprop="price"]"#).ok());
static SEL_ITEMPROP_CURRENCY: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse(r#"[itemprop="priceCurrency"]"#).ok());

#[derive(Default)]
struct MetaTags {
    by_property: HashMap<String, String>,
    by_name: HashMap<String, String>,
}

impl MetaTags {
    fn get_prop_or_name(&self, key: &str) -> Option<String> {
        self.by_property
            .get(key)
            .or_else(|| self.by_name.get(key))
            .cloned()
    }

    fn get_name_or_prop(&self, key: &str) -> Option<String> {
        self.by_name
            .get(key)
            .or_else(|| self.by_property.get(key))
            .cloned()
    }
}

fn collect_meta_tags(document: &Html) -> MetaTags {
    let mut tags = MetaTags::default();
    let Some(selector) = SEL_META.as_ref() else {
        return tags;
    };
    for el in document.select(selector) {
        let Some(content) = el.value().attr("content").and_then(clean_non_empty) else {
            continue;
        };
        if let Some(prop) = el.value().attr("property") {
            let key = prop.trim().to_ascii_lowercase();
            if !key.is_empty() {
                tags.by_property.entry(key).or_insert_with(|| content.clone());
            }
        }
        if let Some(name) = el.value().attr("name") {
            let key = name.trim().to_ascii_lowercase();
            if !key.is_empty() {
                tags.by_name.entry(key).or_insert(content);
            }
        }
    }
    tags
}

/// Pure generic HTML metadata extractor supporting JSON-LD Product/ProductGroup/Book,
/// OpenGraph, Twitter Cards, Schema.org microdata, standard HTML tags, and URL slug fallback.
pub fn extract_generic_metadata(document: &Html, base_url: &Url) -> ExtractedPresentMetadata {
    let asics = ProductLink::parse(base_url);
    let json_ld = extract_json_ld_product(document, asics.as_ref());
    let meta = collect_meta_tags(document);

    let og_title = meta.get_prop_or_name("og:title");
    let og_desc = meta.get_prop_or_name("og:description");
    let og_image_secure = meta.get_prop_or_name("og:image:secure_url");
    let og_image_url = meta.get_prop_or_name("og:image:url");
    let og_image = meta.get_prop_or_name("og:image");
    let og_site_name = meta.get_prop_or_name("og:site_name");

    let tw_title = meta.get_name_or_prop("twitter:title");
    let tw_desc = meta.get_name_or_prop("twitter:description");
    let tw_image = meta.get_name_or_prop("twitter:image");

    let html_title = first_text_by_selector(document, SEL_TITLE.as_ref());
    let meta_desc = meta.by_name.get("description").cloned();
    let h1_text = first_text_by_selector(document, SEL_H1.as_ref());
    let first_p = first_substantial_paragraph(document);

    let og_price_raw = meta
        .get_prop_or_name("product:price:amount")
        .or_else(|| meta.get_prop_or_name("og:price:amount"));
    let og_currency_raw = meta
        .get_prop_or_name("product:price:currency")
        .or_else(|| meta.get_prop_or_name("og:price:currency"));
    let og_currency = og_currency_raw.as_deref().and_then(normalize_currency);
    let og_eu_hint = og_currency.as_deref() == Some("EUR")
        || og_price_raw
            .as_deref()
            .is_some_and(|raw| raw.contains('€') || has_word_token_ci(raw, "EUR"));
    let og_price = og_price_raw
        .as_deref()
        .and_then(|raw| parse_price_to_cents_with_locale(raw, og_eu_hint))
        .filter(|&c| c > 0);

    // Some stores serve an empty shell or a challenge with HTTP 200. Its
    // title and first paragraph are not a product name and description.
    if json_ld.is_empty()
        && og_title.is_none()
        && tw_title.is_none()
        && let Some(draft) = super::product_from_link(base_url)
    {
        return draft;
    }

    // A structured name may only identify the product line. Accept a longer
    // heading when the store's social title independently confirms it.
    let full_heading = h1_text.as_ref().filter(|heading| {
        json_ld.name.as_deref().is_some_and(|name| {
            heading
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with(' '))
        }) && og_title.as_deref().is_some_and(|title| {
            title == *heading
                || title.split_once(" | ").is_some_and(|(product, site)| {
                    product == *heading && Some(site) == og_site_name.as_deref()
                })
        })
    });
    let raw_name = full_heading
        .cloned()
        .or(json_ld.name)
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
    let raw_description = match asics {
        Some(link) => Some(link.description(json_ld.color.as_deref(), raw_description.as_deref())),
        None => raw_description,
    };

    // Resolve image candidates in priority order so an invalid data:/javascript: JSON-LD image
    // falls through to valid og:image / twitter:image candidates.
    let resolved_image = [
        json_ld.image,
        og_image_secure,
        og_image_url,
        og_image,
        tw_image,
    ]
    .into_iter()
    .flatten()
    .find_map(|img| resolve_http_image_url(&img, base_url));

    // Pair price and currency from the same winning tier so we never pair a JSON-LD currency
    // with an unrelated price or emit currency without a price.
    let (price_cents, currency) = if let Some(cents) = json_ld.price_cents.filter(|&c| c > 0) {
        (Some(cents), json_ld.currency.or(og_currency))
    } else if let Some(cents) = og_price {
        let inferred = og_currency
            .or_else(|| og_price_raw.as_deref().and_then(normalize_currency))
            .or(json_ld.currency);
        (Some(cents), inferred)
    } else {
        extract_microdata_price_and_currency(document)
    };

    let site_name = og_site_name
        .or_else(|| {
            base_url
                .host_str()
                .map(|h| h.trim_start_matches("www.").to_owned())
        })
        .map(|s| truncate_clean(&s, MAX_EXTRACTED_SITE_LEN));

    ExtractedPresentMetadata {
        link_only: false,
        url: base_url.to_string(),
        name: raw_name.map(|s| truncate_clean(&s, MAX_EXTRACTED_NAME_LEN)),
        description: raw_description.map(|s| truncate_clean(&s, MAX_EXTRACTED_DESC_LEN)),
        image_url: resolved_image,
        site_name,
        price_cents,
        currency,
    }
}

fn extract_microdata_price_and_currency(document: &Html) -> (Option<u64>, Option<String>) {
    let currency = SEL_ITEMPROP_CURRENCY
        .as_ref()
        .and_then(|sel| {
            document.select(sel).take(10).find_map(|el| {
                el.value()
                    .attr("content")
                    .and_then(normalize_currency)
                    .or_else(|| {
                        let txt = extract_visible_text_bounded(el, 64);
                        normalize_currency(&txt)
                    })
            })
        });
    let eu_hint = currency.as_deref() == Some("EUR");
    let price = SEL_ITEMPROP_PRICE.as_ref().and_then(|sel| {
        document.select(sel).take(10).find_map(|el| {
            let raw = el
                .value()
                .attr("content")
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| extract_visible_text_bounded(el, 64));
            let local_eu = eu_hint || raw.contains('€') || has_word_token_ci(&raw, "EUR");
            let cents = parse_price_to_cents_with_locale(&raw, local_eu).filter(|&c| c > 0)?;
            let curr = currency.clone().or_else(|| normalize_currency(&raw));
            Some((cents, curr))
        })
    });
    match price {
        Some((c, curr)) => (Some(c), curr),
        None => (None, None),
    }
}

#[derive(Default)]
struct JsonLdProduct {
    color: Option<String>,
    name: Option<String>,
    description: Option<String>,
    image: Option<String>,
    price_cents: Option<u64>,
    currency: Option<String>,
}

impl JsonLdProduct {
    fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.description.is_none()
            && self.image.is_none()
            && self.price_cents.is_none()
    }

    fn is_complete(&self) -> bool {
        self.name.is_some()
            && self.description.is_some()
            && self.image.is_some()
            && self.price_cents.is_some()
    }

    fn merge_missing(&mut self, other: Self) {
        if self.name.is_none() {
            self.name = other.name;
        }
        if self.description.is_none() {
            self.description = other.description;
        }
        if self.image.is_none() {
            self.image = other.image;
        }
        if self.price_cents.is_none() && other.price_cents.is_some() {
            self.price_cents = other.price_cents;
            if other.currency.is_some() {
                self.currency = other.currency;
            }
        } else if self.currency.is_none() {
            self.currency = other.currency;
        }
    }
}

fn extract_json_ld_product(document: &Html, asics: Option<&ProductLink<'_>>) -> JsonLdProduct {
    let Some(selector) = SEL_JSON_LD.as_ref() else {
        return JsonLdProduct::default();
    };

    let mut merged = JsonLdProduct::default();
    for el in document.select(selector).take(MAX_JSON_LD_SCRIPTS) {
        let total_bytes: usize = el.text().map(str::len).sum();
        if total_bytes == 0 || total_bytes > MAX_JSON_LD_BYTES {
            continue;
        }
        let raw_json: String = el.text().collect();
        let trimmed = raw_json.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        // ASICS publishes the selected size in a separate ProductGroup
        // after an otherwise complete Product. Prefer the matching offer.
        if let Some(link) = asics
            && let Some(variant) = link.take_variant(&mut value)
            && let Some(mut product) = find_product_in_json_ld(&variant, 0)
        {
            product.color = variant
                .get("color")
                .and_then(Value::as_str)
                .and_then(clean_non_empty);
            product.merge_missing(merged);
            merged = product;
        }
        if !merged.is_complete()
            && let Some(product) = find_product_in_json_ld(&value, 0)
        {
            merged.merge_missing(product);
            if merged.is_complete() && asics.is_none() {
                break;
            }
        }
    }

    merged
}

fn find_product_in_json_ld(value: &Value, depth: usize) -> Option<JsonLdProduct> {
    if depth > MAX_JSON_LD_DEPTH {
        return None;
    }
    match value {
        Value::Array(items) => {
            let mut merged = JsonLdProduct::default();
            for item in items.iter().take(32) {
                if let Some(p) = find_product_in_json_ld(item, depth + 1) {
                    merged.merge_missing(p);
                    if merged.is_complete() {
                        break;
                    }
                }
            }
            (!merged.is_empty()).then_some(merged)
        }
        Value::Object(map) => {
            let mut merged = JsonLdProduct::default();

            if is_product_type(map.get("@type")) {
                let name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .map(decode_basic_html_entities)
                    .and_then(|s| clean_non_empty(&s));
                let description = map
                    .get("description")
                    .and_then(Value::as_str)
                    .and_then(json_ld_description);
                let image = map.get("image").and_then(extract_json_ld_image);
                let (price_cents, currency) = map
                    .get("offers")
                    .map(|v| extract_json_ld_offers(v, None, 0))
                    .unwrap_or((None, None));

                merged.merge_missing(JsonLdProduct {
                    color: None,
                    name,
                    description,
                    image,
                    price_cents: price_cents.filter(|&c| c > 0),
                    currency,
                });

                if !merged.is_complete()
                    && let Some(variants) = map.get("hasVariant")
                    && let Some(variant) = find_product_in_json_ld(variants, depth + 1)
                {
                    merged.merge_missing(variant);
                }
            }

            if !merged.is_complete()
                && let Some(main_entity) = map.get("mainEntity")
                && let Some(entity) = find_product_in_json_ld(main_entity, depth + 1)
            {
                merged.merge_missing(entity);
            }

            if !merged.is_complete()
                && let Some(graph) = map.get("@graph")
                && let Some(g) = find_product_in_json_ld(graph, depth + 1)
            {
                merged.merge_missing(g);
            }

            (!merged.is_empty()).then_some(merged)
        }
        _ => None,
    }
}

fn extract_json_ld_offers(
    val: &Value,
    inherited_currency: Option<&str>,
    depth: usize,
) -> (Option<u64>, Option<String>) {
    if depth > MAX_JSON_LD_DEPTH {
        return (None, None);
    }
    match val {
        Value::Object(obj) => {
            let currency = obj
                .get("priceCurrency")
                .and_then(Value::as_str)
                .and_then(normalize_currency)
                .or_else(|| inherited_currency.map(ToOwned::to_owned));

            let eu_hint = currency.as_deref() == Some("EUR");
            let price = obj
                .get("price")
                .or_else(|| obj.get("lowPrice"))
                .and_then(|v| parse_json_price_value(v, eu_hint))
                .filter(|&c| c > 0);

            if price.is_some() {
                return (price, currency);
            }

            // Schema.org PriceSpecification (used by Shopify, Zara, IKEA, MediaMarkt)
            if let Some(spec) = obj.get("priceSpecification") {
                let (p, c) = extract_json_ld_offers(spec, currency.as_deref(), depth + 1);
                if p.is_some() {
                    return (p, c.or(currency));
                }
            }

            // Nested offers inside AggregateOffer — MUST run even when currency was already found!
            if let Some(nested) = obj.get("offers") {
                let (p, c) = extract_json_ld_offers(nested, currency.as_deref(), depth + 1);
                if p.is_some() {
                    return (p, c.or(currency));
                }
                return (None, c.or(currency));
            }

            (None, currency)
        }
        Value::Array(arr) => {
            let mut best_currency = inherited_currency.map(ToOwned::to_owned);
            for item in arr.iter().take(32) {
                let (p, c) = extract_json_ld_offers(item, best_currency.as_deref(), depth + 1);
                if p.is_some() {
                    return (p, c.or(best_currency));
                }
                if best_currency.is_none() {
                    best_currency = c;
                }
            }
            (None, best_currency)
        }
        _ => (None, inherited_currency.map(ToOwned::to_owned)),
    }
}

fn parse_json_price_value(val: &Value, prefer_european_thousands: bool) -> Option<u64> {
    match val {
        // JSON numbers always use `.` as decimal separator (RFC 8259), never European thousands.
        Value::Number(n) => parse_price_to_cents_with_locale(&n.to_string(), false),
        Value::String(s) => {
            let eu_hint = prefer_european_thousands
                || s.contains('€')
                || has_word_token_ci(s, "EUR");
            parse_price_to_cents_with_locale(s, eu_hint)
        }
        _ => None,
    }
}

/// Parses a human-formatted or numeric price string into integer minor units (cents),
/// supporting both US (`49.99`, `1,299.50`) and European (`49,99`, `1.299,50`, `1.299 €`, `49,- €`) formats.
pub fn parse_price_to_cents(raw: &str) -> Option<u64> {
    let european_hint = raw.contains('€') || has_word_token_ci(raw, "EUR");
    parse_price_to_cents_with_locale(raw, european_hint)
}

/// Locale-aware variant of `parse_price_to_cents`.
///
/// When `prefer_european_thousands` is `true`, a single dot followed by exactly 3 digits
/// (such as `"1.299"` in Spanish/European Amazon prices) is interpreted as a thousands
/// separator (`129_900` cents) rather than a 3-decimal fractional number, provided the
/// integer prefix is 1–3 digits and does not start with `'0'`.
pub fn parse_price_to_cents_with_locale(
    raw: &str,
    prefer_european_thousands: bool,
) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('%') {
        return None;
    }

    // Normalize standard European whole-unit notation like "49,- €" or "1.299,-" before
    // checking for negative signs so legitimate European prices are not rejected.
    let normalized_dash = trimmed
        .replace(",-\u{00a0}", " ")
        .replace(",- ", " ")
        .replace(",-€", "€")
        .replace(".- ", " ");
    let working = normalized_dash
        .strip_suffix(",-")
        .or_else(|| normalized_dash.strip_suffix(".-"))
        .unwrap_or(&normalized_dash)
        .trim();

    let first_digit = working.find(|c: char| c.is_ascii_digit())?;
    let last_digit = working.rfind(|c: char| c.is_ascii_digit())?;

    // Reject negative signs (ASCII '-', Unicode minus '−' U+2212, en-dash '–' U+2013)
    // appearing before the price digits (e.g. "-10.00", "−$5.00", "€ -10,00"), while
    // allowing trailing descriptive hyphens like "25,67 € - Envío gratis".
    let prefix = &working[..first_digit];
    if prefix.contains('-') || prefix.contains('\u{2212}') || prefix.contains('\u{2013}') {
        return None;
    }

    let span = &working[first_digit..=last_digit];

    if !span.chars().all(|c| {
        c.is_ascii_digit() || matches!(c, '.' | ',' | ' ' | '\u{00a0}' | '\u{2009}' | '\u{202f}')
    }) {
        return None;
    }

    // Validate space-separated thousands strictly: spaces may ONLY separate valid 3-digit
    // thousands groups (e.g. "1 299,50" or "1 000 000"). Arbitrary internal spaces like
    // "25 99 €" are rejected instead of silently multiplying by 100x.
    if span
        .chars()
        .any(|c| matches!(c, ' ' | '\u{00a0}' | '\u{2009}' | '\u{202f}'))
        && !has_valid_space_thousands(span)
    {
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
            if !is_valid_grouped_integer(int_part, thousands_sep) {
                return None;
            }
            let cleaned_int: String = int_part.chars().filter(|c| *c != thousands_sep).collect();
            (cleaned_int, frac_part)
        }
        (true, false) => {
            if dot_count > 1 {
                if !is_valid_grouped_integer(&compact, '.') {
                    return None;
                }
                (compact.replace('.', ""), "")
            } else {
                let (int_part, frac_part) = compact.split_once('.')?;
                if int_part.is_empty() || frac_part.is_empty() {
                    return None;
                }
                if prefer_european_thousands
                    && frac_part.len() == 3
                    && int_part.len() <= 3
                    && !int_part.starts_with('0')
                {
                    (format!("{int_part}{frac_part}"), "")
                } else {
                    (int_part.to_owned(), frac_part)
                }
            }
        }
        (false, true) => {
            if comma_count > 1 {
                if !is_valid_grouped_integer(&compact, ',') {
                    return None;
                }
                (compact.replace(',', ""), "")
            } else {
                let (int_part, frac_part) = compact.split_once(',')?;
                if int_part.is_empty() || frac_part.is_empty() {
                    return None;
                }
                if frac_part.len() == 3 {
                    if !prefer_european_thousands
                        && int_part.len() <= 3
                        && !int_part.starts_with('0')
                    {
                        // US thousands separator e.g. "1,299"
                        (format!("{int_part}{frac_part}"), "")
                    } else if int_part.starts_with('0') || prefer_european_thousands {
                        // European 3-decimal fractional number e.g. "0,125 €"
                        (int_part.to_owned(), frac_part)
                    } else {
                        return None;
                    }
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

fn is_valid_grouped_integer(int_part: &str, sep: char) -> bool {
    let parts: Vec<&str> = int_part.split(sep).collect();
    if parts.len() < 2 {
        return false;
    }
    let first = parts[0];
    if first.is_empty()
        || first.len() > 3
        || first.starts_with('0')
        || !first.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    parts[1..]
        .iter()
        .all(|p| p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn has_valid_space_thousands(span: &str) -> bool {
    let int_segment = span.split(['.', ',']).next().unwrap_or(span);
    // Reject spaces in the fractional portion (after '.' or ',')
    if span.len() > int_segment.len()
        && span[int_segment.len()..]
            .chars()
            .any(|c| matches!(c, ' ' | '\u{00a0}' | '\u{2009}' | '\u{202f}'))
    {
        return false;
    }
    let groups: Vec<&str> = int_segment
        .split([' ', '\u{00a0}', '\u{2009}', '\u{202f}'])
        .collect();
    if groups.len() < 2 {
        return false;
    }
    let first = groups[0];
    if first.is_empty()
        || first.len() > 3
        || first.starts_with('0')
        || !first.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    groups[1..]
        .iter()
        .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
}

pub fn has_word_token_ci(text: &str, token: &str) -> bool {
    let bytes = text.as_bytes();
    let tok = token.as_bytes();
    if tok.is_empty() || bytes.len() < tok.len() {
        return false;
    }
    for start in 0..=bytes.len() - tok.len() {
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphabetic();
        let after_idx = start + tok.len();
        let after_ok = after_idx == bytes.len() || !bytes[after_idx].is_ascii_alphabetic();
        if before_ok
            && after_ok
            && bytes[start..after_idx].eq_ignore_ascii_case(tok)
        {
            return true;
        }
    }
    false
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
        "¥" | "￥" => return Some("JPY".to_owned()),
        "CA$" | "C$" | "CDN$" => return Some("CAD".to_owned()),
        "A$" | "AU$" => return Some("AUD".to_owned()),
        "MX$" => return Some("MXN".to_owned()),
        "NZ$" => return Some("NZD".to_owned()),
        "HK$" => return Some("HKD".to_owned()),
        "S$" | "SG$" => return Some("SGD".to_owned()),
        "R$" => return Some("BRL".to_owned()),
        _ => {}
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper.len() == 3 && upper.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Some(upper);
    }

    // Check prefixed dollar symbols before bare `$` so CA$/A$/MX$/R$ never collapse to USD.
    for (marker, code) in [
        ("CDN$", "CAD"),
        ("CA$", "CAD"),
        ("AU$", "AUD"),
        ("MX$", "MXN"),
        ("NZ$", "NZD"),
        ("HK$", "HKD"),
        ("SG$", "SGD"),
        ("USD$", "USD"),
        ("US$", "USD"),
        ("R$", "BRL"),
        ("A$", "AUD"),
        ("C$", "CAD"),
        ("S$", "SGD"),
    ] {
        if upper.contains(marker) {
            return Some(code.to_owned());
        }
    }

    // Word-boundary 3-letter ISO currency tokens first so "CAD $49.99" / "AUD $19" resolve cleanly
    // before falling back to bare "$", while avoiding substrings like "Europe" or "Neuro".
    for code in [
        "EUR", "GBP", "USD", "CAD", "AUD", "MXN", "JPY", "CHF", "BRL", "SEK", "PLN", "INR",
    ] {
        if has_word_token_ci(trimmed, code) {
            return Some(code.to_owned());
        }
    }

    // Check unambiguous currency symbols.
    if trimmed.contains('€') {
        return Some("EUR".to_owned());
    }
    if trimmed.contains('£') {
        return Some("GBP".to_owned());
    }
    if trimmed.contains('$') {
        return Some("USD".to_owned());
    }
    if trimmed.contains('¥') || trimmed.contains('￥') {
        return Some("JPY".to_owned());
    }

    None
}

fn is_product_type(val: Option<&Value>) -> bool {
    let matches_str = |s: &str| {
        let tail = s.rsplit('/').next().unwrap_or(s);
        tail.eq_ignore_ascii_case("Product")
            || tail.eq_ignore_ascii_case("ProductGroup")
            || tail.eq_ignore_ascii_case("Book")
    };
    match val {
        Some(Value::String(s)) => matches_str(s),
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str().is_some_and(matches_str)),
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

fn json_ld_description(raw: &str) -> Option<String> {
    // Product descriptions can be HTML fragments. Parse before decoding
    // entities so escaped text stays literal and is decoded only once.
    if raw.contains('<') && raw.contains('>') {
        let fragment = Html::parse_fragment(raw);
        clean_non_empty(&extract_visible_text_bounded(
            fragment.root_element(),
            MAX_NODE_TEXT_BYTES,
        ))
    } else {
        clean_non_empty(&decode_basic_html_entities(raw))
    }
}

fn decode_basic_html_entities(raw: &str) -> String {
    // JSON-LD script text is not entity-decoded by the HTML parser. Decode
    // once, keeping unknown and malformed references literal.
    fn decode(entity: &str) -> Option<char> {
        match entity {
            "quot" => Some('"'),
            "apos" => Some('\''),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "nbsp" => Some(' '),
            "amp" => Some('&'),
            _ => {
                let number = entity.strip_prefix('#')?;
                let (digits, radix) = match number.strip_prefix(['x', 'X']) {
                    Some(hex) => (hex, 16),
                    None => (number, 10),
                };
                if digits.starts_with('+') {
                    return None;
                }
                char::from_u32(u32::from_str_radix(digits, radix).ok()?)
                    .filter(|ch| !ch.is_control())
            }
        }
    }

    let mut parts = raw.split('&');
    let mut decoded = String::with_capacity(raw.len());
    decoded.push_str(parts.next().unwrap_or_default());
    for part in parts {
        if let Some((entity, tail)) = part.split_once(';')
            && let Some(ch) = decode(entity)
        {
            decoded.push(ch);
            decoded.push_str(tail);
        } else {
            decoded.push('&');
            decoded.push_str(part);
        }
    }
    decoded
}

/// Extracts visible text from an element while skipping `<script>`, `<style>`, `<noscript>`,
/// and hidden CSS classes (`aok-hidden`/`a-hidden`), inserting spaces across element boundaries
/// and capping collected bytes to prevent $O(N^2)$ whitespace blowups.
pub fn extract_visible_text_bounded(el: ElementRef<'_>, max_bytes: usize) -> String {
    let mut out = String::new();
    collect_visible_text_rec(el, &mut out, max_bytes, 0);
    out
}

fn collect_visible_text_rec(el: ElementRef<'_>, out: &mut String, max_bytes: usize, depth: usize) {
    if out.len() >= max_bytes || depth > 48 {
        return;
    }
    for child in el.children() {
        if out.len() >= max_bytes {
            break;
        }
        match child.value() {
            Node::Text(text) => {
                let piece = text.text.trim();
                if piece.is_empty() {
                    continue;
                }
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                let remaining = max_bytes.saturating_sub(out.len());
                if piece.len() <= remaining {
                    out.push_str(piece);
                } else {
                    let mut cut = remaining;
                    while cut > 0 && !piece.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    out.push_str(&piece[..cut]);
                }
            }
            Node::Element(elem) => {
                let tag = elem.name();
                if matches!(tag, "script" | "style" | "noscript" | "template") {
                    continue;
                }
                if elem.attr("class").is_some_and(|cls| {
                    cls.split_whitespace()
                        .any(|c| c == "aok-hidden" || c == "a-hidden")
                }) {
                    continue;
                }
                if let Some(child_ref) = ElementRef::wrap(child) {
                    collect_visible_text_rec(child_ref, out, max_bytes, depth + 1);
                }
            }
            _ => {}
        }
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
    for el in document.select(selector).take(MAX_SCAN_ELEMENTS) {
        let joined = extract_visible_text_bounded(el, MAX_NODE_TEXT_BYTES);
        if let Some(clean) = clean_non_empty(&joined) {
            return Some(clean);
        }
    }
    None
}

fn first_substantial_paragraph(document: &Html) -> Option<String> {
    let selector = SEL_P.as_ref()?;
    for el in document.select(selector).take(MAX_SCAN_ELEMENTS) {
        // Avoid O(N^2) traversal on pathological nested <p> inside <td>/<object>/<marquee>.
        if el.ancestors().skip(1).take(16).any(|a| {
            a.value()
                .as_element()
                .is_some_and(|e| e.name().eq_ignore_ascii_case("p"))
        }) {
            continue;
        }
        let joined = extract_visible_text_bounded(el, MAX_NODE_TEXT_BYTES);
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

pub fn percent_decode_utf8(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub fn humanize_url_slug(segment: &str) -> Option<String> {
    let decoded = percent_decode_utf8(segment);
    let stripped = decoded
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
        && clipped[..last_space].chars().count() >= max_chars / 2
    {
        return clipped[..last_space]
            .trim_end_matches([' ', ',', ';', ':', '-', '·'])
            .to_owned();
    }
    clipped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_ld_html_descriptions_keep_visible_text_and_decode_once() {
        let raw = "<p>A &amp; B</p><style>hidden</style><p>&lt;label&gt; &amp;amp;</p>";
        assert_eq!(
            json_ld_description(raw).as_deref(),
            Some("A & B <label> &amp;")
        );
        assert_eq!(json_ld_description("<p></p><script>hidden</script>"), None);
    }

    #[test]
    fn json_ld_decodes_numeric_entities_once_and_keeps_malformed_references() {
        assert_eq!(
            decode_basic_html_entities(
                "&#8482; &#x2122; &#X1F381; &amp;#39; &#0; &#xD800; &#1114112; &#12"
            ),
            "™ ™ 🎁 &#39; &#0; &#xD800; &#1114112; &#12"
        );
    }

    #[test]
    fn unconfirmed_headings_do_not_override_structured_names() {
        let url = Url::parse("https://store.example/product").unwrap();
        let doc = Html::parse_document(
            r#"
            <meta property="og:title" content="Unrelated">
            <script type="application/ld+json">{"@type":"Product","name":"Ginger&#8482;"}</script>
            <h1>Ginger™ Special deal</h1>
        "#,
        );
        assert_eq!(
            extract_generic_metadata(&doc, &url).name.as_deref(),
            Some("Ginger™")
        );
    }

    #[test]
    fn selectors_compile() {
        assert!(SEL_JSON_LD.is_some());
        assert!(SEL_META.is_some());
        assert!(SEL_TITLE.is_some());
        assert!(SEL_H1.is_some());
        assert!(SEL_P.is_some());
        assert!(SEL_ITEMPROP_PRICE.is_some());
        assert!(SEL_ITEMPROP_CURRENCY.is_some());
    }

    #[test]
    fn price_parsing_handles_european_us_unicode_minus_spaces_and_zero_prefix() {
        assert_eq!(parse_price_to_cents("1.299 €"), Some(129_900));
        assert_eq!(parse_price_to_cents("1 299,50 €"), Some(129_950));
        assert_eq!(parse_price_to_cents("1\u{00a0}299,50 €"), Some(129_950));
        assert_eq!(parse_price_to_cents("49,- €"), Some(4_900));
        assert_eq!(parse_price_to_cents("1.299,- €"), Some(129_900));
        assert_eq!(parse_price_to_cents("25,67 € - Envío gratis"), Some(2_567));
        assert_eq!(parse_price_to_cents("0,125 €"), Some(13));
        assert_eq!(parse_price_to_cents("0.125 €"), Some(13));
        assert_eq!(parse_price_to_cents("12.999"), Some(1_300));
        assert_eq!(parse_price_to_cents("12.345"), Some(1_235));

        // Reject negatives (including Unicode minus) and malformed groupings
        assert_eq!(parse_price_to_cents("−$5.00"), None);
        assert_eq!(parse_price_to_cents("−10,00 €"), None);
        assert_eq!(parse_price_to_cents("25 99 €"), None);
        assert_eq!(parse_price_to_cents("1.23,45"), None);
        assert_eq!(parse_price_to_cents("1234,567"), None);
        assert_eq!(parse_price_to_cents("1000000.00"), Some(100_000_000));
        assert_eq!(parse_price_to_cents("1000000.01"), None);
    }

    #[test]
    fn normalize_currency_handles_dollar_prefixes_and_word_boundaries() {
        assert_eq!(normalize_currency("CA$49.99").as_deref(), Some("CAD"));
        assert_eq!(normalize_currency("A$49.99").as_deref(), Some("AUD"));
        assert_eq!(normalize_currency("MX$499.00").as_deref(), Some("MXN"));
        assert_eq!(normalize_currency("R$199,90").as_deref(), Some("BRL"));
        assert_eq!(normalize_currency("US$53.99").as_deref(), Some("USD"));
        assert_eq!(normalize_currency("Neuro $15.00").as_deref(), Some("USD"));
        assert_eq!(normalize_currency("Europe $15.00").as_deref(), Some("USD"));
        assert_eq!(normalize_currency("25,67 EUR").as_deref(), Some("EUR"));
    }

    #[test]
    fn json_ld_aggregate_offer_price_spec_eur_thousands_and_image_fallback() {
        let html = r#"
        <html><head>
            <meta property="og:image:secure_url" content="https://cdn.example.com/chair.jpg" />
            <script type="application/ld+json">
            {
              "@type": "https://schema.org/Product",
              "name": "Nordic &amp; Oak Chair",
              "image": "data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==",
              "offers": {
                "@type": "AggregateOffer",
                "priceCurrency": "EUR",
                "offers": [
                  { "@type": "Offer", "price": "1.299", "priceCurrency": "EUR" }
                ]
              }
            }
            </script>
        </head><body></body></html>
        "#;
        let doc = Html::parse_document(html);
        let url = Url::parse("https://shop.example.com/chair").unwrap();
        let meta = extract_generic_metadata(&doc, &url);
        assert_eq!(meta.name.as_deref(), Some("Nordic & Oak Chair"));
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://cdn.example.com/chair.jpg")
        );
        assert_eq!(meta.price_cents, Some(129_900));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
    }

    #[test]
    fn truncate_clean_uses_char_count_not_byte_offset_for_multibyte_utf8() {
        let text = format!("{} {}", "🔥".repeat(26), "あ".repeat(180));
        let truncated = truncate_clean(&text, 200);
        // Must NOT prematurely truncate at the space after 26 chars (byte offset 104 >= 100)
        assert_eq!(truncated.chars().count(), 200);
    }

    #[test]
    fn humanize_url_slug_decodes_percent_encoded_utf8() {
        assert_eq!(
            humanize_url_slug("Caf%C3%A9-Espa%C3%B1ol"),
            Some("Café Español".to_owned())
        );
    }
}
