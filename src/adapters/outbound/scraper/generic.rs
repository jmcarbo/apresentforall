use std::collections::HashMap;
use std::sync::LazyLock;

use scraper::{ElementRef, Html, Node, Selector};
use url::Url;

use super::asics::ProductLink;
use super::images;
use super::ssrf::validate_url_precheck;
use super::structured::{self, Identity, Price};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::{MAX_PRICE_CENTS, MAX_URL_LEN};

pub const MAX_EXTRACTED_NAME_LEN: usize = 200;
pub const MAX_EXTRACTED_DESC_LEN: usize = 1000;
pub const MAX_EXTRACTED_SITE_LEN: usize = 120;
pub const MAX_IMAGE_URL_LEN: usize = MAX_URL_LEN;

const MAX_SCAN_ELEMENTS: usize = 150;
const MAX_NODE_TEXT_BYTES: usize = 4 * 1024;

static SEL_BASE: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("base[href]").ok());
static SEL_META: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("meta").ok());
static SEL_TITLE: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("title").ok());
static SEL_H1: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("h1").ok());
static SEL_P: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("p").ok());
static SEL_ITEM_SCOPE: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("[itemscope][itemtype]").ok());
static SEL_ITEMPROP_NAME: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("[itemprop~=name i]").ok());
static SEL_ITEMPROP_DESCRIPTION: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("[itemprop~=description i]").ok());
static SEL_ITEMPROP_PRICE: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("[itemprop~=price i]").ok());
static SEL_ITEMPROP_CURRENCY: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("[itemprop~=priceCurrency i]").ok());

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
                tags.by_property
                    .entry(key)
                    .or_insert_with(|| content.clone());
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

/// Only change the resolution of relative images. A <base> never changes
/// the page identity, the saved link, or the origin of the next request.
fn image_base(document: &Html, page: &Url) -> Option<Url> {
    let href = document.select(SEL_BASE.as_ref()?).next()?.attr("href")?;
    if href.len() > MAX_URL_LEN {
        return None;
    }
    let base = page.join(href).ok()?;
    if base.scheme() == "http" && base.origin() != page.origin() {
        return None;
    }
    validate_url_precheck(&base, base.origin() == page.origin(), false).ok()?;
    Some(base)
}

/// Pure generic HTML metadata extractor supporting JSON-LD products,
/// OpenGraph, Twitter Cards, Schema.org microdata, standard HTML tags, and URL slug fallback.
pub fn extract_generic_metadata(document: &Html, base_url: &Url) -> ExtractedPresentMetadata {
    let submitted = super::links::clean_share_link(base_url);
    extract_for_submission(document, &submitted, &submitted)
}

pub(super) fn extract_for_submission(
    document: &Html,
    base_url: &Url,
    submitted: &Url,
) -> ExtractedPresentMetadata {
    let asics = ProductLink::parse(base_url);
    let base = image_base(document, base_url);
    let image_base = base.as_ref().unwrap_or(base_url);
    let meta = collect_meta_tags(document);
    let social = ["product:price", "og:price"].iter().find_map(|prefix| {
        let amount = meta.get_prop_or_name(&format!("{prefix}:amount"))?;
        let currency = meta.get_prop_or_name(&format!("{prefix}:currency"));
        declared_price(&amount, currency.as_deref())
    });
    let product = structured::extract(
        document,
        base_url,
        image_base,
        asics.as_ref(),
        social.as_ref(),
    );
    let og_title = meta.get_prop_or_name("og:title");
    let og_site_name = meta.get_prop_or_name("og:site_name");
    let tw_title = meta.get_name_or_prop("twitter:title");
    let (mut micro_product, selected) = microdata_product(document, base_url);
    let mut micro_name = product_field(micro_product, SEL_ITEMPROP_NAME.as_ref());
    let h1_text = product_text(document, SEL_H1.as_ref(), micro_product, 1);
    // An unlabelled recommendation may be the only microdata on a page.
    // Require agreement with an independent product name when one exists.
    let page_name = product
        .name
        .as_ref()
        .or(h1_text.as_ref())
        .or(og_title.as_ref());
    if let Some(item) = micro_product
        && item.attr("itemid").is_none()
        && let (Some(name), Some(other)) = (page_name, &micro_name)
        && !name.to_lowercase().contains(&other.to_lowercase())
        && !other.to_lowercase().contains(&name.to_lowercase())
    {
        micro_product = None;
        micro_name = None;
    }

    let unstructured = product.is_empty() && micro_name.is_none();

    // A structured name may only identify the product line. Accept a longer
    // heading when the store's social title independently confirms it.
    let title = first_text_by_selector(document, SEL_TITLE.as_ref()).filter(|title| {
        h1_text.is_none()
            || !title
                .trim_end_matches(['.', '…'])
                .eq_ignore_ascii_case("loading")
    });
    let store_shell = og_title.is_none()
        && tw_title.is_none()
        && h1_text.is_none()
        && (asics.is_some() || super::origins::is_store(submitted));
    let gate = [&title, &h1_text, &og_title, &tw_title]
        .iter()
        .any(|value| value.as_deref().is_some_and(super::links::interstitial));
    let full_heading = h1_text.as_ref().filter(|heading| {
        product.name.as_deref().is_some_and(|name| {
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
    let raw_name = if selected {
        micro_name.or(product.name)
    } else {
        full_heading.cloned().or(product.name).or(micro_name)
    }
    .or(og_title)
    .or(tw_title)
    .or(title)
    .or(h1_text);

    let micro_description = product_field(micro_product, SEL_ITEMPROP_DESCRIPTION.as_ref());
    let raw_description = if selected {
        micro_description.or(product.description)
    } else {
        product.description.or(micro_description)
    }
    .or_else(|| meta.get_prop_or_name("og:description"))
    .or_else(|| meta.get_name_or_prop("twitter:description"))
    .or_else(|| meta.by_name.get("description").cloned())
    .or_else(|| product_text(document, SEL_P.as_ref(), micro_product, 30));
    let resolved_image = micro_product
        .filter(|_| selected)
        .and_then(|item| images::from_selected_product(item, image_base))
        .or(product.image)
        .or_else(|| images::from_document(document, image_base, raw_name.as_deref(), micro_product))
        .or(product.fallback_image);
    let micro_price = microdata_price(document, micro_product);
    let (price, fallback) = if selected {
        (micro_price.or(product.price), None)
    } else {
        (product.price, micro_price)
    };
    // A second source can verify a missing currency only for the same amount.
    let (price_cents, currency) = match (price, social) {
        (Some((amount, None)), Some((other, code))) if amount == other => Some((amount, code)),
        (price, social) => price.or(social),
    }
    .or(fallback)
    .unzip();

    // A verification page can have a title, prose and even a social image.
    // Keep the submitted product link, never a redirected challenge URL.
    let empty_shell = resolved_image.is_none()
        && price_cents.is_none()
        && (store_shell
            || (raw_description.is_none()
                && raw_name.as_deref().is_none_or(|name| {
                    let first = name.split(" | ").next().unwrap_or(name);
                    Some(name) == og_site_name.as_deref()
                        || first.eq_ignore_ascii_case("home")
                        || base_url.host_str().is_some_and(|host| {
                            host.split('.').any(|part| first.eq_ignore_ascii_case(part))
                        })
                })));
    if unstructured && (gate || empty_shell) {
        return super::product_from_link(submitted).unwrap_or_else(|| ExtractedPresentMetadata {
            url: submitted.to_string(),
            link_only: false,
            catalog_date: None,
            site_name: None,
            name: None,
            description: None,
            image_url: None,
            price_cents: None,
            currency: None,
        });
    }

    let raw_description = match (asics, product.variant) {
        (Some(link), color) => Some(link.description(color.as_deref(), raw_description.as_deref())),
        (None, Some(label)) => Some(match raw_description {
            Some(text) if !text.starts_with(&label) => format!("{label} — {text}"),
            Some(text) => text,
            None => label,
        }),
        (None, None) => raw_description,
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
        catalog_date: None,
        url: base_url.to_string(),
        name: raw_name
            .or_else(|| super::links::draft(base_url)?.name)
            .or_else(|| fallback_name_from_url(base_url))
            .map(|s| truncate_clean(&s, MAX_EXTRACTED_NAME_LEN)),
        description: raw_description.map(|s| truncate_clean(&s, MAX_EXTRACTED_DESC_LEN)),
        image_url: resolved_image,
        site_name,
        price_cents,
        currency: currency.flatten(),
    }
}

pub(super) fn declared_price(raw: &str, currency: Option<&str>) -> Option<Price> {
    let currency = currency
        .and_then(normalize_currency)
        .or_else(|| normalize_currency(raw));
    let cents = parse_price_to_cents_with_locale(raw, currency.as_deref() == Some("EUR"))?;
    (cents > 0).then_some((cents, currency))
}

fn scope(el: ElementRef<'_>) -> Option<ElementRef<'_>> {
    el.ancestors()
        .take(16)
        .filter_map(ElementRef::wrap)
        .find(|ancestor| ancestor.attr("itemscope").is_some())
}

fn product_scope(el: ElementRef<'_>) -> bool {
    el.attr("itemscope").is_some()
        && el.attr("itemtype").is_some_and(|kinds| {
            kinds
                .split_ascii_whitespace()
                .take(8)
                .any(structured::product_kind)
        })
}

pub(super) fn product_owner(el: ElementRef<'_>) -> Option<ElementRef<'_>> {
    el.ancestors()
        .take(24)
        .filter_map(ElementRef::wrap)
        .find(|ancestor| product_scope(*ancestor))
}

/// Anchor all fields to one product. An explicit item ID wins over page
/// layout, then prefer the main content over a sidebar or a carousel.
fn microdata_product<'a>(document: &'a Html, page: &Url) -> (Option<ElementRef<'a>>, bool) {
    let mut best = None;
    let mut rank = (Identity::Other, false);
    let Some(selector) = SEL_ITEM_SCOPE.as_ref() else {
        return (None, false);
    };
    for item in document.select(selector).take(64) {
        if !product_scope(item) || auxiliary(item) {
            continue;
        }
        let identity = item
            .attr("itemid")
            .map_or(Identity::Unknown, |id| structured::url_identity(id, page));
        if identity == Identity::Other {
            continue;
        }
        let mut in_main = item.value().name() == "main";
        let unrelated = item
            .ancestors()
            .take(16)
            .filter_map(ElementRef::wrap)
            .any(|ancestor| {
                in_main |= ancestor.value().name() == "main";
                auxiliary(ancestor) || (identity == Identity::Unknown && product_scope(ancestor))
            });
        if !unrelated && (identity, in_main) > rank {
            rank = (identity, in_main);
            best = Some(item);
        }
    }
    (best, rank.0 == Identity::Selected)
}

fn field_value(el: ElementRef<'_>, limit: usize) -> Option<String> {
    el.attr("content")
        .and_then(clean_non_empty)
        .or_else(|| clean_non_empty(&extract_visible_text_bounded(el, limit)))
}

fn product_field(product: Option<ElementRef<'_>>, selector: Option<&Selector>) -> Option<String> {
    product?
        .select(selector?)
        .take(16)
        .filter(|el| scope(*el) == product)
        .find_map(|el| field_value(el, MAX_NODE_TEXT_BYTES))
}

fn microdata_price(document: &Html, product: Option<ElementRef<'_>>) -> Option<Price> {
    let root = product.unwrap_or_else(|| document.root_element());
    let currencies: Vec<_> = root
        .select(SEL_ITEMPROP_CURRENCY.as_ref()?)
        .take(16)
        .filter_map(|el| Some((scope(el), field_value(el, 64)?)))
        .collect();
    root.select(SEL_ITEMPROP_PRICE.as_ref()?)
        .take(16)
        .find_map(|el| {
            // Neither the price of another product nor the currency of a
            // different offer on the same product can complete this price.
            if product_owner(el) != product {
                return None;
            }
            let offer = scope(el);
            let currency = currencies.iter().find(|(owner, _)| *owner == offer);
            declared_price(&field_value(el, 64)?, currency.map(|(_, raw)| raw.as_str()))
        })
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
pub fn parse_price_to_cents_with_locale(raw: &str, prefer_european_thousands: bool) -> Option<u64> {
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
            if third >= 5 { first_two + 1 } else { first_two }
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
        if before_ok && after_ok && bytes[start..after_idx].eq_ignore_ascii_case(tok) {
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

pub(super) fn json_ld_description(raw: &str) -> Option<String> {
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

pub(super) fn decode_basic_html_entities(raw: &str) -> String {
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
        if matches && let Some(content) = el.value().attr("content").and_then(clean_non_empty) {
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

/// Exclude auxiliary page content consistently from text, microdata and photos.
pub(super) fn auxiliary(el: ElementRef<'_>) -> bool {
    matches!(
        el.value().name(),
        "header" | "footer" | "nav" | "aside" | "template"
    ) || el.attr("hidden").is_some()
        || ["id", "class", "data-testid"]
            .iter()
            .filter_map(|attr| el.attr(attr))
            .filter(|marker| marker.len() <= 512)
            .any(|marker| {
                let marker = marker.to_ascii_lowercase().replace(['-', '_'], "");
                ["recommend", "related", "upsell", "crosssell", "productcard"]
                    .iter()
                    .any(|token| marker.contains(token))
            })
}

fn product_text(
    document: &Html,
    selector: Option<&Selector>,
    product: Option<ElementRef<'_>>,
    min_chars: usize,
) -> Option<String> {
    for el in document.select(selector?).take(MAX_SCAN_ELEMENTS) {
        if product_owner(el).is_some_and(|owner| Some(owner) != product)
            || std::iter::once(el)
                .chain(el.ancestors().take(16).filter_map(ElementRef::wrap))
                .any(auxiliary)
        {
            continue;
        }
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
            && clean.chars().count() >= min_chars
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
    let segment = url.path_segments()?.rev().find(|s| !s.trim().is_empty())?;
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
    fn microdata_keeps_one_product_and_picks_currency_from_the_matching_offer() {
        let page = Url::parse("https://store.example/p/linen").unwrap();
        let html = r#"
          <meta property="og:title" content="Shop model 415">
          <section itemscope itemtype="https://schema.org/Product" itemid="/p/other">
            <h2 itemprop="name">Different product</h2>
            <meta itemprop="price" content="9">
          </section>
          <main itemscope itemtype="https://schema.org/Product">
            <span itemprop="brand" itemscope itemtype="https://schema.org/Brand">
              <span itemprop="name">The maker</span>
            </span>
            <h1 itemprop="name">Linen scarf</h1>
            <p itemprop="description">Natural <b>fibres.</b></p>
            <div itemprop="offers" itemscope itemtype="https://schema.org/Offer">
              <meta itemprop="priceCurrency" content="GBP">
            </div>
            <div itemprop="offers" itemscope itemtype="https://schema.org/Offer">
              <meta itemprop="price" content="24,50">
              <meta itemprop="priceCurrency" content="EUR">
            </div>
          </main>"#;
        let item = extract_generic_metadata(&Html::parse_document(html), &page);
        assert_eq!(item.name.as_deref(), Some("Linen scarf"));
        assert_eq!(item.description.as_deref(), Some("Natural fibres."));
        assert_eq!(item.price_cents, Some(2450));
        assert_eq!(item.currency.as_deref(), Some("EUR"));
        let missing = Html::parse_document(&html.replace("EUR", ""));
        assert_eq!(extract_generic_metadata(&missing, &page).currency, None);
    }

    #[test]
    fn microdata_selects_the_same_variant_for_name_price_and_image() {
        let url = Url::parse("https://store.example/products/kettle?variant=red").unwrap();
        let doc = Html::parse_document(
            r#"<meta property="og:image" content="/default.jpg">
            <meta property="product:price:amount" content="9">
            <meta property="product:price:currency" content="USD">
            <section itemscope itemtype="https://schema.org/Product" itemid="/products/kettle?variant=blue">
                <meta itemprop="name" content="Blue kettle"><img itemprop="image" src="/blue.jpg">
                <meta itemprop="price" content="15">
            </section>
            <section itemscope itemtype="https://schema.org/Product" itemid="/products/kettle">
                <link itemprop="image" href="/default.jpg">
            </section>
            <main itemscope itemtype="https://schema.org/Product" itemid="/products/kettle?variant=red">
                <h1 itemprop="name">Red kettle</h1><img itemprop="image" src="/red.jpg">
                <meta itemprop="price" content="24">
            </main>"#,
        );
        let item = extract_generic_metadata(&doc, &url);
        assert_eq!(item.name.as_deref(), Some("Red kettle"));
        assert_eq!(item.price_cents, Some(2400));
        assert_eq!(item.currency, None);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/red.jpg")
        );

        let other = Url::parse("https://store.example/products/another").unwrap();
        let item = extract_generic_metadata(&doc, &other);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/default.jpg")
        );
        assert_eq!(item.price_cents, Some(900));
    }

    #[test]
    fn recommendations_and_brand_logos_cannot_fill_in_the_main_product() {
        let url = Url::parse("https://store.example/products/red-kettle").unwrap();
        let doc = Html::parse_document(
            r#"<title>Red kettle | Store</title>
            <section class="recommendations">
                <div itemscope itemtype="https://schema.org/Product">
                    <h1 itemprop="name">Different product</h1>
                    <meta itemprop="price" content="9">
                    <p itemprop="description">This paragraph describes a different recommendation.</p>
                </div>
            </section>
            <div itemscope itemtype="https://schema.org/Product" itemid="/other">
                <p>A second recommendation must not leak its description.</p>
            </div>
            <section itemscope itemtype="https://schema.org/Brand">
                <meta itemprop="image" content="/brand.jpg">
            </section>
            <h1>Red kettle</h1><img alt="Red kettle" src="/correct.jpg">"#,
        );
        let item = extract_generic_metadata(&doc, &url);
        assert_eq!(item.name.as_deref(), Some("Red kettle | Store"));
        assert_eq!(item.description, None);
        assert_eq!(item.price_cents, None);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/correct.jpg")
        );
        let unlabelled = Html::parse_document(
            r#"<h1>Red kettle</h1>
              <div itemscope itemtype="https://schema.org/Product">
                <h2 itemprop="name">Different product</h2>
                <img itemprop="image" src="/other.jpg">
                <meta itemprop="price" content="9">
              </div>"#,
        );
        let item = extract_generic_metadata(&unlabelled, &url);
        assert_eq!(item.name.as_deref(), Some("Red kettle"));
        assert_eq!(item.image_url, None);
        assert_eq!(item.price_cents, None);
    }

    #[test]
    fn a_denial_with_a_store_suffix_is_not_a_product() {
        let url = Url::parse("https://store.example/products/red-kettle").unwrap();
        let extract = |html: &str| extract_generic_metadata(&Html::parse_document(html), &url);
        for title in [
            "Access Denied - Store",
            "Acceso denegado — Tienda",
            "403 Forbidden – Shop",
        ] {
            let item = extract(&format!(
                "<title>{title}</title><meta property='og:image' content='/gate.jpg'>"
            ));
            assert!(item.link_only);
            assert_eq!(item.name.as_deref(), Some("Red Kettle"));
            assert!(item.image_url.is_none());
        }
        let book = extract("<title>Forbidden - A Novel</title>");
        assert_eq!(book.name.as_deref(), Some("Forbidden - A Novel"));
        let product = extract(
            r#"<title>Access Denied - Store</title>
            <script type="application/ld+json">{"@type":"Product","name":"Red kettle"}</script>"#,
        );
        assert_eq!(product.name.as_deref(), Some("Red kettle"));
        assert!(!product.link_only);
    }

    #[test]
    fn a_store_shell_preserves_the_original_sku_even_with_cookie_prose() {
        let url = Url::parse("https://m.origins.eu/es/en/product/15360/10484/bath-body/sensory/ginger-essence/sensuous-skin-scent#/sku/22426").unwrap();
        for html in [
            "<title>Origins</title><div id=app></div>",
            "<title>Origins</title><p>This website uses cookies to provide a better experience.</p>",
            "<title>Security Check</title><meta property='og:image' content='/challenge.jpg'>",
        ] {
            let item = extract_generic_metadata(&Html::parse_document(html), &url);
            assert!(item.link_only);
            assert_eq!(item.description.as_deref(), Some("Origins · SKU 22426"));
            assert_eq!(item.image_url, None);
        }
    }

    #[test]
    fn social_data_can_confirm_a_price_and_replace_a_mixed_content_image() {
        let url = Url::parse("https://store.example/products/kettle").unwrap();
        let html = r#"<meta property="og:price:currency" content="USD">
          <meta property="og:price:amount" content="42.70">
          <meta property="og:image:secure_url" content="https://cdn.example/kettle.jpg">
          <script type="application/ld+json">{"@type":"Product","name":"Kettle",
            "image":"http://cdn.example/kettle.jpg","offers":{"price":42.7}}</script>"#;
        let item = extract_generic_metadata(&Html::parse_document(html), &url);
        assert_eq!(item.price_cents, Some(4270));
        assert_eq!(item.currency.as_deref(), Some("USD"));
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://cdn.example/kettle.jpg")
        );
        let different = Html::parse_document(&html.replace("42.70", "59.00"));
        assert_eq!(extract_generic_metadata(&different, &url).currency, None);
    }

    #[test]
    fn first_base_resolves_images_only_and_rejects_private_or_credentialed_hosts() {
        let page = Url::parse("https://store.example/p/linen?size=XL").unwrap();
        for (base, expected) in [
            (
                "https://cdn.example/files/",
                "https://cdn.example/files/scarf.jpg",
            ),
            (
                "http://127.0.0.1/media/",
                "https://store.example/p/scarf.jpg",
            ),
            (
                "https://user@cdn.example/",
                "https://store.example/p/scarf.jpg",
            ),
        ] {
            let doc = Html::parse_document(&format!(
                r#"<base href="{base}"><base href="https://other.example/">
                <meta property="og:image" content="scarf.jpg">"#
            ));
            let item = extract_generic_metadata(&doc, &page);
            assert_eq!(item.url, page.as_str());
            assert_eq!(item.image_url.as_deref(), Some(expected));
        }
    }

    #[test]
    fn selectors_compile() {
        assert!(SEL_BASE.is_some());
        assert!(SEL_ITEM_SCOPE.is_some());
        assert!(SEL_ITEMPROP_NAME.is_some());
        assert!(SEL_ITEMPROP_DESCRIPTION.is_some());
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
