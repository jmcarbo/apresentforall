use std::sync::LazyLock;

use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use url::{Host, Url};

use crate::adapters::outbound::scraper::generic::{
    MAX_EXTRACTED_DESC_LEN, MAX_EXTRACTED_NAME_LEN, MAX_IMAGE_URL_LEN, clean_non_empty,
    humanize_url_slug, meta_content, normalize_currency, parse_price_to_cents_with_locale,
    resolve_http_image_url, truncate_clean,
};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_PRICE_CENTS;

const MAX_ATTR_JSON_BYTES: usize = 16_384;
const MAX_PRICE_JSON_BYTES: usize = 65_536;
const MAX_SCRIPT_SCAN_BYTES: usize = 262_144;

/// Supported Amazon regional marketplaces for dedicated product extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmazonMarketplace {
    Es,
    Com,
}

impl AmazonMarketplace {
    pub const fn canonical_host(self) -> &'static str {
        match self {
            Self::Es => "www.amazon.es",
            Self::Com => "www.amazon.com",
        }
    }

    pub const fn site_name(self) -> &'static str {
        match self {
            Self::Es => "Amazon.es",
            Self::Com => "Amazon.com",
        }
    }

    pub const fn default_currency(self) -> &'static str {
        match self {
            Self::Es => "EUR",
            Self::Com => "USD",
        }
    }

    pub const fn accept_language(self) -> &'static str {
        match self {
            Self::Es => "es-ES,es;q=0.9,en;q=0.5",
            Self::Com => "en-US,en;q=0.9",
        }
    }

    pub const fn prefer_european_thousands(self) -> bool {
        matches!(self, Self::Es)
    }

    /// Amazon.es desktop endpoints frequently throttle datacenter IPs while `/gp/aw/d/<ASIN>`
    /// serves clean product pages; Amazon.com desktop `/dp/<ASIN>` serves richer bullet/book DOM.
    pub const fn prefer_mobile_first(self) -> bool {
        matches!(self, Self::Es)
    }
}

/// Strictly validated 10-character ASCII alphanumeric Amazon Standard Identification Number (ASIN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asin(String);

impl Asin {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.len() != 10 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        Some(Self(trimmed.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Verified Amazon marketplace + ASIN product target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmazonProductTarget {
    pub marketplace: AmazonMarketplace,
    pub asin: Asin,
}

impl AmazonProductTarget {
    /// Constructs a canonical `https://www.amazon.{tld}/dp/{ASIN}` URL from static host + validated ASIN.
    pub fn canonical_dp_url(&self) -> Option<Url> {
        Url::parse(&format!(
            "https://{}/dp/{}",
            self.marketplace.canonical_host(),
            self.asin.as_str()
        ))
        .ok()
    }

    /// Constructs a canonical mobile `https://www.amazon.{tld}/gp/aw/d/{ASIN}` URL.
    pub fn mobile_aw_url(&self) -> Option<Url> {
        Url::parse(&format!(
            "https://{}/gp/aw/d/{}",
            self.marketplace.canonical_host(),
            self.asin.as_str()
        ))
        .ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmazonBlockReason {
    Captcha,
    Unavailable,
    NotFound,
}

/// Closed host allowlist for Amazon.es and Amazon.com. Never matches IP literals or spoofed domains.
pub fn classify_amazon_host(url: &Url) -> Option<AmazonMarketplace> {
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match normalized.as_str() {
        "amazon.es" | "www.amazon.es" | "m.amazon.es" | "smile.amazon.es" => {
            Some(AmazonMarketplace::Es)
        }
        "amazon.com" | "www.amazon.com" | "m.amazon.com" | "smile.amazon.com" => {
            Some(AmazonMarketplace::Com)
        }
        _ => None,
    }
}

/// Detects known Amazon URL shortener hosts (which must still resolve via SSRF-safe redirects).
pub fn is_amazon_shortener_url(url: &Url) -> bool {
    let Some(Host::Domain(domain)) = url.host() else {
        return false;
    };
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "amzn.eu"
            | "www.amzn.eu"
            | "a.co"
            | "www.a.co"
            | "amzn.to"
            | "www.amzn.to"
            | "amzn.asia"
            | "www.amzn.asia"
    )
}

/// Extracts a verified `(AmazonMarketplace, Asin)` target from an Amazon product URL.
pub fn parse_amazon_product_url(url: &Url) -> Option<AmazonProductTarget> {
    let marketplace = classify_amazon_host(url)?;
    let segments: Vec<&str> = url
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).collect())
        .unwrap_or_default();

    let asin = extract_asin_from_segments(&segments).or_else(|| {
        url.query_pairs().find_map(|(k, v)| {
            if k.eq_ignore_ascii_case("asin") {
                Asin::parse(&v)
            } else {
                None
            }
        })
    })?;

    Some(AmazonProductTarget { marketplace, asin })
}

fn extract_asin_from_segments(segments: &[&str]) -> Option<Asin> {
    for (idx, seg) in segments.iter().enumerate() {
        // /dp/{ASIN} or /{slug}/dp/{ASIN}
        if seg.eq_ignore_ascii_case("dp")
            && let Some(candidate) = segments.get(idx + 1).and_then(|s| Asin::parse(s))
        {
            return Some(candidate);
        }

        // /gp/product/{ASIN}, /gp/product/glance/{ASIN}, /gp/aw/d/{ASIN}, /gp/offer-listing/{ASIN}
        if seg.eq_ignore_ascii_case("gp") {
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("product"))
            {
                if segments
                    .get(idx + 2)
                    .is_some_and(|s| s.eq_ignore_ascii_case("glance"))
                    && let Some(candidate) = segments.get(idx + 3).and_then(|s| Asin::parse(s))
                {
                    return Some(candidate);
                }
                if let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s)) {
                    return Some(candidate);
                }
            }
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("aw"))
                && segments
                    .get(idx + 2)
                    .is_some_and(|s| s.eq_ignore_ascii_case("d"))
                && let Some(candidate) = segments.get(idx + 3).and_then(|s| Asin::parse(s))
            {
                return Some(candidate);
            }
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("offer-listing"))
                && let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s))
            {
                return Some(candidate);
            }
        }

        // /exec/obidos/ASIN/{ASIN} or /exec/obidos/tg/detail/-/{ASIN}
        if seg.eq_ignore_ascii_case("obidos") {
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("asin"))
                && let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s))
            {
                return Some(candidate);
            }
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("tg"))
                && segments
                    .get(idx + 2)
                    .is_some_and(|s| s.eq_ignore_ascii_case("detail"))
                && let Some(candidate) = segments.get(idx + 4).and_then(|s| Asin::parse(s))
            {
                return Some(candidate);
            }
        }

        // /o/ASIN/{ASIN}
        if seg.eq_ignore_ascii_case("o")
            && segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("asin"))
            && let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s))
        {
            return Some(candidate);
        }
    }

    // /d/{ASIN} on verified amazon.es / amazon.com host
    if segments.first().is_some_and(|s| s.eq_ignore_ascii_case("d"))
        && let Some(candidate) = segments.get(1).and_then(|s| Asin::parse(s))
    {
        return Some(candidate);
    }

    None
}

/// Extracts a human-readable product slug immediately preceding `/dp/` if present
/// (e.g., `Bialetti-Moka-Express` from `/Bialetti-Moka-Express/dp/B00004RFRU`).
pub fn extract_pre_dp_slug(url: &Url) -> Option<String> {
    let segments: Vec<&str> = url
        .path_segments()?
        .filter(|seg| !seg.is_empty())
        .collect();
    for (idx, seg) in segments.iter().enumerate() {
        if seg.eq_ignore_ascii_case("dp") && idx > 0 {
            let prev = segments[idx - 1];
            let lower = prev.to_ascii_lowercase();
            if prev.len() >= 3
                && !matches!(lower.as_str(), "gp" | "aw" | "product" | "dp" | "d")
                && !lower.starts_with("ref=")
                && Asin::parse(prev).is_none()
            {
                return humanize_url_slug(prev);
            }
        }
    }
    None
}

/// Detects whether an Amazon HTTP response is a CAPTCHA gate, transient 503 block, or 404 page.
pub fn detect_amazon_block(status: Option<u16>, html: &str) -> Option<AmazonBlockReason> {
    if status == Some(404) {
        return Some(AmazonBlockReason::NotFound);
    }

    let has_product_dom = html.contains(r#"id="productTitle""#)
        || html.contains(r#"id="ebooksProductTitle""#)
        || html.contains(r#"id="title_feature_div""#)
        || html.contains(r#"id="landingImage""#)
        || html.contains(r#"id="main-image""#);

    if !has_product_dom {
        let lower = html.to_ascii_lowercase();
        let is_captcha = lower.contains("/errors/validatecaptcha")
            || lower.contains("/errors_page/validatecaptcha")
            || lower.contains("opfcaptcha")
            || lower.contains("captchacharacters")
            || lower.contains("type the characters you see")
            || lower.contains("enter the characters you see")
            || lower.contains("introduce los caracteres que ves")
            || lower.contains("sorry, we just need to make sure you're not a robot")
            || lower.contains("click the button below to continue shopping")
            || lower.contains("haz clic en el botón de abajo para continuar comprando")
            || lower.contains("haz clic en el bot&oacute;n de abajo para continuar comprando")
            || lower.contains("<title>robot check</title>");
        if is_captcha {
            return Some(AmazonBlockReason::Captcha);
        }

        if let Some(code) = status
            && matches!(code, 403 | 429 | 500 | 502 | 503 | 504)
        {
            return Some(AmazonBlockReason::Unavailable);
        }

        if html.len() < 25_000 {
            if lower.contains("page not found") || lower.contains("página no encontrada") {
                return Some(AmazonBlockReason::NotFound);
            }
            if lower.contains("<title>amazon.es</title>")
                || lower.contains("<title>amazon.com</title>")
                || lower.contains("<title>lo sentimos.</title>")
                || lower.contains("sorry! something went wrong!")
            {
                return Some(AmazonBlockReason::Unavailable);
            }
        }
    } else if let Some(code) = status
        && !((200..300).contains(&code))
    {
        return Some(AmazonBlockReason::Unavailable);
    }

    None
}

// --- Cached CSS Selectors (Zero unwrap/expect, compiled once via LazyLock) ---

macro_rules! lazy_sel {
    ($name:ident, $css:expr) => {
        static $name: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse($css).ok());
    };
}

lazy_sel!(SEL_CANONICAL, r#"link[rel="canonical"]"#);
lazy_sel!(SEL_TITLE_TAG, "title");
lazy_sel!(SEL_PRODUCT_TITLE, "#productTitle");
lazy_sel!(SEL_EBOOKS_TITLE, "#ebooksProductTitle");
lazy_sel!(SEL_TITLE_FEATURE_TITLE, "#title_feature_div #title");
lazy_sel!(SEL_TITLE_EXPAND_TITLE, "#title_expand #title");
lazy_sel!(SEL_H1_TITLE, "h1#title");
lazy_sel!(SEL_SPAN_TITLE, "span#title");
lazy_sel!(SEL_BT_ASIN_TITLE, "#btAsinTitle");
lazy_sel!(SEL_SHARE_ICON, "[data-ssf-share-icon]");

lazy_sel!(SEL_FEATURE_BULLETS, "#feature-bullets ul li span.a-list-item");
lazy_sel!(SEL_FEATURE_BULLETS_DIV, "#featurebullets_feature_div li span.a-list-item");
lazy_sel!(SEL_MOBILE_BULLETS, "#mobile_feature_bullets li span.a-list-item");
lazy_sel!(SEL_BOOK_DESC_EXPANDER, "#bookDescription_feature_div .a-expander-content");
lazy_sel!(SEL_BOOK_DESC_NOSCRIPT, "#bookDescription_feature_div noscript");
lazy_sel!(SEL_DESC_CARD_PRIMARY, "#description-summary-card_primary-view .putb-main-text");
lazy_sel!(SEL_DESC_CARD_IMMERSIVE, "#description-summary-card_immersive-view .putb-main-text");
lazy_sel!(SEL_PRODUCT_DESC_P, "#productDescription p");
lazy_sel!(SEL_PRODUCT_DESC, "#productDescription");
lazy_sel!(SEL_PRODUCT_FACTS, "#productFactsDesktopExpander ul li");
lazy_sel!(SEL_OVERVIEW_TABLE_TR, "#productOverview_feature_div table tr");
lazy_sel!(SEL_OVERVIEW_TD, "td");
lazy_sel!(SEL_OVERVIEW_HOC_LI, "#productOverview_hoc_view_div li");
lazy_sel!(SEL_DETAILS_CARD_PRIMARY, "#product-details-card_primary-view .putb-main-text li");
lazy_sel!(SEL_DETAILS_CARD_IMMERSIVE, "#product-details-card_immersive-view .putb-main-text li");
lazy_sel!(SEL_DETAILS_CARD_PRIMARY_BOX, "#product-details-card_primary-view");
lazy_sel!(SEL_APLUS_P, "#aplus_feature_div p");
lazy_sel!(SEL_BYLINE_INFO, "#bylineInfo");
lazy_sel!(SEL_BYLINE_DIV_A, "#bylineInfo_feature_div a");
lazy_sel!(SEL_ACR_POPOVER, "#acrPopover");
lazy_sel!(SEL_AVG_REVIEWS_ALT, "#averageCustomerReviews .a-icon-alt");
lazy_sel!(SEL_STAR_ALT, "i.a-icon-star .a-icon-alt, i.a-icon-star-small .a-icon-alt");

lazy_sel!(SEL_LANDING_IMAGE, "#landingImage");
lazy_sel!(SEL_IMG_BLK_FRONT, "#imgBlkFront");
lazy_sel!(SEL_EBOOKS_IMG_FRONT, "#ebooksImgBlkFront");
lazy_sel!(SEL_MAIN_IMAGE_CONTAINER_IMG, "#main-image-container img");
lazy_sel!(SEL_MAIN_IMAGE, "#main-image");
lazy_sel!(SEL_IMMERSIVE_IMG_0, "#image-block-iv-product-image-0 [data-a-hires], #image-block-iv-product-image-0 [data-a-image-source]");
lazy_sel!(SEL_GALLERY_PRODUCT_IMG, "#product-image-gallery img.product-image");
lazy_sel!(SEL_SCRIPT, "script");

lazy_sel!(SEL_TWISTER_PRICE_JSON, ".twister-plus-buying-options-price-data");
lazy_sel!(SEL_BUYBOX_AMOUNT_INPUT, r#"input[name="items[0.base][customerVisiblePrice][amount]"]"#);
lazy_sel!(SEL_BUYBOX_CURRENCY_INPUT, r#"input[name="items[0.base][customerVisiblePrice][currencyCode]"]"#);
lazy_sel!(SEL_TWISTER_DATA_PRICE, "input#twister-plus-price-data-price");
lazy_sel!(SEL_TWISTER_DATA_UNIT, "input#twister-plus-price-data-price-unit");
lazy_sel!(SEL_PRICE_TO_PAY, ".priceToPay");
lazy_sel!(SEL_A_PRICE, ".a-price");
lazy_sel!(SEL_A_OFFSCREEN, ".a-offscreen");
lazy_sel!(SEL_A_PRICE_WHOLE, ".a-price-whole");
lazy_sel!(SEL_A_PRICE_FRACTION, ".a-price-fraction");
lazy_sel!(SEL_A_PRICE_SYMBOL, ".a-price-symbol");
lazy_sel!(SEL_APEX_A11Y_LABEL, "#apex-pricetopay-accessibility-label");

lazy_sel!(SEL_APEX_NEW_CORE_DESKTOP, "#apex_desktop_newAccordionRow #corePriceDisplay_desktop_feature_div");
lazy_sel!(SEL_APEX_NEW_CORE, "#apex_desktop_newAccordionRow #corePrice_feature_div");
lazy_sel!(SEL_NEW_ACC_CORE_MOBILE, "#newAccordionRow_0 #corePriceDisplay_mobile_feature_div");
lazy_sel!(SEL_NEW_ACC_CORE, "#newAccordionRow_0 #corePrice_feature_div");
lazy_sel!(SEL_ACTIVE_ACC_CORE_MOBILE, ".a-accordion-active #corePriceDisplay_mobile_feature_div");
lazy_sel!(SEL_ACTIVE_ACC_CORE, ".a-accordion-active #corePrice_feature_div");
lazy_sel!(SEL_CORE_DISPLAY_DESKTOP, "#corePriceDisplay_desktop_feature_div");
lazy_sel!(SEL_CORE_DISPLAY_MOBILE, "#corePriceDisplay_mobile_feature_div");
lazy_sel!(SEL_CORE_PRICE, "#corePrice_feature_div");
lazy_sel!(SEL_CORE_PRICE_MOBILE, "#corePrice_mobile_feature_div");
lazy_sel!(SEL_APEX_DESKTOP, "#apex_desktop");
lazy_sel!(SEL_APEX_OFFER_MOBILE, "#apex_offerDisplay_mobile_feature_div");
lazy_sel!(SEL_TMM_SELECTED_PRICE, "#tmmSwatches li.swatchElement.selected .slot-price, #tmmSwatches li.swatchElement.selected .a-color-price");
lazy_sel!(SEL_MEDIA_TAB_PRICE, "#mediaTab_content_landing .a-color-price");
lazy_sel!(SEL_LEGACY_PRICE, "#priceblock_ourprice, #priceblock_dealprice, #priceblock_saleprice, #kindle-price, #price_inside_buybox");

/// Extracts complete product wish metadata from Amazon.es or Amazon.com HTML (desktop or mobile).
pub fn extract_amazon_metadata(
    document: &Html,
    base_url: &Url,
    marketplace: AmazonMarketplace,
    slug_fallback: Option<&str>,
) -> ExtractedPresentMetadata {
    let canonical_url = resolve_canonical_amazon_url(document, base_url, marketplace);

    let name = extract_amazon_title(document, marketplace, slug_fallback)
        .map(|s| truncate_clean(&s, MAX_EXTRACTED_NAME_LEN));

    let description = extract_amazon_description(document, marketplace, name.as_deref())
        .map(|s| truncate_clean(&s, MAX_EXTRACTED_DESC_LEN));

    let image_url = extract_amazon_image(document, base_url);

    let (price_cents, currency) = extract_amazon_price_and_currency(document, marketplace);

    ExtractedPresentMetadata {
        url: canonical_url,
        name,
        description,
        image_url,
        site_name: Some(marketplace.site_name().to_owned()),
        price_cents,
        currency,
    }
}

fn resolve_canonical_amazon_url(
    document: &Html,
    base_url: &Url,
    marketplace: AmazonMarketplace,
) -> String {
    if let Some(target) = parse_amazon_product_url(base_url)
        && let Some(dp_url) = target.canonical_dp_url()
    {
        return dp_url.to_string();
    }

    if let Some(sel) = SEL_CANONICAL.as_ref()
        && let Some(el) = document.select(sel).next()
        && let Some(href) = el.value().attr("href")
        && let Ok(parsed) = base_url.join(href.trim())
        && let Some(target) = parse_amazon_product_url(&parsed)
        && target.marketplace == marketplace
        && let Some(dp_url) = target.canonical_dp_url()
    {
        return dp_url.to_string();
    }

    base_url.to_string()
}

// ============================================================================
// Title Extraction
// ============================================================================

fn extract_amazon_title(
    document: &Html,
    marketplace: AmazonMarketplace,
    slug_fallback: Option<&str>,
) -> Option<String> {
    let title_selectors = [
        SEL_PRODUCT_TITLE.as_ref(),
        SEL_EBOOKS_TITLE.as_ref(),
        SEL_TITLE_FEATURE_TITLE.as_ref(),
        SEL_TITLE_EXPAND_TITLE.as_ref(),
        SEL_H1_TITLE.as_ref(),
        SEL_SPAN_TITLE.as_ref(),
        SEL_BT_ASIN_TITLE.as_ref(),
    ];

    for sel in title_selectors.into_iter().flatten() {
        for el in document.select(sel) {
            if is_inside_excluded_container(el) {
                continue;
            }
            let text: String = el.text().collect();
            if let Some(clean) = clean_non_empty(&text)
                && !is_generic_amazon_title(&clean)
            {
                return Some(clean);
            }
        }
    }

    if let Some(share_title) = extract_share_icon_field(document, "title")
        && !is_generic_amazon_title(&share_title)
    {
        return Some(share_title);
    }

    let raw_meta_title = meta_content(document, "name", "title")
        .or_else(|| first_title_tag_text(document));

    if let Some(raw) = raw_meta_title {
        let stripped = strip_amazon_title_affixes(&raw, marketplace);
        if let Some(clean) = clean_non_empty(&stripped)
            && !is_generic_amazon_title(&clean)
        {
            return Some(clean);
        }
    }

    if let Some(slug) = slug_fallback.and_then(clean_non_empty)
        && !is_generic_amazon_title(&slug)
    {
        return Some(slug);
    }

    None
}

fn first_title_tag_text(document: &Html) -> Option<String> {
    let sel = SEL_TITLE_TAG.as_ref()?;
    document
        .select(sel)
        .next()
        .and_then(|el| clean_non_empty(&el.text().collect::<String>()))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| s.get(prefix.len()..))
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let start = s.len().checked_sub(suffix.len())?;
    s.get(start..)
        .filter(|tail| tail.eq_ignore_ascii_case(suffix))
        .and_then(|_| s.get(..start))
}

fn strip_amazon_title_affixes(raw: &str, marketplace: AmazonMarketplace) -> String {
    let mut s = raw.trim().to_owned();

    // Strip leading "Amazon.com: ", "Amazon.es: ", etc.
    for prefix in [
        "Amazon.com:",
        "Amazon.com :",
        "Amazon.com -",
        "Amazon.es:",
        "Amazon.es :",
        "Amazon.es -",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(&s, prefix) {
            s = rest.trim().to_owned();
            break;
        }
    }

    // Strip trailing ": Amazon.es: <Department>", ": Amazon.es", " - Amazon.es", etc.
    let lower = s.to_ascii_lowercase();
    for marker in [
        ": amazon.es",
        " : amazon.es",
        " - amazon.es",
        " | amazon.es",
        ": amazon.com",
        " : amazon.com",
        " - amazon.com",
        " | amazon.com",
    ] {
        if let Some(pos) = lower.rfind(marker)
            && pos > 4
            && let Some(head) = s.get(..pos)
        {
            s = head.trim().to_owned();
            break;
        }
    }

    // Strip trailing Amazon.com department suffixes when falling back to <title>
    if marketplace == AmazonMarketplace::Com {
        for dept_suffix in [
            ": Books",
            ": Kindle Store",
            ": Home & Kitchen",
            ": Electronics",
            ": Toys & Games",
            ": Video Games",
            ": Sports & Outdoors",
            ": Clothing, Shoes & Jewelry",
            ": Beauty & Personal Care",
            ": Health & Household",
        ] {
            if let Some(head) = strip_suffix_ignore_ascii_case(&s, dept_suffix)
                && !head.trim().is_empty()
            {
                s = head.trim().to_owned();
                break;
            }
        }
    }

    s.trim_matches([':', '-', '|', ' ']).to_owned()
}

fn extract_department_from_title(document: &Html) -> Option<String> {
    let raw = first_title_tag_text(document).or_else(|| meta_content(document, "name", "title"))?;
    let lower = raw.to_ascii_lowercase();

    for marker in ["amazon.es:", "amazon.com:"] {
        if let Some(pos) = lower.rfind(marker) {
            // Only treat as trailing department if marker is NOT at position 0
            if pos > 0
                && let Some(tail) = raw.get(pos + marker.len()..)
            {
                let tail = tail.trim();
                if let Some(clean) = clean_non_empty(tail)
                    && clean.chars().count() >= 3
                    && clean.chars().count() <= 60
                {
                    return Some(clean);
                }
            }
        }
    }

    // For Amazon.com titles like "Amazon.com: Book Title: 978...: Author: Books"
    if lower.starts_with("amazon.com:") {
        let last_seg = raw.rsplit(':').next()?.trim();
        let known_com_depts = [
            "Books",
            "Kindle Store",
            "Home & Kitchen",
            "Electronics",
            "Toys & Games",
            "Video Games",
            "Sports & Outdoors",
            "Beauty & Personal Care",
            "Health & Household",
            "Kitchen & Dining",
            "Patio, Lawn & Garden",
            "Tools & Home Improvement",
            "Baby",
            "Grocery & Gourmet Food",
            "Office Products",
            "Musical Instruments",
            "Arts, Crafts & Sewing",
        ];
        for dept in known_com_depts {
            if last_seg.eq_ignore_ascii_case(dept) {
                return Some(dept.to_owned());
            }
        }
    }

    None
}

fn is_generic_amazon_title(title: &str) -> bool {
    let lower = title.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "amazon"
            | "amazon.es"
            | "amazon.com"
            | "amazon.com. spend less. smile more."
            | "amazon.es: compra online"
            | "page not found"
            | "página no encontrada"
            | "sorry! something went wrong!"
            | "lo sentimos."
            | "robot check"
    )
}

// ============================================================================
// Description Extraction
// ============================================================================

fn extract_amazon_description(
    document: &Html,
    marketplace: AmazonMarketplace,
    title: Option<&str>,
) -> Option<String> {
    // 1. Feature bullets ("About this item" / "Acerca de este producto")
    if let Some(bullets) = extract_feature_bullets(document) {
        return Some(bullets);
    }

    // 2. Book descriptions (desktop expander + mobile "What's it about?" card)
    for sel in [
        SEL_BOOK_DESC_EXPANDER.as_ref(),
        SEL_BOOK_DESC_NOSCRIPT.as_ref(),
        SEL_DESC_CARD_PRIMARY.as_ref(),
        SEL_DESC_CARD_IMMERSIVE.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(text) = collect_clean_block_text(document, sel, 25) {
            return Some(text);
        }
    }

    // 3. Product description & product facts expander
    if let Some(text) = extract_product_description_section(document) {
        return Some(text);
    }

    // 4. Structured Product Overview / Book Details Card (key: value pairs)
    if let Some(overview) = extract_structured_overview(document) {
        return Some(overview);
    }

    // 5. A+ content paragraphs
    if let Some(sel) = SEL_APLUS_P.as_ref() {
        let mut parts = Vec::new();
        for el in document.select(sel) {
            let text: String = el.text().collect();
            if let Some(clean) = clean_non_empty(&text)
                && clean.chars().count() >= 40
                && !looks_like_css_or_script(&clean)
            {
                parts.push(clean);
                if parts.len() >= 2 {
                    break;
                }
            }
        }
        if !parts.is_empty() {
            return Some(parts.join(" "));
        }
    }

    // 6. On-page structured synthesis (essential for mobile Amazon.es pages where BTF bullets
    // are deferred via JS, so an Amazon.es link still populates a complete, ready-to-save wish).
    if let Some(synthesized) = synthesize_mobile_description(document, marketplace, title) {
        return Some(synthesized);
    }

    // 7. Sanitized <meta name="description"> fallback (rejecting boilerplate & generic "Amazon")
    if let Some(meta_desc) = meta_content(document, "name", "description")
        && !is_amazon_description_boilerplate(&meta_desc)
    {
        let stripped = strip_amazon_title_affixes(&meta_desc, marketplace);
        if let Some(clean) = clean_non_empty(&stripped)
            && !is_generic_amazon_title(&clean)
        {
            return Some(clean);
        }
    }

    None
}

fn extract_feature_bullets(document: &Html) -> Option<String> {
    for sel in [
        SEL_FEATURE_BULLETS.as_ref(),
        SEL_FEATURE_BULLETS_DIV.as_ref(),
        SEL_MOBILE_BULLETS.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let mut bullets: Vec<String> = Vec::new();
        let mut total_chars: usize = 0;
        for el in document.select(sel) {
            if is_hidden_or_fitment_bullet(el) {
                continue;
            }
            let raw: String = el.text().collect();
            let Some(clean) = clean_non_empty(&raw) else {
                continue;
            };
            if clean.chars().count() < 12 || is_bullet_boilerplate(&clean) {
                continue;
            }
            if bullets.iter().any(|existing| existing == &clean) {
                continue;
            }
            let sep_len = if bullets.is_empty() { 0 } else { 3 }; // " · "
            let next_len = clean.chars().count();
            if !bullets.is_empty() && total_chars + sep_len + next_len > MAX_EXTRACTED_DESC_LEN {
                // Stop on a complete bullet rather than truncating mid-sentence.
                break;
            }
            total_chars += sep_len + next_len;
            bullets.push(clean);
            if bullets.len() >= 5 {
                break;
            }
        }
        if !bullets.is_empty() {
            return Some(bullets.join(" · "));
        }
    }
    None
}

fn is_hidden_or_fitment_bullet(el: ElementRef<'_>) -> bool {
    let mut cur = Some(el);
    let mut depth = 0;
    while let Some(node) = cur {
        if depth > 4 {
            break;
        }
        let v = node.value();
        if let Some(id) = v.id() {
            let lower = id.to_ascii_lowercase();
            if lower.contains("replacementpartsfitment")
                || lower.contains("seemore")
                || lower.contains("see-more")
            {
                return true;
            }
        }
        if v.classes()
            .any(|c| matches!(c, "aok-hidden" | "a-hidden" | "hide"))
        {
            return true;
        }
        cur = node.parent().and_then(ElementRef::wrap);
        depth += 1;
    }
    false
}

fn is_bullet_boilerplate(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("make sure this fits")
        || lower.starts_with("asegúrate de que esto coincide")
        || lower.starts_with("see more product details")
        || lower.starts_with("ver más detalles")
        || lower.starts_with("report an issue with this product")
        || lower.starts_with("informar de un problema con este producto")
}

fn collect_clean_block_text(document: &Html, selector: &Selector, min_chars: usize) -> Option<String> {
    let mut paragraphs = Vec::new();
    for el in document.select(selector) {
        let raw: String = el.text().collect();
        let Some(clean) = clean_non_empty(&raw) else {
            continue;
        };
        let cleaned = strip_accessibility_prefix(&clean);
        if cleaned.chars().count() >= min_chars && !looks_like_css_or_script(&cleaned) {
            paragraphs.push(cleaned);
            if paragraphs.len() >= 3 {
                break;
            }
        }
    }
    if paragraphs.is_empty() {
        None
    } else {
        Some(paragraphs.join(" "))
    }
}

fn extract_product_description_section(document: &Html) -> Option<String> {
    if let Some(sel) = SEL_PRODUCT_DESC_P.as_ref()
        && let Some(text) = collect_clean_block_text(document, sel, 20)
    {
        return Some(text);
    }
    if let Some(sel) = SEL_PRODUCT_DESC.as_ref()
        && let Some(text) = collect_clean_block_text(document, sel, 20)
    {
        return Some(text);
    }
    if let Some(sel) = SEL_PRODUCT_FACTS.as_ref() {
        let mut items = Vec::new();
        for el in document.select(sel) {
            let raw: String = el.text().collect();
            if let Some(clean) = clean_non_empty(&raw)
                && clean.chars().count() >= 10
                && !is_bullet_boilerplate(&clean)
            {
                items.push(clean);
                if items.len() >= 5 {
                    break;
                }
            }
        }
        if !items.is_empty() {
            return Some(items.join(" · "));
        }
    }
    None
}

fn extract_structured_overview(document: &Html) -> Option<String> {
    // Desktop #productOverview_feature_div table rows (Key | Value)
    if let (Some(tr_sel), Some(td_sel)) = (SEL_OVERVIEW_TABLE_TR.as_ref(), SEL_OVERVIEW_TD.as_ref()) {
        let mut pairs = Vec::new();
        for row in document.select(tr_sel) {
            let cells: Vec<String> = row
                .select(td_sel)
                .filter_map(|td| clean_non_empty(&td.text().collect::<String>()))
                .collect();
            if cells.len() >= 2 && cells[0].len() <= 40 && cells[1].len() <= 120 {
                pairs.push(format!("{}: {}", cells[0], cells[1]));
            }
            if pairs.len() >= 6 {
                break;
            }
        }
        if !pairs.is_empty() {
            return Some(pairs.join(" · "));
        }
    }

    // Mobile product overview / book details cards
    for sel in [
        SEL_OVERVIEW_HOC_LI.as_ref(),
        SEL_DETAILS_CARD_PRIMARY.as_ref(),
        SEL_DETAILS_CARD_IMMERSIVE.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let mut items = Vec::new();
        for el in document.select(sel) {
            let parts: Vec<String> = el
                .text()
                .filter_map(clean_non_empty)
                .map(|s| strip_accessibility_prefix(&s))
                .filter(|s| !s.is_empty() && !looks_like_css_or_script(s))
                .collect();
            if parts.is_empty() {
                continue;
            }
            let formatted = if parts.len() == 2 && !parts[0].ends_with(':') {
                format!("{}: {}", parts[0], parts[1])
            } else {
                parts.join(" ")
            };
            if formatted.chars().count() >= 6 {
                items.push(formatted);
            }
            if items.len() >= 6 {
                break;
            }
        }
        if !items.is_empty() {
            return Some(items.join(" · "));
        }
    }

    // Mobile book details card when structured as nested divs instead of <li>
    if let Some(sel) = SEL_DETAILS_CARD_PRIMARY_BOX.as_ref()
        && let Some(el) = document.select(sel).next()
    {
        let raw: String = el.text().collect();
        if let Some(clean) = clean_non_empty(&raw) {
            let stripped = strip_accessibility_prefix(&clean);
            if stripped.chars().count() >= 20 && !looks_like_css_or_script(&stripped) {
                return Some(stripped);
            }
        }
    }

    None
}

fn synthesize_mobile_description(
    document: &Html,
    marketplace: AmazonMarketplace,
    title: Option<&str>,
) -> Option<String> {
    let mut facts = Vec::new();
    let dept = extract_department_from_title(document);
    let is_book = dept
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case("libros") || d.eq_ignore_ascii_case("books"));

    if let Some(brand) = extract_brand_or_author(document) {
        let label = match (marketplace, is_book) {
            (AmazonMarketplace::Es, true) => "Autor",
            (AmazonMarketplace::Es, false) => "Marca",
            (AmazonMarketplace::Com, true) => "Author",
            (AmazonMarketplace::Com, false) => "Brand",
        };
        facts.push(format!("{label}: {brand}"));
    }

    if let Some(dept) = dept {
        let label = match marketplace {
            AmazonMarketplace::Es => "Categoría",
            AmazonMarketplace::Com => "Category",
        };
        facts.push(format!("{label}: {dept}"));
    }

    if let Some(rating) = extract_product_rating(document) {
        let label = match marketplace {
            AmazonMarketplace::Es => "Valoración",
            AmazonMarketplace::Com => "Rating",
        };
        facts.push(format!("{label}: {rating}"));
    }

    let clean_title = title.and_then(clean_non_empty);

    if facts.is_empty() {
        if let Some(t) = clean_title
            && t.chars().count() >= 20
        {
            return Some(format!("{t} ({})", marketplace.site_name()));
        }
        return None;
    }

    let summary = facts.join(" · ");
    match clean_title {
        Some(t) => Some(format!("{summary} — {t}")),
        None => Some(summary),
    }
}

fn extract_brand_or_author(document: &Html) -> Option<String> {
    for sel in [SEL_BYLINE_INFO.as_ref(), SEL_BYLINE_DIV_A.as_ref()]
        .into_iter()
        .flatten()
    {
        for el in document.select(sel) {
            let raw: String = el.text().collect();
            let Some(clean) = clean_non_empty(&raw) else {
                continue;
            };
            if looks_like_css_or_script(&clean) {
                continue;
            }
            let normalized = clean_byline_text(&clean);
            if normalized.chars().count() >= 2
                && normalized.chars().count() <= 80
                && !normalized.eq_ignore_ascii_case("visita la tienda")
                && !normalized.eq_ignore_ascii_case("visit the store")
            {
                return Some(normalized);
            }
        }
    }
    None
}

fn clean_byline_text(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    for prefix in [
        "Visita la tienda de ",
        "Visita la tienda, ",
        "Visita la tienda ",
        "Visit the ",
        "Marca: ",
        "Brand: ",
        "Por ",
        "By ",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(&s, prefix)
            && !rest.trim().is_empty()
        {
            s = rest.trim().to_owned();
        }
    }
    for suffix in [" Store", " Visita la tienda", " (Autor)", " (Author)"] {
        if let Some(head) = strip_suffix_ignore_ascii_case(&s, suffix)
            && !head.trim().is_empty()
        {
            s = head.trim().to_owned();
        }
    }
    // Mobile byline sometimes duplicates "Bialetti Bialetti"
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() >= 2 && words.len().is_multiple_of(2) {
        let half = words.len() / 2;
        if words[..half] == words[half..] {
            return words[..half].join(" ");
        }
    }
    s
}

fn extract_product_rating(document: &Html) -> Option<String> {
    if let Some(sel) = SEL_ACR_POPOVER.as_ref()
        && let Some(el) = document.select(sel).next()
        && let Some(title) = el.value().attr("title").and_then(clean_non_empty)
    {
        return Some(title);
    }

    if let Some(sel) = SEL_AVG_REVIEWS_ALT.as_ref()
        && let Some(el) = document.select(sel).next()
        && let Some(clean) = clean_non_empty(&el.text().collect::<String>())
    {
        return Some(clean);
    }

    if let Some(sel) = SEL_STAR_ALT.as_ref() {
        for el in document.select(sel) {
            if is_inside_excluded_container(el) {
                continue;
            }
            if let Some(clean) = clean_non_empty(&el.text().collect::<String>())
                && (clean.contains("5") || clean.to_ascii_lowercase().contains("star"))
            {
                return Some(clean);
            }
        }
    }

    None
}

fn strip_accessibility_prefix(text: &str) -> String {
    let mut s = text.trim();
    for prefix in [
        "El mismo contenido se abre en pantalla completa",
        "Same content opens in full screen",
        "Detalles del libro",
        "Book details",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
            s = rest.trim();
        }
    }
    s.to_owned()
}

fn looks_like_css_or_script(text: &str) -> bool {
    text.contains('{') && text.contains('}')
        || text.contains("function(")
        || text.contains("max-height:")
}

fn is_amazon_description_boilerplate(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    is_generic_amazon_title(&lower)
        || lower.contains("free shipping on eligible items")
        || lower.contains("everyday low prices, save up to")
        || lower.contains("precios bajos todos los días en amazon")
        || lower.contains("envío en 1 día gratis con amazon prime")
        || lower.contains("envio en 1 dia gratis con amazon prime")
}

// ============================================================================
// Image Extraction
// ============================================================================

fn extract_amazon_image(document: &Html, base_url: &Url) -> Option<String> {
    // 1. Desktop primary product image (#landingImage)
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_LANDING_IMAGE.as_ref(),
        base_url,
        &["data-old-hires", "data-a-hires", "src"],
        true,
    ) {
        return Some(img);
    }

    // 2. Book / legacy main image selectors
    for sel in [
        SEL_IMG_BLK_FRONT.as_ref(),
        SEL_EBOOKS_IMG_FRONT.as_ref(),
        SEL_MAIN_IMAGE_CONTAINER_IMG.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(img) = extract_image_from_selector(
            document,
            Some(sel),
            base_url,
            &["data-old-hires", "data-a-hires", "src"],
            true,
        ) {
            return Some(img);
        }
    }

    // 3. Mobile primary product image (#main-image)
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_MAIN_IMAGE.as_ref(),
        base_url,
        &[
            "data-a-hires",
            "data-old-hires",
            "data-midres-replacement",
            "data-a-image-source",
            "src",
        ],
        true,
    ) {
        return Some(img);
    }

    // 4. Mobile immersive carousel first image
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_IMMERSIVE_IMG_0.as_ref(),
        base_url,
        &["data-a-hires", "data-a-image-source", "src"],
        false,
    ) {
        return Some(img);
    }

    // 5. Embedded colorImages / imageGalleryData script JSON
    if let Some(img) = extract_image_from_scripts(document, base_url) {
        return Some(img);
    }

    // 6. Mobile BTF product gallery (use data-src, never grey-pixel src)
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_GALLERY_PRODUCT_IMG.as_ref(),
        base_url,
        &["data-a-hires", "data-src"],
        false,
    ) {
        return Some(img);
    }

    // 7. Share icon JSON attribute
    if let Some(share_img) = extract_share_icon_field(document, "image")
        && let Some(valid) = validate_amazon_image_url(&share_img, base_url)
    {
        return Some(valid);
    }

    // 8. OpenGraph / Twitter image (ONLY if valid product photo — rejects amazon_logo / previewdoh!)
    let og_or_tw = meta_content(document, "property", "og:image")
        .or_else(|| meta_content(document, "name", "og:image"))
        .or_else(|| meta_content(document, "name", "twitter:image"))
        .or_else(|| meta_content(document, "property", "twitter:image"));
    if let Some(candidate) = og_or_tw
        && let Some(valid) = validate_amazon_image_url(&candidate, base_url)
    {
        return Some(valid);
    }

    None
}

fn extract_image_from_selector(
    document: &Html,
    selector: Option<&Selector>,
    base_url: &Url,
    attrs_in_order: &[&str],
    check_dynamic_image: bool,
) -> Option<String> {
    let selector = selector?;
    for el in document.select(selector) {
        for attr in attrs_in_order {
            if *attr == "src" && check_dynamic_image {
                // Prefer highest-resolution entry in data-a-dynamic-image before falling back to low-res src
                if let Some(dyn_raw) = el.value().attr("data-a-dynamic-image")
                    && let Some(best) = best_dynamic_image_url(dyn_raw, base_url)
                {
                    return Some(best);
                }
            }
            if let Some(val) = el.value().attr(attr)
                && let Some(valid) = validate_amazon_image_url(val, base_url)
            {
                return Some(valid);
            }
        }
        if check_dynamic_image
            && let Some(dyn_raw) = el.value().attr("data-a-dynamic-image")
            && let Some(best) = best_dynamic_image_url(dyn_raw, base_url)
        {
            return Some(best);
        }
    }
    None
}

fn best_dynamic_image_url(raw_json: &str, base_url: &Url) -> Option<String> {
    if raw_json.len() > MAX_ATTR_JSON_BYTES {
        return None;
    }
    let Value::Object(map) = serde_json::from_str::<Value>(raw_json).ok()? else {
        return None;
    };

    let mut best_url: Option<String> = None;
    let mut best_area: u64 = 0;

    for (url_key, dims) in map {
        let Some(valid) = validate_amazon_image_url(&url_key, base_url) else {
            continue;
        };
        let area = match dims {
            Value::Array(arr) if arr.len() >= 2 => {
                let w = arr[0].as_u64().unwrap_or(0);
                let h = arr[1].as_u64().unwrap_or(0);
                w.saturating_mul(h)
            }
            _ => 1,
        };
        if best_url.is_none() || area > best_area {
            best_area = area;
            best_url = Some(valid);
        }
    }

    best_url
}

fn extract_image_from_scripts(document: &Html, base_url: &Url) -> Option<String> {
    let sel = SEL_SCRIPT.as_ref()?;
    for script in document.select(sel) {
        let text: String = script.text().collect();
        if text.len() > MAX_SCRIPT_SCAN_BYTES {
            continue;
        }
        if !text.contains("colorImages") && !text.contains("imageGalleryData") {
            continue;
        }
        for key in [r#""hiRes":""#, r#""large":""#, r#""mainUrl":""#] {
            if let Some(found) = extract_quoted_url_after(&text, key, base_url) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_quoted_url_after(haystack: &str, needle: &str, base_url: &Url) -> Option<String> {
    let mut offset = 0;
    let mut attempts = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        attempts += 1;
        if attempts > 8 {
            break;
        }
        let start = offset + pos + needle.len();
        if let Some(end_rel) = haystack[start..].find('"') {
            let candidate = &haystack[start..start + end_rel];
            if let Some(valid) = validate_amazon_image_url(candidate, base_url) {
                return Some(valid);
            }
            offset = start + end_rel + 1;
        } else {
            break;
        }
    }
    None
}

fn extract_share_icon_field(document: &Html, field: &str) -> Option<String> {
    let sel = SEL_SHARE_ICON.as_ref()?;
    let el = document.select(sel).next()?;
    let raw = el.value().attr("data-ssf-share-icon")?;
    if raw.len() > MAX_ATTR_JSON_BYTES {
        return None;
    }
    let val: Value = serde_json::from_str(raw).ok()?;
    val.get(field)
        .or_else(|| val.get("shareDataAttributes").and_then(|s| s.get(field)))
        .and_then(Value::as_str)
        .and_then(clean_non_empty)
}

/// Validates that an image URL is a genuine HTTP(S) Amazon product photo and not a sprite,
/// transparent pixel, logo, or decoy placeholder (`previewdoh/amazon.png`, `/images/G/`).
pub fn validate_amazon_image_url(candidate: &str, base_url: &Url) -> Option<String> {
    let resolved_str = resolve_http_image_url(candidate, base_url)?;
    if resolved_str.len() > MAX_IMAGE_URL_LEN {
        return None;
    }
    let parsed = Url::parse(&resolved_str).ok()?;
    let lower_full = resolved_str.to_ascii_lowercase();
    let lower_path = parsed.path().to_ascii_lowercase();
    if lower_full.contains("/images/g/")
        || lower_full.contains("grey-pixel")
        || lower_full.contains("transparent-pixel")
        || lower_full.contains("spacer.gif")
        || lower_full.contains("amazon_logo")
        || lower_full.contains("previewdoh")
        || lower_full.contains("social_share")
        || lower_full.contains("nav-sprite")
        || lower_full.contains("play-button")
        || lower_full.contains("play-icon")
        || lower_path.ends_with(".svg")
        || lower_path.ends_with(".gif")
    {
        return None;
    }
    Some(resolved_str)
}

// ============================================================================
// Price & Currency Extraction
// ============================================================================

fn extract_amazon_price_and_currency(
    document: &Html,
    marketplace: AmazonMarketplace,
) -> (Option<u64>, Option<String>) {
    // Tier 1: Structured buybox JSON (.twister-plus-buying-options-price-data)
    if let Some((cents, cur)) = extract_twister_buying_options_json(document, marketplace) {
        return (Some(cents), Some(cur));
    }

    // Tier 2: Hidden Buybox ATC form inputs (exact amount + ISO currencyCode)
    if let Some((cents, cur)) = extract_buybox_hidden_inputs(document, marketplace) {
        return (Some(cents), Some(cur));
    }

    // Tier 3: Scoped primary Apex / CorePrice containers (strictly excluding Used, hidden, strike)
    let scoped_containers = [
        SEL_APEX_NEW_CORE_DESKTOP.as_ref(),
        SEL_APEX_NEW_CORE.as_ref(),
        SEL_NEW_ACC_CORE_MOBILE.as_ref(),
        SEL_NEW_ACC_CORE.as_ref(),
        SEL_ACTIVE_ACC_CORE_MOBILE.as_ref(),
        SEL_ACTIVE_ACC_CORE.as_ref(),
        SEL_CORE_DISPLAY_DESKTOP.as_ref(),
        SEL_CORE_DISPLAY_MOBILE.as_ref(),
        SEL_CORE_PRICE.as_ref(),
        SEL_CORE_PRICE_MOBILE.as_ref(),
        SEL_APEX_DESKTOP.as_ref(),
        SEL_APEX_OFFER_MOBILE.as_ref(),
    ];

    for container_sel in scoped_containers.into_iter().flatten() {
        for container in document.select(container_sel) {
            if is_inside_excluded_container(container) {
                continue;
            }
            if let Some((cents, cur)) = extract_price_from_container(container, marketplace) {
                return (Some(cents), Some(cur));
            }
        }
    }

    // Tier 4: Twister subtotal hidden inputs (outside usedAccordionRow / hidden containers)
    if let Some((cents, cur)) = extract_twister_hidden_inputs(document, marketplace) {
        return (Some(cents), Some(cur));
    }

    // Tier 5: Selected book/media format swatch & legacy priceblock IDs
    for sel in [
        SEL_TMM_SELECTED_PRICE.as_ref(),
        SEL_MEDIA_TAB_PRICE.as_ref(),
        SEL_LEGACY_PRICE.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        for el in document.select(sel) {
            if is_inside_excluded_container(el) {
                continue;
            }
            let raw: String = el.text().collect();
            if let Some((cents, cur)) = parse_amazon_price_text(&raw, marketplace) {
                return (Some(cents), Some(cur));
            }
        }
    }

    // Availability guard: do NOT scrape random page-wide `.a-price` or carousel prices.
    (None, None)
}

fn extract_twister_buying_options_json(
    document: &Html,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    let sel = SEL_TWISTER_PRICE_JSON.as_ref()?;
    for el in document.select(sel) {
        let raw: String = el.text().collect();
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_PRICE_JSON_BYTES {
            continue;
        }
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        for val in root.values() {
            let Some(entries) = val.as_array() else {
                continue;
            };
            for entry in entries {
                let Some(obj) = entry.as_object() else {
                    continue;
                };
                if let Some(option_type) = obj.get("buyingOptionType").and_then(Value::as_str)
                    && !option_type.eq_ignore_ascii_case("NEW")
                {
                    continue;
                }
                let Some(amount) = obj.get("priceAmount").and_then(parse_json_positive_price)
                else {
                    continue;
                };
                let cur = obj
                    .get("currencyCode")
                    .and_then(Value::as_str)
                    .and_then(normalize_currency)
                    .or_else(|| {
                        obj.get("currencySymbol")
                            .and_then(Value::as_str)
                            .and_then(normalize_currency)
                    })
                    .or_else(|| {
                        obj.get("displayPrice")
                            .and_then(Value::as_str)
                            .and_then(normalize_currency)
                    })
                    .unwrap_or_else(|| marketplace.default_currency().to_owned());

                return Some((amount, cur));
            }
        }
    }
    None
}

fn parse_json_positive_price(val: &Value) -> Option<u64> {
    let raw = match val {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => return None,
    };
    let cents = parse_price_to_cents_with_locale(&raw, false)?;
    if cents > 0 { Some(cents) } else { None }
}

fn extract_buybox_hidden_inputs(
    document: &Html,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    let amount_sel = SEL_BUYBOX_AMOUNT_INPUT.as_ref()?;
    let amount_el = document.select(amount_sel).next()?;
    let amount_raw = amount_el.value().attr("value")?;
    let cents = parse_price_to_cents_with_locale(amount_raw, false)?;
    if cents == 0 {
        return None;
    }

    let currency = SEL_BUYBOX_CURRENCY_INPUT
        .as_ref()
        .and_then(|sel| document.select(sel).next())
        .and_then(|el| el.value().attr("value"))
        .and_then(normalize_currency)
        .unwrap_or_else(|| marketplace.default_currency().to_owned());

    Some((cents, currency))
}

fn extract_twister_hidden_inputs(
    document: &Html,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    let price_sel = SEL_TWISTER_DATA_PRICE.as_ref()?;
    for el in document.select(price_sel) {
        if is_inside_excluded_container(el) {
            continue;
        }
        let Some(raw) = el.value().attr("value") else {
            continue;
        };
        let Some(cents) = parse_price_to_cents_with_locale(raw, false) else {
            continue;
        };
        if cents == 0 {
            continue;
        }
        let currency = SEL_TWISTER_DATA_UNIT
            .as_ref()
            .and_then(|u_sel| document.select(u_sel).next())
            .and_then(|u_el| u_el.value().attr("value"))
            .and_then(normalize_currency)
            .unwrap_or_else(|| marketplace.default_currency().to_owned());
        return Some((cents, currency));
    }
    None
}

fn extract_price_from_container(
    container: ElementRef<'_>,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    // 1. Prefer explicit `.priceToPay`
    if let Some(ptp_sel) = SEL_PRICE_TO_PAY.as_ref() {
        for el in container.select(ptp_sel) {
            if is_strike_or_excluded_price(el) {
                continue;
            }
            if let Some(found) = extract_a_price_element(el, marketplace) {
                return Some(found);
            }
        }
    }

    // 2. Accessibility label `#apex-pricetopay-accessibility-label`
    if let Some(a11y_sel) = SEL_APEX_A11Y_LABEL.as_ref() {
        for el in container.select(a11y_sel) {
            if is_strike_or_excluded_price(el) {
                continue;
            }
            let raw: String = el.text().collect();
            if let Some(found) = parse_amazon_price_text(&raw, marketplace) {
                return Some(found);
            }
        }
    }

    // 3. Any non-strike `.a-price` inside this primary price container
    if let Some(ap_sel) = SEL_A_PRICE.as_ref() {
        for el in container.select(ap_sel) {
            if is_strike_or_excluded_price(el) {
                continue;
            }
            if let Some(found) = extract_a_price_element(el, marketplace) {
                return Some(found);
            }
        }
    }

    None
}

fn extract_a_price_element(
    price_el: ElementRef<'_>,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    // First try non-empty `.a-offscreen`
    if let Some(off_sel) = SEL_A_OFFSCREEN.as_ref()
        && let Some(off_el) = price_el.select(off_sel).next()
    {
        let raw: String = off_el.text().collect();
        if let Some(found) = parse_amazon_price_text(&raw, marketplace) {
            return Some(found);
        }
    }

    // Fallback (very common on modern Amazon `.priceToPay` where `.a-offscreen` is empty!):
    // combine `.a-price-whole` (stripping embedded `.a-price-decimal` / thousands separators) +
    // `.a-price-fraction` + `.a-price-symbol`.
    let whole_sel = SEL_A_PRICE_WHOLE.as_ref()?;
    let whole_el = price_el.select(whole_sel).next()?;
    let whole_raw: String = whole_el.text().collect();
    let whole_digits: String = whole_raw.chars().filter(char::is_ascii_digit).collect();
    if whole_digits.is_empty() {
        return None;
    }
    let major: u64 = whole_digits.parse().ok()?;

    let minor: u64 = SEL_A_PRICE_FRACTION
        .as_ref()
        .and_then(|sel| price_el.select(sel).next())
        .and_then(|el| {
            let frac_raw: String = el.text().collect();
            let digits: String = frac_raw.chars().filter(char::is_ascii_digit).collect();
            match digits.len() {
                0 => Some(0),
                1 => digits.parse::<u64>().ok()?.checked_mul(10),
                2 => digits.parse::<u64>().ok(),
                _ => digits[..2].parse::<u64>().ok(),
            }
        })
        .unwrap_or(0);

    let total_cents = major.checked_mul(100)?.checked_add(minor)?;
    if total_cents == 0 || total_cents > MAX_PRICE_CENTS {
        return None;
    }

    let currency = SEL_A_PRICE_SYMBOL
        .as_ref()
        .and_then(|sel| price_el.select(sel).next())
        .and_then(|el| normalize_currency(&el.text().collect::<String>()))
        .unwrap_or_else(|| marketplace.default_currency().to_owned());

    Some((total_cents, currency))
}

fn parse_amazon_price_text(raw: &str, marketplace: AmazonMarketplace) -> Option<(u64, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject installment or per-unit strings like "$16.99/month", "€0.50 / unidad"
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("/month")
        || lower.contains("/mes")
        || lower.contains("per month")
        || lower.contains("al mes")
        || lower.contains("/count")
        || lower.contains("/unidad")
    {
        return None;
    }

    // For accessibility labels like "$53.99 with 10 percent savings", take the leading token before "with"/"con"
    let head = trimmed
        .split(" with ")
        .next()
        .unwrap_or(trimmed)
        .split(" con ")
        .next()
        .unwrap_or(trimmed)
        .trim();

    let prefer_eu = marketplace.prefer_european_thousands()
        || head.contains('€')
        || head.to_ascii_uppercase().contains("EUR");
    let cents = parse_price_to_cents_with_locale(head, prefer_eu)?;
    if cents == 0 {
        return None;
    }

    let currency =
        normalize_currency(head).unwrap_or_else(|| marketplace.default_currency().to_owned());
    Some((cents, currency))
}

fn is_strike_or_excluded_price(el: ElementRef<'_>) -> bool {
    let v = el.value();
    if v.attr("data-a-strike")
        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    if v.classes().any(|c| {
        matches!(
            c,
            "a-text-price" | "basisPrice" | "apex-basisprice-value" | "pricePerUnit"
        )
    }) {
        return true;
    }
    is_inside_excluded_container(el)
}

/// Checks whether an element or any ancestor is a hidden, used-offer, strikethrough, promo,
/// warranty, "other sellers", or recommendation carousel container.
fn is_inside_excluded_container(el: ElementRef<'_>) -> bool {
    let mut cur = Some(el);
    let mut depth = 0;
    while let Some(node) = cur {
        if depth > 16 {
            break;
        }
        let v = node.value();
        if let Some(style) = v.attr("style") {
            let compact: String = style
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            if compact.contains("display:none") {
                return true;
            }
        }
        if let Some(id) = v.id() {
            let lower = id.to_ascii_lowercase();
            if lower.contains("usedaccordionrow")
                || lower.contains("mapleadvertisement")
                || lower.contains("attach-warranty")
                || lower.contains("dynamic-aod-ingress")
                || lower.contains("promopriceblock")
                || lower.contains("similarities")
                || lower.contains("sims-")
                || lower.contains("sp_detail")
                || lower.contains("sponsored")
                || lower.contains("accessoryupsell")
            {
                return true;
            }
        }
        if v.classes().any(|c| {
            matches!(
                c,
                "a-text-price"
                    | "basisPrice"
                    | "apex-basisprice-feature"
                    | "apex-basisprice-value"
                    | "a-carousel-container"
                    | "a-carousel"
                    | "pricePerUnit"
            )
        }) {
            return true;
        }
        cur = node.parent().and_then(ElementRef::wrap);
        depth += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_amazon_hosts_strictly_and_rejects_spoofed_domains() {
        for (raw, expected) in [
            ("https://www.amazon.es/dp/B00004RFRU", Some(AmazonMarketplace::Es)),
            ("https://amazon.es/dp/B00004RFRU", Some(AmazonMarketplace::Es)),
            ("https://m.amazon.es/gp/aw/d/B00004RFRU", Some(AmazonMarketplace::Es)),
            ("https://smile.amazon.es./dp/B00004RFRU", Some(AmazonMarketplace::Es)),
            ("https://www.amazon.com/dp/0131103628", Some(AmazonMarketplace::Com)),
            ("https://amazon.com/gp/product/0131103628", Some(AmazonMarketplace::Com)),
            ("https://m.amazon.com/gp/aw/d/0131103628", Some(AmazonMarketplace::Com)),
            ("https://amazon.es.evil.com/dp/B00004RFRU", None),
            ("https://evilamazon.es/dp/B00004RFRU", None),
            ("https://evilamazon.com/dp/0131103628", None),
            ("https://127.0.0.1/dp/B00004RFRU", None),
            ("https://shop.example.com/dp/B00004RFRU", None),
        ] {
            let url = Url::parse(raw).unwrap();
            assert_eq!(classify_amazon_host(&url), expected, "host check for {raw}");
        }
    }

    #[test]
    fn parses_amazon_product_urls_and_canonicalizes_cleanly() {
        let cases = [
            (
                "https://www.amazon.es/Bialetti-Moka-Express/dp/B00004RFRU/ref=sr_1_1?crid=ABC&dib=XYZ&th=1",
                AmazonMarketplace::Es,
                "B00004RFRU",
                "https://www.amazon.es/dp/B00004RFRU",
            ),
            (
                "https://m.amazon.es/gp/aw/d/8498387086?psc=1",
                AmazonMarketplace::Es,
                "8498387086",
                "https://www.amazon.es/dp/8498387086",
            ),
            (
                "https://www.amazon.com/gp/product/0131103628/ref=ox_sc_act_title_1",
                AmazonMarketplace::Com,
                "0131103628",
                "https://www.amazon.com/dp/0131103628",
            ),
            (
                "https://www.amazon.com/exec/obidos/ASIN/b0cfpwlgf2",
                AmazonMarketplace::Com,
                "B0CFPWLGF2",
                "https://www.amazon.com/dp/B0CFPWLGF2",
            ),
        ];

        for (raw, market, asin, canonical) in cases {
            let url = Url::parse(raw).unwrap();
            let target = parse_amazon_product_url(&url).unwrap_or_else(|| panic!("failed on {raw}"));
            assert_eq!(target.marketplace, market);
            assert_eq!(target.asin.as_str(), asin);
            assert_eq!(target.canonical_dp_url().unwrap().as_str(), canonical);
        }

        // Invalid ASINs & search pages rejected
        for non_product in [
            "https://www.amazon.es/s?k=cafetera",
            "https://www.amazon.com/dp/TOO_SHORT",
            "https://www.amazon.com/dp/B00004RFRU_EXTRA",
            "https://www.amazon.es/dp/..%2F..%2Fetc",
        ] {
            let url = Url::parse(non_product).unwrap();
            assert!(
                parse_amazon_product_url(&url).is_none(),
                "expected None for {non_product}"
            );
        }
    }

    #[test]
    fn detects_shortener_hosts_strictly() {
        for yes in [
            "https://amzn.eu/d/01234567",
            "https://a.co/d/abcdefg",
            "https://amzn.to/3xyz",
        ] {
            assert!(is_amazon_shortener_url(&Url::parse(yes).unwrap()));
        }
        for no in [
            "https://amzn.eu.evil.com/d/123",
            "https://a.co.evil.com/d/123",
            "https://www.amazon.es/dp/B00004RFRU",
        ] {
            assert!(!is_amazon_shortener_url(&Url::parse(no).unwrap()));
        }
    }

    #[test]
    fn detects_captcha_and_503_blocks() {
        let captcha_html = r#"<!doctype html><html><head><title>Amazon.com</title></head>
            <body><form action="/errors_page/validateCaptcha"><button>Continue shopping</button></form></body></html>"#;
        assert_eq!(
            detect_amazon_block(Some(200), captcha_html),
            Some(AmazonBlockReason::Captcha)
        );

        let es_503 = r#"<html><head><title>Lo sentimos.</title></head><body>Error 503</body></html>"#;
        assert_eq!(
            detect_amazon_block(Some(503), es_503),
            Some(AmazonBlockReason::Unavailable)
        );

        let valid_html = r#"<html><head><title>Test</title></head><body><span id="productTitle">Valid Product</span></body></html>"#;
        assert_eq!(detect_amazon_block(Some(200), valid_html), None);
    }

    #[test]
    fn extracts_full_wish_from_amazon_es_mobile_html_with_empty_offscreen_and_strikethrough_trap() {
        let html = r#"<!doctype html>
        <html lang="es-es">
        <head>
          <title>Bialetti - Moka Express: Cafetera Italiana 6 Tazas : Amazon.es: Hogar y cocina</title>
          <meta name="description" content="Compra Bialetti Moka Express. Precios bajos todos los días en Amazon." />
          <link rel="canonical" href="https://www.amazon.es/Bialetti-Moka-Express/dp/B00004RFRU" />
        </head>
        <body>
          <div id="bylineInfo_feature_div"><a id="bylineInfo">Visita la tienda, Bialetti</a></div>
          <div id="title_feature_div">
            <span id="title">Bialetti - Moka Express: Cafetera Italiana 6 Tazas (270 ml), Aluminio, Plata</span>
          </div>
          <div id="averageCustomerReviews"><i class="a-icon-star"><span class="a-icon-alt">4,4 de 5 estrellas</span></i></div>
          <img id="main-image"
               src="https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF350,350_QL50_.jpg"
               data-a-hires="https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF894,1000_QL80_.jpg" />
          <div id="corePriceDisplay_mobile_feature_div">
            <span class="a-price priceToPay">
              <span class="a-offscreen"> </span>
              <span aria-hidden="true">
                <span class="a-price-whole">25<span class="a-price-decimal">,</span></span>
                <span class="a-price-fraction">67</span>
                <span class="a-price-symbol">€</span>
              </span>
            </span>
            <span class="a-price a-text-price" data-a-strike="true">
              <span class="a-offscreen">37,18€</span>
            </span>
          </div>
          <div class="a-carousel-container">
            <span class="a-price"><span class="a-offscreen">19,99€</span></span>
          </div>
        </body>
        </html>"#;

        let url = Url::parse("https://www.amazon.es/gp/aw/d/B00004RFRU?ref=sr_1_1").unwrap();
        let doc = Html::parse_document(html);
        let meta = extract_amazon_metadata(&doc, &url, AmazonMarketplace::Es, None);

        assert_eq!(meta.url, "https://www.amazon.es/dp/B00004RFRU");
        assert_eq!(meta.site_name.as_deref(), Some("Amazon.es"));
        assert_eq!(
            meta.name.as_deref(),
            Some("Bialetti - Moka Express: Cafetera Italiana 6 Tazas (270 ml), Aluminio, Plata")
        );
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF894,1000_QL80_.jpg")
        );
        assert_eq!(meta.price_cents, Some(2_567));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
        let desc = meta.description.expect("expected synthesized description");
        assert!(desc.contains("Bialetti"), "desc was: {desc}");
        assert!(desc.contains("Hogar y cocina"), "desc was: {desc}");
        assert!(!desc.contains("Precios bajos todos los días"));
    }

    #[test]
    fn extracts_full_wish_from_amazon_com_desktop_ignoring_decoy_og_used_and_promo_prices() {
        let html = r#"<!doctype html>
        <html lang="en-us">
        <head>
          <title>Amazon.com: Bialetti Moka Express 6-Cup Stovetop Espresso Maker: Home &amp; Kitchen</title>
          <meta property="og:title" content="Amazon" />
          <meta property="og:description" content="Amazon" />
          <meta property="og:image" content="https://m.media-amazon.com/images/G/01/share-icons/previewdoh/amazon.png" />
        </head>
        <body>
          <h1 id="title"><span id="productTitle">  Bialetti Moka Express 6-Cup Stovetop Espresso Maker  </span></h1>
          <img id="landingImage"
               src="https://m.media-amazon.com/images/I/41small.jpg"
               data-old-hires="https://m.media-amazon.com/images/I/71bEFrADiUL._SL1500_.jpg"
               data-a-dynamic-image='{"https://m.media-amazon.com/images/I/small.jpg":[300,300],"https://m.media-amazon.com/images/I/large.jpg":[1000,1000]}' />
          <div id="mapleAdvertisement_feature_div">
            <span class="a-price"><span class="a-offscreen">$0.00</span></span>
          </div>
          <div id="apex_desktop_usedAccordionRow" style="display:none;">
            <div id="corePriceDisplay_desktop_feature_div">
              <span class="a-price priceToPay"><span class="a-offscreen">$41.20</span></span>
            </div>
          </div>
          <div id="apex_desktop_newAccordionRow">
            <div id="corePriceDisplay_desktop_feature_div">
              <span class="a-price priceToPay">
                <span class="a-offscreen"> </span>
                <span aria-hidden="true">
                  <span class="a-price-symbol">$</span>
                  <span class="a-price-whole">53<span class="a-price-decimal">.</span></span>
                  <span class="a-price-fraction">99</span>
                </span>
              </span>
              <span class="a-price a-text-price" data-a-strike="true"><span class="a-offscreen">$59.99</span></span>
            </div>
          </div>
          <div class="a-section aok-hidden twister-plus-buying-options-price-data">
            {"desktop_buybox_group_1":[{"buyingOptionType":"USED","priceAmount":41.20,"currencySymbol":"$"},{"buyingOptionType":"NEW","priceAmount":53.99,"currencySymbol":"$","displayPrice":"$53.99"}]}
          </div>
          <div id="feature-bullets">
            <ul>
              <li id="replacementPartsFitmentBullet"><span class="a-list-item">Make sure this fits by entering your model number.</span></li>
              <li><span class="a-list-item">Original Italian stovetop moka coffee maker crafted from durable cast aluminum.</span></li>
              <li><span class="a-list-item">Brews 6 rich espresso cups (10 oz) in minutes on gas or electric stovetops.</span></li>
            </ul>
          </div>
        </body>
        </html>"#;

        let url = Url::parse("https://www.amazon.com/dp/B00004RFRU?tag=foo").unwrap();
        let doc = Html::parse_document(html);
        let meta = extract_amazon_metadata(&doc, &url, AmazonMarketplace::Com, None);

        assert_eq!(meta.url, "https://www.amazon.com/dp/B00004RFRU");
        assert_eq!(meta.site_name.as_deref(), Some("Amazon.com"));
        assert_eq!(
            meta.name.as_deref(),
            Some("Bialetti Moka Express 6-Cup Stovetop Espresso Maker")
        );
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://m.media-amazon.com/images/I/71bEFrADiUL._SL1500_.jpg")
        );
        assert_eq!(meta.price_cents, Some(5_399));
        assert_eq!(meta.currency.as_deref(), Some("USD"));
        let desc = meta.description.expect("expected feature bullets description");
        assert!(desc.contains("Original Italian stovetop moka coffee maker"));
        assert!(desc.contains("Brews 6 rich espresso cups"));
        assert!(!desc.contains("Make sure this fits"));
    }

    #[test]
    fn extracts_book_description_and_handles_out_of_stock_without_carousel_price_leak() {
        let html = r#"<!doctype html>
        <html lang="es-es">
        <head>
          <title>Harry Potter y la piedra filosofal : Rowling, J.K.: Amazon.es: Libros</title>
        </head>
        <body>
          <h1 id="title">Harry Potter y la piedra filosofal (edición ilustrada)</h1>
          <img id="main-image" src="https://m.media-amazon.com/images/I/41akckx5g3L._AC_UF350,350_QL50_.jpg" />
          <div id="product-details-card_primary-view">
            <div class="putb-main-text">
              <ul>
                <li>Editorial: Salamandra Infantil y Juvenil</li>
                <li>Longitud de impresión: 256 páginas</li>
                <li>Idioma: Español</li>
              </ul>
            </div>
          </div>
          <div id="outOfStock">No disponible.</div>
          <div id="sp_detail" class="a-carousel-container">
            <span class="a-price"><span class="a-offscreen">18,90€</span></span>
          </div>
        </body>
        </html>"#;

        let url = Url::parse("https://www.amazon.es/dp/8498387086").unwrap();
        let doc = Html::parse_document(html);
        let meta = extract_amazon_metadata(&doc, &url, AmazonMarketplace::Es, None);

        assert_eq!(
            meta.name.as_deref(),
            Some("Harry Potter y la piedra filosofal (edición ilustrada)")
        );
        assert_eq!(meta.price_cents, None);
        assert_eq!(meta.currency, None);
        let desc = meta.description.expect("expected book details");
        assert!(desc.contains("Salamandra Infantil y Juvenil"));
        assert!(desc.contains("256 páginas"));
    }

    #[test]
    fn parses_european_thousands_price_without_dividing_by_1000() {
        assert_eq!(
            parse_amazon_price_text("1.299 €", AmazonMarketplace::Es),
            Some((129_900, "EUR".to_owned()))
        );
        assert_eq!(
            parse_amazon_price_text("1.299,50 €", AmazonMarketplace::Es),
            Some((129_950, "EUR".to_owned()))
        );
        assert_eq!(
            parse_amazon_price_text("$1,299.99", AmazonMarketplace::Com),
            Some((129_999, "USD".to_owned()))
        );
        assert_eq!(parse_amazon_price_text("-31%", AmazonMarketplace::Es), None);
        assert_eq!(
            parse_amazon_price_text("$16.99/month", AmazonMarketplace::Com),
            None
        );
    }

    #[test]
    fn handles_multibyte_spanish_utf8_boundaries_without_panicking() {
        assert_eq!(clean_byline_text("José García"), "José García");
        assert_eq!(clean_byline_text("Cafés Sol"), "Cafés Sol");
        assert_eq!(
            strip_amazon_title_affixes("Café Español — Cafetera", AmazonMarketplace::Es),
            "Café Español — Cafetera"
        );
        assert_eq!(
            strip_amazon_title_affixes("España 1234", AmazonMarketplace::Com),
            "España 1234"
        );
        assert_eq!(
            strip_accessibility_prefix("Árbol mágico de edición española"),
            "Árbol mágico de edición española"
        );

        let base = Url::parse("https://www.amazon.es/dp/B00004RFRU").unwrap();
        assert_eq!(
            validate_amazon_image_url("https://m.media-amazon.com/images/I/icon.svg?v=1", &base),
            None
        );
        assert_eq!(
            validate_amazon_image_url("https://m.media-amazon.com/images/I/pixel.gif?v=2", &base),
            None
        );
        assert_eq!(
            validate_amazon_image_url("https://user:pass@m.media-amazon.com/images/I/photo.jpg", &base),
            None
        );
    }

    #[test]
    fn twister_json_used_only_does_not_override_tier_2_new_buybox_price() {
        let html = r#"<html><head><title>Test : Amazon.es</title></head><body>
            <span id="productTitle">Cafetera Bialetti</span>
            <div class="twister-plus-buying-options-price-data">
              {"mobile_buybox_group_1":[{"buyingOptionType":"USED","priceAmount":12.50,"currencySymbol":"€"}]}
            </div>
            <input name="items[0.base][customerVisiblePrice][amount]" value="25.67" />
            <input name="items[0.base][customerVisiblePrice][currencyCode]" value="EUR" />
        </body></html>"#;
        let url = Url::parse("https://www.amazon.es/dp/B00004RFRU").unwrap();
        let doc = Html::parse_document(html);
        let meta = extract_amazon_metadata(&doc, &url, AmazonMarketplace::Es, None);
        assert_eq!(meta.price_cents, Some(2_567));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
    }

    #[test]
    fn picks_largest_dynamic_image_and_color_images_and_strips_title_tag_affixes() {
        let dyn_html = r#"<html><head>
            <title>Amazon.com: Stainless Steel French Press: Home &amp; Kitchen</title>
        </head><body>
            <img id="landingImage"
                 src="https://m.media-amazon.com/images/I/tiny.jpg"
                 data-a-dynamic-image='{"https://m.media-amazon.com/images/I/med.jpg":[400,400],"https://m.media-amazon.com/images/I/best.jpg":[1200,1200]}' />
        </body></html>"#;
        let com_url = Url::parse("https://www.amazon.com/dp/B012345678").unwrap();
        let meta = extract_amazon_metadata(&Html::parse_document(dyn_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta.name.as_deref(), Some("Stainless Steel French Press"));
        assert_eq!(meta.image_url.as_deref(), Some("https://m.media-amazon.com/images/I/best.jpg"));

        let script_html = r#"<html><head><title>Juego de Mesa : Amazon.es: Juguetes y juegos</title></head><body>
            <script>var data = {"colorImages":{"initial":[{"hiRes":"https://m.media-amazon.com/images/I/game_hi.jpg"}]}};</script>
        </body></html>"#;
        let es_url = Url::parse("https://www.amazon.es/dp/B012345678").unwrap();
        let meta_es = extract_amazon_metadata(&Html::parse_document(script_html), &es_url, AmazonMarketplace::Es, None);
        assert_eq!(meta_es.name.as_deref(), Some("Juego de Mesa"));
        assert_eq!(meta_es.image_url.as_deref(), Some("https://m.media-amazon.com/images/I/game_hi.jpg"));
    }
}
