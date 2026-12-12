use std::sync::LazyLock;

use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use url::{Host, Url};

use crate::adapters::outbound::scraper::generic::{
    MAX_EXTRACTED_DESC_LEN, MAX_EXTRACTED_NAME_LEN, MAX_IMAGE_URL_LEN, clean_non_empty,
    extract_visible_text_bounded, has_word_token_ci, humanize_url_slug, meta_content,
    normalize_currency, parse_price_to_cents_with_locale, resolve_http_image_url, truncate_clean,
};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_PRICE_CENTS;

const MAX_ATTR_JSON_BYTES: usize = 16_384;
const MAX_PRICE_JSON_BYTES: usize = 65_536;
const MAX_SCRIPT_SCAN_BYTES: usize = 262_144;
const MAX_BLOCK_SCAN_BYTES: usize = 131_072;
const MAX_ELEMENT_TEXT_BYTES: usize = 8_192;

/// Supported Amazon regional marketplaces for dedicated product extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmazonMarketplace {
    Es,
    Com,
    Uk,
    De,
    Fr,
    It,
    Ca,
    Nl,
    Mx,
    Jp,
    Au,
    Br,
}

impl AmazonMarketplace {
    pub const fn canonical_host(self) -> &'static str {
        match self {
            Self::Es => "www.amazon.es",
            Self::Com => "www.amazon.com",
            Self::Uk => "www.amazon.co.uk",
            Self::De => "www.amazon.de",
            Self::Fr => "www.amazon.fr",
            Self::It => "www.amazon.it",
            Self::Ca => "www.amazon.ca",
            Self::Nl => "www.amazon.nl",
            Self::Mx => "www.amazon.com.mx",
            Self::Jp => "www.amazon.co.jp",
            Self::Au => "www.amazon.com.au",
            Self::Br => "www.amazon.com.br",
        }
    }

    pub const fn site_name(self) -> &'static str {
        match self {
            Self::Es => "Amazon.es",
            Self::Com => "Amazon.com",
            Self::Uk => "Amazon.co.uk",
            Self::De => "Amazon.de",
            Self::Fr => "Amazon.fr",
            Self::It => "Amazon.it",
            Self::Ca => "Amazon.ca",
            Self::Nl => "Amazon.nl",
            Self::Mx => "Amazon.com.mx",
            Self::Jp => "Amazon.co.jp",
            Self::Au => "Amazon.com.au",
            Self::Br => "Amazon.com.br",
        }
    }

    pub const fn default_currency(self) -> &'static str {
        match self {
            Self::Es | Self::De | Self::Fr | Self::It | Self::Nl => "EUR",
            Self::Com => "USD",
            Self::Uk => "GBP",
            Self::Ca => "CAD",
            Self::Mx => "MXN",
            Self::Jp => "JPY",
            Self::Au => "AUD",
            Self::Br => "BRL",
        }
    }

    pub const fn accept_language(self) -> &'static str {
        match self {
            Self::Es => "es-ES,es;q=0.9,en;q=0.5",
            Self::Com => "en-US,en;q=0.9",
            Self::Uk => "en-GB,en;q=0.9",
            Self::De => "de-DE,de;q=0.9,en;q=0.5",
            Self::Fr => "fr-FR,fr;q=0.9,en;q=0.5",
            Self::It => "it-IT,it;q=0.9,en;q=0.5",
            Self::Ca => "en-CA,en;q=0.9,fr-CA;q=0.5",
            Self::Nl => "nl-NL,nl;q=0.9,en;q=0.5",
            Self::Mx => "es-MX,es;q=0.9,en;q=0.5",
            Self::Jp => "ja-JP,ja;q=0.9,en;q=0.5",
            Self::Au => "en-AU,en;q=0.9",
            Self::Br => "pt-BR,pt;q=0.9,en;q=0.5",
        }
    }

    pub const fn prefer_european_thousands(self) -> bool {
        matches!(
            self,
            Self::Es | Self::De | Self::Fr | Self::It | Self::Nl | Self::Br
        )
    }

    /// European Amazon desktop endpoints frequently throttle datacenter IPs while `/gp/aw/d/<ASIN>`
    /// serves clean product pages; Amazon.com desktop `/dp/<ASIN>` serves richer bullet/book DOM.
    pub const fn prefer_mobile_first(self) -> bool {
        matches!(self, Self::Es)
    }

    pub const fn is_spanish_locale(self) -> bool {
        matches!(self, Self::Es | Self::Mx)
    }
}

/// Strictly validated 10-character ASCII alphanumeric Amazon Standard Identification Number (ASIN).
/// Real ASINs (B0… and ISBN-10) always contain at least one ASCII digit, preventing 10-letter
/// English/Spanish words like `"STOREFRONT"` or `"PROMOTIONS"` from matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asin(String);

impl Asin {
    pub fn parse(raw: &str) -> Option<Self> {
        let stripped = raw.trim().split(';').next().unwrap_or("");
        if stripped.len() != 10
            || !stripped.bytes().all(|b| b.is_ascii_alphanumeric())
            || !stripped.bytes().any(|b| b.is_ascii_digit())
        {
            return None;
        }
        Some(Self(stripped.to_ascii_uppercase()))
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

/// Closed host allowlist for major Amazon regional marketplaces. Never matches IP literals or spoofed domains.
pub fn classify_amazon_host(url: &Url) -> Option<AmazonMarketplace> {
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = normalized
        .strip_prefix("www.")
        .or_else(|| normalized.strip_prefix("m."))
        .or_else(|| normalized.strip_prefix("smile."))
        .unwrap_or(&normalized);

    match bare {
        "amazon.es" => Some(AmazonMarketplace::Es),
        "amazon.com" => Some(AmazonMarketplace::Com),
        "amazon.co.uk" => Some(AmazonMarketplace::Uk),
        "amazon.de" => Some(AmazonMarketplace::De),
        "amazon.fr" => Some(AmazonMarketplace::Fr),
        "amazon.it" => Some(AmazonMarketplace::It),
        "amazon.ca" => Some(AmazonMarketplace::Ca),
        "amazon.nl" => Some(AmazonMarketplace::Nl),
        "amazon.com.mx" => Some(AmazonMarketplace::Mx),
        "amazon.co.jp" => Some(AmazonMarketplace::Jp),
        "amazon.com.au" => Some(AmazonMarketplace::Au),
        "amazon.com.br" => Some(AmazonMarketplace::Br),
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
        // /dp/{ASIN}, /{slug}/dp/{ASIN}, or /dp/product/{ASIN}
        if seg.eq_ignore_ascii_case("dp") {
            if segments
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("product"))
                && let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s))
            {
                return Some(candidate);
            }
            if let Some(candidate) = segments.get(idx + 1).and_then(|s| Asin::parse(s)) {
                return Some(candidate);
            }
        }

        // /gp/product/{ASIN}, /gp/product/glance/{ASIN}, /gp/aw/d/{ASIN}, /gp/d/{ASIN}, /gp/offer-listing/{ASIN}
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
                .is_some_and(|s| s.eq_ignore_ascii_case("d"))
                && let Some(candidate) = segments.get(idx + 2).and_then(|s| Asin::parse(s))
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

    // /d/{ASIN} on verified Amazon host
    if segments.first().is_some_and(|s| s.eq_ignore_ascii_case("d"))
        && let Some(candidate) = segments.get(1).and_then(|s| Asin::parse(s))
    {
        return Some(candidate);
    }

    None
}

fn is_locale_path_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    (bytes.len() == 2 && bytes.iter().all(|b| b.is_ascii_alphabetic()))
        || (bytes.len() == 5
            && bytes[2] == b'-'
            && bytes[..2].iter().all(|b| b.is_ascii_alphabetic())
            && bytes[3..].iter().all(|b| b.is_ascii_alphabetic()))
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
                && !is_locale_path_segment(&lower)
                && Asin::parse(prev).is_none()
            {
                return humanize_url_slug(prev);
            }
        }
    }
    None
}

/// Detects whether an Amazon HTTP response is a CAPTCHA/WAF gate, sign-in wall, transient 503 block,
/// or 404 page. Uses bounded Unicode case folding to match Spanish accented markers safely.
pub fn detect_amazon_block(status: Option<u16>, html: &str) -> Option<AmazonBlockReason> {
    detect_amazon_block_with_context(status, None, false, html)
}

pub fn detect_amazon_block_with_context(
    status: Option<u16>,
    final_url: Option<&Url>,
    has_waf_challenge_header: bool,
    html: &str,
) -> Option<AmazonBlockReason> {
    if status == Some(404) {
        return Some(AmazonBlockReason::NotFound);
    }

    if has_waf_challenge_header || status == Some(202) {
        return Some(AmazonBlockReason::Captcha);
    }

    if let Some(url) = final_url {
        let path_lower = url.path().to_ascii_lowercase();
        if path_lower.starts_with("/errors/validatecaptcha")
            || path_lower.starts_with("/errors_page/validatecaptcha")
        {
            return Some(AmazonBlockReason::Captcha);
        }
        if path_lower.starts_with("/ap/signin") {
            return Some(AmazonBlockReason::Unavailable);
        }
    }

    let has_product_dom = html.contains(r#"id="productTitle""#)
        || html.contains(r#"id="ebooksProductTitle""#)
        || html.contains(r#"id="title_feature_div""#)
        || html.contains(r#"id="landingImage""#)
        || html.contains(r#"id="main-image""#);

    if !has_product_dom {
        let mut scan_end = html.len().min(MAX_BLOCK_SCAN_BYTES);
        while scan_end > 0 && !html.is_char_boundary(scan_end) {
            scan_end -= 1;
        }
        let lower = html[..scan_end].to_lowercase();

        let is_captcha = lower.contains("/errors/validatecaptcha")
            || lower.contains("/errors_page/validatecaptcha")
            || lower.contains("opfcaptcha")
            || lower.contains("captchacharacters")
            || lower.contains("awswaf")
            || lower.contains("challenge.js")
            || lower.contains("type the characters you see")
            || lower.contains("enter the characters you see")
            || lower.contains("introduce los caracteres que ves")
            || lower.contains("introduce los caracteres que se muestran")
            || lower.contains("sorry, we just need to make sure you're not a robot")
            || lower.contains("asegurarnos de que no eres un robot")
            || lower.contains("click the button below to continue shopping")
            || lower.contains("haz clic en el botón de abajo para continuar comprando")
            || lower.contains("haz clic en el bot&oacute;n de abajo para continuar comprando")
            || lower.contains("haz clic en el bot&#243;n de abajo para continuar comprando")
            || lower.contains("<title>robot check</title>");
        if is_captcha {
            return Some(AmazonBlockReason::Captcha);
        }

        if lower.contains("<title>amazon sign-in</title>")
            || lower.contains("<title>iniciar sesión en amazon</title>")
        {
            return Some(AmazonBlockReason::Unavailable);
        }

        if let Some(code) = status
            && matches!(code, 403 | 429 | 500 | 502 | 503 | 504)
        {
            return Some(AmazonBlockReason::Unavailable);
        }

        if html.len() < 45_000 {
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
lazy_sel!(SEL_NEW_ACC_CORE_DESKTOP, "#newAccordionRow_0 #corePriceDisplay_desktop_feature_div");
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
lazy_sel!(SEL_TMM_SELECTED_PRICE, "#tmmSwatches .swatchElement.selected .slot-price, #tmmSwatches .swatchElement.selected .a-color-price, #tmm-grid-swatch-PAPERBACK.selected .slot-price, #tmm-grid-swatch-HARDCOVER.selected .slot-price, #tmm-grid-swatch-KINDLE.selected .slot-price");
lazy_sel!(SEL_MEDIA_TAB_PRICE, "#mediaTab_content_landing .a-color-price");
lazy_sel!(SEL_LEGACY_PRICE, "#priceblock_ourprice, #priceblock_dealprice, #priceblock_saleprice, #kindle-price, #price_inside_buybox");
lazy_sel!(SEL_OUT_OF_STOCK, "#outOfStock");
lazy_sel!(SEL_AVAILABILITY, "#availability");
lazy_sel!(SEL_SPAN, "span");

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
        link_only: false,
        catalog_date: None,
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

const KNOWN_COM_DEPTS: &[&str] = &[
    "Books",
    "Kindle Store",
    "Home & Kitchen",
    "Electronics",
    "Toys & Games",
    "Video Games",
    "Sports & Outdoors",
    "Clothing, Shoes & Jewelry",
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
            if is_inside_excluded_container(el, true) {
                continue;
            }
            let text = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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
    let site_lower = marketplace.site_name().to_ascii_lowercase();

    // Strip leading "Amazon.com: ", "Amazon.es: ", "Amazon.co.uk: ", etc.
    for sep in [":", " :", " -", " |"] {
        let prefix = format!("{site_lower}{sep}");
        if let Some(rest) = strip_prefix_ignore_ascii_case(&s, &prefix) {
            s = rest.trim().to_owned();
            break;
        }
    }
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

    // Strip trailing ": Amazon.<tld>: <Department>", ": Amazon.<tld>", " - Amazon.<tld>", etc.
    // Allow short product names like "Uno", "Dune", "LEGO", "1984" (pos >= 2).
    let lower = s.to_ascii_lowercase();
    let mut markers: Vec<String> = [": ", " : ", " - ", " | "]
        .into_iter()
        .map(|sep| format!("{sep}{site_lower}"))
        .collect();
    for fallback_site in ["amazon.es", "amazon.com"] {
        if fallback_site != site_lower {
            for sep in [": ", " : ", " - ", " | "] {
                markers.push(format!("{sep}{fallback_site}"));
            }
        }
    }
    // Also support no-space colon variants like "Uno:Amazon.es"
    markers.push(format!(":{site_lower}"));

    for marker in &markers {
        if let Some(pos) = lower.rfind(marker.as_str())
            && pos >= 2
            && let Some(head) = s.get(..pos)
            && !head.trim().is_empty()
        {
            s = head.trim().to_owned();
            break;
        }
    }

    // Strip trailing Amazon.com department suffixes when falling back to <title>
    if marketplace == AmazonMarketplace::Com {
        for dept in KNOWN_COM_DEPTS {
            let suffix = format!(": {dept}");
            if let Some(head) = strip_suffix_ignore_ascii_case(&s, &suffix)
                && !head.trim().is_empty()
            {
                s = head.trim().to_owned();
                break;
            }
        }
    }

    s.trim_matches([':', '-', '|', ' ']).to_owned()
}

fn extract_department_from_title(document: &Html, marketplace: AmazonMarketplace) -> Option<String> {
    let raw = first_title_tag_text(document).or_else(|| meta_content(document, "name", "title"))?;
    let lower = raw.to_ascii_lowercase();
    let site_marker = format!("{}:", marketplace.site_name().to_ascii_lowercase());

    for marker in [site_marker.as_str(), "amazon.es:", "amazon.com:"] {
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
        for dept in KNOWN_COM_DEPTS {
            if last_seg.eq_ignore_ascii_case(dept) {
                return Some((*dept).to_owned());
            }
        }
    }

    None
}

fn is_generic_amazon_title(title: &str) -> bool {
    let lower = title.trim().to_lowercase();
    lower.starts_with("amazon.es: compra online")
        || matches!(
            lower.as_str(),
            "amazon"
                | "amazon.es"
                | "amazon.com"
                | "amazon.co.uk"
                | "amazon.de"
                | "amazon.fr"
                | "amazon.it"
                | "amazon.ca"
                | "amazon.nl"
                | "amazon.com.mx"
                | "amazon.co.jp"
                | "amazon.com.au"
                | "amazon.com.br"
                | "amazon.com. spend less. smile more."
                | "amazon sign-in"
                | "iniciar sesión en amazon"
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

    // 2. Book descriptions (desktop expander + mobile "What's it about?" card + <noscript> fragment)
    for sel in [
        SEL_BOOK_DESC_EXPANDER.as_ref(),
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
    if let Some(text) = extract_book_noscript_description(document) {
        return Some(text);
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
            let text = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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

    // 6. On-page structured synthesis when on-page facts exist (essential for mobile Amazon.es
    // pages where BTF bullets are deferred via JS).
    if let Some(synthesized) = synthesize_mobile_description(document, marketplace, title, false) {
        return Some(synthesized);
    }

    // 7. Sanitized <meta name="description"> fallback BEFORE title-only synthesis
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

    // 8. Title-only last-resort synthesis for thin mobile pages with boilerplate meta description
    synthesize_mobile_description(document, marketplace, title, true)
}

/// Parses `#bookDescription_feature_div noscript` raw HTML text via `Html::parse_fragment`
/// so literal HTML tags (`<p>`, `<b>`, `&amp;`) are never leaked into wish descriptions.
fn extract_book_noscript_description(document: &Html) -> Option<String> {
    let sel = SEL_BOOK_DESC_NOSCRIPT.as_ref()?;
    let mut paragraphs = Vec::new();
    for el in document.select(sel).take(4) {
        let raw_inner: String = el.text().collect();
        if raw_inner.trim().is_empty() || raw_inner.len() > MAX_PRICE_JSON_BYTES {
            continue;
        }
        let frag = Html::parse_fragment(&raw_inner);
        let text = extract_visible_text_bounded(frag.root_element(), MAX_ELEMENT_TEXT_BYTES);
        if let Some(clean) = clean_non_empty(&text) {
            let cleaned = strip_accessibility_prefix(&clean);
            if cleaned.chars().count() >= 25 && !looks_like_css_or_script(&cleaned) {
                paragraphs.push(cleaned);
                if paragraphs.len() >= 3 {
                    break;
                }
            }
        }
    }
    if paragraphs.is_empty() {
        None
    } else {
        Some(paragraphs.join(" "))
    }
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
            let raw = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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
    let lower = text.to_lowercase();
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
        let raw = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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
            let raw = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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
                .filter_map(|td| {
                    let txt = extract_visible_text_bounded(td, 512);
                    clean_non_empty(&txt)
                })
                .collect();
            if cells.len() >= 2
                && cells[0].chars().count() <= 40
                && cells[1].chars().count() <= 120
            {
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
        let raw = extract_visible_text_bounded(el, MAX_ELEMENT_TEXT_BYTES);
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
    allow_title_only: bool,
) -> Option<String> {
    let mut facts = Vec::new();
    let dept = extract_department_from_title(document, marketplace);
    let is_book = dept.as_deref().is_some_and(|d| {
        d.eq_ignore_ascii_case("libros")
            || d.eq_ignore_ascii_case("books")
            || d.eq_ignore_ascii_case("tienda kindle")
            || d.eq_ignore_ascii_case("kindle store")
    });
    let es = marketplace.is_spanish_locale();

    if let Some(brand) = extract_brand_or_author(document) {
        let label = match (es, is_book) {
            (true, true) => "Autor",
            (true, false) => "Marca",
            (false, true) => "Author",
            (false, false) => "Brand",
        };
        facts.push(format!("{label}: {brand}"));
    }

    if let Some(dept) = dept {
        let label = if es { "Categoría" } else { "Category" };
        facts.push(format!("{label}: {dept}"));
    }

    if let Some(rating) = extract_product_rating(document) {
        let label = if es { "Valoración" } else { "Rating" };
        facts.push(format!("{label}: {rating}"));
    }

    let clean_title = title.and_then(clean_non_empty);

    if facts.is_empty() {
        if allow_title_only
            && let Some(t) = clean_title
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
            let raw = extract_visible_text_bounded(el, 512);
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
    // Strip at most 2 nested prefixes cleanly (e.g. "Marca: Visita la tienda de Bialetti")
    // without stripping "By " inside "Visit the By Nature Store".
    for _ in 0..2 {
        let mut matched = false;
        for prefix in [
            "Marca: ",
            "Brand: ",
            "Visita la tienda de ",
            "Visita la tienda, ",
            "Visita la tienda ",
            "Visit the ",
            "Por ",
            "By ",
        ] {
            if let Some(rest) = strip_prefix_ignore_ascii_case(&s, prefix)
                && !rest.trim().is_empty()
            {
                s = rest.trim().to_owned();
                matched = true;
                // Only allow a second pass if we just stripped a label like "Marca: "/"Brand: "
                if !matches!(prefix, "Marca: " | "Brand: ") {
                    matched = false;
                }
                break;
            }
        }
        if !matched {
            break;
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
        && let Some(clean) = clean_non_empty(&extract_visible_text_bounded(el, 256))
    {
        return Some(clean);
    }

    if let Some(sel) = SEL_STAR_ALT.as_ref() {
        for el in document.select(sel) {
            if is_inside_excluded_container(el, true) {
                continue;
            }
            if let Some(clean) = clean_non_empty(&extract_visible_text_bounded(el, 256))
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
    let lower = text.to_ascii_lowercase();
    lower.contains("max-height:")
        || lower.contains("display:none")
        || lower.contains("p.when(")
        || lower.contains("a.declarative(")
        || lower.contains("window.ue")
}

fn is_amazon_description_boilerplate(text: &str) -> bool {
    let lower = text.trim().to_lowercase();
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
        &["data-old-hires", "data-a-hires", "data-a-dynamic-image", "src"],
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
            &["data-old-hires", "data-a-hires", "data-a-dynamic-image", "src"],
        ) {
            return Some(img);
        }
    }

    // 3. Mobile primary product image (#main-image): prefer dynamic image JSON before midres/src
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_MAIN_IMAGE.as_ref(),
        base_url,
        &[
            "data-a-hires",
            "data-old-hires",
            "data-a-dynamic-image",
            "data-midres-replacement",
            "data-a-image-source",
            "src",
        ],
    ) {
        return Some(img);
    }

    // 4. Mobile immersive carousel first image
    if let Some(img) = extract_image_from_selector(
        document,
        SEL_IMMERSIVE_IMG_0.as_ref(),
        base_url,
        &["data-a-hires", "data-a-image-source", "src"],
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
    let og_or_tw = meta_content(document, "property", "og:image:secure_url")
        .or_else(|| meta_content(document, "property", "og:image"))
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
) -> Option<String> {
    let selector = selector?;
    for el in document.select(selector) {
        for attr in attrs_in_order {
            if *attr == "data-a-dynamic-image" {
                if let Some(dyn_raw) = el.value().attr("data-a-dynamic-image")
                    && let Some(best) = best_dynamic_image_url(dyn_raw, base_url)
                {
                    return Some(best);
                }
                continue;
            }
            if let Some(val) = el.value().attr(attr)
                && let Some(valid) = validate_amazon_image_url(val, base_url)
            {
                return Some(valid);
            }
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
        // Check byte length BEFORE allocating the full script string.
        let total_len: usize = script.text().map(str::len).sum();
        if total_len == 0 || total_len > MAX_SCRIPT_SCAN_BYTES {
            continue;
        }
        let text: String = script.text().collect();
        let start_idx = text
            .find("colorImages")
            .or_else(|| text.find("imageGalleryData"));
        let Some(idx) = start_idx else {
            continue;
        };
        let slice = &text[idx..];

        // First try to extract from the primary (first) gallery object `{ ... }` so that
        // `"hiRes": null, "large": "front.jpg"` picks the front photo instead of image[1]'s hiRes.
        if let Some(first_obj) = extract_first_json_object_in_array(slice) {
            for key in ["hiRes", "large", "mainUrl"] {
                if let Some(found) = extract_json_string_url_for_key(first_obj, key, base_url) {
                    return Some(found);
                }
            }
        }

        for key in ["hiRes", "large", "mainUrl"] {
            if let Some(found) = extract_json_string_url_for_key(slice, key, base_url) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_first_json_object_in_array(slice: &str) -> Option<&str> {
    let arr_start = slice.find('[')?;
    let after_arr = &slice[arr_start + 1..];
    let obj_rel = after_arr.find('{')?;
    let obj_slice = &after_arr[obj_rel..];

    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    for (i, ch) in obj_slice.char_indices() {
        if i > 16_384 {
            return None;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&obj_slice[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_json_string_url_for_key(haystack: &str, key: &str, base_url: &Url) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let mut offset = 0;
    let mut attempts = 0;
    while let Some(pos) = haystack[offset..].find(&needle) {
        attempts += 1;
        if attempts > 8 {
            break;
        }
        let mut cursor = offset + pos + needle.len();
        let bytes = haystack.as_bytes();
        // Skip optional whitespace before ':'
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b':' {
            offset = cursor;
            continue;
        }
        cursor += 1;
        // Skip optional whitespace after ':'
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'"' {
            // e.g. `"hiRes": null`
            offset = cursor;
            continue;
        }
        cursor += 1;
        // Read string literal respecting backslash escapes (like `\/`)
        let mut end = cursor;
        let mut escaped = false;
        while end < bytes.len() {
            let b = bytes[end];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            end += 1;
        }
        if end < bytes.len() && bytes[end] == b'"' {
            let raw_candidate = &haystack[cursor..end];
            let unescaped = raw_candidate.replace(r#"\/"#, "/");
            if let Some(valid) = validate_amazon_image_url(&unescaped, base_url) {
                return Some(valid);
            }
            offset = end + 1;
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
/// transparent pixel, logo, or decoy placeholder (`previewdoh/amazon.png`, `/images/G/`, `/images/S/`).
pub fn validate_amazon_image_url(candidate: &str, base_url: &Url) -> Option<String> {
    let resolved_str = resolve_http_image_url(candidate, base_url)?;
    if resolved_str.len() > MAX_IMAGE_URL_LEN {
        return None;
    }
    let parsed = Url::parse(&resolved_str).ok()?;
    let lower_full = resolved_str.to_ascii_lowercase();
    let lower_path = parsed.path().to_ascii_lowercase();
    if lower_full.contains("/images/g/")
        || lower_full.contains("/images/s/")
        || lower_full.contains("grey-pixel")
        || lower_full.contains("transparent-pixel")
        || lower_full.contains("spacer.gif")
        || lower_full.contains("amazon_logo")
        || lower_full.contains("previewdoh")
        || lower_full.contains("social_share")
        || lower_full.contains("sprite")
        || lower_full.contains("no-img")
        || lower_full.contains("no-image")
        || lower_full.contains("no_image")
        || lower_full.contains("img-not-available")
        || lower_full.contains("1x1")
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

    // Tier 2: Hidden Buybox ATC form inputs (exact amount + form-scoped ISO currencyCode)
    if let Some((cents, cur)) = extract_buybox_hidden_inputs(document, marketplace) {
        return (Some(cents), Some(cur));
    }

    // Tier 3: Scoped primary Apex / CorePrice containers (strictly excluding Used, SNS, hidden, strike)
    let scoped_containers = [
        SEL_APEX_NEW_CORE_DESKTOP.as_ref(),
        SEL_APEX_NEW_CORE.as_ref(),
        SEL_NEW_ACC_CORE_DESKTOP.as_ref(),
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
            if is_inside_excluded_container(container, true) {
                continue;
            }
            if let Some((cents, cur)) = extract_price_from_container(container, marketplace) {
                return (Some(cents), Some(cur));
            }
        }
    }

    // Out-of-stock guard: if the product is visibly unavailable and Tiers 1–3 had no buybox price,
    // do not leak stale Tier 4 hidden values or Tier 5 third-party/used swatch prices.
    if is_out_of_stock_page(document) {
        return (None, None);
    }

    // Tier 4: Twister subtotal hidden inputs (outside used/SNS/display:none containers)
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
            if is_inside_excluded_container(el, true) {
                continue;
            }
            let raw = extract_visible_text_bounded(el, 256);
            if let Some((cents, cur)) = parse_amazon_price_text(&raw, marketplace) {
                return (Some(cents), Some(cur));
            }
            // Multi-price book swatches (e.g. "$0.00 Free with Kindle Unlimited or $9.99 to buy"):
            // inspect child spans and pick the first valid non-zero buy price.
            if let Some(span_sel) = SEL_SPAN.as_ref() {
                for span in el.select(span_sel) {
                    if is_inside_excluded_container(span, true) {
                        continue;
                    }
                    let span_raw = extract_visible_text_bounded(span, 128);
                    if let Some((cents, cur)) = parse_amazon_price_text(&span_raw, marketplace) {
                        return (Some(cents), Some(cur));
                    }
                }
            }
        }
    }

    // Availability guard: do NOT scrape random page-wide `.a-price` or carousel prices.
    (None, None)
}

fn is_out_of_stock_page(document: &Html) -> bool {
    if let Some(sel) = SEL_OUT_OF_STOCK.as_ref() {
        for el in document.select(sel) {
            if !is_inside_excluded_container(el, true) {
                return true;
            }
        }
    }
    if let Some(sel) = SEL_AVAILABILITY.as_ref() {
        for el in document.select(sel) {
            if is_inside_excluded_container(el, true) {
                continue;
            }
            let lower = extract_visible_text_bounded(el, 256).to_lowercase();
            if lower.contains("currently unavailable")
                || lower.contains("no disponible")
                || lower.contains("temporarily out of stock")
                || lower.contains("temporalmente sin stock")
                || lower.contains("actuellement indisponible")
                || lower.contains("derzeit nicht verfügbar")
                || lower.contains("attualmente non disponibile")
            {
                return true;
            }
        }
    }
    false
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

        // Prioritize primary desktop/mobile buybox groups before iterating other keys
        // (avoids BTreeMap alphabetical order letting `addon_*` or `bundle_*` win).
        let priority_keys = [
            "desktop_buybox_group_1",
            "mobile_buybox_group_1",
            "desktop_buybox_group_0",
            "mobile_buybox_group_0",
        ];
        for key in priority_keys {
            if let Some(val) = root.get(key)
                && let Some(found) = extract_new_offer_from_twister_group(val, marketplace)
            {
                return Some(found);
            }
        }
        for (key, val) in &root {
            if priority_keys.contains(&key.as_str()) {
                continue;
            }
            if let Some(found) = extract_new_offer_from_twister_group(val, marketplace) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_new_offer_from_twister_group(
    val: &Value,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    let entries = val.as_array()?;
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        // Require explicit `buyingOptionType == "NEW"` so USED, SNS, BUNDLE, or untyped
        // promotional offers cannot masquerade as the primary buybox price.
        let Some(option_type) = obj.get("buyingOptionType").and_then(Value::as_str) else {
            continue;
        };
        if !option_type.eq_ignore_ascii_case("NEW") {
            continue;
        }
        if let Some(display_price) = obj.get("displayPrice").and_then(Value::as_str)
            && is_rejected_price_text(display_price)
        {
            continue;
        }
        let Some(amount) = obj.get("priceAmount").and_then(parse_json_positive_price) else {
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
    let mut fallback: Option<(u64, String)> = None;

    for amount_el in document.select(amount_sel) {
        if is_inside_excluded_container(amount_el, false) {
            continue;
        }
        let Some(amount_raw) = amount_el.value().attr("value") else {
            continue;
        };
        let Some(cents) = parse_price_to_cents_with_locale(amount_raw, false) else {
            continue;
        };
        if cents == 0 {
            continue;
        }

        // Scope currency lookup to the same enclosing `<form>` (or direct parent) so we never
        // pair a New buybox amount with a currency input from an unrelated form.
        let form_scope = amount_el
            .ancestors()
            .skip(1)
            .take(12)
            .filter_map(ElementRef::wrap)
            .find(|a| a.value().name().eq_ignore_ascii_case("form"));

        let currency = SEL_BUYBOX_CURRENCY_INPUT
            .as_ref()
            .and_then(|sel| {
                if let Some(form) = form_scope {
                    form.select(sel).next()
                } else {
                    document
                        .select(sel)
                        .find(|el| !is_inside_excluded_container(*el, false))
                }
            })
            .and_then(|el| el.value().attr("value"))
            .and_then(normalize_currency)
            .unwrap_or_else(|| marketplace.default_currency().to_owned());

        // Prefer inputs explicitly inside `#newAccordionRow*` / `#desktop_buybox` / `#addToCart`
        let is_preferred = amount_el.ancestors().skip(1).take(16).any(|a| {
            a.value()
                .as_element()
                .and_then(|e| e.id())
                .is_some_and(|id| {
                    let lower = id.to_ascii_lowercase();
                    lower.contains("newaccordionrow")
                        || lower.contains("desktop_buybox")
                        || lower == "addtocart"
                })
        });

        if is_preferred {
            return Some((cents, currency));
        }
        if fallback.is_none() {
            fallback = Some((cents, currency));
        }
    }

    fallback
}

fn extract_twister_hidden_inputs(
    document: &Html,
    marketplace: AmazonMarketplace,
) -> Option<(u64, String)> {
    let price_sel = SEL_TWISTER_DATA_PRICE.as_ref()?;
    for el in document.select(price_sel) {
        if is_inside_excluded_container(el, false) {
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
        // Scope currency unit lookup to the same parent container (falling back to non-excluded doc node)
        let parent_scope = el.parent().and_then(ElementRef::wrap);
        let currency = SEL_TWISTER_DATA_UNIT
            .as_ref()
            .and_then(|u_sel| {
                parent_scope
                    .and_then(|p| p.select(u_sel).next())
                    .or_else(|| {
                        document
                            .select(u_sel)
                            .find(|u_el| !is_inside_excluded_container(*u_el, false))
                    })
            })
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
            let raw = extract_visible_text_bounded(el, 256);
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
    // First try non-empty `.a-offscreen`.
    // CRITICAL: If `.a-offscreen` has non-whitespace text and `parse_amazon_price_text` rejects it
    // (e.g. "$16.99/month", "-31%", "€0,50/unidad"), return `None` immediately instead of falling
    // through to `.a-price-whole` + `.a-price-fraction`!
    if let Some(off_sel) = SEL_A_OFFSCREEN.as_ref()
        && let Some(off_el) = price_el.select(off_sel).next()
    {
        let raw: String = off_el.text().collect();
        if !raw.trim().is_empty() {
            return parse_amazon_price_text(&raw, marketplace);
        }
    }

    // Fallback (very common on modern Amazon `.priceToPay` where `.a-offscreen` is empty!):
    // combine `.a-price-whole` + `.a-price-fraction` + `.a-price-symbol`.
    let whole_sel = SEL_A_PRICE_WHOLE.as_ref()?;
    let whole_el = price_el.select(whole_sel).next()?;
    let whole_raw: String = whole_el.text().collect();

    let frac_digits: Option<String> = SEL_A_PRICE_FRACTION
        .as_ref()
        .and_then(|sel| price_el.select(sel).next())
        .map(|el| {
            let frac_raw: String = el.text().collect();
            frac_raw.chars().filter(char::is_ascii_digit).collect::<String>()
        })
        .filter(|d| !d.is_empty());

    let symbol_currency = SEL_A_PRICE_SYMBOL
        .as_ref()
        .and_then(|sel| price_el.select(sel).next())
        .and_then(|el| normalize_currency(&el.text().collect::<String>()));

    // When `.a-price-fraction` is absent or empty, `.a-price-whole` may itself contain a decimal
    // price like `"25,67"` — parse it properly instead of stripping separators and multiplying by 100!
    let Some(digits) = frac_digits else {
        let trimmed_whole = whole_raw.trim().trim_end_matches([',', '.']);
        let (cents, cur) = parse_amazon_price_text(trimmed_whole, marketplace)?;
        return Some((cents, symbol_currency.unwrap_or(cur)));
    };

    let whole_digits: String = whole_raw.chars().filter(char::is_ascii_digit).collect();
    if whole_digits.is_empty() {
        return None;
    }
    let mut major: u64 = whole_digits.parse().ok()?;

    let mut minor: u64 = match digits.len() {
        1 => digits.parse::<u64>().ok()?.checked_mul(10)?,
        2 => digits.parse::<u64>().ok()?,
        _ => {
            let first_two: u64 = digits[..2].parse().ok()?;
            let third = digits.as_bytes()[2] - b'0';
            if third >= 5 {
                first_two + 1
            } else {
                first_two
            }
        }
    };
    if minor >= 100 {
        major = major.checked_add(1)?;
        minor -= 100;
    }

    let total_cents = major.checked_mul(100)?.checked_add(minor)?;
    if total_cents == 0 || total_cents > MAX_PRICE_CENTS {
        return None;
    }

    let currency =
        symbol_currency.unwrap_or_else(|| marketplace.default_currency().to_owned());

    Some((total_cents, currency))
}

fn is_rejected_price_text(raw: &str) -> bool {
    let lower = raw.to_lowercase();
    // Any slash in an Amazon price string indicates a per-unit or installment rate
    // (e.g. "$16.99/month", "$16.99 / mo", "€0.50 / unidad", "4,28 € / kg", "$0.50 / oz").
    if lower.contains('/') {
        return true;
    }
    lower.contains("per month")
        || lower.contains("al mes")
        || lower.contains("por mes")
        || lower.contains("a month")
        || lower.contains("cuotas")
        || lower.contains("shipping")
        || lower.contains("delivery")
        || lower.contains("envío")
        || lower.contains("envio")
        || lower.contains("per unit")
        || lower.contains("por unidad")
        || lower.contains("per count")
}

fn parse_amazon_price_text(raw: &str, marketplace: AmazonMarketplace) -> Option<(u64, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_rejected_price_text(trimmed) {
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
        || has_word_token_ci(head, "EUR");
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
    is_inside_excluded_container(el, true)
}

/// Zero-allocation check for `display:none` inside an inline `style` attribute (capped at 2 KiB).
fn style_has_display_none(style: &str) -> bool {
    let bytes = style.as_bytes();
    let limit = bytes.len().min(2048);
    let needle = b"display:none";
    let mut matched = 0usize;
    for &b in &bytes[..limit] {
        if b.is_ascii_whitespace() {
            continue;
        }
        let lc = b.to_ascii_lowercase();
        if lc == needle[matched] {
            matched += 1;
            if matched == needle.len() {
                return true;
            }
        } else if lc == needle[0] {
            matched = 1;
        } else {
            matched = 0;
        }
    }
    false
}

/// Checks whether an element or any ancestor is a hidden, used-offer, Subscribe & Save, delivery,
/// installment, coupon, strikethrough, promo, warranty, "other sellers", or carousel container.
///
/// `exclude_css_hidden` is `true` for visible DOM nodes (Tier 3/5 prices, titles, ratings) and
/// `false` for intentionally hidden `<input>` containers (Tier 2/4).
fn is_inside_excluded_container(el: ElementRef<'_>, exclude_css_hidden: bool) -> bool {
    let mut cur = Some(el);
    let mut depth = 0;
    while let Some(node) = cur {
        if depth > 48 {
            break;
        }
        let v = node.value();
        if let Some(style) = v.attr("style")
            && style_has_display_none(style)
        {
            return true;
        }
        if let Some(id) = v.id() {
            let lower = id.to_ascii_lowercase();
            if lower.contains("usedaccordionrow")
                || lower.contains("snsaccordionrow")
                || lower.contains("rentaccordionrow")
                || lower.contains("deliveryblock")
                || lower.contains("mir-layout-delivery_block")
                || lower.contains("cofidis_feature_div")
                || lower.contains("installmentcalculator")
                || lower.contains("couponbadge")
                || lower.contains("olp_feature_div")
                || lower.contains("tradein")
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
            ) || (exclude_css_hidden && matches!(c, "aok-hidden" | "a-hidden" | "hide"))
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

    #[test]
    fn all_lazy_selectors_compile_without_error() {
        let all = [
            SEL_CANONICAL.as_ref(),
            SEL_TITLE_TAG.as_ref(),
            SEL_PRODUCT_TITLE.as_ref(),
            SEL_EBOOKS_TITLE.as_ref(),
            SEL_TITLE_FEATURE_TITLE.as_ref(),
            SEL_TITLE_EXPAND_TITLE.as_ref(),
            SEL_H1_TITLE.as_ref(),
            SEL_SPAN_TITLE.as_ref(),
            SEL_BT_ASIN_TITLE.as_ref(),
            SEL_SHARE_ICON.as_ref(),
            SEL_FEATURE_BULLETS.as_ref(),
            SEL_FEATURE_BULLETS_DIV.as_ref(),
            SEL_MOBILE_BULLETS.as_ref(),
            SEL_BOOK_DESC_EXPANDER.as_ref(),
            SEL_BOOK_DESC_NOSCRIPT.as_ref(),
            SEL_DESC_CARD_PRIMARY.as_ref(),
            SEL_DESC_CARD_IMMERSIVE.as_ref(),
            SEL_PRODUCT_DESC_P.as_ref(),
            SEL_PRODUCT_DESC.as_ref(),
            SEL_PRODUCT_FACTS.as_ref(),
            SEL_OVERVIEW_TABLE_TR.as_ref(),
            SEL_OVERVIEW_TD.as_ref(),
            SEL_OVERVIEW_HOC_LI.as_ref(),
            SEL_DETAILS_CARD_PRIMARY.as_ref(),
            SEL_DETAILS_CARD_IMMERSIVE.as_ref(),
            SEL_DETAILS_CARD_PRIMARY_BOX.as_ref(),
            SEL_APLUS_P.as_ref(),
            SEL_BYLINE_INFO.as_ref(),
            SEL_BYLINE_DIV_A.as_ref(),
            SEL_ACR_POPOVER.as_ref(),
            SEL_AVG_REVIEWS_ALT.as_ref(),
            SEL_STAR_ALT.as_ref(),
            SEL_LANDING_IMAGE.as_ref(),
            SEL_IMG_BLK_FRONT.as_ref(),
            SEL_EBOOKS_IMG_FRONT.as_ref(),
            SEL_MAIN_IMAGE_CONTAINER_IMG.as_ref(),
            SEL_MAIN_IMAGE.as_ref(),
            SEL_IMMERSIVE_IMG_0.as_ref(),
            SEL_GALLERY_PRODUCT_IMG.as_ref(),
            SEL_SCRIPT.as_ref(),
            SEL_TWISTER_PRICE_JSON.as_ref(),
            SEL_BUYBOX_AMOUNT_INPUT.as_ref(),
            SEL_BUYBOX_CURRENCY_INPUT.as_ref(),
            SEL_TWISTER_DATA_PRICE.as_ref(),
            SEL_TWISTER_DATA_UNIT.as_ref(),
            SEL_PRICE_TO_PAY.as_ref(),
            SEL_A_PRICE.as_ref(),
            SEL_A_OFFSCREEN.as_ref(),
            SEL_A_PRICE_WHOLE.as_ref(),
            SEL_A_PRICE_FRACTION.as_ref(),
            SEL_A_PRICE_SYMBOL.as_ref(),
            SEL_APEX_A11Y_LABEL.as_ref(),
            SEL_APEX_NEW_CORE_DESKTOP.as_ref(),
            SEL_APEX_NEW_CORE.as_ref(),
            SEL_NEW_ACC_CORE_DESKTOP.as_ref(),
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
            SEL_TMM_SELECTED_PRICE.as_ref(),
            SEL_MEDIA_TAB_PRICE.as_ref(),
            SEL_LEGACY_PRICE.as_ref(),
            SEL_OUT_OF_STOCK.as_ref(),
            SEL_AVAILABILITY.as_ref(),
            SEL_SPAN.as_ref(),
        ];
        assert!(all.iter().all(Option::is_some));
    }

    #[test]
    fn supports_regional_marketplaces_strict_asin_and_decoded_slugs() {
        assert_eq!(
            classify_amazon_host(&Url::parse("https://www.amazon.co.uk/dp/B08N5WRWNW").unwrap()),
            Some(AmazonMarketplace::Uk)
        );
        assert_eq!(
            classify_amazon_host(&Url::parse("https://www.amazon.de/dp/B08N5WRWNW").unwrap()),
            Some(AmazonMarketplace::De)
        );
        assert_eq!(
            classify_amazon_host(&Url::parse("https://www.amazon.fr/dp/B08N5WRWNW").unwrap()),
            Some(AmazonMarketplace::Fr)
        );
        assert_eq!(AmazonMarketplace::Uk.default_currency(), "GBP");
        assert_eq!(AmazonMarketplace::De.default_currency(), "EUR");

        // Reject 10-letter non-ASIN words
        assert!(parse_amazon_product_url(&Url::parse("https://www.amazon.com/dp/storefront").unwrap()).is_none());
        assert!(parse_amazon_product_url(&Url::parse("https://www.amazon.es/gp/product/promotions").unwrap()).is_none());

        // Accept /dp/product/{ASIN}, /gp/d/{ASIN}, and ;jsessionid=...
        assert_eq!(
            parse_amazon_product_url(&Url::parse("https://www.amazon.com/dp/product/B00004RFRU").unwrap())
                .unwrap()
                .asin
                .as_str(),
            "B00004RFRU"
        );
        assert_eq!(
            parse_amazon_product_url(&Url::parse("https://www.amazon.es/gp/d/B00004RFRU;jsessionid=123").unwrap())
                .unwrap()
                .asin
                .as_str(),
            "B00004RFRU"
        );

        // Percent-decode pre-dp slugs and ignore locale segments
        assert_eq!(
            extract_pre_dp_slug(&Url::parse("https://www.amazon.es/Caf%C3%A9-Espa%C3%B1ol/dp/B00004RFRU").unwrap()),
            Some("Café Español".to_owned())
        );
        assert_eq!(
            extract_pre_dp_slug(&Url::parse("https://www.amazon.es/-/es-es/dp/B00004RFRU").unwrap()),
            None
        );
    }

    #[test]
    fn rejects_installment_unit_sns_aok_hidden_and_offscreen_bypass_traps() {
        // Spaced per-unit / installment / shipping strings rejected
        for bad in [
            "€0.50 / unidad",
            "$16.99 / month",
            "16,99 € / mes",
            "$0.50 / oz",
            "4,28 € / kg",
            "$16.99/mo",
            "$5.99 shipping",
            "−$5.00",
        ] {
            assert_eq!(parse_amazon_price_text(bad, AmazonMarketplace::Com), None, "should reject {bad}");
        }

        // .a-offscreen rejection MUST NOT fall through to .a-price-whole + .a-price-fraction
        let installment_html = r#"<html><body>
            <span id="productTitle">Coffee Machine</span>
            <div id="corePriceDisplay_desktop_feature_div">
              <span class="a-price priceToPay">
                <span class="a-offscreen">$16.99/month</span>
                <span aria-hidden="true">
                  <span class="a-price-symbol">$</span>
                  <span class="a-price-whole">16<span class="a-price-decimal">.</span></span>
                  <span class="a-price-fraction">99</span>
                </span>
              </span>
            </div>
        </body></html>"#;
        let com_url = Url::parse("https://www.amazon.com/dp/B012345678").unwrap();
        let meta = extract_amazon_metadata(&Html::parse_document(installment_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta.price_cents, None);

        // Tier 1 ignores untyped bundle_buybox_group_1 and picks desktop_buybox_group_1 NEW
        let twister_html = r#"<html><body>
            <span id="productTitle">Headphones</span>
            <div class="twister-plus-buying-options-price-data">
              {"bundle_buybox_group_1":[{"priceAmount":9.99,"currencySymbol":"$"}],
               "desktop_buybox_group_1":[{"buyingOptionType":"NEW","priceAmount":53.99,"currencySymbol":"$"}]}
            </div>
        </body></html>"#;
        let meta_t1 = extract_amazon_metadata(&Html::parse_document(twister_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta_t1.price_cents, Some(5_399));

        // Tier 2 ignores #snsAccordionRowMiddle and picks #newAccordionRow_0 with form-scoped currency
        let sns_html = r#"<html><body>
            <span id="productTitle">Espresso Beans</span>
            <div id="snsAccordionRowMiddle">
              <form>
                <input name="items[0.base][customerVisiblePrice][amount]" value="17.99" />
                <input name="items[0.base][customerVisiblePrice][currencyCode]" value="GBP" />
              </form>
            </div>
            <div id="newAccordionRow_0">
              <form>
                <input name="items[0.base][customerVisiblePrice][amount]" value="19.99" />
                <input name="items[0.base][customerVisiblePrice][currencyCode]" value="USD" />
              </form>
            </div>
        </body></html>"#;
        let meta_sns = extract_amazon_metadata(&Html::parse_document(sns_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta_sns.price_cents, Some(1_999));
        assert_eq!(meta_sns.currency.as_deref(), Some("USD"));

        // Tier 3 skips aok-hidden & delivery block prices
        let hidden_html = r#"<html><body>
            <span id="productTitle">Toaster</span>
            <div id="apex_desktop">
              <div id="corePrice_feature_div" class="aok-hidden">
                <span class="a-price"><span class="a-offscreen">$14.99</span></span>
              </div>
              <div id="mir-layout-DELIVERY_BLOCK">
                <span class="a-price"><span class="a-offscreen">$5.99</span></span>
              </div>
            </div>
        </body></html>"#;
        let meta_hid = extract_amazon_metadata(&Html::parse_document(hidden_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta_hid.price_cents, None);

        // .a-price-whole containing decimal without .a-price-fraction must NOT multiply by 100
        let whole_only_html = r#"<html><body>
            <span id="productTitle">Cafetera</span>
            <div id="corePriceDisplay_mobile_feature_div">
              <span class="a-price priceToPay">
                <span class="a-price-whole">25,67</span>
                <span class="a-price-symbol">€</span>
              </span>
            </div>
        </body></html>"#;
        let es_url = Url::parse("https://www.amazon.es/dp/B00004RFRU").unwrap();
        let meta_whole = extract_amazon_metadata(&Html::parse_document(whole_only_html), &es_url, AmazonMarketplace::Es, None);
        assert_eq!(meta_whole.price_cents, Some(2_567));
        assert_eq!(meta_whole.currency.as_deref(), Some("EUR"));

        // Kindle Unlimited multi-price book swatch extracts $9.99 to buy
        let kindle_html = r#"<html><body>
            <span id="productTitle">Classic Novel</span>
            <div id="tmm-grid-swatch-KINDLE" class="selected">
              <span class="slot-price">
                <span>$0.00</span><span>Free with Kindle Unlimited</span><span>or $9.99 to buy</span>
              </span>
            </div>
        </body></html>"#;
        let meta_kindle = extract_amazon_metadata(&Html::parse_document(kindle_html), &com_url, AmazonMarketplace::Com, None);
        assert_eq!(meta_kindle.price_cents, Some(999));
    }

    #[test]
    fn handles_noscript_html_inline_style_short_titles_bylines_waf_and_color_images() {
        // noscript HTML tags stripped, inline <style> ignored without dropping description
        let book_html = r#"<html><head>
            <title>Uno : Amazon.es: Juguetes</title>
        </head><body>
            <div id="bylineInfo_feature_div"><a id="bylineInfo">Marca: Visita la tienda de Bialetti</a></div>
            <div id="bookDescription_feature_div">
              <noscript><p>The <b>complete</b> classic card game &amp; family edition for players.</p></noscript>
            </div>
            <script>var d = {"colorImages":{"initial":[
              {"hiRes": null, "large": "https:\/\/m.media-amazon.com\/images\/I\/front_main.jpg"},
              {"hiRes": "https://m.media-amazon.com/images/I/back_nutrition.jpg"}
            ]}};</script>
        </body></html>"#;
        let es_url = Url::parse("https://www.amazon.es/dp/B012345678").unwrap();
        let meta = extract_amazon_metadata(&Html::parse_document(book_html), &es_url, AmazonMarketplace::Es, None);
        assert_eq!(meta.name.as_deref(), Some("Uno"));
        assert_eq!(
            meta.description.as_deref(),
            Some("The complete classic card game & family edition for players.")
        );
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://m.media-amazon.com/images/I/front_main.jpg")
        );

        // Inline <style> inside #productDescription preserved
        let style_desc_html = r#"<html><body>
            <span id="productTitle">Moka Pot</span>
            <div id="productDescription">
              <style>#productDescription { color: #333; }</style>
              <div>Handcrafted Italian stovetop espresso maker built from durable aluminum.</div>
            </div>
        </body></html>"#;
        let meta_style = extract_amazon_metadata(&Html::parse_document(style_desc_html), &es_url, AmazonMarketplace::Es, None);
        assert_eq!(
            meta_style.description.as_deref(),
            Some("Handcrafted Italian stovetop espresso maker built from durable aluminum.")
        );

        // Byline cleanup handles nested labels without stripping "By" inside brand names
        assert_eq!(clean_byline_text("Marca: Visita la tienda de Bialetti"), "Bialetti");
        assert_eq!(clean_byline_text("Visit the By Nature Store"), "By Nature");
        assert_eq!(strip_amazon_title_affixes("Dune: Amazon.com: Books", AmazonMarketplace::Com), "Dune");

        // AWS WAF HTTP 202, /ap/signin, and uppercase Spanish CAPTCHA detected
        assert_eq!(
            detect_amazon_block_with_context(Some(202), None, false, "<html></html>"),
            Some(AmazonBlockReason::Captcha)
        );
        assert_eq!(
            detect_amazon_block_with_context(Some(200), None, true, "<html></html>"),
            Some(AmazonBlockReason::Captcha)
        );
        let signin_url = Url::parse("https://www.amazon.es/ap/signin?openid.return_to=foo").unwrap();
        assert_eq!(
            detect_amazon_block_with_context(Some(200), Some(&signin_url), false, "<html></html>"),
            Some(AmazonBlockReason::Unavailable)
        );
        assert_eq!(
            detect_amazon_block(
                Some(200),
                "<html><body>HAZ CLIC EN EL BOTÓN DE ABAJO PARA CONTINUAR COMPRANDO</body></html>"
            ),
            Some(AmazonBlockReason::Captcha)
        );
    }
}
