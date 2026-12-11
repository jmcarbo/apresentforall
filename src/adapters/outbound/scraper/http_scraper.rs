use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{
    ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, LOCATION, UPGRADE_INSECURE_REQUESTS, USER_AGENT,
};
use scraper::Html;
use tokio::sync::Semaphore;
use url::Url;

use crate::adapters::outbound::scraper::amazon::{
    AmazonBlockReason, AmazonMarketplace, AmazonProductTarget, classify_amazon_host,
    detect_amazon_block, extract_amazon_metadata, extract_pre_dp_slug, is_amazon_shortener_url,
    parse_amazon_product_url,
};
use crate::adapters::outbound::scraper::generic::extract_generic_metadata;
use crate::adapters::outbound::scraper::ssrf::{
    MAX_REDIRECT_URL_LEN, SsrfBlockedError, SsrfSafeResolver, validate_url_precheck,
};
use crate::application::ports::UrlMetadataFetcher;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::errors::DomainError;

pub use crate::adapters::outbound::scraper::generic::parse_price_to_cents;
pub use crate::adapters::outbound::scraper::ssrf::{is_forbidden_hostname, is_forbidden_ip};

const PER_HOP_TIMEOUT_SECS: u64 = 8;
const OVERALL_FETCH_TIMEOUT_SECS: u64 = 15;
const MAX_BODY_BYTES: usize = 1_048_576; // 1 MB for generic stores
const MAX_AMAZON_BODY_BYTES: usize = 3_145_728; // 3 MB for full Amazon desktop/mobile DOM
const MAX_REDIRECTS: usize = 5;
const MAX_CONCURRENT_FETCHES: usize = 8;

const BOT_USER_AGENT: &str =
    "Mozilla/5.0 (compatible; APresentForAllBot/1.0; +https://apresentforall.local)";
const DESKTOP_BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const MOBILE_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.7 Mobile/15E148 Safari/604.1";

#[derive(Debug, Clone, Copy)]
enum FetchProfile {
    GenericBot,
    AmazonDesktop(AmazonMarketplace),
    AmazonMobile(AmazonMarketplace),
}

impl FetchProfile {
    const fn user_agent(self) -> &'static str {
        match self {
            Self::GenericBot => BOT_USER_AGENT,
            Self::AmazonDesktop(_) => DESKTOP_BROWSER_USER_AGENT,
            Self::AmazonMobile(_) => MOBILE_BROWSER_USER_AGENT,
        }
    }

    const fn accept_language(self) -> Option<&'static str> {
        match self {
            Self::GenericBot => None,
            Self::AmazonDesktop(m) | Self::AmazonMobile(m) => Some(m.accept_language()),
        }
    }
}

struct FetchedPage {
    final_url: Url,
    status: u16,
    html: String,
}

pub struct HttpUrlMetadataFetcher {
    http: reqwest::Client,
    allow_private_urls: bool,
    concurrency_limit: Arc<Semaphore>,
}

impl HttpUrlMetadataFetcher {
    pub fn new(allow_private_urls: bool) -> Result<Self, DomainError> {
        let resolver = Arc::new(SsrfSafeResolver { allow_private_urls });
        let http = reqwest::Client::builder()
            .no_proxy()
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
            concurrency_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
        })
    }

    async fn fetch_metadata_inner(&self, url: &Url) -> Result<ExtractedPresentMetadata, DomainError> {
        validate_url_precheck(url, self.allow_private_urls, false)?;

        let mut extracted = if let Some(target) = parse_amazon_product_url(url) {
            let slug_fallback = extract_pre_dp_slug(url);
            self.fetch_amazon_product(&target, slug_fallback.as_deref())
                .await?
        } else {
            // Follow redirects safely (handles Amazon short links like amzn.eu/a.co as well as
            // any generic redirector that lands on a verified Amazon product URL before sending
            // a GenericBot request to Amazon).
            self.fetch_generic_or_redirect_to_amazon(url).await?
        };

        self.sanitize_extracted_image_url(&mut extracted);
        Ok(extracted)
    }

    /// Post-validates `image_url` against SSRF / embedded-credential rules when private URLs
    /// are disallowed, preventing malicious pages from smuggling IMDS/loopback/userinfo URLs.
    fn sanitize_extracted_image_url(&self, meta: &mut ExtractedPresentMetadata) {
        let Some(ref raw_img) = meta.image_url else {
            return;
        };
        let keep = Url::parse(raw_img)
            .ok()
            .is_some_and(|img_url| validate_url_precheck(&img_url, self.allow_private_urls, false).is_ok());
        if !keep {
            meta.image_url = None;
        }
    }

    async fn fetch_generic_or_redirect_to_amazon(
        &self,
        initial_url: &Url,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        let mut current_url = initial_url.clone();
        let is_shortener = is_amazon_shortener_url(initial_url);

        for hop in 0..=MAX_REDIRECTS {
            validate_url_precheck(&current_url, self.allow_private_urls, hop > 0)?;

            // Hand off immediately as soon as any redirect resolves to a verified Amazon product URL
            // (avoids issuing a GenericBot fetch that might trigger a CAPTCHA before the real fetch).
            if hop > 0
                && let Some(target) = parse_amazon_product_url(&current_url)
            {
                let slug = extract_pre_dp_slug(&current_url);
                return self.fetch_amazon_product(&target, slug.as_deref()).await;
            }

            let response = self
                .send_single_request(&current_url, FetchProfile::GenericBot)
                .await?;

            if response.status().is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(DomainError::ExternalServiceError(
                        if is_shortener {
                            "too many redirects while resolving short link"
                        } else {
                            "too many redirects while fetching URL"
                        }
                        .to_owned(),
                    ));
                }
                current_url = resolve_next_redirect(&current_url, response.headers())?;
                continue;
            }

            let status = response.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(DomainError::ExternalServiceError(format!(
                    "target page returned HTTP {status}"
                )));
            }

            validate_html_content_type(response.headers())?;
            let max_bytes = body_limit_for_url(&current_url);
            let html = read_bounded_html(response, max_bytes).await?;

            // If a non-product Amazon URL (e.g. search or homepage) returned a CAPTCHA, stop cleanly.
            if let Some(market) = classify_amazon_host(&current_url) {
                match detect_amazon_block(Some(status), &html) {
                    Some(AmazonBlockReason::Captcha) => {
                        return Err(DomainError::ExternalServiceError(format!(
                            "{} requested human verification for this lookup; enter the wish details manually",
                            market.site_name()
                        )));
                    }
                    Some(AmazonBlockReason::NotFound) => {
                        return Err(DomainError::ExternalServiceError(format!(
                            "{} page not found (HTTP 404)",
                            market.site_name()
                        )));
                    }
                    Some(AmazonBlockReason::Unavailable) => {
                        return Err(DomainError::ExternalServiceError(format!(
                            "{} temporarily limited automated lookups; enter the wish details manually",
                            market.site_name()
                        )));
                    }
                    None => {}
                }
            }

            return parse_metadata_off_thread(html, current_url).await;
        }

        Err(DomainError::ExternalServiceError(
            "failed to resolve URL after redirects".to_owned(),
        ))
    }

    /// Fetches a verified Amazon.es or Amazon.com product page using marketplace-appropriate
    /// primary endpoint + at most 1 bounded fallback endpoint on transient 503 or incomplete DOM.
    /// Never attempts to solve or bypass explicit CAPTCHA challenges.
    async fn fetch_amazon_product(
        &self,
        target: &AmazonProductTarget,
        slug_fallback: Option<&str>,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        let dp_url = target.canonical_dp_url().ok_or_else(|| {
            DomainError::ValidationError("invalid Amazon product URL".to_owned())
        })?;
        let aw_url = target.mobile_aw_url().ok_or_else(|| {
            DomainError::ValidationError("invalid Amazon mobile product URL".to_owned())
        })?;

        let (primary_url, primary_profile, fallback_url, fallback_profile) =
            if target.marketplace.prefer_mobile_first() {
                (
                    aw_url,
                    FetchProfile::AmazonMobile(target.marketplace),
                    dp_url,
                    FetchProfile::AmazonDesktop(target.marketplace),
                )
            } else {
                (
                    dp_url,
                    FetchProfile::AmazonDesktop(target.marketplace),
                    aw_url,
                    FetchProfile::AmazonMobile(target.marketplace),
                )
            };

        let primary_page = self
            .fetch_page_with_redirects(&primary_url, primary_profile, MAX_REDIRECTS)
            .await?;

        match detect_amazon_block(Some(primary_page.status), &primary_page.html) {
            Some(AmazonBlockReason::NotFound) => {
                return Err(DomainError::ExternalServiceError(format!(
                    "{} product page not found (HTTP 404)",
                    target.marketplace.site_name()
                )));
            }
            Some(AmazonBlockReason::Captcha) => {
                // Stop immediately on explicit CAPTCHA gate — never bypass CAPTCHAs.
                return Err(DomainError::ExternalServiceError(format!(
                    "{} requested human verification for this lookup; enter the wish details manually",
                    target.marketplace.site_name()
                )));
            }
            None if (200..300).contains(&primary_page.status) => {
                // Pass None for slug_fallback on primary attempt so an empty 200 shell does
                // not skip the single bounded fallback attempt.
                let extracted = parse_amazon_off_thread(
                    primary_page.html,
                    primary_page.final_url,
                    target.marketplace,
                    None,
                )
                .await?;
                if extracted.name.is_some() {
                    return Ok(extracted);
                }
            }
            Some(AmazonBlockReason::Unavailable) | None => {
                // Release primary body memory before issuing the single fallback fetch.
                drop(primary_page);
            }
        }

        // At most 1 fallback attempt (mobile <-> desktop)
        let fallback_page = self
            .fetch_page_with_redirects(&fallback_url, fallback_profile, MAX_REDIRECTS)
            .await?;

        match detect_amazon_block(Some(fallback_page.status), &fallback_page.html) {
            Some(AmazonBlockReason::NotFound) => Err(DomainError::ExternalServiceError(format!(
                "{} product page not found (HTTP 404)",
                target.marketplace.site_name()
            ))),
            Some(AmazonBlockReason::Captcha) => Err(DomainError::ExternalServiceError(format!(
                "{} requested human verification for this lookup; enter the wish details manually",
                target.marketplace.site_name()
            ))),
            Some(AmazonBlockReason::Unavailable) => Err(DomainError::ExternalServiceError(format!(
                "{} temporarily limited automated lookups (HTTP {}); enter the wish details manually",
                target.marketplace.site_name(),
                fallback_page.status
            ))),
            None if (200..300).contains(&fallback_page.status) => {
                parse_amazon_off_thread(
                    fallback_page.html,
                    fallback_page.final_url,
                    target.marketplace,
                    slug_fallback.map(ToOwned::to_owned),
                )
                .await
            }
            None => Err(DomainError::ExternalServiceError(format!(
                "target page returned HTTP {}",
                fallback_page.status
            ))),
        }
    }

    async fn fetch_page_with_redirects(
        &self,
        initial_url: &Url,
        profile: FetchProfile,
        max_redirects: usize,
    ) -> Result<FetchedPage, DomainError> {
        let mut current_url = initial_url.clone();

        for hop in 0..=max_redirects {
            validate_url_precheck(&current_url, self.allow_private_urls, hop > 0)?;

            let response = self.send_single_request(&current_url, profile).await?;

            if response.status().is_redirection() {
                if hop == max_redirects {
                    return Err(DomainError::ExternalServiceError(
                        "too many redirects while fetching URL".to_owned(),
                    ));
                }
                current_url = resolve_next_redirect(&current_url, response.headers())?;
                continue;
            }

            let status = response.status().as_u16();
            if (200..300).contains(&status) {
                validate_html_content_type(response.headers())?;
            }
            let max_bytes = body_limit_for_url(&current_url);
            let html = read_bounded_html(response, max_bytes).await?;

            return Ok(FetchedPage {
                final_url: current_url,
                status,
                html,
            });
        }

        Err(DomainError::ExternalServiceError(
            "failed to resolve URL after redirects".to_owned(),
        ))
    }

    async fn send_single_request(
        &self,
        url: &Url,
        profile: FetchProfile,
    ) -> Result<reqwest::Response, DomainError> {
        let mut req = self
            .http
            .get(url.clone())
            .header(USER_AGENT, profile.user_agent())
            .header(
                ACCEPT,
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            );

        if let Some(lang) = profile.accept_language() {
            req = req
                .header(ACCEPT_LANGUAGE, lang)
                .header(UPGRADE_INSECURE_REQUESTS, "1");
        }

        req.send().await.map_err(map_reqwest_error)
    }
}

async fn parse_metadata_off_thread(
    html: String,
    url: Url,
) -> Result<ExtractedPresentMetadata, DomainError> {
    tokio::task::spawn_blocking(move || extract_metadata_from_html(&html, &url))
        .await
        .map_err(|e| DomainError::ExternalServiceError(format!("HTML parser task failed: {e}")))
}

async fn parse_amazon_off_thread(
    html: String,
    url: Url,
    marketplace: AmazonMarketplace,
    slug_fallback: Option<String>,
) -> Result<ExtractedPresentMetadata, DomainError> {
    tokio::task::spawn_blocking(move || {
        let doc = Html::parse_document(&html);
        extract_amazon_metadata(&doc, &url, marketplace, slug_fallback.as_deref())
    })
    .await
    .map_err(|e| DomainError::ExternalServiceError(format!("HTML parser task failed: {e}")))
}

fn body_limit_for_url(url: &Url) -> usize {
    if classify_amazon_host(url).is_some() {
        MAX_AMAZON_BODY_BYTES
    } else {
        MAX_BODY_BYTES
    }
}

/// Validates that the HTTP response carries an HTML/text/XML media type (or omits `Content-Type`),
/// rejecting binary downloads (`.pdf`, `.zip`, images, videos, octet-streams) before reading the body.
fn validate_html_content_type(headers: &reqwest::header::HeaderMap) -> Result<(), DomainError> {
    let Some(raw) = headers.get(CONTENT_TYPE) else {
        return Ok(());
    };
    let Ok(ct) = raw.to_str() else {
        return Err(DomainError::ValidationError(
            "target URL returned an unsupported binary Content-Type".to_owned(),
        ));
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty()
        || mime == "text/html"
        || mime == "application/xhtml+xml"
        || mime == "text/plain"
        || mime == "application/xml"
        || mime == "text/xml"
    {
        Ok(())
    } else {
        Err(DomainError::ValidationError(format!(
            "target URL returned unsupported Content-Type '{mime}' (expected an HTML product page)"
        )))
    }
}

fn resolve_next_redirect(
    current_url: &Url,
    headers: &reqwest::header::HeaderMap,
) -> Result<Url, DomainError> {
    let location = headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            DomainError::ExternalServiceError(
                "redirect response missing Location header".to_owned(),
            )
        })?;

    if location.len() > MAX_REDIRECT_URL_LEN {
        return Err(DomainError::ExternalServiceError(
            "redirect Location header exceeded maximum allowed length".to_owned(),
        ));
    }

    let joined = current_url
        .join(location)
        .map_err(|e| DomainError::ExternalServiceError(format!("invalid redirect URL: {e}")))?;

    if joined.as_str().len() > MAX_REDIRECT_URL_LEN {
        return Err(DomainError::ExternalServiceError(
            "resolved redirect URL exceeded maximum allowed length".to_owned(),
        ));
    }

    Ok(joined)
}

async fn read_bounded_html(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, DomainError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        DomainError::ExternalServiceError(format!("failed reading response body: {e}"))
    })? {
        let remaining = max_bytes.saturating_sub(bytes.len());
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
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
        let _permit = tokio::time::timeout(
            Duration::from_secs(3),
            self.concurrency_limit.acquire(),
        )
        .await
        .map_err(|_| {
            DomainError::ExternalServiceError(
                "URL extractor is temporarily busy; please try again in a moment".to_owned(),
            )
        })?
        .map_err(|_| {
            DomainError::ExternalServiceError("URL extractor unavailable".to_owned())
        })?;

        tokio::time::timeout(
            Duration::from_secs(OVERALL_FETCH_TIMEOUT_SECS),
            self.fetch_metadata_inner(url),
        )
        .await
        .map_err(|_| {
            DomainError::ExternalServiceError(
                "timed out while fetching product URL metadata".to_owned(),
            )
        })?
    }
}

/// Pure HTML metadata extractor supporting dedicated Amazon.es / Amazon.com DOM & JSON parsing
/// as well as generic JSON-LD Product, OpenGraph, Twitter Cards, standard HTML tags, and URL slug fallback.
pub fn extract_metadata_from_html(html: &str, base_url: &Url) -> ExtractedPresentMetadata {
    let document = Html::parse_document(html);
    if let Some(marketplace) = classify_amazon_host(base_url) {
        let slug = extract_pre_dp_slug(base_url);
        return extract_amazon_metadata(&document, base_url, marketplace, slug.as_deref());
    }
    extract_generic_metadata(&document, base_url)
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
    fn parses_prices_in_us_european_and_symbol_formats() {
        assert_eq!(parse_price_to_cents("49.99"), Some(4999));
        assert_eq!(parse_price_to_cents("49,99"), Some(4999));
        assert_eq!(parse_price_to_cents("49.9"), Some(4990));
        assert_eq!(parse_price_to_cents("49,9"), Some(4990));
        assert_eq!(parse_price_to_cents("50"), Some(5000));
        assert_eq!(parse_price_to_cents("$1,299.50"), Some(129_950));
        assert_eq!(parse_price_to_cents("€ 1.299,50"), Some(129_950));
        assert_eq!(parse_price_to_cents("1.299 €"), Some(129_900));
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

    #[test]
    fn dispatches_amazon_es_and_com_through_extract_metadata_from_html() {
        let html = r#"<html><head><title>Amazon.es</title></head><body>
            <span id="productTitle">Cafetera Italiana Bialetti 6 Tazas</span>
            <img id="landingImage" data-old-hires="https://m.media-amazon.com/images/I/616WtXLQ9jL._SL1500_.jpg" />
            <div id="corePriceDisplay_desktop_feature_div">
              <span class="a-price priceToPay"><span class="a-offscreen">25,67 €</span></span>
            </div>
            <div id="feature-bullets"><ul>
              <li><span class="a-list-item">Aluminio de alta calidad fabricado en Italia para 6 tazas.</span></li>
            </ul></div>
        </body></html>"#;
        let url = Url::parse("https://www.amazon.es/Bialetti/dp/B00004RFRU?ref=sr_1_1").unwrap();
        let meta = extract_metadata_from_html(html, &url);
        assert_eq!(meta.url, "https://www.amazon.es/dp/B00004RFRU");
        assert_eq!(meta.name.as_deref(), Some("Cafetera Italiana Bialetti 6 Tazas"));
        assert_eq!(meta.price_cents, Some(2_567));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
        assert_eq!(meta.site_name.as_deref(), Some("Amazon.es"));
        assert!(meta.description.unwrap().contains("Aluminio de alta calidad"));
    }

    #[test]
    fn sanitize_extracted_image_url_strips_private_and_imds_when_strict() {
        let strict = HttpUrlMetadataFetcher::new(false).unwrap();
        let mut meta = ExtractedPresentMetadata {
            url: "https://shop.example.com/item".to_owned(),
            name: Some("Item".to_owned()),
            description: None,
            image_url: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
            site_name: None,
            price_cents: None,
            currency: None,
        };
        strict.sanitize_extracted_image_url(&mut meta);
        assert_eq!(meta.image_url, None);

        let mut public_meta = ExtractedPresentMetadata {
            url: "https://www.amazon.es/dp/B00004RFRU".to_owned(),
            name: Some("Bialetti".to_owned()),
            description: None,
            image_url: Some("https://m.media-amazon.com/images/I/616WtXLQ9jL._SL1500_.jpg".to_owned()),
            site_name: Some("Amazon.es".to_owned()),
            price_cents: Some(2_567),
            currency: Some("EUR".to_owned()),
        };
        strict.sanitize_extracted_image_url(&mut public_meta);
        assert!(public_meta.image_url.is_some());
    }
}
