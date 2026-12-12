use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{
    ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, LOCATION, UPGRADE_INSECURE_REQUESTS, USER_AGENT,
};
use scraper::Html;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

use crate::adapters::outbound::scraper::amazon::{
    AmazonBlockReason, AmazonMarketplace, AmazonProductTarget, classify_amazon_host,
    detect_amazon_block_with_context, extract_amazon_metadata, extract_pre_dp_slug,
    is_amazon_shortener_url, parse_amazon_product_url,
};
use crate::adapters::outbound::scraper::catalog::Catalog;
use crate::adapters::outbound::scraper::generic::{
    extract_for_submission, extract_generic_metadata,
};
use crate::adapters::outbound::scraper::origins;
use crate::adapters::outbound::scraper::ssrf::{
    MAX_REDIRECT_URL_LEN, SsrfBlockedError, SsrfSafeResolver, validate_url_precheck,
};
use crate::application::ports::UrlMetadataFetcher;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::errors::DomainError;
use crate::domain::rules::MAX_URL_LEN;

pub use crate::adapters::outbound::scraper::generic::parse_price_to_cents;
pub use crate::adapters::outbound::scraper::ssrf::{is_forbidden_hostname, is_forbidden_ip};

const CONNECT_TIMEOUT_SECS: u64 = 3;
const PER_HOP_TIMEOUT_SECS: u64 = 8;
const OVERALL_FETCH_TIMEOUT_SECS: u64 = 15;
const MAX_BODY_BYTES: usize = 1_048_576; // 1 MB for generic stores
const MAX_AMAZON_BODY_BYTES: usize = 3_145_728; // 3 MB for full Amazon desktop/mobile DOM
const MAX_ERROR_BODY_BYTES: usize = 65_536; // 64 KB cap for non-2xx error/CAPTCHA detection
const MAX_REDIRECTS: usize = 5;
const MAX_TOTAL_HTTP_REQUESTS: usize = 8;
const MAX_CONCURRENT_FETCHES: usize = 8;
const MAX_EMPTY_CHUNKS: usize = 32;
const MAX_TOTAL_CHUNKS: usize = 4_096;

const BOT_USER_AGENT: &str =
    "Mozilla/5.0 (compatible; APresentForAllBot/1.0; +https://apresentforall.local)";
const DESKTOP_BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const MOBILE_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.7 Mobile/15E148 Safari/604.1";

#[derive(Debug, Clone, Copy)]
enum FetchProfile {
    GenericBot,
    BrowserShortener,
    AmazonDesktop(AmazonMarketplace),
    AmazonMobile(AmazonMarketplace),
}

impl FetchProfile {
    const fn user_agent(self) -> &'static str {
        match self {
            Self::GenericBot => BOT_USER_AGENT,
            Self::BrowserShortener | Self::AmazonDesktop(_) => DESKTOP_BROWSER_USER_AGENT,
            Self::AmazonMobile(_) => MOBILE_BROWSER_USER_AGENT,
        }
    }

    const fn accept_language(self) -> Option<&'static str> {
        match self {
            Self::GenericBot => None,
            Self::BrowserShortener => Some("es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7"),
            Self::AmazonDesktop(m) | Self::AmazonMobile(m) => Some(m.accept_language()),
        }
    }

    const fn is_amazon_pinned(self) -> bool {
        matches!(self, Self::AmazonDesktop(_) | Self::AmazonMobile(_))
    }
}

struct RequestBudget {
    remaining: usize,
}

impl RequestBudget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    fn consume(&mut self) -> Result<(), DomainError> {
        if self.remaining == 0 {
            return Err(DomainError::MetadataUnavailable {
                code: "scrape_too_many_redirects",
                message: "Too many redirects while resolving this link.".to_owned(),
            });
        }
        self.remaining -= 1;
        Ok(())
    }
}

struct FetchedPage {
    final_url: Url,
    status: u16,
    has_waf_challenge: bool,
    html: String,
}

pub struct HttpUrlMetadataFetcher {
    http: reqwest::Client,
    catalog: Catalog,
    allow_private_urls: bool,
    concurrency_limit: Arc<Semaphore>,
    #[cfg(test)]
    amazon_base_override: Option<String>,
}

impl HttpUrlMetadataFetcher {
    pub fn new(allow_private_urls: bool) -> Result<Self, DomainError> {
        let resolver = Arc::new(SsrfSafeResolver { allow_private_urls });
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(PER_HOP_TIMEOUT_SECS))
            .pool_max_idle_per_host(0)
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
            catalog: Catalog::default(),
            allow_private_urls,
            concurrency_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            #[cfg(test)]
            amazon_base_override: None,
        })
    }

    pub fn with_public_catalog(mut self, path: &std::path::Path) -> Self {
        self.catalog = Catalog::load(path);
        self
    }

    fn unavailable_product(&self, submitted: &Url) -> Option<ExtractedPresentMetadata> {
        self.catalog
            .lookup(submitted, chrono::Utc::now().date_naive())
            .or_else(|| super::product_from_link(submitted))
    }

    #[cfg(test)]
    pub fn with_amazon_base_override(mut self, base: String) -> Self {
        self.amazon_base_override = Some(base);
        self
    }

    fn build_amazon_endpoint_url(&self, canonical: Url) -> Url {
        #[cfg(test)]
        if let Some(ref base) = self.amazon_base_override
            && let Ok(parsed_base) = Url::parse(base)
            && let Ok(joined) = parsed_base.join(canonical.path())
        {
            return joined;
        }
        canonical
    }

    async fn fetch_metadata_inner(
        &self,
        url: &Url,
        permit: &mut Option<OwnedSemaphorePermit>,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        validate_url_precheck(url, self.allow_private_urls, false)?;

        let mut budget = RequestBudget::new(MAX_TOTAL_HTTP_REQUESTS);

        let mut extracted = if let Some(target) = parse_amazon_product_url(url) {
            let slug_fallback = extract_pre_dp_slug(url);
            self.fetch_amazon_product(&target, slug_fallback.as_deref(), &mut budget, permit)
                .await?
        } else {
            self.fetch_generic_or_redirect_to_amazon(url, &mut budget, permit)
                .await?
        };

        // Ensure extracted.url fits domain MAX_URL_LEN (2048) even after a long redirect chain.
        if extracted.url.len() > MAX_URL_LEN {
            extracted.url = url.to_string();
        }
        self.sanitize_extracted_image_url(&mut extracted);
        Ok(extracted)
    }

    /// Post-validates `image_url` against SSRF / embedded-credential rules when private URLs
    /// are disallowed, preventing malicious pages from smuggling IMDS/loopback/userinfo URLs.
    fn sanitize_extracted_image_url(&self, meta: &mut ExtractedPresentMetadata) {
        let Some(ref raw_img) = meta.image_url else {
            return;
        };
        let keep = Url::parse(raw_img).ok().is_some_and(|img_url| {
            validate_url_precheck(&img_url, self.allow_private_urls, false).is_ok()
        });
        if !keep {
            tracing::debug!("dropped extracted image_url failing SSRF precheck");
            meta.image_url = None;
        }
    }

    async fn fetch_generic_or_redirect_to_amazon(
        &self,
        initial_url: &Url,
        budget: &mut RequestBudget,
        permit: &mut Option<OwnedSemaphorePermit>,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        let submitted = super::links::clean_share_link(initial_url);
        let mut current_url = submitted.clone();

        for hop in 0..=MAX_REDIRECTS {
            validate_url_precheck(&current_url, self.allow_private_urls, hop > 0)?;

            // Hand off immediately as soon as any redirect resolves to a verified Amazon product URL.
            if hop > 0
                && let Some(target) = parse_amazon_product_url(&current_url)
            {
                let slug = extract_pre_dp_slug(&current_url);
                return self
                    .fetch_amazon_product(&target, slug.as_deref(), budget, permit)
                    .await;
            }

            let profile = if is_amazon_shortener_url(&current_url) {
                FetchProfile::BrowserShortener
            } else if let Some(market) = classify_amazon_host(&current_url) {
                if market.prefer_mobile_first() {
                    FetchProfile::AmazonMobile(market)
                } else {
                    FetchProfile::AmazonDesktop(market)
                }
            } else {
                FetchProfile::GenericBot
            };

            budget.consume()?;
            let response = self.send_single_request(&current_url, profile).await?;

            if response.status().is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(DomainError::MetadataUnavailable {
                        code: "scrape_too_many_redirects",
                        message: "Too many redirects while resolving this link.".to_owned(),
                    });
                }
                current_url = resolve_next_redirect(&current_url, response.headers())?;
                continue;
            }

            let status = response.status().as_u16();
            let has_waf_challenge = has_amzn_waf_challenge_header(response.headers());
            let market_opt = classify_amazon_host(&current_url);

            if hop > 0
                && let Some(link) = super::asics::ProductLink::parse(initial_url)
            {
                link.restore_size(&mut current_url);
            }

            // Do not retry access denials or transient store outages. Leave
            // validation failures, missing products and SSRF errors untouched.
            if matches!(status, 403 | 429 | 500..=599)
                && market_opt.is_none()
                && let Some(draft) = self.unavailable_product(&submitted)
            {
                return Ok(draft);
            }

            if status == 404 {
                return Err(DomainError::MetadataUnavailable {
                    code: "scrape_not_found",
                    message: "That product page was not found (HTTP 404).".to_owned(),
                });
            }

            if !(200..300).contains(&status) {
                if let Some(market) = market_opt {
                    let err_html = read_bounded_html(response, MAX_ERROR_BODY_BYTES).await?;
                    let block = detect_amazon_block_off_thread(
                        Some(status),
                        Some(current_url.clone()),
                        has_waf_challenge,
                        err_html,
                        permit.take(),
                    )
                    .await?;
                    return Err(amazon_block_to_error(market, block.unwrap_or(AmazonBlockReason::Unavailable)));
                }
                return Err(DomainError::MetadataUnavailable {
                    code: "scrape_unavailable",
                    message: "That store returned an error for this link.".to_owned(),
                });
            }

            validate_html_content_type(response.headers())?;
            let max_bytes = body_limit_for_url(&current_url);
            let html = read_bounded_html(response, max_bytes).await?;

            if let Some(market) = market_opt {
                let (block, parsed_opt, returned_permit) =
                    parse_amazon_or_detect_block_off_thread(
                        html,
                        current_url.clone(),
                        Some(status),
                        has_waf_challenge,
                        market,
                        None,
                        permit.take(),
                    )
                    .await?;
                *permit = returned_permit;
                if let Some(reason) = block {
                    tracing::debug!(marketplace = market.site_name(), ?reason, "amazon non-product block detected");
                    return Err(amazon_block_to_error(market, reason));
                }
                if let Some(meta) = parsed_opt {
                    return Ok(meta);
                }
                return Ok(ExtractedPresentMetadata {
                    link_only: false,
                    catalog_date: None,
                    url: current_url.to_string(),
                    name: None,
                    description: None,
                    image_url: None,
                    site_name: Some(market.site_name().to_owned()),
                    price_cents: None,
                    currency: None,
                });
            }

            let result =
                parse_generic_off_thread(html, current_url, submitted.clone(), permit.take())
                    .await?;
            // A verification page can also return HTTP 200. Only use the
            // original product as the key, never the challenge or redirect.
            let empty = result.name.is_none()
                && result.image_url.is_none()
                && result.price_cents.is_none()
                && result.description.is_none();
            if (result.link_only || empty)
                && let Some(listing) = self
                    .catalog
                    .lookup(&submitted, chrono::Utc::now().date_naive())
            {
                return Ok(listing);
            }
            return Ok(result);
        }

        Err(DomainError::MetadataUnavailable {
            code: "scrape_too_many_redirects",
            message: "Too many redirects while resolving this link.".to_owned(),
        })
    }

    /// Fetches a verified Amazon product page using marketplace-appropriate primary endpoint
    /// with at most 1 bounded fallback endpoint on transient 503/network error or thin shell.
    ///
    /// Never attempts to solve or bypass explicit CAPTCHA/WAF challenges.
    async fn fetch_amazon_product(
        &self,
        target: &AmazonProductTarget,
        slug_fallback: Option<&str>,
        budget: &mut RequestBudget,
        permit: &mut Option<OwnedSemaphorePermit>,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        let dp_canonical = target.canonical_dp_url().ok_or_else(|| {
            DomainError::ValidationError("invalid Amazon product URL".to_owned())
        })?;
        let aw_canonical = target.mobile_aw_url().ok_or_else(|| {
            DomainError::ValidationError("invalid Amazon mobile product URL".to_owned())
        })?;

        let dp_url = self.build_amazon_endpoint_url(dp_canonical.clone());
        let aw_url = self.build_amazon_endpoint_url(aw_canonical);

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

        let mut primary_partial: Option<ExtractedPresentMetadata> = None;

        match self
            .fetch_page_with_redirects(&primary_url, primary_profile, MAX_REDIRECTS, budget)
            .await
        {
            Ok(primary_page) => {
                let effective_market =
                    classify_amazon_host(&primary_page.final_url).unwrap_or(target.marketplace);
                let (block, extracted_opt, returned_permit) =
                    parse_amazon_or_detect_block_off_thread(
                        primary_page.html,
                        dp_canonical.clone(),
                        Some(primary_page.status),
                        primary_page.has_waf_challenge,
                        effective_market,
                        None,
                        permit.take(),
                    )
                    .await?;
                *permit = returned_permit;

                match block {
                    Some(AmazonBlockReason::NotFound) => {
                        return Err(amazon_block_to_error(
                            target.marketplace,
                            AmazonBlockReason::NotFound,
                        ));
                    }
                    Some(AmazonBlockReason::Captcha) => {
                        // Stop immediately on explicit CAPTCHA/WAF gate — never bypass CAPTCHAs.
                        tracing::debug!(
                            marketplace = target.marketplace.site_name(),
                            "amazon primary CAPTCHA/WAF gate; stopping without fallback"
                        );
                        return Err(amazon_block_to_error(
                            target.marketplace,
                            AmazonBlockReason::Captcha,
                        ));
                    }
                    None if (200..300).contains(&primary_page.status) => {
                        if let Some(extracted) = extracted_opt {
                            let is_rich = extracted.name.is_some()
                                && (extracted.image_url.is_some()
                                    || extracted.price_cents.is_some());
                            if is_rich {
                                return Ok(extracted);
                            }
                            if extracted.name.is_some() {
                                primary_partial = Some(extracted);
                            }
                        }
                    }
                    Some(AmazonBlockReason::Unavailable) | None => {
                        tracing::debug!(
                            marketplace = target.marketplace.site_name(),
                            status = primary_page.status,
                            "amazon primary unavailable; trying single fallback"
                        );
                    }
                }
            }
            Err(err @ DomainError::ValidationError(_)) => return Err(err),
            Err(err) => {
                tracing::debug!(
                    marketplace = target.marketplace.site_name(),
                    error = %err,
                    "amazon primary transport error; trying single fallback"
                );
            }
        }

        // At most 1 fallback attempt (mobile <-> desktop)
        let fallback_page = match self
            .fetch_page_with_redirects(&fallback_url, fallback_profile, MAX_REDIRECTS, budget)
            .await
        {
            Ok(page) => page,
            Err(err) => {
                if let Some(partial) = primary_partial {
                    return Ok(partial);
                }
                return Err(err);
            }
        };

        let effective_market =
            classify_amazon_host(&fallback_page.final_url).unwrap_or(target.marketplace);
        let (block, extracted_opt, _returned_permit) = parse_amazon_or_detect_block_off_thread(
            fallback_page.html,
            dp_canonical,
            Some(fallback_page.status),
            fallback_page.has_waf_challenge,
            effective_market,
            slug_fallback.map(ToOwned::to_owned),
            permit.take(),
        )
        .await?;

        match block {
            Some(reason) => {
                if let Some(partial) = primary_partial {
                    return Ok(partial);
                }
                Err(amazon_block_to_error(target.marketplace, reason))
            }
            None if (200..300).contains(&fallback_page.status) => {
                let fallback_meta = extracted_opt.unwrap_or(ExtractedPresentMetadata {
                    link_only: false,
                    catalog_date: None,
                    url: target
                        .canonical_dp_url()
                        .map(|u| u.to_string())
                        .unwrap_or_default(),
                    name: slug_fallback.map(ToOwned::to_owned),
                    description: None,
                    image_url: None,
                    site_name: Some(target.marketplace.site_name().to_owned()),
                    price_cents: None,
                    currency: None,
                });
                Ok(merge_prefer_richer(fallback_meta, primary_partial))
            }
            None => {
                if let Some(partial) = primary_partial {
                    return Ok(partial);
                }
                Err(DomainError::MetadataUnavailable {
                    code: "scrape_unavailable",
                    message: format!(
                        "{} temporarily limited automated lookups.",
                        target.marketplace.site_name()
                    ),
                })
            }
        }
    }

    async fn fetch_page_with_redirects(
        &self,
        initial_url: &Url,
        profile: FetchProfile,
        max_redirects: usize,
        budget: &mut RequestBudget,
    ) -> Result<FetchedPage, DomainError> {
        let mut current_url = initial_url.clone();

        for hop in 0..=max_redirects {
            validate_url_precheck(&current_url, self.allow_private_urls, hop > 0)?;

            // Pin Amazon redirects to HTTPS + allowlisted Amazon hosts when in production mode
            // so we never leak Amazon browser headers or spoof site_name on off-host redirects.
            if hop > 0
                && profile.is_amazon_pinned()
                && !self.allow_private_urls
                && (current_url.scheme() != "https" || classify_amazon_host(&current_url).is_none())
            {
                return Err(DomainError::MetadataUnavailable {
                    code: "scrape_unavailable",
                    message: "Amazon redirected to an unexpected host.".to_owned(),
                });
            }

            let path_lower = current_url.path().to_ascii_lowercase();
            if profile.is_amazon_pinned()
                && (path_lower.starts_with("/errors/validatecaptcha")
                    || path_lower.starts_with("/errors_page/validatecaptcha"))
            {
                return Ok(FetchedPage {
                    final_url: current_url,
                    status: 200,
                    has_waf_challenge: true,
                    html: String::new(),
                });
            }
            if profile.is_amazon_pinned() && path_lower.starts_with("/ap/signin") {
                return Ok(FetchedPage {
                    final_url: current_url,
                    status: 403,
                    has_waf_challenge: false,
                    html: String::new(),
                });
            }

            budget.consume()?;
            let response = self.send_single_request(&current_url, profile).await?;

            if response.status().is_redirection() {
                if hop == max_redirects {
                    return Err(DomainError::MetadataUnavailable {
                        code: "scrape_too_many_redirects",
                        message: "Too many redirects while resolving this link.".to_owned(),
                    });
                }
                current_url = resolve_next_redirect(&current_url, response.headers())?;
                continue;
            }

            let status = response.status().as_u16();
            let has_waf_challenge = has_amzn_waf_challenge_header(response.headers());

            // Fast-path 404: never download up to 3 MB on a 404 page.
            if status == 404 {
                return Ok(FetchedPage {
                    final_url: current_url,
                    status,
                    has_waf_challenge,
                    html: String::new(),
                });
            }

            if (200..300).contains(&status) {
                validate_html_content_type(response.headers())?;
                let max_bytes = body_limit_for_url(&current_url);
                let html = read_bounded_html(response, max_bytes).await?;
                return Ok(FetchedPage {
                    final_url: current_url,
                    status,
                    has_waf_challenge,
                    html,
                });
            }

            // Cap non-2xx error pages to 64 KB (plenty for CAPTCHA/block detection).
            let html = read_bounded_html(response, MAX_ERROR_BODY_BYTES).await?;
            return Ok(FetchedPage {
                final_url: current_url,
                status,
                has_waf_challenge,
                html,
            });
        }

        Err(DomainError::MetadataUnavailable {
            code: "scrape_too_many_redirects",
            message: "Too many redirects while resolving this link.".to_owned(),
        })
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

fn has_amzn_waf_challenge_header(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get("x-amzn-waf-action")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty())
}

fn amazon_block_to_error(market: AmazonMarketplace, reason: AmazonBlockReason) -> DomainError {
    match reason {
        AmazonBlockReason::Captcha => DomainError::MetadataUnavailable {
            code: "scrape_captcha_required",
            message: format!(
                "{} requested human verification for this lookup.",
                market.site_name()
            ),
        },
        AmazonBlockReason::NotFound => DomainError::MetadataUnavailable {
            code: "scrape_not_found",
            message: format!("{} product page was not found (HTTP 404).", market.site_name()),
        },
        AmazonBlockReason::Unavailable => DomainError::MetadataUnavailable {
            code: "scrape_rate_limited",
            message: format!(
                "{} temporarily limited automated lookups.",
                market.site_name()
            ),
        },
    }
}

fn merge_prefer_richer(
    primary: ExtractedPresentMetadata,
    secondary: Option<ExtractedPresentMetadata>,
) -> ExtractedPresentMetadata {
    let Some(sec) = secondary else {
        return primary;
    };
    let score = |m: &ExtractedPresentMetadata| -> usize {
        usize::from(m.name.is_some())
            + usize::from(m.description.is_some())
            + usize::from(m.image_url.is_some())
            + usize::from(m.price_cents.is_some())
    };
    let (mut best, other) = if score(&primary) >= score(&sec) {
        (primary, sec)
    } else {
        (sec, primary)
    };
    if best.name.is_none() {
        best.name = other.name;
    }
    if best.description.is_none() {
        best.description = other.description;
    }
    if best.image_url.is_none() {
        best.image_url = other.image_url;
    }
    if best.price_cents.is_none() && other.price_cents.is_some() {
        best.price_cents = other.price_cents;
        best.currency = other.currency;
    }
    best
}

async fn parse_generic_off_thread(
    html: String,
    url: Url,
    submitted: Url,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<ExtractedPresentMetadata, DomainError> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        extract_for_submission(&Html::parse_document(&html), &url, &submitted)
    })
    .await
    .map_err(|e| DomainError::ExternalServiceError(format!("HTML parser task failed: {e}")))
}

async fn detect_amazon_block_off_thread(
    status: Option<u16>,
    final_url: Option<Url>,
    has_waf_challenge: bool,
    html: String,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<Option<AmazonBlockReason>, DomainError> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        detect_amazon_block_with_context(status, final_url.as_ref(), has_waf_challenge, &html)
    })
    .await
    .map_err(|e| DomainError::ExternalServiceError(format!("HTML parser task failed: {e}")))
}

async fn parse_amazon_or_detect_block_off_thread(
    html: String,
    url: Url,
    status: Option<u16>,
    has_waf_challenge: bool,
    marketplace: AmazonMarketplace,
    slug_fallback: Option<String>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<
    (
        Option<AmazonBlockReason>,
        Option<ExtractedPresentMetadata>,
        Option<OwnedSemaphorePermit>,
    ),
    DomainError,
> {
    tokio::task::spawn_blocking(move || {
        if let Some(reason) =
            detect_amazon_block_with_context(status, Some(&url), has_waf_challenge, &html)
        {
            return (Some(reason), None, permit);
        }
        if !status.is_some_and(|s| (200..300).contains(&s)) {
            return (None, None, permit);
        }
        let doc = Html::parse_document(&html);
        let meta = extract_amazon_metadata(&doc, &url, marketplace, slug_fallback.as_deref());
        (None, Some(meta), permit)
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
/// Uses static error messages so untrusted remote `Content-Type` headers are never reflected verbatim.
fn validate_html_content_type(headers: &reqwest::header::HeaderMap) -> Result<(), DomainError> {
    let Some(raw) = headers.get(CONTENT_TYPE) else {
        return Ok(());
    };
    let Ok(ct) = raw.to_str() else {
        return Err(DomainError::ValidationError(
            "target URL did not return a readable HTML page".to_owned(),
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
        Err(DomainError::ValidationError(
            "target URL did not return an HTML product page".to_owned(),
        ))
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

    let mut joined = current_url
        .join(location)
        .map_err(|e| DomainError::ExternalServiceError(format!("invalid redirect URL: {e}")))?;

    // Origins' mobile redirect omits the client-side variant. Apply RFC 9110
    // fragment inheritance only to numeric SKU routes on the same origin or
    // matching Origins store paths. Never forward unrelated private anchors.
    if joined.fragment().is_none()
        && origins::sku(current_url).is_some()
        && current_url.path() == joined.path()
        && (current_url.origin() == joined.origin()
            || (origins::is_store(current_url) && origins::is_store(&joined)))
    {
        joined.set_fragment(current_url.fragment());
    }

    if joined.as_str().len() > MAX_REDIRECT_URL_LEN {
        return Err(DomainError::ExternalServiceError(
            "resolved redirect URL exceeded maximum allowed length".to_owned(),
        ));
    }

    Ok(joined)
}

fn is_latin1_charset(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("charset=iso-8859-1")
                || lower.contains("charset=\"iso-8859-1\"")
                || lower.contains("charset=latin1")
                || lower.contains("charset=windows-1252")
                || lower.contains("charset=\"windows-1252\"")
        })
}

fn decode_windows_1252_bounded(bytes: &[u8], max_bytes: usize) -> String {
    let mut out = String::with_capacity(bytes.len().min(max_bytes));
    for &b in bytes {
        let ch = match b {
            0x80 => '€',
            0x82 => '‚',
            0x83 => 'ƒ',
            0x84 => '„',
            0x85 => '…',
            0x86 => '†',
            0x87 => '‡',
            0x88 => 'ˆ',
            0x89 => '‰',
            0x8A => 'Š',
            0x8B => '‹',
            0x8C => 'Œ',
            0x8E => 'Ž',
            0x91 => '‘',
            0x92 => '’',
            0x93 => '“',
            0x94 => '”',
            0x95 => '•',
            0x96 => '–',
            0x97 => '—',
            0x98 => '˜',
            0x99 => '™',
            0x9A => 'š',
            0x9B => '›',
            0x9C => 'œ',
            0x9E => 'ž',
            0x9F => 'Ÿ',
            _ => b as char,
        };
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

async fn read_bounded_html(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, DomainError> {
    let latin1 = is_latin1_charset(response.headers());
    let prealloc = response
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
        .min(max_bytes)
        .min(262_144);

    let mut bytes = Vec::with_capacity(prealloc);
    let mut empty_chunks = 0usize;
    let mut total_chunks = 0usize;

    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        total_chunks += 1;
        if total_chunks > MAX_TOTAL_CHUNKS {
            break;
        }
        if chunk.is_empty() {
            empty_chunks += 1;
            if empty_chunks >= MAX_EMPTY_CHUNKS {
                break;
            }
            continue;
        }
        empty_chunks = 0;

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

    if latin1 {
        return Ok(decode_windows_1252_bounded(&bytes, max_bytes));
    }

    // Zero-copy fast path for valid UTF-8; bounded lossy conversion otherwise (prevents 3x RAM blowup).
    match String::from_utf8(bytes) {
        Ok(s) => Ok(s),
        Err(err) => {
            let raw = err.into_bytes();
            let lossy = String::from_utf8_lossy(&raw);
            if lossy.len() <= max_bytes {
                Ok(lossy.into_owned())
            } else {
                let mut cut = max_bytes;
                while cut > 0 && !lossy.is_char_boundary(cut) {
                    cut -= 1;
                }
                Ok(lossy[..cut].to_owned())
            }
        }
    }
}

fn map_reqwest_error(err: reqwest::Error) -> DomainError {
    let mut source: Option<&(dyn StdError + 'static)> = Some(&err);
    while let Some(cur) = source {
        if let Some(ssrf) = cur.downcast_ref::<SsrfBlockedError>() {
            // Log SSRF block internally and return ExternalServiceError (502) uniformly with NXDOMAIN
            // so post-DNS resolution never acts as an internal DNS enumeration oracle.
            tracing::warn!(reason = %ssrf.0, "SSRF resolver blocked outbound request");
            return DomainError::ExternalServiceError(
                "blocked outbound request to restricted address".to_owned(),
            );
        }
        source = cur.source();
    }
    if err.is_timeout() {
        return scrape_timeout();
    }
    DomainError::ExternalServiceError(format!("failed to fetch URL: {err}"))
}

fn scrape_timeout() -> DomainError {
    DomainError::MetadataUnavailable {
        code: "scrape_timeout",
        message: "Timed out while fetching product details from that store.".to_owned(),
    }
}

#[async_trait]
impl UrlMetadataFetcher for HttpUrlMetadataFetcher {
    async fn fetch_metadata(&self, url: &Url) -> Result<ExtractedPresentMetadata, DomainError> {
        let permit = tokio::time::timeout(
            Duration::from_secs(3),
            self.concurrency_limit.clone().acquire_owned(),
        )
        .await
        .map_err(|_| {
            DomainError::RateLimited(
                "URL extractor is temporarily busy; please try again in a moment.".to_owned(),
            )
        })?
        .map_err(|_| {
            DomainError::ExternalServiceError("URL extractor unavailable".to_owned())
        })?;

        let mut permit_slot = Some(permit);
        let result = tokio::time::timeout(
            Duration::from_secs(OVERALL_FETCH_TIMEOUT_SECS),
            self.fetch_metadata_inner(url, &mut permit_slot),
        )
        .await
        .unwrap_or_else(|_| Err(scrape_timeout()));

        // Connect, body and overall timeouts all have the same recovery path.
        // Only use the original user-provided link, never a partial response.
        match result {
            Err(
                err @ DomainError::MetadataUnavailable {
                    code: "scrape_timeout",
                    ..
                },
            ) => self
                .unavailable_product(&super::links::clean_share_link(url))
                .ok_or(err),
            other => other,
        }
    }
}

/// Pure HTML metadata extractor supporting dedicated Amazon DOM & JSON parsing
/// as well as generic JSON-LD Product, OpenGraph, Twitter Cards, microdata, standard HTML tags, and URL slug fallback.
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

    const ORIGINS_LINK: &str = "https://m.origins.eu/es/en/product/15360/10484/bath-body/sensory/ginger-essence/sensuous-skin-scent#/sku/22426";

    #[test]
    fn origins_mobile_redirect_keeps_the_selected_sku_and_full_product_name() {
        let mobile = Url::parse(ORIGINS_LINK).unwrap();
        let desktop = format!("https://www.origins.eu{}", mobile.path());
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(LOCATION, desktop.parse().unwrap());
        let target = resolve_next_redirect(&mobile, &headers).unwrap();
        let meta = extract_metadata_from_html(
            include_str!("../../../../tests/fixtures/origins_product.html"),
            &target,
        );
        assert_eq!(meta.url, format!("{desktop}#/sku/22426"));
        assert!(!meta.link_only);
        assert_eq!(
            meta.name.as_deref(),
            Some("Ginger Essence™ Sensuous Skin Scent")
        );
        assert_eq!(meta.site_name.as_deref(), Some("Origins"));
        assert_eq!(meta.price_cents, Some(7600));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
        assert!(
            meta.image_url
                .unwrap()
                .ends_with("origins_sku_03KK01_1000x1000_0.jpg")
        );
        assert!(meta.description.unwrap().contains("Bergamot"));
    }

    #[test]
    fn redirects_respect_explicit_fragments_and_do_not_copy_private_anchors() {
        let mobile = Url::parse(ORIGINS_LINK).unwrap();
        let mut headers = reqwest::header::HeaderMap::new();
        let desktop = format!("https://www.origins.eu{}", mobile.path());
        for (destination, expected) in [
            (format!("{desktop}#/sku/99"), Some("/sku/99")),
            (format!("{desktop}#"), Some("")),
            ("/other-product".to_owned(), None),
            (
                desktop.replace("origins.eu", "origins.eu.example.com"),
                None,
            ),
            (desktop.replace("https:", "http:"), None),
        ] {
            headers.insert(LOCATION, destination.parse().unwrap());
            assert_eq!(
                resolve_next_redirect(&mobile, &headers).unwrap().fragment(),
                expected
            );
        }
        let private = Url::parse("https://m.origins.eu/item#token=private").unwrap();
        headers.insert(LOCATION, "/item".parse().unwrap());
        assert_eq!(
            resolve_next_redirect(&private, &headers)
                .unwrap()
                .fragment(),
            None
        );
    }

    #[tokio::test]
    async fn stalled_store_recovers_only_the_reviewed_product_and_variant() {
        // Force a TLS timeout locally. Neither merchant is contacted.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static/product-catalog.json");
        let mut fetcher = HttpUrlMetadataFetcher::new(false)
            .unwrap()
            .with_public_catalog(&path);
        fetcher.http = reqwest::Client::builder()
            .no_proxy()
            .resolve("www.zarahome.com", addr)
            .resolve("www.elcorteingles.es", addr)
            .timeout(Duration::from_millis(150))
            .build()
            .unwrap();

        let animals = "https://www.elcorteingles.es/juguetes/A30255886-figuras-animales-salvajes-el-corte-ingles/";
        let box_url =
            "https://www.zarahome.com/es/es/joyero-madera-grande-l46178452?pelement=542894768";
        for (shared, canonical, photo) in [
            (
                format!(
                    "{animals}&utm_medium=shared_referral&utm_campaign=shared_referral_icon_app&utm_source=social_media_app"
                ),
                animals,
                "www-001059770200216-00.jpg",
            ),
            (
                format!(
                    "{box_url}&utm_campaign=productShare&utm_medium=mobile_sharing_iOS&utm_source=mobile_sharing"
                ),
                "https://www.zarahome.com/es/joyero-madera-grande-l46178452?pelement=542894768",
                "46178452700-a7.jpg",
            ),
        ] {
            let url = Url::parse(&shared).unwrap();
            let meta = fetcher.fetch_metadata(&url).await.unwrap();
            assert!(!meta.link_only);
            assert!(meta.catalog_date.is_some());
            assert_eq!(meta.url, canonical);
            let image = Url::parse(&meta.image_url.unwrap()).unwrap();
            assert!(image.path().ends_with(photo));
        }

        let other = Url::parse(&box_url.replace("542894768", "542894769")).unwrap();
        let draft = fetcher.fetch_metadata(&other).await.unwrap();
        assert!(draft.link_only);
        assert!(draft.catalog_date.is_none());
        assert!(draft.price_cents.is_none() && draft.image_url.is_none());
    }

    #[tokio::test]
    async fn stalled_store_yields_a_saveable_draft_only_for_recognized_links() {
        // Leave the TCP listener open without answering the TLS handshake.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut fetcher = HttpUrlMetadataFetcher::new(false).unwrap();
        fetcher.http = reqwest::Client::builder()
            .no_proxy()
            .resolve("m.origins.eu", addr)
            .resolve("shop.example", addr)
            .timeout(Duration::from_millis(150))
            .build()
            .unwrap();
        let url = Url::parse(ORIGINS_LINK).unwrap();
        let draft = fetcher.fetch_metadata(&url).await.unwrap();
        assert!(draft.link_only);
        assert!(draft.price_cents.is_none() && draft.image_url.is_none());
        let wish = crate::domain::rules::validate_present_input(
            draft.name.as_deref().unwrap(),
            draft.description.as_deref().unwrap(),
            &draft.url,
            None,
            None,
        )
        .unwrap();
        assert_eq!(wish.url, ORIGINS_LINK);

        let shared =
            Url::parse("https://shop.example/gifts/A12345678-blue-bird/&utm_source=app").unwrap();
        let draft = fetcher.fetch_metadata(&shared).await.unwrap();
        assert!(draft.link_only);
        assert_eq!(draft.url, "https://shop.example/gifts/A12345678-blue-bird/");
        assert_eq!(draft.name.as_deref(), Some("Blue Bird"));
        assert!(draft.price_cents.is_none() && draft.image_url.is_none());

        let other = Url::parse("https://m.origins.eu/help").unwrap();
        assert!(matches!(
            fetcher.fetch_metadata(&other).await,
            Err(DomainError::MetadataUnavailable {
                code: "scrape_timeout",
                ..
            })
        ));
    }

    #[test]
    fn empty_or_interstitial_origins_page_yields_only_a_link_draft() {
        let url = Url::parse(ORIGINS_LINK).unwrap();
        for html in [
            "",
            "<title>Access denied</title><p>Please verify that you are a human.</p>",
        ] {
            let meta = extract_metadata_from_html(html, &url);
            assert!(meta.link_only);
            assert_eq!(meta.url, ORIGINS_LINK);
            assert_eq!(meta.description.as_deref(), Some("Origins · SKU 22426"));
            assert!(meta.image_url.is_none() && meta.price_cents.is_none());
        }
    }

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
            link_only: false,
            catalog_date: None,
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
            link_only: false,
            catalog_date: None,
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

    #[tokio::test]
    async fn amazon_orchestration_falls_back_once_on_503_and_stops_immediately_on_captcha_waf_and_404() {
        use axum::Router;
        use axum::http::StatusCode;
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let dp_hits = Arc::new(AtomicUsize::new(0));
        let aw_hits = Arc::new(AtomicUsize::new(0));
        let dp_hits_c = dp_hits.clone();
        let aw_hits_c = aw_hits.clone();

        let app = Router::new()
            // Amazon.es prefers mobile (/gp/aw/d/) first, then desktop (/dp/) fallback
            .route(
                "/gp/aw/d/B000000503",
                get(move || {
                    let aw = aw_hits_c.clone();
                    async move {
                        aw.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::SERVICE_UNAVAILABLE, "<html><title>Lo sentimos.</title></html>")
                    }
                }),
            )
            .route(
                "/dp/B000000503",
                get(move || {
                    let dp = dp_hits_c.clone();
                    async move {
                        dp.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            r#"<html><body>
                                <span id="productTitle">Recovered Moka</span>
                                <img id="landingImage" data-old-hires="https://m.media-amazon.com/images/I/moka.jpg" />
                                <div id="corePriceDisplay_desktop_feature_div">
                                  <span class="a-price priceToPay"><span class="a-offscreen">25,67 €</span></span>
                                </div>
                            </body></html>"#,
                        )
                    }
                }),
            )
            // CAPTCHA on primary MUST NOT hit fallback
            .route(
                "/gp/aw/d/B000000999",
                get(|| async {
                    (
                        StatusCode::OK,
                        r#"<html><head><title>Robot Check</title></head><body><form action="/errors/validateCaptcha"></form></body></html>"#,
                    )
                }),
            )
            .route(
                "/dp/B000000999",
                get(|| async {
                    panic!("fallback must NEVER be called after primary CAPTCHA!");
                    #[allow(unreachable_code)]
                    StatusCode::OK
                }),
            )
            // AWS WAF 202 on primary MUST NOT hit fallback
            .route(
                "/gp/aw/d/B000000202",
                get(|| async { (StatusCode::ACCEPTED, "<html><body>challenge.js</body></html>") }),
            )
            .route(
                "/dp/B000000202",
                get(|| async {
                    panic!("fallback must NEVER be called after primary WAF 202!");
                    #[allow(unreachable_code)]
                    StatusCode::OK
                }),
            )
            // 404 on primary MUST NOT hit fallback
            .route("/gp/aw/d/B000000404", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/dp/B000000404",
                get(|| async {
                    panic!("fallback must NEVER be called after primary 404!");
                    #[allow(unreachable_code)]
                    StatusCode::OK
                }),
            )
            // Windows-1252 / ISO-8859-1 European shop page
            .route(
                "/latin1-shop",
                get(|| async {
                    // "Café — 25,67 €" in Windows-1252 (0xE9 = é, 0x80 = €)
                    let mut body = b"<html><head><title>Caf\xe9 Espa\xf1ol</title><meta property=\"product:price:amount\" content=\"25,67 \x80\" /><meta property=\"product:price:currency\" content=\"EUR\" /></head></html>".to_vec();
                    body.push(b'\n');
                    (
                        [(axum::http::header::CONTENT_TYPE, "text/html; charset=windows-1252")],
                        body,
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");

        let fetcher = HttpUrlMetadataFetcher::new(true)
            .unwrap()
            .with_amazon_base_override(base.clone());

        // 1. 503 on mobile primary -> falls back once to desktop and recovers full wish
        let url_503 = Url::parse("https://www.amazon.es/dp/B000000503").unwrap();
        let meta = fetcher.fetch_metadata(&url_503).await.unwrap();
        assert_eq!(aw_hits.load(Ordering::SeqCst), 1);
        assert_eq!(dp_hits.load(Ordering::SeqCst), 1);
        assert_eq!(meta.name.as_deref(), Some("Recovered Moka"));
        assert_eq!(meta.price_cents, Some(2_567));

        // 2. CAPTCHA stops immediately with structured code
        let url_cap = Url::parse("https://www.amazon.es/dp/B000000999").unwrap();
        let cap_err = fetcher.fetch_metadata(&url_cap).await.unwrap_err();
        assert!(matches!(
            cap_err,
            DomainError::MetadataUnavailable {
                code: "scrape_captcha_required",
                ..
            }
        ));

        // 3. AWS WAF 202 stops immediately with structured code
        let url_waf = Url::parse("https://www.amazon.es/dp/B000000202").unwrap();
        let waf_err = fetcher.fetch_metadata(&url_waf).await.unwrap_err();
        assert!(matches!(
            waf_err,
            DomainError::MetadataUnavailable {
                code: "scrape_captcha_required",
                ..
            }
        ));

        // 4. 404 stops immediately with structured code
        let url_404 = Url::parse("https://www.amazon.es/dp/B000000404").unwrap();
        let err_404 = fetcher.fetch_metadata(&url_404).await.unwrap_err();
        assert!(matches!(
            err_404,
            DomainError::MetadataUnavailable {
                code: "scrape_not_found",
                ..
            }
        ));

        // 5. Windows-1252 / Latin-1 charset preserves accents & € symbol
        let url_latin = Url::parse(&format!("{base}/latin1-shop")).unwrap();
        let meta_latin = fetcher.fetch_metadata(&url_latin).await.unwrap();
        assert_eq!(meta_latin.name.as_deref(), Some("Café Español"));
        assert_eq!(meta_latin.price_cents, Some(2_567));
        assert_eq!(meta_latin.currency.as_deref(), Some("EUR"));
    }
}
