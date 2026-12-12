use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{Html, Redirect};
use axum::routing::get;
use tokio::net::TcpListener;
use url::Url;

use apresentforall::adapters::outbound::scraper::http_scraper::HttpUrlMetadataFetcher;
use apresentforall::application::ports::UrlMetadataFetcher;
use apresentforall::domain::errors::DomainError;

async fn spawn_mock_store() -> String {
    let app = Router::new()
        .route(
            "/toys/A12345678-wooden-animals/",
            get(|| async {
                Html(r#"<h1>Wooden animals</h1>
                    <picture class="product-gallery">
                      <source data-srcset="/tiny.png 240w, https://cdn.example/resize=w:1200,h:900/bear.webp?color=red&amp;sig=a%2Bb 1200w">
                      <img src="/placeholder.jpg">
                    </picture>"#)
            }),
        )
        .route(
            "/products/red-kettle",
            get(|| async { Redirect::temporary("/verify?token=private") }),
        )
        .route(
            "/verify",
            get(|| async {
                Html(r#"<title>Just a moment…</title>
                    <meta property="og:title" content="Company">
                    <meta property="og:image" content="/verify.png">
                    <p>Please complete the verification to access the store.</p>"#)
            }),
        )
        .route(
            "/outage/{code}/oak-box-l12345678",
            get(|axum::extract::Path(code): axum::extract::Path<u16>| async move {
                (StatusCode::from_u16(code).unwrap(), Html("<title>Store error</title>"))
            }),
        )
        .route(
            "/jsonld-product",
            get(|| async {
                Html(
                    r#"<!doctype html>
                    <html>
                      <head>
                        <title>Ignored Title</title>
                        <meta property="og:site_name" content="MockStore" />
                        <script type="application/ld+json">
                          {
                            "@context": "https://schema.org",
                            "@type": "Product",
                            "name": "Artisan Cast Iron Skillet",
                            "description": "Pre-seasoned 12-inch skillet built to last generations.",
                            "image": "/assets/skillet.webp",
                            "offers": {
                              "@type": "Offer",
                              "price": "89.95",
                              "priceCurrency": "EUR"
                            }
                          }
                        </script>
                      </head>
                      <body><h1>Skillet</h1></body>
                    </html>"#,
                )
            }),
        )
        .route(
            "/og-product",
            get(|| async {
                Html(
                    r#"<!doctype html>
                    <html>
                      <head>
                        <meta property="og:title" content="Noise Cancelling Headphones" />
                        <meta property="og:description" content="Over-ear ANC headphones with 40h battery life." />
                        <meta property="og:image" content="https://cdn.example.com/headphones.jpg" />
                        <meta property="og:site_name" content="AudioWorld" />
                        <meta property="product:price:amount" content="249,50" />
                        <meta property="product:price:currency" content="USD" />
                      </head>
                      <body></body>
                    </html>"#,
                )
            }),
        )
        .route(
            "/meta-fallback",
            get(|| async {
                Html(
                    r#"<!doctype html>
                    <html>
                      <head>
                        <title>Classic Board Game</title>
                        <meta name="description" content="Strategy game for 2-5 players with modular tiles." />
                      </head>
                      <body></body>
                    </html>"#,
                )
            }),
        )
        .route(
            "/redirect-to-og",
            get(|| async { Redirect::temporary("/og-product") }),
        )
        .route(
            "/products/hand-knit-wool-scarf",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<html><body><p>A super warm and soft scarf made from organic wool in northern Scotland.</p></body></html>",
                )
            }),
        )
        .route(
            "/binary-file",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/pdf")],
                    b"%PDF-1.7 binary payload".as_slice(),
                )
            }),
        )
        .route(
            "/oversized-redirect",
            get(|| async {
                let huge = format!("/og-product?pad={}", "a".repeat(5000));
                Redirect::temporary(&huge)
            }),
        )
        .route(
            "/userinfo-image",
            get(|| async {
                Html(
                    r#"<html><head>
                        <meta property="og:title" content="Safe Title" />
                        <meta property="og:image" content="https://user:secret@cdn.example.com/img.jpg" />
                    </head></html>"#,
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn scraper_repairs_only_malformed_share_paths_and_preserves_photo_signatures() {
    let base = spawn_mock_store().await;
    let fetcher = HttpUrlMetadataFetcher::new(true).unwrap();
    let product = format!("{base}/toys/A12345678-wooden-animals/");
    let url = Url::parse(&format!("{product}&utm_medium=app&utm_campaign=share")).unwrap();
    let item = fetcher.fetch_metadata(&url).await.unwrap();
    assert_eq!(item.url, product);
    assert!(!item.link_only);
    assert_eq!(item.name.as_deref(), Some("Wooden animals"));
    assert_eq!(
        item.image_url.as_deref(),
        Some("https://cdn.example/resize=w:1200,h:900/bear.webp?color=red&sig=a%2Bb")
    );
}

#[tokio::test]
async fn scraper_keeps_the_submitted_product_on_denial_but_preserves_missing_product_errors() {
    let base = spawn_mock_store().await;
    let fetcher = HttpUrlMetadataFetcher::new(true).unwrap();
    for code in [403, 429, 503, 404, 410] {
        let url = Url::parse(&format!(
            "{base}/outage/{code}/oak-box-l12345678?pelement=123&color=a%20b&color=z"
        ))
        .unwrap();
        let result = fetcher.fetch_metadata(&url).await;
        if matches!(code, 404 | 410) {
            assert!(matches!(
                result,
                Err(DomainError::MetadataUnavailable { .. })
            ));
            continue;
        }
        let item = result.unwrap();
        assert!(item.link_only);
        assert_eq!(item.url, url.as_str());
        assert_eq!(item.name.as_deref(), Some("Oak Box"));
        assert_eq!(item.description.as_deref(), Some("127.0.0.1 · l12345678"));
        assert_eq!(
            (item.image_url, item.price_cents, item.currency),
            (None, None, None)
        );
    }

    let url = Url::parse(&format!("{base}/products/red-kettle?variant=red")).unwrap();
    let item = fetcher.fetch_metadata(&url).await.unwrap();
    assert!(item.link_only);
    assert_eq!(item.url, url.as_str());
    assert_eq!(item.name.as_deref(), Some("Red Kettle"));
    assert_eq!(item.image_url, None);
    let strict = HttpUrlMetadataFetcher::new(false).unwrap();
    assert!(matches!(
        strict.fetch_metadata(&url).await,
        Err(DomainError::ValidationError(_))
    ));
}

#[tokio::test]
async fn scraper_extracts_jsonld_opengraph_meta_redirect_and_slug_fallback() {
    let base = spawn_mock_store().await;
    let fetcher = HttpUrlMetadataFetcher::new(true).unwrap();

    // JSON-LD Product + relative image resolution
    let jsonld_url = Url::parse(&format!("{base}/jsonld-product")).unwrap();
    let meta = fetcher.fetch_metadata(&jsonld_url).await.unwrap();
    assert_eq!(meta.name.as_deref(), Some("Artisan Cast Iron Skillet"));
    assert_eq!(
        meta.description.as_deref(),
        Some("Pre-seasoned 12-inch skillet built to last generations.")
    );
    assert_eq!(
        meta.image_url.as_deref(),
        Some(format!("{base}/assets/skillet.webp").as_str())
    );
    assert_eq!(meta.site_name.as_deref(), Some("MockStore"));
    assert_eq!(meta.price_cents, Some(8_995));
    assert_eq!(meta.currency.as_deref(), Some("EUR"));

    // OpenGraph via redirect
    let redirect_url = Url::parse(&format!("{base}/redirect-to-og")).unwrap();
    let og = fetcher.fetch_metadata(&redirect_url).await.unwrap();
    assert_eq!(og.name.as_deref(), Some("Noise Cancelling Headphones"));
    assert_eq!(
        og.description.as_deref(),
        Some("Over-ear ANC headphones with 40h battery life.")
    );
    assert_eq!(
        og.image_url.as_deref(),
        Some("https://cdn.example.com/headphones.jpg")
    );
    assert_eq!(og.site_name.as_deref(), Some("AudioWorld"));
    assert_eq!(og.price_cents, Some(24_950));
    assert_eq!(og.currency.as_deref(), Some("USD"));

    // Standard <title> + <meta name="description">
    let meta_url = Url::parse(&format!("{base}/meta-fallback")).unwrap();
    let fallback = fetcher.fetch_metadata(&meta_url).await.unwrap();
    assert_eq!(fallback.name.as_deref(), Some("Classic Board Game"));
    assert_eq!(
        fallback.description.as_deref(),
        Some("Strategy game for 2-5 players with modular tiles.")
    );

    // URL slug + first substantial <p> fallback
    let slug_url = Url::parse(&format!("{base}/products/hand-knit-wool-scarf")).unwrap();
    let slug_meta = fetcher.fetch_metadata(&slug_url).await.unwrap();
    assert_eq!(slug_meta.name.as_deref(), Some("Hand Knit Wool Scarf"));
    assert_eq!(
        slug_meta.description.as_deref(),
        Some("A super warm and soft scarf made from organic wool in northern Scotland.")
    );
}

#[tokio::test]
async fn scraper_blocks_loopback_and_localhost_when_private_urls_disallowed() {
    let base = spawn_mock_store().await;
    let strict_fetcher = HttpUrlMetadataFetcher::new(false).unwrap();

    let loopback_url = Url::parse(&format!("{base}/og-product")).unwrap();
    let err = strict_fetcher
        .fetch_metadata(&loopback_url)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DomainError::ValidationError(_)),
        "expected SSRF ValidationError, got {err:?}"
    );

    for blocked in [
        "http://localhost:8080/secret",
        "http://localhost.:8080/secret",
        "http://[::1]:8080/secret",
        "http://[::ffff:127.0.0.1]:8080/secret",
        "http://[64:ff9b::127.0.0.1]:8080/secret",
        "https://www.amazon.es@169.254.169.254/dp/B00004RFRU",
        "https://user:pass@www.amazon.com/dp/0131103628",
    ] {
        let url = Url::parse(blocked).unwrap();
        let err = strict_fetcher.fetch_metadata(&url).await.unwrap_err();
        assert!(
            matches!(err, DomainError::ValidationError(_)),
            "expected SSRF ValidationError for {blocked}, got {err:?}"
        );
    }
}

#[test]
fn amazon_es_and_com_html_extract_into_full_wish_metadata() {
    use apresentforall::adapters::outbound::scraper::http_scraper::extract_metadata_from_html;

    let es_html = r#"<!doctype html>
    <html lang="es-es">
      <head>
        <title>Bialetti Moka Express 6 Tazas : Amazon.es: Hogar y cocina</title>
        <meta property="og:title" content="Amazon" />
        <meta property="og:image" content="https://m.media-amazon.com/images/G/01/share-icons/previewdoh/amazon.png" />
      </head>
      <body>
        <div id="bylineInfo_feature_div"><a id="bylineInfo">Visita la tienda, Bialetti</a></div>
        <div id="title_feature_div"><span id="title">Bialetti Moka Express 6 Tazas (270 ml), Aluminio</span></div>
        <img id="main-image"
             src="https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF350,350_QL50_.jpg"
             data-a-hires="https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF894,1000_QL80_.jpg" />
        <div class="twister-plus-buying-options-price-data">
          {"mobile_buybox_group_1":[{"buyingOptionType":"NEW","priceAmount":25.67,"currencySymbol":"€","displayPrice":"25,67 €"}]}
        </div>
      </body>
    </html>"#;

    let es_url = Url::parse(
        "https://www.amazon.es/Bialetti-Moka-Express/dp/B00004RFRU/ref=sr_1_1?crid=123&th=1",
    )
    .unwrap();
    let es_meta = extract_metadata_from_html(es_html, &es_url);
    assert_eq!(es_meta.url, "https://www.amazon.es/dp/B00004RFRU");
    assert_eq!(es_meta.site_name.as_deref(), Some("Amazon.es"));
    assert_eq!(
        es_meta.name.as_deref(),
        Some("Bialetti Moka Express 6 Tazas (270 ml), Aluminio")
    );
    assert_eq!(
        es_meta.image_url.as_deref(),
        Some("https://m.media-amazon.com/images/I/616WtXLQ9jL._AC_UF894,1000_QL80_.jpg")
    );
    assert_eq!(es_meta.price_cents, Some(2_567));
    assert_eq!(es_meta.currency.as_deref(), Some("EUR"));
    assert!(es_meta.description.as_deref().is_some_and(|d| d.contains("Marca: Bialetti")));

    let com_html = r#"<!doctype html>
    <html lang="en-us">
      <head>
        <title>Amazon.com: C Programming Language, 2nd Edition: Books</title>
        <meta property="og:title" content="Amazon" />
        <meta property="og:description" content="Amazon" />
        <meta property="og:image" content="https://m.media-amazon.com/images/G/01/social_share/amazon_logo._CB635397845_.png" />
      </head>
      <body>
        <h1 id="title"><span id="productTitle">C Programming Language, 2nd Edition</span></h1>
        <img id="landingImage" data-old-hires="https://m.media-amazon.com/images/I/71bEFrADiUL._SL1500_.jpg" />
        <div id="bookDescription_feature_div">
          <div class="a-expander-content">The authors present the complete guide to ANSI standard C language programming with practical examples.</div>
        </div>
        <div id="apex_desktop_newAccordionRow">
          <div id="corePriceDisplay_desktop_feature_div">
            <span class="a-price priceToPay">
              <span class="a-offscreen"> </span>
              <span aria-hidden="true">
                <span class="a-price-symbol">$</span>
                <span class="a-price-whole">58<span class="a-price-decimal">.</span></span>
                <span class="a-price-fraction">98</span>
              </span>
            </span>
          </div>
        </div>
      </body>
    </html>"#;

    let com_url = Url::parse("https://www.amazon.com/gp/product/0131103628?ref=ppx").unwrap();
    let com_meta = extract_metadata_from_html(com_html, &com_url);
    assert_eq!(com_meta.url, "https://www.amazon.com/dp/0131103628");
    assert_eq!(com_meta.site_name.as_deref(), Some("Amazon.com"));
    assert_eq!(com_meta.name.as_deref(), Some("C Programming Language, 2nd Edition"));
    assert_eq!(
        com_meta.image_url.as_deref(),
        Some("https://m.media-amazon.com/images/I/71bEFrADiUL._SL1500_.jpg")
    );
    assert_eq!(com_meta.price_cents, Some(5_898));
    assert_eq!(com_meta.currency.as_deref(), Some("USD"));
    assert!(
        com_meta
            .description
            .as_deref()
            .is_some_and(|d| d.contains("ANSI standard C language programming"))
    );
}

#[tokio::test]
async fn scraper_rejects_binary_content_type_oversized_redirect_and_userinfo_image() {
    let base = spawn_mock_store().await;
    let fetcher = HttpUrlMetadataFetcher::new(true).unwrap();

    let pdf_url = Url::parse(&format!("{base}/binary-file")).unwrap();
    let pdf_err = fetcher.fetch_metadata(&pdf_url).await.unwrap_err();
    assert!(
        matches!(pdf_err, DomainError::ValidationError(_)),
        "expected ValidationError for binary PDF, got {pdf_err:?}"
    );

    let huge_redir_url = Url::parse(&format!("{base}/oversized-redirect")).unwrap();
    let redir_err = fetcher.fetch_metadata(&huge_redir_url).await.unwrap_err();
    assert!(
        matches!(redir_err, DomainError::ExternalServiceError(_)),
        "expected ExternalServiceError for oversized Location, got {redir_err:?}"
    );

    let userinfo_img_url = Url::parse(&format!("{base}/userinfo-image")).unwrap();
    let meta = fetcher.fetch_metadata(&userinfo_img_url).await.unwrap();
    assert_eq!(meta.name.as_deref(), Some("Safe Title"));
    assert_eq!(meta.image_url, None);

    // Ensure remote Content-Type MIME is NOT reflected verbatim in the error message
    if let DomainError::ValidationError(msg) = pdf_err {
        assert!(
            !msg.contains("application/pdf"),
            "remote Content-Type should not be reflected verbatim: {msg}"
        );
    }
}

#[tokio::test]
async fn metadata_service_extracts_share_text_and_enforces_per_user_rate_limit() {
    use std::sync::Arc;
    use apresentforall::application::metadata_service::MetadataService;
    use apresentforall::domain::ids::UserId;

    let base = spawn_mock_store().await;
    let fetcher = Arc::new(HttpUrlMetadataFetcher::new(true).unwrap());
    let service = MetadataService::new(fetcher);
    let user = UserId::new("user-rate-limit-test");

    // Mobile share-sheet text with trailing period extracts cleanly
    let share_text = format!(
        "Echa un vistazo a este producto en Amazon: {base}/og-product."
    );
    let meta = service
        .extract_from_url_for_user(&user, &share_text)
        .await
        .unwrap();
    assert_eq!(meta.name.as_deref(), Some("Noise Cancelling Headphones"));

    // Embedded credentials rejected by domain validate_http_url
    let cred_err = service
        .extract_from_url_for_user(&user, "https://user:pass@shop.example.com/item")
        .await
        .unwrap_err();
    assert!(matches!(cred_err, DomainError::ValidationError(_)));

    // Per-user sliding window cap triggers DomainError::RateLimited (HTTP 429)
    let mut hit_rate_limit = false;
    for _ in 0..35 {
        match service
            .extract_from_url_for_user(&user, &format!("{base}/meta-fallback"))
            .await
        {
            Ok(_) => {}
            Err(DomainError::RateLimited(_)) => {
                hit_rate_limit = true;
                break;
            }
            Err(other) => panic!("unexpected error during rate limit test: {other:?}"),
        }
    }
    assert!(hit_rate_limit, "expected per-user rate limiter to return DomainError::RateLimited");
}
