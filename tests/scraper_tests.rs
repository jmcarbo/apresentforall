use axum::Router;
use axum::http::header;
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
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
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
    ] {
        let url = Url::parse(blocked).unwrap();
        let err = strict_fetcher.fetch_metadata(&url).await.unwrap_err();
        assert!(
            matches!(err, DomainError::ValidationError(_)),
            "expected SSRF ValidationError for {blocked}, got {err:?}"
        );
    }
}
