use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;
use url::Url;

use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalOperatorConfig, POLICY_VERSION,
};
use apresentforall::{build_app, build_app_runtime, run_storage_maintenance};

#[derive(Clone)]
struct MockIdpState {
    codes: Arc<Mutex<HashMap<String, (String, String)>>>, // code -> (code_challenge, user_key)
    tokens: Arc<Mutex<HashMap<String, String>>>,          // access_token -> user_key
}

async fn spawn_mock_google_idp() -> (String, MockIdpState) {
    let state = MockIdpState {
        codes: Arc::new(Mutex::new(HashMap::new())),
        tokens: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route(
            "/token",
            post(
                |State(idp): State<MockIdpState>, Form(params): Form<HashMap<String, String>>| async move {
                    let code = params.get("code").cloned().unwrap_or_default();
                    let verifier = params.get("code_verifier").cloned().unwrap_or_default();

                    let entry = idp.codes.lock().await.remove(&code);
                    let Some((expected_challenge, user_key)) = entry else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        );
                    };

                    // Verify RFC 7636 PKCE S256!
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    if computed != expected_challenge {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_pkce_verifier"})),
                        );
                    }

                    let access_token = format!("tok_{user_key}_{code}");
                    idp.tokens
                        .lock()
                        .await
                        .insert(access_token.clone(), user_key);
                    (
                        StatusCode::OK,
                        Json(json!({"access_token": access_token, "token_type": "Bearer"})),
                    )
                },
            ),
        )
        .route(
            "/userinfo",
            get(
                |State(idp): State<MockIdpState>, headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let token = auth.strip_prefix("Bearer ").unwrap_or("");
                    let user_key = idp.tokens.lock().await.get(token).cloned();
                    match user_key.as_deref() {
                        Some("alice") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-alice",
                                "email": "alice@example.com",
                                "name": "Alice Wonderland",
                                "picture": "https://img.example.com/alice.png"
                            })),
                        ),
                        Some("bob") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-bob",
                                "email": "bob@example.com",
                                "name": "Bob Builder",
                                "picture": "https://img.example.com/bob.png"
                            })),
                        ),
                        Some("carol") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-carol",
                                "email": "carol@example.com",
                                "name": "Carol Danvers",
                                "picture": "https://img.example.com/carol.png"
                            })),
                        ),
                        Some("dave") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-dave",
                                "email": "dave@example.com",
                                "name": "Dave Outsider",
                                "picture": null
                            })),
                        ),
                        _ => (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error": "invalid_token"})),
                        ),
                    }
                },
            ),
        )
        .route(
            "/product/coffee-grinder",
            get(|| async {
                Html(
                    r#"<html><head>
                    <meta property="og:title" content="Burr Coffee Grinder" />
                    <meta property="og:description" content="Conical steel burr grinder with 40 settings." />
                    <meta property="og:image" content="https://img.example.com/grinder.jpg" />
                    <meta property="og:site_name" content="BeanShop" />
                    <meta property="product:price:amount" content="149.99" />
                    <meta property="product:price:currency" content="EUR" />
                    </head><body></body></html>"#,
                )
            }),
        )
        .route(
            "/authorize",
            get(|Query(_q): Query<HashMap<String, String>>| async { StatusCode::OK }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        if let Some(rest) = s.strip_prefix(&format!("{name}=")) {
            let value = rest.split(';').next().unwrap_or("");
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    // Step 1: GET /auth/google -> 302 with PKCE challenge + HttpOnly state cookie
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FOUND);
    let set_cookie_raw = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie_raw.contains("HttpOnly"));
    assert!(set_cookie_raw.contains("SameSite=Lax"));

    let state_cookie =
        extract_cookie_value(resp.headers(), "apfa_oauth_state").expect("state cookie");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let auth_url = Url::parse(location).unwrap();
    let params: HashMap<_, _> = auth_url.query_pairs().into_owned().collect();

    assert_eq!(params.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let state = params.get("state").cloned().unwrap();
    let code_challenge = params.get("code_challenge").cloned().unwrap();
    assert_eq!(state, state_cookie);

    // Register authorization code in mock IdP
    let code = format!("code_{user_key}_{state}");
    idp.codes
        .lock()
        .await
        .insert(code.clone(), (code_challenge, user_key.to_owned()));

    // Step 2: Callback -> 302 to / + HttpOnly session cookie
    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/google/callback?code={code}&state={state}"))
                .header(header::COOKIE, format!("apfa_oauth_state={state_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    assert_eq!(
        cb_resp.headers().get(header::LOCATION).unwrap(),
        "/"
    );
    extract_cookie_value(cb_resp.headers(), "apfa_session").expect("session cookie")
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        builder = builder.header("x-requested-with", "fetch");
    }
    if let Some(sess) = session {
        builder = builder.header(header::COOKIE, format!("apfa_session={sess}"));
    }
    let req = if let Some(json_body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    (status, headers, text)
}

#[tokio::test]
async fn full_end_to_end_http_api_privacy_oauth_pkce_and_coordination() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(
        temp_static.path().join("index.html"),
        "<!doctype html><html><body>APFA SPA</body></html>",
    )
    .unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;

    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: true,
        fly_app_name: None,
        fly_region: None,
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        google_oauth: GoogleOAuthConfig {
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
        },
        legal: LegalOperatorConfig::default(),
    };

    let app = build_app(&config).unwrap();

    // 1. Health & security headers (including CSP and Cache-Control: no-store)
    let (status, headers, body) = send_json(&app, Method::GET, "/api/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({"status": "ok"}));
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        headers.get("referrer-policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        headers.get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()"
    );
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(csp.contains("style-src 'self'"));
    assert!(csp.contains("font-src 'self'"));
    assert!(!csp.contains("fonts.googleapis.com"));
    assert!(!csp.contains("fonts.gstatic.com"));
    // Dev/test mode (allow_private_scrape_urls = true) permits local http: mock images
    assert!(csp.contains("img-src 'self' https: http: data:"));

    // 2. Unauthenticated /api/me -> 401
    let (status, _, _) = send_json(&app, Method::GET, "/api/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3a. OAuth denial redirects cleanly to /?auth_error=oauth_denied (MINOR-8)
    let denied_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/google/callback?error=access_denied")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::FOUND);
    assert_eq!(
        denied_resp.headers().get(header::LOCATION).unwrap(),
        "/?auth_error=oauth_denied"
    );
    assert_eq!(
        denied_resp.headers().get("cache-control").unwrap(),
        "no-store"
    );

    // 3b. OAuth CSRF protection check: mismatched state cookie -> 401
    let csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/google/callback?code=fake&state=stateA")
                .header(header::COOKIE, "apfa_oauth_state=stateB")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Full PKCE S256 Google OAuth2 login for Alice, Bob, Carol, Dave
    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;
    let dave_sess = login_user(&app, &idp_state, "dave").await;

    let (status, _, me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    let me_json: Value = serde_json::from_str(&me_body).unwrap();
    assert_eq!(me_json["email"], "alice@example.com");
    assert_eq!(me_json["name"], "Alice Wonderland");

    // 4b. CSRF middleware negative tests (MAJOR-1)
    // Missing X-Requested-With on POST /api/groups -> 403 csrf_rejected
    let no_xrw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/groups")
                .header(header::COOKIE, format!("apfa_session={alice_sess}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"name": "Blocked"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_xrw.status(), StatusCode::FORBIDDEN);
    let no_xrw_body: Value = serde_json::from_slice(
        &no_xrw.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(no_xrw_body["error"], "csrf_rejected");

    // Cross-site Sec-Fetch-Site -> 403 csrf_rejected even with X-Requested-With
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/groups")
                .header(header::COOKIE, format!("apfa_session={alice_sess}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-requested-with", "fetch")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from(json!({"name": "Blocked"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // Mismatched Origin header -> 403 csrf_rejected
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/groups")
                .header(header::COOKIE, format!("apfa_session={alice_sess}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, "127.0.0.1:3000")
                .header(header::ORIGIN, "https://evil.example")
                .header("x-requested-with", "fetch")
                .body(Body::from(json!({"name": "Blocked"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // POST /auth/logout without X-Requested-With -> 403 csrf_rejected
    let logout_no_xrw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(header::COOKIE, format!("apfa_session={alice_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_no_xrw.status(), StatusCode::FORBIDDEN);

    // 5. Alice creates a group with description; Bob and Carol join (case-insensitive + idempotent)
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({
            "name": "Christmas 2026",
            "description": "Annual family gift exchange"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();
    assert_eq!(
        grp_json["group"]["description"],
        "Annual family gift exchange"
    );
    assert!(invite_code.starts_with("GIFT-"));

    // Verify description is returned in GET /api/groups list as well
    let (status, _, list_body) =
        send_json(&app, Method::GET, "/api/groups", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    let list_json: Value = serde_json::from_str(&list_body).unwrap();
    assert_eq!(
        list_json["groups"][0]["description"],
        "Annual family gift exchange"
    );

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({"invite_code": invite_code.to_lowercase()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Idempotent repeat join
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, joined_body) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&carol_sess),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let joined_json: Value = serde_json::from_str(&joined_body).unwrap();
    assert_eq!(joined_json["group"]["member_count"], 3);

    // Outsider Dave gets 403
    let (status, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&dave_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 6. URL metadata extraction
    let (status, _, ext_body) = send_json(
        &app,
        Method::POST,
        "/api/presents/extract-url",
        Some(&alice_sess),
        Some(json!({"url": format!("{idp_base}/product/coffee-grinder")})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ext_json: Value = serde_json::from_str(&ext_body).unwrap();
    assert_eq!(ext_json["name"], "Burr Coffee Grinder");
    assert_eq!(
        ext_json["description"],
        "Conical steel burr grinder with 40 settings."
    );
    assert_eq!(ext_json["site_name"], "BeanShop");

    // 7. Alice adds 2 presents
    let (status, _, p1_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Burr Coffee Grinder",
            "description": "Conical steel burr grinder",
            "url": format!("{idp_base}/product/coffee-grinder"),
            "image_url": "https://img.example.com/grinder.jpg"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p1_id = serde_json::from_str::<Value>(&p1_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, p2_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Wool Blanket",
            "description": "Warm plaid throw blanket",
            "url": "https://shop.example.com/blanket"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p2_id = serde_json::from_str::<Value>(&p2_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 8. Bob claims present #1; Carol cannot double-claim and sees Bob as claimer
    let (status, _, claim_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claim_json: Value = serde_json::from_str(&claim_body).unwrap();
    assert_eq!(claim_json["present"]["claimed_by_name"], "Bob Builder");
    assert_eq!(claim_json["present"]["claimed_by_me"], true);
    assert_eq!(claim_json["present"]["purchased"], false);

    let (status, _, dup_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_str::<Value>(&dup_body).unwrap()["error"],
        "already_claimed"
    );

    // Carol views others-wishlists -> sees Alice's p1 claimed by Bob, does NOT see Carol
    let (status, _, others_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/others-wishlists"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let others_json: Value = serde_json::from_str(&others_body).unwrap();
    let members = others_json["members"].as_array().unwrap();
    assert_eq!(members.len(), 2); // Alice and Bob, never Carol
    let alice_entry = members
        .iter()
        .find(|m| m["user"]["email"] == "alice@example.com")
        .unwrap();
    let p1_for_carol = alice_entry["presents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == p1_id)
        .unwrap();
    assert_eq!(p1_for_carol["claimed_by_name"], "Bob Builder");
    assert_eq!(p1_for_carol["claimed_by_me"], false);

    // 9. CRITICAL PRIVACY INVARIANT: Alice's wishlist NEVER contains any claim/buyer/purchased field!
    let (status, _, my_wish_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for forbidden in ["claimed", "purchased", "Bob", "buyer", "is_claimed"] {
        assert!(
            !my_wish_body.contains(forbidden),
            "LEAK! Alice's wishlist contained '{forbidden}': {my_wish_body}"
        );
    }

    // 10. ORACLE-RESISTANCE INVARIANT: Alice gets IDENTICAL 403 on claimed p1 and unclaimed p2!
    let (s_c1, _, b_c1) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    let (s_c2, _, b_c2) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p2_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(s_c1, StatusCode::FORBIDDEN);
    assert_eq!(s_c1, s_c2);
    assert_eq!(b_c1, b_c2);

    let (s_u1, _, b_u1) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    let (s_u2, _, b_u2) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p2_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(s_u1, StatusCode::FORBIDDEN);
    assert_eq!(s_u1, s_u2);
    assert_eq!(b_u1, b_u2);

    let (s_p1, _, b_p1) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/purchase"),
        Some(&alice_sess),
        Some(json!({"purchased": true})),
    )
    .await;
    let (s_p2, _, b_p2) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p2_id}/purchase"),
        Some(&alice_sess),
        Some(json!({"purchased": true})),
    )
    .await;
    assert_eq!(s_p1, StatusCode::FORBIDDEN);
    assert_eq!(s_p1, s_p2);
    assert_eq!(b_p1, b_p2);

    // 11. Bob marks purchased, sees it in my-buying; Alice edits p1 and stays blind while Bob's purchase persists
    let (status, _, purch_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/purchase"),
        Some(&bob_sess),
        Some(json!({"purchased": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&purch_body).unwrap()["present"]["purchased"],
        true
    );

    let (status, _, edit_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{p1_id}"),
        Some(&alice_sess),
        Some(json!({
            "name": "Burr Coffee Grinder (Matte Black)",
            "description": "Conical steel burr grinder in matte black",
            "url": format!("{idp_base}/product/coffee-grinder")
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!edit_body.contains("claimed"));
    assert!(!edit_body.contains("purchased"));

    let (status, _, buying_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-buying"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let buying_json: Value = serde_json::from_str(&buying_body).unwrap();
    assert_eq!(buying_json["presents"].as_array().unwrap().len(), 1);
    assert_eq!(
        buying_json["presents"][0]["name"],
        "Burr Coffee Grinder (Matte Black)"
    );
    assert_eq!(buying_json["presents"][0]["purchased"], true);

    // 12. Bob unclaims -> resets purchased; Carol claims; Alice deletes p2
    let (status, _, unclaim_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let unclaim_json: Value = serde_json::from_str(&unclaim_body).unwrap();
    assert!(unclaim_json["present"]["claimed_by_id"].is_null());
    assert_eq!(unclaim_json["present"]["purchased"], false);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p1_id}/claim"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p2_id}"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 13. Static SPA fallback serves index.html at /
    let (status, _, spa_body) = send_json(&app, Method::GET, "/", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(spa_body.contains("APFA SPA"));

    // 14. Logout invalidates session
    let (status, _, _) =
        send_json(&app, Method::POST, "/auth/logout", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) =
        send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn fly_deploy_info_returns_public_metadata_and_never_leaks_secrets() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(
        temp_static.path().join("index.html"),
        "<!doctype html><html><body>APFA SPA</body></html>",
    )
    .unwrap();

    let secret_client_id = "sensitive-google-client-id-12345";
    let secret_client_secret = "sensitive-google-client-secret-67890";

    // Case 1: Local defaults with OAuth configured
    let local_config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 3000,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: false,
        fly_app_name: None,
        fly_region: None,
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        google_oauth: GoogleOAuthConfig {
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
            token_url: "https://oauth2.googleapis.com/token".to_owned(),
            userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo".to_owned(),
            client_id: secret_client_id.to_owned(),
            client_secret: secret_client_secret.to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
        },
        legal: LegalOperatorConfig::default(),
    };

    let local_app = build_app(&local_config).unwrap();
    let (status, headers, raw_body) =
        send_json(&local_app, Method::GET, "/api/deploy/fly-info", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(headers.get("strict-transport-security").is_none());
    assert_eq!(
        headers.get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()"
    );
    // Production mode (allow_private_scrape_urls = false) MUST block plaintext http: images
    let prod_csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(prod_csp.contains("img-src 'self' https: data:"));
    assert!(!prod_csp.contains(" http:"));

    // Default placeholder legal config reports operator_configured = false and hosting_region = null
    let (info_status, _, default_info_body) =
        send_json(&local_app, Method::GET, "/api/compliance/info", None, None).await;
    assert_eq!(info_status, StatusCode::OK);
    let default_info: Value = serde_json::from_str(&default_info_body).unwrap();
    assert_eq!(default_info["operator_configured"], false);
    assert_eq!(default_info["operator"]["operator_configured"], false);
    assert!(default_info["hosting_region"].is_null());

    // Secret non-leakage invariant
    assert!(
        !raw_body.contains(secret_client_id),
        "LEAK! fly-info response contained client_id: {raw_body}"
    );
    assert!(
        !raw_body.contains(secret_client_secret),
        "LEAK! fly-info response contained client_secret: {raw_body}"
    );
    assert!(!raw_body.contains("12345"));
    assert!(!raw_body.contains("67890"));

    let payload: Value = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(payload["repo_url"], DEFAULT_DEPLOY_REPO_URL);
    assert_eq!(
        payload["workflow_url"],
        format!("{DEFAULT_DEPLOY_REPO_URL}/actions/workflows/fly-deploy.yml")
    );
    assert_eq!(payload["default_app_name"], "apresentforall");
    assert_eq!(payload["default_region"], "iad");
    assert_eq!(payload["volume_name"], "apfa_data");
    assert_eq!(payload["volume_mount"], "/data");
    assert_eq!(payload["health_path"], "/api/health");
    assert_eq!(payload["running_on_fly"], false);
    assert!(payload["fly_app_name"].is_null());
    assert_eq!(payload["oauth_configured"], true);

    let secrets = payload["required_secrets"].as_array().unwrap();
    assert_eq!(secrets.len(), 3);
    let secret_names: Vec<&str> = secrets
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        secret_names,
        vec!["FLY_API_TOKEN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"]
    );
    for secret in secrets {
        assert!(!secret["scope"].as_str().unwrap().trim().is_empty());
        assert!(!secret["description"].as_str().unwrap().trim().is_empty());
    }

    // Case 2: Running on Fly.io with custom repo URL, region, and OAuth not yet configured
    let fly_config = AppConfig {
        host: "0.0.0.0".to_owned(),
        port: 8080,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: false,
        fly_app_name: Some("family-gifts-prod".to_owned()),
        fly_region: Some("ams".to_owned()),
        cookie_secure: true,
        deploy_repo_url: "https://github.com/acme/family-gifts/".to_owned(),
        google_oauth: GoogleOAuthConfig {
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
            token_url: "https://oauth2.googleapis.com/token".to_owned(),
            userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo".to_owned(),
            client_id: String::new(),
            client_secret: String::new(),
            redirect_uri: "https://family-gifts-prod.fly.dev/auth/google/callback".to_owned(),
        },
        legal: LegalOperatorConfig::default(),
    };

    let fly_app = build_app(&fly_config).unwrap();
    let (status, fly_headers, fly_body) =
        send_json(&fly_app, Method::GET, "/api/deploy/fly-info", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fly_headers.get("strict-transport-security").unwrap(),
        "max-age=31536000; includeSubDomains"
    );
    let fly_payload: Value = serde_json::from_str(&fly_body).unwrap();
    assert_eq!(fly_payload["repo_url"], "https://github.com/acme/family-gifts");
    assert_eq!(
        fly_payload["workflow_url"],
        "https://github.com/acme/family-gifts/actions/workflows/fly-deploy.yml"
    );
    assert_eq!(fly_payload["default_app_name"], "family-gifts-prod");
    assert_eq!(fly_payload["default_region"], "ams");
    assert_eq!(fly_payload["running_on_fly"], true);
    assert_eq!(fly_payload["fly_app_name"], "family-gifts-prod");
    assert_eq!(fly_payload["oauth_configured"], false);
}

#[tokio::test]
async fn prices_budgets_optional_emails_children_and_subgroups_end_to_end() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(
        temp_static.path().join("index.html"),
        "<!doctype html><html><body>APFA SPA</body></html>",
    )
    .unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;

    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: true,
        fly_app_name: None,
        fly_region: None,
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        google_oauth: GoogleOAuthConfig {
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
        },
        legal: LegalOperatorConfig::default(),
    };

    let app = build_app(&config).unwrap();

    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;
    let dave_sess = login_user(&app, &idp_state, "dave").await;

    let (_, _, alice_me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, bob_me_body) = send_json(&app, Method::GET, "/api/me", Some(&bob_sess), None).await;
    let bob_id = serde_json::from_str::<Value>(&bob_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, carol_me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&carol_sess), None).await;
    let carol_id = serde_json::from_str::<Value>(&carol_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, dave_me_body) = send_json(&app, Method::GET, "/api/me", Some(&dave_sess), None).await;
    let dave_id = serde_json::from_str::<Value>(&dave_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Invalid currency rejected; valid USD currency accepted
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({"name": "Bad Currency", "currency": "JPY"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({
            "name": "Extended Family 2026",
            "description": "Parents, kids, and households",
            "currency": "usd"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();
    assert_eq!(grp_json["group"]["currency"], "USD");

    // Bob, Carol, Dave join
    for sess in [&bob_sess, &carol_sess, &dave_sess] {
        let (s, _, _) = send_json(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(sess),
            Some(json!({"invite_code": invite_code})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    // 2. Optional member contact emails: non-creator peer rejected (MINOR-6), creator & self allowed, invalid rejected
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/email"),
        Some(&carol_sess),
        Some(json!({"email": "hijack@evil.example"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, bad_email_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/email"),
        Some(&alice_sess),
        Some(json!({"email": "not-an-email"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<Value>(&bad_email_body).unwrap()["error"],
        "validation_error"
    );

    let (status, _, email_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/email"),
        Some(&alice_sess),
        Some(json!({"email": "  Bob.Gifts+2026@Family.ORG "})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let email_json: Value = serde_json::from_str(&email_body).unwrap();
    let bob_member = email_json["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_member["contact_email"], "bob.gifts+2026@family.org");

    // Clear with empty string -> null
    let (status, _, cleared_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/email"),
        Some(&bob_sess),
        Some(json!({"email": "   "})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cleared_json: Value = serde_json::from_str(&cleared_body).unwrap();
    let bob_member_after = cleared_json["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert!(bob_member_after["contact_email"].is_null());

    // 3. Subgroups CRUD & member assignment
    let (status, _, sg1_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_sess),
        Some(json!({
            "name": "Alice & Bob Household",
            "description": "Shared home gifts"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg1_id = serde_json::from_str::<Value>(&sg1_body).unwrap()["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(sg1_id.starts_with("sg_"));

    let (status, _, sg2_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&carol_sess),
        Some(json!({"name": "Temporary Crew"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg2_id = serde_json::from_str::<Value>(&sg2_body).unwrap()["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sg| sg["name"] == "Temporary Crew")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Update subgroup name & description (verifies /subgroups/{subgroup_id} doesn't collide with /subgroups/assign)
    let (status, _, sg2_upd_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/{sg2_id}"),
        Some(&carol_sess),
        Some(json!({"name": "Carol & Friends", "description": "Updated desc"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sg2_upd_json: Value = serde_json::from_str(&sg2_upd_body).unwrap();
    assert!(
        sg2_upd_json["group"]["subgroups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|sg| sg["id"] == sg2_id && sg["name"] == "Carol & Friends")
    );

    // Assign Alice (self) and Bob (self) to sg1
    for (sess, uid) in [(&alice_sess, &alice_id), (&bob_sess, &bob_id)] {
        let (s, _, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_id}/subgroups/assign"),
            Some(sess),
            Some(json!({
                "target_kind": "account_user",
                "target_id": uid,
                "subgroup_id": sg1_id
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    // 4. Managed persons (non-login children) CRUD
    let (status, _, mp_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({
            "name": "Little Leo",
            "email": "leo.parent@example.com",
            "notes": "Age 6, loves dinosaurs",
            "subgroup_id": sg1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mp_json: Value = serde_json::from_str(&mp_body).unwrap();
    let leo_id = mp_json["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(leo_id.starts_with("mp_"));
    assert_eq!(
        mp_json["group"]["managed_persons"][0]["subgroup_name"],
        "Alice & Bob Household"
    );

    // Update managed person
    let (status, _, mp_upd_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{leo_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Leo (Age 7)",
            "email": "",
            "notes": "Loves Lego & dinosaurs",
            "subgroup_id": sg1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mp_upd_json: Value = serde_json::from_str(&mp_upd_body).unwrap();
    assert_eq!(mp_upd_json["group"]["managed_persons"][0]["name"], "Leo (Age 7)");
    assert!(mp_upd_json["group"]["managed_persons"][0]["email"].is_null());

    // 5. URL metadata extraction includes price_cents & currency
    let (status, _, ext_body) = send_json(
        &app,
        Method::POST,
        "/api/presents/extract-url",
        Some(&alice_sess),
        Some(json!({"url": format!("{idp_base}/product/coffee-grinder")})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ext_json: Value = serde_json::from_str(&ext_body).unwrap();
    assert_eq!(ext_json["price_cents"], 14_999);
    assert_eq!(ext_json["currency"], "EUR");

    // 6. Presents with prices & targets
    // Reject negative price -> 400
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Negative Price",
            "description": "Invalid",
            "url": "https://shop.example.com/bad",
            "price_cents": -100
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Reject creating AccountUser present for ANOTHER user -> 403
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Sneaky Gift",
            "description": "Not allowed",
            "url": "https://shop.example.com/sneaky",
            "target": {"kind": "account_user", "id": bob_id}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Alice adds 2 shared presents targeting Subgroup(sg1): p_sg_claimed ($120) and p_sg_unclaimed ($60)
    let (status, _, p_sg1_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Robot Vacuum",
            "description": "Shared apartment cleaning robot",
            "url": "https://shop.example.com/vacuum",
            "price_cents": 12_000,
            "target": {"kind": "subgroup", "id": sg1_id}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_sg1_id = serde_json::from_str::<Value>(&p_sg1_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, p_sg2_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Board Game Collection",
            "description": "Cooperative board games",
            "url": "https://shop.example.com/games",
            "price_cents": 6_000,
            "target": {"kind": "subgroup", "id": sg1_id}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_sg2_id = serde_json::from_str::<Value>(&p_sg2_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Carol adds a present for non-login child Leo ($45)
    let (status, _, p_leo_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&carol_sess),
        Some(json!({
            "name": "Dinosaur Lego Set",
            "description": "T-Rex skeleton kit",
            "url": "https://shop.example.com/dino",
            "price_cents": 4_500,
            "target": {"kind": "managed_person", "id": leo_id}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_leo_id = serde_json::from_str::<Value>(&p_leo_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Dave (unassigned) adds an unpriced present and a $30 present
    let (status, _, p_dave1_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&dave_sess),
        Some(json!({
            "name": "Trail Running Socks",
            "description": "Merino wool socks",
            "url": "https://shop.example.com/socks",
            "price_cents": 3_000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_dave1_id = serde_json::from_str::<Value>(&p_dave1_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, p_dave2_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&dave_sess),
        Some(json!({
            "name": "Surprise Coffee Beans",
            "description": "Local roaster choice",
            "url": "https://shop.example.com/beans"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_dave2_id = serde_json::from_str::<Value>(&p_dave2_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 7. Carol claims p_sg1 ($120, marks purchased), p_leo ($45, not purchased), p_dave1 ($30, purchased), p_dave2 (unpriced)
    for pid in [&p_sg1_id, &p_leo_id, &p_dave1_id, &p_dave2_id] {
        let (s, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/claim"),
            Some(&carol_sess),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    for pid in [&p_sg1_id, &p_dave1_id] {
        let (s, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/purchase"),
            Some(&carol_sess),
            Some(json!({"purchased": true})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    // 8. SUBGROUP SURPRISE SHIELD & ORACLE RESISTANCE FOR BOB (co-member of sg1 who didn't even create p_sg1!)
    // Bob's others-wishlists MUST NOT contain sg1, MUST contain Leo (managed person)!
    let (status, _, bob_others_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/others-wishlists"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bob_others: Value = serde_json::from_str(&bob_others_body).unwrap();
    assert_eq!(bob_others["currency"], "USD");
    assert!(
        !bob_others["subgroups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["subgroup"]["id"] == sg1_id),
        "LEAK! Bob must NEVER see his own subgroup in others-wishlists"
    );
    let leo_wishlist = bob_others["managed_persons"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mp| mp["person"]["id"] == leo_id)
        .expect("managed person visible to all members");
    assert_eq!(
        leo_wishlist["presents"][0]["claimed_by_name"],
        "Carol Danvers"
    );

    // Bob's my-wishlist includes sg1 presents strictly BLIND (zero buyer/claim/purchase info!)
    let (status, _, bob_my_wish_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for forbidden in ["claimed", "purchased", "Carol", "buyer", "is_claimed"] {
        assert!(
            !bob_my_wish_body.contains(forbidden),
            "LEAK! Bob's subgroup wishlist contained '{forbidden}': {bob_my_wish_body}"
        );
    }
    let bob_my_wish: Value = serde_json::from_str(&bob_my_wish_body).unwrap();
    assert_eq!(bob_my_wish["my_subgroup"]["id"], sg1_id);
    assert_eq!(bob_my_wish["subgroup_presents"].as_array().unwrap().len(), 2);

    // Bob gets IDENTICAL 403 on claimed p_sg1 and unclaimed p_sg2 (zero oracle leakage!)
    let (sc1, _, bc1) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_sg1_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    let (sc2, _, bc2) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_sg2_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(sc1, StatusCode::FORBIDDEN);
    assert_eq!(sc1, sc2);
    assert_eq!(bc1, bc2);

    // Bob (subgroup co-member) edits p_sg1 -> strictly blind response, Carol's claim & purchase persist!
    let (status, _, bob_edit_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{p_sg1_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Robot Vacuum Pro",
            "description": "Shared apartment cleaning robot with mop",
            "url": "https://shop.example.com/vacuum-pro",
            "price_cents": 12_000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!bob_edit_body.contains("claimed"));
    assert!(!bob_edit_body.contains("purchased"));

    // 9a. BLOCKER-2 ORACLE RESISTANCE: Alice (inside sg1) attempting to pull Carol (who claimed sg1's gift)
    // AND Dave (who did NOT claim sg1's gift) into sg1 MUST receive IDENTICAL 403 self_action_forbidden!
    let (s_pull_carol, _, b_pull_carol) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice_sess),
        Some(json!({
            "target_kind": "account_user",
            "target_id": carol_id,
            "subgroup_id": sg1_id
        })),
    )
    .await;
    let (s_pull_dave, _, b_pull_dave) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice_sess),
        Some(json!({
            "target_kind": "account_user",
            "target_id": dave_id,
            "subgroup_id": sg1_id
        })),
    )
    .await;
    assert_eq!(s_pull_carol, StatusCode::FORBIDDEN);
    assert_eq!(s_pull_carol, s_pull_dave);
    assert_eq!(b_pull_carol, b_pull_dave);
    assert_eq!(
        serde_json::from_str::<Value>(&b_pull_carol).unwrap()["error"],
        "self_action_forbidden"
    );

    // 9b. ANTI-SELF-CLAIM SUBGROUP ASSIGNMENT CONFLICT (409 Conflict!)
    // Carol (self) currently holds a claim on p_sg1 targeting sg1 -> self-assigning into sg1 MUST FAIL 409!
    let (status, _, conflict_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&carol_sess),
        Some(json!({
            "target_kind": "account_user",
            "target_id": carol_id,
            "subgroup_id": sg1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_str::<Value>(&conflict_body).unwrap()["error"],
        "conflict"
    );

    // 10. PRIVATE BUDGETS (GET/PUT /my-budget) + PARTITION SUM INVARIANT + ISOLATION
    // Reject unknown subgroup ID -> 400
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&carol_sess),
        Some(json!({
            "total_budget_cents": 25_000,
            "subgroup_budgets": {"sg_nonexistent": 10_000}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Carol sets total budget $200 (20_000 cents), sg1 budget $150 (15_000 cents), sg2 budget $50 (5_000 cents)
    // Carol's committed spend: sg1 = $120 (vacuum) + $45 (Leo in sg1) = $165 (16_500 -> OVER $150!)
    //                          sg2 = $0 (UNDER $50)
    //                          unassigned = $30 (Dave socks) + unpriced (Dave beans)
    //                          total = $195 (19_500 -> 97.5% of $200 -> NEAR!)
    //                          purchased = $120 + $30 = $150 (15_000)
    let (status, _, budget_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&carol_sess),
        Some(json!({
            "total_budget_cents": 20_000,
            "subgroup_budgets": {
                sg1_id.clone(): 15_000,
                sg2_id.clone(): 5_000
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let b: Value = serde_json::from_str::<Value>(&budget_body).unwrap()["budget"].clone();
    assert_eq!(b["currency"], "USD");
    assert_eq!(b["total_budget_cents"], 20_000);
    assert_eq!(b["total_committed_cents"], 19_500);
    assert_eq!(b["total_purchased_cents"], 15_000);
    assert_eq!(b["total_remaining_cents"], 500);
    assert_eq!(b["total_status"], "near");
    assert_eq!(b["total_item_count"], 4);
    assert_eq!(b["unpriced_item_count"], 1);

    let sg1_bucket = b["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["subgroup_id"] == sg1_id)
        .unwrap();
    assert_eq!(sg1_bucket["committed_cents"], 16_500);
    assert_eq!(sg1_bucket["purchased_cents"], 12_000);
    assert_eq!(sg1_bucket["remaining_cents"], -1_500);
    assert_eq!(sg1_bucket["status"], "over");

    let sg2_bucket = b["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["subgroup_id"] == sg2_id)
        .unwrap();
    assert_eq!(sg2_bucket["committed_cents"], 0);
    assert_eq!(sg2_bucket["status"], "under");

    assert_eq!(b["unassigned"]["committed_cents"], 3_000);
    assert_eq!(b["unassigned"]["purchased_cents"], 3_000);
    assert_eq!(b["unassigned"]["item_count"], 2);
    assert_eq!(b["unassigned"]["unpriced_item_count"], 1);

    // Budget privacy: Alice's GET /my-budget NEVER sees Carol's budget or spend!
    let (status, _, alice_budget_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ab: Value = serde_json::from_str::<Value>(&alice_budget_body).unwrap()["budget"].clone();
    assert!(ab["total_budget_cents"].is_null());
    assert_eq!(ab["total_committed_cents"], 0);
    assert_eq!(ab["total_purchased_cents"], 0);
    assert_eq!(ab["total_status"], "unbudgeted");

    // 11. Carol unclaims p_sg1 -> now Carol self-assigning into sg1 succeeds!
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p_sg1_id}/claim"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&carol_sess),
        Some(json!({
            "target_kind": "account_user",
            "target_id": carol_id,
            "subgroup_id": sg1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify Carol's nested budget file exists on disk with both sg1_id and sg2_id keys BEFORE delete
    let carol_budget_path = temp_data
        .path()
        .join("budgets")
        .join(&group_id)
        .join(format!("{carol_id}.json"));
    assert!(
        carol_budget_path.exists(),
        "expected nested budget file at {}",
        carol_budget_path.display()
    );
    let budget_disk_before: Value =
        serde_json::from_str(&std::fs::read_to_string(&carol_budget_path).unwrap()).unwrap();
    assert_eq!(budget_disk_before["subgroup_budgets"][&sg1_id], 15_000);
    assert_eq!(budget_disk_before["subgroup_budgets"][&sg2_id], 5_000);

    // 12. Deleting managed person deletes Leo's presents cleanly; deleting subgroup unassigns members,
    // deletes subgroup presents, AND purges dangling subgroup_budgets key from disk (MAJOR-1)!
    let (status, _, del_mp_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/managed-persons/{leo_id}"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        serde_json::from_str::<Value>(&del_mp_body).unwrap()["group"]["managed_persons"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (status, _, del_sg_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/subgroups/{sg1_id}"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let del_sg_json: Value = serde_json::from_str(&del_sg_body).unwrap();
    assert!(
        !del_sg_json["group"]["subgroups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == sg1_id)
    );
    // Verify sg1_id key was purged from Carol's persisted budget file on disk while sg2_id remains!
    let budget_disk_after: Value =
        serde_json::from_str(&std::fs::read_to_string(&carol_budget_path).unwrap()).unwrap();
    assert!(
        budget_disk_after["subgroup_budgets"]
            .get(&sg1_id)
            .is_none(),
        "dangling subgroup_budgets key '{sg1_id}' must be purged on disk"
    );
    assert_eq!(budget_disk_after["subgroup_budgets"][&sg2_id], 5_000);
    assert_eq!(budget_disk_after["total_budget_cents"], 20_000);

    // All members previously in sg1 now have subgroup_id == null
    for member in del_sg_json["group"]["members"].as_array().unwrap() {
        assert!(member["subgroup_id"].is_null());
    }
    // Carol's my-buying no longer contains Leo's deleted present (only Dave's 2 presents remain)
    let (status, _, buying_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-buying"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let buying_json: Value = serde_json::from_str(&buying_after).unwrap();
    assert_eq!(buying_json["currency"], "USD");
    assert_eq!(buying_json["presents"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn compliance_info_gpc_consent_minor_safeguards_gdpr_export_and_erasure_end_to_end() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(
        temp_static.path().join("index.html"),
        "<!doctype html><html><body>APFA SPA</body></html>",
    )
    .unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;

    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: true,
        fly_app_name: Some("test-gifts".to_owned()),
        fly_region: Some("mad".to_owned()),
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        google_oauth: GoogleOAuthConfig {
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
        },
        legal: LegalOperatorConfig {
            operator_name: "Test Gift Circle Association".to_owned(),
            operator_address: "Carrer de la Pau 10, Barcelona, Spain".to_owned(),
            contact_email: "privacy@testcircle.example".to_owned(),
            dpo_email: Some("dpo@testcircle.example".to_owned()),
            jurisdiction: "EU/EEA (GDPR)".to_owned(),
        },
    };

    let app = build_app(&config).unwrap();

    // 1. GET /api/compliance/info with Sec-GPC: 1 and Accept-Language: es-ES,es;q=0.9
    let info_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/compliance/info")
                .header("sec-gpc", "1")
                .header(header::ACCEPT_LANGUAGE, "es-ES,es;q=0.9,en;q=0.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);
    let vary = info_resp
        .headers()
        .get(header::VARY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(vary.contains("Accept-Language"));
    assert!(vary.contains("Sec-GPC"));
    let info_body = info_resp.into_body().collect().await.unwrap().to_bytes();
    let info_json: Value = serde_json::from_slice(&info_body).unwrap();
    assert_eq!(info_json["policy_version"], POLICY_VERSION);
    assert_eq!(info_json["suggested_locale"], "es");
    assert_eq!(info_json["gpc_detected"], true);
    assert_eq!(info_json["supported_locales"], json!(["en", "es", "ca", "fr", "de", "ar"]));
    assert_eq!(info_json["operator"]["name"], "Test Gift Circle Association");
    assert_eq!(
        info_json["operator"]["address"],
        "Carrer de la Pau 10, Barcelona, Spain"
    );
    assert_eq!(info_json["operator"]["contact_email"], "privacy@testcircle.example");
    assert_eq!(info_json["operator"]["dpo_email"], "dpo@testcircle.example");
    assert_eq!(info_json["operator"]["jurisdiction"], "EU/EEA (GDPR)");
    assert_eq!(info_json["hosting_region"], "mad");
    assert_eq!(info_json["operator"]["hosting_region"], "mad");
    assert_eq!(info_json["operator_configured"], true);
    assert_eq!(info_json["operator"]["operator_configured"], true);
    let cookies = info_json["cookies"].as_array().unwrap();
    assert_eq!(cookies.len(), 3);

    // 2. Unauthenticated visitor consent: CSRF protected, honors Sec-GPC, sets apfa_consent cookie
    let csrf_fail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/consent")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"preferences": true, "external_media": true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_fail_resp.status(), StatusCode::FORBIDDEN);

    let visitor_gpc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/consent")
                .header("x-requested-with", "fetch")
                .header("sec-gpc", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "preferences": true,
                        "external_media": true,
                        "locale": "ca-ES"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(visitor_gpc_resp.status(), StatusCode::OK);
    let set_cookie_raw = visitor_gpc_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie_raw.contains("apfa_consent="));
    assert!(set_cookie_raw.contains("SameSite=Lax"));
    assert!(set_cookie_raw.contains("Max-Age=15552000"));
    let visitor_consent_cookie =
        extract_cookie_value(visitor_gpc_resp.headers(), "apfa_consent").expect("consent cookie");
    let visitor_gpc_body = visitor_gpc_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let visitor_gpc_json: Value = serde_json::from_slice(&visitor_gpc_body).unwrap();
    assert_eq!(visitor_gpc_json["consent"]["essential"], true);
    assert_eq!(visitor_gpc_json["consent"]["preferences"], false);
    assert_eq!(visitor_gpc_json["consent"]["external_media"], false);
    assert_eq!(visitor_gpc_json["consent"]["gpc_honored"], true);
    assert_eq!(visitor_gpc_json["consent"]["locale"], "ca");

    // GET /api/compliance/consent reads visitor cookie back
    let visitor_get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/compliance/consent")
                .header("sec-gpc", "1")
                .header(header::COOKIE, format!("apfa_consent={visitor_consent_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(visitor_get_resp.status(), StatusCode::OK);
    let visitor_get_json: Value = serde_json::from_slice(
        &visitor_get_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(visitor_get_json["gpc_detected"], true);
    assert_eq!(visitor_get_json["consent"]["locale"], "ca");
    assert_eq!(visitor_get_json["consent"]["gpc_honored"], true);

    // 2b. Expired (>180 days) and stale policy_version visitor cookies MUST yield consent: null
    let stale_policy_cookie = URL_SAFE_NO_PAD.encode(
        json!({
            "policy_version": "2020-01-01",
            "essential": true,
            "preferences": true,
            "external_media": false,
            "gpc_honored": false,
            "locale": "en",
            "recorded_at": chrono::Utc::now().to_rfc3339()
        })
        .to_string(),
    );
    let stale_cookie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/compliance/consent")
                .header(header::COOKIE, format!("apfa_consent={stale_policy_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_cookie_resp.status(), StatusCode::OK);
    let stale_cookie_json: Value = serde_json::from_slice(
        &stale_cookie_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert!(
        stale_cookie_json["consent"].is_null(),
        "stale policy_version cookie must return consent: null"
    );

    let expired_cookie = URL_SAFE_NO_PAD.encode(
        json!({
            "policy_version": POLICY_VERSION,
            "essential": true,
            "preferences": true,
            "external_media": false,
            "gpc_honored": false,
            "locale": "en",
            "recorded_at": (chrono::Utc::now() - chrono::Duration::days(181)).to_rfc3339()
        })
        .to_string(),
    );
    let expired_cookie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/compliance/consent")
                .header(header::COOKIE, format!("apfa_consent={expired_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_cookie_resp.status(), StatusCode::OK);
    let expired_cookie_json: Value = serde_json::from_slice(
        &expired_cookie_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert!(
        expired_cookie_json["consent"].is_null(),
        "consent cookie older than 180 days must return consent: null"
    );

    // 3. Log in Alice, Bob, and Carol
    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;

    let (_, _, alice_me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, bob_me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&bob_sess), None).await;
    let bob_id = serde_json::from_str::<Value>(&bob_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Authenticated consent persists to data/consents/<alice_id>.json
    let (status, _, auth_consent_body) = send_json(
        &app,
        Method::POST,
        "/api/compliance/consent",
        Some(&alice_sess),
        Some(json!({
            "preferences": true,
            "external_media": true,
            "locale": "es",
            "explicit_user_choice": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_consent_json: Value = serde_json::from_str(&auth_consent_body).unwrap();
    assert_eq!(auth_consent_json["consent"]["preferences"], true);
    assert_eq!(auth_consent_json["consent"]["external_media"], true);
    assert_eq!(auth_consent_json["consent"]["locale"], "es");

    let alice_consent_file = temp_data
        .path()
        .join("consents")
        .join(format!("{alice_id}.json"));
    assert!(alice_consent_file.exists());

    // Authenticated GET /api/compliance/consent reads directly from FileConsentRepository (no apfa_consent cookie sent)
    let (status, _, get_auth_consent_body) = send_json(
        &app,
        Method::GET,
        "/api/compliance/consent",
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let get_auth_consent_json: Value = serde_json::from_str(&get_auth_consent_body).unwrap();
    assert_eq!(get_auth_consent_json["consent"]["preferences"], true);
    assert_eq!(get_auth_consent_json["consent"]["locale"], "es");

    // 4. Create group, join Bob & Carol, create subgroup for Alice
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({"name": "Compliance Family", "currency": "EUR"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&carol_sess),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. COPPA / GDPR Art. 8 Minor Safeguards on managed persons
    // 5a. Minor without guardian confirmation -> 400
    let (status, _, err_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({
            "name": "Little Leo",
            "is_minor": true,
            "guardian_confirmed": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {err_body}");

    // 5b. Minor with email (even with guardian confirmation) -> 400
    let (status, _, err_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({
            "name": "Little Leo",
            "email": "leo@example.com",
            "is_minor": true,
            "guardian_confirmed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {err_body}");

    // 5c. Minor with guardian confirmation and NO email -> 201 Created!
    let (status, _, mp_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({
            "name": "Little Leo",
            "notes": "Loves dinosaurs",
            "is_minor": true,
            "guardian_confirmed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {mp_body}");
    let mp_json: Value = serde_json::from_str(&mp_body).unwrap();
    let leo = &mp_json["group"]["managed_persons"][0];
    let leo_id = leo["id"].as_str().unwrap().to_owned();
    assert_eq!(leo["is_minor"], true);
    assert_eq!(leo["guardian_confirmed"], true);
    assert!(leo["email"].is_null());

    // 5d. Update minor to add email -> 400
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{leo_id}"),
        Some(&alice_sess),
        Some(json!({
            "name": "Little Leo",
            "email": "leo@example.com",
            "is_minor": true,
            "guardian_confirmed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 6. Set up Alice's subgroup, personal wish, own-subgroup shared wish, Bob's wish claimed by Alice, and Alice's private budget
    let (status, _, sg_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_sess),
        Some(json!({"name": "Alice Household"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_id = serde_json::from_str::<Value>(&sg_body).unwrap()["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice_sess),
        Some(json!({
            "target_kind": "account_user",
            "target_id": alice_id,
            "subgroup_id": sg_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Alice sets a custom contact email for this circle (must appear in GDPR export group_memberships!)
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{alice_id}/email"),
        Some(&alice_sess),
        Some(json!({"email": "alice-gifts@example.com"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Alice personal wish -> claimed & purchased by Bob!
    let (status, _, alice_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Secret Telescope",
            "description": "Stargazing refractor",
            "url": "https://shop.example.com/telescope",
            "price_cents": 19_900
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice_wish_id = serde_json::from_str::<Value>(&alice_wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice own-subgroup shared wish -> claimed & purchased by Bob!
    let (status, _, sg_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Household Espresso Grinder",
            "description": "Shared kitchen wish",
            "url": "https://shop.example.com/grinder",
            "price_cents": 15_000,
            "target_kind": "subgroup",
            "target_id": sg_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_wish_id = serde_json::from_str::<Value>(&sg_wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Bob claims & purchases BOTH of Alice's wishes
    for pid in [&alice_wish_id, &sg_wish_id] {
        let (status, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/claim"),
            Some(&bob_sess),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/purchase"),
            Some(&bob_sess),
            Some(json!({"purchased": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Bob adds a wish; Alice claims & marks it purchased
    let (status, _, bob_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        Some(json!({
            "name": "Bob's Mechanical Keyboard",
            "description": "Tactile switches",
            "url": "https://shop.example.com/keyboard",
            "price_cents": 12_000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bob_wish_id = serde_json::from_str::<Value>(&bob_wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_wish_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_wish_id}/purchase"),
        Some(&alice_sess),
        Some(json!({"purchased": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Alice saves a private budget
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&alice_sess),
        Some(json!({
            "total_budget_cents": 30_000,
            "subgroup_budgets": {}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 7. GET /api/me/data-export (GDPR Art. 15 & 20 + Art. 15(4) Surprise Shield!)
    let (status, _, _) = send_json(&app, Method::GET, "/api/me/data-export", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, export_headers, export_body) = send_json(
        &app,
        Method::GET,
        "/api/me/data-export",
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        export_headers.get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"apresentforall-my-data.json\""
    );
    assert_eq!(export_headers.get(header::CACHE_CONTROL).unwrap(), "no-store");

    let export_json: Value = serde_json::from_str(&export_body).unwrap();
    assert_eq!(export_json["policy_version"], POLICY_VERSION);
    assert_eq!(export_json["profile"]["id"], alice_id);
    assert_eq!(export_json["profile"]["email"], "alice@example.com");
    assert_eq!(export_json["consent"]["locale"], "es");
    assert_eq!(export_json["groups"].as_array().unwrap().len(), 1);

    // MAJOR-1: Enriched group_memberships and safe active_sessions (ZERO raw session token!)
    let memberships = export_json["group_memberships"].as_array().unwrap();
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0]["group_id"], group_id);
    assert_eq!(memberships[0]["group_name"], "Compliance Family");
    assert_eq!(memberships[0]["currency"], "EUR");
    assert_eq!(memberships[0]["my_contact_email"], "alice-gifts@example.com");
    assert_eq!(memberships[0]["my_subgroup_id"], sg_id);
    assert_eq!(memberships[0]["my_subgroup_name"], "Alice Household");
    assert_eq!(memberships[0]["is_creator"], true);

    let active_sessions = export_json["active_sessions"].as_array().unwrap();
    assert_eq!(active_sessions.len(), 1);
    assert!(active_sessions[0]["created_at"].is_string());
    assert!(active_sessions[0]["expires_at"].is_string());
    assert!(active_sessions[0].get("id").is_none());
    assert!(active_sessions[0].get("session_id").is_none());
    assert!(
        !export_body.contains(&alice_sess),
        "SECURITY LEAK: raw session bearer token MUST NEVER appear in data export!"
    );

    assert_eq!(export_json["my_buying_commitments"].as_array().unwrap().len(), 1);
    assert_eq!(
        export_json["my_buying_commitments"][0]["id"],
        bob_wish_id
    );
    assert_eq!(export_json["my_private_budgets"].as_array().unwrap().len(), 1);
    assert_eq!(
        export_json["my_private_budgets"][0]["total_budget_cents"],
        30_000
    );
    assert_eq!(
        export_json["managed_persons_created_by_me"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(export_json["managed_persons_created_by_me"][0]["id"], leo_id);

    // CRITICAL PRIVACY INVARIANT: Both personal AND own-subgroup wishes MUST be strictly blind!
    let my_wishes = export_json["my_wishes"].as_array().unwrap();
    assert_eq!(
        my_wishes.len(),
        2,
        "export must include both personal wish and own-subgroup shared wish"
    );
    let my_wishes_serialized = serde_json::to_string(my_wishes).unwrap();
    for forbidden_key in [
        "claimed_by",
        "claimed_by_id",
        "claimed_by_name",
        "claimed_by_me",
        "claimed_at",
        "is_claimed",
        "purchased",
        "is_purchased",
    ] {
        for wish in my_wishes {
            assert!(
                wish.get(forbidden_key).is_none(),
                "PRIVACY LEAK: forbidden key '{forbidden_key}' found in data-export my_wishes: {wish}"
            );
        }
    }
    assert!(
        !my_wishes_serialized.contains(&bob_id),
        "PRIVACY LEAK: buyer id '{bob_id}' appeared in my_wishes: {my_wishes_serialized}"
    );
    assert!(
        !my_wishes_serialized.contains("Bob Builder"),
        "PRIVACY LEAK: buyer name appeared in my_wishes: {my_wishes_serialized}"
    );

    // 8. DELETE /api/me/account (GDPR Art. 17 right to erasure)
    // 8a. Unauthenticated -> 401
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        "/api/me/account",
        None,
        Some(json!({"confirm": "DELETE"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 8b. Wrong confirm string -> 400
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        "/api/me/account",
        Some(&alice_sess),
        Some(json!({"confirm": "delete"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 8c. Valid confirm: "DELETE" -> 200 OK
    let (status, erase_headers, erase_body) = send_json(
        &app,
        Method::DELETE,
        "/api/me/account",
        Some(&alice_sess),
        Some(json!({"confirm": "DELETE"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {erase_body}");
    let erase_json: Value = serde_json::from_str(&erase_body).unwrap();
    assert_eq!(erase_json["erased"]["released_claims"], 1);
    assert_eq!(erase_json["erased"]["deleted_presents"], 1);
    assert_eq!(erase_json["erased"]["removed_from_groups"], 1);
    assert_eq!(erase_json["erased"]["deleted_budgets"], 1);
    assert_eq!(erase_json["erased"]["deleted_sessions"], 1);
    assert_eq!(erase_json["erased"]["deleted_consents"], 1);

    // Verify both apfa_session and apfa_consent cookies are cleared with Max-Age=0
    let set_cookies: Vec<&str> = erase_headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("apfa_session=;") && c.contains("Max-Age=0")),
        "expected apfa_session clear cookie in {set_cookies:?}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("apfa_consent=;") && c.contains("Max-Age=0")),
        "expected apfa_consent clear cookie in {set_cookies:?}"
    );

    // Verify files deleted on disk
    assert!(!temp_data.path().join("users").join(format!("{alice_id}.json")).exists());
    assert!(!alice_consent_file.exists());
    assert!(
        !temp_data
            .path()
            .join("budgets")
            .join(&group_id)
            .join(format!("{alice_id}.json"))
            .exists()
    );
    assert!(
        !temp_data
            .path()
            .join("presents")
            .join(format!("{alice_wish_id}.json"))
            .exists()
    );

    // Old Alice session cookie now returns 401
    let (status, _, _) = send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Carol can IMMEDIATELY claim Bob's present (Alice's claim was cleanly released!)
    let (status, _, carol_claim_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_wish_id}/claim"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {carol_claim_body}");
    let carol_claim_json: Value = serde_json::from_str(&carol_claim_body).unwrap();
    assert_eq!(carol_claim_json["present"]["claimed_by_me"], true);
    assert_eq!(carol_claim_json["present"]["purchased"], false);

    // Group detail no longer includes Alice in members
    let (status, _, grp_after_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grp_after_json: Value = serde_json::from_str(&grp_after_body).unwrap();
    let members = grp_after_json["group"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert!(!members.iter().any(|m| m["id"] == alice_id));

    // MAJOR-2: Verify organizer/creator ownership transferred away from erased Alice
    // and ZERO erased Alice UserId remains in the persisted group JSON or surviving subgroup present JSON!
    assert_eq!(grp_after_json["group"]["created_by"], bob_id);
    let group_disk_raw =
        std::fs::read_to_string(temp_data.path().join("groups").join(format!("{group_id}.json")))
            .unwrap();
    assert!(
        !group_disk_raw.contains(&alice_id),
        "erased UserId '{alice_id}' must not persist in group JSON: {group_disk_raw}"
    );
    let sg_present_disk_raw = std::fs::read_to_string(
        temp_data
            .path()
            .join("presents")
            .join(format!("{sg_wish_id}.json")),
    )
    .unwrap();
    let sg_present_disk: Value = serde_json::from_str(&sg_present_disk_raw).unwrap();
    assert!(sg_present_disk["created_by"].is_null());
    assert!(
        !sg_present_disk_raw.contains(&alice_id),
        "erased UserId '{alice_id}' must be scrubbed from surviving subgroup present: {sg_present_disk_raw}"
    );

    // 9. MAJOR-2 (Part B): Last member erasing account garbage-collects empty group, minors, presents, & budgets!
    let dave_sess = login_user(&app, &idp_state, "dave").await;
    let (_, _, dave_me_body) =
        send_json(&app, Method::GET, "/api/me", Some(&dave_sess), None).await;
    let dave_id = serde_json::from_str::<Value>(&dave_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, solo_grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&dave_sess),
        Some(json!({"name": "Solo Circle"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let solo_group_id = serde_json::from_str::<Value>(&solo_grp_body).unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, solo_mp_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group_id}/managed-persons"),
        Some(&dave_sess),
        Some(json!({
            "name": "Solo Minor",
            "is_minor": true,
            "guardian_confirmed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let solo_mp_id =
        serde_json::from_str::<Value>(&solo_mp_body).unwrap()["group"]["managed_persons"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();

    let (status, _, solo_pres_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group_id}/presents"),
        Some(&dave_sess),
        Some(json!({
            "name": "Minor's Toy Train",
            "description": "Wooden train set",
            "url": "https://shop.example.com/train",
            "target_kind": "managed_person",
            "target_id": solo_mp_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let solo_present_id = serde_json::from_str::<Value>(&solo_pres_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{solo_group_id}/my-budget"),
        Some(&dave_sess),
        Some(json!({"total_budget_cents": 10_000, "subgroup_budgets": {}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Dave (last member) deletes his account -> entire empty group + minor's present + budget GC'd!
    let (status, _, dave_erase_body) = send_json(
        &app,
        Method::DELETE,
        "/api/me/account",
        Some(&dave_sess),
        Some(json!({"confirm": "DELETE"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {dave_erase_body}");
    let dave_erase_json: Value = serde_json::from_str(&dave_erase_body).unwrap();
    assert_eq!(dave_erase_json["erased"]["deleted_presents"], 1);
    assert_eq!(dave_erase_json["erased"]["removed_from_groups"], 1);
    assert_eq!(dave_erase_json["erased"]["deleted_budgets"], 1);
    assert!(
        !temp_data
            .path()
            .join("groups")
            .join(format!("{solo_group_id}.json"))
            .exists(),
        "empty group file must be garbage-collected when last member erases account"
    );
    assert!(
        !temp_data
            .path()
            .join("presents")
            .join(format!("{solo_present_id}.json"))
            .exists(),
        "managed minor's present in empty group must be garbage-collected"
    );
    assert!(
        !temp_data
            .path()
            .join("budgets")
            .join(&solo_group_id)
            .join(format!("{dave_id}.json"))
            .exists()
    );

    // 10. MAJOR-3: Storage maintenance prunes expired (>180d) consent files on disk
    let expired_bob_consent = temp_data
        .path()
        .join("consents")
        .join(format!("{bob_id}.json"));
    std::fs::write(
        &expired_bob_consent,
        json!({
            "user_id": bob_id,
            "policy_version": POLICY_VERSION,
            "essential": true,
            "preferences": true,
            "external_media": false,
            "gpc_honored": false,
            "locale": "en",
            "recorded_at": (chrono::Utc::now() - chrono::Duration::days(185)).to_rfc3339()
        })
        .to_string(),
    )
    .unwrap();

    // Before maintenance, GET /api/compliance/consent returns null for Bob's expired consent
    let (status, _, bob_consent_body) = send_json(
        &app,
        Method::GET,
        "/api/compliance/consent",
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        serde_json::from_str::<Value>(&bob_consent_body).unwrap()["consent"].is_null(),
        "expired persisted consent must return consent: null"
    );

    // Storage maintenance sweeps Bob's expired consent file off disk
    let runtime = build_app_runtime(&config).unwrap();
    let report = run_storage_maintenance(
        &config.data_dir,
        &runtime.auth_service,
        &runtime.compliance_service,
    )
    .await
    .unwrap();
    assert_eq!(report.expired_consents_pruned, 1);
    assert!(!expired_bob_consent.exists());
}
