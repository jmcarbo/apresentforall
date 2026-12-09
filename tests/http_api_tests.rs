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
use apresentforall::build_app;
use apresentforall::config::{AppConfig, DEFAULT_DEPLOY_REPO_URL};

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
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(csp.contains("https://fonts.googleapis.com"));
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
    };

    let local_app = build_app(&local_config).unwrap();
    let (status, headers, raw_body) =
        send_json(&local_app, Method::GET, "/api/deploy/fly-info", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(headers.get("strict-transport-security").is_none());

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
