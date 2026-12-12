//! End-to-end Rust HTTP/Service integration tests for modifying "Who is this wish for?"
//! (`RecipientTarget`) when editing an existing wish (`PUT /api/groups/{gid}/presents/{pid}`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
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
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig, MailProviderKind,
};

#[derive(Clone)]
struct MockIdpState {
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    tokens: Arc<Mutex<HashMap<String, String>>>,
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
                    let Some((expected_challenge, user_key)) = idp.codes.lock().await.remove(&code)
                    else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        );
                    };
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
                                "email_verified": true,
                                "name": "Alice Rivera",
                                "picture": "https://img.example.com/alice.png"
                            })),
                        ),
                        Some("bob") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-bob",
                                "email": "bob@example.com",
                                "email_verified": true,
                                "name": "Bob Rivera",
                                "picture": "https://img.example.com/bob.png"
                            })),
                        ),
                        Some("carol") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-carol",
                                "email": "carol@example.com",
                                "email_verified": true,
                                "name": "Carol Patel",
                                "picture": "https://img.example.com/carol.png"
                            })),
                        ),
                        Some("dave") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-dave",
                                "email": "dave@example.com",
                                "email_verified": true,
                                "name": "Dave Solo",
                                "picture": "https://img.example.com/dave.png"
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
            "/auth",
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

#[derive(Clone, Debug)]
struct CapturedResendEmail {
    to: Vec<String>,
    subject: String,
    html: String,
    text: String,
}

#[derive(Clone)]
struct MockResendState {
    sent: Arc<Mutex<Vec<CapturedResendEmail>>>,
    fail_with_503: Arc<AtomicBool>,
}

impl MockResendState {
    async fn clear(&self) {
        self.sent.lock().await.clear();
    }

    async fn wait_for_count(&self, min_count: usize) -> Vec<CapturedResendEmail> {
        for _ in 0..80 {
            let guard = self.sent.lock().await;
            if guard.len() >= min_count {
                return guard.clone();
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.sent.lock().await.clone()
    }
}

async fn spawn_mock_resend() -> (String, MockResendState) {
    let state = MockResendState {
        sent: Arc::new(Mutex::new(Vec::new())),
        fail_with_503: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route(
            "/emails",
            post(
                |State(st): State<MockResendState>, Json(body): Json<Value>| async move {
                    if st.fail_with_503.load(Ordering::SeqCst) {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"message": "resend outage"})),
                        );
                    }
                    let to = body["to"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let record = CapturedResendEmail {
                        to,
                        subject: body["subject"].as_str().unwrap_or("").to_owned(),
                        html: body["html"].as_str().unwrap_or("").to_owned(),
                        text: body["text"].as_str().unwrap_or("").to_owned(),
                    };
                    let idx = {
                        let mut guard = st.sent.lock().await;
                        guard.push(record);
                        guard.len()
                    };
                    (
                        StatusCode::OK,
                        Json(json!({"id": format!("re_msg_{idx}")})),
                    )
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn test_config(data_dir: &TempDir, idp_base: &str, resend_base: Option<&str>) -> AppConfig {
    let mail = match resend_base {
        Some(base) => MailConfig {
            provider: MailProviderKind::Resend,
            resend_api_key: Some("re_test_key".to_owned()),
            resend_api_base_url: base.to_owned(),
            from_address: Some("A Present For All <gifts@example.com>".to_owned()),
            reply_to: None,
            app_public_url: "http://127.0.0.1:3000".to_owned(),
            allow_local_endpoint: true,
        },
        None => MailConfig {
            provider: MailProviderKind::Disabled,
            resend_api_key: None,
            resend_api_base_url: "https://api.resend.com".to_owned(),
            from_address: None,
            reply_to: None,
            app_public_url: "http://127.0.0.1:3000".to_owned(),
            allow_local_endpoint: false,
        },
    };
    AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 3000,
        data_dir: data_dir.path().to_path_buf(),
        static_dir: std::path::PathBuf::from("static"),
        allow_private_scrape_urls: true,
        fly_app_name: None,
        fly_region: None,
        google_oauth: GoogleOAuthConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
            auth_url: format!("{idp_base}/auth"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
        },
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        mail,
        legal: LegalConfig::default(),
        pqc: Default::default(),
    }
}

fn extract_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        if s.starts_with(&prefix) {
            return Some(s.split(';').next().unwrap_or("").to_owned());
        }
    }
    None
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    let start_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/google")
        .body(Body::empty())
        .unwrap();
    let start_res = app.clone().oneshot(start_req).await.unwrap();
    assert!(start_res.status().is_redirection());
    let oauth_cookie = extract_cookie_pair(start_res.headers(), "apfa_oauth_state").unwrap();
    let loc = start_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(loc).unwrap();
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let state_param = params.get("state").unwrap().clone();
    let challenge = params.get("code_challenge").unwrap().clone();

    let code = format!("code_{user_key}_{state_param}");
    idp.codes
        .lock()
        .await
        .insert(code.clone(), (challenge, user_key.to_owned()));

    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/auth/google/callback?code={code}&state={state_param}"
        ))
        .header(header::COOKIE, oauth_cookie)
        .body(Body::empty())
        .unwrap();
    let cb_res = app.clone().oneshot(cb_req).await.unwrap();
    assert!(cb_res.status().is_redirection());

    extract_cookie_pair(cb_res.headers(), "apfa_session").unwrap()
}

async fn api_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("X-Requested-With", "XMLHttpRequest")
        .header(header::ORIGIN, "http://127.0.0.1:3000");
    let req = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder.body(Body::from(b.to_string())).unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::String(
            String::from_utf8_lossy(&bytes).into_owned(),
        ))
    };
    (status, json)
}

struct CircleFixture {
    alice_cookie: String,
    bob_cookie: String,
    carol_cookie: String,
    dave_cookie: String,
    alice_id: String,
    bob_id: String,
    carol_id: String,
    group_id: String,
    sg_rivera: String,
    sg_patel: String,
    mp_leo: String,
}

async fn setup_circle_fixture(app: &Router, idp: &MockIdpState) -> CircleFixture {
    setup_circle_with_delivery(app, idp, false).await
}

async fn setup_circle_with_delivery(
    app: &Router,
    idp: &MockIdpState,
    immediate: bool,
) -> CircleFixture {
    let alice_cookie = login_user(app, idp, "alice").await;
    let bob_cookie = login_user(app, idp, "bob").await;
    let carol_cookie = login_user(app, idp, "carol").await;
    let dave_cookie = login_user(app, idp, "dave").await;

    if immediate {
        for cookie in [&alice_cookie, &bob_cookie, &carol_cookie] {
            let (status, _) = api_json(
                app,
                Method::PUT,
                "/api/mail/preferences",
                cookie,
                Some(json!({
                    "all_emails_enabled": true,
                    "notify_invites_and_membership": true,
                    "notify_wishlist_updates": true,
                    "notify_gift_coordination": true,
                    "notify_circle_lifecycle": true,
                    "grouping": "immediate"
                })),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
    }

    let (_, me_a) = api_json(app, Method::GET, "/api/me", &alice_cookie, None).await;
    let (_, me_b) = api_json(app, Method::GET, "/api/me", &bob_cookie, None).await;
    let (_, me_c) = api_json(app, Method::GET, "/api/me", &carol_cookie, None).await;
    let alice_id = me_a["id"].as_str().unwrap().to_owned();
    let bob_id = me_b["id"].as_str().unwrap().to_owned();
    let carol_id = me_c["id"].as_str().unwrap().to_owned();

    let (st, g) = api_json(
        app,
        Method::POST,
        "/api/groups",
        &alice_cookie,
        Some(json!({"name": "Holiday Circle", "description": "Family gifts", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = g["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = g["group"]["invite_code"].as_str().unwrap().to_owned();

    for c in [&bob_cookie, &carol_cookie] {
        let (jst, _) = api_json(
            app,
            Method::POST,
            "/api/groups/join",
            c,
            Some(json!({"invite_code": invite_code})),
        )
        .await;
        assert_eq!(jst, StatusCode::OK);
    }

    // Create two subgroups: Rivera Family (Alice + Bob) and Patel Family (Carol)
    let (_, sg1) = api_json(
        app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        &alice_cookie,
        Some(json!({"name": "Rivera Family", "description": "Alice & Bob"})),
    )
    .await;
    let sg_rivera = sg1["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Rivera Family")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, sg2) = api_json(
        app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        &alice_cookie,
        Some(json!({"name": "Patel Family", "description": "Carol"})),
    )
    .await;
    let sg_patel = sg2["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Patel Family")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    for (cookie, uid, sg) in [
        (&alice_cookie, &alice_id, &sg_rivera),
        (&bob_cookie, &bob_id, &sg_rivera),
        (&carol_cookie, &carol_id, &sg_patel),
    ] {
        let (ast, _) = api_json(
            app,
            Method::PUT,
            &format!("/api/groups/{group_id}/subgroups/assign"),
            cookie,
            Some(json!({"target_kind": "account_user", "target_id": uid, "subgroup_id": sg})),
        )
        .await;
        assert_eq!(ast, StatusCode::OK);
    }

    // Create managed person Leo in Rivera Family
    let (mp_st, mp_res) = api_json(
        app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        &alice_cookie,
        Some(json!({
            "name": "Leo Rivera",
            "subgroup_id": sg_rivera,
            "is_minor": true,
            "parental_consent_attested": true
        })),
    )
    .await;
    assert_eq!(mp_st, StatusCode::CREATED);
    let mp_leo = mp_res["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    CircleFixture {
        alice_cookie,
        bob_cookie,
        carol_cookie,
        dave_cookie,
        alice_id,
        bob_id,
        carol_id,
        group_id,
        sg_rivera,
        sg_patel,
        mp_leo,
    }
}

#[tokio::test]
async fn edit_present_target_matrix_all_valid_transitions_and_payload_forms() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx = setup_circle_fixture(&app, &idp).await;

    // 1. Alice creates a personal wish
    let (st, created) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Ceramic Kettle",
            "description": "Matte cream",
            "url": "https://shop.example.com/kettle",
            "price_cents": 6800
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pid = created["present"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["present"]["target_kind"], "account_user");
    assert_eq!(created["present"]["target_id"], fx.alice_id);
    assert_eq!(created["present"]["created_by_me"], true);

    // 2. Move AccountUser(Alice) -> ManagedPerson(Leo) using nested `target`
    let (st, edited) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "LEGO Space Station",
            "description": "For Leo",
            "url": "https://shop.example.com/lego",
            "price_cents": 5900,
            "target": {"kind": "managed_person", "id": fx.mp_leo}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(edited["present"]["target_kind"], "managed_person");
    assert_eq!(edited["present"]["target_id"], fx.mp_leo);
    assert_eq!(edited["present"]["target_name"], "Leo Rivera");

    // Verify Alice's My Wishlist is now empty and Others Wishlists shows it under Leo with can_manage=true
    let (_, my_wl) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx.group_id),
        &fx.alice_cookie,
        None,
    )
    .await;
    assert_eq!(my_wl["presents"].as_array().unwrap().len(), 0);

    let (_, others) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/others-wishlists", fx.group_id),
        &fx.alice_cookie,
        None,
    )
    .await;
    let leo_presents = others["managed_persons"][0]["presents"].as_array().unwrap();
    assert_eq!(leo_presents.len(), 1);
    assert_eq!(leo_presents[0]["id"], pid);
    assert_eq!(leo_presents[0]["can_manage"], true);

    // 3. Move ManagedPerson(Leo) -> Subgroup(Rivera Family) using flat `target_kind`/`target_id`
    let (st, edited_sg) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.bob_cookie,
        Some(json!({
            "name": "Board Game Night Set",
            "description": "For the Rivera household",
            "url": "https://shop.example.com/game",
            "price_cents": 4500,
            "target_kind": "subgroup",
            "target_id": fx.sg_rivera
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(edited_sg["present"]["target_kind"], "subgroup");
    assert_eq!(edited_sg["present"]["target_id"], fx.sg_rivera);

    // Appears in Bob's My Wishlist -> subgroup_presents!
    let (_, bob_wl) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx.group_id),
        &fx.bob_cookie,
        None,
    )
    .await;
    assert_eq!(bob_wl["subgroup_presents"].as_array().unwrap().len(), 1);
    assert_eq!(bob_wl["subgroup_presents"][0]["id"], pid);

    // 4. Admin Alice moves Subgroup(Rivera Family) -> AccountUser(Carol)
    let (st, edited_carol) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Tea Infuser",
            "description": "For Carol",
            "url": "https://shop.example.com/tea",
            "price_cents": 3200,
            "target": {"kind": "account_user", "id": fx.carol_id}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(edited_carol["present"]["target_kind"], "account_user");
    assert_eq!(edited_carol["present"]["target_id"], fx.carol_id);

    let (_, carol_wl) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(carol_wl["presents"].as_array().unwrap().len(), 1);
    assert_eq!(carol_wl["presents"][0]["id"], pid);

    // Group Status reflects Carol having 1 wish and Rivera Family having 0
    let (_, status) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/status", fx.group_id),
        &fx.alice_cookie,
        None,
    )
    .await;
    assert_eq!(status["status"]["totals"]["total_wish_count"], 1);
}

#[tokio::test]
async fn edit_present_target_omitted_unchanged_and_invalid_payloads() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx = setup_circle_fixture(&app, &idp).await;

    let (_, created) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Wool Blanket",
            "description": "Warm",
            "url": "https://shop.example.com/blanket",
            "price_cents": 7000
        })),
    )
    .await;
    let pid = created["present"]["id"].as_str().unwrap().to_owned();

    // Carol claims and marks purchased
    let (cst, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(cst, StatusCode::OK);
    let (pst, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/purchase", fx.group_id),
        &fx.carol_cookie,
        Some(json!({"purchased": true})),
    )
    .await;
    assert_eq!(pst, StatusCode::OK);

    // Edit with target omitted -> preserves Carol's claim & purchased
    let (st1, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Merino Wool Blanket",
            "description": "Cream color",
            "url": "https://shop.example.com/blanket",
            "price_cents": 7200
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);

    // Edit with identical explicit target -> STILL preserves Carol's claim & purchased
    let (st2, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Merino Wool Blanket XL",
            "description": "Cream color, queen size",
            "url": "https://shop.example.com/blanket",
            "price_cents": 7500,
            "target": {"kind": "account_user", "id": fx.alice_id}
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);

    let (_, buying) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-buying", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(buying["presents"].as_array().unwrap().len(), 1);
    assert_eq!(buying["presents"][0]["purchased"], true);

    // Invalid payloads -> 400 Bad Request, zero mutation
    for bad_body in [
        json!({
            "name": "X", "description": "Y", "url": "https://shop.example.com/x",
            "target_kind": "subgroup"
        }),
        json!({
            "name": "X", "description": "Y", "url": "https://shop.example.com/x",
            "target": {"kind": "subgroup", "id": fx.sg_rivera},
            "target_kind": "managed_person", "target_id": fx.mp_leo
        }),
        json!({
            "name": "X", "description": "Y", "url": "https://shop.example.com/x",
            "target": {"kind": "invalid_kind", "id": "123"}
        }),
    ] {
        let (bst, _) = api_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{}/presents/{pid}", fx.group_id),
            &fx.alice_cookie,
            Some(bad_body),
        )
        .await;
        assert_eq!(bst, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn edit_present_target_change_clears_claim_reconciles_buying_budgets_and_prevents_self_claim()
{
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx = setup_circle_fixture(&app, &idp).await;

    // Carol sets a private €100 budget
    let (bst, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/my-budget", fx.group_id),
        &fx.carol_cookie,
        Some(json!({
            "total_budget_cents": 10000,
            "subgroup_budgets": { fx.sg_rivera.clone(): 8000 }
        })),
    )
    .await;
    assert_eq!(bst, StatusCode::OK);

    // Alice creates €68 wish -> Carol claims & marks purchased
    let (_, created) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Espresso Grinder",
            "description": "Black",
            "url": "https://shop.example.com/grinder",
            "price_cents": 6800
        })),
    )
    .await;
    let pid = created["present"]["id"].as_str().unwrap().to_owned();

    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/purchase", fx.group_id),
        &fx.carol_cookie,
        Some(json!({"purchased": true})),
    )
    .await;

    let (_, b_before) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-budget", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(b_before["budget"]["total_committed_cents"], 6800);
    assert_eq!(b_before["budget"]["total_purchased_cents"], 6800);

    // Alice moves her wish DIRECTLY onto Carol (the active claimer!) -> 200 OK (NEVER 409 oracle!)
    let (est, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Espresso Grinder",
            "description": "Actually for Carol",
            "url": "https://shop.example.com/grinder",
            "price_cents": 6800,
            "target": {"kind": "account_user", "id": fx.carol_id}
        })),
    )
    .await;
    assert_eq!(est, StatusCode::OK);

    // Carol's My Buying is now empty and budget reconciled to 0
    let (_, buying_after) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-buying", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(buying_after["presents"].as_array().unwrap().len(), 0);

    let (_, b_after) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-budget", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(b_after["budget"]["total_committed_cents"], 0);
    assert_eq!(b_after["budget"]["total_purchased_cents"], 0);

    // Carol cannot claim her own wish now (SelfActionForbidden -> 403)
    let (self_st, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(self_st, StatusCode::FORBIDDEN);

    // Alice CAN claim it for Carol now
    let (alice_claim, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.alice_cookie,
        None,
    )
    .await;
    assert_eq!(alice_claim, StatusCode::OK);
}

#[tokio::test]
async fn edit_present_target_surprise_shield_non_interference_across_parallel_circles() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();

    // Run two parallel circles: Circle A (unclaimed) vs Circle B (claimed & purchased by Carol).
    // Alice (hidden admin) moves her personal wish to ManagedPerson(Leo) in both circles.
    // Every wire response Alice observes MUST be identical (excluding IDs & timestamps).
    let mut snapshots = Vec::new();
    for should_claim in [false, true] {
        let fx = setup_circle_fixture(&app, &idp).await;
        let (_, created) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{}/presents", fx.group_id),
            &fx.alice_cookie,
            Some(json!({
                "name": "Surprise Lamp",
                "description": "Warm brass",
                "url": "https://shop.example.com/lamp",
                "price_cents": 5500
            })),
        )
        .await;
        let pid = created["present"]["id"].as_str().unwrap().to_owned();

        if should_claim {
            api_json(
                &app,
                Method::POST,
                &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
                &fx.carol_cookie,
                None,
            )
            .await;
            let (pst, _) = api_json(
                &app,
                Method::POST,
                &format!("/api/groups/{}/presents/{pid}/purchase", fx.group_id),
                &fx.carol_cookie,
                Some(json!({"purchased": true})),
            )
            .await;
            assert_eq!(pst, StatusCode::OK);
        }

        let (est, edit_resp) = api_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{}/presents/{pid}", fx.group_id),
            &fx.alice_cookie,
            Some(json!({
                "name": "Surprise Lamp",
                "description": "For Leo's desk",
                "url": "https://shop.example.com/lamp",
                "price_cents": 5500,
                "target": {"kind": "managed_person", "id": fx.mp_leo}
            })),
        )
        .await;
        assert_eq!(est, StatusCode::OK);
        for forbidden in ["claimed_by_id", "claimed_by_name", "purchased"] {
            assert!(edit_resp["present"].get(forbidden).is_none());
        }

        let (_, others) = api_json(
            &app,
            Method::GET,
            &format!("/api/groups/{}/others-wishlists", fx.group_id),
            &fx.alice_cookie,
            None,
        )
        .await;
        let leo_item = &others["managed_persons"][0]["presents"][0];
        assert!(leo_item["claimed_by_id"].is_null());
        assert_eq!(leo_item["purchased"], false);

        let (_, status) = api_json(
            &app,
            Method::GET,
            &format!("/api/groups/{}/status", fx.group_id),
            &fx.alice_cookie,
            None,
        )
        .await;
        let (_, del_preview) = api_json(
            &app,
            Method::GET,
            &format!("/api/groups/{}/delete-preview", fx.group_id),
            &fx.alice_cookie,
            None,
        )
        .await;

        snapshots.push((
            leo_item["claimed_by_id"].clone(),
            leo_item["purchased"].clone(),
            status["status"]["coordination"].clone(),
            del_preview["preview"]["visible_other_claims_count"].clone(),
        ));
    }
    assert_eq!(snapshots[0], snapshots[1]);
}

#[tokio::test]
async fn edit_present_target_authorization_cross_group_idor_and_csrf() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx1 = setup_circle_fixture(&app, &idp).await;
    let fx2 = setup_circle_fixture(&app, &idp).await;

    // Bob (non-admin) creates a wish for himself in circle 1
    let (_, bob_wish) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Running Shoes",
            "description": "Size 43",
            "url": "https://shop.example.com/shoes",
            "price_cents": 12000
        })),
    )
    .await;
    let bob_pid = bob_wish["present"]["id"].as_str().unwrap().to_owned();

    // Non-admin Bob CANNOT move his wish to another AccountUser (Carol or outsider) -> 403
    for uid in [&fx1.carol_id, "usr_nonexistent"] {
        let (st, _) = api_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{}/presents/{bob_pid}", fx1.group_id),
            &fx1.bob_cookie,
            Some(json!({
                "name": "Running Shoes",
                "description": "Size 43",
                "url": "https://shop.example.com/shoes",
                "target": {"kind": "account_user", "id": uid}
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Cross-group target IDOR: Bob targeting Circle 2's ManagedPerson or Subgroup -> 404
    let (st_mp, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{bob_pid}", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Running Shoes",
            "description": "Size 43",
            "url": "https://shop.example.com/shoes",
            "target": {"kind": "managed_person", "id": fx2.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_mp, StatusCode::NOT_FOUND);

    // Outsider Dave -> 403
    let (st_out, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{bob_pid}", fx1.group_id),
        &fx1.dave_cookie,
        Some(json!({
            "name": "Hijack",
            "description": "Nope",
            "url": "https://shop.example.com/x",
            "target": {"kind": "managed_person", "id": fx1.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_out, StatusCode::FORBIDDEN);

    // Alice creates a shared wish for Rivera Family; non-admin Bob (co-member, NOT creator)
    // CANNOT move it to Patel Family (other subgroup) -> 403
    let (_, sg_wish) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Family Espresso Machine",
            "description": "Shared",
            "url": "https://shop.example.com/espresso",
            "target": {"kind": "subgroup", "id": fx1.sg_rivera}
        })),
    )
    .await;
    let sg_pid = sg_wish["present"]["id"].as_str().unwrap().to_owned();
    let (st_sg_forbid, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{sg_pid}", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Family Espresso Machine",
            "description": "Shared",
            "url": "https://shop.example.com/espresso",
            "target": {"kind": "subgroup", "id": fx1.sg_patel}
        })),
    )
    .await;
    assert_eq!(st_sg_forbid, StatusCode::FORBIDDEN);

    // Promote Bob to co-admin -> Bob CAN now retarget his wish to Carol; then demote -> 403 again
    let (prom, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/members/{}/admin", fx1.group_id, fx1.bob_id),
        &fx1.alice_cookie,
        Some(json!({"is_admin": true})),
    )
    .await;
    assert_eq!(prom, StatusCode::OK);

    let (ok_coadmin, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{bob_pid}", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Running Shoes",
            "description": "For Carol",
            "url": "https://shop.example.com/shoes",
            "target": {"kind": "account_user", "id": fx1.carol_id}
        })),
    )
    .await;
    assert_eq!(ok_coadmin, StatusCode::OK);

    // Demote Bob -> Bob loses admin retargeting privileges
    api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/members/{}/admin", fx1.group_id, fx1.bob_id),
        &fx1.alice_cookie,
        Some(json!({"is_admin": false})),
    )
    .await;
    let (demoted_st, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{bob_pid}", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Running Shoes",
            "description": "Back to Bob",
            "url": "https://shop.example.com/shoes",
            "target": {"kind": "account_user", "id": fx1.bob_id}
        })),
    )
    .await;
    assert_eq!(demoted_st, StatusCode::FORBIDDEN);

    // CSRF protection: missing X-Requested-With / evil Origin -> 403
    let csrf_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/groups/{}/presents/{sg_pid}", fx1.group_id))
        .header(header::COOKIE, &fx1.alice_cookie)
        .header(header::ORIGIN, "https://evil.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "name": "CSRF",
                "description": "Blocked",
                "url": "https://shop.example.com/x",
                "target": {"kind": "managed_person", "id": fx1.mp_leo}
            })
            .to_string(),
        ))
        .unwrap();
    let csrf_res = app.clone().oneshot(csrf_req).await.unwrap();
    assert_eq!(csrf_res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn edit_present_target_mail_notifications_surprise_shield_and_503_non_oracle() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, resend) = spawn_mock_resend().await;
    let app = build_app(&test_config(&dir, &idp_base, Some(&resend_base))).unwrap();
    let fx = setup_circle_with_delivery(&app, &idp, true).await;
    // Wait for the 2 MemberJoined emails (Bob & Carol joining Alice's circle), then clear
    let joined_emails = resend.wait_for_count(2).await;
    assert_eq!(joined_emails.len(), 2);
    resend.clear().await;

    let (_, created) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot",
            "description": "Hand-hammered",
            "url": "https://shop.example.com/teapot",
            "price_cents": 8900
        })),
    )
    .await;
    let pid = created["present"]["id"].as_str().unwrap().to_owned();

    // Deterministically wait for the 2 WishAdded notifications (Bob & Carol), then clear
    let added_emails = resend.wait_for_count(2).await;
    assert_eq!(added_emails.len(), 2);
    resend.clear().await;

    // 0. Unclaimed wish retarget -> sends ZERO ClaimedWishEdited emails
    let (st_unclaimed, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot",
            "description": "Hand-hammered",
            "url": "https://shop.example.com/teapot",
            "price_cents": 8900,
            "target": {"kind": "managed_person", "id": fx.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_unclaimed, StatusCode::OK);
    // Move back to Alice (still unclaimed)
    let (st_back, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot",
            "description": "Hand-hammered",
            "url": "https://shop.example.com/teapot",
            "price_cents": 8900,
            "target": {"kind": "account_user", "id": fx.alice_id}
        })),
    )
    .await;
    assert_eq!(st_back, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        resend.sent.lock().await.len(),
        0,
        "Unclaimed retargeting must send 0 emails"
    );

    // Carol claims & marks purchased
    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/purchase", fx.group_id),
        &fx.carol_cookie,
        Some(json!({"purchased": true})),
    )
    .await;

    // 1. Same-target edit -> Carol gets standard "Your claim is still active" email
    let (st_same, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot 1.2L",
            "description": "Hand-hammered",
            "url": "https://shop.example.com/teapot",
            "price_cents": 9200,
            "target": {"kind": "account_user", "id": fx.alice_id}
        })),
    )
    .await;
    assert_eq!(st_same, StatusCode::OK);
    let sent_same = resend.wait_for_count(1).await;
    assert_eq!(sent_same.len(), 1);
    assert_eq!(sent_same[0].to, vec!["carol@example.com"]);
    assert!(sent_same[0].html.contains("Your claim is still active"));
    resend.clear().await;

    // 2. Retarget Alice -> Leo -> ONLY Carol gets reassignment email (claim released + purchased note);
    // Alice and Bob get ZERO emails!
    let (st_move, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot 1.2L",
            "description": "Actually for Leo",
            "url": "https://shop.example.com/teapot",
            "price_cents": 9200,
            "target": {"kind": "managed_person", "id": fx.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_move, StatusCode::OK);
    let sent_move = resend.wait_for_count(1).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        resend.sent.lock().await.len(),
        1,
        "Only previous claimer Carol should be emailed (zero ClaimReleased broadcast)"
    );
    assert_eq!(sent_move[0].to, vec!["carol@example.com"]);
    assert!(sent_move[0].subject.contains("was reassigned"));
    assert!(!sent_move[0].html.contains("still active"));
    assert!(!sent_move[0].text.contains("remains active"));
    assert!(sent_move[0].html.contains("automatically released"));
    assert!(sent_move[0].html.contains("Alice Rivera"));
    assert!(sent_move[0].html.contains("Leo Rivera"));
    assert!(sent_move[0].html.contains("previously marked this item as purchased"));
    assert!(!sent_move[0].html.contains("/api/avatars/"));
    resend.clear().await;

    // 3. Buyer becomes new recipient (Carol claims Leo's wish -> Admin Alice moves it onto Carol)
    // -> Carol gets "automatically released" email WITHOUT "claim it again"!
    let (cst2, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(cst2, StatusCode::OK);
    let (st_to_carol, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot 1.2L",
            "description": "For Carol herself",
            "url": "https://shop.example.com/teapot",
            "price_cents": 9200,
            "target": {"kind": "account_user", "id": fx.carol_id}
        })),
    )
    .await;
    assert_eq!(st_to_carol, StatusCode::OK);
    let sent_buyer_recip = resend.wait_for_count(1).await;
    assert_eq!(sent_buyer_recip.len(), 1);
    assert_eq!(sent_buyer_recip[0].to, vec!["carol@example.com"]);
    assert!(sent_buyer_recip[0].html.contains("automatically released"));
    assert!(!sent_buyer_recip[0].html.contains("claim it again"));
    assert!(!sent_buyer_recip[0].text.contains("claim it again"));
    resend.clear().await;

    // 4. Opt-out respected: Bob claims Carol's wish, opts out of notify_gift_coordination -> 0 emails
    let (pref_st, _) = api_json(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        &fx.bob_cookie,
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": true,
            "notify_gift_coordination": false,
            "notify_circle_lifecycle": true
        })),
    )
    .await;
    assert_eq!(pref_st, StatusCode::OK);
    let (bc_st, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.bob_cookie,
        None,
    )
    .await;
    assert_eq!(bc_st, StatusCode::OK);
    let (st_optout, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot 1.2L",
            "description": "Moved to Leo with Bob opted out",
            "url": "https://shop.example.com/teapot",
            "price_cents": 9200,
            "target": {"kind": "managed_person", "id": fx.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_optout, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        resend.sent.lock().await.len(),
        0,
        "Opted-out buyer Bob must receive 0 emails"
    );

    // Verify Alice has ZERO ClaimedWishEdited records in her mail activity
    let (act_st, alice_act) = api_json(
        &app,
        Method::GET,
        "/api/mail/activity?limit=50",
        &fx.alice_cookie,
        None,
    )
    .await;
    assert_eq!(act_st, StatusCode::OK);
    let alice_claimed_logs = alice_act["activity"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["event_kind"] == "claimed_wish_edited")
        .count();
    assert_eq!(alice_claimed_logs, 0);

    // 5. Resend 503 outage still returns HTTP 200 OK (fire-and-forget, zero oracle)
    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid}/claim", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    resend.fail_with_503.store(true, Ordering::SeqCst);
    let (st_503, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid}", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Copper Teapot 1.2L",
            "description": "Back to Alice",
            "url": "https://shop.example.com/teapot",
            "price_cents": 9200,
            "target": {"kind": "account_user", "id": fx.alice_id}
        })),
    )
    .await;
    assert_eq!(st_503, StatusCode::OK);
}

#[tokio::test]
async fn stale_wishlist_actions_cannot_modify_a_reassigned_present() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx = setup_circle_fixture(&app, &idp).await;
    let collection = format!("/api/groups/{}/presents", fx.group_id);
    let details = json!({
        "name": "Puzzle", "description": "Original", "url": "https://shop.example.com/puzzle"
    });
    let mut original = details.clone();
    original["target"] = json!({"kind": "managed_person", "id": fx.mp_leo});
    let (status, created) = api_json(
        &app,
        Method::POST,
        &collection,
        &fx.alice_cookie,
        Some(original),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let path = format!(
        "{collection}/{}",
        created["present"]["id"].as_str().unwrap()
    );
    let stale = format!(
        "?expected_target_kind=managed_person&expected_target_id={}",
        fx.mp_leo
    );
    let current = format!(
        "?expected_target_kind=subgroup&expected_target_id={}",
        fx.sg_rivera
    );

    // Both targets are manageable by Bob and claimable by Carol. Only the
    // precondition distinguishes their stale cards from the current ones.
    let mut moved = details.clone();
    moved["name"] = json!("Family puzzle");
    moved["target"] = json!({"kind": "subgroup", "id": fx.sg_rivera});
    let (status, _) = api_json(
        &app,
        Method::PUT,
        &format!("{path}{stale}"),
        &fx.alice_cookie,
        Some(moved),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let actions = [
        (Method::PUT, path.clone(), &fx.bob_cookie, Some(details)),
        (Method::DELETE, path.clone(), &fx.bob_cookie, None),
        (
            Method::POST,
            format!("{path}/claim"),
            &fx.carol_cookie,
            None,
        ),
    ];
    let check_actions = async |query: &str, expected: StatusCode| {
        let mut errors = Vec::new();
        for (method, endpoint, cookie, body) in &actions {
            let (status, error) = api_json(
                &app,
                method.clone(),
                &format!("{endpoint}{query}"),
                cookie,
                body.clone(),
            )
            .await;
            assert_eq!(status, expected, "{method} {endpoint}{query}");
            errors.push(error);
        }
        errors
    };
    check_actions(
        "?expected_target_kind=managed_person",
        StatusCode::BAD_REQUEST,
    )
    .await;
    check_actions("?expected_target_id=leo", StatusCode::BAD_REQUEST).await;

    // Even the conflict response must be independent of hidden claim state.
    let unclaimed_errors = check_actions(&stale, StatusCode::CONFLICT).await;
    let (status, claim) = api_json(
        &app,
        Method::POST,
        &format!("{path}/claim{current}"),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claim["present"]["name"], "Family puzzle");
    assert_eq!(claim["present"]["target_id"], fx.sg_rivera);
    assert_eq!(
        check_actions(&stale, StatusCode::CONFLICT).await,
        unclaimed_errors
    );

    let (status, _) = api_json(
        &app,
        Method::DELETE,
        &format!("{path}{current}"),
        &fx.bob_cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn edit_present_target_concurrent_claim_delete_toctou_and_restart_persistence() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let config = test_config(&dir, &idp_base, None);
    let app = build_app(&config).unwrap();
    let fx = setup_circle_fixture(&app, &idp).await;

    let (_, created) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Race Test Gift",
            "description": "Testing lock serialization",
            "url": "https://shop.example.com/race",
            "price_cents": 5000
        })),
    )
    .await;
    let pid = created["present"]["id"].as_str().unwrap().to_owned();

    // 1. Concurrently race Carol claiming vs Alice retargeting directly onto Carol
    let app_a = app.clone();
    let app_c = app.clone();
    let gid_a = fx.group_id.clone();
    let gid_c = fx.group_id.clone();
    let pid_a = pid.clone();
    let pid_c = pid.clone();
    let alice_c = fx.alice_cookie.clone();
    let carol_c = fx.carol_cookie.clone();
    let carol_id = fx.carol_id.clone();

    let (res_edit, res_claim) = tokio::join!(
        async move {
            api_json(
                &app_a,
                Method::PUT,
                &format!("/api/groups/{gid_a}/presents/{pid_a}"),
                &alice_c,
                Some(json!({
                    "name": "Race Test Gift",
                    "description": "Moved to Carol",
                    "url": "https://shop.example.com/race",
                    "price_cents": 5000,
                    "target": {"kind": "account_user", "id": carol_id}
                })),
            )
            .await
        },
        async move {
            api_json(
                &app_c,
                Method::POST,
                &format!("/api/groups/{gid_c}/presents/{pid_c}/claim"),
                &carol_c,
                None,
            )
            .await
        }
    );

    assert_eq!(res_edit.0, StatusCode::OK);
    assert!(
        res_claim.0 == StatusCode::OK || res_claim.0 == StatusCode::FORBIDDEN,
        "Claim must either win before retarget (then be cleared) or lose after retarget (403)"
    );

    let (_, carol_buying) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-buying", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(carol_buying["presents"].as_array().unwrap().len(), 0);

    // 2. Concurrent TOCTOU race: retarget to ManagedPerson vs delete_managed_person
    let (_, w_mp) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Leo Race Gift",
            "description": "TOCTOU test",
            "url": "https://shop.example.com/mp-race",
            "price_cents": 3000
        })),
    )
    .await;
    let pid_mp = w_mp["present"]["id"].as_str().unwrap().to_owned();

    let put_mp_uri = format!("/api/groups/{}/presents/{pid_mp}", fx.group_id);
    let del_mp_uri = format!("/api/groups/{}/managed-persons/{}", fx.group_id, fx.mp_leo);
    let (res_retarget_mp, res_del_mp) = tokio::join!(
        api_json(
            &app,
            Method::PUT,
            &put_mp_uri,
            &fx.alice_cookie,
            Some(json!({
                "name": "Leo Race Gift",
                "description": "TOCTOU test",
                "url": "https://shop.example.com/mp-race",
                "price_cents": 3000,
                "target": {"kind": "managed_person", "id": fx.mp_leo}
            })),
        ),
        api_json(
            &app,
            Method::DELETE,
            &del_mp_uri,
            &fx.alice_cookie,
            None,
        ),
    );
    assert_eq!(res_del_mp.0, StatusCode::OK);
    assert!(
        res_retarget_mp.0 == StatusCode::OK || res_retarget_mp.0 == StatusCode::NOT_FOUND,
        "Retarget vs delete_managed_person must cleanly serialize (200 or 404)"
    );
    // Zero orphaned presents pointing to deleted mp_leo!
    let (_, others_after_mp) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/others-wishlists", fx.group_id),
        &fx.bob_cookie,
        None,
    )
    .await;
    assert!(others_after_mp["managed_persons"].as_array().unwrap().is_empty());
    let (_, alice_wl_after_mp) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx.group_id),
        &fx.alice_cookie,
        None,
    )
    .await;
    if res_retarget_mp.0 == StatusCode::OK {
        // Retarget won first -> delete_managed_person cascaded the moved wish
        assert!(
            !alice_wl_after_mp["presents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == pid_mp)
        );
    } else {
        // Delete won first -> original present remains cleanly on Alice's wishlist
        assert!(
            alice_wl_after_mp["presents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == pid_mp)
        );
    }

    // 3. Concurrent TOCTOU race: retarget to Subgroup vs delete_subgroup
    let (_, w_sg) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx.group_id),
        &fx.alice_cookie,
        Some(json!({
            "name": "Subgroup Race Gift",
            "description": "TOCTOU test",
            "url": "https://shop.example.com/sg-race",
            "price_cents": 4000
        })),
    )
    .await;
    let pid_sg = w_sg["present"]["id"].as_str().unwrap().to_owned();

    let put_sg_uri = format!("/api/groups/{}/presents/{pid_sg}", fx.group_id);
    let del_sg_uri = format!("/api/groups/{}/subgroups/{}", fx.group_id, fx.sg_patel);
    let (res_retarget_sg, res_del_sg) = tokio::join!(
        api_json(
            &app,
            Method::PUT,
            &put_sg_uri,
            &fx.alice_cookie,
            Some(json!({
                "name": "Subgroup Race Gift",
                "description": "TOCTOU test",
                "url": "https://shop.example.com/sg-race",
                "price_cents": 4000,
                "target": {"kind": "subgroup", "id": fx.sg_patel}
            })),
        ),
        api_json(
            &app,
            Method::DELETE,
            &del_sg_uri,
            &fx.alice_cookie,
            None,
        ),
    );
    assert_eq!(res_del_sg.0, StatusCode::OK);
    assert!(res_retarget_sg.0 == StatusCode::OK || res_retarget_sg.0 == StatusCode::NOT_FOUND);

    // 4. Rebuild the entire app from disk (full restart persistence check)
    let restarted_app = build_app(&config).unwrap();
    let (_, carol_wl) = api_json(
        &restarted_app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx.group_id),
        &fx.carol_cookie,
        None,
    )
    .await;
    assert_eq!(carol_wl["presents"].as_array().unwrap().len(), 1);
    assert_eq!(carol_wl["presents"][0]["id"], pid);
    assert_eq!(carol_wl["presents"][0]["target_kind"], "account_user");
    assert_eq!(carol_wl["presents"][0]["target_id"], fx.carol_id);
}

#[tokio::test]
async fn edit_present_target_revealed_admin_gdpr_dsar_erasure_and_full_cross_group_idor() {
    let dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let app = build_app(&test_config(&dir, &idp_base, None)).unwrap();
    let fx1 = setup_circle_fixture(&app, &idp).await;
    let fx2 = setup_circle_fixture(&app, &idp).await;

    // Add Dave ONLY to Circle 2 so we can test cross-group AccountUser IDOR by Admin Alice
    let (_, g2_detail) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}", fx2.group_id),
        &fx2.alice_cookie,
        None,
    )
    .await;
    let g2_invite = g2_detail["group"]["invite_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let (dj_st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        &fx2.dave_cookie,
        Some(json!({"invite_code": g2_invite})),
    )
    .await;
    assert_eq!(dj_st, StatusCode::OK);
    let (_, me_d) = api_json(&app, Method::GET, "/api/me", &fx2.dave_cookie, None).await;
    let dave_id = me_d["id"].as_str().unwrap().to_owned();

    // 1. Revealed Admin (`reveal_own_claims: true`): PUT still strips claim keys, retarget clears claim,
    // and Group Status remains 100% shielded.
    let (rev_st, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/admin/surprise-shield", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({"reveal_own_claims": true})),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK);

    let (_, w1) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Alice To Carol Gift",
            "description": "Will move to Carol",
            "url": "https://shop.example.com/a2c",
            "price_cents": 4500
        })),
    )
    .await;
    let pid_a2c = w1["present"]["id"].as_str().unwrap().to_owned();

    // Carol claims Alice's wish
    api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents/{pid_a2c}/claim", fx1.group_id),
        &fx1.carol_cookie,
        None,
    )
    .await;

    // Cross-group IDOR checks by Admin Alice: Circle 2 Subgroup + Circle 2-only AccountUser(Dave) -> 404
    // AND assert original target + Carol's claim remain untouched!
    for cross_target in [
        json!({"kind": "subgroup", "id": fx2.sg_patel}),
        json!({"kind": "account_user", "id": dave_id}),
        json!({"kind": "managed_person", "id": fx2.mp_leo}),
    ] {
        let (st, _) = api_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{}/presents/{pid_a2c}", fx1.group_id),
            &fx1.alice_cookie,
            Some(json!({
                "name": "Tampered",
                "description": "Should not mutate",
                "url": "https://shop.example.com/a2c",
                "target": cross_target
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    let (_, carol_buying_still) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-buying", fx1.group_id),
        &fx1.carol_cookie,
        None,
    )
    .await;
    assert_eq!(carol_buying_still["presents"].as_array().unwrap().len(), 1);
    assert_eq!(carol_buying_still["presents"][0]["name"], "Alice To Carol Gift");

    // Revealed admin retargets Alice -> Carol -> PUT still omits all claim keys, and Carol's claim is cleared
    let (st_a2c, resp_a2c) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid_a2c}", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Alice To Carol Gift",
            "description": "Moved to Carol",
            "url": "https://shop.example.com/a2c",
            "price_cents": 4500,
            "target": {"kind": "account_user", "id": fx1.carol_id}
        })),
    )
    .await;
    assert_eq!(st_a2c, StatusCode::OK);
    for forbidden in ["claimed_by_id", "claimed_by_name", "purchased"] {
        assert!(resp_a2c["present"].get(forbidden).is_none());
    }
    let (_, carol_buying_cleared) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-buying", fx1.group_id),
        &fx1.carol_cookie,
        None,
    )
    .await;
    assert_eq!(carol_buying_cleared["presents"].as_array().unwrap().len(), 0);

    // 2. Prepare 2 more wishes for GDPR Art. 15 DSAR & Art. 17 Account Erasure verification:
    // - pid_a2leo: created by Alice for Alice, moved to ManagedPerson(Leo) -> must SURVIVE Alice erasure
    // - pid_leo2a: created by Bob for ManagedPerson(Leo), moved to AccountUser(Alice) -> must be DELETED on Alice erasure
    let (_, w2) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Alice To Leo Gift",
            "description": "Will move to Leo",
            "url": "https://shop.example.com/a2l",
            "price_cents": 2500
        })),
    )
    .await;
    let pid_a2leo = w2["present"]["id"].as_str().unwrap().to_owned();
    let (st_a2l, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid_a2leo}", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Alice To Leo Gift",
            "description": "Moved to Leo",
            "url": "https://shop.example.com/a2l",
            "price_cents": 2500,
            "target": {"kind": "managed_person", "id": fx1.mp_leo}
        })),
    )
    .await;
    assert_eq!(st_a2l, StatusCode::OK);

    let (_, w3) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{}/presents", fx1.group_id),
        &fx1.bob_cookie,
        Some(json!({
            "name": "Leo To Alice Gift",
            "description": "Starts on Leo",
            "url": "https://shop.example.com/l2a",
            "price_cents": 3500,
            "target": {"kind": "managed_person", "id": fx1.mp_leo}
        })),
    )
    .await;
    let pid_leo2a = w3["present"]["id"].as_str().unwrap().to_owned();
    let (st_l2a, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{}/presents/{pid_leo2a}", fx1.group_id),
        &fx1.alice_cookie,
        Some(json!({
            "name": "Leo To Alice Gift",
            "description": "Moved to Alice",
            "url": "https://shop.example.com/l2a",
            "price_cents": 3500,
            "target": {"kind": "account_user", "id": fx1.alice_id}
        })),
    )
    .await;
    assert_eq!(st_l2a, StatusCode::OK);

    // GDPR Art. 15 DSAR Export:
    // - Carol's export contains pid_a2c in my_wishes (strictly blind, zero claim keys)
    // - Alice's export contains pid_leo2a in my_wishes, NOT pid_a2c or pid_a2leo
    let (dsar_c_st, dsar_c) = api_json(
        &app,
        Method::GET,
        "/api/compliance/export",
        &fx1.carol_cookie,
        None,
    )
    .await;
    assert_eq!(dsar_c_st, StatusCode::OK);
    let carol_dsar_ids: Vec<&str> = dsar_c["my_wishes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["id"].as_str())
        .collect();
    assert!(carol_dsar_ids.contains(&pid_a2c.as_str()));

    let (dsar_a_st, dsar_a) = api_json(
        &app,
        Method::GET,
        "/api/compliance/export",
        &fx1.alice_cookie,
        None,
    )
    .await;
    assert_eq!(dsar_a_st, StatusCode::OK);
    let alice_dsar_ids: Vec<&str> = dsar_a["my_wishes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["id"].as_str())
        .collect();
    assert!(alice_dsar_ids.contains(&pid_leo2a.as_str()));
    assert!(!alice_dsar_ids.contains(&pid_a2c.as_str()));
    assert!(!alice_dsar_ids.contains(&pid_a2leo.as_str()));

    // GDPR Art. 17 Account Erasure of Alice:
    let (erase_st, _) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        &fx1.alice_cookie,
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(erase_st, StatusCode::OK);

    // Verify post-erasure state on disk & API:
    // 1) pid_a2c SURVIVED on Carol's wishlist and its JSON file has ZERO reference to alice_id
    let (_, carol_wl_post) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/my-wishlist", fx1.group_id),
        &fx1.carol_cookie,
        None,
    )
    .await;
    assert!(
        carol_wl_post["presents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == pid_a2c)
    );
    let a2c_disk = std::fs::read_to_string(
        dir.path()
            .join("presents")
            .join(format!("{pid_a2c}.json")),
    )
    .unwrap();
    assert!(
        !a2c_disk.contains(&fx1.alice_id),
        "Erased user ID leaked in survived AccountUser present JSON: {a2c_disk}"
    );

    // 2) pid_a2leo SURVIVED on Leo's wishlist and its JSON file has ZERO reference to alice_id
    let (_, bob_others_post) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{}/others-wishlists", fx1.group_id),
        &fx1.bob_cookie,
        None,
    )
    .await;
    assert!(
        bob_others_post["managed_persons"][0]["presents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == pid_a2leo)
    );
    let a2l_disk = std::fs::read_to_string(
        dir.path()
            .join("presents")
            .join(format!("{pid_a2leo}.json")),
    )
    .unwrap();
    assert!(
        !a2l_disk.contains(&fx1.alice_id),
        "Erased user ID leaked in survived ManagedPerson present JSON: {a2l_disk}"
    );

    // 3) pid_leo2a was DELETED on Alice's erasure
    assert!(
        !dir.path()
            .join("presents")
            .join(format!("{pid_leo2a}.json"))
            .exists(),
        "Wish moved onto Alice must be deleted upon Alice's GDPR Art. 17 erasure"
    );
}
