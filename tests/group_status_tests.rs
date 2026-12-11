use std::collections::HashMap;
use std::sync::Arc;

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

                    let entry = idp.codes.lock().await.remove(&code);
                    let Some((expected_challenge, user_key)) = entry else {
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
                                "name": "Bob Chen",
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
                                "name": "Dave Ortiz",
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
            "/authorize",
            get(
                |State(_idp): State<MockIdpState>, Query(_q): Query<HashMap<String, String>>| async move {
                    StatusCode::OK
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

fn extract_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        if s.starts_with(&format!("{name}=")) {
            let pair = s.split(';').next().unwrap_or("");
            if !pair.ends_with('=') {
                return Some(pair.to_owned());
            }
        }
    }
    None
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    let start_resp = app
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
    assert_eq!(start_resp.status(), StatusCode::FOUND);

    let oauth_state_cookie =
        extract_cookie_pair(start_resp.headers(), "apfa_oauth_state").expect("oauth state cookie");
    let location = start_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(location).unwrap();
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let state_param = params.get("state").unwrap().clone();
    let challenge = params.get("code_challenge").unwrap().clone();

    let code = format!("code_{user_key}_{}", &state_param[..8]);
    idp.codes
        .lock()
        .await
        .insert(code.clone(), (challenge, user_key.to_owned()));

    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/google/callback?code={code}&state={state_param}"))
                .header(header::COOKIE, oauth_state_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        cb_resp.status() == StatusCode::FOUND || cb_resp.status() == StatusCode::SEE_OTHER
    );

    extract_cookie_pair(cb_resp.headers(), "apfa_session").expect("session cookie")
}

async fn api_request(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    builder = builder.header("x-requested-with", "fetch");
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
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, headers, val)
}

fn collect_all_json_keys(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_all_json_keys(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_all_json_keys(item, out);
            }
        }
        _ => {}
    }
}

fn assert_status_wire_privacy(payload: &Value, forbidden_secrets: &[&str]) {
    let mut keys = Vec::new();
    collect_all_json_keys(payload, &mut keys);
    for forbidden_key in [
        "purchased",
        "purchased_count",
        "bought_count",
        "claimed_by",
        "claimed_by_id",
        "claimed_by_name",
        "claimed_by_me",
        "is_claimed",
        "claimed_at",
        "buyer",
        "budget",
        "total_budget_cents",
        "subgroup_budgets",
        "remaining_cents",
        "committed_cents",
        "purchased_cents",
        "invite_code",
        "reveal_own_claims",
        "email",
        "contact_email",
        "notes",
        "google_sub",
        "parental_consent_attested",
    ] {
        assert!(
            !keys.iter().any(|k| k == forbidden_key),
            "Group status response leaked forbidden key '{forbidden_key}'! Keys: {keys:?}"
        );
    }

    let raw = serde_json::to_string(payload).unwrap();
    for secret in forbidden_secrets {
        assert!(
            !raw.contains(secret),
            "Group status wire JSON leaked forbidden string '{secret}': {raw}"
        );
    }
}

#[tokio::test]
async fn group_status_http_api_privacy_budgets_small_n_and_missing_actions() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: tmp.path().to_path_buf(),
        static_dir: std::path::PathBuf::from("static"),
        cookie_secure: false,
        allow_private_scrape_urls: false,
        google_oauth: GoogleOAuthConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
        },
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        fly_app_name: None,
        fly_region: None,
        mail: MailConfig {
            provider: MailProviderKind::Disabled,
            resend_api_key: None,
            resend_api_base_url: "https://api.resend.com".to_owned(),
            from_address: None,
            reply_to: None,
            app_public_url: "http://127.0.0.1:3000".to_owned(),
            allow_local_endpoint: false,
        },
        legal: LegalConfig::default(),
        pqc: Default::default(),
    };
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;
    let carol_cookie = login_user(&app, &idp_state, "carol").await;
    let dave_cookie = login_user(&app, &idp_state, "dave").await;

    // 1. Alice creates a circle
    let (st, _, created) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({
            "name": "Winter Gathering 2026",
            "description": "Family holiday gifts",
            "currency": "EUR"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = created["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = created["group"]["invite_code"].as_str().unwrap().to_owned();

    // 2. Authorization checks: 401 unauthenticated, 403 non-member, 404 unknown group
    let (st_unauth, _, _) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        None,
        None,
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st_non_member, _, _) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&dave_cookie),
        None,
    )
    .await;
    assert_eq!(st_non_member, StatusCode::FORBIDDEN);

    let (st_unknown, _, _) = api_request(
        &app,
        Method::GET,
        "/api/groups/does-not-exist/status",
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st_unknown, StatusCode::NOT_FOUND);

    // 3. Bob and Carol join; Alice creates 2 subgroups + 1 empty subgroup + 1 managed child + 1 pending invite
    for cookie in [&bob_cookie, &carol_cookie] {
        let (st, _, _) = api_request(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(cookie),
            Some(json!({ "invite_code": invite_code })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (_, _, sg_r_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_cookie),
        Some(json!({ "name": "Rivera Household", "description": "Alice & kids" })),
    )
    .await;
    let sg_rivera = sg_r_res["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Rivera Household")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, _, sg_c_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_cookie),
        Some(json!({ "name": "Chen Household", "description": "Bob" })),
    )
    .await;
    let sg_chen = sg_c_res["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Chen Household")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_cookie),
        Some(json!({ "name": "Patel Household", "description": "Waiting for assignment" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (_, _, detail) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&alice_cookie),
        None,
    )
    .await;
    let members = detail["group"]["members"].as_array().unwrap();
    let alice_id = members
        .iter()
        .find(|m| m["email"] == "alice@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob_id = members
        .iter()
        .find(|m| m["email"] == "bob@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Assign Alice -> Rivera Household, Bob -> Chen Household; leave Carol unassigned
    for (uid, sg) in [(&alice_id, &sg_rivera), (&bob_id, &sg_chen)] {
        let (st, _, _) = api_request(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_id}/subgroups/assign"),
            Some(&alice_cookie),
            Some(json!({
                "target_kind": "account_user",
                "target_id": uid,
                "subgroup_id": sg
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Add COPPA minor Leo to Rivera Household + pending member Eva
    let (st, _, mp_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Leo Rivera",
            "notes": "Age 7",
            "subgroup_id": sg_rivera,
            "is_minor": true,
            "parental_consent_attested": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let leo_id = mp_res["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&alice_cookie),
        Some(json!({
            "email": "eva.pending@example.com",
            "name": "Eva Pending",
            "subgroup_id": sg_chen,
            "is_admin": false,
            "send_invite_email": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 4. Add Alice's personal wish, Rivera shared wish, and 2 wishes from others (Small-N < 3!)
    let (_, _, p_alice) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Secret Ceramic Teapot",
            "description": "Matte cream",
            "url": "https://shop.example.com/secret-teapot",
            "price_cents": 6500
        })),
    )
    .await;
    let alice_present_id = p_alice["present"]["id"].as_str().unwrap().to_owned();

    let (_, _, p_sg) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Family Espresso Set",
            "description": "4 porcelain cups",
            "url": "https://shop.example.com/family-espresso",
            "price_cents": 9000,
            "target": { "kind": "subgroup", "id": sg_rivera }
        })),
    )
    .await;
    let rivera_present_id = p_sg["present"]["id"].as_str().unwrap().to_owned();

    let (_, _, p_bob) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_cookie),
        Some(json!({
            "name": "Secret Cast Iron Skillet",
            "description": "10 inch seasoned",
            "url": "https://shop.example.com/bob-skillet",
            "price_cents": 4800
        })),
    )
    .await;
    let bob_present_id = p_bob["present"]["id"].as_str().unwrap().to_owned();

    let (_, _, p_leo) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Wooden Train Set",
            "description": "40 pieces",
            "url": "https://shop.example.com/leo-train",
            "price_cents": 3200,
            "target": { "kind": "managed_person", "id": leo_id }
        })),
    )
    .await;
    let leo_present_id = p_leo["present"]["id"].as_str().unwrap().to_owned();

    // Small-N check for Alice (only 2 eligible wishes: Bob + Leo)
    let (st, headers, status_small_n) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        status_small_n["status"]["coordination"]["visibility"],
        "suppressed_small_sample"
    );
    assert!(status_small_n["status"]["coordination"].get("claimed_wish_count").is_none());
    assert!(status_small_n["status"]["coordination"].get("unclaimed_wish_count").is_none());
    assert!(status_small_n["status"]["coordination"].get("coverage_percent").is_none());

    // 5. Add a 3rd eligible wish (Carol) -> reaches threshold >= 3 -> Aggregated!
    let (_, _, p_carol) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&carol_cookie),
        Some(json!({
            "name": "Wool Blanket",
            "description": "Oatmeal knit",
            "url": "https://shop.example.com/carol-blanket",
            "price_cents": 7500
        })),
    )
    .await;
    let carol_present_id = p_carol["present"]["id"].as_str().unwrap().to_owned();

    let (st, _, status_before_budgets_and_shielded_buys) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        status_before_budgets_and_shielded_buys["status"]["coordination"]["visibility"],
        "aggregated"
    );
    assert_eq!(
        status_before_budgets_and_shielded_buys["status"]["coordination"]["eligible_wish_count"],
        3
    );
    assert_eq!(
        status_before_budgets_and_shielded_buys["status"]["coordination"]["shielded_own_wish_count"],
        2
    );
    assert_eq!(
        status_before_budgets_and_shielded_buys["status"]["coordination"]["claimed_wish_count"],
        0
    );
    assert_eq!(
        status_before_budgets_and_shielded_buys["status"]["coordination"]["unclaimed_wish_count"],
        3
    );

    // 6. Private Budget Non-Interference: Alice, Bob, and Carol all set private budgets!
    for (cookie, total, sg_cap) in [
        (&alice_cookie, 25000u64, 10000u64),
        (&bob_cookie, 18000u64, 8000u64),
        (&carol_cookie, 42000u64, 15000u64),
    ] {
        let (st, _, _) = api_request(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_id}/my-budget"),
            Some(cookie),
            Some(json!({
                "total_budget_cents": total,
                "subgroup_budgets": { sg_rivera.clone(): sg_cap }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 7. Surprise Shield Non-Interference: Bob claims & purchases Alice's personal wish,
    //    Carol claims & purchases Rivera shared family wish, AND Alice turns ON admin reveal_own_claims!
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{alice_present_id}/claim"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{alice_present_id}/purchase"),
        Some(&bob_cookie),
        Some(json!({ "purchased": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{rivera_present_id}/claim"),
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{rivera_present_id}/purchase"),
        Some(&carol_cookie),
        Some(json!({ "purchased": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Enable admin reveal_own_claims for Alice — Group Status MUST STILL remain 100% invariant!
    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice_cookie),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, status_after_budgets_and_shielded_buys) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        status_before_budgets_and_shielded_buys,
        status_after_budgets_and_shielded_buys,
        "Private budgets, claims/purchases on viewer's own personal/subgroup wishes, and admin reveal_own_claims MUST NOT alter GET /status"
    );

    // 8. Purchased-State & Buyer-Identity Non-Interference on non-recipient wishes
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_present_id}/claim"),
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, status_after_bob_claimed) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(
        status_after_bob_claimed["status"]["coordination"]["claimed_wish_count"],
        1
    );
    assert_eq!(
        status_after_bob_claimed["status"]["coordination"]["unclaimed_wish_count"],
        2
    );

    // Carol marks Bob's gift as purchased -> Alice's Group Status MUST be byte-for-byte identical!
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_present_id}/purchase"),
        Some(&carol_cookie),
        Some(json!({ "purchased": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, status_after_bob_purchased) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(
        status_after_bob_claimed, status_after_bob_purchased,
        "Marking another member's gift as purchased MUST NOT change GET /status"
    );

    // 9. Strict wire-level negative privacy scan + COPPA is_minor projection
    let rivera_sg = status_after_bob_purchased["status"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == sg_rivera)
        .expect("Rivera Household subgroup");
    assert_eq!(rivera_sg["managed_persons"][0]["name"], "Leo Rivera");
    assert_eq!(rivera_sg["managed_persons"][0]["is_minor"], true);

    assert_status_wire_privacy(
        &status_after_bob_purchased,
        &[
            &invite_code,
            "alice@example.com",
            "bob@example.com",
            "carol@example.com",
            "eva.pending@example.com",
            "Age 7",
            "Secret Ceramic Teapot",
            "Family Espresso Set",
            "Secret Cast Iron Skillet",
            "Wooden Train Set",
            "Wool Blanket",
            &alice_present_id,
            &rivera_present_id,
            &bob_present_id,
            &leo_present_id,
            &carol_present_id,
            "25000",
            "18000",
            "42000",
        ],
    );

    // 10. Non-admin viewer perspective (Bob) -> viewer_is_admin=false, wire privacy intact
    let (st, _, bob_status) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_status["status"]["viewer_is_admin"], false);
    assert_eq!(bob_status["status"]["viewer_is_creator"], false);
    assert_status_wire_privacy(&bob_status, &[&invite_code, "alice@example.com", "Age 7"]);

    // 11. Buyer-identity swap non-interference (Carol unclaims -> Dave joins & claims -> Alice's status identical in coordination)
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&dave_cookie),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Capture Alice's status with Dave in the circle while Carol holds the claim
    let (st, _, status_with_carol_buyer) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Carol unclaims -> Dave claims the same wish
    let (st, _, _) = api_request(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{bob_present_id}/claim"),
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{bob_present_id}/claim"),
        Some(&dave_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, status_with_dave_buyer) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        status_with_carol_buyer, status_with_dave_buyer,
        "Swapping buyer identity from Carol to Dave MUST produce byte-for-byte identical GET /status for Alice"
    );

    // 12. GDPR Art. 17 Account Erasure interaction: Dave erases his account -> GET /status stays healthy & drops Dave
    let (st, _, _) = api_request(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&dave_cookie),
        Some(json!({ "confirm": "DELETE MY ACCOUNT" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, status_after_erasure) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_after_erasure["status"]["totals"]["member_count"], 3);
    assert_status_wire_privacy(&status_after_erasure, &[&invite_code, "dave@example.com"]);
}
