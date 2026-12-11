//! Live HTTP & Integration Formal Witness Suite for Global & Faceted Search
//! (Verus Theorems 52, 53, 54, and 56):
//! - Byte-for-byte differential Surprise Shield non-interference (personal & subgroup wishes,
//!   including with admin reveal toggled ON)
//! - Cross-group isolation & uniform 404 zero-existence-oracle defense
//! - Bounded query / token / limit / price validation
//! - Disjunctive facet count conservation & exact grouping partition
//! - Wire-level key walk (no leaked claim fields, emails, budgets, or HTML marks)
//! - Single-scan batch `FilePresentRepository::list_by_groups` & per-user rate limit

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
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

use apresentforall::adapters::outbound::fs::group_lock::InMemoryGroupLock;
use apresentforall::adapters::outbound::fs::group_repo::FileGroupRepository;
use apresentforall::adapters::outbound::fs::present_repo::FilePresentRepository;
use apresentforall::adapters::outbound::fs::user_repo::FileUserRepository;
use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::application::ports::PresentRepository;
use apresentforall::application::search_service::SearchService;
use apresentforall::build_app;
use apresentforall::config::{AppConfig, MailConfig, MailProviderKind};
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{GroupId, UserId};
use apresentforall::domain::search::{
    SEARCH_MAX_LIMIT, SEARCH_MAX_QUERY_LEN, SearchQuery,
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
            get(
                |State(idp): State<MockIdpState>, Query(q): Query<HashMap<String, String>>| async move {
                    let challenge = q.get("code_challenge").cloned().unwrap_or_default();
                    let user_key = q
                        .get("user")
                        .cloned()
                        .unwrap_or_else(|| "alice".to_owned());
                    let code = format!("code_{}_{}", user_key, uuid::Uuid::new_v4());
                    idp.codes
                        .lock()
                        .await
                        .insert(code.clone(), (challenge, user_key));
                    Json(json!({"code": code}))
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve mock idp");
    });

    (format!("http://{addr}"), state)
}

async fn setup_test_app() -> (Router, String, MockIdpState, TempDir) {
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let dir = TempDir::new().expect("tempdir");

    let mut config = AppConfig::from_lookup(|_| None);
    config.data_dir = dir.path().to_path_buf();
    config.static_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static");
    config.cookie_secure = false;
    config.allow_private_scrape_urls = true;
    config.google_oauth = GoogleOAuthConfig {
        client_id: "test-client-id".to_owned(),
        client_secret: "test-client-secret".to_owned(),
        redirect_uri: "http://127.0.0.1/auth/google/callback".to_owned(),
        auth_url: format!("{idp_base}/auth"),
        token_url: format!("{idp_base}/token"),
        userinfo_url: format!("{idp_base}/userinfo"),
    };
    config.mail = MailConfig {
        provider: MailProviderKind::Disabled,
        resend_api_key: None,
        resend_api_base_url: "https://api.resend.com".to_owned(),
        from_address: None,
        reply_to: None,
        app_public_url: "http://127.0.0.1".to_owned(),
        allow_local_endpoint: false,
    };

    let router = build_app(&config).expect("build_app");
    (router, idp_base, idp_state, dir)
}

async fn login_user(app: &Router, idp_state: &MockIdpState, user_key: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_redirection(), "expected redirect from /auth/google, got {}", resp.status());
    let oauth_state_cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("apfa_oauth_state="))
        .expect("oauth state cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(loc).unwrap();
    let mut state_param = String::new();
    let mut challenge_param = String::new();
    for (k, v) in parsed.query_pairs() {
        if k == "state" {
            state_param = v.into_owned();
        } else if k == "code_challenge" {
            challenge_param = v.into_owned();
        }
    }
    let code = format!("code_{}_{}", user_key, uuid::Uuid::new_v4());
    idp_state
        .codes
        .lock()
        .await
        .insert(code.clone(), (challenge_param, user_key.to_owned()));

    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/auth/google/callback?code={code}&state={state_param}"
                ))
                .header(header::COOKIE, oauth_state_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb.status().is_redirection(), "expected redirect from /auth/google/callback, got {}", cb.status());
    cb.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("apfa_session="))
        .expect("session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn api_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-Requested-With", "fetch")
        .header("Host", "127.0.0.1");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = if let Some(json_val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&json_val).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, bytes, parsed)
}

fn assert_wire_search_privacy(val: &Value) {
    let forbidden_everywhere = [
        "email",
        "contact_email",
        "google_sub",
        "invite_code",
        "budget_cents",
        "total_budget_cents",
        "committed_cents",
    ];
    let shielded_keys = [
        "claim_status",
        "claimed_by_id",
        "claimed_by_name",
        "claimed_by_me",
        "purchased",
    ];

    if let Some(results) = val.get("results").and_then(Value::as_array) {
        for item in results {
            let obj = item.as_object().expect("result item object");
            for key in forbidden_everywhere {
                assert!(
                    !obj.contains_key(key),
                    "forbidden PII/budget key '{key}' leaked on search result wire payload: {item}"
                );
            }
            let kind = obj.get("entity_kind").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "my_wish" | "group" | "person" | "subgroup") {
                for key in shielded_keys {
                    assert!(
                        !obj.contains_key(key),
                        "Surprise Shield key '{key}' leaked on '{kind}' item: {item}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn test_theorem_52_http_differential_surprise_shield_non_interference() {
    let (app, _idp_base, idp_state, _dir) = setup_test_app().await;
    let alice = login_user(&app, &idp_state, "alice").await;
    let bob = login_user(&app, &idp_state, "bob").await;

    let (_, _, _, me_alice) = api_json(&app, Method::GET, "/api/me", Some(&alice), None).await;
    let alice_id = me_alice["id"]
        .as_str()
        .or_else(|| me_alice["user"]["id"].as_str())
        .expect("alice id from /api/me")
        .to_owned();

    // Create circle as Alice, Bob joins
    let (st, _, _, grp) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice),
        Some(json!({ "name": "Rivera Holiday", "description": "Family gifts", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = grp["group"]["id"].as_str().unwrap().to_owned();
    let invite = grp["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob),
        Some(json!({ "invite_code": invite })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Enable admin reveal_own_claims for Alice — Global Search MUST remain unconditionally blind!
    let (st, _, _, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Create subgroup and assign Alice to it
    let (st, _, _, sg) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice),
        Some(json!({ "name": "Rivera Household", "description": "Shared home" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sg_id = sg["subgroup"]["id"]
        .as_str()
        .or_else(|| sg["group"]["subgroups"][0]["id"].as_str())
        .expect("subgroup id")
        .to_owned();

    let (st, _, _, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice),
        Some(json!({
            "target_kind": "account_user",
            "target_id": alice_id,
            "subgroup_id": sg_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add Alice's personal wish, Alice's family shared wish, and Bob's wish
    let (st, _, _, w_personal) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice),
        Some(json!({
            "name": "Ceramic Pour-Over Kettle",
            "description": "Matte white gooseneck",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 4900
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let w_personal_id = w_personal["present"]["id"].as_str().unwrap().to_owned();

    let (st, _, _, w_subgroup) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice),
        Some(json!({
            "name": "Family Espresso Machine",
            "description": "Shared kitchen gift",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 12900,
            "target": { "kind": "subgroup", "id": sg_id }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let w_subgroup_id = w_subgroup["present"]["id"].as_str().unwrap().to_owned();

    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob),
        Some(json!({
            "name": "Mechanical Keyboard",
            "description": "Quiet tactile switches",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 9500
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let queries = [
        "/api/search?q=kettle",
        "/api/search?q=espresso&group_by=entity",
        "/api/search?q=bob",
        "/api/search?entity=my_wish&group_by=group",
        "/api/search?status=available",
        "/api/search?status=claimed_by_other",
        "/api/search?status=purchased",
        "/api/search?group_by=entity&sort=recent",
    ];

    let mut before_bytes = Vec::new();
    for q in queries {
        let (st, headers, bytes, val) = api_json(&app, Method::GET, q, Some(&alice), None).await;
        assert_eq!(st, StatusCode::OK, "query failed: {q}");
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_wire_search_privacy(&val);
        before_bytes.push(bytes);
    }

    // Bob claims & purchases BOTH Alice's personal wish AND Alice's subgroup wish
    for pid in [&w_personal_id, &w_subgroup_id] {
        let (st, _, _, _) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/claim"),
            Some(&bob),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _, _) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/purchase"),
            Some(&bob),
            Some(json!({ "purchased": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Re-run all queries as Alice: responses MUST be byte-for-byte identical!
    for (idx, q) in queries.iter().enumerate() {
        let (st, _, after_bytes, val) = api_json(&app, Method::GET, q, Some(&alice), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_wire_search_privacy(&val);
        assert_eq!(
            before_bytes[idx], after_bytes,
            "Theorem 52 FAILED: byte-level differential Surprise Shield leak on {q}"
        );
    }
}

#[tokio::test]
async fn test_theorem_53_http_cross_group_isolation_and_zero_existence_oracle() {
    let (app, _idp_base, idp_state, _dir) = setup_test_app().await;
    let alice = login_user(&app, &idp_state, "alice").await;
    let carol = login_user(&app, &idp_state, "carol").await;

    // Unauthenticated search -> 401 + no-store
    let (st, headers, _, _) = api_json(&app, Method::GET, "/api/search?q=test", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Alice has Group A, Carol has private Group B with secret wish
    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice),
        Some(json!({ "name": "Alice Circle", "description": "", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _, grp_b) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&carol),
        Some(json!({ "name": "Carol Secret Circle", "description": "", "currency": "USD" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let grp_b_id = grp_b["group"]["id"].as_str().unwrap().to_owned();

    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{grp_b_id}/presents"),
        Some(&carol),
        Some(json!({
            "name": "TopSecretDiamondWatch",
            "description": "Gift notes",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 50000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Alice cannot see Carol's wish or circle in global search
    let (st, _, _, val) = api_json(
        &app,
        Method::GET,
        "/api/search?q=TopSecretDiamondWatch",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["total_matches"], 0);
    assert!(val["results"].as_array().unwrap().is_empty());
    let facet_groups: Vec<&str> = val["facets"]["by_group"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert!(!facet_groups.contains(&grp_b_id.as_str()));

    // Zero existence oracle: unauthorized existing group vs nonexistent UUID vs malformed ID
    let (st1, _, body1, _) = api_json(
        &app,
        Method::GET,
        &format!("/api/search?group_id={grp_b_id}"),
        Some(&alice),
        None,
    )
    .await;
    let (st2, _, body2, _) = api_json(
        &app,
        Method::GET,
        "/api/search?group_id=00000000-0000-0000-0000-000000000000",
        Some(&alice),
        None,
    )
    .await;
    let (st3, _, body3, _) = api_json(
        &app,
        Method::GET,
        "/api/search?group_id=..%2Fetc%2Fpasswd",
        Some(&alice),
        None,
    )
    .await;

    assert_eq!(st1, StatusCode::NOT_FOUND);
    assert_eq!(st2, StatusCode::NOT_FOUND);
    assert_eq!(st3, StatusCode::NOT_FOUND);
    assert_eq!(body1, body2);
    assert_eq!(body1, body3);
}

#[tokio::test]
async fn test_theorem_53_and_54_and_56_bounds_facets_grouping_and_xss_safety() {
    let (app, _idp_base, idp_state, _dir) = setup_test_app().await;
    let alice = login_user(&app, &idp_state, "alice").await;
    let bob = login_user(&app, &idp_state, "bob").await;

    // Query bounds checks
    let max_q = "a".repeat(SEARCH_MAX_QUERY_LEN);
    let over_q = "a".repeat(SEARCH_MAX_QUERY_LEN + 1);
    let (st_ok, _, _, _) = api_json(
        &app,
        Method::GET,
        &format!("/api/search?q={max_q}"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let (st_over, _, _, _) = api_json(
        &app,
        Method::GET,
        &format!("/api/search?q={over_q}"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st_over, StatusCode::BAD_REQUEST);

    let (st_tok, _, _, _) = api_json(
        &app,
        Method::GET,
        "/api/search?q=a+b+c+d+e+f+g+h+i+j+k",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st_tok, StatusCode::BAD_REQUEST);

    let (st_lim0, _, _, _) =
        api_json(&app, Method::GET, "/api/search?limit=0", Some(&alice), None).await;
    assert_eq!(st_lim0, StatusCode::BAD_REQUEST);

    let (st_lim_over, _, _, _) = api_json(
        &app,
        Method::GET,
        &format!("/api/search?limit={}", SEARCH_MAX_LIMIT + 1),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st_lim_over, StatusCode::BAD_REQUEST);

    // Seed 2 circles + wishes + XSS canary
    let (st, _, _, g1) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice),
        Some(json!({ "name": "Circle Alpha", "description": "", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let g1_id = g1["group"]["id"].as_str().unwrap().to_owned();
    let inv1 = g1["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob),
        Some(json!({ "invite_code": inv1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice),
        Some(json!({ "name": "Circle Beta", "description": "", "currency": "USD" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let xss_title = "Ceramic <img src=x onerror=alert(1)> Kettle";
    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{g1_id}/presents"),
        Some(&alice),
        Some(json!({
            "name": xss_title,
            "description": "Gift notes",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 3500
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _, bob_w) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{g1_id}/presents"),
        Some(&bob),
        Some(json!({
            "name": "Board Game Deluxe",
            "description": "Gift notes",
            "url": "https://shop.example/item",
            "image_url": null,
            "price_cents": 6000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob_w_id = bob_w["present"]["id"].as_str().unwrap().to_owned();

    // Alice claims Bob's wish -> shows in `buying`
    let (st, _, _, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{g1_id}/presents/{bob_w_id}/claim"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Check facet conservation & grouping partition for group_by=entity and group_by=group
    for gb in ["entity", "group"] {
        let (st, _, _, val) = api_json(
            &app,
            Method::GET,
            &format!("/api/search?group_by={gb}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_wire_search_privacy(&val);

        let total = val["total_matches"].as_u64().unwrap() as usize;
        let entity_sum: usize = val["facets"]["by_entity"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["count"].as_u64().unwrap() as usize)
            .sum();
        let group_sum: usize = val["facets"]["by_group"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["count"].as_u64().unwrap() as usize)
            .sum();
        let status_sum: usize = val["facets"]["by_status"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["count"].as_u64().unwrap() as usize)
            .sum();
        let non_recipient_wishes: usize = val["facets"]["by_entity"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| matches!(e["entity_kind"].as_str(), Some("other_wish" | "buying")))
            .map(|e| e["count"].as_u64().unwrap() as usize)
            .sum();

        assert_eq!(entity_sum, total);
        assert_eq!(group_sum, total);
        assert_eq!(status_sum, non_recipient_wishes);

        let results = val["results"].as_array().unwrap();
        let mut seen = BTreeSet::new();
        for bucket in val["groups"].as_array().unwrap() {
            let idxs = bucket["item_indices"].as_array().unwrap();
            assert!(!idxs.is_empty());
            for idx in idxs {
                let i = idx.as_u64().unwrap() as usize;
                assert!(i < results.len());
                assert!(seen.insert(i), "duplicate index in group partition");
            }
        }
        assert_eq!(seen.len(), results.len(), "group partition dropped items");
    }

    // Theorem 54: Disjunctive (exclude-self) facets, price_buckets conservation & limit=1 truncation
    let (st, _, raw_filtered, filtered_val) = api_json(
        &app,
        Method::GET,
        "/api/search?entity=my_wish&group_by=entity",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_wire_search_privacy(&filtered_val);
    let filtered_total = filtered_val["total_matches"].as_u64().unwrap() as usize;
    assert!(filtered_total >= 1);
    let filtered_entity_sum: usize = filtered_val["facets"]["by_entity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["count"].as_u64().unwrap() as usize)
        .sum();
    // Disjunctive by_entity excludes the entity filter itself, so sum(by_entity) > total_matches when other entities exist!
    assert!(
        filtered_entity_sum > filtered_total,
        "Disjunctive by_entity must include non-selected entities"
    );
    // When entity=my_wish, by_status MUST sum to 0 (Surprise Shield excludes MyWish from status facets!)
    let filtered_status_sum: usize = filtered_val["facets"]["by_status"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["count"].as_u64().unwrap() as usize)
        .sum();
    assert_eq!(filtered_status_sum, 0);
    // Raw-byte PII exclusion: zero emails or invite codes anywhere in raw response
    let raw_filtered_str = String::from_utf8_lossy(&raw_filtered);
    assert!(!raw_filtered_str.contains("@example.com"));

    // price_buckets conservation & truncation pre-limit totals
    let (st, _, _, trunc_val) = api_json(
        &app,
        Method::GET,
        "/api/search?limit=1&group_by=entity",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trunc_val["results"].as_array().unwrap().len(), 1);
    assert!(trunc_val["truncated"].as_bool().unwrap());
    let price_sum: usize = trunc_val["facets"]["price_buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["count"].as_u64().unwrap() as usize)
        .sum();
    let wish_entity_sum: usize = trunc_val["facets"]["by_entity"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| matches!(e["entity_kind"].as_str(), Some("my_wish" | "other_wish" | "buying")))
        .map(|e| e["count"].as_u64().unwrap() as usize)
        .sum();
    assert_eq!(price_sum, wish_entity_sum, "price_buckets must conserve total wishes");

    // Repeated entity params merge cleanly (?entity=my_wish&entity=buying)
    let (st, _, _, multi_val) = api_json(
        &app,
        Method::GET,
        "/api/search?entity=my_wish&entity=buying",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        multi_val["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| matches!(r["entity_kind"].as_str(), Some("my_wish" | "buying")))
    );

    // Duplicate single-valued params & invalid price combos return uniform JSON 400 (never plain text!)
    for bad_uri in [
        "/api/search?q=a&q=b",
        "/api/search?limit=1&limit=2",
        "/api/search?has_price=false&min_price_cents=100",
        "/api/search?min_price_cents=5000&max_price_cents=1000",
        "/api/search?status=not_a_real_status",
        "/api/search?sort=invalid_sort",
        "/api/search?group_by=invalid_group",
        &format!("/api/search?q={}", "a".repeat(1025)),
        &format!("/api/search?status={}", "x".repeat(130)),
    ] {
        let (st, _, raw_err, err_val) =
            api_json(&app, Method::GET, bad_uri, Some(&alice), None).await;
        let raw_err_str = String::from_utf8_lossy(&raw_err);
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_uri}, body={raw_err_str}"
        );
        assert!(
            err_val.is_object() && err_val.get("error").is_some(),
            "expected structured JSON ApiError for {bad_uri}, got: {raw_err_str}"
        );
    }

    // Punctuation-only non-empty query returns 0 matches (never dumps all items)
    let (st, _, _, punct_val) = api_json(
        &app,
        Method::GET,
        "/api/search?q=!!!",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(punct_val["total_matches"].as_u64().unwrap(), 0);

    // Turkish 'İ' normalization (U+0130 -> 'i' without space injection)
    assert_eq!(
        apresentforall::domain::search::normalize_search_text("İstanbul Café"),
        "istanbul cafe"
    );

    // Theorem 56: XSS canary returned as exact plain text without injected <mark> tags
    let (st, _, _, val) = api_json(
        &app,
        Method::GET,
        "/api/search?q=Kettle",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hit = &val["results"][0];
    assert_eq!(hit["title"].as_str().unwrap(), xss_title);
    assert!(!hit["title"].as_str().unwrap().contains("<mark"));
}

#[tokio::test]
async fn test_batch_list_by_groups_and_search_rate_limit() {
    use apresentforall::domain::entities::{Present, RecipientTarget};
    use apresentforall::domain::ids::PresentId;

    let dir = TempDir::new().expect("tempdir");
    let group_repo = Arc::new(FileGroupRepository::new(dir.path()).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(dir.path()).unwrap());
    let user_repo = Arc::new(FileUserRepository::new(dir.path()).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());

    // Batch read on empty set returns empty immediately
    let empty_ids: HashSet<GroupId> = HashSet::new();
    assert!(present_repo.list_by_groups(&empty_ids).await.unwrap().is_empty());

    // Non-vacuous multi-group batch filtering test across 3 distinct groups
    let now = chrono::Utc::now();
    let g1 = GroupId::new("g-batch-1");
    let g2 = GroupId::new("g-batch-2");
    let g3 = GroupId::new("g-batch-3");
    let owner = UserId::new("u-owner");
    for (pid, gid, name) in [
        ("p-1", &g1, "Item G1"),
        ("p-2", &g2, "Item G2"),
        ("p-3", &g3, "Item G3 (Excluded)"),
    ] {
        let p = Present {
            id: PresentId::new(pid),
            group_id: gid.clone(),
            recipient_id: owner.clone(),
            recipient_target: Some(RecipientTarget::AccountUser(owner.clone())),
            name: name.to_owned(),
            description: "desc".to_owned(),
            url: "https://shop.example/p".to_owned(),
            image_url: None,
            price_cents: Some(2500),
            claimed_by: None,
            claimed_at: None,
            purchased: false,
            created_by: Some(owner.clone()),
            created_at: now,
            updated_at: now,
        };
        present_repo.create(&p).await.unwrap();
    }
    let subset: HashSet<GroupId> = [g1.clone(), g2.clone()].into_iter().collect();
    let fetched = present_repo.list_by_groups(&subset).await.unwrap();
    assert_eq!(fetched.len(), 2);
    assert!(fetched.iter().all(|p| p.group_id == g1 || p.group_id == g2));
    assert!(fetched.iter().all(|p| p.group_id != g3));

    // SearchService per-user rate limit enforcement
    let svc = SearchService::new(group_repo, present_repo, user_repo, group_lock)
        .with_rate_limit(2, Duration::from_secs(60));
    let actor = UserId::new("u-rate-test");
    let q = SearchQuery::default();

    assert!(svc.search(&actor, &q).await.is_ok());
    assert!(svc.search(&actor, &q).await.is_ok());
    let err = svc.search(&actor, &q).await.unwrap_err();
    assert!(matches!(err, DomainError::RateLimited(_)));
}
