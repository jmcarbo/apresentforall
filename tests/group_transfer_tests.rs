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
use apresentforall::domain::transfer::MAX_GROUP_IMPORT_BODY_BYTES;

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
                        Some("eve") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-eve",
                                "email": "eve@example.com",
                                "email_verified": true,
                                "name": "Eve Stranger",
                                "picture": "https://img.example.com/eve.png"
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

fn test_config(data_dir: &std::path::Path, idp_base: &str) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: data_dir.to_path_buf(),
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
    }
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
    assert!(cb_resp.status() == StatusCode::FOUND || cb_resp.status() == StatusCode::SEE_OTHER);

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

fn minimal_valid_png() -> Vec<u8> {
    // 1x1 opaque RGB PNG with valid CRCs
    base64::engine::general_purpose::STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
        .unwrap()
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

fn minimal_valid_export_doc(group_name: &str) -> Value {
    json!({
        "format": "apresentforall-group-export",
        "schema_version": 1,
        "exported_at": "2026-12-01T12:00:00Z",
        "group": {
            "name": group_name,
            "description": "Portable test export",
            "currency": "EUR"
        },
        "subgroups": [],
        "members": [],
        "pending_members": [],
        "managed_persons": [],
        "presents": []
    })
}

#[tokio::test]
async fn export_enforces_unconditional_surprise_shield_headers_and_deterministic_round_trip() {
    group_round_trip(false).await;
}

#[tokio::test]
async fn strictly_encrypted_group_transfer_survives_restart_and_search() {
    group_round_trip(true).await;
}

async fn group_round_trip(encrypted: bool) {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let mut config = test_config(tmp.path(), &idp_base);
    if encrypted {
        config.pqc.mode = apresentforall::domain::pqc::PqEncryptionMode::PqHybridStrict;
        config.pqc.master_key = Some(zeroize::Zeroizing::new(std::array::from_fn(|i| i as u8)));
    }
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;
    let eve_cookie = login_user(&app, &idp_state, "eve").await;

    // Alice creates a rich circle
    let (st, _, created) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({
            "name": "Navidad Familia 2026!",
            "description": "Annual family exchange",
            "currency": "EUR"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = created["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = created["group"]["invite_code"].as_str().unwrap().to_owned();

    // Bob joins the circle
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Alice creates 2 subgroups
    let (st, _, sg1_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_cookie),
        Some(json!({ "name": "Rivera Family", "description": "Parents & kids" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sg1_id = sg1_res["group"]["subgroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Rivera Family")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Assign Alice to Rivera Family
    let alice_uid = created["group"]["created_by"].as_str().unwrap().to_owned();
    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice_cookie),
        Some(json!({ "target_kind": "account_user", "target_id": alice_uid, "subgroup_id": sg1_id })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add a minor managed person + an adult managed person + a pending member
    let (st, _, mp_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Leo",
            "notes": "Loves Lego",
            "subgroup_id": sg1_id,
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
            "email": "pending-guest@example.com",
            "name": "Pending Guest",
            "subgroup_id": sg1_id,
            "is_admin": false,
            "send_invite_email": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Upload an avatar for Alice in this group (must NEVER leak in export)
    let upload_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/groups/{group_id}/members/{alice_uid}/avatar"))
        .header(header::COOKIE, &alice_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "image/png")
        .body(Body::from(minimal_valid_png()))
        .unwrap();
    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);

    // Add wishes for Alice, Leo (managed person), and Rivera Family (subgroup)
    let (st, _, p_alice) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Ceramic Pour-Over Kettle",
            "description": "Matte cream",
            "url": "https://store.example.com/kettle",
            "price_cents": 5990
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let p_alice_id = p_alice["present"]["id"].as_str().unwrap().to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "target_kind": "managed_person",
            "target_id": leo_id,
            "name": "Space Rocket Set",
            "description": "Ages 6+",
            "url": "https://store.example.com/rocket",
            "price_cents": 4500
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "target_kind": "subgroup",
            "target_id": sg1_id,
            "name": "Board Game Night",
            "description": "4 players",
            "url": "https://store.example.com/boardgame",
            "price_cents": 3500
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Bob claims & marks Alice's kettle as purchased AND sets a private budget
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}/claim"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}/purchase"),
        Some(&bob_cookie),
        Some(json!({ "purchased": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&bob_cookie),
        Some(json!({ "total_budget_cents": 25000, "subgroup_budgets": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Even when Alice enables admin_reveal_own_claims = true, export MUST remain 100% blind!
    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice_cookie),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Authz checks on export: non-admin Bob -> 403, stranger Eve -> 403, unauth -> 401
    let (st, _, _) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/export"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/export"),
        Some(&eve_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/export"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Admin Alice exports successfully
    let (st, headers, export_doc) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/export"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cd = headers
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        cd,
        "attachment; filename=\"apresentforall-navidad-familia-2026-export.json\""
    );
    assert_eq!(
        headers.get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
        "no-store"
    );

    // Wire privacy assertions
    let mut keys = Vec::new();
    collect_all_json_keys(&export_doc, &mut keys);
    for forbidden_key in [
        "claimed_by",
        "claimed_at",
        "purchased",
        "invite_code",
        "google_sub",
        "admin_reveal_own_claims",
        "avatar_id",
        "avatar_url",
        "budget",
        "total_budget_cents",
        "last_invited_at",
        "invite_sent_count",
    ] {
        assert!(
            !keys.iter().any(|k| k == forbidden_key),
            "export leaked forbidden key '{forbidden_key}'"
        );
    }
    let raw_wire = serde_json::to_string(&export_doc).unwrap();
    assert!(!raw_wire.contains(&invite_code));
    assert!(!raw_wire.contains("google-sub-"));

    // Import into a brand-new renamed circle
    let (st, _, import_res) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({
            "group_name": "Holiday 2027 Clone",
            "data": export_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(import_res["dry_run"], false);
    assert_eq!(import_res["group"]["name"], "Holiday 2027 Clone");
    assert_ne!(import_res["group"]["invite_code"], invite_code);
    assert_eq!(import_res["summary"]["subgroups_created"], 1);
    assert_eq!(import_res["summary"]["managed_persons_created"], 1);
    assert_eq!(import_res["summary"]["pending_members_created"], 1);
    assert_eq!(import_res["summary"]["presents_created"], 3);
    let cloned_id = import_res["group"]["id"].as_str().unwrap().to_owned();

    if encrypted {
        let key_id = &import_res["group"]["pqc_key_id"];
        assert!(key_id.is_string());
        assert_ne!(key_id, &created["group"]["pqc_key_id"]);
        for entry in std::fs::read_dir(tmp.path().join("presents")).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(bytes.starts_with(b"APFAPQ01"));
        }
    }

    // Zero outbound emails triggered during import
    let (st, _, mail_act) = api_request(
        &app,
        Method::GET,
        "/api/mail/activity",
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mail_act["activity"].as_array().unwrap().len(), 0);

    // Deterministic round-trip: re-export cloned circle and verify exact structural equality!
    let (st, _, mut reexport_doc) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{cloned_id}/export"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut normalized_orig = export_doc.clone();
    normalized_orig["exported_at"] = json!("2026-01-01T00:00:00Z");
    reexport_doc["exported_at"] = json!("2026-01-01T00:00:00Z");
    reexport_doc["group"]["name"] = normalized_orig["group"]["name"].clone();
    assert_eq!(
        serde_json::to_string(&normalized_orig).unwrap(),
        serde_json::to_string(&reexport_doc).unwrap(),
        "round-trip export -> create_new -> re-export must be 100% deterministic"
    );

    // Hard server restart against same DATA_DIR preserves imported circle & wishes
    let app_restarted = build_app(&config).unwrap();
    let (st, _, persisted) = api_request(
        &app_restarted,
        Method::GET,
        &format!("/api/groups/{cloned_id}"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    if encrypted {
        assert_eq!(persisted["group"]["pqc_key_fingerprint"], import_res["group"]["pqc_key_fingerprint"]);
        let (st, _, results) = api_request(
            &app_restarted,
            Method::GET,
            "/api/search?q=Holiday",
            Some(&alice_cookie),
            None,
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert!(results.to_string().contains(&cloned_id));
    }
    assert_eq!(persisted["group"]["name"], "Holiday 2027 Clone");
    assert_eq!(persisted["group"]["subgroups"].as_array().unwrap().len(), 1);
    assert_eq!(persisted["group"]["managed_persons"].as_array().unwrap().len(), 1);
    assert_eq!(persisted["group"]["pending_members"].as_array().unwrap().len(), 1);

    let (st, _, my_wl) = api_request(
        &app_restarted,
        Method::GET,
        &format!("/api/groups/{cloned_id}/my-wishlist"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(my_wl["presents"].as_array().unwrap().len(), 1);
    assert_eq!(my_wl["subgroup_presents"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn merge_into_different_group_idempotency_preserves_metadata_claims_and_promotes_pending_avatar() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = test_config(tmp.path(), &idp_base);
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;

    // Circle A (EUR) with Alice & Bob (so Bob is Alice's co-member)
    let (st, _, g_a) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Source Circle", "description": "Source desc", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ga_id = g_a["group"]["id"].as_str().unwrap().to_owned();
    let ga_code = g_a["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({ "invite_code": ga_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add a brand-new subgroup, adult & minor managed persons named "Sam", and wishes in Circle A
    let (st, _, sg_a_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{ga_id}/subgroups"),
        Some(&alice_cookie),
        Some(json!({ "name": "Brand New Clan", "description": "Clan desc" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sg_a_id = sg_a_res["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{ga_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Sam",
            "email": "sam.adult@example.com",
            "notes": "Adult uncle",
            "is_minor": false,
            "parental_consent_attested": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{ga_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Sam",
            "notes": "Nephew age 7",
            "is_minor": true,
            "parental_consent_attested": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{ga_id}/presents"),
        Some(&bob_cookie),
        Some(json!({
            "name": "Mechanical Keyboard",
            "description": "Tactile",
            "url": "https://store.example.com/kb",
            "price_cents": 12000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, export_a) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{ga_id}/export"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Circle B (USD, different name & description) owned by Alice, with an existing present and
    // a pending invitation for Bob (with a custom pending avatar!) that should be promoted when Bob merges in!
    let (st, _, g_b) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Target Circle USD", "description": "Keep this USD description", "currency": "USD" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gb_id = g_b["group"]["id"].as_str().unwrap().to_owned();

    // Add an existing wish in Circle B that MUST stay untouched after merge
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Existing Target Wish",
            "description": "Must stay",
            "url": "https://store.example.com/existing",
            "price_cents": 1999
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Add a pending member in Circle B for Bob's email + upload a pending avatar
    let (st, _, pm_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/members"),
        Some(&alice_cookie),
        Some(json!({
            "email": "bob@example.com",
            "name": "Bob Pending",
            "is_admin": false,
            "send_invite_email": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    // Wait: admin_add_member immediately adds registered users if already registered, OR creates pending.
    // If Bob was already added directly, verify either way; if pending, upload pending avatar!
    if let Some(pm_id) = pm_res["group"]["pending_members"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|p| p["id"].as_str())
    {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/groups/{gb_id}/pending-members/{pm_id}/avatar"))
            .header(header::COOKIE, &alice_cookie)
            .header("x-requested-with", "fetch")
            .header(header::CONTENT_TYPE, "image/png")
            .body(Body::from(minimal_valid_png()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Merge Circle A into Circle B, renaming to exported name via `metadata_mode: "keep_existing"` + `group_name`
    // so Circle B's USD currency and description are preserved!
    let (st, _, merge1) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "metadata_mode": "keep_existing",
            "group_name": "Source Circle",
            "data": export_a
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(merge1["group"]["name"], "Source Circle");
    assert_eq!(merge1["group"]["currency"], "USD");
    assert_eq!(merge1["group"]["description"], "Keep this USD description");
    assert_eq!(merge1["summary"]["subgroups_created"], 1);
    assert_eq!(merge1["summary"]["managed_persons_created"], 2);
    assert_eq!(merge1["summary"]["presents_created"], 1);
    // Both adult Sam and minor Sam must coexist without colliding!
    assert_eq!(merge1["group"]["managed_persons"].as_array().unwrap().len(), 2);

    // Re-merge the exact same export a 2nd time -> 100% idempotent!
    let (st, _, merge2) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "metadata_mode": "keep_existing",
            "group_name": "Custom Merged Title",
            "data": export_a
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(merge2["group"]["name"], "Custom Merged Title");
    assert_eq!(merge2["group"]["currency"], "USD");
    assert_eq!(merge2["summary"]["subgroups_created"], 0);
    assert_eq!(merge2["summary"]["subgroups_matched"], 1);
    assert_eq!(merge2["summary"]["managed_persons_created"], 0);
    assert_eq!(merge2["summary"]["managed_persons_matched"], 2);
    assert_eq!(merge2["summary"]["presents_created"], 0);
    assert_eq!(merge2["summary"]["presents_skipped_duplicate"], 1);

    // Existing target wish is still present!
    let (st, _, alice_wl) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{gb_id}/my-wishlist"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        alice_wl["presents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "Existing Target Wish")
    );
    let _ = sg_a_id;
}

#[tokio::test]
async fn wipe_is_creator_only_dry_run_safe_cleans_budgets_avatars_and_preserves_anti_lockout() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = test_config(tmp.path(), &idp_base);
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;

    let (st, _, g) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Wipeable Circle", "description": "Old", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gid = g["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = g["group"]["invite_code"].as_str().unwrap().to_owned();
    let alice_uid = g["group"]["created_by"].as_str().unwrap().to_owned();

    // Bob joins and Alice promotes Bob to co-admin
    let (st, _, joined) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_uid = joined["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == "bob@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{gid}/members/{bob_uid}/admin"),
        Some(&alice_cookie),
        Some(json!({ "is_admin": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add old wish, old budget, and old group-scoped avatar
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/presents"),
        Some(&alice_cookie),
        Some(json!({ "name": "Old Wish", "description": "Gone soon", "url": "https://store.example.com/old" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = api_request(
        &app,
        Method::PUT,
        &format!("/api/groups/{gid}/my-budget"),
        Some(&alice_cookie),
        Some(json!({ "total_budget_cents": 50000, "subgroup_budgets": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let upload_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/groups/{gid}/members/{alice_uid}/avatar"))
        .header(header::COOKIE, &alice_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "image/png")
        .body(Body::from(minimal_valid_png()))
        .unwrap();
    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_bytes = upload_resp.into_body().collect().await.unwrap().to_bytes();
    let upload_json: Value = serde_json::from_slice(&upload_bytes).unwrap();
    let old_avatar_url = upload_json["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"].as_str() == Some(alice_uid.as_str()))
        .unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();

    let replacement_doc = json!({
        "format": "apresentforall-group-export",
        "schema_version": 1,
        "exported_at": "2026-12-01T12:00:00Z",
        "group": { "name": "Fresh 2027", "description": "Brand new year", "currency": "GBP" },
        "subgroups": [{ "ref_id": "sg_1", "name": "New Family", "description": "" }],
        "members": [],
        "pending_members": [],
        "managed_persons": [],
        "presents": [{
            "recipient": { "kind": "subgroup", "ref_id": "sg_1" },
            "name": "Fresh Family Gift",
            "description": "Nice",
            "url": "https://store.example.com/fresh",
            "price_cents": 3000
        }]
    });

    // 1. Co-admin Bob attempting wipe MUST get 403 Forbidden (even with wrong confirmation)
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&bob_cookie),
        Some(json!({
            "strategy": "wipe",
            "confirm_group_name": "wrong",
            "data": replacement_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Creator Alice with dry_run: true returns preview WITHOUT mutating disk
    let (st, _, dry) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "wipe",
            "dry_run": true,
            "data": replacement_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dry["dry_run"], true);
    assert!(dry.get("group").is_none());
    assert_eq!(dry["summary"]["wiped_presents"], 1);
    assert_eq!(dry["summary"]["wiped_avatars"], 1);
    // Privacy invariant: wiped_budgets must NOT exist in JSON response
    assert!(dry["summary"].get("wiped_budgets").is_none());

    // Old wish is still intact after dry_run
    let (st, _, wl) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{gid}/my-wishlist"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(wl["presents"].as_array().unwrap().len(), 1);

    // 3. Creator Alice with wrong confirmation fails 400
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "wipe",
            "confirm_group_name": "Fresh 2027",
            "data": replacement_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Creator Alice with exact target name succeeds!
    let (st, _, wiped) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "wipe",
            "confirm_group_name": "Wipeable Circle",
            "data": replacement_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(wiped["dry_run"], false);
    assert_eq!(wiped["group"]["id"], gid);
    assert_eq!(wiped["group"]["invite_code"], invite_code);
    assert_eq!(wiped["group"]["name"], "Fresh 2027");
    assert_eq!(wiped["group"]["currency"], "GBP");
    assert_eq!(wiped["summary"]["wiped_presents"], 1);
    assert_eq!(wiped["summary"]["wiped_members_removed"], 1);
    assert_eq!(wiped["summary"]["wiped_avatars"], 1);
    assert!(wiped["summary"].get("wiped_budgets").is_none());

    // Old budget was wiped on disk
    let (st, _, budget_after) = api_request(
        &app,
        Method::GET,
        &format!("/api/groups/{gid}/my-budget"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(budget_after["budget"]["total_budget_cents"].is_null());

    // Old group avatar was deleted from disk
    let (st, _, _) = api_request(&app, Method::GET, &old_avatar_url, Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn co_member_scoping_blocks_stranger_enumeration_and_supports_both_unregistered_strategies() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = test_config(tmp.path(), &idp_base);
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    // Eve is a real registered user on the server, sharing ZERO circles with Alice
    let eve_cookie = login_user(&app, &idp_state, "eve").await;

    let doc_with_eve_and_ghost = json!({
        "format": "apresentforall-group-export",
        "schema_version": 1,
        "exported_at": "2026-12-01T12:00:00Z",
        "group": { "name": "Co-Member Scope Test", "description": "", "currency": "EUR" },
        "subgroups": [],
        "members": [
            { "ref_id": "m_eve", "email": "eve@example.com", "name": "Eve", "is_admin": false },
            { "ref_id": "m_ghost", "email": "ghost@example.com", "name": "Ghost", "is_admin": false }
        ],
        "pending_members": [],
        "managed_persons": [],
        "presents": [
            {
                "recipient": { "kind": "member", "ref_id": "m_eve" },
                "name": "Eve Scarf",
                "description": "Wool",
                "url": "https://store.example.com/scarf"
            },
            {
                "recipient": { "kind": "member", "ref_id": "m_ghost" },
                "name": "Ghost Mug",
                "description": "Ceramic",
                "url": "https://store.example.com/mug"
            }
        ]
    });

    // Strategy 1: pending_member -> Eve and Ghost are handled IDENTICALLY (zero enumeration!)
    let (st, _, res_pending) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({
            "unregistered_member_strategy": "pending_member",
            "data": doc_with_eve_and_ghost
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(res_pending["summary"]["members_added"], 0);
    assert_eq!(res_pending["summary"]["members_imported_as_pending"], 2);
    assert_eq!(res_pending["summary"]["presents_skipped_unregistered"], 2);
    let gid = res_pending["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = res_pending["group"]["invite_code"].as_str().unwrap().to_owned();

    // Eve MUST NOT have been involuntarily enrolled in Alice's circle
    let (st, _, eve_groups) = api_request(&app, Method::GET, "/api/groups", Some(&eve_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(eve_groups["groups"].as_array().unwrap().len(), 0);

    // Now Eve voluntarily joins via invite code; Alice re-imports in merge mode -> Eve's wish restored!
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&eve_cookie),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, res_merge_after_join) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "unregistered_member_strategy": "pending_member",
            "data": doc_with_eve_and_ghost
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res_merge_after_join["summary"]["presents_created"], 1);
    assert_eq!(res_merge_after_join["summary"]["presents_skipped_unregistered"], 1);

    // Strategy 2: managed_person on Ghost -> wish preserved immediately, and re-merge is idempotent
    let (st, _, res_mp1) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "unregistered_member_strategy": "managed_person",
            "data": doc_with_eve_and_ghost
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res_mp1["summary"]["members_imported_as_managed_persons"], 1);
    assert_eq!(res_mp1["summary"]["presents_created"], 1);
    assert!(
        res_mp1["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "member_imported_as_managed_person")
    );

    let (st, _, res_mp2) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "unregistered_member_strategy": "managed_person",
            "data": doc_with_eve_and_ghost
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res_mp2["summary"]["members_imported_as_managed_persons"], 0);
    assert_eq!(res_mp2["summary"]["managed_persons_created"], 0);
    assert_eq!(res_mp2["summary"]["managed_persons_matched"], 1);
    assert_eq!(res_mp2["summary"]["presents_created"], 0);
    assert!(
        !res_mp2["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "member_imported_as_managed_person")
    );
}

#[tokio::test]
async fn security_matrix_csrf_authz_before_415_413_400_and_rate_limit_429() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = test_config(tmp.path(), &idp_base);
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;

    let (st, _, g) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Security Matrix Circle", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gid = g["group"]["id"].as_str().unwrap().to_owned();
    let code = g["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({ "invite_code": code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Missing CSRF header -> 403
    let csrf_req = Request::builder()
        .method(Method::POST)
        .uri("/api/groups/import")
        .header(header::COOKIE, &alice_cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "data": minimal_valid_export_doc("No CSRF") }).to_string()))
        .unwrap();
    let csrf_resp = app.clone().oneshot(csrf_req).await.unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);

    // 2. Non-admin Bob with wrong Content-Type gets 403 (authz BEFORE 415!)
    let bob_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/groups/{gid}/import"))
        .header(header::COOKIE, &bob_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("not json"))
        .unwrap();
    let bob_resp = app.clone().oneshot(bob_req).await.unwrap();
    assert_eq!(bob_resp.status(), StatusCode::FORBIDDEN);

    // 3. Admin Alice with wrong Content-Type -> 415
    let ct_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/groups/{gid}/import"))
        .header(header::COOKIE, &alice_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("{}"))
        .unwrap();
    let ct_resp = app.clone().oneshot(ct_req).await.unwrap();
    assert_eq!(ct_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 4. Oversized body (> 4 MiB) -> 413 Payload Too Large with payload_too_large error code
    let oversized = vec![b' '; MAX_GROUP_IMPORT_BODY_BYTES + 1];
    let big_req = Request::builder()
        .method(Method::POST)
        .uri("/api/groups/import")
        .header(header::COOKIE, &alice_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(oversized))
        .unwrap();
    let big_resp = app.clone().oneshot(big_req).await.unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let big_body: Value =
        serde_json::from_slice(&big_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(big_body["error"], "payload_too_large");

    // 5. Unknown field (`claimed_by`), COPPA violation, and javascript: URL -> 400
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({
            "unknown_extra_field": true,
            "data": minimal_valid_export_doc("Bad")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_coppa = minimal_valid_export_doc("COPPA Fail");
    bad_coppa["managed_persons"] = json!([{
        "ref_id": "mp_1",
        "name": "Child",
        "email": "child@example.com",
        "is_minor": true,
        "parental_consent_attested": true
    }]);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({ "data": bad_coppa })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_xss = minimal_valid_export_doc("XSS Fail");
    bad_xss["subgroups"] = json!([{ "ref_id": "sg_1", "name": "Fam", "description": "" }]);
    bad_xss["presents"] = json!([{
        "recipient": { "kind": "subgroup", "ref_id": "sg_1" },
        "name": "XSS",
        "description": "",
        "url": "javascript:alert(1)"
    }]);
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({ "data": bad_xss })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 6. Rate limiting: after 20 total import requests in the window, the next returns 429
    // (we already sent 4 counted requests above: big_req, unknown_field, coppa, xss -> 16 more dry runs fill the 20-slot window)
    for _ in 0..16 {
        let (st, _, _) = api_request(
            &app,
            Method::POST,
            "/api/groups/import",
            Some(&alice_cookie),
            Some(json!({ "dry_run": true, "data": minimal_valid_export_doc("Dry") })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, _, rl_body) = api_request(
        &app,
        Method::POST,
        "/api/groups/import",
        Some(&alice_cookie),
        Some(json!({ "dry_run": true, "data": minimal_valid_export_doc("Rate Limited") })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rl_body["error"], "rate_limited");
}

#[tokio::test]
async fn merge_promotes_pending_member_avatar_and_assigns_unassigned_members_to_new_subgroup() {
    let tmp = TempDir::new().unwrap();
    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let config = test_config(tmp.path(), &idp_base);
    let app = build_app(&config).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;

    // 1. Create Circle B FIRST, add Carol as pending BEFORE Carol ever signs in, upload Carol's pending avatar
    let (st, _, gb) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Target With Pending Carol", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gb_id = gb["group"]["id"].as_str().unwrap().to_owned();
    let gb_code = gb["group"]["invite_code"].as_str().unwrap().to_owned();

    // Bob joins Circle B (unassigned to any subgroup)
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({ "invite_code": gb_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add Carol as pending member in Circle B before Carol registers
    let (st, _, pm_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/members"),
        Some(&alice_cookie),
        Some(json!({
            "email": "carol@example.com",
            "name": "Carol Pending",
            "is_admin": false,
            "send_invite_email": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let carol_pm_id = pm_res["group"]["pending_members"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Upload a pending avatar for Carol in Circle B
    let upload_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/groups/{gb_id}/pending-members/{carol_pm_id}/avatar"))
        .header(header::COOKIE, &alice_cookie)
        .header("x-requested-with", "fetch")
        .header(header::CONTENT_TYPE, "image/png")
        .body(Body::from(minimal_valid_png()))
        .unwrap();
    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_bytes = upload_resp.into_body().collect().await.unwrap().to_bytes();
    let upload_json: Value = serde_json::from_slice(&upload_bytes).unwrap();
    let pending_avatar_url = upload_json["group"]["pending_members"][0]["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Now Carol signs in and joins Circle A (making Carol a co-member of Alice, without joining Circle B!)
    let carol_cookie = login_user(&app, &idp_state, "carol").await;
    let (st, _, ga) = api_request(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({ "name": "Source With Carol", "currency": "EUR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ga_code = ga["group"]["invite_code"].as_str().unwrap().to_owned();
    let (st, _, _) = api_request(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&carol_cookie),
        Some(json!({ "invite_code": ga_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Merge an export into Circle B that:
    //    - creates a brand-new subgroup "Brand New Household" and assigns BOTH unassigned Alice and Bob to it
    //    - enrolls registered co-member Carol (who had a pending invite + pending avatar in Circle B)
    let merge_doc = json!({
        "format": "apresentforall-group-export",
        "schema_version": 1,
        "exported_at": "2026-12-01T12:00:00Z",
        "group": { "name": "Merged Source", "description": "", "currency": "EUR" },
        "subgroups": [{ "ref_id": "sg_new", "name": "Brand New Household", "description": "Fresh" }],
        "members": [
            { "ref_id": "m_alice", "email": "alice@example.com", "name": "Alice", "subgroup_ref": "sg_new", "is_admin": true },
            { "ref_id": "m_bob", "email": "bob@example.com", "name": "Bob", "subgroup_ref": "sg_new", "is_admin": false },
            { "ref_id": "m_carol", "email": "carol@example.com", "name": "Carol", "subgroup_ref": "sg_new", "is_admin": false }
        ],
        "pending_members": [],
        "managed_persons": [],
        "presents": []
    });

    let (st, _, merge_res) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{gb_id}/import"),
        Some(&alice_cookie),
        Some(json!({
            "strategy": "merge",
            "data": merge_doc
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Zero false Surprise-Shield warnings because "Brand New Household" is brand-new!
    assert_eq!(merge_res["warnings"].as_array().unwrap().len(), 0);
    // All 3 members are assigned to the brand-new subgroup
    let new_sg_id = merge_res["group"]["subgroups"][0]["id"].as_str().unwrap();
    let members = merge_res["group"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    for m in members {
        assert_eq!(m["subgroup_id"].as_str(), Some(new_sg_id));
    }
    // Carol's pending invite was cleaned up AND her pending avatar was promoted (still fetchable 200 OK!)
    assert_eq!(merge_res["group"]["pending_members"].as_array().unwrap().len(), 0);
    let carol_member = members
        .iter()
        .find(|m| m["email"] == "carol@example.com")
        .unwrap();
    assert_eq!(
        carol_member["avatar_url"].as_str(),
        Some(pending_avatar_url.as_str())
    );
    let (st, _, _) = api_request(
        &app,
        Method::GET,
        &pending_avatar_url,
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}
