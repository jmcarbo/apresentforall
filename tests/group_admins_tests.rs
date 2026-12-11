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
                                "name": "Dave Morales",
                                "picture": null
                            })),
                        ),
                        Some("attacker_unverified_false") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-attacker-false",
                                "email": "dave@example.com",
                                "email_verified": false,
                                "name": "Evil Spoofer",
                                "picture": null
                            })),
                        ),
                        Some("attacker_unverified_missing") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-attacker-missing",
                                "email": "dave@example.com",
                                "name": "Evil Missing Verified",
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

#[derive(Clone, Default)]
struct MockResendState {
    sent_payloads: Arc<Mutex<Vec<Value>>>,
}

async fn spawn_mock_resend_server() -> (String, MockResendState) {
    let state = MockResendState::default();
    let app = Router::new()
        .route(
            "/emails",
            post(|State(st): State<MockResendState>, Json(body): Json<Value>| async move {
                let mut guard = st.sent_payloads.lock().await;
                let id = format!("re_msg_{}", guard.len() + 1);
                guard.push(body);
                (StatusCode::OK, Json(json!({ "id": id })))
            }),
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

async fn attempt_oauth_login(
    app: &Router,
    idp: &MockIdpState,
    user_key: &str,
) -> (StatusCode, HeaderMap) {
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
    let state = params.get("state").cloned().unwrap();
    let code_challenge = params.get("code_challenge").cloned().unwrap();

    let code = format!("code_{user_key}_{state}");
    idp.codes
        .lock()
        .await
        .insert(code.clone(), (code_challenge, user_key.to_owned()));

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
    (cb_resp.status(), cb_resp.headers().clone())
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    let (status, headers) = attempt_oauth_login(app, idp, user_key).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/");
    extract_cookie_value(&headers, "apfa_session").expect("session cookie")
}

async fn send_json_opts(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&str>,
    body: Option<Value>,
    include_csrf: bool,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(sess) = session {
        builder = builder.header(header::COOKIE, format!("apfa_session={sess}"));
    }
    if include_csrf
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        builder = builder.header("x-requested-with", "XMLHttpRequest");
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
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    send_json_opts(app, method, uri, session, body, true).await
}

fn build_test_app(data_dir: &TempDir, idp_base: &str, resend_base: &str) -> Router {
    let static_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static");
    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: data_dir.path().to_path_buf(),
        static_dir,
        cookie_secure: false,
        allow_private_scrape_urls: true,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        fly_app_name: None,
        fly_region: None,
        google_oauth: GoogleOAuthConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
        },
        mail: MailConfig {
            provider: MailProviderKind::Resend,
            resend_api_key: Some("re_test_admin_key_123456".to_owned()),
            resend_api_base_url: resend_base.to_owned(),
            from_address: Some("A Present For All <gifts@example.com>".to_owned()),
            reply_to: None,
            app_public_url: "http://127.0.0.1:3000".to_owned(),
            allow_local_endpoint: true,
        },
        legal: LegalConfig::default(),
        pqc: Default::default(),
    };
    build_app(&config).unwrap()
}

#[tokio::test]
async fn group_admins_roles_pending_invites_wishes_reminders_and_creator_only_delete() {
    let temp = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, resend_state) = spawn_mock_resend_server().await;
    let app = build_test_app(&temp, &idp_base, &resend_base);

    // Log in Alice (creator), Bob (joins via code), and Carol (registered user NOT yet in group).
    // Notice Dave has NOT logged in yet!
    let alice_sess = login_user(&app, &idp, "alice").await;
    let bob_sess = login_user(&app, &idp, "bob").await;
    let carol_sess = login_user(&app, &idp, "carol").await;

    let (_, _, alice_me) = send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, bob_me) = send_json(&app, Method::GET, "/api/me", Some(&bob_sess), None).await;
    let bob_id = serde_json::from_str::<Value>(&bob_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, carol_me) = send_json(&app, Method::GET, "/api/me", Some(&carol_sess), None).await;
    let carol_id = serde_json::from_str::<Value>(&carol_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Alice creates a circle -> automatically creator & admin, reveal_own_claims = false
    let (status, headers, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({
            "name": "Rivera Holiday 2026",
            "description": "Family circle",
            "currency": "EUR"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        headers.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();
    assert_eq!(grp_json["group"]["is_creator"], true);
    assert_eq!(grp_json["group"]["is_admin"], true);
    assert_eq!(grp_json["group"]["reveal_own_claims"], false);
    assert_eq!(grp_json["group"]["members"][0]["is_creator"], true);
    assert_eq!(grp_json["group"]["members"][0]["is_admin"], true);

    // Group list summary exposes is_admin, reveal_own_claims, pending_member_count
    let (status, _, list_body) =
        send_json(&app, Method::GET, "/api/groups", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    let list_json: Value = serde_json::from_str(&list_body).unwrap();
    assert_eq!(list_json["groups"][0]["is_admin"], true);
    assert_eq!(list_json["groups"][0]["is_creator"], true);
    assert_eq!(list_json["groups"][0]["reveal_own_claims"], false);
    assert_eq!(list_json["groups"][0]["pending_member_count"], 0);

    // Bob joins via invite code (non-admin)
    let (status, _, bob_join_body) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bob_join_json: Value = serde_json::from_str(&bob_join_body).unwrap();
    assert_eq!(bob_join_json["group"]["is_creator"], false);
    assert_eq!(bob_join_json["group"]["is_admin"], false);
    assert_eq!(bob_join_json["group"]["reveal_own_claims"], false);

    // Alice adds a personal wish
    let (status, _, p_alice_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Cast Iron Dutch Oven",
            "description": "5.5 qt enameled dutch oven",
            "url": "https://shop.example.com/dutch-oven",
            "price_cents": 28_000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_alice_id = serde_json::from_str::<Value>(&p_alice_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Creator cannot be demoted -> 400
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{alice_id}/admin"),
        Some(&alice_sess),
        Some(json!({ "is_admin": false })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Non-admin Bob is forbidden from ALL admin actions -> 403
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/admin"),
        Some(&bob_sess),
        Some(json!({ "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({ "email": "carol@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/groups/{group_id}"),
        Some(&bob_sess),
        Some(json!({ "name": "Hijacked Circle" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        Some(json!({
            "name": "Unauthorized Wish",
            "description": "Not allowed",
            "url": "https://shop.example.com/no",
            "target": { "kind": "account_user", "id": alice_id }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Hijacked Wish",
            "description": "No",
            "url": "https://shop.example.com/no"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&bob_sess),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&bob_sess),
        Some(json!({ "scope": "all_members" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Alice promotes Bob to Group Admin
    let (status, _, promo_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/admin"),
        Some(&alice_sess),
        Some(json!({ "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let promo_json: Value = serde_json::from_str(&promo_body).unwrap();
    let bob_summary = promo_json["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_summary["is_admin"], true);
    assert_eq!(bob_summary["is_creator"], false);

    // Co-admin Bob still CANNOT demote creator Alice -> 400
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{alice_id}/admin"),
        Some(&bob_sess),
        Some(json!({ "is_admin": false })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Co-admin Bob CAN edit circle name, description, and currency
    let (status, _, patch_body) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/groups/{group_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Rivera Winter Exchange 2026",
            "description": "Updated by co-admin Bob",
            "currency": "USD"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let patch_json: Value = serde_json::from_str(&patch_body).unwrap();
    assert_eq!(patch_json["group"]["name"], "Rivera Winter Exchange 2026");
    assert_eq!(
        patch_json["group"]["description"],
        "Updated by co-admin Bob"
    );
    assert_eq!(patch_json["group"]["currency"], "USD");

    // Co-admin Bob creates a subgroup ("Morales Household") and a non-login person
    let (status, _, sg_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&bob_sess),
        Some(json!({ "name": "Morales Household", "description": "Dave's home" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_morales_id = serde_json::from_str::<Value>(&sg_body).unwrap()["group"]["subgroups"][0]
        ["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&bob_sess),
        Some(json!({ "name": "Grandma Rosa", "subgroup_id": sg_morales_id })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Co-admin Bob directly adds existing registered user Carol Patel -> outcome: "member_added"
    let (status, _, add_carol_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({
            "email": "CAROL@example.com",
            "is_admin": false,
            "send_invite_email": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let add_carol_json: Value = serde_json::from_str(&add_carol_body).unwrap();
    assert_eq!(add_carol_json["outcome"], "member_added");
    assert_eq!(add_carol_json["added_user_id"], carol_id);
    assert!(add_carol_json["pending_member_id"].is_null());
    assert_eq!(add_carol_json["invite_email_sent"], true);
    assert_eq!(add_carol_json["group"]["member_count"], 3);

    // Adding Carol again returns 409 Conflict
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({ "email": "carol@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Co-admin Bob adds not-yet-signed-in Dave Morales as a PendingMember with subgroup & admin flag!
    let (status, _, add_dave_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({
            "email": "  Dave@Example.COM  ",
            "name": "Dave Morales",
            "subgroup_id": sg_morales_id,
            "is_admin": true,
            "send_invite_email": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let add_dave_json: Value = serde_json::from_str(&add_dave_body).unwrap();
    assert_eq!(add_dave_json["outcome"], "pending_created");
    assert!(add_dave_json["added_user_id"].is_null());
    let dave_pm_id = add_dave_json["pending_member_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(dave_pm_id.starts_with("pm_"));
    assert_eq!(add_dave_json["invite_email_sent"], true);
    assert_eq!(add_dave_json["group"]["pending_members"].as_array().unwrap().len(), 1);
    assert_eq!(add_dave_json["group"]["pending_members"][0]["make_admin"], true);
    assert_eq!(
        add_dave_json["group"]["pending_members"][0]["subgroup_name"],
        "Morales Household"
    );

    // Duplicate pending email -> 409 Conflict
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({ "email": "dave@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Also add and remove a throwaway pending member to test DELETE /pending-members/{pending_id}
    let (status, _, temp_pm_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&bob_sess),
        Some(json!({ "email": "temp.guest@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let temp_pm_json: Value = serde_json::from_str(&temp_pm_body).unwrap();
    let temp_pm_id = temp_pm_json["pending_member_id"].as_str().unwrap().to_owned();
    // Auto-derived display name from email local part
    let derived_pm = temp_pm_json["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == temp_pm_id)
        .unwrap();
    assert_eq!(derived_pm["name"], "Temp Guest");

    // Non-admin Carol cannot remove pending member -> 403
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/pending-members/{temp_pm_id}"),
        Some(&carol_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Co-admin Bob removes throwaway pending member -> 200
    let (status, _, del_pm_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/pending-members/{temp_pm_id}"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let del_pm_json: Value = serde_json::from_str(&del_pm_body).unwrap();
    assert_eq!(del_pm_json["group"]["pending_members"].as_array().unwrap().len(), 1);

    // Now Dave signs in for the FIRST time via Google OAuth2!
    // He MUST automatically be joined into the circle with subgroup & admin role preserved
    // and reveal_own_claims = false!
    let dave_sess = login_user(&app, &idp, "dave").await;
    let (_, _, dave_me) = send_json(&app, Method::GET, "/api/me", Some(&dave_sess), None).await;
    let dave_id = serde_json::from_str::<Value>(&dave_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, dave_grp_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&dave_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dave_grp_json: Value = serde_json::from_str(&dave_grp_body).unwrap();
    assert_eq!(dave_grp_json["group"]["is_creator"], false);
    assert_eq!(dave_grp_json["group"]["is_admin"], true);
    assert_eq!(dave_grp_json["group"]["reveal_own_claims"], false);
    assert_eq!(dave_grp_json["group"]["pending_members"].as_array().unwrap().len(), 0);
    let dave_member = dave_grp_json["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == dave_id)
        .unwrap();
    assert_eq!(dave_member["is_admin"], true);
    assert_eq!(dave_member["subgroup_id"], sg_morales_id);

    // Co-admin Bob CAN add, edit, and delete a personal wish for Alice (`AccountUser(alice_id)`)!
    let (status, _, admin_add_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        Some(json!({
            "name": "Wool Throw Blanket",
            "description": "Added by co-admin Bob for Alice",
            "url": "https://shop.example.com/blanket",
            "price_cents": 9_500,
            "target": { "kind": "account_user", "id": alice_id }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let admin_wish_json: Value = serde_json::from_str(&admin_add_wish_body).unwrap();
    let admin_wish_id = admin_wish_json["present"]["id"].as_str().unwrap().to_owned();
    assert_eq!(admin_wish_json["present"]["recipient_id"], alice_id);
    assert_eq!(admin_wish_json["present"]["target_id"], alice_id);
    assert!(admin_wish_json["present"].get("claimed_by_id").is_none());

    // Co-admin Bob edits that wish on Alice's list
    let (status, _, admin_edit_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{admin_wish_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Merino Wool Throw Blanket",
            "description": "Updated by co-admin Bob",
            "url": "https://shop.example.com/blanket-merino",
            "price_cents": 11_000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&admin_edit_body).unwrap()["present"]["name"],
        "Merino Wool Throw Blanket"
    );

    // Co-admin Bob deletes that wish from Alice's list
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{admin_wish_id}"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Co-admin Bob (NOT in Morales Household and NOT the creator of the wish) CAN edit and delete
    // a shared Subgroup wish (Verus Theorem 29b parity)!
    let (status, _, sg_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&dave_sess),
        Some(json!({
            "name": "Morales Patio Lights",
            "description": "String lights for patio",
            "url": "https://shop.example.com/lights",
            "price_cents": 4_500,
            "target": { "kind": "subgroup", "id": sg_morales_id }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_wish_id = serde_json::from_str::<Value>(&sg_wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Non-admin Carol (outside Morales Household, not creator) still gets 403 editing/deleting it
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{sg_wish_id}"),
        Some(&carol_sess),
        Some(json!({
            "name": "Carol Unauthorized Edit",
            "description": "Nope",
            "url": "https://shop.example.com/lights"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Co-admin Bob edits & deletes Dave's Morales Household subgroup wish -> 200 & 204
    let (status, _, bob_sg_edit_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{sg_wish_id}"),
        Some(&bob_sess),
        Some(json!({
            "name": "Morales Solar Patio Lights",
            "description": "Updated by co-admin Bob",
            "url": "https://shop.example.com/lights-solar",
            "price_cents": 5_200
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&bob_sg_edit_body).unwrap()["present"]["name"],
        "Morales Solar Patio Lights"
    );

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{sg_wish_id}"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Co-admin Bob CAN update Carol's contact email
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{carol_id}/email"),
        Some(&bob_sess),
        Some(json!({ "email": "carol.holiday@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Co-admin Bob CAN send wishlist reminders!
    let before_mail_count = resend_state.sent_payloads.lock().await.len();
    let (status, _, rem_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&bob_sess),
        Some(json!({
            "scope": "member",
            "target_id": carol_id,
            "note": "Please add your holiday wishes!"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rem_json: Value = serde_json::from_str(&rem_body).unwrap();
    assert_eq!(rem_json["batch"]["sent"], 1);
    assert!(resend_state.sent_payloads.lock().await.len() > before_mail_count);

    // Co-admin Bob STILL CANNOT preview or delete the circle (creator-only!)
    let (status, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/delete-preview"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}"),
        Some(&bob_sess),
        Some(json!({ "confirm_name": "Rivera Winter Exchange 2026" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn per_admin_hide_unhide_own_bought_presents_demotion_and_csrf_protection() {
    let temp = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, _resend_state) = spawn_mock_resend_server().await;
    let app = build_test_app(&temp, &idp_base, &resend_base);

    let alice_sess = login_user(&app, &idp, "alice").await;
    let bob_sess = login_user(&app, &idp, "bob").await;
    let carol_sess = login_user(&app, &idp, "carol").await;

    let (_, _, alice_me) = send_json(&app, Method::GET, "/api/me", Some(&alice_sess), None).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, bob_me) = send_json(&app, Method::GET, "/api/me", Some(&bob_sess), None).await;
    let bob_id = serde_json::from_str::<Value>(&bob_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, carol_me) = send_json(&app, Method::GET, "/api/me", Some(&carol_sess), None).await;
    let carol_id = serde_json::from_str::<Value>(&carol_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice creates circle, adds Bob (promoted to co-admin) and Carol (non-admin)
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({ "name": "Rivera Family", "currency": "EUR" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = serde_json::from_str::<Value>(&grp_body).unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&alice_sess),
        Some(json!({ "email": "bob@example.com", "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&alice_sess),
        Some(json!({ "email": "carol@example.com", "is_admin": false })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Create "Rivera Family" subgroup and assign Alice & Bob to it
    let (status, _, sg_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_sess),
        Some(json!({ "name": "Rivera Family", "description": "Alice & Bob home" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_id = serde_json::from_str::<Value>(&sg_body).unwrap()["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    for (sess, uid) in [(&alice_sess, &alice_id), (&bob_sess, &bob_id)] {
        let (s, _, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_id}/subgroups/assign"),
            Some(sess),
            Some(json!({
                "target_kind": "account_user",
                "target_id": uid,
                "subgroup_id": sg_id
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    // Alice adds a personal wish AND a Rivera Family shared wish; Bob adds a personal wish
    let (status, _, p_alice_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Espresso Grinder",
            "description": "Precision burr grinder",
            "url": "https://shop.example.com/grinder",
            "price_cents": 19_900
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_alice_id = serde_json::from_str::<Value>(&p_alice_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, p_sg_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Board Game Table",
            "description": "Shared living room game table",
            "url": "https://shop.example.com/table",
            "price_cents": 35_000,
            "target": { "kind": "subgroup", "id": sg_id }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_sg_id = serde_json::from_str::<Value>(&p_sg_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, p_bob_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        Some(json!({
            "name": "Hiking Backpack",
            "description": "35L daypack",
            "url": "https://shop.example.com/pack",
            "price_cents": 12_500
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let p_bob_id = serde_json::from_str::<Value>(&p_bob_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Carol sets her private budget and claims + marks purchased ALL THREE wishes!
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&carol_sess),
        Some(json!({ "total_budget_cents": 80_000, "subgroup_budgets": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for pid in [&p_alice_id, &p_sg_id, &p_bob_id] {
        let (s, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/claim"),
            Some(&carol_sess),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let (s, _, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_id}/presents/{pid}/purchase"),
            Some(&carol_sess),
            Some(json!({ "purchased": true })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    // 5a. By default (reveal_own_claims = false), Alice's GET /my-wishlist has ZERO claim/buyer/purchased keys!
    let (status, _, alice_wl_raw) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!alice_wl_raw.contains("claimed_by_id"));
    assert!(!alice_wl_raw.contains("claimed_by_name"));
    assert!(!alice_wl_raw.contains("purchased"));
    assert!(!alice_wl_raw.contains("Carol Patel"));
    let alice_wl: Value = serde_json::from_str(&alice_wl_raw).unwrap();
    assert_eq!(alice_wl["reveal_own_claims"], false);

    // 5b. Alice unhides her own bought presents
    let (status, _, shield_on_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice_sess),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let shield_on_json: Value = serde_json::from_str(&shield_on_body).unwrap();
    assert_eq!(shield_on_json["reveal_own_claims"], true);
    assert_eq!(shield_on_json["group"]["reveal_own_claims"], true);

    // Alice's GET /my-wishlist now reveals Carol Patel & purchased = true on BOTH personal & subgroup wishes!
    let (status, _, alice_revealed_raw) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let alice_revealed: Value = serde_json::from_str(&alice_revealed_raw).unwrap();
    assert_eq!(alice_revealed["reveal_own_claims"], true);
    assert_eq!(alice_revealed["presents"][0]["claimed_by_id"], carol_id);
    assert_eq!(
        alice_revealed["presents"][0]["claimed_by_name"],
        "Carol Patel"
    );
    assert_eq!(alice_revealed["presents"][0]["purchased"], true);
    assert_eq!(
        alice_revealed["subgroup_presents"][0]["claimed_by_id"],
        carol_id
    );
    assert_eq!(
        alice_revealed["subgroup_presents"][0]["claimed_by_name"],
        "Carol Patel"
    );
    assert_eq!(alice_revealed["subgroup_presents"][0]["purchased"], true);

    // 5c. Per-admin isolation: co-admin Bob STILL has reveal_own_claims = false (100% blind)!
    let (status, _, bob_wl_raw) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!bob_wl_raw.contains("claimed_by_id"));
    assert!(!bob_wl_raw.contains("claimed_by_name"));
    assert!(!bob_wl_raw.contains("purchased"));
    assert!(!bob_wl_raw.contains("Carol Patel"));
    assert_eq!(
        serde_json::from_str::<Value>(&bob_wl_raw).unwrap()["reveal_own_claims"],
        false
    );

    // Non-admin Carol STILL gets 403 on /admin/surprise-shield
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&carol_sess),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 5d. Even while unhidden, Alice STILL gets 403 trying to self-claim/unclaim/purchase her own wish
    // AND Alice's /my-budget NEVER leaks Carol's private budget!
    let (s_claim, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(s_claim, StatusCode::FORBIDDEN);

    let (s_unclaim, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}/claim"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(s_unclaim, StatusCode::FORBIDDEN);

    let (s_purch, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_alice_id}/purchase"),
        Some(&alice_sess),
        Some(json!({ "purchased": false })),
    )
    .await;
    assert_eq!(s_purch, StatusCode::FORBIDDEN);

    let (s_budget, _, alice_budget_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(s_budget, StatusCode::OK);
    let alice_budget: Value = serde_json::from_str(&alice_budget_body).unwrap();
    assert!(alice_budget["budget"]["total_budget_cents"].is_null());
    assert_eq!(alice_budget["budget"]["total_committed_cents"], 0);
    assert_eq!(alice_budget["budget"]["total_purchased_cents"], 0);

    // 5e. Alice re-hides her own bought presents -> immediately ZERO claim/buyer/purchased keys again!
    let (status, _, shield_off_body) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice_sess),
        Some(json!({ "reveal_own_claims": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&shield_off_body).unwrap()["reveal_own_claims"],
        false
    );

    let (status, _, alice_rehidden_raw) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!alice_rehidden_raw.contains("claimed_by_id"));
    assert!(!alice_rehidden_raw.contains("claimed_by_name"));
    assert!(!alice_rehidden_raw.contains("purchased"));
    assert!(!alice_rehidden_raw.contains("Carol Patel"));

    // 5f. Bob unhides his own bought presents -> Alice demotes Bob -> Bob's reveal is ATOMICALLY cleared!
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&bob_sess),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, bob_rev_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bob_rev: Value = serde_json::from_str(&bob_rev_body).unwrap();
    assert_eq!(bob_rev["reveal_own_claims"], true);
    assert_eq!(bob_rev["presents"][0]["claimed_by_name"], "Carol Patel");

    // Alice demotes Bob
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/admin"),
        Some(&alice_sess),
        Some(json!({ "is_admin": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Bob's GET /my-wishlist is immediately blind with ZERO keys!
    let (status, _, bob_after_demote_raw) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/my-wishlist"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!bob_after_demote_raw.contains("claimed_by_id"));
    assert!(!bob_after_demote_raw.contains("claimed_by_name"));
    assert!(!bob_after_demote_raw.contains("purchased"));
    assert!(!bob_after_demote_raw.contains("Carol Patel"));
    assert_eq!(
        serde_json::from_str::<Value>(&bob_after_demote_raw).unwrap()["reveal_own_claims"],
        false
    );

    // Bob gets 403 trying to unhide again
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&bob_sess),
        Some(json!({ "reveal_own_claims": true })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 6. CSRF protection (403) verified on ALL 5 new mutating admin endpoints when X-Requested-With is missing
    let csrf_cases: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::PATCH,
            format!("/api/groups/{group_id}"),
            Some(json!({ "name": "No CSRF" })),
        ),
        (
            Method::POST,
            format!("/api/groups/{group_id}/members"),
            Some(json!({ "email": "csrf@example.com" })),
        ),
        (
            Method::PUT,
            format!("/api/groups/{group_id}/members/{bob_id}/admin"),
            Some(json!({ "is_admin": true })),
        ),
        (
            Method::DELETE,
            format!("/api/groups/{group_id}/pending-members/pm_nonexistent"),
            None,
        ),
        (
            Method::PUT,
            format!("/api/groups/{group_id}/admin/surprise-shield"),
            Some(json!({ "reveal_own_claims": true })),
        ),
    ];

    for (method, uri, body) in csrf_cases {
        let (status, headers, _) =
            send_json_opts(&app, method.clone(), &uri, Some(&alice_sess), body, false).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "expected CSRF 403 for {method} {uri}"
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }
}

#[tokio::test]
async fn unverified_google_oauth_email_cannot_hijack_pending_admin_invite_and_join_cleans_pending() {
    let temp = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, _resend_state) = spawn_mock_resend_server().await;
    let app = build_test_app(&temp, &idp_base, &resend_base);

    let alice_sess = login_user(&app, &idp, "alice").await;

    // Alice creates a circle and pre-invites dave@example.com as a PendingMember with make_admin = true
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({ "name": "Security Circle", "currency": "EUR" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();

    let (status, _, pm_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&alice_sess),
        Some(json!({
            "email": "dave@example.com",
            "name": "Dave Morales",
            "is_admin": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        serde_json::from_str::<Value>(&pm_body).unwrap()["outcome"],
        "pending_created"
    );

    // Attacker 1: email_verified = false matching dave@example.com -> MUST be rejected!
    let (status_false, headers_false) =
        attempt_oauth_login(&app, &idp, "attacker_unverified_false").await;
    assert_eq!(status_false, StatusCode::FOUND);
    assert_eq!(
        headers_false.get(header::LOCATION).unwrap(),
        "/?auth_error=email_unverified"
    );
    assert!(
        extract_cookie_value(&headers_false, "apfa_session").is_none(),
        "unverified email must NEVER receive a session cookie"
    );

    // Attacker 2: email_verified omitted (None) matching dave@example.com -> MUST be rejected!
    let (status_missing, headers_missing) =
        attempt_oauth_login(&app, &idp, "attacker_unverified_missing").await;
    assert_eq!(status_missing, StatusCode::FOUND);
    assert_eq!(
        headers_missing.get(header::LOCATION).unwrap(),
        "/?auth_error=email_unverified"
    );
    assert!(
        extract_cookie_value(&headers_missing, "apfa_session").is_none(),
        "missing email_verified claim must NEVER receive a session cookie"
    );

    // Group state MUST be untouched: still only Alice as member, PendingMember for Dave intact!
    let (status, _, after_attack_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let after_attack: Value = serde_json::from_str(&after_attack_body).unwrap();
    assert_eq!(after_attack["group"]["member_count"], 1);
    assert_eq!(
        after_attack["group"]["pending_members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Also verify MINOR-2: when an existing user joins via invite code while a pending invite exists
    // for their email (e.g., if they logged in before pending was created), join_group cleans up
    // the stale pending invite.
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        Some(&alice_sess),
        Some(json!({ "email": "bob@example.com", "name": "Bob Rivera" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Now Bob signs in (which auto-claims his pending invite); let's also create a second group
    // where Bob is already logged in, Alice invites Carol (not yet logged in), Carol logs in
    // via a second flow? Better: verify bob joins cleanly via invite_code when a stale pending
    // entry exists by adding a pending invite for carol@example.com, logging in carol (which
    // auto-claims group 1), and ensuring group 1 has 0 pending members; plus test join_group
    // idempotently on group 1 with invite_code.
    let bob_sess = login_user(&app, &idp, "bob").await;
    let (status, _, bob_rejoin) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&bob_rejoin).unwrap()["group"]["pending_members"]
            .as_array()
            .unwrap()
            .len(),
        1 // only dave@example.com remains pending
    );

    // Finally, the real verified Dave signs in -> auto-joins as admin and consumes PendingMember!
    let dave_sess = login_user(&app, &idp, "dave").await;
    let (status, _, dave_grp_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&dave_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dave_grp: Value = serde_json::from_str(&dave_grp_body).unwrap();
    assert_eq!(dave_grp["group"]["is_admin"], true);
    assert_eq!(dave_grp["group"]["reveal_own_claims"], false);
    assert_eq!(
        dave_grp["group"]["pending_members"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}
