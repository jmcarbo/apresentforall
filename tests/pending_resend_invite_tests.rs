use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tower::ServiceExt;
use url::Url;

use apresentforall::adapters::outbound::fs::budget_repo::FileBudgetRepository;
use apresentforall::adapters::outbound::fs::group_lock::InMemoryGroupLock;
use apresentforall::adapters::outbound::fs::group_repo::FileGroupRepository;
use apresentforall::adapters::outbound::fs::mail_activity_repo::FileMailActivityRepository;
use apresentforall::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use apresentforall::adapters::outbound::fs::mail_outbox_repo::FileMailOutboxRepository;
use apresentforall::adapters::outbound::fs::mail_prefs_repo::FileMailPreferencesRepository;
use apresentforall::adapters::outbound::fs::present_repo::FilePresentRepository;
use apresentforall::adapters::outbound::fs::user_repo::FileUserRepository;
use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::adapters::outbound::system::UuidIdGenerator;
use apresentforall::application::group_service::GroupService;
use apresentforall::application::mail_service::MailService;
use apresentforall::application::ports::{
    Clock, EmailGateway, EmailSendReceipt, GroupRepository, OutboundEmail, UserRepository,
};
use apresentforall::build_app;
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig, MailProviderKind,
};
use apresentforall::domain::entities::{MailDeliveryStatus, PendingMember, User};
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{PendingMemberId, UserId};
use apresentforall::domain::rules::PENDING_INVITE_RESEND_COOLDOWN_SECONDS;

// -----------------------------------------------------------------------------
// Mock Google OAuth IdP & Mock Resend HTTP Server
// -----------------------------------------------------------------------------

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
                                "name": "Dave Morales",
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
    payloads: Arc<Mutex<Vec<Value>>>,
    idempotency_keys: Arc<Mutex<Vec<String>>>,
    forced_statuses: Arc<Mutex<VecDeque<StatusCode>>>,
}

impl MockResendState {
    async fn push_status(&self, status: StatusCode) {
        self.forced_statuses.lock().await.push_back(status);
    }

    async fn count(&self) -> usize {
        self.payloads.lock().await.len()
    }
}

async fn spawn_mock_resend_server() -> (String, MockResendState) {
    let state = MockResendState::default();
    let app = Router::new()
        .route(
            "/emails",
            post(
                |State(st): State<MockResendState>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    if let Some(key) = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                    {
                        st.idempotency_keys.lock().await.push(key.to_owned());
                    }
                    if let Some(forced) = st.forced_statuses.lock().await.pop_front() {
                        return (
                            forced,
                            Json(json!({
                                "name": "internal_error",
                                "message": "upstream_secret_detail_should_not_leak"
                            })),
                        );
                    }
                    let mut guard = st.payloads.lock().await;
                    let id = format!("re_resend_{}", guard.len() + 1);
                    guard.push(body);
                    (StatusCode::OK, Json(json!({ "id": id })))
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
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    extract_cookie_value(cb_resp.headers(), "apfa_session").expect("session cookie")
}

async fn api_request(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: bool,
    raw_body: Option<String>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("apfa_session={c}"));
    }
    if csrf {
        builder = builder.header("x-requested-with", "XMLHttpRequest");
    }
    let body = match raw_body {
        Some(text) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(text)
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

async fn api_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    api_request(
        app,
        method,
        uri,
        Some(cookie),
        true,
        body.map(|v| v.to_string()),
    )
    .await
}

async fn build_test_app(
    data_dir: &TempDir,
    idp_base: &str,
    resend_base: Option<&str>,
) -> Router {
    let mail = match resend_base {
        Some(base) => MailConfig {
            provider: MailProviderKind::Resend,
            resend_api_key: Some("re_test_secret_key_999".to_owned()),
            resend_api_base_url: base.to_owned(),
            from_address: Some("A Present For All <gifts@example.com>".to_owned()),
            reply_to: None,
            app_public_url: "https://gifts.example.com".to_owned(),
            allow_local_endpoint: true,
        },
        None => MailConfig {
            provider: MailProviderKind::Disabled,
            resend_api_key: None,
            resend_api_base_url: "https://api.resend.com".to_owned(),
            from_address: None,
            reply_to: None,
            app_public_url: "https://gifts.example.com".to_owned(),
            allow_local_endpoint: true,
        },
    };

    let cfg = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: data_dir.path().to_path_buf(),
        static_dir: std::path::PathBuf::from("static"),
        cookie_secure: false,
        allow_private_scrape_urls: true,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        fly_app_name: None,
        fly_region: None,
        mail,
        legal: LegalConfig::default(),
        pqc: Default::default(),
        google_oauth: GoogleOAuthConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
        },
    };
    build_app(&cfg).expect("build_app")
}

// -----------------------------------------------------------------------------
// Test 1: Happy Path, Tracking, Restart Persistence, Co-Admin Shared Cooldown,
//         Group Status Privacy & Auto-Claim Surprise Shield Preservation
// -----------------------------------------------------------------------------

#[tokio::test]
async fn admin_resend_pending_invite_happy_path_persistence_and_privacy() {
    let data_dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, resend) = spawn_mock_resend_server().await;

    let app = build_test_app(&data_dir, &idp_base, Some(&resend_base)).await;
    let alice = login_user(&app, &idp, "alice").await;
    let bob = login_user(&app, &idp, "bob").await;

    // Alice creates group and Bob joins
    let (status, grp_body) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &alice,
        Some(json!({ "name": "Holiday Circle", "currency": "EUR" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = grp_body["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_body["group"]["invite_code"].as_str().unwrap().to_owned();

    let (status, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        &bob,
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Promote Bob to co-admin
    let bob_me = api_json(&app, Method::GET, "/api/me", &bob, None).await.1;
    let bob_id = bob_me["id"].as_str().unwrap().to_owned();
    let (status, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/admin"),
        &alice,
        Some(json!({ "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Clear any automatic member-joined emails so we count strictly invites
    resend.payloads.lock().await.clear();

    // 1. Add Dave WITHOUT sending initial invite email -> last_invited_at=null, count=0
    let (status, add_dave) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        &alice,
        Some(json!({
            "email": "dave@example.com",
            "name": "Dave Morales",
            "is_admin": false,
            "send_invite_email": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(add_dave["outcome"], "pending_created");
    assert_eq!(add_dave["invite_email_sent"], false);
    let dave_pending_id = add_dave["pending_member_id"].as_str().unwrap().to_owned();
    let dave_pm = add_dave["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == dave_pending_id)
        .unwrap();
    assert!(dave_pm["last_invited_at"].is_null());
    assert_eq!(dave_pm["invite_sent_count"], 0);
    assert_eq!(resend.count().await, 0);

    // Upload a real 1x1 PNG avatar on Dave's pending member to verify resend preserves it
    // on disk/DTO while strictly omitting avatar URLs from outbound emails.
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let av_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!(
                    "/api/groups/{group_id}/pending-members/{dave_pending_id}/avatar"
                ))
                .header(header::COOKIE, format!("apfa_session={alice}"))
                .header("x-requested-with", "XMLHttpRequest")
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(TINY_PNG.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(av_resp.status(), StatusCode::OK);

    // 2. Alice resends invite to Dave with an optional note containing XSS payload
    let (status, resend_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/pending-members/{dave_pending_id}/resend-invite"),
        &alice,
        Some(json!({ "note": "Join us <script>alert(1)</script>\r\nHappy holidays!" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resend failed: {resend_res}");
    assert_eq!(resend_res["delivery"]["status"], "sent");
    assert_eq!(resend_res["delivery"]["recipient_email"], "dave@example.com");
    assert!(resend_res["delivery"]["provider_message_id"].is_string());

    let updated_pm = resend_res["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == dave_pending_id)
        .unwrap();
    let first_invited_at = updated_pm["last_invited_at"].as_str().unwrap().to_owned();
    assert_eq!(updated_pm["invite_sent_count"], 1);
    assert_eq!(updated_pm["has_custom_avatar"], true);
    assert!(
        updated_pm["avatar_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("/api/avatars/"))
    );

    // Verify captured Resend payload: XSS escaped, invite URL present, zero avatar URLs
    let payloads = resend.payloads.lock().await.clone();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0]["to"][0], "dave@example.com");
    let html = payloads[0]["html"].as_str().unwrap();
    let text = payloads[0]["text"].as_str().unwrap();
    assert!(html.contains(&format!("https://gifts.example.com/?invite={invite_code}")));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("/api/avatars/"));
    assert!(!text.contains("/api/avatars/"));

    // Verify Alice's Mail Activity logs CircleInvite
    let (status, activity_res) = api_json(&app, Method::GET, "/api/mail/activity", &alice, None).await;
    assert_eq!(status, StatusCode::OK);
    let invites: Vec<&Value> = activity_res["activity"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["event_kind"] == "circle_invite" && r["recipient_email"] == "dave@example.com")
        .collect();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0]["status"], "sent");
    assert_eq!(invites[0]["direction"], "sent_by_me");

    // 3. Add Eve WITH send_invite_email=true -> stamps last_invited_at & count=1, immediate resend blocked by 429
    let (status, add_eve) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/members"),
        &alice,
        Some(json!({
            "email": "eve@example.com",
            "name": "Eve Initial",
            "send_invite_email": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(add_eve["invite_email_sent"], true);
    let eve_pending_id = add_eve["pending_member_id"].as_str().unwrap().to_owned();
    let eve_pm = add_eve["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == eve_pending_id)
        .unwrap();
    assert!(eve_pm["last_invited_at"].is_string());
    assert_eq!(eve_pm["invite_sent_count"], 1);
    let (status, eve_immediate_err) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/pending-members/{eve_pending_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(eve_immediate_err["error"], "rate_limited");

    // 4. Simulate server restart: rebuild app backed by the same data_dir!
    let app_restarted = build_test_app(&data_dir, &idp_base, Some(&resend_base)).await;
    let (status, grp_after_restart) =
        api_json(&app_restarted, Method::GET, &format!("/api/groups/{group_id}"), &alice, None).await;
    assert_eq!(status, StatusCode::OK);
    let restarted_dave = grp_after_restart["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == dave_pending_id)
        .unwrap();
    assert_eq!(restarted_dave["last_invited_at"], first_invited_at);
    assert_eq!(restarted_dave["invite_sent_count"], 1);

    // Co-admin Bob tries to resend Dave right after restart -> blocked by persisted cooldown (429)!
    let (status, cooldown_err) = api_request(
        &app_restarted,
        Method::POST,
        &format!("/api/groups/{group_id}/pending-members/{dave_pending_id}/resend-invite"),
        Some(&bob),
        true,
        None, // empty body must also be accepted cleanly
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cooldown_err["error"], "rate_limited");

    // POST /api/groups/{id}/mail/invite for the same pending email right after restart is ALSO blocked (429)!
    let (status, mail_invite_restart_err) = api_json(
        &app_restarted,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/invite"),
        &alice,
        Some(json!({ "email": "dave@example.com", "recipient_name": "Dave Waiting" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(mail_invite_restart_err["error"], "rate_limited");
    assert_eq!(resend.count().await, 2); // still only Dave (1) + Eve (1)

    // 5. Group Status Privacy Invariant: pending_members in /status MUST omit email & sensitive fields
    let (status, status_body) = api_json(
        &app_restarted,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let status_pending = status_body["status"]["unassigned"]["pending_members"]
        .as_array()
        .unwrap();
    assert_eq!(status_pending.len(), 2);
    let pending_json_str = serde_json::to_string(status_pending).unwrap();
    assert!(!pending_json_str.contains('@'), "email leaked in /status: {pending_json_str}");
    assert!(!pending_json_str.contains("email"));
    assert!(!pending_json_str.contains("claim"));
    assert!(!pending_json_str.contains("budget"));

    // 6. Dave signs in with Google OAuth -> auto-claims membership with Surprise Shield hidden,
    //    and subsequent resend on old pending_id returns 404 with zero extra emails sent.
    let dave = login_user(&app_restarted, &idp, "dave").await;
    let (status, dave_grp) = api_json(
        &app_restarted,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        &dave,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dave_grp["group"]["reveal_own_claims"], false);

    let (status, stale_res) = api_json(
        &app_restarted,
        Method::POST,
        &format!("/api/groups/{group_id}/pending-members/{dave_pending_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "got: {stale_res}");
    let invite_count = resend
        .payloads
        .lock()
        .await
        .iter()
        .filter(|p| {
            p["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|t| t["name"] == "event" && t["value"] == "circle_invite"))
        })
        .count();
    assert_eq!(invite_count, 2, "stale pending resend must send zero extra circle_invite emails");
}

// -----------------------------------------------------------------------------
// Test 2: Auth, CSRF, Oracle-Safe Ordering, Cross-Group IDOR, Open-Relay Defense
// -----------------------------------------------------------------------------

#[tokio::test]
async fn admin_resend_security_authz_idor_open_relay_and_validation() {
    let data_dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, resend) = spawn_mock_resend_server().await;

    let app = build_test_app(&data_dir, &idp_base, Some(&resend_base)).await;
    let alice = login_user(&app, &idp, "alice").await;
    let bob = login_user(&app, &idp, "bob").await;
    let carol = login_user(&app, &idp, "carol").await;

    // Group A (owned by Alice, Bob is non-admin member, Carol is non-member)
    let (_, grp_a) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &alice,
        Some(json!({ "name": "Group A" })),
    )
    .await;
    let group_a_id = grp_a["group"]["id"].as_str().unwrap().to_owned();
    let code_a = grp_a["group"]["invite_code"].as_str().unwrap().to_owned();
    api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        &bob,
        Some(json!({ "invite_code": code_a })),
    )
    .await;

    let (_, add_a) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/members"),
        &alice,
        Some(json!({ "email": "dave@example.com", "name": "Dave A", "send_invite_email": false })),
    )
    .await;
    let pm_a_id = add_a["pending_member_id"].as_str().unwrap().to_owned();

    // Group B (owned by Carol, has its own pending member)
    let (_, grp_b) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &carol,
        Some(json!({ "name": "Group B" })),
    )
    .await;
    let group_b_id = grp_b["group"]["id"].as_str().unwrap().to_owned();
    let (_, add_b) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_b_id}/members"),
        &carol,
        Some(json!({ "email": "secret-b@example.com", "name": "Secret B", "send_invite_email": false })),
    )
    .await;
    let pm_b_id = add_b["pending_member_id"].as_str().unwrap().to_owned();

    resend.payloads.lock().await.clear();

    // 1. Unauthenticated -> 401
    let (status, _) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        None,
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Missing CSRF header -> 403 csrf_rejected
    let (status, csrf_body) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        Some(&alice),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(csrf_body["error"], "csrf_rejected");

    // 3. Non-member Carol -> 403 not_group_member even for nonexistent pending_id (no oracle)
    for target_pm in [&pm_a_id, &"pm_does_not_exist".to_owned()] {
        let (status, body) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_a_id}/pending-members/{target_pm}/resend-invite"),
            &carol,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "not_group_member");
    }

    // 4. Non-admin member Bob -> 403 forbidden even for nonexistent pending_id, malformed JSON,
    //    wrong Content-Type, or oversized body (auth-before-body ordering, zero oracle)
    for target_pm in [&pm_a_id, &"pm_does_not_exist".to_owned()] {
        let (status, body) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_a_id}/pending-members/{target_pm}/resend-invite"),
            &bob,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "forbidden");
    }
    let (status, bob_bad_json) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        Some(&bob),
        true,
        Some("{malformed".to_owned()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(bob_bad_json["error"], "forbidden");

    let bob_wrong_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"
                ))
                .header(header::COOKIE, format!("apfa_session={bob}"))
                .header("x-requested-with", "XMLHttpRequest")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"note":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_wrong_ct.status(), StatusCode::FORBIDDEN);
    let bob_wrong_ct_body: Value = serde_json::from_slice(
        &bob_wrong_ct.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(bob_wrong_ct_body["error"], "forbidden");

    let bob_oversized = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"
                ))
                .header(header::COOKIE, format!("apfa_session={bob}"))
                .header("x-requested-with", "XMLHttpRequest")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!("{{\"note\":\"{}\"}}", "x".repeat(9000))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_oversized.status(), StatusCode::FORBIDDEN);
    let bob_oversized_body: Value = serde_json::from_slice(
        &bob_oversized.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(bob_oversized_body["error"], "forbidden");

    // 5. Cross-group IDOR: Alice (admin of Group A) passing Group B's valid pending_id -> 404
    let (status, idor_body) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_b_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(idor_body["error"], "not_found");
    assert_eq!(resend.count().await, 0);

    // 6. Content-Type enforcement (415, including malformed +json), 8 KiB body limit (413), malformed JSON (400)
    for bad_ct in ["text/plain", "application/+json", "application/foo/bar+json"] {
        let wrong_ct_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"
                    ))
                    .header(header::COOKIE, format!("apfa_session={alice}"))
                    .header("x-requested-with", "XMLHttpRequest")
                    .header(header::CONTENT_TYPE, bad_ct)
                    .body(Body::from(r#"{"note":"hi"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            wrong_ct_resp.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected 415 for Content-Type: {bad_ct}"
        );
        let wrong_ct_body: Value = serde_json::from_slice(
            &wrong_ct_resp.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(wrong_ct_body["error"], "unsupported_media_type");
    }

    let oversized_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"
                ))
                .header(header::COOKIE, format!("apfa_session={alice}"))
                .header("x-requested-with", "XMLHttpRequest")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!("{{\"note\":\"{}\"}}", "x".repeat(9000))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_body: Value = serde_json::from_slice(
        &oversized_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(oversized_body["error"], "payload_too_large");

    let (status, bad_json) = api_request(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        Some(&alice),
        true,
        Some("{bad-json".to_owned()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_json["error"], "validation_error");

    let (status, bad_type) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        &alice,
        Some(json!({ "note": 12345 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_type["error"], "validation_error");

    let too_long_note = "a".repeat(501);
    let (status, long_note) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        &alice,
        Some(json!({ "note": too_long_note })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(long_note["error"], "validation_error");

    // 7. Strict open-relay defense: client supplies unknown fields (email/name) -> rejected with 400 (deny_unknown_fields)
    let (status, relay_reject) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        &alice,
        Some(json!({
            "email": "attacker@evil.test",
            "recipient_name": "Evil Spoof",
            "note": "Welcome!"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(relay_reject["error"], "validation_error");
    assert_eq!(resend.count().await, 0);

    // Valid resend succeeds strictly to server-stored pm.email
    let (status, ok_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_a_id}/resend-invite"),
        &alice,
        Some(json!({ "note": "Welcome!" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ok_res["delivery"]["recipient_email"], "dave@example.com");
    let payloads = resend.payloads.lock().await.clone();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0]["to"][0], "dave@example.com");
    assert!(payloads[0]["html"].as_str().unwrap().contains("Hi Dave A,"));

    // 8. GDPR Art. 5(1)(c) Data Minimization: non-admin Bob sees last_invited_at=null & count=0
    //    while Admin Alice sees real last_invited_at & count=1
    let (_, bob_grp) =
        api_json(&app, Method::GET, &format!("/api/groups/{group_a_id}"), &bob, None).await;
    let bob_pm = &bob_grp["group"]["pending_members"][0];
    assert!(bob_pm["last_invited_at"].is_null());
    assert_eq!(bob_pm["invite_sent_count"], 0);

    // 9. Co-admin promotion + resend + mid-session demotion -> 403 forbidden
    let bob_id = api_json(&app, Method::GET, "/api/me", &bob, None).await.1["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a_id}/members/{bob_id}/admin"),
        &alice,
        Some(json!({ "is_admin": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, add_f) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/members"),
        &alice,
        Some(json!({ "email": "frank@example.com", "name": "Frank", "send_invite_email": false })),
    )
    .await;
    let pm_f_id = add_f["pending_member_id"].as_str().unwrap().to_owned();
    let (status, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_f_id}/resend-invite"),
        &bob,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Demote Bob -> immediate 403 on resend
    let (status, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a_id}/members/{bob_id}/admin"),
        &alice,
        Some(json!({ "is_admin": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, demoted_err) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a_id}/pending-members/{pm_f_id}/resend-invite"),
        &bob,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(demoted_err["error"], "forbidden");
}

// -----------------------------------------------------------------------------
// Test 3: Unconfigured Mail, Upstream Failure Unlocks Retry & Delete-Recreate Cooldown
// -----------------------------------------------------------------------------

#[tokio::test]
async fn admin_resend_unconfigured_upstream_failure_retry_and_delete_recreate_guard() {
    let data_dir_disabled = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;

    // A. Disabled mail provider -> 400 validation_error, metadata untouched
    let app_disabled = build_test_app(&data_dir_disabled, &idp_base, None).await;
    let alice_d = login_user(&app_disabled, &idp, "alice").await;
    let (_, grp_d) = api_json(
        &app_disabled,
        Method::POST,
        "/api/groups",
        &alice_d,
        Some(json!({ "name": "No Mail Circle" })),
    )
    .await;
    let gid_d = grp_d["group"]["id"].as_str().unwrap().to_owned();
    let (_, add_d) = api_json(
        &app_disabled,
        Method::POST,
        &format!("/api/groups/{gid_d}/members"),
        &alice_d,
        Some(json!({ "email": "dave@example.com", "name": "Dave", "send_invite_email": false })),
    )
    .await;
    let pm_d = add_d["pending_member_id"].as_str().unwrap().to_owned();
    let (status, err_d) = api_json(
        &app_disabled,
        Method::POST,
        &format!("/api/groups/{gid_d}/pending-members/{pm_d}/resend-invite"),
        &alice_d,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_d["error"], "validation_error");

    // B. Upstream Resend error -> 502 without leaking secret/raw body, AND immediate retry succeeds!
    let data_dir = TempDir::new().unwrap();
    let (resend_base, resend) = spawn_mock_resend_server().await;
    let app = build_test_app(&data_dir, &idp_base, Some(&resend_base)).await;
    let alice = login_user(&app, &idp, "alice").await;
    let (_, grp) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &alice,
        Some(json!({ "name": "Retry Circle" })),
    )
    .await;
    let gid = grp["group"]["id"].as_str().unwrap().to_owned();
    let (_, add_pm) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "retry@example.com", "name": "Retry User", "send_invite_email": false })),
    )
    .await;
    let pm_id = add_pm["pending_member_id"].as_str().unwrap().to_owned();

    // Resend gateway does not retry HTTP 500, so a single 500 fails this attempt cleanly
    resend.push_status(StatusCode::INTERNAL_SERVER_ERROR).await;

    let (status, fail_body) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(fail_body["error"], "external_service_error");
    let fail_str = fail_body.to_string();
    assert!(!fail_str.contains("re_test_secret_key_999"));
    assert!(!fail_str.contains("upstream_secret_detail_should_not_leak"));

    // Metadata MUST remain untouched (null / 0) so immediate retry works!
    let (_, grp_after_fail) =
        api_json(&app, Method::GET, &format!("/api/groups/{gid}"), &alice, None).await;
    let pm_after_fail = &grp_after_fail["group"]["pending_members"][0];
    assert!(pm_after_fail["last_invited_at"].is_null());
    assert_eq!(pm_after_fail["invite_sent_count"], 0);

    // Immediate retry succeeds with a distinct non-empty Idempotency-Key!
    let (status, ok_body) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "retry should succeed: {ok_body}");
    assert_eq!(ok_body["delivery"]["status"], "sent");
    assert_eq!(ok_body["group"]["pending_members"][0]["invite_sent_count"], 1);
    {
        let keys = resend.idempotency_keys.lock().await;
        assert_eq!(keys.len(), 2);
        assert!(!keys[0].is_empty() && !keys[1].is_empty());
        assert_ne!(keys[0], keys[1], "retry must use a distinct Idempotency-Key");
    }

    // B2. Cross-endpoint cooldown sharing: /mail/invite immediately after /resend-invite -> 429!
    let (status, cross_err_1) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/mail/invite"),
        &alice,
        Some(json!({ "email": "retry@example.com", "recipient_name": "Retry User" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cross_err_1["error"], "rate_limited");

    // Reverse direction: /mail/invite first -> adding pending & immediate /resend-invite -> 429!
    let (status, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/mail/invite"),
        &alice,
        Some(json!({ "email": "cross@example.com", "recipient_name": "Cross User" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, add_cross) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "cross@example.com", "name": "Cross User", "send_invite_email": false })),
    )
    .await;
    let cross_pm_id = add_cross["pending_member_id"].as_str().unwrap().to_owned();
    let (status, cross_err_2) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{cross_pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cross_err_2["error"], "rate_limited");

    // B3. Upstream 429 exhaustion (2x 429 exhausts gateway single retry) -> 502, metadata untouched,
    //     identical Idempotency-Key on internal retry, distinct Idempotency-Key on manual retry;
    //     plus single transient 429 transparent recovery!
    let (_, add_429) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "ratelimit429@example.com", "name": "RL429 User", "send_invite_email": false })),
    )
    .await;
    let pm_429_id = add_429["pending_member_id"].as_str().unwrap().to_owned();
    let keys_base = resend.idempotency_keys.lock().await.len();
    resend.push_status(StatusCode::TOO_MANY_REQUESTS).await;
    resend.push_status(StatusCode::TOO_MANY_REQUESTS).await;
    let (status, rl_fail) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{pm_429_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(rl_fail["error"], "external_service_error");

    // Metadata must remain untouched after 502 failure
    let (_, grp_after_429_fail) =
        api_json(&app, Method::GET, &format!("/api/groups/{gid}"), &alice, None).await;
    let pm_429_after_fail = grp_after_429_fail["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == pm_429_id)
        .unwrap();
    assert!(pm_429_after_fail["last_invited_at"].is_null());
    assert_eq!(pm_429_after_fail["invite_sent_count"], 0);

    let (status, rl_retry_ok) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{pm_429_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "retry after 429 failure must succeed: {rl_retry_ok}");
    {
        let keys = resend.idempotency_keys.lock().await;
        assert_eq!(keys.len(), keys_base + 3);
        assert_eq!(
            keys[keys_base],
            keys[keys_base + 1],
            "gateway internal 429 retry must reuse identical Idempotency-Key"
        );
        assert_ne!(
            keys[keys_base + 2],
            keys[keys_base],
            "subsequent manual retry must use a fresh Idempotency-Key"
        );
    }

    // Single transient 429 recovers transparently within a single resend request
    let (_, add_429_once) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "transient429@example.com", "name": "Transient 429", "send_invite_email": false })),
    )
    .await;
    let pm_429_once_id = add_429_once["pending_member_id"].as_str().unwrap().to_owned();
    let keys_once_base = resend.idempotency_keys.lock().await.len();
    resend.push_status(StatusCode::TOO_MANY_REQUESTS).await;
    let (status, rl_once_ok) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{pm_429_once_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "single transient 429 must recover transparently: {rl_once_ok}");
    {
        let keys = resend.idempotency_keys.lock().await;
        assert_eq!(keys.len(), keys_once_base + 2);
        assert_eq!(keys[keys_once_base], keys[keys_once_base + 1]);
    }

    // B4. Best-effort admin_add_member(..., send_invite_email=true) upstream 500 failure ->
    //     201 Created, invite_email_sent=false, last_invited_at=null, count=0, immediate resend succeeds!
    resend.push_status(StatusCode::INTERNAL_SERVER_ERROR).await;
    let (status, add_fail_mail) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "besteffort@example.com", "name": "Best Effort", "send_invite_email": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(add_fail_mail["invite_email_sent"], false);
    let be_pm_id = add_fail_mail["pending_member_id"].as_str().unwrap().to_owned();
    let be_pm = add_fail_mail["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == be_pm_id)
        .unwrap();
    assert!(be_pm["last_invited_at"].is_null());
    assert_eq!(be_pm["invite_sent_count"], 0);
    let (status, be_resend_ok) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{be_pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resend after failed best-effort add must succeed: {be_resend_ok}");

    // C. Delete-and-recreate bypass defense: delete pending member and immediately re-add same email
    let (status, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{gid}/pending-members/{pm_id}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, readd) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "RETRY@example.com", "name": "Retry User", "send_invite_email": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        readd["invite_email_sent"], false,
        "delete-and-recreate must NOT bypass invite cooldown"
    );
    let new_pm_id = readd["pending_member_id"].as_str().unwrap().to_owned();

    let (status, blocked_readd) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{new_pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(blocked_readd["error"], "rate_limited");
    let retry_emails_sent = resend
        .payloads
        .lock()
        .await
        .iter()
        .filter(|p| p["to"][0] == "retry@example.com")
        .count();
    assert_eq!(retry_emails_sent, 1, "only 1 total email ever sent to retry@example.com");
}

// -----------------------------------------------------------------------------
// Test 4: Service-Level Concurrency, Lock-Free I/O, Mutable Clock Expiry & TOCTOU
// -----------------------------------------------------------------------------

struct ControllableClock {
    now: std::sync::Mutex<DateTime<Utc>>,
}

impl ControllableClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: std::sync::Mutex::new(start),
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().unwrap();
        *guard += delta;
    }
}

impl Clock for ControllableClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }
}

struct BarrierEmailGateway {
    started: Arc<Notify>,
    release: Arc<Notify>,
    gate_enabled: std::sync::atomic::AtomicBool,
    send_count: AtomicUsize,
    sent_emails: std::sync::Mutex<Vec<OutboundEmail>>,
}

impl BarrierEmailGateway {
    fn new(gate_enabled: bool) -> Self {
        Self {
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            gate_enabled: std::sync::atomic::AtomicBool::new(gate_enabled),
            send_count: AtomicUsize::new(0),
            sent_emails: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl EmailGateway for BarrierEmailGateway {
    fn is_configured(&self) -> bool {
        true
    }

    fn provider_name(&self) -> &'static str {
        "resend"
    }

    fn sender_address(&self) -> Option<&str> {
        Some("gifts@example.com")
    }

    async fn send(&self, email: &OutboundEmail) -> Result<EmailSendReceipt, DomainError> {
        let gate = self.gate_enabled.load(Ordering::SeqCst);
        let released = self.release.notified();
        tokio::pin!(released);
        if gate {
            released.as_mut().enable();
        }
        let n = self.send_count.fetch_add(1, Ordering::SeqCst) + 1;
        self.sent_emails.lock().unwrap().push(email.clone());
        if gate {
            self.started.notify_one();
            released.await;
        }
        Ok(EmailSendReceipt {
            provider: "resend".to_owned(),
            provider_message_id: format!("re_barrier_{n}"),
        })
    }
}

#[tokio::test]
async fn service_concurrency_lock_free_io_clock_cooldown_and_toctou_removal() {
    let dir = TempDir::new().unwrap();
    let groups = Arc::new(FileGroupRepository::new(dir.path().to_path_buf()).unwrap());
    let presents = Arc::new(FilePresentRepository::new(dir.path().to_path_buf()).unwrap());
    let budgets = Arc::new(FileBudgetRepository::new(dir.path().to_path_buf()).unwrap());
    let users = Arc::new(FileUserRepository::new(dir.path().to_path_buf()).unwrap());
    let mail_prefs =
        Arc::new(FileMailPreferencesRepository::new(dir.path().to_path_buf()).unwrap());
    let mail_activity =
        Arc::new(FileMailActivityRepository::new(dir.path().to_path_buf()).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(ControllableClock::new(Utc::now()));
    let gateway = Arc::new(BarrierEmailGateway::new(true));

    let mail_service = MailService::new(
        gateway.clone(),
        mail_prefs,
        mail_activity,
        Arc::new(FileMailOutboxRepository::with_cipher(dir.path(), Arc::new(PassthroughStorageCipher)).unwrap()),
        group_lock.clone(),
        groups.clone(),
        presents.clone(),
        budgets.clone(),
        users.clone(),
        id_gen.clone(),
        clock.clone(),
        "https://gifts.example.com".to_owned(),
    ).unwrap();
    let group_service = Arc::new(
        GroupService::new(
            groups.clone(),
            presents,
            budgets,
            users.clone(),
            group_lock,
            id_gen,
            clock.clone(),
        )
        .with_mail_service(mail_service),
    );

    let alice_id = UserId::new("u-alice");
    users
        .save(&User {
            id: alice_id.clone(),
            google_sub: "sub-alice".to_owned(),
            email: "alice@example.com".to_owned(),
            name: "Alice".to_owned(),
            avatar_url: None,
            custom_avatar_id: None,
            created_at: clock.now(),
            updated_at: clock.now(),
        })
        .await
        .unwrap();

    let created = group_service
        .create_group(&alice_id, "Concurrent Circle", None, Some("EUR"))
        .await
        .unwrap();
    let group_id = created.id.clone();

    let added = group_service
        .admin_add_member(
            &alice_id,
            &group_id,
            "dave@example.com",
            Some("Dave"),
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let pm_id = added.pending_member_id.unwrap();

    // 1. Fire 5 concurrent resends while gateway is paused on barrier -> exactly 1 enters gateway!
    let mut handles = Vec::new();
    for _ in 0..5 {
        let svc = Arc::clone(&group_service);
        let a = alice_id.clone();
        let g = group_id.clone();
        let p = pm_id.clone();
        handles.push(tokio::spawn(async move {
            svc.resend_pending_member_invite(&a, &g, &p, None).await
        }));
    }

    // Wait until the single winning request reaches EmailGateway::send
    gateway.started.notified().await;

    // Prove group_lock is NOT held during external Resend I/O: mutate group concurrently!
    let updated_while_sending = group_service
        .update_group(&alice_id, &group_id, Some("Renamed Mid-Send"), None, None)
        .await
        .expect("group_lock must NOT be held during outbound email I/O");
    assert_eq!(updated_while_sending.name, "Renamed Mid-Send");

    // Release the email gateway barrier and collect all 5 outcomes
    gateway.release.notify_one();
    let mut ok_count = 0usize;
    let mut rate_limited_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(res) => {
                assert_eq!(res.delivery.status, MailDeliveryStatus::Sent);
                assert_eq!(res.group.pending_members[0].invite_sent_count, 1);
                ok_count += 1;
            }
            Err(DomainError::RateLimited(_)) => rate_limited_count += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly 1 concurrent resend must succeed");
    assert_eq!(rate_limited_count, 4, "the other 4 concurrent resends must be rate-limited");
    assert_eq!(gateway.send_count.load(Ordering::SeqCst), 1);

    // 2. Clock cooldown expiry: +59s still blocked, +60s succeeds and uses a DISTINCT Idempotency-Key
    gateway.gate_enabled.store(false, Ordering::SeqCst);
    clock.advance(Duration::seconds(PENDING_INVITE_RESEND_COOLDOWN_SECONDS - 1));
    assert!(matches!(
        group_service
            .resend_pending_member_invite(&alice_id, &group_id, &pm_id, None)
            .await,
        Err(DomainError::RateLimited(_))
    ));

    clock.advance(Duration::seconds(1));
    let second_res = group_service
        .resend_pending_member_invite(&alice_id, &group_id, &pm_id, None)
        .await
        .expect("resend at exact cooldown boundary must succeed");
    assert_eq!(second_res.group.pending_members[0].invite_sent_count, 2);
    assert_eq!(gateway.send_count.load(Ordering::SeqCst), 2);
    {
        let sent = gateway.sent_emails.lock().unwrap();
        assert_ne!(
            sent[0].idempotency_key, sent[1].idempotency_key,
            "legitimate resends after cooldown must use distinct idempotency keys"
        );
    }

    // 3. TOCTOU A: Pending member deleted while Phase 2 Resend I/O is in flight ->
    //    must complete cleanly WITHOUT re-inserting a ghost pending member!
    clock.advance(Duration::seconds(PENDING_INVITE_RESEND_COOLDOWN_SECONDS + 1));
    gateway.gate_enabled.store(true, Ordering::SeqCst);

    let svc = Arc::clone(&group_service);
    let a = alice_id.clone();
    let g = group_id.clone();
    let p = pm_id.clone();
    let in_flight = tokio::spawn(async move {
        svc.resend_pending_member_invite(&a, &g, &p, None).await
    });

    gateway.started.notified().await;
    group_service
        .remove_pending_member(&alice_id, &group_id, &pm_id)
        .await
        .unwrap();
    gateway.release.notify_one();

    let toctou_res = in_flight.await.unwrap().expect("TOCTOU resend must succeed cleanly");
    assert_eq!(toctou_res.delivery.status, MailDeliveryStatus::Sent);
    assert!(
        toctou_res.group.pending_members.is_empty(),
        "removed pending member must NOT be re-inserted as a ghost"
    );

    // 4. Stale pending member (email already belongs to active member Alice) -> 409 Conflict, 0 emails sent
    gateway.gate_enabled.store(false, Ordering::SeqCst);
    let stale_pm_id = PendingMemberId::new("pm_stale_active");
    let now_ts = clock.now();
    groups
        .mutate_group(
            &group_id,
            Box::new({
                let sid = stale_pm_id.clone();
                let aid = alice_id.clone();
                move |grp| {
                    grp.pending_members.push(PendingMember {
                        id: sid,
                        email: "ALICE@example.com".to_owned(),
                        name: "Stale Alice".to_owned(),
                        subgroup_id: None,
                        make_admin: false,
                        avatar_id: None,
                        added_by: aid,
                        created_at: now_ts,
                        last_invited_at: None,
                        invite_sent_count: 0,
                    });
                    Ok(())
                }
            }),
        )
        .await
        .unwrap();
    let count_before_stale = gateway.send_count.load(Ordering::SeqCst);
    assert!(matches!(
        group_service
            .resend_pending_member_invite(&alice_id, &group_id, &stale_pm_id, None)
            .await,
        Err(DomainError::Conflict(_))
    ));
    assert_eq!(gateway.send_count.load(Ordering::SeqCst), count_before_stale);

    // 5. XSS name & mixed-case legacy email on disk -> normalized email + HTML-escaped name
    let xss_pm_id = PendingMemberId::new("pm_xss_legacy");
    groups
        .mutate_group(
            &group_id,
            Box::new({
                let xid = xss_pm_id.clone();
                let aid = alice_id.clone();
                move |grp| {
                    grp.pending_members.push(PendingMember {
                        id: xid,
                        email: "  Mixed.Case@Example.COM  ".to_owned(),
                        name: "Dave <img src=x onerror=alert(1)> & \"Friends\"".to_owned(),
                        subgroup_id: None,
                        make_admin: false,
                        avatar_id: None,
                        added_by: aid,
                        created_at: now_ts,
                        last_invited_at: None,
                        invite_sent_count: 0,
                    });
                    Ok(())
                }
            }),
        )
        .await
        .unwrap();
    let xss_res = group_service
        .resend_pending_member_invite(&alice_id, &group_id, &xss_pm_id, None)
        .await
        .expect("mixed-case legacy email must normalize and send");
    assert_eq!(xss_res.delivery.recipient_email, "mixed.case@example.com");
    {
        let sent = gateway.sent_emails.lock().unwrap();
        let last = sent.last().unwrap();
        assert!(!last.html.contains("<img src=x"));
        assert!(last.html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    }

    // 6. TOCTOU B: Group deleted mid-Phase-2 -> Err(NotFound), in_flight_guard released cleanly
    let del_grp = group_service
        .create_group(&alice_id, "Delete Mid Send", None, Some("EUR"))
        .await
        .unwrap();
    let del_pm = group_service
        .admin_add_member(
            &alice_id,
            &del_grp.id,
            "delmid@example.com",
            Some("Del Mid"),
            None,
            false,
            false,
        )
        .await
        .unwrap()
        .pending_member_id
        .unwrap();
    gateway.gate_enabled.store(true, Ordering::SeqCst);
    let svc = Arc::clone(&group_service);
    let a = alice_id.clone();
    let dg = del_grp.id.clone();
    let dp = del_pm.clone();
    let del_handle = tokio::spawn(async move {
        svc.resend_pending_member_invite(&a, &dg, &dp, None).await
    });
    gateway.started.notified().await;
    group_service
        .delete_group(&alice_id, &del_grp.id, "Delete Mid Send")
        .await
        .unwrap();
    gateway.release.notify_one();
    assert!(matches!(del_handle.await.unwrap(), Err(DomainError::NotFound)));

    // 7. TOCTOU C: Actor removed from group mid-Phase-2 -> Err(NotGroupMember)
    let rem_grp = group_service
        .create_group(&alice_id, "Actor Removed Mid Send", None, Some("EUR"))
        .await
        .unwrap();
    let rem_pm = group_service
        .admin_add_member(
            &alice_id,
            &rem_grp.id,
            "actrem@example.com",
            Some("Act Rem"),
            None,
            false,
            false,
        )
        .await
        .unwrap()
        .pending_member_id
        .unwrap();
    let svc = Arc::clone(&group_service);
    let a = alice_id.clone();
    let rg = rem_grp.id.clone();
    let rp = rem_pm.clone();
    let rem_handle = tokio::spawn(async move {
        svc.resend_pending_member_invite(&a, &rg, &rp, None).await
    });
    gateway.started.notified().await;
    groups
        .mutate_group(
            &rem_grp.id,
            Box::new({
                let aid = alice_id.clone();
                move |grp| {
                    grp.member_ids.retain(|id| id != &aid);
                    Ok(())
                }
            }),
        )
        .await
        .unwrap();
    gateway.release.notify_one();
    assert!(matches!(rem_handle.await.unwrap(), Err(DomainError::NotGroupMember)));

    // 8. Cross-group per-recipient burst cap (max 5 invites to same email across circles in 10 min)
    gateway.gate_enabled.store(false, Ordering::SeqCst);
    clock.advance(Duration::minutes(15)); // fresh rate-limit window
    for idx in 0..6 {
        let g = group_service
            .create_group(&alice_id, &format!("Burst Circle {idx}"), None, Some("EUR"))
            .await
            .unwrap();
        let pm = group_service
            .admin_add_member(
                &alice_id,
                &g.id,
                "victim@example.com",
                Some("Victim"),
                None,
                false,
                false,
            )
            .await
            .unwrap()
            .pending_member_id
            .unwrap();
        let res = group_service
            .resend_pending_member_invite(&alice_id, &g.id, &pm, None)
            .await;
        if idx < 5 {
            assert!(res.is_ok(), "invite #{idx} across groups should succeed: {res:?}");
        } else {
            assert!(
                matches!(res, Err(DomainError::RateLimited(_))),
                "6th cross-group invite to same email within 10m must be rate-limited"
            );
        }
    }

    // 8b. CONCURRENT cross-group per-recipient burst cap (8 parallel invites across 8 distinct groups
    //     targeting the same email while gateway is barrier-gated -> strictly <= 5 reach EmailGateway::send,
    //     3 fail immediately with DomainError::RateLimited)
    clock.advance(Duration::minutes(15)); // fresh 10-minute window
    let mut concurrent_targets = Vec::new();
    for idx in 0..8 {
        let g = group_service
            .create_group(&alice_id, &format!("Concurrent Burst {idx}"), None, Some("EUR"))
            .await
            .unwrap();
        let pm = group_service
            .admin_add_member(
                &alice_id,
                &g.id,
                "concurrent-victim@example.com",
                Some("Concurrent Victim"),
                None,
                false,
                false,
            )
            .await
            .unwrap()
            .pending_member_id
            .unwrap();
        concurrent_targets.push((g.id, pm));
    }

    let sends_before_burst = gateway.send_count.load(Ordering::SeqCst);
    gateway.gate_enabled.store(true, Ordering::SeqCst);
    let mut burst_handles = Vec::new();
    for (gid, pid) in concurrent_targets {
        let svc = Arc::clone(&group_service);
        let a = alice_id.clone();
        burst_handles.push(tokio::spawn(async move {
            svc.resend_pending_member_invite(&a, &gid, &pid, None).await
        }));
    }

    // Wait until all 5 admitted requests have entered the barrier-gated gateway
    while gateway.send_count.load(Ordering::SeqCst) < sends_before_burst + 5 {
        gateway.started.notified().await;
    }
    tokio::task::yield_now().await;
    assert_eq!(
        gateway.send_count.load(Ordering::SeqCst),
        sends_before_burst + 5,
        "at most 5 concurrent cross-group invites to the same recipient may enter EmailGateway"
    );

    // Release all 5 waiting gateway tasks
    gateway.release.notify_waiters();
    let mut burst_ok = 0usize;
    let mut burst_rl = 0usize;
    for h in burst_handles {
        match h.await.unwrap() {
            Ok(_) => burst_ok += 1,
            Err(DomainError::RateLimited(_)) => burst_rl += 1,
            Err(other) => panic!("unexpected concurrent burst error: {other:?}"),
        }
    }
    assert_eq!(burst_ok, 5, "exactly 5 concurrent cross-group invites should succeed");
    assert_eq!(burst_rl, 3, "remaining 3 concurrent cross-group invites must be rate-limited");
    assert_eq!(gateway.send_count.load(Ordering::SeqCst), sends_before_burst + 5);
    gateway.gate_enabled.store(false, Ordering::SeqCst);

    // 9. Per-actor manual rate limit boundary (20 / 10 min) -> 21st resend blocked without mutating metadata
    clock.advance(Duration::minutes(15)); // fresh 10-minute window
    let rl_grp = group_service
        .create_group(&alice_id, "Actor Quota Circle", None, Some("EUR"))
        .await
        .unwrap();
    for idx in 0..20 {
        let pm = group_service
            .admin_add_member(
                &alice_id,
                &rl_grp.id,
                &format!("quota{idx}@example.com"),
                Some(&format!("Quota {idx}")),
                None,
                false,
                false,
            )
            .await
            .unwrap()
            .pending_member_id
            .unwrap();
        group_service
            .resend_pending_member_invite(&alice_id, &rl_grp.id, &pm, None)
            .await
            .unwrap();
    }
    let pm_21 = group_service
        .admin_add_member(
            &alice_id,
            &rl_grp.id,
            "quota21@example.com",
            Some("Quota 21"),
            None,
            false,
            false,
        )
        .await
        .unwrap()
        .pending_member_id
        .unwrap();
    assert!(matches!(
        group_service
            .resend_pending_member_invite(&alice_id, &rl_grp.id, &pm_21, None)
            .await,
        Err(DomainError::RateLimited(_))
    ));
    let rl_detail = group_service
        .get_group_detail(&alice_id, &rl_grp.id)
        .await
        .unwrap();
    let pm_21_view = rl_detail
        .pending_members
        .iter()
        .find(|p| p.id == pm_21)
        .unwrap();
    assert_eq!(pm_21_view.last_invited_at, None);
    assert_eq!(pm_21_view.invite_sent_count, 0);

    // Invalid pending_id format -> NotFound
    assert!(matches!(
        group_service
            .resend_pending_member_invite(
                &alice_id,
                &group_id,
                &PendingMemberId::new("../escape"),
                None,
            )
            .await,
        Err(DomainError::NotFound)
    ));
}

// -----------------------------------------------------------------------------
// Test 5: GDPR Art. 15 DSAR Export & Art. 17 Account Erasure
// -----------------------------------------------------------------------------

#[tokio::test]
async fn admin_resend_gdpr_dsar_and_account_erasure_invariants() {
    let data_dir = TempDir::new().unwrap();
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let (resend_base, _resend) = spawn_mock_resend_server().await;

    let app = build_test_app(&data_dir, &idp_base, Some(&resend_base)).await;
    let alice = login_user(&app, &idp, "alice").await;

    let (_, grp) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &alice,
        Some(json!({ "name": "GDPR Circle" })),
    )
    .await;
    let gid = grp["group"]["id"].as_str().unwrap().to_owned();

    // Invite Dave (not registered yet) and resend invite so last_invited_at & count=1 are set
    let (_, add_dave) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/members"),
        &alice,
        Some(json!({ "email": "dave@example.com", "name": "Dave GDPR", "send_invite_email": false })),
    )
    .await;
    let dave_pm_id = add_dave["pending_member_id"].as_str().unwrap().to_owned();

    let (status, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid}/pending-members/{dave_pm_id}/resend-invite"),
        &alice,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Art. 15 DSAR export for Alice includes her sent CircleInvite mail activity
    let (status, dsar) = api_json(&app, Method::GET, "/api/compliance/export", &alice, None).await;
    assert_eq!(status, StatusCode::OK);
    let dsar_mail = dsar["mail_activity"].as_array().unwrap();
    assert!(
        dsar_mail
            .iter()
            .any(|m| m["event_kind"] == "circle_invite" && m["recipient_email"] == "dave@example.com"),
        "DSAR export must include resend invite mail activity"
    );

    // Also create a second group where Carol invites Dave and resends (pending metadata across multiple circles
    // before Dave signs in to auto-claim both circles and then erases his account; unclaimed pending erasure
    // without prior login is additionally verified by domain unit tests in src/domain/rules.rs)
    let carol = login_user(&app, &idp, "carol").await;
    let (_, grp2) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        &carol,
        Some(json!({ "name": "Unclaimed GDPR Circle" })),
    )
    .await;
    let gid2 = grp2["group"]["id"].as_str().unwrap().to_owned();
    let (_, add_dave2) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid2}/members"),
        &carol,
        Some(json!({ "email": "dave@example.com", "name": "Dave Pending 2", "send_invite_email": false })),
    )
    .await;
    let dave_pm2 = add_dave2["pending_member_id"].as_str().unwrap().to_owned();
    let (status, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{gid2}/pending-members/{dave_pm2}/resend-invite"),
        &carol,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Art. 17: Dave logs in (auto-claiming both circles), then erases his account -> zero dangling traces
    let dave = login_user(&app, &idp, "dave").await;
    let (status, _) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        &dave,
        Some(json!({ "confirm": "DELETE MY ACCOUNT" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, grp_after) = api_json(&app, Method::GET, &format!("/api/groups/{gid}"), &alice, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(grp_after["group"]["pending_members"].as_array().unwrap().is_empty());
    assert_eq!(grp_after["group"]["member_count"], 1);

    let (status, grp2_after) = api_json(&app, Method::GET, &format!("/api/groups/{gid2}"), &carol, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(grp2_after["group"]["pending_members"].as_array().unwrap().is_empty());
    assert_eq!(grp2_after["group"]["member_count"], 1);
}
