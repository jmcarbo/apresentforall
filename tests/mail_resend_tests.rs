use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;
use url::Url;

use apresentforall::adapters::outbound::fs::mail_activity_repo::{
    FileMailActivityRepository, MAX_MAIL_ACTIVITY_PER_USER,
};
use apresentforall::adapters::outbound::fs::mail_prefs_repo::FileMailPreferencesRepository;
use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::application::ports::{MailActivityRepository, MailPreferencesRepository};
use apresentforall::{AppRuntime, build_app, build_app_runtime};
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig, MailProviderKind,
};
use apresentforall::domain::entities::{
    MailActivityRecord, MailDeliveryStatus, MailDirection, MailEventKind, MailPreferences,
};
use apresentforall::domain::ids::{MailActivityId, UserId};

// -----------------------------------------------------------------------------
// Mock Google OAuth IdP (same pattern as tests/http_api_tests.rs)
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
                                "name": "Alice Wonderland",
                                "picture": "https://img.example.com/alice.png"
                            })),
                        ),
                        Some("bob") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-bob",
                                "email": "bob@example.com",
                                "email_verified": true,
                                "name": "Bob Builder",
                                "picture": "https://img.example.com/bob.png"
                            })),
                        ),
                        Some("carol") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-carol",
                                "email": "carol@example.com",
                                "email_verified": true,
                                "name": "Carol Danvers",
                                "picture": "https://img.example.com/carol.png"
                            })),
                        ),
                        Some("dave") => (
                            StatusCode::OK,
                            Json(json!({
                                "sub": "google-sub-dave",
                                "email": "dave@example.com",
                                "email_verified": true,
                                "name": "Dave Partner",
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

// -----------------------------------------------------------------------------
// In-process Mock Resend Server (`POST /emails`)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CapturedResendRequest {
    authorization: Option<String>,
    idempotency_key: Option<String>,
    payload: Value,
    status_returned: u16,
}

#[derive(Clone)]
struct MockResendState {
    expected_api_key: String,
    requests: Arc<Mutex<Vec<CapturedResendRequest>>>,
    next_statuses: Arc<Mutex<VecDeque<StatusCode>>>,
    counter: Arc<Mutex<u64>>,
}

impl MockResendState {
    async fn queue_status(&self, status: StatusCode) {
        self.next_statuses.lock().await.push_back(status);
    }

    async fn clear_requests(&self) {
        self.requests.lock().await.clear();
    }
}

async fn spawn_mock_resend_server(expected_api_key: &str) -> (String, MockResendState) {
    let state = MockResendState {
        expected_api_key: expected_api_key.to_owned(),
        requests: Arc::new(Mutex::new(Vec::new())),
        next_statuses: Arc::new(Mutex::new(VecDeque::new())),
        counter: Arc::new(Mutex::new(0)),
    };

    let app = Router::new()
        .route(
            "/emails",
            post(
                |State(st): State<MockResendState>,
                 headers: HeaderMap,
                 Json(payload): Json<Value>| async move {
                    let authorization = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let idempotency_key = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    let expected_auth = format!("Bearer {}", st.expected_api_key);
                    if authorization.as_deref() != Some(expected_auth.as_str()) {
                        st.requests.lock().await.push(CapturedResendRequest {
                            authorization,
                            idempotency_key,
                            payload,
                            status_returned: 401,
                        });
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"name": "validation_error", "message": "API key is invalid"})),
                        );
                    }

                    if let Some(forced_status) = st.next_statuses.lock().await.pop_front() {
                        st.requests.lock().await.push(CapturedResendRequest {
                            authorization,
                            idempotency_key,
                            payload,
                            status_returned: forced_status.as_u16(),
                        });
                        return (
                            forced_status,
                            Json(json!({"name": "rate_limit_exceeded", "message": "temporary upstream error"})),
                        );
                    }

                    let mut c = st.counter.lock().await;
                    *c += 1;
                    let msg_id = format!("re_mock_msg_{:04}", *c);
                    drop(c);

                    st.requests.lock().await.push(CapturedResendRequest {
                        authorization,
                        idempotency_key,
                        payload,
                        status_returned: 200,
                    });

                    (StatusCode::OK, Json(json!({ "id": msg_id })))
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

// -----------------------------------------------------------------------------
// HTTP Helpers
// -----------------------------------------------------------------------------

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        let prefix = format!("{name}=");
        if let Some(rest) = s.strip_prefix(&prefix) {
            return Some(rest.split(';').next().unwrap_or("").to_owned());
        }
    }
    None
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    let login_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/google")
        .body(Body::empty())
        .unwrap();
    let login_res = app.clone().oneshot(login_req).await.unwrap();
    assert!(login_res.status().is_redirection());

    let oauth_cookie = extract_cookie_value(login_res.headers(), "apfa_oauth_state").unwrap();
    let location = login_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(location).unwrap();
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let state = params.get("state").unwrap().clone();
    let challenge = params.get("code_challenge").unwrap().clone();

    let code = format!("code_{user_key}_{}", &state[..8]);
    idp.codes
        .lock()
        .await
        .insert(code.clone(), (challenge, user_key.to_owned()));

    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/auth/google/callback?code={code}&state={state}"))
        .header(header::COOKIE, format!("apfa_oauth_state={oauth_cookie}"))
        .body(Body::empty())
        .unwrap();
    let cb_res = app.clone().oneshot(cb_req).await.unwrap();
    assert!(cb_res.status().is_redirection());

    extract_cookie_value(cb_res.headers(), "apfa_session").unwrap()
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session_cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    send_json_with_origin(
        app,
        method,
        uri,
        session_cookie,
        Some("http://127.0.0.1:3000"),
        body,
    )
    .await
}

async fn send_json_with_origin(
    app: &Router,
    method: Method,
    uri: &str,
    session_cookie: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(cookie) = session_cookie {
        builder = builder.header(header::COOKIE, format!("apfa_session={cookie}"));
    }
    if matches!(method, Method::POST | Method::PUT | Method::DELETE)
        && let Some(orig) = origin
    {
        builder = builder
            .header("x-requested-with", "XMLHttpRequest")
            .header(header::ORIGIN, orig);
    }
    let req = if let Some(json_body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, headers, text)
}

// -----------------------------------------------------------------------------
// Comprehensive End-to-End Resend Integration Tests
// -----------------------------------------------------------------------------

async fn mail_app(
    temp_data: &TempDir,
    temp_static: &TempDir,
    resend_secret: &str,
) -> (AppRuntime, MockIdpState, MockResendState) {
    let (config, idp, resend) = mail_config(temp_data, temp_static, resend_secret).await;
    (build_app_runtime(&config).unwrap(), idp, resend)
}

async fn mail_config(
    temp_data: &TempDir,
    temp_static: &TempDir,
    resend_secret: &str,
) -> (AppConfig, MockIdpState, MockResendState) {
    std::fs::write(
        temp_static.path().join("index.html"),
        "<!doctype html><html><body>APFA SPA</body></html>",
    )
    .unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let (resend_base, resend_state) = spawn_mock_resend_server(resend_secret).await;

    let config = AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 3000,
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
        mail: MailConfig {
            provider: MailProviderKind::Resend,
            resend_api_key: Some(resend_secret.to_owned()),
            resend_api_base_url: resend_base,
            from_address: Some("A Present For All <gifts@example.com>".to_owned()),
            reply_to: Some("support@example.com".to_owned()),
            app_public_url: "https://gifts.example.com".to_owned(),
            allow_local_endpoint: true,
        },
        legal: LegalConfig::default(),
        pqc: Default::default(),
    };

    (config, idp_state, resend_state)
}

fn mail_preferences(grouping: &str) -> Value {
    json!({
        "grouping": grouping,
        "all_emails_enabled": true,
        "notify_invites_and_membership": true,
        "notify_wishlist_updates": true,
        "notify_gift_coordination": true,
        "notify_circle_lifecycle": true
    })
}

#[tokio::test]
async fn resend_all_nine_email_flows_retry_csrf_preferences_and_surprise_shield() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    let resend_secret = "fake-test-resend-key-99999";
    let (runtime, idp_state, resend_state) = mail_app(&temp_data, &temp_static, resend_secret).await;
    let app = runtime.router;
    let mail = runtime.mail_service;

    // 0. Public /api/deploy/fly-info exposes mail status + optional secrets, NEVER the API key or mail_from!
    let (status, headers, fly_body) =
        send_json(&app, Method::GET, "/api/deploy/fly-info", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(!fly_body.contains(resend_secret));
    let fly_json: Value = serde_json::from_str(&fly_body).unwrap();
    assert_eq!(fly_json["mail_configured"], true);
    assert_eq!(fly_json["mail_provider"], "resend");
    assert!(
        fly_json.get("mail_from").is_none(),
        "unauthenticated fly-info must not expose sender address"
    );
    let opt_names: Vec<&str> = fly_json["optional_secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        opt_names,
        vec![
            "PQ_MASTER_KEY",
            "RESEND_API_KEY",
            "MAIL_FROM",
            "MAIL_REPLY_TO",
            "APP_PUBLIC_URL"
        ]
    );

    // Login Alice (organizer), Bob, Carol, Dave
    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;
    let dave_sess = login_user(&app, &idp_state, "dave").await;

    // Exercise the individual templates. Legacy preference PUTs below must retain this choice.
    for session in [&alice_sess, &bob_sess, &carol_sess, &dave_sess] {
        let (status, _, _) = send_json(
            &app,
            Method::PUT,
            "/api/mail/preferences",
            Some(session),
            Some(mail_preferences("immediate")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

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
    let (_, _, dave_me) = send_json(&app, Method::GET, "/api/me", Some(&dave_sess), None).await;
    let dave_id = serde_json::from_str::<Value>(&dave_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Check GET /api/mail/status + Cache-Control: no-store
    let (status, headers, status_body) =
        send_json(&app, Method::GET, "/api/mail/status", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let status_json: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(status_json["mail"]["configured"], true);
    assert_eq!(status_json["mail"]["provider"], "resend");
    assert_eq!(
        status_json["mail"]["from_address"],
        "A Present For All <gifts@example.com>"
    );
    assert_eq!(
        status_json["mail"]["app_public_url"],
        "https://gifts.example.com"
    );

    // =========================================================================
    // FLOW 1: POST /api/mail/test + transient HTTP 503 retry with SAME Idempotency-Key
    // =========================================================================
    resend_state.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
    let (status, _, test_body) =
        send_json(&app, Method::POST, "/api/mail/test", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK, "expected retry to succeed: {test_body}");
    let test_json: Value = serde_json::from_str(&test_body).unwrap();
    assert_eq!(test_json["delivery"]["status"], "sent");
    assert_eq!(test_json["delivery"]["provider"], "resend");
    assert_eq!(test_json["delivery"]["recipient_email"], "alice@example.com");
    assert!(
        test_json["delivery"]["provider_message_id"]
            .as_str()
            .unwrap()
            .starts_with("re_mock_msg_")
    );

    let reqs = resend_state.requests.lock().await.clone();
    assert_eq!(reqs.len(), 2, "must perform 1 failed attempt + 1 retry");
    assert_eq!(reqs[0].status_returned, 503);
    assert_eq!(reqs[1].status_returned, 200);
    assert_eq!(
        reqs[0].idempotency_key, reqs[1].idempotency_key,
        "retry MUST reuse identical Idempotency-Key"
    );
    assert_eq!(
        reqs[1].authorization.as_deref(),
        Some("Bearer fake-test-resend-key-99999")
    );
    assert_eq!(reqs[1].payload["from"], "A Present For All <gifts@example.com>");
    assert_eq!(reqs[1].payload["reply_to"], "support@example.com");
    assert_eq!(reqs[1].payload["to"], json!(["alice@example.com"]));
    assert!(reqs[1].payload["tags"].as_array().unwrap().iter().any(|t| t["name"] == "event" && t["value"] == "test_email"));

    // Also test HTTP 429 retry-once
    resend_state.clear_requests().await;
    resend_state.queue_status(StatusCode::TOO_MANY_REQUESTS).await;
    let (status, _, _) =
        send_json(&app, Method::POST, "/api/mail/test", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    let reqs = resend_state.requests.lock().await.clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].status_returned, 429);
    assert_eq!(reqs[1].status_returned, 200);
    assert_eq!(reqs[0].idempotency_key, reqs[1].idempotency_key);

    // =========================================================================
    // Create Group + FLOW 2: Circle Invite with XSS escaping & /?invite= link
    // =========================================================================
    resend_state.clear_requests().await;
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({ "name": "Holiday Circle", "description": "Annual gift exchange", "currency": "EUR" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap().to_owned();

    let (status, _, invite_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/invite"),
        Some(&alice_sess),
        Some(json!({
            "email": "friend@example.com",
            "recipient_name": "Best <script>alert(1)</script> Friend",
            "note": "Join us! <img src=x onerror=alert(2)>"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "invite failed: {invite_body}");
    let invite_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(invite_reqs.len(), 1);
    let invite_html = invite_reqs[0].payload["html"].as_str().unwrap();
    let invite_text = invite_reqs[0].payload["text"].as_str().unwrap();
    assert!(!invite_html.contains("<script>"), "XSS not escaped!");
    assert!(!invite_html.contains("<img src=x"), "HTML injection not escaped!");
    assert!(invite_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    let expected_link = format!("https://gifts.example.com/?invite={invite_code}");
    assert!(invite_html.contains(&expected_link));
    assert!(invite_text.contains(&expected_link));

    // =========================================================================
    // CSRF protection checks (403 on evil Origin) on ALL mutating mail endpoints
    // =========================================================================
    for (method, path, payload) in [
        (
            Method::PUT,
            "/api/mail/preferences".to_owned(),
            Some(json!({
                "all_emails_enabled": true,
                "notify_invites_and_membership": true,
                "notify_wishlist_updates": true,
                "notify_gift_coordination": true,
                "notify_circle_lifecycle": true
            })),
        ),
        (Method::POST, "/api/mail/test".to_owned(), None),
        (
            Method::POST,
            format!("/api/groups/{group_id}/mail/invite"),
            Some(json!({"email": "x@example.com"})),
        ),
        (
            Method::POST,
            format!("/api/groups/{group_id}/mail/shopping-list"),
            None,
        ),
        (
            Method::POST,
            format!("/api/groups/{group_id}/mail/reminder"),
            Some(json!({"scope": "all_members"})),
        ),
    ] {
        let (st, _, _) = send_json_with_origin(
            &app,
            method,
            &path,
            Some(&alice_sess),
            Some("https://evil.attacker.example"),
            payload,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "CSRF check must block {path}");
    }

    // =========================================================================
    // FLOW 5: Auto MemberJoined email sent to organizer (Alice)
    // =========================================================================
    resend_state.clear_requests().await;
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    mail.wait_for_notifications().await;
    let joined_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(joined_reqs.len(), 1);
    assert_eq!(joined_reqs[0].payload["to"], json!(["alice@example.com"]));
    assert!(
        joined_reqs[0].payload["subject"]
            .as_str()
            .unwrap()
            .contains("Bob Builder")
    );

    // Carol and Dave also join
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&carol_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&dave_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    mail.wait_for_notifications().await;
    assert_eq!(resend_state.requests.lock().await.len(), 3);

    // =========================================================================
    // FLOW 6: Auto WishAdded email + Preference opt-out verification
    // =========================================================================
    // Carol opts out of wishlist updates ONLY (keeps gift coordination on!)
    let (status, _, prefs_body) = send_json(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&carol_sess),
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": false,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prefs update failed: {prefs_body}");

    // Verify preferences persisted on disk under data/mail_prefs/<carol_id>.json
    let (_, _, carol_me) = send_json(&app, Method::GET, "/api/me", Some(&carol_sess), None).await;
    let carol_id = serde_json::from_str::<Value>(&carol_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let prefs_file = temp_data
        .path()
        .join("mail_prefs")
        .join(format!("{carol_id}.json"));
    assert!(prefs_file.exists(), "mail_prefs JSON file must exist on disk");

    resend_state.clear_requests().await;
    // Alice adds a wish -> Bob & Dave receive WishAdded, Carol does NOT (opted out), Alice does NOT (actor)
    let (status, _, wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Ceramic Pour-Over Set",
            "description": "Handmade matte ceramic dripper",
            "url": "https://shop.example.com/pour-over",
            "price_cents": 6800
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice_present_id = serde_json::from_str::<Value>(&wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    mail.wait_for_notifications().await;
    let wish_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(wish_reqs.len(), 2, "only Bob and Dave should get WishAdded");
    let recipients: Vec<&str> = wish_reqs
        .iter()
        .map(|r| r.payload["to"][0].as_str().unwrap())
        .collect();
    assert!(recipients.contains(&"bob@example.com"));
    assert!(recipients.contains(&"dave@example.com"));
    assert!(!recipients.contains(&"carol@example.com"));
    assert!(!recipients.contains(&"alice@example.com"));

    // =========================================================================
    // FLOW 3 & ADVERSARIAL BLOCKER-1: Organizer contact-email hijack CANNOT redirect Bob's
    // private shopping list / budgets or buyer alerts away from Bob's Google-verified email!
    // =========================================================================
    // Adversarial organizer Alice sets Bob's directory contact email to her own spy address
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/members/{bob_id}/email"),
        Some(&alice_sess),
        Some(json!({ "email": "alice+spy@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&bob_sess),
        Some(json!({ "total_budget_cents": 10000, "subgroup_budgets": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{alice_present_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    resend_state.clear_requests().await;
    let (status, _, list_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/shopping-list"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "shopping list failed: {list_body}");
    let list_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(list_reqs.len(), 1);
    assert_eq!(
        list_reqs[0].payload["to"],
        json!(["bob@example.com"]),
        "shopping list MUST go strictly to Google-verified user.email, NEVER organizer-writable contact_email"
    );
    let list_html = list_reqs[0].payload["html"].as_str().unwrap();
    assert!(list_html.contains("Ceramic Pour-Over Set"));
    assert!(list_html.contains("€68.00"));
    assert!(list_html.contains("€100.00"));

    // =========================================================================
    // FLOW 7: Auto ClaimedWishEdited & ClaimedWishRemoved — STRICT SURPRISE SHIELD!
    // =========================================================================
    let (_, _, alice_act_before) = send_json(
        &app,
        Method::GET,
        "/api/mail/activity?limit=50",
        Some(&alice_sess),
        None,
    )
    .await;
    let alice_count_before = serde_json::from_str::<Value>(&alice_act_before).unwrap()["activity"]
        .as_array()
        .unwrap()
        .len();

    resend_state.clear_requests().await;
    // Alice edits her claimed wish -> ONLY Bob's verified email receives ClaimedWishEdited (NEVER alice+spy@example.com)!
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/presents/{alice_present_id}"),
        Some(&alice_sess),
        Some(json!({
            "name": "Ceramic Pour-Over Set (Large)",
            "description": "Handmade matte ceramic dripper 800ml",
            "url": "https://shop.example.com/pour-over-lg",
            "price_cents": 7900
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    mail.wait_for_notifications().await;
    let edit_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(edit_reqs.len(), 1, "ONLY the buyer (Bob) may be notified");
    assert_eq!(
        edit_reqs[0].payload["to"],
        json!(["bob@example.com"]),
        "buyer alert MUST go strictly to Google-verified user.email, NEVER alice+spy@example.com"
    );
    let edit_html = edit_reqs[0].payload["html"].as_str().unwrap();
    assert!(edit_html.contains("€68.00"));
    assert!(edit_html.contains("€79.00"));
    assert!(edit_html.contains("Ceramic Pour-Over Set (Large)"));

    // Alice deletes her claimed wish -> ONLY Bob's verified email receives ClaimedWishRemoved!
    resend_state.clear_requests().await;
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{alice_present_id}"),
        Some(&alice_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    mail.wait_for_notifications().await;
    let del_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(del_reqs.len(), 1, "ONLY the buyer (Bob) may be notified");
    assert_eq!(
        del_reqs[0].payload["to"],
        json!(["bob@example.com"]),
        "buyer removal alert MUST go strictly to Google-verified user.email"
    );

    // SURPRISE SHIELD AUDIT CHECK: Alice's /api/mail/activity MUST contain ZERO trace of Bob's alerts!
    let (_, _, alice_act_after) = send_json(
        &app,
        Method::GET,
        "/api/mail/activity?limit=50",
        Some(&alice_sess),
        None,
    )
    .await;
    let alice_act_json: Value = serde_json::from_str(&alice_act_after).unwrap();
    let alice_items = alice_act_json["activity"].as_array().unwrap();
    assert_eq!(
        alice_items.len(),
        alice_count_before,
        "Alice's activity log must NOT gain any entries from ClaimedWishEdited/Removed!"
    );
    assert!(!alice_act_after.contains("claimed_wish_edited"));
    assert!(!alice_act_after.contains("claimed_wish_removed"));

    // Meanwhile Bob's activity log DOES contain both buyer heads-up records
    let (_, _, bob_act_body) = send_json(
        &app,
        Method::GET,
        "/api/mail/activity?limit=50",
        Some(&bob_sess),
        None,
    )
    .await;
    assert!(bob_act_body.contains("claimed_wish_edited"));
    assert!(bob_act_body.contains("claimed_wish_removed"));

    // =========================================================================
    // FLOW 8: Auto ClaimReleased on a SUBGROUP wish — NEITHER Alice NOR subgroup co-member Dave!
    // =========================================================================
    let (status, _, sg_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_sess),
        Some(json!({ "name": "Alice & Dave Household", "description": "Shared home" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_id = serde_json::from_str::<Value>(&sg_body).unwrap()["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Assign Alice and Dave to the subgroup (Bob assigns both cleanly without oracle conflict)
    for uid in [&alice_id, &dave_id] {
        let (st, _, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_id}/subgroups/assign"),
            Some(&bob_sess),
            Some(json!({ "target_kind": "account_user", "target_id": uid, "subgroup_id": sg_id })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Add shared subgroup wish
    let (status, _, sg_wish_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        Some(json!({
            "name": "Board Game Table",
            "description": "Solid oak gaming table",
            "url": "https://shop.example.com/table",
            "price_cents": 25000,
            "target_kind": "subgroup",
            "target_id": sg_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sg_present_id = serde_json::from_str::<Value>(&sg_wish_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Wait for WishAdded to finish, then clear
    mail.wait_for_notifications().await;
    resend_state.clear_requests().await;

    // Bob claims then unclaims the shared subgroup wish -> ONLY Carol gets ClaimReleased!
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{sg_present_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/presents/{sg_present_id}/claim"),
        Some(&bob_sess),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    mail.wait_for_notifications().await;
    let release_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(release_reqs.len(), 1, "ONLY Carol may receive ClaimReleased");
    assert_eq!(release_reqs[0].payload["to"], json!(["carol@example.com"]));

    // Neither Alice nor Dave's activity logs contain `claim_released`
    let (_, _, alice_act) = send_json(&app, Method::GET, "/api/mail/activity", Some(&alice_sess), None).await;
    let (_, _, dave_act) = send_json(&app, Method::GET, "/api/mail/activity", Some(&dave_sess), None).await;
    assert!(!alice_act.contains("claim_released"));
    assert!(!dave_act.contains("claim_released"));

    // =========================================================================
    // FLOW 4: Organizer Wishlist Reminder (403 for non-organizer; zero_wishes, all_members, managed_person, opt-out)
    // =========================================================================
    // Non-organizer (Bob) gets 403 Forbidden
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&bob_sess),
        Some(json!({ "scope": "all_members" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Add a personal wish for Bob so `zero_wishes` skips Bob, and Dave opts out of ALL emails
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        Some(json!({
            "name": "Mechanical Keyboard",
            "description": "Tactile switches",
            "url": "https://shop.example.com/kb"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    mail.wait_for_notifications().await;

    // Dave disables ALL emails
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&dave_sess),
        Some(json!({
            "all_emails_enabled": false,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": true,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // MAJOR-1: Carol still has `notify_wishlist_updates: false` and Dave has `all_emails_enabled: false`,
    // so BOTH must be skipped by `zero_wishes` reminder!
    resend_state.clear_requests().await;
    let (status, _, rem_skip_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&alice_sess),
        Some(json!({ "scope": "zero_wishes", "note": "Please add ideas by Sunday!" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reminder failed: {rem_skip_body}");
    let rem_skip_json: Value = serde_json::from_str(&rem_skip_body).unwrap();
    assert_eq!(rem_skip_json["batch"]["attempted"], 2);
    assert_eq!(rem_skip_json["batch"]["sent"], 0);
    assert_eq!(rem_skip_json["batch"]["skipped"], 2);
    assert_eq!(rem_skip_json["batch"]["failed"], 0);
    assert!(resend_state.requests.lock().await.is_empty());

    // Now Carol re-enables `notify_wishlist_updates: true` -> Carol receives reminder, Dave stays skipped!
    let (status, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&carol_sess),
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": true,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    resend_state.clear_requests().await;
    let (status, _, rem_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&alice_sess),
        Some(json!({ "scope": "zero_wishes", "note": "Please add ideas by Sunday!" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reminder failed: {rem_body}");
    let rem_json: Value = serde_json::from_str(&rem_body).unwrap();
    assert_eq!(rem_json["batch"]["attempted"], 2);
    assert_eq!(rem_json["batch"]["sent"], 1);
    assert_eq!(rem_json["batch"]["skipped"], 1);
    assert_eq!(rem_json["batch"]["failed"], 0);

    let rem_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(rem_reqs.len(), 1);
    assert_eq!(rem_reqs[0].payload["to"], json!(["carol@example.com"]));
    let rem_html_lower = rem_reqs[0].payload["html"].as_str().unwrap().to_ascii_lowercase();
    assert!(!rem_html_lower.contains("claimed"));
    assert!(!rem_html_lower.contains("buyer"));
    assert!(!rem_html_lower.contains("purchased"));

    // Managed person with email vs without email
    let (status, _, mp_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({ "name": "Grandma Rose", "email": "grandma@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mp_with_email = serde_json::from_str::<Value>(&mp_body).unwrap()["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _, mp2_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        Some(json!({ "name": "Baby Leo" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mp_without_email = serde_json::from_str::<Value>(&mp2_body).unwrap()["group"]["managed_persons"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Baby Leo")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    resend_state.clear_requests().await;
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&alice_sess),
        Some(json!({ "scope": "managed_person", "target_id": mp_with_email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resend_state.requests.lock().await[0].payload["to"], json!(["grandma@example.com"]));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/reminder"),
        Some(&alice_sess),
        Some(json!({ "scope": "managed_person", "target_id": mp_without_email })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // =========================================================================
    // FLOW 9: Auto GroupDeleted — Bob & Carol notified (Dave opted out), ZERO claim/buyer strings!
    // =========================================================================
    resend_state.clear_requests().await;
    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}"),
        Some(&alice_sess),
        Some(json!({ "confirm_name": "Holiday Circle" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    mail.wait_for_notifications().await;
    let del_grp_reqs = resend_state.requests.lock().await.clone();
    assert_eq!(del_grp_reqs.len(), 2, "Bob & Carol get closure email; Dave opted out");
    for req in &del_grp_reqs {
        let html_lower = req.payload["html"].as_str().unwrap().to_ascii_lowercase();
        let text_lower = req.payload["text"].as_str().unwrap().to_ascii_lowercase();
        for body in [&html_lower, &text_lower] {
            assert!(!body.contains("claimed"));
            assert!(!body.contains("buyer"));
            assert!(!body.contains("purchased"));
        }
    }

    // Verify activity logs exist on disk in data/mail_logs/
    let bob_log_file = temp_data
        .path()
        .join("mail_logs")
        .join(format!("{bob_id}.json"));
    assert!(bob_log_file.exists(), "mail_logs JSON file must exist on disk");
}

async fn request_ok(
    app: &Router,
    session: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Value {
    let (status, _, response) = send_json(app, method, path, Some(session), body).await;
    assert!(status.is_success(), "{path} returned {status}: {response}");
    if response.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&response).unwrap()
    }
}

async fn create_circle(app: &Router, owner: &str, name: &str, members: &[&str]) -> String {
    let group = request_ok(
        app,
        owner,
        Method::POST,
        "/api/groups",
        Some(json!({"name": name})),
    )
    .await;
    for session in members {
        request_ok(
            app,
            session,
            Method::POST,
            "/api/groups/join",
            Some(json!({"invite_code": group["group"]["invite_code"]})),
        )
        .await;
    }
    format!("/api/groups/{}", group["group"]["id"].as_str().unwrap())
}

fn wish(name: &str) -> Value {
    json!({"name": name, "description": "A surprise", "url": "https://shop.example.com/wish"})
}

async fn add_wish(app: &Router, session: &str, circle: &str, name: &str) -> String {
    let path = format!("{circle}/presents");
    let result = request_ok(app, session, Method::POST, &path, Some(wish(name))).await;
    format!("{path}/{}", result["present"]["id"].as_str().unwrap())
}

#[tokio::test]
async fn smart_groups_by_circle_recipient_and_kind_and_rechecks_eligibility() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (runtime, idp, resend) = mail_app(&data, &assets, "fake-grouping-key").await;
    let app = &runtime.router;
    let mail = &runtime.mail_service;
    let alice = login_user(app, &idp, "alice").await;
    let bob = login_user(app, &idp, "bob").await;
    let carol = login_user(app, &idp, "carol").await;
    let prefs_path = "/api/mail/preferences";
    let defaults = request_ok(app, &bob, Method::GET, prefs_path, None).await;
    assert_eq!(defaults["preferences"]["grouping"], "smart");

    let north = create_circle(app, &alice, "North", &[&bob, &carol]).await;
    let south = create_circle(app, &alice, "South", &[&bob, &carol]).await;
    for name in ["Hammock", "Coffee", "Telescope"] {
        let path = add_wish(app, &alice, &north, name).await;
        let claim = format!("{path}/claim");
        request_ok(app, &bob, Method::POST, &claim, None).await;
        request_ok(app, &bob, Method::DELETE, &claim, None).await;
        // A re-claim invalidates the release but must not affect the public wish count.
        if name == "Coffee" {
            request_ok(app, &bob, Method::POST, &claim, None).await;
        }
    }
    // A burst larger than the per-actor limit of 30 counts as one delivery.
    for index in 1..=31 {
        add_wish(app, &alice, &south, &format!("Puzzle {index}")).await;
    }
    let removed = add_wish(app, &alice, &south, "Removed").await;
    request_ok(app, &alice, Method::DELETE, &removed, None).await;
    mail.wait_for_notifications().await;
    assert!(resend.requests.lock().await.is_empty());

    // Re-enabling a category must not resurrect events discarded on opt-out.
    let mut prefs = mail_preferences("smart");
    prefs["notify_wishlist_updates"] = json!(false);
    request_ok(app, &carol, Method::PUT, prefs_path, Some(prefs)).await;
    request_ok(
        app,
        &carol,
        Method::PUT,
        prefs_path,
        Some(mail_preferences("smart")),
    )
    .await;
    tokio::join!(mail.flush_pending(), mail.flush_pending());
    let sent = resend.requests.lock().await.clone();
    assert_eq!(sent.len(), 5);
    for (to, kind, summary, group) in [
        ("alice", "member_joined", "2 new members", "North"),
        ("alice", "member_joined", "2 new members", "South"),
        ("bob", "wish_added", "3 new wishes", "North"),
        ("bob", "wish_added", "31 new wishes", "South"),
        ("carol", "claim_released", "2 claims released", "North"),
    ] {
        let subject = format!(r#"{summary} in "{group}""#);
        let payload = &sent
            .iter()
            .find(|r| r.payload["subject"] == subject)
            .unwrap_or_else(|| panic!("missing {subject}"))
            .payload;
        assert_eq!(payload["to"], json!([format!("{to}@example.com")]));
        assert!(
            payload["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "event" && t["value"] == kind)
        );
        for part in ["text", "html"] {
            let body = payload[part].as_str().unwrap();
            assert!(body.contains(summary));
            assert!(!body.contains("Telescope"));
            assert!(!body.contains("Bob Builder") || to == "bob");
        }
    }
    for (session, expected) in [(&alice, 2), (&bob, 2), (&carol, 1)] {
        let log = request_ok(app, session, Method::GET, "/api/mail/activity", None).await;
        assert_eq!(log["activity"].as_array().unwrap().len(), expected);
    }
}

// Only skip the window or retry delay. Keep file and mock-provider I/O on real time.
async fn advance_mail_clock(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn release_summary_excludes_peers_who_join_the_recipient_subgroup_before_delivery() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (runtime, idp, resend) = mail_app(&data, &assets, "fake-grouping-key").await;
    let app = &runtime.router;
    let mail = &runtime.mail_service;
    let alice = login_user(app, &idp, "alice").await;
    let bob = login_user(app, &idp, "bob").await;
    let carol = login_user(app, &idp, "carol").await;
    let circle = create_circle(app, &alice, "Family", &[&bob, &carol]).await;
    let subgroups = format!("{circle}/subgroups");
    let response = request_ok(
        app,
        &alice,
        Method::POST,
        &subgroups,
        Some(json!({"name":"Household", "description":"Shared home"})),
    )
    .await;
    let household = &response["group"]["subgroups"][0]["id"];
    let mut gift = wish("Table");
    gift["target"] = json!({"kind":"subgroup", "id":household});
    let created = request_ok(
        app,
        &alice,
        Method::POST,
        &format!("{circle}/presents"),
        Some(gift),
    )
    .await;
    let claim = format!(
        "{circle}/presents/{}/claim",
        created["present"]["id"].as_str().unwrap()
    );
    request_ok(app, &bob, Method::POST, &claim, None).await;
    mail.flush_pending().await;
    resend.clear_requests().await;

    // Alice and Carol are initially eligible. Only Alice remains a peer at flush.
    request_ok(app, &bob, Method::DELETE, &claim, None).await;
    mail.wait_for_notifications().await;
    let me = request_ok(app, &carol, Method::GET, "/api/me", None).await;
    request_ok(
        app,
        &carol,
        Method::PUT,
        &format!("{subgroups}/assign"),
        Some(json!({"target_kind":"account_user", "target_id":me["id"], "subgroup_id":household})),
    )
    .await;
    assert!(resend.requests.lock().await.is_empty());
    advance_mail_clock(301).await;
    tokio::time::timeout(Duration::from_secs(5), mail.wait_for_grouped_delivery())
        .await
        .expect("release timer did not finish");
    let sent = resend.requests.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload["to"], json!(["alice@example.com"]));
    let log = request_ok(app, &carol, Method::GET, "/api/mail/activity", None).await;
    assert!(!log.to_string().contains("claim_released"));
}

#[tokio::test]
async fn shared_buyers_choose_independent_delivery_and_deleted_circles_cancel_pending_mail() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (runtime, idp, resend) = mail_app(&data, &assets, "fake-grouping-key").await;
    let app = &runtime.router;
    let mail = &runtime.mail_service;
    let alice = login_user(app, &idp, "alice").await;
    let bob = login_user(app, &idp, "bob").await;
    let carol = login_user(app, &idp, "carol").await;
    let prefs_path = "/api/mail/preferences";
    request_ok(
        app,
        &bob,
        Method::PUT,
        prefs_path,
        Some(mail_preferences("all")),
    )
    .await;
    let mut legacy = mail_preferences("smart");
    legacy.as_object_mut().unwrap().remove("grouping");
    let saved = request_ok(app, &bob, Method::PUT, prefs_path, Some(legacy)).await;
    assert_eq!(saved["preferences"]["grouping"], "all");
    let (status, _, _) = send_json(
        app,
        Method::PUT,
        prefs_path,
        Some(&bob),
        Some(mail_preferences("unknown")),
    )
    .await;
    assert!(status.is_client_error());

    let circle = create_circle(app, &alice, "Family", &[&bob, &carol]).await;
    let path = add_wish(app, &alice, &circle, "Book").await;
    request_ok(app, &carol, Method::POST, &format!("{path}/share"), None).await;
    request_ok(app, &bob, Method::POST, &format!("{path}/join"), None).await;
    mail.flush_pending().await;
    resend.clear_requests().await;

    for name in ["Book II", "Book III"] {
        request_ok(app, &alice, Method::PUT, &path, Some(wish(name))).await;
    }
    mail.wait_for_notifications().await;
    let immediate = resend.requests.lock().await.clone();
    assert_eq!(immediate.len(), 2);
    assert!(
        immediate
            .iter()
            .all(|r| r.payload["to"] == json!(["carol@example.com"]))
    );
    resend.clear_requests().await;
    resend.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
    mail.flush_pending().await;
    let grouped = resend.requests.lock().await.clone();
    assert_eq!(grouped.len(), 2, "one summary and one retry");
    assert_eq!(grouped[0].idempotency_key, grouped[1].idempotency_key);
    assert_eq!(grouped[0].payload["to"], json!(["bob@example.com"]));
    assert!(
        grouped[0].payload["subject"]
            .as_str()
            .unwrap()
            .starts_with("2 edits")
    );

    // Bob claimed both, Carol only the first. A removal must survive deletion of its wish.
    resend.clear_requests().await;
    request_ok(app, &alice, Method::DELETE, &path, None).await;
    let second = add_wish(app, &alice, &circle, "Poster").await;
    request_ok(app, &bob, Method::POST, &format!("{second}/claim"), None).await;
    request_ok(app, &alice, Method::DELETE, &second, None).await;
    mail.wait_for_notifications().await;
    let removals = resend.requests.lock().await.clone();
    assert_eq!(removals.len(), 1);
    assert_eq!(removals[0].payload["to"], json!(["carol@example.com"]));
    resend.clear_requests().await;
    mail.flush_pending().await;
    let grouped = resend.requests.lock().await.clone();
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0].payload["to"], json!(["bob@example.com"]));
    assert!(
        grouped[0].payload["subject"]
            .as_str()
            .unwrap()
            .starts_with("2 claimed wishes removed")
    );

    resend.clear_requests().await;
    add_wish(app, &alice, &circle, "Cancelled").await;
    mail.wait_for_notifications().await;
    request_ok(
        app,
        &alice,
        Method::DELETE,
        &circle,
        Some(json!({"confirm_name":"Family"})),
    )
    .await;
    mail.wait_for_notifications().await;
    assert_eq!(
        resend.requests.lock().await.len(),
        2,
        "both closure notices are immediate"
    );
    mail.flush_pending().await;
    assert_eq!(
        resend.requests.lock().await.len(),
        2,
        "no stale wish after deletion"
    );
}

// The mock servers stay alive on the test executor. Dropping this separate
// runtime stops every app timer, just as a process exit would.
async fn before_restart<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(work)
    })
    .await
    .unwrap()
}

fn outbox(data: &TempDir) -> Vec<String> {
    std::fs::read_dir(data.path().join("mail_outbox"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect()
}

#[tokio::test]
async fn failed_group_retries_on_its_own_timer_without_a_restart_or_new_event() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (runtime, idp, resend) = mail_app(&data, &assets, "fake-retry-key").await;
    let app = &runtime.router;
    let alice = login_user(app, &idp, "alice").await;
    let bob = login_user(app, &idp, "bob").await;
    create_circle(app, &alice, "Family", &[&bob]).await;
    runtime.mail_service.wait_for_notifications().await;
    resend.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
    resend.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
    advance_mail_clock(301).await;

    // Wait for the first failed attempt to finish writing its activity record
    // before advancing the retry clock. Keep loopback HTTP on real time.
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        loop {
            poll.tick().await;
            let log = request_ok(app, &alice, Method::GET, "/api/mail/activity", None).await;
            if log["activity"][0]["status"] == "failed" {
                break;
            }
        }
    })
    .await
    .expect("group did not reach the retry queue");
    assert_eq!(resend.requests.lock().await.len(), 2);
    assert_eq!(outbox(&data).len(), 1);
    advance_mail_clock(31).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.mail_service.wait_for_grouped_delivery(),
    )
    .await
    .expect("automatic retry did not finish");

    let requests = resend.requests.lock().await.clone();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].status_returned, 200);
    assert_eq!(requests[0].idempotency_key, requests[2].idempotency_key);
    assert!(outbox(&data).is_empty());
}

#[tokio::test]
async fn failed_group_survives_restart_and_reuses_delivery_and_activity_ids() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (config, idp, resend) = mail_config(&data, &assets, "fake-recovery-key").await;
    let initial = config.clone();
    let provider = resend.clone();
    let (bob, activity_id) = before_restart(async move {
        let runtime = build_app_runtime(&initial).unwrap();
        let app = &runtime.router;
        let alice = login_user(app, &idp, "alice").await;
        let bob = login_user(app, &idp, "bob").await;
        let circle = create_circle(app, &alice, "Family", &[&bob]).await;
        runtime.mail_service.flush_pending().await;
        provider.clear_requests().await;

        add_wish(app, &alice, &circle, "Telescope").await;
        add_wish(app, &alice, &circle, "Compass").await;
        // Exhaust the gateway's own retry. Only a later attempt can succeed.
        provider.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
        provider.queue_status(StatusCode::SERVICE_UNAVAILABLE).await;
        tokio::time::timeout(Duration::from_secs(5), runtime.mail_service.flush_pending())
            .await
            .expect("shutdown drain waited for a future retry");
        let log = request_ok(app, &bob, Method::GET, "/api/mail/activity", None).await;
        assert_eq!(log["activity"].as_array().unwrap().len(), 1);
        assert_eq!(log["activity"][0]["status"], "failed");
        (bob, log["activity"][0]["id"].clone())
    })
    .await;

    let pending = outbox(&data);
    assert_eq!(pending.len(), 1);
    let batch: Value = serde_json::from_str(&pending[0]).unwrap();
    assert_eq!(batch["id"], activity_id);
    assert_eq!(batch["sealed"], true, "retries must not absorb new events");
    for secret in [
        "bob@example.com",
        "Bob Builder",
        "Telescope",
        "Compass",
        "shop.example.com",
        "<html",
    ] {
        assert!(!pending[0].contains(secret), "outbox persisted {secret}");
    }
    assert_eq!(resend.requests.lock().await.len(), 2);

    // A boot without credentials must neither dispatch nor discard sealed mail.
    let mut paused = config.clone();
    paused.mail = MailConfig::default();
    let disabled = build_app_runtime(&paused).unwrap();
    disabled.mail_service.flush_pending().await;
    assert_eq!(outbox(&data), pending);
    assert_eq!(resend.requests.lock().await.len(), 2);
    drop(disabled);

    let recovered = build_app_runtime(&config).unwrap();
    recovered.mail_service.flush_pending().await;
    let requests = resend.requests.lock().await.clone();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].status_returned, 503);
    assert_eq!(requests[1].status_returned, 503);
    assert_eq!(requests[2].status_returned, 200);
    assert_eq!(requests[2].payload["to"], json!(["bob@example.com"]));
    assert_eq!(requests[2].payload["subject"], r#"2 new wishes in "Family""#);
    let key = requests[0].idempotency_key.as_deref().unwrap();
    for request in &requests {
        assert_eq!(request.idempotency_key.as_deref(), Some(key));
        assert_eq!(request.payload, requests[0].payload);
    }
    let log = request_ok(
        &recovered.router,
        &bob,
        Method::GET,
        "/api/mail/activity",
        None,
    )
    .await;
    assert_eq!(log["activity"].as_array().unwrap().len(), 1);
    let sent = &log["activity"][0];
    assert_eq!(sent["id"], activity_id);
    assert_eq!(sent["status"], "sent");
    assert!(sent["provider_message_id"].is_string());
    assert!(sent["error_summary"].is_null());
    assert!(outbox(&data).is_empty());
    drop(recovered);

    // Reproduce a crash after the success log was committed but before the
    // sealed file was unlinked. Recovery should retire it without contacting Resend.
    let id = activity_id.as_str().unwrap();
    let path = config.data_dir.join("mail_outbox").join(format!("{id}.json"));
    std::fs::write(path, &pending[0]).unwrap();
    let restarted = build_app_runtime(&config).unwrap();
    restarted.mail_service.flush_pending().await;
    assert_eq!(resend.requests.lock().await.len(), 3);
    assert!(outbox(&data).is_empty());
}

#[tokio::test]
async fn re_enabling_mail_after_an_interrupted_opt_out_does_not_revive_old_events() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (config, idp, resend) = mail_config(&data, &assets, "fake-recovery-key").await;
    let initial = config.clone();
    let alice = before_restart(async move {
        let runtime = build_app_runtime(&initial).unwrap();
        let app = &runtime.router;
        let alice = login_user(app, &idp, "alice").await;
        let bob = login_user(app, &idp, "bob").await;
        create_circle(app, &alice, "Family", &[&bob]).await;

        let mut files = std::fs::read_dir(initial.data_dir.join("mail_outbox")).unwrap();
        let path = files.next().unwrap().unwrap().path();
        let pending = std::fs::read(&path).unwrap();
        let mut prefs = mail_preferences("smart");
        prefs["notify_invites_and_membership"] = json!(false);
        request_ok(app, &alice, Method::PUT, "/api/mail/preferences", Some(prefs)).await;
        assert!(!path.exists());

        // Recreate a crash after the preference write but before the unlink.
        std::fs::write(path, pending).unwrap();
        alice
    })
    .await;

    let recovered = build_app_runtime(&config).unwrap();
    request_ok(
        &recovered.router,
        &alice,
        Method::PUT,
        "/api/mail/preferences",
        Some(mail_preferences("smart")),
    )
    .await;
    recovered.mail_service.flush_pending().await;
    assert!(resend.requests.lock().await.is_empty());
    assert!(outbox(&data).is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn staged_wish_survives_failed_create_but_only_committed_wishes_count_after_restart() {
    use apresentforall::domain::entities::MailBatch;
    use std::fs;
    use std::os::unix::fs::symlink;

    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (config, idp, resend) = mail_config(&data, &assets, "fake-staging-key").await;
    let initial = config.clone();
    let provider = resend.clone();
    before_restart(async move {
        let runtime = build_app_runtime(&initial).unwrap();
        let app = &runtime.router;
        let alice = login_user(app, &idp, "alice").await;
        let bob = login_user(app, &idp, "bob").await;
        let carol = login_user(app, &idp, "carol").await;
        let circle = create_circle(app, &alice, "Family", &[&bob, &carol]).await;
        runtime.mail_service.flush_pending().await;
        provider.clear_requests().await;
        request_ok(
            app,
            &carol,
            Method::PUT,
            "/api/mail/preferences",
            Some(mail_preferences("immediate")),
        )
        .await;
        add_wish(app, &alice, &circle, "Puzzle").await;
        add_wish(app, &alice, &circle, "Teapot").await;
        runtime.mail_service.wait_for_notifications().await;
        assert_eq!(provider.requests.lock().await.len(), 2);
        provider.clear_requests().await;

        // Listing still sees the two saved wishes, but atomic writes reject
        // a symlink as their destination directory, even when running as root.
        let presents = initial.data_dir.join("presents");
        let saved = initial.data_dir.join("saved-presents");
        fs::rename(&presents, &saved).unwrap();
        symlink(&saved, &presents).unwrap();
        let (status, _, _) = send_json(
            app,
            Method::POST,
            &format!("{circle}/presents"),
            Some(&alice),
            Some(wish("Unsaved")),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        runtime.mail_service.wait_for_notifications().await;
        fs::remove_file(&presents).unwrap();
        fs::rename(saved, presents).unwrap();
    })
    .await;

    assert!(
        resend.requests.lock().await.is_empty(),
        "no immediate mail for a failed create"
    );
    let pending = outbox(&data);
    assert_eq!(pending.len(), 1);
    let batch: MailBatch = serde_json::from_str(&pending[0]).unwrap();
    assert_eq!(
        batch.events.len(),
        3,
        "the failed create must already have been staged"
    );
    let saved = data.path().join("presents");
    let missing = batch
        .events
        .iter()
        .filter(|event| {
            let id = &event.wish.as_ref().unwrap().0;
            !saved.join(format!("{id}.json")).exists()
        })
        .count();
    assert_eq!(missing, 1);

    let recovered = build_app_runtime(&config).unwrap();
    recovered.mail_service.flush_pending().await;
    let sent = resend.requests.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload["to"], json!(["bob@example.com"]));
    assert_eq!(sent[0].payload["subject"], r#"2 new wishes in "Family""#);
    assert!(outbox(&data).is_empty());
}

#[tokio::test]
async fn recovered_windows_respect_opt_out_and_account_erasure_before_delivery() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (config, idp, resend) = mail_config(&data, &assets, "fake-recovery-key").await;
    let initial = config.clone();
    let (bob, carol) = before_restart(async move {
        let runtime = build_app_runtime(&initial).unwrap();
        let app = &runtime.router;
        let alice = login_user(app, &idp, "alice").await;
        let bob = login_user(app, &idp, "bob").await;
        let carol = login_user(app, &idp, "carol").await;
        let dave = login_user(app, &idp, "dave").await;
        let circle = create_circle(app, &alice, "Family", &[&bob, &carol, &dave]).await;
        runtime.mail_service.flush_pending().await;

        add_wish(app, &alice, &circle, "Puzzle").await;
        add_wish(app, &alice, &circle, "Board game").await;
        add_wish(app, &carol, &circle, "Teapot").await;
        runtime.mail_service.wait_for_notifications().await;
        (bob, carol) // Stop without flushing the still-open windows.
    })
    .await;
    assert_eq!(outbox(&data).len(), 4);
    resend.clear_requests().await;

    let recovered = build_app_runtime(&config).unwrap();
    let app = &recovered.router;
    let mut prefs = mail_preferences("smart");
    prefs["all_emails_enabled"] = json!(false);
    request_ok(app, &bob, Method::PUT, "/api/mail/preferences", Some(prefs)).await;
    assert_eq!(outbox(&data).len(), 3);

    // Carol was a recipient, an actor in Alice's window and one of two actors
    // in Dave's window. Only Alice's updates for Dave should survive.
    let result = request_ok(
        app,
        &carol,
        Method::DELETE,
        "/api/compliance/account",
        Some(json!({"confirm":"DELETE MY ACCOUNT"})),
    )
    .await;
    let erased = result["erased"]["erased_user_id"].as_str().unwrap();
    let pending = outbox(&data);
    assert_eq!(pending.len(), 1);
    assert!(!pending[0].contains(erased));
    assert!(resend.requests.lock().await.is_empty());

    recovered.mail_service.flush_pending().await;
    let sent = resend.requests.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload["to"], json!(["dave@example.com"]));
    assert!(
        sent[0].payload["subject"]
            .as_str()
            .unwrap()
            .starts_with("2 new wishes")
    );
    assert!(outbox(&data).is_empty());
}

#[tokio::test]
async fn disabled_mail_mode_runs_gracefully_and_returns_400_on_manual_sends() {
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
        port: 3000,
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
        mail: MailConfig::default(),
        legal: LegalConfig::default(),
        pqc: Default::default(),
    };

    let app = build_app(&config).unwrap();
    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;

    let (status, _, status_body) =
        send_json(&app, Method::GET, "/api/mail/status", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::OK);
    let sj: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(sj["mail"]["configured"], false);
    assert_eq!(sj["mail"]["provider"], "disabled");
    assert!(sj["mail"]["from_address"].is_null());

    // Manual test email returns 400 cleanly
    let (status, _, err_body) =
        send_json(&app, Method::POST, "/api/mail/test", Some(&alice_sess), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {err_body}");

    // Group & present mutations still work seamlessly in disabled mode
    let (status, _, grp_body) = send_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        Some(json!({ "name": "Offline Circle" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_json: Value = serde_json::from_str(&grp_body).unwrap();
    let group_id = grp_json["group"]["id"].as_str().unwrap();
    let invite_code = grp_json["group"]["invite_code"].as_str().unwrap();

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_sess),
        Some(json!({ "invite_code": invite_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/mail/invite"),
        Some(&alice_sess),
        Some(json!({ "email": "friend@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}"),
        Some(&alice_sess),
        Some(json!({ "confirm_name": "Offline Circle" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn mail_prefs_and_bounded_100_entry_activity_ring_buffer_persistence() {
    let temp = TempDir::new().unwrap();
    let prefs_repo = FileMailPreferencesRepository::new(temp.path()).unwrap();
    let activity_repo = FileMailActivityRepository::new(temp.path()).unwrap();
    let uid = UserId::new("usr_ring_test");
    let now = Utc::now();

    assert!(prefs_repo.find(&uid).await.unwrap().is_none());
    let mut prefs = MailPreferences::default_for(uid.clone(), now);
    prefs.notify_wishlist_updates = false;
    prefs_repo.save(&prefs).await.unwrap();
    assert_eq!(prefs_repo.find(&uid).await.unwrap(), Some(prefs.clone()));

    // Existing preference files predate grouping. Preserve every opt-out on read.
    let path = temp.path().join("mail_prefs/usr_ring_test.json");
    let mut legacy: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        legacy.as_object_mut().unwrap().remove("grouping"),
        Some(json!("smart"))
    );
    std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert_eq!(prefs_repo.find(&uid).await.unwrap(), Some(prefs));

    // Append 125 records and verify bounded ring buffer retains ONLY newest 100, newest first!
    for i in 1..=125usize {
        let rec = MailActivityRecord {
            id: MailActivityId::new(format!("mlog_{i:04}")),
            owner_user_id: uid.clone(),
            group_id: None,
            group_name: None,
            event_kind: MailEventKind::TestEmail,
            direction: MailDirection::SentByMe,
            recipient_email: "user@example.com".to_owned(),
            recipient_name: Some("User".to_owned()),
            subject: format!("Message #{i}"),
            status: MailDeliveryStatus::Sent,
            provider: "resend".to_owned(),
            provider_message_id: Some(format!("re_{i:04}")),
            error_summary: None,
            created_at: now,
        };
        activity_repo.append(&rec).await.unwrap();
    }

    let all = activity_repo.list_for_user(&uid, 200).await.unwrap();
    assert_eq!(all.len(), MAX_MAIL_ACTIVITY_PER_USER);
    assert_eq!(all[0].subject, "Message #125");
    assert_eq!(all[99].subject, "Message #26");

    let top_5 = activity_repo.list_for_user(&uid, 5).await.unwrap();
    assert_eq!(top_5.len(), 5);
    assert_eq!(top_5[0].subject, "Message #125");
    assert!(temp.path().join("mail_logs/usr_ring_test.json").exists());
}
