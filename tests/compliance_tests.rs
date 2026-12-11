use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use apresentforall::adapters::outbound::fs::consent_repo::FileConsentRepository;
use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::application::ports::ConsentRepository;
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig, MailProviderKind,
};
use apresentforall::domain::entities::ConsentRecord;
use apresentforall::{build_app, build_app_runtime, run_storage_maintenance};

#[derive(Clone)]
struct MockIdpState {
    next_user: Arc<Mutex<String>>,
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    tokens: Arc<Mutex<HashMap<String, String>>>,
}

#[derive(Deserialize)]
struct AuthQuery {
    redirect_uri: String,
    state: String,
    code_challenge: String,
}

#[derive(Deserialize)]
struct TokenForm {
    code: String,
    code_verifier: String,
}

async fn mock_authorize(
    State(idp): State<MockIdpState>,
    Query(q): Query<AuthQuery>,
) -> impl IntoResponse {
    let user_key = idp.next_user.lock().unwrap().clone();
    let code = format!("code-{user_key}-{}", uuid::Uuid::new_v4().simple());
    idp.codes
        .lock()
        .unwrap()
        .insert(code.clone(), (q.code_challenge, user_key));
    let location = format!("{}?code={code}&state={}", q.redirect_uri, q.state);
    (StatusCode::FOUND, [(header::LOCATION, location)])
}

async fn mock_token(
    State(idp): State<MockIdpState>,
    Form(form): Form<TokenForm>,
) -> impl IntoResponse {
    let Some((expected_challenge, user_key)) = idp.codes.lock().unwrap().remove(&form.code) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    };

    let actual_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
    if actual_challenge != expected_challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_pkce"})),
        );
    }

    let access_token = format!("tok-{user_key}-{}", uuid::Uuid::new_v4().simple());
    idp.tokens
        .lock()
        .unwrap()
        .insert(access_token.clone(), user_key);

    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600
        })),
    )
}

async fn mock_userinfo(
    State(idp): State<MockIdpState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "no_token"})));
    };

    let Some(user_key) = idp.tokens.lock().unwrap().get(auth).cloned() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "bad_token"})),
        );
    };

    let (sub, email, name) = match user_key.as_str() {
        "alice" => ("google-sub-alice", "alice@example.com", "Alice"),
        "bob" => ("google-sub-bob", "bob@example.com", "Bob"),
        "carol" => ("google-sub-carol", "carol@example.com", "Carol"),
        _ => ("google-sub-dave", "dave@example.com", "Dave"),
    };

    (
        StatusCode::OK,
        Json(json!({
            "sub": sub,
            "email": email,
            "email_verified": true,
            "name": name,
            "picture": format!("https://cdn.example.com/{user_key}.png")
        })),
    )
}

async fn spawn_mock_google_idp() -> (String, MockIdpState) {
    let state = MockIdpState {
        next_user: Arc::new(Mutex::new("alice".to_owned())),
        codes: Arc::new(Mutex::new(HashMap::new())),
        tokens: Arc::new(Mutex::new(HashMap::new())),
    };
    let router = Router::new()
        .route("/authorize", get(mock_authorize))
        .route("/token", post(mock_token))
        .route("/userinfo", get(mock_userinfo))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

async fn spawn_mock_resend() -> String {
    let router = Router::new().route(
        "/emails",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({"id": format!("re_{}", uuid::Uuid::new_v4().simple())})),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn extract_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let first = raw.split(';').next()?.trim();
            if first.starts_with(&format!("{name}=")) {
                Some(first.to_owned())
            } else {
                None
            }
        })
}

fn extract_raw_set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|raw| raw.trim_start().starts_with(&format!("{name}=")))
        .map(str::to_owned)
}

async fn login_user(app: &Router, idp: &MockIdpState, user_key: &str) -> String {
    *idp.next_user.lock().unwrap() = user_key.to_owned();

    let login_resp = app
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
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let oauth_cookie =
        extract_cookie_pair(login_resp.headers(), "apfa_oauth_state").expect("oauth cookie");
    let auth_url = login_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let idp_resp = client.get(&auth_url).send().await.unwrap();
    assert_eq!(idp_resp.status(), reqwest::StatusCode::FOUND);
    let callback_url = idp_resp
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let parsed_cb = url::Url::parse(&callback_url).unwrap();
    let cb_uri = format!("{}?{}", parsed_cb.path(), parsed_cb.query().unwrap_or(""));

    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&cb_uri)
                .header(header::COOKIE, oauth_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    extract_cookie_pair(cb_resp.headers(), "apfa_session").expect("session cookie")
}

async fn send_req(
    app: &Router,
    method: Method,
    uri: &str,
    cookies: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
    include_csrf: bool,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(c) = cookies {
        builder = builder.header(header::COOKIE, c);
    }
    if include_csrf
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        builder = builder.header("x-requested-with", "XMLHttpRequest");
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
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

fn make_config(
    data_dir: &TempDir,
    static_dir: &TempDir,
    idp_base: &str,
    mail: MailConfig,
    legal: LegalConfig,
) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: data_dir.path().to_path_buf(),
        static_dir: static_dir.path().to_path_buf(),
        allow_private_scrape_urls: true,
        fly_app_name: Some("apfa-eu-prod".to_owned()),
        fly_region: Some("fra".to_owned()),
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
        mail,
        legal,
        pqc: Default::default(),
    }
}

#[tokio::test]
async fn legal_notice_and_security_headers_enforce_impressum_resend_and_font_free_csp() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, _) = spawn_mock_google_idp().await;
    let resend_base = spawn_mock_resend().await;

    let custom_legal = LegalConfig {
        operator_name: "Muster Geschenke GmbH".to_owned(),
        operator_address: "Friedrichstrasse 10, 10117 Berlin, Germany".to_owned(),
        contact_email: "privacy@muster-geschenke.de".to_owned(),
        dpo_email: Some("dpo@muster-geschenke.de".to_owned()),
        register_info: Some("Amtsgericht Charlottenburg HRB 99999".to_owned()),
        vat_id: Some("DE999999999".to_owned()),
        jurisdiction: "EU/EEA (GDPR, DDG, ePrivacy, EAA)".to_owned(),
        privacy_policy_version: "2026-12-10".to_owned(),
    };

    let resend_mail = MailConfig {
        provider: MailProviderKind::Resend,
        resend_api_key: Some("re_test_compliance_12345".to_owned()),
        resend_api_base_url: resend_base,
        from_address: Some("Muster Gifts <gifts@muster-geschenke.de>".to_owned()),
        reply_to: None,
        app_public_url: "https://gifts.muster-geschenke.de".to_owned(),
        allow_local_endpoint: true,
    };

    let cfg = make_config(&temp_data, &temp_static, &idp_base, resend_mail, custom_legal);
    let app = build_app(&cfg).unwrap();

    // 1. Public legal notice with Accept-Language negotiation
    let (status, headers, body) = send_req(
        &app,
        Method::GET,
        "/api/compliance/legal-notice",
        None,
        &[("accept-language", "ar-SA, fr;q=0.8, en;q=0.5")],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(headers.get("vary").unwrap(), "Accept-Language");

    // Security & privacy headers: Permissions-Policy + DSGVO font-free CSP
    assert_eq!(
        headers.get("permissions-policy").unwrap(),
        "camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()"
    );
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!csp.contains("fonts.googleapis.com"));
    assert!(!csp.contains("fonts.gstatic.com"));
    assert!(csp.contains("style-src 'self' 'unsafe-inline'"));
    assert!(csp.contains("font-src 'self' data:"));
    assert!(csp.contains("img-src 'self' data: https: http:"));

    let notice: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(notice["locale"], "ar");
    assert_eq!(
        notice["supported_locales"],
        json!(["en", "es", "ca", "fr", "de", "ar"])
    );
    assert_eq!(notice["operator_name"], "Muster Geschenke GmbH");
    assert_eq!(
        notice["operator_address"],
        "Friedrichstrasse 10, 10117 Berlin, Germany"
    );
    assert_eq!(notice["contact_email"], "privacy@muster-geschenke.de");
    assert_eq!(notice["dpo_email"], "dpo@muster-geschenke.de");
    assert_eq!(
        notice["register_info"],
        "Amtsgericht Charlottenburg HRB 99999"
    );
    assert_eq!(notice["vat_id"], "DE999999999");
    assert_eq!(notice["privacy_policy_version"], "2026-12-10");
    assert_eq!(notice["operator_configured"], true);
    assert_eq!(notice["hosting_region"], "fra");
    assert_eq!(notice["mail_subprocessor_enabled"], true);
    assert_eq!(notice["mail_subprocessor_name"], "Resend");
    assert_eq!(notice["mail_retention_max_entries"], 100);
    assert_eq!(notice["consent_ttl_days"], 180);

    // Explicit query ?locale=ca overrides Accept-Language
    let (status, _, body_ca) = send_req(
        &app,
        Method::GET,
        "/api/compliance/legal-notice?locale=ca-ES",
        None,
        &[("accept-language", "de-DE")],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let notice_ca: Value = serde_json::from_str(&body_ca).unwrap();
    assert_eq!(notice_ca["locale"], "ca");

    // Disabled mail config reports mail_subprocessor_enabled: false and null name
    let disabled_cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    let disabled_app = build_app(&disabled_cfg).unwrap();
    let (status, _, disabled_body) = send_req(
        &disabled_app,
        Method::GET,
        "/api/compliance/legal-notice",
        None,
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disabled_notice: Value = serde_json::from_str(&disabled_body).unwrap();
    assert_eq!(disabled_notice["mail_subprocessor_enabled"], false);
    assert!(disabled_notice["mail_subprocessor_name"].is_null());
    assert_eq!(disabled_notice["operator_configured"], false);
}

#[tokio::test]
async fn consent_default_deny_persistence_gpc_suppression_and_expiry_pruning() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    let runtime = build_app_runtime(&cfg).unwrap();
    let app = &runtime.router;

    // 1. Anonymous visitor before choice -> default deny, Vary: Sec-GPC
    let (status, headers, body) = send_req(
        app,
        Method::GET,
        "/api/compliance/consent",
        None,
        &[("accept-language", "es-ES")],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("vary").unwrap(), "Sec-GPC");
    let initial: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(initial["consent"]["has_choice"], false);
    assert_eq!(initial["consent"]["necessary"], true);
    assert_eq!(initial["consent"]["preferences"], false);
    assert_eq!(initial["consent"]["external_media"], false);
    assert_eq!(initial["consent"]["gpc_signal_detected"], false);
    assert_eq!(initial["consent"]["gpc_applied"], false);
    assert_eq!(initial["consent"]["locale"], "es");
    assert_eq!(initial["consent"]["ttl_days"], 180);

    // 2. PUT without CSRF header -> 403
    let (status, _, _) = send_req(
        app,
        Method::PUT,
        "/api/compliance/consent",
        None,
        &[],
        Some(json!({"preferences": true, "external_media": true, "locale": "es"})),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. Anonymous explicit opt-in persists 180-day record on disk & sets HttpOnly SameSite=Lax cookie
    let (status, headers, body) = send_req(
        app,
        Method::PUT,
        "/api/compliance/consent",
        None,
        &[],
        Some(json!({"preferences": true, "external_media": true, "locale": "fr"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("vary").unwrap(), "Sec-GPC");
    let raw_cookie = extract_raw_set_cookie(&headers, "apfa_consent_id")
        .expect("anonymous PUT should set apfa_consent_id cookie");
    assert!(raw_cookie.contains("HttpOnly"));
    assert!(raw_cookie.contains("SameSite=Lax"));
    let anon_cookie = extract_cookie_pair(&headers, "apfa_consent_id").unwrap();

    let saved: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(saved["consent"]["has_choice"], true);
    assert_eq!(saved["consent"]["preferences"], true);
    assert_eq!(saved["consent"]["external_media"], true);
    assert_eq!(saved["consent"]["gpc_applied"], false);
    assert_eq!(saved["consent"]["locale"], "fr");
    assert!(saved["consent"]["expires_at"].is_string());

    // Verify file persisted under data/consents/
    let consent_files: Vec<_> = std::fs::read_dir(temp_data.path().join("consents"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(consent_files.len(), 1);

    // 4. Subsequent GET with cookie returns saved opt-in
    let (status, _, body) = send_req(
        app,
        Method::GET,
        "/api/compliance/consent",
        Some(&anon_cookie),
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let read_back: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read_back["consent"]["preferences"], true);
    assert_eq!(read_back["consent"]["external_media"], true);

    // 5. Sec-GPC: 1 unconditionally suppresses non-essential consent on BOTH GET and PUT!
    let (status, headers, body) = send_req(
        app,
        Method::GET,
        "/api/compliance/consent",
        Some(&anon_cookie),
        &[("sec-gpc", "1")],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("vary").unwrap(), "Sec-GPC");
    let gpc_get: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(gpc_get["consent"]["preferences"], false);
    assert_eq!(gpc_get["consent"]["external_media"], false);
    assert_eq!(gpc_get["consent"]["gpc_signal_detected"], true);
    assert_eq!(gpc_get["consent"]["gpc_applied"], true);

    let alice_sess = login_user(app, &idp_state, "alice").await;
    let (status, headers, body) = send_req(
        app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&alice_sess),
        &[("sec-gpc", "1")],
        Some(json!({"preferences": true, "external_media": true, "locale": "de"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("vary").unwrap(), "Sec-GPC");
    let gpc_put: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(gpc_put["consent"]["has_choice"], true);
    assert_eq!(gpc_put["consent"]["preferences"], false);
    assert_eq!(gpc_put["consent"]["external_media"], false);
    assert_eq!(gpc_put["consent"]["gpc_signal_detected"], true);
    assert_eq!(gpc_put["consent"]["gpc_applied"], true);
    assert_eq!(gpc_put["consent"]["locale"], "de");

    // 6. Expired consent (> 180 days) defaults to deny on GET AND is pruned by run_storage_maintenance
    let consent_repo = FileConsentRepository::new(temp_data.path()).unwrap();
    let expired_id = "0123456789abcdef0123456789abcdef";
    let expired_subject = format!("anon:{expired_id}");
    let expired_time = Utc::now() - Duration::days(181);
    let expired_record = ConsentRecord {
        subject_key: expired_subject.clone(),
        necessary: true,
        preferences: true,
        external_media: true,
        gpc_applied: false,
        locale: "en".to_owned(),
        policy_version: "2026-12-10".to_owned(),
        updated_at: expired_time - Duration::days(180),
        expires_at: expired_time,
    };
    consent_repo.save(&expired_record).await.unwrap();

    let (status, _, expired_body) = send_req(
        app,
        Method::GET,
        "/api/compliance/consent",
        Some(&format!("apfa_consent_id={expired_id}")),
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let expired_json: Value = serde_json::from_str(&expired_body).unwrap();
    assert_eq!(expired_json["consent"]["has_choice"], false);
    assert_eq!(expired_json["consent"]["preferences"], false);
    assert_eq!(expired_json["consent"]["external_media"], false);

    let report = run_storage_maintenance(
        temp_data.path(),
        &runtime.auth_service,
        &runtime.compliance_service,
        &runtime.avatar_service,
    )
    .await
    .unwrap();
    assert_eq!(report.expired_consents_pruned, 1);
    assert!(consent_repo.find(&expired_subject).await.unwrap().is_none());
}

#[tokio::test]
async fn coppa_minor_managed_person_enforces_parental_attestation_and_no_email() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    let app = build_app(&cfg).unwrap();

    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let (status, _, group_body) = send_req(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        &[],
        Some(json!({"name": "Family Circle"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = serde_json::from_str::<Value>(&group_body).unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Rejects is_minor: true without parental_consent_attested: true -> 400
    let (status, _, err_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Little Leo",
            "is_minor": true,
            "parental_consent_attested": false
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(err_body.contains("Parental/guardian consent"));

    // 2. Rejects is_minor: true with email even when parental_consent_attested: true -> 400
    let (status, _, err_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Little Leo",
            "email": "leo@example.com",
            "is_minor": true,
            "parental_consent_attested": true
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(err_body.contains("COPPA / GDPR Art. 8"));

    // 3. Accepts is_minor: true, parental_consent_attested: true, email: None -> 201
    let (status, _, ok_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Little Leo",
            "notes": "Loves LEGO",
            "is_minor": true,
            "parental_consent_attested": true
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_val: Value = serde_json::from_str(&ok_body).unwrap();
    let leo = &group_val["group"]["managed_persons"][0];
    assert_eq!(leo["name"], "Little Leo");
    assert!(leo["email"].is_null());
    assert_eq!(leo["is_minor"], true);
    assert_eq!(leo["parental_consent_attested"], true);
    let leo_id = leo["id"].as_str().unwrap().to_owned();

    // 4. Rejects updating minor profile to add an email -> 400
    let (status, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{leo_id}"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Little Leo",
            "email": "sneaky@example.com",
            "is_minor": true,
            "parental_consent_attested": true
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 5. Backward compatibility: adult managed person without is_minor fields defaults to false
    let (status, _, adult_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Grandma Rosa",
            "email": "rosa@example.com"
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let adult_val: Value = serde_json::from_str(&adult_body).unwrap();
    let rosa = adult_val["group"]["managed_persons"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Grandma Rosa")
        .unwrap();
    assert_eq!(rosa["email"], "rosa@example.com");
    assert_eq!(rosa["is_minor"], false);
    assert_eq!(rosa["parental_consent_attested"], false);
}

#[tokio::test]
async fn dsar_export_contains_all_personal_data_and_enforces_gdpr_art15_4_surprise_shield() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let resend_base = spawn_mock_resend().await;
    let resend_mail = MailConfig {
        provider: MailProviderKind::Resend,
        resend_api_key: Some("re_test_export_key_12345".to_owned()),
        resend_api_base_url: resend_base,
        from_address: Some("A Present For All <gifts@example.com>".to_owned()),
        reply_to: None,
        app_public_url: "http://127.0.0.1:3000".to_owned(),
        allow_local_endpoint: true,
    };

    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        resend_mail,
        LegalConfig::default(),
    );
    let app = build_app(&cfg).unwrap();

    // Unauthenticated export -> 401
    let (status, _, _) = send_req(
        &app,
        Method::GET,
        "/api/compliance/export",
        None,
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;

    let (_, _, alice_me) = send_req(&app, Method::GET, "/api/me", Some(&alice_sess), &[], None, false).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice saves consent, mail preferences, sends a test email (creating mail activity)
    let (status, _, _) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&alice_sess),
        &[],
        Some(json!({"preferences": true, "external_media": false, "locale": "es"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_req(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&alice_sess),
        &[],
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": false,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_req(
        &app,
        Method::POST,
        "/api/mail/test",
        Some(&alice_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Alice creates group; Bob & Carol join
    let (_, _, g_body) = send_req(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess),
        &[],
        Some(json!({"name": "Holiday Circle", "currency": "EUR"})),
        true,
    )
    .await;
    let g_val: Value = serde_json::from_str(&g_body).unwrap();
    let group_id = g_val["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = g_val["group"]["invite_code"].as_str().unwrap().to_owned();

    for sess in [&bob_sess, &carol_sess] {
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(sess),
            &[],
            Some(json!({"invite_code": invite_code})),
            true,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Alice creates a subgroup, assigns herself to it, and creates a minor managed person
    let (_, _, sg_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/subgroups"),
        Some(&alice_sess),
        &[],
        Some(json!({"name": "Alice Household"})),
        true,
    )
    .await;
    let sg_id = serde_json::from_str::<Value>(&sg_body).unwrap()["group"]["subgroups"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/subgroups/assign"),
        Some(&alice_sess),
        &[],
        Some(json!({"target_kind": "account_user", "target_id": alice_id, "subgroup_id": sg_id})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_sess),
        &[],
        Some(json!({"name": "Kid Mia", "is_minor": true, "parental_consent_attested": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Alice adds personal wish + subgroup wish
    let (_, _, p_personal_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Espresso Machine",
            "description": "Stainless steel",
            "url": "https://shop.example.com/espresso",
            "price_cents": 25000
        })),
        true,
    )
    .await;
    let p_personal_id = serde_json::from_str::<Value>(&p_personal_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, _, p_subgroup_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_sess),
        &[],
        Some(json!({
            "name": "Board Game Night Set",
            "description": "Shared family gift",
            "url": "https://shop.example.com/game",
            "price_cents": 6000,
            "target_kind": "subgroup",
            "target_id": sg_id
        })),
        true,
    )
    .await;
    let p_subgroup_id = serde_json::from_str::<Value>(&p_subgroup_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Bob adds a wish and Alice claims it + sets a budget
    let (_, _, p_bob_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&bob_sess),
        &[],
        Some(json!({
            "name": "Running Shoes",
            "description": "Size 43",
            "url": "https://shop.example.com/shoes",
            "price_cents": 12000
        })),
        true,
    )
    .await;
    let p_bob_id = serde_json::from_str::<Value>(&p_bob_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_bob_id}/claim"),
        Some(&alice_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/my-budget"),
        Some(&alice_sess),
        &[],
        Some(json!({"total_budget_cents": 50000})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Bob claims & purchases Alice's personal wish; Carol claims Alice's subgroup wish
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_personal_id}/claim"),
        Some(&bob_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_personal_id}/purchase"),
        Some(&bob_sess),
        &[],
        Some(json!({"purchased": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents/{p_subgroup_id}/claim"),
        Some(&carol_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // CRITICAL TEST: Alice enables admin `reveal_own_claims: true`!
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/admin/surprise-shield"),
        Some(&alice_sess),
        &[],
        Some(json!({"reveal_own_claims": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Now Alice exports her personal data (GDPR Art. 15/20)
    let (status, headers, export_body) = send_req(
        &app,
        Method::GET,
        "/api/compliance/export",
        Some(&alice_sess),
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        headers.get("content-disposition").unwrap(),
        "attachment; filename=\"apresentforall-data-export.json\""
    );

    let export: Value = serde_json::from_str(&export_body).unwrap();
    assert_eq!(export["policy_version"], "2026-12-10");
    assert_eq!(export["profile"]["email"], "alice@example.com");
    assert_eq!(export["consent"]["preferences"], true);
    assert_eq!(export["consent"]["locale"], "es");

    // GDPR Art. 15 sanitized active sessions: timestamps included, opaque session token NEVER leaked!
    let raw_session_token = alice_sess.strip_prefix("apfa_session=").unwrap();
    assert!(
        !export_body.contains(raw_session_token),
        "SECURITY VIOLATION: DSAR export leaked raw session cookie token!"
    );
    let active_sessions = export["active_sessions"].as_array().unwrap();
    assert_eq!(active_sessions.len(), 1);
    let session_obj = active_sessions[0].as_object().unwrap();
    assert!(session_obj["created_at"].is_string());
    assert!(session_obj["expires_at"].is_string());
    assert_eq!(
        session_obj.len(),
        2,
        "ExportedSessionDto must only expose created_at and expires_at: {session_obj:?}"
    );

    assert_eq!(export["mail_preferences"]["notify_wishlist_updates"], false);
    assert!(!export["mail_activity"].as_array().unwrap().is_empty());
    assert_eq!(export["groups"].as_array().unwrap().len(), 1);
    assert_eq!(export["groups"][0]["is_creator"], true);
    assert_eq!(export["groups"][0]["is_admin"], true);
    assert_eq!(export["groups"][0]["reveal_own_claims"], true);
    assert_eq!(export["my_claims"].as_array().unwrap().len(), 1);
    assert_eq!(export["my_claims"][0]["name"], "Running Shoes");
    assert_eq!(export["my_budgets"].as_array().unwrap().len(), 1);
    assert_eq!(export["my_budgets"][0]["total_budget_cents"], 50000);
    assert_eq!(export["created_managed_persons"].as_array().unwrap().len(), 1);
    assert_eq!(
        export["created_managed_persons"][0]["person"]["is_minor"],
        true
    );
    assert_eq!(export["created_subgroups"].as_array().unwrap().len(), 1);

    // STRICT GDPR Art. 15(4) SURPRISE SHIELD INVARIANT:
    // Both personal AND subgroup wishes MUST have ZERO buyer/claim/purchased keys EVEN WHEN
    // Alice had `reveal_own_claims: true`!
    let wishes = export["my_wishes"].as_array().unwrap();
    assert_eq!(wishes.len(), 2);
    for wish in wishes {
        let obj = wish.as_object().unwrap();
        for forbidden_key in [
            "claimed_by",
            "claimed_by_id",
            "claimed_by_name",
            "claimed_at",
            "is_claimed",
            "purchased",
            "is_purchased",
        ] {
            assert!(
                !obj.contains_key(forbidden_key),
                "GDPR Art. 15(4) Surprise Shield VIOLATION: wish contained key '{forbidden_key}': {wish}"
            );
        }
    }
}

#[tokio::test]
async fn gdpr_art17_account_erasure_revokes_sessions_wipes_files_transfers_to_coadmin_and_gcs_empty_group() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let resend_base = spawn_mock_resend().await;
    let resend_mail = MailConfig {
        provider: MailProviderKind::Resend,
        resend_api_key: Some("re_test_erase_key_12345".to_owned()),
        resend_api_base_url: resend_base,
        from_address: Some("A Present For All <gifts@example.com>".to_owned()),
        reply_to: None,
        app_public_url: "http://127.0.0.1:3000".to_owned(),
        allow_local_endpoint: true,
    };

    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        resend_mail,
        LegalConfig::default(),
    );
    let app = build_app(&cfg).unwrap();

    // Alice signs in on TWO devices (two sessions)
    let alice_sess_1 = login_user(&app, &idp_state, "alice").await;
    let alice_sess_2 = login_user(&app, &idp_state, "alice").await;
    let bob_sess = login_user(&app, &idp_state, "bob").await;
    let carol_sess = login_user(&app, &idp_state, "carol").await;

    let (_, _, alice_me) = send_req(&app, Method::GET, "/api/me", Some(&alice_sess_1), &[], None, false).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, carol_me) = send_req(&app, Method::GET, "/api/me", Some(&carol_sess), &[], None, false).await;
    let carol_id = serde_json::from_str::<Value>(&carol_me).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice creates user consent, anonymous consent cookie, mail prefs, and mail activity
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&alice_sess_1),
        &[],
        Some(json!({"preferences": true, "external_media": true, "locale": "en"})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, anon_headers, _) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        None,
        &[],
        Some(json!({"preferences": false, "external_media": false})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let anon_consent_cookie = extract_cookie_pair(&anon_headers, "apfa_consent_id").unwrap();

    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&alice_sess_1),
        &[],
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": true,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/mail/test",
        Some(&alice_sess_1),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Group 1 (shared): Alice creates, Bob joins first (regular member), Carol joins second and is promoted to co-admin!
    let (_, _, g1_body) = send_req(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess_1),
        &[],
        Some(json!({"name": "Shared Circle"})),
        true,
    )
    .await;
    let g1_val: Value = serde_json::from_str(&g1_body).unwrap();
    let shared_group_id = g1_val["group"]["id"].as_str().unwrap().to_owned();
    let shared_invite = g1_val["group"]["invite_code"].as_str().unwrap().to_owned();

    for sess in [&bob_sess, &carol_sess] {
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(sess),
            &[],
            Some(json!({"invite_code": shared_invite})),
            true,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Promote Carol to co-admin; Alice enables reveal_own_claims too
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{shared_group_id}/members/{carol_id}/admin"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"is_admin": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{shared_group_id}/admin/surprise-shield"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"reveal_own_claims": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Alice creates subgroup, managed minor, personal wish, budget, and claims Bob's wish
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/subgroups"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"name": "Kids Table"})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, mp_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/managed-persons"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"name": "Kid Sam", "is_minor": true, "parental_consent_attested": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mp_id = serde_json::from_str::<Value>(&mp_body).unwrap()["group"]["managed_persons"][0]
        ["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice adds a wish for Kid Sam (surviving present whose created_by must be scrubbed!)
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents"),
        Some(&alice_sess_1),
        &[],
        Some(json!({
            "name": "Wooden Train",
            "description": "Brio set",
            "url": "https://shop.example.com/train",
            "target_kind": "managed_person",
            "target_id": mp_id
        })),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Alice adds her own personal wish (must be deleted!)
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents"),
        Some(&alice_sess_1),
        &[],
        Some(json!({
            "name": "Alice Scarf",
            "description": "Wool",
            "url": "https://shop.example.com/scarf"
        })),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Bob adds a wish and Alice claims & marks it purchased (must be released!)
    let (_, _, bob_p_body) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents"),
        Some(&bob_sess),
        &[],
        Some(json!({
            "name": "Bob Watch",
            "description": "Chronograph",
            "url": "https://shop.example.com/watch",
            "price_cents": 15000
        })),
        true,
    )
    .await;
    let bob_p_id = serde_json::from_str::<Value>(&bob_p_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents/{bob_p_id}/claim"),
        Some(&alice_sess_1),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents/{bob_p_id}/purchase"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"purchased": true})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{shared_group_id}/my-budget"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"total_budget_cents": 30000})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Group 2 (solo): Alice is the only member; has a wish and a budget -> MUST be garbage-collected!
    let (_, _, g2_body) = send_req(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_sess_1),
        &[],
        Some(json!({"name": "Solo Circle"})),
        true,
    )
    .await;
    let solo_group_id = serde_json::from_str::<Value>(&g2_body).unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group_id}/presents"),
        Some(&alice_sess_1),
        &[],
        Some(json!({
            "name": "Solo Book",
            "description": "Hardcover",
            "url": "https://shop.example.com/book"
        })),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = send_req(
        &app,
        Method::PUT,
        &format!("/api/groups/{solo_group_id}/my-budget"),
        Some(&alice_sess_1),
        &[],
        Some(json!({"total_budget_cents": 10000})),
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. CSRF check -> 403 without X-Requested-With
    let (status, _, _) = send_req(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&alice_sess_1),
        &[],
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 2. Wrong confirmation -> 400 and account stays intact
    let (status, _, _) = send_req(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&alice_sess_1),
        &[],
        Some(json!({"confirm": "DELETE"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Valid confirmation -> 200, clears both cookies with Max-Age=0
    let combined_cookies = format!("{alice_sess_1}; {anon_consent_cookie}");
    let (status, headers, erase_body) = send_req(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&combined_cookies),
        &[],
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let cleared_sess = extract_raw_set_cookie(&headers, "apfa_session").unwrap();
    assert!(cleared_sess.contains("Max-Age=0"));
    let cleared_consent = extract_raw_set_cookie(&headers, "apfa_consent_id").unwrap();
    assert!(cleared_consent.contains("Max-Age=0"));

    let erased: Value = serde_json::from_str(&erase_body).unwrap();
    assert_eq!(erased["erased"]["erased_user_id"], alice_id);
    assert_eq!(erased["erased"]["sessions_revoked"], 2);
    assert_eq!(erased["erased"]["claims_released"], 1);
    assert_eq!(erased["erased"]["presents_deleted"], 2);
    assert_eq!(erased["erased"]["groups_left"], 1);
    assert_eq!(erased["erased"]["groups_deleted"], 1);
    assert_eq!(erased["erased"]["budgets_deleted"], 2);
    assert_eq!(erased["erased"]["consents_deleted"], 2);
    assert_eq!(erased["erased"]["mail_preferences_deleted"], true);
    assert_eq!(erased["erased"]["mail_activity_deleted"], true);

    // 4. ALL of Alice's sessions are invalidated immediately
    for sess in [&alice_sess_1, &alice_sess_2] {
        let (st, _, _) = send_req(&app, Method::GET, "/api/me", Some(sess), &[], None, false).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // 5. Files wiped on disk
    assert!(!temp_data.path().join(format!("users/{alice_id}.json")).exists());
    assert!(!temp_data.path().join(format!("mail_prefs/{alice_id}.json")).exists());
    assert!(!temp_data.path().join(format!("mail_logs/{alice_id}.json")).exists());
    assert!(!temp_data.path().join(format!("consents/user__{alice_id}.json")).exists());
    assert!(!temp_data.path().join(format!("groups/{solo_group_id}.json")).exists());
    assert!(!temp_data.path().join(format!("budgets/{solo_group_id}")).exists());
    assert!(!temp_data.path().join(format!("budgets/{shared_group_id}/{alice_id}.json")).exists());

    // 6. Shared group transferred creator ownership to co-admin Carol (NOT regular member Bob!)
    let (st, _, g_after_body) = send_req(
        &app,
        Method::GET,
        &format!("/api/groups/{shared_group_id}"),
        Some(&carol_sess),
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let g_after: Value = serde_json::from_str(&g_after_body).unwrap();
    assert_eq!(g_after["group"]["created_by"], carol_id);
    assert_eq!(g_after["group"]["is_creator"], true);
    assert_eq!(g_after["group"]["is_admin"], true);
    assert_eq!(g_after["group"]["member_count"], 2);

    // Zero dangling references to Alice's UserId remain in the persisted shared group JSON or presents!
    let group_disk_json =
        std::fs::read_to_string(temp_data.path().join(format!("groups/{shared_group_id}.json")))
            .unwrap();
    assert!(
        !group_disk_json.contains(&alice_id),
        "dangling erased user_id found in shared group JSON: {group_disk_json}"
    );
    for entry in std::fs::read_dir(temp_data.path().join("presents")).unwrap() {
        let content = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(
            !content.contains(&alice_id),
            "dangling erased user_id found in present JSON: {content}"
        );
    }

    // 7. Bob's watch claim was released so Carol can see it unclaimed and claim it!
    let (st, _, others_body) = send_req(
        &app,
        Method::GET,
        &format!("/api/groups/{shared_group_id}/others-wishlists"),
        Some(&carol_sess),
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let others: Value = serde_json::from_str(&others_body).unwrap();
    let bob_member = others["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"]["name"] == "Bob")
        .unwrap();
    let bob_watch = &bob_member["presents"][0];
    assert_eq!(bob_watch["name"], "Bob Watch");
    assert!(bob_watch["claimed_by_id"].is_null());
    assert_eq!(bob_watch["purchased"], false);

    let (st, _, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents/{bob_p_id}/claim"),
        Some(&carol_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn authenticated_consent_withdrawal_prevents_post_logout_anonymous_resurrection() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    let app = build_app(&cfg).unwrap();

    // 1. Anonymous visitor clicks "Accept All" -> persists anon:<id> and receives apfa_consent_id cookie
    let (status, anon_headers, anon_body) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        None,
        &[],
        Some(json!({"preferences": true, "external_media": true, "locale": "en"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let anon_val: Value = serde_json::from_str(&anon_body).unwrap();
    assert_eq!(anon_val["consent"]["preferences"], true);
    assert_eq!(anon_val["consent"]["external_media"], true);

    let anon_cookie = extract_cookie_pair(&anon_headers, "apfa_consent_id")
        .expect("anonymous consent cookie must be set");
    let anon_id = anon_cookie.strip_prefix("apfa_consent_id=").unwrap();
    let anon_file = temp_data.path().join(format!("consents/anon__{anon_id}.json"));
    assert!(anon_file.exists());

    // 2. Visitor signs in as Alice while carrying apfa_consent_id
    let alice_sess = login_user(&app, &idp_state, "alice").await;
    let combined_cookies = format!("{alice_sess}; {anon_cookie}");

    // 3. Authenticated Alice withdraws consent ("Reject All")
    let (status, withdraw_headers, withdraw_body) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&combined_cookies),
        &[],
        Some(json!({"preferences": false, "external_media": false, "locale": "en"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let withdraw_val: Value = serde_json::from_str(&withdraw_body).unwrap();
    assert_eq!(withdraw_val["consent"]["preferences"], false);
    assert_eq!(withdraw_val["consent"]["external_media"], false);

    // Linked anon:<id> file MUST be deleted AND apfa_consent_id cookie MUST be cleared (Max-Age=0)
    assert!(
        !anon_file.exists(),
        "stale anonymous consent file was not deleted on authenticated consent withdrawal!"
    );
    let cleared_anon = extract_raw_set_cookie(&withdraw_headers, "apfa_consent_id")
        .expect("authenticated PUT with apfa_consent_id must clear cookie");
    assert!(cleared_anon.contains("Max-Age=0"));

    // 4. Alice logs out
    let (status, _, _) = send_req(
        &app,
        Method::POST,
        "/auth/logout",
        Some(&alice_sess),
        &[],
        None,
        true,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 5. Post-logout anonymous GET MUST return default-deny (even if stale cookie is replayed!)
    for cookie_opt in [None, Some(anon_cookie.as_str())] {
        let (status, _, post_logout_body) = send_req(
            &app,
            Method::GET,
            "/api/compliance/consent",
            cookie_opt,
            &[],
            None,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let post_val: Value = serde_json::from_str(&post_logout_body).unwrap();
        assert_eq!(post_val["consent"]["has_choice"], false);
        assert_eq!(post_val["consent"]["preferences"], false);
        assert_eq!(post_val["consent"]["external_media"], false);
    }
}

#[tokio::test]
async fn production_csp_disallows_plaintext_http_img_src_while_dev_allows_it() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();
    let (idp_base, _) = spawn_mock_google_idp().await;

    // Production configuration: allow_private_scrape_urls == false -> strictly HTTPS-only img-src
    let mut prod_cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    prod_cfg.allow_private_scrape_urls = false;
    let prod_app = build_app(&prod_cfg).unwrap();

    let (status, prod_headers, _) = send_req(
        &prod_app,
        Method::GET,
        "/api/health",
        None,
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let prod_csp = prod_headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(prod_csp.contains("img-src 'self' data: https:;"));
    assert!(
        !prod_csp.contains("http:"),
        "Production CSP must not allow plaintext http: in img-src: {prod_csp}"
    );
    assert!(!prod_csp.contains("fonts.googleapis.com"));
    assert!(!prod_csp.contains("fonts.gstatic.com"));

    // Dev/test configuration: allow_private_scrape_urls == true -> permits local http: mock-store images
    let mut dev_cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    dev_cfg.allow_private_scrape_urls = true;
    let dev_app = build_app(&dev_cfg).unwrap();

    let (status, dev_headers, _) = send_req(
        &dev_app,
        Method::GET,
        "/api/health",
        None,
        &[],
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dev_csp = dev_headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(dev_csp.contains("img-src 'self' data: https: http:;"));
    assert!(!dev_csp.contains("fonts.googleapis.com"));
    assert!(!dev_csp.contains("fonts.gstatic.com"));
}

#[tokio::test]
async fn anonymous_consent_prevents_cookie_fixation_and_mints_server_32_hex_id() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();
    let (idp_base, _) = spawn_mock_google_idp().await;

    let cfg = make_config(
        &temp_data,
        &temp_static,
        &idp_base,
        MailConfig::default(),
        LegalConfig::default(),
    );
    let app = build_app(&cfg).unwrap();

    // 1. Low-entropy attacker cookie ("a") MUST be rejected and replaced by a fresh 32-hex server ID
    let (status, headers_low, _) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some("apfa_consent_id=a"),
        &[],
        Some(json!({"preferences": true, "external_media": false})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let minted_1 = extract_cookie_pair(&headers_low, "apfa_consent_id")
        .expect("server must mint fresh apfa_consent_id");
    let minted_1_id = minted_1.strip_prefix("apfa_consent_id=").unwrap();
    assert_eq!(minted_1_id.len(), 32);
    assert!(minted_1_id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(minted_1_id, "a");
    assert!(!temp_data.path().join("consents/anon__a.json").exists());
    assert!(
        temp_data
            .path()
            .join(format!("consents/anon__{minted_1_id}.json"))
            .exists()
    );

    // 2. Nonexistent attacker-chosen 32-hex cookie MUST also be ignored and replaced by a fresh server ID
    let attacker_hex = "deadbeefdeadbeefdeadbeefdeadbeef";
    let (status, headers_hex, _) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&format!("apfa_consent_id={attacker_hex}")),
        &[],
        Some(json!({"preferences": false, "external_media": false})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let minted_2 = extract_cookie_pair(&headers_hex, "apfa_consent_id")
        .expect("server must mint fresh apfa_consent_id");
    let minted_2_id = minted_2.strip_prefix("apfa_consent_id=").unwrap();
    assert_eq!(minted_2_id.len(), 32);
    assert!(minted_2_id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(minted_2_id, attacker_hex);
    assert!(
        !temp_data
            .path()
            .join(format!("consents/anon__{attacker_hex}.json"))
            .exists()
    );

    // 3. Reusing a legitimate server-minted cookie updates in-place without minting a new ID
    let (status, headers_reuse, body_reuse) = send_req(
        &app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&minted_1),
        &[],
        Some(json!({"preferences": true, "external_media": true})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reused = extract_cookie_pair(&headers_reuse, "apfa_consent_id").unwrap();
    assert_eq!(reused, minted_1);
    let reused_val: Value = serde_json::from_str(&body_reuse).unwrap();
    assert_eq!(reused_val["consent"]["external_media"], true);
}
