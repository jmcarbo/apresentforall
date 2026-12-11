use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::config::{AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig};
use apresentforall::domain::avatar::MAX_AVATAR_BYTES;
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
        _ => ("google-sub-outsider", "outsider@example.com", "Outsider"),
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
    let parsed = reqwest::Url::parse(&callback_url).unwrap();
    let cb_path = format!(
        "{}?{}",
        parsed.path(),
        parsed.query().unwrap_or_default()
    );

    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&cb_path)
                .header(header::COOKIE, oauth_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    extract_cookie_pair(cb_resp.headers(), "apfa_session").expect("session cookie")
}

fn make_config(temp_data: &TempDir, temp_static: &TempDir, idp_base: &str) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        data_dir: temp_data.path().to_path_buf(),
        static_dir: temp_static.path().to_path_buf(),
        allow_private_scrape_urls: true,
        fly_app_name: Some("apresentforall".to_owned()),
        fly_region: Some("iad".to_owned()),
        cookie_secure: false,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        google_oauth: GoogleOAuthConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            redirect_uri: "http://localhost:8080/auth/google/callback".to_owned(),
            auth_url: format!("{idp_base}/authorize"),
            token_url: format!("{idp_base}/token"),
            userinfo_url: format!("{idp_base}/userinfo"),
        },
        mail: MailConfig::default(),
        legal: LegalConfig::default(),
    }
}

async fn api_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-requested-with", "fetch");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, val)
}

async fn api_raw(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    content_type: Option<&str>,
    include_csrf_header: bool,
    payload: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if include_csrf_header {
        builder = builder.header("x-requested-with", "fetch");
    }
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let req = builder.body(Body::from(payload)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

/// Build a valid 1x1 PNG containing an injected `tEXt` + `eXIf` chunk with secret GPS marker.
fn sample_png_with_exif_and_text(secret: &[u8]) -> Vec<u8> {
    fn crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in chunk_type.iter().chain(data.iter()) {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32(kind, data).to_be_bytes());
    }

    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&4u32.to_be_bytes()); // width = 4
    ihdr.extend_from_slice(&4u32.to_be_bytes()); // height = 4
    ihdr.push(8); // bit depth
    ihdr.push(2); // RGB
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_chunk(&mut out, b"IHDR", &ihdr);
    push_chunk(&mut out, b"tEXt", secret);
    push_chunk(&mut out, b"eXIf", secret);
    push_chunk(&mut out, b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

/// Build a minimal structurally valid JPEG with APP1 EXIF GPS secret + COM comment.
fn sample_jpeg_with_exif(secret: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    // APP1 EXIF
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&((secret.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(secret);
    // COM
    out.extend_from_slice(&[0xFF, 0xFE]);
    out.extend_from_slice(&((secret.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(secret);
    // SOF0 (16x16, 3 components)
    let sof0 = [0x08, 0x00, 0x10, 0x00, 0x10, 0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01];
    out.extend_from_slice(&[0xFF, 0xC0]);
    out.extend_from_slice(&((sof0.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&sof0);
    // SOS + minimal entropy + EOI
    let sos = [0x01, 0x01, 0x00, 0x00, 0x3F, 0x00];
    out.extend_from_slice(&[0xFF, 0xDA]);
    out.extend_from_slice(&((sos.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&sos);
    out.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Build a minimal structurally valid VP8L static WebP with EXIF chunk inside VP8X.
fn sample_webp_with_exif(secret: &[u8]) -> Vec<u8> {
    let mut chunks = Vec::new();
    // VP8X (10 bytes: flags=0x08 EXIF, reserved=0, width-1=15, height-1=15)
    let vp8x = [0x08, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x0F, 0x00, 0x00];
    chunks.extend_from_slice(b"VP8X");
    chunks.extend_from_slice(&(vp8x.len() as u32).to_le_bytes());
    chunks.extend_from_slice(&vp8x);
    // EXIF chunk (must be stripped)
    chunks.extend_from_slice(b"EXIF");
    chunks.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    chunks.extend_from_slice(secret);
    if secret.len() % 2 == 1 {
        chunks.push(0);
    }
    // VP8L (5 bytes header: 0x2F + 28 bits width-1=15 | height-1=15)
    let bits: u32 = 15 | (15 << 14);
    let mut vp8l = vec![0x2F];
    vp8l.extend_from_slice(&bits.to_le_bytes());
    vp8l.extend_from_slice(&[0x00, 0x00, 0x00]);
    chunks.extend_from_slice(b"VP8L");
    chunks.extend_from_slice(&(vp8l.len() as u32).to_le_bytes());
    chunks.extend_from_slice(&vp8l);

    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    out
}

fn count_avatar_files(data_dir: &Path) -> usize {
    let dir = data_dir.join("avatars");
    if !dir.exists() {
        return 0;
    }
    std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .count()
}

#[tokio::test]
async fn user_avatar_upload_strips_exif_sets_security_headers_preserves_across_oauth_and_deletes_cleanly() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(&temp_data, &temp_static, &idp_base);
    let app = build_app(&cfg).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;
    let outsider_cookie = login_user(&app, &idp_state, "outsider").await;

    // Alice creates a group and Bob joins it; Outsider does NOT join
    let (st, created) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Family Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = created["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = created["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Upload PNG containing secret EXIF + tEXt metadata
    let secret = b"GPS-SECRET-LAT-41.3851-LON-2.1734";
    let png_bytes = sample_png_with_exif_and_text(secret);
    let (st, _hdrs, body) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png_bytes,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let upload_json: Value = serde_json::from_slice(&body).unwrap();
    let avatar_url_1 = upload_json["avatar_url"].as_str().unwrap().to_owned();
    assert!(avatar_url_1.starts_with("/api/avatars/avt_"));
    assert_eq!(upload_json["has_custom_avatar"], true);
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // 2. Fetch avatar as Alice (owner) -> 200 OK, EXIF stripped, strict binary security headers!
    let (st, hdrs, fetched) = api_raw(
        &app,
        Method::GET,
        &avatar_url_1,
        Some(&alice_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(hdrs.get("content-disposition").unwrap(), "inline");
    assert_eq!(
        hdrs.get("content-security-policy").unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        hdrs.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    assert_eq!(hdrs.get("x-content-type-options").unwrap(), "nosniff");
    assert!(
        !fetched.windows(secret.len()).any(|w| w == secret),
        "EXIF/tEXt secret MUST be stripped from stored avatar bytes"
    );

    // 3. Co-member Bob can read Alice's avatar (200 OK)
    let (st, _, _) = api_raw(
        &app,
        Method::GET,
        &avatar_url_1,
        Some(&bob_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. Unauthenticated caller -> 401; Outsider (no shared group) -> 404 (no IDOR / existence leak)
    let (st, _, _) = api_raw(&app, Method::GET, &avatar_url_1, None, None, false, vec![]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = api_raw(
        &app,
        Method::GET,
        &avatar_url_1,
        Some(&outsider_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 5. Alice's custom avatar propagates into group detail AND group status
    let (st, group_detail) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_member = group_detail["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "Alice")
        .unwrap();
    assert_eq!(alice_member["avatar_url"], avatar_url_1);
    assert_eq!(alice_member["has_custom_avatar"], true);

    let (st, status_res) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/status"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_status = status_res["status"]["unassigned"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "Alice")
        .unwrap();
    assert_eq!(alice_status["avatar_url"], avatar_url_1);

    // 6. Replace with JPEG (with EXIF) -> old avatar deleted immediately (0 orphans!)
    let jpeg_bytes = sample_jpeg_with_exif(secret);
    let (st, _, body2) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/jpeg"),
        true,
        jpeg_bytes,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let upload2: Value = serde_json::from_slice(&body2).unwrap();
    let avatar_url_2 = upload2["avatar_url"].as_str().unwrap().to_owned();
    assert_ne!(avatar_url_1, avatar_url_2);
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Old avatar URL returns 404; new avatar URL returns 200 image/jpeg with EXIF stripped
    let (st, _, _) = api_raw(&app, Method::GET, &avatar_url_1, Some(&alice_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, hdrs2, fetched2) = api_raw(&app, Method::GET, &avatar_url_2, Some(&alice_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs2.get(header::CONTENT_TYPE).unwrap(), "image/jpeg");
    assert!(!fetched2.windows(secret.len()).any(|w| w == secret));

    // 7. Re-login via Google OAuth MUST preserve custom_avatar_id (never clobbered by OAuth picture)
    let alice_relogin_cookie = login_user(&app, &idp_state, "alice").await;
    let (st, me_after) = api_json(&app, Method::GET, "/api/me", Some(&alice_relogin_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_after["avatar_url"], avatar_url_2);
    assert_eq!(me_after["has_custom_avatar"], true);

    // 8. GDPR Art. 15 DSAR export exposes custom avatar metadata
    let (st, dsar) = api_json(
        &app,
        Method::GET,
        "/api/compliance/export",
        Some(&alice_relogin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dsar["profile"]["custom_avatar_url"], avatar_url_2);
    assert_eq!(dsar["profile"]["custom_avatar_content_type"], "image/jpeg");
    assert!(dsar["profile"]["custom_avatar_size_bytes"].as_u64().unwrap() > 0);

    // 9. Delete custom avatar -> reverts to Google OAuth avatar_url & 0 files on disk
    let (st, del_res) = api_json(
        &app,
        Method::DELETE,
        "/api/me/avatar",
        Some(&alice_relogin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_res["has_custom_avatar"], false);
    assert_eq!(
        del_res["avatar_url"],
        "https://cdn.example.com/alice.png"
    );
    assert_eq!(count_avatar_files(temp_data.path()), 0);
}

#[tokio::test]
async fn avatar_security_rejects_svg_gif_html_polyglot_oversized_413_and_missing_csrf() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(&temp_data, &temp_static, &idp_base);
    let app = build_app(&cfg).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;

    // Missing CSRF header -> 403
    let valid_webp = sample_webp_with_exif(b"EXIF-SECRET");
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/webp"),
        false,
        valid_webp.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // SVG XSS payload -> 400
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/svg+xml"),
        true,
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // GIF payload -> 400
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/gif"),
        true,
        b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Trailing HTML polyglot appended to valid PNG -> 400
    let mut polyglot = sample_png_with_exif_and_text(b"meta");
    polyglot.extend_from_slice(b"<script>alert(1)</script>");
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/png"),
        true,
        polyglot,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Oversized > 512 KiB -> 413 JSON payload_too_large
    let oversized = vec![0xFF; MAX_AVATAR_BYTES + 1];
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/jpeg"),
        true,
        oversized,
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error"], "payload_too_large");

    // Path traversal attempt on GET -> 404
    let (st, _, _) = api_raw(
        &app,
        Method::GET,
        "/api/avatars/..%2Fusers%2Falice",
        Some(&alice_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Valid static WebP with EXIF succeeds and strips EXIF
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/webp"),
        true,
        valid_webp,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let url = serde_json::from_slice::<Value>(&body).unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, hdrs, fetched) = api_raw(&app, Method::GET, &url, Some(&alice_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CONTENT_TYPE).unwrap(), "image/webp");
    assert!(!fetched.windows(b"EXIF-SECRET".len()).any(|w| w == b"EXIF-SECRET"));
}

#[tokio::test]
async fn managed_person_avatar_lifecycle_group_delete_gdpr_erasure_and_orphan_gc() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(&temp_data, &temp_static, &idp_base);
    let runtime = build_app_runtime(&cfg).unwrap();
    let app = runtime.router.clone();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;
    let outsider_cookie = login_user(&app, &idp_state, "outsider").await;

    // Create solo group (will be GC'd on Alice's GDPR erasure) + shared group (will be deleted explicitly)
    let (st, g1) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Solo Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo_group_id = g1["group"]["id"].as_str().unwrap().to_owned();

    let (st, g2) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Shared Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let shared_group_id = g2["group"]["id"].as_str().unwrap().to_owned();
    let shared_code = g2["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({"invite_code": shared_code})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add COPPA minor Leo (with parental consent) in Shared Circle & Maya in Solo Circle
    let (st, mp_shared_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Leo Rivera",
            "is_minor": true,
            "parental_consent_attested": true,
            "notes": "Age 6"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let leo_id = mp_shared_res["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, mp_solo_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Maya Solo",
            "is_minor": false,
            "notes": "Grandma"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let maya_id = mp_solo_res["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Outsider cannot upload avatar to Leo -> 403
    let png = sample_png_with_exif_and_text(b"test");
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{shared_group_id}/managed-persons/{leo_id}/avatar"),
        Some(&outsider_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Bob (member) uploads avatar for Leo -> 200 OK
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{shared_group_id}/managed-persons/{leo_id}/avatar"),
        Some(&bob_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let leo_avatar_url = serde_json::from_slice::<Value>(&body).unwrap()["group"]["managed_persons"]
        [0]["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(leo_avatar_url.starts_with("/api/avatars/avt_"));

    // Outsider cannot read Leo's avatar (404), Alice can read (200)
    let (st, _, _) = api_raw(&app, Method::GET, &leo_avatar_url, Some(&outsider_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = api_raw(&app, Method::GET, &leo_avatar_url, Some(&alice_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);

    // Add a wish for Leo & claim as Bob -> My Buying includes Leo's recipient_avatar_url!
    let (st, wish_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Wooden Train Set",
            "description": "Classic beechwood train",
            "url": "https://example.com/train",
            "target_kind": "managed_person",
            "target_id": leo_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let wish_id = wish_res["present"]["id"].as_str().unwrap().to_owned();

    let (st, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{shared_group_id}/presents/{wish_id}/claim"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, buying_res) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{shared_group_id}/my-buying"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(buying_res["presents"][0]["recipient_avatar_url"], leo_avatar_url);

    // Upload avatar for Maya (Solo Circle) and for Alice herself
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{solo_group_id}/managed-persons/{maya_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    // Delete Shared Circle -> deletes Leo's avatar (deleted_avatars == 1, 2 files remain)
    let (st, del_grp) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{shared_group_id}"),
        Some(&alice_cookie),
        Some(json!({"confirm_name": "Shared Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_grp["deleted"]["deleted_avatars"], 1);
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    // Plant a synthetic orphan file in data/avatars/ -> orphan GC cleans it while keeping live files!
    let orphan_path = temp_data
        .path()
        .join("avatars")
        .join("avt_0123456789abcdef0123456789abcdef.png");
    std::fs::write(&orphan_path, b"orphan").unwrap();
    let pruned = runtime
        .avatar_service
        .prune_orphaned_avatars(std::time::Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(pruned, 1);
    assert!(!orphan_path.exists());
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    // Run full run_storage_maintenance cleanly (0 errors)
    let report = run_storage_maintenance(
        temp_data.path(),
        &runtime.auth_service,
        &runtime.compliance_service,
        &runtime.avatar_service,
    )
    .await
    .unwrap();
    assert_eq!(report.orphaned_avatars_pruned, 0);

    // GDPR Art. 17 Account Erasure for Alice -> deletes BOTH Alice's avatar AND Solo Circle's Maya avatar!
    let (st, erase_res) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&alice_cookie),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(erase_res["erased"]["avatars_deleted"], 2);
    assert_eq!(
        count_avatar_files(temp_data.path()),
        0,
        "Zero avatar files may remain on disk after deleting Shared Circle and erasing Alice's account"
    );
}

#[tokio::test]
async fn coppa_negative_minor_gate_managed_person_delete_others_wishlists_vary_and_legacy_json() {
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let (idp_base, idp_state) = spawn_mock_google_idp().await;
    let cfg = make_config(&temp_data, &temp_static, &idp_base);
    let app = build_app(&cfg).unwrap();

    let alice_cookie = login_user(&app, &idp_state, "alice").await;
    let bob_cookie = login_user(&app, &idp_state, "bob").await;

    let (st, g) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "COPPA Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = g["group"]["id"].as_str().unwrap().to_owned();
    let invite_code = g["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({"invite_code": invite_code})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Add a managed person (minor with consent initially) then tamper persisted JSON to
    // simulate a legacy/unattested minor (`is_minor: true, parental_consent_attested: false`)
    // and verify the backend hard-blocks avatar upload with 400 and leaves 0 files on disk.
    let (st, mp_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Sam Minor",
            "is_minor": true,
            "parental_consent_attested": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sam_id = mp_res["group"]["managed_persons"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let group_path = temp_data.path().join("groups").join(format!("{group_id}.json"));
    let mut group_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&group_path).unwrap()).unwrap();
    group_doc["managed_persons"][0]["parental_consent_attested"] = json!(false);
    std::fs::write(&group_path, serde_json::to_string_pretty(&group_doc).unwrap()).unwrap();

    let png = sample_png_with_exif_and_text(b"coppa-test");
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{sam_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(count_avatar_files(temp_data.path()), 0);

    // Restore parental consent attestation -> upload now succeeds!
    group_doc["managed_persons"][0]["parental_consent_attested"] = json!(true);
    std::fs::write(&group_path, serde_json::to_string_pretty(&group_doc).unwrap()).unwrap();

    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{sam_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sam_avatar_url = serde_json::from_slice::<Value>(&body).unwrap()["group"]
        ["managed_persons"][0]["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // 2. Verify Vary: Cookie header on GET /api/avatars/{id}
    let (st, hdrs, _) = api_raw(
        &app,
        Method::GET,
        &sam_avatar_url,
        Some(&bob_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::VARY).unwrap(), "Cookie");

    // 3. Add a wish for Sam -> verify /others-wishlists includes recipient_avatar_url!
    let (st, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_id}/presents"),
        Some(&alice_cookie),
        Some(json!({
            "name": "Story Book",
            "description": "Illustrated bedtime stories",
            "url": "https://example.com/storybook",
            "target_kind": "managed_person",
            "target_id": sam_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, others_res) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_id}/others-wishlists"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        others_res["managed_persons"][0]["person"]["avatar_url"],
        sam_avatar_url
    );
    assert_eq!(
        others_res["managed_persons"][0]["presents"][0]["recipient_avatar_url"],
        sam_avatar_url
    );

    // 4. DELETE /managed-persons/{pid}/avatar removes avatar blob & clears avatar_url
    let (st, del_mp_avt) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/managed-persons/{sam_id}/avatar"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(del_mp_avt["group"]["managed_persons"][0]["avatar_url"].is_null());
    assert_eq!(count_avatar_files(temp_data.path()), 0);

    // 5. Re-upload avatar for Sam, then DELETE /managed-persons/{pid} -> cascades avatar file wipe!
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_id}/managed-persons/{sam_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    let (st, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_id}/managed-persons/{sam_id}"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 0);

    // 6. Legacy JSON backward compatibility: strip `custom_avatar_id` from user JSON & `avatar_id`
    // from managed person JSON and confirm deserialization succeeds cleanly.
    let (st, me_before) = api_json(&app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    let alice_id = me_before["id"].as_str().unwrap();
    let user_path = temp_data.path().join("users").join(format!("{alice_id}.json"));
    let mut user_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&user_path).unwrap()).unwrap();
    user_doc.as_object_mut().unwrap().remove("custom_avatar_id");
    std::fs::write(&user_path, serde_json::to_string_pretty(&user_doc).unwrap()).unwrap();

    let (st, me_legacy) = api_json(&app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_legacy["has_custom_avatar"], false);
}
