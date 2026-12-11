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
        "dave" => ("google-sub-dave", "dave@example.com", "Dave"),
        "gina" => ("google-sub-gina", "gina@example.com", "Gina"),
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
        pqc: Default::default(),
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

#[tokio::test]
async fn admin_group_member_avatar_authz_isolation_precedence_and_gdpr_self_remove() {
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let app = build_app(&make_config(&temp_data, &temp_static, &idp_base)).unwrap();

    let alice_cookie = login_user(&app, &idp, "alice").await;
    let bob_cookie = login_user(&app, &idp, "bob").await;
    let carol_cookie = login_user(&app, &idp, "carol").await;
    let outsider_cookie = login_user(&app, &idp, "outsider").await;

    let (_, alice_me) = api_json(&app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    let (_, bob_me) = api_json(&app, Method::GET, "/api/me", Some(&bob_cookie), None).await;
    let (_, carol_me) = api_json(&app, Method::GET, "/api/me", Some(&carol_cookie), None).await;
    let (_, outsider_me) = api_json(&app, Method::GET, "/api/me", Some(&outsider_cookie), None).await;
    let alice_id = alice_me["id"].as_str().unwrap().to_owned();
    let bob_id = bob_me["id"].as_str().unwrap().to_owned();
    let carol_id = carol_me["id"].as_str().unwrap().to_owned();
    let outsider_id = outsider_me["id"].as_str().unwrap().to_owned();

    // Group A: Alice (creator), Bob (member), Carol (will be promoted to co-admin)
    let (st, ga_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Group Alpha", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_a = ga_res["group"]["id"].as_str().unwrap().to_owned();
    let invite_a = ga_res["group"]["invite_code"].as_str().unwrap().to_owned();

    for c in [&bob_cookie, &carol_cookie] {
        let (st, _) = api_json(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(c),
            Some(json!({"invite_code": invite_a})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Group B: Bob (creator), Carol, Outsider (Outsider shares Group B with Bob, NOT Group A!)
    let (st, gb_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&bob_cookie),
        Some(json!({"name": "Group Beta", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_b = gb_res["group"]["id"].as_str().unwrap().to_owned();
    let invite_b = gb_res["group"]["invite_code"].as_str().unwrap().to_owned();

    for c in [&carol_cookie, &outsider_cookie] {
        let (st, _) = api_json(
            &app,
            Method::POST,
            "/api/groups/join",
            Some(c),
            Some(json!({"invite_code": invite_b})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let png_personal = sample_png_with_exif_and_text(b"BOB-PERSONAL-EXIF");
    let png_group_1 = sample_png_with_exif_and_text(b"GROUP-A-EXIF-SECRET-1");
    let jpeg_group_2 = sample_jpeg_with_exif(b"GROUP-A-EXIF-SECRET-2");

    // Bob uploads his own global custom avatar
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        "/api/me/avatar",
        Some(&bob_cookie),
        Some("image/png"),
        true,
        png_personal,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_personal_url = serde_json::from_slice::<Value>(&body).unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Non-admin Bob cannot PUT group member avatar (neither for Alice nor for himself)
    for target in [&alice_id, &bob_id] {
        let (st, _, _) = api_raw(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_a}/members/{target}/avatar"),
            Some(&bob_cookie),
            Some("image/png"),
            true,
            png_group_1.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    // Outsider cannot PUT into Group A
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&outsider_cookie),
        Some("image/png"),
        true,
        png_group_1.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin Alice targeting a user NOT in Group A (even though valid in Group B!) -> 404 NotFound
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{outsider_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png_group_1.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Missing CSRF header -> 403 Forbidden
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        false,
        png_group_1.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Oversized > 512 KiB -> 413 Payload Too Large JSON
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        vec![0x89; MAX_AVATAR_BYTES + 1],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "payload_too_large"
    );

    // SVG rejected -> 400 Bad Request
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Admin Alice sets circle photo for signed-in member Bob in Group A
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png_group_1,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ga_after = serde_json::from_slice::<Value>(&body).unwrap();
    let bob_in_a = ga_after["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    let group_a_bob_url = bob_in_a["avatar_url"].as_str().unwrap().to_owned();
    assert_ne!(group_a_bob_url, bob_personal_url);
    assert_eq!(bob_in_a["has_group_avatar"], true);
    assert_eq!(bob_in_a["has_custom_avatar"], true);
    assert_eq!(bob_in_a["avatar_source"], "group");
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    // Verify EXIF stripped + security headers + strict cross-group IDOR isolation!
    let (st, hdrs, bytes) = api_raw(
        &app,
        Method::GET,
        &group_a_bob_url,
        Some(&alice_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(
        hdrs.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        hdrs.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "private, no-store");
    assert_eq!(hdrs.get(header::VARY).unwrap(), "Cookie");
    assert!(!bytes.windows(10).any(|w| w == b"GROUP-A-EX"));

    // Bob (in Group A) can read it (200)
    let (st, _, _) = api_raw(&app, Method::GET, &group_a_bob_url, Some(&bob_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);
    // CRITICAL IDOR CHECK: Outsider shares Group B with Bob, NOT Group A -> MUST receive 404!
    let (st, _, _) = api_raw(&app, Method::GET, &group_a_bob_url, Some(&outsider_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // Unauthenticated -> 401
    let (st, _, _) = api_raw(&app, Method::GET, &group_a_bob_url, None, None, false, vec![]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Cross-group isolation: Bob's global /api/me and Group B views are 100% UNCHANGED!
    let (st, bob_me_after) = api_json(&app, Method::GET, "/api/me", Some(&bob_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_me_after["avatar_url"], bob_personal_url);

    let (st, gb_detail) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_b}"),
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_in_b = gb_detail["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_in_b["avatar_url"], bob_personal_url);
    assert_eq!(bob_in_b["has_group_avatar"], false);
    assert_eq!(bob_in_b["avatar_source"], "custom");

    // Verify propagation in Group A across /status, /others-wishlists, and /my-buying!
    let (st, bob_wish) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a}/presents"),
        Some(&bob_cookie),
        Some(json!({
            "name": "Pour-Over Kettle",
            "description": "Gooseneck kettle",
            "url": "https://example.com/kettle"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let wish_id = bob_wish["present"]["id"].as_str().unwrap().to_owned();

    let (st, others_a) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_a}/others-wishlists"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_wl = others_a["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"]["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_wl["user"]["avatar_url"], group_a_bob_url);
    assert_eq!(bob_wl["presents"][0]["recipient_avatar_url"], group_a_bob_url);

    // Claim Bob's wish -> verify /my-buying carries group_a_bob_url
    let (st, _) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a}/presents/{wish_id}/claim"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, buying_a) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_a}/my-buying"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(buying_a["presents"][0]["recipient_avatar_url"], group_a_bob_url);

    // Group A status carries group_a_bob_url; Group B status carries bob_personal_url
    let (st, status_a) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_a}/status"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_status_a = status_a["status"]["unassigned"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_status_a["avatar_url"], group_a_bob_url);

    // Promote Carol to co-admin -> Carol replaces Bob's Group A avatar with JPEG (0 orphans!)
    let (st, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{carol_id}/admin"),
        Some(&alice_cookie),
        Some(json!({"is_admin": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&carol_cookie),
        Some("image/jpeg"),
        true,
        jpeg_group_2.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let group_a_bob_url_2 = serde_json::from_slice::<Value>(&body).unwrap()["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(group_a_bob_url_2, group_a_bob_url);
    assert_eq!(count_avatar_files(temp_data.path()), 2); // old blob wiped, zero orphans!

    // Demote Carol -> Carol immediately receives 403 on PUT & DELETE for Bob
    let (st, _) = api_json(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{carol_id}/admin"),
        Some(&alice_cookie),
        Some(json!({"is_admin": false})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&carol_cookie),
        Some("image/jpeg"),
        true,
        jpeg_group_2.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Missing CSRF on DELETE /members/{uid}/avatar -> 403 Forbidden
    let (st, _, _) = api_raw(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin Alice deletes Bob's Group A avatar -> reverts to Bob's personal avatar (source: "custom")
    let (st, admin_del_res) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_after_admin_del = admin_del_res["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_after_admin_del["avatar_url"], bob_personal_url);
    assert_eq!(bob_after_admin_del["has_group_avatar"], false);
    assert_eq!(bob_after_admin_del["avatar_source"], "custom");
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Admin self-override PUT & DELETE + fallback-to-OAuth precedence ("group" -> "oauth"):
    // Alice has no personal custom avatar, only her Google OAuth picture.
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{alice_id}/avatar"),
        Some(&alice_cookie),
        Some("image/jpeg"),
        true,
        jpeg_group_2.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_in_a = serde_json::from_slice::<Value>(&body).unwrap()["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == alice_id)
        .unwrap()
        .clone();
    assert_eq!(alice_in_a["has_group_avatar"], true);
    assert_eq!(alice_in_a["avatar_source"], "group");
    assert!(alice_in_a["avatar_url"].as_str().unwrap().starts_with("/api/avatars/avt_"));
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    // Alice's global /api/me remains OAuth (group override never mutates User::custom_avatar_id)
    let (st, alice_me_during) = api_json(&app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_me_during["has_custom_avatar"], false);
    assert_eq!(alice_me_during["avatar_url"], "https://cdn.example.com/alice.png");

    // Admin deletes her own Group A override -> falls back directly to Google OAuth ("oauth")!
    let (st, alice_del_self) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/members/{alice_id}/avatar"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_reverted = alice_del_self["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == alice_id)
        .unwrap();
    assert_eq!(alice_reverted["has_group_avatar"], false);
    assert_eq!(alice_reverted["avatar_source"], "oauth");
    assert_eq!(alice_reverted["avatar_url"], "https://cdn.example.com/alice.png");
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Re-set Bob's Group A avatar with JPEG so DSAR + GDPR Art. 17/21 self-remove can be verified
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&alice_cookie),
        Some("image/jpeg"),
        true,
        jpeg_group_2,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let group_a_bob_url_3 = serde_json::from_slice::<Value>(&body).unwrap()["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    // GDPR Art. 15 DSAR Export: Bob's export discloses his Group A avatar metadata (and none for Group B)
    let (st, dsar) = api_json(
        &app,
        Method::GET,
        "/api/compliance/export",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dsar_groups = dsar["groups"].as_array().unwrap();
    let dsar_a = dsar_groups.iter().find(|g| g["group_id"] == group_a).unwrap();
    let dsar_b = dsar_groups.iter().find(|g| g["group_id"] == group_b).unwrap();
    assert_eq!(dsar_a["group_avatar_url"], group_a_bob_url_3);
    assert_eq!(dsar_a["group_avatar_content_type"], "image/jpeg");
    assert!(dsar_a["group_avatar_size_bytes"].as_u64().unwrap() > 0);
    assert!(dsar_b["group_avatar_id"].is_null());

    // GDPR Art. 17/21 self-remove: Non-admin Bob unilaterally removes his own Group A override!
    let (st, del_self_res) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_reverted = del_self_res["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_reverted["avatar_url"], bob_personal_url);
    assert_eq!(bob_reverted["has_group_avatar"], false);
    assert_eq!(bob_reverted["avatar_source"], "custom");
    assert_eq!(count_avatar_files(temp_data.path()), 1); // only bob_personal remains

    // Bob's personal avatar still serves 200 OK
    let (st, _, _) = api_raw(&app, Method::GET, &bob_personal_url, Some(&bob_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn admin_pending_member_avatar_promotion_cleanup_gc_and_gdpr_erasure() {
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let runtime = build_app_runtime(&make_config(&temp_data, &temp_static, &idp_base)).unwrap();
    let app = runtime.router.clone();

    let alice_cookie = login_user(&app, &idp, "alice").await;
    let bob_cookie = login_user(&app, &idp, "bob").await;
    let outsider_cookie = login_user(&app, &idp, "outsider").await;

    let (_, bob_me) = api_json(&app, Method::GET, "/api/me", Some(&bob_cookie), None).await;
    let bob_id = bob_me["id"].as_str().unwrap().to_owned();

    // Create Group A (Alice creator, Bob regular member)
    let (st, ga_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Pending Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_a = ga_res["group"]["id"].as_str().unwrap().to_owned();
    let invite_a = ga_res["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({"invite_code": invite_a})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Group B shares Alice & Outsider (Outsider is co-member with Alice in B, NOT in A!)
    let (st, gb_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Other Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_b = gb_res["group"]["id"].as_str().unwrap().to_owned();
    let invite_b = gb_res["group"]["invite_code"].as_str().unwrap().to_owned();
    let (st, _) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&outsider_cookie),
        Some(json!({"invite_code": invite_b})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Invite pending members Dave, Gina, Frank, and Legacy Keep (none have logged in yet!)
    let mut pending_ids = HashMap::new();
    for (email, name) in [
        ("dave@example.com", "Dave Pending"),
        ("gina@example.com", "Gina InviteCode"),
        ("frank@example.com", "Frank Removed"),
        ("legacy@example.com", "Legacy Pending"),
    ] {
        let (st, add_res) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_a}/members"),
            Some(&alice_cookie),
            Some(json!({"email": email, "name": name})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(add_res["outcome"], "pending_created");
        pending_ids.insert(email, add_res["pending_member_id"].as_str().unwrap().to_owned());
    }
    let pm_dave = &pending_ids["dave@example.com"];
    let pm_gina = &pending_ids["gina@example.com"];
    let pm_frank = &pending_ids["frank@example.com"];

    let png = sample_png_with_exif_and_text(b"PENDING-EXIF-SECRET");
    let webp = sample_webp_with_exif(b"PENDING-WEBP-SECRET");

    // Non-admin Bob cannot PUT/DELETE pending member avatar -> 403
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&bob_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Missing CSRF header on pending avatar PUT & DELETE -> 403
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        false,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = api_raw(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        None,
        false,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Cross-group pending target injection: Admin Alice in Group B targeting Group A's pm_dave -> 404!
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_b}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_b}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(count_avatar_files(temp_data.path()), 0);

    // Admin Alice uploads photo for pending member Dave, deletes it via DELETE (happy path!), then re-uploads WebP
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 1);

    // Happy-path DELETE /pending-members/{pm_id}/avatar: clears avatar_url, keeps pending row, wipes file!
    let (st, del_pm_avt) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dave_after_del = del_pm_avt["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pm| pm["id"] == *pm_dave)
        .expect("pending row must remain after deleting only its avatar");
    assert!(dave_after_del["avatar_url"].is_null());
    assert_eq!(dave_after_del["has_custom_avatar"], false);
    assert_eq!(count_avatar_files(temp_data.path()), 0);

    // Re-upload WebP for Dave
    let (st, _, body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/pending-members/{pm_dave}/avatar"),
        Some(&alice_cookie),
        Some("image/webp"),
        true,
        webp.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 1);
    let dave_pending_url = serde_json::from_slice::<Value>(&body).unwrap()["group"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pm| pm["id"] == *pm_dave)
        .unwrap()["avatar_url"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pending avatar is visible to Group A member Bob (200) and hidden from co-member-of-Alice Outsider in Group B (404)!
    let (st, _, _) = api_raw(&app, Method::GET, &dave_pending_url, Some(&bob_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = api_raw(&app, Method::GET, &dave_pending_url, Some(&outsider_cookie), None, false, vec![]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Group Status exposes pending avatar_url without leaking email
    let (st, status_a) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_a}/status"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dave_status = status_a["status"]["unassigned"]["pending_members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pm| pm["id"] == *pm_dave)
        .unwrap();
    assert_eq!(dave_status["avatar_url"], dave_pending_url);
    assert!(dave_status.get("email").is_none());

    // Upload avatars for Gina (pending), Frank (pending), and Bob (signed-in member)
    for uri in [
        format!("/api/groups/{group_a}/pending-members/{pm_gina}/avatar"),
        format!("/api/groups/{group_a}/pending-members/{pm_frank}/avatar"),
        format!("/api/groups/{group_a}/members/{bob_id}/avatar"),
    ] {
        let (st, _, _) = api_raw(&app, Method::PUT, &uri, Some(&alice_cookie), Some("image/png"), true, png.clone()).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(count_avatar_files(temp_data.path()), 4);

    // Delete pending member Frank -> immediately wipes Frank's avatar blob from disk!
    let (st, _) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}/pending-members/{pm_frank}"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    // Orphan GC (run_storage_maintenance): live pending + group-member avatars MUST SURVIVE!
    // Also plant a synthetic stale orphan file to prove GC still sweeps real orphans.
    let orphan_path = temp_data
        .path()
        .join("avatars")
        .join("avt_ffffffffffffffffffffffffffffffff.png");
    std::fs::write(&orphan_path, &png).unwrap();
    assert_eq!(count_avatar_files(temp_data.path()), 4);
    let pruned = runtime
        .avatar_service
        .prune_orphaned_avatars(std::time::Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(pruned, 1, "GC must sweep only the synthetic orphan and keep all 3 live group/pending avatars");
    assert!(!orphan_path.exists());
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    // Dave signs in via OAuth -> auto-claims pending invite AND promotes pending avatar to Group::member_avatars!
    let dave_cookie = login_user(&app, &idp, "dave").await;
    let (_, dave_me) = api_json(&app, Method::GET, "/api/me", Some(&dave_cookie), None).await;
    let dave_id = dave_me["id"].as_str().unwrap().to_owned();

    let (st, ga_after_dave) = api_json(
        &app,
        Method::GET,
        &format!("/api/groups/{group_a}"),
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dave_member = ga_after_dave["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == dave_id)
        .unwrap();
    assert_eq!(dave_member["avatar_url"], dave_pending_url);
    assert_eq!(dave_member["has_group_avatar"], true);
    assert_eq!(dave_member["avatar_source"], "group");
    assert_eq!(count_avatar_files(temp_data.path()), 3); // exact conservation!

    // Gina signs in & joins via invite code (auto-claim already runs on login; verify seamless join)
    let gina_cookie = login_user(&app, &idp, "gina").await;
    let (st, gina_join) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&gina_cookie),
        Some(json!({"invite_code": invite_a})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, gina_me) = api_json(&app, Method::GET, "/api/me", Some(&gina_cookie), None).await;
    let gina_id = gina_me["id"].as_str().unwrap().to_owned();
    let gina_member = gina_join["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == gina_id)
        .unwrap();
    assert_eq!(gina_member["has_group_avatar"], true);
    assert!(gina_member["avatar_url"].as_str().unwrap().starts_with("/api/avatars/avt_"));
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    // GDPR Art. 17 Account Erasure for Bob (who has own personal avatar + Group A admin-set avatar):
    let (st, _, _) = api_raw(&app, Method::PUT, "/api/me/avatar", Some(&bob_cookie), Some("image/png"), true, png.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 4);

    let (st, erase_res) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&bob_cookie),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Must wipe BOTH Bob's personal avatar AND Bob's Group A admin-set avatar (2 total)!
    assert_eq!(erase_res["erased"]["avatars_deleted"], 2);
    assert_eq!(count_avatar_files(temp_data.path()), 2); // Dave + Gina remain intact!

    // Surviving Group A JSON on disk MUST contain ZERO references to erased bob_id!
    let group_a_path = temp_data.path().join("groups").join(format!("{group_a}.json"));
    let group_a_json = std::fs::read_to_string(&group_a_path).unwrap();
    assert!(!group_a_json.contains(&bob_id), "Erased user ID still present in surviving group JSON!");

    // Legacy JSON compatibility: strip BOTH `member_avatars` AND `pending_members[0].avatar_id` and verify clean reload!
    let mut ga_doc: Value = serde_json::from_str(&group_a_json).unwrap();
    let saved_member_avatars = ga_doc.as_object_mut().unwrap().remove("member_avatars").unwrap();
    assert!(
        !ga_doc["pending_members"].as_array().unwrap().is_empty(),
        "Legacy pending member must still exist to verify missing pending avatar_id deserialization"
    );
    ga_doc["pending_members"][0].as_object_mut().unwrap().remove("avatar_id");
    std::fs::write(&group_a_path, serde_json::to_string_pretty(&ga_doc).unwrap()).unwrap();
    let (st, ga_legacy) = api_json(&app, Method::GET, &format!("/api/groups/{group_a}"), Some(&alice_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ga_legacy["group"]["members"].as_array().unwrap().len(), 3);
    assert!(ga_legacy["group"]["pending_members"][0]["avatar_url"].is_null());
    assert_eq!(ga_legacy["group"]["pending_members"][0]["has_custom_avatar"], false);

    // Restore member_avatars so group deletion verifies full cascade wipe
    ga_doc.as_object_mut().unwrap().insert("member_avatars".to_owned(), saved_member_avatars);
    std::fs::write(&group_a_path, serde_json::to_string_pretty(&ga_doc).unwrap()).unwrap();

    // Group Deletion Cascade: deleting Group A wipes Dave's & Gina's member avatars (0 files left!)
    let (st, del_g) = api_json(
        &app,
        Method::DELETE,
        &format!("/api/groups/{group_a}"),
        Some(&alice_cookie),
        Some(json!({"confirm_name": "Pending Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_g["deleted"]["deleted_avatars"], 2);
    assert_eq!(count_avatar_files(temp_data.path()), 0);
}

#[tokio::test]
async fn join_group_and_admin_add_member_pending_promotion_discard_unclaimed_gdpr_and_rate_limit() {
    let (idp_base, idp) = spawn_mock_google_idp().await;
    let temp_data = TempDir::new().unwrap();
    let temp_static = TempDir::new().unwrap();
    std::fs::write(temp_static.path().join("index.html"), "<html></html>").unwrap();

    let app = build_app(&make_config(&temp_data, &temp_static, &idp_base)).unwrap();

    let alice_cookie = login_user(&app, &idp, "alice").await;
    let bob_cookie = login_user(&app, &idp, "bob").await;
    let carol_cookie = login_user(&app, &idp, "carol").await;
    let gina_cookie = login_user(&app, &idp, "gina").await;

    let (_, alice_me) = api_json(&app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    let (_, bob_me) = api_json(&app, Method::GET, "/api/me", Some(&bob_cookie), None).await;
    let (_, carol_me) = api_json(&app, Method::GET, "/api/me", Some(&carol_cookie), None).await;
    let alice_id = alice_me["id"].as_str().unwrap().to_owned();
    let bob_id = bob_me["id"].as_str().unwrap().to_owned();
    let carol_id = carol_me["id"].as_str().unwrap().to_owned();

    let png = sample_png_with_exif_and_text(b"JOIN-PROMO-EXIF");

    // --- 1. Real `join_group` promotion + duplicate discard for ALREADY-logged-in Carol ---
    let (st, ga_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Join Promo Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_a = ga_res["group"]["id"].as_str().unwrap().to_owned();
    let invite_a = ga_res["group"]["invite_code"].as_str().unwrap().to_owned();

    // Create 2 placeholder pending rows, upload real avatar blobs to both, then point both to carol@example.com
    let mut pm_ids_a = Vec::new();
    let mut pm_urls_a = Vec::new();
    for (email, name) in [("carol-p1@example.com", "Carol 1"), ("carol-p2@example.com", "Carol 2")] {
        let (st, add_res) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_a}/members"),
            Some(&alice_cookie),
            Some(json!({"email": email, "name": name})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let pm_id = add_res["pending_member_id"].as_str().unwrap().to_owned();
        let (st, _, body) = api_raw(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_a}/pending-members/{pm_id}/avatar"),
            Some(&alice_cookie),
            Some("image/png"),
            true,
            png.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let url = serde_json::from_slice::<Value>(&body).unwrap()["group"]["pending_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pm| pm["id"] == pm_id)
            .unwrap()["avatar_url"]
            .as_str()
            .unwrap()
            .to_owned();
        pm_ids_a.push(pm_id);
        pm_urls_a.push(url);
    }
    assert_eq!(count_avatar_files(temp_data.path()), 2);

    let ga_path = temp_data.path().join("groups").join(format!("{group_a}.json"));
    let mut ga_doc: Value = serde_json::from_str(&std::fs::read_to_string(&ga_path).unwrap()).unwrap();
    for pm in ga_doc["pending_members"].as_array_mut().unwrap() {
        pm["email"] = json!("carol@example.com");
    }
    std::fs::write(&ga_path, serde_json::to_string_pretty(&ga_doc).unwrap()).unwrap();

    // Carol (already logged in!) joins via invite code -> promotes first pending avatar, discards + wipes second!
    let (st, join_res) = api_json(
        &app,
        Method::POST,
        "/api/groups/join",
        Some(&carol_cookie),
        Some(json!({"invite_code": invite_a})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let carol_member = join_res["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == carol_id)
        .unwrap();
    assert_eq!(carol_member["has_group_avatar"], true);
    assert_eq!(carol_member["avatar_source"], "group");
    assert_eq!(carol_member["avatar_url"], pm_urls_a[0]);
    assert!(join_res["group"]["pending_members"].as_array().unwrap().is_empty());
    assert_eq!(count_avatar_files(temp_data.path()), 1, "Duplicate pending avatar must be wiped on join_group");

    // --- 2. Real `admin_add_member` (existing-user branch) promotion + discard for Bob ---
    let (st, gb_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Admin Add Promo Circle", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_b = gb_res["group"]["id"].as_str().unwrap().to_owned();

    let mut pm_urls_b = Vec::new();
    for (email, name) in [("bob-p1@example.com", "Bob 1"), ("bob-p2@example.com", "Bob 2")] {
        let (st, add_res) = api_json(
            &app,
            Method::POST,
            &format!("/api/groups/{group_b}/members"),
            Some(&alice_cookie),
            Some(json!({"email": email, "name": name})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let pm_id = add_res["pending_member_id"].as_str().unwrap().to_owned();
        let (st, _, body) = api_raw(
            &app,
            Method::PUT,
            &format!("/api/groups/{group_b}/pending-members/{pm_id}/avatar"),
            Some(&alice_cookie),
            Some("image/png"),
            true,
            png.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let url = serde_json::from_slice::<Value>(&body).unwrap()["group"]["pending_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pm| pm["id"] == pm_id)
            .unwrap()["avatar_url"]
            .as_str()
            .unwrap()
            .to_owned();
        pm_urls_b.push(url);
    }
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    let gb_path = temp_data.path().join("groups").join(format!("{group_b}.json"));
    let mut gb_doc: Value = serde_json::from_str(&std::fs::read_to_string(&gb_path).unwrap()).unwrap();
    for pm in gb_doc["pending_members"].as_array_mut().unwrap() {
        pm["email"] = json!("bob@example.com");
    }
    std::fs::write(&gb_path, serde_json::to_string_pretty(&gb_doc).unwrap()).unwrap();

    // Admin Alice adds existing user Bob by email -> promotes first pending avatar, discards + wipes second!
    let (st, add_existing_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_b}/members"),
        Some(&alice_cookie),
        Some(json!({"email": "bob@example.com", "name": "Bob"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(add_existing_res["outcome"], "member_added");
    let bob_member_b = add_existing_res["group"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == bob_id)
        .unwrap();
    assert_eq!(bob_member_b["has_group_avatar"], true);
    assert_eq!(bob_member_b["avatar_url"], pm_urls_b[0]);
    assert!(add_existing_res["group"]["pending_members"].as_array().unwrap().is_empty());
    assert_eq!(count_avatar_files(temp_data.path()), 2, "Duplicate pending avatar must be wiped on admin_add_member");

    // --- 3. GDPR Art. 17 erasure for user with UNCLAIMED pending-member avatar (non-member!) ---
    // Add placeholder pending row in Group A, upload real avatar, rewrite email to gina@example.com
    let (st, gina_pm_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{group_a}/members"),
        Some(&alice_cookie),
        Some(json!({"email": "gina-unclaimed@example.com", "name": "Gina Unclaimed"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let pm_gina_unclaimed = gina_pm_res["pending_member_id"].as_str().unwrap().to_owned();
    let (st, _, _) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{group_a}/pending-members/{pm_gina_unclaimed}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_avatar_files(temp_data.path()), 3);

    let mut ga_doc2: Value = serde_json::from_str(&std::fs::read_to_string(&ga_path).unwrap()).unwrap();
    ga_doc2["pending_members"][0]["email"] = json!("gina@example.com");
    std::fs::write(&ga_path, serde_json::to_string_pretty(&ga_doc2).unwrap()).unwrap();

    let (st, erase_gina) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&gina_cookie),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(erase_gina["erased"]["groups_left"], 0);
    assert_eq!(erase_gina["erased"]["avatars_deleted"], 1);
    assert_eq!(count_avatar_files(temp_data.path()), 2);
    let ga_after_gina_erase = std::fs::read_to_string(&ga_path).unwrap();
    assert!(!ga_after_gina_erase.contains("gina@example.com"), "Unclaimed pending email residue remained!");

    // --- 4. GDPR Art. 17 solo-group erasure owning ALL 3 group avatar kinds (member + pending + managed) ---
    let (st, solo_res) = api_json(
        &app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Alice Solo Mixed", "currency": "EUR"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo_group = solo_res["group"]["id"].as_str().unwrap().to_owned();

    let (st, mp_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group}/managed-persons"),
        Some(&alice_cookie),
        Some(json!({"name": "Solo Kid", "is_minor": true, "parental_consent_attested": true})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo_kid_id = mp_res["group"]["managed_persons"][0]["id"].as_str().unwrap().to_owned();

    let (st, pm_solo_res) = api_json(
        &app,
        Method::POST,
        &format!("/api/groups/{solo_group}/members"),
        Some(&alice_cookie),
        Some(json!({"email": "solo-pending@example.com", "name": "Solo Pending"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo_pm_id = pm_solo_res["pending_member_id"].as_str().unwrap().to_owned();

    for uri in [
        format!("/api/groups/{solo_group}/members/{alice_id}/avatar"),
        format!("/api/groups/{solo_group}/managed-persons/{solo_kid_id}/avatar"),
        format!("/api/groups/{solo_group}/pending-members/{solo_pm_id}/avatar"),
    ] {
        let (st, _, _) = api_raw(&app, Method::PUT, &uri, Some(&alice_cookie), Some("image/png"), true, png.clone()).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(count_avatar_files(temp_data.path()), 5); // carol(A) + bob(B) + 3 in solo_group

    // --- 5. Rate-limit test: 30 uploads per window allowed, 31st returns 429 rate_limited ---
    // Alice has made 8 avatar uploads so far (2 in A, 2 in B, 1 gina unclaimed, 3 in solo_group).
    // Perform 22 more uploads to reach exactly 30, then confirm the 31st returns 429 with 0 extra files!
    for i in 0..22 {
        let uri = if i % 2 == 0 {
            format!("/api/groups/{solo_group}/members/{alice_id}/avatar")
        } else {
            format!("/api/groups/{solo_group}/pending-members/{solo_pm_id}/avatar")
        };
        let (st, _, _) = api_raw(&app, Method::PUT, &uri, Some(&alice_cookie), Some("image/png"), true, png.clone()).await;
        assert_eq!(st, StatusCode::OK, "Upload #{} within 30-upload window should succeed", 9 + i);
    }
    assert_eq!(count_avatar_files(temp_data.path()), 5);

    let (st, _, rl_body) = api_raw(
        &app,
        Method::PUT,
        &format!("/api/groups/{solo_group}/members/{alice_id}/avatar"),
        Some(&alice_cookie),
        Some("image/png"),
        true,
        png,
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(serde_json::from_slice::<Value>(&rl_body).unwrap()["error"], "rate_limited");
    assert_eq!(count_avatar_files(temp_data.path()), 5, "Rate-limited 31st upload must write 0 files");

    // Now erase Alice's account -> solo_group is deleted & wipes all 3 solo avatars (carol + bob survive = 2)
    let (st, erase_alice) = api_json(
        &app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&alice_cookie),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(erase_alice["erased"]["groups_deleted"], 1);
    assert_eq!(erase_alice["erased"]["avatars_deleted"], 3);
    assert_eq!(count_avatar_files(temp_data.path()), 2);
}

async fn create_family(app: &Router, owner: &str) -> (String, String, Value) {
    let (status, created) =
        api_json(app, Method::POST, "/api/groups", Some(owner), Some(json!({"name": "Holiday circle"})))
            .await;
    assert_eq!(status, StatusCode::CREATED);
    let group = &created["group"];
    let path = format!("/api/groups/{}", group["id"].as_str().unwrap());
    let (status, updated) = api_json(
        app,
        Method::POST,
        &format!("{path}/subgroups"),
        Some(owner),
        Some(json!({"name": "Riveras"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let family = &updated["group"]["subgroups"][0];
    assert_eq!(family["has_custom_avatar"], false);
    assert!(family["avatar_url"].is_null());
    let id = family["id"].as_str().unwrap();
    let endpoint = format!("{path}/subgroups/{id}");
    (path, endpoint, group["invite_code"].clone())
}

async fn upload_family_photo(app: &Router, endpoint: &str, cookie: &str) -> String {
    let (status, _, body) = api_raw(
        app,
        Method::PUT,
        endpoint,
        Some(cookie),
        Some("image/png"),
        true,
        sample_png_with_exif_and_text(b"family-gps"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: Value = serde_json::from_slice(&body).unwrap();
    let family = &response["group"]["subgroups"][0];
    assert_eq!(family["has_custom_avatar"], true);
    assert!(family.get("avatar_id").is_none());
    family["avatar_url"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn family_photos_are_private_validated_and_removed_with_the_family() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (base, idp) = spawn_mock_google_idp().await;
    let runtime = build_app_runtime(&make_config(&data, &assets, &base)).unwrap();
    let app = &runtime.router;
    let owner = login_user(app, &idp, "alice").await;
    let member = login_user(app, &idp, "bob").await;
    let outsider = login_user(app, &idp, "outsider").await;
    let (group, family, code) = create_family(app, &owner).await;
    let photo = format!("{family}/avatar");
    // Sharing a different circle with the uploader must not grant access here.
    let (other_group, _, other_code) = create_family(app, &outsider).await;
    for invite in [code, other_code] {
        let (status, _) = api_json(
            app,
            Method::POST,
            "/api/groups/join",
            Some(&member),
            Some(json!({"invite_code": invite})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let wrong_circle = photo.replace(&group, &other_group);
    let (status, _) = api_json(app, Method::DELETE, &wrong_circle, Some(&member), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An ordinary circle member can edit a family, even if they aren't assigned to it.
    let url = upload_family_photo(app, &photo, &member).await;
    assert!(url.starts_with("/api/avatars/avt_"));
    let png = sample_png_with_exif_and_text(b"test");
    for (cookie, csrf, bytes, expected) in [
        (None, true, png.clone(), StatusCode::UNAUTHORIZED),
        (Some(owner.as_str()), false, png.clone(), StatusCode::FORBIDDEN),
        (Some(outsider.as_str()), true, png, StatusCode::FORBIDDEN),
        (Some(member.as_str()), true, b"bad png".to_vec(), StatusCode::BAD_REQUEST),
        (Some(member.as_str()), true, vec![0; MAX_AVATAR_BYTES + 1], StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let (status, _, _) =
            api_raw(app, Method::PUT, &photo, cookie, Some("image/png"), csrf, bytes).await;
        assert_eq!(status, expected);
    }
    let (status, _) = api_json(app, Method::DELETE, &photo, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api_json(app, Method::GET, &url, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Failed writes and maintenance must leave exactly the sanitized original.
    assert_eq!(
        runtime.avatar_service.prune_orphaned_avatars(std::time::Duration::ZERO).await.unwrap(),
        0
    );
    assert_eq!(count_avatar_files(data.path()), 1);
    let (status, headers, bytes) =
        api_raw(app, Method::GET, &url, Some(&owner), None, false, vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert!(!bytes.windows(10).any(|s| s == b"family-gps"));

    for (path, pointer) in [
        ("status", "/status/subgroups/0/avatar_url"),
        ("others-wishlists", "/subgroups/0/subgroup/avatar_url"),
    ] {
        let (status, res) =
            api_json(app, Method::GET, &format!("{group}/{path}"), Some(&member), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(res.pointer(pointer).and_then(Value::as_str), Some(url.as_str()));
    }

    let replaced = upload_family_photo(app, &photo, &owner).await;
    assert_ne!(url, replaced);
    assert_eq!(count_avatar_files(data.path()), 1);
    assert_eq!(api_json(app, Method::GET, &url, Some(&owner), None).await.0, StatusCode::NOT_FOUND);
    for _ in 0..2 {
        let (status, res) = api_json(app, Method::DELETE, &photo, Some(&member), None).await;
        assert_eq!(status, StatusCode::OK);
        let cleared = &res["group"]["subgroups"][0];
        assert_eq!(cleared["has_custom_avatar"], false);
        assert!(cleared["avatar_url"].is_null());
        assert_eq!(count_avatar_files(data.path()), 0);
    }

    upload_family_photo(app, &photo, &member).await;
    let (status, _) = api_json(app, Method::DELETE, &family, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count_avatar_files(data.path()), 0);
    let (status, _) = api_json(app, Method::DELETE, &photo, Some(&member), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn family_photo_concurrent_replacement_and_transfer_lifecycle() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (base, idp) = spawn_mock_google_idp().await;
    let app = &build_app(&make_config(&data, &assets, &base)).unwrap();
    let owner = login_user(app, &idp, "alice").await;
    let (group, family, _) = create_family(app, &owner).await;
    let photo = format!("{family}/avatar");
    let (a, b) = tokio::join!(
        upload_family_photo(app, &photo, &owner),
        upload_family_photo(app, &photo, &owner),
    );
    assert_ne!(a, b);
    assert_eq!(count_avatar_files(data.path()), 1);
    let (_, detail) = api_json(app, Method::GET, &group, Some(&owner), None).await;
    let live = &detail["group"]["subgroups"][0]["avatar_url"];
    let live_url = live.as_str().unwrap();
    assert!(live_url == a || live_url == b);
    for url in [&a, &b] {
        let (status, _, _) = api_raw(app, Method::GET, url, Some(&owner), None, false, vec![]).await;
        let expected = if url == live_url { StatusCode::OK } else { StatusCode::NOT_FOUND };
        assert_eq!(status, expected);
    }
    let (status, export) =
        api_json(app, Method::GET, &format!("{group}/export"), Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!export.to_string().contains("avt_"));
    assert!(export["subgroups"][0].get("avatar_url").is_none());

    for strategy in ["merge", "wipe"] {
        let (status, result) = api_json(
            app,
            Method::POST,
            &format!("{group}/import"),
            Some(&owner),
            Some(json!({"strategy": strategy, "confirm_group_name": "Holiday circle", "data": export})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let after = &result["group"]["subgroups"][0]["avatar_url"];
        if strategy == "merge" {
            assert_eq!(after, live);
            assert_eq!(count_avatar_files(data.path()), 1);
        } else {
            assert_eq!(result["summary"]["wiped_avatars"], 1);
            assert!(after.is_null());
            assert_eq!(count_avatar_files(data.path()), 0);
        }
    }
}

#[tokio::test]
async fn legacy_families_accept_photos_and_circle_cleanup_retires_them() {
    let data = TempDir::new().unwrap();
    let assets = TempDir::new().unwrap();
    let (base, idp) = spawn_mock_google_idp().await;
    let app = &build_app(&make_config(&data, &assets, &base)).unwrap();
    let owner = login_user(app, &idp, "alice").await;
    let (group, family, _) = create_family(app, &owner).await;

    // Read a family saved before avatar_id was added, then edit it through the API.
    let id = group.strip_prefix("/api/groups/").unwrap();
    let path = data.path().join("groups").join(format!("{id}.json"));
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    stored["subgroups"][0].as_object_mut().unwrap().remove("avatar_id");
    std::fs::write(path, serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
    upload_family_photo(app, &format!("{family}/avatar"), &owner).await;

    let (_, second_family, _) = create_family(app, &owner).await;
    let second_url = upload_family_photo(app, &format!("{second_family}/avatar"), &owner).await;
    assert_eq!(count_avatar_files(data.path()), 2);

    let (status, deleted) = api_json(
        app,
        Method::DELETE,
        &group,
        Some(&owner),
        Some(json!({"confirm_name": "Holiday circle"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted["deleted"]["deleted_avatars"], 1);
    assert_eq!(count_avatar_files(data.path()), 1);
    let (status, _, _) = api_raw(app, Method::GET, &second_url, Some(&owner), None, false, vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (status, result) = api_json(
        app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&owner),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["erased"]["avatars_deleted"], 1);
    assert_eq!(count_avatar_files(data.path()), 0);
}
