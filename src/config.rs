use std::env;
use std::fmt;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use url::Url;
use zeroize::Zeroizing;

use crate::adapters::outbound::oauth::google::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_REDIRECT_URI, DEFAULT_GOOGLE_TOKEN_URL,
    DEFAULT_GOOGLE_USERINFO_URL, GoogleOAuthConfig,
};
use crate::domain::pqc::{
    PQC_MASTER_KEY_BYTES, PQC_MAX_INSTANCE_KEYRING_KEYS, PqEncryptionMode,
};
use crate::domain::rules::validate_optional_email;

pub const DEFAULT_DEPLOY_REPO_URL: &str = "https://github.com/jmcarbo/apresentforall";
pub const DEFAULT_RESEND_API_BASE_URL: &str = "https://api.resend.com";
pub const DEFAULT_MAIL_FROM: &str = "A Present For All <onboarding@resend.dev>";
pub const DEFAULT_LEGAL_OPERATOR_NAME: &str = "A Present For All (Self-Hosted Instance)";
pub const DEFAULT_LEGAL_OPERATOR_ADDRESS: &str =
    "Configured by instance operator via LEGAL_OPERATOR_ADDRESS";
pub const DEFAULT_LEGAL_CONTACT_EMAIL: &str = "privacy@example.invalid";
pub const DEFAULT_LEGAL_JURISDICTION: &str = "EU/EEA (GDPR, ePrivacy, EAA), UK (UK GDPR, PECR), US (CCPA/CPRA, COPPA, ADA), Brazil (LGPD), Canada (PIPEDA/Law 25), Japan (APPI)";
pub const DEFAULT_PRIVACY_POLICY_VERSION: &str = "2026-12-10";

const MAX_LEGAL_NAME_LEN: usize = 200;
const MAX_LEGAL_ADDRESS_LEN: usize = 400;
const MAX_LEGAL_REGISTER_LEN: usize = 300;
const MAX_LEGAL_VAT_LEN: usize = 100;
const MAX_LEGAL_JURISDICTION_LEN: usize = 400;
const MAX_POLICY_VERSION_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalConfig {
    pub operator_name: String,
    pub operator_address: String,
    pub contact_email: String,
    pub dpo_email: Option<String>,
    pub register_info: Option<String>,
    pub vat_id: Option<String>,
    pub jurisdiction: String,
    pub privacy_policy_version: String,
}

impl Default for LegalConfig {
    fn default() -> Self {
        Self {
            operator_name: DEFAULT_LEGAL_OPERATOR_NAME.to_owned(),
            operator_address: DEFAULT_LEGAL_OPERATOR_ADDRESS.to_owned(),
            contact_email: DEFAULT_LEGAL_CONTACT_EMAIL.to_owned(),
            dpo_email: None,
            register_info: None,
            vat_id: None,
            jurisdiction: DEFAULT_LEGAL_JURISDICTION.to_owned(),
            privacy_policy_version: DEFAULT_PRIVACY_POLICY_VERSION.to_owned(),
        }
    }
}

impl LegalConfig {
    /// Returns `true` when the operator has replaced placeholder defaults with real details
    /// including a valid postal address (required under DDG §5, LSSI-CE, and LCEN).
    pub fn is_configured(&self) -> bool {
        self.contact_email != DEFAULT_LEGAL_CONTACT_EMAIL
            && !self.operator_name.contains("Self-Hosted Instance")
            && self.operator_address != DEFAULT_LEGAL_OPERATOR_ADDRESS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailProviderKind {
    Disabled,
    Resend,
}

impl MailProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Resend => "resend",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MailConfig {
    pub provider: MailProviderKind,
    pub resend_api_key: Option<String>,
    pub resend_api_base_url: String,
    pub from_address: Option<String>,
    pub reply_to: Option<String>,
    pub app_public_url: String,
    pub allow_local_endpoint: bool,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            provider: MailProviderKind::Disabled,
            resend_api_key: None,
            resend_api_base_url: DEFAULT_RESEND_API_BASE_URL.to_owned(),
            from_address: None,
            reply_to: None,
            app_public_url: "http://127.0.0.1:3000".to_owned(),
            allow_local_endpoint: false,
        }
    }
}

impl fmt::Debug for MailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailConfig")
            .field("provider", &self.provider)
            .field(
                "resend_api_key",
                &self.resend_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("resend_api_base_url", &self.resend_api_base_url)
            .field("from_address", &self.from_address)
            .field("reply_to", &self.reply_to)
            .field("app_public_url", &self.app_public_url)
            .field("allow_local_endpoint", &self.allow_local_endpoint)
            .finish()
    }
}

impl MailConfig {
    /// Returns true when Resend is selected and both API key and validated sender address are present.
    pub fn is_resend_ready(&self) -> bool {
        self.provider == MailProviderKind::Resend
            && self.resend_api_key.as_deref().is_some_and(|k| !k.is_empty())
            && self.from_address.as_deref().is_some_and(|f| !f.is_empty())
    }
}

/// Post-quantum encryption-at-rest and keyring lifecycle configuration.
///
/// SECURITY INVARIANT:
/// - `master_key` and `previous_master_key` are wrapped in `Zeroizing<[u8; 32]>` and redacted in `Debug`.
/// - `config_error` records any invalid `PQ_ENCRYPTION_MODE`, malformed key, or invalid `PQ_KEY_EPOCH`
///   so `build_app_runtime` fails closed rather than silently downgrading to plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct PqcConfig {
    pub mode: PqEncryptionMode,
    pub master_key: Option<Zeroizing<[u8; PQC_MASTER_KEY_BYTES]>>,
    pub previous_master_key: Option<Zeroizing<[u8; PQC_MASTER_KEY_BYTES]>>,
    pub key_epoch: u32,
    pub migrate_on_startup: bool,
    pub reencrypt_retired_on_startup: bool,
    pub config_error: Option<String>,
}

impl Default for PqcConfig {
    fn default() -> Self {
        Self {
            mode: PqEncryptionMode::Disabled,
            master_key: None,
            previous_master_key: None,
            key_epoch: 1,
            migrate_on_startup: false,
            reencrypt_retired_on_startup: false,
            config_error: None,
        }
    }
}

impl fmt::Debug for PqcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqcConfig")
            .field("mode", &self.mode)
            .field("master_key", &self.master_key.as_ref().map(|_| "[REDACTED]"))
            .field(
                "previous_master_key",
                &self.previous_master_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_epoch", &self.key_epoch)
            .field("migrate_on_startup", &self.migrate_on_startup)
            .field(
                "reencrypt_retired_on_startup",
                &self.reencrypt_retired_on_startup,
            )
            .field("config_error", &self.config_error)
            .finish()
    }
}

impl PqcConfig {
    /// Validates that the configuration is internally consistent and safe to boot.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref err) = self.config_error {
            return Err(err.clone());
        }
        if self.mode.is_enabled() && self.master_key.is_none() {
            return Err(format!(
                "PQ_ENCRYPTION_MODE={} requires a valid 32-byte PQ_MASTER_KEY",
                self.mode.as_str()
            ));
        }
        if self.previous_master_key.is_some() && self.master_key.is_none() {
            return Err(
                "PQ_PREVIOUS_MASTER_KEY requires PQ_MASTER_KEY to be configured".to_owned(),
            );
        }
        if !self.mode.is_enabled()
            && (self.previous_master_key.is_some() || self.key_epoch > 1 || self.migrate_on_startup)
        {
            return Err("Key rotation and migration require enabled PQ encryption".to_owned());
        }
        if self.reencrypt_retired_on_startup && !self.migrate_on_startup {
            return Err(
                "PQ_REENCRYPT_RETIRED_ON_STARTUP requires PQ_MIGRATE_ON_STARTUP".to_owned(),
            );
        }
        if self.key_epoch == 0 || (self.key_epoch as usize) > PQC_MAX_INSTANCE_KEYRING_KEYS {
            return Err(format!(
                "PQ_KEY_EPOCH must be between 1 and {PQC_MAX_INSTANCE_KEYRING_KEYS}"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub static_dir: PathBuf,
    pub allow_private_scrape_urls: bool,
    pub fly_app_name: Option<String>,
    pub fly_region: Option<String>,
    pub cookie_secure: bool,
    pub deploy_repo_url: String,
    pub google_oauth: GoogleOAuthConfig,
    pub mail: MailConfig,
    pub legal: LegalConfig,
    pub pqc: PqcConfig,
}

impl AppConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| match env::var(key) {
            Ok(value) => Some(value),
            // Preserve malformed PQ settings as invalid input. Treating a non-UTF-8
            // key as unset could silently create an unencrypted data directory.
            Err(env::VarError::NotUnicode(value)) if key.starts_with("PQ_") => {
                Some(value.to_string_lossy().into_owned())
            }
            Err(_) => None,
        })
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let fly_app_name = non_empty(&get, "FLY_APP_NAME");
        let fly_region =
            non_empty(&get, "FLY_REGION").or_else(|| non_empty(&get, "PRIMARY_REGION"));
        let running_on_fly = fly_app_name.is_some();

        let host = non_empty(&get, "HOST").unwrap_or_else(|| {
            if running_on_fly {
                "0.0.0.0".to_owned()
            } else {
                "127.0.0.1".to_owned()
            }
        });
        let default_port = if running_on_fly { 8080 } else { 3000 };
        let port = non_empty(&get, "PORT")
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);

        let data_dir =
            PathBuf::from(non_empty(&get, "DATA_DIR").unwrap_or_else(|| "./data".to_owned()));
        let static_dir =
            PathBuf::from(non_empty(&get, "STATIC_DIR").unwrap_or_else(|| "./static".to_owned()));
        let allow_private_scrape_urls =
            parse_optional_bool(get("ALLOW_PRIVATE_SCRAPE_URLS")).unwrap_or(false);

        let explicit_redirect_uri = non_empty(&get, "GOOGLE_REDIRECT_URI");
        let redirect_uri = explicit_redirect_uri.clone().unwrap_or_else(|| {
            if let Some(ref app) = fly_app_name {
                format!("https://{app}.fly.dev/auth/google/callback")
            } else {
                DEFAULT_GOOGLE_REDIRECT_URI.to_owned()
            }
        });

        let google_oauth = GoogleOAuthConfig {
            auth_url: non_empty(&get, "GOOGLE_AUTH_URL")
                .unwrap_or_else(|| DEFAULT_GOOGLE_AUTH_URL.to_owned()),
            token_url: non_empty(&get, "GOOGLE_TOKEN_URL")
                .unwrap_or_else(|| DEFAULT_GOOGLE_TOKEN_URL.to_owned()),
            userinfo_url: non_empty(&get, "GOOGLE_USERINFO_URL")
                .unwrap_or_else(|| DEFAULT_GOOGLE_USERINFO_URL.to_owned()),
            client_id: get("GOOGLE_CLIENT_ID").unwrap_or_default(),
            client_secret: get("GOOGLE_CLIENT_SECRET").unwrap_or_default(),
            redirect_uri,
        };

        let cookie_secure = parse_optional_bool(get("COOKIE_SECURE"))
            .unwrap_or_else(|| running_on_fly || google_oauth.uses_https_redirect());

        let deploy_repo_url = sanitize_deploy_repo_url(get("DEPLOY_REPO_URL").as_deref());

        let allow_local_endpoint = allow_private_scrape_urls
            || parse_optional_bool(get("MAIL_ALLOW_LOCAL_ENDPOINT")).unwrap_or(false);

        let resend_api_key = non_empty(&get, "RESEND_API_KEY").filter(|k| is_valid_resend_api_key(k));

        let provider = match non_empty(&get, "MAIL_PROVIDER")
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("resend") => MailProviderKind::Resend,
            Some("disabled") => MailProviderKind::Disabled,
            _ => {
                if resend_api_key.is_some() {
                    MailProviderKind::Resend
                } else {
                    MailProviderKind::Disabled
                }
            }
        };

        let raw_mail_from = get("MAIL_FROM");
        let from_address = match raw_mail_from.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => sanitize_mail_from(raw),
            _ if provider == MailProviderKind::Resend => Some(DEFAULT_MAIL_FROM.to_owned()),
            _ => None,
        };

        let reply_to = get("MAIL_REPLY_TO")
            .as_deref()
            .and_then(sanitize_reply_to);

        let resend_api_base_url = sanitize_resend_base_url(
            get("RESEND_API_BASE_URL").as_deref(),
            allow_local_endpoint,
        );

        let app_public_url = resolve_app_public_url(
            get("APP_PUBLIC_URL").as_deref(),
            explicit_redirect_uri.as_deref(),
            fly_app_name.as_deref(),
            &host,
            port,
        );

        let mail = MailConfig {
            provider,
            resend_api_key,
            resend_api_base_url,
            from_address,
            reply_to,
            app_public_url,
            allow_local_endpoint,
        };

        let legal = LegalConfig {
            operator_name: sanitize_legal_text(
                get("LEGAL_OPERATOR_NAME").as_deref(),
                MAX_LEGAL_NAME_LEN,
            )
            .unwrap_or_else(|| DEFAULT_LEGAL_OPERATOR_NAME.to_owned()),
            operator_address: sanitize_legal_text(
                get("LEGAL_OPERATOR_ADDRESS").as_deref(),
                MAX_LEGAL_ADDRESS_LEN,
            )
            .unwrap_or_else(|| DEFAULT_LEGAL_OPERATOR_ADDRESS.to_owned()),
            contact_email: sanitize_legal_email(get("LEGAL_CONTACT_EMAIL").as_deref())
                .unwrap_or_else(|| DEFAULT_LEGAL_CONTACT_EMAIL.to_owned()),
            dpo_email: sanitize_legal_email(get("LEGAL_DPO_EMAIL").as_deref()),
            register_info: sanitize_legal_text(
                get("LEGAL_REGISTER_INFO").as_deref(),
                MAX_LEGAL_REGISTER_LEN,
            ),
            vat_id: sanitize_legal_text(get("LEGAL_VAT_ID").as_deref(), MAX_LEGAL_VAT_LEN),
            jurisdiction: sanitize_legal_text(
                get("LEGAL_JURISDICTION").as_deref(),
                MAX_LEGAL_JURISDICTION_LEN,
            )
            .unwrap_or_else(|| DEFAULT_LEGAL_JURISDICTION.to_owned()),
            privacy_policy_version: sanitize_legal_text(
                get("LEGAL_PRIVACY_POLICY_VERSION").as_deref(),
                MAX_POLICY_VERSION_LEN,
            )
            .unwrap_or_else(|| DEFAULT_PRIVACY_POLICY_VERSION.to_owned()),
        };

        let pqc = parse_pqc_config(&get);

        Self {
            host,
            port,
            data_dir,
            static_dir,
            allow_private_scrape_urls,
            fly_app_name,
            fly_region,
            cookie_secure,
            deploy_repo_url,
            google_oauth,
            mail,
            legal,
            pqc,
        }
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

fn parse_pqc_config(get: &impl Fn(&str) -> Option<String>) -> PqcConfig {
    let mut errors: Vec<String> = Vec::new();

    let raw_master = get("PQ_MASTER_KEY").map(Zeroizing::new);
    let master_key = match raw_master.as_deref() {
        Some(s) if !s.is_empty() => match parse_pqc_master_key(s) {
            Ok(key) => Some(key),
            Err(err) => {
                errors.push(format!("invalid PQ_MASTER_KEY: {err}"));
                None
            }
        },
        _ => None,
    };

    let raw_prev = get("PQ_PREVIOUS_MASTER_KEY").map(Zeroizing::new);
    let previous_master_key = match raw_prev.as_deref() {
        Some(s) if !s.is_empty() => match parse_pqc_master_key(s) {
            Ok(key) => Some(key),
            Err(err) => {
                errors.push(format!("invalid PQ_PREVIOUS_MASTER_KEY: {err}"));
                None
            }
        },
        _ => None,
    };

    let mode = match non_empty(get, "PQ_ENCRYPTION_MODE") {
        Some(raw) => match PqEncryptionMode::parse_strict(&raw) {
            Some(parsed) => parsed,
            None => {
                errors.push(
                    "unsupported PQ_ENCRYPTION_MODE, expected 'disabled', 'pq-hybrid', or 'pq-hybrid-strict'".to_owned(),
                );
                PqEncryptionMode::Disabled
            }
        },
        None => {
            if master_key.is_some() {
                PqEncryptionMode::PqHybrid
            } else {
                PqEncryptionMode::Disabled
            }
        }
    };

    let key_epoch = match non_empty(get, "PQ_KEY_EPOCH") {
        Some(raw) => match raw.parse::<u32>() {
            Ok(v) if v >= 1 && (v as usize) <= PQC_MAX_INSTANCE_KEYRING_KEYS => v,
            _ => {
                errors.push(format!(
                    "invalid PQ_KEY_EPOCH, expected integer 1..={PQC_MAX_INSTANCE_KEYRING_KEYS}"
                ));
                1
            }
        },
        None => 1,
    };

    let mut startup_flag = |name: &str, default| {
        let Some(raw) = non_empty(get, name) else {
            return default;
        };
        parse_optional_bool(Some(raw)).unwrap_or_else(|| {
            errors.push(format!("{name} must be true or false"));
            default
        })
    };
    // Strict restarts must not silently bless plaintext as authenticated records.
    let migrate_on_startup = startup_flag("PQ_MIGRATE_ON_STARTUP", mode == PqEncryptionMode::PqHybrid);
    let reencrypt_retired_on_startup = startup_flag("PQ_REENCRYPT_RETIRED_ON_STARTUP", false);

    if mode.is_enabled() && master_key.is_none() && errors.is_empty() {
        errors.push(format!(
            "PQ_ENCRYPTION_MODE={} requires a valid 32-byte PQ_MASTER_KEY",
            mode.as_str()
        ));
    }
    if previous_master_key.is_some() && master_key.is_none() && errors.is_empty() {
        errors.push("PQ_PREVIOUS_MASTER_KEY requires PQ_MASTER_KEY to be configured".to_owned());
    }

    PqcConfig {
        mode,
        master_key,
        previous_master_key,
        key_epoch,
        migrate_on_startup,
        reencrypt_retired_on_startup,
        config_error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
    }
}

/// Strictly decodes a 32-byte (256-bit) `PQ_MASTER_KEY` / `PQ_PREVIOUS_MASTER_KEY` from:
/// - 64-char hex (`[0-9a-fA-F]{64}`),
/// - 44-char canonical standard base64 (`[A-Za-z0-9+/]{43}=`), or
/// - 43-char canonical URL-safe unpadded base64 (`[A-Za-z0-9_-]{43}`).
///
/// Rejects whitespace, control chars, mixed alphabets, non-canonical trailing bits,
/// wrong decoded length, and degenerate all-equal-byte keys (e.g. all-zeros).
pub fn parse_pqc_master_key(raw: &str) -> Result<Zeroizing<[u8; PQC_MASTER_KEY_BYTES]>, String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("must contain strictly printable non-whitespace ASCII".to_owned());
    }

    let decoded: Zeroizing<Vec<u8>> = if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Zeroizing::new(Vec::with_capacity(PQC_MASTER_KEY_BYTES));
        let bytes = raw.as_bytes();
        for pair in bytes.as_chunks::<2>().0 {
            let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_owned())?;
            let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_owned())?;
            out.push((hi << 4) | lo);
        }
        out
    } else if raw.len() == 44
        && raw.ends_with('=')
        && raw[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        Zeroizing::new(
            BASE64_STD
                .decode(raw.as_bytes())
                .map_err(|_| "invalid canonical base64 encoding".to_owned())?,
        )
    } else if raw.len() == 43
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Zeroizing::new(
            BASE64_URL
                .decode(raw.as_bytes())
                .map_err(|_| "invalid canonical base64url encoding".to_owned())?,
        )
    } else {
        return Err(
            "expected 64-char hex, 44-char standard base64, or 43-char base64url (32 raw bytes)"
                .to_owned(),
        );
    };

    if decoded.len() != PQC_MASTER_KEY_BYTES {
        return Err(format!(
            "decoded key must be exactly {PQC_MASTER_KEY_BYTES} bytes"
        ));
    }

    let mut key = Zeroizing::new([0u8; PQC_MASTER_KEY_BYTES]);
    key.copy_from_slice(&decoded);

    // Reject degenerate all-zero or single-repeated-byte keys.
    let first = key[0];
    if key.iter().all(|&b| b == first) {
        return Err("master key must not be all-zero or a single repeated byte".to_owned());
    }

    Ok(key)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validates and normalizes the public repository URL used for Fly.io deployment links.
/// Only accepts clean `https://` URLs with a host and no credentials, query, or fragment;
/// falls back to `DEFAULT_DEPLOY_REPO_URL` otherwise.
pub fn sanitize_deploy_repo_url(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return DEFAULT_DEPLOY_REPO_URL.to_owned();
    };
    let normalized = candidate.trim_end_matches('/');
    match Url::parse(normalized) {
        Ok(parsed)
            if parsed.scheme() == "https"
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none() =>
        {
            normalized.to_owned()
        }
        _ => DEFAULT_DEPLOY_REPO_URL.to_owned(),
    }
}

/// Returns true if `raw` is a clean Resend API base URL:
/// - Always permits `https://` URLs with a valid host and no credentials, query, or fragment.
/// - Permits `http://127.0.0.1[:port]` and `http://localhost[:port]` ONLY when `allow_local` is true.
pub fn is_allowed_resend_base_url(raw: &str, allow_local: bool) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || contains_crlf(trimmed) {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    match parsed.scheme() {
        "https" => true,
        "http" if allow_local => matches!(host, "127.0.0.1" | "localhost"),
        _ => false,
    }
}

/// Validates and normalizes `RESEND_API_BASE_URL`, falling back to `DEFAULT_RESEND_API_BASE_URL`.
pub fn sanitize_resend_base_url(raw: Option<&str>, allow_local: bool) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return DEFAULT_RESEND_API_BASE_URL.to_owned();
    };
    let normalized = candidate.trim_end_matches('/');
    if is_allowed_resend_base_url(normalized, allow_local) {
        normalized.to_owned()
    } else {
        DEFAULT_RESEND_API_BASE_URL.to_owned()
    }
}

/// Validates a `From` header value (`email@domain.tld` or `Display Name <email@domain.tld>`).
/// Strictly rejects CR/LF and control characters to prevent header injection.
pub fn sanitize_mail_from(raw: &str) -> Option<String> {
    if contains_crlf(raw) || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 320 {
        return None;
    }
    if let (Some(open), Some(close)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if close <= open + 1 || close != trimmed.len() - 1 {
            return None;
        }
        let display = trimmed[..open].trim();
        if display.contains('<') || display.contains('>') {
            return None;
        }
        let inner_email = &trimmed[open + 1..close];
        let valid_email = validate_optional_email(Some(inner_email)).ok().flatten()?;
        if display.is_empty() {
            Some(valid_email)
        } else {
            Some(format!("{display} <{valid_email}>"))
        }
    } else {
        validate_optional_email(Some(trimmed)).ok().flatten()
    }
}

/// Validates an optional `Reply-To` email address, strictly rejecting CR/LF and control characters.
pub fn sanitize_reply_to(raw: &str) -> Option<String> {
    if contains_crlf(raw) || raw.chars().any(char::is_control) {
        return None;
    }
    validate_optional_email(Some(raw)).ok().flatten()
}

fn resolve_app_public_url(
    explicit_public_url: Option<&str>,
    explicit_redirect_uri: Option<&str>,
    fly_app_name: Option<&str>,
    host: &str,
    port: u16,
) -> String {
    if let Some(clean) = explicit_public_url.and_then(extract_clean_http_origin) {
        return clean;
    }
    if let Some(clean) = explicit_redirect_uri.and_then(extract_clean_http_origin) {
        return clean;
    }
    if let Some(app) = fly_app_name {
        return format!("https://{app}.fly.dev");
    }
    let display_host = if host == "0.0.0.0" { "127.0.0.1" } else { host };
    format!("http://{display_host}:{port}")
}

fn extract_clean_http_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || contains_crlf(trimmed) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Some(origin)
}

/// Validates that an API key is non-empty and contains strictly printable ASCII bytes
/// (rejecting CR/LF, NUL, other ASCII control characters, and non-ASCII bytes).
pub fn is_valid_resend_api_key(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii() && !b.is_ascii_control())
}

/// Sanitizes a single-line legal disclosure text field, rejecting CR/LF, control characters,
/// empty strings, and values exceeding `max_chars`.
pub fn sanitize_legal_text(raw: Option<&str>, max_chars: usize) -> Option<String> {
    let raw = raw?;
    if contains_crlf(raw) || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Sanitizes an optional legal contact/DPO email address, rejecting control characters and invalid emails.
pub fn sanitize_legal_email(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if contains_crlf(raw) || raw.chars().any(char::is_control) {
        return None;
    }
    validate_optional_email(Some(raw)).ok().flatten()
}

fn contains_crlf(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_optional_bool(value: Option<String>) -> Option<bool> {
    match value?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |key| map.get(key).map(|v| (*v).to_owned())
    }

    #[test]
    fn local_defaults_without_fly_env() {
        let cfg = AppConfig::from_lookup(lookup_from(&[]));
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 3000);
        assert_eq!(cfg.bind_addr(), "127.0.0.1:3000");
        assert_eq!(cfg.data_dir, PathBuf::from("./data"));
        assert_eq!(cfg.static_dir, PathBuf::from("./static"));
        assert!(!cfg.allow_private_scrape_urls);
        assert_eq!(cfg.fly_app_name, None);
        assert_eq!(cfg.fly_region, None);
        assert!(!cfg.cookie_secure);
        assert_eq!(cfg.deploy_repo_url, DEFAULT_DEPLOY_REPO_URL);
        assert_eq!(cfg.google_oauth.redirect_uri, DEFAULT_GOOGLE_REDIRECT_URI);
        assert_eq!(cfg.mail.provider, MailProviderKind::Disabled);
        assert_eq!(cfg.mail.resend_api_key, None);
        assert_eq!(cfg.mail.resend_api_base_url, DEFAULT_RESEND_API_BASE_URL);
        assert_eq!(cfg.mail.from_address, None);
        assert_eq!(cfg.mail.reply_to, None);
        assert_eq!(cfg.mail.app_public_url, "http://127.0.0.1:3000");
        assert!(!cfg.mail.is_resend_ready());
    }

    #[test]
    fn fly_app_name_enables_fly_auto_defaults() {
        let cfg = AppConfig::from_lookup(lookup_from(&[
            ("FLY_APP_NAME", "  my-gifts  "),
            ("PRIMARY_REGION", "ams"),
        ]));
        assert_eq!(cfg.fly_app_name.as_deref(), Some("my-gifts"));
        assert_eq!(cfg.fly_region.as_deref(), Some("ams"));
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.bind_addr(), "0.0.0.0:8080");
        assert_eq!(
            cfg.google_oauth.redirect_uri,
            "https://my-gifts.fly.dev/auth/google/callback"
        );
        assert!(cfg.cookie_secure);
        assert_eq!(cfg.mail.app_public_url, "https://my-gifts.fly.dev");
    }

    #[test]
    fn fly_region_takes_precedence_over_primary_region() {
        let cfg = AppConfig::from_lookup(lookup_from(&[
            ("FLY_APP_NAME", "my-gifts"),
            ("FLY_REGION", "cdg"),
            ("PRIMARY_REGION", "iad"),
        ]));
        assert_eq!(cfg.fly_region.as_deref(), Some("cdg"));
    }

    #[test]
    fn explicit_overrides_win_over_fly_defaults() {
        let cfg = AppConfig::from_lookup(lookup_from(&[
            ("FLY_APP_NAME", "my-gifts"),
            ("HOST", "127.0.0.1"),
            ("PORT", "9090"),
            ("DATA_DIR", "/data"),
            ("STATIC_DIR", "/app/static"),
            (
                "GOOGLE_REDIRECT_URI",
                "https://gifts.example.com/auth/google/callback",
            ),
            ("COOKIE_SECURE", "false"),
            ("DEPLOY_REPO_URL", " https://github.com/acme/gifts/// "),
            ("ALLOW_PRIVATE_SCRAPE_URLS", "yes"),
        ]));
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.data_dir, PathBuf::from("/data"));
        assert_eq!(cfg.static_dir, PathBuf::from("/app/static"));
        assert_eq!(
            cfg.google_oauth.redirect_uri,
            "https://gifts.example.com/auth/google/callback"
        );
        assert!(!cfg.cookie_secure);
        assert_eq!(cfg.deploy_repo_url, "https://github.com/acme/gifts");
        assert!(cfg.allow_private_scrape_urls);
        assert_eq!(cfg.mail.app_public_url, "https://gifts.example.com");
    }

    #[test]
    fn cookie_secure_inferred_from_https_redirect_and_explicit_true() {
        let cfg_https = AppConfig::from_lookup(lookup_from(&[(
            "GOOGLE_REDIRECT_URI",
            "https://gifts.example.com/auth/google/callback",
        )]));
        assert!(cfg_https.cookie_secure);

        let cfg_explicit_true = AppConfig::from_lookup(lookup_from(&[("COOKIE_SECURE", "1")]));
        assert!(cfg_explicit_true.cookie_secure);

        let cfg_explicit_zero = AppConfig::from_lookup(lookup_from(&[
            ("FLY_APP_NAME", "my-gifts"),
            ("COOKIE_SECURE", "0"),
        ]));
        assert!(!cfg_explicit_zero.cookie_secure);
    }

    #[test]
    fn deploy_repo_url_rejects_non_https_and_falls_back_to_default() {
        let cfg_http = AppConfig::from_lookup(lookup_from(&[(
            "DEPLOY_REPO_URL",
            "http://github.com/acme/gifts",
        )]));
        assert_eq!(cfg_http.deploy_repo_url, DEFAULT_DEPLOY_REPO_URL);

        let cfg_js = AppConfig::from_lookup(lookup_from(&[(
            "DEPLOY_REPO_URL",
            "javascript:alert(1)",
        )]));
        assert_eq!(cfg_js.deploy_repo_url, DEFAULT_DEPLOY_REPO_URL);

        let cfg_blank_fly = AppConfig::from_lookup(lookup_from(&[("FLY_APP_NAME", "   ")]));
        assert_eq!(cfg_blank_fly.fly_app_name, None);
        assert_eq!(cfg_blank_fly.host, "127.0.0.1");
        assert_eq!(cfg_blank_fly.port, 3000);
    }

    #[test]
    fn mail_auto_detects_resend_when_api_key_set_and_respects_explicit_disabled() {
        let cfg_auto = AppConfig::from_lookup(lookup_from(&[(
            "RESEND_API_KEY",
            "fake-test-resend-key-12345",
        )]));
        assert_eq!(cfg_auto.mail.provider, MailProviderKind::Resend);
        assert_eq!(
            cfg_auto.mail.from_address.as_deref(),
            Some(DEFAULT_MAIL_FROM)
        );
        assert!(cfg_auto.mail.is_resend_ready());

        // Explicit disabled overrides auto-detection even when RESEND_API_KEY is present
        let cfg_disabled = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-12345"),
            ("MAIL_PROVIDER", "disabled"),
        ]));
        assert_eq!(cfg_disabled.mail.provider, MailProviderKind::Disabled);
        assert_eq!(cfg_disabled.mail.from_address, None);
        assert!(!cfg_disabled.mail.is_resend_ready());
    }

    #[test]
    fn mail_local_endpoint_requires_explicit_allow_flag() {
        // Blocked by default (falls back to official Resend HTTPS URL)
        let cfg_prod = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-001"),
            ("RESEND_API_BASE_URL", "http://127.0.0.1:4555"),
        ]));
        assert_eq!(
            cfg_prod.mail.resend_api_base_url,
            DEFAULT_RESEND_API_BASE_URL
        );

        // Allowed when MAIL_ALLOW_LOCAL_ENDPOINT=true
        let cfg_local_flag = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-001"),
            ("RESEND_API_BASE_URL", "http://127.0.0.1:4555/"),
            ("MAIL_ALLOW_LOCAL_ENDPOINT", "true"),
        ]));
        assert_eq!(
            cfg_local_flag.mail.resend_api_base_url,
            "http://127.0.0.1:4555"
        );

        // Allowed when ALLOW_PRIVATE_SCRAPE_URLS=true (localhost)
        let cfg_scrape_flag = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-001"),
            ("RESEND_API_BASE_URL", "http://localhost:4555"),
            ("ALLOW_PRIVATE_SCRAPE_URLS", "true"),
        ]));
        assert_eq!(
            cfg_scrape_flag.mail.resend_api_base_url,
            "http://localhost:4555"
        );

        // Non-localhost HTTP is STILL rejected even with allow_local=true
        let cfg_non_local = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-001"),
            ("RESEND_API_BASE_URL", "http://169.254.169.254"),
            ("MAIL_ALLOW_LOCAL_ENDPOINT", "true"),
        ]));
        assert_eq!(
            cfg_non_local.mail.resend_api_base_url,
            DEFAULT_RESEND_API_BASE_URL
        );

        // Custom HTTPS endpoint is always allowed
        let cfg_https = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-test-resend-key-001"),
            ("RESEND_API_BASE_URL", "https://eu.api.resend.com/"),
        ]));
        assert_eq!(
            cfg_https.mail.resend_api_base_url,
            "https://eu.api.resend.com"
        );
    }

    #[test]
    fn mail_rejects_crlf_in_from_reply_to_and_api_key_and_redacts_debug() {
        let cfg_crlf = AppConfig::from_lookup(lookup_from(&[
            ("MAIL_PROVIDER", "resend"),
            ("RESEND_API_KEY", "fake-secret-key-do-not-leak"),
            ("MAIL_FROM", "Gifts <ok@example.com>\r\nBcc: evil@x.com"),
            ("MAIL_REPLY_TO", "reply@example.com\nX-Evil: 1"),
            ("APP_PUBLIC_URL", "https://gifts.example.org/some/path?x=1"),
        ]));
        assert_eq!(cfg_crlf.mail.from_address, None);
        assert_eq!(cfg_crlf.mail.reply_to, None);
        assert_eq!(cfg_crlf.mail.app_public_url, "https://gifts.example.org");
        assert!(!cfg_crlf.mail.is_resend_ready());

        // Debug representation MUST redact RESEND_API_KEY
        let debug_str = format!("{cfg_crlf:?}");
        assert!(!debug_str.contains("fake-secret-key-do-not-leak"));
        assert!(debug_str.contains("[REDACTED]"));

        // Control chars and non-ASCII bytes in RESEND_API_KEY are strictly rejected
        let cfg_ctrl_key = AppConfig::from_lookup(lookup_from(&[(
            "RESEND_API_KEY",
            "fake-key\x00bad",
        )]));
        assert_eq!(cfg_ctrl_key.mail.resend_api_key, None);
        assert!(!cfg_ctrl_key.mail.is_resend_ready());

        let cfg_non_ascii_key = AppConfig::from_lookup(lookup_from(&[(
            "RESEND_API_KEY",
            "fake-key-é-unicode",
        )]));
        assert_eq!(cfg_non_ascii_key.mail.resend_api_key, None);
        assert!(!cfg_non_ascii_key.mail.is_resend_ready());

        // Valid custom MAIL_FROM and MAIL_REPLY_TO
        let cfg_valid = AppConfig::from_lookup(lookup_from(&[
            ("RESEND_API_KEY", "fake-valid-test-key-002"),
            ("MAIL_FROM", "My Circle <Gifts@Example.COM>"),
            ("MAIL_REPLY_TO", "Help@Example.COM"),
        ]));
        assert_eq!(
            cfg_valid.mail.from_address.as_deref(),
            Some("My Circle <gifts@example.com>")
        );
        assert_eq!(cfg_valid.mail.reply_to.as_deref(), Some("help@example.com"));
        assert!(cfg_valid.mail.is_resend_ready());
    }

    #[test]
    fn legal_config_defaults_and_env_overrides() {
        let defaults = AppConfig::from_lookup(lookup_from(&[]));
        assert_eq!(defaults.legal, LegalConfig::default());
        assert_eq!(defaults.legal.operator_name, DEFAULT_LEGAL_OPERATOR_NAME);
        assert_eq!(
            defaults.legal.operator_address,
            DEFAULT_LEGAL_OPERATOR_ADDRESS
        );
        assert_eq!(defaults.legal.contact_email, DEFAULT_LEGAL_CONTACT_EMAIL);
        assert_eq!(defaults.legal.dpo_email, None);
        assert_eq!(defaults.legal.register_info, None);
        assert_eq!(defaults.legal.vat_id, None);
        assert_eq!(defaults.legal.jurisdiction, DEFAULT_LEGAL_JURISDICTION);
        assert_eq!(
            defaults.legal.privacy_policy_version,
            DEFAULT_PRIVACY_POLICY_VERSION
        );
        assert!(!defaults.legal.is_configured());

        let custom = AppConfig::from_lookup(lookup_from(&[
            ("LEGAL_OPERATOR_NAME", "  Acme Gifts GmbH  "),
            ("LEGAL_OPERATOR_ADDRESS", "Hauptstrasse 42, 10115 Berlin"),
            ("LEGAL_CONTACT_EMAIL", "Privacy@Acme.DE"),
            ("LEGAL_DPO_EMAIL", "DPO@Acme.DE"),
            ("LEGAL_REGISTER_INFO", "Amtsgericht Charlottenburg HRB 12345"),
            ("LEGAL_VAT_ID", "DE123456789"),
            ("LEGAL_JURISDICTION", "Germany (DDG, DSGVO)"),
            ("LEGAL_PRIVACY_POLICY_VERSION", "2026-12-15"),
        ]));
        assert!(custom.legal.is_configured());
        assert_eq!(custom.legal.operator_name, "Acme Gifts GmbH");
        assert_eq!(
            custom.legal.operator_address,
            "Hauptstrasse 42, 10115 Berlin"
        );
        assert_eq!(custom.legal.contact_email, "privacy@acme.de");
        assert_eq!(custom.legal.dpo_email.as_deref(), Some("dpo@acme.de"));
        assert_eq!(
            custom.legal.register_info.as_deref(),
            Some("Amtsgericht Charlottenburg HRB 12345")
        );
        assert_eq!(custom.legal.vat_id.as_deref(), Some("DE123456789"));
        assert_eq!(custom.legal.jurisdiction, "Germany (DDG, DSGVO)");
        assert_eq!(custom.legal.privacy_policy_version, "2026-12-15");
    }

    #[test]
    fn legal_config_rejects_invalid_emails_and_control_chars() {
        let cfg = AppConfig::from_lookup(lookup_from(&[
            ("LEGAL_OPERATOR_NAME", "Bad\r\nOperator"),
            ("LEGAL_OPERATOR_ADDRESS", "Line1\nLine2"),
            ("LEGAL_CONTACT_EMAIL", "not-an-email"),
            ("LEGAL_DPO_EMAIL", "dpo@evil.com\r\nInjected"),
            ("LEGAL_REGISTER_INFO", "Reg\x00Bad"),
            ("LEGAL_VAT_ID", "   "),
            ("LEGAL_PRIVACY_POLICY_VERSION", "v1\n2"),
        ]));
        assert_eq!(cfg.legal.operator_name, DEFAULT_LEGAL_OPERATOR_NAME);
        assert_eq!(cfg.legal.operator_address, DEFAULT_LEGAL_OPERATOR_ADDRESS);
        assert_eq!(cfg.legal.contact_email, DEFAULT_LEGAL_CONTACT_EMAIL);
        assert_eq!(cfg.legal.dpo_email, None);
        assert_eq!(cfg.legal.register_info, None);
        assert_eq!(cfg.legal.vat_id, None);
        assert_eq!(
            cfg.legal.privacy_policy_version,
            DEFAULT_PRIVACY_POLICY_VERSION
        );
        assert!(!cfg.legal.is_configured());

        // Missing postal address MUST still report is_configured() == false (DDG §5 / LSSI-CE / LCEN)
        let missing_address = AppConfig::from_lookup(lookup_from(&[
            ("LEGAL_OPERATOR_NAME", "Acme Gifts GmbH"),
            ("LEGAL_CONTACT_EMAIL", "privacy@acme.de"),
        ]));
        assert!(!missing_address.legal.is_configured());
    }

    #[test]
    fn pqc_config_parses_hex_b64_b64url_and_redacts_debug() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cfg = AppConfig::from_lookup(lookup_from(&[("PQ_MASTER_KEY", hex_key)]));
        assert!(cfg.pqc.validate().is_ok());
        assert_eq!(cfg.pqc.mode, PqEncryptionMode::PqHybrid);
        assert!(cfg.pqc.master_key.is_some());
        let dbg = format!("{:?}", cfg.pqc);
        assert!(!dbg.contains(hex_key));
        assert!(dbg.contains("[REDACTED]"));

        let cfg_strict = AppConfig::from_lookup(lookup_from(&[
            ("PQ_MASTER_KEY", hex_key),
            ("PQ_ENCRYPTION_MODE", "pq-hybrid-strict"),
        ]));
        assert!(cfg_strict.pqc.validate().is_ok());
        assert_eq!(cfg_strict.pqc.mode, PqEncryptionMode::PqHybridStrict);
        assert!(!cfg_strict.pqc.migrate_on_startup);
        assert!(cfg.pqc.migrate_on_startup);
        let explicit = AppConfig::from_lookup(lookup_from(&[
            ("PQ_MASTER_KEY", hex_key),
            ("PQ_ENCRYPTION_MODE", "pq-hybrid-strict"),
            ("PQ_MIGRATE_ON_STARTUP", "true"),
        ]));
        assert!(explicit.pqc.migrate_on_startup);

        // Standard padded base64 (44 chars) and unpadded base64url (43 chars)
        let raw_bytes: Vec<u8> = (10u8..42u8).collect();
        let std_b64 = BASE64_STD.encode(&raw_bytes);
        let url_b64 = BASE64_URL.encode(&raw_bytes);
        let cfg_b64 = AppConfig::from_lookup(lookup_from(&[
            ("PQ_MASTER_KEY", &std_b64),
            ("PQ_PREVIOUS_MASTER_KEY", &url_b64),
            ("PQ_ENCRYPTION_MODE", "pq-hybrid"),
            ("PQ_KEY_EPOCH", "3"),
        ]));
        assert!(cfg_b64.pqc.validate().is_ok());
        assert_eq!(cfg_b64.pqc.mode, PqEncryptionMode::PqHybrid);
        assert_eq!(cfg_b64.pqc.key_epoch, 3);
        assert_eq!(
            cfg_b64.pqc.master_key.as_ref().unwrap().as_slice(),
            raw_bytes.as_slice()
        );
        assert_eq!(
            cfg_b64.pqc.previous_master_key.as_ref().unwrap().as_slice(),
            raw_bytes.as_slice()
        );
    }

    #[test]
    fn pqc_settings_reject_invalid_or_ineffective_migration_and_rotation() {
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for name in [
            "PQ_MIGRATE_ON_STARTUP",
            "PQ_REENCRYPT_RETIRED_ON_STARTUP",
            "PQ_ENCRYPTION_MODE",
            "PQ_KEY_EPOCH",
        ] {
            let config = AppConfig::from_lookup(lookup_from(&[("PQ_MASTER_KEY", key), (name, key)]));
            let error = config.pqc.validate().unwrap_err();
            assert!(error.contains(name));
            assert!(!error.contains(key));
        }

        for settings in [
            vec![("PQ_KEY_EPOCH", "2")],
            vec![
                ("PQ_MASTER_KEY", key),
                ("PQ_ENCRYPTION_MODE", "disabled"),
                ("PQ_PREVIOUS_MASTER_KEY", key),
            ],
            vec![
                ("PQ_MASTER_KEY", key),
                ("PQ_MIGRATE_ON_STARTUP", "false"),
                ("PQ_REENCRYPT_RETIRED_ON_STARTUP", "true"),
            ],
        ] {
            let cfg = AppConfig::from_lookup(lookup_from(&settings));
            assert!(cfg.pqc.validate().is_err());
        }

        let enabled = AppConfig::from_lookup(lookup_from(&[
            ("PQ_MASTER_KEY", key),
            ("PQ_REENCRYPT_RETIRED_ON_STARTUP", "true"),
        ]));
        assert!(enabled.pqc.validate().is_ok());
        assert!(enabled.pqc.migrate_on_startup);
        assert!(enabled.pqc.reencrypt_retired_on_startup);
    }

    #[test]
    fn pqc_config_fails_closed_on_invalid_keys_modes_and_epochs() {
        // Default disabled without PQ_MASTER_KEY
        let default_cfg = AppConfig::from_lookup(lookup_from(&[]));
        assert!(default_cfg.pqc.validate().is_ok());
        assert_eq!(default_cfg.pqc.mode, PqEncryptionMode::Disabled);

        // Strict/hybrid without key fails closed
        let no_key =
            AppConfig::from_lookup(lookup_from(&[("PQ_ENCRYPTION_MODE", "pq-hybrid-strict")]));
        assert!(no_key.pqc.validate().is_err());

        // Unknown mode fails closed
        let bad_mode = AppConfig::from_lookup(lookup_from(&[("PQ_ENCRYPTION_MODE", "quantum-magic")]));
        assert!(bad_mode.pqc.validate().is_err());

        // Degenerate all-zero, repeated-byte, padded-whitespace, and short keys fail closed
        for bad_key in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ",
            "deadbeef",
        ] {
            let cfg = AppConfig::from_lookup(lookup_from(&[("PQ_MASTER_KEY", bad_key)]));
            assert!(
                cfg.pqc.validate().is_err(),
                "expected bad PQ_MASTER_KEY to fail closed: {bad_key}"
            );
        }

        // Epoch bounds: 0 or > 64 rejected
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for bad_epoch in ["0", "65", "abc"] {
            let cfg = AppConfig::from_lookup(lookup_from(&[
                ("PQ_MASTER_KEY", hex_key),
                ("PQ_KEY_EPOCH", bad_epoch),
            ]));
            assert!(cfg.pqc.validate().is_err());
        }
    }
}
