use std::env;
use std::path::PathBuf;

use url::Url;

use crate::adapters::outbound::oauth::google::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_REDIRECT_URI, DEFAULT_GOOGLE_TOKEN_URL,
    DEFAULT_GOOGLE_USERINFO_URL, GoogleOAuthConfig,
};

pub const DEFAULT_DEPLOY_REPO_URL: &str = "https://github.com/jmcarbo/apresentforall";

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
}

impl AppConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| env::var(key).ok())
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

        let redirect_uri = non_empty(&get, "GOOGLE_REDIRECT_URI").unwrap_or_else(|| {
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
        }
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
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
            ("GOOGLE_REDIRECT_URI", "https://gifts.example.com/auth/google/callback"),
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
    }

    #[test]
    fn cookie_secure_inferred_from_https_redirect_and_explicit_true() {
        let cfg_https = AppConfig::from_lookup(lookup_from(&[(
            "GOOGLE_REDIRECT_URI",
            "https://gifts.example.com/auth/google/callback",
        )]));
        assert!(cfg_https.cookie_secure);

        let cfg_explicit_true =
            AppConfig::from_lookup(lookup_from(&[("COOKIE_SECURE", "1")]));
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
}
