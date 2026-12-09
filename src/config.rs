use std::env;
use std::path::PathBuf;

use crate::adapters::outbound::oauth::google::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_REDIRECT_URI, DEFAULT_GOOGLE_TOKEN_URL,
    DEFAULT_GOOGLE_USERINFO_URL, GoogleOAuthConfig,
};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub static_dir: PathBuf,
    pub allow_private_scrape_urls: bool,
    pub google_oauth: GoogleOAuthConfig,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
        let port = env::var("PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(3000);
        let data_dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "./data".to_owned()));
        let static_dir =
            PathBuf::from(env::var("STATIC_DIR").unwrap_or_else(|_| "./static".to_owned()));
        let allow_private_scrape_urls = env::var("ALLOW_PRIVATE_SCRAPE_URLS")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let google_oauth = GoogleOAuthConfig {
            auth_url: env::var("GOOGLE_AUTH_URL")
                .unwrap_or_else(|_| DEFAULT_GOOGLE_AUTH_URL.to_owned()),
            token_url: env::var("GOOGLE_TOKEN_URL")
                .unwrap_or_else(|_| DEFAULT_GOOGLE_TOKEN_URL.to_owned()),
            userinfo_url: env::var("GOOGLE_USERINFO_URL")
                .unwrap_or_else(|_| DEFAULT_GOOGLE_USERINFO_URL.to_owned()),
            client_id: env::var("GOOGLE_CLIENT_ID").unwrap_or_default(),
            client_secret: env::var("GOOGLE_CLIENT_SECRET").unwrap_or_default(),
            redirect_uri: env::var("GOOGLE_REDIRECT_URI")
                .unwrap_or_else(|_| DEFAULT_GOOGLE_REDIRECT_URI.to_owned()),
        };

        Self {
            host,
            port,
            data_dir,
            static_dir,
            allow_private_scrape_urls,
            google_oauth,
        }
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}
