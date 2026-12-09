use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::application::ports::OAuthGateway;
use crate::domain::entities::OAuthUserProfile;
use crate::domain::errors::DomainError;

pub const DEFAULT_GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
pub const DEFAULT_GOOGLE_REDIRECT_URI: &str = "http://127.0.0.1:3000/auth/google/callback";

#[derive(Debug, Clone)]
pub struct GoogleOAuthConfig {
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

impl GoogleOAuthConfig {
    pub fn uses_https_redirect(&self) -> bool {
        self.redirect_uri.starts_with("https://")
    }
}

pub struct GoogleOAuthGateway {
    config: GoogleOAuthConfig,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct UserInfoResponse {
    sub: String,
    email: Option<String>,
    name: Option<String>,
    picture: Option<String>,
}

impl GoogleOAuthGateway {
    pub fn new(config: GoogleOAuthConfig) -> Result<Self, DomainError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| {
                DomainError::ExternalServiceError(format!("failed to initialize HTTP client: {e}"))
            })?;

        Ok(Self { config, http })
    }
}

#[async_trait]
impl OAuthGateway for GoogleOAuthGateway {
    fn build_authorization_url(
        &self,
        state: &str,
        code_challenge: &str,
    ) -> Result<String, DomainError> {
        if self.config.client_id.trim().is_empty() {
            return Err(DomainError::ExternalServiceError(
                "GOOGLE_CLIENT_ID is not configured".to_owned(),
            ));
        }

        let mut url = Url::parse(&self.config.auth_url).map_err(|e| {
            DomainError::ExternalServiceError(format!("invalid GOOGLE_AUTH_URL: {e}"))
        })?;

        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid email profile")
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("access_type", "online")
            .append_pair("prompt", "select_account");

        Ok(url.into())
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<OAuthUserProfile, DomainError> {
        if self.config.client_id.trim().is_empty() || self.config.client_secret.trim().is_empty() {
            return Err(DomainError::ExternalServiceError(
                "Google OAuth client credentials are not configured".to_owned(),
            ));
        }

        let token_res = self
            .http
            .post(&self.config.token_url)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.config.redirect_uri.as_str()),
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.as_str()),
                ("code_verifier", code_verifier),
            ])
            .send()
            .await
            .map_err(|e| {
                DomainError::ExternalServiceError(format!("OAuth token request failed: {e}"))
            })?;

        if !token_res.status().is_success() {
            let status = token_res.status();
            let body = token_res.text().await.unwrap_or_default();
            return Err(DomainError::ExternalServiceError(format!(
                "OAuth token exchange failed ({status}): {body}"
            )));
        }

        let token_body: TokenResponse = token_res.json().await.map_err(|e| {
            DomainError::ExternalServiceError(format!("invalid OAuth token response: {e}"))
        })?;

        let userinfo_res = self
            .http
            .get(&self.config.userinfo_url)
            .bearer_auth(&token_body.access_token)
            .send()
            .await
            .map_err(|e| {
                DomainError::ExternalServiceError(format!("OAuth userinfo request failed: {e}"))
            })?;

        if !userinfo_res.status().is_success() {
            let status = userinfo_res.status();
            let body = userinfo_res.text().await.unwrap_or_default();
            return Err(DomainError::ExternalServiceError(format!(
                "OAuth userinfo fetch failed ({status}): {body}"
            )));
        }

        let info: UserInfoResponse = userinfo_res.json().await.map_err(|e| {
            DomainError::ExternalServiceError(format!("invalid OAuth userinfo response: {e}"))
        })?;

        if info.sub.trim().is_empty() {
            return Err(DomainError::ExternalServiceError(
                "OAuth userinfo missing 'sub' claim".to_owned(),
            ));
        }

        let email = info
            .email
            .map(|e| e.trim().to_owned())
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| format!("{}@users.local", info.sub));

        let name = info
            .name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| email.clone());

        let avatar_url = info
            .picture
            .map(|p| p.trim().to_owned())
            .filter(|p| p.starts_with("http://") || p.starts_with("https://"));

        Ok(OAuthUserProfile {
            google_sub: info.sub,
            email,
            name,
            avatar_url,
        })
    }
}
