use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use sha2::{Digest, Sha256};

use crate::application::ports::{
    Clock, IdGenerator, OAuthGateway, OAuthStateRepository, SessionRepository, UserRepository,
};
use crate::domain::entities::{OAuthPendingState, Session, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::SessionId;

const OAUTH_STATE_TTL_MINUTES: i64 = 10;
const SESSION_TTL_DAYS: i64 = 14;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStartResult {
    pub authorization_url: String,
    pub state: String,
}

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    oauth_states: Arc<dyn OAuthStateRepository>,
    oauth_gateway: Arc<dyn OAuthGateway>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
}

impl AuthService {
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        oauth_states: Arc<dyn OAuthStateRepository>,
        oauth_gateway: Arc<dyn OAuthGateway>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            users,
            sessions,
            oauth_states,
            oauth_gateway,
            id_gen,
            clock,
        }
    }

    /// Starts the Google OAuth 2.0 Authorization Code + PKCE (S256) flow.
    pub async fn begin_google_login(&self) -> Result<OAuthStartResult, DomainError> {
        let state = self.id_gen.next_secret_token();
        let code_verifier = self.id_gen.next_secret_token();
        let code_challenge = compute_pkce_s256_challenge(&code_verifier);
        let now = self.clock.now();

        let pending = OAuthPendingState {
            state: state.clone(),
            code_verifier,
            expires_at: now + Duration::minutes(OAUTH_STATE_TTL_MINUTES),
        };
        self.oauth_states.save(&pending).await?;

        let authorization_url = self
            .oauth_gateway
            .build_authorization_url(&state, &code_challenge)?;

        Ok(OAuthStartResult {
            authorization_url,
            state,
        })
    }

    /// Completes the Google OAuth 2.0 callback: verifies CSRF state, consumes PKCE verifier,
    /// exchanges authorization code, upserts the user, and creates an authenticated session.
    pub async fn complete_google_callback(
        &self,
        code: &str,
        state: &str,
        cookie_state: &str,
    ) -> Result<(User, Session), DomainError> {
        if code.trim().is_empty() || state.trim().is_empty() || cookie_state.trim().is_empty() {
            return Err(DomainError::ValidationError(
                "missing OAuth callback code or state".to_owned(),
            ));
        }

        if !constant_time_eq(state.as_bytes(), cookie_state.as_bytes()) {
            return Err(DomainError::Unauthorized);
        }

        let pending = self
            .oauth_states
            .take(state)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        let now = self.clock.now();
        if pending.is_expired(now) {
            return Err(DomainError::Unauthorized);
        }

        let profile = self
            .oauth_gateway
            .exchange_code(code, &pending.code_verifier)
            .await?;

        let user = self
            .users
            .upsert_by_google_sub(&profile, self.id_gen.next_user_id(), now)
            .await?;

        let session = Session {
            id: self.id_gen.next_session_id(),
            user_id: user.id.clone(),
            created_at: now,
            expires_at: now + Duration::days(SESSION_TTL_DAYS),
        };
        self.sessions.save(&session).await?;

        Ok((user, session))
    }

    pub async fn get_authenticated_user(&self, session_id: &SessionId) -> Result<User, DomainError> {
        if !session_id.is_valid() {
            return Err(DomainError::Unauthorized);
        }

        let session = self
            .sessions
            .find_by_id(session_id)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        if session.is_expired(self.clock.now()) {
            let _ = self.sessions.delete(session_id).await;
            return Err(DomainError::Unauthorized);
        }

        self.users
            .find_by_id(&session.user_id)
            .await?
            .ok_or(DomainError::Unauthorized)
    }

    pub async fn logout(&self, session_id: &SessionId) -> Result<(), DomainError> {
        if !session_id.is_valid() {
            return Ok(());
        }
        self.sessions.delete(session_id).await
    }

    /// Prunes expired session files from persistent storage to bound disk usage.
    pub async fn prune_expired_sessions(&self) -> Result<usize, DomainError> {
        self.sessions.prune_expired(self.clock.now()).await
    }
}

pub fn compute_pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
