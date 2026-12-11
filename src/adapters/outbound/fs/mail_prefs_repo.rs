use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::MailPreferencesRepository;
use crate::domain::entities::MailPreferences;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;

/// Plain-file JSON repository for per-user email notification preferences.
/// Stores each user's settings at `<data_dir>/mail_prefs/<user_id>.json`.
pub struct FileMailPreferencesRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileMailPreferencesRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("mail_prefs");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl MailPreferencesRepository for FileMailPreferencesRepository {
    async fn find(&self, user_id: &UserId) -> Result<Option<MailPreferences>, DomainError> {
        if !user_id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<MailPreferences>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, prefs: &MailPreferences) -> Result<(), DomainError> {
        if !prefs.user_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid user identifier".to_owned(),
            ));
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, prefs.user_id.as_str())?;
        let cloned = prefs.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, user_id: &UserId) -> Result<(), DomainError> {
        if !user_id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
