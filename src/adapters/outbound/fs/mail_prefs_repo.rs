use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path,
    read_json_with_cipher,
};
use crate::application::ports::{MailPreferencesRepository, StorageCipher};
use crate::domain::entities::MailPreferences;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::pqc::KeyScope;

/// File repository for per-user email notification preferences (`KeyScope::Instance`).
/// Stores each user's settings at `<data_dir>/mail_prefs/<user_id>.json`.
pub struct FileMailPreferencesRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: Arc<RwLock<()>>,
}

impl FileMailPreferencesRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("mail_prefs");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: Arc::default(),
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
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        tokio::task::spawn_blocking(move || {
            read_json_with_cipher::<MailPreferences>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, prefs: &MailPreferences) -> Result<(), DomainError> {
        if !prefs.user_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid user identifier".to_owned(),
            ));
        }
        // A cancelled request must not let a later preference read or erasure
        // overtake an in-flight rename.
        let guard = self.lock.clone().write_owned().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, prefs.user_id.as_str())?;
        let cloned = prefs.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            atomic_write_json_with_cipher(
                &data_dir,
                &path,
                &cloned,
                cipher.as_ref(),
                &KeyScope::Instance,
            )
        })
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
