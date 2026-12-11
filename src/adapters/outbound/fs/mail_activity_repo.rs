use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path,
    read_json_with_cipher,
};
use crate::application::ports::{MailActivityRepository, StorageCipher};
use crate::domain::entities::MailActivityRecord;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::pqc::KeyScope;

/// Bounded per-user activity log cap to protect small persistent volumes.
pub const MAX_MAIL_ACTIVITY_PER_USER: usize = 100;

/// File repository storing each user's owned email activity as a newest-first
/// bounded ring buffer (`MAX_MAIL_ACTIVITY_PER_USER`) at `<data_dir>/mail_logs/<user_id>.json`
/// (`KeyScope::Instance`).
pub struct FileMailActivityRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: Mutex<()>,
}

impl FileMailActivityRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("mail_logs");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: Mutex::new(()),
        })
    }
}

#[async_trait]
impl MailActivityRepository for FileMailActivityRepository {
    async fn append(&self, record: &MailActivityRecord) -> Result<(), DomainError> {
        if !record.owner_user_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid user identifier".to_owned(),
            ));
        }
        let _guard = self.lock.lock().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, record.owner_user_id.as_str())?;
        let new_record = record.clone();

        tokio::task::spawn_blocking(move || {
            let mut entries = read_json_with_cipher::<Vec<MailActivityRecord>>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?
            .unwrap_or_default();
            entries.insert(0, new_record);
            if entries.len() > MAX_MAIL_ACTIVITY_PER_USER {
                entries.truncate(MAX_MAIL_ACTIVITY_PER_USER);
            }
            atomic_write_json_with_cipher(
                &data_dir,
                &path,
                &entries,
                cipher.as_ref(),
                &KeyScope::Instance,
            )
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> Result<Vec<MailActivityRecord>, DomainError> {
        if !user_id.is_valid() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.lock().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        let capped = limit.clamp(1, MAX_MAIL_ACTIVITY_PER_USER);

        tokio::task::spawn_blocking(move || {
            let mut entries = read_json_with_cipher::<Vec<MailActivityRecord>>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?
            .unwrap_or_default();
            if entries.len() > capped {
                entries.truncate(capped);
            }
            Ok(entries)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_user(&self, user_id: &UserId) -> Result<(), DomainError> {
        if !user_id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.lock().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
