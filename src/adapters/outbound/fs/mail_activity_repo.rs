use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::MailActivityRepository;
use crate::domain::entities::MailActivityRecord;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;

/// Bounded per-user activity log cap to protect small persistent volumes.
pub const MAX_MAIL_ACTIVITY_PER_USER: usize = 100;

/// Plain-file JSON repository storing each user's owned email activity as a newest-first
/// bounded ring buffer (`MAX_MAIL_ACTIVITY_PER_USER`) at `<data_dir>/mail_logs/<user_id>.json`.
pub struct FileMailActivityRepository {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl FileMailActivityRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("mail_logs");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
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
        let path = entity_file_path(&self.dir, record.owner_user_id.as_str())?;
        let new_record = record.clone();

        tokio::task::spawn_blocking(move || {
            let mut entries = read_json::<Vec<MailActivityRecord>>(&path)?.unwrap_or_default();
            entries.insert(0, new_record);
            if entries.len() > MAX_MAIL_ACTIVITY_PER_USER {
                entries.truncate(MAX_MAIL_ACTIVITY_PER_USER);
            }
            atomic_write_json(&path, &entries)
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
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        let capped = limit.clamp(1, MAX_MAIL_ACTIVITY_PER_USER);

        tokio::task::spawn_blocking(move || {
            let mut entries = read_json::<Vec<MailActivityRecord>>(&path)?.unwrap_or_default();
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
