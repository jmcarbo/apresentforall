use std::fs;
use std::path::PathBuf;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, delete_file_if_exists, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::ConsentRepository;
use crate::domain::entities::ConsentRecord;
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;

/// Plain-file JSON repository for authenticated users' GDPR/ePrivacy consent audit records.
/// Stores each record at `<data_dir>/consents/<user_id>.json` with `0600` permissions,
/// atomic write-temp-and-rename, and `RwLock` synchronization.
pub struct FileConsentRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileConsentRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("consents");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl ConsentRepository for FileConsentRepository {
    async fn find_by_user(&self, user_id: &UserId) -> Result<Option<ConsentRecord>, DomainError> {
        if !user_id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<ConsentRecord>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, record: &ConsentRecord) -> Result<(), DomainError> {
        let Some(ref user_id) = record.user_id else {
            return Err(DomainError::ValidationError(
                "consent record must include user_id for persistence".to_owned(),
            ));
        };
        if !user_id.is_valid() {
            return Err(DomainError::ValidationError("invalid user id".to_owned()));
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        let cloned = record.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError> {
        if !user_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, user_id.as_str())?;
        let deleted = tokio::task::spawn_blocking(move || delete_file_if_exists(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))??;
        Ok(usize::from(deleted))
    }

    async fn prune_expired(
        &self,
        now: DateTime<Utc>,
        max_age_days: i64,
    ) -> Result<usize, DomainError> {
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let ttl = chrono::Duration::days(max_age_days);
        tokio::task::spawn_blocking(move || -> Result<usize, DomainError> {
            if !dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list consents directory {}: {e}",
                    dir.display()
                ))
            })?;

            let mut deleted = 0usize;
            for entry in entries {
                let entry = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        tracing::warn!(
                            dir = %dir.display(),
                            error = %err,
                            "failed to read consent directory entry during prune"
                        );
                        continue;
                    }
                };
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if file_name.starts_with('.') || !file_name.ends_with(".json") {
                    continue;
                }

                match read_json::<ConsentRecord>(&path) {
                    Ok(Some(record)) => {
                        if now >= record.recorded_at + ttl {
                            delete_file(&path)?;
                            deleted += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping unreadable consent file during prune"
                        );
                    }
                }
            }

            Ok(deleted)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
