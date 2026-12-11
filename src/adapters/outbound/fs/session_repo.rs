use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path,
    read_json_with_cipher,
};
use crate::application::ports::{SessionRepository, StorageCipher};
use crate::domain::entities::Session;
use crate::domain::errors::DomainError;
use crate::domain::ids::{SessionId, UserId};
use crate::domain::pqc::KeyScope;

pub struct FileSessionRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FileSessionRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("sessions");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl SessionRepository for FileSessionRepository {
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            read_json_with_cipher::<Session>(&data_dir, &path, cipher.as_ref(), &KeyScope::Instance)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, session: &Session) -> Result<(), DomainError> {
        if !session.id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid session id".to_owned(),
            ));
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, session.id.as_str())?;
        let cloned = session.clone();
        tokio::task::spawn_blocking(move || {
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

    async fn delete(&self, id: &SessionId) -> Result<(), DomainError> {
        if !id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_active_for_user(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Session>, DomainError> {
        if !user_id.is_valid() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<Session>, DomainError> {
            if !dir.exists() {
                return Ok(Vec::new());
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list sessions directory {}: {e}",
                    dir.display()
                ))
            })?;

            let mut sessions = Vec::new();
            for entry in entries {
                let entry = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        tracing::warn!(
                            dir = %dir.display(),
                            error = %err,
                            "failed to read session directory entry during list_active_for_user"
                        );
                        continue;
                    }
                };
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if file_name.starts_with('.') || !file_name.ends_with(".json") {
                    continue;
                }

                match read_json_with_cipher::<Session>(
                    &data_dir,
                    &path,
                    cipher.as_ref(),
                    &KeyScope::Instance,
                ) {
                    Ok(Some(session))
                        if session.user_id == target_user && !session.is_expired(now) =>
                    {
                        sessions.push(session);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if cipher.mode().is_strict() {
                            return Err(err);
                        }
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping unreadable session file during list_active_for_user"
                        );
                    }
                }
            }

            sessions.sort_by_key(|s| std::cmp::Reverse(s.created_at));
            Ok(sessions)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, DomainError> {
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || -> Result<usize, DomainError> {
            if !dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list sessions directory {}: {e}",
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
                            "failed to read session directory entry during prune"
                        );
                        continue;
                    }
                };
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if file_name.starts_with('.') || !file_name.ends_with(".json") {
                    continue;
                }

                match read_json_with_cipher::<Session>(
                    &data_dir,
                    &path,
                    cipher.as_ref(),
                    &KeyScope::Instance,
                ) {
                    Ok(Some(session)) => {
                        if session.is_expired(now) {
                            delete_file(&path)?;
                            deleted += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping unreadable session file during prune"
                        );
                    }
                }
            }

            Ok(deleted)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_all_for_user(&self, user_id: &UserId) -> Result<usize, DomainError> {
        if !user_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || -> Result<usize, DomainError> {
            if !dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list sessions directory {}: {e}",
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
                            "failed to read session directory entry during user erasure"
                        );
                        continue;
                    }
                };
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if file_name.starts_with('.') || !file_name.ends_with(".json") {
                    continue;
                }

                match read_json_with_cipher::<Session>(
                    &data_dir,
                    &path,
                    cipher.as_ref(),
                    &KeyScope::Instance,
                ) {
                    Ok(Some(session)) => {
                        if session.user_id == target_user {
                            delete_file(&path)?;
                            deleted += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        // During GDPR Art. 17 erasure under active PQC, fail closed on crypto/strict errors
                        // so we never silently leave behind an active session belonging to the erased user.
                        if cipher.mode().is_enabled() {
                            return Err(err);
                        }
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping unreadable session file during user erasure"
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
