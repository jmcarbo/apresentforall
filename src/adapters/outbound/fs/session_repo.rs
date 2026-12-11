use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path, read_json_with_cipher,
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
        let repo = Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        };
        if repo.cipher.mode().is_enabled() {
            repo.migrate_session_names()?;
        }
        Ok(repo)
    }

    fn session_path(&self, id: &SessionId) -> Result<PathBuf, DomainError> {
        if !self.cipher.mode().is_enabled() {
            return entity_file_path(&self.dir, id.as_str());
        }
        // Session IDs are random 256-bit bearer credentials. Keep them out of
        // directory listings and path diagnostics even when the file is sealed.
        // The extra dot separates these names from all valid legacy IDs.
        let digest = Sha256::new()
            .chain_update(b"apfa-session-filename-v1\0")
            .chain_update(id.as_str().as_bytes())
            .finalize();
        Ok(self.dir.join(format!("{digest:x}.v1.json")))
    }

    /// Before serving requests, re-seal old sessions using their new path as AAD.
    /// New-format names can be skipped without reading or decrypting their files.
    fn migrate_session_names(&self) -> Result<(), DomainError> {
        let scan_error = |e| DomainError::StorageError(format!("failed to list sessions: {e}"));
        let mut old_paths = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(scan_error)? {
            let path = entry.map_err(scan_error)?.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(raw) = name.strip_suffix(".json")
                && SessionId::new(raw).is_valid()
            {
                old_paths.push(path);
            }
        }

        for path in old_paths {
            // Legacy paths include credentials, so do not propagate them in errors.
            let session = read_json_with_cipher::<Session>(
                &self.data_dir,
                &path,
                self.cipher.as_ref(),
                &KeyScope::Instance,
            )
            .map_err(|_| DomainError::StorageError("failed to read legacy session".into()))?
            .ok_or_else(|| DomainError::StorageError("legacy session disappeared".into()))?;
            if path.file_stem().and_then(|s| s.to_str()) != Some(session.id.as_str()) {
                return Err(DomainError::StorageError(
                    "legacy session ID mismatch".into(),
                ));
            }
            let destination = self.session_path(&session.id)?;
            // A crash between publishing the new file and deleting the old one
            // may leave both. Never replace a different or unreadable session.
            match read_json_with_cipher::<Session>(
                &self.data_dir,
                &destination,
                self.cipher.as_ref(),
                &KeyScope::Instance,
            )? {
                Some(existing) if existing != session => {
                    return Err(DomainError::StorageError(
                        "conflicting session records".into(),
                    ));
                }
                Some(_) => {}
                None => atomic_write_json_with_cipher(
                    &self.data_dir,
                    &destination,
                    &session,
                    self.cipher.as_ref(),
                    &KeyScope::Instance,
                )?,
            }
            delete_file(&path)
                .map_err(|_| DomainError::StorageError("failed to remove legacy session".into()))?;
        }
        Ok(())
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
        let path = self.session_path(id)?;
        let expected_id = id.clone();
        tokio::task::spawn_blocking(move || {
            let session = read_json_with_cipher::<Session>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(session.filter(|s| s.id == expected_id))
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
        let path = self.session_path(&session.id)?;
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
        let path = self.session_path(id)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::outbound::crypto::storage_cipher::PostQuantumStorageCipher;
    use crate::adapters::outbound::fs::storage::migrate_data_dir_to_pqc;
    use crate::config::PqcConfig;
    use crate::domain::pqc::PqEncryptionMode;
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    fn sample_session() -> Session {
        let now = Utc::now();
        Session {
            id: SessionId::new("example_secret_session_cookie"),
            user_id: UserId::new("alice"),
            created_at: now,
            expires_at: now + chrono::Duration::days(1),
        }
    }

    fn cipher(dir: &std::path::Path, mode: PqEncryptionMode) -> Arc<dyn StorageCipher> {
        let cfg = PqcConfig {
            mode,
            master_key: Some(Zeroizing::new(std::array::from_fn(|i| i as u8))),
            ..PqcConfig::default()
        };
        Arc::new(PostQuantumStorageCipher::initialize(dir, &cfg).unwrap())
    }

    #[tokio::test]
    async fn encrypted_sessions_use_opaque_filenames_for_lookup_and_logout() {
        let dir = tempdir().unwrap();
        let cipher = cipher(dir.path(), PqEncryptionMode::PqHybridStrict);
        let repo = FileSessionRepository::with_cipher(dir.path(), cipher).unwrap();
        let session = sample_session();
        repo.save(&session).await.unwrap();
        let path = repo.session_path(&session.id).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(!name.contains(session.id.as_str()));
        assert!(repo.cipher.is_encrypted_blob(&fs::read(&path).unwrap()));
        assert_eq!(
            repo.find_by_id(&session.id).await.unwrap(),
            Some(session.clone())
        );
        let digest = SessionId::new(name.strip_suffix(".v1.json").unwrap());
        assert!(digest.is_valid());
        assert_eq!(repo.find_by_id(&digest).await.unwrap(), None);
        repo.delete(&digest).await.unwrap();
        assert!(path.exists());
        repo.delete(&session.id).await.unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn conflicting_legacy_session_never_replaces_the_encrypted_record() {
        let dir = tempdir().unwrap();
        let cipher = cipher(dir.path(), PqEncryptionMode::PqHybrid);
        let repo = FileSessionRepository::with_cipher(dir.path(), cipher.clone()).unwrap();
        let session = sample_session();
        repo.save(&session).await.unwrap();

        let legacy = FileSessionRepository::new(dir.path()).unwrap();
        let mut conflicting = session.clone();
        conflicting.user_id = UserId::new("bob");
        legacy.save(&conflicting).await.unwrap();
        assert!(FileSessionRepository::with_cipher(dir.path(), cipher).is_err());
        assert_eq!(
            repo.find_by_id(&session.id).await.unwrap(),
            Some(session.clone())
        );
        assert_eq!(
            legacy.find_by_id(&session.id).await.unwrap(),
            Some(conflicting)
        );
    }

    #[tokio::test]
    async fn session_name_migration_preserves_logins_and_resumes_after_interruption() {
        for mode in [PqEncryptionMode::PqHybrid, PqEncryptionMode::PqHybridStrict] {
            let dir = tempdir().unwrap();
            let session = sample_session();
            let old = FileSessionRepository::new(dir.path()).unwrap();
            old.save(&session).await.unwrap();
            let legacy = old.dir.join(format!("{}.json", session.id.as_str()));
            assert!(legacy.exists());
            let cipher = cipher(dir.path(), mode);
            if mode.is_strict() {
                migrate_data_dir_to_pqc(dir.path(), cipher.as_ref(), false).unwrap();
            }
            let original = fs::read(&legacy).unwrap();
            let repo = FileSessionRepository::with_cipher(dir.path(), cipher.clone()).unwrap();
            assert!(!legacy.exists());
            let path = repo.session_path(&session.id).unwrap();
            let sealed = fs::read(&path).unwrap();
            assert!(cipher.is_encrypted_blob(&sealed));
            assert_eq!(
                repo.find_by_id(&session.id).await.unwrap(),
                Some(session.clone())
            );

            // Simulate power loss just before unlinking the raw session filename.
            fs::write(&legacy, original).unwrap();
            let repo = FileSessionRepository::with_cipher(dir.path(), cipher.clone()).unwrap();
            assert!(!legacy.exists());
            migrate_data_dir_to_pqc(dir.path(), cipher.as_ref(), false).unwrap();
            assert_eq!(fs::read(&path).unwrap(), sealed);
            assert_eq!(
                repo.list_active_for_user(&session.user_id, Utc::now())
                    .await
                    .unwrap(),
                vec![session.clone()]
            );
            assert_eq!(repo.delete_all_for_user(&session.user_id).await.unwrap(), 1);
            assert_eq!(repo.find_by_id(&session.id).await.unwrap(), None);
        }
    }
}
