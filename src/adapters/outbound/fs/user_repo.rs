use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path,
    list_json_files_with_cipher, read_json_with_cipher,
};
use crate::application::ports::{StorageCipher, UserRepository};
use crate::domain::entities::{OAuthUserProfile, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::pqc::KeyScope;

pub struct FileUserRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FileUserRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("users");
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
impl UserRepository for FileUserRepository {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            read_json_with_cipher::<User>(&data_dir, &path, cipher.as_ref(), &KeyScope::Instance)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_by_google_sub(&self, google_sub: &str) -> Result<Option<User>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_sub = google_sub.to_owned();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files_with_cipher::<User>(
                &data_dir,
                &dir,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(users.into_iter().find(|u| u.google_sub == target_sub))
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError> {
        let target = email.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files_with_cipher::<User>(
                &data_dir,
                &dir,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(users
                .into_iter()
                .find(|u| u.email.trim().eq_ignore_ascii_case(&target)))
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_many_by_ids(&self, ids: &[UserId]) -> Result<Vec<User>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let unique_ids: Vec<UserId> = ids
            .iter()
            .filter(|id| id.is_valid())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        tokio::task::spawn_blocking(move || {
            let mut result = Vec::with_capacity(unique_ids.len());
            for id in unique_ids {
                let path = entity_file_path(&dir, id.as_str())?;
                if let Some(user) = read_json_with_cipher::<User>(
                    &data_dir,
                    &path,
                    cipher.as_ref(),
                    &KeyScope::Instance,
                )? {
                    result.push(user);
                }
            }
            Ok(result)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, user: &User) -> Result<(), DomainError> {
        if !user.id.is_valid() {
            return Err(DomainError::ValidationError("invalid user id".to_owned()));
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, user.id.as_str())?;
        let cloned = user.clone();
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

    async fn mutate_user(
        &self,
        id: &UserId,
        mutate: crate::application::ports::UserMutator,
    ) -> Result<User, DomainError> {
        if !id.is_valid() {
            return Err(DomainError::NotFound);
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut user = read_json_with_cipher::<User>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?
            .ok_or(DomainError::NotFound)?;
            mutate(&mut user)?;
            atomic_write_json_with_cipher(
                &data_dir,
                &path,
                &user,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(user)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn upsert_by_google_sub(
        &self,
        profile: &OAuthUserProfile,
        new_user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<User, DomainError> {
        if !new_user_id.is_valid() {
            return Err(DomainError::ValidationError("invalid user id".to_owned()));
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let profile = profile.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files_with_cipher::<User>(
                &data_dir,
                &dir,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            let user = match users
                .into_iter()
                .find(|u| u.google_sub == profile.google_sub)
            {
                Some(mut existing) => {
                    existing.email = profile.email;
                    existing.name = profile.name;
                    existing.avatar_url = profile.avatar_url;
                    // Never clobber existing.custom_avatar_id on Google OAuth re-login
                    existing.updated_at = now;
                    existing
                }
                None => User {
                    id: new_user_id,
                    google_sub: profile.google_sub,
                    email: profile.email,
                    name: profile.name,
                    avatar_url: profile.avatar_url,
                    custom_avatar_id: None,
                    created_at: now,
                    updated_at: now,
                },
            };
            let path = entity_file_path(&dir, user.id.as_str())?;
            atomic_write_json_with_cipher(
                &data_dir,
                &path,
                &user,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(user)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_all_custom_avatar_ids(
        &self,
    ) -> Result<Vec<crate::domain::ids::AvatarId>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files_with_cipher::<User>(
                &data_dir,
                &dir,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            Ok(users
                .into_iter()
                .filter_map(|u| u.custom_avatar_id)
                .collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_and_return(&self, id: &UserId) -> Result<Option<User>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let existing = read_json_with_cipher::<User>(
                &data_dir,
                &path,
                cipher.as_ref(),
                &KeyScope::Instance,
            )?;
            delete_file(&path)?;
            Ok(existing)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &UserId) -> Result<(), DomainError> {
        if !id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
