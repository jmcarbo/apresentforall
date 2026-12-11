use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, list_json_files, read_json,
};
use crate::application::ports::UserRepository;
use crate::domain::entities::{OAuthUserProfile, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;

pub struct FileUserRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileUserRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("users");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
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
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<User>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_by_google_sub(&self, google_sub: &str) -> Result<Option<User>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let target_sub = google_sub.to_owned();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files::<User>(&dir)?;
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
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files::<User>(&dir)?;
            Ok(users
                .into_iter()
                .find(|u| u.email.trim().eq_ignore_ascii_case(&target)))
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_many_by_ids(&self, ids: &[UserId]) -> Result<Vec<User>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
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
                if let Some(user) = read_json::<User>(&path)? {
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
        let path = entity_file_path(&self.dir, user.id.as_str())?;
        let cloned = user.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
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
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut user = read_json::<User>(&path)?.ok_or(DomainError::NotFound)?;
            mutate(&mut user)?;
            atomic_write_json(&path, &user)?;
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
        let dir = self.dir.clone();
        let profile = profile.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files::<User>(&dir)?;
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
            atomic_write_json(&path, &user)?;
            Ok(user)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_all_custom_avatar_ids(
        &self,
    ) -> Result<Vec<crate::domain::ids::AvatarId>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let users = list_json_files::<User>(&dir)?;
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
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let existing = read_json::<User>(&path)?;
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
