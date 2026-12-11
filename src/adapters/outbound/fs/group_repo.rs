use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, list_json_files, read_json,
};
use crate::application::ports::{GroupMutator, GroupRepository};
use crate::domain::entities::Group;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, InviteCode, UserId};

pub struct FileGroupRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileGroupRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("groups");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl GroupRepository for FileGroupRepository {
    async fn find_by_id(&self, id: &GroupId) -> Result<Option<Group>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<Group>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_many_by_ids(&self, ids: &[GroupId]) -> Result<Vec<Group>, DomainError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let mut paths = Vec::with_capacity(ids.len());
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for id in ids {
            if !id.is_valid() || !seen.insert(id.as_str()) {
                continue;
            }
            paths.push(entity_file_path(&self.dir, id.as_str())?);
        }
        tokio::task::spawn_blocking(move || {
            let mut groups = Vec::with_capacity(paths.len());
            for path in paths {
                if let Some(group) = read_json::<Group>(&path)? {
                    groups.push(group);
                }
            }
            Ok(groups)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_by_invite_code(&self, code: &InviteCode) -> Result<Option<Group>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let target = code.normalized();
        tokio::task::spawn_blocking(move || {
            let groups = list_json_files::<Group>(&dir)?;
            Ok(groups
                .into_iter()
                .find(|g| g.invite_code.normalized() == target))
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_for_user(&self, user_id: &UserId) -> Result<Vec<Group>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let uid = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let groups = list_json_files::<Group>(&dir)?;
            Ok(groups.into_iter().filter(|g| g.is_member(&uid)).collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_all(&self) -> Result<Vec<Group>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || list_json_files::<Group>(&dir))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create(&self, group: &Group) -> Result<(), DomainError> {
        if !group.id.is_valid() {
            return Err(DomainError::ValidationError("invalid group id".to_owned()));
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, group.id.as_str())?;
        let cloned = group.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn mutate_group(
        &self,
        id: &GroupId,
        mutate: GroupMutator,
    ) -> Result<Group, DomainError> {
        if !id.is_valid() {
            return Err(DomainError::NotFound);
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut group = read_json::<Group>(&path)?.ok_or(DomainError::NotFound)?;
            mutate(&mut group)?;
            atomic_write_json(&path, &group)?;
            Ok(group)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &GroupId) -> Result<(), DomainError> {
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
