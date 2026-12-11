use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, delete_file, ensure_dir, entity_file_path, read_json_with_cipher,
};
use crate::application::ports::{GroupMutator, GroupRepository, StorageCipher};
use crate::domain::entities::Group;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, InviteCode, UserId};
use crate::domain::pqc::KeyScope;

pub struct FileGroupRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FileGroupRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("groups");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        })
    }
}

fn read_verified_group(
    data_dir: &Path,
    path: &Path,
    expected_id: &GroupId,
    cipher: &dyn StorageCipher,
) -> Result<Option<Group>, DomainError> {
    let scope = KeyScope::Group(expected_id.clone());
    let Some(group) = read_json_with_cipher::<Group>(data_dir, path, cipher, &scope)? else {
        return Ok(None);
    };
    if &group.id != expected_id {
        return Err(DomainError::StorageError(format!(
            "group id mismatch in file {}",
            path.display()
        )));
    }
    Ok(Some(group))
}

fn list_all_groups_verified(
    data_dir: &Path,
    dir: &Path,
    cipher: &dyn StorageCipher,
) -> Result<Vec<Group>, DomainError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| {
        DomainError::StorageError(format!(
            "failed to list groups directory {}: {e}",
            dir.display()
        ))
    })?;
    let mut groups = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            DomainError::StorageError(format!(
                "failed to read groups directory entry in {}: {e}",
                dir.display()
            ))
        })?;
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
        let gid = GroupId::new(&file_name[..file_name.len() - 5]);
        if !gid.is_valid() {
            continue;
        }
        if let Some(group) = read_verified_group(data_dir, &path, &gid, cipher)? {
            groups.push(group);
        }
    }
    Ok(groups)
}

#[async_trait]
impl GroupRepository for FileGroupRepository {
    async fn find_by_id(&self, id: &GroupId) -> Result<Option<Group>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let expected_id = id.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            read_verified_group(&data_dir, &path, &expected_id, cipher.as_ref())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find_many_by_ids(&self, ids: &[GroupId]) -> Result<Vec<Group>, DomainError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let mut paths = Vec::with_capacity(ids.len());
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for id in ids {
            if !id.is_valid() || !seen.insert(id.as_str()) {
                continue;
            }
            paths.push((id.clone(), entity_file_path(&self.dir, id.as_str())?));
        }
        tokio::task::spawn_blocking(move || {
            let mut groups = Vec::with_capacity(paths.len());
            for (id, path) in paths {
                if let Some(group) = read_verified_group(&data_dir, &path, &id, cipher.as_ref())? {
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target = code.normalized();
        tokio::task::spawn_blocking(move || {
            let groups = list_all_groups_verified(&data_dir, &dir, cipher.as_ref())?;
            Ok(groups
                .into_iter()
                .find(|g| g.invite_code.normalized() == target))
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_for_user(&self, user_id: &UserId) -> Result<Vec<Group>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let uid = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let groups = list_all_groups_verified(&data_dir, &dir, cipher.as_ref())?;
            Ok(groups.into_iter().filter(|g| g.is_member(&uid)).collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_all(&self) -> Result<Vec<Group>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            list_all_groups_verified(&data_dir, &dir, cipher.as_ref())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create(&self, group: &Group) -> Result<(), DomainError> {
        if !group.id.is_valid() {
            return Err(DomainError::ValidationError("invalid group id".to_owned()));
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, group.id.as_str())?;
        let scope = KeyScope::Group(group.id.clone());
        let cloned = group.clone();
        tokio::task::spawn_blocking(move || {
            atomic_write_json_with_cipher(&data_dir, &path, &cloned, cipher.as_ref(), &scope)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn mutate_group(&self, id: &GroupId, mutate: GroupMutator) -> Result<Group, DomainError> {
        if !id.is_valid() {
            return Err(DomainError::NotFound);
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let expected_id = id.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut group = read_verified_group(&data_dir, &path, &expected_id, cipher.as_ref())?
                .ok_or(DomainError::NotFound)?;
            mutate(&mut group)?;
            if group.id != expected_id {
                return Err(DomainError::StorageError(
                    "mutated group id does not match target file".to_owned(),
                ));
            }
            let scope = KeyScope::Group(expected_id);
            atomic_write_json_with_cipher(&data_dir, &path, &group, cipher.as_ref(), &scope)?;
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
        let cipher = self.cipher.clone();
        let gid = id.clone();
        #[cfg(unix)]
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            delete_file(&path)?;
            #[cfg(unix)]
            if cipher.mode().is_enabled() {
                // Commit the unlink before the irreversible loss of the decryption key.
                fs::File::open(&dir)
                    .and_then(|file| file.sync_all())
                    .map_err(|e| {
                        DomainError::StorageError(format!("failed to sync groups directory: {e}"))
                    })?;
            }
            // Crypto-shred the circle's isolated PQ keypair immediately after removing the group
            // file so BOTH `GroupService::delete_group` and GDPR Art. 17 empty-group GC shred it!
            let _ = cipher.shred_group_key(&gid)?;
            Ok(())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
