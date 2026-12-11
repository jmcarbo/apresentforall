use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, list_json_files, read_json,
};
use crate::application::ports::{PresentMutator, PresentRepository};
use crate::domain::entities::{Present, RecipientTarget};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, PresentId, UserId};

/// Plain-file JSON repository for presents with strict write-lock serialization
/// on `mutate_present`, preventing concurrent double-claim races.
pub struct FilePresentRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FilePresentRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("presents");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl PresentRepository for FilePresentRepository {
    async fn find_by_id(&self, id: &PresentId) -> Result<Option<Present>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<Present>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_by_group(&self, group_id: &GroupId) -> Result<Vec<Present>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            Ok(all
                .into_iter()
                .filter(|p| p.group_id == target_group)
                .collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_by_groups(
        &self,
        group_ids: &std::collections::HashSet<GroupId>,
    ) -> Result<Vec<Present>, DomainError> {
        if group_ids.is_empty() {
            return Ok(Vec::new());
        }
        let valid_ids: std::collections::HashSet<GroupId> = group_ids
            .iter()
            .filter(|id| id.is_valid())
            .cloned()
            .collect();
        if valid_ids.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            Ok(all
                .into_iter()
                .filter(|p| valid_ids.contains(&p.group_id))
                .collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create(&self, present: &Present) -> Result<(), DomainError> {
        if !present.id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid present id".to_owned(),
            ));
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, present.id.as_str())?;
        let cloned = present.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create_many(&self, presents: &[Present]) -> Result<(), DomainError> {
        if presents.is_empty() {
            return Ok(());
        }
        let mut seen_ids = std::collections::BTreeSet::new();
        for present in presents {
            if !present.id.is_valid() {
                return Err(DomainError::ValidationError(
                    "invalid present id".to_owned(),
                ));
            }
            if !seen_ids.insert(present.id.clone()) {
                return Err(DomainError::ValidationError(
                    "duplicate present id in batch".to_owned(),
                ));
            }
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let owned = presents.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut planned_writes: Vec<(PathBuf, &Present)> = Vec::with_capacity(owned.len());
            for present in &owned {
                let path = entity_file_path(&dir, present.id.as_str())?;
                planned_writes.push((path, present));
            }
            let mut written_paths: Vec<PathBuf> = Vec::with_capacity(planned_writes.len());
            for (path, present) in planned_writes {
                if let Err(err) = atomic_write_json(&path, present) {
                    for rollback_path in written_paths {
                        let _ = delete_file(&rollback_path);
                    }
                    return Err(err);
                }
                written_paths.push(path);
            }
            Ok(())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn replace_group_presents(
        &self,
        group_id: &GroupId,
        new_presents: &[Present],
    ) -> Result<usize, DomainError> {
        if !group_id.is_valid() {
            return Err(DomainError::ValidationError("invalid group id".to_owned()));
        }
        let mut new_id_set = std::collections::BTreeSet::new();
        for present in new_presents {
            if !present.id.is_valid() || &present.group_id != group_id {
                return Err(DomainError::ValidationError(
                    "invalid present in batch replacement".to_owned(),
                ));
            }
            if !new_id_set.insert(present.id.clone()) {
                return Err(DomainError::ValidationError(
                    "duplicate present id in batch replacement".to_owned(),
                ));
            }
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        let owned = new_presents.to_vec();
        tokio::task::spawn_blocking(move || {
            // Load and pre-validate all old present paths so rollback can restore them if needed.
            let old_presents_raw: Vec<Present> = list_json_files::<Present>(&dir)?
                .into_iter()
                .filter(|p| p.group_id == target_group)
                .collect();
            let mut old_presents: Vec<(PathBuf, Present)> =
                Vec::with_capacity(old_presents_raw.len());
            for old in old_presents_raw {
                if new_id_set.contains(&old.id) {
                    return Err(DomainError::ValidationError(
                        "new present id collides with existing present id".to_owned(),
                    ));
                }
                let path = entity_file_path(&dir, old.id.as_str())?;
                old_presents.push((path, old));
            }

            // Precompute all new file paths before performing any disk write.
            let mut planned_new: Vec<(PathBuf, &Present)> = Vec::with_capacity(owned.len());
            for present in &owned {
                let path = entity_file_path(&dir, present.id.as_str())?;
                planned_new.push((path, present));
            }

            // Write all new presents FIRST; roll back on error so old presents remain untouched.
            let mut written_paths: Vec<PathBuf> = Vec::with_capacity(planned_new.len());
            for (path, present) in planned_new {
                if let Err(err) = atomic_write_json(&path, present) {
                    for rollback_path in written_paths {
                        let _ = delete_file(&rollback_path);
                    }
                    return Err(err);
                }
                written_paths.push(path);
            }

            // Now remove old presents, restoring any already-deleted old presents and removing
            // newly written presents if any unlink fails.
            let mut deleted_old: Vec<(PathBuf, Present)> = Vec::with_capacity(old_presents.len());
            for (old_path, old_present) in old_presents {
                if let Err(err) = delete_file(&old_path) {
                    for rollback_path in &written_paths {
                        let _ = delete_file(rollback_path);
                    }
                    for (restore_path, restore_present) in &deleted_old {
                        let _ = atomic_write_json(restore_path, restore_present);
                    }
                    return Err(err);
                }
                deleted_old.push((old_path, old_present));
            }
            Ok(deleted_old.len())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn mutate_present(
        &self,
        id: &PresentId,
        mutate: PresentMutator,
    ) -> Result<Present, DomainError> {
        if !id.is_valid() {
            return Err(DomainError::NotFound);
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut present = read_json::<Present>(&path)?.ok_or(DomainError::NotFound)?;
            mutate(&mut present)?;
            atomic_write_json(&path, &present)?;
            Ok(present)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &PresentId) -> Result<(), DomainError> {
        if !id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_target(
        &self,
        group_id: &GroupId,
        target: &RecipientTarget,
    ) -> Result<usize, DomainError> {
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        let target_owned = target.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            let mut removed = 0usize;
            for present in all {
                if present.group_id == target_group && present.effective_target() == target_owned {
                    let path = entity_file_path(&dir, present.id.as_str())?;
                    delete_file(&path)?;
                    removed += 1;
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError> {
        if !group_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            let mut removed = 0usize;
            for present in all {
                if present.group_id == target_group {
                    let path = entity_file_path(&dir, present.id.as_str())?;
                    delete_file(&path)?;
                    removed += 1;
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_by_claimer(&self, user_id: &UserId) -> Result<Vec<Present>, DomainError> {
        if !user_id.is_valid() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            Ok(all
                .into_iter()
                .filter(|p| p.claimed_by.as_ref() == Some(&target_user))
                .collect())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn release_claims_by_user(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<usize, DomainError> {
        if !group_id.is_valid() || !user_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            let mut released = 0usize;
            for mut present in all {
                if present.group_id == target_group
                    && present.claimed_by.as_ref() == Some(&target_user)
                {
                    present.claimed_by = None;
                    present.claimed_at = None;
                    present.purchased = false;
                    // Preserve `present.updated_at` so recipients see zero side-channel changes.
                    let path = entity_file_path(&dir, present.id.as_str())?;
                    atomic_write_json(&path, &present)?;
                    released += 1;
                }
            }
            Ok(released)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn scrub_creator_in_group(
        &self,
        group_id: &GroupId,
        old_creator: &UserId,
        replacement: &UserId,
    ) -> Result<usize, DomainError> {
        if !group_id.is_valid() || !old_creator.is_valid() || !replacement.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let target_group = group_id.clone();
        let target_old = old_creator.clone();
        let target_replacement = replacement.clone();
        tokio::task::spawn_blocking(move || {
            let all = list_json_files::<Present>(&dir)?;
            let mut scrubbed = 0usize;
            for mut present in all {
                if present.group_id != target_group {
                    continue;
                }
                let mut modified = false;
                if present.created_by.as_ref() == Some(&target_old) {
                    present.created_by = Some(target_replacement.clone());
                    modified = true;
                }
                // For ManagedPerson / Subgroup presents, `recipient_target` is authoritative;
                // replace any legacy placeholder `recipient_id` pointing at the erased user.
                if present.recipient_id == target_old
                    && !matches!(present.effective_target(), RecipientTarget::AccountUser(_))
                {
                    present.recipient_id = target_replacement.clone();
                    modified = true;
                }
                if modified {
                    // Preserve `present.updated_at`.
                    let path = entity_file_path(&dir, present.id.as_str())?;
                    atomic_write_json(&path, &present)?;
                    scrubbed += 1;
                }
            }
            Ok(scrubbed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
