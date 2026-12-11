use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, canonical_rel_path, delete_file, delete_file_if_exists,
    directory_exists, ensure_dir, entity_file_path, read_json_with_cipher,
    read_regular_file_bounded,
};
use crate::application::ports::{BudgetRepository, StorageCipher};
use crate::domain::entities::BudgetPlan;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, SubgroupId, UserId};
use crate::domain::pqc::{KeyScope, PQC_MAX_JSON_ENVELOPE_BYTES, ResolvedDecryption};

/// File repository for per-buyer private budgets with per-group PQ key isolation
/// (`KeyScope::Group(group_id)`). Stores each plan nested cleanly at
/// `<data_dir>/budgets/<group_id>/<user_id>.json` using strict path-segment validation,
/// atomic write-temp-and-rename, and `RwLock` synchronization.
pub struct FileBudgetRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FileBudgetRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("budgets");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        })
    }

    fn group_dir(base_dir: &Path, group_id: &GroupId) -> Result<PathBuf, DomainError> {
        if !group_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid group identifier".to_owned(),
            ));
        }
        // Reuse entity_file_path's segment validation, then strip the `.json` extension
        let validated = entity_file_path(base_dir, group_id.as_str())?;
        let dir = validated.with_extension("");
        directory_exists(&dir)?;
        Ok(dir)
    }

    fn budget_file_path(
        base_dir: &Path,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<PathBuf, DomainError> {
        if !user_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid user identifier".to_owned(),
            ));
        }
        let group_dir = Self::group_dir(base_dir, group_id)?;
        entity_file_path(&group_dir, user_id.as_str())
    }
}

fn read_verified_budget(
    data_dir: &Path,
    path: &Path,
    expected_group_id: &GroupId,
    expected_user_id: Option<&UserId>,
    cipher: &dyn StorageCipher,
) -> Result<Option<BudgetPlan>, DomainError> {
    let scope = KeyScope::Group(expected_group_id.clone());
    let Some(plan) = read_json_with_cipher::<BudgetPlan>(data_dir, path, cipher, &scope)? else {
        return Ok(None);
    };
    if &plan.group_id != expected_group_id {
        return Err(DomainError::StorageError(format!(
            "budget group_id mismatch in {}",
            path.display()
        )));
    }
    if let Some(uid) = expected_user_id
        && &plan.user_id != uid
    {
        return Err(DomainError::StorageError(format!(
            "budget user_id mismatch in {}",
            path.display()
        )));
    }
    Ok(Some(plan))
}

#[async_trait]
impl BudgetRepository for FileBudgetRepository {
    async fn find(
        &self,
        group_id: &GroupId,
        user_id: &UserId,
    ) -> Result<Option<BudgetPlan>, DomainError> {
        if !group_id.is_valid() || !user_id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let gid = group_id.clone();
        let uid = user_id.clone();
        let path = Self::budget_file_path(&self.dir, group_id, user_id)?;
        tokio::task::spawn_blocking(move || {
            read_verified_budget(&data_dir, &path, &gid, Some(&uid), cipher.as_ref())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, plan: &BudgetPlan) -> Result<(), DomainError> {
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = Self::budget_file_path(&self.dir, &plan.group_id, &plan.user_id)?;
        let scope = KeyScope::Group(plan.group_id.clone());
        let cloned = plan.clone();
        tokio::task::spawn_blocking(move || {
            atomic_write_json_with_cipher(&data_dir, &path, &cloned, cipher.as_ref(), &scope)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn remove_subgroup_key(
        &self,
        group_id: &GroupId,
        subgroup_id: &SubgroupId,
    ) -> Result<usize, DomainError> {
        if !group_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let gid = group_id.clone();
        let group_dir = Self::group_dir(&self.dir, group_id)?;
        let target_sg = subgroup_id.clone();

        tokio::task::spawn_blocking(move || {
            if !group_dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&group_dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list budget directory {}: {e}",
                    group_dir.display()
                ))
            })?;

            let scope = KeyScope::Group(gid.clone());
            let mut updated_count = 0usize;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read budget directory entry in {}: {e}",
                        group_dir.display()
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
                let uid = UserId::new(&file_name[..file_name.len() - 5]);
                if !uid.is_valid() {
                    continue;
                }

                if let Some(mut plan) =
                    read_verified_budget(&data_dir, &path, &gid, Some(&uid), cipher.as_ref())?
                    && plan.subgroup_budgets.remove(&target_sg).is_some()
                {
                    atomic_write_json_with_cipher(
                        &data_dir,
                        &path,
                        &plan,
                        cipher.as_ref(),
                        &scope,
                    )?;
                    updated_count += 1;
                }
            }

            Ok(updated_count)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_group(&self, group_id: &GroupId) -> Result<usize, DomainError> {
        if !group_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let group_dir = Self::group_dir(&self.dir, group_id)?;

        tokio::task::spawn_blocking(move || {
            if !group_dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&group_dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list budget directory {}: {e}",
                    group_dir.display()
                ))
            })?;

            let mut deleted_count = 0usize;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read budget directory entry in {}: {e}",
                        group_dir.display()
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
                if file_name.starts_with(".tmp-") {
                    delete_file(&path)?;
                    continue;
                }
                if !file_name.starts_with('.') && file_name.ends_with(".json") {
                    delete_file(&path)?;
                    deleted_count += 1;
                }
            }

            match fs::remove_dir(&group_dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(DomainError::StorageError(format!(
                        "failed to remove empty budget directory {}: {err}",
                        group_dir.display()
                    )));
                }
            }

            Ok(deleted_count)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_by_user(&self, user_id: &UserId) -> Result<Vec<BudgetPlan>, DomainError> {
        if !user_id.is_valid() {
            return Ok(Vec::new());
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let uid = user_id.clone();

        tokio::task::spawn_blocking(move || -> Result<Vec<BudgetPlan>, DomainError> {
            if !dir.exists() {
                return Ok(Vec::new());
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list budgets directory {}: {e}",
                    dir.display()
                ))
            })?;

            let mut plans = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read budgets directory entry in {}: {e}",
                        dir.display()
                    ))
                })?;
                let group_dir = entry.path();
                let Ok(g_meta) = fs::symlink_metadata(&group_dir) else {
                    continue;
                };
                if !g_meta.file_type().is_dir() {
                    continue;
                }
                let Some(gid_str) = group_dir.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let gid = GroupId::new(gid_str);
                if !gid.is_valid() {
                    continue;
                }
                let path = entity_file_path(&group_dir, uid.as_str())?;
                let Some(raw) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)?
                else {
                    continue;
                };
                let rel_path = canonical_rel_path(&data_dir, &path)?;
                let expected_scope = KeyScope::Group(gid.clone());
                let plaintext = match cipher.decrypt_resolve_scope(&rel_path, &raw)? {
                    ResolvedDecryption::Plaintext(b) => Zeroizing::new(b),
                    ResolvedDecryption::Decrypted { plaintext, scope } => {
                        if scope != expected_scope {
                            let allowed_legacy =
                                !cipher.mode().is_strict() && scope == KeyScope::Instance;
                            if !allowed_legacy {
                                return Err(DomainError::StorageError(format!(
                                    "budget key scope mismatch in {}",
                                    path.display()
                                )));
                            }
                        }
                        Zeroizing::new(plaintext)
                    }
                    ResolvedDecryption::ShreddedGroupKey => {
                        if cipher.group_key_info(&gid).is_some() {
                            return Err(DomainError::StorageError(
                                "unrecognized budget key for a live group".to_owned(),
                            ));
                        }
                        // Tolerate concurrent deletion/crypto-shredding of a sibling group during DSAR export.
                        tracing::warn!(
                            group_dir = %gid_str,
                            "skipping orphaned budget belonging to a crypto-shredded group"
                        );
                        continue;
                    }
                };
                let plan: BudgetPlan = serde_json::from_slice(&plaintext).map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to parse budget file {}: {e}",
                        path.display()
                    ))
                })?;
                if plan.group_id != gid || plan.user_id != uid {
                    return Err(DomainError::StorageError(format!(
                        "budget entity id mismatch in {}",
                        path.display()
                    )));
                }
                plans.push(plan);
            }

            plans.sort_by(|a, b| a.group_id.as_str().cmp(b.group_id.as_str()));
            Ok(plans)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_by_user(&self, user_id: &UserId) -> Result<usize, DomainError> {
        if !user_id.is_valid() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let uid = user_id.clone();

        tokio::task::spawn_blocking(move || -> Result<usize, DomainError> {
            if !dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list budgets directory {}: {e}",
                    dir.display()
                ))
            })?;

            let mut deleted = 0usize;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read budgets directory entry in {}: {e}",
                        dir.display()
                    ))
                })?;
                let group_dir = entry.path();
                let Ok(g_meta) = fs::symlink_metadata(&group_dir) else {
                    continue;
                };
                if !g_meta.file_type().is_dir() {
                    continue;
                }
                let path = entity_file_path(&group_dir, uid.as_str())?;
                if delete_file_if_exists(&path)? {
                    deleted += 1;
                    // Best-effort cleanup of empty per-group budget folder
                    let _ = fs::remove_dir(&group_dir);
                }
            }

            Ok(deleted)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
