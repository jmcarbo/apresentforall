use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, delete_file_if_exists, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::BudgetRepository;
use crate::domain::entities::BudgetPlan;
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, SubgroupId, UserId};

/// Plain-file JSON repository for per-buyer private budgets.
/// Stores each plan nested cleanly at `<data_dir>/budgets/<group_id>/<user_id>.json` using
/// strict path-segment validation, atomic write-temp-and-rename, and `RwLock` synchronization.
pub struct FileBudgetRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileBudgetRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("budgets");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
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
        Ok(validated.with_extension(""))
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
        let path = Self::budget_file_path(&self.dir, group_id, user_id)?;
        tokio::task::spawn_blocking(move || read_json::<BudgetPlan>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, plan: &BudgetPlan) -> Result<(), DomainError> {
        let _guard = self.lock.write().await;
        let path = Self::budget_file_path(&self.dir, &plan.group_id, &plan.user_id)?;
        let cloned = plan.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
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

            let mut updated_count = 0usize;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read budget directory entry in {}: {e}",
                        group_dir.display()
                    ))
                })?;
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

                if let Some(mut plan) = read_json::<BudgetPlan>(&path)?
                    && plan.subgroup_budgets.remove(&target_sg).is_some()
                {
                    atomic_write_json(&path, &plan)?;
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
                if !path.is_file() {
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
        let dir = self.dir.clone();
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
                if !group_dir.is_dir() {
                    continue;
                }
                let path = entity_file_path(&group_dir, uid.as_str())?;
                if let Some(plan) = read_json::<BudgetPlan>(&path)? {
                    plans.push(plan);
                }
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
                if !group_dir.is_dir() {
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
