use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_json_with_cipher, canonical_rel_path, delete_file, ensure_dir, entity_file_path,
    read_regular_file_bounded,
};
use crate::application::ports::{PresentMutator, PresentRepository, StorageCipher};
use crate::domain::entities::{Present, RecipientTarget};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, PresentId, UserId};
use crate::domain::pqc::{KeyScope, PQC_MAX_JSON_ENVELOPE_BYTES, ResolvedDecryption};

/// File repository for presents with per-group PQ key isolation (`KeyScope::Group(present.group_id)`),
/// O(1) header-peek group filtering, strict write-lock serialization on `mutate_present`,
/// and fail-closed cross-group anti-transplant verification.
pub struct FilePresentRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FilePresentRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir, Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("presents");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        })
    }
}

enum PresentReadOutcome {
    Found(Box<Present>),
    Missing,
    ShreddedGroup,
}

fn read_verified_present(
    data_dir: &Path,
    path: &Path,
    expected_pid: &PresentId,
    cipher: &dyn StorageCipher,
) -> Result<PresentReadOutcome, DomainError> {
    let Some(raw) = read_regular_file_bounded(path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
        return Ok(PresentReadOutcome::Missing);
    };
    let rel_path = canonical_rel_path(data_dir, path)?;
    match cipher.decrypt_resolve_scope(&rel_path, &raw)? {
        ResolvedDecryption::Plaintext(bytes) => {
            let bytes = Zeroizing::new(bytes);
            let present: Present = serde_json::from_slice(&bytes).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to parse present file {}: {e}",
                    path.display()
                ))
            })?;
            if &present.id != expected_pid {
                return Err(DomainError::StorageError(format!(
                    "present id mismatch in {}",
                    path.display()
                )));
            }
            Ok(PresentReadOutcome::Found(Box::new(present)))
        }
        ResolvedDecryption::Decrypted { plaintext, scope } => {
            let plaintext = Zeroizing::new(plaintext);
            let present: Present = serde_json::from_slice(&plaintext).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to parse present file {}: {e}",
                    path.display()
                ))
            })?;
            if &present.id != expected_pid {
                return Err(DomainError::StorageError(format!(
                    "present id mismatch in {}",
                    path.display()
                )));
            }
            let expected_scope = KeyScope::Group(present.group_id.clone());
            if scope != expected_scope {
                let allowed_legacy = !cipher.mode().is_strict() && scope == KeyScope::Instance;
                if !allowed_legacy {
                    return Err(DomainError::StorageError(format!(
                        "present key scope mismatch in {}",
                        path.display()
                    )));
                }
            }
            Ok(PresentReadOutcome::Found(Box::new(present)))
        }
        ResolvedDecryption::ShreddedGroupKey => Ok(PresentReadOutcome::ShreddedGroup),
    }
}

/// Scans `presents/` for presents matching a group filter:
/// - Uses O(1) `peek_envelope_scope` to skip presents belonging to a KNOWN DIFFERENT group
///   without running ML-KEM decapsulation (never skips plaintext or Instance-scoped files!).
/// - Gracefully warns and skips orphaned presents whose group key was crypto-shredded so an
///   abandoned file from a crash/backup can never DoS live groups or GDPR exports.
fn scan_presents_filtered(
    data_dir: &Path,
    dir: &Path,
    cipher: &dyn StorageCipher,
    include: impl Fn(&GroupId) -> bool,
) -> Result<Vec<Present>, DomainError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| {
        DomainError::StorageError(format!(
            "failed to list presents directory {}: {e}",
            dir.display()
        ))
    })?;

    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            DomainError::StorageError(format!(
                "failed to read presents directory entry in {}: {e}",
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
        let pid = PresentId::new(&file_name[..file_name.len() - 5]);
        if !pid.is_valid() {
            continue;
        }

        let Some(raw) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
            continue;
        };

        // O(1) fast-skip ONLY when envelope resolves to a KNOWN DIFFERENT group!
        if let Some(KeyScope::Group(ref env_gid)) = cipher.peek_envelope_scope(&raw)
            && !include(env_gid)
        {
            continue;
        }

        let rel_path = canonical_rel_path(data_dir, &path)?;
        let present = match cipher.decrypt_resolve_scope(&rel_path, &raw)? {
            ResolvedDecryption::Plaintext(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let p: Present = serde_json::from_slice(&bytes).map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to parse present file {}: {e}",
                        path.display()
                    ))
                })?;
                if p.id != pid {
                    return Err(DomainError::StorageError(format!(
                        "present id mismatch in {}",
                        path.display()
                    )));
                }
                p
            }
            ResolvedDecryption::Decrypted { plaintext, scope } => {
                let plaintext = Zeroizing::new(plaintext);
                let p: Present = serde_json::from_slice(&plaintext).map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to parse present file {}: {e}",
                        path.display()
                    ))
                })?;
                if p.id != pid {
                    return Err(DomainError::StorageError(format!(
                        "present id mismatch in {}",
                        path.display()
                    )));
                }
                let expected_scope = KeyScope::Group(p.group_id.clone());
                if scope != expected_scope {
                    let allowed_legacy = !cipher.mode().is_strict() && scope == KeyScope::Instance;
                    if !allowed_legacy {
                        return Err(DomainError::StorageError(format!(
                            "present key scope mismatch in {}",
                            path.display()
                        )));
                    }
                }
                p
            }
            ResolvedDecryption::ShreddedGroupKey => {
                tracing::warn!(
                    file = %file_name,
                    "skipping orphaned present belonging to a crypto-shredded group"
                );
                continue;
            }
        };

        if !include(&present.group_id) {
            continue;
        }
        out.push(present);
    }

    Ok(out)
}

/// Called under the repository write lock after validating the batch's IDs.
/// A collision with any existing group must never overwrite that group's present,
/// even if a later write fails and the batch rolls back.
fn write_new_presents(
    data_dir: &Path,
    dir: &Path,
    cipher: &dyn StorageCipher,
    presents: &[Present],
) -> Result<Vec<PathBuf>, DomainError> {
    let mut planned = Vec::with_capacity(presents.len());
    for present in presents {
        let path = entity_file_path(dir, present.id.as_str())?;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DomainError::StorageError(format!(
                    "failed to stat {}: {e}",
                    path.display()
                )));
            }
            Ok(_) => {
                return Err(DomainError::ValidationError(
                    "new present id collides with existing present id".to_owned(),
                ));
            }
        }
        planned.push(path);
    }
    for (index, (path, present)) in planned.iter().zip(presents).enumerate() {
        let scope = KeyScope::Group(present.group_id.clone());
        if let Err(err) = atomic_write_json_with_cipher(data_dir, path, present, cipher, &scope) {
            for rollback_path in &planned[..index] {
                let _ = delete_file(rollback_path);
            }
            return Err(err);
        }
    }
    Ok(planned)
}

#[async_trait]
impl PresentRepository for FilePresentRepository {
    async fn find_by_id(&self, id: &PresentId) -> Result<Option<Present>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let expected_pid = id.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            match read_verified_present(&data_dir, &path, &expected_pid, cipher.as_ref())? {
                PresentReadOutcome::Found(p) => Ok(Some(*p)),
                PresentReadOutcome::Missing => Ok(None),
                PresentReadOutcome::ShreddedGroup => Err(DomainError::StorageError(
                    "present belongs to a crypto-shredded group".to_owned(),
                )),
            }
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_by_group(&self, group_id: &GroupId) -> Result<Vec<Present>, DomainError> {
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_group = group_id.clone();
        tokio::task::spawn_blocking(move || {
            scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| gid == &target_group)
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
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                valid_ids.contains(gid)
            })
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create(&self, present: &Present) -> Result<(), DomainError> {
        if !present.id.is_valid() || !present.group_id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid present or group id".to_owned(),
            ));
        }
        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = entity_file_path(&self.dir, present.id.as_str())?;
        let scope = KeyScope::Group(present.group_id.clone());
        let cloned = present.clone();
        tokio::task::spawn_blocking(move || {
            atomic_write_json_with_cipher(&data_dir, &path, &cloned, cipher.as_ref(), &scope)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn create_many(&self, presents: &[Present]) -> Result<(), DomainError> {
        if presents.is_empty() {
            return Ok(());
        }
        let mut seen_ids = std::collections::BTreeSet::new();
        for present in presents {
            if !present.id.is_valid() || !present.group_id.is_valid() {
                return Err(DomainError::ValidationError(
                    "invalid present or group id".to_owned(),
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
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let owned = presents.to_vec();
        tokio::task::spawn_blocking(move || {
            write_new_presents(&data_dir, &dir, cipher.as_ref(), &owned).map(|_| ())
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
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let owned = new_presents.to_vec();
        tokio::task::spawn_blocking(move || {
            // Load and pre-validate all old present paths so rollback can restore them if needed.
            let old_presents_raw =
                scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                    gid == &target_group
                })?;
            let mut old_presents: Vec<(PathBuf, Present)> =
                Vec::with_capacity(old_presents_raw.len());
            for old in old_presents_raw {
                let path = entity_file_path(&dir, old.id.as_str())?;
                old_presents.push((path, old));
            }

            let written_paths = write_new_presents(&data_dir, &dir, cipher.as_ref(), &owned)?;

            // Now remove old presents, restoring any already-deleted old presents and removing
            // newly written presents if any unlink fails.
            let mut deleted_old: Vec<(PathBuf, Present)> = Vec::with_capacity(old_presents.len());
            for (old_path, old_present) in old_presents {
                if let Err(err) = delete_file(&old_path) {
                    for rollback_path in &written_paths {
                        let _ = delete_file(rollback_path);
                    }
                    for (restore_path, restore_present) in &deleted_old {
                        let _ = atomic_write_json_with_cipher(
                            &data_dir,
                            restore_path,
                            restore_present,
                            cipher.as_ref(),
                            &KeyScope::Group(target_group.clone()),
                        );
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
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let expected_pid = id.clone();
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || {
            let mut present =
                match read_verified_present(&data_dir, &path, &expected_pid, cipher.as_ref())? {
                    PresentReadOutcome::Found(p) => *p,
                    PresentReadOutcome::Missing => return Err(DomainError::NotFound),
                    PresentReadOutcome::ShreddedGroup => {
                        return Err(DomainError::StorageError(
                            "present belongs to a crypto-shredded group".to_owned(),
                        ));
                    }
                };
            let orig_group_id = present.group_id.clone();
            mutate(&mut present)?;
            if present.id != expected_pid || present.group_id != orig_group_id {
                return Err(DomainError::StorageError(
                    "mutated present id or group_id invariant violated".to_owned(),
                ));
            }
            let scope = KeyScope::Group(present.group_id.clone());
            atomic_write_json_with_cipher(&data_dir, &path, &present, cipher.as_ref(), &scope)?;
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_group = group_id.clone();
        let target_owned = target.clone();
        tokio::task::spawn_blocking(move || {
            let all = scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                gid == &target_group
            })?;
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_group = group_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                gid == &target_group
            })?;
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |_| true)?;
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_group = group_id.clone();
        let target_user = user_id.clone();
        tokio::task::spawn_blocking(move || {
            let all = scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                gid == &target_group
            })?;
            let mut released = 0usize;
            let scope = KeyScope::Group(target_group.clone());
            for mut present in all {
                if present.group_id == target_group
                    && present.claimed_by.as_ref() == Some(&target_user)
                {
                    present.claimed_by = None;
                    present.claimed_at = None;
                    present.purchased = false;
                    // Preserve `present.updated_at` so recipients see zero side-channel changes.
                    let path = entity_file_path(&dir, present.id.as_str())?;
                    atomic_write_json_with_cipher(
                        &data_dir,
                        &path,
                        &present,
                        cipher.as_ref(),
                        &scope,
                    )?;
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
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let target_group = group_id.clone();
        let target_old = old_creator.clone();
        let target_replacement = replacement.clone();
        tokio::task::spawn_blocking(move || {
            let all = scan_presents_filtered(&data_dir, &dir, cipher.as_ref(), |gid| {
                gid == &target_group
            })?;
            let mut scrubbed = 0usize;
            let scope = KeyScope::Group(target_group.clone());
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
                    atomic_write_json_with_cipher(
                        &data_dir,
                        &path,
                        &present,
                        cipher.as_ref(),
                        &scope,
                    )?;
                    scrubbed += 1;
                }
            }
            Ok(scrubbed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
