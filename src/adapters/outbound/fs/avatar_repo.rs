use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::crypto::storage_cipher::PassthroughStorageCipher;
use crate::adapters::outbound::fs::storage::{
    atomic_write_bytes, canonical_rel_path, delete_file_if_exists, ensure_dir, peek_file_magic,
    read_regular_file_bounded,
};
use crate::application::ports::{
    AvatarFileMeta, AvatarRepository, AvatarStorageStats, StorageCipher, StoredAvatar,
};
use crate::domain::avatar::{AvatarFormat, MAX_AVATAR_BYTES};
use crate::domain::errors::DomainError;
use crate::domain::ids::AvatarId;
use crate::domain::pqc::{KeyScope, PQC_ENVELOPE_MAGIC, PQC_ENVELOPE_OVERHEAD_BYTES};

const ALL_FORMATS: [AvatarFormat; 3] = [AvatarFormat::Png, AvatarFormat::Jpeg, AvatarFormat::Webp];

pub struct FileAvatarRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    lock: RwLock<()>,
}

impl FileAvatarRepository {
    pub fn new(data_dir: &Path) -> Result<Self, DomainError> {
        Self::with_cipher(data_dir.to_path_buf(), Arc::new(PassthroughStorageCipher))
    }

    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("avatars");
        ensure_dir(&dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            lock: RwLock::new(()),
        })
    }

    fn avatar_path(&self, id: &AvatarId, format: AvatarFormat) -> Result<PathBuf, DomainError> {
        if !id.is_canonical() {
            return Err(DomainError::ValidationError(
                "invalid avatar identifier".to_owned(),
            ));
        }
        Ok(self.dir.join(format!("{}.{}", id.as_str(), format.extension())))
    }
}

fn scan_dir_stats(dir: &Path) -> Result<AvatarStorageStats, DomainError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AvatarStorageStats::default());
        }
        Err(e) => {
            return Err(DomainError::StorageError(format!(
                "failed to list avatars directory {}: {e}",
                dir.display()
            )));
        }
    };
    let mut stats = AvatarStorageStats::default();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_file()
        {
            stats.file_count += 1;
            stats.total_bytes = stats.total_bytes.saturating_add(meta.len());
        }
    }
    Ok(stats)
}

fn existing_avatar_size(dir: &Path, id: &AvatarId) -> u64 {
    if !id.is_canonical() {
        return 0;
    }
    for fmt in ALL_FORMATS {
        let path = dir.join(format!("{}.{}", id.as_str(), fmt.extension()));
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_file()
        {
            return meta.len();
        }
    }
    0
}

#[async_trait]
impl AvatarRepository for FileAvatarRepository {
    async fn save(
        &self,
        id: &AvatarId,
        format: AvatarFormat,
        bytes: &[u8],
    ) -> Result<(), DomainError> {
        if !id.is_canonical() {
            return Err(DomainError::ValidationError(
                "invalid avatar identifier".to_owned(),
            ));
        }
        if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
            return Err(DomainError::ValidationError(
                "Avatar image must be between 1 byte and 512 KiB.".to_owned(),
            ));
        }

        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        let path = self.avatar_path(id, format)?;
        let payload = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let to_write = if cipher.mode().is_enabled() {
                let rel_path = canonical_rel_path(&data_dir, &path)?;
                cipher.encrypt(&KeyScope::Instance, &rel_path, &payload)?
            } else {
                payload
            };
            atomic_write_bytes(&path, &to_write)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save_within_quota(
        &self,
        id: &AvatarId,
        format: AvatarFormat,
        bytes: &[u8],
        replacing: Option<&AvatarId>,
        max_files: usize,
        max_bytes: u64,
    ) -> Result<(), DomainError> {
        if !id.is_canonical() {
            return Err(DomainError::ValidationError(
                "invalid avatar identifier".to_owned(),
            ));
        }
        if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
            return Err(DomainError::ValidationError(
                "Avatar image must be between 1 byte and 512 KiB.".to_owned(),
            ));
        }

        let _guard = self.lock.write().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let path = self.avatar_path(id, format)?;
        let replacing_cloned = replacing.cloned();
        let payload = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            // Seal FIRST so `to_write.len()` accounts for the exact 1,188-byte APFAPQ01
            // envelope overhead when checking the 200 MiB persistent-disk storage cap!
            let to_write = if cipher.mode().is_enabled() {
                let rel_path = canonical_rel_path(&data_dir, &path)?;
                cipher.encrypt(&KeyScope::Instance, &rel_path, &payload)?
            } else {
                payload
            };

            let stats = scan_dir_stats(&dir)?;
            let replaced_bytes = replacing_cloned
                .as_ref()
                .map(|old_id| existing_avatar_size(&dir, old_id))
                .unwrap_or(0);
            let is_replacing_existing = replaced_bytes > 0;
            let projected_count = if is_replacing_existing {
                stats.file_count
            } else {
                stats.file_count.saturating_add(1)
            };
            let projected_bytes = stats
                .total_bytes
                .saturating_sub(replaced_bytes)
                .saturating_add(to_write.len() as u64);
            if projected_count > max_files || projected_bytes > max_bytes {
                return Err(DomainError::ValidationError(
                    "Avatar storage quota reached. Please remove an unused photo before uploading."
                        .to_owned(),
                ));
            }
            atomic_write_bytes(&path, &to_write)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn find(&self, id: &AvatarId) -> Result<Option<StoredAvatar>, DomainError> {
        if !id.is_canonical() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let data_dir = self.data_dir.clone();
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let id_cloned = id.clone();
        tokio::task::spawn_blocking(move || {
            let max_on_disk = MAX_AVATAR_BYTES.saturating_add(cipher.overhead_bytes());
            for fmt in ALL_FORMATS {
                let path = dir.join(format!("{}.{}", id_cloned.as_str(), fmt.extension()));
                // Never follow symlinks when serving avatar blobs from disk.
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(DomainError::StorageError(format!(
                            "failed to stat avatar {}: {e}",
                            path.display()
                        )));
                    }
                };
                if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > max_on_disk as u64
                {
                    return Ok(None);
                }
                let Some(raw) = read_regular_file_bounded(&path, max_on_disk)? else {
                    continue;
                };
                let rel_path = canonical_rel_path(&data_dir, &path)?;
                let bytes = cipher.decrypt(&KeyScope::Instance, &rel_path, &raw)?;
                if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
                    return Ok(None);
                }
                return Ok(Some(StoredAvatar {
                    id: id_cloned,
                    format: fmt,
                    bytes,
                }));
            }
            Ok(None)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn metadata(&self, id: &AvatarId) -> Result<Option<AvatarFileMeta>, DomainError> {
        if !id.is_canonical() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        let cipher = self.cipher.clone();
        let id_cloned = id.clone();
        tokio::task::spawn_blocking(move || {
            for fmt in ALL_FORMATS {
                let path = dir.join(format!("{}.{}", id_cloned.as_str(), fmt.extension()));
                match fs::symlink_metadata(&path) {
                    Ok(m) if m.file_type().is_file() => {
                        let on_disk = m.len() as usize;
                        // O(1) magic header peek (no ML-KEM decapsulation) to report exact
                        // decrypted image byte length in GDPR Art. 15/20 DSAR exports.
                        let is_pqc =
                            peek_file_magic(&path)?.is_some_and(|mag| &mag == PQC_ENVELOPE_MAGIC);
                        let plaintext_size = if is_pqc {
                            if !cipher.mode().is_enabled() {
                                return Err(DomainError::StorageError(format!(
                                    "avatar {} is encrypted with APFAPQ01 while PQ mode is disabled",
                                    path.display()
                                )));
                            }
                            on_disk.checked_sub(PQC_ENVELOPE_OVERHEAD_BYTES).ok_or_else(|| {
                                DomainError::StorageError(format!(
                                    "truncated APFAPQ01 avatar file {}",
                                    path.display()
                                ))
                            })?
                        } else {
                            if cipher.mode().is_strict() {
                                return Err(DomainError::StorageError(format!(
                                    "plaintext avatar {} rejected in pq-hybrid-strict mode",
                                    path.display()
                                )));
                            }
                            on_disk
                        };
                        return Ok(Some(AvatarFileMeta {
                            id: id_cloned,
                            format: fmt,
                            size_bytes: plaintext_size,
                        }));
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(DomainError::StorageError(format!(
                            "failed to stat avatar {}: {e}",
                            path.display()
                        )));
                    }
                }
            }
            Ok(None)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn stats(&self) -> Result<AvatarStorageStats, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || scan_dir_stats(&dir))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &AvatarId) -> Result<bool, DomainError> {
        if !id.is_canonical() {
            return Ok(false);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let id_str = id.as_str().to_owned();
        tokio::task::spawn_blocking(move || {
            let mut removed = false;
            for fmt in ALL_FORMATS {
                let path = dir.join(format!("{id_str}.{}", fmt.extension()));
                if delete_file_if_exists(&path)? {
                    removed = true;
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete_many(&self, ids: &[AvatarId]) -> Result<usize, DomainError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let valid_ids: Vec<String> = ids
            .iter()
            .filter(|id| id.is_canonical())
            .map(|id| id.as_str().to_owned())
            .collect();
        tokio::task::spawn_blocking(move || {
            let mut removed = 0usize;
            for id_str in valid_ids {
                let mut deleted_any_ext = false;
                for fmt in ALL_FORMATS {
                    let path = dir.join(format!("{id_str}.{}", fmt.extension()));
                    if delete_file_if_exists(&path)? {
                        deleted_any_ext = true;
                    }
                }
                if deleted_any_ext {
                    removed += 1;
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn list_ids_older_than(
        &self,
        cutoff: DateTime<Utc>,
    ) -> Result<Vec<AvatarId>, DomainError> {
        let _guard = self.lock.read().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    return Err(DomainError::StorageError(format!(
                        "failed to list avatars directory {}: {e}",
                        dir.display()
                    )));
                }
            };
            let mut ids = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if file_name.starts_with('.') {
                    continue;
                }
                let Some((stem, ext)) = file_name.rsplit_once('.') else {
                    continue;
                };
                if AvatarFormat::from_extension(ext).is_none() {
                    continue;
                }
                let candidate = AvatarId::new(stem);
                if !candidate.is_canonical() {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.file_type().is_file()
                    && let Ok(modified) = meta.modified()
                    && DateTime::<Utc>::from(modified) <= cutoff
                {
                    ids.push(candidate);
                }
            }
            Ok(ids)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
