use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, delete_file_if_exists, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::ConsentRepository;
use crate::domain::entities::ConsentRecord;
use crate::domain::errors::DomainError;

/// Default hard cap on persisted anonymous visitor consent files (`anon__*.json`) to protect
/// small persistent volumes against unauthenticated disk-exhaustion floods.
/// Authenticated `user__*.json` records are NEVER evicted by this cap.
pub const DEFAULT_MAX_ANON_CONSENTS: usize = 10_000;

/// Supports `"user:"` / `"anon:"` (5 bytes) + full 128-char identifier + safety margin.
const MAX_SUBJECT_KEY_LEN: usize = 136;

/// Plain-file JSON repository for GDPR/ePrivacy/GPC consent audit records.
/// Stores each record at `<data_dir>/consents/<encoded_subject_key>.json` with `0600` permissions,
/// atomic write-temp-and-rename, bounded anonymous-record eviction, and `RwLock` synchronization.
pub struct FileConsentRepository {
    dir: PathBuf,
    max_anon_consents: usize,
    lock: RwLock<()>,
}

impl FileConsentRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir_buf = data_dir.into();
        Self::with_max_anon_consents(&dir_buf, DEFAULT_MAX_ANON_CONSENTS)
    }

    pub fn with_max_anon_consents(
        data_dir: &Path,
        max_anon_consents: usize,
    ) -> Result<Self, DomainError> {
        let dir = data_dir.join("consents");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            max_anon_consents: max_anon_consents.max(1),
            lock: RwLock::new(()),
        })
    }

    fn subject_file_path(&self, subject_key: &str) -> Result<PathBuf, DomainError> {
        let segment = encode_subject_key(subject_key)?;
        entity_file_path(&self.dir, &segment)
    }
}

/// Strictly validates a consent `subject_key`, requiring an explicit `"user:"` or `"anon:"`
/// namespace prefix so no unprefixed key can ever collide with an encoded filename segment.
fn encode_subject_key(subject_key: &str) -> Result<String, DomainError> {
    if subject_key.is_empty()
        || subject_key.len() > MAX_SUBJECT_KEY_LEN
        || !subject_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    {
        return Err(DomainError::ValidationError(
            "invalid consent subject key".to_owned(),
        ));
    }

    if let Some(rest) = subject_key.strip_prefix("user:") {
        if rest.is_empty() || rest.contains(':') {
            return Err(DomainError::ValidationError(
                "invalid user consent subject key".to_owned(),
            ));
        }
        return Ok(format!("user__{rest}"));
    }
    if let Some(rest) = subject_key.strip_prefix("anon:") {
        if rest.is_empty() || rest.contains(':') {
            return Err(DomainError::ValidationError(
                "invalid anonymous consent subject key".to_owned(),
            ));
        }
        return Ok(format!("anon__{rest}"));
    }

    Err(DomainError::ValidationError(
        "consent subject key must start with 'user:' or 'anon:'".to_owned(),
    ))
}

/// Enforces `max_anon_consents` before creating a new `anon__*.json` file:
/// 1. Prunes expired `anon__*.json` records (`expires_at <= now`).
/// 2. If still at or above `max_anon_consents`, evicts the oldest `anon__*.json` records by
///    `updated_at` ascending until strictly `< max_anon_consents`.
///
/// SECURITY / INTEGRITY INVARIANT: NEVER touches or evicts authenticated `user__*.json` files.
fn enforce_anon_consent_cap(
    dir: &Path,
    max_anon_consents: usize,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if !dir.exists() {
        return Ok(());
    }

    let entries = fs::read_dir(dir).map_err(|e| {
        DomainError::StorageError(format!(
            "failed to list consents directory {}: {e}",
            dir.display()
        ))
    })?;

    let mut anon_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to read consent directory entry during cap check"
                );
                continue;
            }
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name.starts_with("anon__") && file_name.ends_with(".json") {
            anon_paths.push(path);
        }
    }

    if anon_paths.len() < max_anon_consents {
        return Ok(());
    }

    // Pass 1: prune expired anonymous records first
    let mut active_anons: Vec<(DateTime<Utc>, String, PathBuf)> = Vec::new();
    for path in anon_paths {
        match read_json::<ConsentRecord>(&path) {
            Ok(Some(existing)) => {
                if existing.is_expired(now) {
                    delete_file(&path)?;
                } else {
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_owned();
                    active_anons.push((existing.updated_at, name, path));
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "removing unreadable anonymous consent file during cap enforcement"
                );
                delete_file(&path)?;
            }
        }
    }

    if active_anons.len() < max_anon_consents {
        return Ok(());
    }

    // Pass 2: evict oldest active anonymous records by `updated_at` ascending (deterministic tie-break)
    active_anons.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let to_evict = active_anons.len() - (max_anon_consents - 1);
    for (_, _, path) in active_anons.into_iter().take(to_evict) {
        delete_file(&path)?;
    }

    Ok(())
}

#[async_trait]
impl ConsentRepository for FileConsentRepository {
    async fn find(&self, subject_key: &str) -> Result<Option<ConsentRecord>, DomainError> {
        let Ok(path) = self.subject_file_path(subject_key) else {
            return Ok(None);
        };
        let _guard = self.lock.read().await;
        tokio::task::spawn_blocking(move || read_json::<ConsentRecord>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, record: &ConsentRecord) -> Result<(), DomainError> {
        let path = self.subject_file_path(&record.subject_key)?;
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        let max_anon = self.max_anon_consents;
        let cloned = record.clone();
        tokio::task::spawn_blocking(move || {
            if cloned.subject_key.starts_with("anon:") && !path.exists() {
                enforce_anon_consent_cap(&dir, max_anon, cloned.updated_at)?;
            }
            atomic_write_json(&path, &cloned)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, subject_key: &str) -> Result<bool, DomainError> {
        let Ok(path) = self.subject_file_path(subject_key) else {
            return Ok(false);
        };
        let _guard = self.lock.write().await;
        tokio::task::spawn_blocking(move || delete_file_if_exists(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, DomainError> {
        let _guard = self.lock.write().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || -> Result<usize, DomainError> {
            if !dir.exists() {
                return Ok(0);
            }

            let entries = fs::read_dir(&dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list consents directory {}: {e}",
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
                            "failed to read consent directory entry during prune"
                        );
                        continue;
                    }
                };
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

                match read_json::<ConsentRecord>(&path) {
                    Ok(Some(record)) => {
                        if record.is_expired(now) {
                            delete_file(&path)?;
                            deleted += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping unreadable consent file during prune"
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
    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;

    fn sample_record(
        subject_key: &str,
        updated_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> ConsentRecord {
        ConsentRecord {
            subject_key: subject_key.to_owned(),
            necessary: true,
            preferences: true,
            external_media: false,
            gpc_applied: false,
            locale: "en".to_owned(),
            policy_version: "2026-12-10".to_owned(),
            updated_at,
            expires_at,
        }
    }

    #[tokio::test]
    async fn anon_cap_evicts_oldest_anon_and_never_evicts_user_records() {
        let tmp = TempDir::new().unwrap();
        let repo = FileConsentRepository::with_max_anon_consents(tmp.path(), 3).unwrap();
        let base = Utc::now();
        let future = base + Duration::days(180);

        // Save 2 authenticated user records (even older than anonymous records!)
        let older = base - Duration::days(30);
        repo.save(&sample_record("user:alice", older, future))
            .await
            .unwrap();
        repo.save(&sample_record("user:bob", older + Duration::seconds(1), future))
            .await
            .unwrap();

        // Save 3 anonymous records (at capacity = 3)
        repo.save(&sample_record("anon:00000000000000000000000000000001", base, future))
            .await
            .unwrap();
        repo.save(&sample_record(
            "anon:00000000000000000000000000000002",
            base + Duration::seconds(10),
            future,
        ))
        .await
        .unwrap();
        repo.save(&sample_record(
            "anon:00000000000000000000000000000003",
            base + Duration::seconds(20),
            future,
        ))
        .await
        .unwrap();

        // 4th anonymous save MUST evict oldest anon (01) and NEVER evict user:alice or user:bob!
        repo.save(&sample_record(
            "anon:00000000000000000000000000000004",
            base + Duration::seconds(30),
            future,
        ))
        .await
        .unwrap();

        assert!(
            repo.find("anon:00000000000000000000000000000001")
                .await
                .unwrap()
                .is_none(),
            "oldest anonymous record must be evicted at cap"
        );
        assert!(
            repo.find("anon:00000000000000000000000000000002")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.find("anon:00000000000000000000000000000003")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.find("anon:00000000000000000000000000000004")
                .await
                .unwrap()
                .is_some()
        );
        assert!(repo.find("user:alice").await.unwrap().is_some());
        assert!(repo.find("user:bob").await.unwrap().is_some());

        // Updating an EXISTING anonymous record does NOT evict anything
        repo.save(&sample_record(
            "anon:00000000000000000000000000000002",
            base + Duration::seconds(40),
            future,
        ))
        .await
        .unwrap();
        assert!(
            repo.find("anon:00000000000000000000000000000003")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.find("anon:00000000000000000000000000000004")
                .await
                .unwrap()
                .is_some()
        );

        // Expired anonymous records are pruned before evicting active ones
        let expired_time = base + Duration::seconds(35);
        repo.save(&sample_record(
            "anon:00000000000000000000000000000003",
            base + Duration::seconds(50),
            expired_time,
        ))
        .await
        .unwrap();
        repo.save(&sample_record(
            "anon:00000000000000000000000000000005",
            base + Duration::seconds(60),
            future,
        ))
        .await
        .unwrap();
        // Record 03 was expired (even though its updated_at was newer than 04), so 03 is pruned and 04 survives!
        assert!(
            repo.find("anon:00000000000000000000000000000003")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.find("anon:00000000000000000000000000000004")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.find("anon:00000000000000000000000000000005")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn subject_key_strictly_requires_user_or_anon_prefix_and_supports_128_char_user_id() {
        let tmp = TempDir::new().unwrap();
        let repo = FileConsentRepository::new(tmp.path()).unwrap();
        let now = Utc::now();
        let future = now + Duration::days(180);

        // Unprefixed and spoofed keys are strictly rejected (prevents collision with `user:alice`)
        for bad_key in ["user__alice", "anon__abc", "alice", "other:alice", "user:", "anon:", "user:a:b"] {
            assert!(
                repo.save(&sample_record(bad_key, now, future))
                    .await
                    .is_err(),
                "expected subject key '{bad_key}' to be rejected"
            );
        }

        // Full 128-character UserId under `user:` prefix succeeds
        let long_uid = format!("user:{}", "a".repeat(128));
        repo.save(&sample_record(&long_uid, now, future))
            .await
            .unwrap();
        assert!(repo.find(&long_uid).await.unwrap().is_some());
    }
}
