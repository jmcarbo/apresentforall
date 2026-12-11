use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::domain::errors::DomainError;

const MAX_SEGMENT_LEN: usize = 140;

/// Ensures a directory exists on disk with restrictive `0700` permissions on Unix.
pub fn ensure_dir(dir: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to create directory {}: {e}",
                    dir.display()
                ))
            })?;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            DomainError::StorageError(format!(
                "failed to set permissions on directory {}: {e}",
                dir.display()
            ))
        })?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| {
            DomainError::StorageError(format!(
                "failed to create directory {}: {e}",
                dir.display()
            ))
        })?;
    }

    Ok(())
}

/// Writes raw bytes atomically using
/// write-to-temp-file (`0600` on Unix) + fsync(file) + rename + fsync(parent dir).
pub fn atomic_write_bytes(path: &Path, payload: &[u8]) -> Result<(), DomainError> {
    atomic_write_with_ext(path, payload, "bin")
}

/// Writes a pretty-printed human-readable JSON file atomically using
/// write-to-temp-file (`0600` on Unix) + fsync(file) + rename + fsync(parent dir).
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), DomainError> {
    let mut payload = serde_json::to_vec_pretty(value)
        .map_err(|e| DomainError::StorageError(format!("failed to serialize JSON: {e}")))?;
    payload.push(b'\n');
    atomic_write_with_ext(path, &payload, "json")
}

fn atomic_write_with_ext(path: &Path, payload: &[u8], tmp_ext: &str) -> Result<(), DomainError> {
    let parent = path.parent().ok_or_else(|| {
        DomainError::StorageError(format!("invalid file path without parent: {}", path.display()))
    })?;
    ensure_dir(parent)?;

    let tmp_name = format!(".tmp-{}.{tmp_ext}", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::StorageError(format!(
            "failed to write temporary file {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DomainError::StorageError(format!(
            "failed to atomically rename {} to {}: {err}",
            tmp_path.display(),
            path.display()
        )));
    }

    // Best-effort sync of parent directory for crash durability of the rename entry.
    if let Ok(dir_file) = File::open(parent)
        && let Err(err) = dir_file.sync_all()
    {
        tracing::warn!(
            dir = %parent.display(),
            error = %err,
            "parent directory fsync failed after atomic rename"
        );
    }

    Ok(())
}

/// Reads and deserializes a JSON file, returning `Ok(None)` if the file does not exist.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, DomainError> {
    match fs::read(path) {
        Ok(bytes) => {
            let parsed = serde_json::from_slice(&bytes).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to parse JSON file {}: {e}",
                    path.display()
                ))
            })?;
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(DomainError::StorageError(format!(
            "failed to read file {}: {err}",
            path.display()
        ))),
    }
}

/// Lists and deserializes all non-temporary `*.json` files in a directory.
pub fn list_json_files<T: DeserializeOwned>(dir: &Path) -> Result<Vec<T>, DomainError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let entries = fs::read_dir(dir).map_err(|e| {
        DomainError::StorageError(format!("failed to list directory {}: {e}", dir.display()))
    })?;

    let mut items = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            DomainError::StorageError(format!(
                "failed to read directory entry in {}: {e}",
                dir.display()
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
        if let Some(item) = read_json::<T>(&path)? {
            items.push(item);
        }
    }

    Ok(items)
}

/// Removes a file if it exists (idempotent).
pub fn delete_file(path: &Path) -> Result<(), DomainError> {
    let _ = delete_file_if_exists(path)?;
    Ok(())
}

/// Removes a file if it exists, returning `Ok(true)` if removed or `Ok(false)` if absent.
pub fn delete_file_if_exists(path: &Path) -> Result<bool, DomainError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DomainError::StorageError(format!(
            "failed to delete file {}: {err}",
            path.display()
        ))),
    }
}

/// Defense-in-depth path builder: validates that `id` is a safe single filename segment
/// (non-empty, bounded length, strictly ASCII alphanumeric/`-`/`_`) before joining.
pub fn entity_file_path(dir: &Path, id: &str) -> Result<PathBuf, DomainError> {
    if id.is_empty()
        || id.len() > MAX_SEGMENT_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::ValidationError(
            "invalid entity identifier".to_owned(),
        ));
    }
    Ok(dir.join(format!("{id}.json")))
}

const DATA_COLLECTIONS: [&str; 9] = [
    "users",
    "groups",
    "presents",
    "sessions",
    "budgets",
    "mail_prefs",
    "mail_logs",
    "consents",
    "avatars",
];

/// Scans `{users,groups,presents,sessions,budgets,mail_prefs,mail_logs,consents,avatars}` (including nested
/// subdirectories such as `budgets/<group_id>/`) under `data_dir` and removes any orphaned `.tmp-*`
/// crash-recovery file whose modification timestamp is older than `max_age`.
/// Fresh in-flight temp files, `.json` entity files, and persisted avatar blobs are left untouched.
pub fn cleanup_stale_temp_files(data_dir: &Path, max_age: Duration) -> Result<usize, DomainError> {
    let now = SystemTime::now();
    let mut removed = 0usize;

    for sub in DATA_COLLECTIONS {
        let dir = data_dir.join(sub);
        if !dir.exists() {
            continue;
        }
        removed += sweep_stale_temps_in_dir(&dir, now, max_age)?;
    }

    Ok(removed)
}

fn sweep_stale_temps_in_dir(
    dir: &Path,
    now: SystemTime,
    max_age: Duration,
) -> Result<usize, DomainError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(DomainError::StorageError(format!(
                "failed to list directory {} for temp cleanup: {e}",
                dir.display()
            )));
        }
    };

    let mut removed = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to read directory entry during stale temp cleanup"
                );
                continue;
            }
        };

        let path = entry.path();
        if path.is_dir() {
            removed += sweep_stale_temps_in_dir(&path, now, max_age)?;
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !file_name.starts_with(".tmp-") {
            continue;
        }

        let modified = match entry.metadata().and_then(|m| m.modified()) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to read mtime for temp file during cleanup"
                );
                continue;
            }
        };

        if let Ok(age) = now.duration_since(modified)
            && age >= max_age
        {
            delete_file(&path)?;
            removed += 1;
        }
    }

    Ok(removed)
}
