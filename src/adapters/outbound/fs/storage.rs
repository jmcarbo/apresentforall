use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::domain::errors::DomainError;

const MAX_SEGMENT_LEN: usize = 128;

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

/// Writes a pretty-printed human-readable JSON file atomically using
/// write-to-temp-file (`0600` on Unix) + fsync(file) + rename + fsync(parent dir).
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), DomainError> {
    let parent = path.parent().ok_or_else(|| {
        DomainError::StorageError(format!("invalid file path without parent: {}", path.display()))
    })?;
    ensure_dir(parent)?;

    let mut payload = serde_json::to_vec_pretty(value)
        .map_err(|e| DomainError::StorageError(format!("failed to serialize JSON: {e}")))?;
    payload.push(b'\n');

    let tmp_name = format!(".tmp-{}.json", Uuid::new_v4().simple());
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
        file.write_all(&payload)?;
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
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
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
