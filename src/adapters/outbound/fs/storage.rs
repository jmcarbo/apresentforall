use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::application::ports::StorageCipher;
use crate::domain::entities::{BudgetPlan, Group, Present};
use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;
use crate::domain::pqc::{
    KeyScope, PQC_ENVELOPE_MAGIC, PQC_MAX_JSON_ENVELOPE_BYTES, PqMigrationReport,
    validate_canonical_rel_path,
};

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

/// Computes the canonical POSIX forward-slash relative path from `data_dir` to `path`
/// (e.g. `users/usr_123.json`, `budgets/grp_1/usr_2.json`, `avatars/av_123.png`).
pub fn canonical_rel_path(data_dir: &Path, path: &Path) -> Result<String, DomainError> {
    let rel = path.strip_prefix(data_dir).map_err(|_| {
        DomainError::StorageError(format!(
            "storage path {} escapes data_dir {}",
            path.display(),
            data_dir.display()
        ))
    })?;
    let mut parts: Vec<&str> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    DomainError::StorageError("non-UTF-8 storage path component".to_owned())
                })?;
                parts.push(s);
            }
            _ => {
                return Err(DomainError::StorageError(
                    "invalid non-normal component in storage path".to_owned(),
                ));
            }
        }
    }
    let joined = parts.join("/");
    validate_canonical_rel_path(&joined)?;
    Ok(joined)
}

/// Reads a regular (non-symlink) file up to `max_bytes`, returning `Ok(None)` if absent.
/// Rejects symlinks and oversized files before allocating full memory.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, DomainError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DomainError::StorageError(format!(
                "failed to stat file {}: {err}",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_file() {
        return Err(DomainError::StorageError(format!(
            "refusing to read non-regular file (e.g. symlink) {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(DomainError::StorageError(format!(
            "file {} exceeds maximum permitted size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DomainError::StorageError(format!(
                "failed to open file {}: {err}",
                path.display()
            )));
        }
    };
    let opened_meta = file.metadata().map_err(|err| {
        DomainError::StorageError(format!(
            "failed to fstat opened file {}: {err}",
            path.display()
        ))
    })?;
    let same_regular_file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            opened_meta.file_type().is_file()
                && opened_meta.dev() == meta.dev()
                && opened_meta.ino() == meta.ino()
        }
        #[cfg(not(unix))]
        {
            opened_meta.file_type().is_file()
        }
    };
    if !same_regular_file {
        return Err(DomainError::StorageError(format!(
            "file {} changed or became non-regular during open",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity((opened_meta.len() as usize).min(max_bytes));
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|err| {
        DomainError::StorageError(format!("failed to read file {}: {err}", path.display()))
    })?;
    if buf.len() > max_bytes {
        return Err(DomainError::StorageError(format!(
            "file {} exceeded maximum permitted size during read",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// Peeks at most the first 8 bytes of a regular file (non-symlink) to inspect magic headers in O(1).
pub fn peek_file_magic(path: &Path) -> Result<Option<[u8; 8]>, DomainError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DomainError::StorageError(format!(
                "failed to stat file {}: {err}",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_file() || meta.len() < 8 {
        return Ok(None);
    }
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DomainError::StorageError(format!(
                "failed to open file {}: {err}",
                path.display()
            )));
        }
    };
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(Some(magic)),
        Err(_) => Ok(None),
    }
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

/// Serializes `value` as JSON, seals it with `cipher` bound to `(scope, canonical_rel_path)`,
/// zeroizes the plaintext JSON buffer, and commits atomically (`0600` + fsync + rename).
pub fn atomic_write_json_with_cipher<T: Serialize>(
    data_dir: &Path,
    path: &Path,
    value: &T,
    cipher: &dyn StorageCipher,
    scope: &KeyScope,
) -> Result<(), DomainError> {
    let mut plaintext = Zeroizing::new(
        serde_json::to_vec_pretty(value)
            .map_err(|e| DomainError::StorageError(format!("failed to serialize JSON: {e}")))?,
    );
    plaintext.push(b'\n');
    if !cipher.mode().is_enabled() {
        return atomic_write_with_ext(path, &plaintext, "json");
    }
    let rel_path = canonical_rel_path(data_dir, path)?;
    let sealed = cipher.encrypt(scope, &rel_path, &plaintext)?;
    atomic_write_with_ext(path, &sealed, "json")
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
    let Some(bytes) = read_regular_file_bounded(path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_slice(&bytes).map_err(|e| {
        DomainError::StorageError(format!("failed to parse JSON file {}: {e}", path.display()))
    })?;
    Ok(Some(parsed))
}

/// Reads, decrypts/authenticates against `(expected_scope, canonical_rel_path)`, and deserializes
/// a JSON file, returning `Ok(None)` if absent.
pub fn read_json_with_cipher<T: DeserializeOwned>(
    data_dir: &Path,
    path: &Path,
    cipher: &dyn StorageCipher,
    expected_scope: &KeyScope,
) -> Result<Option<T>, DomainError> {
    let Some(raw) = read_regular_file_bounded(path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
        return Ok(None);
    };
    let rel_path = canonical_rel_path(data_dir, path)?;
    let plaintext = Zeroizing::new(cipher.decrypt(expected_scope, &rel_path, &raw)?);
    let parsed = serde_json::from_slice(&plaintext).map_err(|e| {
        DomainError::StorageError(format!("failed to parse JSON file {}: {e}", path.display()))
    })?;
    Ok(Some(parsed))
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
        if let Some(item) = read_json::<T>(&path)? {
            items.push(item);
        }
    }

    Ok(items)
}

/// Lists and decrypts all non-temporary `*.json` files in `dir` under `expected_scope`.
pub fn list_json_files_with_cipher<T: DeserializeOwned>(
    data_dir: &Path,
    dir: &Path,
    cipher: &dyn StorageCipher,
    expected_scope: &KeyScope,
) -> Result<Vec<T>, DomainError> {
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
        if let Some(item) = read_json_with_cipher::<T>(data_dir, &path, cipher, expected_scope)? {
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

/// Entity collections that store application records (migrated to PQC envelopes).
/// Intentionally excludes `"pq_keys"` so migration NEVER encrypts keyring files with themselves.
pub const ENTITY_COLLECTIONS: [&str; 9] = [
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

/// Directories scanned recursively for orphaned `.tmp-*` crash files (all 9 collections + `pq_keys`).
const TEMP_CLEANUP_DIRS: [&str; 10] = [
    "users",
    "groups",
    "presents",
    "sessions",
    "budgets",
    "mail_prefs",
    "mail_logs",
    "consents",
    "avatars",
    "pq_keys",
];

/// Scans `{users,groups,presents,sessions,budgets,mail_prefs,mail_logs,consents,avatars,pq_keys}`
/// (including nested subdirectories such as `budgets/<group_id>/` and `pq_keys/groups/`) under
/// `data_dir` and removes any orphaned `.tmp-*` crash-recovery file whose modification timestamp
/// is older than `max_age`.
pub fn cleanup_stale_temp_files(data_dir: &Path, max_age: Duration) -> Result<usize, DomainError> {
    let now = SystemTime::now();
    let mut removed = 0usize;

    for sub in TEMP_CLEANUP_DIRS {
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
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            removed += sweep_stale_temps_in_dir(&path, now, max_age)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !file_name.starts_with(".tmp-") {
            continue;
        }

        let modified = match meta.modified() {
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

/// Counts legacy unencrypted plaintext files across all 9 `ENTITY_COLLECTIONS` using an O(1)
/// 8-byte magic header check (without decrypting any files).
pub fn count_legacy_plaintext_files(data_dir: &Path) -> Result<usize, DomainError> {
    let mut count = 0usize;
    for sub in ENTITY_COLLECTIONS {
        let dir = data_dir.join(sub);
        if dir.exists() {
            count += count_plaintext_in_dir(&dir)?;
        }
    }
    Ok(count)
}

fn count_plaintext_in_dir(dir: &Path) -> Result<usize, DomainError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(DomainError::StorageError(format!(
                "failed to scan {} for plaintext files: {e}",
                dir.display()
            )));
        }
    };
    let mut count = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| {
            DomainError::StorageError(format!("failed to read entry in {}: {e}", dir.display()))
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(DomainError::StorageError(format!(
                    "failed to stat {}: {e}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_dir() {
            count += count_plaintext_in_dir(&path)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let is_pqc = peek_file_magic(&path)?.is_some_and(|m| &m == PQC_ENVELOPE_MAGIC);
        if !is_pqc {
            count += 1;
        }
    }
    Ok(count)
}

/// Crash-safe, idempotent startup migration upgrading legacy plaintext (or legacy Instance-scoped
/// group/present/budget) files into per-group & instance `APFAPQ01` post-quantum envelopes.
///
/// Executed BEFORE `TcpListener::bind` so zero HTTP requests can race with migration.
/// Dependency order:
/// 1. Instance-scoped collections (`users`, `sessions`, `consents`, `mail_prefs`, `mail_logs`, `avatars`)
/// 2. `groups/<gid>.json` -> provisions per-group X-Wing keyring & seals under `KeyScope::Group(gid)`
/// 3. `presents/<pid>.json` -> seals under `KeyScope::Group(present.group_id)` (skips orphans whose group is absent)
/// 4. `budgets/<gid>/<uid>.json` -> verifies `plan.group_id == gid` & seals under `KeyScope::Group(gid)`
pub fn migrate_data_dir_to_pqc(
    data_dir: &Path,
    cipher: &dyn StorageCipher,
    reencrypt_retired: bool,
) -> Result<PqMigrationReport, DomainError> {
    let mut report = PqMigrationReport::default();
    if !cipher.mode().is_enabled() {
        return Ok(report);
    }

    // Pass 1: Instance-scoped JSON collections + binary avatars
    for sub in ["users", "sessions", "consents", "mail_prefs", "mail_logs", "avatars"] {
        let dir = data_dir.join(sub);
        if !dir.exists() {
            continue;
        }
        let is_avatar = sub == "avatars";
        let max_len = if is_avatar {
            crate::domain::avatar::MAX_AVATAR_BYTES + cipher.overhead_bytes()
        } else {
            PQC_MAX_JSON_ENVELOPE_BYTES
        };
        let entries = fs::read_dir(&dir).map_err(|e| {
            DomainError::StorageError(format!("failed to list {}: {e}", dir.display()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                DomainError::StorageError(format!("failed to read entry in {}: {e}", dir.display()))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if !is_avatar && !name.ends_with(".json") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            report.files_scanned += 1;
            let Some(raw) = read_regular_file_bounded(&path, max_len)? else {
                continue;
            };
            let was_plaintext = !cipher.is_encrypted_blob(&raw);
            if !cipher.needs_reencryption(&KeyScope::Instance, &raw, reencrypt_retired) {
                continue;
            }
            let rel_path = canonical_rel_path(data_dir, &path)?;
            let plaintext = if was_plaintext {
                Zeroizing::new(raw)
            } else {
                Zeroizing::new(cipher.decrypt(&KeyScope::Instance, &rel_path, &raw)?)
            };
            let sealed = cipher.encrypt(&KeyScope::Instance, &rel_path, &plaintext)?;
            atomic_write_with_ext(&path, &sealed, if is_avatar { "bin" } else { "json" })?;
            if was_plaintext {
                report.files_migrated += 1;
            } else {
                report.files_reencrypted += 1;
            }
        }
    }

    // Pass 2: Groups -> provision per-group X-Wing keyring & seal under KeyScope::Group(gid)
    let groups_dir = data_dir.join("groups");
    let mut live_groups: std::collections::HashSet<GroupId> = std::collections::HashSet::new();
    if groups_dir.exists() {
        let entries = fs::read_dir(&groups_dir).map_err(|e| {
            DomainError::StorageError(format!("failed to list {}: {e}", groups_dir.display()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                DomainError::StorageError(format!("failed to read entry in groups dir: {e}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let gid_str = &name[..name.len() - 5];
            let gid = GroupId::new(gid_str);
            if !gid.is_valid() {
                continue;
            }
            live_groups.insert(gid.clone());
            let scope = KeyScope::Group(gid.clone());
            report.files_scanned += 1;

            let Some(raw) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
                continue;
            };
            let was_plaintext = !cipher.is_encrypted_blob(&raw);
            if !cipher.needs_reencryption(&scope, &raw, reencrypt_retired) {
                continue;
            }
            let rel_path = canonical_rel_path(data_dir, &path)?;
            let plaintext = if was_plaintext {
                Zeroizing::new(raw)
            } else {
                Zeroizing::new(cipher.decrypt(&scope, &rel_path, &raw)?)
            };
            let group: Group = serde_json::from_slice(&plaintext).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to parse group {} during PQC migration: {e}",
                    path.display()
                ))
            })?;
            if group.id != gid {
                return Err(DomainError::StorageError(format!(
                    "group id mismatch during PQC migration for {}",
                    path.display()
                )));
            }
            let had_key = cipher.group_key_info(&gid).is_some();
            let sealed = cipher.encrypt(&scope, &rel_path, &plaintext)?;
            atomic_write_with_ext(&path, &sealed, "json")?;
            if !had_key && cipher.group_key_info(&gid).is_some() {
                report.group_keyrings_provisioned += 1;
            }
            if was_plaintext {
                report.files_migrated += 1;
            } else {
                report.files_reencrypted += 1;
            }
        }
    }

    // Pass 3: Presents -> extract present.group_id & seal under KeyScope::Group(present.group_id)
    let presents_dir = data_dir.join("presents");
    if presents_dir.exists() {
        let entries = fs::read_dir(&presents_dir).map_err(|e| {
            DomainError::StorageError(format!("failed to list {}: {e}", presents_dir.display()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                DomainError::StorageError(format!("failed to read entry in presents dir: {e}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            report.files_scanned += 1;
            let Some(raw_bytes) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)?
            else {
                continue;
            };
            let raw = Zeroizing::new(raw_bytes);
            let was_plaintext = !cipher.is_encrypted_blob(&raw);
            // Fast skip if already sealed under a live group key that does not need re-encryption.
            if !was_plaintext
                && let Some(peeked_scope @ KeyScope::Group(_)) = cipher.peek_envelope_scope(&raw)
                && !cipher.needs_reencryption(&peeked_scope, &raw, reencrypt_retired)
            {
                continue;
            }

            let rel_path = canonical_rel_path(data_dir, &path)?;
            let decrypted_buf: Option<Zeroizing<Vec<u8>>> = if was_plaintext {
                None
            } else {
                match cipher.decrypt_resolve_scope(&rel_path, &raw)? {
                    crate::domain::pqc::ResolvedDecryption::Plaintext(b) => Some(Zeroizing::new(b)),
                    crate::domain::pqc::ResolvedDecryption::Decrypted { plaintext, .. } => {
                        Some(Zeroizing::new(plaintext))
                    }
                    crate::domain::pqc::ResolvedDecryption::ShreddedGroupKey => {
                        tracing::warn!(
                            file = %name,
                            "skipping orphaned present from crypto-shredded group during PQC migration"
                        );
                        report.orphaned_files_skipped += 1;
                        continue;
                    }
                }
            };
            let plaintext: &[u8] = match decrypted_buf.as_deref() {
                Some(b) => b.as_slice(),
                None => raw.as_slice(),
            };
            let present: Present = serde_json::from_slice(plaintext).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to parse present {} during PQC migration: {e}",
                    path.display()
                ))
            })?;
            if !live_groups.contains(&present.group_id) {
                tracing::warn!(
                    file = %name,
                    "skipping orphaned present whose parent group does not exist during PQC migration"
                );
                report.orphaned_files_skipped += 1;
                continue;
            }
            let scope = KeyScope::Group(present.group_id.clone());
            if !was_plaintext && !cipher.needs_reencryption(&scope, &raw, reencrypt_retired) {
                continue;
            }
            let sealed = cipher.encrypt(&scope, &rel_path, plaintext)?;
            atomic_write_with_ext(&path, &sealed, "json")?;
            if was_plaintext {
                report.files_migrated += 1;
            } else {
                report.files_reencrypted += 1;
            }
        }
    }

    // Pass 4: Budgets (<data_dir>/budgets/<gid>/<uid>.json) -> KeyScope::Group(gid)
    let budgets_dir = data_dir.join("budgets");
    if budgets_dir.exists() {
        let group_dirs = fs::read_dir(&budgets_dir).map_err(|e| {
            DomainError::StorageError(format!("failed to list {}: {e}", budgets_dir.display()))
        })?;
        for g_entry in group_dirs {
            let g_entry = g_entry.map_err(|e| {
                DomainError::StorageError(format!("failed to read budgets dir entry: {e}"))
            })?;
            let g_path = g_entry.path();
            let Ok(g_meta) = fs::symlink_metadata(&g_path) else {
                continue;
            };
            if !g_meta.file_type().is_dir() {
                continue;
            }
            let Some(gid_str) = g_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let gid = GroupId::new(gid_str);
            if !gid.is_valid() {
                continue;
            }
            if !live_groups.contains(&gid) {
                tracing::warn!(
                    dir = %gid_str,
                    "skipping orphaned budget directory whose parent group does not exist during PQC migration"
                );
                report.orphaned_files_skipped += 1;
                continue;
            }
            let scope = KeyScope::Group(gid.clone());
            let files = fs::read_dir(&g_path).map_err(|e| {
                DomainError::StorageError(format!("failed to list {}: {e}", g_path.display()))
            })?;
            for f_entry in files {
                let f_entry = f_entry.map_err(|e| {
                    DomainError::StorageError(format!("failed to read budget file entry: {e}"))
                })?;
                let path = f_entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name.starts_with('.') || !name.ends_with(".json") {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                report.files_scanned += 1;
                let Some(raw) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)? else {
                    continue;
                };
                let was_plaintext = !cipher.is_encrypted_blob(&raw);
                if !cipher.needs_reencryption(&scope, &raw, reencrypt_retired) {
                    continue;
                }
                let rel_path = canonical_rel_path(data_dir, &path)?;
                let plaintext = if was_plaintext {
                    Zeroizing::new(raw)
                } else {
                    Zeroizing::new(cipher.decrypt(&scope, &rel_path, &raw)?)
                };
                let plan: BudgetPlan = serde_json::from_slice(&plaintext).map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to parse budget {} during PQC migration: {e}",
                        path.display()
                    ))
                })?;
                if plan.group_id != gid {
                    return Err(DomainError::StorageError(format!(
                        "budget group_id mismatch during PQC migration for {}",
                        path.display()
                    )));
                }
                let sealed = cipher.encrypt(&scope, &rel_path, &plaintext)?;
                atomic_write_with_ext(&path, &sealed, "json")?;
                if was_plaintext {
                    report.files_migrated += 1;
                } else {
                    report.files_reencrypted += 1;
                }
            }
        }
    }

    report.legacy_plaintext_remaining = count_legacy_plaintext_files(data_dir)?;
    cipher.set_migration_complete(report.legacy_plaintext_remaining == 0);
    Ok(report)
}

/// Finds stale orphaned per-group keyrings (`pq_keys/groups/<gid>.json`) older than `max_age`
/// whose corresponding `groups/<gid>.json` does not exist, returning their `GroupId`s so the
/// maintenance orchestrator can clean up under `GroupLock` and crypto-shred safely.
pub fn find_stale_orphaned_group_key_ids(
    data_dir: &Path,
    max_age: Duration,
) -> Result<Vec<GroupId>, DomainError> {
    let keys_dir = data_dir.join("pq_keys").join("groups");
    if !keys_dir.exists() {
        return Ok(Vec::new());
    }
    let groups_dir = data_dir.join("groups");
    let now = SystemTime::now();
    let entries = fs::read_dir(&keys_dir).map_err(|e| {
        DomainError::StorageError(format!(
            "failed to list group keyrings dir {}: {e}",
            keys_dir.display()
        ))
    })?;
    let mut orphaned = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !name.ends_with(".json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let gid_str = &name[..name.len() - 5];
        let gid = GroupId::new(gid_str);
        if !gid.is_valid() {
            continue;
        }
        let group_file = groups_dir.join(format!("{gid_str}.json"));
        if group_file.exists() {
            continue;
        }
        if let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age >= max_age
        {
            orphaned.push(gid);
        }
    }
    Ok(orphaned)
}
