use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::envelope::peek_envelope_header;
use crate::application::ports::StorageCipher;
use crate::domain::entities::{BudgetPlan, Group, Present};
use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;
use crate::domain::pqc::{
    KeyScope, PQC_ENVELOPE_OVERHEAD_BYTES, PQC_ENVELOPE_VERSION, PQC_INSTANCE_SCOPED_COLLECTIONS,
    PQC_MAX_JSON_ENVELOPE_BYTES, PQC_SCOPE_KIND_GROUP, PQC_SCOPE_KIND_INSTANCE, PqMigrationReport,
    validate_canonical_rel_path,
};

const MAX_SEGMENT_LEN: usize = 140;

/// Missing paths are normal during startup. Never treat a symlink, including a
/// dangling one, as a collection directory or confuse a stat failure with absence.
pub(crate) fn directory_exists(dir: &Path) -> Result<bool, DomainError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(DomainError::StorageError(format!(
            "refusing non-directory or symlink at {}",
            dir.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(DomainError::StorageError(format!(
            "failed to stat directory {}: {e}",
            dir.display()
        ))),
    }
}

/// Ensures a directory exists on disk with restrictive `0700` permissions on Unix.
pub fn ensure_dir(dir: &Path) -> Result<(), DomainError> {
    directory_exists(dir)?;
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

        // Change permissions via the verified handle, never by following a replaced path.
        use std::os::unix::fs::MetadataExt;
        let verified = (|| -> std::io::Result<File> {
            let metadata = fs::symlink_metadata(dir)?;
            let handle = File::open(dir)?;
            let opened = handle.metadata()?;
            if !metadata.is_dir()
                || metadata.dev() != opened.dev()
                || metadata.ino() != opened.ino()
            {
                return Err(std::io::Error::other("directory changed during open"));
            }
            Ok(handle)
        })()
        .map_err(|e| {
            DomainError::StorageError(format!("failed to verify directory {}: {e}", dir.display()))
        })?;
        verified
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to set permissions on directory {}: {e}",
                    dir.display()
                ))
            })?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| {
            DomainError::StorageError(format!("failed to create directory {}: {e}", dir.display()))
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

fn open_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<(File, usize)>, DomainError> {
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
    Ok(Some((file, (opened_meta.len() as usize).min(max_bytes))))
}

/// Reads a regular (non-symlink) file up to `max_bytes`, returning `Ok(None)` if absent.
/// Rejects symlinks and oversized files before allocating full memory.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, DomainError> {
    let Some((file, capacity)) = open_regular_file_bounded(path, max_bytes)? else {
        return Ok(None);
    };
    let mut buf = Vec::with_capacity(capacity);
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
    let Some((mut file, len)) = open_regular_file_bounded(path, usize::MAX)? else {
        return Ok(None);
    };
    if len < 8 {
        return Ok(None);
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).map_err(|e| {
        DomainError::StorageError(format!("failed to read header {}: {e}", path.display()))
    })?;
    Ok(Some(magic))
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
    sync_directory(replace_json_with_cipher(data_dir, path, value, cipher, scope)?)
}

/// A successful rename is already visible. The caller must sync the returned
/// directory before treating the replacement as durable across power failure.
pub(super) fn replace_json_with_cipher<'a, T: Serialize>(
    data_dir: &Path,
    path: &'a Path,
    value: &T,
    cipher: &dyn StorageCipher,
    scope: &KeyScope,
) -> Result<&'a Path, DomainError> {
    let mut plaintext = Zeroizing::new(
        serde_json::to_vec_pretty(value)
            .map_err(|e| DomainError::StorageError(format!("failed to serialize JSON: {e}")))?,
    );
    plaintext.push(b'\n');
    if !cipher.mode().is_enabled() {
        return replace_with_ext(path, &plaintext, "json");
    }
    let rel_path = canonical_rel_path(data_dir, path)?;
    let sealed = cipher.encrypt(scope, &rel_path, &plaintext)?;
    replace_with_ext(path, &sealed, "json")
}

fn atomic_write_with_ext(path: &Path, payload: &[u8], tmp_ext: &str) -> Result<(), DomainError> {
    sync_directory(replace_with_ext(path, payload, tmp_ext)?)
}

fn replace_with_ext<'a>(
    path: &'a Path,
    payload: &[u8],
    tmp_ext: &str,
) -> Result<&'a Path, DomainError> {
    // Never replace a readable record with a file too large for the bounded reader.
    if tmp_ext == "json" && payload.len() > PQC_MAX_JSON_ENVELOPE_BYTES {
        return Err(DomainError::StorageError(format!(
            "JSON record {} exceeds the on-disk size limit",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        DomainError::StorageError(format!(
            "invalid file path without parent: {}",
            path.display()
        ))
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

    Ok(parent)
}

/// Commit a directory entry change, including an atomic rename or unlink.
pub(super) fn sync_directory(dir: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|err| {
            DomainError::StorageError(format!(
                "failed to sync directory {}: {err}",
                dir.display()
            ))
        })?;
    #[cfg(not(unix))]
    let _ = dir;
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
    if !directory_exists(dir)? {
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
    if !directory_exists(dir)? {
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
pub const ENTITY_COLLECTIONS: [&str; 10] = [
    "users",
    "groups",
    "presents",
    "sessions",
    "budgets",
    "mail_prefs",
    "mail_logs",
    "mail_outbox",
    "consents",
    "avatars",
];

/// Scans all entity collections and `pq_keys`
/// (including nested subdirectories such as `budgets/<group_id>/` and `pq_keys/groups/`) under
/// `data_dir` and removes any orphaned `.tmp-*` crash-recovery file whose modification timestamp
/// is older than `max_age`.
pub fn cleanup_stale_temp_files(data_dir: &Path, max_age: Duration) -> Result<usize, DomainError> {
    let now = SystemTime::now();
    let mut removed = 0usize;

    for sub in ENTITY_COLLECTIONS.into_iter().chain(["pq_keys"]) {
        let dir = data_dir.join(sub);
        if !directory_exists(&dir)? {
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

/// Counts records awaiting migration, including plaintext, v1, and legacy instance scopes.
pub fn count_legacy_plaintext_files(data_dir: &Path) -> Result<usize, DomainError> {
    scan_storage(data_dir, None)
}

/// Check the wire format and collection scope even when startup migration is off.
/// The AEAD and exact key scope are verified separately when opening a record.
pub fn verify_strict_storage(
    data_dir: &Path,
    cipher: &dyn StorageCipher,
) -> Result<usize, DomainError> {
    scan_storage(data_dir, Some(cipher))
}

fn scan_storage(data_dir: &Path, strict: Option<&dyn StorageCipher>) -> Result<usize, DomainError> {
    let mut count = 0usize;
    for sub in ENTITY_COLLECTIONS {
        let dir = data_dir.join(sub);
        if directory_exists(&dir)? {
            count += count_plaintext_in_dir(&dir, sub, strict)?;
        }
    }
    Ok(count)
}

fn check_record(
    path: &Path,
    collection: &str,
    strict: Option<&dyn StorageCipher>,
) -> Result<bool, DomainError> {
    let max_len = if collection == "avatars" {
        crate::domain::avatar::MAX_AVATAR_BYTES + PQC_ENVELOPE_OVERHEAD_BYTES
    } else {
        PQC_MAX_JSON_ENVELOPE_BYTES
    };
    let Some((mut file, len)) = open_regular_file_bounded(path, max_len)? else {
        return Ok(false);
    };
    let mut prefix = Zeroizing::new([0u8; PQC_ENVELOPE_OVERHEAD_BYTES]);
    let bytes = &mut prefix[..len.min(PQC_ENVELOPE_OVERHEAD_BYTES)];
    file.read_exact(bytes).map_err(|e| {
        DomainError::StorageError(format!("failed to inspect storage envelope: {e}"))
    })?;
    let Some(header) = peek_envelope_header(bytes)? else {
        return Ok(false);
    };
    let expected_kind = match collection {
        "groups" | "presents" | "budgets" => PQC_SCOPE_KIND_GROUP,
        _ => PQC_SCOPE_KIND_INSTANCE,
    };
    if header.version != PQC_ENVELOPE_VERSION || header.scope_kind != expected_kind {
        if strict.is_none() {
            return Ok(false);
        }
        return Err(DomainError::StorageError(
            "strict mode requires migration of legacy envelopes in pq-hybrid mode on a trusted volume".to_owned()
        ));
    }
    let Some(cipher) = strict else {
        return Ok(true);
    };
    let valid_key = match (collection, cipher.peek_envelope_scope(bytes)) {
        ("groups", Some(KeyScope::Group(gid))) => path.file_stem() == Some(gid.as_str().as_ref()),
        ("budgets", Some(KeyScope::Group(gid))) => {
            path.parent().and_then(Path::file_name) == Some(gid.as_str().as_ref())
        }
        ("presents", Some(KeyScope::Group(_))) => true,
        // A crash may leave orphaned records after their parent group was shredded.
        ("presents", None) => true,
        ("budgets", None) => path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .is_some_and(|id| {
                let group = GroupId::new(id);
                group.is_valid() && cipher.group_key_info(&group).is_none()
            }),
        (_, Some(KeyScope::Instance)) => expected_kind == PQC_SCOPE_KIND_INSTANCE,
        _ => false,
    };
    if !valid_key {
        return Err(DomainError::StorageError(format!(
            "missing or mismatched storage key in {collection}; check the restored keyrings"
        )));
    }
    Ok(true)
}

fn count_plaintext_in_dir(
    dir: &Path,
    collection: &str,
    strict: Option<&dyn StorageCipher>,
) -> Result<usize, DomainError> {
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
            count += count_plaintext_in_dir(&path, collection, strict)?;
            continue;
        }
        if !meta.file_type().is_file() {
            if strict.is_some() {
                return Err(DomainError::StorageError(format!(
                    "non-regular entry in {collection}"
                )));
            }
            continue;
        }
        if !check_record(&path, collection, strict)? {
            count += 1;
        }
    }
    Ok(count)
}

/// Only the startup migrator can open an old instance-scoped group record in strict mode.
/// Verify the original AAD here and check the entity's identifiers before re-sealing it.
/// The cipher still rejects v1 records in strict mode.
fn decrypt_for_group_migration(
    cipher: &dyn StorageCipher,
    group_scope: &KeyScope,
    rel_path: &str,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DomainError> {
    let source_scope = if cipher.peek_envelope_scope(raw) == Some(KeyScope::Instance) {
        &KeyScope::Instance
    } else {
        group_scope
    };
    cipher
        .decrypt(source_scope, rel_path, raw)
        .map(Zeroizing::new)
}

/// Crash-safe, idempotent startup migration upgrading legacy plaintext (or legacy Instance-scoped
/// group/present/budget) files into per-group & instance `APFAPQ01` post-quantum envelopes.
///
/// Executed BEFORE `TcpListener::bind` so zero HTTP requests can race with migration.
/// Dependency order:
/// 1. All instance-scoped collections, including pending mail and binary avatars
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
    for sub in PQC_INSTANCE_SCOPED_COLLECTIONS {
        let dir = data_dir.join(sub);
        if !directory_exists(&dir)? {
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
            if is_avatar && plaintext.len() > crate::domain::avatar::MAX_AVATAR_BYTES {
                return Err(DomainError::StorageError(format!(
                    "oversized avatar during migration: {}",
                    path.display()
                )));
            }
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
    if directory_exists(&groups_dir)? {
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
                decrypt_for_group_migration(cipher, &scope, &rel_path, &raw)?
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
    if directory_exists(&presents_dir)? {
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
            if !present.id.is_valid() || path.file_stem() != Some(present.id.as_str().as_ref()) {
                return Err(DomainError::StorageError(format!(
                    "present id mismatch during PQC migration for {}",
                    path.display()
                )));
            }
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
    if directory_exists(&budgets_dir)? {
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
                let Some(raw) = read_regular_file_bounded(&path, PQC_MAX_JSON_ENVELOPE_BYTES)?
                else {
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
                    decrypt_for_group_migration(cipher, &scope, &rel_path, &raw)?
                };
                let plan: BudgetPlan = serde_json::from_slice(&plaintext).map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to parse budget {} during PQC migration: {e}",
                        path.display()
                    ))
                })?;
                if plan.group_id != gid
                    || !plan.user_id.is_valid()
                    || path.file_stem() != Some(plan.user_id.as_str().as_ref())
                {
                    return Err(DomainError::StorageError(format!(
                        "budget entity id mismatch during PQC migration for {}",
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
    if !directory_exists(&data_dir.join("pq_keys"))? {
        return Ok(Vec::new());
    }
    let keys_dir = data_dir.join("pq_keys").join("groups");
    if !directory_exists(&keys_dir)? {
        return Ok(Vec::new());
    }
    let groups_dir = data_dir.join("groups");
    if !directory_exists(&groups_dir)? {
        // A missing collection may indicate a detached or partially restored volume.
        return Ok(Vec::new());
    }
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
        match fs::symlink_metadata(&group_file) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DomainError::StorageError(format!(
                    "failed to stat group file {}: {e}",
                    group_file.display()
                )));
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::outbound::crypto::storage_cipher::{
        PassthroughStorageCipher, PostQuantumStorageCipher,
    };
    use crate::adapters::outbound::fs::group_repo::FileGroupRepository;
    use crate::adapters::outbound::fs::mail_outbox_repo::FileMailOutboxRepository;
    use crate::adapters::outbound::fs::present_repo::FilePresentRepository;
    use crate::application::ports::{GroupRepository, MailOutboxRepository, PresentRepository};
    use crate::config::PqcConfig;
    use crate::domain::entities::{MailBatch, MailEventKind, PendingMailEvent};
    use crate::domain::pqc::PqEncryptionMode;
    use chrono::Utc;
    use serde_json::json;
    use std::sync::Arc;

    fn strict_cipher(dir: &Path) -> Arc<PostQuantumStorageCipher> {
        Arc::new(
            PostQuantumStorageCipher::initialize(
                dir,
                &PqcConfig {
                    mode: PqEncryptionMode::PqHybridStrict,
                    master_key: Some(Zeroizing::new([42; 32])),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
    }

    fn group(id: &str) -> Group {
        serde_json::from_value(json!({
            "id": id, "name": "Circle", "invite_code": "INVITE",
            "created_by": "alice", "member_ids": ["alice"], "created_at": Utc::now()
        }))
        .unwrap()
    }

    fn present(id: &str, group: &Group) -> Present {
        serde_json::from_value(json!({
            "id": id, "group_id": group.id, "recipient_id": "alice",
            "name": "Gift", "description": "", "url": "", "purchased": false,
            "created_at": Utc::now(), "updated_at": Utc::now()
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn encrypted_search_and_import_preserve_group_isolation() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cipher = strict_cipher(dir);
        let groups = FileGroupRepository::with_cipher(dir, cipher.clone()).unwrap();
        let presents = FilePresentRepository::with_cipher(dir, cipher.clone()).unwrap();
        let a = group("a");
        let b = group("b");
        groups.create(&a).await.unwrap();
        groups.create(&b).await.unwrap();
        let ids = [b.id.clone(), a.id.clone(), a.id.clone()];
        assert_eq!(
            groups.find_many_by_ids(&ids).await.unwrap(),
            [b.clone(), a.clone()]
        );

        let first = present("one", &a);
        let sibling = present("two", &b);
        presents
            .create_many(&[first.clone(), sibling.clone()])
            .await
            .unwrap();
        let selected = [a.id.clone()].into_iter().collect();
        assert_eq!(presents.list_by_groups(&selected).await.unwrap(), [first]);
        let sibling_path = dir.join("presents/two.json");
        let sealed = fs::read(&sibling_path).unwrap();
        assert_eq!(
            cipher.peek_envelope_scope(&sealed),
            Some(KeyScope::Group(b.id.clone()))
        );

        let collision = present("two", &a);
        assert!(
            presents
                .replace_group_presents(&a.id, &[collision])
                .await
                .is_err()
        );
        let next = present("three", &a);
        assert_eq!(
            presents
                .replace_group_presents(&a.id, std::slice::from_ref(&next))
                .await
                .unwrap(),
            1
        );
        assert_eq!(presents.list_by_groups(&selected).await.unwrap(), [next]);
        assert_eq!(fs::read(sibling_path).unwrap(), sealed);
        assert_eq!(verify_strict_storage(dir, cipher.as_ref()).unwrap(), 0);
    }

    fn pending_batch() -> MailBatch {
        MailBatch {
            id: "batch".into(),
            recipient: "alice".into(),
            group: "family".into(),
            kind: MailEventKind::MemberJoined,
            deadline: Utc::now(),
            sealed: false,
            events: vec![PendingMailEvent {
                actor: "bob".into(),
                wish: None,
                count: 1,
            }],
        }
    }

    #[test]
    fn outbox_rejects_misnamed_invalid_and_oversized_plaintext_batches() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let repo = FileMailOutboxRepository::with_cipher(dir, Arc::new(PassthroughStorageCipher))
            .unwrap();
        let path = dir.join("mail_outbox/batch.json");
        let mut batch = pending_batch();
        batch.id = "different".into();
        atomic_write_json(&path, &batch).unwrap();
        assert!(repo.load().is_err());
        batch = pending_batch();
        batch.events[0].actor = "../bad".into();
        atomic_write_json(&path, &batch).unwrap();
        assert!(repo.load().is_err());
        batch = pending_batch();
        let limit = crate::domain::entities::MAX_PENDING_MAIL_EVENTS;
        batch.events = vec![batch.events[0].clone(); limit + 1];
        let bytes = serde_json::to_vec(&batch).unwrap();
        assert!(bytes.len() < PQC_MAX_JSON_ENVELOPE_BYTES);
        fs::write(&path, bytes).unwrap();
        assert!(repo.load().is_err());
    }

    #[tokio::test]
    async fn outbox_migrates_recovers_and_binds_batches_to_their_path() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cipher = strict_cipher(dir);
        let repo = FileMailOutboxRepository::with_cipher(dir, cipher.clone()).unwrap();
        let mut batch = pending_batch();
        let path = dir.join("mail_outbox/batch.json");
        atomic_write_json(&path, &batch).unwrap();
        assert_eq!(verify_strict_storage(dir, cipher.as_ref()).unwrap(), 1);
        let report = migrate_data_dir_to_pqc(dir, cipher.as_ref(), false).unwrap();
        assert_eq!(report.files_migrated, 1);
        assert_eq!(repo.load().unwrap(), vec![batch.clone()]);
        batch.sealed = true;
        repo.save(&batch).await.unwrap().require_durable().unwrap();
        let raw = fs::read(&path).unwrap();
        assert_eq!(cipher.peek_envelope_scope(&raw), Some(KeyScope::Instance));
        assert_eq!(verify_strict_storage(dir, cipher.as_ref()).unwrap(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::write(dir.join("mail_outbox/.tmp-incomplete.json"), b"{").unwrap();
        let reopened = FileMailOutboxRepository::with_cipher(dir, cipher).unwrap();
        assert_eq!(reopened.load().unwrap(), vec![batch.clone()]);
        assert_eq!(cleanup_stale_temp_files(dir, Duration::ZERO).unwrap(), 1);
        let moved = dir.join("mail_outbox/other.json");
        fs::rename(&path, &moved).unwrap();
        assert!(reopened.load().is_err());
        fs::rename(&moved, &path).unwrap();
        reopened.delete(&batch.id).await.unwrap();
        reopened.delete(&batch.id).await.unwrap();
        assert!(reopened.load().unwrap().is_empty());
    }

    #[test]
    fn strict_startup_checks_version_scope_and_key_availability() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cipher = strict_cipher(dir);
        let path = dir.join("groups/a.json");
        let budget = dir.join("budgets/a/alice.json");
        let instance = KeyScope::Instance;
        atomic_write_json_with_cipher(dir, &path, &group("a"), cipher.as_ref(), &instance).unwrap();
        let plan = json!({"user_id":"alice","group_id":"a","updated_at":Utc::now()});
        atomic_write_json_with_cipher(dir, &budget, &plan, cipher.as_ref(), &instance).unwrap();
        assert_eq!(count_legacy_plaintext_files(dir).unwrap(), 2);
        assert!(verify_strict_storage(dir, cipher.as_ref()).is_err());
        let report = migrate_data_dir_to_pqc(dir, cipher.as_ref(), false).unwrap();
        assert_eq!(report.files_reencrypted, 2);
        assert_eq!(verify_strict_storage(dir, cipher.as_ref()).unwrap(), 0);

        let mut budget_record = fs::read(&budget).unwrap();
        budget_record[12] ^= 1;
        fs::write(&budget, &budget_record).unwrap();
        assert!(verify_strict_storage(dir, cipher.as_ref()).is_err());
        budget_record[12] ^= 1;
        fs::write(&budget, &budget_record).unwrap();

        let mut record = fs::read(&path).unwrap();
        record[8] = 1;
        fs::write(&path, &record).unwrap();
        assert_eq!(count_legacy_plaintext_files(dir).unwrap(), 1);
        assert!(verify_strict_storage(dir, cipher.as_ref()).is_err());
        assert!(migrate_data_dir_to_pqc(dir, cipher.as_ref(), false).is_err());
        record[8] = PQC_ENVELOPE_VERSION;
        record[12] ^= 1;
        fs::write(&path, &record).unwrap();
        assert!(verify_strict_storage(dir, cipher.as_ref()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn collection_symlinks_are_rejected_before_chmod_cleanup_or_migration() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cipher = strict_cipher(dir);
        let target = dir.join("external");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(target.join(".tmp-test"), b"abc").unwrap();
        fs::write(target.join("record.json"), b"{}").unwrap();
        let link = dir.join("users");
        symlink(&target, &link).unwrap();
        assert!(ensure_dir(&link).is_err());
        assert!(migrate_data_dir_to_pqc(dir, cipher.as_ref(), false).is_err());
        assert!(cleanup_stale_temp_files(dir, Duration::ZERO).is_err());
        assert!(verify_strict_storage(dir, cipher.as_ref()).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(fs::read(target.join("record.json")).unwrap(), b"{}");
        assert!(target.join(".tmp-test").exists());
    }
}
