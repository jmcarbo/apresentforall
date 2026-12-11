//! HMAC-SHA256 authenticated Post-Quantum keyring persistence for both
//! `KeyScope::Instance` (`pq_keys/keyring.json`) and `KeyScope::Group(gid)`
//! (`pq_keys/groups/<gid>.json`).
//!
//! Security properties:
//! - Each key entry wraps its 32-byte IETF X-Wing seed under an HKDF-SHA256 KEK derived from
//!   `PQ_MASTER_KEY` + fresh 32-byte `wrap_salt` + length-prefixed scope + `kid_raw`, using
//!   XChaCha20-Poly1305 with a fresh 24-byte `wrap_nonce` and AAD binding schema version,
//!   suite ID, scope, `kid_raw`, and `SHA-256(ek_M || pk_X)`.
//! - The entire outer manifest (`schema_version`, `scope`, `epoch`, `active_kid`, and every sorted
//!   key entry) is authenticated with `HMAC-SHA256` (constant-time verified BEFORE trusting
//!   `active_kid` or any entry), detecting active-key edits and cross-group file substitution. A complete valid snapshot
//!   can still be replayed unless the operator has an independent freshness record.
//! - On load, every unwrapped seed is re-expanded and its derived `SHA-256(ek_M || pk_X)` is
//!   verified in constant time against the persisted fingerprint.
//! - Rejects symlinks, bounds file reads and writes (`<= 192 KiB`), enforces `0700` dirs / `0600` files,
//!   and overwrites shredded group keyrings with zeros + `fsync` before unlinking.

use std::collections::HashSet;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::adapters::outbound::crypto::xwing::XWingKeyPair;
use crate::adapters::outbound::crypto::{hex_decode_exact, hex_encode_lower, os_random_bytes};
use crate::adapters::outbound::fs::storage::{
    atomic_write_bytes, directory_exists, ensure_dir, entity_file_path, read_regular_file_bounded,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;
use crate::domain::pqc::{
    KeyScope, PQC_ALGORITHM_SUITE_NAME, PQC_MASTER_KEY_BYTES, PQC_MAX_GROUP_KEYRING_KEYS,
    PQC_MAX_INSTANCE_KEYRING_KEYS, PQC_MAX_KEYRING_FILE_BYTES,
    PQC_SUITE_ID_XWING_XCHACHA20POLY1305, PQC_XWING_PK_BYTES, PQC_XWING_SEED_BYTES,
    PqGroupKeyInfoView,
};

type HmacSha256 = Hmac<Sha256>;

pub const KEYRING_SCHEMA_VERSION: u8 = 1;
const KEYRING_WRAP_INFO_LABEL: &[u8] = b"apfa-pqc-keyring-wrap-v1\0";
const KEYRING_WRAP_AAD_LABEL: &[u8] = b"apfa-pqc-keyring-aad-v1\0";
const KEYRING_MAC_INFO_LABEL: &[u8] = b"apfa-pqc-keyring-mac-v1\0";
const KEYRING_MAC_BODY_LABEL: &[u8] = b"apfa-pqc-keyring-manifest-v1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedKeyEntry {
    pub kid: String,
    pub kid_raw_hex: String,
    pub suite_id: u8,
    pub suite: String,
    pub status: String,
    pub created_at: String,
    pub public_key_b64: String,
    pub public_key_fingerprint: String,
    pub wrap_salt_b64: String,
    pub wrap_nonce_b64: String,
    pub wrapped_seed_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedKeyringFile {
    pub schema_version: u8,
    pub scope_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub epoch: u32,
    pub active_kid: String,
    pub keys: Vec<PersistedKeyEntry>,
    pub manifest_salt_b64: String,
    pub manifest_mac_b64: String,
}

/// Unwrapped in-memory key entry; zeroizes the underlying X-Wing secret keys on drop.
#[derive(ZeroizeOnDrop)]
pub struct LoadedKeyEntry {
    #[zeroize(skip)]
    pub kid: String,
    #[zeroize(skip)]
    pub kid_raw: [u8; 16],
    #[zeroize(skip)]
    pub is_active: bool,
    #[zeroize(skip)]
    pub created_at: String,
    pub keypair: XWingKeyPair,
}

/// Unwrapped in-memory keyring for either `KeyScope::Instance` or `KeyScope::Group(gid)`.
#[derive(ZeroizeOnDrop)]
pub struct LoadedKeyring {
    #[zeroize(skip)]
    pub scope: KeyScope,
    #[zeroize(skip)]
    pub epoch: u32,
    #[zeroize(skip)]
    pub active_kid: String,
    #[zeroize(skip)]
    pub active_kid_raw: [u8; 16],
    pub keys: Vec<LoadedKeyEntry>,
}

impl LoadedKeyring {
    pub fn active_entry(&self) -> Result<&LoadedKeyEntry, DomainError> {
        self.keys
            .iter()
            .find(|k| k.kid_raw == self.active_kid_raw)
            .ok_or_else(|| DomainError::StorageError("keyring missing active key entry".to_owned()))
    }

    pub fn find_by_kid_raw(&self, kid_raw: &[u8; 16]) -> Option<&LoadedKeyEntry> {
        self.keys.iter().find(|k| &k.kid_raw == kid_raw)
    }

    pub fn active_group_key_info(&self) -> Option<PqGroupKeyInfoView> {
        self.active_entry().ok().map(|e| PqGroupKeyInfoView {
            key_id: e.kid.clone(),
            public_key_fingerprint: e.keypair.fingerprint_string(),
        })
    }

    pub fn active_fingerprint(&self) -> Option<String> {
        self.active_entry()
            .ok()
            .map(|e| e.keypair.fingerprint_string())
    }
}

/// Returns `<data_dir>/pq_keys/keyring.json`.
pub fn instance_keyring_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pq_keys").join("keyring.json")
}

/// Returns `<data_dir>/pq_keys/groups`.
pub fn group_keyrings_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("pq_keys").join("groups")
}

/// Validates `group_id` and returns `<data_dir>/pq_keys/groups/<group_id>.json`.
pub fn group_keyring_path(data_dir: &Path, group_id: &GroupId) -> Result<PathBuf, DomainError> {
    if !group_id.is_valid() {
        return Err(DomainError::ValidationError(
            "invalid group id for PQ keyring".to_owned(),
        ));
    }
    directory_exists(&data_dir.join("pq_keys"))?;
    let dir = group_keyrings_dir(data_dir);
    directory_exists(&dir)?;
    entity_file_path(&dir, group_id.as_str())
}

/// Generates a fresh 16-byte key ID (`pqc_<32-lower-hex>`), checking collision avoidance.
pub fn generate_unique_kid(
    existing: &HashSet<[u8; 16]>,
) -> Result<(String, [u8; 16]), DomainError> {
    for _ in 0..16 {
        let raw = *os_random_bytes::<16>()?;
        if !existing.contains(&raw) {
            let uuid = Uuid::from_bytes(raw);
            let kid = format!("pqc_{}", uuid.simple());
            return Ok((kid, raw));
        }
    }
    Err(DomainError::StorageError(
        "failed to generate unique PQ key identifier".to_owned(),
    ))
}

/// Creates a brand-new keyring with a single active X-Wing keypair, writes it atomically (`0600`),
/// and returns the unwrapped `LoadedKeyring`.
pub fn create_and_persist_keyring(
    path: &Path,
    scope: KeyScope,
    epoch: u32,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    existing_kids: &HashSet<[u8; 16]>,
) -> Result<LoadedKeyring, DomainError> {
    validate_scope(&scope)?;
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }

    let (kid, kid_raw) = generate_unique_kid(existing_kids)?;
    let keypair = XWingKeyPair::generate()?;
    let created_at = Utc::now().to_rfc3339();

    let loaded = LoadedKeyring {
        scope,
        epoch,
        active_kid: kid.clone(),
        active_kid_raw: kid_raw,
        keys: vec![LoadedKeyEntry {
            kid,
            kid_raw,
            is_active: true,
            created_at,
            keypair,
        }],
    };
    persist_loaded_keyring(path, &loaded, master_key)?;
    Ok(loaded)
}

/// Generates a new active X-Wing keypair inside `loaded`, marks previous entries `decrypt_only`,
/// bumps `loaded.epoch = target_epoch`, and atomically persists `path` with fresh salts/nonces/MAC.
pub fn rotate_and_persist_keyring(
    path: &Path,
    loaded: &mut LoadedKeyring,
    target_epoch: u32,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    existing_kids: &HashSet<[u8; 16]>,
) -> Result<[u8; 16], DomainError> {
    if target_epoch <= loaded.epoch {
        return Err(DomainError::StorageError(
            "keyring rotation must increase the epoch".to_owned(),
        ));
    }
    let max_keys = max_keys_for_scope(&loaded.scope);
    if loaded.keys.len() >= max_keys {
        return Err(DomainError::StorageError(format!(
            "keyring reached maximum capacity of {max_keys} keys"
        )));
    }

    let (kid, kid_raw) = generate_unique_kid(existing_kids)?;
    let keypair = XWingKeyPair::generate()?;
    let created_at = Utc::now().to_rfc3339();

    let previous_epoch = loaded.epoch;
    let previous_kid = loaded.active_kid.clone();
    let previous_raw = loaded.active_kid_raw;
    for entry in &mut loaded.keys {
        entry.is_active = false;
    }
    loaded.active_kid = kid.clone();
    loaded.active_kid_raw = kid_raw;
    loaded.epoch = target_epoch;
    loaded.keys.push(LoadedKeyEntry {
        kid,
        kid_raw,
        is_active: true,
        created_at,
        keypair,
    });

    if let Err(err) = persist_loaded_keyring(path, loaded, master_key) {
        loaded.keys.pop();
        loaded.active_kid = previous_kid;
        loaded.active_kid_raw = previous_raw;
        loaded.epoch = previous_epoch;
        for entry in &mut loaded.keys {
            entry.is_active = entry.kid_raw == previous_raw;
        }
        return Err(err);
    }
    Ok(kid_raw)
}

/// Re-wraps every key in `loaded` under `master_key` with brand-new salts/nonces and fresh
/// HMAC-SHA256 manifest MAC, then commits atomically (`0600` + fsync + rename).
pub fn persist_loaded_keyring(
    path: &Path,
    loaded: &LoadedKeyring,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
) -> Result<(), DomainError> {
    validate_scope(&loaded.scope)?;
    let max_keys = max_keys_for_scope(&loaded.scope);
    if loaded.epoch == 0 {
        return Err(DomainError::StorageError(
            "keyring epoch must be >= 1".to_owned(),
        ));
    }
    if loaded.keys.is_empty() || loaded.keys.len() > max_keys {
        return Err(DomainError::StorageError(
            "invalid keyring key count".to_owned(),
        ));
    }

    let mut persisted_entries = Vec::with_capacity(loaded.keys.len());
    for entry in &loaded.keys {
        let wrap_salt = os_random_bytes::<32>()?;
        let wrap_nonce = os_random_bytes::<24>()?;
        let kek = derive_wrap_kek(master_key, &wrap_salt, &loaded.scope, &entry.kid_raw)?;
        let wrap_aad = build_wrap_aad(
            KEYRING_SCHEMA_VERSION,
            PQC_SUITE_ID_XWING_XCHACHA20POLY1305,
            &loaded.scope,
            &entry.kid_raw,
            entry.keypair.fingerprint_raw(),
        )?;

        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let wrapped_seed = cipher
            .encrypt(
                XNonce::from_slice(&wrap_nonce[..]),
                Payload {
                    msg: entry.keypair.seed_bytes(),
                    aad: &wrap_aad,
                },
            )
            .map_err(|_| DomainError::StorageError("keyring seed wrap failed".to_owned()))?;

        persisted_entries.push(PersistedKeyEntry {
            kid: entry.kid.clone(),
            kid_raw_hex: hex_encode_lower(&entry.kid_raw),
            suite_id: PQC_SUITE_ID_XWING_XCHACHA20POLY1305,
            suite: PQC_ALGORITHM_SUITE_NAME.to_owned(),
            status: if entry.is_active {
                "active".to_owned()
            } else {
                "decrypt_only".to_owned()
            },
            created_at: entry.created_at.clone(),
            public_key_b64: BASE64_STD.encode(entry.keypair.public_key_bytes()),
            public_key_fingerprint: entry.keypair.fingerprint_string(),
            wrap_salt_b64: BASE64_STD.encode(&wrap_salt[..]),
            wrap_nonce_b64: BASE64_STD.encode(&wrap_nonce[..]),
            wrapped_seed_b64: BASE64_STD.encode(&wrapped_seed),
        });
    }

    let manifest_salt = os_random_bytes::<32>()?;
    let (scope_kind, group_id) = match &loaded.scope {
        KeyScope::Instance => ("instance".to_owned(), None),
        KeyScope::Group(gid) => ("group".to_owned(), Some(gid.as_str().to_owned())),
    };

    let mut file = PersistedKeyringFile {
        schema_version: KEYRING_SCHEMA_VERSION,
        scope_kind,
        group_id,
        epoch: loaded.epoch,
        active_kid: loaded.active_kid.clone(),
        keys: persisted_entries,
        manifest_salt_b64: BASE64_STD.encode(&manifest_salt[..]),
        manifest_mac_b64: String::new(),
    };

    let mac = compute_manifest_mac(&file, &loaded.scope, master_key, &manifest_salt)?;
    file.manifest_mac_b64 = BASE64_STD.encode(mac);

    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    // Never replace a readable manifest with one that the next boot cannot load.
    let mut payload = serde_json::to_vec_pretty(&file)
        .map_err(|e| DomainError::StorageError(format!("failed to serialize keyring: {e}")))?;
    payload.push(b'\n');
    if payload.len() > PQC_MAX_KEYRING_FILE_BYTES {
        return Err(DomainError::StorageError(
            "serialized keyring exceeds the read limit".to_owned(),
        ));
    }
    atomic_write_bytes(path, &payload)
}

/// Loads, verifies HMAC-SHA256 manifest authenticity, unwraps all keys, and verifies
/// constant-time public key fingerprints.
/// If `PQ_MASTER_KEY` fails and `previous_master_key` is provided, unlocks under
/// `previous_master_key`, re-wraps atomically under `master_key`, and returns `(keyring, true)`.
pub fn load_and_verify_keyring(
    path: &Path,
    expected_scope: &KeyScope,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    previous_master_key: Option<&[u8; PQC_MASTER_KEY_BYTES]>,
) -> Result<(LoadedKeyring, bool), DomainError> {
    validate_scope(expected_scope)?;
    let raw_bytes = read_regular_file_bounded(path, PQC_MAX_KEYRING_FILE_BYTES)?
        .ok_or_else(|| DomainError::StorageError(format!("missing keyring {}", path.display())))?;

    let persisted: PersistedKeyringFile = serde_json::from_slice(&raw_bytes).map_err(|e| {
        DomainError::StorageError(format!("failed to parse keyring {}: {e}", path.display()))
    })?;

    match unwrap_persisted_keyring(&persisted, expected_scope, master_key) {
        Ok(loaded) => Ok((loaded, false)),
        Err(primary_err) => {
            if let Some(prev_key) = previous_master_key {
                let loaded = unwrap_persisted_keyring(&persisted, expected_scope, prev_key)
                    .map_err(|_| primary_err)?;
                // Re-wrap atomically under the new PQ_MASTER_KEY with fresh salts/nonces/MAC.
                persist_loaded_keyring(path, &loaded, master_key)?;
                Ok((loaded, true))
            } else {
                Err(primary_err)
            }
        }
    }
}

/// Reads and verifies ONLY the HMAC-SHA256 manifest of a keyring file without expanding ML-KEM
/// keys, returning all `(kid_raw, is_active, public_key_fingerprint)` metadata.
/// Used on startup when scanning large numbers of group keyrings so RAM stays minimal.
pub fn verify_manifest_and_extract_kids(
    path: &Path,
    expected_scope: &KeyScope,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    previous_master_key: Option<&[u8; PQC_MASTER_KEY_BYTES]>,
) -> Result<(Vec<[u8; 16]>, PqGroupKeyInfoView, bool), DomainError> {
    validate_scope(expected_scope)?;
    let raw_bytes = read_regular_file_bounded(path, PQC_MAX_KEYRING_FILE_BYTES)?
        .ok_or_else(|| DomainError::StorageError(format!("missing keyring {}", path.display())))?;

    let persisted: PersistedKeyringFile = serde_json::from_slice(&raw_bytes).map_err(|e| {
        DomainError::StorageError(format!("failed to parse keyring {}: {e}", path.display()))
    })?;

    if verify_persisted_manifest(&persisted, expected_scope, master_key).is_ok() {
        let (kids, active_info) = extract_verified_kids(&persisted)?;
        Ok((kids, active_info, false))
    } else if let Some(prev_key) = previous_master_key {
        // Must unwrap & re-wrap every key under new master_key immediately so unsetting
        // PQ_PREVIOUS_MASTER_KEY later can NEVER orphan unaccessed group keyrings!
        let loaded = unwrap_persisted_keyring(&persisted, expected_scope, prev_key)?;
        persist_loaded_keyring(path, &loaded, master_key)?;
        let kids = loaded.keys.iter().map(|k| k.kid_raw).collect();
        let active_info = loaded.active_group_key_info().ok_or_else(|| {
            DomainError::StorageError("re-wrapped keyring missing active key".to_owned())
        })?;
        Ok((kids, active_info, true))
    } else {
        Err(DomainError::StorageError(format!(
            "keyring manifest authentication failed for {}",
            path.display()
        )))
    }
}

/// Move the manifest out of the live namespace before overwriting it. A crash mid-write
/// leaves a pending deletion for startup to finish, never a corrupt live keyring.
pub fn shred_keyring_file(path: &Path) -> Result<bool, DomainError> {
    let pending = path.with_extension("shredding");
    let io_error = |err| {
        DomainError::StorageError(format!("failed to shred keyring {}: {err}", path.display()))
    };
    let (meta, resume) = match fs::symlink_metadata(path) {
        Ok(m) => (m, false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(&pending) {
                Ok(m) => (m, true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(io_error(e)),
            }
        }
        Err(e) => return Err(io_error(e)),
    };
    if !meta.is_file() || meta.len() > PQC_MAX_KEYRING_FILE_BYTES as u64 {
        return Err(DomainError::StorageError(format!(
            "refusing to shred non-regular or oversized keyring {}",
            path.display()
        )));
    }

    let mut file = OpenOptions::new()
        .write(true)
        .open(if resume { &pending } else { path })
        .map_err(io_error)?;
    let opened = file.metadata().map_err(io_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(DomainError::StorageError(format!(
                "refusing to shred linked or replaced keyring {}",
                path.display()
            )));
        }
    }
    if !opened.is_file() || opened.len() != meta.len() {
        return Err(DomainError::StorageError(format!(
            "keyring {} changed during shredding",
            path.display()
        )));
    }

    #[cfg(unix)]
    let dir = File::open(path.parent().unwrap_or(Path::new("."))).map_err(io_error)?;
    if !resume {
        if !matches!(fs::symlink_metadata(&pending), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(DomainError::StorageError(format!(
                "conflicting pending keyring deletion for {}",
                path.display()
            )));
        }
        fs::rename(path, &pending).map_err(io_error)?;
    }
    #[cfg(unix)]
    dir.sync_all().map_err(io_error)?;
    file.write_all(&vec![0; opened.len() as usize])
        .map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    drop(file);
    fs::remove_file(&pending).map_err(io_error)?;
    #[cfg(unix)]
    dir.sync_all().map_err(io_error)?;
    Ok(true)
}

fn verify_persisted_manifest(
    persisted: &PersistedKeyringFile,
    expected_scope: &KeyScope,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
) -> Result<(), DomainError> {
    if persisted.schema_version != KEYRING_SCHEMA_VERSION {
        return Err(DomainError::StorageError(format!(
            "unsupported keyring schema version: {}",
            persisted.schema_version
        )));
    }
    match expected_scope {
        KeyScope::Instance => {
            if persisted.scope_kind != "instance" || persisted.group_id.is_some() {
                return Err(DomainError::StorageError(
                    "keyring scope mismatch (expected instance)".to_owned(),
                ));
            }
        }
        KeyScope::Group(gid) => {
            if persisted.scope_kind != "group"
                || persisted.group_id.as_deref() != Some(gid.as_str())
            {
                return Err(DomainError::StorageError(
                    "keyring scope mismatch (expected matching group_id)".to_owned(),
                ));
            }
        }
    }
    let max_keys = max_keys_for_scope(expected_scope);
    if persisted.keys.is_empty() || persisted.keys.len() > max_keys {
        return Err(DomainError::StorageError(
            "keyring key count out of allowed bounds".to_owned(),
        ));
    }
    if persisted.epoch == 0 {
        return Err(DomainError::StorageError(
            "keyring epoch must be >= 1".to_owned(),
        ));
    }

    let manifest_salt_vec = BASE64_STD
        .decode(persisted.manifest_salt_b64.as_bytes())
        .map_err(|_| DomainError::StorageError("invalid keyring manifest salt".to_owned()))?;
    let manifest_salt: [u8; 32] = manifest_salt_vec.try_into().map_err(|_| {
        DomainError::StorageError("invalid keyring manifest salt length".to_owned())
    })?;

    let stored_mac_vec = BASE64_STD
        .decode(persisted.manifest_mac_b64.as_bytes())
        .map_err(|_| DomainError::StorageError("invalid keyring manifest mac".to_owned()))?;
    let stored_mac: [u8; 32] = stored_mac_vec
        .try_into()
        .map_err(|_| DomainError::StorageError("invalid keyring manifest mac length".to_owned()))?;

    let expected_mac = compute_manifest_mac(persisted, expected_scope, master_key, &manifest_salt)?;
    if !bool::from(expected_mac.ct_eq(&stored_mac)) {
        return Err(DomainError::StorageError(
            "keyring manifest MAC verification failed (wrong PQ_MASTER_KEY or tampered keyring)"
                .to_owned(),
        ));
    }

    // Structural consistency checks (authenticated by MAC, verified defense-in-depth).
    let mut seen_kids = HashSet::with_capacity(persisted.keys.len());
    let mut active_count = 0usize;
    let mut active_matches = false;
    for entry in &persisted.keys {
        if entry.suite_id != PQC_SUITE_ID_XWING_XCHACHA20POLY1305
            || entry.suite != PQC_ALGORITHM_SUITE_NAME
        {
            return Err(DomainError::StorageError(format!(
                "unsupported keyring entry suite_id/suite: {}",
                entry.suite_id
            )));
        }
        let kid_raw = hex_decode_exact::<16>(&entry.kid_raw_hex)?;
        if entry.kid != format!("pqc_{}", hex_encode_lower(&kid_raw)) {
            return Err(DomainError::StorageError(
                "keyring entry kid does not match canonical kid_raw_hex".to_owned(),
            ));
        }
        if !seen_kids.insert(kid_raw) {
            return Err(DomainError::StorageError(
                "duplicate kid_raw in keyring".to_owned(),
            ));
        }
        match entry.status.as_str() {
            "active" => {
                active_count += 1;
                if entry.kid == persisted.active_kid {
                    active_matches = true;
                }
            }
            "decrypt_only" => {}
            other => {
                return Err(DomainError::StorageError(format!(
                    "invalid keyring entry status: {other}"
                )));
            }
        }
    }
    if active_count != 1 || !active_matches {
        return Err(DomainError::StorageError(
            "keyring must have exactly one active key matching active_kid".to_owned(),
        ));
    }

    Ok(())
}

fn extract_verified_kids(
    persisted: &PersistedKeyringFile,
) -> Result<(Vec<[u8; 16]>, PqGroupKeyInfoView), DomainError> {
    let mut kids = Vec::with_capacity(persisted.keys.len());
    let mut active_info = None;
    for entry in &persisted.keys {
        let kid_raw = hex_decode_exact::<16>(&entry.kid_raw_hex)?;
        kids.push(kid_raw);
        if entry.kid == persisted.active_kid {
            active_info = Some(PqGroupKeyInfoView {
                key_id: entry.kid.clone(),
                public_key_fingerprint: entry.public_key_fingerprint.clone(),
            });
        }
    }
    let active = active_info
        .ok_or_else(|| DomainError::StorageError("keyring missing active_kid entry".to_owned()))?;
    Ok((kids, active))
}

fn unwrap_persisted_keyring(
    persisted: &PersistedKeyringFile,
    expected_scope: &KeyScope,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
) -> Result<LoadedKeyring, DomainError> {
    verify_persisted_manifest(persisted, expected_scope, master_key)?;

    let mut loaded_keys = Vec::with_capacity(persisted.keys.len());
    let mut active_kid_raw = None;

    for entry in &persisted.keys {
        let kid_raw = hex_decode_exact::<16>(&entry.kid_raw_hex)?;
        let pk_vec = BASE64_STD
            .decode(entry.public_key_b64.as_bytes())
            .map_err(|_| DomainError::StorageError("invalid keyring public key b64".to_owned()))?;
        let pk_arr: [u8; PQC_XWING_PK_BYTES] = pk_vec.try_into().map_err(|_| {
            DomainError::StorageError("invalid keyring public key length".to_owned())
        })?;
        let expected_fp_raw = crate::adapters::outbound::crypto::xwing::sha256_public_key(&pk_arr);
        let expected_fp_str = format!("sha256:{}", hex_encode_lower(&expected_fp_raw));
        if !bool::from(
            entry
                .public_key_fingerprint
                .as_bytes()
                .ct_eq(expected_fp_str.as_bytes()),
        ) {
            return Err(DomainError::StorageError(
                "keyring stored fingerprint does not match stored public key".to_owned(),
            ));
        }

        let wrap_salt: [u8; 32] = BASE64_STD
            .decode(entry.wrap_salt_b64.as_bytes())
            .map_err(|_| DomainError::StorageError("invalid wrap_salt_b64".to_owned()))?
            .try_into()
            .map_err(|_| DomainError::StorageError("invalid wrap_salt length".to_owned()))?;

        let wrap_nonce: [u8; 24] = BASE64_STD
            .decode(entry.wrap_nonce_b64.as_bytes())
            .map_err(|_| DomainError::StorageError("invalid wrap_nonce_b64".to_owned()))?
            .try_into()
            .map_err(|_| DomainError::StorageError("invalid wrap_nonce length".to_owned()))?;

        let wrapped_seed = BASE64_STD
            .decode(entry.wrapped_seed_b64.as_bytes())
            .map_err(|_| DomainError::StorageError("invalid wrapped_seed_b64".to_owned()))?;

        let kek = derive_wrap_kek(master_key, &wrap_salt, expected_scope, &kid_raw)?;
        let wrap_aad = build_wrap_aad(
            persisted.schema_version,
            entry.suite_id,
            expected_scope,
            &kid_raw,
            &expected_fp_raw,
        )?;

        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let mut seed_vec = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: &wrapped_seed,
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| {
                    DomainError::StorageError(
                        "failed to unwrap PQ secret seed (wrong PQ_MASTER_KEY or tampered keyring)"
                            .to_owned(),
                    )
                })?,
        );
        if seed_vec.len() != PQC_XWING_SEED_BYTES {
            return Err(DomainError::StorageError(
                "unwrapped X-Wing seed has invalid length".to_owned(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; PQC_XWING_SEED_BYTES]);
        seed.copy_from_slice(&seed_vec);
        seed_vec.zeroize();

        let keypair = XWingKeyPair::from_seed(&seed);
        // Startup cryptographic integrity self-check: derived pk fingerprint MUST match stored pk/fingerprint!
        if !bool::from(keypair.fingerprint_raw().ct_eq(&expected_fp_raw))
            || !bool::from(keypair.public_key_bytes().ct_eq(&pk_arr))
        {
            return Err(DomainError::StorageError(
                "unwrapped PQ keypair failed constant-time public key self-check".to_owned(),
            ));
        }

        let is_active = entry.kid == persisted.active_kid;
        if is_active {
            active_kid_raw = Some(kid_raw);
        }
        loaded_keys.push(LoadedKeyEntry {
            kid: entry.kid.clone(),
            kid_raw,
            is_active,
            created_at: entry.created_at.clone(),
            keypair,
        });
    }

    let active_kid_raw = active_kid_raw
        .ok_or_else(|| DomainError::StorageError("keyring missing active_kid entry".to_owned()))?;

    Ok(LoadedKeyring {
        scope: expected_scope.clone(),
        epoch: persisted.epoch,
        active_kid: persisted.active_kid.clone(),
        active_kid_raw,
        keys: loaded_keys,
    })
}

fn validate_scope(scope: &KeyScope) -> Result<(), DomainError> {
    if let KeyScope::Group(gid) = scope
        && !gid.is_valid()
    {
        return Err(DomainError::ValidationError(
            "invalid group id in keyring scope".to_owned(),
        ));
    }
    Ok(())
}

fn max_keys_for_scope(scope: &KeyScope) -> usize {
    match scope {
        KeyScope::Instance => PQC_MAX_INSTANCE_KEYRING_KEYS,
        KeyScope::Group(_) => PQC_MAX_GROUP_KEYRING_KEYS,
    }
}

fn encode_scope_bytes(scope: &KeyScope) -> Result<Vec<u8>, DomainError> {
    let sid = scope.scope_id();
    let len = u32::try_from(sid.len())
        .map_err(|_| DomainError::StorageError("scope id length overflow".to_owned()))?;
    let mut out = Vec::with_capacity(1 + 4 + sid.len());
    out.push(scope.scope_kind_byte());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sid.as_bytes());
    Ok(out)
}

fn derive_wrap_kek(
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    wrap_salt: &[u8; 32],
    scope: &KeyScope,
    kid_raw: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    let scope_bytes = encode_scope_bytes(scope)?;
    let hk = Hkdf::<Sha256>::new(Some(wrap_salt), master_key);
    let mut kek = Zeroizing::new([0u8; 32]);
    let info = [KEYRING_WRAP_INFO_LABEL, &scope_bytes, kid_raw];
    hk.expand_multi_info(&info, &mut kek[..])
        .map_err(|_| DomainError::StorageError("HKDF keyring KEK expansion failed".to_owned()))?;
    Ok(kek)
}

fn build_wrap_aad(
    schema_version: u8,
    suite_id: u8,
    scope: &KeyScope,
    kid_raw: &[u8; 16],
    fingerprint_raw: &[u8; 32],
) -> Result<Vec<u8>, DomainError> {
    let scope_bytes = encode_scope_bytes(scope)?;
    let mut aad =
        Vec::with_capacity(KEYRING_WRAP_AAD_LABEL.len() + 2 + scope_bytes.len() + 16 + 32);
    aad.extend_from_slice(KEYRING_WRAP_AAD_LABEL);
    aad.push(schema_version);
    aad.push(suite_id);
    aad.extend_from_slice(&scope_bytes);
    aad.extend_from_slice(kid_raw);
    aad.extend_from_slice(fingerprint_raw);
    Ok(aad)
}

fn compute_manifest_mac(
    file: &PersistedKeyringFile,
    scope: &KeyScope,
    master_key: &[u8; PQC_MASTER_KEY_BYTES],
    manifest_salt: &[u8; 32],
) -> Result<[u8; 32], DomainError> {
    let scope_bytes = encode_scope_bytes(scope)?;
    let hk = Hkdf::<Sha256>::new(Some(manifest_salt), master_key);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    let info = [KEYRING_MAC_INFO_LABEL, &scope_bytes];
    hk.expand_multi_info(&info, &mut mac_key[..]).map_err(|_| {
        DomainError::StorageError("HKDF manifest MAC key expansion failed".to_owned())
    })?;

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key[..])
        .map_err(|_| DomainError::StorageError("HMAC initialization failed".to_owned()))?;

    mac.update(KEYRING_MAC_BODY_LABEL);
    mac.update(&[file.schema_version]);
    mac.update(&scope_bytes);
    mac.update(&file.epoch.to_be_bytes());
    update_lp(&mut mac, file.active_kid.as_bytes())?;

    // Canonical deterministic ordering of entries by kid_raw_hex so JSON key order cannot forge MAC.
    let mut sorted_entries: Vec<&PersistedKeyEntry> = file.keys.iter().collect();
    sorted_entries.sort_by(|a, b| a.kid_raw_hex.cmp(&b.kid_raw_hex));

    let count = u32::try_from(sorted_entries.len())
        .map_err(|_| DomainError::StorageError("keyring entry count overflow".to_owned()))?;
    mac.update(&count.to_be_bytes());

    for e in sorted_entries {
        update_lp(&mut mac, e.kid.as_bytes())?;
        update_lp(&mut mac, e.kid_raw_hex.as_bytes())?;
        mac.update(&[e.suite_id]);
        update_lp(&mut mac, e.suite.as_bytes())?;
        update_lp(&mut mac, e.status.as_bytes())?;
        update_lp(&mut mac, e.created_at.as_bytes())?;
        update_lp(&mut mac, e.public_key_b64.as_bytes())?;
        update_lp(&mut mac, e.public_key_fingerprint.as_bytes())?;
        update_lp(&mut mac, e.wrap_salt_b64.as_bytes())?;
        update_lp(&mut mac, e.wrap_nonce_b64.as_bytes())?;
        update_lp(&mut mac, e.wrapped_seed_b64.as_bytes())?;
    }

    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn update_lp(mac: &mut HmacSha256, field: &[u8]) -> Result<(), DomainError> {
    let len = u32::try_from(field.len())
        .map_err(|_| DomainError::StorageError("manifest field length overflow".to_owned()))?;
    mac.update(&len.to_be_bytes());
    mac.update(field);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn full_instance_keyring_survives_reload_and_rewrap() {
        let dir = TempDir::new().unwrap();
        let path = instance_keyring_path(dir.path());
        let scope = KeyScope::Instance;
        let master = [1u8; 32];
        let mut kids = HashSet::new();
        let mut ring = create_and_persist_keyring(&path, scope.clone(), 1, &master, &kids).unwrap();
        kids.insert(ring.active_kid_raw);
        for epoch in 2..=PQC_MAX_INSTANCE_KEYRING_KEYS as u32 {
            let kid = rotate_and_persist_keyring(&path, &mut ring, epoch, &master, &kids).unwrap();
            assert!(kids.insert(kid));
        }
        let next_master = [2u8; 32];
        let (_, rewrapped) =
            load_and_verify_keyring(&path, &scope, &next_master, Some(&master)).unwrap();
        assert!(rewrapped);
        let (reloaded, _) = load_and_verify_keyring(&path, &scope, &next_master, None).unwrap();
        assert_eq!(ring.active_kid, reloaded.active_kid);
        assert_eq!(reloaded.keys.len(), PQC_MAX_INSTANCE_KEYRING_KEYS);
        assert!(
            kids.iter()
                .all(|kid| reloaded.find_by_kid_raw(kid).is_some())
        );
    }

    #[test]
    fn rejected_rotations_keep_the_previous_key_active() {
        let dir = TempDir::new().unwrap();
        let path = instance_keyring_path(dir.path());
        let master = [1u8; 32];
        let kids = HashSet::new();
        let mut ring =
            create_and_persist_keyring(&path, KeyScope::Instance, 2, &master, &kids).unwrap();
        let old_kid = ring.active_kid_raw;
        let old_file = fs::read(&path).unwrap();
        for epoch in [1, 2] {
            assert!(rotate_and_persist_keyring(&path, &mut ring, epoch, &master, &kids).is_err());
        }
        ring.keys[0].created_at = "a".repeat(PQC_MAX_KEYRING_FILE_BYTES);
        assert!(rotate_and_persist_keyring(&path, &mut ring, 3, &master, &kids).is_err());
        assert_eq!(fs::read(path).unwrap(), old_file);
        assert_eq!(ring.epoch, 2);
        assert_eq!(ring.keys.len(), 1);
        assert_eq!(ring.active_kid_raw, old_kid);
        assert!(ring.active_entry().unwrap().is_active);
    }

    #[cfg(unix)]
    #[test]
    fn shredding_rejects_multiple_links_without_overwriting_other_files() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("other.json");
        let alias = dir.path().join("alias.json");
        fs::write(&target, b"preserve").unwrap();
        fs::hard_link(&target, &alias).unwrap();
        assert!(shred_keyring_file(&alias).is_err());
        assert_eq!(fs::read(target).unwrap(), b"preserve");
    }
}
