//! `StorageCipher` implementations:
//! - [`PassthroughStorageCipher`]: no-op cipher for `PQ_ENCRYPTION_MODE=disabled` (preserving
//!   100% backwards compatibility with legacy plain-file deployments and tests, while failing
//!   closed if an unexpected `APFAPQ01` ciphertext is encountered).
//! - [`PostQuantumStorageCipher`]: NIST FIPS 203 ML-KEM-768 + X25519 (IETF X-Wing) +
//!   XChaCha20-Poly1305 cipher with per-group key isolation, decoupled non-evicting `kid_index`,
//!   bounded 256-entry LRU secret cache (`ZeroizeOnDrop`), idempotent `PQ_KEY_EPOCH` rotation,
//!   eager per-file `PQ_PREVIOUS_MASTER_KEY` re-wrapping, and group crypto-shredding.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::envelope::{
    has_envelope_magic, open_for_storage, peek_envelope_header, seal_envelope,
};
use crate::adapters::outbound::crypto::keyring::{
    LoadedKeyring, create_and_persist_keyring, group_keyring_path, group_keyrings_dir,
    instance_keyring_path, load_and_verify_keyring, rotate_and_persist_keyring, shred_keyring_file,
    verify_manifest_and_extract_kids,
};
use crate::adapters::outbound::fs::storage::{
    ENTITY_COLLECTIONS, directory_exists, ensure_dir, peek_file_magic,
};
use crate::application::ports::StorageCipher;
use crate::config::PqcConfig;
use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;
use crate::domain::pqc::{
    KeyScope, PQC_ENVELOPE_OVERHEAD_BYTES, PQC_MASTER_KEY_BYTES, PQC_MAX_CACHED_GROUP_KEYS,
    PQC_SCOPE_KIND_GROUP, PQC_SCOPE_KIND_INSTANCE, PqCryptoPostureView, PqEncryptionMode,
    PqGroupKeyInfoView, ResolvedDecryption,
};

/// No-op cipher used when `PQ_ENCRYPTION_MODE=disabled`.
/// Fails closed if it encounters an `APFAPQ01` encrypted blob on disk.
#[derive(Debug, Default)]
pub struct PassthroughStorageCipher;

impl StorageCipher for PassthroughStorageCipher {
    fn mode(&self) -> PqEncryptionMode {
        PqEncryptionMode::Disabled
    }

    fn overhead_bytes(&self) -> usize {
        0
    }

    fn is_encrypted_blob(&self, data: &[u8]) -> bool {
        has_envelope_magic(data)
    }

    fn encrypt(
        &self,
        _scope: &KeyScope,
        _rel_path: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        Ok(plaintext.to_vec())
    }

    fn decrypt(
        &self,
        _expected_scope: &KeyScope,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        if has_envelope_magic(stored) {
            return Err(DomainError::StorageError(format!(
                "file '{rel_path}' is encrypted with APFAPQ01 but PQ_ENCRYPTION_MODE is disabled"
            )));
        }
        Ok(stored.to_vec())
    }

    fn decrypt_resolve_scope(
        &self,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<ResolvedDecryption, DomainError> {
        if has_envelope_magic(stored) {
            return Err(DomainError::StorageError(format!(
                "file '{rel_path}' is encrypted with APFAPQ01 but PQ_ENCRYPTION_MODE is disabled"
            )));
        }
        Ok(ResolvedDecryption::Plaintext(stored.to_vec()))
    }

    fn peek_envelope_scope(&self, _stored: &[u8]) -> Option<KeyScope> {
        None
    }

    fn shred_group_key(&self, _group_id: &GroupId) -> Result<bool, DomainError> {
        Ok(false)
    }

    fn group_key_info(&self, _group_id: &GroupId) -> Option<PqGroupKeyInfoView> {
        None
    }

    fn needs_reencryption(
        &self,
        _expected_scope: &KeyScope,
        _stored: &[u8],
        _reencrypt_retired: bool,
    ) -> bool {
        false
    }

    fn set_migration_complete(&self, _complete: bool) {}

    fn posture(&self) -> PqCryptoPostureView {
        PqCryptoPostureView::disabled()
    }
}

/// Bounded LRU cache of unwrapped per-group X-Wing keyrings (zeroized immediately on eviction).
struct GroupKeyLru {
    capacity: usize,
    entries: HashMap<GroupId, Arc<LoadedKeyring>>,
    order: VecDeque<GroupId>,
}

impl GroupKeyLru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::with_capacity(capacity.min(64)),
            order: VecDeque::with_capacity(capacity.min(64)),
        }
    }

    fn get(&mut self, gid: &GroupId) -> Option<Arc<LoadedKeyring>> {
        let found = self.entries.get(gid).cloned()?;
        self.touch(gid);
        Some(found)
    }

    fn insert(&mut self, gid: GroupId, keyring: Arc<LoadedKeyring>) {
        if self.entries.contains_key(&gid) {
            self.entries.insert(gid.clone(), keyring);
            self.touch(&gid);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(gid.clone());
        self.entries.insert(gid, keyring);
    }

    fn remove(&mut self, gid: &GroupId) {
        self.entries.remove(gid);
        self.order.retain(|item| item != gid);
    }

    fn touch(&mut self, gid: &GroupId) {
        self.order.retain(|item| item != gid);
        self.order.push_back(gid.clone());
    }
}

/// Keep the read lock for the entire cryptographic operation. A shred must wait
/// for in-flight users, including those whose key was evicted from the LRU.
struct GroupKeyGuard<'a> {
    ring: Arc<LoadedKeyring>,
    _usage: RwLockReadGuard<'a, ()>,
}

impl std::ops::Deref for GroupKeyGuard<'_> {
    type Target = LoadedKeyring;

    fn deref(&self) -> &Self::Target {
        &self.ring
    }
}

/// Lightweight, non-secret index decoupled from the bounded secret LRU cache.
/// NEVER evicts live entries, so > 256 groups always route `kid_raw` accurately.
struct KeyIndexState {
    kid_to_scope: HashMap<[u8; 16], KeyScope>,
    group_active_info: HashMap<GroupId, PqGroupKeyInfoView>,
}

/// Production Post-Quantum Hybrid storage cipher with per-group key isolation and crypto-shredding.
pub struct PostQuantumStorageCipher {
    data_dir: PathBuf,
    mode: PqEncryptionMode,
    master_key: Zeroizing<[u8; PQC_MASTER_KEY_BYTES]>,
    instance_keyring: RwLock<LoadedKeyring>,
    index: RwLock<KeyIndexState>,
    group_lru: Mutex<GroupKeyLru>,
    /// Shared for cache hits, exclusive for keyring loads, creation and shredding.
    group_io_lock: RwLock<()>,
    migration_complete: AtomicBool,
}

impl std::fmt::Debug for PostQuantumStorageCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostQuantumStorageCipher")
            .field("data_dir", &self.data_dir)
            .field("mode", &self.mode)
            .field("master_key", &"[REDACTED]")
            .field(
                "migration_complete",
                &self.migration_complete.load(Ordering::Acquire),
            )
            .finish()
    }
}

/// Checks via `symlink_metadata` whether `path` is a regular file, failing closed on symlinks or
/// non-regular entries (never following symlinks, and catching dangling symlinks cleanly).
fn regular_file_exists_no_symlink(path: &Path) -> Result<bool, DomainError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_file() {
                Ok(true)
            } else {
                Err(DomainError::StorageError(format!(
                    "refusing non-regular keyring path (e.g. symlink) {}",
                    path.display()
                )))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DomainError::StorageError(format!(
            "failed to stat keyring {}: {err}",
            path.display()
        ))),
    }
}

impl PostQuantumStorageCipher {
    /// Initializes the post-quantum storage cipher from `data_dir` and `PqcConfig`:
    /// 1. Validates config fail-closed.
    /// 2. Ensures `pq_keys/` and `pq_keys/groups/` (`0700` perms).
    /// 3. Loads or initializes `pq_keys/keyring.json`, re-wrapping if `PQ_PREVIOUS_MASTER_KEY`
    ///    was needed, and rotates idempotently if `epoch < config.key_epoch`.
    /// 4. Eagerly scans EVERY `pq_keys/groups/*.json`: verifies manifest MAC, re-wraps under
    ///    `PQ_MASTER_KEY` if unlocked by `PQ_PREVIOUS_MASTER_KEY`, builds the non-evicting
    ///    `kid_to_scope` index, and aborts fail-closed on any duplicate `kid_raw` or tampering.
    pub fn initialize(data_dir: &Path, config: &PqcConfig) -> Result<Self, DomainError> {
        Self::initialize_with_lru_cap(data_dir, config, PQC_MAX_CACHED_GROUP_KEYS)
    }

    /// Testable constructor allowing custom LRU capacity (e.g., testing eviction with small cap).
    pub fn initialize_with_lru_cap(
        data_dir: &Path,
        config: &PqcConfig,
        lru_capacity: usize,
    ) -> Result<Self, DomainError> {
        config.validate().map_err(DomainError::StorageError)?;
        if !config.mode.is_enabled() {
            return Err(DomainError::StorageError(
                "PostQuantumStorageCipher::initialize called while PQ mode is disabled".to_owned(),
            ));
        }
        let master_key = config.master_key.clone().ok_or_else(|| {
            DomainError::StorageError(
                "PQ_MASTER_KEY is required when PQ mode is enabled".to_owned(),
            )
        })?;
        let prev_key = config.previous_master_key.as_deref();

        ensure_dir(&data_dir.join("pq_keys"))?;
        let groups_dir = group_keyrings_dir(data_dir);
        ensure_dir(&groups_dir)?;

        let inst_path = instance_keyring_path(data_dir);
        let mut kid_to_scope: HashMap<[u8; 16], KeyScope> = HashMap::new();
        let mut seen_kids: HashSet<[u8; 16]> = HashSet::new();

        let mut instance_keyring = if regular_file_exists_no_symlink(&inst_path)? {
            let (loaded, rewrapped) =
                load_and_verify_keyring(&inst_path, &KeyScope::Instance, &master_key, prev_key)?;
            if rewrapped {
                tracing::info!("re-wrapped instance PQ keyring under new PQ_MASTER_KEY");
            }
            loaded
        } else {
            // Never replace a lost keyring with an unrelated key. This check also applies
            // when migration is off and the encrypted records would otherwise go unread.
            let has_group_keys = fs::read_dir(&groups_dir)
                .map_err(|e| DomainError::StorageError(format!("failed to list group keys: {e}")))?
                .next()
                .is_some();
            if has_group_keys || has_encrypted_records(data_dir)? {
                return Err(DomainError::StorageError(
                    "missing instance PQ keyring on encrypted volume; restore it from backup"
                        .to_owned(),
                ));
            }
            create_and_persist_keyring(
                &inst_path,
                KeyScope::Instance,
                config.key_epoch,
                &master_key,
                &seen_kids,
            )?
        };

        for entry in &instance_keyring.keys {
            if !seen_kids.insert(entry.kid_raw) {
                return Err(DomainError::StorageError(
                    "duplicate kid_raw detected in instance keyring".to_owned(),
                ));
            }
            kid_to_scope.insert(entry.kid_raw, KeyScope::Instance);
        }

        // Eagerly verify & index ALL per-group keyrings before allowing rotation or serving traffic.
        let mut group_active_info: HashMap<GroupId, PqGroupKeyInfoView> = HashMap::new();
        let mut rewrapped_groups = 0usize;
        {
            let entries = fs::read_dir(&groups_dir).map_err(|e| {
                DomainError::StorageError(format!(
                    "failed to list group keyrings directory {}: {e}",
                    groups_dir.display()
                ))
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    DomainError::StorageError(format!(
                        "failed to read entry in group keyrings directory: {e}"
                    ))
                })?;
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if let Some(id) = file_name.strip_suffix(".shredding") {
                    let live = group_keyring_path(data_dir, &GroupId::new(id))?;
                    if regular_file_exists_no_symlink(&live)? {
                        return Err(DomainError::StorageError(format!(
                            "conflicting live and pending keyring for {id}"
                        )));
                    }
                    shred_keyring_file(&live)?;
                    continue;
                }
                if file_name.starts_with('.') || !file_name.ends_with(".json") {
                    continue;
                }
                let gid_str = &file_name[..file_name.len() - 5];
                let gid = GroupId::new(gid_str);
                if !gid.is_valid() {
                    return Err(DomainError::StorageError(format!(
                        "invalid group keyring filename: {file_name}"
                    )));
                }
                let scope = KeyScope::Group(gid.clone());
                let (kids, active_info, rewrapped) =
                    verify_manifest_and_extract_kids(&path, &scope, &master_key, prev_key)?;
                if rewrapped {
                    rewrapped_groups += 1;
                }
                for kid_raw in kids {
                    if !seen_kids.insert(kid_raw) {
                        return Err(DomainError::StorageError(
                            "duplicate kid_raw detected across PQ keyrings (failing closed)"
                                .to_owned(),
                        ));
                    }
                    kid_to_scope.insert(kid_raw, scope.clone());
                }
                group_active_info.insert(gid, active_info);
            }
        }
        if rewrapped_groups > 0 {
            tracing::info!(
                rewrapped_groups,
                "re-wrapped per-group PQ keyrings under new PQ_MASTER_KEY"
            );
        }

        // Idempotent epoch rotation: rotates ONLY when persisted epoch < configured PQ_KEY_EPOCH.
        if instance_keyring.epoch < config.key_epoch {
            let new_kid = rotate_and_persist_keyring(
                &inst_path,
                &mut instance_keyring,
                config.key_epoch,
                &master_key,
                &seen_kids,
            )?;
            seen_kids.insert(new_kid);
            kid_to_scope.insert(new_kid, KeyScope::Instance);
            tracing::info!(
                epoch = config.key_epoch,
                "rotated instance PQ X-Wing keyring to target PQ_KEY_EPOCH"
            );
        }

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            mode: config.mode,
            master_key,
            instance_keyring: RwLock::new(instance_keyring),
            index: RwLock::new(KeyIndexState {
                kid_to_scope,
                group_active_info,
            }),
            group_lru: Mutex::new(GroupKeyLru::new(lru_capacity)),
            group_io_lock: RwLock::new(()),
            migration_complete: AtomicBool::new(false),
        })
    }

    /// Only provision a new key on first write. Loss of an indexed keyring is a
    /// storage failure, including when its old key is still cached in memory.
    fn group_keyring(
        &self,
        gid: &GroupId,
        create: bool,
    ) -> Result<Option<GroupKeyGuard<'_>>, DomainError> {
        {
            let usage = self
                .group_io_lock
                .read()
                .map_err(|_| DomainError::StorageError("PQ group I/O lock poisoned".to_owned()))?;
            if let Some(ring) = self.lru_get(gid)? {
                if create
                    && !regular_file_exists_no_symlink(&group_keyring_path(&self.data_dir, gid)?)?
                {
                    return Err(DomainError::StorageError(format!(
                        "missing cached group keyring for {gid}"
                    )));
                }
                return Ok(Some(GroupKeyGuard {
                    ring,
                    _usage: usage,
                }));
            }
        }
        let io_guard = self.lock_group_io()?;
        let path = group_keyring_path(&self.data_dir, gid)?;
        let known = self.read_index()?.group_active_info.get(gid).cloned();
        if regular_file_exists_no_symlink(&path)? != known.is_some() {
            return Err(DomainError::StorageError(format!(
                "group PQ keyring for {gid} appeared or disappeared unexpectedly"
            )));
        }
        if let Some(ring) = self.lru_get(gid)? {
            return Ok(Some(GroupKeyGuard {
                ring,
                _usage: RwLockWriteGuard::downgrade(io_guard),
            }));
        }
        let scope = KeyScope::Group(gid.clone());
        let loaded = if let Some(info) = known {
            let (loaded, _) = load_and_verify_keyring(&path, &scope, &self.master_key, None)?;
            let index = self.read_index()?;
            if loaded.active_group_key_info() != Some(info)
                || loaded
                    .keys
                    .iter()
                    .any(|key| index.kid_to_scope.get(&key.kid_raw) != Some(&scope))
            {
                return Err(DomainError::StorageError(format!(
                    "group PQ keyring for {gid} changed after startup"
                )));
            }
            loaded
        } else if create {
            if regular_file_exists_no_symlink(&path.with_extension("shredding"))? {
                return Err(DomainError::StorageError(format!(
                    "group PQ keyring for {gid} is pending deletion"
                )));
            }
            let existing_kids = self.read_index()?.kid_to_scope.keys().copied().collect();
            let loaded = create_and_persist_keyring(
                &path,
                scope.clone(),
                1,
                &self.master_key,
                &existing_kids,
            )?;
            let info = loaded.active_group_key_info().ok_or_else(|| {
                DomainError::StorageError("group keyring missing active key".to_owned())
            })?;
            let mut index = self.write_index()?;
            index.kid_to_scope.insert(loaded.active_kid_raw, scope);
            index.group_active_info.insert(gid.clone(), info);
            loaded
        } else {
            return Ok(None);
        };
        let arc = Arc::new(loaded);
        self.lru_insert(gid.clone(), arc.clone())?;
        Ok(Some(GroupKeyGuard {
            ring: arc,
            _usage: RwLockWriteGuard::downgrade(io_guard),
        }))
    }

    fn decrypt_with_scope_and_kid(
        &self,
        scope: &KeyScope,
        kid_raw: &[u8; 16],
        rel_path: &str,
        stored: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        match scope {
            KeyScope::Instance => {
                let kr = self.instance_keyring.read().map_err(|_| {
                    DomainError::StorageError("instance keyring lock poisoned".to_owned())
                })?;
                let entry = kr.find_by_kid_raw(kid_raw).ok_or_else(|| {
                    DomainError::StorageError("unknown instance PQ key id".to_owned())
                })?;
                open_for_storage(
                    &entry.keypair,
                    kid_raw,
                    scope,
                    rel_path,
                    stored,
                    !self.mode.is_strict(),
                )
            }
            KeyScope::Group(gid) => {
                let kr = self.group_keyring(gid, false)?.ok_or_else(|| {
                    DomainError::StorageError("group PQ keyring no longer exists".to_owned())
                })?;
                let entry = kr.find_by_kid_raw(kid_raw).ok_or_else(|| {
                    DomainError::StorageError("unknown group PQ key id".to_owned())
                })?;
                open_for_storage(
                    &entry.keypair,
                    kid_raw,
                    scope,
                    rel_path,
                    stored,
                    !self.mode.is_strict(),
                )
            }
        }
    }

    fn lru_get(&self, gid: &GroupId) -> Result<Option<Arc<LoadedKeyring>>, DomainError> {
        let mut lru = self
            .group_lru
            .lock()
            .map_err(|_| DomainError::StorageError("group LRU lock poisoned".to_owned()))?;
        Ok(lru.get(gid))
    }

    fn lru_insert(&self, gid: GroupId, kr: Arc<LoadedKeyring>) -> Result<(), DomainError> {
        let mut lru = self
            .group_lru
            .lock()
            .map_err(|_| DomainError::StorageError("group LRU lock poisoned".to_owned()))?;
        lru.insert(gid, kr);
        Ok(())
    }

    fn read_index(&self) -> Result<std::sync::RwLockReadGuard<'_, KeyIndexState>, DomainError> {
        self.index
            .read()
            .map_err(|_| DomainError::StorageError("PQ key index read lock poisoned".to_owned()))
    }

    fn write_index(&self) -> Result<std::sync::RwLockWriteGuard<'_, KeyIndexState>, DomainError> {
        self.index
            .write()
            .map_err(|_| DomainError::StorageError("PQ key index write lock poisoned".to_owned()))
    }

    fn lock_group_io(&self) -> Result<RwLockWriteGuard<'_, ()>, DomainError> {
        self.group_io_lock
            .write()
            .map_err(|_| DomainError::StorageError("PQ group I/O lock poisoned".to_owned()))
    }
}

impl StorageCipher for PostQuantumStorageCipher {
    fn mode(&self) -> PqEncryptionMode {
        self.mode
    }

    fn overhead_bytes(&self) -> usize {
        PQC_ENVELOPE_OVERHEAD_BYTES
    }

    fn is_encrypted_blob(&self, data: &[u8]) -> bool {
        has_envelope_magic(data)
    }

    fn encrypt(
        &self,
        scope: &KeyScope,
        rel_path: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        match scope {
            KeyScope::Instance => {
                let kr = self.instance_keyring.read().map_err(|_| {
                    DomainError::StorageError("instance keyring lock poisoned".to_owned())
                })?;
                let active = kr.active_entry()?;
                seal_envelope(&active.keypair, &active.kid_raw, scope, rel_path, plaintext)
            }
            KeyScope::Group(gid) => {
                let kr = self.group_keyring(gid, true)?.ok_or_else(|| {
                    DomainError::StorageError("missing group keyring after provisioning".to_owned())
                })?;
                let active = kr.active_entry()?;
                seal_envelope(&active.keypair, &active.kid_raw, scope, rel_path, plaintext)
            }
        }
    }

    fn decrypt(
        &self,
        expected_scope: &KeyScope,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        let Some(peek) = peek_envelope_header(stored)? else {
            if self.mode.is_strict() {
                return Err(DomainError::StorageError(format!(
                    "plaintext file '{rel_path}' rejected in pq-hybrid-strict mode"
                )));
            }
            return Ok(stored.to_vec());
        };

        let resolved_scope = {
            let idx = self.read_index()?;
            idx.kid_to_scope.get(&peek.kid_raw).cloned()
        };

        let Some(actual_scope) = resolved_scope else {
            return Err(DomainError::StorageError(format!(
                "unknown or crypto-shredded PQ key id for '{rel_path}'"
            )));
        };

        if actual_scope.scope_kind_byte() != peek.scope_kind {
            return Err(DomainError::StorageError(format!(
                "PQ envelope scope kind mismatch for '{rel_path}'"
            )));
        }

        // Enforce strict scope isolation:
        // - Instance-scoped files MUST NEVER accept Group-scoped envelopes.
        // - Group-scoped files MUST match exact Group(gid) (allowing Instance ONLY during
        //   pre-migration reads in non-strict `pq-hybrid` mode).
        if &actual_scope != expected_scope {
            let allowed_legacy = !self.mode.is_strict()
                && matches!(expected_scope, KeyScope::Group(_))
                && actual_scope == KeyScope::Instance;
            if !allowed_legacy {
                return Err(DomainError::StorageError(format!(
                    "PQ envelope scope mismatch for '{rel_path}'"
                )));
            }
        }

        self.decrypt_with_scope_and_kid(&actual_scope, &peek.kid_raw, rel_path, stored)
    }

    fn decrypt_resolve_scope(
        &self,
        rel_path: &str,
        stored: &[u8],
    ) -> Result<ResolvedDecryption, DomainError> {
        let Some(peek) = peek_envelope_header(stored)? else {
            if self.mode.is_strict() {
                return Err(DomainError::StorageError(format!(
                    "plaintext file '{rel_path}' rejected in pq-hybrid-strict mode"
                )));
            }
            return Ok(ResolvedDecryption::Plaintext(stored.to_vec()));
        };

        let resolved_scope = {
            let idx = self.read_index()?;
            idx.kid_to_scope.get(&peek.kid_raw).cloned()
        };

        let Some(actual_scope) = resolved_scope else {
            if peek.scope_kind == PQC_SCOPE_KIND_GROUP {
                return Ok(ResolvedDecryption::ShreddedGroupKey);
            }
            return Err(DomainError::StorageError(format!(
                "unknown instance PQ key id for '{rel_path}'"
            )));
        };

        if actual_scope.scope_kind_byte() != peek.scope_kind {
            return Err(DomainError::StorageError(format!(
                "PQ envelope scope kind mismatch for '{rel_path}'"
            )));
        }

        let plaintext = match &actual_scope {
            KeyScope::Instance => {
                self.decrypt_with_scope_and_kid(&actual_scope, &peek.kid_raw, rel_path, stored)?
            }
            KeyScope::Group(gid) => {
                // Handle concurrent group crypto-shredding racing between index lookup and keyring load.
                let Some(kr) = self.group_keyring(gid, false)? else {
                    return Ok(ResolvedDecryption::ShreddedGroupKey);
                };
                let Some(entry) = kr.find_by_kid_raw(&peek.kid_raw) else {
                    return Ok(ResolvedDecryption::ShreddedGroupKey);
                };
                open_for_storage(
                    &entry.keypair,
                    &peek.kid_raw,
                    &actual_scope,
                    rel_path,
                    stored,
                    !self.mode.is_strict(),
                )?
            }
        };
        Ok(ResolvedDecryption::Decrypted {
            plaintext,
            scope: actual_scope,
        })
    }

    fn peek_envelope_scope(&self, stored: &[u8]) -> Option<KeyScope> {
        let peek = peek_envelope_header(stored).ok()??;
        let idx = self.index.read().ok()?;
        let scope = idx.kid_to_scope.get(&peek.kid_raw)?;
        if scope.scope_kind_byte() == peek.scope_kind {
            Some(scope.clone())
        } else {
            None
        }
    }

    fn shred_group_key(&self, group_id: &GroupId) -> Result<bool, DomainError> {
        if !group_id.is_valid() {
            return Ok(false);
        }
        let _io_guard = self.lock_group_io()?;
        let target_scope = KeyScope::Group(group_id.clone());

        // 1. Evict & zeroize secret keypair from bounded LRU cache immediately.
        {
            let mut lru = self
                .group_lru
                .lock()
                .map_err(|_| DomainError::StorageError("group LRU lock poisoned".to_owned()))?;
            lru.remove(group_id);
        }

        // 2. Purge all kid_raw entries and cached public info for this group.
        let had_index_entry = {
            let mut idx = self.write_index()?;
            let prev_len = idx.kid_to_scope.len();
            idx.kid_to_scope.retain(|_, scope| scope != &target_scope);
            let removed_info = idx.group_active_info.remove(group_id).is_some();
            removed_info || idx.kid_to_scope.len() < prev_len
        };

        // 3. Overwrite with zeros + fsync + unlink + fsync dir on disk.
        let path = group_keyring_path(&self.data_dir, group_id)?;
        let file_shredded = shred_keyring_file(&path)?;

        Ok(file_shredded || had_index_entry)
    }

    fn group_key_info(&self, group_id: &GroupId) -> Option<PqGroupKeyInfoView> {
        let idx = self.index.read().ok()?;
        idx.group_active_info.get(group_id).cloned()
    }

    fn needs_reencryption(
        &self,
        expected_scope: &KeyScope,
        stored: &[u8],
        reencrypt_retired: bool,
    ) -> bool {
        let Ok(Some(peek)) = peek_envelope_header(stored) else {
            return true; // Plaintext or malformed -> needs migration/attention
        };
        if peek.version == 1 || peek.scope_kind != expected_scope.scope_kind_byte() {
            return true;
        }
        let actual_scope = {
            let Ok(idx) = self.index.read() else {
                return false;
            };
            idx.kid_to_scope.get(&peek.kid_raw).cloned()
        };
        if actual_scope.as_ref() != Some(expected_scope) {
            return true;
        }
        if !reencrypt_retired {
            return false;
        }
        match expected_scope {
            KeyScope::Instance => self
                .instance_keyring
                .read()
                .map(|kr| kr.active_kid_raw != peek.kid_raw)
                .unwrap_or(false),
            KeyScope::Group(gid) => self
                .group_keyring(gid, false)
                .ok()
                .flatten()
                .map(|kr| kr.active_kid_raw != peek.kid_raw)
                .unwrap_or(false),
        }
    }

    fn set_migration_complete(&self, complete: bool) {
        self.migration_complete.store(complete, Ordering::Release);
    }

    fn posture(&self) -> PqCryptoPostureView {
        let mut posture = PqCryptoPostureView::disabled();
        posture.enabled = true;
        posture.mode = self.mode;
        posture.strict_mode = self.mode.is_strict();
        posture.active_public_key_fingerprint = self
            .instance_keyring
            .read()
            .ok()
            .and_then(|kr| kr.active_fingerprint());
        posture.migration_complete = self.migration_complete.load(Ordering::Acquire);
        posture.group_key_isolation = true;
        posture.crypto_shredding_enabled = true;
        posture
    }
}

/// Checks if a data directory already contains a PQ keyring or any `APFAPQ01` envelope
/// so booting with `PQ_ENCRYPTION_MODE=disabled` fails closed rather than silently corrupting
/// or returning 500s on an encrypted volume.
pub fn data_dir_has_pqc_artifacts(data_dir: &Path) -> Result<bool, DomainError> {
    if directory_exists(&data_dir.join("pq_keys"))? {
        return Ok(true);
    }
    has_encrypted_records(data_dir)
}

fn has_encrypted_records(data_dir: &Path) -> Result<bool, DomainError> {
    for sub in ENTITY_COLLECTIONS {
        let dir = data_dir.join(sub);
        if directory_exists(&dir)? && dir_contains_pqc_envelope(&dir)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn dir_contains_pqc_envelope(dir: &Path) -> Result<bool, DomainError> {
    let io_error = |e| {
        DomainError::StorageError(format!(
            "failed to scan {} for PQC artifacts: {e}",
            dir.display()
        ))
    };
    for entry in fs::read_dir(dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type().map_err(io_error)?;
        if kind.is_dir() {
            if dir_contains_pqc_envelope(&path)? {
                return Ok(true);
            }
        } else if !kind.is_file() {
            return Err(DomainError::StorageError(format!(
                "refusing to scan non-regular storage entry {}",
                path.display()
            )));
        } else if peek_file_magic(&path)?.is_some_and(|magic| has_envelope_magic(&magic)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Compile-time sanity check ensuring scope constants match wire header.
const _: () = {
    assert!(PQC_SCOPE_KIND_INSTANCE == 0x00);
    assert!(PQC_SCOPE_KIND_GROUP == 0x01);
};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn config() -> PqcConfig {
        PqcConfig {
            mode: PqEncryptionMode::PqHybridStrict,
            master_key: Some(Zeroizing::new([1u8; 32])),
            ..PqcConfig::default()
        }
    }

    #[test]
    fn missing_instance_keys_fail_closed_before_provisioning() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        assert!(!data_dir_has_pqc_artifacts(root).unwrap());
        fs::create_dir(root.join("pq_keys")).unwrap();
        assert!(data_dir_has_pqc_artifacts(root).unwrap());

        let cipher = PostQuantumStorageCipher::initialize(root, &config()).unwrap();
        let user = "users/u.json";
        fs::create_dir(root.join("users")).unwrap();
        let record = cipher
            .encrypt(&KeyScope::Instance, user, b"record")
            .unwrap();
        fs::write(root.join(user), record).unwrap();
        drop(cipher);
        let key = instance_keyring_path(root);
        fs::remove_file(&key).unwrap();
        assert!(PostQuantumStorageCipher::initialize(root, &config()).is_err());
        assert!(!key.exists());
    }

    #[test]
    fn cached_and_evicted_group_keys_are_never_silently_replaced() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let cipher = PostQuantumStorageCipher::initialize_with_lru_cap(root, &config(), 1).unwrap();
        let gid = GroupId::new("one");
        let scope = KeyScope::Group(gid.clone());
        let record = "groups/one.json";
        let path = group_keyring_path(root, &gid).unwrap();
        cipher.encrypt(&scope, record, b"group").unwrap();
        fs::remove_file(&path).unwrap();
        assert!(cipher.encrypt(&scope, record, b"new").is_err());
        cipher
            .encrypt(
                &KeyScope::Group(GroupId::new("two")),
                "groups/two.json",
                b"group",
            )
            .unwrap();
        assert!(cipher.encrypt(&scope, record, b"new").is_err());
        assert!(!path.exists());
    }

    #[test]
    fn in_flight_key_use_blocks_shredding_even_after_cache_eviction() {
        let dir = TempDir::new().unwrap();
        let cipher = PostQuantumStorageCipher::initialize(dir.path(), &config()).unwrap();
        let gid = GroupId::new("one");
        let guard = cipher.group_keyring(&gid, true).unwrap().unwrap();
        cipher.group_lru.lock().unwrap().remove(&gid);
        assert!(cipher.group_io_lock.try_write().is_err());
        drop(guard);
        assert!(cipher.shred_group_key(&gid).unwrap());
        assert!(!cipher.shred_group_key(&gid).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn artifact_scan_rejects_dangling_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        symlink(root.join("absent"), root.join("pq_keys")).unwrap();
        assert!(data_dir_has_pqc_artifacts(root).is_err());
        assert!(PostQuantumStorageCipher::initialize(root, &config()).is_err());
    }

    #[test]
    fn startup_resumes_interrupted_shredding_without_losing_sibling_keys() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let cipher = PostQuantumStorageCipher::initialize(root, &config()).unwrap();
        let gid = GroupId::new("one");
        let other = KeyScope::Group(GroupId::new("two"));
        cipher
            .encrypt(&KeyScope::Group(gid.clone()), "groups/one.json", b"one")
            .unwrap();
        let sibling = cipher.encrypt(&other, "groups/two.json", b"two").unwrap();
        drop(cipher);
        let live = group_keyring_path(root, &gid).unwrap();
        let pending = live.with_extension("shredding");
        fs::rename(&live, &pending).unwrap();
        fs::write(&pending, [0; 128]).unwrap();
        let cipher = PostQuantumStorageCipher::initialize(root, &config()).unwrap();
        assert!(!pending.exists());
        assert!(!live.exists());
        assert!(cipher.group_key_info(&gid).is_none());
        assert_eq!(
            cipher.decrypt(&other, "groups/two.json", &sibling).unwrap(),
            b"two"
        );
    }
}
