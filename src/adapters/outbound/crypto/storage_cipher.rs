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
use std::sync::{Arc, Mutex, RwLock};

use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::envelope::{
    has_envelope_magic, open_envelope, peek_envelope_header, seal_envelope,
};
use crate::adapters::outbound::crypto::keyring::{
    LoadedKeyring, create_and_persist_keyring, group_keyring_path, group_keyrings_dir,
    instance_keyring_path, load_and_verify_keyring, rotate_and_persist_keyring, shred_keyring_file,
    verify_manifest_and_extract_kids,
};
use crate::adapters::outbound::fs::storage::ensure_dir;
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
    /// Serializes group keyring creation/shredding per disk mutation (short sync lock).
    group_io_lock: Mutex<()>,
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
            DomainError::StorageError("PQ_MASTER_KEY is required when PQ mode is enabled".to_owned())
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
        if groups_dir.exists() {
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
            group_io_lock: Mutex::new(()),
            migration_complete: AtomicBool::new(false),
        })
    }

    /// Loads or lazily creates the per-group keyring for `gid` in a race-free way.
    fn get_or_create_group_keyring(&self, gid: &GroupId) -> Result<Arc<LoadedKeyring>, DomainError> {
        if let Some(cached) = self.lru_get(gid)? {
            return Ok(cached);
        }

        let _io_guard = self.lock_group_io()?;
        // Double-check cache after acquiring I/O serialization lock.
        if let Some(cached) = self.lru_get(gid)? {
            return Ok(cached);
        }

        let path = group_keyring_path(&self.data_dir, gid)?;
        let scope = KeyScope::Group(gid.clone());
        let loaded = if regular_file_exists_no_symlink(&path)? {
            let (kr, _) = load_and_verify_keyring(&path, &scope, &self.master_key, None)?;
            kr
        } else {
            let existing_kids: HashSet<[u8; 16]> = {
                let idx = self.read_index()?;
                idx.kid_to_scope.keys().copied().collect()
            };
            create_and_persist_keyring(&path, scope.clone(), 1, &self.master_key, &existing_kids)?
        };

        let active_info = loaded.active_group_key_info().ok_or_else(|| {
            DomainError::StorageError("group keyring missing active key".to_owned())
        })?;
        let kids: Vec<[u8; 16]> = loaded.keys.iter().map(|k| k.kid_raw).collect();

        {
            let mut idx = self.write_index()?;
            for kid_raw in kids {
                idx.kid_to_scope.insert(kid_raw, scope.clone());
            }
            idx.group_active_info.insert(gid.clone(), active_info);
        }

        let arc = Arc::new(loaded);
        self.lru_insert(gid.clone(), arc.clone())?;
        Ok(arc)
    }

    /// Loads an existing per-group keyring (NEVER creates a new one!).
    fn get_existing_group_keyring(
        &self,
        gid: &GroupId,
    ) -> Result<Option<Arc<LoadedKeyring>>, DomainError> {
        if let Some(cached) = self.lru_get(gid)? {
            return Ok(Some(cached));
        }
        let _io_guard = self.lock_group_io()?;
        if let Some(cached) = self.lru_get(gid)? {
            return Ok(Some(cached));
        }
        let path = group_keyring_path(&self.data_dir, gid)?;
        if !regular_file_exists_no_symlink(&path)? {
            return Ok(None);
        }
        let scope = KeyScope::Group(gid.clone());
        let (loaded, _) = load_and_verify_keyring(&path, &scope, &self.master_key, None)?;
        let arc = Arc::new(loaded);
        self.lru_insert(gid.clone(), arc.clone())?;
        Ok(Some(arc))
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
                open_envelope(&entry.keypair, kid_raw, scope, rel_path, stored)
            }
            KeyScope::Group(gid) => {
                let kr = self.get_existing_group_keyring(gid)?.ok_or_else(|| {
                    DomainError::StorageError("group PQ keyring no longer exists".to_owned())
                })?;
                let entry = kr.find_by_kid_raw(kid_raw).ok_or_else(|| {
                    DomainError::StorageError("unknown group PQ key id".to_owned())
                })?;
                open_envelope(&entry.keypair, kid_raw, scope, rel_path, stored)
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

    fn lock_group_io(&self) -> Result<std::sync::MutexGuard<'_, ()>, DomainError> {
        self.group_io_lock
            .lock()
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
                let kr = self.get_or_create_group_keyring(gid)?;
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
                let Some(kr) = self.get_existing_group_keyring(gid)? else {
                    return Ok(ResolvedDecryption::ShreddedGroupKey);
                };
                let Some(entry) = kr.find_by_kid_raw(&peek.kid_raw) else {
                    return Ok(ResolvedDecryption::ShreddedGroupKey);
                };
                open_envelope(&entry.keypair, &peek.kid_raw, &actual_scope, rel_path, stored)?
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
        if peek.scope_kind != expected_scope.scope_kind_byte() {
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
                .get_existing_group_keyring(gid)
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
    if fs::symlink_metadata(instance_keyring_path(data_dir)).is_ok() {
        return Ok(true);
    }
    let groups_dir = group_keyrings_dir(data_dir);
    if groups_dir.exists()
        && let Ok(entries) = fs::read_dir(&groups_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && !name.starts_with('.')
                && name.ends_with(".json")
            {
                return Ok(true);
            }
        }
    }
    // Also check the first 8 bytes of any entity file across all 9 collections.
    for sub in [
        "users",
        "groups",
        "presents",
        "sessions",
        "budgets",
        "mail_prefs",
        "mail_logs",
        "consents",
        "avatars",
    ] {
        let dir = data_dir.join(sub);
        if dir.exists() && dir_contains_pqc_envelope(&dir)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn dir_contains_pqc_envelope(dir: &Path) -> Result<bool, DomainError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(DomainError::StorageError(format!(
                "failed to scan {} for PQC artifacts: {e}",
                dir.display()
            )));
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            if dir_contains_pqc_envelope(&path)? {
                return Ok(true);
            }
            continue;
        }
        if meta.file_type().is_file() && meta.len() >= 8 {
            use std::io::Read;
            if let Ok(mut f) = fs::File::open(&path) {
                let mut magic = [0u8; 8];
                if f.read_exact(&mut magic).is_ok() && has_envelope_magic(&magic) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Compile-time sanity check ensuring scope constants match wire header.
const _: () = {
    assert!(PQC_SCOPE_KIND_INSTANCE == 0x00);
    assert!(PQC_SCOPE_KIND_GROUP == 0x01);
};
