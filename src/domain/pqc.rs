use serde::{Deserialize, Serialize};

use crate::domain::errors::DomainError;
use crate::domain::ids::GroupId;

/// Magic header prefix for `apresentforall` post-quantum hybrid storage envelopes.
/// Cannot collide with JSON (`{`/`[`), PNG (`\x89PNG`), JPEG (`\xFF\xD8\xFF`), or WebP (`RIFF`).
pub const PQC_ENVELOPE_MAGIC: &[u8; 8] = b"APFAPQ01";

/// Current binary storage envelope wire version.
pub const PQC_ENVELOPE_VERSION: u8 = 2;

/// Wire algorithm suite ID for `X-Wing(ML-KEM-768+X25519)+HKDF-SHA256+XChaCha20-Poly1305`.
pub const PQC_SUITE_ID_XWING_XCHACHA20POLY1305: u8 = 1;

/// Wire scope marker for instance-scoped storage collections.
pub const PQC_SCOPE_KIND_INSTANCE: u8 = 0x00;

/// Wire scope marker for per-group isolated storage collections (`groups`, `presents`, `budgets`).
pub const PQC_SCOPE_KIND_GROUP: u8 = 0x01;

/// Fixed binary header size:
/// `magic(8) + version(1) + suite_id(1) + scope_kind(1) + flags(1) + kid_raw(16)
///  + mlkem768_ct(1088) + x25519_epk(32) + nonce(24) = 1172`.
pub const PQC_ENVELOPE_HEADER_BYTES: usize = 1172;

/// Poly1305 authentication tag size in bytes.
pub const PQC_AEAD_TAG_BYTES: usize = 16;

/// Exact byte overhead added by a sealed `APFAPQ01` envelope (`1172 + 16 = 1188`).
pub const PQC_ENVELOPE_OVERHEAD_BYTES: usize = PQC_ENVELOPE_HEADER_BYTES + PQC_AEAD_TAG_BYTES;

/// NIST FIPS 203 ML-KEM-768 encapsulation key size in bytes.
pub const PQC_MLKEM768_EK_BYTES: usize = 1184;

/// NIST FIPS 203 ML-KEM-768 ciphertext size in bytes.
pub const PQC_MLKEM768_CT_BYTES: usize = 1088;

/// RFC 7748 X25519 public key / ephemeral share size in bytes.
pub const PQC_X25519_KEY_BYTES: usize = 32;

/// Combined IETF X-Wing (`ML-KEM-768 || X25519`) public key size in bytes (`1184 + 32 = 1216`).
pub const PQC_XWING_PK_BYTES: usize = PQC_MLKEM768_EK_BYTES + PQC_X25519_KEY_BYTES;

/// Combined IETF X-Wing (`ML-KEM-768 || X25519`) ciphertext size in bytes (`1088 + 32 = 1120`).
pub const PQC_XWING_CT_BYTES: usize = PQC_MLKEM768_CT_BYTES + PQC_X25519_KEY_BYTES;

/// Standard IETF X-Wing secret seed size in bytes (expanded via SHAKE256 into 96 bytes).
pub const PQC_XWING_SEED_BYTES: usize = 32;

/// Required raw byte length of `PQ_MASTER_KEY` and `PQ_PREVIOUS_MASTER_KEY` (256-bit key).
pub const PQC_MASTER_KEY_BYTES: usize = 32;

/// Maximum storage envelope size accepted for JSON entity files (4 MiB) before decryption.
pub const PQC_MAX_JSON_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

/// 192 KiB accommodates all 64 entries of a pretty-printed instance keyring.
pub const PQC_MAX_KEYRING_FILE_BYTES: usize = 192 * 1024;

/// Maximum number of retained key entries in the instance keyring.
pub const PQC_MAX_INSTANCE_KEYRING_KEYS: usize = 64;

/// Maximum number of retained key entries per per-group keyring.
pub const PQC_MAX_GROUP_KEYRING_KEYS: usize = 16;

/// Bounded LRU cache capacity for decrypted per-group X-Wing keypairs (keeps RAM ~1 MiB on 256 MB VMs).
pub const PQC_MAX_CACHED_GROUP_KEYS: usize = 256;

/// Maximum canonical relative path length bound into envelope AAD.
pub const PQC_MAX_REL_PATH_BYTES: usize = 512;

/// Minimum UTF-8 character length for GDPR Art. 20 PQ export passphrases.
pub const PQC_MIN_EXPORT_PASSPHRASE_CHARS: usize = 12;

/// Maximum UTF-8 character length for GDPR Art. 20 PQ export passphrases.
pub const PQC_MAX_EXPORT_PASSPHRASE_CHARS: usize = 256;

/// Maximum UTF-8 byte length for GDPR Art. 20 PQ export passphrases.
pub const PQC_MAX_EXPORT_PASSPHRASE_BYTES: usize = 1024;

/// OWASP-recommended minimum Argon2id memory cost (19 MiB = 19,456 KiB), safe on 256 MB Fly.io VMs.
pub const PQC_EXPORT_ARGON2_MEMORY_KIB: u32 = 19_456;

/// OWASP-recommended Argon2id iterations at 19 MiB.
pub const PQC_EXPORT_ARGON2_ITERATIONS: u32 = 2;

/// Argon2id parallelism degree (single lane for deterministic memory footprint on 1-vCPU VMs).
pub const PQC_EXPORT_ARGON2_PARALLELISM: u32 = 1;

/// Upper bound on Argon2id memory cost accepted by the offline CLI when decrypting untrusted bundles.
pub const PQC_EXPORT_ARGON2_MAX_MEMORY_KIB: u32 = 262_144;

/// Upper bound on Argon2id iterations accepted by the offline CLI.
pub const PQC_EXPORT_ARGON2_MAX_ITERATIONS: u32 = 10;

/// Upper bound on Argon2id parallelism accepted by the offline CLI.
pub const PQC_EXPORT_ARGON2_MAX_PARALLELISM: u32 = 4;

/// Maximum .pqc.json file accepted by the offline tool, including base64 and metadata.
pub const PQC_MAX_EXPORT_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

/// Leave room for the JSON metadata, base64 expansion, and authentication tag.
pub const PQC_MAX_EXPORT_METADATA_BYTES: usize = 8 * 1024;
pub const PQC_MAX_EXPORT_PLAINTEXT_BYTES: usize =
    (PQC_MAX_EXPORT_BUNDLE_BYTES - PQC_MAX_EXPORT_METADATA_BYTES) / 4 * 3 - PQC_AEAD_TAG_BYTES;

/// Maximum concurrent Argon2id GDPR encrypted export operations allowed server-wide (<= 38 MiB RAM).
pub const PQC_MAX_CONCURRENT_EXPORTS: usize = 2;

/// Human-readable suite identifier exposed in public posture metadata and export bundles.
pub const PQC_ALGORITHM_SUITE_NAME: &str = "X-Wing(ML-KEM-768+X25519)+HKDF-SHA256+XChaCha20-Poly1305";

/// Canonical bundle format identifier for offline-portable GDPR Art. 20 encrypted exports.
pub const PQC_EXPORT_FORMAT_VERSION: &str = "apfa-pqc-export-v1";

/// Storage collections encrypted under each circle's isolated per-group X-Wing keypair.
pub const PQC_GROUP_SCOPED_COLLECTIONS: [&str; 3] = ["groups", "presents", "budgets"];

/// Storage collections encrypted under the instance-wide X-Wing keypair.
pub const PQC_INSTANCE_SCOPED_COLLECTIONS: [&str; 7] = [
    "users",
    "sessions",
    "consents",
    "mail_prefs",
    "mail_logs",
    "mail_outbox",
    "avatars",
];

/// Post-quantum encryption-at-rest operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqEncryptionMode {
    /// Legacy plain-file storage (default when `PQ_MASTER_KEY` is unset).
    Disabled,
    /// Encrypts all new writes with X-Wing (`ML-KEM-768 + X25519`) + XChaCha20-Poly1305
    /// and per-group key isolation; permits reading legacy plaintext during migration.
    PqHybrid,
    /// Encrypts all writes AND strictly rejects any unencrypted plaintext file on disk.
    PqHybridStrict,
}

impl PqEncryptionMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::PqHybrid => "pq-hybrid",
            Self::PqHybridStrict => "pq-hybrid-strict",
        }
    }

    pub const fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub const fn is_strict(&self) -> bool {
        matches!(self, Self::PqHybridStrict)
    }

    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" => Some(Self::Disabled),
            "pq-hybrid" => Some(Self::PqHybrid),
            "pq-hybrid-strict" => Some(Self::PqHybridStrict),
            _ => None,
        }
    }
}

/// Cryptographic isolation scope for storage encryption and AAD binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyScope {
    Instance,
    Group(GroupId),
}

impl KeyScope {
    pub const fn scope_kind_byte(&self) -> u8 {
        match self {
            Self::Instance => PQC_SCOPE_KIND_INSTANCE,
            Self::Group(_) => PQC_SCOPE_KIND_GROUP,
        }
    }

    pub fn scope_id(&self) -> &str {
        match self {
            Self::Instance => "",
            Self::Group(gid) => gid.as_str(),
        }
    }
}

/// Result of resolving and decrypting a storage blob when the caller does not know the
/// owning group upfront (e.g., flat `presents/<present_id>.json` scans).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedDecryption {
    /// Unencrypted legacy plaintext payload (only returned in `Disabled` or `PqHybrid`).
    Plaintext(Vec<u8>),
    /// Authenticated post-quantum ciphertext decrypted under `scope`.
    Decrypted { plaintext: Vec<u8>, scope: KeyScope },
    /// Envelope carries `scope_kind = Group`, but its `kid` no longer exists because the
    /// owning circle's keypair was crypto-shredded on group deletion.
    ShreddedGroupKey,
}

/// Strictly non-secret public metadata describing a single group's isolated PQ keypair.
/// Exposed ONLY to authenticated members inside `GroupDetailView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqGroupKeyInfoView {
    pub key_id: String,
    pub public_key_fingerprint: String,
}

/// Strictly non-secret public cryptographic posture returned by `GET /api/security/pqc`
/// and embedded inside `GET /api/compliance/legal-notice`.
/// Intentionally omits all secret keys, raw key IDs, keyring sizes, and user/group counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqCryptoPostureView {
    pub enabled: bool,
    pub mode: PqEncryptionMode,
    pub strict_mode: bool,
    pub algorithm_suite: String,
    pub kem_algorithm: String,
    pub combiner: String,
    pub aead_algorithm: String,
    pub kdf_algorithm: String,
    pub nist_standards: Vec<String>,
    pub active_public_key_fingerprint: Option<String>,
    pub migration_complete: bool,
    pub group_key_isolation: bool,
    pub crypto_shredding_enabled: bool,
    pub group_scoped_collections: Vec<String>,
    pub instance_scoped_collections: Vec<String>,
    pub outbound_tls_pq_kx: bool,
    pub outbound_tls_group: String,
    pub outbound_tls_clients: Vec<String>,
    pub inbound_tls_note: String,
    pub encrypted_export_available: bool,
}

impl PqCryptoPostureView {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            mode: PqEncryptionMode::Disabled,
            strict_mode: false,
            algorithm_suite: PQC_ALGORITHM_SUITE_NAME.to_owned(),
            kem_algorithm: "ML-KEM-768 (NIST FIPS 203) + X25519 (RFC 7748)".to_owned(),
            combiner: "IETF X-Wing (SHA3-256)".to_owned(),
            aead_algorithm: "XChaCha20-Poly1305 (256-bit key, 192-bit nonce)".to_owned(),
            kdf_algorithm: "HKDF-SHA256 (storage) / Argon2id + HKDF-SHA256 (exports)".to_owned(),
            nist_standards: vec![
                "NIST FIPS 203 (ML-KEM-768)".to_owned(),
                "NIST FIPS 202 (SHA3-256 / SHAKE256)".to_owned(),
                "NIST SP 800-227 (Hybrid KEM Combiner)".to_owned(),
                "IETF X-Wing / TLS 1.3 X25519MLKEM768".to_owned(),
            ],
            active_public_key_fingerprint: None,
            migration_complete: false,
            group_key_isolation: false,
            crypto_shredding_enabled: false,
            group_scoped_collections: PQC_GROUP_SCOPED_COLLECTIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            instance_scoped_collections: PQC_INSTANCE_SCOPED_COLLECTIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            outbound_tls_pq_kx: true,
            outbound_tls_group: "X25519MLKEM768 (0x11EC) with X25519 fallback".to_owned(),
            outbound_tls_clients: vec![
                "Google OAuth 2.0".to_owned(),
                "Resend Email API".to_owned(),
            ],
            inbound_tls_note: "Inbound HTTPS is terminated by the deployment edge / reverse proxy (e.g. Fly Proxy TLS 1.3).".to_owned(),
            encrypted_export_available: true,
        }
    }
}

/// Summary returned by startup/manual storage migration to post-quantum envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PqMigrationReport {
    pub files_scanned: usize,
    pub files_migrated: usize,
    pub files_reencrypted: usize,
    pub legacy_plaintext_remaining: usize,
    pub group_keyrings_provisioned: usize,
    pub orphaned_files_skipped: usize,
}

/// Sealing mode for GDPR Art. 20 post-quantum encrypted exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqExportMode {
    Passphrase,
    RecipientPublicKey,
}

/// Pure domain parameters passed to `PqExportSealer::seal_dsar_export`.
/// Custom `Debug` intentionally redacts passphrase material.
pub enum PqExportSealParams {
    Passphrase(String),
    RecipientPublicKey(Vec<u8>),
}

impl Drop for PqExportSealParams {
    fn drop(&mut self) {
        if let Self::Passphrase(secret) = self {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

impl std::fmt::Debug for PqExportSealParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("PqExportSealParams::Passphrase([REDACTED])"),
            Self::RecipientPublicKey(pk) => f
                .debug_tuple("PqExportSealParams::RecipientPublicKey")
                .field(&format!("{} bytes", pk.len()))
                .finish(),
        }
    }
}

/// Argon2id KDF parameters serialized inside passphrase-mode encrypted export bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqExportKdfParamsView {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

/// Passphrase-wrapped ephemeral X-Wing secret seed inside passphrase-mode export bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqExportPassphraseWrapView {
    pub kdf: PqExportKdfParamsView,
    pub wrap_aead: String,
    pub wrap_nonce_b64: String,
    pub wrapped_xwing_seed_b64: String,
}

/// Offline-portable post-quantum encrypted GDPR Art. 20 export bundle (`*.pqc.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEncryptedExportBundleView {
    pub format: String,
    pub version: u8,
    pub suite: String,
    pub mode: PqExportMode,
    pub exported_at: String,
    pub recipient_public_key_b64: String,
    pub recipient_public_key_fingerprint: String,
    pub xwing_ciphertext_b64: String,
    pub aead_nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passphrase_wrap: Option<PqExportPassphraseWrapView>,
    pub surprise_shield_preserved: bool,
    pub offline_decrypt_hint: String,
}

/// Pure validation for GDPR Art. 20 PQ export passphrases:
/// - 12..=256 UTF-8 characters
/// - <= 1024 UTF-8 bytes
/// - Must not be whitespace-only
/// - Must not contain ASCII/Unicode control characters (including CR, LF, NUL)
pub fn validate_export_passphrase(raw: &str) -> Result<(), DomainError> {
    if raw.chars().any(char::is_control) {
        return Err(DomainError::ValidationError(
            "Passphrase must not contain control characters.".to_owned(),
        ));
    }
    if raw.trim().is_empty() {
        return Err(DomainError::ValidationError(
            "Passphrase must not be blank or whitespace-only.".to_owned(),
        ));
    }
    let char_len = raw.chars().count();
    if !(PQC_MIN_EXPORT_PASSPHRASE_CHARS..=PQC_MAX_EXPORT_PASSPHRASE_CHARS).contains(&char_len) {
        return Err(DomainError::ValidationError(format!(
            "Passphrase must be between {PQC_MIN_EXPORT_PASSPHRASE_CHARS} and {PQC_MAX_EXPORT_PASSPHRASE_CHARS} characters."
        )));
    }
    if raw.len() > PQC_MAX_EXPORT_PASSPHRASE_BYTES {
        return Err(DomainError::ValidationError(
            "Passphrase exceeds maximum allowed byte length.".to_owned(),
        ));
    }
    Ok(())
}

/// Validates that a canonical relative storage path is safe to bind into envelope AAD:
/// - Non-empty, <= 512 bytes
/// - No leading `/`, no `\`, no NUL, no control chars
/// - No empty segments, `.` segments, or `..` traversal segments
pub fn validate_canonical_rel_path(rel_path: &str) -> Result<(), DomainError> {
    if rel_path.is_empty()
        || rel_path.len() > PQC_MAX_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.chars().any(char::is_control)
    {
        return Err(DomainError::StorageError(
            "invalid canonical relative storage path".to_owned(),
        ));
    }
    for segment in rel_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(DomainError::StorageError(
                "invalid path segment in canonical relative storage path".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Pure length validation for a raw X-Wing recipient public key (`ek_MLKEM768 || pk_X25519`).
/// Full FIPS 203 §7.2 canonicality and X25519 contributory checks are performed by the crypto adapter.
pub fn validate_xwing_public_key_len(bytes: &[u8]) -> Result<(), DomainError> {
    if bytes.len() != PQC_XWING_PK_BYTES {
        return Err(DomainError::ValidationError(format!(
            "Recipient X-Wing public key must decode to exactly {PQC_XWING_PK_BYTES} bytes."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_constants_match_exact_layout() {
        assert_eq!(PQC_ENVELOPE_MAGIC.len(), 8);
        assert_eq!(PQC_MLKEM768_EK_BYTES, 1184);
        assert_eq!(PQC_MLKEM768_CT_BYTES, 1088);
        assert_eq!(PQC_X25519_KEY_BYTES, 32);
        assert_eq!(PQC_XWING_PK_BYTES, 1216);
        assert_eq!(PQC_XWING_CT_BYTES, 1120);
        // 8 + 1 + 1 + 1 + 1 + 16 + 1088 + 32 + 24 = 1172
        assert_eq!(PQC_ENVELOPE_HEADER_BYTES, 1172);
        assert_eq!(PQC_AEAD_TAG_BYTES, 16);
        assert_eq!(PQC_ENVELOPE_OVERHEAD_BYTES, 1188);
    }

    #[test]
    fn encryption_mode_parse_is_strict() {
        assert_eq!(
            PqEncryptionMode::parse_strict("disabled"),
            Some(PqEncryptionMode::Disabled)
        );
        assert_eq!(
            PqEncryptionMode::parse_strict(" PQ-HYBRID "),
            Some(PqEncryptionMode::PqHybrid)
        );
        assert_eq!(
            PqEncryptionMode::parse_strict("pq-hybrid-strict"),
            Some(PqEncryptionMode::PqHybridStrict)
        );
        assert_eq!(PqEncryptionMode::parse_strict("pq_hybrid"), None);
        assert_eq!(PqEncryptionMode::parse_strict("on"), None);
        assert_eq!(PqEncryptionMode::parse_strict(""), None);
    }

    #[test]
    fn export_passphrase_validation_enforces_bounds_and_hygiene() {
        assert!(validate_export_passphrase("short").is_err());
        assert!(validate_export_passphrase("            ").is_err());
        assert!(validate_export_passphrase("valid-passphrase\nwith-newline").is_err());
        assert!(validate_export_passphrase("valid-passphrase\0nul").is_err());
        assert!(validate_export_passphrase("correct-horse-battery-staple").is_ok());
        let too_long = "a".repeat(PQC_MAX_EXPORT_PASSPHRASE_CHARS + 1);
        assert!(validate_export_passphrase(&too_long).is_err());
    }

    #[test]
    fn canonical_rel_path_validation_blocks_traversal_and_backslashes() {
        assert!(validate_canonical_rel_path("users/usr_123.json").is_ok());
        assert!(validate_canonical_rel_path("budgets/grp_1/usr_2.json").is_ok());
        assert!(validate_canonical_rel_path("/users/usr_123.json").is_err());
        assert!(validate_canonical_rel_path("users/../secrets.json").is_err());
        assert!(validate_canonical_rel_path("users\\usr_123.json").is_err());
        assert!(validate_canonical_rel_path("").is_err());
    }

    #[test]
    fn export_seal_params_debug_redacts_passphrase() {
        let p = PqExportSealParams::Passphrase("super-secret-passphrase-123".to_owned());
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("super-secret-passphrase-123"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
