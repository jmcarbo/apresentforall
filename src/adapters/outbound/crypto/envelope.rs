//! Authenticated `APFAPQ01` binary storage envelope (`1,188` bytes fixed overhead).
//!
//! Wire layout:
//! - `[0..8]`      magic (`b"APFAPQ01"`)
//! - `[8]`         version (`0x02`, writer-authenticated)
//! - `[9]`         suite_id (`0x01` = X-Wing(ML-KEM-768+X25519)+HKDF-SHA256+XChaCha20-Poly1305)
//! - `[10]`        scope_kind (`0x00` = Instance, `0x01` = Group)
//! - `[11]`        flags (`0x00`; any non-zero value strictly rejected)
//! - `[12..28]`    kid_raw (16-byte raw key identifier)
//! - `[28..1116]`  mlkem768_ct (1,088 bytes)
//! - `[1116..1148]` x25519_epk (32 bytes)
//! - `[1148..1172]` nonce (24-byte OS CSPRNG XChaCha20-Poly1305 nonce)
//! - `[1172..]`    aead_ct (plaintext_len + 16-byte Poly1305 tag)

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::os_random_bytes;
use crate::adapters::outbound::crypto::xwing::XWingKeyPair;
use crate::domain::errors::DomainError;
use crate::domain::pqc::{
    KeyScope, PQC_ENVELOPE_HEADER_BYTES, PQC_ENVELOPE_MAGIC, PQC_ENVELOPE_OVERHEAD_BYTES,
    PQC_ENVELOPE_VERSION, PQC_MLKEM768_CT_BYTES, PQC_SCOPE_KIND_GROUP, PQC_SCOPE_KIND_INSTANCE,
    PQC_SUITE_ID_XWING_XCHACHA20POLY1305, PQC_XWING_CT_BYTES, validate_canonical_rel_path,
};

const AAD_DOMAIN_LABEL: &[u8] = b"apfa-pqc-aad-v1\0";
const CEK_INFO_LABEL: &[u8] = b"apfa-pqc-storage-cek-v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeaderPeek {
    pub version: u8,
    pub scope_kind: u8,
    pub kid_raw: [u8; 16],
}

/// Returns `true` iff `data` starts with the 8-byte `APFAPQ01` magic header.
pub fn has_envelope_magic(data: &[u8]) -> bool {
    data.len() >= PQC_ENVELOPE_MAGIC.len() && &data[..8] == PQC_ENVELOPE_MAGIC
}

/// Fast O(1) structural header peek without running ML-KEM or AEAD decryption.
/// Returns `Ok(Some(peek))` if `data` has `APFAPQ01` magic and valid fixed header fields,
/// `Ok(None)` if `data` does not start with `APFAPQ01` (e.g. legacy plaintext),
/// or `Err` if `data` starts with `APFAPQ01` but has malformed/unsupported header fields.
pub fn peek_envelope_header(data: &[u8]) -> Result<Option<EnvelopeHeaderPeek>, DomainError> {
    if !has_envelope_magic(data) {
        return Ok(None);
    }
    if data.len() < PQC_ENVELOPE_OVERHEAD_BYTES {
        return Err(DomainError::StorageError(
            "truncated APFAPQ01 storage envelope".to_owned(),
        ));
    }
    if !matches!(data[8], 1 | PQC_ENVELOPE_VERSION) {
        return Err(DomainError::StorageError(format!(
            "unsupported APFAPQ01 envelope version: {}",
            data[8]
        )));
    }
    if data[9] != PQC_SUITE_ID_XWING_XCHACHA20POLY1305 {
        return Err(DomainError::StorageError(format!(
            "unsupported APFAPQ01 suite id: {}",
            data[9]
        )));
    }
    let scope_kind = data[10];
    if scope_kind != PQC_SCOPE_KIND_INSTANCE && scope_kind != PQC_SCOPE_KIND_GROUP {
        return Err(DomainError::StorageError(format!(
            "invalid APFAPQ01 scope kind: {scope_kind}"
        )));
    }
    if data[11] != 0x00 {
        return Err(DomainError::StorageError(format!(
            "unsupported non-zero APFAPQ01 flags: {}",
            data[11]
        )));
    }
    let mut kid_raw = [0u8; 16];
    kid_raw.copy_from_slice(&data[12..28]);
    Ok(Some(EnvelopeHeaderPeek {
        version: data[8],
        scope_kind,
        kid_raw,
    }))
}

/// Seals `plaintext` into a self-contained `APFAPQ01` post-quantum hybrid envelope bound to
/// `(scope, rel_path)` and full header commitment.
pub fn seal_envelope(
    keypair: &XWingKeyPair,
    kid_raw: &[u8; 16],
    scope: &KeyScope,
    rel_path: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, DomainError> {
    validate_canonical_rel_path(rel_path)?;
    validate_scope_id(scope)?;

    let (xwing_ct, ss_hybrid) = keypair.encapsulate()?;
    let nonce_bytes = os_random_bytes::<24>()?;

    let mut header = [0u8; PQC_ENVELOPE_HEADER_BYTES];
    header[0..8].copy_from_slice(PQC_ENVELOPE_MAGIC);
    header[8] = PQC_ENVELOPE_VERSION;
    header[9] = PQC_SUITE_ID_XWING_XCHACHA20POLY1305;
    header[10] = scope.scope_kind_byte();
    header[11] = 0x00;
    header[12..28].copy_from_slice(kid_raw);
    header[28..28 + PQC_XWING_CT_BYTES].copy_from_slice(&xwing_ct);
    header[28 + PQC_XWING_CT_BYTES..PQC_ENVELOPE_HEADER_BYTES].copy_from_slice(&nonce_bytes[..]);

    let aad = build_envelope_aad(&header, scope, rel_path)?;
    let cek = derive_storage_cek(keypair, &ss_hybrid, &nonce_bytes, &aad)?;

    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes[..]),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| DomainError::StorageError("PQ envelope encryption failed".to_owned()))?;

    let mut out = Vec::with_capacity(PQC_ENVELOPE_HEADER_BYTES + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens and authenticates an `APFAPQ01` storage envelope against `(keypair, expected_scope, rel_path)`.
pub fn open_envelope(
    keypair: &XWingKeyPair,
    expected_kid_raw: &[u8; 16],
    scope: &KeyScope,
    rel_path: &str,
    stored: &[u8],
) -> Result<Vec<u8>, DomainError> {
    open_for_storage(keypair, expected_kid_raw, scope, rel_path, stored, false)
}

/// The initial PR used a public-key-only KEM. Accept it only where the operator
/// has enabled legacy reads, with the same trust requirements as plaintext.
pub(super) fn open_for_storage(
    keypair: &XWingKeyPair,
    expected_kid_raw: &[u8; 16],
    scope: &KeyScope,
    rel_path: &str,
    stored: &[u8],
    allow_legacy: bool,
) -> Result<Vec<u8>, DomainError> {
    validate_canonical_rel_path(rel_path)?;
    validate_scope_id(scope)?;

    let peek = peek_envelope_header(stored)?
        .ok_or_else(|| DomainError::StorageError("missing APFAPQ01 envelope magic".to_owned()))?;
    if peek.version == 1 && !allow_legacy {
        return Err(DomainError::StorageError(
            "legacy storage envelope requires migration in pq-hybrid mode on a trusted volume"
                .to_owned(),
        ));
    }
    if peek.scope_kind != scope.scope_kind_byte() {
        return Err(DomainError::StorageError(
            "APFAPQ01 envelope scope kind mismatch".to_owned(),
        ));
    }
    if &peek.kid_raw != expected_kid_raw {
        return Err(DomainError::StorageError(
            "APFAPQ01 envelope key id mismatch".to_owned(),
        ));
    }

    let header: &[u8; PQC_ENVELOPE_HEADER_BYTES] =
        stored[..PQC_ENVELOPE_HEADER_BYTES]
            .try_into()
            .map_err(|_| DomainError::StorageError("invalid APFAPQ01 header length".to_owned()))?;

    let mut xwing_ct = [0u8; PQC_XWING_CT_BYTES];
    xwing_ct.copy_from_slice(&header[28..28 + PQC_XWING_CT_BYTES]);

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&header[28 + PQC_XWING_CT_BYTES..PQC_ENVELOPE_HEADER_BYTES]);

    let ss_hybrid = keypair.decapsulate(&xwing_ct)?;
    let aad = build_envelope_aad(header, scope, rel_path)?;
    let cek = if peek.version == 1 {
        expand_cek(&ss_hybrid[..], &nonce, &aad)?
    } else {
        derive_storage_cek(keypair, &ss_hybrid, &nonce, &aad)?
    };

    let cipher = XChaCha20Poly1305::new((&*cek).into());
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &stored[PQC_ENVELOPE_HEADER_BYTES..],
                aad: &aad,
            },
        )
        .map_err(|_| {
            DomainError::StorageError("APFAPQ01 envelope authentication failed".to_owned())
        })
}

fn validate_scope_id(scope: &KeyScope) -> Result<(), DomainError> {
    match scope {
        KeyScope::Instance => Ok(()),
        KeyScope::Group(gid) => {
            if !gid.is_valid() {
                return Err(DomainError::StorageError(
                    "invalid group id in PQ key scope".to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// Canonical length-prefixed AAD committing the entire 1,172-byte envelope header (including
/// `mlkem768_ct`, `x25519_epk`, and `nonce` via SHA-256), `scope_id`, and `rel_path`.
fn build_envelope_aad(
    header: &[u8; PQC_ENVELOPE_HEADER_BYTES],
    scope: &KeyScope,
    rel_path: &str,
) -> Result<Vec<u8>, DomainError> {
    let scope_id = scope.scope_id();
    let scope_len = u32::try_from(scope_id.len())
        .map_err(|_| DomainError::StorageError("scope id length overflow".to_owned()))?;
    if matches!(scope, KeyScope::Group(_)) && scope_len == 0 {
        return Err(DomainError::StorageError(
            "group scope id must be non-empty".to_owned(),
        ));
    }
    let path_len = u32::try_from(rel_path.len())
        .map_err(|_| DomainError::StorageError("rel_path length overflow".to_owned()))?;

    // Bind full cryptographic header [28..1172] (ML-KEM ct, X25519 epk, nonce) via SHA-256.
    let header_commit = Sha256::digest(&header[28..PQC_ENVELOPE_HEADER_BYTES]);

    let mut aad = Vec::with_capacity(
        AAD_DOMAIN_LABEL.len() + 28 + 32 + 4 + scope_id.len() + 4 + rel_path.len(),
    );
    aad.extend_from_slice(AAD_DOMAIN_LABEL);
    aad.extend_from_slice(&header[0..28]);
    aad.extend_from_slice(&header_commit);
    aad.extend_from_slice(&scope_len.to_be_bytes());
    aad.extend_from_slice(scope_id.as_bytes());
    aad.extend_from_slice(&path_len.to_be_bytes());
    aad.extend_from_slice(rel_path.as_bytes());
    Ok(aad)
}

fn derive_storage_cek(
    keypair: &XWingKeyPair,
    ss_hybrid: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    // A public encapsulation key alone must not confer write access. Bind
    // the KEM secret to a separate, seed-derived secret for this keyring entry.
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_hybrid);
    Hkdf::<Sha256>::new(None, keypair.seed_bytes())
        .expand(b"apfa-pqc-storage-writer-v2", &mut ikm[32..])
        .map_err(|_| {
            DomainError::StorageError("HKDF storage writer expansion failed".to_owned())
        })?;
    expand_cek(&ikm[..], nonce, aad)
}

fn expand_cek(
    ikm: &[u8],
    nonce: &[u8; 24],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DomainError> {
    let hk = Hkdf::<Sha256>::new(Some(nonce), ikm);
    let mut cek = Zeroizing::new([0u8; 32]);
    let info_slices = [CEK_INFO_LABEL, aad];
    hk.expand_multi_info(&info_slices, &mut cek[..])
        .map_err(|_| DomainError::StorageError("HKDF storage CEK expansion failed".to_owned()))?;
    Ok(cek)
}

/// Compile-time sanity check tying ML-KEM ciphertext offset to envelope header size.
const _: () = {
    assert!(28 + PQC_MLKEM768_CT_BYTES + 32 + 24 == PQC_ENVELOPE_HEADER_BYTES);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ids::GroupId;

    #[test]
    fn public_key_only_records_require_legacy_migration() {
        use crate::adapters::outbound::crypto::keyring::{
            instance_keyring_path, load_and_verify_keyring,
        };
        use crate::domain::pqc::PqEncryptionMode;
        use crate::initialize_storage_cipher;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let mut cfg = crate::config::AppConfig::from_lookup(|_| None);
        cfg.data_dir = dir.to_owned();
        cfg.pqc.mode = PqEncryptionMode::PqHybrid;
        cfg.pqc.master_key = Some(Zeroizing::new(std::array::from_fn(|i| i as u8)));
        initialize_storage_cipher(&cfg).unwrap();
        let (ring, _) = load_and_verify_keyring(
            &instance_keyring_path(dir),
            &KeyScope::Instance,
            cfg.pqc.master_key.as_deref().unwrap(),
            None,
        )
        .unwrap();
        let active = ring.active_entry().unwrap();
        let kp = &active.keypair;
        let kid = active.kid_raw;
        let scope = KeyScope::Instance;
        let path = "users/alice.json";
        let sealed = seal_envelope(kp, &kid, &scope, path, b"record").unwrap();
        let mut header: [u8; PQC_ENVELOPE_HEADER_BYTES] =
            sealed[..PQC_ENVELOPE_HEADER_BYTES].try_into().unwrap();
        let kem = header[28..28 + PQC_XWING_CT_BYTES].try_into().unwrap();
        let ss = kp.decapsulate(&kem).unwrap();
        for version in [1, PQC_ENVELOPE_VERSION] {
            header[8] = version;
            let aad = build_envelope_aad(&header, &scope, path).unwrap();
            let nonce = header[28 + PQC_XWING_CT_BYTES..].try_into().unwrap();
            let cek = expand_cek(&ss[..], &nonce, &aad).unwrap();
            let ciphertext = XChaCha20Poly1305::new((&*cek).into())
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: b"record",
                        aad: &aad,
                    },
                )
                .unwrap();
            let record = [&header[..], &ciphertext].concat();
            assert!(open_envelope(kp, &kid, &scope, path, &record).is_err());
            let legacy = open_for_storage(kp, &kid, &scope, path, &record, true);
            assert_eq!(legacy.is_ok(), version == 1);
            if version == 1 {
                std::fs::create_dir(dir.join("users")).unwrap();
                std::fs::write(dir.join(path), record).unwrap();
            }
        }

        let (old, _) = initialize_storage_cipher(&cfg).unwrap();
        assert!(!old.posture().migration_complete);
        cfg.pqc.mode = PqEncryptionMode::PqHybridStrict;
        assert!(initialize_storage_cipher(&cfg).is_err());
        cfg.pqc.mode = PqEncryptionMode::PqHybrid;
        cfg.pqc.migrate_on_startup = true;
        let (_, report) = initialize_storage_cipher(&cfg).unwrap();
        assert_eq!(report.unwrap().files_reencrypted, 1);
        cfg.pqc.mode = PqEncryptionMode::PqHybridStrict;
        cfg.pqc.migrate_on_startup = false;
        let (strict, _) = initialize_storage_cipher(&cfg).unwrap();
        let upgraded = std::fs::read(dir.join(path)).unwrap();
        assert_eq!(upgraded[8], PQC_ENVELOPE_VERSION);
        assert_eq!(strict.decrypt(&scope, path, &upgraded).unwrap(), b"record");
    }

    #[test]
    fn seal_open_roundtrip_and_aad_anti_transplant() {
        let kp = XWingKeyPair::generate().expect("keygen");
        let kid = [0xABu8; 16];
        let scope_a = KeyScope::Group(GroupId::new("grp_alpha"));
        let scope_b = KeyScope::Group(GroupId::new("grp_beta"));

        let plaintext = br#"{"hello":"post-quantum world"}"#;
        let sealed =
            seal_envelope(&kp, &kid, &scope_a, "presents/pre_1.json", plaintext).expect("seal");
        assert_eq!(sealed.len(), plaintext.len() + PQC_ENVELOPE_OVERHEAD_BYTES);

        let opened =
            open_envelope(&kp, &kid, &scope_a, "presents/pre_1.json", &sealed).expect("open");
        assert_eq!(opened, plaintext);

        // Wrong path (cross-file swap) fails authentication
        assert!(open_envelope(&kp, &kid, &scope_a, "presents/pre_2.json", &sealed).is_err());

        // Wrong group scope (cross-group transplant) fails authentication
        assert!(open_envelope(&kp, &kid, &scope_b, "presents/pre_1.json", &sealed).is_err());

        // Wrong scope kind (Instance vs Group) fails authentication
        assert!(
            open_envelope(
                &kp,
                &kid,
                &KeyScope::Instance,
                "presents/pre_1.json",
                &sealed
            )
            .is_err()
        );

        // Bit-flip in ML-KEM ciphertext, X25519 epk, nonce, or payload fails authentication
        for offset in [10usize, 11, 20, 40, 1120, 1150, 1175, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[offset] ^= 0x01;
            assert!(
                open_envelope(&kp, &kid, &scope_a, "presents/pre_1.json", &tampered).is_err(),
                "tampered byte at offset {offset} must fail"
            );
        }
    }
}
