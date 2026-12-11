use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use chrono::Utc;
use http_body_util::BodyExt;
use rustls::NamedGroup;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use apresentforall::adapters::outbound::crypto::envelope::{
    has_envelope_magic, open_envelope, seal_envelope,
};
use apresentforall::adapters::outbound::crypto::export_sealer::{
    ExportKeypairFile, XWingExportSealer, decrypt_export_bundle_with_passphrase,
};
use apresentforall::adapters::outbound::crypto::keyring::{
    PersistedKeyringFile, group_keyring_path, instance_keyring_path, load_and_verify_keyring,
};
use apresentforall::adapters::outbound::crypto::storage_cipher::PostQuantumStorageCipher;
use apresentforall::adapters::outbound::crypto::tls_pq::{
    X25519_MLKEM768, build_pq_tls_client_config, pq_hybrid_crypto_provider,
};
use apresentforall::adapters::outbound::crypto::xwing::{
    XWingKeyPair, encapsulate_to_public_key, parse_canonical_mlkem768_ek,
};
use apresentforall::adapters::outbound::fs::avatar_repo::FileAvatarRepository;
use apresentforall::adapters::outbound::fs::storage::atomic_write_json_with_cipher;
use apresentforall::adapters::outbound::oauth::google::GoogleOAuthConfig;
use apresentforall::application::ports::{AvatarRepository, PqExportSealer, StorageCipher};
use apresentforall::config::{
    AppConfig, DEFAULT_DEPLOY_REPO_URL, LegalConfig, MailConfig, MailProviderKind, PqcConfig,
};
use apresentforall::domain::avatar::AvatarFormat;
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{AvatarId, GroupId};
use apresentforall::domain::pqc::{
    KeyScope, PQC_AEAD_TAG_BYTES, PQC_ENVELOPE_HEADER_BYTES, PQC_ENVELOPE_MAGIC,
    PQC_ENVELOPE_OVERHEAD_BYTES, PQC_EXPORT_ARGON2_ITERATIONS, PQC_EXPORT_ARGON2_MEMORY_KIB,
    PQC_EXPORT_ARGON2_PARALLELISM, PQC_MASTER_KEY_BYTES, PQC_MAX_CACHED_GROUP_KEYS,
    PQC_MAX_INSTANCE_KEYRING_KEYS, PQC_MIN_EXPORT_PASSPHRASE_CHARS, PQC_MLKEM768_CT_BYTES,
    PQC_MLKEM768_EK_BYTES, PQC_XWING_CT_BYTES, PQC_XWING_PK_BYTES, PQC_XWING_SEED_BYTES,
    PqEncryptedExportBundleView, PqEncryptionMode, PqExportSealParams, ResolvedDecryption,
};
use apresentforall::{build_app_runtime, initialize_storage_cipher, run_full_storage_maintenance};

fn fresh_group_id() -> GroupId {
    GroupId::new(Uuid::new_v4().to_string())
}

fn fresh_avatar_id() -> AvatarId {
    AvatarId::new(format!("avt_{}", Uuid::new_v4().simple()))
}

fn master_key_bytes(seed_byte: u8) -> Zeroizing<[u8; PQC_MASTER_KEY_BYTES]> {
    let mut k = Zeroizing::new([0u8; PQC_MASTER_KEY_BYTES]);
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed_byte.wrapping_add((i as u8).wrapping_mul(7));
    }
    k
}

fn pqc_strict_config(key_seed: u8) -> PqcConfig {
    PqcConfig {
        mode: PqEncryptionMode::PqHybridStrict,
        master_key: Some(master_key_bytes(key_seed)),
        previous_master_key: None,
        key_epoch: 1,
        migrate_on_startup: true,
        reencrypt_retired_on_startup: false,
        config_error: None,
    }
}

// ============================================================================
// 1. Verus Formal Specification Constant Sync & Zero-Escape Audit (Theorems 61-66)
// ============================================================================

#[test]
fn formal_witness_verus_theorems_61_to_66_and_constants_synced() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let verus_src = fs::read_to_string(manifest_dir.join("formal/gift_protocol_proofs.rs"))
        .expect("read formal/gift_protocol_proofs.rs");

    // Zero unsound escape hatches across the entire formal specification
    for forbidden in ["admit(", "assume(", "#[verifier::external_body]", "unsafe {"] {
        assert!(
            !verus_src.contains(forbidden),
            "Verus spec must never contain unsound escape hatch '{forbidden}'"
        );
    }

    // All 6 PQC theorems (61-66) and executable scenario exist
    for symbol in [
        "pub mod pqc_proofs",
        "theorem_61_hybrid_kem_security_composition",
        "theorem_62_envelope_aad_domain_and_path_binding",
        "theorem_63_fail_closed_startup_and_downgrade_prevention",
        "theorem_64_per_group_key_isolation_and_crypto_shredding",
        "theorem_65_keyring_manifest_integrity_and_epoch_monotonicity",
        "theorem_66_pq_export_confidentiality_and_surprise_shield",
        "pqc_proofs::scenario_pqc_invariants();",
    ] {
        assert!(
            verus_src.contains(symbol),
            "Verus spec missing expected PQC formal symbol '{symbol}'"
        );
    }

    // Verify exact constant parity between Verus pqc_proofs and src/domain/pqc.rs
    let expected_constants: &[(&str, u64)] = &[
        ("PQC_ENVELOPE_HEADER_BYTES", PQC_ENVELOPE_HEADER_BYTES as u64),
        ("PQC_ENVELOPE_TAG_BYTES", PQC_AEAD_TAG_BYTES as u64),
        ("PQC_ENVELOPE_OVERHEAD_BYTES", PQC_ENVELOPE_OVERHEAD_BYTES as u64),
        ("PQC_XWING_PK_BYTES", PQC_XWING_PK_BYTES as u64),
        ("PQC_XWING_CT_BYTES", PQC_XWING_CT_BYTES as u64),
        ("PQC_XWING_SEED_BYTES", PQC_XWING_SEED_BYTES as u64),
        ("PQC_MASTER_KEY_BYTES", PQC_MASTER_KEY_BYTES as u64),
        ("PQC_MAX_KEY_EPOCH", PQC_MAX_INSTANCE_KEYRING_KEYS as u64),
        ("PQC_GROUP_KEY_LRU_CAP", PQC_MAX_CACHED_GROUP_KEYS as u64),
        ("PQC_TLS_HYBRID_GROUP_ID", 0x11EC),
        ("PQC_EXPORT_MIN_PASSPHRASE_LEN", PQC_MIN_EXPORT_PASSPHRASE_CHARS as u64),
        ("PQC_EXPORT_ARGON2_MEM_KIB", PQC_EXPORT_ARGON2_MEMORY_KIB as u64),
        ("PQC_EXPORT_ARGON2_ITERS", PQC_EXPORT_ARGON2_ITERATIONS as u64),
        ("PQC_EXPORT_ARGON2_PARALLELISM", PQC_EXPORT_ARGON2_PARALLELISM as u64),
    ];

    for (name, expected) in expected_constants {
        let needle = format!("pub const {name}: u64 = ");
        let pos = verus_src
            .find(&needle)
            .unwrap_or_else(|| panic!("Missing Verus constant {name}"));
        let rest = &verus_src[pos + needle.len()..];
        let end = rest.find(';').expect("const semicolon");
        let raw_lit = rest[..end].trim().replace('_', "");
        let parsed = if let Some(hex_part) = raw_lit.strip_prefix("0x") {
            u64::from_str_radix(hex_part, 16).expect("hex const")
        } else {
            raw_lit.parse::<u64>().expect("decimal const")
        };
        assert_eq!(
            parsed, *expected,
            "Verus constant {name} ({parsed}) drifted from Rust domain constant ({expected})"
        );
    }
}

// ============================================================================
// 2. IETF X-Wing KEM KAT, FIPS 203 §7.2 Canonical EK & X25519 Contributory Checks
// ============================================================================

#[test]
fn formal_witness_xwing_kem_kat_canonical_ek_and_contributory_x25519() {
    let seed = [0x42u8; PQC_XWING_SEED_BYTES];
    let kp1 = XWingKeyPair::from_seed(&seed);
    let kp2 = XWingKeyPair::from_seed(&seed);
    assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
    assert_eq!(kp1.fingerprint_raw(), kp2.fingerprint_raw());
    assert_eq!(kp1.public_key_bytes().len(), PQC_XWING_PK_BYTES);

    let (ct, ss_enc) = kp1.encapsulate().expect("xwing encapsulate");
    assert_eq!(ct.len(), PQC_XWING_CT_BYTES);
    let ss_dec = kp1.decapsulate(&ct).expect("xwing decapsulate");
    assert_eq!(&*ss_enc, &*ss_dec);

    // Bit-flip in ML-KEM ciphertext -> implicit rejection yields different shared secret
    let mut ct_flip_m = ct;
    ct_flip_m[0] ^= 0x01;
    let ss_bad_m = kp1.decapsulate(&ct_flip_m).expect("implicit rejection");
    assert_ne!(&*ss_enc, &*ss_bad_m);

    // Bit-flip in X25519 ephemeral share -> different shared secret
    let mut ct_flip_x = ct;
    ct_flip_x[PQC_MLKEM768_CT_BYTES] ^= 0x80;
    let ss_bad_x = kp1.decapsulate(&ct_flip_x).expect("x25519 mismatch");
    assert_ne!(&*ss_enc, &*ss_bad_x);

    // Non-canonical FIPS 203 §7.2 ML-KEM-768 ek (12-bit coeff >= q=3329, e.g. 0xFFF) MUST fail
    let mut non_canonical_ek = [0u8; PQC_MLKEM768_EK_BYTES];
    non_canonical_ek[0] = 0xFF;
    non_canonical_ek[1] = 0x0F;
    assert!(parse_canonical_mlkem768_ek(&non_canonical_ek).is_err());

    let mut bad_pk = *kp1.public_key_bytes();
    bad_pk[0] = 0xFF;
    bad_pk[1] = 0x0F;
    assert!(encapsulate_to_public_key(&bad_pk).is_err());

    // Low-order X25519 points (all-zero & canonical low-order points) MUST be rejected
    let low_order_points: [[u8; 32]; 4] = [
        [0u8; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];
    for low_pt in low_order_points {
        let mut bad_ct = ct;
        bad_ct[PQC_MLKEM768_CT_BYTES..].copy_from_slice(&low_pt);
        assert!(
            kp1.decapsulate(&bad_ct).is_err(),
            "low-order X25519 ciphertext share must be rejected"
        );

        let mut bad_pk_x = *kp1.public_key_bytes();
        bad_pk_x[PQC_MLKEM768_EK_BYTES..].copy_from_slice(&low_pt);
        assert!(
            encapsulate_to_public_key(&bad_pk_x).is_err(),
            "low-order X25519 public key must be rejected"
        );
    }
}

// ============================================================================
// 3. Envelope AAD Domain & Canonical Path Binding (Theorem 62)
// ============================================================================

#[test]
fn formal_witness_envelope_aad_domain_and_path_binding_tamper_resistance() {
    let kp = XWingKeyPair::generate().expect("generate xwing");
    let kid = [0xABu8; 16];
    let g1 = fresh_group_id();
    let g2 = fresh_group_id();
    let scope_g1 = KeyScope::Group(g1);
    let scope_g2 = KeyScope::Group(g2);
    let plaintext = b"{\"secret_gift\":\"vintage synthesizer\"}";
    let rel_path = "presents/11111111-1111-1111-1111-111111111111.json";

    let sealed = seal_envelope(&kp, &kid, &scope_g1, rel_path, plaintext).expect("seal");
    assert!(has_envelope_magic(&sealed));
    assert_eq!(sealed.len(), plaintext.len() + PQC_ENVELOPE_OVERHEAD_BYTES);

    // Exact match opens cleanly
    let opened = open_envelope(&kp, &kid, &scope_g1, rel_path, &sealed).expect("open");
    assert_eq!(opened, plaintext);

    // Cross-path transplant MUST fail
    assert!(
        open_envelope(
            &kp,
            &kid,
            &scope_g1,
            "presents/22222222-2222-2222-2222-222222222222.json",
            &sealed
        )
        .is_err()
    );

    // Cross-group transplant MUST fail even with the same keypair
    assert!(open_envelope(&kp, &kid, &scope_g2, rel_path, &sealed).is_err());

    // Cross-scope (group -> instance) transplant MUST fail
    assert!(open_envelope(&kp, &kid, &KeyScope::Instance, rel_path, &sealed).is_err());

    // Every header region + ciphertext + tag tamper MUST fail
    for offset in [
        0usize,
        8,
        9,
        10,
        11,
        12,
        28,
        600,
        1148,
        PQC_ENVELOPE_HEADER_BYTES,
        sealed.len() - 1,
    ] {
        let mut tampered = sealed.clone();
        tampered[offset] ^= 0x01;
        assert!(
            open_envelope(&kp, &kid, &scope_g1, rel_path, &tampered).is_err(),
            "bit flip at offset {offset} must fail AEAD authentication"
        );
    }
}

// ============================================================================
// 4. Keyring HMAC Manifest Integrity, Rollback, Swap & Duplicate KID Guards
// ============================================================================

#[test]
fn formal_witness_keyring_manifest_hmac_rollback_cross_group_swap_and_duplicate_kid() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = pqc_strict_config(0x31);
    let mk = cfg.master_key.as_ref().unwrap();
    let cipher = PostQuantumStorageCipher::initialize(dir.path(), &cfg).expect("init");

    let g1 = fresh_group_id();
    let g2 = fresh_group_id();
    let _ = cipher
        .encrypt(&KeyScope::Group(g1.clone()), "groups/g1.json", b"{}")
        .expect("encrypt g1");
    let _ = cipher
        .encrypt(&KeyScope::Group(g2.clone()), "groups/g2.json", b"{}")
        .expect("encrypt g2");

    // 4a. Cross-group keyring swap: copy g1's keyring onto g2's path -> MUST fail HMAC/scope check!
    let g1_path = group_keyring_path(dir.path(), &g1).unwrap();
    let g2_path = group_keyring_path(dir.path(), &g2).unwrap();
    let orig_g2_bytes = fs::read(&g2_path).unwrap();
    fs::write(&g2_path, fs::read(&g1_path).unwrap()).unwrap();
    assert!(
        load_and_verify_keyring(&g2_path, &KeyScope::Group(g2.clone()), mk, None).is_err(),
        "swapped group keyring must fail scope & HMAC verification"
    );
    fs::write(&g2_path, &orig_g2_bytes).unwrap();

    // 4b. Epoch tampering without recomputing manifest HMAC -> MUST fail!
    let inst_path = instance_keyring_path(dir.path());
    let orig_inst_bytes = fs::read(&inst_path).unwrap();
    let mut parsed_inst: PersistedKeyringFile = serde_json::from_slice(&orig_inst_bytes).unwrap();
    parsed_inst.epoch = 99;
    fs::write(&inst_path, serde_json::to_vec_pretty(&parsed_inst).unwrap()).unwrap();
    assert!(
        load_and_verify_keyring(&inst_path, &KeyScope::Instance, mk, None).is_err(),
        "tampered epoch in manifest must fail HMAC verification"
    );
    fs::write(&inst_path, &orig_inst_bytes).unwrap();

    // 4c. Startup fails closed if a group keyring collides/tampers with kid_raw
    drop(cipher);
    let mut g2_doc: PersistedKeyringFile = serde_json::from_slice(&orig_g2_bytes).unwrap();
    let g1_doc: PersistedKeyringFile = serde_json::from_slice(&fs::read(&g1_path).unwrap()).unwrap();
    g2_doc.keys[0].kid_raw_hex = g1_doc.keys[0].kid_raw_hex.clone();
    fs::write(&g2_path, serde_json::to_vec_pretty(&g2_doc).unwrap()).unwrap();
    assert!(
        PostQuantumStorageCipher::initialize(dir.path(), &cfg).is_err(),
        "tampered/duplicate kid_raw keyring must fail closed on startup"
    );
}

// ============================================================================
// 5. Fail-Closed Startup, Plaintext Migration, Idempotent Epoch Rotation & Master Key Re-Wrap
// ============================================================================

#[test]
fn formal_witness_fail_closed_startup_matrix_migration_epoch_rotation_and_master_key_rewrap() {
    let dir = TempDir::new().expect("tempdir");

    // Seed legacy plaintext DATA_DIR with user, group, present, and budget JSON files
    let gid = fresh_group_id();
    let uid = "u-legacy-1";
    let pid = "p-legacy-1";
    fs::create_dir_all(dir.path().join("users")).unwrap();
    fs::create_dir_all(dir.path().join("groups")).unwrap();
    fs::create_dir_all(dir.path().join("presents")).unwrap();
    fs::create_dir_all(dir.path().join("budgets").join(gid.as_str())).unwrap();

    let user_json = json!({
        "id": uid,
        "google_sub": "sub-legacy-1",
        "email": "legacy@example.com",
        "name": "Legacy User",
        "picture_url": null,
        "avatar_id": null,
        "created_at": Utc::now(),
        "updated_at": Utc::now()
    });
    let group_json = json!({
        "id": gid.as_str(),
        "name": "Legacy Circle",
        "invite_code": "LEGACY1234",
        "created_by": uid,
        "member_ids": [uid],
        "admin_ids": [uid],
        "admin_reveal_own_claims": [],
        "managed_persons": [],
        "subgroups": [],
        "pending_member_invites": [],
        "created_at": Utc::now()
    });
    let present_json = json!({
        "id": pid,
        "group_id": gid.as_str(),
        "recipient_id": uid,
        "recipient_target": { "kind": "account_user", "id": uid },
        "created_by": uid,
        "name": "Secret Telescope",
        "description": "A refractor telescope",
        "url": "https://example.com/telescope",
        "image_url": null,
        "price_cents": 19900,
        "claimed_by": null,
        "claimed_at": null,
        "purchased": false,
        "purchased_at": null,
        "created_at": Utc::now(),
        "updated_at": Utc::now()
    });
    let budget_json = json!({
        "group_id": gid.as_str(),
        "user_id": uid,
        "total_budget_cents": 25000,
        "subgroup_budgets": {},
        "updated_at": Utc::now()
    });

    let user_path = dir.path().join("users").join(format!("{uid}.json"));
    let group_path = dir.path().join("groups").join(format!("{}.json", gid.as_str()));
    let present_path = dir.path().join("presents").join(format!("{pid}.json"));
    let budget_path = dir
        .path()
        .join("budgets")
        .join(gid.as_str())
        .join(format!("{uid}.json"));

    fs::write(&user_path, serde_json::to_vec_pretty(&user_json).unwrap()).unwrap();
    fs::write(&group_path, serde_json::to_vec_pretty(&group_json).unwrap()).unwrap();
    fs::write(&present_path, serde_json::to_vec_pretty(&present_json).unwrap()).unwrap();
    fs::write(&budget_path, serde_json::to_vec_pretty(&budget_json).unwrap()).unwrap();

    // 5a. Strict mode with migrate_on_startup=false MUST fail closed when plaintext remains
    let mut cfg_no_migrate = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_no_migrate.pqc = pqc_strict_config(0x11);
    cfg_no_migrate.pqc.migrate_on_startup = false;
    assert!(
        initialize_storage_cipher(&cfg_no_migrate).is_err(),
        "strict mode must refuse startup if plaintext files remain and migration is off"
    );

    // 5b. Enable pq-hybrid-strict with migration ON -> migrates all 4 files (instance + per-group!)
    let mut cfg_v1 = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_v1.pqc = pqc_strict_config(0x11);
    let (cipher_v1, report) = initialize_storage_cipher(&cfg_v1).expect("migrate to pqc");
    let report = report.expect("migration report");
    assert_eq!(report.files_migrated, 4);
    assert_eq!(report.legacy_plaintext_remaining, 0);

    // Verify all 4 files on disk now start with APFAPQ01 and contain ZERO plaintext
    for p in [&user_path, &group_path, &present_path, &budget_path] {
        let raw = fs::read(p).unwrap();
        assert!(has_envelope_magic(&raw), "expected APFAPQ01 at {}", p.display());
        assert!(!String::from_utf8_lossy(&raw).contains("Secret Telescope"));
        assert!(!String::from_utf8_lossy(&raw).contains("legacy@example.com"));
    }
    assert!(group_keyring_path(dir.path(), &gid).unwrap().is_file());
    let g_info_v1 = cipher_v1.group_key_info(&gid).expect("group key info");
    assert!(!g_info_v1.key_id.is_empty());

    let inst_v1_doc: PersistedKeyringFile =
        serde_json::from_slice(&fs::read(instance_keyring_path(dir.path())).unwrap()).unwrap();
    assert_eq!(inst_v1_doc.epoch, 1);
    assert_eq!(inst_v1_doc.keys.len(), 1);

    // 5c. Anti-downgrade: attempting to boot encrypted DATA_DIR with disabled mode FAILS CLOSED
    let mut cfg_disabled = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_disabled.pqc = PqcConfig::default();
    assert!(
        initialize_storage_cipher(&cfg_disabled).is_err(),
        "disabled mode must fail closed on DATA_DIR containing PQ artifacts"
    );

    // 5d. Idempotent PQ_KEY_EPOCH=2 rotation
    let mut cfg_ep2 = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_ep2.pqc = pqc_strict_config(0x11);
    cfg_ep2.pqc.key_epoch = 2;
    let (_cipher_ep2, _) = initialize_storage_cipher(&cfg_ep2).expect("rotate to epoch 2");
    let inst_ep2_doc: PersistedKeyringFile =
        serde_json::from_slice(&fs::read(instance_keyring_path(dir.path())).unwrap()).unwrap();
    assert_eq!(inst_ep2_doc.epoch, 2);
    assert_eq!(inst_ep2_doc.keys.len(), 2);
    assert_ne!(inst_ep2_doc.active_kid, inst_v1_doc.active_kid);

    // Rebooting again with PQ_KEY_EPOCH=2 MUST be a strict no-op (same active_kid, count == 2)
    let (cipher_ep2_again, _) = initialize_storage_cipher(&cfg_ep2).expect("idempotent epoch 2");
    let inst_ep2_again: PersistedKeyringFile =
        serde_json::from_slice(&fs::read(instance_keyring_path(dir.path())).unwrap()).unwrap();
    assert_eq!(inst_ep2_again.active_kid, inst_ep2_doc.active_kid);
    assert_eq!(inst_ep2_again.keys.len(), 2);

    // Old ciphertext sealed under epoch 1 still decrypts cleanly
    let raw_user = fs::read(&user_path).unwrap();
    let dec_user = cipher_ep2_again
        .decrypt(&KeyScope::Instance, &format!("users/{uid}.json"), &raw_user)
        .expect("decrypt epoch 1 user under epoch 2");
    assert!(String::from_utf8_lossy(&dec_user).contains("legacy@example.com"));

    // 5e. Master key rotation via PQ_PREVIOUS_MASTER_KEY -> re-wraps instance + per-group keyrings
    // AND re-encrypts ONLY retired instance-scoped files (active-key group presents MUST NOT be rewritten!).
    let present_bytes_before_rewrap = fs::read(&present_path).unwrap();
    let mut cfg_rewrap = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_rewrap.pqc = pqc_strict_config(0x77);
    cfg_rewrap.pqc.previous_master_key = Some(master_key_bytes(0x11));
    cfg_rewrap.pqc.key_epoch = 2;
    cfg_rewrap.pqc.reencrypt_retired_on_startup = true;
    let (_, rewrap_report) = initialize_storage_cipher(&cfg_rewrap).expect("master key re-wrap");
    assert_eq!(
        rewrap_report.unwrap().files_reencrypted,
        1,
        "only the retired epoch-1 user file should be re-encrypted; active-key group files must be skipped"
    );
    assert_eq!(
        fs::read(&present_path).unwrap(),
        present_bytes_before_rewrap,
        "Pass 3 must not unnecessarily rewrite presents already sealed under active group key"
    );

    // Boot with ONLY the new master key (PQ_PREVIOUS_MASTER_KEY unset!) -> everything decrypts!
    let mut cfg_new_only = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    cfg_new_only.pqc = pqc_strict_config(0x77);
    let (cipher_new_only, _) = initialize_storage_cipher(&cfg_new_only).expect("boot new key only");
    let dec_present = cipher_new_only
        .decrypt(
            &KeyScope::Group(gid.clone()),
            &format!("presents/{pid}.json"),
            &fs::read(&present_path).unwrap(),
        )
        .expect("decrypt migrated present under new master key");
    assert!(String::from_utf8_lossy(&dec_present).contains("Secret Telescope"));
}

// ============================================================================
// 6. Bounded 256-Entry Group Key LRU Eviction + Non-Evicting kid_index Reload
// ============================================================================

#[test]
fn formal_witness_lru_eviction_beyond_cap_reloads_seamlessly_via_kid_index() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = pqc_strict_config(0x55);
    let cipher = PostQuantumStorageCipher::initialize(dir.path(), &cfg).expect("init");

    let total_groups = PQC_MAX_CACHED_GROUP_KEYS + 4; // 260 > 256 cap
    let mut groups: Vec<(GroupId, Vec<u8>, String)> = Vec::with_capacity(total_groups);
    for i in 0..total_groups {
        let gid = fresh_group_id();
        let rel = format!("presents/p-{i}.json");
        let pt = format!("{{\"idx\":{i}}}");
        let ct = cipher
            .encrypt(&KeyScope::Group(gid.clone()), &rel, pt.as_bytes())
            .expect("encrypt group item");
        groups.push((gid, ct, rel));
    }

    // Group #0 was evicted from the 256-entry LRU, yet MUST resolve & decrypt via kid_index!
    let (ref g0, ref ct0, ref rel0) = groups[0];
    assert_eq!(
        cipher.peek_envelope_scope(ct0),
        Some(KeyScope::Group(g0.clone()))
    );
    match cipher.decrypt_resolve_scope(rel0, ct0).expect("reload evicted g0") {
        ResolvedDecryption::Decrypted { scope, plaintext } => {
            assert_eq!(scope, KeyScope::Group(g0.clone()));
            assert_eq!(plaintext, b"{\"idx\":0}");
        }
        other => panic!("expected Decrypted, got {other:?}"),
    }

    // Also verify after a fresh process restart that kid_index rebuilds all 260 groups cleanly!
    drop(cipher);
    let cipher_restarted = PostQuantumStorageCipher::initialize(dir.path(), &cfg).expect("restart");
    assert_eq!(
        cipher_restarted.peek_envelope_scope(ct0),
        Some(KeyScope::Group(g0.clone()))
    );
    let pt0 = cipher_restarted
        .decrypt(&KeyScope::Group(g0.clone()), rel0, ct0)
        .expect("decrypt g0 after restart");
    assert_eq!(pt0, b"{\"idx\":0}");
}

// ============================================================================
// HTTP Test Harness for Full-Stack PQC Tests (7 & 8)
// ============================================================================

#[derive(Clone)]
struct MockIdpState {
    next_user: Arc<Mutex<String>>,
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    tokens: Arc<Mutex<HashMap<String, String>>>,
}

#[derive(Deserialize)]
struct AuthQuery {
    redirect_uri: String,
    state: String,
    code_challenge: String,
}

#[derive(Deserialize)]
struct TokenForm {
    code: String,
    code_verifier: String,
}

async fn mock_authorize(
    State(idp): State<MockIdpState>,
    Query(q): Query<AuthQuery>,
) -> impl IntoResponse {
    let user_key = idp.next_user.lock().unwrap().clone();
    let code = format!("code-{user_key}-{}", Uuid::new_v4().simple());
    idp.codes
        .lock()
        .unwrap()
        .insert(code.clone(), (q.code_challenge, user_key));
    let location = format!("{}?code={code}&state={}", q.redirect_uri, q.state);
    (StatusCode::FOUND, [(header::LOCATION, location)])
}

async fn mock_token(
    State(idp): State<MockIdpState>,
    Form(form): Form<TokenForm>,
) -> impl IntoResponse {
    let Some((expected_challenge, user_key)) = idp.codes.lock().unwrap().remove(&form.code) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    };
    let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
    if actual != expected_challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_pkce"})),
        );
    }
    let access_token = format!("tok-{user_key}-{}", Uuid::new_v4().simple());
    idp.tokens
        .lock()
        .unwrap()
        .insert(access_token.clone(), user_key);
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600
        })),
    )
}

async fn mock_userinfo(State(idp): State<MockIdpState>, headers: HeaderMap) -> impl IntoResponse {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "no_token"})));
    };
    let Some(user_key) = idp.tokens.lock().unwrap().get(auth).cloned() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "bad_token"})),
        );
    };
    let (sub, email, name) = match user_key.as_str() {
        "alice" => ("pqc-sub-alice", "alice@pqc.example", "Alice PQC"),
        "bob" => ("pqc-sub-bob", "bob@pqc.example", "Bob PQC"),
        _ => ("pqc-sub-carol", "carol@pqc.example", "Carol PQC"),
    };
    (
        StatusCode::OK,
        Json(json!({
            "sub": sub,
            "email": email,
            "email_verified": true,
            "name": name,
            "picture": null
        })),
    )
}

async fn spawn_mock_idp() -> (String, MockIdpState) {
    let state = MockIdpState {
        next_user: Arc::new(Mutex::new("alice".to_owned())),
        codes: Arc::new(Mutex::new(HashMap::new())),
        tokens: Arc::new(Mutex::new(HashMap::new())),
    };
    let router = Router::new()
        .route("/authorize", get(mock_authorize))
        .route("/token", post(mock_token))
        .route("/userinfo", get(mock_userinfo))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn dummy_app_config(data_dir: &Path, idp_url: &str) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_owned(),
        port: 3000,
        data_dir: data_dir.to_path_buf(),
        static_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("static"),
        cookie_secure: false,
        allow_private_scrape_urls: true,
        deploy_repo_url: DEFAULT_DEPLOY_REPO_URL.to_owned(),
        fly_app_name: None,
        fly_region: None,
        google_oauth: GoogleOAuthConfig {
            client_id: "pqc-test-client".to_owned(),
            client_secret: "pqc-test-secret".to_owned(),
            redirect_uri: "http://127.0.0.1:3000/auth/google/callback".to_owned(),
            auth_url: format!("{idp_url}/authorize"),
            token_url: format!("{idp_url}/token"),
            userinfo_url: format!("{idp_url}/userinfo"),
        },
        mail: MailConfig {
            provider: MailProviderKind::Disabled,
            ..MailConfig::default()
        },
        legal: LegalConfig::default(),
        pqc: PqcConfig::default(),
    }
}

async fn login_user(app: &Router, idp: &MockIdpState, who: &str) -> String {
    *idp.next_user.lock().unwrap() = who.to_owned();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let auth_loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_owned();
    let oauth_cookie: Option<String> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap().to_owned())
        .reduce(|a, b| format!("{a}; {b}"));

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let idp_resp = client.get(&auth_loc).send().await.unwrap();
    let cb_loc = idp_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cb_uri = cb_loc
        .strip_prefix("http://127.0.0.1:3000")
        .expect("callback path");

    let mut cb_req = Request::builder().uri(cb_uri);
    if let Some(ref c) = oauth_cookie {
        cb_req = cb_req.header(header::COOKIE, c);
    }
    let cb_resp = app
        .clone()
        .oneshot(cb_req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    let set_cookie = cb_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("apfa_session="))
        .expect("session cookie");
    set_cookie.split(';').next().unwrap().to_owned()
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header("host", "127.0.0.1:3000");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if method != Method::GET && method != Method::HEAD {
        builder = builder
            .header("origin", "http://127.0.0.1:3000")
            .header("x-requested-with", "XMLHttpRequest");
    }
    let req = if let Some(v) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

// ============================================================================
// 7. All 9 Collections Encrypted, Per-Group Isolation, Crypto-Shredding & 512 KiB Avatar
// ============================================================================

#[tokio::test]
async fn formal_witness_all_nine_collections_encrypted_per_group_isolation_shredding_and_avatar_512kib() {
    let dir = TempDir::new().expect("tempdir");
    let (idp_url, idp) = spawn_mock_idp().await;
    let mut cfg = dummy_app_config(dir.path(), &idp_url);
    cfg.pqc = pqc_strict_config(0x99);
    let runtime = build_app_runtime(&cfg).expect("build strict PQC runtime");
    let app = &runtime.router;

    // 7a. Public non-secret posture endpoint + legal-notice.pqc
    let (st, hdrs, pqc_body) = send_json(app, Method::GET, "/api/security/pqc", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    let pqc_resp: Value = serde_json::from_str(&pqc_body).unwrap();
    let pqc_json = &pqc_resp["pqc"];
    assert_eq!(pqc_json["enabled"], true);
    assert_eq!(pqc_json["mode"], "pq-hybrid-strict");
    assert_eq!(pqc_json["group_key_isolation"], true);
    assert_eq!(pqc_json["crypto_shredding_enabled"], true);
    assert!(pqc_json["outbound_tls_group"].as_str().unwrap().contains("X25519MLKEM768"));
    assert!(pqc_json["active_public_key_fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    let (st, _, legal_body) =
        send_json(app, Method::GET, "/api/compliance/legal-notice", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let legal_json: Value = serde_json::from_str(&legal_body).unwrap();
    assert_eq!(legal_json["pqc"]["enabled"], true);
    assert_eq!(legal_json["pqc"]["mode"], "pq-hybrid-strict");

    // 7b. Login Alice & Bob, exercise ALL collections
    let alice_cookie = login_user(app, &idp, "alice").await;
    let bob_cookie = login_user(app, &idp, "bob").await;

    let (st, _, _) = send_json(
        app,
        Method::PUT,
        "/api/compliance/consent",
        Some(&alice_cookie),
        Some(json!({"preferences": true, "external_media": false})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_json(
        app,
        Method::PUT,
        "/api/mail/preferences",
        Some(&alice_cookie),
        Some(json!({
            "all_emails_enabled": true,
            "notify_invites_and_membership": true,
            "notify_wishlist_updates": true,
            "notify_gift_coordination": true,
            "notify_circle_lifecycle": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Seed an encrypted mail_logs entry directly via atomic_write_json_with_cipher
    let (_, _, alice_me_body) =
        send_json(app, Method::GET, "/api/me", Some(&alice_cookie), None).await;
    let alice_id = serde_json::from_str::<Value>(&alice_me_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mail_log_path = dir.path().join("mail_logs").join(format!("{alice_id}.json"));
    atomic_write_json_with_cipher(
        dir.path(),
        &mail_log_path,
        &json!([]),
        runtime.storage_cipher.as_ref(),
        &KeyScope::Instance,
    )
    .expect("write encrypted mail log");

    // Create Group A (to be deleted & crypto-shredded) and Group B (sibling that MUST survive)
    let (st, _, ga_body) = send_json(
        app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Alpha Quantum Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ga_resp: Value = serde_json::from_str(&ga_body).unwrap();
    let ga = &ga_resp["group"];
    let ga_id = ga["id"].as_str().unwrap().to_owned();
    let ga_invite = ga["invite_code"].as_str().unwrap().to_owned();
    let ga_key_id = ga["pqc_key_id"].as_str().expect("group A pqc_key_id").to_owned();
    let ga_fp = ga["pqc_key_fingerprint"]
        .as_str()
        .expect("group A pqc_key_fingerprint")
        .to_owned();

    let (st, _, gb_body) = send_json(
        app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Beta Surviving Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let gb_resp: Value = serde_json::from_str(&gb_body).unwrap();
    let gb = &gb_resp["group"];
    let gb_id = gb["id"].as_str().unwrap().to_owned();
    let gb_invite = gb["invite_code"].as_str().unwrap().to_owned();
    let gb_key_id = gb["pqc_key_id"].as_str().expect("group B pqc_key_id").to_owned();
    let gb_fp = gb["pqc_key_fingerprint"]
        .as_str()
        .expect("group B pqc_key_fingerprint")
        .to_owned();

    // Distinct per-group X-Wing keys & fingerprints!
    assert_ne!(ga_key_id, gb_key_id);
    assert_ne!(ga_fp, gb_fp);

    // Bob joins both circles
    for code in [&ga_invite, &gb_invite] {
        let (st, _, _) = send_json(
            app,
            Method::POST,
            "/api/groups/join",
            Some(&bob_cookie),
            Some(json!({"invite_code": code})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Alice adds a wish in Group A and Group B; Bob claims both & sets budgets in both
    let (st, _, pa_body) = send_json(
        app,
        Method::POST,
        &format!("/api/groups/{ga_id}/presents"),
        Some(&alice_cookie),
        Some(json!({"name": "Alpha Quantum Watch", "description": "Chronograph", "url": "https://example.com/watch", "price_cents": 15000})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "add present A failed: {pa_body}");
    let pa_id = serde_json::from_str::<Value>(&pa_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, pb_body) = send_json(
        app,
        Method::POST,
        &format!("/api/groups/{gb_id}/presents"),
        Some(&alice_cookie),
        Some(json!({"name": "Beta Ceramic Mug", "description": "Handmade", "url": "https://example.com/mug", "price_cents": 3500})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "add present B failed: {pb_body}");
    let pb_id = serde_json::from_str::<Value>(&pb_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    for (gid, pid) in [(&ga_id, &pa_id), (&gb_id, &pb_id)] {
        let (st, _, body) = send_json(
            app,
            Method::POST,
            &format!("/api/groups/{gid}/presents/{pid}/claim"),
            Some(&bob_cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "claim failed: {body}");
    }
    for gid in [&ga_id, &gb_id] {
        let (st, _, body) = send_json(
            app,
            Method::PUT,
            &format!("/api/groups/{gid}/my-budget"),
            Some(&bob_cookie),
            Some(json!({"total_budget_cents": 50000})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "budget failed: {body}");
    }

    // Exact 512 KiB max-size avatar encrypted on disk (verifies +1,188 B overhead fits quota & read cap!)
    let avatar_repo =
        FileAvatarRepository::with_cipher(dir.path(), Arc::clone(&runtime.storage_cipher))
            .expect("avatar repo");
    let max_avatar_payload = vec![0x89u8; 512 * 1024];
    let aid = fresh_avatar_id();
    avatar_repo
        .save(&aid, AvatarFormat::Png, &max_avatar_payload)
        .await
        .expect("save exact 512 KiB encrypted avatar");
    let loaded_avatar = avatar_repo
        .find(&aid)
        .await
        .expect("read encrypted 512 KiB avatar")
        .expect("avatar present");
    assert_eq!(loaded_avatar.bytes.len(), 512 * 1024);
    assert_eq!(loaded_avatar.bytes, max_avatar_payload);
    let meta = avatar_repo
        .metadata(&aid)
        .await
        .expect("avatar metadata")
        .expect("meta present");
    assert_eq!(meta.size_bytes, 512 * 1024);

    // Verify ALL 9 collections on disk start with APFAPQ01 and leak ZERO plaintext!
    let avatar_file = fs::read_dir(dir.path().join("avatars"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with(aid.as_str()))
        .expect("avatar file on disk");
    let collection_files = [
        dir.path().join("users").join(format!("{alice_id}.json")),
        dir.path().join("groups").join(format!("{ga_id}.json")),
        dir.path().join("presents").join(format!("{pa_id}.json")),
        fs::read_dir(dir.path().join("sessions"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        fs::read_dir(dir.path().join("budgets").join(&ga_id))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        dir.path().join("mail_prefs").join(format!("{alice_id}.json")),
        mail_log_path,
        fs::read_dir(dir.path().join("consents"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        avatar_file,
    ];
    for file_path in &collection_files {
        let raw = fs::read(file_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", file_path.display()));
        assert!(
            raw.starts_with(PQC_ENVELOPE_MAGIC),
            "collection file {} MUST be sealed with APFAPQ01",
            file_path.display()
        );
        let lossy = String::from_utf8_lossy(&raw);
        for secret_str in [
            "alice@pqc.example",
            "Alpha Quantum Watch",
            "Alpha Quantum Circle",
        ] {
            assert!(!lossy.contains(secret_str));
        }
    }

    // Snapshot Group A's ciphertext backup BEFORE deletion (simulating adversary disk backup)
    let pa_backup = fs::read(dir.path().join("presents").join(format!("{pa_id}.json"))).unwrap();
    let ga_gid = GroupId::new(ga_id.clone());
    let ga_keyring_file = group_keyring_path(dir.path(), &ga_gid).unwrap();
    assert!(ga_keyring_file.is_file());

    // Delete Group A -> verifies immediate crypto-shredding!
    let (st, _, del_body) = send_json(
        app,
        Method::DELETE,
        &format!("/api/groups/{ga_id}"),
        Some(&alice_cookie),
        Some(json!({"confirm_name": "Alpha Quantum Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "delete group failed: {del_body}");
    let del_json: Value = serde_json::from_str(&del_body).unwrap();
    assert_eq!(del_json["deleted"]["group_key_shredded"], true);
    assert!(
        !ga_keyring_file.exists(),
        "Group A per-group keyring MUST be unlinked immediately on group deletion"
    );

    // Adversary snapshot of Group A's present ciphertext is now PERMANENTLY undecryptable!
    assert!(
        runtime
            .storage_cipher
            .decrypt(
                &KeyScope::Group(ga_gid),
                &format!("presents/{pa_id}.json"),
                &pa_backup
            )
            .is_err(),
        "shredded group ciphertext backup must NEVER decrypt"
    );

    // Sibling Group B and Bob's buying list + budgets MUST remain 100% intact!
    let (st, _, buying_body) = send_json(
        app,
        Method::GET,
        &format!("/api/groups/{gb_id}/my-buying"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "my-buying failed: {buying_body}");
    let buying: Value = serde_json::from_str(&buying_body).unwrap();
    let items = buying["presents"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "Beta Ceramic Mug");

    // 7c. GDPR Art. 17 solo-group erasure shreds solo group key while preserving shared Group B
    let (st, _, solo_body) = send_json(
        app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Alice Solo Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo_id = serde_json::from_str::<Value>(&solo_body).unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let solo_keyring = group_keyring_path(dir.path(), &GroupId::new(solo_id)).unwrap();
    let gb_keyring = group_keyring_path(dir.path(), &GroupId::new(gb_id)).unwrap();
    assert!(solo_keyring.is_file());
    assert!(gb_keyring.is_file());

    let (st, _, _) = send_json(
        app,
        Method::DELETE,
        "/api/compliance/account",
        Some(&alice_cookie),
        Some(json!({"confirm": "DELETE MY ACCOUNT"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !solo_keyring.exists(),
        "Solo group keyring must be crypto-shredded during GDPR Art. 17 erasure"
    );
    assert!(
        gb_keyring.exists(),
        "Shared surviving Group B keyring MUST be preserved during Alice's erasure"
    );

    // Maintenance sweep runs cleanly with zero errors
    let maint = run_full_storage_maintenance(dir.path(), &runtime)
        .await
        .expect("storage maintenance");
    assert_eq!(maint.orphaned_group_keys_shredded, 0);
}

// ============================================================================
// 8. HTTP PQ GDPR Art. 20 Export, Surprise Shield, CSRF, 429 Cap & apfa_pqc_tool CLI
// ============================================================================

#[tokio::test]
async fn formal_witness_http_pq_export_passphrase_recipient_pk_csrf_429_surprise_shield_and_cli() {
    let dir = TempDir::new().expect("tempdir");
    let (idp_url, idp) = spawn_mock_idp().await;
    let mut cfg = dummy_app_config(dir.path(), &idp_url);
    cfg.pqc = pqc_strict_config(0x44);
    let runtime = build_app_runtime(&cfg).expect("build runtime");
    let app = &runtime.router;

    let alice_cookie = login_user(app, &idp, "alice").await;
    let bob_cookie = login_user(app, &idp, "bob").await;

    // Create circle, Bob joins, Alice adds wish, Bob claims it, Alice turns ON admin_reveal_own_claims
    let (st, _, g_body) = send_json(
        app,
        Method::POST,
        "/api/groups",
        Some(&alice_cookie),
        Some(json!({"name": "Export Shield Circle"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let g_resp: Value = serde_json::from_str(&g_body).unwrap();
    let gid = g_resp["group"]["id"].as_str().unwrap().to_owned();
    let invite = g_resp["group"]["invite_code"].as_str().unwrap().to_owned();

    let (st, _, _) = send_json(
        app,
        Method::POST,
        "/api/groups/join",
        Some(&bob_cookie),
        Some(json!({"invite_code": invite})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, p_body) = send_json(
        app,
        Method::POST,
        &format!("/api/groups/{gid}/presents"),
        Some(&alice_cookie),
        Some(json!({"name": "Surprise Shield Violin", "description": "Acoustic violin", "url": "https://example.com/violin", "price_cents": 45000})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "add present failed: {p_body}");
    let pid = serde_json::from_str::<Value>(&p_body).unwrap()["present"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, body) = send_json(
        app,
        Method::POST,
        &format!("/api/groups/{gid}/presents/{pid}/claim"),
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "claim failed: {body}");

    let (st, _, body) = send_json(
        app,
        Method::PUT,
        &format!("/api/groups/{gid}/admin/surprise-shield"),
        Some(&alice_cookie),
        Some(json!({"reveal_own_claims": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reveal toggle failed: {body}");

    // 8a. Missing CSRF header -> 403 Forbidden
    let no_csrf_req = Request::builder()
        .method(Method::POST)
        .uri("/api/compliance/export-encrypted")
        .header("host", "127.0.0.1:3000")
        .header(header::COOKIE, &alice_cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"mode": "passphrase", "passphrase": "correct-horse-battery-staple"}).to_string(),
        ))
        .unwrap();
    let no_csrf_resp = app.clone().oneshot(no_csrf_req).await.unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 8b. Weak passphrase (< 12 chars) and mutually exclusive fields -> 400 Bad Request
    let (st_short, _, _) = send_json(
        app,
        Method::POST,
        "/api/compliance/export-encrypted",
        Some(&alice_cookie),
        Some(json!({"mode": "passphrase", "passphrase": "too-short"})),
    )
    .await;
    assert_eq!(st_short, StatusCode::BAD_REQUEST);

    let dummy_kp = XWingKeyPair::generate().unwrap();
    let dummy_pk_b64 = BASE64_STD.encode(dummy_kp.public_key_bytes());
    let (st_both, _, _) = send_json(
        app,
        Method::POST,
        "/api/compliance/export-encrypted",
        Some(&alice_cookie),
        Some(json!({
            "mode": "passphrase",
            "passphrase": "valid-long-passphrase-1234",
            "recipient_public_key_b64": dummy_pk_b64
        })),
    )
    .await;
    assert_eq!(st_both, StatusCode::BAD_REQUEST);

    // 8c. Passphrase-mode encrypted export -> decrypt with real apfa_pqc_tool binary & verify Surprise Shield!
    let passphrase = "quantum-present-correct-horse-99";
    let (st_pass, hdrs_pass, bundle_pass_body) = send_json(
        app,
        Method::POST,
        "/api/compliance/export-encrypted",
        Some(&alice_cookie),
        Some(json!({"mode": "passphrase", "passphrase": passphrase})),
    )
    .await;
    assert_eq!(st_pass, StatusCode::OK, "export-encrypted passphrase failed: {bundle_pass_body}");
    assert_eq!(hdrs_pass.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(!bundle_pass_body.contains("Surprise Shield Violin"));
    assert!(!bundle_pass_body.contains("bob@pqc.example"));

    let tool_bin = env!("CARGO_BIN_EXE_apfa_pqc_tool");

    // Test generate-master-key produces valid 43-char base64url 32-byte key
    let gen_out = Command::new(tool_bin)
        .arg("generate-master-key")
        .output()
        .expect("run apfa_pqc_tool generate-master-key");
    assert!(gen_out.status.success());
    let gen_key = String::from_utf8(gen_out.stdout).unwrap().trim().to_owned();
    assert_eq!(gen_key.len(), 43);

    // Save bundle + passphrase file, run inspect & decrypt via CLI
    let bundle_pass_path = dir.path().join("alice-pass.pqc.json");
    let pass_file_path = dir.path().join("pass.txt");
    let decrypted_pass_path = dir.path().join("alice-pass-decrypted.json");
    fs::write(&bundle_pass_path, &bundle_pass_body).unwrap();
    fs::write(&pass_file_path, format!("{passphrase}\n")).unwrap();

    let inspect_out = Command::new(tool_bin)
        .args(["inspect", bundle_pass_path.to_str().unwrap()])
        .output()
        .expect("run inspect");
    assert!(
        inspect_out.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["mode"], "passphrase");
    assert_eq!(inspect_json["surprise_shield_preserved"], true);

    let dec_out = Command::new(tool_bin)
        .args([
            "decrypt",
            bundle_pass_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file_path.to_str().unwrap(),
            "--out",
            decrypted_pass_path.to_str().unwrap(),
        ])
        .output()
        .expect("run decrypt passphrase");
    assert!(
        dec_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    let dec_text = fs::read_to_string(&decrypted_pass_path).unwrap();
    let dec_json: Value = serde_json::from_str(&dec_text).unwrap();
    assert_eq!(dec_json["profile"]["email"], "alice@pqc.example");
    // Verify canonical `DsarExportDto` schema parity with `GET /api/compliance/export`!
    let (st_plain, _, plain_export_body) = send_json(
        app,
        Method::GET,
        "/api/compliance/export",
        Some(&alice_cookie),
        None,
    )
    .await;
    assert_eq!(st_plain, StatusCode::OK);
    let plain_json: Value = serde_json::from_str(&plain_export_body).unwrap();
    let plain_keys: Vec<&str> = plain_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let dec_keys: Vec<&str> = dec_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        dec_keys, plain_keys,
        "decrypted .pqc.json top-level schema must exactly match GET /api/compliance/export"
    );
    // GDPR Art. 15(4) Surprise Shield MUST STILL blind Bob's claim even though Alice toggled admin reveal!
    let my_wishes = dec_json["my_wishes"].as_array().unwrap();
    assert_eq!(my_wishes.len(), 1);
    assert_eq!(my_wishes[0]["name"], "Surprise Shield Violin");
    assert!(my_wishes[0].get("claimed_by_id").is_none());
    assert!(my_wishes[0].get("claimed_by_name").is_none());
    assert!(my_wishes[0].get("purchased").is_none());
    assert!(!dec_text.contains("Bob PQC"));

    // 8d. Recipient X-Wing Public Key mode via apfa_pqc_tool keygen -> POST -> apfa_pqc_tool decrypt --secret-key
    // Also verify dangling flag `--out` fails cleanly instead of silently writing to stdout.
    let dangling_out = Command::new(tool_bin)
        .args(["decrypt", bundle_pass_path.to_str().unwrap(), "--out"])
        .output()
        .expect("run decrypt dangling --out");
    assert!(
        !dangling_out.status.success(),
        "dangling --out flag must fail with error"
    );

    let kp_path = dir.path().join("alice-xwing-kp.json");
    let keygen_out = Command::new(tool_bin)
        .args(["keygen", "--out", kp_path.to_str().unwrap()])
        .output()
        .expect("run keygen");
    assert!(
        keygen_out.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let kp_doc: ExportKeypairFile = serde_json::from_slice(&fs::read(&kp_path).unwrap()).unwrap();

    let (st_pk, _, bundle_pk_body) = send_json(
        app,
        Method::POST,
        "/api/compliance/export-encrypted",
        Some(&alice_cookie),
        Some(json!({"mode": "recipient_public_key", "recipient_public_key_b64": kp_doc.public_key_b64})),
    )
    .await;
    assert_eq!(st_pk, StatusCode::OK, "export-encrypted recipient_pk failed: {bundle_pk_body}");
    let bundle_pk_path = dir.path().join("alice-pk.pqc.json");
    let dec_pk_path = dir.path().join("alice-pk-decrypted.json");
    fs::write(&bundle_pk_path, &bundle_pk_body).unwrap();

    let dec_pk_out = Command::new(tool_bin)
        .args([
            "decrypt",
            bundle_pk_path.to_str().unwrap(),
            "--secret-key",
            kp_path.to_str().unwrap(),
            "--out",
            dec_pk_path.to_str().unwrap(),
        ])
        .output()
        .expect("run decrypt secret-key");
    assert!(
        dec_pk_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dec_pk_out.stderr)
    );
    let dec_pk_json: Value = serde_json::from_slice(&fs::read(&dec_pk_path).unwrap()).unwrap();
    assert_eq!(dec_pk_json["profile"]["email"], "alice@pqc.example");

    // 8e. DoS protection: untrusted bundle with absurd Argon2id memory_kib=999_999_999 MUST fail fast!
    let mut dos_bundle: PqEncryptedExportBundleView =
        serde_json::from_str(&bundle_pass_body).unwrap();
    dos_bundle.passphrase_wrap.as_mut().unwrap().kdf.memory_kib = 999_999_999;
    assert!(decrypt_export_bundle_with_passphrase(&dos_bundle, passphrase).is_err());

    // 8f. Per-user sliding-window rate limit returns HTTP 429 (Alice already did 2 exports above;
    // 3 more reach the 5/5min cap, and the 6th MUST fail fast with 429 Too Many Requests!).
    for _ in 0..3 {
        let (st_ok, _, body_ok) = send_json(
            app,
            Method::POST,
            "/api/compliance/export-encrypted",
            Some(&alice_cookie),
            Some(json!({"mode": "recipient_public_key", "recipient_public_key_b64": kp_doc.public_key_b64})),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "expected export within quota: {body_ok}");
    }
    let (st_limited, _, _) = send_json(
        app,
        Method::POST,
        "/api/compliance/export-encrypted",
        Some(&alice_cookie),
        Some(json!({"mode": "recipient_public_key", "recipient_public_key_b64": kp_doc.public_key_b64})),
    )
    .await;
    assert_eq!(
        st_limited,
        StatusCode::TOO_MANY_REQUESTS,
        "exceeding per-user encrypted export rate limit must return HTTP 429"
    );

    // 8g. Concurrency slot saturation returns DomainError::RateLimited (HTTP 429) immediately
    let sealer = Arc::new(XWingExportSealer::with_max_concurrency(1));
    let held_permit = sealer.try_acquire_slot().expect("first slot acquired");
    let second_attempt = sealer.try_acquire_slot();
    assert!(
        matches!(second_attempt, Err(DomainError::RateLimited(_))),
        "saturating export semaphore must fail fast with DomainError::RateLimited (429)"
    );
    drop(held_permit);
    let recovered_permit = sealer
        .try_acquire_slot()
        .expect("slot released after drop");
    let sealed = sealer
        .seal_dsar_export(
            recovered_permit,
            Zeroizing::new(vec![0u8; 64]),
            Utc::now(),
            PqExportSealParams::Passphrase("concurrent-passphrase-1111".to_owned()),
        )
        .await;
    assert!(sealed.is_ok());
}

// ============================================================================
// 9. Outbound Pure-Rust TLS 1.3 X25519MLKEM768 (0x11EC) Full Handshake & 1-RTT Fallback Proof
// ============================================================================

/// P-256 test CA + end-entity leaf cert (`CA:FALSE`, `serverAuth`, SAN: `localhost`, `oauth2.googleapis.com`; valid 2026..2126).
const TEST_TLS_CA_DER_B64: &str = "MIIBlTCCATugAwIBAgIUeopBkosBJgcPdovT515NFLHqLoAwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMQVBGQSBUZXN0IENBMCAXDTI2MTIxMTIxMjAwMloYDzIxMjYxMTE3MjEyMDAyWjAXMRUwEwYDVQQDDAxBUEZBIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASqJ7otvbr//8rZ6kAkQelp+UykBc9HhCHBnRauhzjVXwSJlRFtPjlr63AzSZaFXSa/56dGTiyHp1SpptRdJw40o2MwYTAdBgNVHQ4EFgQUzkZ9v0QNgFBd0DB4fvu080LcT4owHwYDVR0jBBgwFoAUzkZ9v0QNgFBd0DB4fvu080LcT4owDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAMikML7DlFS7c4YNBjnvfX3nZjACtBoCH6rF/oM85BasAiBFxv7FNBCHNCBzKmwQmGXP+Q2IhfjhQTPFL5XX2nHaAQ==";
const TEST_TLS_LEAF_DER_B64: &str = "MIIB3jCCAYWgAwIBAgIUFIeKDGc+JydPY0TsUiBtLrTFM2cwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMQVBGQSBUZXN0IENBMCAXDTI2MTIxMTIxMjAwM1oYDzIxMjYxMTE3MjEyMDAzWjAgMR4wHAYDVQQDDBVvYXV0aDIuZ29vZ2xlYXBpcy5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATxabhcKBTfJiTbANd7jBM5gnB7lLliSFoY+lb7J0JQ9Nw/91r2/GzYdftOxpmu0Fq54JQt19ieTOsQ5yabCu3Oo4GjMIGgMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCsGA1UdEQQkMCKCCWxvY2FsaG9zdIIVb2F1dGgyLmdvb2dsZWFwaXMuY29tMB0GA1UdDgQWBBS6uKLcu9Je0RtSX82yxMqXw0fvgjAfBgNVHSMEGDAWgBTORn2/RA2AUF3QMHh++7TzQtxPijAKBggqhkjOPQQDAgNHADBEAiB+3wwIyRuiwNi8IRGLPCx9dfvFDfTfM9si56j7XG8t4QIgeFOGoIzDFE3g6XHxYjZe1rZqOJY0Mbeib77fXkzXkn0=";
const TEST_TLS_KEY_DER_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdNFlLZ+wriYa16+uo+T+NUGCJRIo7C5Qporqw8dN8oihRANCAATxabhcKBTfJiTbANd7jBM5gnB7lLliSFoY+lb7J0JQ9Nw/91r2/GzYdftOxpmu0Fq54JQt19ieTOsQ5yabCu3O";

fn drive_tls_pair(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) -> (Vec<u8>, Vec<u8>) {
    use std::io::{Read, Write};
    let mut client_to_server = Vec::new();
    let mut server_to_client = Vec::new();
    let mut c_received = Vec::new();
    let mut s_received = Vec::new();

    for _ in 0..32 {
        let mut progressed = false;
        while client.wants_write() {
            let n = client.write_tls(&mut client_to_server).expect("client write_tls");
            if n == 0 {
                break;
            }
            progressed = true;
        }
        if !client_to_server.is_empty() {
            let mut slice = client_to_server.as_slice();
            let consumed = server.read_tls(&mut slice).expect("server read_tls");
            client_to_server.drain(..consumed);
            let io = server.process_new_packets().expect("server process_new_packets");
            if io.plaintext_bytes_to_read() > 0 {
                let mut buf = vec![0u8; io.plaintext_bytes_to_read()];
                server.reader().read_exact(&mut buf).expect("server read pt");
                s_received.extend_from_slice(&buf);
            }
            progressed = true;
        }
        while server.wants_write() {
            let n = server.write_tls(&mut server_to_client).expect("server write_tls");
            if n == 0 {
                break;
            }
            progressed = true;
        }
        if !server_to_client.is_empty() {
            let mut slice = server_to_client.as_slice();
            let consumed = client.read_tls(&mut slice).expect("client read_tls");
            server_to_client.drain(..consumed);
            let io = client.process_new_packets().expect("client process_new_packets");
            if io.plaintext_bytes_to_read() > 0 {
                let mut buf = vec![0u8; io.plaintext_bytes_to_read()];
                client.reader().read_exact(&mut buf).expect("client read pt");
                c_received.extend_from_slice(&buf);
            }
            progressed = true;
        }
        if !progressed && !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking(), "client handshake must complete");
    assert!(!server.is_handshaking(), "server handshake must complete");

    // Exchange encrypted TLS 1.3 application data in both directions
    client.writer().write_all(b"POST /token HTTP/1.1\r\n").unwrap();
    server.writer().write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
    for _ in 0..8 {
        while client.wants_write() {
            client.write_tls(&mut client_to_server).unwrap();
        }
        if !client_to_server.is_empty() {
            let mut slice = client_to_server.as_slice();
            let consumed = server.read_tls(&mut slice).unwrap();
            client_to_server.drain(..consumed);
            let io = server.process_new_packets().unwrap();
            if io.plaintext_bytes_to_read() > 0 {
                let mut buf = vec![0u8; io.plaintext_bytes_to_read()];
                server.reader().read_exact(&mut buf).unwrap();
                s_received.extend_from_slice(&buf);
            }
        }
        while server.wants_write() {
            server.write_tls(&mut server_to_client).unwrap();
        }
        if !server_to_client.is_empty() {
            let mut slice = server_to_client.as_slice();
            let consumed = client.read_tls(&mut slice).unwrap();
            server_to_client.drain(..consumed);
            let io = client.process_new_packets().unwrap();
            if io.plaintext_bytes_to_read() > 0 {
                let mut buf = vec![0u8; io.plaintext_bytes_to_read()];
                client.reader().read_exact(&mut buf).unwrap();
                c_received.extend_from_slice(&buf);
            }
        }
    }
    (c_received, s_received)
}

#[test]
fn formal_witness_outbound_pq_tls13_x25519mlkem768_clienthello_wire_proof() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};

    let provider = pq_hybrid_crypto_provider();
    assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11EC);

    let client_cfg = Arc::new(build_pq_tls_client_config().expect("PQ TLS client config"));
    assert_eq!(client_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

    // 1. Real rustls ClientHello wire inspection (offers BOTH 0x11EC and 1-RTT 0x001D fallback)
    let server_name = ServerName::try_from("oauth2.googleapis.com").unwrap();
    let mut conn =
        rustls::ClientConnection::new(client_cfg, server_name).expect("ClientConnection");
    let mut client_hello_bytes = Vec::new();
    conn.write_tls(&mut client_hello_bytes)
        .expect("emit ClientHello");
    assert!(
        client_hello_bytes.len() > PQC_XWING_PK_BYTES,
        "ClientHello must carry full 1,216-byte X25519MLKEM768 key_share"
    );
    let pq_keyshare_header = [0x11u8, 0xEC, 0x04, 0xC0];
    assert!(
        client_hello_bytes
            .windows(pq_keyshare_header.len())
            .any(|w| w == pq_keyshare_header),
        "real rustls ClientHello MUST offer X25519MLKEM768 (0x11EC) with 1216-byte key_share"
    );
    let x25519_keyshare_header = [0x00u8, 0x1D, 0x00, 0x20];
    assert!(
        client_hello_bytes
            .windows(x25519_keyshare_header.len())
            .any(|w| w == x25519_keyshare_header),
        "real rustls ClientHello MUST also offer 1-RTT classical X25519 fallback key_share"
    );

    // 2. Full in-memory rustls ClientConnection <-> ServerConnection TLS 1.3 handshakes!
    let ca_der = CertificateDer::from(BASE64_STD.decode(TEST_TLS_CA_DER_B64).unwrap());
    let leaf_der = CertificateDer::from(BASE64_STD.decode(TEST_TLS_LEAF_DER_B64).unwrap());
    let key_der = BASE64_STD.decode(TEST_TLS_KEY_DER_B64).unwrap();
    let mut test_roots = RootCertStore::empty();
    test_roots.add(ca_der).unwrap();

    let pq_provider = Arc::new(pq_hybrid_crypto_provider());
    let mut test_client_cfg = ClientConfig::builder_with_provider(Arc::clone(&pq_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(test_roots)
        .with_no_client_auth();
    test_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let test_client_cfg = Arc::new(test_client_cfg);

    // 2a. PQ-enabled server -> negotiates NamedGroup::X25519MLKEM768 (0x11EC) + TLS 1.3 app data!
    let pq_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&pq_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone())),
            )
            .unwrap(),
    );
    let mut pq_client = rustls::ClientConnection::new(
        Arc::clone(&test_client_cfg),
        ServerName::try_from("oauth2.googleapis.com").unwrap(),
    )
    .unwrap();
    let mut pq_server = rustls::ServerConnection::new(pq_server_cfg).unwrap();
    let (c_rx, s_rx) = drive_tls_pair(&mut pq_client, &mut pq_server);
    assert_eq!(pq_client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(
        pq_client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        pq_server.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(s_rx, b"POST /token HTTP/1.1\r\n");
    assert_eq!(c_rx, b"HTTP/1.1 200 OK\r\n");

    // 2b. Classical-only ring server (X25519 preferred) -> negotiates 1-RTT fallback NamedGroup::X25519 (0x001D)!
    #[allow(deprecated)]
    let mut classical_provider = rustls::crypto::ring::default_provider();
    classical_provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_der],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .unwrap(),
    );
    let mut fb_client = rustls::ClientConnection::new(
        test_client_cfg,
        ServerName::try_from("oauth2.googleapis.com").unwrap(),
    )
    .unwrap();
    let mut fb_server = rustls::ServerConnection::new(classical_server_cfg).unwrap();
    let (fb_c_rx, fb_s_rx) = drive_tls_pair(&mut fb_client, &mut fb_server);
    assert_eq!(fb_client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(
        fb_client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        fb_server.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    assert_eq!(fb_s_rx, b"POST /token HTTP/1.1\r\n");
    assert_eq!(fb_c_rx, b"HTTP/1.1 200 OK\r\n");

    // 3. Direct KX agreement sanity check
    let client_kx = X25519_MLKEM768.start().unwrap();
    let server_completed = X25519_MLKEM768
        .start_and_complete(client_kx.pub_key())
        .unwrap();
    let client_ss = client_kx.complete(&server_completed.pub_key).unwrap();
    assert_eq!(
        client_ss.secret_bytes(),
        server_completed.secret.secret_bytes()
    );
    assert_eq!(client_ss.secret_bytes().len(), 64);
}

#[test]
fn startup_errors_redact_legacy_session_filenames() {
    let dir = TempDir::new().unwrap();
    let mut config = dummy_app_config(dir.path(), "http://127.0.0.1:9");
    config.pqc = pqc_strict_config(0x11);
    let sessions = dir.path().join("sessions");
    fs::create_dir(&sessions).unwrap();
    let token = "legacy_bearer_token";
    fs::File::create(sessions.join(format!("{token}.json")))
        .unwrap()
        .set_len(5 * 1024 * 1024)
        .unwrap();
    for migrate in [true, false] {
        config.pqc.migrate_on_startup = migrate;
        let err = initialize_storage_cipher(&config).err().unwrap().to_string();
        assert!(!err.contains(token));
        assert!(err.contains("session"));
    }
}
