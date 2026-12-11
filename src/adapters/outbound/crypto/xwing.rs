//! Exact IETF X-Wing Hybrid Post-Quantum KEM (`draft-connolly-cfrg-xwing-kem` / NIST SP 800-227).
//!
//! Combines:
//! - **NIST FIPS 203 ML-KEM-768** (`ek_M = 1184 B`, `ct_M = 1088 B`, `ss_M = 32 B`)
//! - **RFC 7748 X25519** (`pk_X = 32 B`, `ct_X = 32 B`, `ss_X = 32 B`)
//! - **IETF X-Wing Combiner**: `SHA3-256(ss_M || ss_X || ct_X || pk_X || \.//^\)`
//! - **Standard 32-byte Seed Expansion**: `SHAKE256(seed_32, 96) -> d(32) || z(32) || sk_X(32)`

use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{
    B32, Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768,
    MlKem768Params,
};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update as ShakeUpdate, XofReader};
use sha3::{Sha3_256, Shake256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::adapters::outbound::crypto::{hex_encode_lower, os_random_bytes};
use crate::domain::errors::DomainError;
use crate::domain::pqc::{
    PQC_MLKEM768_CT_BYTES, PQC_MLKEM768_EK_BYTES, PQC_X25519_KEY_BYTES, PQC_XWING_CT_BYTES,
    PQC_XWING_PK_BYTES, PQC_XWING_SEED_BYTES,
};

/// Official IETF X-Wing domain separator label (`\.//^\`).
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Complete in-memory IETF X-Wing keypair (`ML-KEM-768 + X25519`), zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct XWingKeyPair {
    seed: [u8; PQC_XWING_SEED_BYTES],
    dk_mlkem: DecapsulationKey<MlKem768Params>,
    sk_x25519: X25519StaticSecret,
    #[zeroize(skip)]
    pk_bytes: Box<[u8; PQC_XWING_PK_BYTES]>,
    #[zeroize(skip)]
    fingerprint_sha256: [u8; 32],
}

impl std::fmt::Debug for XWingKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XWingKeyPair")
            .field("seed", &"[REDACTED]")
            .field("fingerprint", &self.fingerprint_string())
            .finish()
    }
}

impl XWingKeyPair {
    /// Generates a fresh IETF X-Wing keypair directly from the OS CSPRNG.
    pub fn generate() -> Result<Self, DomainError> {
        let seed = os_random_bytes::<PQC_XWING_SEED_BYTES>()?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically expands a 32-byte IETF X-Wing seed via `SHAKE256(seed, 96) -> d || z || sk_X`.
    pub fn from_seed(seed: &[u8; PQC_XWING_SEED_BYTES]) -> Self {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut shake = Shake256::default();
        ShakeUpdate::update(&mut shake, seed);
        let mut reader = shake.finalize_xof();
        reader.read(&mut expanded[..]);

        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        let mut sk_x_bytes = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&expanded[0..32]);
        z.copy_from_slice(&expanded[32..64]);
        sk_x_bytes.copy_from_slice(&expanded[64..96]);

        let mut d_b32 = B32::from(*d);
        let mut z_b32 = B32::from(*z);
        let (dk_mlkem, ek_mlkem) = MlKem768::generate_deterministic(&d_b32, &z_b32);
        d_b32.as_mut_slice().zeroize();
        z_b32.as_mut_slice().zeroize();

        let sk_x25519 = X25519StaticSecret::from(*sk_x_bytes);
        let pk_x25519 = X25519PublicKey::from(&sk_x25519);

        let ek_encoded = ek_mlkem.as_bytes();
        let mut pk_bytes = Box::new([0u8; PQC_XWING_PK_BYTES]);
        pk_bytes[..PQC_MLKEM768_EK_BYTES].copy_from_slice(ek_encoded.as_slice());
        pk_bytes[PQC_MLKEM768_EK_BYTES..].copy_from_slice(pk_x25519.as_bytes());

        let fingerprint_sha256 = sha256_public_key(&pk_bytes);

        Self {
            seed: *seed,
            dk_mlkem,
            sk_x25519,
            pk_bytes,
            fingerprint_sha256,
        }
    }

    pub fn seed_bytes(&self) -> &[u8; PQC_XWING_SEED_BYTES] {
        &self.seed
    }

    pub fn public_key_bytes(&self) -> &[u8; PQC_XWING_PK_BYTES] {
        &self.pk_bytes
    }

    pub fn fingerprint_raw(&self) -> &[u8; 32] {
        &self.fingerprint_sha256
    }

    pub fn fingerprint_string(&self) -> String {
        format!("sha256:{}", hex_encode_lower(&self.fingerprint_sha256))
    }

    /// Encapsulates a fresh hybrid shared secret against this keypair's public key.
    pub fn encapsulate(&self) -> Result<([u8; PQC_XWING_CT_BYTES], Zeroizing<[u8; 32]>), DomainError> {
        encapsulate_to_public_key(&self.pk_bytes[..])
    }

    /// Decapsulates an IETF X-Wing ciphertext `(ct_M || ct_X)` into the 32-byte hybrid shared secret.
    /// Rejects non-contributory / low-order X25519 ephemeral shares with a uniform error.
    pub fn decapsulate(
        &self,
        ct_bytes: &[u8; PQC_XWING_CT_BYTES],
    ) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        let uniform_err = || DomainError::StorageError("X-Wing decapsulation failed".to_owned());
        let ct_m_slice = &ct_bytes[..PQC_MLKEM768_CT_BYTES];
        let ct_x_slice = &ct_bytes[PQC_MLKEM768_CT_BYTES..];

        let mut ct_x_arr = [0u8; PQC_X25519_KEY_BYTES];
        ct_x_arr.copy_from_slice(ct_x_slice);
        let peer_x = X25519PublicKey::from(ct_x_arr);
        let ss_x = self.sk_x25519.diffie_hellman(&peer_x);
        if !ss_x.was_contributory() {
            return Err(uniform_err());
        }

        let ct_m = Ciphertext::<MlKem768>::try_from(ct_m_slice).map_err(|_| uniform_err())?;
        let mut ss_m_raw = self.dk_mlkem.decapsulate(&ct_m).map_err(|_| uniform_err())?;
        let mut ss_m = Zeroizing::new([0u8; 32]);
        ss_m.copy_from_slice(ss_m_raw.as_slice());
        ss_m_raw.as_mut_slice().zeroize();

        let pk_x = &self.pk_bytes[PQC_MLKEM768_EK_BYTES..];
        let ss_hybrid = xwing_combine(&ss_m, ss_x.as_bytes(), ct_x_slice, pk_x);
        Ok(ss_hybrid)
    }
}

/// Computes `SHA-256(ek_M || pk_X)` for fingerprint display and keyring AAD binding.
pub fn sha256_public_key(pk_bytes: &[u8; PQC_XWING_PK_BYTES]) -> [u8; 32] {
    let digest = Sha256::digest(pk_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn format_public_key_fingerprint(pk_bytes: &[u8; PQC_XWING_PK_BYTES]) -> String {
    format!("sha256:{}", hex_encode_lower(&sha256_public_key(pk_bytes)))
}

/// Parses and validates an ML-KEM-768 encapsulation key per **NIST FIPS 203 §7.2**
/// (Encapsulation Key Check: length == 1184 AND every 12-bit coefficient < q = 3329,
/// verified via round-trip re-encoding in constant time).
pub fn parse_canonical_mlkem768_ek(
    ek_bytes: &[u8],
) -> Result<EncapsulationKey<MlKem768Params>, DomainError> {
    if ek_bytes.len() != PQC_MLKEM768_EK_BYTES {
        return Err(DomainError::ValidationError(format!(
            "ML-KEM-768 encapsulation key must be exactly {PQC_MLKEM768_EK_BYTES} bytes."
        )));
    }
    let encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek_bytes).map_err(|_| {
        DomainError::ValidationError("Invalid ML-KEM-768 encapsulation key encoding.".to_owned())
    })?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded);
    let roundtrip = ek.as_bytes();
    if !bool::from(roundtrip.as_slice().ct_eq(ek_bytes)) {
        return Err(DomainError::ValidationError(
            "ML-KEM-768 encapsulation key failed FIPS 203 §7.2 canonicality check.".to_owned(),
        ));
    }
    Ok(ek)
}

/// Validates an untrusted 1,216-byte X-Wing public key (`ek_M || pk_X`) and encapsulates
/// using OS CSPRNG randomness. Rejects non-canonical ML-KEM-768 keys and low-order X25519 points.
pub fn encapsulate_to_public_key(
    pk_bytes: &[u8],
) -> Result<([u8; PQC_XWING_CT_BYTES], Zeroizing<[u8; 32]>), DomainError> {
    if pk_bytes.len() != PQC_XWING_PK_BYTES {
        return Err(DomainError::ValidationError(format!(
            "X-Wing public key must be exactly {PQC_XWING_PK_BYTES} bytes."
        )));
    }
    let ek_m_bytes = &pk_bytes[..PQC_MLKEM768_EK_BYTES];
    let pk_x_bytes = &pk_bytes[PQC_MLKEM768_EK_BYTES..];

    let ek_m = parse_canonical_mlkem768_ek(ek_m_bytes)?;

    let m = os_random_bytes::<32>()?;
    let eph_sk_bytes = os_random_bytes::<32>()?;
    encapsulate_deterministic_inner(&ek_m, pk_x_bytes, &m, &eph_sk_bytes)
}

/// Deterministic X-Wing encapsulation for KAT test vectors (RFC / IETF X-Wing draft).
pub fn encapsulate_deterministic(
    pk_bytes: &[u8; PQC_XWING_PK_BYTES],
    mlkem_m: &[u8; 32],
    x25519_eph_sk: &[u8; 32],
) -> Result<([u8; PQC_XWING_CT_BYTES], Zeroizing<[u8; 32]>), DomainError> {
    let ek_m = parse_canonical_mlkem768_ek(&pk_bytes[..PQC_MLKEM768_EK_BYTES])?;
    encapsulate_deterministic_inner(
        &ek_m,
        &pk_bytes[PQC_MLKEM768_EK_BYTES..],
        mlkem_m,
        x25519_eph_sk,
    )
}

fn encapsulate_deterministic_inner(
    ek_m: &EncapsulationKey<MlKem768Params>,
    pk_x_bytes: &[u8],
    mlkem_m: &[u8; 32],
    x25519_eph_sk: &[u8; 32],
) -> Result<([u8; PQC_XWING_CT_BYTES], Zeroizing<[u8; 32]>), DomainError> {
    let mut pk_x_arr = [0u8; PQC_X25519_KEY_BYTES];
    pk_x_arr.copy_from_slice(pk_x_bytes);
    let recipient_x = X25519PublicKey::from(pk_x_arr);

    let eph_sk = X25519StaticSecret::from(*x25519_eph_sk);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_x = eph_sk.diffie_hellman(&recipient_x);
    if !ss_x.was_contributory() {
        return Err(DomainError::ValidationError(
            "X25519 recipient public key is low-order / non-contributory.".to_owned(),
        ));
    }

    let mut m_b32 = B32::from(*mlkem_m);
    let enc_res = ek_m.encapsulate_deterministic(&m_b32);
    m_b32.as_mut_slice().zeroize();
    let (ct_m, mut ss_m_raw) = enc_res
        .map_err(|_| DomainError::StorageError("ML-KEM-768 encapsulation failed".to_owned()))?;
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_raw.as_slice());
    ss_m_raw.as_mut_slice().zeroize();

    let mut ct_out = [0u8; PQC_XWING_CT_BYTES];
    ct_out[..PQC_MLKEM768_CT_BYTES].copy_from_slice(ct_m.as_slice());
    ct_out[PQC_MLKEM768_CT_BYTES..].copy_from_slice(eph_pk.as_bytes());

    let ss_hybrid = xwing_combine(&ss_m, ss_x.as_bytes(), eph_pk.as_bytes(), pk_x_bytes);
    Ok((ct_out, ss_hybrid))
}

/// Official IETF X-Wing combiner:
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
fn xwing_combine(ss_m: &[u8; 32], ss_x: &[u8; 32], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Sha2Digest::update(&mut hasher, ss_m);
    Sha2Digest::update(&mut hasher, ss_x);
    Sha2Digest::update(&mut hasher, ct_x);
    Sha2Digest::update(&mut hasher, pk_x);
    Sha2Digest::update(&mut hasher, XWING_LABEL);
    let mut digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    digest.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::outbound::crypto::hex_decode_exact;

    #[test]
    fn xwing_roundtrip_and_determinism() {
        let kp = XWingKeyPair::generate().expect("keygen");
        assert_eq!(kp.public_key_bytes().len(), PQC_XWING_PK_BYTES);
        assert!(kp.fingerprint_string().starts_with("sha256:"));

        let (ct, ss_enc) = kp.encapsulate().expect("encaps");
        let ss_dec = kp.decapsulate(&ct).expect("decaps");
        assert_eq!(*ss_enc, *ss_dec);

        // Re-deriving from 32-byte seed reproduces exact same keypair and decapsulates ct.
        let kp2 = XWingKeyPair::from_seed(kp.seed_bytes());
        assert_eq!(kp.public_key_bytes(), kp2.public_key_bytes());
        let ss_dec2 = kp2.decapsulate(&ct).expect("decaps from re-derived seed");
        assert_eq!(*ss_enc, *ss_dec2);
    }

    #[test]
    fn xwing_rejects_non_canonical_mlkem_ek_and_low_order_x25519() {
        let kp = XWingKeyPair::generate().expect("keygen");

        // 1. Corrupt ML-KEM-768 encapsulation key with non-canonical 12-bit coefficient 0xFFF (> 3329)
        let mut bad_mlkem_pk = *kp.public_key_bytes();
        bad_mlkem_pk[0] = 0xFF;
        bad_mlkem_pk[1] = 0xFF;
        let err = encapsulate_to_public_key(&bad_mlkem_pk).unwrap_err();
        assert!(matches!(err, DomainError::ValidationError(_)));

        // 2. Low-order all-zero X25519 recipient public key must be rejected
        let mut bad_x_pk = *kp.public_key_bytes();
        bad_x_pk[PQC_MLKEM768_EK_BYTES..].fill(0u8);
        let err2 = encapsulate_to_public_key(&bad_x_pk).unwrap_err();
        assert!(matches!(err2, DomainError::ValidationError(_)));

        // 3. Low-order all-zero X25519 ephemeral share on decapsulation must be rejected
        let (mut bad_ct, _) = kp.encapsulate().expect("encaps");
        bad_ct[PQC_MLKEM768_CT_BYTES..].fill(0u8);
        let err3 = kp.decapsulate(&bad_ct).unwrap_err();
        assert!(matches!(err3, DomainError::StorageError(_)));
    }

    #[test]
    fn xwing_official_ietf_draft_11_appendix_c_kats() {
        // Official IETF `draft-connolly-cfrg-xwing-kem-11` Appendix C Test Vectors 1 & 2.
        let vectors = [
            (
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
                "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
                Some(("e2236b35a8c24b39", "c8cd049040ef6534")),
            ),
            (
                "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
                "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
                "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
                None,
            ),
        ];

        for (seed_hex, eseed_hex, expected_ss_hex, pk_edges) in vectors {
            let seed = hex_decode_exact::<32>(seed_hex).expect("seed hex");
            let eseed = hex_decode_exact::<64>(eseed_hex).expect("eseed hex");
            let expected_ss = hex_decode_exact::<32>(expected_ss_hex).expect("ss hex");

            let kp = XWingKeyPair::from_seed(&seed);
            if let Some((prefix_hex, suffix_hex)) = pk_edges {
                let pk_hex = hex_encode_lower(kp.public_key_bytes());
                assert!(pk_hex.starts_with(prefix_hex), "pk prefix mismatch");
                assert!(pk_hex.ends_with(suffix_hex), "pk suffix mismatch");
            }

            let mut mlkem_m = [0u8; 32];
            let mut x25519_eph = [0u8; 32];
            mlkem_m.copy_from_slice(&eseed[..32]);
            x25519_eph.copy_from_slice(&eseed[32..]);

            let (ct, ss_enc) =
                encapsulate_deterministic(kp.public_key_bytes(), &mlkem_m, &x25519_eph)
                    .expect("ietf kat encapsulate");
            assert_eq!(&*ss_enc, &expected_ss, "IETF X-Wing KAT shared secret mismatch");

            let ss_dec = kp.decapsulate(&ct).expect("ietf kat decapsulate");
            assert_eq!(&*ss_dec, &expected_ss, "IETF X-Wing KAT decapsulation mismatch");
        }
    }
}
