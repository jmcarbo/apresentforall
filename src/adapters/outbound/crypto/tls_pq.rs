//! Pure-Rust Outbound Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768`, `0x11EC`).
//!
//! Implements IETF `draft-ietf-tls-ecdhe-mlkem` as a custom `rustls::crypto::SupportedKxGroup`
//! on top of `rustls::crypto::ring::default_provider()` (ZERO `aws-lc-rs`, ZERO `cmake`!):
//! - ClientHello `key_share`: `ek_MLKEM768 (1184 B) || pk_X25519 (32 B)` = 1,216 bytes (ML-KEM first!)
//! - ServerHello `key_share`: `ct_MLKEM768 (1088 B) || pk_X25519 (32 B)` = 1,120 bytes
//! - TLS 1.3 `SharedSecret`: raw 64 bytes `ss_MLKEM768 (32 B) || ss_X25519 (32 B)` (NOT X-Wing SHA3!)
//! - Implements `hybrid_component()` + `complete_hybrid_component()` for 1-RTT classical X25519
//!   fallback when talking to servers that do not yet support `X25519MLKEM768`.
//! - Explicitly configures `webpki_roots::TLS_SERVER_ROOTS`, TLS 1.3 + TLS 1.2, and
//!   `alpn_protocols = [b"http/1.1"]` (matching `reqwest 0.12` without the `http2` feature).

use std::sync::Arc;

use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{
    B32, Ciphertext, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{ClientConfig, Error, NamedGroup, PeerMisbehaved, RootCertStore};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::outbound::crypto::os_random_bytes;
use crate::adapters::outbound::crypto::xwing::parse_canonical_mlkem768_ek;
use crate::domain::errors::DomainError;
use crate::domain::pqc::{
    PQC_MLKEM768_CT_BYTES, PQC_MLKEM768_EK_BYTES, PQC_X25519_KEY_BYTES, PQC_XWING_CT_BYTES,
    PQC_XWING_PK_BYTES,
};

/// Pure-Rust `X25519MLKEM768` (`NamedGroup::X25519MLKEM768`, `0x11EC`) TLS 1.3 hybrid key exchange.
#[derive(Debug)]
pub struct X25519MlKem768KxGroup;

pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768KxGroup;

struct ActiveX25519MlKem768 {
    dk_mlkem: DecapsulationKey<MlKem768Params>,
    sk_x25519: X25519StaticSecret,
    /// Client key share: `ek_MLKEM768 (1184 B) || pk_X25519 (32 B)` = 1,216 bytes.
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != PQC_XWING_CT_BYTES {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let ct_m_slice = &peer_pub_key[..PQC_MLKEM768_CT_BYTES];
        let peer_x_slice = &peer_pub_key[PQC_MLKEM768_CT_BYTES..];

        let mut peer_x_arr = [0u8; PQC_X25519_KEY_BYTES];
        peer_x_arr.copy_from_slice(peer_x_slice);
        let peer_x = X25519PublicKey::from(peer_x_arr);
        let ss_x = self.sk_x25519.diffie_hellman(&peer_x);
        if !ss_x.was_contributory() {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }

        let ct_m = Ciphertext::<MlKem768>::try_from(ct_m_slice)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let mut ss_m_raw = self
            .dk_mlkem
            .decapsulate(&ct_m)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let mut combined_ss = Zeroizing::new([0u8; 64]);
        combined_ss[..32].copy_from_slice(ss_m_raw.as_slice());
        ss_m_raw.as_mut_slice().zeroize();
        combined_ss[32..].copy_from_slice(ss_x.as_bytes());
        Ok(SharedSecret::from(&combined_ss[..]))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        // Expose the trailing 32-byte X25519 public key so rustls can offer 1-RTT classical
        // X25519 alongside X25519MLKEM768 without HelloRetryRequest!
        Some((
            NamedGroup::X25519,
            &self.combined_pub_key[PQC_MLKEM768_EK_BYTES..],
        ))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let peer_x_arr: [u8; PQC_X25519_KEY_BYTES] = peer_pub_key
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let peer_x = X25519PublicKey::from(peer_x_arr);
        let ss_x = self.sk_x25519.diffie_hellman(&peer_x);
        if !ss_x.was_contributory() {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let mut ss_buf = Zeroizing::new(*ss_x.as_bytes());
        let secret = SharedSecret::from(&ss_buf[..]);
        ss_buf.zeroize();
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl SupportedKxGroup for X25519MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let d = os_random_bytes::<32>()
            .map_err(|_| Error::General("OS CSPRNG unavailable for ML-KEM-768".to_owned()))?;
        let z = os_random_bytes::<32>()
            .map_err(|_| Error::General("OS CSPRNG unavailable for ML-KEM-768".to_owned()))?;
        let sk_x_bytes = os_random_bytes::<32>()
            .map_err(|_| Error::General("OS CSPRNG unavailable for X25519".to_owned()))?;

        let mut d_b32 = B32::from(*d);
        let mut z_b32 = B32::from(*z);
        let (dk_mlkem, ek_mlkem) = MlKem768::generate_deterministic(&d_b32, &z_b32);
        d_b32.as_mut_slice().zeroize();
        z_b32.as_mut_slice().zeroize();

        let sk_x25519 = X25519StaticSecret::from(*sk_x_bytes);
        let pk_x25519 = X25519PublicKey::from(&sk_x25519);

        let mut combined_pub_key = Vec::with_capacity(PQC_XWING_PK_BYTES);
        combined_pub_key.extend_from_slice(ek_mlkem.as_bytes().as_slice());
        combined_pub_key.extend_from_slice(pk_x25519.as_bytes());

        Ok(Box::new(ActiveX25519MlKem768 {
            dk_mlkem,
            sk_x25519,
            combined_pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, Error> {
        if client_share.len() != PQC_XWING_PK_BYTES {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let ek_m = parse_canonical_mlkem768_ek(&client_share[..PQC_MLKEM768_EK_BYTES])
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let client_x_arr: [u8; PQC_X25519_KEY_BYTES] = client_share[PQC_MLKEM768_EK_BYTES..]
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let client_x = X25519PublicKey::from(client_x_arr);

        let m = os_random_bytes::<32>()
            .map_err(|_| Error::General("OS CSPRNG unavailable for ML-KEM-768".to_owned()))?;
        let srv_sk_bytes = os_random_bytes::<32>()
            .map_err(|_| Error::General("OS CSPRNG unavailable for X25519".to_owned()))?;
        let srv_sk_x = X25519StaticSecret::from(*srv_sk_bytes);
        let srv_pk_x = X25519PublicKey::from(&srv_sk_x);

        let ss_x = srv_sk_x.diffie_hellman(&client_x);
        if !ss_x.was_contributory() {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }

        let mut m_b32 = B32::from(*m);
        let enc_res = ek_m.encapsulate_deterministic(&m_b32);
        m_b32.as_mut_slice().zeroize();
        let (ct_m, mut ss_m_raw) = enc_res
            .map_err(|_| Error::General("ML-KEM-768 encapsulation failed".to_owned()))?;

        let mut server_share = Vec::with_capacity(PQC_XWING_CT_BYTES);
        server_share.extend_from_slice(ct_m.as_slice());
        server_share.extend_from_slice(srv_pk_x.as_bytes());

        let mut combined_ss = Zeroizing::new([0u8; 64]);
        combined_ss[..32].copy_from_slice(ss_m_raw.as_slice());
        ss_m_raw.as_mut_slice().zeroize();
        combined_ss[32..].copy_from_slice(ss_x.as_bytes());

        Ok(rustls::crypto::CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share,
            secret: SharedSecret::from(&combined_ss[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Builds a `rustls::crypto::CryptoProvider` using `ring` with pure-Rust `X25519MLKEM768` (`0x11EC`)
/// prepended ahead of classical `X25519` / `SECP256R1` / `SECP384R1` (matching `hybrid_component()`).
pub fn pq_hybrid_crypto_provider() -> CryptoProvider {
    // We intentionally wrap rustls's pure-Rust/ring provider specifically to prepend our
    // pure-Rust `X25519MLKEM768` post-quantum key exchange without pulling C/CMake `aws-lc-rs`,
    // placing classical `X25519` immediately second so 1-RTT hybrid_component fallback wins cleanly.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        X25519_MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    provider
}

/// Builds a preconfigured `rustls::ClientConfig` for `reqwest` outbound HTTPS clients
/// (`GoogleOAuthGateway`, `ResendEmailGateway`) offering TLS 1.3 `X25519MLKEM768` with
/// 1-RTT classical `X25519` fallback, `webpki-roots` trust anchors, TLS 1.3 + TLS 1.2,
/// and `http/1.1` ALPN (matching `reqwest`'s non-http2 feature set).
pub fn build_pq_tls_client_config() -> Result<ClientConfig, DomainError> {
    let provider = Arc::new(pq_hybrid_crypto_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| {
            DomainError::ExternalServiceError(format!("failed to configure PQ TLS versions: {e}"))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // reqwest is built without the `http2` feature; keep ALPN strictly `http/1.1` so servers
    // never negotiate h2 over our preconfigured TLS transport.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_mlkem768_kx_roundtrip_and_classical_hybrid_fallback() {
        assert!(X25519_MLKEM768.usable_for_version(rustls::ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(rustls::ProtocolVersion::TLSv1_2));

        // 1. Full PQ hybrid key exchange round-trip (`0x11EC`)
        let client_kx = X25519_MLKEM768.start().expect("client start");
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client_kx.pub_key().len(), PQC_XWING_PK_BYTES);

        let completed = X25519_MLKEM768
            .start_and_complete(client_kx.pub_key())
            .expect("server start_and_complete");
        assert_eq!(completed.group, NamedGroup::X25519MLKEM768);
        assert_eq!(completed.pub_key.len(), PQC_XWING_CT_BYTES);

        let client_ss = client_kx
            .complete(&completed.pub_key)
            .expect("client complete");
        assert_eq!(client_ss.secret_bytes().len(), 64);
        assert_eq!(client_ss.secret_bytes(), completed.secret.secret_bytes());

        // 2. 1-RTT classical X25519 fallback via hybrid_component()
        let client_kx2 = X25519_MLKEM768.start().expect("client start 2");
        let (hybrid_group, client_x_pub) = client_kx2
            .hybrid_component()
            .expect("must expose classical X25519 component");
        assert_eq!(hybrid_group, NamedGroup::X25519);
        assert_eq!(client_x_pub.len(), 32);

        let ring_x25519 = rustls::crypto::ring::kx_group::X25519;
        let server_x = ring_x25519
            .start_and_complete(client_x_pub)
            .expect("server classical X25519");
        let client_x_ss = client_kx2
            .complete_hybrid_component(&server_x.pub_key)
            .expect("client classical complete");
        assert_eq!(client_x_ss.secret_bytes(), server_x.secret.secret_bytes());

        // 3. Verify preconfigured ClientConfig builds with HTTP/1.1 ALPN and X25519MLKEM768 first
        let cfg = build_pq_tls_client_config().expect("build PQ TLS client config");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(
            cfg.crypto_provider().kx_groups[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn x25519_mlkem768_rejects_bad_lengths_and_low_order_points() {
        let client_kx = X25519_MLKEM768.start().expect("start");
        assert!(client_kx.complete(&[0u8; 32]).is_err());

        let client_kx2 = X25519_MLKEM768.start().expect("start 2");
        let mut low_order_srv = vec![0u8; PQC_XWING_CT_BYTES];
        low_order_srv[PQC_MLKEM768_CT_BYTES..].fill(0u8);
        assert!(client_kx2.complete(&low_order_srv).is_err());

        // Non-canonical ML-KEM ek rejected on server side
        let mut bad_client_share = vec![0xFFu8; PQC_XWING_PK_BYTES];
        bad_client_share[PQC_MLKEM768_EK_BYTES..].fill(0x09);
        assert!(X25519_MLKEM768.start_and_complete(&bad_client_share).is_err());
    }
}
