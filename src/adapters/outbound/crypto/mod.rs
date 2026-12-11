pub mod envelope;
pub mod export_sealer;
pub mod keyring;
pub mod storage_cipher;
pub mod tls_pq;
pub mod xwing;

use zeroize::Zeroizing;

use crate::domain::errors::DomainError;

/// Fills a zeroizing byte array directly from the operating system's CSPRNG (`getrandom`),
/// avoiding userspace PRNG state for cryptographic keys, seeds, salts, and nonces.
pub fn os_random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, DomainError> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut buf[..])
        .map_err(|e| DomainError::StorageError(format!("OS CSPRNG failure: {e}")))?;
    Ok(buf)
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a fixed-size hexadecimal string strictly (even length, ASCII hex digits only).
pub fn hex_decode_exact<const N: usize>(raw: &str) -> Result<[u8; N], DomainError> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::StorageError(
            "invalid hexadecimal encoding".to_owned(),
        ));
    }
    let mut out = [0u8; N];
    let bytes = raw.as_bytes();
    for (idx, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, DomainError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DomainError::StorageError("invalid hex character".to_owned())),
    }
}
