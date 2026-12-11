use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Deterministic local development signing key seed (never used for production release keys).
const DEV_KEY_SEED: [u8; 32] = *b"g-0s-dev-ed25519-signing-seed-v1";

pub fn dev_signing_key() -> SigningKey {
    SigningKey::from_bytes(&DEV_KEY_SEED)
}

pub fn dev_verifying_key() -> VerifyingKey {
    dev_signing_key().verifying_key()
}

pub fn dev_pubkey_hex() -> String {
    to_hex(&dev_verifying_key().to_bytes())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

pub fn sign_bytes(data: &[u8]) -> ([u8; 64], [u8; 32]) {
    let sk = dev_signing_key();
    let sig = sk.sign(data);
    (sig.to_bytes(), sk.verifying_key().to_bytes())
}

pub fn verify_bytes(
    data: &[u8],
    sig_bytes: &[u8; 64],
    pubkey_bytes: &[u8; 32],
) -> Result<(), String> {
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|e| format!("bad pubkey: {e}"))?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(data, &sig)
        .map_err(|e| format!("ed25519 verify failed: {e}"))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().strip_prefix("ed25519:").unwrap_or(s.trim());
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {}", b as char)),
    }
}
