use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Computes `RIPEMD160(SHA256(data))`, producing a 20-byte public key hash.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    Ripemd160::digest(sha).into()
}

/// Computes a BIP-340-style domain-separated tagged hash:
/// `SHA256(SHA256(tag) || SHA256(tag) || message)`.
pub fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

