use crate::error::CryptoError;
use crate::keys::{KeyPair, SecretKey};
use bip39::{Language, Mnemonic};
use hmac::{Hmac, Mac};
use secp256k1::SecretKey as SecpSecretKey;
use sha2::Sha512;
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;

/// Generates a BIP-39 English mnemonic with 12 or 24 words using OS entropy.
pub fn generate_mnemonic(word_count: usize) -> Result<String, CryptoError> {
    if word_count != 12 && word_count != 24 {
        return Err(CryptoError::InvalidMnemonic(
            "word_count must be 12 or 24".into(),
        ));
    }
    let mnemonic = Mnemonic::generate_in(Language::English, word_count)
        .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Validates a BIP-39 mnemonic phrase and returns the 64-byte seed.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<[u8; 64], CryptoError> {
    let mnemonic = Mnemonic::parse_in(Language::English, phrase.trim())
        .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
    Ok(mnemonic.to_seed(passphrase))
}

/// Deterministic hardened HD key derivation following SLIP-0010 / BIP-32 hardened path:
/// `m / 44' / 9333' / account' / change' / index'`.
pub fn derive_keypair(
    seed: &[u8; 64],
    account: u32,
    change: u32,
    index: u32,
) -> Result<KeyPair, CryptoError> {
    let mut mac = HmacSha512::new_from_slice(b"PANA HD seed")
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(seed);
    let mut master: [u8; 64] = mac.finalize().into_bytes().into();

    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&master[..32]);
    chain_code.copy_from_slice(&master[32..]);
    master.zeroize();

    // Verify master key is valid secp256k1 scalar.
    if SecpSecretKey::from_slice(&key).is_err() {
        key.zeroize();
        chain_code.zeroize();
        return Err(CryptoError::KeyDerivationFailed);
    }

    let path = [
        0x8000_0000 | 44,
        0x8000_0000 | 9333, // PANA registered-style coin type index
        0x8000_0000 | account,
        0x8000_0000 | change,
        0x8000_0000 | index,
    ];

    for child_idx in path {
        let mut child_mac = HmacSha512::new_from_slice(&chain_code)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        child_mac.update(&[0x00]);
        child_mac.update(&key);
        child_mac.update(&child_idx.to_be_bytes());
        let mut i_out: [u8; 64] = child_mac.finalize().into_bytes().into();

        let mut il = [0u8; 32];
        il.copy_from_slice(&i_out[..32]);
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&i_out[32..]);
        i_out.zeroize();

        // Add tweak (il + parent_key mod n) using secp256k1 scalar arithmetic.
        let parent_sk =
            SecpSecretKey::from_slice(&key).map_err(|_| CryptoError::KeyDerivationFailed)?;
        let tweak =
            secp256k1::Scalar::from_be_bytes(il).map_err(|_| CryptoError::KeyDerivationFailed)?;
        let child_sk = parent_sk
            .add_tweak(&tweak)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        il.zeroize();
        key = child_sk.secret_bytes();
        chain_code = ir;
    }

    chain_code.zeroize();
    let secret = SecretKey::from_bytes(key)?;
    key.zeroize();
    KeyPair::from_secret(secret)
}
