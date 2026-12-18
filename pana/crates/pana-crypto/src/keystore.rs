use crate::error::CryptoError;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

/// Default PBKDF2-HMAC-SHA256 iterations for wallet passphrases.
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;

/// AES-256-GCM encrypted keystore payload with PBKDF2-HMAC-SHA256 key stretching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub kdf_iterations: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedBlob {
    /// Encrypts `plaintext` under `passphrase` with fresh random 16-byte salt and 12-byte nonce.
    pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Self, CryptoError> {
        Self::encrypt_with_iterations(plaintext, passphrase, DEFAULT_KDF_ITERATIONS)
    }

    /// Encrypts `plaintext` with a caller-specified iteration count (minimum 10,000 for tests).
    pub fn encrypt_with_iterations(
        plaintext: &[u8],
        passphrase: &str,
        iterations: u32,
    ) -> Result<Self, CryptoError> {
        if passphrase.is_empty() || !(10_000..=10_000_000).contains(&iterations) {
            return Err(CryptoError::EncryptionFailed);
        }
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, iterations, &mut key);

        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| CryptoError::EncryptionFailed)?;
        key.zeroize();

        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok(Self {
            kdf_iterations: iterations,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Decrypts `self` using `passphrase`. Returns `DecryptionFailed` if passphrase or tag fails.
    pub fn decrypt(&self, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
        let salt = hex::decode(&self.salt_hex).map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce_bytes =
            hex::decode(&self.nonce_hex).map_err(|_| CryptoError::DecryptionFailed)?;
        let ciphertext =
            hex::decode(&self.ciphertext_hex).map_err(|_| CryptoError::DecryptionFailed)?;

        if nonce_bytes.len() != 12
            || salt.len() != 16
            || !(10_000..=10_000_000).contains(&self.kdf_iterations)
        {
            return Err(CryptoError::DecryptionFailed);
        }

        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, self.kdf_iterations, &mut key);

        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| CryptoError::DecryptionFailed)?;
        key.zeroize();

        let nonce = Nonce::from_slice(&nonce_bytes);
        cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}
