use thiserror::Error;

/// Errors returned by PANA cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid secret key")]
    InvalidSecretKey,

    #[error("invalid public key")]
    InvalidPublicKey,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("signature failed low-S malleability check")]
    NonCanonicalSignature,

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("address network mismatch: expected {expected}, got {actual}")]
    AddressNetworkMismatch { expected: String, actual: String },

    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("key derivation failed")]
    KeyDerivationFailed,

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("decryption failed (wrong passphrase or corrupted ciphertext)")]
    DecryptionFailed,
}

