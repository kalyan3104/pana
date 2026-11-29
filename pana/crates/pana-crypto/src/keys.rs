use crate::error::CryptoError;
use crate::hash::hash160;
use pana_primitives::NetworkId;
use rand::rngs::OsRng;
use secp256k1::ecdsa::Signature;
use secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey as SecpSecretKey};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrapper around a 32-byte secp256k1 secret key that zeroizes memory on drop
/// and never reveals secret bytes in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: [u8; 32],
}

impl SecretKey {
    /// Generates a new cryptographically secure random secret key using OS CSPRNG.
    pub fn generate() -> Self {
        let secp = Secp256k1::new();
        let (sk, _) = secp.generate_keypair(&mut OsRng);
        Self {
            bytes: sk.secret_bytes(),
        }
    }

    /// Creates a `SecretKey` from raw 32 bytes, validating it is in `[1, n-1]`.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        SecpSecretKey::from_slice(&bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Self { bytes })
    }

    /// Returns a reference to the raw secret bytes (handle with extreme care; never log).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derives the corresponding compressed `PublicKey`.
    pub fn public_key(&self) -> Result<PublicKey, CryptoError> {
        let secp = Secp256k1::new();
        let sk =
            SecpSecretKey::from_slice(&self.bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
        let pk = SecpPublicKey::from_secret_key(&secp, &sk);
        Ok(PublicKey(pk.serialize()))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Compressed 33-byte secp256k1 public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(pub [u8; 33]);

impl PublicKey {
    /// Parses a compressed 33-byte secp256k1 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 33 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let pk = SecpPublicKey::from_slice(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self(pk.serialize()))
    }

    /// Returns the 33 compressed bytes.
    pub const fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }

    /// Returns the 20-byte `RIPEMD160(SHA256(pubkey))` hash used in P2PKH outputs and addresses.
    pub fn pubkey_hash(&self) -> [u8; 20] {
        hash160(&self.0)
    }

    /// Encodes the public key as a Bech32 PANA address for `network`.
    pub fn to_address(&self, network: &NetworkId) -> Result<Address, CryptoError> {
        Address::from_pubkey_hash(self.pubkey_hash(), network)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex::encode(self.0))
    }
}

/// Convenience pair holding both `SecretKey` and `PublicKey`.
#[derive(Clone)]
pub struct KeyPair {
    secret: SecretKey,
    public: PublicKey,
}

impl KeyPair {
    /// Generates a fresh random keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let secret = SecretKey::generate();
        let public = secret.public_key()?;
        Ok(Self { secret, public })
    }

    /// Reconstructs a keypair from a `SecretKey`.
    pub fn from_secret(secret: SecretKey) -> Result<Self, CryptoError> {
        let public = secret.public_key()?;
        Ok(Self { secret, public })
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Signs a 32-byte digest and returns a normalized low-S DER-encoded ECDSA signature.
    pub fn sign_digest(&self, digest32: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        sign_digest(&self.secret, digest32)
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Signs a 32-byte message digest with `secret`, producing a strict low-S DER signature.
pub fn sign_digest(secret: &SecretKey, digest32: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    let secp = Secp256k1::new();
    let sk =
        SecpSecretKey::from_slice(secret.as_bytes()).map_err(|_| CryptoError::InvalidSecretKey)?;
    let msg = Message::from_digest(*digest32);
    let mut sig = secp.sign_ecdsa(&msg, &sk);
    sig.normalize_s();
    Ok(sig.serialize_der().to_vec())
}

/// Verifies a strict DER-encoded low-S ECDSA signature against a 33-byte compressed public key.
pub fn verify_signature(
    pubkey_bytes: &[u8],
    digest32: &[u8; 32],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let secp = Secp256k1::verification_only();
    let pk = SecpPublicKey::from_slice(pubkey_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_der(der_sig).map_err(|_| CryptoError::InvalidSignature)?;

    // Reject high-S signatures to eliminate ECDSA signature malleability.
    let mut normalized = sig;
    normalized.normalize_s();
    if normalized != sig {
        return Err(CryptoError::NonCanonicalSignature);
    }

    let msg = Message::from_digest(*digest32);
    secp.verify_ecdsa(&msg, &sig, &pk)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Bech32-encoded PANA address (version 0 + 20-byte pubkey hash).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    encoded: String,
    pubkey_hash: [u8; 20],
    hrp: String,
}

impl Address {
    /// Builds a Bech32 address from a 20-byte `pubkey_hash` and `NetworkId`.
    pub fn from_pubkey_hash(
        pubkey_hash: [u8; 20],
        network: &NetworkId,
    ) -> Result<Self, CryptoError> {
        let hrp_str = network.address_hrp();
        let hrp =
            bech32::Hrp::parse(hrp_str).map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        let encoded = bech32::segwit::encode_v0(hrp, &pubkey_hash)
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        Ok(Self {
            encoded,
            pubkey_hash,
            hrp: hrp_str.to_string(),
        })
    }

    /// Parses and validates a Bech32 PANA address string for the expected `NetworkId`.
    pub fn parse(addr: &str, expected_network: &NetworkId) -> Result<Self, CryptoError> {
        let (hrp, version, program) = bech32::segwit::decode(addr.trim())
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;

        if version != bech32::segwit::VERSION_0 {
            return Err(CryptoError::InvalidAddress(format!(
                "unsupported address version: {:?}",
                version
            )));
        }
        let expected_hrp = expected_network.address_hrp();
        if hrp.as_str() != expected_hrp {
            return Err(CryptoError::AddressNetworkMismatch {
                expected: expected_hrp.to_string(),
                actual: hrp.as_str().to_string(),
            });
        }
        if program.len() != 20 {
            return Err(CryptoError::InvalidAddress(format!(
                "expected 20-byte pubkey hash, got {} bytes",
                program.len()
            )));
        }
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&program);
        Ok(Self {
            encoded: addr.trim().to_string(),
            pubkey_hash,
            hrp: hrp.as_str().to_string(),
        })
    }

    /// Parses a PANA address string without enforcing a specific network, returning `(Address, hrp)`.
    pub fn parse_any_network(addr: &str) -> Result<Self, CryptoError> {
        let (hrp, version, program) = bech32::segwit::decode(addr.trim())
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        if version != bech32::segwit::VERSION_0 || program.len() != 20 {
            return Err(CryptoError::InvalidAddress(
                "invalid PANA v0 address payload".into(),
            ));
        }
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&program);
        Ok(Self {
            encoded: addr.trim().to_string(),
            pubkey_hash,
            hrp: hrp.as_str().to_string(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    pub fn pubkey_hash(&self) -> [u8; 20] {
        self.pubkey_hash
    }

    pub fn hrp(&self) -> &str {
        &self.hrp
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encoded)
    }
}
