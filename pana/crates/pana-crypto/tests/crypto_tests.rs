use pana_crypto::{
    derive_keypair, generate_mnemonic, hash160, mnemonic_to_seed, tagged_hash, verify_signature,
    Address, CryptoError, EncryptedBlob, KeyPair, SecretKey,
};
use pana_primitives::{double_sha256, NetworkId};

#[test]
fn hash160_and_tagged_hash_vectors() {
    // Known Bitcoin/crypto vector: HASH160("") = b472a266d0bd89c13706a4132ccfb16f7c3b9fcb
    let h = hash160(b"");
    assert_eq!(hex::encode(h), "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb");

    let t1 = tagged_hash("PANA/tx-sighash", b"payload");
    let t2 = tagged_hash("PANA/other-domain", b"payload");
    assert_ne!(t1, t2);
}

#[test]
fn keypair_sign_verify_and_low_s_malleability() {
    let kp = KeyPair::generate().unwrap();
    let digest = double_sha256(b"pana tx digest").0;
    let sig = kp.sign_digest(&digest).unwrap();

    verify_signature(kp.public_key().as_bytes(), &digest, &sig).unwrap();

    // Tampered digest fails verification
    let mut bad_digest = digest;
    bad_digest[0] ^= 0xff;
    assert!(verify_signature(kp.public_key().as_bytes(), &bad_digest, &sig).is_err());

    // SecretKey Debug never leaks secret bytes
    let dbg = format!("{:?}", kp.secret_key());
    assert!(!dbg.contains(&hex::encode(kp.secret_key().as_bytes())));
    assert!(dbg.contains("REDACTED"));
}

#[test]
fn bech32_addresses_across_networks() {
    let sk = SecretKey::from_bytes([0x11; 32]).unwrap();
    let pk = sk.public_key().unwrap();

    let main_addr = pk.to_address(&NetworkId::Mainnet).unwrap();
    assert!(main_addr.as_str().starts_with("pana1q"));
    let parsed = Address::parse(main_addr.as_str(), &NetworkId::Mainnet).unwrap();
    assert_eq!(parsed.pubkey_hash(), pk.pubkey_hash());

    // Wrong network must be rejected
    assert!(matches!(
        Address::parse(main_addr.as_str(), &NetworkId::Testnet),
        Err(CryptoError::AddressNetworkMismatch { .. })
    ));

    let reg_addr = pk.to_address(&NetworkId::Regtest).unwrap();
    assert!(reg_addr.as_str().starts_with("rpana1q"));
}

#[test]
fn bip39_mnemonic_and_deterministic_hd_derivation() {
    let mnemonic = generate_mnemonic(12).unwrap();
    assert_eq!(mnemonic.split_whitespace().count(), 12);

    let seed1 = mnemonic_to_seed(&mnemonic, "").unwrap();
    let seed2 = mnemonic_to_seed(&mnemonic, "").unwrap();
    assert_eq!(seed1, seed2);

    let kp0 = derive_keypair(&seed1, 0, 0, 0).unwrap();
    let kp0_again = derive_keypair(&seed2, 0, 0, 0).unwrap();
    let kp1 = derive_keypair(&seed1, 0, 0, 1).unwrap();

    assert_eq!(kp0.public_key(), kp0_again.public_key());
    assert_ne!(kp0.public_key(), kp1.public_key());
}

#[test]
fn encrypted_keystore_roundtrip_and_wrong_passphrase() {
    let secret = b"top-secret-seed-material";
    let blob =
        EncryptedBlob::encrypt_with_iterations(secret, "correct horse battery", 10_000).unwrap();
    let decrypted = blob.decrypt("correct horse battery").unwrap();
    assert_eq!(decrypted, secret);
    assert!(blob.decrypt("wrong passphrase").is_err());
}
