# PANA Wallet Security & Threat Model

## 1. Cryptographic Key Lifecycle

1. **Entropy & Mnemonic:** BIP-39 12- or 24-word mnemonic generated via OS CSPRNG (`OsRng`).
2. **HD Derivation:** Hardened path `m/44'/9333'/account'/change'/index'` using HMAC-SHA512 + `secp256k1` scalar addition.
3. **At-Rest Encryption:** PBKDF2-HMAC-SHA256 (default `310,000` iterations) + AES-256-GCM authenticated encryption with fresh random 16-byte salt and 12-byte nonce per save.
4. **In-Memory Zeroization:** `SecretKey` and decrypted wallet payloads implement `Zeroize` / `ZeroizeOnDrop` and redact `Debug` output.

## 2. Isolation From Nodes & AI Services

- **Node APIs (`pana-api`, `pana-rpc`):** Accept only public Bech32 addresses and already-signed raw transaction hex (`POST /api/v1/tx/broadcast`). Nodes never hold user private keys.
- **AI Services (`pana-ai-service`):** Have zero access to wallet keystores. Both `pana-wallet-ui` and `pana-ai-service/guardrails.py` actively detect and block accidental seed phrase or private key submission.

## 3. Residual Threats & Mitigations

- **Host Malware / Keylogger:** If the user's local machine is compromised while unlocked, an attacker could intercept the passphrase or memory. Mitigation: dedicated offline signing machine for high-value keys.
- **Weak Passphrase:** Brute-force resistance depends on passphrase entropy. Mitigation: enforce high KDF iteration count (310,000) and recommend >= 16-char passphrases.
- **Unconfirmed Transactions:** 0-conf transactions can be raced on the network. Mitigation: wait for confirmations (e.g., 6 blocks) before finality.

