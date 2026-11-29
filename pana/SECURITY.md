# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in PANA (consensus bug, cryptographic issue, P2P DoS vector, wallet key leak, or AI prompt/API privilege issue):

1. **Do NOT open a public GitHub issue** with exploit details.
2. Email the security response contact (`security@pana-network.example` — replace with active PGP-enabled maintainer alias before public testnet) or use GitHub Private Vulnerability Reporting.
3. Include a minimal reproduction, affected crate/commit, and impact assessment.

## Security Boundaries

- **Consensus:** Deterministic Rust validation only. AI services are strictly read-only/advisory and never sit on the validation path.
- **Cryptography:** Uses audited crates (`secp256k1`, `sha2`, `ripemd`, `aes-gcm`, `pbkdf2`, `bip39`, `bech32`). Custom cryptography is prohibited.
- **Keys & Secrets:** Private keys and seed phrases remain encrypted at rest and are never logged, sent to nodes, or transmitted to AI services.
- **Audit Gate:** Public Mainnet must not launch prior to an independent professional security audit and a sustained public testnet period.

