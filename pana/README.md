# Project PANA

**PANA** is an independent, Bitcoin-inspired Layer-1 Proof-of-Work cryptocurrency written in Rust, paired with a strictly non-consensus-critical Python AI ecosystem.

> **Status & Security Notice:** PANA is currently at the local development network (`regtest`) and pre-audit testnet preparation stage. It has **not** yet undergone an independent third-party security audit or a public testnet soak period and **must not** be treated as production mainnet-ready until all release gates in [docs/SECURITY_AUDIT_CHECKLIST.md](docs/SECURITY_AUDIT_CHECKLIST.md) are passed.

---

## Core Design Principles

- **Independent Layer-1 UTXO Blockchain (Rust):** Double SHA-256 Proof of Work, secp256k1 low-S ECDSA signatures, Bech32 addresses (`pana1q...` / `tpana1q...` / `rpana1q...`), ACID-transactional `redb` persistence, and deterministic integer-only monetary arithmetic (`1 PANA = 100,000,000` base units).
- **Fixed 21,000,000 PANA Supply:** 50 PANA initial subsidy, halving every 210,000 blocks via integer right-shift (`subsidy >> era`), zero premine, and provably unspendable genesis coinbase burn.
- **No Central Authority:** Every node independently validates headers, PoW, difficulty retargeting (every 2,016 blocks), Merkle trees, signatures, and supply bounds.
- **Separated AI Layer (Python + FastAPI):** AI services provide security monitoring, wallet assistance, blockchain analytics, developer assistance, and network ops guidance via read-only node APIs. **AI cannot create PANA, alter consensus, reverse transactions, freeze wallets, or access private keys.** The blockchain operates normally if all AI servers are offline.

---

## Repository Layout

```text
pana/
  crates/
    pana-primitives/     # Hash256, U256, Amount, canonical binary codec, Block/Tx, Merkle
    pana-crypto/         # secp256k1 ECDSA (low-S), SHA-256/RIPEMD-160, Bech32, BIP-39 HD, AES-GCM
    pana-config/         # Mainnet/Testnet/Regtest/Custom network specs & unique genesis blocks
    pana-utxo/           # UTXO view, BlockUndo, deterministic coin selection
    pana-transaction/    # Domain-separated sighash, signing, contextual UTXO verification
    pana-consensus/      # PoW, 2016-block retargeting, halving, full block validation
    pana-storage/        # ACID redb storage, crash recovery, pruning, integrity verification
    pana-observability/  # Prometheus metrics & bounded security event ring buffer
    pana-mempool/        # Fee-rate prioritization & double-spend conflict rejection
    pana-blockchain/     # Active chain management, fork choice, atomic reorgs, orphan pool
    pana-mining/         # BlockTemplate builder & CPU PoW miner
    pana-p2p/            # Framed binary P2P wire protocol & peer misbehavior scoring/banning
    pana-network/        # Async Tokio P2P mesh, header-first IBD sync, block/tx gossip
    pana-rpc/            # Bitcoin-style JSON-RPC 2.0 server
    pana-api/            # HTTP REST API for Explorer, Wallet UI, Health, Metrics, AI telemetry
    pana-wallet/         # Encrypted local HD wallet & offline signer
    pana-core/           # Unified Rust library facade
    pana-node/           # Full node daemon binary (`panad`)
  apps/
    pana-cli/            # CLI wallet & node client (`pana-cli`)
    pana-ai-service/     # Python FastAPI AI service (Security, Wallet, Analyst, Dev, Ops)
    pana-explorer/       # React + TypeScript blockchain explorer & AI dashboard
    pana-wallet-ui/      # React + TypeScript non-custodial wallet & AI assistant UI
  tests/                 # Multi-node integration tests
  docs/                  # Protocol, consensus, storage, threat model, and ops documentation
  deployment/            # Dockerfiles, 3-node Compose stack, Prometheus, Grafana, systemd
  scripts/               # Ubuntu install, backup, and local multi-node scripts
```

---

## Quick Start (Local Regtest Development)

### 1. Build & Test Rust Core
```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Run a Local 3-Node Network (PowerShell or Docker Compose)
```powershell
./scripts/run-local-testnet.ps1
```
Or with Docker Compose (3 nodes + AI service + Explorer + Prometheus + Grafana):
```bash
docker compose -f deployment/docker-compose.yml up --build
```

### 3. Create a Wallet & Send PANA (`pana-cli`)
```bash
cargo run -p pana-cli -- wallet create --file alice.wallet.json --name alice --network regtest --passphrase "your-passphrase"
cargo run -p pana-cli -- chain mine --address <ALICE_ADDRESS> --count 4 --node-url http://127.0.0.1:29380
cargo run -p pana-cli -- wallet balance --file alice.wallet.json --node-url http://127.0.0.1:29380
cargo run -p pana-cli -- wallet send --file alice.wallet.json --passphrase "your-passphrase" --to <BOB_ADDRESS> --amount 10.5 --node-url http://127.0.0.1:29380
```

### 4. Run AI Service & Web UIs
```bash
cd apps/pana-ai-service
pip install -r requirements.txt
pytest
uvicorn pana_ai.app:app --host 127.0.0.1 --port 8000
```
```bash
cd apps/pana-explorer && npm install && npm run dev
cd apps/pana-wallet-ui && npm install && npm run dev
```

---

## Documentation Index

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Consensus Specification](docs/CONSENSUS_SPEC.md)
- [Monetary Policy](docs/MONETARY_POLICY.md)
- [P2P Network Protocol](docs/NETWORK_PROTOCOL.md)
- [Persistent Storage Design](docs/STORAGE.md)
- [Wallet Security & Threat Model](docs/WALLET_THREAT_MODEL.md)
- [AI Architecture & Governance](docs/AI_ARCHITECTURE.md)
- [Operations, Deployment & Upgrades](docs/OPERATIONS_AND_UPGRADES.md)
- [Security Audit & Mainnet Readiness Checklist](docs/SECURITY_AUDIT_CHECKLIST.md)

