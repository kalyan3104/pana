# PANA Architecture

## 1. Layered Separation

PANA enforces a strict boundary between **consensus-critical Rust core** and **advisory Python/Web ecosystem services**:

```text
+---------------------------------------------------------------+
|  User & Ecosystem Layer (Optional, Non-Consensus-Critical)    |
|  - apps/pana-explorer (React + TS)                            |
|  - apps/pana-wallet-ui (React + TS, no keys leave user host)  |
|  - apps/pana-ai-service (Python FastAPI, read-only node HTTP) |
+-------------------------------+-------------------------------+
                                | Read-Only HTTP + Tx Broadcast
                                v
+---------------------------------------------------------------+
|  PANA Full Node (`panad`)                                     |
|  - pana-api (REST) & pana-rpc (JSON-RPC 2.0)                  |
|  - pana-network (Tokio P2P mesh, header-first IBD, gossip)    |
|  - pana-mining (BlockTemplate, CPU PoW, external miner API)   |
|  - pana-blockchain (Chain tip, fork choice, atomic reorgs)    |
|  - pana-consensus + pana-transaction + pana-utxo              |
|  - pana-storage (ACID redb persistence + undo + tx/addr index) |
|  - pana-primitives + pana-crypto                              |
+---------------------------------------------------------------+
```

## 2. Crate Dependency Hierarchy

Lower layers never depend on upper layers, and no consensus crate imports HTTP, async runtime, or AI libraries:
- `pana-primitives` -> (`sha2`, `serde`, `hex`, `thiserror`)
- `pana-crypto` -> `pana-primitives` + (`secp256k1`, `ripemd`, `bech32`, `bip39`, `hmac`, `pbkdf2`, `aes-gcm`, `zeroize`)
- `pana-config` -> `pana-primitives`, `pana-crypto`
- `pana-utxo` -> `pana-primitives`
- `pana-transaction` -> `pana-primitives`, `pana-crypto`, `pana-utxo`
- `pana-consensus` -> `pana-config`, `pana-primitives`, `pana-transaction`, `pana-utxo`
- `pana-storage` -> `pana-config`, `pana-consensus`, `pana-primitives`, `pana-utxo`, `redb`
- `pana-mempool` -> `pana-config`, `pana-primitives`, `pana-transaction`, `pana-utxo`
- `pana-blockchain` -> `pana-config`, `pana-consensus`, `pana-mempool`, `pana-observability`, `pana-primitives`, `pana-storage`, `pana-utxo`
- `pana-mining`, `pana-p2p`, `pana-network`, `pana-rpc`, `pana-api`, `pana-wallet`, `pana-node`

