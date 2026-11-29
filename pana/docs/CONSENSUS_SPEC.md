# PANA Consensus Specification

## 1. Core Consensus Parameters

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| Hashing | Double SHA-256 | Double SHA-256 | Double SHA-256 |
| Block Header Size | 88 bytes (fixed canonical) | 88 bytes | 88 bytes |
| Max Supply | 2,100,000,000,000,000 base units (21M PANA) | Same | Same |
| Initial Subsidy | 5,000,000,000 base units (50 PANA) | Same | Same |
| Halving Interval | 210,000 blocks | 210,000 blocks | 210,000 (configurable) |
| Target Block Interval | 600 seconds (10 min) | 600 seconds | 600 seconds |
| Retarget Interval | 2,016 blocks | 2,016 blocks | Disabled (`no_retargeting=true`) |
| Coinbase Maturity | 100 blocks | 20 blocks | 2 blocks |
| Max Block Size | 4,000,000 bytes | 4,000,000 bytes | 4,000,000 bytes |
| Initial `pow_limit_bits` | `0x1f00ffff` | `0x200fffff` | `0x207fffff` |

## 2. Canonical Binary Serialization (`CanonicalCodec`)

All consensus hashes (`txid`, `block_hash`, `merkle_root`) are computed over deterministic little-endian binary encodings:
- **BlockHeader (88 bytes):** `version: u32` || `prev_block_hash: [u8; 32]` || `merkle_root: [u8; 32]` || `timestamp: u64` || `bits: u32` || `nonce: u64`.
- **VarInt (`CompactSize`):** Strictly canonical; non-minimal encodings (`0xfd` for `< 0xfd`, etc.) are rejected.
- **Transaction:** `version: u32` || `varint(inputs.len())` || `inputs` || `varint(outputs.len())` || `outputs` || `lock_time: u32`.
- **TxInput:** `prev_out (32B txid + 4B vout)` || `varint_bytes(signature)` || `varint_bytes(pubkey)` || `sequence: u32`.
- **TxOutput:** `value: u64` || `pubkey_hash: [u8; 20]`.

## 3. Signatures & Key Format

- Keys: compressed 33-byte `secp256k1` public keys; `pubkey_hash = RIPEMD160(SHA256(pubkey))`.
- Addresses: Bech32 v0 witness-style encoding (`pana1q...` Mainnet, `tpana1q...` Testnet, `rpana1q...` Regtest).
- Sighash: `tagged_hash("PANA/sighash/v1", network_magic || version || hash_prevouts || hash_sequences || prev_out || spent_pubkey_hash || spent_value || sequence || hash_outputs || lock_time)`. Committing to `network_magic` prevents cross-network replay; committing to `spent_value` prevents amount-spoofing.
- ECDSA signatures: Strict DER + mandatory low-S normalization (eliminates third-party signature malleability).

## 4. Documented Differences vs. Historical Bitcoin Rules

1. **64-bit timestamps & 64-bit nonces in `BlockHeader`:** Avoids Y2038 32-bit timestamp limits and eliminates extra-nonce churn for moderate hash rates.
2. **Initial Mainnet `pow_limit_bits` (`0x1f00ffff`):** Slightly easier initial launch target than Bitcoin's `0x1d00ffff` so initial CPU/early miners can bootstrap without stalling, while 2,016-block difficulty adjustment scales upward as hashpower enters.
3. **No Turing-complete Script VM in v1:** Outputs lock directly to 20-byte `pubkey_hash` (P2PKH/P2WPKH-equivalent) for minimal attack surface; smart contracts are intentionally excluded from initial release.
4. **Native CVE-2012-2459 Merkle protection & strict low-S:** Built into block and signature validation from block 0.
5. **BIP-143-style amount-committing sighash + network magic domain separation** from genesis.
6. **Unique Genesis & Identity:** PANA uses its own genesis blocks, `"PANA"`/`"TPAN"`/`"RPAN"` magic bytes, Bech32 HRPs, and provably unspendable genesis burn hash.

