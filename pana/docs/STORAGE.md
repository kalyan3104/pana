# PANA Persistent Storage Design

## 1. Storage Engine Evaluation

| Engine | Pros | Cons | Decision |
|---|---|---|---|
| **RocksDB** | Industry-standard LSM performance | Requires C++/LLVM/libclang native toolchain on Windows & cross-builds | Deferred (viable future backend) |
| **sled** | Pure Rust | Beta status / historical compaction edge cases | Rejected |
| **redb** | Pure Rust, zero C/C++ deps, full ACID multi-table write transactions, copy-on-write crash safety | Single-writer lock per DB file | **Selected** |

## 2. ACID Tables & Crash Recovery

`ChainStore` (`crates/pana-storage`) stores all state inside `chain.redb`:
- `headers`, `blocks`, `block_meta`, `height_to_hash`
- `utxos`, `address_utxos`, `undo` (`BlockUndo` for atomic reorg rollback)
- `tx_index`, `address_txs`, `chain_state`, `peers`

Every block commit (`commit_active_block`) and reorg disconnect (`disconnect_tip_block`) executes inside a **single `redb::WriteTransaction`**. An unexpected crash or power loss leaves the database cleanly at the previous committed block without partial UTXO corruption.

## 3. Integrity Verification, Backup & Pruning

- `panad verify-db`: Walks every header `0..=tip_height`, verifies hash linkage, and proves `sum(UTXOs) <= total_issued_subsidy_through(tip_height)`.
- `panad backup-db`: Exports a consistent snapshot file (`chain.redb`).
- `panad prune-db --keep-blocks N`: Removes old historical full block bodies while retaining genesis, headers, and the live UTXO set.

