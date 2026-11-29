use pana_config::ChainParams;
use pana_primitives::{Block, Hash256, OutPoint, Transaction, DUST_THRESHOLD};
use pana_transaction::{validate_transaction_contextual, TxError};
use pana_utxo::UtxoView;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;

pub const DEFAULT_MAX_MEMPOOL_TXS: usize = 5_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MempoolError {
    #[error("transaction already in mempool: {0}")]
    DuplicateTx(Hash256),

    #[error("coinbase transaction cannot enter mempool")]
    CoinbaseNotAllowed,

    #[error("output {index} value {value} is below dust threshold {DUST_THRESHOLD}")]
    DustOutput { index: usize, value: u64 },

    #[error("fee {fee} below minimum relay fee {min_fee} for {size_bytes} bytes")]
    InsufficientFee {
        fee: u64,
        min_fee: u64,
        size_bytes: usize,
    },

    #[error("double-spend conflict on outpoint {outpoint:?} with mempool tx {conflict_txid}")]
    DoubleSpendConflict {
        outpoint: OutPoint,
        conflict_txid: Hash256,
    },

    #[error("mempool full and transaction fee rate too low for eviction")]
    MempoolFull,

    #[error("transaction validation failed: {0}")]
    Validation(#[from] TxError),
}

/// Entry stored inside the transaction mempool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub txid: Hash256,
    pub fee: u64,
    pub size_bytes: usize,
    pub fee_rate_per_kb: u64,
    pub added_at: u64,
}

/// In-memory transaction mempool prioritizing transactions by fee rate and rejecting double spends.
pub struct Mempool {
    entries: BTreeMap<Hash256, MempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash256>,
    max_txs: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MEMPOOL_TXS)
    }
}

impl Mempool {
    pub fn new(max_txs: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            spent_outpoints: HashMap::new(),
            max_txs: max_txs.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    pub fn is_outpoint_spent(&self, outpoint: &OutPoint) -> bool {
        self.spent_outpoints.contains_key(outpoint)
    }

    pub fn list_entries(&self) -> Vec<MempoolEntry> {
        let mut items: Vec<MempoolEntry> = self.entries.values().cloned().collect();
        items.sort_by(|a, b| {
            b.fee_rate_per_kb
                .cmp(&a.fee_rate_per_kb)
                .then_with(|| a.txid.cmp(&b.txid))
        });
        items
    }

    pub fn total_fees(&self) -> u64 {
        self.entries
            .values()
            .fold(0u64, |acc, e| acc.saturating_add(e.fee))
    }

    pub fn total_bytes(&self) -> usize {
        self.entries.values().map(|e| e.size_bytes).sum()
    }

    /// Validates and inserts `tx` into the mempool.
    pub fn add_transaction(
        &mut self,
        tx: Transaction,
        params: &ChainParams,
        utxo_view: &dyn UtxoView,
        tip_height: u64,
        tip_timestamp: u64,
        now: u64,
    ) -> Result<MempoolEntry, MempoolError> {
        if tx.is_coinbase() {
            return Err(MempoolError::CoinbaseNotAllowed);
        }
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::DuplicateTx(txid));
        }

        for (index, out) in tx.outputs.iter().enumerate() {
            if out.value < DUST_THRESHOLD {
                return Err(MempoolError::DustOutput {
                    index,
                    value: out.value,
                });
            }
        }

        // Check mempool double-spend conflicts before expensive signature checks.
        for input in &tx.inputs {
            if let Some(conflict_txid) = self.spent_outpoints.get(&input.prev_out) {
                return Err(MempoolError::DoubleSpendConflict {
                    outpoint: input.prev_out,
                    conflict_txid: *conflict_txid,
                });
            }
        }

        // Validate against confirmed UTXO set at next height (`tip_height + 1`).
        let fee = validate_transaction_contextual(
            &tx,
            params.network.magic(),
            utxo_view,
            tip_height.saturating_add(1),
            tip_timestamp.max(now),
            params.coinbase_maturity,
        )?;

        let size_bytes = tx.serialized_size().max(1);
        let min_fee = (size_bytes as u64)
            .saturating_mul(params.min_relay_fee_per_kb)
            .div_ceil(1_000);
        if fee < min_fee {
            return Err(MempoolError::InsufficientFee {
                fee,
                min_fee,
                size_bytes,
            });
        }

        let fee_rate_per_kb = fee.saturating_mul(1_000) / (size_bytes as u64);

        if self.entries.len() >= self.max_txs {
            // Find lowest fee-rate transaction to consider for eviction.
            let lowest = self
                .entries
                .values()
                .min_by(|a, b| {
                    a.fee_rate_per_kb
                        .cmp(&b.fee_rate_per_kb)
                        .then_with(|| a.added_at.cmp(&b.added_at))
                })
                .map(|e| (e.txid, e.fee_rate_per_kb));

            if let Some((evict_id, evict_rate)) = lowest {
                if fee_rate_per_kb <= evict_rate {
                    return Err(MempoolError::MempoolFull);
                }
                self.remove_tx(&evict_id);
            }
        }

        for input in &tx.inputs {
            self.spent_outpoints.insert(input.prev_out, txid);
        }

        let entry = MempoolEntry {
            tx,
            txid,
            fee,
            size_bytes,
            fee_rate_per_kb,
            added_at: now,
        };
        self.entries.insert(txid, entry.clone());
        Ok(entry)
    }

    /// Removes a transaction by `txid` and frees its spent outpoint reservations.
    pub fn remove_tx(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        let entry = self.entries.remove(txid)?;
        for input in &entry.tx.inputs {
            if self.spent_outpoints.get(&input.prev_out) == Some(txid) {
                self.spent_outpoints.remove(&input.prev_out);
            }
        }
        Some(entry)
    }

    /// Selects highest-fee-rate transactions fitting inside `max_bytes`.
    pub fn select_for_block(&self, max_bytes: usize) -> Vec<Transaction> {
        let sorted = self.list_entries();
        let mut selected = Vec::new();
        let mut used_bytes = 0usize;
        for entry in sorted {
            if used_bytes.saturating_add(entry.size_bytes) > max_bytes {
                continue;
            }
            used_bytes += entry.size_bytes;
            selected.push(entry.tx);
        }
        selected
    }

    /// Removes all transactions confirmed in `block` AND any conflicting mempool txs
    /// whose input outpoints were spent in `block`.
    pub fn remove_confirmed_block(&mut self, block: &Block) {
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
        for tx in &block.transactions {
            self.remove_tx(&tx.txid());
            if !tx.is_coinbase() {
                for inp in &tx.inputs {
                    spent_in_block.insert(inp.prev_out);
                }
            }
        }

        let conflicting: Vec<Hash256> = spent_in_block
            .iter()
            .filter_map(|op| self.spent_outpoints.get(op).copied())
            .collect();
        for txid in conflicting {
            self.remove_tx(&txid);
        }
    }
}

