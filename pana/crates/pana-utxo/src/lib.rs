use pana_primitives::{OutPoint, Transaction, TxOutput, DUST_THRESHOLD, MAX_MONEY};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UtxoError {
    #[error("missing UTXO: {0:?}")]
    MissingUtxo(OutPoint),

    #[error("duplicate UTXO outpoint created: {0:?}")]
    DuplicateUtxo(OutPoint),

    #[error("insufficient spendable funds: required {required}, available {available}")]
    InsufficientFunds { required: u64, available: u64 },

    #[error("invalid selection parameters: {0}")]
    InvalidSelection(String),
}

/// Entry stored in the UTXO set for an unspent transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}

/// Spendable UTXO paired with its `OutPoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendableUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
}

/// Read-only view of the current UTXO set.
pub trait UtxoView {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry>;
}

/// Undo record for a single spent UTXO, enabling atomic rollback during chain reorgs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpentUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
}

/// Complete undo data for reverting all UTXO changes of a single block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BlockUndo {
    pub spent: Vec<SpentUtxo>,
    pub created: Vec<OutPoint>,
}

/// Overlay view combining a base `UtxoView` with uncommitted block/mempool changes.
pub struct OverlayUtxoView<'a> {
    base: &'a dyn UtxoView,
    added: BTreeMap<OutPoint, UtxoEntry>,
    spent: std::collections::BTreeSet<OutPoint>,
}

impl<'a> OverlayUtxoView<'a> {
    pub fn new(base: &'a dyn UtxoView) -> Self {
        Self {
            base,
            added: BTreeMap::new(),
            spent: std::collections::BTreeSet::new(),
        }
    }

    /// Applies a validated transaction to this overlay, returning spent entries for undo.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        height: u64,
    ) -> Result<Vec<SpentUtxo>, UtxoError> {
        let mut spent_records = Vec::new();
        if !tx.is_coinbase() {
            for input in &tx.inputs {
                let entry = self
                    .get_utxo(&input.prev_out)
                    .ok_or(UtxoError::MissingUtxo(input.prev_out))?;
                if self.added.remove(&input.prev_out).is_none() {
                    self.spent.insert(input.prev_out);
                }
                spent_records.push(SpentUtxo {
                    outpoint: input.prev_out,
                    entry,
                });
            }
        }

        let txid = tx.txid();
        let is_coinbase = tx.is_coinbase();
        for (vout, output) in tx.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid,
                vout: vout as u32,
            };
            if self.get_utxo(&outpoint).is_some() {
                return Err(UtxoError::DuplicateUtxo(outpoint));
            }
            self.added.insert(
                outpoint,
                UtxoEntry {
                    output: output.clone(),
                    height,
                    is_coinbase,
                },
            );
        }

        Ok(spent_records)
    }

    pub fn into_changes(
        self,
    ) -> (
        BTreeMap<OutPoint, UtxoEntry>,
        std::collections::BTreeSet<OutPoint>,
    ) {
        (self.added, self.spent)
    }
}

impl UtxoView for OverlayUtxoView<'_> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if self.spent.contains(outpoint) {
            return None;
        }
        if let Some(entry) = self.added.get(outpoint) {
            return Some(entry.clone());
        }
        self.base.get_utxo(outpoint)
    }
}

/// Deterministic in-memory UTXO set (used in tests and fast local simulations).
#[derive(Debug, Clone, Default)]
pub struct InMemoryUtxoSet {
    entries: BTreeMap<OutPoint, UtxoEntry>,
}

impl InMemoryUtxoSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        self.entries.insert(outpoint, entry);
    }

    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.entries.remove(outpoint)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_supply(&self) -> u64 {
        self.entries
            .values()
            .fold(0u64, |acc, e| acc.saturating_add(e.output.value))
    }

    /// Applies all transactions in a block and produces `BlockUndo`.
    pub fn apply_block(
        &mut self,
        txs: &[Transaction],
        height: u64,
    ) -> Result<BlockUndo, UtxoError> {
        let mut overlay = OverlayUtxoView::new(self);
        let mut undo = BlockUndo::default();
        for tx in txs {
            let spent = overlay.apply_transaction(tx, height)?;
            undo.spent.extend(spent);
            let txid = tx.txid();
            for vout in 0..tx.outputs.len() {
                undo.created.push(OutPoint {
                    txid,
                    vout: vout as u32,
                });
            }
        }
        let (added, spent) = overlay.into_changes();
        for op in spent {
            self.entries.remove(&op);
        }
        for (op, entry) in added {
            self.entries.insert(op, entry);
        }
        Ok(undo)
    }

    /// Reverts a previously applied block using `BlockUndo`.
    pub fn revert_block(&mut self, undo: &BlockUndo) -> Result<(), UtxoError> {
        for op in &undo.created {
            self.entries.remove(op);
        }
        for spent in &undo.spent {
            if self.entries.contains_key(&spent.outpoint) {
                return Err(UtxoError::DuplicateUtxo(spent.outpoint));
            }
            self.entries.insert(spent.outpoint, spent.entry.clone());
        }
        Ok(())
    }
}

impl UtxoView for InMemoryUtxoSet {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.entries.get(outpoint).cloned()
    }
}

/// Result of deterministic UTXO coin selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSelection {
    pub selected: Vec<SpendableUtxo>,
    pub total_input_value: u64,
    pub fee: u64,
    pub change_value: u64,
}

/// Conservative serialized byte size estimate for a PANA transaction:
/// `12` bytes header/locktime/varints + `148` bytes per signed input + `34` bytes per output.
pub fn estimate_tx_size_bytes(num_inputs: usize, num_outputs: usize) -> usize {
    12 + num_inputs * 148 + num_outputs * 34
}

/// Computes integer fee from `size_bytes` and `fee_per_kb`, rounding up to avoid underpaying.
pub fn compute_fee_for_size(size_bytes: usize, fee_per_kb: u64) -> u64 {
    let numer = (size_bytes as u64).saturating_mul(fee_per_kb);
    numer.div_ceil(1_000)
}

/// Deterministically selects mature spendable UTXOs to cover `target_amount` plus fee.
///
/// Strategy:
/// 1. Filter to mature UTXOs (`!is_coinbase || current_height >= entry.height + coinbase_maturity`).
/// 2. Sort deterministically by `(value ASC, outpoint ASC)` and try single-UTXO exact/closest match first;
///    otherwise accumulate largest-first to minimize UTXO bloat and fees.
/// 3. Absorbs sub-dust change into the fee rather than creating unspendable dust outputs.
pub fn select_utxos(
    candidates: &[SpendableUtxo],
    target_amount: u64,
    fee_per_kb: u64,
    current_height: u64,
    coinbase_maturity: u64,
) -> Result<CoinSelection, UtxoError> {
    if target_amount == 0 || target_amount > MAX_MONEY {
        return Err(UtxoError::InvalidSelection(
            "target_amount must be > 0 and <= MAX_MONEY".into(),
        ));
    }

    let mut mature: Vec<SpendableUtxo> = candidates
        .iter()
        .filter(|u| !u.entry.is_coinbase || current_height >= u.entry.height + coinbase_maturity)
        .cloned()
        .collect();

    let total_available: u64 = mature
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.entry.output.value));
    if total_available < target_amount {
        return Err(UtxoError::InsufficientFunds {
            required: target_amount,
            available: total_available,
        });
    }

    // Try finding the smallest single UTXO that covers target + 2-output fee.
    mature.sort_by(|a, b| {
        a.entry
            .output
            .value
            .cmp(&b.entry.output.value)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });

    let one_in_two_out_fee = compute_fee_for_size(estimate_tx_size_bytes(1, 2), fee_per_kb);
    if let Some(single) = mature
        .iter()
        .find(|u| u.entry.output.value >= target_amount.saturating_add(one_in_two_out_fee))
    {
        return finalize_selection(vec![single.clone()], target_amount, fee_per_kb);
    }

    // Otherwise select largest-first for minimal input count.
    mature.sort_by(|a, b| {
        b.entry
            .output
            .value
            .cmp(&a.entry.output.value)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });

    let mut selected = Vec::new();
    let mut sum = 0u64;
    for utxo in mature {
        selected.push(utxo);
        sum = sum.saturating_add(selected.last().expect("pushed").entry.output.value);

        let est_fee_two_out =
            compute_fee_for_size(estimate_tx_size_bytes(selected.len(), 2), fee_per_kb);
        if sum >= target_amount.saturating_add(est_fee_two_out) {
            return finalize_selection(selected, target_amount, fee_per_kb);
        }

        // Also check 1-output (no change / dust absorbed into fee) if exact-ish.
        let est_fee_one_out =
            compute_fee_for_size(estimate_tx_size_bytes(selected.len(), 1), fee_per_kb);
        if sum >= target_amount.saturating_add(est_fee_one_out)
            && sum - target_amount - est_fee_one_out < DUST_THRESHOLD
        {
            return finalize_selection(selected, target_amount, fee_per_kb);
        }
    }

    let est_fee = compute_fee_for_size(estimate_tx_size_bytes(selected.len(), 1), fee_per_kb);
    Err(UtxoError::InsufficientFunds {
        required: target_amount.saturating_add(est_fee),
        available: sum,
    })
}

fn finalize_selection(
    selected: Vec<SpendableUtxo>,
    target_amount: u64,
    fee_per_kb: u64,
) -> Result<CoinSelection, UtxoError> {
    let total_input_value: u64 = selected
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.entry.output.value));
    let fee_two_out = compute_fee_for_size(estimate_tx_size_bytes(selected.len(), 2), fee_per_kb);

    if total_input_value >= target_amount.saturating_add(fee_two_out) {
        let raw_change = total_input_value - target_amount - fee_two_out;
        if raw_change >= DUST_THRESHOLD {
            return Ok(CoinSelection {
                selected,
                total_input_value,
                fee: fee_two_out,
                change_value: raw_change,
            });
        }
        // Absorb dust change into fee so no unspendable dust output is created.
        return Ok(CoinSelection {
            selected,
            total_input_value,
            fee: total_input_value - target_amount,
            change_value: 0,
        });
    }

    let fee_one_out = compute_fee_for_size(estimate_tx_size_bytes(selected.len(), 1), fee_per_kb);
    if total_input_value >= target_amount.saturating_add(fee_one_out) {
        return Ok(CoinSelection {
            selected,
            total_input_value,
            fee: total_input_value - target_amount,
            change_value: 0,
        });
    }

    Err(UtxoError::InsufficientFunds {
        required: target_amount.saturating_add(fee_one_out),
        available: total_input_value,
    })
}

