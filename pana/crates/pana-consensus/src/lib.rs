use pana_config::ChainParams;
use pana_primitives::{Block, BlockHeader, Hash256, MAX_MONEY, U256};
use pana_transaction::{validate_transaction_contextual, validate_transaction_stateless, TxError};
use pana_utxo::{BlockUndo, OverlayUtxoView, UtxoError, UtxoView};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("invalid block version: {0}")]
    InvalidVersion(u32),

    #[error("proof of work target not satisfied")]
    InvalidProofOfWork,

    #[error("unexpected difficulty bits: expected 0x{expected:08x}, got 0x{actual:08x}")]
    IncorrectDifficultyBits { expected: u32, actual: u32 },

    #[error("block timestamp {timestamp} must be greater than median time past {mtp}")]
    TimestampTooOld { timestamp: u64, mtp: u64 },

    #[error("block timestamp {timestamp} exceeds max future limit {max_allowed}")]
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },

    #[error("block contains no transactions")]
    EmptyBlock,

    #[error("block serialized size {size} exceeds limit {max_size}")]
    BlockTooLarge { size: usize, max_size: usize },

    #[error("first transaction in block is not coinbase")]
    MissingCoinbase,

    #[error("multiple coinbase transactions in block")]
    MultipleCoinbase,

    #[error("coinbase transaction missing valid height commitment for height {0}")]
    InvalidCoinbaseHeightCommitment(u64),

    #[error("merkle root mismatch")]
    InvalidMerkleRoot,

    #[error("duplicate merkle tree mutation detected (CVE-2012-2459)")]
    MutatedMerkleTree,

    #[error("duplicate transaction id in block: {0}")]
    DuplicateTransaction(Hash256),

    #[error("coinbase output value {claimed} exceeds allowed subsidy + fees {allowed}")]
    ExcessiveBlockReward { claimed: u64, allowed: u64 },

    #[error("transaction validation error: {0}")]
    Transaction(#[from] TxError),

    #[error("UTXO error: {0}")]
    Utxo(#[from] UtxoError),

    #[error("primitive error: {0}")]
    Primitive(#[from] pana_primitives::PrimitiveError),
}

/// Summary produced after validating a block against a UTXO view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBlock {
    pub block_hash: Hash256,
    pub height: u64,
    pub subsidy: u64,
    pub total_fees: u64,
    pub block_work: U256,
    pub undo: BlockUndo,
}

/// Computes the deterministic block subsidy at `height` using integer right-shift halving.
///
/// Matches Bitcoin's integer rule: `initial_subsidy >> (height / halving_interval)`.
/// Once `halvings >= 64` or the right-shifted value reaches `0`, returns `0`.
pub fn block_subsidy(height: u64, params: &ChainParams) -> u64 {
    let halvings = height / params.halving_interval;
    if halvings >= 64 {
        return 0;
    }
    params.initial_subsidy >> halvings
}

/// Computes the exact cumulative subsidy issued from genesis (`height 0`) through `height` inclusive.
/// Guaranteed by integer halving math to never exceed `params.max_supply` (21,000,000 PANA).
pub fn total_issued_subsidy_through(height: u64, params: &ChainParams) -> u64 {
    let interval = params.halving_interval;
    let mut remaining_blocks = height.saturating_add(1);
    let mut era = 0u64;
    let mut total = 0u64;

    while remaining_blocks > 0 && era < 64 {
        let subsidy = params.initial_subsidy >> era;
        if subsidy == 0 {
            break;
        }
        let blocks_in_era = remaining_blocks.min(interval);
        total = total.saturating_add(blocks_in_era.saturating_mul(subsidy));
        remaining_blocks -= blocks_in_era;
        era += 1;
    }

    total.min(MAX_MONEY)
}

/// Encodes the canonical BIP-34-inspired coinbase height commitment tag.
pub fn encode_coinbase_tag(height: u64, extra: &[u8]) -> Vec<u8> {
    let mut out = format!("height:{height}|").into_bytes();
    let max_extra = 100usize.saturating_sub(out.len());
    let copy_len = extra.len().min(max_extra);
    out.extend_from_slice(&extra[..copy_len]);
    out
}

/// Validates that a coinbase signature payload commits to `height`.
pub fn verify_coinbase_height_commitment(signature: &[u8], height: u64) -> bool {
    let prefix = format!("height:{height}|");
    let exact = format!("height:{height}");
    signature.starts_with(prefix.as_bytes()) || signature == exact.as_bytes()
}

/// Computes the Median Time Past (MTP) of up to the last 11 ancestor timestamps.
pub fn median_time_past(recent_timestamps: &[u64]) -> u64 {
    if recent_timestamps.is_empty() {
        return 0;
    }
    let start = recent_timestamps.len().saturating_sub(11);
    let mut window: Vec<u64> = recent_timestamps[start..].to_vec();
    window.sort_unstable();
    window[window.len() / 2]
}

/// Computes the expected compact difficulty `bits` for block at `next_height = tip_height + 1`.
///
/// `period_start_timestamp` is the timestamp of the block at height `next_height - difficulty_adjustment_interval`.
pub fn next_work_required(
    tip_height: u64,
    tip_bits: u32,
    tip_timestamp: u64,
    period_start_timestamp: u64,
    new_block_timestamp: u64,
    params: &ChainParams,
) -> Result<u32, ConsensusError> {
    let next_height = tip_height.saturating_add(1);
    if params.no_retargeting {
        return Ok(params.pow_limit_bits);
    }

    if !next_height.is_multiple_of(params.difficulty_adjustment_interval) {
        if params.allow_min_difficulty_blocks
            && new_block_timestamp
                > tip_timestamp.saturating_add(params.target_block_spacing_secs.saturating_mul(2))
        {
            return Ok(params.pow_limit_bits);
        }
        return Ok(tip_bits);
    }

    let target_timespan = params
        .difficulty_adjustment_interval
        .saturating_mul(params.target_block_spacing_secs);
    let min_timespan = (target_timespan / 4).max(1);
    let max_timespan = target_timespan.saturating_mul(4);

    let raw_actual = tip_timestamp.saturating_sub(period_start_timestamp);
    let clamped_actual = raw_actual.clamp(min_timespan, max_timespan);

    let old_target = U256::from_compact_bits(tip_bits)?;
    let pow_limit = U256::from_compact_bits(params.pow_limit_bits)?;

    let mut new_target = old_target.mul_div_u64(clamped_actual, target_timespan);
    if new_target > pow_limit {
        new_target = pow_limit;
    }
    if new_target.is_zero() {
        new_target = U256::ONE;
    }
    Ok(new_target.to_compact_bits())
}

/// Validates block header consensus rules (version, difficulty bits, PoW, and timestamp bounds).
pub fn validate_block_header(
    header: &BlockHeader,
    expected_bits: u32,
    mtp: u64,
    current_network_time: u64,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    if header.version == 0 {
        return Err(ConsensusError::InvalidVersion(header.version));
    }
    if header.bits != expected_bits {
        return Err(ConsensusError::IncorrectDifficultyBits {
            expected: expected_bits,
            actual: header.bits,
        });
    }
    if !header.meets_pow()? {
        return Err(ConsensusError::InvalidProofOfWork);
    }
    if header.timestamp <= mtp {
        return Err(ConsensusError::TimestampTooOld {
            timestamp: header.timestamp,
            mtp,
        });
    }
    let max_allowed = current_network_time.saturating_add(params.max_future_block_time_secs);
    if header.timestamp > max_allowed {
        return Err(ConsensusError::TimestampTooFarInFuture {
            timestamp: header.timestamp,
            max_allowed,
        });
    }
    Ok(())
}

/// Validates a full block's structure, Merkle root, transactions, fees, coinbase subsidy,
/// and computes the `BlockUndo` record against `utxo_view` without mutating `utxo_view`.
pub fn validate_block_against_utxo(
    block: &Block,
    height: u64,
    expected_bits: u32,
    mtp: u64,
    current_network_time: u64,
    params: &ChainParams,
    utxo_view: &dyn UtxoView,
) -> Result<ValidatedBlock, ConsensusError> {
    validate_block_header(
        &block.header,
        expected_bits,
        mtp,
        current_network_time,
        params,
    )?;

    if block.transactions.is_empty() {
        return Err(ConsensusError::EmptyBlock);
    }
    let block_size = block.serialized_size();
    if block_size > params.max_block_size_bytes {
        return Err(ConsensusError::BlockTooLarge {
            size: block_size,
            max_size: params.max_block_size_bytes,
        });
    }

    if !block.transactions[0].is_coinbase() {
        return Err(ConsensusError::MissingCoinbase);
    }
    if !verify_coinbase_height_commitment(&block.transactions[0].inputs[0].signature, height) {
        return Err(ConsensusError::InvalidCoinbaseHeightCommitment(height));
    }
    validate_transaction_stateless(&block.transactions[0])?;

    let mut seen_txids = HashSet::with_capacity(block.transactions.len());
    seen_txids.insert(block.transactions[0].txid());

    for tx in block.transactions.iter().skip(1) {
        if tx.is_coinbase() {
            return Err(ConsensusError::MultipleCoinbase);
        }
        let txid = tx.txid();
        if !seen_txids.insert(txid) {
            return Err(ConsensusError::DuplicateTransaction(txid));
        }
    }

    let (merkle_root, mutated) = block.compute_merkle_root()?;
    if mutated {
        return Err(ConsensusError::MutatedMerkleTree);
    }
    if merkle_root != block.header.merkle_root {
        return Err(ConsensusError::InvalidMerkleRoot);
    }

    let mut overlay = OverlayUtxoView::new(utxo_view);
    let mut undo = BlockUndo::default();
    let mut total_fees = 0u64;

    // Apply coinbase outputs first? No: coinbase cannot be spent in the same block anyway
    // (coinbase_maturity >= 1 or 2+), and applying non-coinbase txs against overlay prevents
    // intra-block double-spends while allowing intra-block chained non-coinbase txs.
    for tx in block.transactions.iter().skip(1) {
        let fee = validate_transaction_contextual(
            tx,
            params.network.magic(),
            &overlay,
            height,
            block.header.timestamp,
            params.coinbase_maturity,
        )?;
        total_fees = total_fees
            .checked_add(fee)
            .ok_or(ConsensusError::ExcessiveBlockReward {
                claimed: u64::MAX,
                allowed: MAX_MONEY,
            })?;

        let spent = overlay.apply_transaction(tx, height)?;
        undo.spent.extend(spent);
        let txid = tx.txid();
        for vout in 0..tx.outputs.len() {
            undo.created.push(pana_primitives::OutPoint {
                txid,
                vout: vout as u32,
            });
        }
    }

    // Apply coinbase outputs into undo.created tracking as well.
    let cb_tx = &block.transactions[0];
    let cb_txid = cb_tx.txid();
    for vout in 0..cb_tx.outputs.len() {
        undo.created.push(pana_primitives::OutPoint {
            txid: cb_txid,
            vout: vout as u32,
        });
    }

    let subsidy = block_subsidy(height, params);
    let allowed_reward = subsidy.saturating_add(total_fees).min(MAX_MONEY);
    let claimed_reward = cb_tx.total_output_value()?;
    if claimed_reward > allowed_reward {
        return Err(ConsensusError::ExcessiveBlockReward {
            claimed: claimed_reward,
            allowed: allowed_reward,
        });
    }

    let block_work = block.header.work()?;
    Ok(ValidatedBlock {
        block_hash: block.block_hash(),
        height,
        subsidy,
        total_fees,
        block_work,
        undo,
    })
}

