use pana_blockchain::{Blockchain, BlockchainError};
use pana_consensus::{block_subsidy, encode_coinbase_tag};
use pana_crypto::Address;
use pana_primitives::{
    compute_merkle_root, Block, BlockHeader, Hash256, OutPoint, Transaction, TxInput, TxOutput,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MiningError {
    #[error("blockchain error: {0}")]
    Blockchain(#[from] BlockchainError),
    #[error("invalid miner address: {0}")]
    InvalidAddress(String),
    #[error("merkle root error: {0}")]
    Primitive(#[from] pana_primitives::PrimitiveError),
}

/// External miner / `getblocktemplate` payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockTemplate {
    pub version: u32,
    pub height: u64,
    pub prev_block_hash: Hash256,
    pub bits: u32,
    pub timestamp: u64,
    pub median_time_past: u64,
    pub subsidy: u64,
    pub total_fees: u64,
    pub merkle_root: Hash256,
    pub transactions: Vec<Transaction>,
}

/// Statistics produced by a CPU mining run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningStats {
    pub block_hash: Hash256,
    pub height: u64,
    pub nonce: u64,
    pub hashes_computed: u64,
    pub elapsed_ms: u64,
    pub hashrate_hps: u64,
}

/// Constructs a consensus-valid block template extending the current active tip.
pub fn create_block_template(
    chain: &Blockchain,
    miner_address: &str,
    extra_tag: &[u8],
    now: u64,
) -> Result<BlockTemplate, MiningError> {
    let addr = Address::parse(miner_address, &chain.params().network)
        .map_err(|e| MiningError::InvalidAddress(e.to_string()))?;
    create_block_template_for_pubkey_hash(chain, addr.pubkey_hash(), extra_tag, now)
}

/// Constructs a block template paying the coinbase reward to `miner_pubkey_hash`.
pub fn create_block_template_for_pubkey_hash(
    chain: &Blockchain,
    miner_pubkey_hash: [u8; 20],
    extra_tag: &[u8],
    now: u64,
) -> Result<BlockTemplate, MiningError> {
    let (prev_hash, tip_height, _) = chain.tip()?;
    let next_height = tip_height.saturating_add(1);
    let mtp = chain.median_time_past_at(&prev_hash)?;
    let timestamp = now.max(mtp.saturating_add(1));
    let bits = chain.expected_bits_for_child(&prev_hash, tip_height, timestamp)?;

    let max_tx_bytes = chain.params().max_block_size_bytes.saturating_sub(4_096);
    let mempool_txs = chain.select_mempool_txs(max_tx_bytes);

    let mut total_fees = 0u64;
    for tx in &mempool_txs {
        // Compute exact fee from stored UTXOs
        let mut tx_in = 0u64;
        let mut valid = true;
        for inp in &tx.inputs {
            if let Some(entry) = chain.get_utxo(&inp.prev_out) {
                tx_in = tx_in.saturating_add(entry.output.value);
            } else {
                valid = false;
                break;
            }
        }
        if valid {
            let tx_out = tx.total_output_value().unwrap_or(u64::MAX);
            total_fees = total_fees.saturating_add(tx_in.saturating_sub(tx_out));
        }
    }

    let subsidy = block_subsidy(next_height, chain.params());
    let reward = subsidy.saturating_add(total_fees);

    let coinbase = Transaction {
        version: Transaction::CURRENT_VERSION,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: encode_coinbase_tag(next_height, extra_tag),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: reward,
            pubkey_hash: miner_pubkey_hash,
        }],
        lock_time: 0,
    };

    let mut transactions = Vec::with_capacity(1 + mempool_txs.len());
    transactions.push(coinbase);
    transactions.extend(mempool_txs);

    let txids: Vec<Hash256> = transactions.iter().map(Transaction::txid).collect();
    let (merkle_root, _) = compute_merkle_root(&txids)?;

    Ok(BlockTemplate {
        version: BlockHeader::CURRENT_VERSION,
        height: next_height,
        prev_block_hash: prev_hash,
        bits,
        timestamp,
        median_time_past: mtp,
        subsidy,
        total_fees,
        merkle_root,
        transactions,
    })
}

/// Searches for a valid Proof-of-Work nonce on `template`, stopping early if `stop_flag` is set.
pub fn solve_block_template(
    template: BlockTemplate,
    stop_flag: &AtomicBool,
    max_iterations: Option<u64>,
) -> Option<(Block, MiningStats)> {
    let mut header = BlockHeader {
        version: template.version,
        prev_block_hash: template.prev_block_hash,
        merkle_root: template.merkle_root,
        timestamp: template.timestamp,
        bits: template.bits,
        nonce: 0,
    };

    let target = header.target().ok()?;
    let start = Instant::now();
    let mut hashes = 0u64;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            return None;
        }
        if let Some(limit) = max_iterations {
            if hashes >= limit {
                return None;
            }
        }
        hashes += 1;
        if header.block_hash().to_u256_le() <= target {
            let elapsed_ms = start.elapsed().as_millis() as u64;
            let hashrate_hps = hashes
                .saturating_mul(1_000)
                .checked_div(elapsed_ms)
                .unwrap_or_else(|| hashes.saturating_mul(1_000));
            let block = Block {
                header,
                transactions: template.transactions,
            };
            let stats = MiningStats {
                block_hash: block.block_hash(),
                height: template.height,
                nonce: header.nonce,
                hashes_computed: hashes,
                elapsed_ms,
                hashrate_hps,
            };
            return Some((block, stats));
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
}

/// Mines a single block directly onto `chain` for `miner_address` (used in CPU mining and tests).
pub fn mine_one_block(
    chain: &Blockchain,
    miner_address: &str,
    extra_tag: &[u8],
    now: u64,
) -> Result<(Block, MiningStats), MiningError> {
    let template = create_block_template(chain, miner_address, extra_tag, now)?;
    let stop = AtomicBool::new(false);
    let (block, stats) = solve_block_template(template, &stop, None)
        .ok_or_else(|| MiningError::InvalidAddress("mining aborted".into()))?;
    chain.process_block(block.clone(), now)?;
    Ok((block, stats))
}
