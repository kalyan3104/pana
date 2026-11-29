use pana_config::{ChainParams, NodeConfig};
use pana_consensus::{
    block_subsidy, median_time_past, next_work_required, total_issued_subsidy_through,
    validate_block_against_utxo, validate_block_header, ConsensusError,
};
use pana_mempool::{Mempool, MempoolEntry, MempoolError};
use pana_observability::{EventSeverity, Observability, SecurityEventKind};
use pana_primitives::{Block, BlockHeader, Hash256, OutPoint, Transaction, MAX_MONEY, U256};
use pana_storage::{
    ChainStore, StorageError, StorageIntegrityReport, StoredBlockMeta, TxIndexEntry,
};
use pana_utxo::{SpendableUtxo, UtxoEntry, UtxoView};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const MAX_ORPHAN_BLOCKS: usize = 256;

#[derive(Debug, Error)]
pub enum BlockchainError {
    #[error("config error: {0}")]
    Config(#[from] pana_config::ConfigError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("mempool error: {0}")]
    Mempool(#[from] MempoolError),
    #[error("primitive error: {0}")]
    Primitive(#[from] pana_primitives::PrimitiveError),
    #[error("block not found: {0}")]
    NotFound(String),
}

/// Result of submitting a block to `Blockchain::process_block`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockAcceptOutcome {
    AcceptedTip {
        hash: Hash256,
        height: u64,
        chainwork: U256,
    },
    Reorganized {
        old_tip: Hash256,
        new_tip: Hash256,
        new_height: u64,
        reorg_depth: u64,
    },
    SideChain {
        hash: Hash256,
        height: u64,
        chainwork: U256,
    },
    Orphan {
        hash: Hash256,
        missing_parent: Hash256,
    },
    Duplicate(Hash256),
}

/// Summary snapshot of the blockchain state (safe for RPC, REST API, Explorer, and AI read-only queries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSummary {
    pub network: String,
    pub best_block_hash: Hash256,
    pub height: u64,
    pub chainwork: U256,
    pub current_bits: u32,
    pub current_subsidy: u64,
    pub total_issued_supply: u64,
    pub remaining_issuance: u64,
    pub max_supply: u64,
    pub mempool_tx_count: usize,
    pub mempool_bytes: usize,
    pub mempool_total_fees: u64,
    pub utxo_count: usize,
    pub total_utxo_supply: u64,
    pub estimated_hashrate_hps: u64,
    pub halving_interval: u64,
    pub blocks_until_next_halving: u64,
}

#[derive(Default)]
struct OrphanPool {
    by_hash: HashMap<Hash256, Block>,
    by_parent: HashMap<Hash256, Vec<Hash256>>,
    order: VecDeque<Hash256>,
}

impl OrphanPool {
    fn insert(&mut self, block: Block) -> bool {
        let hash = block.block_hash();
        if self.by_hash.contains_key(&hash) {
            return false;
        }
        if self.by_hash.len() >= MAX_ORPHAN_BLOCKS {
            if let Some(evict) = self.order.pop_front() {
                if let Some(old) = self.by_hash.remove(&evict) {
                    if let Some(list) = self.by_parent.get_mut(&old.header.prev_block_hash) {
                        list.retain(|h| *h != evict);
                        if list.is_empty() {
                            self.by_parent.remove(&old.header.prev_block_hash);
                        }
                    }
                }
            }
        }
        let parent = block.header.prev_block_hash;
        self.by_hash.insert(hash, block);
        self.by_parent.entry(parent).or_default().push(hash);
        self.order.push_back(hash);
        true
    }

    fn take_children(&mut self, parent: &Hash256) -> Vec<Block> {
        let hashes = self.by_parent.remove(parent).unwrap_or_default();
        let mut children = Vec::with_capacity(hashes.len());
        for h in hashes {
            if let Some(b) = self.by_hash.remove(&h) {
                children.push(b);
            }
        }
        children
    }

    fn len(&self) -> usize {
        self.by_hash.len()
    }
}

/// Core PANA blockchain engine coordinating consensus validation, ACID storage, reorgs, and mempool.
pub struct Blockchain {
    params: ChainParams,
    store: ChainStore,
    mempool: RwLock<Mempool>,
    orphans: Mutex<OrphanPool>,
    write_lock: Mutex<()>,
    obs: Arc<Observability>,
}

impl Blockchain {
    /// Opens or initializes a `Blockchain` from `NodeConfig`.
    pub fn open(config: &NodeConfig, obs: Arc<Observability>) -> Result<Self, BlockchainError> {
        let params = config.chain_params()?;
        let store = ChainStore::open(&config.data_dir, &params)?;
        let (_, tip_height, _) = store.tip()?;
        let (utxo_count, _) = store.utxo_stats()?;

        obs.block_height.set(tip_height as i64);
        obs.utxo_count.set(utxo_count as i64);

        Ok(Self {
            params,
            store,
            mempool: RwLock::new(Mempool::default()),
            orphans: Mutex::new(OrphanPool::default()),
            write_lock: Mutex::new(()),
            obs,
        })
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn store(&self) -> &ChainStore {
        &self.store
    }

    pub fn obs(&self) -> &Arc<Observability> {
        &self.obs
    }

    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn tip(&self) -> Result<(Hash256, u64, U256), BlockchainError> {
        Ok(self.store.tip()?)
    }

    /// Computes expected compact `bits` for a child block extending `parent_hash` at `parent_height`.
    pub fn expected_bits_for_child(
        &self,
        parent_hash: &Hash256,
        parent_height: u64,
        new_block_timestamp: u64,
    ) -> Result<u32, BlockchainError> {
        let parent_hdr = self
            .store
            .get_header(parent_hash)?
            .ok_or_else(|| BlockchainError::NotFound(format!("parent header {parent_hash}")))?;

        let next_height = parent_height.saturating_add(1);
        let interval = self.params.difficulty_adjustment_interval;
        let period_start_ts = if !self.params.no_retargeting && next_height.is_multiple_of(interval)
        {
            let start_height = next_height - interval;
            // Walk back `interval - 1` steps from parent_hash along this branch.
            let mut cur_hash = *parent_hash;
            let mut cur_h = parent_height;
            while cur_h > start_height {
                let h = self
                    .store
                    .get_header(&cur_hash)?
                    .ok_or_else(|| BlockchainError::NotFound(format!("header {cur_hash}")))?;
                cur_hash = h.prev_block_hash;
                cur_h -= 1;
            }
            self.store
                .get_header(&cur_hash)?
                .ok_or_else(|| BlockchainError::NotFound(format!("header {cur_hash}")))?
                .timestamp
        } else {
            parent_hdr.timestamp
        };

        Ok(next_work_required(
            parent_height,
            parent_hdr.bits,
            parent_hdr.timestamp,
            period_start_ts,
            new_block_timestamp,
            &self.params,
        )?)
    }

    /// Computes Median Time Past (MTP) over up to 11 ancestors ending at `parent_hash`.
    pub fn median_time_past_at(&self, parent_hash: &Hash256) -> Result<u64, BlockchainError> {
        let mut timestamps = Vec::with_capacity(11);
        let mut cur = *parent_hash;
        for _ in 0..11 {
            if cur == Hash256::ZERO {
                break;
            }
            if let Some(hdr) = self.store.get_header(&cur)? {
                timestamps.push(hdr.timestamp);
                cur = hdr.prev_block_hash;
            } else {
                break;
            }
        }
        timestamps.reverse();
        Ok(median_time_past(&timestamps))
    }

    /// Processes a newly received or mined block, handling tip extension, side chains,
    /// full atomic chain reorganizations, and orphan buffering.
    pub fn process_block(
        &self,
        block: Block,
        now: u64,
    ) -> Result<BlockAcceptOutcome, BlockchainError> {
        let _guard = self.write_lock.lock();
        let outcome = self.process_block_locked(block.clone(), now)?;

        // If this block was connected or triggered a reorg, resolve any orphan children.
        if matches!(
            outcome,
            BlockAcceptOutcome::AcceptedTip { .. } | BlockAcceptOutcome::Reorganized { .. }
        ) {
            let mut queue = VecDeque::new();
            queue.push_back(block.block_hash());
            while let Some(parent_hash) = queue.pop_front() {
                let children = self.orphans.lock().take_children(&parent_hash);
                for child in children {
                    let ch = child.block_hash();
                    if let Ok(res) = self.process_block_locked(child, now) {
                        if matches!(
                            res,
                            BlockAcceptOutcome::AcceptedTip { .. }
                                | BlockAcceptOutcome::Reorganized { .. }
                        ) {
                            queue.push_back(ch);
                        }
                    }
                }
            }
        }

        Ok(outcome)
    }

    fn process_block_locked(
        &self,
        block: Block,
        now: u64,
    ) -> Result<BlockAcceptOutcome, BlockchainError> {
        let hash = block.block_hash();
        if self.store.get_block_meta(&hash)?.is_some() {
            return Ok(BlockAcceptOutcome::Duplicate(hash));
        }

        let parent_hash = block.header.prev_block_hash;
        let Some(parent_meta) = self.store.get_block_meta(&parent_hash)? else {
            let mut orphans = self.orphans.lock();
            orphans.insert(block);
            let orphan_count = orphans.len();
            if orphan_count >= 200 {
                self.obs.record_event(
                    SecurityEventKind::OrphanStormWarning,
                    EventSeverity::Medium,
                    "blockchain",
                    format!("Orphan pool reached {orphan_count} blocks"),
                    serde_json::json!({ "orphan_count": orphan_count, "block_hash": hash.to_string() }),
                );
            }
            return Ok(BlockAcceptOutcome::Orphan {
                hash,
                missing_parent: parent_hash,
            });
        };

        let height = parent_meta.height.saturating_add(1);
        let expected_bits =
            self.expected_bits_for_child(&parent_hash, parent_meta.height, block.header.timestamp)?;
        let mtp = self.median_time_past_at(&parent_hash)?;

        if let Err(e) = validate_block_header(&block.header, expected_bits, mtp, now, &self.params)
        {
            self.obs.blocks_rejected.inc();
            self.obs.record_event(
                SecurityEventKind::InvalidBlockRejected,
                EventSeverity::High,
                "consensus",
                format!("Rejected block header {hash} at height {height}: {e}"),
                serde_json::json!({ "hash": hash.to_string(), "height": height, "error": e.to_string() }),
            );
            return Err(BlockchainError::Consensus(e));
        }

        let block_work = block.header.work()?;
        let new_chainwork = parent_meta.chainwork.saturating_add(block_work);
        let (tip_hash, tip_height, tip_work) = self.store.tip()?;

        // Fast path: extends active tip
        if parent_hash == tip_hash {
            let validated = match validate_block_against_utxo(
                &block,
                height,
                expected_bits,
                mtp,
                now,
                &self.params,
                &self.store,
            ) {
                Ok(v) => v,
                Err(e) => {
                    self.record_block_rejection(hash, height, &e);
                    return Err(BlockchainError::Consensus(e));
                }
            };

            self.store.commit_active_block(
                &block,
                height,
                new_chainwork,
                validated.subsidy,
                validated.total_fees,
                &validated.undo,
            )?;
            {
                let mut mp = self.mempool.write();
                mp.remove_confirmed_block(&block);
                self.obs.mempool_txs.set(mp.len() as i64);
            }
            self.obs.blocks_accepted.inc();
            self.obs.block_height.set(height as i64);
            if let Ok((utxo_count, _)) = self.store.utxo_stats() {
                self.obs.utxo_count.set(utxo_count as i64);
            }

            return Ok(BlockAcceptOutcome::AcceptedTip {
                hash,
                height,
                chainwork: new_chainwork,
            });
        }

        // Side chain with <= cumulative work
        if new_chainwork <= tip_work {
            let side_meta = StoredBlockMeta {
                height,
                chainwork: new_chainwork,
                total_fees: 0,
                subsidy: block_subsidy(height, &self.params),
                tx_count: block.transactions.len() as u32,
                on_main_chain: false,
                pruned: false,
            };
            self.store.store_side_block(&block, &side_meta)?;
            return Ok(BlockAcceptOutcome::SideChain {
                hash,
                height,
                chainwork: new_chainwork,
            });
        }

        // Reorganization: new branch has strictly greater cumulative work
        let side_meta = StoredBlockMeta {
            height,
            chainwork: new_chainwork,
            total_fees: 0,
            subsidy: block_subsidy(height, &self.params),
            tx_count: block.transactions.len() as u32,
            on_main_chain: false,
            pruned: false,
        };
        self.store.store_side_block(&block, &side_meta)?;

        // Collect new branch blocks back until we hit a block already on the main chain (LCA)
        let mut new_branch_rev: Vec<(Block, u64)> = vec![(block, height)];
        let mut cur_parent = parent_hash;
        let mut cur_height = parent_meta.height;
        let lca_height = loop {
            let meta = self
                .store
                .get_block_meta(&cur_parent)?
                .ok_or_else(|| BlockchainError::NotFound(format!("fork meta {cur_parent}")))?;
            if meta.on_main_chain {
                break meta.height;
            }
            let b = self
                .store
                .get_block(&cur_parent)?
                .ok_or_else(|| BlockchainError::NotFound(format!("fork block {cur_parent}")))?;
            cur_parent = b.header.prev_block_hash;
            new_branch_rev.push((b, cur_height));
            cur_height = cur_height.saturating_sub(1);
        };
        new_branch_rev.reverse();

        // Disconnect current main chain back down to LCA
        let disconnect_count = tip_height.saturating_sub(lca_height);
        let mut disconnected_blocks = Vec::with_capacity(disconnect_count as usize);
        for _ in 0..disconnect_count {
            disconnected_blocks.push(self.store.disconnect_tip_block()?);
        }
        disconnected_blocks.reverse(); // Ascending height order for rollback if needed

        // Validate and connect each block on the new winning branch
        let mut connected_on_new = 0usize;
        let mut running_work = self.store.tip()?.2;
        for (branch_block, branch_h) in &new_branch_rev {
            let b_hash = branch_block.block_hash();
            let exp_bits = self.expected_bits_for_child(
                &branch_block.header.prev_block_hash,
                branch_h - 1,
                branch_block.header.timestamp,
            )?;
            let b_mtp = self.median_time_past_at(&branch_block.header.prev_block_hash)?;
            match validate_block_against_utxo(
                branch_block,
                *branch_h,
                exp_bits,
                b_mtp,
                now,
                &self.params,
                &self.store,
            ) {
                Ok(validated) => {
                    running_work = running_work.saturating_add(validated.block_work);
                    self.store.commit_active_block(
                        branch_block,
                        *branch_h,
                        running_work,
                        validated.subsidy,
                        validated.total_fees,
                        &validated.undo,
                    )?;
                    connected_on_new += 1;
                }
                Err(e) => {
                    // Roll back partial new branch and restore original chain!
                    for _ in 0..connected_on_new {
                        let _ = self.store.disconnect_tip_block();
                    }
                    let mut restore_work = self.store.tip()?.2;
                    for (idx, old_b) in disconnected_blocks.iter().enumerate() {
                        let old_h = lca_height + 1 + idx as u64;
                        let old_exp = self.expected_bits_for_child(
                            &old_b.header.prev_block_hash,
                            old_h - 1,
                            old_b.header.timestamp,
                        )?;
                        let old_mtp = self.median_time_past_at(&old_b.header.prev_block_hash)?;
                        if let Ok(v) = validate_block_against_utxo(
                            old_b,
                            old_h,
                            old_exp,
                            old_mtp,
                            now,
                            &self.params,
                            &self.store,
                        ) {
                            restore_work = restore_work.saturating_add(v.block_work);
                            let _ = self.store.commit_active_block(
                                old_b,
                                old_h,
                                restore_work,
                                v.subsidy,
                                v.total_fees,
                                &v.undo,
                            );
                        }
                    }
                    self.record_block_rejection(b_hash, *branch_h, &e);
                    return Err(BlockchainError::Consensus(e));
                }
            }
        }

        // Update mempool: re-add non-coinbase txs from disconnected branch, then remove confirmed txs
        {
            let mut mp = self.mempool.write();
            for (branch_block, _) in &new_branch_rev {
                mp.remove_confirmed_block(branch_block);
            }
            for old_b in &disconnected_blocks {
                for tx in old_b.transactions.iter().skip(1) {
                    let _ =
                        mp.add_transaction(tx.clone(), &self.params, &self.store, height, now, now);
                }
            }
            self.obs.mempool_txs.set(mp.len() as i64);
        }

        self.obs.blocks_accepted.inc();
        self.obs.reorgs_total.inc();
        self.obs.block_height.set(height as i64);
        if let Ok((utxo_count, _)) = self.store.utxo_stats() {
            self.obs.utxo_count.set(utxo_count as i64);
        }

        self.obs.record_event(
            SecurityEventKind::ChainReorg,
            if disconnect_count >= 3 {
                EventSeverity::High
            } else {
                EventSeverity::Info
            },
            "blockchain",
            format!("Chain reorganization of depth {disconnect_count}: {tip_hash} -> {hash} (height {height})"),
            serde_json::json!({
                "old_tip": tip_hash.to_string(),
                "new_tip": hash.to_string(),
                "new_height": height,
                "reorg_depth": disconnect_count,
            }),
        );

        Ok(BlockAcceptOutcome::Reorganized {
            old_tip: tip_hash,
            new_tip: hash,
            new_height: height,
            reorg_depth: disconnect_count,
        })
    }

    fn record_block_rejection(&self, hash: Hash256, height: u64, err: &ConsensusError) {
        self.obs.blocks_rejected.inc();
        let kind = if matches!(err, ConsensusError::ExcessiveBlockReward { .. }) {
            SecurityEventKind::ExcessiveRewardAttempt
        } else {
            SecurityEventKind::InvalidBlockRejected
        };
        self.obs.record_event(
            kind,
            EventSeverity::High,
            "consensus",
            format!("Rejected block {hash} at height {height}: {err}"),
            serde_json::json!({ "hash": hash.to_string(), "height": height, "error": err.to_string() }),
        );
    }

    /// Validates and submits a transaction to the mempool.
    pub fn submit_transaction(
        &self,
        tx: Transaction,
        now: u64,
    ) -> Result<MempoolEntry, BlockchainError> {
        let (tip_hash, tip_height, _) = self.store.tip()?;
        let tip_ts = self
            .store
            .get_header(&tip_hash)?
            .map(|h| h.timestamp)
            .unwrap_or(now);

        let mut mp = self.mempool.write();
        match mp.add_transaction(
            tx.clone(),
            &self.params,
            &self.store,
            tip_height,
            tip_ts,
            now,
        ) {
            Ok(entry) => {
                self.obs.txs_accepted.inc();
                self.obs.mempool_txs.set(mp.len() as i64);
                Ok(entry)
            }
            Err(e) => {
                self.obs.txs_rejected.inc();
                match &e {
                    MempoolError::DoubleSpendConflict {
                        outpoint,
                        conflict_txid,
                    } => {
                        self.obs.double_spend_attempts.inc();
                        self.obs.record_event(
                            SecurityEventKind::DoubleSpendAttempt,
                            EventSeverity::High,
                            "mempool",
                            format!(
                                "Double-spend rejected on {}:{} (conflicts with {})",
                                outpoint.txid, outpoint.vout, conflict_txid
                            ),
                            serde_json::json!({
                                "txid": tx.txid().to_string(),
                                "outpoint_txid": outpoint.txid.to_string(),
                                "outpoint_vout": outpoint.vout,
                                "conflict_txid": conflict_txid.to_string(),
                            }),
                        );
                    }
                    other => {
                        self.obs.record_event(
                            SecurityEventKind::InvalidTransactionRejected,
                            EventSeverity::Low,
                            "mempool",
                            format!("Transaction {} rejected: {other}", tx.txid()),
                            serde_json::json!({
                                "txid": tx.txid().to_string(),
                                "error": other.to_string(),
                            }),
                        );
                    }
                }
                Err(BlockchainError::Mempool(e))
            }
        }
    }

    /// Selects prioritized mempool transactions for a block template.
    pub fn select_mempool_txs(&self, max_bytes: usize) -> Vec<Transaction> {
        self.mempool.read().select_for_block(max_bytes)
    }

    pub fn mempool_entries(&self) -> Vec<MempoolEntry> {
        self.mempool.read().list_entries()
    }

    pub fn get_mempool_tx(&self, txid: &Hash256) -> Option<MempoolEntry> {
        self.mempool.read().get(txid).cloned()
    }

    pub fn is_spent_in_mempool(&self, outpoint: &OutPoint) -> bool {
        self.mempool.read().is_outpoint_spent(outpoint)
    }

    pub fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, BlockchainError> {
        Ok(self.store.get_block(hash)?)
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, BlockchainError> {
        Ok(self.store.get_block_by_height(height)?)
    }

    pub fn get_header(&self, hash: &Hash256) -> Result<Option<BlockHeader>, BlockchainError> {
        Ok(self.store.get_header(hash)?)
    }

    pub fn get_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, BlockchainError> {
        Ok(self.store.get_hash_by_height(height)?)
    }

    pub fn get_block_meta(
        &self,
        hash: &Hash256,
    ) -> Result<Option<StoredBlockMeta>, BlockchainError> {
        Ok(self.store.get_block_meta(hash)?)
    }

    pub fn get_tx(&self, txid: &Hash256) -> Result<Option<TxIndexEntry>, BlockchainError> {
        Ok(self.store.get_tx(txid)?)
    }

    pub fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.store.get_utxo(outpoint)
    }

    pub fn get_utxos_for_pubkey_hash(
        &self,
        pubkey_hash: &[u8; 20],
    ) -> Result<Vec<SpendableUtxo>, BlockchainError> {
        Ok(self.store.get_utxos_for_pubkey_hash(pubkey_hash)?)
    }

    pub fn get_txids_for_pubkey_hash(
        &self,
        pubkey_hash: &[u8; 20],
        limit: usize,
    ) -> Result<Vec<Hash256>, BlockchainError> {
        Ok(self.store.get_txids_for_pubkey_hash(pubkey_hash, limit)?)
    }

    /// Estimates network hash rate (hashes/sec) from the last up to 16 blocks.
    pub fn estimate_hashrate_hps(&self) -> Result<u64, BlockchainError> {
        let (_, tip_height, _) = self.store.tip()?;
        if tip_height == 0 {
            return Ok(0);
        }
        let lookback = tip_height.min(16);
        let start_h = tip_height - lookback;
        let start_hdr = self
            .store
            .get_hash_by_height(start_h)?
            .and_then(|h| self.store.get_header(&h).ok().flatten());
        let end_hdr = self
            .store
            .get_hash_by_height(tip_height)?
            .and_then(|h| self.store.get_header(&h).ok().flatten());

        let (Some(start), Some(end)) = (start_hdr, end_hdr) else {
            return Ok(0);
        };
        let dt = end.timestamp.saturating_sub(start.timestamp).max(1);
        let start_work = self
            .store
            .get_hash_by_height(start_h)?
            .and_then(|h| self.store.get_block_meta(&h).ok().flatten())
            .map(|m| m.chainwork)
            .unwrap_or_default();
        let end_work = self.store.tip()?.2;
        let delta_work = end_work.checked_sub(start_work).unwrap_or_default();
        // Low 128 bits are ample for current hash rate display
        let work_u128 = (delta_work.0[0] as u128) | ((delta_work.0[1] as u128) << 64);
        Ok((work_u128 / (dt as u128)).min(u64::MAX as u128) as u64)
    }

    /// Builds a comprehensive read-only summary of the current blockchain state.
    pub fn chain_summary(&self) -> Result<ChainSummary, BlockchainError> {
        let (best_block_hash, height, chainwork) = self.store.tip()?;
        let current_bits = self
            .store
            .get_header(&best_block_hash)?
            .map(|h| h.bits)
            .unwrap_or(self.params.pow_limit_bits);
        let current_subsidy = block_subsidy(height, &self.params);
        let total_issued_supply = total_issued_subsidy_through(height, &self.params);
        let remaining_issuance = MAX_MONEY.saturating_sub(total_issued_supply);

        let mp = self.mempool.read();
        let mempool_tx_count = mp.len();
        let mempool_bytes = mp.total_bytes();
        let mempool_total_fees = mp.total_fees();
        drop(mp);

        let (utxo_count, total_utxo_supply) = self.store.utxo_stats()?;
        let estimated_hashrate_hps = self.estimate_hashrate_hps()?;
        let interval = self.params.halving_interval;
        let blocks_until_next_halving = interval - (height % interval);

        Ok(ChainSummary {
            network: self.params.network.to_string(),
            best_block_hash,
            height,
            chainwork,
            current_bits,
            current_subsidy,
            total_issued_supply,
            remaining_issuance,
            max_supply: self.params.max_supply,
            mempool_tx_count,
            mempool_bytes,
            mempool_total_fees,
            utxo_count,
            total_utxo_supply,
            estimated_hashrate_hps,
            halving_interval: interval,
            blocks_until_next_halving,
        })
    }

    pub fn verify_integrity(&self) -> Result<StorageIntegrityReport, BlockchainError> {
        Ok(self.store.verify_integrity(&self.params)?)
    }

    pub fn backup_to(&self, dest: &Path) -> Result<(), BlockchainError> {
        Ok(self.store.backup_to(dest)?)
    }

    pub fn prune_blocks_below(&self, keep_recent: u64) -> Result<u64, BlockchainError> {
        let _guard = self.write_lock.lock();
        Ok(self.store.prune_blocks_below(keep_recent)?)
    }

    /// Returns locator hashes for P2P header sync (`tip`, `tip-1`, `tip-2`, `tip-4`, ..., `0`).
    pub fn block_locator(&self) -> Result<Vec<Hash256>, BlockchainError> {
        let (_, tip_height, _) = self.store.tip()?;
        let mut locator = Vec::new();
        let mut step = 1u64;
        let mut h = tip_height;
        loop {
            if let Some(hash) = self.store.get_hash_by_height(h)? {
                locator.push(hash);
            }
            if h == 0 {
                break;
            }
            h = h.saturating_sub(step);
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
        }
        Ok(locator)
    }

    /// Returns headers after the first known hash in `locator` (up to `limit` headers).
    pub fn find_headers_after(
        &self,
        locator: &[Hash256],
        limit: usize,
    ) -> Result<Vec<BlockHeader>, BlockchainError> {
        let (_, tip_height, _) = self.store.tip()?;
        let mut start_height = 0u64;
        for hash in locator {
            if let Some(meta) = self.store.get_block_meta(hash)? {
                if meta.on_main_chain {
                    start_height = meta.height + 1;
                    break;
                }
            }
        }

        let mut headers = Vec::new();
        for h in start_height..=tip_height {
            if headers.len() >= limit {
                break;
            }
            if let Some(hash) = self.store.get_hash_by_height(h)? {
                if let Some(hdr) = self.store.get_header(&hash)? {
                    headers.push(hdr);
                }
            }
        }
        Ok(headers)
    }
}
