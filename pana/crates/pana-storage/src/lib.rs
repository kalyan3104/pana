use pana_config::ChainParams;
use pana_consensus::total_issued_subsidy_through;
use pana_primitives::{
    Block, BlockHeader, CanonicalCodec, Hash256, OutPoint, Transaction, TxOutput, U256,
};
use pana_utxo::{BlockUndo, SpendableUtxo, UtxoEntry, UtxoView};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

const HEADERS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("headers");
const BLOCKS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blocks");
const BLOCK_META_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("block_meta");
const HEIGHT_TO_HASH_TABLE: TableDefinition<u64, &[u8; 32]> =
    TableDefinition::new("height_to_hash");
const UTXOS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const ADDRESS_UTXOS_TABLE: TableDefinition<&[u8; 56], u64> = TableDefinition::new("address_utxos");
const UNDO_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("undo");
const TX_INDEX_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("tx_index");
const ADDRESS_TXS_TABLE: TableDefinition<&[u8; 60], u8> = TableDefinition::new("address_txs");
const CHAIN_STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_state");
const PEERS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("peers");

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(#[source] Box<redb::Error>),
    #[error("database create/open error: {0}")]
    DbCreate(#[source] Box<redb::DatabaseError>),
    #[error("database transaction error: {0}")]
    Tx(#[source] Box<redb::TransactionError>),
    #[error("database table error: {0}")]
    Table(#[source] Box<redb::TableError>),
    #[error("database storage error: {0}")]
    Storage(#[source] Box<redb::StorageError>),
    #[error("database commit error: {0}")]
    Commit(#[source] Box<redb::CommitError>),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("primitive codec error: {0}")]
    Primitive(#[from] pana_primitives::PrimitiveError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("genesis block mismatch: expected {expected}, found {found}")]
    GenesisMismatch { expected: Hash256, found: Hash256 },
    #[error("missing block or metadata: {0}")]
    MissingData(String),
    #[error("database integrity check failed: {0}")]
    IntegrityFailed(String),
}

impl From<redb::Error> for StorageError {
    fn from(e: redb::Error) -> Self {
        Self::Db(Box::new(e))
    }
}
impl From<redb::DatabaseError> for StorageError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::DbCreate(Box::new(e))
    }
}
impl From<redb::TransactionError> for StorageError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Tx(Box::new(e))
    }
}
impl From<redb::TableError> for StorageError {
    fn from(e: redb::TableError) -> Self {
        Self::Table(Box::new(e))
    }
}
impl From<redb::StorageError> for StorageError {
    fn from(e: redb::StorageError) -> Self {
        Self::Storage(Box::new(e))
    }
}
impl From<redb::CommitError> for StorageError {
    fn from(e: redb::CommitError) -> Self {
        Self::Commit(Box::new(e))
    }
}

/// Metadata stored for each known block header/block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlockMeta {
    pub height: u64,
    pub chainwork: U256,
    pub total_fees: u64,
    pub subsidy: u64,
    pub tx_count: u32,
    pub on_main_chain: bool,
    pub pruned: bool,
}

/// Indexed location and serialized copy of a confirmed transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxIndexEntry {
    pub block_hash: Hash256,
    pub height: u64,
    pub tx_index: u32,
    pub timestamp: u64,
    pub tx: Transaction,
}

/// Persistent peer metadata for P2P reconnection & scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPeerInfo {
    pub addr: String,
    pub last_seen: u64,
    pub score: i32,
    pub banned_until: u64,
}

/// Result of verifying storage consistency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageIntegrityReport {
    pub tip_height: u64,
    pub tip_hash: Hash256,
    pub utxo_count: usize,
    pub total_utxo_supply: u64,
    pub max_allowed_supply_at_tip: u64,
    pub verified_headers: u64,
}

fn encode_outpoint_key(op: &OutPoint) -> [u8; 36] {
    let mut key = [0u8; 36];
    key[..32].copy_from_slice(&op.txid.0);
    key[32..].copy_from_slice(&op.vout.to_le_bytes());
    key
}

fn decode_outpoint_key(bytes: &[u8]) -> Result<OutPoint, StorageError> {
    if bytes.len() != 36 {
        return Err(StorageError::IntegrityFailed(
            "invalid outpoint key length".into(),
        ));
    }
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&bytes[..32]);
    let vout = u32::from_le_bytes(bytes[32..36].try_into().expect("4 bytes"));
    Ok(OutPoint {
        txid: Hash256(txid),
        vout,
    })
}

fn encode_addr_utxo_key(pubkey_hash: &[u8; 20], op: &OutPoint) -> [u8; 56] {
    let mut key = [0u8; 56];
    key[..20].copy_from_slice(pubkey_hash);
    key[20..52].copy_from_slice(&op.txid.0);
    key[52..56].copy_from_slice(&op.vout.to_le_bytes());
    key
}

fn encode_addr_tx_key(pubkey_hash: &[u8; 20], height: u64, txid: &Hash256) -> [u8; 60] {
    let mut key = [0u8; 60];
    key[..20].copy_from_slice(pubkey_hash);
    key[20..28].copy_from_slice(&height.to_be_bytes());
    key[28..60].copy_from_slice(&txid.0);
    key
}

/// Persistent ACID blockchain storage engine backed by `redb`.
#[derive(Clone)]
pub struct ChainStore {
    db: Arc<Database>,
    db_path: PathBuf,
}

impl ChainStore {
    /// Opens or initializes the `redb` blockchain store at `dir/chain.redb`
    /// and verifies or inserts the network's genesis block.
    pub fn open(dir: &Path, params: &ChainParams) -> Result<Self, StorageError> {
        std::fs::create_dir_all(dir)?;
        let db_path = dir.join("chain.redb");
        let db = Database::create(&db_path)?;

        let store = Self {
            db: Arc::new(db),
            db_path,
        };
        store.ensure_tables_and_genesis(params)?;
        Ok(store)
    }

    /// Maintenance commands must never initialize a new chain on a wrong path.
    pub fn open_existing(dir: &Path, params: &ChainParams) -> Result<Self, StorageError> {
        let db_path = dir.join("chain.redb");
        let db = Database::open(&db_path)?;
        let expected = params.genesis_block.block_hash();
        {
            let read = db.begin_read()?;
            let state = read.open_table(CHAIN_STATE_TABLE)?;
            let genesis = state
                .get("genesis_hash")?
                .ok_or_else(|| StorageError::IntegrityFailed("missing genesis hash".into()))?;
            if genesis.value() != expected.0.as_slice() {
                return Err(StorageError::IntegrityFailed(
                    "wrong network or damaged genesis hash".into(),
                ));
            }
        }
        Ok(Self {
            db: Arc::new(db),
            db_path,
        })
    }

    fn ensure_tables_and_genesis(&self, params: &ChainParams) -> Result<(), StorageError> {
        let genesis_hash = params.genesis_block.block_hash();

        let write_txn = self.db.begin_write()?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut meta = write_txn.open_table(BLOCK_META_TABLE)?;
            let mut h2h = write_txn.open_table(HEIGHT_TO_HASH_TABLE)?;
            let mut utxos = write_txn.open_table(UTXOS_TABLE)?;
            let mut addr_utxos = write_txn.open_table(ADDRESS_UTXOS_TABLE)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;
            let mut tx_idx = write_txn.open_table(TX_INDEX_TABLE)?;
            let mut addr_txs = write_txn.open_table(ADDRESS_TXS_TABLE)?;
            let mut state = write_txn.open_table(CHAIN_STATE_TABLE)?;
            let _peers = write_txn.open_table(PEERS_TABLE)?;

            let existing_genesis = state.get("genesis_hash")?.map(|g| g.value().to_vec());
            if let Some(bytes) = existing_genesis {
                let mut found = [0u8; 32];
                if bytes.len() != 32 {
                    return Err(StorageError::IntegrityFailed(
                        "corrupt genesis_hash in chain_state".into(),
                    ));
                }
                found.copy_from_slice(&bytes);
                let found_hash = Hash256(found);
                if found_hash != genesis_hash {
                    return Err(StorageError::GenesisMismatch {
                        expected: genesis_hash,
                        found: found_hash,
                    });
                }
            } else {
                // Initialize genesis block atomically.
                let genesis = &params.genesis_block;
                let g_work = genesis.header.work()?;
                let g_meta = StoredBlockMeta {
                    height: 0,
                    chainwork: g_work,
                    total_fees: 0,
                    subsidy: params.initial_subsidy,
                    tx_count: genesis.transactions.len() as u32,
                    on_main_chain: true,
                    pruned: false,
                };

                headers.insert(&genesis_hash.0, genesis.header.to_bytes().as_slice())?;
                blocks.insert(&genesis_hash.0, genesis.to_bytes().as_slice())?;
                meta.insert(&genesis_hash.0, serde_json::to_vec(&g_meta)?.as_slice())?;
                h2h.insert(0u64, &genesis_hash.0)?;

                let mut undo = BlockUndo::default();
                for (tx_index, tx) in genesis.transactions.iter().enumerate() {
                    let txid = tx.txid();
                    let is_cb = tx.is_coinbase();
                    for (vout, out) in tx.outputs.iter().enumerate() {
                        let op = OutPoint {
                            txid,
                            vout: vout as u32,
                        };
                        let entry = UtxoEntry {
                            output: out.clone(),
                            height: 0,
                            is_coinbase: is_cb,
                        };
                        let op_key = encode_outpoint_key(&op);
                        utxos.insert(op_key.as_slice(), serde_json::to_vec(&entry)?.as_slice())?;
                        let addr_key = encode_addr_utxo_key(&out.pubkey_hash, &op);
                        addr_utxos.insert(&addr_key, out.value)?;
                        let atx_key = encode_addr_tx_key(&out.pubkey_hash, 0, &txid);
                        addr_txs.insert(&atx_key, 1u8)?;
                        undo.created.push(op);
                    }
                    let idx_entry = TxIndexEntry {
                        block_hash: genesis_hash,
                        height: 0,
                        tx_index: tx_index as u32,
                        timestamp: genesis.header.timestamp,
                        tx: tx.clone(),
                    };
                    tx_idx.insert(&txid.0, serde_json::to_vec(&idx_entry)?.as_slice())?;
                }
                undo_tbl.insert(&genesis_hash.0, serde_json::to_vec(&undo)?.as_slice())?;

                state.insert("genesis_hash", genesis_hash.0.as_slice())?;
                state.insert("tip_hash", genesis_hash.0.as_slice())?;
                state.insert("tip_height", 0u64.to_le_bytes().as_slice())?;
                state.insert("tip_work", g_work.to_le_bytes().as_slice())?;
                state.insert("pruned_below_height", 0u64.to_le_bytes().as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns `(tip_hash, tip_height, tip_chainwork)`.
    pub fn tip(&self) -> Result<(Hash256, u64, U256), StorageError> {
        let read_txn = self.db.begin_read()?;
        let state = read_txn.open_table(CHAIN_STATE_TABLE)?;
        let hash_bytes = state
            .get("tip_hash")?
            .ok_or_else(|| StorageError::MissingData("tip_hash".into()))?;
        let mut h = [0u8; 32];
        h.copy_from_slice(hash_bytes.value());

        let height_bytes = state
            .get("tip_height")?
            .ok_or_else(|| StorageError::MissingData("tip_height".into()))?;
        let height = u64::from_le_bytes(
            height_bytes
                .value()
                .try_into()
                .map_err(|_| StorageError::IntegrityFailed("bad tip_height".into()))?,
        );

        let work_bytes = state
            .get("tip_work")?
            .ok_or_else(|| StorageError::MissingData("tip_work".into()))?;
        let work_arr: [u8; 32] = work_bytes
            .value()
            .try_into()
            .map_err(|_| StorageError::IntegrityFailed("bad tip_work".into()))?;

        Ok((Hash256(h), height, U256::from_le_bytes(&work_arr)))
    }

    /// Stores a side-chain / candidate block & header without activating it on the main chain.
    pub fn store_side_block(
        &self,
        block: &Block,
        meta: &StoredBlockMeta,
    ) -> Result<(), StorageError> {
        let hash = block.block_hash();
        let write_txn = self.db.begin_write()?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut meta_tbl = write_txn.open_table(BLOCK_META_TABLE)?;
            headers.insert(&hash.0, block.header.to_bytes().as_slice())?;
            blocks.insert(&hash.0, block.to_bytes().as_slice())?;
            meta_tbl.insert(&hash.0, serde_json::to_vec(meta)?.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Stores a standalone header (used during header-first synchronization).
    pub fn store_header(
        &self,
        header: &BlockHeader,
        meta: &StoredBlockMeta,
    ) -> Result<(), StorageError> {
        let hash = header.block_hash();
        let write_txn = self.db.begin_write()?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE)?;
            let mut meta_tbl = write_txn.open_table(BLOCK_META_TABLE)?;
            headers.insert(&hash.0, header.to_bytes().as_slice())?;
            if meta_tbl.get(&hash.0)?.is_none() {
                meta_tbl.insert(&hash.0, serde_json::to_vec(meta)?.as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Atomically connects a validated block as the new active tip.
    pub fn commit_active_block(
        &self,
        block: &Block,
        height: u64,
        chainwork: U256,
        subsidy: u64,
        total_fees: u64,
        undo: &BlockUndo,
    ) -> Result<(), StorageError> {
        let hash = block.block_hash();
        let meta = StoredBlockMeta {
            height,
            chainwork,
            total_fees,
            subsidy,
            tx_count: block.transactions.len() as u32,
            on_main_chain: true,
            pruned: false,
        };

        let write_txn = self.db.begin_write()?;
        {
            let mut headers = write_txn.open_table(HEADERS_TABLE)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut meta_tbl = write_txn.open_table(BLOCK_META_TABLE)?;
            let mut h2h = write_txn.open_table(HEIGHT_TO_HASH_TABLE)?;
            let mut utxos = write_txn.open_table(UTXOS_TABLE)?;
            let mut addr_utxos = write_txn.open_table(ADDRESS_UTXOS_TABLE)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;
            let mut tx_idx = write_txn.open_table(TX_INDEX_TABLE)?;
            let mut addr_txs = write_txn.open_table(ADDRESS_TXS_TABLE)?;
            let mut state = write_txn.open_table(CHAIN_STATE_TABLE)?;

            headers.insert(&hash.0, block.header.to_bytes().as_slice())?;
            blocks.insert(&hash.0, block.to_bytes().as_slice())?;
            meta_tbl.insert(&hash.0, serde_json::to_vec(&meta)?.as_slice())?;
            h2h.insert(height, &hash.0)?;
            undo_tbl.insert(&hash.0, serde_json::to_vec(undo)?.as_slice())?;

            // Remove spent UTXOs
            for spent in &undo.spent {
                let op_key = encode_outpoint_key(&spent.outpoint);
                utxos.remove(op_key.as_slice())?;
                let addr_key =
                    encode_addr_utxo_key(&spent.entry.output.pubkey_hash, &spent.outpoint);
                addr_utxos.remove(&addr_key)?;
                // Record spending address history
                let atx_key = encode_addr_tx_key(
                    &spent.entry.output.pubkey_hash,
                    height,
                    &spent.outpoint.txid,
                );
                addr_txs.insert(&atx_key, 1u8)?;
            }

            // Add newly created UTXOs (skip outputs that were immediately spent intra-block)
            let spent_set: std::collections::HashSet<OutPoint> =
                undo.spent.iter().map(|s| s.outpoint).collect();

            for (tx_index, tx) in block.transactions.iter().enumerate() {
                let txid = tx.txid();
                let is_cb = tx.is_coinbase();
                for (vout, out) in tx.outputs.iter().enumerate() {
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let atx_key = encode_addr_tx_key(&out.pubkey_hash, height, &txid);
                    addr_txs.insert(&atx_key, 1u8)?;

                    if !spent_set.contains(&op) {
                        let entry = UtxoEntry {
                            output: out.clone(),
                            height,
                            is_coinbase: is_cb,
                        };
                        let op_key = encode_outpoint_key(&op);
                        utxos.insert(op_key.as_slice(), serde_json::to_vec(&entry)?.as_slice())?;
                        let addr_key = encode_addr_utxo_key(&out.pubkey_hash, &op);
                        addr_utxos.insert(&addr_key, out.value)?;
                    }
                }
                let idx_entry = TxIndexEntry {
                    block_hash: hash,
                    height,
                    tx_index: tx_index as u32,
                    timestamp: block.header.timestamp,
                    tx: tx.clone(),
                };
                tx_idx.insert(&txid.0, serde_json::to_vec(&idx_entry)?.as_slice())?;
            }

            state.insert("tip_hash", hash.0.as_slice())?;
            state.insert("tip_height", height.to_le_bytes().as_slice())?;
            state.insert("tip_work", chainwork.to_le_bytes().as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Atomically disconnects the current active tip block using its `BlockUndo` (for reorgs).
    /// Returns the disconnected `Block` so its non-coinbase txs can be returned to the mempool.
    pub fn disconnect_tip_block(&self) -> Result<Block, StorageError> {
        let (tip_hash, tip_height, _) = self.tip()?;
        if tip_height == 0 {
            return Err(StorageError::IntegrityFailed(
                "cannot disconnect genesis block".into(),
            ));
        }
        let block = self
            .get_block(&tip_hash)?
            .ok_or_else(|| StorageError::MissingData(format!("tip block {tip_hash}")))?;
        let undo_bytes = {
            let r = self.db.begin_read()?;
            let tbl = r.open_table(UNDO_TABLE)?;
            tbl.get(&tip_hash.0)?
                .ok_or_else(|| StorageError::MissingData(format!("undo for {tip_hash}")))?
                .value()
                .to_vec()
        };
        let undo: BlockUndo = serde_json::from_slice(&undo_bytes)?;

        let prev_hash = block.header.prev_block_hash;
        let prev_meta = self
            .get_block_meta(&prev_hash)?
            .ok_or_else(|| StorageError::MissingData(format!("prev meta {prev_hash}")))?;
        let mut tip_meta = self
            .get_block_meta(&tip_hash)?
            .ok_or_else(|| StorageError::MissingData(format!("tip meta {tip_hash}")))?;
        tip_meta.on_main_chain = false;

        let write_txn = self.db.begin_write()?;
        {
            let mut meta_tbl = write_txn.open_table(BLOCK_META_TABLE)?;
            let mut h2h = write_txn.open_table(HEIGHT_TO_HASH_TABLE)?;
            let mut utxos = write_txn.open_table(UTXOS_TABLE)?;
            let mut addr_utxos = write_txn.open_table(ADDRESS_UTXOS_TABLE)?;
            let mut tx_idx = write_txn.open_table(TX_INDEX_TABLE)?;
            let mut state = write_txn.open_table(CHAIN_STATE_TABLE)?;

            // Remove created UTXOs
            for op in &undo.created {
                let op_key = encode_outpoint_key(op);
                if let Some(existing) = utxos.remove(op_key.as_slice())? {
                    let entry: UtxoEntry = serde_json::from_slice(existing.value())?;
                    let addr_key = encode_addr_utxo_key(&entry.output.pubkey_hash, op);
                    addr_utxos.remove(&addr_key)?;
                }
            }

            // Restore spent UTXOs
            for spent in &undo.spent {
                let op_key = encode_outpoint_key(&spent.outpoint);
                utxos.insert(
                    op_key.as_slice(),
                    serde_json::to_vec(&spent.entry)?.as_slice(),
                )?;
                let addr_key =
                    encode_addr_utxo_key(&spent.entry.output.pubkey_hash, &spent.outpoint);
                addr_utxos.insert(&addr_key, spent.entry.output.value)?;
            }

            // Remove tx index entries from disconnected block
            for tx in &block.transactions {
                tx_idx.remove(&tx.txid().0)?;
            }

            h2h.remove(tip_height)?;
            meta_tbl.insert(&tip_hash.0, serde_json::to_vec(&tip_meta)?.as_slice())?;

            state.insert("tip_hash", prev_hash.0.as_slice())?;
            state.insert("tip_height", prev_meta.height.to_le_bytes().as_slice())?;
            state.insert("tip_work", prev_meta.chainwork.to_le_bytes().as_slice())?;
        }
        write_txn.commit()?;
        Ok(block)
    }

    pub fn get_header(&self, hash: &Hash256) -> Result<Option<BlockHeader>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(HEADERS_TABLE)?;
        match tbl.get(&hash.0)? {
            Some(v) => Ok(Some(BlockHeader::from_bytes(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCKS_TABLE)?;
        match tbl.get(&hash.0)? {
            Some(v) => Ok(Some(Block::from_bytes(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_block_meta(&self, hash: &Hash256) -> Result<Option<StoredBlockMeta>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCK_META_TABLE)?;
        match tbl.get(&hash.0)? {
            Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(HEIGHT_TO_HASH_TABLE)?;
        Ok(tbl.get(height)?.map(|v| Hash256(*v.value())))
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        match self.get_hash_by_height(height)? {
            Some(hash) => self.get_block(&hash),
            None => Ok(None),
        }
    }

    pub fn get_tx(&self, txid: &Hash256) -> Result<Option<TxIndexEntry>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(TX_INDEX_TABLE)?;
        match tbl.get(&txid.0)? {
            Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
            None => Ok(None),
        }
    }

    /// Lists all UTXOs belonging to `pubkey_hash`.
    pub fn get_utxos_for_pubkey_hash(
        &self,
        pubkey_hash: &[u8; 20],
    ) -> Result<Vec<SpendableUtxo>, StorageError> {
        let mut start = [0u8; 56];
        start[..20].copy_from_slice(pubkey_hash);
        let mut end = [0xffu8; 56];
        end[..20].copy_from_slice(pubkey_hash);

        let r = self.db.begin_read()?;
        let addr_tbl = r.open_table(ADDRESS_UTXOS_TABLE)?;
        let utxo_tbl = r.open_table(UTXOS_TABLE)?;

        let mut results = Vec::new();
        for item in addr_tbl.range::<&[u8; 56]>(&start..=&end)? {
            let (k, _) = item?;
            let key_bytes = k.value();
            let op = decode_outpoint_key(&key_bytes[20..56])?;
            let op_key = encode_outpoint_key(&op);
            if let Some(u) = utxo_tbl.get(op_key.as_slice())? {
                let entry: UtxoEntry = serde_json::from_slice(u.value())?;
                results.push(SpendableUtxo {
                    outpoint: op,
                    entry,
                });
            }
        }
        Ok(results)
    }

    /// Lists confirmed txids associated with `pubkey_hash`.
    pub fn get_txids_for_pubkey_hash(
        &self,
        pubkey_hash: &[u8; 20],
        limit: usize,
    ) -> Result<Vec<Hash256>, StorageError> {
        let mut start = [0u8; 60];
        start[..20].copy_from_slice(pubkey_hash);
        let mut end = [0xffu8; 60];
        end[..20].copy_from_slice(pubkey_hash);

        let r = self.db.begin_read()?;
        let tbl = r.open_table(ADDRESS_TXS_TABLE)?;
        let mut txids = Vec::new();
        for item in tbl.range::<&[u8; 60]>(&start..=&end)?.rev() {
            if txids.len() >= limit {
                break;
            }
            let (k, _) = item?;
            let mut h = [0u8; 32];
            h.copy_from_slice(&k.value()[28..60]);
            let txid = Hash256(h);
            if !txids.contains(&txid) {
                txids.push(txid);
            }
        }
        Ok(txids)
    }

    /// Computes total UTXO set supply and count directly from the persisted UTXO table.
    pub fn utxo_stats(&self) -> Result<(usize, u64), StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UTXOS_TABLE)?;
        let mut count = 0usize;
        let mut total = 0u64;
        for item in tbl.iter()? {
            let (_, v) = item?;
            let entry: UtxoEntry = serde_json::from_slice(v.value())?;
            count += 1;
            total = total.saturating_add(entry.output.value);
        }
        Ok((count, total))
    }

    /// Prunes full block payloads below `tip_height - keep_recent`, keeping headers, UTXOs, and genesis.
    pub fn prune_blocks_below(&self, keep_recent: u64) -> Result<u64, StorageError> {
        let (_, tip_height, _) = self.tip()?;
        if tip_height <= keep_recent {
            return Ok(0);
        }
        let prune_until = tip_height - keep_recent;
        let mut pruned_count = 0u64;

        let write_txn = self.db.begin_write()?;
        {
            let h2h = write_txn.open_table(HEIGHT_TO_HASH_TABLE)?;
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut meta_tbl = write_txn.open_table(BLOCK_META_TABLE)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;
            let mut state = write_txn.open_table(CHAIN_STATE_TABLE)?;

            // Never prune height 0 (genesis)
            for h in 1..prune_until {
                if let Some(hash_guard) = h2h.get(h)? {
                    let hash = *hash_guard.value();
                    if blocks.remove(&hash)?.is_some() {
                        pruned_count += 1;
                    }
                    undo_tbl.remove(&hash)?;
                    let existing_meta = meta_tbl.get(&hash)?.map(|g| g.value().to_vec());
                    if let Some(bytes) = existing_meta {
                        let mut meta: StoredBlockMeta = serde_json::from_slice(&bytes)?;
                        if !meta.pruned {
                            meta.pruned = true;
                            meta_tbl.insert(&hash, serde_json::to_vec(&meta)?.as_slice())?;
                        }
                    }
                }
            }
            state.insert("pruned_below_height", prune_until.to_le_bytes().as_slice())?;
        }
        write_txn.commit()?;
        Ok(pruned_count)
    }

    /// Saves or updates persistent peer metadata.
    pub fn upsert_peer(&self, peer: &StoredPeerInfo) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut tbl = write_txn.open_table(PEERS_TABLE)?;
            tbl.insert(peer.addr.as_str(), serde_json::to_vec(peer)?.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Lists all persisted peer records.
    pub fn list_peers(&self) -> Result<Vec<StoredPeerInfo>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(PEERS_TABLE)?;
        let mut out = Vec::new();
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(serde_json::from_slice(v.value())?);
        }
        Ok(out)
    }

    /// Verifies active chain header linkage and UTXO supply bounds against consensus issuance.
    pub fn verify_integrity(
        &self,
        params: &ChainParams,
    ) -> Result<StorageIntegrityReport, StorageError> {
        let (tip_hash, tip_height, _) = self.tip()?;
        let r = self.db.begin_read()?;
        let h2h = r.open_table(HEIGHT_TO_HASH_TABLE)?;
        let headers = r.open_table(HEADERS_TABLE)?;

        let mut prev_hash = Hash256::ZERO;
        for h in 0..=tip_height {
            let hash_val = h2h
                .get(h)?
                .ok_or_else(|| StorageError::IntegrityFailed(format!("missing height {h}")))?;
            let hash = Hash256(*hash_val.value());
            let hdr_bytes = headers
                .get(&hash.0)?
                .ok_or_else(|| StorageError::IntegrityFailed(format!("missing header {hash}")))?;
            let header = BlockHeader::from_bytes(hdr_bytes.value())?;
            if header.block_hash() != hash {
                return Err(StorageError::IntegrityFailed(format!(
                    "header hash mismatch at height {h}"
                )));
            }
            if h > 0 && header.prev_block_hash != prev_hash {
                return Err(StorageError::IntegrityFailed(format!(
                    "broken prev_block_hash link at height {h}"
                )));
            }
            prev_hash = hash;
        }
        if prev_hash != tip_hash {
            return Err(StorageError::IntegrityFailed(
                "tip_hash does not match height_to_hash[tip_height]".into(),
            ));
        }

        drop(h2h);
        drop(headers);
        drop(r);

        let (utxo_count, total_utxo_supply) = self.utxo_stats()?;
        let max_allowed = total_issued_subsidy_through(tip_height, params);
        if total_utxo_supply > max_allowed {
            return Err(StorageError::IntegrityFailed(format!(
                "UTXO supply {total_utxo_supply} exceeds issued subsidy bound {max_allowed}"
            )));
        }

        Ok(StorageIntegrityReport {
            tip_height,
            tip_hash,
            utxo_count,
            total_utxo_supply,
            max_allowed_supply_at_tip: max_allowed,
            verified_headers: tip_height + 1,
        })
    }

    /// Creates a consistent, live, cross-platform snapshot backup of all tables into `backup_file`.
    pub fn backup_to(&self, backup_file: &Path) -> Result<(), StorageError> {
        if let Some(parent) = backup_file.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Publish only a complete snapshot. Never replace the source or a prior backup.
        let parent = backup_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let staging = tempfile::NamedTempFile::new_in(parent)?;

        let r = self.db.begin_read()?;
        let dst_db = Database::create(staging.path())?;
        let w = dst_db.begin_write()?;

        {
            let src = r.open_table(HEADERS_TABLE)?;
            let mut dst = w.open_table(HEADERS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(BLOCKS_TABLE)?;
            let mut dst = w.open_table(BLOCKS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(BLOCK_META_TABLE)?;
            let mut dst = w.open_table(BLOCK_META_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(HEIGHT_TO_HASH_TABLE)?;
            let mut dst = w.open_table(HEIGHT_TO_HASH_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(UTXOS_TABLE)?;
            let mut dst = w.open_table(UTXOS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(ADDRESS_UTXOS_TABLE)?;
            let mut dst = w.open_table(ADDRESS_UTXOS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(UNDO_TABLE)?;
            let mut dst = w.open_table(UNDO_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(TX_INDEX_TABLE)?;
            let mut dst = w.open_table(TX_INDEX_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(ADDRESS_TXS_TABLE)?;
            let mut dst = w.open_table(ADDRESS_TXS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(CHAIN_STATE_TABLE)?;
            let mut dst = w.open_table(CHAIN_STATE_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }
        {
            let src = r.open_table(PEERS_TABLE)?;
            let mut dst = w.open_table(PEERS_TABLE)?;
            for item in src.iter()? {
                let (k, v) = item?;
                dst.insert(k.value(), v.value())?;
            }
        }

        w.commit()?;
        drop(dst_db);
        staging.as_file().sync_all()?;
        staging
            .persist_noclobber(backup_file)
            .map_err(|e| e.error)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    }
}

impl UtxoView for ChainStore {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        let r = self.db.begin_read().ok()?;
        let tbl = r.open_table(UTXOS_TABLE).ok()?;
        let key = encode_outpoint_key(outpoint);
        let guard = tbl.get(key.as_slice()).ok()??;
        serde_json::from_slice(guard.value()).ok()
    }
}

/// Helper to build a `TxOutput` value sum from `SpendableUtxo` list.
pub fn sum_utxos(utxos: &[SpendableUtxo]) -> u64 {
    utxos
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.entry.output.value))
}

/// Helper to keep unused import check happy if `TxOutput` isn't referenced directly.
#[allow(dead_code)]
fn _touch(_: &TxOutput) {}
