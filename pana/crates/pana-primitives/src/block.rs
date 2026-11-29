use crate::codec::{decode_varint, encode_varint, CanonicalCodec, MAX_BLOCK_TXS};
use crate::error::PrimitiveError;
use crate::hash::{double_sha256, Hash256, U256};
use crate::merkle::compute_merkle_root;
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};

/// Fixed canonical size of a serialized `BlockHeader` in bytes (4 + 32 + 32 + 8 + 4 + 8 = 88).
pub const BLOCK_HEADER_SIZE: usize = 88;

/// PANA block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub prev_block_hash: Hash256,
    pub merkle_root: Hash256,
    /// Unix epoch timestamp in seconds (64-bit to avoid Y2038 limits).
    pub timestamp: u64,
    /// Compact target representation (`0xEEMMMMMM`).
    pub bits: u32,
    /// 64-bit nonce for PoW search space.
    pub nonce: u64,
}

impl BlockHeader {
    pub const CURRENT_VERSION: u32 = 1;

    /// Computes the canonical double-SHA256 block hash.
    pub fn block_hash(&self) -> Hash256 {
        double_sha256(&self.to_bytes())
    }

    /// Decodes the compact `bits` field into a 256-bit PoW target.
    pub fn target(&self) -> Result<U256, PrimitiveError> {
        U256::from_compact_bits(self.bits)
    }

    /// Computes the Proof-of-Work contribution of this block header.
    pub fn work(&self) -> Result<U256, PrimitiveError> {
        let target = self.target()?;
        Ok(U256::target_to_work(target))
    }

    /// Returns true if `block_hash <= target`.
    pub fn meets_pow(&self) -> Result<bool, PrimitiveError> {
        let target = self.target()?;
        let hash_val = self.block_hash().to_u256_le();
        Ok(hash_val <= target)
    }
}

impl CanonicalCodec for BlockHeader {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.version.encode(buf);
        self.prev_block_hash.encode(buf);
        self.merkle_root.encode(buf);
        self.timestamp.encode(buf);
        self.bits.encode(buf);
        self.nonce.encode(buf);
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let version = u32::decode_from(cursor)?;
        let prev_block_hash = Hash256::decode_from(cursor)?;
        let merkle_root = Hash256::decode_from(cursor)?;
        let timestamp = u64::decode_from(cursor)?;
        let bits = u32::decode_from(cursor)?;
        let nonce = u64::decode_from(cursor)?;
        Ok(Self {
            version,
            prev_block_hash,
            merkle_root,
            timestamp,
            bits,
            nonce,
        })
    }
}

/// Full PANA block containing a header and ordered list of transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Computes the block hash from the header.
    pub fn block_hash(&self) -> Hash256 {
        self.header.block_hash()
    }

    /// Computes the Merkle root of `self.transactions`.
    pub fn compute_merkle_root(&self) -> Result<(Hash256, bool), PrimitiveError> {
        let txids: Vec<Hash256> = self.transactions.iter().map(Transaction::txid).collect();
        compute_merkle_root(&txids)
    }

    /// Returns canonical serialized byte size.
    pub fn serialized_size(&self) -> usize {
        self.to_bytes().len()
    }
}

impl CanonicalCodec for Block {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.header.encode(buf);
        encode_varint(self.transactions.len() as u64, buf);
        for tx in &self.transactions {
            tx.encode(buf);
        }
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let header = BlockHeader::decode_from(cursor)?;
        let tx_count = decode_varint(cursor)?;
        let tx_len = usize::try_from(tx_count)
            .map_err(|_| PrimitiveError::LengthLimitExceeded(MAX_BLOCK_TXS))?;
        if tx_len > MAX_BLOCK_TXS {
            return Err(PrimitiveError::LengthLimitExceeded(tx_len));
        }
        let mut transactions = Vec::with_capacity(tx_len);
        for _ in 0..tx_len {
            transactions.push(Transaction::decode_from(cursor)?);
        }
        Ok(Self {
            header,
            transactions,
        })
    }
}

