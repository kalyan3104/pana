use crate::codec::{
    decode_bytes, decode_varint, encode_bytes, encode_varint, read_exact, CanonicalCodec,
    MAX_SCRIPT_BYTES, MAX_TX_IO_COUNT,
};
use crate::error::PrimitiveError;
use crate::hash::{double_sha256, Hash256};
use serde::{Deserialize, Serialize};

/// Reference to a specific output of an earlier transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl OutPoint {
    /// Null outpoint used exclusively in coinbase transaction inputs.
    pub const NULL: Self = Self {
        txid: Hash256::ZERO,
        vout: u32::MAX,
    };

    /// Returns true if this is the coinbase null outpoint.
    pub const fn is_null(&self) -> bool {
        if self.vout != u32::MAX {
            return false;
        }
        let mut i = 0;
        while i < 32 {
            if self.txid.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl CanonicalCodec for OutPoint {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.txid.encode(buf);
        self.vout.encode(buf);
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let txid = Hash256::decode_from(cursor)?;
        let vout = u32::decode_from(cursor)?;
        Ok(Self { txid, vout })
    }
}

/// Transaction input spending an `OutPoint` (or carrying coinbase payload if `prev_out.is_null()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_out: OutPoint,
    /// DER-encoded secp256k1 signature (or coinbase height + tag bytes for coinbase tx).
    pub signature: Vec<u8>,
    /// Compressed 33-byte secp256k1 public key (empty for coinbase tx).
    pub pubkey: Vec<u8>,
    pub sequence: u32,
}

impl CanonicalCodec for TxInput {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.prev_out.encode(buf);
        encode_bytes(&self.signature, buf);
        encode_bytes(&self.pubkey, buf);
        self.sequence.encode(buf);
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let prev_out = OutPoint::decode_from(cursor)?;
        let signature = decode_bytes(cursor, MAX_SCRIPT_BYTES)?;
        let pubkey = decode_bytes(cursor, MAX_SCRIPT_BYTES)?;
        let sequence = u32::decode_from(cursor)?;
        Ok(Self {
            prev_out,
            signature,
            pubkey,
            sequence,
        })
    }
}

/// Transaction output locking `value` base units to a 20-byte `pubkey_hash` (`RIPEMD160(SHA256(pubkey))`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub value: u64,
    pub pubkey_hash: [u8; 20],
}

impl CanonicalCodec for TxOutput {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.value.encode(buf);
        buf.extend_from_slice(&self.pubkey_hash);
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let value = u64::decode_from(cursor)?;
        let pubkey_hash = read_exact::<20>(cursor)?;
        Ok(Self { value, pubkey_hash })
    }
}

/// UTXO-based PANA transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u32,
}

impl Transaction {
    /// Current default transaction version.
    pub const CURRENT_VERSION: u32 = 1;

    /// Computes the canonical double-SHA256 transaction identifier.
    pub fn txid(&self) -> Hash256 {
        double_sha256(&self.to_bytes())
    }

    /// Returns true if this transaction is structurally a coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prev_out.is_null()
    }

    /// Returns the checked sum of output values in base units.
    pub fn total_output_value(&self) -> Result<u64, PrimitiveError> {
        let mut total = 0u64;
        for out in &self.outputs {
            total = total
                .checked_add(out.value)
                .ok_or(PrimitiveError::AmountOverflow)?;
        }
        Ok(total)
    }

    /// Returns the canonical serialized size in bytes.
    pub fn serialized_size(&self) -> usize {
        self.to_bytes().len()
    }
}

impl CanonicalCodec for Transaction {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.version.encode(buf);
        encode_varint(self.inputs.len() as u64, buf);
        for input in &self.inputs {
            input.encode(buf);
        }
        encode_varint(self.outputs.len() as u64, buf);
        for output in &self.outputs {
            output.encode(buf);
        }
        self.lock_time.encode(buf);
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        let version = u32::decode_from(cursor)?;
        let in_count = decode_varint(cursor)?;
        let in_len = usize::try_from(in_count)
            .map_err(|_| PrimitiveError::LengthLimitExceeded(MAX_TX_IO_COUNT))?;
        if in_len > MAX_TX_IO_COUNT {
            return Err(PrimitiveError::LengthLimitExceeded(in_len));
        }
        let mut inputs = Vec::with_capacity(in_len);
        for _ in 0..in_len {
            inputs.push(TxInput::decode_from(cursor)?);
        }

        let out_count = decode_varint(cursor)?;
        let out_len = usize::try_from(out_count)
            .map_err(|_| PrimitiveError::LengthLimitExceeded(MAX_TX_IO_COUNT))?;
        if out_len > MAX_TX_IO_COUNT {
            return Err(PrimitiveError::LengthLimitExceeded(out_len));
        }
        let mut outputs = Vec::with_capacity(out_len);
        for _ in 0..out_len {
            outputs.push(TxOutput::decode_from(cursor)?);
        }

        let lock_time = u32::decode_from(cursor)?;
        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }
}
