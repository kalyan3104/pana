use pana_crypto::{hash160, tagged_hash, verify_signature, CryptoError, KeyPair};
use pana_primitives::{
    double_sha256, CanonicalCodec, OutPoint, Transaction, TxInput, TxOutput, MAX_MONEY,
};
use pana_utxo::UtxoView;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TxError {
    #[error("transaction has no inputs")]
    EmptyInputs,

    #[error("transaction has no outputs")]
    EmptyOutputs,

    #[error("unsupported transaction version: {0}")]
    UnsupportedVersion(u32),

    #[error("non-coinbase transaction contains null outpoint")]
    UnexpectedNullOutPoint,

    #[error("coinbase signature payload length {0} outside [2, 100]")]
    InvalidCoinbasePayloadLength(usize),

    #[error("duplicate input outpoint in transaction: {0:?}")]
    DuplicateInput(OutPoint),

    #[error("output value {0} is zero or exceeds MAX_MONEY")]
    InvalidOutputValue(u64),

    #[error("total output value exceeds MAX_MONEY")]
    OutputOverflow,

    #[error("input index {0} out of bounds")]
    InputIndexOutOfBounds(usize),

    #[error("missing referenced UTXO: {0:?}")]
    MissingUtxo(OutPoint),

    #[error("coinbase output at height {utxo_height} not mature at height {spend_height} (maturity {maturity})")]
    ImmatureCoinbase {
        utxo_height: u64,
        spend_height: u64,
        maturity: u64,
    },

    #[error("transaction lock_time {lock_time} not satisfied at height {spend_height}")]
    LockTimeNotReached { lock_time: u32, spend_height: u64 },

    #[error("input public key does not match spent output pubkey_hash")]
    PubkeyHashMismatch,

    #[error("signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("insufficient input value: inputs {total_in} < outputs {total_out}")]
    InsufficientInputValue { total_in: u64, total_out: u64 },

    #[error("unexpected coinbase transaction in non-coinbase validation")]
    UnexpectedCoinbase,
}

impl From<CryptoError> for TxError {
    fn from(e: CryptoError) -> Self {
        TxError::InvalidSignature(e.to_string())
    }
}

/// Computes the domain-separated signature hash (sighash) for input `input_idx`.
///
/// Commits to `network_magic`, `tx.version`, all input outpoints, all input sequences,
/// the specific `prev_out`, the spent output's `pubkey_hash` and `value`, all outputs,
/// and `tx.lock_time`. Committing to `spent_output.value` prevents amount-spoofing attacks.
pub fn sighash_for_input(
    network_magic: [u8; 4],
    tx: &Transaction,
    input_idx: usize,
    spent_output: &TxOutput,
) -> Result<[u8; 32], TxError> {
    let input = tx
        .inputs
        .get(input_idx)
        .ok_or(TxError::InputIndexOutOfBounds(input_idx))?;

    let mut prevouts_buf = Vec::with_capacity(tx.inputs.len() * 36);
    let mut seq_buf = Vec::with_capacity(tx.inputs.len() * 4);
    for inp in &tx.inputs {
        inp.prev_out.encode(&mut prevouts_buf);
        inp.sequence.encode(&mut seq_buf);
    }
    let hash_prevouts = double_sha256(&prevouts_buf);
    let hash_sequences = double_sha256(&seq_buf);

    let mut outputs_buf = Vec::with_capacity(tx.outputs.len() * 28);
    for out in &tx.outputs {
        out.encode(&mut outputs_buf);
    }
    let hash_outputs = double_sha256(&outputs_buf);

    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(&network_magic);
    tx.version.encode(&mut preimage);
    hash_prevouts.encode(&mut preimage);
    hash_sequences.encode(&mut preimage);
    input.prev_out.encode(&mut preimage);
    preimage.extend_from_slice(&spent_output.pubkey_hash);
    spent_output.value.encode(&mut preimage);
    input.sequence.encode(&mut preimage);
    hash_outputs.encode(&mut preimage);
    tx.lock_time.encode(&mut preimage);

    Ok(tagged_hash("PANA/sighash/v1", &preimage))
}

/// Input specification for building and signing a transaction.
pub struct SigningInput {
    pub outpoint: OutPoint,
    pub spent_output: TxOutput,
    pub keypair: KeyPair,
    pub sequence: u32,
}

/// Builds and signs a PANA transaction using `network_magic` for domain separation.
pub fn create_signed_transaction(
    network_magic: [u8; 4],
    signing_inputs: Vec<SigningInput>,
    outputs: Vec<TxOutput>,
    lock_time: u32,
) -> Result<Transaction, TxError> {
    if signing_inputs.is_empty() {
        return Err(TxError::EmptyInputs);
    }
    if outputs.is_empty() {
        return Err(TxError::EmptyOutputs);
    }

    let mut tx = Transaction {
        version: Transaction::CURRENT_VERSION,
        inputs: signing_inputs
            .iter()
            .map(|si| TxInput {
                prev_out: si.outpoint,
                signature: Vec::new(),
                pubkey: si.keypair.public_key().as_bytes().to_vec(),
                sequence: si.sequence,
            })
            .collect(),
        outputs,
        lock_time,
    };

    for (idx, si) in signing_inputs.iter().enumerate() {
        if si.keypair.public_key().pubkey_hash() != si.spent_output.pubkey_hash {
            return Err(TxError::PubkeyHashMismatch);
        }
        let digest = sighash_for_input(network_magic, &tx, idx, &si.spent_output)?;
        let sig = si.keypair.sign_digest(&digest)?;
        tx.inputs[idx].signature = sig;
    }

    validate_transaction_stateless(&tx)?;
    Ok(tx)
}

/// Performs stateless structural and monetary checks on a transaction.
pub fn validate_transaction_stateless(tx: &Transaction) -> Result<(), TxError> {
    if tx.version != Transaction::CURRENT_VERSION {
        return Err(TxError::UnsupportedVersion(tx.version));
    }
    if tx.inputs.is_empty() {
        return Err(TxError::EmptyInputs);
    }
    if tx.outputs.is_empty() {
        return Err(TxError::EmptyOutputs);
    }

    let mut total_out = 0u64;
    for out in &tx.outputs {
        if out.value == 0 || out.value > MAX_MONEY {
            return Err(TxError::InvalidOutputValue(out.value));
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or(TxError::OutputOverflow)?;
        if total_out > MAX_MONEY {
            return Err(TxError::OutputOverflow);
        }
    }

    if tx.is_coinbase() {
        let sig_len = tx.inputs[0].signature.len();
        if !(2..=100).contains(&sig_len) {
            return Err(TxError::InvalidCoinbasePayloadLength(sig_len));
        }
        return Ok(());
    }

    let mut seen = HashSet::with_capacity(tx.inputs.len());
    for input in &tx.inputs {
        if input.prev_out.is_null() {
            return Err(TxError::UnexpectedNullOutPoint);
        }
        if !seen.insert(input.prev_out) {
            return Err(TxError::DuplicateInput(input.prev_out));
        }
    }

    Ok(())
}

/// Performs full contextual UTXO, maturity, locktime, and signature verification on a non-coinbase transaction.
/// Returns the verified transaction fee in integer base units.
pub fn validate_transaction_contextual(
    tx: &Transaction,
    network_magic: [u8; 4],
    utxo_view: &dyn UtxoView,
    spend_height: u64,
    spend_timestamp: u64,
    coinbase_maturity: u64,
) -> Result<u64, TxError> {
    validate_transaction_stateless(tx)?;
    if tx.is_coinbase() {
        return Err(TxError::UnexpectedCoinbase);
    }

    if tx.lock_time > 0 {
        if tx.lock_time < 500_000_000 {
            if (tx.lock_time as u64) > spend_height {
                return Err(TxError::LockTimeNotReached {
                    lock_time: tx.lock_time,
                    spend_height,
                });
            }
        } else if (tx.lock_time as u64) > spend_timestamp {
            return Err(TxError::LockTimeNotReached {
                lock_time: tx.lock_time,
                spend_height,
            });
        }
    }

    let mut total_in = 0u64;
    for (idx, input) in tx.inputs.iter().enumerate() {
        let entry = utxo_view
            .get_utxo(&input.prev_out)
            .ok_or(TxError::MissingUtxo(input.prev_out))?;

        if entry.is_coinbase && spend_height < entry.height.saturating_add(coinbase_maturity) {
            return Err(TxError::ImmatureCoinbase {
                utxo_height: entry.height,
                spend_height,
                maturity: coinbase_maturity,
            });
        }

        if input.pubkey.len() != 33 || hash160(&input.pubkey) != entry.output.pubkey_hash {
            return Err(TxError::PubkeyHashMismatch);
        }

        let digest = sighash_for_input(network_magic, tx, idx, &entry.output)?;
        verify_signature(&input.pubkey, &digest, &input.signature)?;

        total_in = total_in
            .checked_add(entry.output.value)
            .ok_or(TxError::OutputOverflow)?;
        if total_in > MAX_MONEY {
            return Err(TxError::OutputOverflow);
        }
    }

    let total_out = tx
        .total_output_value()
        .map_err(|_| TxError::OutputOverflow)?;
    if total_in < total_out {
        return Err(TxError::InsufficientInputValue {
            total_in,
            total_out,
        });
    }

    Ok(total_in - total_out)
}

