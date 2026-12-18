use pana_crypto::{
    derive_keypair, generate_mnemonic, mnemonic_to_seed, Address, CryptoError, EncryptedBlob,
    KeyPair, DEFAULT_KDF_ITERATIONS,
};
use pana_primitives::{CanonicalCodec, Hash256, NetworkId, Transaction, TxOutput};
use pana_transaction::{create_signed_transaction, SigningInput, TxError};
use pana_utxo::{select_utxos, SpendableUtxo, UtxoError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("UTXO selection error: {0}")]
    Utxo(#[from] UtxoError),
    #[error("HTTP node API error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("node API returned error: {0}")]
    NodeRejected(String),
    #[error("wallet file already exists: {0}")]
    AlreadyExists(String),
    #[error("missing signing key for UTXO pubkey_hash")]
    MissingKeyForUtxo,
    #[error("wallet address metadata does not match the encrypted seed")]
    InvalidMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedAddressRecord {
    pub index: u32,
    pub address: String,
    pub pubkey_hash_hex: String,
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Zeroize)]
struct WalletSecretPayload {
    mnemonic: String,
}

impl Drop for WalletSecretPayload {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

/// Local encrypted PANA wallet file. Public addresses are readable without unlocking;
/// private keys and mnemonic phrases remain AES-256-GCM encrypted at rest and are NEVER
/// sent over HTTP or logged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletStore {
    pub name: String,
    pub network: NetworkId,
    pub next_index: u32,
    pub addresses: Vec<DerivedAddressRecord>,
    pub encrypted_secret: EncryptedBlob,
    #[serde(skip)]
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltTransaction {
    pub txid: Hash256,
    pub raw_tx_hex: String,
    pub fee: u64,
    pub change: u64,
    pub tx: Transaction,
}

impl WalletStore {
    /// Creates a brand new encrypted wallet with a fresh BIP-39 mnemonic and initial receiving address.
    /// Returns `(WalletStore, mnemonic_for_backup)`.
    pub fn create(
        path: &Path,
        name: &str,
        network: NetworkId,
        passphrase: &str,
        word_count: usize,
        kdf_iterations: Option<u32>,
    ) -> Result<(Self, Zeroizing<String>), WalletError> {
        if path.exists() {
            return Err(WalletError::AlreadyExists(path.display().to_string()));
        }
        let mnemonic = Zeroizing::new(generate_mnemonic(word_count)?);
        let store = Self::create_from_mnemonic_internal(
            path,
            name,
            network,
            &mnemonic,
            passphrase,
            kdf_iterations.unwrap_or(DEFAULT_KDF_ITERATIONS),
        )?;
        Ok((store, mnemonic))
    }

    /// Restores a wallet from an existing BIP-39 mnemonic phrase and encrypts it locally.
    pub fn restore(
        path: &Path,
        name: &str,
        network: NetworkId,
        mnemonic: &str,
        passphrase: &str,
        kdf_iterations: Option<u32>,
    ) -> Result<Self, WalletError> {
        if path.exists() {
            return Err(WalletError::AlreadyExists(path.display().to_string()));
        }
        Self::create_from_mnemonic_internal(
            path,
            name,
            network,
            mnemonic.trim(),
            passphrase,
            kdf_iterations.unwrap_or(DEFAULT_KDF_ITERATIONS),
        )
    }

    fn create_from_mnemonic_internal(
        path: &Path,
        name: &str,
        network: NetworkId,
        mnemonic: &str,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Self, WalletError> {
        let seed = Zeroizing::new(mnemonic_to_seed(mnemonic, "")?);
        let kp0 = derive_keypair(&seed, 0, 0, 0)?;

        let addr0 = kp0.public_key().to_address(&network)?;
        let secret_payload = WalletSecretPayload {
            mnemonic: mnemonic.to_string(),
        };
        let secret_bytes = Zeroizing::new(serde_json::to_vec(&secret_payload)?);
        let encrypted_secret =
            EncryptedBlob::encrypt_with_iterations(&secret_bytes, passphrase, iterations)?;

        let store = Self {
            name: name.to_string(),
            network,
            next_index: 1,
            addresses: vec![DerivedAddressRecord {
                index: 0,
                address: addr0.to_string(),
                pubkey_hash_hex: hex::encode(kp0.public_key().pubkey_hash()),
                label: Some("default".into()),
            }],
            encrypted_secret,
            path: path.to_path_buf(),
        };
        store.write_atomic(true)?;
        Ok(store)
    }

    /// Loads an existing wallet file (does not require passphrase until signing/deriving/exporting).
    pub fn open(path: &Path) -> Result<Self, WalletError> {
        let raw = std::fs::read_to_string(path)?;
        let mut store: Self = serde_json::from_str(&raw)?;
        store.path = path.to_path_buf();
        Ok(store)
    }

    pub fn save(&self) -> Result<(), WalletError> {
        self.write_atomic(false)
    }

    fn write_atomic(&self, create: bool) -> Result<(), WalletError> {
        use std::io::Write;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(dir)?;
        staged.write_all(json.as_bytes())?;
        staged.as_file().sync_all()?;
        if create {
            staged.persist_noclobber(&self.path).map_err(|e| e.error)?;
        } else {
            staged.persist(&self.path).map_err(|e| e.error)?;
        }
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Exports the decrypted mnemonic phrase for explicit user backup.
    pub fn export_mnemonic(&self, passphrase: &str) -> Result<Zeroizing<String>, WalletError> {
        let payload = self.unlock_payload(passphrase)?;
        Ok(Zeroizing::new(payload.mnemonic.clone()))
    }

    /// Derives the next receiving address (`index = self.next_index`) and saves the wallet metadata.
    pub fn derive_new_address(
        &mut self,
        passphrase: &str,
        label: Option<String>,
    ) -> Result<DerivedAddressRecord, WalletError> {
        let payload = self.unlock_payload(passphrase)?;
        let seed = Zeroizing::new(mnemonic_to_seed(&payload.mnemonic, "")?);
        let idx = self.next_index;
        let kp = derive_keypair(&seed, 0, 0, idx)?;

        let addr = kp.public_key().to_address(&self.network)?;
        let rec = DerivedAddressRecord {
            index: idx,
            address: addr.to_string(),
            pubkey_hash_hex: hex::encode(kp.public_key().pubkey_hash()),
            label,
        };
        self.addresses.push(rec.clone());
        self.next_index = idx.saturating_add(1);
        self.save()?;
        Ok(rec)
    }

    /// Selects UTXOs, builds, and signs a transaction completely offline in local memory.
    /// Private keys are zeroized before returning.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign_tx(
        &self,
        passphrase: &str,
        to_address: &str,
        amount_base_units: u64,
        fee_per_kb: u64,
        spendable_utxos: &[SpendableUtxo],
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<BuiltTransaction, WalletError> {
        let target_addr = Address::parse(to_address, &self.network)?;
        let selection = select_utxos(
            spendable_utxos,
            amount_base_units,
            fee_per_kb,
            current_height,
            coinbase_maturity,
        )?;

        let payload = self.unlock_payload(passphrase)?;
        let seed = Zeroizing::new(mnemonic_to_seed(&payload.mnemonic, "")?);

        // Build lookup map of pubkey_hash -> KeyPair for derived wallet addresses.
        let mut key_map: HashMap<[u8; 20], KeyPair> = HashMap::new();
        if self.addresses.is_empty() || self.next_index as usize != self.addresses.len() {
            return Err(WalletError::InvalidMetadata);
        }
        for (index, rec) in self.addresses.iter().enumerate() {
            if rec.index as usize != index {
                return Err(WalletError::InvalidMetadata);
            }
            let kp = derive_keypair(&seed, 0, 0, rec.index)?;
            if kp.public_key().to_address(&self.network)?.to_string() != rec.address
                || hex::encode(kp.public_key().pubkey_hash()) != rec.pubkey_hash_hex
            {
                return Err(WalletError::InvalidMetadata);
            }
            key_map.insert(kp.public_key().pubkey_hash(), kp);
        }

        let mut signing_inputs = Vec::with_capacity(selection.selected.len());
        for u in selection.selected {
            let kp = key_map
                .get(&u.entry.output.pubkey_hash)
                .ok_or(WalletError::MissingKeyForUtxo)?
                .clone();
            signing_inputs.push(SigningInput {
                outpoint: u.outpoint,
                spent_output: u.entry.output,
                keypair: kp,
                sequence: u32::MAX,
            });
        }

        let mut outputs = vec![TxOutput {
            value: amount_base_units,
            pubkey_hash: target_addr.pubkey_hash(),
        }];
        if selection.change_value > 0 {
            let change_addr = Address::parse(&self.addresses[0].address, &self.network)?;
            outputs.push(TxOutput {
                value: selection.change_value,
                pubkey_hash: change_addr.pubkey_hash(),
            });
        }

        let tx = create_signed_transaction(self.network.magic(), signing_inputs, outputs, 0)?;
        let txid = tx.txid();
        let raw_tx_hex = hex::encode(tx.to_bytes());

        Ok(BuiltTransaction {
            txid,
            raw_tx_hex,
            fee: selection.fee,
            change: selection.change_value,
            tx,
        })
    }

    fn unlock_payload(&self, passphrase: &str) -> Result<WalletSecretPayload, WalletError> {
        let plain = Zeroizing::new(self.encrypted_secret.decrypt(passphrase)?);
        let payload: WalletSecretPayload = serde_json::from_slice(&plain)?;
        Ok(payload)
    }
}

/// Read-only + broadcast HTTP client talking to a PANA node's REST API (`pana-api`).
/// Never transmits private keys or seed phrases.
#[derive(Clone)]
pub struct NodeApiClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBalanceResponse {
    pub address: String,
    pub confirmed_balance: u64,
    pub immature_balance: u64,
    pub pending_outgoing: u64,
    pub spendable_balance: u64,
    pub utxos: Vec<SpendableUtxo>,
    pub txids: Vec<String>,
}

impl NodeApiClient {
    pub fn with_client(base_url: &str, http: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        }
    }
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }

    pub async fn chain_summary(&self) -> Result<serde_json::Value, WalletError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/chain/summary", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(WalletError::NodeRejected(resp.text().await?));
        }
        Ok(resp.json().await?)
    }

    pub async fn address_info(&self, address: &str) -> Result<AddressBalanceResponse, WalletError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/address/{address}", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(WalletError::NodeRejected(resp.text().await?));
        }
        Ok(resp.json().await?)
    }

    pub async fn tx_info(&self, txid: &str) -> Result<serde_json::Value, WalletError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/tx/{txid}", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(WalletError::NodeRejected(resp.text().await?));
        }
        Ok(resp.json().await?)
    }

    pub async fn broadcast_tx(&self, raw_tx_hex: &str) -> Result<serde_json::Value, WalletError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/tx/broadcast", self.base_url))
            .json(&serde_json::json!({ "raw_tx_hex": raw_tx_hex }))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(WalletError::NodeRejected(resp.text().await?));
        }
        Ok(resp.json().await?)
    }
}
