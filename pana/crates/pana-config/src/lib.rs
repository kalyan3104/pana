use pana_primitives::{
    compute_merkle_root, sha256, Block, BlockHeader, Hash256, NetworkId, OutPoint, Transaction,
    TxInput, TxOutput, BASE_UNITS_PER_PANA, MAX_MONEY,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error reading/writing config: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlDecode(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlEncode(#[from] toml::ser::Error),
    #[error("invalid network parameters: {0}")]
    InvalidParams(String),
}

/// Consensus and network specification parameters for a PANA network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainParams {
    pub network: NetworkId,
    /// Maximum supply in base units (21,000,000 * 100,000,000 = 2,100,000,000,000,000).
    pub max_supply: u64,
    /// Initial block subsidy in base units (50 PANA = 5,000,000,000).
    pub initial_subsidy: u64,
    /// Blocks between subsidy halvings (210,000 on Mainnet/Testnet).
    pub halving_interval: u64,
    /// Target interval between blocks in seconds (600s = 10 minutes).
    pub target_block_spacing_secs: u64,
    /// Number of blocks between difficulty adjustments (2,016).
    pub difficulty_adjustment_interval: u64,
    /// Minimum difficulty (maximum target) in compact bits.
    pub pow_limit_bits: u32,
    /// Whether minimum-difficulty blocks are allowed after 2x target spacing (Testnet/Regtest).
    pub allow_min_difficulty_blocks: bool,
    /// Disables difficulty retargeting (Regtest/local dev).
    pub no_retargeting: bool,
    /// Number of confirmations before a coinbase output may be spent.
    pub coinbase_maturity: u64,
    /// Maximum serialized block size in bytes.
    pub max_block_size_bytes: usize,
    /// Maximum allowed block timestamp ahead of median/local network time in seconds.
    pub max_future_block_time_secs: u64,
    /// Minimum transaction relay fee in base units per 1,000 bytes.
    pub min_relay_fee_per_kb: u64,
    /// Deterministic PANA genesis block for this network.
    pub genesis_block: Block,
}

impl ChainParams {
    /// Returns the official PANA Mainnet parameters.
    pub fn mainnet() -> Self {
        // Provably unspendable genesis burn address hash (no premine, no founder key).
        let genesis_burn_hash = genesis_burn_pubkey_hash();
        let pow_limit_bits = 0x1f00_ffff; // Initial CPU-mineable Mainnet target; retargets upward every 2,016 blocks.
        let genesis_block = build_genesis_block(
            b"PANA Mainnet Genesis 2026-11-11 :: Decentralized P2P Money Without Central Authority",
            1_794_340_000,
            pow_limit_bits,
            50 * BASE_UNITS_PER_PANA,
            genesis_burn_hash,
        );

        Self {
            network: NetworkId::Mainnet,
            max_supply: MAX_MONEY,
            initial_subsidy: 50 * BASE_UNITS_PER_PANA,
            halving_interval: 210_000,
            target_block_spacing_secs: 600,
            difficulty_adjustment_interval: 2_016,
            pow_limit_bits,
            allow_min_difficulty_blocks: false,
            no_retargeting: false,
            coinbase_maturity: 100,
            max_block_size_bytes: 4_000_000,
            max_future_block_time_secs: 7_200,
            min_relay_fee_per_kb: 1_000,
            genesis_block,
        }
    }

    /// Returns PANA Testnet parameters.
    pub fn testnet() -> Self {
        let genesis_burn_hash = genesis_burn_pubkey_hash();
        let pow_limit_bits = 0x200f_ffff;
        let genesis_block = build_genesis_block(
            b"PANA Testnet Genesis 2026-11-11 :: Public Test Network",
            1_794_340_100,
            pow_limit_bits,
            50 * BASE_UNITS_PER_PANA,
            genesis_burn_hash,
        );

        Self {
            network: NetworkId::Testnet,
            max_supply: MAX_MONEY,
            initial_subsidy: 50 * BASE_UNITS_PER_PANA,
            halving_interval: 210_000,
            target_block_spacing_secs: 600,
            difficulty_adjustment_interval: 2_016,
            pow_limit_bits,
            allow_min_difficulty_blocks: true,
            no_retargeting: false,
            coinbase_maturity: 20,
            max_block_size_bytes: 4_000_000,
            max_future_block_time_secs: 7_200,
            min_relay_fee_per_kb: 1_000,
            genesis_block,
        }
    }

    /// Returns PANA Regtest (local development & automated test network) parameters.
    pub fn regtest() -> Self {
        let genesis_burn_hash = genesis_burn_pubkey_hash();
        let pow_limit_bits = 0x207f_ffff;
        let genesis_block = build_genesis_block(
            b"PANA Regtest Genesis 2026-11-11 :: Local Deterministic Development Chain",
            1_794_340_200,
            pow_limit_bits,
            50 * BASE_UNITS_PER_PANA,
            genesis_burn_hash,
        );

        Self {
            network: NetworkId::Regtest,
            max_supply: MAX_MONEY,
            initial_subsidy: 50 * BASE_UNITS_PER_PANA,
            halving_interval: 210_000,
            target_block_spacing_secs: 600,
            difficulty_adjustment_interval: 2_016,
            pow_limit_bits,
            allow_min_difficulty_blocks: true,
            no_retargeting: true,
            coinbase_maturity: 2,
            max_block_size_bytes: 4_000_000,
            max_future_block_time_secs: 7_200,
            min_relay_fee_per_kb: 1_000,
            genesis_block,
        }
    }

    /// Returns parameters for a custom local network name.
    pub fn custom(name: &str) -> Self {
        let mut params = Self::regtest();
        params.network = NetworkId::Custom(name.to_string());
        let tag = format!("PANA Custom Genesis ({name})");
        params.genesis_block = build_genesis_block(
            tag.as_bytes(),
            1_794_340_300,
            params.pow_limit_bits,
            params.initial_subsidy,
            genesis_burn_pubkey_hash(),
        );
        params
    }

    /// Looks up `ChainParams` for any `NetworkId`.
    pub fn for_network(network: &NetworkId) -> Self {
        match network {
            NetworkId::Mainnet => Self::mainnet(),
            NetworkId::Testnet => Self::testnet(),
            NetworkId::Regtest => Self::regtest(),
            NetworkId::Custom(name) => Self::custom(name),
        }
    }

    /// Validates parameter invariants (integer supply bounds, non-zero intervals).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_supply != MAX_MONEY {
            return Err(ConfigError::InvalidParams(
                "max_supply must equal 21,000,000 PANA in base units".into(),
            ));
        }
        if self.halving_interval == 0 || self.difficulty_adjustment_interval == 0 {
            return Err(ConfigError::InvalidParams(
                "halving_interval and difficulty_adjustment_interval must be > 0".into(),
            ));
        }
        if self.target_block_spacing_secs == 0 {
            return Err(ConfigError::InvalidParams(
                "target_block_spacing_secs must be > 0".into(),
            ));
        }
        if !self
            .genesis_block
            .header
            .meets_pow()
            .map_err(|e| ConfigError::InvalidParams(e.to_string()))?
        {
            return Err(ConfigError::InvalidParams(
                "genesis block does not satisfy PoW target".into(),
            ));
        }
        Ok(())
    }
}

/// Provably unspendable 20-byte hash for the genesis coinbase output (no premine).
pub fn genesis_burn_pubkey_hash() -> [u8; 20] {
    let digest = sha256(b"PANA_PROVABLY_UNSPENDABLE_GENESIS_BURN_NO_PREMINE_V1");
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

/// Deterministically constructs and solves a unique genesis block for `bits`.
pub fn build_genesis_block(
    tag: &[u8],
    timestamp: u64,
    bits: u32,
    subsidy: u64,
    pubkey_hash: [u8; 20],
) -> Block {
    let mut sig_data = b"height:0|".to_vec();
    sig_data.extend_from_slice(tag);

    let coinbase = Transaction {
        version: Transaction::CURRENT_VERSION,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: sig_data,
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: subsidy,
            pubkey_hash,
        }],
        lock_time: 0,
    };

    let (merkle_root, _) =
        compute_merkle_root(&[coinbase.txid()]).expect("single tx merkle cannot fail");

    let mut header = BlockHeader {
        version: BlockHeader::CURRENT_VERSION,
        prev_block_hash: Hash256::ZERO,
        merkle_root,
        timestamp,
        bits,
        nonce: 0,
    };

    while !header.meets_pow().unwrap_or(false) {
        header.nonce = header.nonce.wrapping_add(1);
    }

    Block {
        header,
        transactions: vec![coinbase],
    }
}

/// Runtime node configuration loaded from TOML and/or CLI arguments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub network: NetworkId,
    pub data_dir: PathBuf,
    pub p2p_bind: String,
    pub rpc_bind: String,
    pub api_bind: String,
    pub seed_peers: Vec<String>,
    pub dns_seeds: Vec<String>,
    pub max_inbound_peers: usize,
    pub max_outbound_peers: usize,
    pub mining_enabled: bool,
    pub mining_address: Option<String>,
    /// Optional number of recent full block bodies to keep when pruning is enabled (`None` = archival).
    pub pruning_keep_blocks: Option<u64>,
    /// Optional override for coinbase maturity on custom/regtest networks.
    pub coinbase_maturity_override: Option<u64>,
    /// Optional override for halving interval on custom/regtest networks.
    pub halving_interval_override: Option<u64>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self::for_network(NetworkId::Regtest)
    }
}

impl NodeConfig {
    /// Builds a sensible default `NodeConfig` for the given network.
    pub fn for_network(network: NetworkId) -> Self {
        let p2p_port = network.default_p2p_port();
        let rpc_port = network.default_rpc_port();
        let api_port = network.default_api_port();
        let dir_name = network.to_string().replace(':', "_");
        Self {
            network,
            data_dir: PathBuf::from(format!(".pana-data/{dir_name}")),
            p2p_bind: format!("127.0.0.1:{p2p_port}"),
            rpc_bind: format!("127.0.0.1:{rpc_port}"),
            api_bind: format!("127.0.0.1:{api_port}"),
            seed_peers: Vec::new(),
            dns_seeds: Vec::new(),
            max_inbound_peers: 32,
            max_outbound_peers: 8,
            mining_enabled: false,
            mining_address: None,
            pruning_keep_blocks: None,
            coinbase_maturity_override: None,
            halving_interval_override: None,
        }
    }

    /// Resolves effective `ChainParams` applying safe regtest/custom overrides if present.
    pub fn chain_params(&self) -> Result<ChainParams, ConfigError> {
        let mut params = ChainParams::for_network(&self.network);
        if matches!(self.network, NetworkId::Regtest | NetworkId::Custom(_)) {
            if let Some(m) = self.coinbase_maturity_override {
                params.coinbase_maturity = m;
            }
            if let Some(h) = self.halving_interval_override {
                params.halving_interval = h;
            }
        }
        params.validate()?;
        Ok(params)
    }

    /// Loads `NodeConfig` from a TOML file.
    pub fn from_toml_file(path: &std::path::Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Writes `NodeConfig` to a TOML file.
    pub fn to_toml_file(&self, path: &std::path::Path) -> Result<(), ConfigError> {
        let content = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
        Ok(())
    }
}

