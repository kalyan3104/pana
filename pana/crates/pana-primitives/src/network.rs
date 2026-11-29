use serde::{Deserialize, Serialize};
use std::fmt;

/// Identifies which PANA network a node, wallet, or message belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkId {
    Mainnet,
    Testnet,
    Regtest,
    Custom(String),
}

impl NetworkId {
    /// Unique 4-byte network magic separating P2P traffic and signature domains across networks.
    /// Distinct from Bitcoin's magic bytes (`0xD9B4BEF9`, `0x0709110B`, etc.).
    pub fn magic(&self) -> [u8; 4] {
        match self {
            NetworkId::Mainnet => *b"PANA",
            NetworkId::Testnet => *b"TPAN",
            NetworkId::Regtest => *b"RPAN",
            NetworkId::Custom(name) => {
                let h = crate::hash::sha256(format!("PANA-CUSTOM-{name}").as_bytes());
                [h[0], h[1], h[2], h[3]]
            }
        }
    }

    /// Bech32 Human-Readable Part (HRP) for PANA addresses on this network.
    pub fn address_hrp(&self) -> &str {
        match self {
            NetworkId::Mainnet => "pana",
            NetworkId::Testnet => "tpana",
            NetworkId::Regtest => "rpana",
            NetworkId::Custom(_) => "cpana",
        }
    }

    /// Default P2P listening port.
    pub fn default_p2p_port(&self) -> u16 {
        match self {
            NetworkId::Mainnet => 9333,
            NetworkId::Testnet => 19333,
            NetworkId::Regtest => 29333,
            NetworkId::Custom(_) => 39333,
        }
    }

    /// Default JSON-RPC port.
    pub fn default_rpc_port(&self) -> u16 {
        match self {
            NetworkId::Mainnet => 9332,
            NetworkId::Testnet => 19332,
            NetworkId::Regtest => 29332,
            NetworkId::Custom(_) => 39332,
        }
    }

    /// Default HTTP REST API port.
    pub fn default_api_port(&self) -> u16 {
        match self {
            NetworkId::Mainnet => 9380,
            NetworkId::Testnet => 19380,
            NetworkId::Regtest => 29380,
            NetworkId::Custom(_) => 39380,
        }
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkId::Mainnet => f.write_str("mainnet"),
            NetworkId::Testnet => f.write_str("testnet"),
            NetworkId::Regtest => f.write_str("regtest"),
            NetworkId::Custom(name) => write!(f, "custom:{name}"),
        }
    }
}

