use pana_primitives::{double_sha256, Block, BlockHeader, CanonicalCodec, Hash256, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Current PANA P2P protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Minimum compatible protocol version.
pub const MIN_PROTOCOL_VERSION: u32 = 1;
/// Maximum P2P frame payload size (8 MiB) to prevent memory exhaustion DoS.
pub const MAX_P2P_PAYLOAD: usize = 8 * 1024 * 1024;
/// Maximum inventory items per `Inv` or `GetData` message.
pub const MAX_INV_ITEMS: usize = 2_000;
/// Maximum headers per `Headers` message.
pub const MAX_HEADERS_PER_MSG: usize = 2_000;
/// Maximum peer addresses per `Addr` message.
pub const MAX_ADDR_ITEMS: usize = 256;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid network magic: expected {expected:?}, got {actual:?}")]
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },

    #[error("payload length {0} exceeds MAX_P2P_PAYLOAD")]
    PayloadTooLarge(usize),

    #[error("checksum mismatch on command {0}")]
    ChecksumMismatch(String),

    #[error("unknown or invalid command: {0}")]
    InvalidCommand(String),

    #[error("malformed message payload: {0}")]
    MalformedPayload(String),

    #[error("primitive codec error: {0}")]
    Primitive(#[from] pana_primitives::PrimitiveError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvType {
    Tx,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InvItem {
    pub kind: InvType,
    pub hash: Hash256,
}

/// PANA P2P wire messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    Version {
        protocol_version: u32,
        services: u64,
        timestamp: u64,
        best_height: u64,
        nonce: u64,
        user_agent: String,
        genesis_hash: Hash256,
    },
    Verack,
    Ping(u64),
    Pong(u64),
    GetAddr,
    Addr(Vec<String>),
    Inv(Vec<InvItem>),
    GetData(Vec<InvItem>),
    GetHeaders {
        locator: Vec<Hash256>,
        stop_hash: Hash256,
    },
    Headers(Vec<BlockHeader>),
    Block(Block),
    Tx(Transaction),
    Reject {
        code: u16,
        reason: String,
    },
}

impl P2pMessage {
    pub fn command(&self) -> &'static str {
        match self {
            P2pMessage::Version { .. } => "version",
            P2pMessage::Verack => "verack",
            P2pMessage::Ping(_) => "ping",
            P2pMessage::Pong(_) => "pong",
            P2pMessage::GetAddr => "getaddr",
            P2pMessage::Addr(_) => "addr",
            P2pMessage::Inv(_) => "inv",
            P2pMessage::GetData(_) => "getdata",
            P2pMessage::GetHeaders { .. } => "getheaders",
            P2pMessage::Headers(_) => "headers",
            P2pMessage::Block(_) => "block",
            P2pMessage::Tx(_) => "tx",
            P2pMessage::Reject { .. } => "reject",
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, P2pError> {
        match self {
            P2pMessage::Block(b) => Ok(b.to_bytes()),
            P2pMessage::Tx(tx) => Ok(tx.to_bytes()),
            other => {
                serde_json::to_vec(other).map_err(|e| P2pError::MalformedPayload(e.to_string()))
            }
        }
    }

    pub fn decode_payload(command: &str, payload: &[u8]) -> Result<Self, P2pError> {
        match command {
            "block" => Ok(P2pMessage::Block(Block::from_bytes(payload)?)),
            "tx" => Ok(P2pMessage::Tx(Transaction::from_bytes(payload)?)),
            "version" | "verack" | "ping" | "pong" | "getaddr" | "addr" | "inv" | "getdata"
            | "getheaders" | "headers" | "reject" => {
                let msg: P2pMessage = serde_json::from_slice(payload)
                    .map_err(|e| P2pError::MalformedPayload(e.to_string()))?;
                msg.validate_limits()?;
                Ok(msg)
            }
            other => Err(P2pError::InvalidCommand(other.to_string())),
        }
    }

    pub fn validate_limits(&self) -> Result<(), P2pError> {
        match self {
            P2pMessage::Addr(addrs) if addrs.len() > MAX_ADDR_ITEMS => {
                Err(P2pError::MalformedPayload("too many addr items".into()))
            }
            P2pMessage::Inv(items) | P2pMessage::GetData(items) if items.len() > MAX_INV_ITEMS => {
                Err(P2pError::MalformedPayload("too many inv items".into()))
            }
            P2pMessage::Headers(hdrs) if hdrs.len() > MAX_HEADERS_PER_MSG => {
                Err(P2pError::MalformedPayload("too many headers".into()))
            }
            P2pMessage::GetHeaders { locator, .. } if locator.len() > 128 => {
                Err(P2pError::MalformedPayload("locator too long".into()))
            }
            P2pMessage::Version { user_agent, .. } if user_agent.len() > 256 => {
                Err(P2pError::MalformedPayload("user_agent too long".into()))
            }
            _ => Ok(()),
        }
    }
}

/// Encodes and writes a framed P2P message with magic, 12-byte command, length, and 4-byte checksum.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    magic: [u8; 4],
    msg: &P2pMessage,
) -> Result<(), P2pError> {
    let payload = msg.encode_payload()?;
    if payload.len() > MAX_P2P_PAYLOAD {
        return Err(P2pError::PayloadTooLarge(payload.len()));
    }
    let mut cmd_bytes = [0u8; 12];
    let cmd = msg.command().as_bytes();
    cmd_bytes[..cmd.len().min(12)].copy_from_slice(&cmd[..cmd.len().min(12)]);

    let digest = double_sha256(&payload);
    let checksum = &digest.0[..4];

    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&magic);
    header[4..16].copy_from_slice(&cmd_bytes);
    header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[20..24].copy_from_slice(checksum);

    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and validates a framed P2P message from `reader`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_magic: [u8; 4],
) -> Result<P2pMessage, P2pError> {
    let mut header = [0u8; 24];
    reader.read_exact(&mut header).await?;

    let magic: [u8; 4] = header[0..4].try_into().expect("4 bytes");
    if magic != expected_magic {
        return Err(P2pError::MagicMismatch {
            expected: expected_magic,
            actual: magic,
        });
    }

    let cmd_raw = &header[4..16];
    let end = cmd_raw.iter().position(|&b| b == 0).unwrap_or(12);
    let command = std::str::from_utf8(&cmd_raw[..end])
        .map_err(|_| P2pError::InvalidCommand("non-utf8 command".into()))?
        .to_string();

    let len = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes")) as usize;
    if len > MAX_P2P_PAYLOAD {
        return Err(P2pError::PayloadTooLarge(len));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    let digest = double_sha256(&payload);
    if digest.0[..4] != header[20..24] {
        return Err(P2pError::ChecksumMismatch(command));
    }

    P2pMessage::decode_payload(&command, &payload)
}

/// Tracks misbehavior scores and ban expirations for peer IP addresses.
#[derive(Debug, Default)]
pub struct PeerScorer {
    scores: HashMap<IpAddr, i32>,
    banned_until: HashMap<IpAddr, u64>,
    ban_threshold: i32,
    ban_duration_secs: u64,
}

impl PeerScorer {
    pub fn new(ban_threshold: i32, ban_duration_secs: u64) -> Self {
        Self {
            scores: HashMap::new(),
            banned_until: HashMap::new(),
            ban_threshold: ban_threshold.min(-1),
            ban_duration_secs,
        }
    }

    /// Applies a penalty (negative delta) to `ip`. Returns `true` if the peer crossed the ban threshold.
    pub fn record_misbehavior(&mut self, ip: IpAddr, penalty: i32, now: u64) -> bool {
        let score = self.scores.entry(ip).or_insert(0);
        *score = score.saturating_sub(penalty.abs());
        if *score <= self.ban_threshold {
            self.banned_until
                .insert(ip, now.saturating_add(self.ban_duration_secs));
            true
        } else {
            false
        }
    }

    /// Rewards good behavior slightly (capped at +100).
    pub fn record_good(&mut self, ip: IpAddr, reward: i32) {
        let score = self.scores.entry(ip).or_insert(0);
        *score = (*score + reward.abs()).min(100);
    }

    pub fn is_banned(&mut self, ip: IpAddr, now: u64) -> bool {
        if let Some(&until) = self.banned_until.get(&ip) {
            if now < until {
                return true;
            }
            self.banned_until.remove(&ip);
            self.scores.insert(ip, 0);
        }
        false
    }

    pub fn score(&self, ip: IpAddr) -> i32 {
        self.scores.get(&ip).copied().unwrap_or(0)
    }
}
