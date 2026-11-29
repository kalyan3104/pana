use thiserror::Error;

/// Errors returned by primitive parsing, encoding, target math, and amount operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrimitiveError {
    #[error("unexpected end of input while decoding")]
    UnexpectedEof,

    #[error("trailing {0} unread bytes after canonical decode")]
    TrailingBytes(usize),

    #[error("non-canonical CompactSize varint encoding")]
    NonCanonicalVarInt,

    #[error("collection or field exceeds maximum allowed length: {0}")]
    LengthLimitExceeded(usize),

    #[error("invalid hex string: {0}")]
    InvalidHex(String),

    #[error("invalid compact target bits: 0x{0:08x}")]
    InvalidCompactTarget(u32),

    #[error("monetary amount overflow or exceeds maximum supply")]
    AmountOverflow,

    #[error("invalid PANA decimal amount format: {0}")]
    InvalidAmountFormat(String),

    #[error("empty merkle tree input")]
    EmptyMerkleTree,
}

