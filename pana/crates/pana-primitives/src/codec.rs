use crate::error::PrimitiveError;
use crate::hash::Hash256;

/// Maximum number of inputs or outputs in a single transaction.
pub const MAX_TX_IO_COUNT: usize = 10_000;
/// Maximum byte length of signature / pubkey script fields.
pub const MAX_SCRIPT_BYTES: usize = 10_000;
/// Maximum number of transactions in a single block.
pub const MAX_BLOCK_TXS: usize = 100_000;

/// Deterministic, canonical, little-endian binary serialization for consensus objects.
pub trait CanonicalCodec: Sized {
    /// Appends the canonical encoding of `self` to `buf`.
    fn encode(&self, buf: &mut Vec<u8>);

    /// Decodes `Self` from the front of `cursor`, advancing `cursor`.
    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError>;

    /// Encodes `self` into a newly allocated byte vector.
    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        buf
    }

    /// Decodes `Self` from a complete byte slice, rejecting trailing bytes.
    fn from_bytes(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let mut cursor = bytes;
        let value = Self::decode_from(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(PrimitiveError::TrailingBytes(cursor.len()));
        }
        Ok(value)
    }
}

/// Reads exact `N` bytes from `cursor`.
pub fn read_exact<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], PrimitiveError> {
    if cursor.len() < N {
        return Err(PrimitiveError::UnexpectedEof);
    }
    let (head, tail) = cursor.split_at(N);
    *cursor = tail;
    let mut arr = [0u8; N];
    arr.copy_from_slice(head);
    Ok(arr)
}

/// Encodes a Bitcoin-style canonical CompactSize variable-length integer.
pub fn encode_varint(val: u64, buf: &mut Vec<u8>) {
    if val < 0xfd {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

/// Decodes a Bitcoin-style CompactSize variable-length integer, rejecting non-canonical encodings.
pub fn decode_varint(cursor: &mut &[u8]) -> Result<u64, PrimitiveError> {
    let prefix = read_exact::<1>(cursor)?[0];
    match prefix {
        0..=0xfc => Ok(prefix as u64),
        0xfd => {
            let v = u16::from_le_bytes(read_exact::<2>(cursor)?) as u64;
            if v < 0xfd {
                return Err(PrimitiveError::NonCanonicalVarInt);
            }
            Ok(v)
        }
        0xfe => {
            let v = u32::from_le_bytes(read_exact::<4>(cursor)?) as u64;
            if v <= 0xffff {
                return Err(PrimitiveError::NonCanonicalVarInt);
            }
            Ok(v)
        }
        0xff => {
            let v = u64::from_le_bytes(read_exact::<8>(cursor)?);
            if v <= 0xffff_ffff {
                return Err(PrimitiveError::NonCanonicalVarInt);
            }
            Ok(v)
        }
    }
}

/// Encodes a bounded byte slice with varint length prefix.
pub fn encode_bytes(bytes: &[u8], buf: &mut Vec<u8>) {
    encode_varint(bytes.len() as u64, buf);
    buf.extend_from_slice(bytes);
}

/// Decodes a bounded byte slice with varint length prefix.
pub fn decode_bytes(cursor: &mut &[u8], max_len: usize) -> Result<Vec<u8>, PrimitiveError> {
    let len = decode_varint(cursor)?;
    let len_usize =
        usize::try_from(len).map_err(|_| PrimitiveError::LengthLimitExceeded(max_len))?;
    if len_usize > max_len {
        return Err(PrimitiveError::LengthLimitExceeded(len_usize));
    }
    if cursor.len() < len_usize {
        return Err(PrimitiveError::UnexpectedEof);
    }
    let (head, tail) = cursor.split_at(len_usize);
    *cursor = tail;
    Ok(head.to_vec())
}

impl CanonicalCodec for u32 {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_le_bytes());
    }
    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        Ok(u32::from_le_bytes(read_exact::<4>(cursor)?))
    }
}

impl CanonicalCodec for u64 {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_le_bytes());
    }
    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        Ok(u64::from_le_bytes(read_exact::<8>(cursor)?))
    }
}

impl CanonicalCodec for Hash256 {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.0);
    }
    fn decode_from(cursor: &mut &[u8]) -> Result<Self, PrimitiveError> {
        Ok(Hash256(read_exact::<32>(cursor)?))
    }
}
