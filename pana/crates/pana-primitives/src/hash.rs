use crate::error::PrimitiveError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// Computes single SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes double SHA-256 digest: SHA256(SHA256(data)).
pub fn double_sha256(data: &[u8]) -> Hash256 {
    let first = sha256(data);
    Hash256(sha256(&first))
}

/// A 32-byte cryptographic hash stored in internal little-endian byte order
/// and displayed/serialized in big-endian reversed hex (Bitcoin convention).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    /// All-zero hash constant.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a `Hash256` from raw internal bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw internal 32-byte slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses a big-endian display hex string (64 hex characters) into internal byte order.
    pub fn from_hex_reversed(hex_str: &str) -> Result<Self, PrimitiveError> {
        let trimmed = hex_str.trim();
        let bytes = hex::decode(trimmed).map_err(|e| PrimitiveError::InvalidHex(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(PrimitiveError::InvalidHex(format!(
                "expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        for (i, b) in bytes.into_iter().rev().enumerate() {
            out[i] = b;
        }
        Ok(Self(out))
    }

    /// Formats the hash in big-endian reversed hex (leading zeros represent low numeric value).
    pub fn to_hex_reversed(&self) -> String {
        let mut reversed = self.0;
        reversed.reverse();
        hex::encode(reversed)
    }

    /// Converts the internal little-endian bytes to a `U256` integer for PoW comparison.
    pub fn to_u256_le(&self) -> U256 {
        U256::from_le_bytes(&self.0)
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex_reversed())
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_reversed())
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex_reversed())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex_reversed(&s).map_err(serde::de::Error::custom)
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            if bytes.len() != 32 {
                return Err(serde::de::Error::custom("expected 32 bytes for Hash256"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Ok(Self(arr))
        }
    }
}

/// Exact 256-bit unsigned integer stored as four little-endian `u64` limbs.
/// Used for deterministic PoW target comparison, retargeting, and cumulative chainwork.
#[derive(Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    /// Constructs `U256` from a `u64`.
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    /// Constructs `U256` from a `u128`.
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    /// Constructs `U256` from 32 little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = i * 8;
            *limb = u64::from_le_bytes(bytes[start..start + 8].try_into().expect("8 bytes"));
        }
        Self(limbs)
    }

    /// Converts `U256` to 32 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let start = i * 8;
            out[start..start + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Converts `U256` to big-endian hex string.
    pub fn to_hex_be(&self) -> String {
        let mut bytes = self.to_le_bytes();
        bytes.reverse();
        hex::encode(bytes)
    }

    /// Parses big-endian hex string into `U256`.
    pub fn from_hex_be(s: &str) -> Result<Self, PrimitiveError> {
        let mut bytes =
            hex::decode(s.trim()).map_err(|e| PrimitiveError::InvalidHex(e.to_string()))?;
        if bytes.len() > 32 {
            return Err(PrimitiveError::InvalidHex(
                "U256 hex exceeds 32 bytes".into(),
            ));
        }
        let mut padded = [0u8; 32];
        bytes.reverse();
        padded[..bytes.len()].copy_from_slice(&bytes);
        Ok(Self::from_le_bytes(&padded))
    }

    /// Returns true if zero.
    pub const fn is_zero(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    /// Returns bit index of highest set bit + 1 (0 if zero).
    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, item) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            *item = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Saturating addition.
    pub fn saturating_add(self, rhs: Self) -> Self {
        self.checked_add(rhs).unwrap_or(Self::MAX)
    }

    /// Checked subtraction.
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        if self < rhs {
            return None;
        }
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for (i, item) in out.iter_mut().enumerate() {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                *item = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *item = diff as u64;
                borrow = 0;
            }
        }
        Some(Self(out))
    }

    /// Left shift by `shift` bits.
    pub fn shift_left(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, item) in out.iter_mut().enumerate().skip(word_shift) {
            let src = i - word_shift;
            let mut val = self.0[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                val |= self.0[src - 1] >> (64 - bit_shift);
            }
            *item = val;
        }
        Self(out)
    }

    /// Right shift by `shift` bits.
    pub fn shift_right(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, item) in out.iter_mut().enumerate().take(4 - word_shift) {
            let src = i + word_shift;
            let mut val = self.0[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                val |= self.0[src + 1] << (64 - bit_shift);
            }
            *item = val;
        }
        Self(out)
    }

    /// Multiplication with 512-bit intermediate, returning `(low_256, overflowed)`.
    pub fn overflowing_mul(self, rhs: Self) -> (Self, bool) {
        let mut acc = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128) + (acc[i + j] as u128) + carry;
                acc[i + j] = prod as u64;
                carry = prod >> 64;
            }
            acc[i + 4] = acc[i + 4].wrapping_add(carry as u64);
        }
        let overflow = acc[4] != 0 || acc[5] != 0 || acc[6] != 0 || acc[7] != 0;
        (Self([acc[0], acc[1], acc[2], acc[3]]), overflow)
    }

    /// Saturating multiplication by `u64`.
    pub fn saturating_mul_u64(self, rhs: u64) -> Self {
        let (res, overflow) = self.overflowing_mul(Self::from_u64(rhs));
        if overflow {
            Self::MAX
        } else {
            res
        }
    }

    /// Integer division `(self / rhs)`. Panics if `rhs` is zero.
    pub fn div_u256(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero(), "division by zero in U256");
        if self < rhs {
            return Self::ZERO;
        }
        if rhs == Self::ONE {
            return self;
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        let total_bits = self.bits();
        for bit in (0..total_bits).rev() {
            remainder = remainder.shift_left(1);
            let limb_idx = (bit / 64) as usize;
            let bit_idx = bit % 64;
            if (self.0[limb_idx] >> bit_idx) & 1 == 1 {
                remainder.0[0] |= 1;
            }
            if remainder >= rhs {
                remainder = remainder.checked_sub(rhs).expect("remainder >= rhs");
                quotient.0[limb_idx] |= 1u64 << bit_idx;
            }
        }
        quotient
    }

    /// Multiplies `self` by `num` and divides by `den` using 512-bit intermediate precision
    /// to avoid premature overflow during difficulty retargeting.
    pub fn mul_div_u64(self, num: u64, den: u64) -> Self {
        assert!(den != 0, "division by zero in mul_div_u64");
        // Multiply self (256-bit) by num (64-bit) into 320 bits (5 limbs).
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for (i, limb) in self.0.iter().enumerate() {
            let p = (*limb as u128) * (num as u128) + carry;
            prod[i] = p as u64;
            carry = p >> 64;
        }
        prod[4] = carry as u64;

        // Divide 320-bit number by 64-bit `den`.
        let mut rem = 0u128;
        let mut q = [0u64; 5];
        for i in (0..5).rev() {
            let cur = (rem << 64) | (prod[i] as u128);
            q[i] = (cur / (den as u128)) as u64;
            rem = cur % (den as u128);
        }
        if q[4] != 0 {
            Self::MAX
        } else {
            Self([q[0], q[1], q[2], q[3]])
        }
    }

    /// Decodes Bitcoin-style compact difficulty `bits` (`0xEEMMMMMM`) into a 256-bit target.
    pub fn from_compact_bits(bits: u32) -> Result<Self, PrimitiveError> {
        let exponent = (bits >> 24) as u8;
        let mantissa = bits & 0x00ff_ffff;

        // Negative flag (bit 23) or zero mantissa are invalid targets in PANA.
        if mantissa == 0 || (mantissa & 0x0080_0000) != 0 {
            return Err(PrimitiveError::InvalidCompactTarget(bits));
        }

        let target = if exponent <= 3 {
            let shift = 8 * (3 - exponent as u32);
            Self::from_u64((mantissa >> shift) as u64)
        } else {
            let shift = 8 * (exponent as u32 - 3);
            if shift >= 256 {
                return Err(PrimitiveError::InvalidCompactTarget(bits));
            }
            // Check overflow above 256 bits.
            let m = Self::from_u64(mantissa as u64);
            if m.bits() + shift > 256 {
                return Err(PrimitiveError::InvalidCompactTarget(bits));
            }
            m.shift_left(shift)
        };

        if target.is_zero() {
            return Err(PrimitiveError::InvalidCompactTarget(bits));
        }
        Ok(target)
    }

    /// Encodes a 256-bit target into Bitcoin-style compact `bits`.
    pub fn to_compact_bits(self) -> u32 {
        let mut size = self.bits().div_ceil(8);
        let mut compact: u32 = if size <= 3 {
            (self.0[0] << (8 * (3 - size))) as u32
        } else {
            let shifted = self.shift_right(8 * (size - 3));
            shifted.0[0] as u32
        };

        // If sign bit (0x0080_0000) is set, shift right by 8 bits and increment exponent.
        if (compact & 0x0080_0000) != 0 {
            compact >>= 8;
            size += 1;
        }
        (compact & 0x007f_ffff) | ((size & 0xff) << 24)
    }

    /// Computes Bitcoin-equivalent block work: `floor(2^256 / (target + 1))`
    /// computed as `floor((!target) / (target + 1)) + 1`.
    pub fn target_to_work(target: Self) -> Self {
        if target == Self::MAX {
            return Self::ONE;
        }
        let not_target = Self([!target.0[0], !target.0[1], !target.0[2], !target.0[3]]);
        let target_plus_one = target.checked_add(Self::ONE).expect("target < MAX");
        not_target
            .div_u256(target_plus_one)
            .saturating_add(Self::ONE)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256(0x{})", self.to_hex_be())
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", self.to_hex_be())
    }
}
