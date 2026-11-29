use crate::error::PrimitiveError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Number of base units in 1 PANA (8 decimal places, matching Bitcoin's 10^8 precision).
pub const BASE_UNITS_PER_PANA: u64 = 100_000_000;

/// Maximum supply in whole PANA coins.
pub const MAX_SUPPLY_PANA: u64 = 21_000_000;

/// Maximum supply in integer base units: 21,000,000 * 100,000,000 = 2,100,000,000,000,000.
pub const MAX_MONEY: u64 = MAX_SUPPLY_PANA * BASE_UNITS_PER_PANA;

/// Default dust threshold in base units (546 base units = 0.00000546 PANA).
pub const DUST_THRESHOLD: u64 = 546;

/// Monetary amount represented strictly in integer base units (zero floating-point math).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct Amount(pub u64);

impl Amount {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(MAX_MONEY);

    /// Creates an `Amount` from integer base units, enforcing `<= MAX_MONEY`.
    pub const fn from_base_units(units: u64) -> Result<Self, PrimitiveError> {
        if units > MAX_MONEY {
            Err(PrimitiveError::AmountOverflow)
        } else {
            Ok(Self(units))
        }
    }

    /// Creates an `Amount` from whole PANA coins, enforcing `<= MAX_MONEY`.
    pub const fn from_pana(whole: u64) -> Result<Self, PrimitiveError> {
        match whole.checked_mul(BASE_UNITS_PER_PANA) {
            Some(units) if units <= MAX_MONEY => Ok(Self(units)),
            _ => Err(PrimitiveError::AmountOverflow),
        }
    }

    /// Returns raw integer base units.
    pub const fn base_units(self) -> u64 {
        self.0
    }

    /// Checked addition bounded by `MAX_MONEY`.
    pub const fn checked_add(self, rhs: Self) -> Result<Self, PrimitiveError> {
        match self.0.checked_add(rhs.0) {
            Some(v) if v <= MAX_MONEY => Ok(Self(v)),
            _ => Err(PrimitiveError::AmountOverflow),
        }
    }

    /// Checked subtraction.
    pub const fn checked_sub(self, rhs: Self) -> Result<Self, PrimitiveError> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Ok(Self(v)),
            None => Err(PrimitiveError::AmountOverflow),
        }
    }

    /// Parses a decimal string like `"50"`, `"12.5"`, or `"0.00000001"` into exact base units
    /// without using floating-point arithmetic.
    pub fn parse_pana(input: &str) -> Result<Self, PrimitiveError> {
        let s = input.trim();
        if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
            return Err(PrimitiveError::InvalidAmountFormat(input.to_string()));
        }
        let mut parts = s.split('.');
        let whole_str = parts.next().unwrap_or("");
        let frac_str = parts.next();
        if parts.next().is_some() {
            return Err(PrimitiveError::InvalidAmountFormat(input.to_string()));
        }

        if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PrimitiveError::InvalidAmountFormat(input.to_string()));
        }
        let whole: u64 = whole_str
            .parse()
            .map_err(|_| PrimitiveError::AmountOverflow)?;

        let frac_units: u64 = match frac_str {
            None => 0,
            Some(f) => {
                if f.is_empty() || f.len() > 8 || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PrimitiveError::InvalidAmountFormat(input.to_string()));
                }
                let mut padded = f.to_string();
                while padded.len() < 8 {
                    padded.push('0');
                }
                padded.parse().map_err(|_| PrimitiveError::AmountOverflow)?
            }
        };

        let total = whole
            .checked_mul(BASE_UNITS_PER_PANA)
            .and_then(|w| w.checked_add(frac_units))
            .ok_or(PrimitiveError::AmountOverflow)?;
        Self::from_base_units(total)
    }

    /// Formats the amount as exact fixed-point PANA with 8 decimal places.
    pub fn to_pana_string(self) -> String {
        let whole = self.0 / BASE_UNITS_PER_PANA;
        let frac = self.0 % BASE_UNITS_PER_PANA;
        format!("{whole}.{frac:08}")
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} PANA", self.to_pana_string())
    }
}
