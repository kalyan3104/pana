use crate::error::PrimitiveError;
use crate::hash::{double_sha256, Hash256};

/// Computes the Bitcoin-style pairwise double-SHA256 Merkle root and reports whether
/// any adjacent duplicate pair was encountered (CVE-2012-2459 protection).
pub fn compute_merkle_root(txids: &[Hash256]) -> Result<(Hash256, bool), PrimitiveError> {
    if txids.is_empty() {
        return Err(PrimitiveError::EmptyMerkleTree);
    }

    let mut level: Vec<Hash256> = txids.to_vec();
    let mut mutated = false;

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                if level[i] == level[i + 1] {
                    mutated = true;
                }
                level[i + 1]
            } else {
                left
            };

            let mut pair = [0u8; 64];
            pair[..32].copy_from_slice(&left.0);
            pair[32..].copy_from_slice(&right.0);
            next_level.push(double_sha256(&pair));
            i += 2;
        }
        level = next_level;
    }

    Ok((level[0], mutated))
}

