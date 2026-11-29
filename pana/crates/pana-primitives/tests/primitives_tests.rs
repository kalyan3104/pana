use pana_primitives::codec::{decode_varint, encode_varint};
use pana_primitives::{
    compute_merkle_root, double_sha256, sha256, Amount, Block, BlockHeader, CanonicalCodec,
    Hash256, OutPoint, PrimitiveError, Transaction, TxInput, TxOutput, BASE_UNITS_PER_PANA,
    BLOCK_HEADER_SIZE, MAX_MONEY, U256,
};
use proptest::prelude::*;

#[test]
fn sha256_known_vector() {
    // NIST SHA-256 vector for "abc"
    let digest = sha256(b"abc");
    assert_eq!(
        hex::encode(digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Double SHA-256("hello")
    let d = double_sha256(b"hello");
    assert_eq!(
        hex::encode(d.as_bytes()),
        "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"
    );
}

#[test]
fn amount_integer_precision_and_overflow() {
    assert_eq!(Amount::from_pana(50).unwrap().base_units(), 5_000_000_000);
    assert_eq!(
        Amount::from_pana(50).unwrap().to_pana_string(),
        "50.00000000"
    );
    assert_eq!(
        Amount::parse_pana("12.3456789").unwrap().base_units(),
        1_234_567_890
    );
    assert_eq!(Amount::parse_pana("0.00000001").unwrap().base_units(), 1);
    assert!(Amount::parse_pana("0.000000001").is_err());
    assert!(Amount::parse_pana("-1").is_err());
    assert!(Amount::from_base_units(MAX_MONEY + 1).is_err());
    assert_eq!(
        Amount::from_base_units(MAX_MONEY)
            .unwrap()
            .checked_add(Amount(1)),
        Err(PrimitiveError::AmountOverflow)
    );
    assert_eq!(BASE_UNITS_PER_PANA, 100_000_000);
}

#[test]
fn compact_bits_roundtrip_and_bitcoin_vector() {
    // Bitcoin genesis target compact bits: 0x1d00ffff
    let bits = 0x1d00_ffffu32;
    let target = U256::from_compact_bits(bits).unwrap();
    assert_eq!(target.to_compact_bits(), bits);
    assert_eq!(
        target.to_hex_be(),
        "00000000ffff0000000000000000000000000000000000000000000000000000"
    );

    // Negative sign bit and zero mantissa must fail
    assert!(U256::from_compact_bits(0x1d80_ffff).is_err());
    assert!(U256::from_compact_bits(0x1d00_0000).is_err());
}

#[test]
fn varint_rejects_non_canonical() {
    // 0xfd followed by 0x0010 (< 0xfd) is non-canonical
    let mut slice: &[u8] = &[0xfd, 0x10, 0x00];
    assert_eq!(
        decode_varint(&mut slice),
        Err(PrimitiveError::NonCanonicalVarInt)
    );

    // Canonical roundtrip across boundaries
    for v in [0u64, 1, 252, 253, 65535, 65536, 0xffff_ffff, 0x1_0000_0000] {
        let mut buf = Vec::new();
        encode_varint(v, &mut buf);
        let mut cur = buf.as_slice();
        assert_eq!(decode_varint(&mut cur).unwrap(), v);
        assert!(cur.is_empty());
    }
}

#[test]
fn block_and_tx_canonical_codec_roundtrip() {
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: b"height:0".to_vec(),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 50 * BASE_UNITS_PER_PANA,
            pubkey_hash: [0x42; 20],
        }],
        lock_time: 0,
    };

    assert!(coinbase.is_coinbase());
    let (merkle_root, mutated) = compute_merkle_root(&[coinbase.txid()]).unwrap();
    assert!(!mutated);
    assert_eq!(merkle_root, coinbase.txid());

    let header = BlockHeader {
        version: BlockHeader::CURRENT_VERSION,
        prev_block_hash: Hash256::ZERO,
        merkle_root,
        timestamp: 1_762_800_000,
        bits: 0x207f_ffff,
        nonce: 42,
    };
    assert_eq!(header.to_bytes().len(), BLOCK_HEADER_SIZE);

    let block = Block {
        header,
        transactions: vec![coinbase],
    };

    let bytes = block.to_bytes();
    let decoded = Block::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, block);

    let mut with_trailing = bytes.clone();
    with_trailing.push(0x00);
    assert_eq!(
        Block::from_bytes(&with_trailing),
        Err(PrimitiveError::TrailingBytes(1))
    );
}

#[test]
fn merkle_detects_duplicate_mutation() {
    let h1 = double_sha256(b"tx1");
    let h2 = double_sha256(b"tx2");
    let h3 = double_sha256(b"tx3");
    let (root_clean, mutated_clean) = compute_merkle_root(&[h1, h2]).unwrap();
    assert!(!mutated_clean);

    let (root_dup, mutated_dup) = compute_merkle_root(&[h1, h2, h1, h2]).unwrap();
    assert!(mutated_dup);
    assert_ne!(root_clean, root_dup);

    // CVE-2012-2459 vector: [h1, h2, h3] and [h1, h2, h3, h3] produce the SAME root,
    // but the 4-tx version must be flagged as mutated!
    let (root_odd, mutated_odd) = compute_merkle_root(&[h1, h2, h3]).unwrap();
    assert!(!mutated_odd);
    let (root_tail_dup, mutated_tail) = compute_merkle_root(&[h1, h2, h3, h3]).unwrap();
    assert!(mutated_tail);
    assert_eq!(root_odd, root_tail_dup);
}

proptest! {
    #[test]
    fn u256_compact_bits_preserves_valid_targets(
        mantissa in 1u32..0x007f_ffffu32,
        exponent in 3u32..32u32,
    ) {
        let bits = (exponent << 24) | mantissa;
        let target = U256::from_compact_bits(bits).unwrap();
        let roundtrip = target.to_compact_bits();
        let target2 = U256::from_compact_bits(roundtrip).unwrap();
        prop_assert_eq!(target, target2);
    }

    #[test]
    fn tx_codec_roundtrip(
        version in any::<u32>(),
        value in 0u64..MAX_MONEY,
        lock_time in any::<u32>(),
        sig in prop::collection::vec(any::<u8>(), 0..128),
        pk in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let tx = Transaction {
            version,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: double_sha256(&sig), vout: 0 },
                signature: sig,
                pubkey: pk,
                sequence: 0xffff_ffff,
            }],
            outputs: vec![TxOutput {
                value,
                pubkey_hash: [0x11; 20],
            }],
            lock_time,
        };
        let encoded = tx.to_bytes();
        let decoded = Transaction::from_bytes(&encoded).unwrap();
        prop_assert_eq!(tx, decoded);
    }
}
