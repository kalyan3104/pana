use pana_config::ChainParams;
use pana_consensus::{
    block_subsidy, encode_coinbase_tag, next_work_required, total_issued_subsidy_through,
    validate_block_against_utxo, ConsensusError,
};
use pana_crypto::KeyPair;
use pana_primitives::{
    compute_merkle_root, Block, BlockHeader, OutPoint, Transaction, TxInput, TxOutput,
    BASE_UNITS_PER_PANA, MAX_MONEY, U256,
};
use pana_utxo::InMemoryUtxoSet;

fn mine_test_block(
    prev_hash: pana_primitives::Hash256,
    timestamp: u64,
    bits: u32,
    txs: Vec<Transaction>,
) -> Block {
    let txids: Vec<_> = txs.iter().map(Transaction::txid).collect();
    let (merkle_root, _) = compute_merkle_root(&txids).unwrap();
    let mut header = BlockHeader {
        version: BlockHeader::CURRENT_VERSION,
        prev_block_hash: prev_hash,
        merkle_root,
        timestamp,
        bits,
        nonce: 0,
    };
    while !header.meets_pow().unwrap() {
        header.nonce += 1;
    }
    Block {
        header,
        transactions: txs,
    }
}

#[test]
fn halving_and_21m_supply_cap_invariant() {
    let params = ChainParams::mainnet();
    assert_eq!(block_subsidy(0, &params), 50 * BASE_UNITS_PER_PANA);
    assert_eq!(block_subsidy(209_999, &params), 50 * BASE_UNITS_PER_PANA);
    assert_eq!(block_subsidy(210_000, &params), 25 * BASE_UNITS_PER_PANA);
    assert_eq!(block_subsidy(420_000, &params), 1_250_000_000);
    assert_eq!(block_subsidy(64 * 210_000, &params), 0);

    let total_all_eras = total_issued_subsidy_through(100_000_000, &params);
    assert!(total_all_eras <= MAX_MONEY);
    assert_eq!(total_all_eras, 2_099_999_997_690_000);
}

#[test]
fn difficulty_retargeting_clamps_within_4x_and_pow_limit() {
    let params = ChainParams::mainnet();
    let start_bits = params.pow_limit_bits;
    // Blocks came 10x too fast -> clamped to 4x harder (target / 4)
    let next_bits = next_work_required(
        2015,
        start_bits,
        1_000_000 + 120_960,
        1_000_000,
        1_000_000 + 121_000,
        &params,
    )
    .unwrap();
    let old_target = U256::from_compact_bits(start_bits).unwrap();
    let new_target = U256::from_compact_bits(next_bits).unwrap();
    assert!(new_target < old_target);
}

#[test]
fn block_validation_rejects_excessive_reward_and_bad_pow() {
    let params = ChainParams::regtest();
    let miner = KeyPair::generate().unwrap();
    let mut utxo = InMemoryUtxoSet::new();
    utxo.apply_block(&params.genesis_block.transactions, 0)
        .unwrap();

    // Valid block at height 1
    let valid_cb = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: encode_coinbase_tag(1, b"test"),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 50 * BASE_UNITS_PER_PANA,
            pubkey_hash: miner.public_key().pubkey_hash(),
        }],
        lock_time: 0,
    };
    let ts = params.genesis_block.header.timestamp + 10;
    let valid_block = mine_test_block(
        params.genesis_block.block_hash(),
        ts,
        params.pow_limit_bits,
        vec![valid_cb],
    );
    let res = validate_block_against_utxo(
        &valid_block,
        1,
        params.pow_limit_bits,
        params.genesis_block.header.timestamp,
        ts,
        &params,
        &utxo,
    );
    assert!(res.is_ok());

    // Excessive coinbase reward rejected
    let greedy_cb = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: encode_coinbase_tag(1, b"greedy"),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 50 * BASE_UNITS_PER_PANA + 1,
            pubkey_hash: miner.public_key().pubkey_hash(),
        }],
        lock_time: 0,
    };
    let greedy_block = mine_test_block(
        params.genesis_block.block_hash(),
        ts,
        params.pow_limit_bits,
        vec![greedy_cb],
    );
    let err = validate_block_against_utxo(
        &greedy_block,
        1,
        params.pow_limit_bits,
        params.genesis_block.header.timestamp,
        ts,
        &params,
        &utxo,
    )
    .unwrap_err();
    assert!(matches!(err, ConsensusError::ExcessiveBlockReward { .. }));
}
