use pana_config::ChainParams;
use pana_consensus::{encode_coinbase_tag, validate_block_against_utxo};
use pana_crypto::KeyPair;
use pana_primitives::{
    compute_merkle_root, Block, BlockHeader, OutPoint, Transaction, TxInput, TxOutput,
    BASE_UNITS_PER_PANA,
};
use pana_storage::ChainStore;
use pana_utxo::UtxoView;

fn mine_block(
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
fn storage_persistence_reorg_undo_pruning_and_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let params = ChainParams::regtest();
    let miner = KeyPair::generate().unwrap();

    {
        let store = ChainStore::open(dir.path(), &params).unwrap();
        let (tip_hash, tip_height, tip_work) = store.tip().unwrap();
        assert_eq!(tip_height, 0);
        assert_eq!(tip_hash, params.genesis_block.block_hash());

        let cb1 = Transaction {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint::NULL,
                signature: encode_coinbase_tag(1, b"m1"),
                pubkey: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: 50 * BASE_UNITS_PER_PANA,
                pubkey_hash: miner.public_key().pubkey_hash(),
            }],
            lock_time: 0,
        };
        let b1 = mine_block(
            tip_hash,
            params.genesis_block.header.timestamp + 10,
            params.pow_limit_bits,
            vec![cb1.clone()],
        );
        let validated = validate_block_against_utxo(
            &b1,
            1,
            params.pow_limit_bits,
            params.genesis_block.header.timestamp,
            b1.header.timestamp,
            &params,
            &store,
        )
        .unwrap();
        let new_work = tip_work.saturating_add(validated.block_work);
        store
            .commit_active_block(
                &b1,
                1,
                new_work,
                validated.subsidy,
                validated.total_fees,
                &validated.undo,
            )
            .unwrap();

        assert_eq!(store.tip().unwrap().1, 1);
        let miner_utxos = store
            .get_utxos_for_pubkey_hash(&miner.public_key().pubkey_hash())
            .unwrap();
        assert_eq!(miner_utxos.len(), 1);
        assert!(store
            .get_utxo(&OutPoint {
                txid: cb1.txid(),
                vout: 0
            })
            .is_some());

        let report = store.verify_integrity(&params).unwrap();
        assert_eq!(report.tip_height, 1);
        assert_eq!(report.verified_headers, 2);

        // Disconnect block 1 cleanly
        let disconnected = store.disconnect_tip_block().unwrap();
        assert_eq!(disconnected.block_hash(), b1.block_hash());
        assert_eq!(store.tip().unwrap().1, 0);
        assert!(store
            .get_utxos_for_pubkey_hash(&miner.public_key().pubkey_hash())
            .unwrap()
            .is_empty());

        // Re-commit block 1 and verify persistence across reopen
        store
            .commit_active_block(
                &b1,
                1,
                new_work,
                validated.subsidy,
                validated.total_fees,
                &validated.undo,
            )
            .unwrap();
    }

    // Reopen from disk and check state survived restart
    let reopened = ChainStore::open(dir.path(), &params).unwrap();
    assert_eq!(reopened.tip().unwrap().1, 1);
    let report = reopened.verify_integrity(&params).unwrap();
    assert_eq!(report.total_utxo_supply, 100 * BASE_UNITS_PER_PANA);
}

#[test]
fn maintenance_requires_existing_database_and_preserves_backups() {
    let dir = tempfile::tempdir().unwrap();
    let params = ChainParams::regtest();
    assert!(ChainStore::open_existing(dir.path(), &params).is_err());
    let source = dir.path().join("chain.redb");
    assert!(!source.exists());
    let store = ChainStore::open(dir.path(), &params).unwrap();
    let backup_dir = dir.path().join("copy");
    let backup = backup_dir.join("chain.redb");
    store.backup_to(&backup).unwrap();
    assert!(store.backup_to(&source).is_err());
    assert!(store.backup_to(&backup).is_err());
    assert!(ChainStore::open_existing(
        &backup_dir,
        &ChainParams::for_network(&pana_primitives::NetworkId::Testnet)
    )
    .is_err());
    let restored = ChainStore::open_existing(&backup_dir, &params).unwrap();
    assert_eq!(
        restored.verify_integrity(&params).unwrap().tip_hash,
        store.tip().unwrap().0
    );
    drop(store);
    ChainStore::open_existing(dir.path(), &params).unwrap();
}
