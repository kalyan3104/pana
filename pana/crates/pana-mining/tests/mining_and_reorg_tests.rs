use pana_blockchain::{BlockAcceptOutcome, Blockchain};
use pana_config::NodeConfig;
use pana_crypto::KeyPair;
use pana_mining::mine_one_block;
use pana_observability::Observability;
use pana_primitives::{NetworkId, OutPoint, TxOutput, BASE_UNITS_PER_PANA};
use pana_transaction::{create_signed_transaction, SigningInput};
use std::sync::Arc;

#[test]
fn blockchain_mining_reorg_and_double_spend_rejection() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    let mut cfg_a = NodeConfig::for_network(NetworkId::Regtest);
    cfg_a.data_dir = dir_a.path().to_path_buf();
    let mut cfg_b = NodeConfig::for_network(NetworkId::Regtest);
    cfg_b.data_dir = dir_b.path().to_path_buf();

    let chain_a = Blockchain::open(&cfg_a, Arc::new(Observability::new())).unwrap();
    let chain_b = Blockchain::open(&cfg_b, Arc::new(Observability::new())).unwrap();

    let miner = KeyPair::generate().unwrap();
    let recipient = KeyPair::generate().unwrap();
    let miner_addr = miner.public_key().to_address(&NetworkId::Regtest).unwrap();

    let mut t = chain_a.params().genesis_block.header.timestamp + 10;

    // Chain A mines 1 block (height 1)
    let (b_a1, _) = mine_one_block(&chain_a, miner_addr.as_str(), b"a1", t).unwrap();
    t += 10;

    // Chain B mines 2 blocks independently (heights 1 and 2) -> longer fork!
    let (b_b1, _) = mine_one_block(&chain_b, miner_addr.as_str(), b"b1", t).unwrap();
    t += 10;
    let (b_b2, _) = mine_one_block(&chain_b, miner_addr.as_str(), b"b2", t).unwrap();
    t += 10;

    // Feed Chain B's fork blocks into Chain A -> Chain A must reorganize from b_a1 to b_b2!
    let r1 = chain_a.process_block(b_b1.clone(), t).unwrap();
    assert!(matches!(r1, BlockAcceptOutcome::SideChain { .. }));

    let r2 = chain_a.process_block(b_b2.clone(), t).unwrap();
    assert!(matches!(
        r2,
        BlockAcceptOutcome::Reorganized {
            reorg_depth: 1,
            new_height: 2,
            ..
        }
    ));
    assert_eq!(chain_a.tip().unwrap().0, b_b2.block_hash());
    assert_ne!(chain_a.tip().unwrap().0, b_a1.block_hash());

    // Now mine block 3 on Chain A so b_b1 coinbase (height 1) is mature (maturity = 2 -> mature at height 3)
    let (_, _) = mine_one_block(&chain_a, miner_addr.as_str(), b"a3", t).unwrap();
    t += 10;

    let cb1_outpoint = OutPoint {
        txid: b_b1.transactions[0].txid(),
        vout: 0,
    };
    let cb1_output = b_b1.transactions[0].outputs[0].clone();

    let spend_tx = create_signed_transaction(
        NetworkId::Regtest.magic(),
        vec![SigningInput {
            outpoint: cb1_outpoint,
            spent_output: cb1_output.clone(),
            keypair: miner.clone(),
            sequence: u32::MAX,
        }],
        vec![TxOutput {
            value: 10 * BASE_UNITS_PER_PANA,
            pubkey_hash: recipient.public_key().pubkey_hash(),
        }],
        0,
    )
    .unwrap();

    chain_a.submit_transaction(spend_tx, t).unwrap();

    // Competing double-spend transaction to another output must be rejected by mempool
    let double_spend_tx = create_signed_transaction(
        NetworkId::Regtest.magic(),
        vec![SigningInput {
            outpoint: cb1_outpoint,
            spent_output: cb1_output,
            keypair: miner,
            sequence: u32::MAX,
        }],
        vec![TxOutput {
            value: 5 * BASE_UNITS_PER_PANA,
            pubkey_hash: [0x99; 20],
        }],
        0,
    )
    .unwrap();
    assert!(chain_a.submit_transaction(double_spend_tx, t).is_err());
    assert!(chain_a.obs().double_spend_attempts.get() >= 1);

    // Mine block 4 which includes `spend_tx`
    let (b4, _) = mine_one_block(&chain_a, miner_addr.as_str(), b"a4", t).unwrap();
    assert_eq!(b4.transactions.len(), 2);
    assert_eq!(chain_a.mempool_entries().len(), 0);
    assert_eq!(
        chain_a
            .get_utxos_for_pubkey_hash(&recipient.public_key().pubkey_hash())
            .unwrap()[0]
            .entry
            .output
            .value,
        10 * BASE_UNITS_PER_PANA
    );
}
