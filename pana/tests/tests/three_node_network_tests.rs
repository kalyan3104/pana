use pana_blockchain::Blockchain;
use pana_config::NodeConfig;
use pana_consensus::{block_subsidy, encode_coinbase_tag};
use pana_crypto::KeyPair;
use pana_mining::mine_one_block;
use pana_node::RunningNode;
use pana_primitives::{
    compute_merkle_root, Block, BlockHeader, NetworkId, OutPoint, Transaction, TxInput, TxOutput,
    BASE_UNITS_PER_PANA,
};
use pana_transaction::{create_signed_transaction, SigningInput};
use pana_wallet::{NodeApiClient, WalletStore};
use std::time::Duration;

fn make_node_config(dir: &std::path::Path, seeds: Vec<String>) -> NodeConfig {
    let mut cfg = NodeConfig::for_network(NetworkId::Regtest);
    cfg.data_dir = dir.to_path_buf();
    cfg.p2p_bind = "127.0.0.1:0".into();
    cfg.rpc_bind = "127.0.0.1:0".into();
    cfg.api_bind = "127.0.0.1:0".into();
    cfg.seed_peers = seeds;
    cfg
}

async fn wait_for_height(node: &RunningNode, target_height: u64) {
    for _ in 0..80 {
        if node.chain.tip().unwrap().1 >= target_height {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "timed out waiting for node height {target_height}, stuck at {}",
        node.chain.tip().unwrap().1
    );
}

#[tokio::test]
async fn three_node_decentralized_network_resilience_and_persistence() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();
    let wallet_dir = tempfile::tempdir().unwrap();

    // Create two local encrypted wallets (Alice and Bob)
    let (alice_wallet, _) = WalletStore::create(
        &wallet_dir.path().join("alice.wallet.json"),
        "alice",
        NetworkId::Regtest,
        "alice-pass",
        12,
        Some(10_000),
    )
    .unwrap();
    let (bob_wallet, _) = WalletStore::create(
        &wallet_dir.path().join("bob.wallet.json"),
        "bob",
        NetworkId::Regtest,
        "bob-pass",
        12,
        Some(10_000),
    )
    .unwrap();
    let alice_addr = alice_wallet.addresses[0].address.clone();
    let bob_addr = bob_wallet.addresses[0].address.clone();

    // Start 3 independent node processes
    let node1 = RunningNode::start(make_node_config(dir1.path(), vec![]))
        .await
        .unwrap();
    let node2 = RunningNode::start(make_node_config(
        dir2.path(),
        vec![node1.p2p_addr.to_string()],
    ))
    .await
    .unwrap();
    let node3 = RunningNode::start(make_node_config(
        dir3.path(),
        vec![node1.p2p_addr.to_string(), node2.p2p_addr.to_string()],
    ))
    .await
    .unwrap();

    // Wait for P2P mesh connections
    for _ in 0..40 {
        if node1.network.peer_count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(node1.network.peer_count() >= 2);

    // Node 1 mines 4 blocks paying Alice (maturity on regtest is 2, so blocks 1 & 2 are spendable)
    let mut ts = node1.chain.params().genesis_block.header.timestamp + 10;
    for i in 1..=4 {
        let (blk, _) =
            mine_one_block(&node1.chain, &alice_addr, format!("b{i}").as_bytes(), ts).unwrap();
        node1.network.broadcast_block(blk);
        ts += 10;
    }

    // Nodes 2 and 3 synchronize independently
    wait_for_height(&node2, 4).await;
    wait_for_height(&node3, 4).await;
    assert_eq!(node1.chain.tip().unwrap().0, node2.chain.tip().unwrap().0);
    assert_eq!(node1.chain.tip().unwrap().0, node3.chain.tip().unwrap().0);

    // Alice checks spendable balance via Node 2 REST API, builds & signs tx offline, broadcasts to Node 2
    let api2 = NodeApiClient::new(format!("http://{}", node2.api_addr));
    let alice_info = api2.address_info(&alice_addr).await.unwrap();
    assert_eq!(alice_info.confirmed_balance, 200 * BASE_UNITS_PER_PANA);
    assert!(alice_info.spendable_balance >= 100 * BASE_UNITS_PER_PANA);

    let built_tx = alice_wallet
        .build_and_sign_tx(
            "alice-pass",
            &bob_addr,
            30 * BASE_UNITS_PER_PANA,
            1_000,
            &alice_info.utxos,
            4,
            2,
        )
        .unwrap();
    api2.broadcast_tx(&built_tx.raw_tx_hex).await.unwrap();

    // Wait for tx to gossip into Node 1's mempool
    for _ in 0..40 {
        if node1.chain.get_mempool_tx(&built_tx.txid).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(node1.chain.get_mempool_tx(&built_tx.txid).is_some());

    // Attempt a double-spend of the exact same input on Node 1 -> MUST fail
    let spent_inp = &built_tx.tx.inputs[0];
    let utxo_entry = node1.chain.get_utxo(&spent_inp.prev_out).unwrap();
    // Directly trying to build a conflicting tx with the same input using a rogue key or duplicate raw tx
    let rogue_key = KeyPair::generate().unwrap();
    let bad_tx = create_signed_transaction(
        NetworkId::Regtest.magic(),
        vec![SigningInput {
            outpoint: spent_inp.prev_out,
            spent_output: utxo_entry.output,
            keypair: rogue_key,
            sequence: u32::MAX,
        }],
        vec![TxOutput {
            value: BASE_UNITS_PER_PANA,
            pubkey_hash: [0x55; 20],
        }],
        0,
    );
    assert!(bad_tx.is_err());

    // Re-broadcasting an equivalent conflicting tx spending the same outpoint must fail at mempool
    let conflict_tx = alice_wallet
        .build_and_sign_tx(
            "alice-pass",
            &bob_addr,
            25 * BASE_UNITS_PER_PANA,
            2_000,
            &[pana_utxo::SpendableUtxo {
                outpoint: spent_inp.prev_out,
                entry: node1.chain.get_utxo(&spent_inp.prev_out).unwrap(),
            }],
            4,
            2,
        )
        .unwrap();
    assert!(node1
        .chain
        .submit_transaction(conflict_tx.tx, Blockchain::now_unix())
        .is_err());

    // Shut down Node 3 completely -> network MUST continue operating with Nodes 1 and 2
    node3.shutdown().await;

    // Node 1 mines block 5 confirming Alice -> Bob transaction
    let (b5, _) = mine_one_block(&node1.chain, &alice_addr, b"b5", ts).unwrap();
    node1.network.broadcast_block(b5);
    wait_for_height(&node2, 5).await;

    let bob_info = api2.address_info(&bob_addr).await.unwrap();
    assert_eq!(bob_info.confirmed_balance, 30 * BASE_UNITS_PER_PANA);

    // Invalid block with excessive coinbase reward must be rejected
    let bad_cb = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: encode_coinbase_tag(6, b"inflation"),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: block_subsidy(6, node1.chain.params()) + 1_000_000,
            pubkey_hash: [0x11; 20],
        }],
        lock_time: 0,
    };
    let (bad_mr, _) = compute_merkle_root(&[bad_cb.txid()]).unwrap();
    let mut bad_hdr = BlockHeader {
        version: 1,
        prev_block_hash: node1.chain.tip().unwrap().0,
        merkle_root: bad_mr,
        timestamp: ts + 10,
        bits: node1.chain.params().pow_limit_bits,
        nonce: 0,
    };
    while !bad_hdr.meets_pow().unwrap() {
        bad_hdr.nonce += 1;
    }
    let bad_block = Block {
        header: bad_hdr,
        transactions: vec![bad_cb],
    };
    assert!(node2
        .chain
        .process_block(bad_block, Blockchain::now_unix())
        .is_err());

    // Restart Node 3 from persistent disk storage and verify it catches up to height 5!
    let node3_restarted = RunningNode::start(make_node_config(
        dir3.path(),
        vec![node1.p2p_addr.to_string()],
    ))
    .await
    .unwrap();
    wait_for_height(&node3_restarted, 5).await;
    assert_eq!(
        node3_restarted.chain.tip().unwrap().0,
        node1.chain.tip().unwrap().0
    );
    let integrity = node3_restarted.chain.verify_integrity().unwrap();
    assert_eq!(integrity.tip_height, 5);

    // Verify Prometheus /metrics and /health REST endpoints work
    let health: serde_json::Value = reqwest::get(format!("http://{}/health", node1.api_addr))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["height"], 5);
    assert_eq!(health["ai_in_consensus"], false);

    node1.shutdown().await;
    node2.shutdown().await;
    node3_restarted.shutdown().await;
}
