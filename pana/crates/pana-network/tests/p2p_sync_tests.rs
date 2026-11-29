use pana_blockchain::Blockchain;
use pana_config::NodeConfig;
use pana_crypto::KeyPair;
use pana_mining::mine_one_block;
use pana_network::NetworkManager;
use pana_observability::Observability;
use pana_primitives::{NetworkId, OutPoint, TxOutput, BASE_UNITS_PER_PANA};
use pana_transaction::{create_signed_transaction, SigningInput};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn p2p_header_sync_and_tx_gossip_between_nodes() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();

    let mut cfg1 = NodeConfig::for_network(NetworkId::Regtest);
    cfg1.data_dir = dir1.path().to_path_buf();
    cfg1.p2p_bind = "127.0.0.1:0".into();

    let mut cfg2 = NodeConfig::for_network(NetworkId::Regtest);
    cfg2.data_dir = dir2.path().to_path_buf();
    cfg2.p2p_bind = "127.0.0.1:0".into();

    let chain1 = Arc::new(Blockchain::open(&cfg1, Arc::new(Observability::new())).unwrap());
    let chain2 = Arc::new(Blockchain::open(&cfg2, Arc::new(Observability::new())).unwrap());

    let miner = KeyPair::generate().unwrap();
    let recipient = KeyPair::generate().unwrap();
    let miner_addr = miner.public_key().to_address(&NetworkId::Regtest).unwrap();

    let mut t = chain1.params().genesis_block.header.timestamp + 10;
    let (b1, _) = mine_one_block(&chain1, miner_addr.as_str(), b"n1-1", t).unwrap();
    t += 10;
    let (_, _) = mine_one_block(&chain1, miner_addr.as_str(), b"n1-2", t).unwrap();
    t += 10;
    let (_, _) = mine_one_block(&chain1, miner_addr.as_str(), b"n1-3", t).unwrap();

    let net1 = NetworkManager::new(Arc::clone(&chain1), cfg1, Arc::clone(chain1.obs()));
    let addr1 = net1.start().await.unwrap();

    let net2 = NetworkManager::new(Arc::clone(&chain2), cfg2, Arc::clone(chain2.obs()));
    let _addr2 = net2.start().await.unwrap();

    net2.connect_to_peer(&addr1.to_string()).await.unwrap();

    // Wait for Node 2 to sync all 3 blocks from Node 1 via header-first IBD
    for _ in 0..40 {
        if chain2.tip().unwrap().1 == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(chain2.tip().unwrap().1, 3);
    assert_eq!(chain2.tip().unwrap().0, chain1.tip().unwrap().0);

    // Broadcast a transaction on Node 1 and verify it propagates to Node 2's mempool
    let tx = create_signed_transaction(
        NetworkId::Regtest.magic(),
        vec![SigningInput {
            outpoint: OutPoint {
                txid: b1.transactions[0].txid(),
                vout: 0,
            },
            spent_output: b1.transactions[0].outputs[0].clone(),
            keypair: miner,
            sequence: u32::MAX,
        }],
        vec![TxOutput {
            value: 15 * BASE_UNITS_PER_PANA,
            pubkey_hash: recipient.public_key().pubkey_hash(),
        }],
        0,
    )
    .unwrap();
    let txid = tx.txid();
    chain1
        .submit_transaction(tx.clone(), Blockchain::now_unix())
        .unwrap();
    net1.broadcast_tx(tx);

    for _ in 0..30 {
        if chain2.get_mempool_tx(&txid).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(chain2.get_mempool_tx(&txid).is_some());

    net1.stop();
    net2.stop();
}
