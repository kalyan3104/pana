use pana_config::NodeConfig;
use pana_crypto::KeyPair;
use pana_mining::mine_one_block;
use pana_node::RunningNode;
use pana_primitives::NetworkId;
use pana_storage::ChainStore;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[tokio::test]
async fn rpc_backup_pruning_and_malformed_p2p_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();

    let mut cfg = NodeConfig::for_network(NetworkId::Regtest);
    cfg.data_dir = dir.path().to_path_buf();
    cfg.p2p_bind = "127.0.0.1:0".into();
    cfg.rpc_bind = "127.0.0.1:0".into();
    cfg.api_bind = "127.0.0.1:0".into();

    let node = RunningNode::start(cfg.clone()).await.unwrap();
    let miner = KeyPair::generate().unwrap();
    let miner_addr = miner.public_key().to_address(&NetworkId::Regtest).unwrap();

    let mut ts = node.chain.params().genesis_block.header.timestamp + 10;
    for i in 1..=5 {
        mine_one_block(
            &node.chain,
            miner_addr.as_str(),
            format!("r{i}").as_bytes(),
            ts,
        )
        .unwrap();
        ts += 10;
    }

    // Verify JSON-RPC endpoints
    let http = reqwest::Client::new();
    let rpc_url = format!("http://{}", node.rpc_addr);
    let info: serde_json::Value = http
        .post(&rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getblockchaininfo",
            "params": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["result"]["height"], 5);

    let supply: serde_json::Value = http
        .post(&rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "getsupplyinfo",
            "params": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        supply["result"]["max_supply_base_units"],
        2_100_000_000_000_000u64
    );

    // Send malformed P2P frame with wrong magic bytes -> node rejects cleanly without crashing
    let mut raw_stream = TcpStream::connect(node.p2p_addr).await.unwrap();
    raw_stream
        .write_all(b"BAD!version\0\0\0\0\0\x02\0\0\0\0\0\0\0{}")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // Node still responsive after malformed P2P attempt
    let count: serde_json::Value = http
        .post(&rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "getblockcount",
            "params": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(count["result"], 5);

    // Backup & prune test
    let backup_file = backup_dir.path().join("chain-backup.redb");
    node.chain.backup_to(&backup_file).unwrap();
    assert!(backup_file.exists());

    let pruned = node.chain.prune_blocks_below(2).unwrap();
    assert!(pruned >= 2);
    // Genesis (0) and recent blocks (3..=5) remain intact, and verify_integrity passes
    assert!(node.chain.get_block_by_height(0).unwrap().is_some());
    assert!(node.chain.get_block_by_height(5).unwrap().is_some());
    node.chain.verify_integrity().unwrap();

    node.shutdown().await;

    // Restore backup into a fresh directory and verify integrity
    let restored_dir = tempfile::tempdir().unwrap();
    std::fs::copy(&backup_file, restored_dir.path().join("chain.redb")).unwrap();
    let restored_store =
        ChainStore::open(restored_dir.path(), &cfg.chain_params().unwrap()).unwrap();
    assert_eq!(restored_store.tip().unwrap().1, 5);
    restored_store
        .verify_integrity(&cfg.chain_params().unwrap())
        .unwrap();
}
