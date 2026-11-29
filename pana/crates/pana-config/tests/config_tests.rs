use pana_config::{ChainParams, NodeConfig};
use pana_primitives::NetworkId;

#[test]
fn unique_genesis_blocks_across_networks() {
    let main = ChainParams::mainnet();
    let test = ChainParams::testnet();
    let reg = ChainParams::regtest();

    main.validate().unwrap();
    test.validate().unwrap();
    reg.validate().unwrap();

    assert_ne!(
        main.genesis_block.block_hash(),
        test.genesis_block.block_hash()
    );
    assert_ne!(
        test.genesis_block.block_hash(),
        reg.genesis_block.block_hash()
    );
    assert_ne!(
        main.genesis_block.block_hash(),
        reg.genesis_block.block_hash()
    );

    // Ensure not Bitcoin's genesis hash
    assert_ne!(
        main.genesis_block.block_hash().to_hex_reversed(),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    );
}

#[test]
fn node_config_toml_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let cfg = NodeConfig::for_network(NetworkId::Testnet);
    cfg.to_toml_file(&path).unwrap();
    let loaded = NodeConfig::from_toml_file(&path).unwrap();
    assert_eq!(loaded.network, NetworkId::Testnet);
    assert_eq!(loaded.p2p_bind, cfg.p2p_bind);
}

