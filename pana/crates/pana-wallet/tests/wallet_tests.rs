use pana_primitives::{NetworkId, OutPoint, Transaction, TxInput, TxOutput, BASE_UNITS_PER_PANA};
use pana_utxo::{SpendableUtxo, UtxoEntry};
use pana_wallet::WalletStore;

#[test]
fn wallet_create_restore_derive_and_offline_sign() {
    let dir = tempfile::tempdir().unwrap();
    let w1_path = dir.path().join("w1.wallet.json");
    let w2_path = dir.path().join("w2.wallet.json");

    let (mut w1, mnemonic) = WalletStore::create(
        &w1_path,
        "alice",
        NetworkId::Regtest,
        "strong-passphrase",
        12,
        Some(10_000),
    )
    .unwrap();
    let addr0 = w1.addresses[0].address.clone();
    assert!(addr0.starts_with("rpana1q"));

    // Derive second address
    let addr1 = w1
        .derive_new_address("strong-passphrase", Some("savings".into()))
        .unwrap();
    assert_ne!(addr0, addr1.address);

    // Restore from mnemonic into w2 and confirm identical address 0
    let w2 = WalletStore::restore(
        &w2_path,
        "alice-restored",
        NetworkId::Regtest,
        &mnemonic,
        "other-pass",
        Some(10_000),
    )
    .unwrap();
    assert_eq!(w2.addresses[0].address, addr0);

    // Export mnemonic verifies passphrase
    assert!(w1.export_mnemonic("wrong-pass").is_err());
    assert_eq!(*w1.export_mnemonic("strong-passphrase").unwrap(), *mnemonic);

    // Build and sign a transaction offline
    let recipient = WalletStore::create(
        &dir.path().join("bob.wallet.json"),
        "bob",
        NetworkId::Regtest,
        "bob-pass",
        12,
        Some(10_000),
    )
    .unwrap()
    .0;

    let pkh0 = hex::decode(&w1.addresses[0].pubkey_hash_hex).unwrap();
    let mut pkh_arr = [0u8; 20];
    pkh_arr.copy_from_slice(&pkh0);

    let fake_prev_tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_out: OutPoint::NULL,
            signature: b"height:0".to_vec(),
            pubkey: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 50 * BASE_UNITS_PER_PANA,
            pubkey_hash: pkh_arr,
        }],
        lock_time: 0,
    };

    let spendable = vec![SpendableUtxo {
        outpoint: OutPoint {
            txid: fake_prev_tx.txid(),
            vout: 0,
        },
        entry: UtxoEntry {
            output: fake_prev_tx.outputs[0].clone(),
            height: 0,
            is_coinbase: true,
        },
    }];

    let built = w1
        .build_and_sign_tx(
            "strong-passphrase",
            &recipient.addresses[0].address,
            10 * BASE_UNITS_PER_PANA,
            1_000,
            &spendable,
            10,
            2,
        )
        .unwrap();

    let mut modified = WalletStore::open(&w1_path).unwrap();
    modified.addresses[0].address = recipient.addresses[0].address.clone();
    assert!(matches!(
        modified.build_and_sign_tx(
            "strong-passphrase",
            &recipient.addresses[0].address,
            10 * BASE_UNITS_PER_PANA,
            1000,
            &spendable,
            10,
            2
        ),
        Err(pana_wallet::WalletError::InvalidMetadata)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(w1_path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    assert!(built.fee > 0);
    assert_eq!(
        built.tx.total_output_value().unwrap() + built.fee,
        50 * BASE_UNITS_PER_PANA
    );
}
