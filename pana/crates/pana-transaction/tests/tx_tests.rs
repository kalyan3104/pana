use pana_crypto::KeyPair;
use pana_primitives::{NetworkId, OutPoint, Transaction, TxInput, TxOutput, BASE_UNITS_PER_PANA};
use pana_transaction::{
    create_signed_transaction, validate_transaction_contextual, SigningInput, TxError,
};
use pana_utxo::{select_utxos, InMemoryUtxoSet, SpendableUtxo, UtxoEntry};

#[test]
fn sign_verify_spend_and_reject_double_spend() {
    let magic = NetworkId::Regtest.magic();
    let alice = KeyPair::generate().unwrap();
    let bob = KeyPair::generate().unwrap();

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
            pubkey_hash: alice.public_key().pubkey_hash(),
        }],
        lock_time: 0,
    };

    let mut utxo_set = InMemoryUtxoSet::new();
    let _undo = utxo_set
        .apply_block(std::slice::from_ref(&coinbase), 0)
        .unwrap();

    let op = OutPoint {
        txid: coinbase.txid(),
        vout: 0,
    };
    let spent_output = coinbase.outputs[0].clone();

    let tx = create_signed_transaction(
        magic,
        vec![SigningInput {
            outpoint: op,
            spent_output,
            keypair: alice.clone(),
            sequence: u32::MAX,
        }],
        vec![
            TxOutput {
                value: 20 * BASE_UNITS_PER_PANA,
                pubkey_hash: bob.public_key().pubkey_hash(),
            },
            TxOutput {
                value: 29 * BASE_UNITS_PER_PANA + 99_990_000,
                pubkey_hash: alice.public_key().pubkey_hash(),
            },
        ],
        0,
    )
    .unwrap();

    // Immature coinbase rejected at height 1 if maturity = 2
    assert!(matches!(
        validate_transaction_contextual(&tx, magic, &utxo_set, 1, 1_794_340_500, 2),
        Err(TxError::ImmatureCoinbase { .. })
    ));

    // Mature at height 2 -> succeeds and returns exact fee (10,000 base units)
    let fee = validate_transaction_contextual(&tx, magic, &utxo_set, 2, 1_794_340_500, 2).unwrap();
    assert_eq!(fee, 10_000);

    // Wrong network magic fails signature verification
    assert!(validate_transaction_contextual(
        &tx,
        NetworkId::Mainnet.magic(),
        &utxo_set,
        2,
        1_794_340_500,
        2
    )
    .is_err());

    // Apply tx to UTXO set, then second spend of same outpoint fails (double spend prevented!)
    utxo_set.apply_block(std::slice::from_ref(&tx), 2).unwrap();
    assert!(matches!(
        validate_transaction_contextual(&tx, magic, &utxo_set, 3, 1_794_340_600, 2),
        Err(TxError::MissingUtxo(_))
    ));
}

#[test]
fn coin_selection_handles_change_and_dust() {
    let candidates = vec![
        SpendableUtxo {
            outpoint: OutPoint {
                txid: pana_primitives::double_sha256(b"a"),
                vout: 0,
            },
            entry: UtxoEntry {
                output: TxOutput {
                    value: 100_000,
                    pubkey_hash: [1; 20],
                },
                height: 0,
                is_coinbase: false,
            },
        },
        SpendableUtxo {
            outpoint: OutPoint {
                txid: pana_primitives::double_sha256(b"b"),
                vout: 0,
            },
            entry: UtxoEntry {
                output: TxOutput {
                    value: 500_000,
                    pubkey_hash: [1; 20],
                },
                height: 0,
                is_coinbase: false,
            },
        },
    ];

    let sel = select_utxos(&candidates, 250_000, 1_000, 10, 2).unwrap();
    assert_eq!(sel.total_input_value, 500_000);
    assert_eq!(sel.total_input_value, 250_000 + sel.fee + sel.change_value);
    assert!(sel.change_value >= 546);
}
