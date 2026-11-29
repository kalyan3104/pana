use anyhow::Result;
use clap::{Parser, Subcommand};
use pana_primitives::{Amount, NetworkId};
use pana_wallet::{NodeApiClient, WalletStore};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "pana-cli", version, about = "PANA Wallet and Node CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Wallet operations (keys remain encrypted locally; never sent to node or AI)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Query or interact with a running PANA node via HTTP REST API
    Chain {
        #[arg(long, default_value = "http://127.0.0.1:29380")]
        node_url: String,
        #[command(subcommand)]
        action: ChainAction,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    Create {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        passphrase: String,
        #[arg(long, default_value_t = 12)]
        words: usize,
    },
    Restore {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "restored")]
        name: String,
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        mnemonic: String,
        #[arg(long)]
        passphrase: String,
    },
    Info {
        #[arg(long)]
        file: PathBuf,
    },
    NewAddress {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        label: Option<String>,
    },
    ExportSeed {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    Balance {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:29380")]
        node_url: String,
    },
    Send {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value_t = 1_000)]
        fee_per_kb: u64,
        #[arg(long, default_value = "http://127.0.0.1:29380")]
        node_url: String,
    },
}

#[derive(Subcommand)]
enum ChainAction {
    Summary,
    Block {
        id: String,
    },
    Tx {
        txid: String,
    },
    Mine {
        #[arg(long)]
        address: String,
        #[arg(long, default_value_t = 1)]
        count: u64,
    },
}

fn parse_network(s: &str) -> NetworkId {
    match s.to_lowercase().as_str() {
        "mainnet" => NetworkId::Mainnet,
        "testnet" => NetworkId::Testnet,
        "regtest" => NetworkId::Regtest,
        other => NetworkId::Custom(other.to_string()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Wallet { action } => match action {
            WalletAction::Create {
                file,
                name,
                network,
                passphrase,
                words,
            } => {
                let (wallet, mnemonic) = WalletStore::create(
                    &file,
                    &name,
                    parse_network(&network),
                    &passphrase,
                    words,
                    None,
                )?;
                println!("Wallet created: {}", file.display());
                println!("Primary address: {}", wallet.addresses[0].address);
                println!("BACKUP SEED PHRASE (store offline, never share with anyone or AI):");
                println!("{}", *mnemonic);
            }
            WalletAction::Restore {
                file,
                name,
                network,
                mnemonic,
                passphrase,
            } => {
                let wallet = WalletStore::restore(
                    &file,
                    &name,
                    parse_network(&network),
                    &mnemonic,
                    &passphrase,
                    None,
                )?;
                println!("Wallet restored: {}", file.display());
                println!("Primary address: {}", wallet.addresses[0].address);
            }
            WalletAction::Info { file } => {
                let wallet = WalletStore::open(&file)?;
                println!("Wallet: {} ({})", wallet.name, wallet.network);
                for addr in &wallet.addresses {
                    println!(
                        "  [{}] {} ({})",
                        addr.index,
                        addr.address,
                        addr.label.as_deref().unwrap_or("-")
                    );
                }
            }
            WalletAction::NewAddress {
                file,
                passphrase,
                label,
            } => {
                let mut wallet = WalletStore::open(&file)?;
                let rec = wallet.derive_new_address(&passphrase, label)?;
                println!("New address [{}]: {}", rec.index, rec.address);
            }
            WalletAction::ExportSeed { file, passphrase } => {
                let wallet = WalletStore::open(&file)?;
                let mnemonic = wallet.export_mnemonic(&passphrase)?;
                println!("SEED PHRASE (keep offline):");
                println!("{}", *mnemonic);
            }
            WalletAction::Balance { file, node_url } => {
                let wallet = WalletStore::open(&file)?;
                let client = NodeApiClient::new(node_url);
                let mut confirmed = 0u64;
                let mut immature = 0u64;
                let mut spendable = 0u64;
                for addr in &wallet.addresses {
                    let info = client.address_info(&addr.address).await?;
                    confirmed += info.confirmed_balance;
                    immature += info.immature_balance;
                    spendable += info.spendable_balance;
                }
                println!("Wallet: {} ({})", wallet.name, wallet.network);
                println!("Confirmed: {}", Amount(confirmed));
                println!("Immature:  {}", Amount(immature));
                println!("Spendable: {}", Amount(spendable));
            }
            WalletAction::Send {
                file,
                passphrase,
                to,
                amount,
                fee_per_kb,
                node_url,
            } => {
                let wallet = WalletStore::open(&file)?;
                let amount_units = Amount::parse_pana(&amount)?.base_units();
                let client = NodeApiClient::new(node_url);
                let summary = client.chain_summary().await?;
                let height = summary["summary"]["height"].as_u64().unwrap_or(0);
                let maturity = summary["coinbase_maturity"].as_u64().unwrap_or(100);

                let mut all_utxos = Vec::new();
                for addr in &wallet.addresses {
                    let info = client.address_info(&addr.address).await?;
                    all_utxos.extend(info.utxos);
                }

                let built = wallet.build_and_sign_tx(
                    &passphrase,
                    &to,
                    amount_units,
                    fee_per_kb,
                    &all_utxos,
                    height,
                    maturity,
                )?;
                let resp = client.broadcast_tx(&built.raw_tx_hex).await?;
                println!("Transaction signed locally and broadcast!");
                println!("TXID: {}", built.txid);
                println!("Fee:  {}", Amount(built.fee));
                println!("Node: {}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::Chain { node_url, action } => {
            let client = reqwest::Client::new();
            let base = node_url.trim_end_matches('/');
            match action {
                ChainAction::Summary => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/chain/summary"))
                        .send()
                        .await?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainAction::Block { id } => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/blocks/{id}"))
                        .send()
                        .await?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainAction::Tx { txid } => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/tx/{txid}"))
                        .send()
                        .await?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainAction::Mine { address, count } => {
                    let v: serde_json::Value = client
                        .post(format!("{base}/api/v1/mining/mine"))
                        .json(&serde_json::json!({ "miner_address": address, "count": count }))
                        .send()
                        .await?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
    }

    Ok(())
}

