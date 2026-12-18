use anyhow::{ensure, Result};
use clap::{Parser, Subcommand};
use pana_primitives::{Amount, NetworkId};
use pana_wallet::{NodeApiClient, WalletStore};
use std::io::IsTerminal;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "pana-cli", version, about = "PANA Wallet and Node CLI")]
struct Cli {
    /// Path to the node's api.token for authenticated local requests.
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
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
    },
    Info {
        #[arg(long)]
        file: PathBuf,
    },
    NewAddress {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        label: Option<String>,
    },
    ExportSeed {
        #[arg(long)]
        file: PathBuf,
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

fn password(new: bool) -> Result<Zeroizing<String>> {
    let value = Zeroizing::new(rpassword::prompt_password("Wallet passphrase: ")?);
    if new {
        ensure!(
            value.trim().chars().count() >= 12,
            "Use at least 12 characters"
        );
        let confirm = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        ensure!(value == confirm, "Passphrases differ");
    }
    Ok(value)
}

fn http(url: &str, file: Option<&std::path::Path>) -> Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(path) = file {
        let parsed = reqwest::Url::parse(url)?;
        ensure!(
            matches!(parsed.host_str(), Some("127.0.0.1" | "[::1]")),
            "Use a numeric loopback address for token access"
        );
        let raw = Zeroizing::new(std::fs::read_to_string(path)?);
        let key = raw.trim();
        ensure!(
            key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid token file"
        );
        let mut header = reqwest::header::HeaderValue::from_str(&format!("Bearer {key}"))?;
        header.set_sensitive(true);
        headers.insert(reqwest::header::AUTHORIZATION, header);
    }
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .default_headers(headers)
        .build()?)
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
                words,
            } => {
                ensure!(
                    std::io::stdout().is_terminal(),
                    "Use a private terminal for seed output"
                );
                let passphrase = password(true)?;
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
            } => {
                let mnemonic = Zeroizing::new(rpassword::prompt_password("Recovery phrase: ")?);
                let passphrase = password(true)?;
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
            WalletAction::NewAddress { file, label } => {
                let mut wallet = WalletStore::open(&file)?;
                let passphrase = password(false)?;
                let rec = wallet.derive_new_address(&passphrase, label)?;
                println!("New address [{}]: {}", rec.index, rec.address);
            }
            WalletAction::ExportSeed { file } => {
                let wallet = WalletStore::open(&file)?;
                ensure!(
                    std::io::stdout().is_terminal(),
                    "Use a private terminal for seed output"
                );
                let passphrase = password(false)?;
                let mnemonic = wallet.export_mnemonic(&passphrase)?;
                println!("SEED PHRASE (keep offline):");
                println!("{}", *mnemonic);
            }
            WalletAction::Balance { file, node_url } => {
                let wallet = WalletStore::open(&file)?;
                let client = NodeApiClient::with_client(
                    &node_url,
                    http(&node_url, cli.token_file.as_deref())?,
                );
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
                to,
                amount,
                fee_per_kb,
                node_url,
            } => {
                let wallet = WalletStore::open(&file)?;
                let amount_units = Amount::parse_pana(&amount)?.base_units();
                let client = NodeApiClient::with_client(
                    &node_url,
                    http(&node_url, cli.token_file.as_deref())?,
                );
                let summary = client.chain_summary().await?;
                ensure!(
                    summary["summary"]["network"] == wallet.network.to_string(),
                    "Node and wallet networks differ"
                );
                let height = summary["summary"]["height"]
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("Missing chain height"))?;
                let maturity = summary["coinbase_maturity"]
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("Missing maturity"))?;

                let mut all_utxos = Vec::new();
                for addr in &wallet.addresses {
                    let info = client.address_info(&addr.address).await?;
                    all_utxos.extend(info.utxos);
                }

                let passphrase = password(false)?;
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
            let client = http(&node_url, cli.token_file.as_deref())?;
            let base = node_url.trim_end_matches('/');
            match action {
                ChainAction::Summary => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/chain/summary"))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainAction::Block { id } => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/blocks/{id}"))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainAction::Tx { txid } => {
                    let v: serde_json::Value = client
                        .get(format!("{base}/api/v1/tx/{txid}"))
                        .send()
                        .await?
                        .error_for_status()?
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
                        .error_for_status()?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
    }

    Ok(())
}
