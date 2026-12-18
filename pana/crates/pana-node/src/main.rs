use anyhow::Result;
use clap::{Parser, Subcommand};
use pana_config::{ChainParams, NodeConfig};
use pana_node::RunningNode;
use pana_observability::init_tracing;
use pana_primitives::NetworkId;
use pana_storage::ChainStore;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser)]
#[command(name = "panad", version, about = "PANA Layer-1 Full Node Daemon")]
struct Cli {
    #[arg(long, default_value_t = false)]
    json_logs: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the PANA full node daemon
    Run {
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        p2p_bind: Option<String>,
        #[arg(long)]
        rpc_bind: Option<String>,
        #[arg(long)]
        api_bind: Option<String>,
        #[arg(long = "seed-peer")]
        seed_peers: Vec<String>,
        #[arg(long, default_value_t = false)]
        mine: bool,
        #[arg(long)]
        mining_address: Option<String>,
    },
    /// Generate a default TOML node configuration file
    InitConfig {
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long, default_value = "pana-node.toml")]
        output: PathBuf,
    },
    /// Verify blockchain database integrity and supply invariants
    VerifyDb {
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Back up the persistent blockchain database to a file
    BackupDb {
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Prune old full block bodies while retaining headers, genesis, and UTXO state
    PruneDb {
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 288)]
        keep_blocks: u64,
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

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.json_logs);

    match cli.command {
        Commands::InitConfig { network, output } => {
            let net = parse_network(&network);
            let cfg = NodeConfig::for_network(net);
            cfg.to_toml_file(&output)?;
            println!("Wrote configuration template to {}", output.display());
        }
        Commands::VerifyDb { network, data_dir } => {
            let params = ChainParams::for_network(&parse_network(&network));
            let store = ChainStore::open_existing(&data_dir, &params)?;
            let report = store.verify_integrity(&params)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::BackupDb {
            network,
            data_dir,
            output,
        } => {
            let params = ChainParams::for_network(&parse_network(&network));
            let store = ChainStore::open_existing(&data_dir, &params)?;
            store.backup_to(&output)?;
            println!("Backed up chain database to {}", output.display());
        }
        Commands::PruneDb {
            network,
            data_dir,
            keep_blocks,
        } => {
            let params = ChainParams::for_network(&parse_network(&network));
            let store = ChainStore::open_existing(&data_dir, &params)?;
            let pruned = store.prune_blocks_below(keep_blocks)?;
            println!("Pruned {pruned} historical block payloads");
        }
        Commands::Run {
            network,
            config,
            data_dir,
            p2p_bind,
            rpc_bind,
            api_bind,
            seed_peers,
            mine,
            mining_address,
        } => {
            let mut cfg = if let Some(path) = config {
                NodeConfig::from_toml_file(&path)?
            } else {
                NodeConfig::for_network(parse_network(&network))
            };
            if let Some(d) = data_dir {
                cfg.data_dir = d;
            }
            if let Some(p) = p2p_bind {
                cfg.p2p_bind = p;
            }
            if let Some(r) = rpc_bind {
                cfg.rpc_bind = r;
            }
            if let Some(a) = api_bind {
                cfg.api_bind = a;
            }
            if !seed_peers.is_empty() {
                cfg.seed_peers.extend(seed_peers);
            }
            if mine {
                cfg.mining_enabled = true;
            }
            if mining_address.is_some() {
                cfg.mining_address = mining_address;
            }

            let node = RunningNode::start(cfg).await?;
            info!(
                "panad ready (p2p={}, rpc={}, api={}). Press Ctrl+C to shut down.",
                node.p2p_addr, node.rpc_addr, node.api_addr
            );
            shutdown_signal().await?;
            info!("Shutdown signal received");
            node.shutdown().await;
        }
    }

    Ok(())
}
