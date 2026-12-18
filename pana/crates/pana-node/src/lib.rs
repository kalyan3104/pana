mod access;
use anyhow::Result;
use pana_api::ApiState;
use pana_blockchain::Blockchain;
use pana_config::NodeConfig;
use pana_crypto::Address;
use pana_mining::{create_block_template, solve_block_template};
use pana_network::NetworkManager;
use pana_observability::{EventSeverity, Observability, SecurityEventKind};
use pana_rpc::RpcState;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Running PANA node handle with bound addresses and graceful shutdown support.
pub struct RunningNode {
    pub chain: Arc<Blockchain>,
    pub network: Arc<NetworkManager>,
    pub p2p_addr: SocketAddr,
    pub rpc_addr: SocketAddr,
    pub api_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    miner_task: Option<JoinHandle<()>>,
    rpc_task: JoinHandle<()>,
    api_task: JoinHandle<()>,
}

impl RunningNode {
    /// Launches a full PANA node (Storage + Blockchain + P2P + RPC + REST API + optional CPU miner).
    pub async fn start(config: NodeConfig) -> Result<Self> {
        let miner_addr = if config.mining_enabled {
            let miner_addr = config
                .mining_address
                .clone()
                .ok_or_else(|| anyhow::anyhow!("mining_enabled=true requires mining_address"))?;
            // Validate address eagerly
            Address::parse(&miner_addr, &config.network)?;

            Some(miner_addr)
        } else {
            None
        };
        let obs = Arc::new(Observability::new());
        let chain = Arc::new(Blockchain::open(&config, Arc::clone(&obs))?);
        let network = NetworkManager::new(Arc::clone(&chain), config.clone(), Arc::clone(&obs));

        let rpc = tokio::net::TcpListener::bind(&config.rpc_bind).await?;
        let api = tokio::net::TcpListener::bind(&config.api_bind).await?;
        let rpc_addr = rpc.local_addr()?;
        let api_addr = api.local_addr()?;
        let key = if config.network == pana_primitives::NetworkId::Regtest {
            None
        } else {
            anyhow::ensure!(
                rpc_addr.ip().is_loopback() && api_addr.ip().is_loopback(),
                "REST and RPC require loopback outside regtest"
            );
            Some(access::credential(&config.data_dir)?)
        };
        let p2p_addr = network.start().await?;
        let rpc_task = access::serve(
            rpc,
            pana_rpc::router(RpcState {
                chain: Arc::clone(&chain),
                network: Arc::clone(&network),
            }),
            key.clone(),
        );
        let api_task = access::serve(
            api,
            pana_api::router(ApiState {
                chain: Arc::clone(&chain),
                network: Arc::clone(&network),
            }),
            key,
        );

        obs.record_event(
            SecurityEventKind::NodeStarted,
            EventSeverity::Info,
            "node",
            format!(
                "Node started on {} (P2P {}, RPC {}, API {})",
                config.network, p2p_addr, rpc_addr, api_addr
            ),
            serde_json::json!({
                "network": config.network.to_string(),
                "p2p_addr": p2p_addr.to_string(),
                "rpc_addr": rpc_addr.to_string(),
                "api_addr": api_addr.to_string(),
            }),
        );

        let stop_flag = Arc::new(AtomicBool::new(false));
        let miner_task = if let Some(miner_addr) = miner_addr {
            let chain_m = Arc::clone(&chain);
            let net_m = Arc::clone(&network);
            let stop_m = Arc::clone(&stop_flag);
            Some(tokio::spawn(async move {
                info!("CPU miner started for {}", miner_addr);
                while !stop_m.load(Ordering::Relaxed) {
                    let c = Arc::clone(&chain_m);
                    let addr = miner_addr.clone();
                    let s = Arc::clone(&stop_m);
                    let mined = tokio::task::spawn_blocking(move || {
                        let tpl =
                            create_block_template(&c, &addr, b"panad-cpu", Blockchain::now_unix())
                                .ok()?;
                        solve_block_template(tpl, &s, Some(2_000_000))
                    })
                    .await;

                    if let Ok(Some((block, stats))) = mined {
                        match chain_m.process_block(block.clone(), Blockchain::now_unix()) {
                            Ok(outcome) => {
                                info!(
                                    "Mined block {} at height {} ({} H/s): {:?}",
                                    stats.block_hash, stats.height, stats.hashrate_hps, outcome
                                );
                                net_m.broadcast_block(block);
                            }
                            Err(e) => warn!("Mined stale/invalid block: {}", e),
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }))
        } else {
            None
        };

        Ok(Self {
            chain,
            network,
            p2p_addr,
            rpc_addr,
            api_addr,
            stop_flag,
            miner_task,
            rpc_task,
            api_task,
        })
    }

    /// Gracefully shuts down miner, HTTP/RPC servers, and P2P network tasks so the database lock is released.
    pub async fn shutdown(mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.chain.obs().record_event(
            SecurityEventKind::NodeShutdown,
            EventSeverity::Info,
            "node",
            "Node shutting down cleanly",
            serde_json::json!({}),
        );
        self.rpc_task.abort();
        let _ = self.rpc_task.await;
        self.api_task.abort();
        let _ = self.api_task.await;
        if let Some(handle) = self.miner_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.network.stop_and_wait().await;
    }
}
