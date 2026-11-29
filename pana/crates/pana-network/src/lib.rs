use pana_blockchain::{BlockAcceptOutcome, Blockchain};
use pana_config::NodeConfig;
use pana_observability::{EventSeverity, Observability, SecurityEventKind};
use pana_p2p::{
    read_frame, write_frame, InvItem, InvType, P2pMessage, PeerScorer, MIN_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
};
use pana_primitives::{Block, Hash256, Transaction};
use pana_storage::StoredPeerInfo;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;
use tracing::{debug, info, warn};

const HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const PEER_IO_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("P2P protocol error: {0}")]
    P2p(#[from] pana_p2p::P2pError),
    #[error("blockchain error: {0}")]
    Blockchain(#[from] pana_blockchain::BlockchainError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPeerInfo {
    pub id: u64,
    pub addr: String,
    pub inbound: bool,
    pub protocol_version: u32,
    pub user_agent: String,
    pub best_height: u64,
    pub connected_at: u64,
}

#[derive(Debug, Clone)]
enum GossipEvent {
    Block {
        block: Block,
        exclude_peer: Option<u64>,
    },
    Tx {
        tx: Transaction,
        exclude_peer: Option<u64>,
    },
}

struct PeerHandle {
    info: ConnectedPeerInfo,
    tx_chan: mpsc::Sender<P2pMessage>,
}

/// Coordinates decentralized P2P connections, header-first synchronization, and gossip.
pub struct NetworkManager {
    chain: Arc<Blockchain>,
    config: NodeConfig,
    obs: Arc<Observability>,
    local_nonce: u64,
    peers: RwLock<HashMap<u64, PeerHandle>>,
    known_addrs: RwLock<HashSet<String>>,
    scorer: RwLock<PeerScorer>,
    gossip_tx: broadcast::Sender<GossipEvent>,
    next_peer_id: AtomicU64,
    shutdown: Arc<AtomicBool>,
    bound_addr: RwLock<Option<SocketAddr>>,
    tasks: RwLock<Vec<tokio::task::JoinHandle<()>>>,
}

impl NetworkManager {
    pub fn new(chain: Arc<Blockchain>, config: NodeConfig, obs: Arc<Observability>) -> Arc<Self> {
        let mut known_addrs: HashSet<String> = config.seed_peers.iter().cloned().collect();
        if let Ok(persisted) = chain.store().list_peers() {
            for p in persisted {
                known_addrs.insert(p.addr);
            }
        }
        let (gossip_tx, _) = broadcast::channel(512);
        Arc::new(Self {
            chain,
            config,
            obs,
            local_nonce: rand::random(),
            peers: RwLock::new(HashMap::new()),
            known_addrs: RwLock::new(known_addrs),
            scorer: RwLock::new(PeerScorer::new(-100, 600)),
            gossip_tx,
            next_peer_id: AtomicU64::new(1),
            shutdown: Arc::new(AtomicBool::new(false)),
            bound_addr: RwLock::new(None),
            tasks: RwLock::new(Vec::new()),
        })
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read()
    }

    pub fn connected_peers(&self) -> Vec<ConnectedPeerInfo> {
        self.peers.read().values().map(|p| p.info.clone()).collect()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.read().len()
    }

    /// Requests headers from all currently connected peers to catch up if behind.
    pub async fn trigger_sync(&self) {
        if let Ok(locator) = self.chain.block_locator() {
            let channels: Vec<mpsc::Sender<P2pMessage>> = self
                .peers
                .read()
                .values()
                .map(|p| p.tx_chan.clone())
                .collect();
            for ch in channels {
                let _ = ch
                    .send(P2pMessage::GetHeaders {
                        locator: locator.clone(),
                        stop_hash: Hash256::ZERO,
                    })
                    .await;
            }
        }
    }

    /// Broadcasts a newly mined or accepted block to all connected peers.
    pub fn broadcast_block(&self, block: Block) {
        let _ = self.gossip_tx.send(GossipEvent::Block {
            block,
            exclude_peer: None,
        });
    }

    /// Broadcasts a newly accepted transaction to all connected peers.
    pub fn broadcast_tx(&self, tx: Transaction) {
        let _ = self.gossip_tx.send(GossipEvent::Tx {
            tx,
            exclude_peer: None,
        });
    }

    /// Signals all network tasks to stop gracefully and aborts background loops.
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let handles: Vec<_> = self.tasks.write().drain(..).collect();
        for h in handles {
            h.abort();
        }
        self.peers.write().clear();
    }

    /// Signals shutdown and awaits background tasks so database handles are released cleanly.
    pub async fn stop_and_wait(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let handles: Vec<_> = self.tasks.write().drain(..).collect();
        for h in handles {
            h.abort();
            let _ = h.await;
        }
        self.peers.write().clear();
    }

    /// Starts the P2P TCP listener, DNS/seed peer bootstrap, and reconnection loop.
    pub async fn start(self: &Arc<Self>) -> Result<SocketAddr, NetworkError> {
        let listener = TcpListener::bind(&self.config.p2p_bind).await?;
        let local_addr = listener.local_addr()?;
        *self.bound_addr.write() = Some(local_addr);
        info!("P2P listening on {}", local_addr);

        // Resolve optional DNS seeds asynchronously without making them central authorities.
        let dns_seeds = self.config.dns_seeds.clone();
        if !dns_seeds.is_empty() {
            let mgr_dns = Arc::clone(self);
            let dns_handle = tokio::spawn(async move {
                for seed in dns_seeds {
                    if let Ok(resolved) = tokio::net::lookup_host(&seed).await {
                        let mut known = mgr_dns.known_addrs.write();
                        for addr in resolved {
                            known.insert(addr.to_string());
                        }
                    }
                }
            });
            self.tasks.write().push(dns_handle);
        }

        // Inbound listener task
        let mgr_accept = Arc::clone(self);
        let accept_handle = tokio::spawn(async move {
            while !mgr_accept.shutdown.load(Ordering::Relaxed) {
                match timeout(Duration::from_millis(250), listener.accept()).await {
                    Ok(Ok((stream, remote_addr))) => {
                        let inbound_count = mgr_accept
                            .peers
                            .read()
                            .values()
                            .filter(|p| p.info.inbound)
                            .count();
                        if inbound_count >= mgr_accept.config.max_inbound_peers {
                            debug!("Inbound peer limit reached; rejecting {}", remote_addr);
                            continue;
                        }
                        let now = Blockchain::now_unix();
                        if mgr_accept.scorer.write().is_banned(remote_addr.ip(), now) {
                            debug!("Banned peer {} rejected", remote_addr);
                            continue;
                        }
                        let mgr_conn = Arc::clone(&mgr_accept);
                        let conn_handle = tokio::spawn(async move {
                            mgr_conn.handle_connection(stream, remote_addr, true).await;
                        });
                        mgr_accept.tasks.write().push(conn_handle);
                    }
                    Ok(Err(e)) => {
                        warn!("P2P accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(_) => continue,
                }
            }
        });
        self.tasks.write().push(accept_handle);

        // Outbound connector & periodic keepalive/sync loop
        let mgr_out = Arc::clone(self);
        let out_handle = tokio::spawn(async move {
            while !mgr_out.shutdown.load(Ordering::Relaxed) {
                mgr_out.connect_outbound_peers().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        self.tasks.write().push(out_handle);

        Ok(local_addr)
    }

    /// Explicitly connects to a peer address (useful for RPC `addnode` and tests).
    pub async fn connect_to_peer(self: &Arc<Self>, addr_str: &str) -> Result<(), NetworkError> {
        self.known_addrs.write().insert(addr_str.to_string());
        let stream = timeout(Duration::from_secs(5), TcpStream::connect(addr_str))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))??;
        let remote_addr = stream.peer_addr()?;
        let mgr_conn = Arc::clone(self);
        let handle = tokio::spawn(async move {
            mgr_conn.handle_connection(stream, remote_addr, false).await;
        });
        self.tasks.write().push(handle);
        Ok(())
    }

    async fn connect_outbound_peers(self: &Arc<Self>) {
        let outbound_count = self
            .peers
            .read()
            .values()
            .filter(|p| !p.info.inbound)
            .count();
        if outbound_count >= self.config.max_outbound_peers {
            return;
        }

        let connected_addrs: HashSet<String> = self
            .peers
            .read()
            .values()
            .map(|p| p.info.addr.clone())
            .collect();
        let candidates: Vec<String> = self
            .known_addrs
            .read()
            .iter()
            .filter(|a| !connected_addrs.contains(*a))
            .cloned()
            .collect();

        let my_bound = self.bound_addr().map(|a| a.to_string());
        for addr_str in candidates {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if my_bound.as_deref() == Some(addr_str.as_str()) {
                continue;
            }
            let current_out = self
                .peers
                .read()
                .values()
                .filter(|p| !p.info.inbound)
                .count();
            if current_out >= self.config.max_outbound_peers {
                break;
            }
            if let Ok(Ok(stream)) =
                timeout(Duration::from_secs(2), TcpStream::connect(&addr_str)).await
            {
                if let Ok(remote_addr) = stream.peer_addr() {
                    let now = Blockchain::now_unix();
                    if self.scorer.write().is_banned(remote_addr.ip(), now) {
                        continue;
                    }
                    let mgr_conn = Arc::clone(self);
                    let handle = tokio::spawn(async move {
                        mgr_conn.handle_connection(stream, remote_addr, false).await;
                    });
                    self.tasks.write().push(handle);
                }
            }
        }
    }

    async fn handle_connection(
        self: Arc<Self>,
        stream: TcpStream,
        remote_addr: SocketAddr,
        inbound: bool,
    ) {
        let magic = self.chain.params().network.magic();
        let genesis_hash = self.chain.params().genesis_block.block_hash();
        let (mut reader, mut writer) = stream.into_split();

        let my_height = self.chain.tip().map(|(_, h, _)| h).unwrap_or(0);
        let my_version = P2pMessage::Version {
            protocol_version: PROTOCOL_VERSION,
            services: 1,
            timestamp: Blockchain::now_unix(),
            best_height: my_height,
            nonce: self.local_nonce,
            user_agent: format!("/pana:0.1.0({})/", self.chain.params().network),
            genesis_hash,
        };

        if let Err(e) = write_frame(&mut writer, magic, &my_version).await {
            debug!("Failed sending Version to {}: {}", remote_addr, e);
            return;
        }

        // Handshake loop: wait for remote Version and Verack
        let mut peer_version: Option<(u32, u64, String)> = None;
        let mut got_verack = false;

        let hs_res = timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            while peer_version.is_none() || !got_verack {
                let msg = read_frame(&mut reader, magic).await?;
                match msg {
                    P2pMessage::Version {
                        protocol_version,
                        best_height,
                        nonce,
                        user_agent,
                        genesis_hash: peer_genesis,
                        ..
                    } => {
                        if nonce == self.local_nonce {
                            return Err(pana_p2p::P2pError::MalformedPayload(
                                "self-connection detected".into(),
                            ));
                        }
                        if protocol_version < MIN_PROTOCOL_VERSION {
                            let _ = write_frame(
                                &mut writer,
                                magic,
                                &P2pMessage::Reject {
                                    code: 0x01,
                                    reason: "obsolete protocol version".into(),
                                },
                            )
                            .await;
                            return Err(pana_p2p::P2pError::MalformedPayload(
                                "obsolete version".into(),
                            ));
                        }
                        if peer_genesis != genesis_hash {
                            let _ = write_frame(
                                &mut writer,
                                magic,
                                &P2pMessage::Reject {
                                    code: 0x02,
                                    reason: "genesis hash mismatch".into(),
                                },
                            )
                            .await;
                            return Err(pana_p2p::P2pError::MalformedPayload(
                                "genesis mismatch".into(),
                            ));
                        }
                        peer_version = Some((protocol_version, best_height, user_agent));
                        write_frame(&mut writer, magic, &P2pMessage::Verack).await?;
                    }
                    P2pMessage::Verack => {
                        got_verack = true;
                    }
                    _ => {
                        return Err(pana_p2p::P2pError::MalformedPayload(
                            "unexpected pre-handshake message".into(),
                        ));
                    }
                }
            }
            Ok::<_, pana_p2p::P2pError>(())
        })
        .await;

        let Some((proto_ver, peer_height, user_agent)) = (match hs_res {
            Ok(Ok(())) => peer_version,
            _ => {
                self.penalize_ip(remote_addr.ip(), 20, "Handshake failure or mismatch");
                return;
            }
        }) else {
            return;
        };

        let peer_id = self.next_peer_id.fetch_add(1, Ordering::Relaxed);
        let (tx_chan, mut rx_chan) = mpsc::channel::<P2pMessage>(256);

        let info = ConnectedPeerInfo {
            id: peer_id,
            addr: remote_addr.to_string(),
            inbound,
            protocol_version: proto_ver,
            user_agent,
            best_height: peer_height,
            connected_at: Blockchain::now_unix(),
        };

        self.peers.write().insert(
            peer_id,
            PeerHandle {
                info: info.clone(),
                tx_chan: tx_chan.clone(),
            },
        );
        self.obs.peer_count.set(self.peers.read().len() as i64);
        let _ = self.chain.store().upsert_peer(&StoredPeerInfo {
            addr: remote_addr.to_string(),
            last_seen: Blockchain::now_unix(),
            score: self.scorer.read().score(remote_addr.ip()),
            banned_until: 0,
        });

        // Request peers and trigger header sync if peer is ahead (or proactively sync)
        let _ = tx_chan.send(P2pMessage::GetAddr).await;
        if peer_height > my_height {
            if let Ok(locator) = self.chain.block_locator() {
                let _ = tx_chan
                    .send(P2pMessage::GetHeaders {
                        locator,
                        stop_hash: Hash256::ZERO,
                    })
                    .await;
            }
        }

        let mut gossip_rx = self.gossip_tx.subscribe();
        let shutdown_flag = Arc::clone(&self.shutdown);

        // Writer task
        let writer_task = tokio::spawn(async move {
            loop {
                if shutdown_flag.load(Ordering::Relaxed) {
                    break;
                }
                tokio::select! {
                    Some(msg) = rx_chan.recv() => {
                        if write_frame(&mut writer, magic, &msg).await.is_err() {
                            break;
                        }
                    }
                    Ok(evt) = gossip_rx.recv() => {
                        let out_msg = match evt {
                            GossipEvent::Block { block, exclude_peer } => {
                                if exclude_peer == Some(peer_id) {
                                    continue;
                                }
                                P2pMessage::Inv(vec![InvItem { kind: InvType::Block, hash: block.block_hash() }])
                            }
                            GossipEvent::Tx { tx, exclude_peer } => {
                                if exclude_peer == Some(peer_id) {
                                    continue;
                                }
                                P2pMessage::Inv(vec![InvItem { kind: InvType::Tx, hash: tx.txid() }])
                            }
                        };
                        if write_frame(&mut writer, magic, &out_msg).await.is_err() {
                            break;
                        }
                    }
                    else => break,
                }
            }
            let _ = writer_shutdown(&mut writer).await;
        });

        // Reader loop
        self.peer_read_loop(peer_id, remote_addr.ip(), &mut reader, &tx_chan, magic)
            .await;

        writer_task.abort();
        self.peers.write().remove(&peer_id);
        self.obs.peer_count.set(self.peers.read().len() as i64);
    }

    async fn peer_read_loop(
        &self,
        peer_id: u64,
        peer_ip: IpAddr,
        reader: &mut OwnedReadHalf,
        tx_chan: &mpsc::Sender<P2pMessage>,
        magic: [u8; 4],
    ) {
        while !self.shutdown.load(Ordering::Relaxed) {
            let msg = match timeout(
                Duration::from_secs(PEER_IO_TIMEOUT_SECS),
                read_frame(reader, magic),
            )
            .await
            {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => {
                    debug!("Peer {} read error: {}", peer_id, e);
                    self.penalize_ip(peer_ip, 10, &format!("Malformed frame: {e}"));
                    break;
                }
                Err(_) => {
                    // Timeout: send Ping
                    if tx_chan
                        .send(P2pMessage::Ping(rand::random()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            };

            match msg {
                P2pMessage::Ping(nonce) => {
                    let _ = tx_chan.send(P2pMessage::Pong(nonce)).await;
                }
                P2pMessage::Pong(_) | P2pMessage::Verack => {}
                P2pMessage::GetAddr => {
                    let addrs: Vec<String> = self
                        .known_addrs
                        .read()
                        .iter()
                        .take(pana_p2p::MAX_ADDR_ITEMS)
                        .cloned()
                        .collect();
                    let _ = tx_chan.send(P2pMessage::Addr(addrs)).await;
                }
                P2pMessage::Addr(addrs) => {
                    let mut known = self.known_addrs.write();
                    for a in addrs {
                        if known.len() < 1024 {
                            known.insert(a);
                        }
                    }
                }
                P2pMessage::GetHeaders { locator, stop_hash } => {
                    if let Ok(headers) = self.chain.find_headers_after(&locator, 500) {
                        let filtered = if stop_hash == Hash256::ZERO {
                            headers
                        } else {
                            let mut out = Vec::new();
                            for h in headers {
                                let bh = h.block_hash();
                                out.push(h);
                                if bh == stop_hash {
                                    break;
                                }
                            }
                            out
                        };
                        let _ = tx_chan.send(P2pMessage::Headers(filtered)).await;
                    }
                }
                P2pMessage::Headers(headers) => {
                    let mut missing_items = Vec::new();
                    for hdr in &headers {
                        let h = hdr.block_hash();
                        if self.chain.get_block(&h).ok().flatten().is_none() {
                            missing_items.push(InvItem {
                                kind: InvType::Block,
                                hash: h,
                            });
                        }
                    }
                    if !missing_items.is_empty() {
                        let _ = tx_chan.send(P2pMessage::GetData(missing_items)).await;
                    }
                    if headers.len() >= 500 {
                        if let Some(last) = headers.last() {
                            let _ = tx_chan
                                .send(P2pMessage::GetHeaders {
                                    locator: vec![last.block_hash()],
                                    stop_hash: Hash256::ZERO,
                                })
                                .await;
                        }
                    }
                }
                P2pMessage::Inv(items) => {
                    let mut wanted = Vec::new();
                    for item in items {
                        match item.kind {
                            InvType::Block => {
                                if self.chain.get_block(&item.hash).ok().flatten().is_none() {
                                    wanted.push(item);
                                }
                            }
                            InvType::Tx => {
                                if self.chain.get_mempool_tx(&item.hash).is_none()
                                    && self.chain.get_tx(&item.hash).ok().flatten().is_none()
                                {
                                    wanted.push(item);
                                }
                            }
                        }
                    }
                    if !wanted.is_empty() {
                        let _ = tx_chan.send(P2pMessage::GetData(wanted)).await;
                    }
                }
                P2pMessage::GetData(items) => {
                    for item in items {
                        match item.kind {
                            InvType::Block => {
                                if let Ok(Some(block)) = self.chain.get_block(&item.hash) {
                                    let _ = tx_chan.send(P2pMessage::Block(block)).await;
                                }
                            }
                            InvType::Tx => {
                                if let Some(entry) = self.chain.get_mempool_tx(&item.hash) {
                                    let _ = tx_chan.send(P2pMessage::Tx(entry.tx)).await;
                                }
                            }
                        }
                    }
                }
                P2pMessage::Block(block) => {
                    let now = Blockchain::now_unix();
                    match self.chain.process_block(block.clone(), now) {
                        Ok(
                            BlockAcceptOutcome::AcceptedTip { height, .. }
                            | BlockAcceptOutcome::Reorganized {
                                new_height: height, ..
                            },
                        ) => {
                            self.scorer.write().record_good(peer_ip, 5);
                            if let Some(handle) = self.peers.write().get_mut(&peer_id) {
                                handle.info.best_height = handle.info.best_height.max(height);
                            }
                            let _ = self.gossip_tx.send(GossipEvent::Block {
                                block,
                                exclude_peer: Some(peer_id),
                            });
                        }
                        Ok(BlockAcceptOutcome::Orphan { .. }) => {
                            if let Ok(locator) = self.chain.block_locator() {
                                let _ = tx_chan
                                    .send(P2pMessage::GetHeaders {
                                        locator,
                                        stop_hash: Hash256::ZERO,
                                    })
                                    .await;
                            }
                        }
                        Ok(
                            BlockAcceptOutcome::SideChain { .. } | BlockAcceptOutcome::Duplicate(_),
                        ) => {}
                        Err(e) => {
                            warn!("Invalid block from peer {}: {}", peer_ip, e);
                            if self.penalize_ip(peer_ip, 50, &format!("Invalid block: {e}")) {
                                break;
                            }
                        }
                    }
                }
                P2pMessage::Tx(tx) => {
                    let now = Blockchain::now_unix();
                    match self.chain.submit_transaction(tx.clone(), now) {
                        Ok(_) => {
                            self.scorer.write().record_good(peer_ip, 1);
                            let _ = self.gossip_tx.send(GossipEvent::Tx {
                                tx,
                                exclude_peer: Some(peer_id),
                            });
                        }
                        Err(e) => {
                            debug!("Rejected tx from peer {}: {}", peer_ip, e);
                            if self.penalize_ip(peer_ip, 15, &format!("Invalid tx: {e}")) {
                                break;
                            }
                        }
                    }
                }
                P2pMessage::Reject { code, reason } => {
                    warn!("Peer {} sent Reject({}): {}", peer_id, code, reason);
                }
                P2pMessage::Version { .. } => {
                    if self.penalize_ip(peer_ip, 25, "Duplicate Version message") {
                        break;
                    }
                }
            }
        }
    }

    fn penalize_ip(&self, ip: IpAddr, penalty: i32, reason: &str) -> bool {
        let now = Blockchain::now_unix();
        let banned = self.scorer.write().record_misbehavior(ip, penalty, now);
        self.obs.record_event(
            if banned {
                SecurityEventKind::PeerBanned
            } else {
                SecurityEventKind::PeerMisbehavior
            },
            if banned {
                EventSeverity::High
            } else {
                EventSeverity::Medium
            },
            format!("p2p:{ip}"),
            reason.to_string(),
            serde_json::json!({ "ip": ip.to_string(), "penalty": penalty, "banned": banned }),
        );
        if banned {
            self.obs.peer_bans_total.inc();
        }
        banned
    }
}

async fn writer_shutdown(writer: &mut OwnedWriteHalf) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    writer.shutdown().await
}
