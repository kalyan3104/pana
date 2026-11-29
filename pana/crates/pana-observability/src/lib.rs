use parking_lot::RwLock;
use prometheus::{Encoder, IntCounter, IntGauge, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_SECURITY_EVENTS: usize = 500;

/// Categories of node security and operational events recorded for operators and AI Security Monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    DoubleSpendAttempt,
    InvalidBlockRejected,
    ExcessiveRewardAttempt,
    InvalidTransactionRejected,
    PeerMisbehavior,
    PeerBanned,
    ChainReorg,
    OrphanStormWarning,
    NodeStarted,
    NodeShutdown,
}

/// Severity classification for recorded events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Structured security or operational event emitted by the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: u64,
    pub timestamp: u64,
    pub kind: SecurityEventKind,
    pub severity: EventSeverity,
    pub source: String,
    pub summary: String,
    pub metadata: serde_json::Value,
}

/// Prometheus metrics and bounded security event log for a PANA node.
pub struct Observability {
    registry: Registry,
    pub block_height: IntGauge,
    pub mempool_txs: IntGauge,
    pub peer_count: IntGauge,
    pub utxo_count: IntGauge,
    pub blocks_accepted: IntCounter,
    pub blocks_rejected: IntCounter,
    pub reorgs_total: IntCounter,
    pub txs_accepted: IntCounter,
    pub txs_rejected: IntCounter,
    pub double_spend_attempts: IntCounter,
    pub peer_bans_total: IntCounter,
    events: RwLock<VecDeque<SecurityEvent>>,
    next_event_id: AtomicU64,
}

impl Default for Observability {
    fn default() -> Self {
        Self::new()
    }
}

impl Observability {
    pub fn new() -> Self {
        let registry = Registry::new();

        let block_height = IntGauge::with_opts(Opts::new(
            "pana_block_height",
            "Current active chain tip height",
        ))
        .expect("metric");
        let mempool_txs = IntGauge::with_opts(Opts::new(
            "pana_mempool_txs",
            "Current transactions in mempool",
        ))
        .expect("metric");
        let peer_count =
            IntGauge::with_opts(Opts::new("pana_peer_count", "Current connected P2P peers"))
                .expect("metric");
        let utxo_count = IntGauge::with_opts(Opts::new(
            "pana_utxo_count",
            "Current unspent outputs count",
        ))
        .expect("metric");

        let blocks_accepted = IntCounter::with_opts(Opts::new(
            "pana_blocks_accepted_total",
            "Total valid blocks accepted",
        ))
        .expect("metric");
        let blocks_rejected = IntCounter::with_opts(Opts::new(
            "pana_blocks_rejected_total",
            "Total invalid blocks rejected",
        ))
        .expect("metric");
        let reorgs_total = IntCounter::with_opts(Opts::new(
            "pana_reorgs_total",
            "Total chain reorganizations performed",
        ))
        .expect("metric");
        let txs_accepted = IntCounter::with_opts(Opts::new(
            "pana_txs_accepted_total",
            "Total transactions accepted into mempool",
        ))
        .expect("metric");
        let txs_rejected = IntCounter::with_opts(Opts::new(
            "pana_txs_rejected_total",
            "Total transactions rejected",
        ))
        .expect("metric");
        let double_spend_attempts = IntCounter::with_opts(Opts::new(
            "pana_double_spend_attempts_total",
            "Total double-spend conflicts detected",
        ))
        .expect("metric");
        let peer_bans_total = IntCounter::with_opts(Opts::new(
            "pana_peer_bans_total",
            "Total P2P peers banned for misbehavior",
        ))
        .expect("metric");

        registry.register(Box::new(block_height.clone())).ok();
        registry.register(Box::new(mempool_txs.clone())).ok();
        registry.register(Box::new(peer_count.clone())).ok();
        registry.register(Box::new(utxo_count.clone())).ok();
        registry.register(Box::new(blocks_accepted.clone())).ok();
        registry.register(Box::new(blocks_rejected.clone())).ok();
        registry.register(Box::new(reorgs_total.clone())).ok();
        registry.register(Box::new(txs_accepted.clone())).ok();
        registry.register(Box::new(txs_rejected.clone())).ok();
        registry
            .register(Box::new(double_spend_attempts.clone()))
            .ok();
        registry.register(Box::new(peer_bans_total.clone())).ok();

        Self {
            registry,
            block_height,
            mempool_txs,
            peer_count,
            utxo_count,
            blocks_accepted,
            blocks_rejected,
            reorgs_total,
            txs_accepted,
            txs_rejected,
            double_spend_attempts,
            peer_bans_total,
            events: RwLock::new(VecDeque::with_capacity(MAX_SECURITY_EVENTS)),
            next_event_id: AtomicU64::new(1),
        }
    }

    /// Records a structured security or operational event in the bounded ring buffer.
    pub fn record_event(
        &self,
        kind: SecurityEventKind,
        severity: EventSeverity,
        source: impl Into<String>,
        summary: impl Into<String>,
        metadata: serde_json::Value,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
        let event = SecurityEvent {
            id,
            timestamp: now,
            kind,
            severity,
            source: source.into(),
            summary: summary.into(),
            metadata,
        };
        let mut guard = self.events.write();
        if guard.len() >= MAX_SECURITY_EVENTS {
            guard.pop_front();
        }
        guard.push_back(event);
    }

    /// Returns the most recent `limit` security events (newest first).
    pub fn recent_events(&self, limit: usize) -> Vec<SecurityEvent> {
        let guard = self.events.read();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Encodes all registered Prometheus metrics in text exposition format.
    pub fn render_prometheus(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buffer = Vec::new();
        if encoder.encode(&metric_families, &mut buffer).is_ok() {
            String::from_utf8_lossy(&buffer).into_owned()
        } else {
            String::new()
        }
    }
}

/// Initializes structured `tracing` subscriber once per process.
pub fn init_tracing(json_logs: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    if json_logs {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}
