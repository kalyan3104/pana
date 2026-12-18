use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use pana_blockchain::Blockchain;
use pana_crypto::Address;
use pana_mining::{create_block_template, solve_block_template};
use pana_network::NetworkManager;
use pana_primitives::{CanonicalCodec, Hash256, NetworkId, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tracing::info;

#[derive(Clone)]
pub struct ApiState {
    pub chain: Arc<Blockchain>,
    pub network: Arc<NetworkManager>,
}

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    pub limit: Option<usize>,
    pub offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct BroadcastTxRequest {
    pub raw_tx_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct MineRequest {
    pub miner_address: String,
    pub count: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: String,
}

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<ApiErrorBody>)>;

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ApiErrorBody>) {
    (status, Json(ApiErrorBody { error: msg.into() }))
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/api/v1/chain/summary", get(chain_summary))
        .route("/api/v1/blocks", get(list_blocks))
        .route("/api/v1/blocks/{id}", get(get_block))
        .route("/api/v1/tx/{txid}", get(get_tx))
        .route("/api/v1/address/{address}", get(get_address))
        .route("/api/v1/mempool", get(get_mempool))
        .route("/api/v1/peers", get(get_peers))
        .route("/api/v1/security/events", get(get_security_events))
        .route("/api/v1/tx/broadcast", post(broadcast_tx))
        .route("/api/v1/mining/mine", post(mine_blocks))
        .layer(
            CorsLayer::new()
                .allow_origin([
                    "http://localhost:5173".parse().unwrap(),
                    "http://127.0.0.1:5173".parse().unwrap(),
                    "http://localhost:5174".parse().unwrap(),
                    "http://127.0.0.1:5174".parse().unwrap(),
                ])
                .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
                .allow_headers([axum::http::header::CONTENT_TYPE]),
        )
        .with_state(state)
}

pub async fn serve(
    bind_addr: &str,
    state: ApiState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    info!("HTTP REST API listening on {}", addr);
    let app = router(state);
    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("HTTP API server error: {}", e);
        }
    });
    Ok((addr, handle))
}

async fn health(State(state): State<ApiState>) -> ApiResult<serde_json::Value> {
    let (best_hash, height, _) = state
        .chain
        .tip()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "status": "ok",
        "network": state.chain.params().network.to_string(),
        "height": height,
        "best_block_hash": best_hash.to_string(),
        "peers": state.network.peer_count(),
        "ai_in_consensus": false,
    })))
}

async fn metrics(State(state): State<ApiState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state.chain.obs().render_prometheus(),
    )
}

async fn chain_summary(State(state): State<ApiState>) -> ApiResult<serde_json::Value> {
    let summary = state
        .chain
        .chain_summary()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "data_source": "consensus_node",
        "genesis_hash": state.chain.params().genesis_block.block_hash().to_string(),
        "coinbase_maturity": state.chain.params().coinbase_maturity,
        "target_block_spacing_secs": state.chain.params().target_block_spacing_secs,
        "difficulty_adjustment_interval": state.chain.params().difficulty_adjustment_interval,
        "summary": summary,
    })))
}

async fn list_blocks(
    State(state): State<ApiState>,
    Query(q): Query<PaginationQuery>,
) -> ApiResult<serde_json::Value> {
    let (_, tip_height, _) = state
        .chain
        .tip()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let limit = q.limit.unwrap_or(20).min(100) as u64;
    let offset = q.offset.unwrap_or(0);

    let end_h = tip_height.saturating_sub(offset);
    let start_h = end_h.saturating_sub(limit.saturating_sub(1));

    let mut blocks = Vec::new();
    for h in (start_h..=end_h).rev() {
        if let Ok(Some(hash)) = state.chain.get_hash_by_height(h) {
            if let Ok(Some(hdr)) = state.chain.get_header(&hash) {
                let meta = state.chain.get_block_meta(&hash).ok().flatten();
                blocks.push(json!({
                    "height": h,
                    "hash": hash.to_string(),
                    "prev_block_hash": hdr.prev_block_hash.to_string(),
                    "timestamp": hdr.timestamp,
                    "bits": format!("0x{:08x}", hdr.bits),
                    "nonce": hdr.nonce,
                    "tx_count": meta.as_ref().map(|m| m.tx_count).unwrap_or(0),
                    "subsidy": meta.as_ref().map(|m| m.subsidy).unwrap_or(0),
                    "total_fees": meta.as_ref().map(|m| m.total_fees).unwrap_or(0),
                    "pruned": meta.as_ref().map(|m| m.pruned).unwrap_or(false),
                }));
            }
        }
        if h == 0 {
            break;
        }
    }

    Ok(Json(json!({
        "data_source": "consensus_node",
        "tip_height": tip_height,
        "blocks": blocks,
    })))
}

async fn get_block(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let block = if let Ok(h) = id.parse::<u64>() {
        state
            .chain
            .get_block_by_height(h)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    } else {
        let hash = Hash256::from_hex_reversed(&id)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        state
            .chain
            .get_block(&hash)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };

    let b = block.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "block not found"))?;
    let hash = b.block_hash();
    let meta = state
        .chain
        .get_block_meta(&hash)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (_, tip_height, _) = state
        .chain
        .tip()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let confirmations = meta
        .as_ref()
        .filter(|m| m.on_main_chain)
        .map(|m| tip_height.saturating_sub(m.height) + 1)
        .unwrap_or(0);

    let txs: Vec<serde_json::Value> = b
        .transactions
        .iter()
        .map(|tx| {
            json!({
                "txid": tx.txid().to_string(),
                "is_coinbase": tx.is_coinbase(),
                "inputs": tx.inputs.len(),
                "outputs": tx.outputs.len(),
                "total_output_value": tx.total_output_value().unwrap_or(0),
                "tx": tx,
            })
        })
        .collect();

    Ok(Json(json!({
        "data_source": "consensus_node",
        "hash": hash.to_string(),
        "confirmations": confirmations,
        "meta": meta,
        "header": b.header,
        "transactions": txs,
    })))
}

async fn get_tx(
    State(state): State<ApiState>,
    Path(txid_str): Path<String>,
) -> ApiResult<serde_json::Value> {
    let txid = Hash256::from_hex_reversed(&txid_str)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    if let Some(entry) = state
        .chain
        .get_tx(&txid)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        let (_, tip_height, _) = state
            .chain
            .tip()
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let confirmations = tip_height.saturating_sub(entry.height) + 1;
        return Ok(Json(json!({
            "data_source": "node_indexer",
            "status": "confirmed",
            "txid": txid.to_string(),
            "confirmations": confirmations,
            "block_hash": entry.block_hash.to_string(),
            "height": entry.height,
            "timestamp": entry.timestamp,
            "tx": entry.tx,
        })));
    }

    if let Some(mp) = state.chain.get_mempool_tx(&txid) {
        return Ok(Json(json!({
            "data_source": "node_mempool",
            "status": "unconfirmed",
            "txid": txid.to_string(),
            "confirmations": 0,
            "fee": mp.fee,
            "size_bytes": mp.size_bytes,
            "fee_rate_per_kb": mp.fee_rate_per_kb,
            "added_at": mp.added_at,
            "tx": mp.tx,
        })));
    }

    Err(api_err(StatusCode::NOT_FOUND, "transaction not found"))
}

async fn get_address(
    State(state): State<ApiState>,
    Path(address_str): Path<String>,
) -> ApiResult<serde_json::Value> {
    let addr = Address::parse(&address_str, &state.chain.params().network)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let pkh = addr.pubkey_hash();

    let (_, tip_height, _) = state
        .chain
        .tip()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let maturity = state.chain.params().coinbase_maturity;
    let utxos = state
        .chain
        .get_utxos_for_pubkey_hash(&pkh)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let txids = state
        .chain
        .get_txids_for_pubkey_hash(&pkh, 100)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut confirmed_balance = 0u64;
    let mut immature_balance = 0u64;
    let mut pending_outgoing = 0u64;
    let mut spendable_balance = 0u64;

    for u in &utxos {
        confirmed_balance = confirmed_balance.saturating_add(u.entry.output.value);
        let mature = !u.entry.is_coinbase || tip_height >= u.entry.height.saturating_add(maturity);
        if !mature {
            immature_balance = immature_balance.saturating_add(u.entry.output.value);
        } else if state.chain.is_spent_in_mempool(&u.outpoint) {
            pending_outgoing = pending_outgoing.saturating_add(u.entry.output.value);
        } else {
            spendable_balance = spendable_balance.saturating_add(u.entry.output.value);
        }
    }

    Ok(Json(json!({
        "data_source": "node_indexer",
        "address": addr.as_str(),
        "network": state.chain.params().network.to_string(),
        "pubkey_hash": hex::encode(pkh),
        "confirmed_balance": confirmed_balance,
        "immature_balance": immature_balance,
        "pending_outgoing": pending_outgoing,
        "spendable_balance": spendable_balance,
        "utxos": utxos,
        "txids": txids.into_iter().map(|h| h.to_string()).collect::<Vec<_>>(),
    })))
}

async fn get_mempool(State(state): State<ApiState>) -> ApiResult<serde_json::Value> {
    let entries = state.chain.mempool_entries();
    let total_bytes: usize = entries.iter().map(|e| e.size_bytes).sum();
    let total_fees: u64 = entries.iter().map(|e| e.fee).sum();
    Ok(Json(json!({
        "data_source": "node_mempool",
        "count": entries.len(),
        "total_bytes": total_bytes,
        "total_fees": total_fees,
        "entries": entries.into_iter().map(|e| json!({
            "txid": e.txid.to_string(),
            "fee": e.fee,
            "size_bytes": e.size_bytes,
            "fee_rate_per_kb": e.fee_rate_per_kb,
            "added_at": e.added_at,
        })).collect::<Vec<_>>(),
    })))
}

async fn get_peers(State(state): State<ApiState>) -> ApiResult<serde_json::Value> {
    let peers = state.network.connected_peers();
    Ok(Json(json!({
        "data_source": "p2p_network",
        "peer_count": peers.len(),
        "peers": peers,
    })))
}

async fn get_security_events(
    State(state): State<ApiState>,
    Query(q): Query<PaginationQuery>,
) -> ApiResult<serde_json::Value> {
    let limit = q.limit.unwrap_or(50).min(200);
    let events = state.chain.obs().recent_events(limit);
    Ok(Json(json!({
        "data_source": "node_observability",
        "count": events.len(),
        "events": events,
    })))
}

async fn broadcast_tx(
    State(state): State<ApiState>,
    Json(req): Json<BroadcastTxRequest>,
) -> ApiResult<serde_json::Value> {
    let bytes = hex::decode(req.raw_tx_hex.trim())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let tx = Transaction::from_bytes(&bytes)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let entry = state
        .chain
        .submit_transaction(tx.clone(), Blockchain::now_unix())
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    state.network.broadcast_tx(tx);
    Ok(Json(json!({
        "accepted": true,
        "txid": entry.txid.to_string(),
        "fee": entry.fee,
        "size_bytes": entry.size_bytes,
    })))
}

async fn mine_blocks(
    State(state): State<ApiState>,
    Json(req): Json<MineRequest>,
) -> ApiResult<serde_json::Value> {
    if !matches!(state.chain.params().network, NetworkId::Regtest) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "HTTP-triggered mining is available only on regtest",
        ));
    }
    let count = req.count.unwrap_or(1).min(25);
    let mut mined = Vec::new();
    let stop = AtomicBool::new(false);
    for _ in 0..count {
        let tpl = create_block_template(
            &state.chain,
            &req.miner_address,
            b"api-miner",
            Blockchain::now_unix(),
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        let (block, stats) = solve_block_template(tpl, &stop, None)
            .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "mining aborted"))?;
        state
            .chain
            .process_block(block.clone(), Blockchain::now_unix())
            .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
        state.network.broadcast_block(block);
        mined.push(stats);
    }
    Ok(Json(json!({
        "mined_count": mined.len(),
        "blocks": mined,
    })))
}
