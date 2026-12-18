use axum::{extract::State, routing::post, Json, Router};
use pana_blockchain::Blockchain;
use pana_consensus::block_subsidy;
use pana_crypto::Address;
use pana_mining::{create_block_template, solve_block_template};
use pana_network::NetworkManager;
use pana_primitives::{Block, CanonicalCodec, Hash256, NetworkId, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;

#[derive(Clone)]
pub struct RpcState {
    pub chain: Arc<Blockchain>,
    pub network: Arc<NetworkManager>,
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Vec<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

pub fn router(state: RpcState) -> Router {
    Router::new().route("/", post(handle_rpc)).with_state(state)
}

pub async fn serve(
    bind_addr: &str,
    state: RpcState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    info!("JSON-RPC listening on {}", addr);
    let app = router(state);
    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("JSON-RPC server error: {}", e);
        }
    });
    Ok((addr, handle))
}

async fn handle_rpc(
    State(state): State<RpcState>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    let id = req.id.clone().unwrap_or(Value::Null);
    match dispatch(&state, &req.method, &req.params).await {
        Ok(result) => Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }),
        Err((code, message)) => Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError { code, message }),
        }),
    }
}

async fn dispatch(
    state: &RpcState,
    method: &str,
    params: &[Value],
) -> Result<Value, (i32, String)> {
    match method {
        "getblockchaininfo" => {
            let summary = state
                .chain
                .chain_summary()
                .map_err(|e| (-32603, e.to_string()))?;
            serde_json::to_value(summary).map_err(|e| (-32603, e.to_string()))
        }
        "getblockcount" => {
            let (_, height, _) = state.chain.tip().map_err(|e| (-32603, e.to_string()))?;
            Ok(json!(height))
        }
        "getbestblockhash" => {
            let (hash, _, _) = state.chain.tip().map_err(|e| (-32603, e.to_string()))?;
            Ok(json!(hash.to_string()))
        }
        "getblockhash" => {
            let h = params
                .first()
                .and_then(|v| v.as_u64())
                .ok_or((-32602, "expected height parameter".into()))?;
            let hash = state
                .chain
                .get_hash_by_height(h)
                .map_err(|e| (-32603, e.to_string()))?
                .ok_or((-5, format!("block height {h} not found")))?;
            Ok(json!(hash.to_string()))
        }
        "getblock" => {
            let arg = params
                .first()
                .ok_or((-32602, "expected block hash or height".into()))?;
            let block = if let Some(h) = arg.as_u64() {
                state
                    .chain
                    .get_block_by_height(h)
                    .map_err(|e| (-32603, e.to_string()))?
            } else if let Some(s) = arg.as_str() {
                let hash = Hash256::from_hex_reversed(s).map_err(|e| (-8, e.to_string()))?;
                state
                    .chain
                    .get_block(&hash)
                    .map_err(|e| (-32603, e.to_string()))?
            } else {
                return Err((-32602, "invalid block identifier".into()));
            };
            let b = block.ok_or((-5, "block not found".into()))?;
            let meta = state
                .chain
                .get_block_meta(&b.block_hash())
                .map_err(|e| (-32603, e.to_string()))?;
            Ok(json!({
                "hash": b.block_hash().to_string(),
                "meta": meta,
                "header": b.header,
                "tx_count": b.transactions.len(),
                "txids": b.transactions.iter().map(|t| t.txid().to_string()).collect::<Vec<_>>(),
                "hex": hex::encode(b.to_bytes()),
            }))
        }
        "getblockheader" => {
            let s = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected block hash hex".into()))?;
            let hash = Hash256::from_hex_reversed(s).map_err(|e| (-8, e.to_string()))?;
            let hdr = state
                .chain
                .get_header(&hash)
                .map_err(|e| (-32603, e.to_string()))?
                .ok_or((-5, "header not found".into()))?;
            let meta = state
                .chain
                .get_block_meta(&hash)
                .map_err(|e| (-32603, e.to_string()))?;
            Ok(json!({ "hash": hash.to_string(), "header": hdr, "meta": meta }))
        }
        "getrawtransaction" => {
            let s = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected txid hex".into()))?;
            let txid = Hash256::from_hex_reversed(s).map_err(|e| (-8, e.to_string()))?;
            if let Some(entry) = state
                .chain
                .get_tx(&txid)
                .map_err(|e| (-32603, e.to_string()))?
            {
                let (_, tip_height, _) = state.chain.tip().map_err(|e| (-32603, e.to_string()))?;
                let confirmations = tip_height.saturating_sub(entry.height) + 1;
                return Ok(json!({
                    "txid": txid.to_string(),
                    "confirmations": confirmations,
                    "block_hash": entry.block_hash.to_string(),
                    "height": entry.height,
                    "timestamp": entry.timestamp,
                    "hex": hex::encode(entry.tx.to_bytes()),
                    "tx": entry.tx,
                }));
            }
            if let Some(mp) = state.chain.get_mempool_tx(&txid) {
                return Ok(json!({
                    "txid": txid.to_string(),
                    "confirmations": 0,
                    "mempool": true,
                    "fee": mp.fee,
                    "hex": hex::encode(mp.tx.to_bytes()),
                    "tx": mp.tx,
                }));
            }
            Err((-5, "transaction not found".into()))
        }
        "sendrawtransaction" => {
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected raw transaction hex".into()))?;
            let bytes = hex::decode(raw_hex.trim()).map_err(|e| (-22, e.to_string()))?;
            let tx = Transaction::from_bytes(&bytes).map_err(|e| (-22, e.to_string()))?;
            let entry = state
                .chain
                .submit_transaction(tx.clone(), Blockchain::now_unix())
                .map_err(|e| (-26, e.to_string()))?;
            state.network.broadcast_tx(tx);
            Ok(json!({
                "txid": entry.txid.to_string(),
                "fee": entry.fee,
                "size_bytes": entry.size_bytes,
            }))
        }
        "getmempoolinfo" => {
            let entries = state.chain.mempool_entries();
            let total_bytes: usize = entries.iter().map(|e| e.size_bytes).sum();
            let total_fees: u64 = entries.iter().map(|e| e.fee).sum();
            Ok(json!({
                "size": entries.len(),
                "bytes": total_bytes,
                "total_fees": total_fees,
            }))
        }
        "getrawmempool" => {
            let txids: Vec<String> = state
                .chain
                .mempool_entries()
                .into_iter()
                .map(|e| e.txid.to_string())
                .collect();
            Ok(json!(txids))
        }
        "getpeerinfo" => Ok(json!(state.network.connected_peers())),
        "getnetworkinfo" => Ok(json!({
            "network": state.chain.params().network.to_string(),
            "connections": state.network.peer_count(),
            "p2p_bind": state.network.bound_addr().map(|a| a.to_string()),
        })),
        "addnode" => {
            let addr = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected peer ip:port".into()))?;
            state
                .network
                .connect_to_peer(addr)
                .await
                .map_err(|e| (-1, e.to_string()))?;
            Ok(json!({ "connected": addr }))
        }
        "getmininginfo" => {
            let summary = state
                .chain
                .chain_summary()
                .map_err(|e| (-32603, e.to_string()))?;
            Ok(json!({
                "blocks": summary.height,
                "current_bits": format!("0x{:08x}", summary.current_bits),
                "network_hashps": summary.estimated_hashrate_hps,
                "pooled_tx": summary.mempool_tx_count,
                "subsidy": block_subsidy(summary.height + 1, state.chain.params()),
            }))
        }
        "getblocktemplate" => {
            let miner_addr = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected miner address".into()))?;
            let tpl = create_block_template(
                &state.chain,
                miner_addr,
                b"external-miner",
                Blockchain::now_unix(),
            )
            .map_err(|e| (-32603, e.to_string()))?;
            serde_json::to_value(tpl).map_err(|e| (-32603, e.to_string()))
        }
        "submitblock" => {
            let raw_hex = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected raw block hex".into()))?;
            let bytes = hex::decode(raw_hex.trim()).map_err(|e| (-22, e.to_string()))?;
            let block = Block::from_bytes(&bytes).map_err(|e| (-22, e.to_string()))?;
            let outcome = state
                .chain
                .process_block(block.clone(), Blockchain::now_unix())
                .map_err(|e| (-25, e.to_string()))?;
            state.network.broadcast_block(block);
            serde_json::to_value(outcome).map_err(|e| (-32603, e.to_string()))
        }
        "generateblock" => {
            if !matches!(state.chain.params().network, NetworkId::Regtest) {
                return Err((
                    -32601,
                    "generateblock is available only on regtest; use an external miner or node miner"
                        .into(),
                ));
            }
            let miner_addr = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected miner address".into()))?;
            let count = params.get(1).and_then(|v| v.as_u64()).unwrap_or(1).min(50);
            let mut hashes = Vec::new();
            let stop = AtomicBool::new(false);
            for _ in 0..count {
                let tpl = create_block_template(
                    &state.chain,
                    miner_addr,
                    b"rpc-gen",
                    Blockchain::now_unix(),
                )
                .map_err(|e| (-32603, e.to_string()))?;
                let (block, _) = solve_block_template(tpl, &stop, None)
                    .ok_or((-32603, "failed to solve block".into()))?;
                let h = block.block_hash();
                state
                    .chain
                    .process_block(block.clone(), Blockchain::now_unix())
                    .map_err(|e| (-25, e.to_string()))?;
                state.network.broadcast_block(block);
                hashes.push(h.to_string());
            }
            Ok(json!(hashes))
        }
        "validateaddress" => {
            let addr_str = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or((-32602, "expected address".into()))?;
            match Address::parse(addr_str, &state.chain.params().network) {
                Ok(addr) => Ok(json!({
                    "isvalid": true,
                    "address": addr.as_str(),
                    "network": state.chain.params().network.to_string(),
                    "pubkey_hash": hex::encode(addr.pubkey_hash()),
                })),
                Err(e) => Ok(json!({
                    "isvalid": false,
                    "error": e.to_string(),
                })),
            }
        }
        "getsupplyinfo" => {
            let summary = state
                .chain
                .chain_summary()
                .map_err(|e| (-32603, e.to_string()))?;
            Ok(json!({
                "max_supply_base_units": summary.max_supply,
                "issued_supply_base_units": summary.total_issued_supply,
                "utxo_supply_base_units": summary.total_utxo_supply,
                "remaining_issuance_base_units": summary.remaining_issuance,
                "current_subsidy_base_units": summary.current_subsidy,
                "blocks_until_next_halving": summary.blocks_until_next_halving,
            }))
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}
