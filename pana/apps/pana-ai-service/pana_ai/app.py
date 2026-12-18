from __future__ import annotations
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Any

from .config import settings
from .guardrails import MANDATORY_GOVERNANCE_RULES, contains_sensitive_key_material
from .node_client import NodeOfflineError, ReadOnlyNodeClient
from .providers import build_provider
from .security_monitor import analyze_security_telemetry
from .storage import AnalyticsStore

BASE_UNITS_PER_PANA = 100_000_000


def format_pana(base_units: int) -> str:
    whole = base_units // BASE_UNITS_PER_PANA
    frac = base_units % BASE_UNITS_PER_PANA
    return f"{whole}.{frac:08d} PANA"


class SecurityAnalyzeRequest(BaseModel):
    node_api_url: str | None = None
    # Optional injected telemetry for offline/unit-test anomaly evaluation
    override_events: list[dict[str, Any]] | None = None
    override_blocks: list[dict[str, Any]] | None = None
    override_mempool: dict[str, Any] | None = None
    override_peers: list[dict[str, Any]] | None = None


class WalletAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    address: str | None = None
    txid: str | None = None
    node_api_url: str | None = None


class AnalystReportRequest(BaseModel):
    focus: str = "general"
    node_api_url: str | None = None


class DevAssistRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=4000)
    error_log: str | None = None
    module_name: str | None = None


class OpsAssessRequest(BaseModel):
    node_urls: list[str] | None = Field(None, max_length=16)


def create_app(
    database_url: str | None = None,
    default_node_url: str | None = None,
) -> FastAPI:
    app = FastAPI(
        title="PANA AI Service",
        version="0.1.0",
        description=(
            "Separate, non-consensus-critical AI services for Project PANA: "
            "Security Monitor, Wallet Assistant, Blockchain Analyst, Developer Assistant, and Network Ops Assistant."
        ),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[f"http://{host}:{port}" for host in ("localhost", "127.0.0.1") for port in (5173, 5174)],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    store = AnalyticsStore(database_url or settings.database_url)
    base_node_url = default_node_url or settings.node_api_url
    allowed = {url.rstrip("/") for url in [base_node_url, *settings.allowed_node_urls]}

    def trusted_node(url: str | None) -> str:
        target = (url or base_node_url).rstrip("/")
        target = settings.node_aliases.get(target, target)
        if target not in allowed:
            raise HTTPException(status_code=403, detail="Node is not configured by the operator")
        return target

    provider = build_provider(
        settings.llm_provider,
        settings.llm_base_url,
        settings.llm_model,
        settings.llm_api_key,
    )

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "service": "pana-ai-service",
            "provider": provider.name,
            "consensus_critical": False,
            "blockchain_dependency": "read_only_optional",
        }

    @app.get("/api/ai/governance")
    async def governance():
        return {
            "advisory_only": True,
            "ai_can_modify_consensus": False,
            "rules": MANDATORY_GOVERNANCE_RULES,
        }

    # 8.1 PANA AI Security Monitor
    @app.post("/api/ai/security/analyze")
    async def security_analyze(req: SecurityAnalyzeRequest):
        client = ReadOnlyNodeClient(trusted_node(req.node_api_url), settings.request_timeout_secs)
        node_reachable = True
        try:
            events = (
                req.override_events
                if req.override_events is not None
                else (await client.get_security_events(100)).get("events", [])
            )
            blocks = (
                req.override_blocks
                if req.override_blocks is not None
                else (await client.recent_blocks(20)).get("blocks", [])
            )
            mempool = (
                req.override_mempool
                if req.override_mempool is not None
                else await client.get_mempool()
            )
            peers = (
                req.override_peers
                if req.override_peers is not None
                else (await client.get_peers()).get("peers", [])
            )
        except NodeOfflineError as exc:
            if req.override_events is None:
                return {
                    "node_reachable": False,
                    "advisory_only": True,
                    "error": str(exc),
                    "alerts": [],
                    "note": "PANA blockchain continues operating independently even when AI or API connections are offline.",
                }
            node_reachable = False
            events = req.override_events or []
            blocks = req.override_blocks or []
            mempool = req.override_mempool or {}
            peers = req.override_peers or []

        alerts = analyze_security_telemetry(events, blocks, mempool, peers)
        persisted_ids = []
        for a in alerts:
            aid = store.save_alert(
                category=a.category,
                severity=a.severity,
                confidence=a.confidence,
                summary=a.summary,
                evidence=a.evidence,
                recommendations=a.recommended_investigations,
            )
            persisted_ids.append(aid)

        return {
            "node_reachable": node_reachable,
            "advisory_only": True,
            "consensus_action_taken": "none (AI alerts never invalidate valid transactions or freeze funds)",
            "alerts_count": len(alerts),
            "persisted_alert_ids": persisted_ids,
            "alerts": [a.__dict__ for a in alerts],
        }

    @app.get("/api/ai/security/alerts")
    async def list_security_alerts(limit: int = 50):
        return {
            "advisory_only": True,
            "alerts": store.list_alerts(min(limit, 200)),
        }

    # 8.2 PANA AI Wallet Assistant
    @app.post("/api/ai/wallet/ask")
    async def wallet_ask(req: WalletAskRequest):
        blocked, reason = contains_sensitive_key_material(req.question, allow_txid_or_block_hash=True)
        if blocked:
            raise HTTPException(status_code=400, detail=reason)

        client = ReadOnlyNodeClient(trusted_node(req.node_api_url), settings.request_timeout_secs)
        q_lower = req.question.lower()
        facts: dict[str, Any] = {}
        guidance: list[str] = []

        if req.address:
            try:
                addr_data = await client.get_address(req.address)
                facts["address"] = {
                    "address": addr_data["address"],
                    "confirmed_balance": format_pana(addr_data["confirmed_balance"]),
                    "immature_balance": format_pana(addr_data["immature_balance"]),
                    "pending_outgoing": format_pana(addr_data["pending_outgoing"]),
                    "spendable_balance": format_pana(addr_data["spendable_balance"]),
                    "utxo_count": len(addr_data.get("utxos", [])),
                }
            except NodeOfflineError as exc:
                facts["node_error"] = str(exc)

        if req.txid:
            try:
                tx_data = await client.get_tx(req.txid)
                facts["transaction"] = {
                    "txid": tx_data["txid"],
                    "status": tx_data["status"],
                    "confirmations": tx_data.get("confirmations", 0),
                    "fee": format_pana(tx_data["fee"]) if "fee" in tx_data else "confirmed in block",
                }
                if tx_data["status"] == "unconfirmed":
                    guidance.append(
                        "This transaction is currently in the mempool waiting for a miner to include it in a block. "
                        "Confirmation speed depends on fee rate per KB and block interval (target 10 minutes on Mainnet)."
                    )
            except NodeOfflineError as exc:
                facts["node_error"] = str(exc)

        if "back up" in q_lower or "backup" in q_lower or "seed" in q_lower:
            guidance.append(
                "Back up your 12- or 24-word BIP-39 recovery phrase offline on paper or metal. "
                "Keep your wallet file encrypted with a strong passphrase, and NEVER paste your seed phrase into any AI assistant or website."
            )
        if "receive" in q_lower:
            guidance.append(
                "To receive PANA, share one of your Bech32 PANA addresses (starts with pana1q on Mainnet, tpana1q on Testnet, rpana1q on Regtest). "
                "You never need to share a private key or seed phrase to receive funds."
            )
        if "fee" in q_lower:
            guidance.append(
                "Transaction fees equal (total inputs - total outputs) in integer base units (1 PANA = 100,000,000 base units) "
                "and incentivize miners to include your transaction in a block."
            )
        if "unconfirmed" in q_lower and "transaction" not in facts:
            guidance.append(
                "A transaction stays unconfirmed until a miner mines a block containing it. "
                "Low fee rates, pending parent transactions, or high mempool load can delay confirmation."
            )
        if not guidance and not facts:
            guidance.append(
                "Provide your public PANA address or txid (never private keys or seed phrases) to inspect live balance, confirmations, or transaction status."
            )

        answer_text = " ".join(guidance) if guidance else "Retrieved verified read-only node data."
        if provider.name != "deterministic-local":
            answer_text = await provider.generate(
                "You are PANA AI Wallet Assistant. Never ask for or accept private keys or seed phrases. Base answers strictly on provided node facts.",
                f"Question: {req.question}\nFacts: {facts}\nGuidance: {guidance}",
            )

        return {
            "advisory_only": True,
            "sensitive_signing_isolated": True,
            "verified_node_facts": facts,
            "answer": answer_text,
        }

    # 8.3 PANA AI Blockchain Analyst
    @app.post("/api/ai/analyst/report")
    async def analyst_report(req: AnalystReportRequest):
        client = ReadOnlyNodeClient(trusted_node(req.node_api_url), settings.request_timeout_secs)
        try:
            summary_wrap = await client.chain_summary()
            blocks_wrap = await client.recent_blocks(20)
            mempool = await client.get_mempool()
            peers = await client.get_peers()
        except NodeOfflineError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

        s = summary_wrap["summary"]
        blocks = blocks_wrap.get("blocks", [])
        tx_counts = [b.get("tx_count", 0) for b in blocks]
        avg_tx_per_block = round(sum(tx_counts) / len(tx_counts), 2) if tx_counts else 0.0

        verified_facts = {
            "data_source": "consensus_node",
            "network": s["network"],
            "height": s["height"],
            "best_block_hash": s["best_block_hash"],
            "current_subsidy": format_pana(s["current_subsidy"]),
            "total_issued_supply": format_pana(s["total_issued_supply"]),
            "remaining_issuance": format_pana(s["remaining_issuance"]),
            "max_supply": format_pana(s["max_supply"]),
            "blocks_until_next_halving": s["blocks_until_next_halving"],
            "mempool_tx_count": mempool.get("count", 0),
            "mempool_total_fees": format_pana(mempool.get("total_fees", 0)),
            "connected_peers": peers.get("peer_count", 0),
            "utxo_count": s["utxo_count"],
        }

        estimates = {
            "data_source": "statistical_estimate",
            "estimated_hashrate_hps": s["estimated_hashrate_hps"],
            "recent_blocks_sampled": len(blocks),
            "avg_transactions_per_block": avg_tx_per_block,
            "issuance_progress_pct": round(
                (s["total_issued_supply"] / s["max_supply"]) * 100.0, 6
            ),
        }

        interpretation = (
            f"Chain is at height {s['height']} on {s['network']} with {peers.get('peer_count', 0)} peer(s) "
            f"and {mempool.get('count', 0)} queued mempool tx(s). "
            f"{estimates['issuance_progress_pct']}% of the 21,000,000 PANA cap has been issued; "
            f"next halving occurs in {s['blocks_until_next_halving']} blocks."
        )
        if provider.name != "deterministic-local":
            interpretation = await provider.generate(
                "You are PANA AI Blockchain Analyst. Clearly distinguish facts from estimates and interpretations.",
                f"Focus: {req.focus}\nFacts: {verified_facts}\nEstimates: {estimates}",
            )

        return {
            "focus": req.focus,
            "verified_node_facts": verified_facts,
            "statistical_estimates": estimates,
            "ai_interpretation": interpretation,
        }

    # 8.4 PANA AI Developer Assistant
    @app.post("/api/ai/dev/assist")
    async def dev_assist(req: DevAssistRequest):
        crate_docs = {
            "pana-primitives": "Defines Hash256, U256, Amount (1 PANA = 10^8 base units), CanonicalCodec, BlockHeader, Block, Transaction, and CVE-2012-2459-safe Merkle trees.",
            "pana-crypto": "Audited secp256k1 low-S ECDSA, SHA-256, RIPEMD-160 hash160, Bech32 addresses, BIP-39 HD key derivation, and AES-256-GCM encrypted keystore.",
            "pana-consensus": "Deterministic PoW validation, 2,016-block 4x-clamped retargeting, 210,000-block integer right-shift halving, and 21M supply enforcement.",
            "pana-storage": "ACID-transactional redb storage with atomic commit_active_block, BlockUndo reorg rollback, pruning, and verify_integrity checks.",
            "pana-blockchain": "Manages tip extension, orphan buffering, lowest-common-ancestor chain reorganizations, and mempool coordination.",
            "pana-network": "Async Tokio P2P protocol with magic/checksum framing, header-first IBD sync, gossip, and IP misbehavior scoring/banning.",
            "pana-wallet": "Local encrypted HD wallet keeping private keys and seed phrases strictly offline in memory during signing.",
        }

        matched = (
            {req.module_name: crate_docs.get(req.module_name, "Unknown module")}
            if req.module_name
            else crate_docs
        )

        diagnosis = []
        if req.error_log:
            low = req.error_log.lower()
            if "immaturecoinbase" in low:
                diagnosis.append("Coinbase outputs require `coinbase_maturity` confirmations before spending.")
            if "doublespend" in low or "missingutxo" in low:
                diagnosis.append("Transaction attempted to spend an already-spent or unconfirmed conflicting UTXO.")
            if "excessiveblockreward" in low:
                diagnosis.append("Block coinbase claimed more than `block_subsidy(height) + total_fees`.")
            if "genesismismatch" in low:
                diagnosis.append("Data directory belongs to a different PANA network or genesis specification.")

        explanation = (
            "All PANA consensus rules are strictly deterministic and isolated from AI. "
            "Any AI-suggested code changes must pass `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, and human review."
        )
        if provider.name != "deterministic-local":
            explanation = await provider.generate(
                "You are PANA AI Developer Assistant for a Rust Layer-1 cryptocurrency.",
                f"Question: {req.question}\nModules: {matched}\nLog clues: {diagnosis}\nError log: {req.error_log}",
            )

        return {
            "advisory_only": True,
            "modules_referenced": matched,
            "log_diagnosis": diagnosis,
            "guidance": explanation,
        }

    # 8.5 PANA AI Network Operations Assistant
    @app.post("/api/ai/ops/assess")
    async def ops_assess(req: OpsAssessRequest):
        urls = list(dict.fromkeys(trusted_node(url) for url in req.node_urls or [base_node_url]))
        node_reports = []
        heights = []

        for url in urls:
            client = ReadOnlyNodeClient(url, settings.request_timeout_secs)
            try:
                h = await client.health()
                heights.append(h["height"])
                node_reports.append({"url": url, "reachable": True, "health": h})
            except NodeOfflineError as exc:
                node_reports.append({"url": url, "reachable": False, "error": str(exc)})

        recommendations = []
        offline_nodes = [n["url"] for n in node_reports if not n["reachable"]]
        if offline_nodes:
            recommendations.append(
                f"Investigate unreachable node(s): {', '.join(offline_nodes)}. Verify systemd/Docker service status and API bind ports."
            )

        if len(heights) >= 2 and (max(heights) - min(heights)) > 2:
            recommendations.append(
                f"Sync lag detected across nodes (min height {min(heights)}, max height {max(heights)}). Check P2P peer connectivity."
            )

        isolated = [
            n["url"]
            for n in node_reports
            if n["reachable"] and n["health"].get("peers", 0) == 0 and len(urls) > 1
        ]
        if isolated:
            recommendations.append(
                f"Node(s) with 0 P2P peers: {', '.join(isolated)}. Verify seed_peers and firewall rules."
            )

        if not recommendations:
            recommendations.append("All monitored nodes are reachable and synchronized.")

        return {
            "advisory_only": True,
            "can_alter_consensus_or_deploy": False,
            "nodes_checked": len(urls),
            "reachable_count": len(urls) - len(offline_nodes),
            "nodes": node_reports,
            "recommendations": recommendations,
        }

    return app


app = create_app()
