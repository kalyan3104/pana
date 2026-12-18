from fastapi.testclient import TestClient
from pana_ai.app import create_app


def test_governance_and_health(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path}/test_ai.db",
        default_node_url="http://127.0.0.1:59999",
    )
    client = TestClient(app)

    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["consensus_critical"] is False

    gov = client.get("/api/ai/governance")
    assert gov.status_code == 200
    assert gov.json()["ai_can_modify_consensus"] is False
    assert len(gov.json()["rules"]) == 10


def test_wallet_assistant_blocks_seed_phrase_leakage(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path}/test_ai.db",
        default_node_url="http://127.0.0.1:59999",
    )
    client = TestClient(app)

    # 12-word mnemonic must be rejected immediately
    resp = client.post(
        "/api/ai/wallet/ask",
        json={
            "question": "abandon ability able about above absent absorb abstract absurd abuse access accident"
        },
    )
    assert resp.status_code == 400
    assert "recovery phrase" in resp.json()["detail"].lower()

    # Normal educational question works even when node is offline
    ok = client.post(
        "/api/ai/wallet/ask",
        json={"question": "How do I back up my wallet and receive PANA?"},
    )
    assert ok.status_code == 200
    assert ok.json()["sensitive_signing_isolated"] is True
    assert "bip-39" in ok.json()["answer"].lower()


def test_security_monitor_detects_double_spend_and_handles_offline_node(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path}/test_ai.db",
        default_node_url="http://127.0.0.1:59999",
    )
    client = TestClient(app)

    # Offline node returns graceful non-crashing response
    offline = client.post("/api/ai/security/analyze", json={})
    assert offline.status_code == 200
    assert offline.json()["node_reachable"] is False
    assert offline.json()["advisory_only"] is True

    # Injected double-spend & peer-ban telemetry generates persisted alerts
    analyzed = client.post(
        "/api/ai/security/analyze",
        json={
            "override_events": [
                {"kind": "double_spend_attempt", "summary": "Conflict on outpoint"},
                {"kind": "peer_banned", "summary": "Invalid block spam"},
                {"kind": "peer_misbehavior", "summary": "Malformed frame"},
            ],
            "override_blocks": [
                {"height": 1, "timestamp": 1000},
                {"height": 2, "timestamp": 1100},
                {"height": 3, "timestamp": 1200},
                {"height": 4, "timestamp": 1300},
                {"height": 5, "timestamp": 5000},
            ],
            "override_mempool": {"count": 10, "total_bytes": 2500},
            "override_peers": [{"id": 1}],
        },
    )
    assert analyzed.status_code == 200
    data = analyzed.json()
    assert data["advisory_only"] is True
    assert data["alerts_count"] >= 3
    categories = {a["category"] for a in data["alerts"]}
    assert "double_spend_activity" in categories
    assert "suspicious_peer_behavior" in categories

    listed = client.get("/api/ai/security/alerts")
    assert listed.status_code == 200
    assert len(listed.json()["alerts"]) >= 3


def test_dev_assistant_and_ops_offline_handling(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path}/test_ai.db",
        default_node_url="http://127.0.0.1:59999",
    )
    client = TestClient(app)

    dev = client.post(
        "/api/ai/dev/assist",
        json={
            "question": "Why did tx fail?",
            "error_log": "ImmatureCoinbase at height 1",
            "module_name": "pana-consensus",
        },
    )
    assert dev.status_code == 200
    assert len(dev.json()["log_diagnosis"]) >= 1

    ops = client.post(
        "/api/ai/ops/assess",
        json={"node_urls": ["http://127.0.0.1:59999"]},
    )
    assert ops.status_code == 200
    assert ops.json()["reachable_count"] == 0
    assert ops.json()["can_alter_consensus_or_deploy"] is False

def test_unconfigured_nodes_are_rejected(tmp_path):
    client = TestClient(create_app(database_url=f"sqlite:///{tmp_path}/ops.db"))
    unknown = "https://unconfigured.invalid"
    for endpoint, payload in [
        ("ops/assess", {"node_urls": [unknown]}),
        ("security/analyze", {"node_api_url": unknown}),
        ("wallet/ask", {"node_api_url": unknown, "question": "balance?"}),
    ]:
        assert client.post("/api/ai/" + endpoint, json=payload).status_code == 403
    assert client.post("/api/ai/ops/assess", json={"node_urls": [unknown]*17}).status_code == 422
