from __future__ import annotations
from dataclasses import dataclass
from typing import Any


@dataclass
class SecurityAlertOut:
    category: str
    severity: str
    confidence: float
    summary: str
    risk_explanation: str
    evidence: dict[str, Any]
    recommended_investigations: list[str]
    advisory_only: bool = True


def analyze_security_telemetry(
    events: list[dict[str, Any]],
    blocks: list[dict[str, Any]],
    mempool: dict[str, Any],
    peers: list[dict[str, Any]],
) -> list[SecurityAlertOut]:
    """
    Deterministic + heuristic security analyzer inspecting real node telemetry.
    Never modifies consensus state or invalidates valid transactions.
    """
    alerts: list[SecurityAlertOut] = []

    double_spends = [e for e in events if e.get("kind") == "double_spend_attempt"]
    if double_spends:
        alerts.append(
            SecurityAlertOut(
                category="double_spend_activity",
                severity="high" if len(double_spends) >= 3 else "medium",
                confidence=0.92,
                summary=f"Detected {len(double_spends)} mempool double-spend attempt(s) rejected by consensus/mempool.",
                risk_explanation=(
                    "Conflicting transactions attempted to spend the same UTXO outpoint. "
                    "The node's deterministic mempool correctly rejected the conflicting spend."
                ),
                evidence={
                    "attempt_count": len(double_spends),
                    "sample_events": double_spends[:5],
                },
                recommended_investigations=[
                    "Wait for at least 6 confirmations before treating incoming payments as final.",
                    "Inspect source peers submitting conflicting transactions.",
                ],
            )
        )

    bans = [e for e in events if e.get("kind") in ("peer_banned", "peer_misbehavior")]
    if len(bans) >= 2:
        alerts.append(
            SecurityAlertOut(
                category="suspicious_peer_behavior",
                severity="high" if any(e.get("kind") == "peer_banned" for e in bans) else "medium",
                confidence=0.86,
                summary=f"Recorded {len(bans)} peer misbehavior/ban events.",
                risk_explanation=(
                    "One or more peers transmitted malformed frames, invalid blocks, or invalid transactions."
                ),
                evidence={"event_count": len(bans), "events": bans[:5]},
                recommended_investigations=[
                    "Review P2P ban logs and verify firewall/rate-limiting thresholds.",
                    "Confirm healthy outbound peer diversity.",
                ],
            )
        )

    invalid_blocks = [
        e for e in events if e.get("kind") in ("invalid_block_rejected", "excessive_reward_attempt")
    ]
    if invalid_blocks:
        alerts.append(
            SecurityAlertOut(
                category="invalid_block_or_reward_probe",
                severity="high",
                confidence=0.95,
                summary=f"Node consensus rejected {len(invalid_blocks)} invalid block(s).",
                risk_explanation=(
                    "A peer or miner submitted a block violating PoW, timestamp, or supply subsidy limits."
                ),
                evidence={"rejected_blocks": invalid_blocks[:5]},
                recommended_investigations=[
                    "Verify miner software configuration and consensus version.",
                    "Confirm node was not tricked into following an invalid peer.",
                ],
            )
        )

    reorgs = [e for e in events if e.get("kind") == "chain_reorg"]
    deep_reorgs = [
        e for e in reorgs if (e.get("metadata") or {}).get("reorg_depth", 0) >= 2
    ]
    if deep_reorgs:
        alerts.append(
            SecurityAlertOut(
                category="unusual_chain_reorganization",
                severity="high",
                confidence=0.84,
                summary=f"Detected {len(deep_reorgs)} chain reorganization(s) of depth >= 2.",
                risk_explanation=(
                    "Multi-block reorganizations can indicate network partitioning, selfish mining, or competing hashpower."
                ),
                evidence={"reorgs": deep_reorgs[:5]},
                recommended_investigations=[
                    "Verify P2P connectivity to diverse independent peers.",
                    "Require higher confirmation counts until chain stabilizes.",
                ],
            )
        )

    # Check block interval anomalies if >= 3 blocks present
    if len(blocks) >= 3:
        timestamps = sorted(b.get("timestamp", 0) for b in blocks if b.get("timestamp"))
        if len(timestamps) >= 3:
            intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            avg_int = sum(intervals) / len(intervals)
            max_int = max(intervals)
            if avg_int > 0 and max_int > max(1800, avg_int * 3):
                alerts.append(
                    SecurityAlertOut(
                        category="block_production_anomaly",
                        severity="medium",
                        confidence=0.72,
                        summary=f"Irregular block production interval observed (max {max_int}s vs avg {avg_int:.1f}s).",
                        risk_explanation=(
                            "Large spikes between block timestamps can reflect sudden hash-rate drops or timestamp drift."
                        ),
                        evidence={"intervals_secs": intervals[-10:], "avg_secs": round(avg_int, 2)},
                        recommended_investigations=[
                            "Inspect mining hash-rate trends and difficulty retarget countdown.",
                        ],
                    )
                )

    # Check mempool fee/congestion spike
    mp_count = mempool.get("count", 0)
    if mp_count >= 500:
        alerts.append(
            SecurityAlertOut(
                category="mempool_congestion_or_flood",
                severity="medium",
                confidence=0.78,
                summary=f"Elevated mempool backlog ({mp_count} unconfirmed transactions).",
                risk_explanation="High unconfirmed transaction volume may reflect legitimate demand or spam flooding.",
                evidence={"mempool_count": mp_count, "total_bytes": mempool.get("total_bytes", 0)},
                recommended_investigations=[
                    "Verify minimum relay fee rate and mempool eviction behavior.",
                ],
            )
        )

    if len(peers) == 0:
        alerts.append(
            SecurityAlertOut(
                category="node_isolation_risk",
                severity="medium",
                confidence=0.90,
                summary="Node currently has 0 connected P2P peers.",
                risk_explanation="Without peers, the node cannot receive new blocks or broadcast transactions.",
                evidence={"peer_count": 0},
                recommended_investigations=[
                    "Check firewall rules, seed peer configuration, and P2P port reachability.",
                ],
            )
        )

    return alerts

