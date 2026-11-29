# PANA AI Architecture & Governance

## 1. Core Architectural Rule

**AI is an optional intelligence and assistance layer—never a consensus authority.**
- `pana-ai-service` runs as an independent Python FastAPI process (`apps/pana-ai-service`).
- It communicates with `panad` solely via read-only HTTP endpoints (`/health`, `/api/v1/chain/summary`, `/api/v1/blocks`, `/api/v1/tx/{txid}`, `/api/v1/address/{addr}`, `/api/v1/mempool`, `/api/v1/peers`, `/api/v1/security/events`).
- If `pana-ai-service` crashes, returns false alerts, or is completely shut down, all PANA nodes continue mining, validating blocks, and processing transactions normally.

## 2. Ten Mandatory AI Governance Restrictions

1. AI cannot create PANA.
2. AI cannot change the maximum supply (21,000,000 PANA).
3. AI cannot modify block rewards or halving intervals.
4. AI cannot change consensus rules.
5. AI cannot reverse confirmed transactions.
6. AI cannot freeze user wallets.
7. AI cannot control mining outcomes.
8. AI cannot select the winning blockchain fork.
9. AI cannot possess unrestricted signing keys.
10. AI cannot become a mandatory centralized dependency.

## 3. Five AI Modules

1. **Security Monitor (`/api/ai/security/analyze`):** Detects double-spend spikes, peer ban bursts, invalid block probes, deep reorgs, block interval anomalies, and node isolation. Emits `advisory_only: true` alerts persisted to PostgreSQL/SQLite.
2. **Wallet Assistant (`/api/ai/wallet/ask`):** Explains balances, confirmations, fees, and backups from read-only node data while blocking accidental seed/key leakage.
3. **Blockchain Analyst (`/api/ai/analyst/report`):** Separates `verified_node_facts`, `statistical_estimates`, and `ai_interpretation`.
4. **Developer Assistant (`/api/ai/dev/assist`):** Explains Rust crates, diagnoses error logs, and enforces standard review/test gates.
5. **Network Operations Assistant (`/api/ai/ops/assess`):** Checks multi-node `/health`, sync lag, and peer counts to recommend operator actions.

## 4. Model Provider Abstraction

Supports `deterministic` (offline zero-dependency analytical baseline) and `openai_compatible` (Ollama, vLLM, OpenAI-compatible gateways via `PANA_AI_LLM_PROVIDER` and `PANA_AI_LLM_BASE_URL`).

