# Contributing to Project PANA

PANA is a community-driven, open-source Layer-1 cryptocurrency. No single company or founder owns consensus or can unilaterally alter protocol rules.

## How to Propose Changes

1. **Discuss Protocol/Consensus Changes First:** Open a GitHub Issue or PANA Improvement Proposal (PIP) detailing motivation, consensus impact, backward compatibility, and security trade-offs.
2. **Keep Consensus Deterministic:** Never introduce floating-point math, non-deterministic map iteration, wall-clock assumptions, or AI calls inside consensus-critical crates (`pana-primitives`, `pana-crypto`, `pana-utxo`, `pana-transaction`, `pana-consensus`, `pana-blockchain`).
3. **Mandatory Local Checks Before PR:**
   - `cargo fmt --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `pytest` inside `apps/pana-ai-service`
   - `npm run build` inside `apps/pana-explorer` and `apps/pana-wallet-ui`
4. **AI-Assisted Contributions:** Code drafted with AI tools (including `PANA AI Developer Assistant`) is held to the exact same human review, test coverage, and security standards.
5. **Independent Review:** Consensus-touching PRs require review from at least two independent maintainers before merging.

