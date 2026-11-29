# Operations, Deployment & Upgrades

## 1. Running Standalone Ubuntu/Linux Nodes

See `scripts/install-ubuntu.sh` and `deployment/systemd/panad.service`:
1. Build release binaries: `cargo build --release -p pana-node -p pana-cli`
2. Generate config: `panad init-config --network testnet --output /etc/pana/node.toml`
3. Configure independent `--seed-peer` entries (community-operated nodes; never rely on a single founder server).
4. Start service: `systemctl enable --now panad`.

## 2. Docker Multi-Node Stack

Run 3 independent PANA nodes + AI service + Explorer + Prometheus + Grafana:
```bash
docker compose -f deployment/docker-compose.yml up --build
```

## 3. Backups, Recovery & Pruning

- **Backup:** Run `scripts/backup-node.sh` or `panad backup-db --data-dir <dir> --output <backup.redb>`.
- **Verify:** Run `panad verify-db --data-dir <dir>` after unexpected power loss or restoration.
- **Prune:** Run `panad prune-db --data-dir <dir> --keep-blocks 288` to reclaim disk space while preserving UTXO validity.

## 4. Upgrade & Release Policy

- Non-consensus patches (RPC, API, Explorer, AI, P2P performance) may upgrade independently.
- Consensus-rule changes require a documented PIP, deterministic activation height/parameter specification, reproducible release builds (`cargo build --locked --release`), and multi-maintainer sign-off.
- Operators are never forced to auto-update; nodes enforce consensus locally.

