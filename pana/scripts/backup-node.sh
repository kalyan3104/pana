#!/usr/bin/env bash
set -euo pipefail

NETWORK="${1:-testnet}"
DATA_DIR="${2:-/var/lib/pana}"
BACKUP_DIR="${3:-./backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

mkdir -p "$BACKUP_DIR"
OUT_FILE="$BACKUP_DIR/pana-$NETWORK-$STAMP.redb"

panad backup-db --network "$NETWORK" --data-dir "$DATA_DIR" --output "$OUT_FILE"
echo "Verifying source DB integrity..."
panad verify-db --network "$NETWORK" --data-dir "$DATA_DIR"
echo "Backup complete: $OUT_FILE"

