#!/usr/bin/env bash
set -euo pipefail
umask 077
network="${1:-testnet}"
data="${2:-/var/lib/pana}"
out="${3:-./backups}"
[[ "$network" =~ ^(regtest|testnet|mainnet)$ ]] || exit 2
mkdir -p "$out"
stage=$(mktemp -d "$out/.verify-XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
panad verify-db --network "$network" --data-dir "$data"
panad backup-db --network "$network" --data-dir "$data" --output "$stage/chain.redb"
panad verify-db --network "$network" --data-dir "$stage"
file="pana-$network-$(date -u +%Y%m%dT%H%M%SZ).redb"
ln "$stage/chain.redb" "$out/$file"
(cd "$out" && sha256sum "$file" > "$file.sha256")
echo "Verified backup: $out/$file"
