#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum --check SHA256SUMS
PANA_TAG=$(cat REVISION)
[[ "$PANA_TAG" =~ ^[0-9a-f]{40}$ ]]
export PANA_TAG
command -v python3 >/dev/null
docker compose version
docker compose -f deployment/testnet.yml config --quiet
docker image load -i pana-node.tar.gz
docker image inspect "pana-node:$PANA_TAG" >/dev/null
docker compose -f deployment/testnet.yml up --no-build --pull never --wait --wait-timeout 120
python3 scripts/check-cluster.py
docker compose -f deployment/testnet.yml exec -T primary pana-cli --token-file /data/api.token chain --node-url http://127.0.0.1:19380 summary
