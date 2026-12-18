#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PANA_TAG:?Set PANA_TAG to the source commit}"
[[ "$PANA_TAG" =~ ^[0-9a-f]{40}$ ]]
mkdir -p bundle/{deployment,scripts}
cp deployment/{testnet.yml,TESTNET.md} bundle/deployment/
cp scripts/{check-cluster.py,backup-node.sh} bundle/scripts/
cp scripts/deploy.sh bundle/
cp LICENSE bundle/
printf '%s\n' "$PANA_TAG" >bundle/REVISION
docker image save "pana-node:$PANA_TAG" | gzip -1 >bundle/pana-node.tar.gz
(cd bundle && sha256sum REVISION LICENSE deploy.sh deployment/* scripts/* pana-node.tar.gz >SHA256SUMS)
