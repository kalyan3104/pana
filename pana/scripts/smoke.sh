#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
start() {
  panad run --network testnet --data-dir "$1" --api-bind 127.0.0.1:19380 --rpc-bind 127.0.0.1:0 --p2p-bind 127.0.0.1:0 &
  pid=$!
  for i in {1..60}; do
    kill -0 "$pid"
    if curl --noproxy '*' -fs --max-time 2 http://127.0.0.1:19380/health > "$work/health"; then
      python3 -c 'import json,sys; h=json.load(sys.stdin); assert h["network"]=="testnet" and h["status"]=="ok"; print(h["best_block_hash"])' < "$work/health" > "$work/hash"
      return
    fi
    sleep 0.5
  done
  return 1
}
stop() { kill -TERM "$pid"; wait "$pid"; pid=; }
start "$work/db"
cp "$work/hash" "$work/before"
[[ $(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"miner_address":"test"}' http://127.0.0.1:19380/api/v1/mining/mine) == 403 ]]
stop
bash "$(dirname "$0")/backup-node.sh" testnet "$work/db" "$work/copies"
(cd "$work/copies" && sha256sum -c *.sha256)
mkdir "$work/restore"
cp "$work"/copies/*.redb "$work/restore/chain.redb"
start "$work/restore"
cmp "$work/before" "$work/hash"
stop
echo 'Restart and restore passed'
