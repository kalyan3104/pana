# Run a private PANA testnet

## Prebuilt Linux x86-64 bundle

Use the artifact named pana-testnet-linux-amd64 from a successful PANA verification run. Check the run commit against REVISION and use a trusted download. On a dedicated Docker host with Compose v2, Python 3 and Bash, extract the archive and run the following in its root.

```sh
bash deploy.sh
export PANA_TAG=$(cat REVISION)
```

The script verifies checksums, imports the image, starts two nodes, checks their peer counts and tip hashes, and queries the primary using its local credential. Reusing the project name updates the same cluster. Back up existing data before changing versions. Archive the bundle for rollback before the 30-day artifact expires. All commands below use the same project name. The source build is optional.

## Source build

From the repository root, use a Linux host with Docker Compose v2 supporting --wait, Python 3 and enough free disk for a Rust build and two independent databases.

```sh
cd pana
export PANA_TAG=$(git rev-parse --short=12 HEAD)
docker compose -f deployment/testnet.yml build primary
docker compose -f deployment/testnet.yml up --no-build --wait --wait-timeout 120
python3 scripts/check-cluster.py
```

Both nodes use the same image. Only P2P listens on the internal network. RPC and REST stay on each container's loopback interface. No host ports are published. This isolated cluster starts at genesis with mining off. Peer agreement at genesis tests connectivity, not sustained consensus. The separate three-node regtest suite exercises mining, transaction propagation and confirmation.

## Operations

Run these commands from pana with the same PANA_TAG. The REST health endpoint checks local storage. Use the cluster check for peer connectivity and matching tips. Monitor disk space separately.

```sh
docker compose -f deployment/testnet.yml exec primary curl -fsS http://127.0.0.1:19380/health
docker compose -f deployment/testnet.yml exec primary sh -c 'printf "Authorization: Bearer %s\n" "$(cat /data/api.token)" | curl -fsS -H @- http://127.0.0.1:19380/metrics'
docker compose -f deployment/testnet.yml logs --tail 100
docker compose -f deployment/testnet.yml stop
docker compose -f deployment/testnet.yml start
```

## Credentials

Outside regtest, panad requires loopback REST and RPC listeners. Each node creates its own private api.token in its data directory. Only /health is anonymous. Requests use an Authorization bearer header. The CLI reads --token-file with a numeric loopback URL. Use a private terminal for wallet creation and recovery. The CLI prompts for secrets and refuses redirected seed output. The regtest UI and AI clients are excluded from this operator bundle.

To rotate a credential, stop the affected service, move its token to protected storage, start the service, and update local clients. Each HTTP listener accepts 32 concurrent requests and up to 120 authenticated requests per second in fixed windows. Health probes skip the rate counter.

## Cold backup and restore drill

Stop both nodes first. Run the following from pana with the host release binaries built from the same commit. Keep the archive and checksum together off-host. This covers chain state only. Keep wallet recovery material separate.

```sh
set -eu
umask 077
export PATH="$PWD/target/release:$PATH"
docker compose -f deployment/testnet.yml stop
snapshot=$(mktemp -d)
for node in primary replica; do
  mkdir -p "$snapshot/$node/source" "$snapshot/$node/restore"
  docker compose -f deployment/testnet.yml cp "$node:/data/chain.redb" "$snapshot/$node/source/chain.redb"
  bash scripts/backup-node.sh testnet "$snapshot/$node/source" "$snapshot/$node"
  (cd "$snapshot/$node" && sha256sum -c *.sha256)
  cp "$snapshot/$node/"*.redb "$snapshot/$node/restore/chain.redb"
  panad verify-db --network testnet --data-dir "$snapshot/$node/restore"
done
echo "$snapshot"
docker compose -f deployment/testnet.yml start
python3 scripts/check-cluster.py
```

For upgrades, keep the existing image tag and verified snapshots. Rehearse with a separate Compose project name (-p) and fresh volumes. To roll back, start the previous image against compatible data only. If storage changed, restore each verified copy into a fresh volume as /data/chain.redb owned by UID 10001 before starting that image. Preserve the original volumes until verification succeeds.

## Scope

The development Compose file uses regtest and loopback host ports. Keep its unauthenticated HTTP, RPC, AI and dashboard services private. Browser clients use localhost or 127.0.0.1 on ports 5173 and 5174. The AI service accepts only the configured node and PANA_AI_ALLOWED_NODE_URLS (JSON array). PANA_AI_NODE_ALIASES maps browser addresses to approved container addresses.

Do not use this cluster to hold funds. Public deployment still needs the [audit and network checks](../docs/SECURITY_AUDIT_CHECKLIST.md), independent operators, operational alerting and a reviewed access policy.
