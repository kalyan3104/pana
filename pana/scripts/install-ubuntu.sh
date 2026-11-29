#!/usr/bin/env bash
set -euo pipefail

NETWORK="${1:-testnet}"
DATA_DIR="${2:-/var/lib/pana}"

echo "Installing PANA node dependencies on Ubuntu/Debian..."
sudo apt-get update
sudo apt-get install -y build-essential pkg-config curl

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
fi

cargo build --release -p pana-node -p pana-cli
sudo install -m 0755 target/release/panad /usr/local/bin/panad
sudo install -m 0755 target/release/pana-cli /usr/local/bin/pana-cli

sudo useradd --system --home /var/lib/pana --shell /usr/sbin/nologin pana || true
sudo mkdir -p /etc/pana "$DATA_DIR"
sudo chown -R pana:pana /etc/pana "$DATA_DIR"

if [ ! -f /etc/pana/node.toml ]; then
  /usr/local/bin/panad init-config --network "$NETWORK" --output /tmp/pana-node.toml
  sudo mv /tmp/pana-node.toml /etc/pana/node.toml
fi

sudo cp deployment/systemd/panad.service /etc/systemd/system/panad.service
sudo systemctl daemon-reload
echo "Installed panad. Edit /etc/pana/node.toml with independent seed peers, then run: sudo systemctl enable --now panad"

