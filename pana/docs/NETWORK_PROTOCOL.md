# PANA P2P Network Protocol

## 1. Frame Format

Every P2P TCP message uses a 24-byte header + bounded payload (`MAX_P2P_PAYLOAD = 8 MiB`):
- `magic`: `[u8; 4]` (`PANA` Mainnet, `TPAN` Testnet, `RPAN` Regtest)
- `command`: `[u8; 12]` (null-padded ASCII)
- `length`: `u32` (little-endian)
- `checksum`: `[u8; 4]` (first 4 bytes of `double_sha256(payload)`)

## 2. Handshake & Discovery

1. Upon TCP connect, both peers send `Version` (`protocol_version`, `best_height`, `nonce`, `user_agent`, `genesis_hash`).
2. Peers verify `genesis_hash` matches their own network, `protocol_version >= MIN_PROTOCOL_VERSION`, and `nonce != local_nonce` (rejecting self-connections), then reply `Verack`.
3. Peers exchange addresses (`GetAddr` / `Addr`, capped at 256 per message). Static `--seed-peer` and optional `--dns-seed` entries act solely as initial peer-discovery hints and hold zero validation authority.

## 3. Synchronization & Gossip

- **Header-First IBD:** When a peer advertises `best_height > local_height`, the node sends `GetHeaders` with an exponential `block_locator`, receives `Headers`, and fetches missing blocks via `GetData(InvType::Block)`.
- **Gossip:** Newly accepted blocks and valid mempool transactions are announced via `Inv` (excluding the originating peer to prevent loops).
- **DoS & Misbehavior Scoring:** `PeerScorer` penalizes malformed frames, invalid txs, and invalid blocks, banning offending IPs automatically when score drops to `<= -100`. Inbound and outbound peer limits are independently configurable (`max_inbound_peers`, `max_outbound_peers`).

