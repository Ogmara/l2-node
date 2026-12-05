# Building the Ogmara L2 Node

## Prerequisites

### System packages (Debian/Ubuntu)

```bash
sudo apt install -y \
  build-essential pkg-config libssl-dev \
  libclang-dev cmake protobuf-compiler \
  git curl jq
```

### Rust toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

Minimum Rust version: **1.94+**

## Build

```bash
git clone https://github.com/Ogmara/l2-node.git
cd l2-node
cargo build --release
```

Build takes ~2 minutes on 4 cores. The binary is at
`target/release/ogmara-node`.

### Install

```bash
sudo cp target/release/ogmara-node /usr/local/bin/ogmara-node
sudo chmod +x /usr/local/bin/ogmara-node
ogmara-node --version
```

## Configuration

Copy the example config and edit:

```bash
sudo mkdir -p /etc/ogmara
sudo cp ogmara.example.toml /etc/ogmara/ogmara.toml
```

### Network selection

The `[klever]` section determines which network your node connects to.
The generated config (`ogmara-node init`, the Docker first start, and
`ogmara.example.toml`) is prefilled for **mainnet** with the official
Ogmara contract. To run a testnet node instead, swap in the testnet values
below and set `start_block = 9100000`.

| Network | node_url | api_url | contract_address |
|---------|----------|---------|------------------|
| **Testnet** | `https://node.testnet.klever.org` | `https://api.testnet.klever.org` | `klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02` |
| **Mainnet** | `https://node.mainnet.klever.org` | `https://api.mainnet.klever.org` | `klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3` |

To switch networks, edit the `[klever]` section in `ogmara.toml`:

```toml
[klever]
# Mainnet (default):
node_url = "https://node.mainnet.klever.org"
api_url = "https://api.mainnet.klever.org"
contract_address = "klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3"

# Testnet:
# node_url = "https://node.testnet.klever.org"
# api_url = "https://api.testnet.klever.org"
# contract_address = "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02"
# ...and change the existing start_block line to: start_block = 9100000
```

After changing the network, restart the node and clear old data if switching
between testnet and mainnet (different chain state).

**WARNING: Back up your node key first! Deleting the data directory creates a
new wallet address — any KLV funds on the old address will be inaccessible.**

```bash
# 1. Back up the key to a file OUTSIDE the data directory (export-key is
#    read-only and works while the node runs). Systemd: run as the service
#    user — bare sudo leaves root-owned database files.
sudo -u ogmara ogmara-node -c /etc/ogmara/ogmara.toml export-key -o /tmp/my-node-key.bak

# 2. Stop the node and clear old data
# Systemd:
sudo systemctl stop ogmara-node
sudo find /var/lib/ogmara/node/data -mindepth 1 -delete
# Docker:
docker stop ogmara-node && docker rm ogmara-node
docker volume rm ogmara-data

# 3. Edit [klever] for the new network, then restore the key BEFORE starting
#    the node (import-key opens the database, which a running node locks).
# Systemd:
sudo -u ogmara ogmara-node -c /etc/ogmara/ogmara.toml import-key -i /tmp/my-node-key.bak
sudo systemctl start ogmara-node
# Docker: copy the backup into the new volume, run import-key in a one-off
# container with the same mounts (`docker run --rm ... ogmara/ogmara:l2-node-latest
# import-key -i /data/my-node-key.bak`), then re-run your docker run command.
```

Since 0.155.0 the node refuses to start when the data directory was built
on another network or contract (`chain_binding`). That is the cue for this
procedure, never for deleting the directory without the key backup.

### Other settings

- `klever.scan_interval_ms` — default `3000`; raise it if your Klever endpoint rate-limits you
- `api.listen_addr` — Use `127.0.0.1` behind a reverse proxy, `0.0.0.0` for direct access
- `logging.level` — Use `info` for production, `debug` for troubleshooting

See `ogmara.example.toml` for all options.

## Deployment

### Systemd service

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ogmara
sudo mkdir -p /var/lib/ogmara/node
sudo chown -R ogmara:ogmara /var/lib/ogmara/node
```

```ini
# /etc/systemd/system/ogmara-node.service
[Unit]
Description=Ogmara L2 Node
After=network-online.target ogmara-ipfs.service
Wants=network-online.target

[Service]
Type=simple
User=ogmara
Group=ogmara
ExecStart=/usr/local/bin/ogmara-node --config /etc/ogmara/ogmara.toml
WorkingDirectory=/var/lib/ogmara/node
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ogmara/node
PrivateTmp=true
LimitNOFILE=65535
MemoryMax=4G

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable ogmara-node
sudo systemctl start ogmara-node
```

### Reverse proxy (Apache)

The node API should be behind a reverse proxy with SSL. See
`docs/deployment/reverse-proxy.md` for Apache and Nginx configs.

Key routes:
- `/api/` → `http://127.0.0.1:41721/api/`
- `/api/v1/ws` → `ws://127.0.0.1:41721/api/v1/ws` (WebSocket upgrade)
- `/admin/` → deny all (block external access)

### Firewall

```bash
sudo ufw allow 41720/udp  # libp2p QUIC
sudo ufw allow 41720/tcp  # libp2p TCP fallback
# Port 41721 (API) stays behind reverse proxy — don't expose directly
```

### Do not set SSLKEYLOGFILE

libp2p's QUIC transport writes the TLS session secrets of every connection to
the file named by `SSLKEYLOGFILE`, if that variable is set. Anyone who can read
that file can decrypt the node's traffic, including connections protected by
the hybrid post-quantum key exchange. It is a debugging aid only: never set it
on a running node (check the service environment and Docker `-e` flags). Since
0.156.0 the node logs a warning at startup when it is set.

## State Anchoring (optional)

State anchoring publishes a Merkle root of L2 state to the Klever SC.
Most nodes do NOT anchor — it's optional and costs ~5 KLV per TX.

### Setup

1. **Anchor wallet**: The node uses a separate wallet for anchor TXs.
   By default it uses the node's auto-generated identity key. You can
   set a specific key via config or env var:

   ```toml
   [anchoring]
   enabled = true
   interval_seconds = 3600    # anchor every hour
   wallet_key = ""            # hex private key, or use env var
   ```

   Or via environment: `OGMARA_ANCHOR_WALLET_KEY=<hex>`

2. **Fund the anchor wallet**: The wallet needs KLV to pay for SC TXs.
   Check the node logs on startup for the anchor wallet address:
   ```
   "State anchoring using node identity key"
   ```
   The address is derived from the identity key. Send KLV to it.
   Cost: ~120 KLV/day at hourly intervals.

3. **Authorize on the SC**: The SC owner must add the anchor wallet to
   the authorized anchorer list:
   ```bash
   koperator sc invoke <CONTRACT> authorizeAnchorer \
       --args "Address:<ANCHOR_WALLET_ADDRESS>" \
       -k owner-wallet.pem -n <NODE_URL> --await -s
   ```

4. **Trigger manually** (for testing):
   ```bash
   curl -X POST http://127.0.0.1:41721/admin/state/anchor
   ```

### Important

- The anchor wallet is **different** from the SC owner wallet
- The anchor wallet needs its own KLV balance for TX fees
- It must be authorized on the SC before it can anchor
- If the wallet runs out of KLV, anchoring silently fails

## Update

```bash
cd ~/l2-node
git pull
cargo build --release
sudo systemctl stop ogmara-node
sudo cp target/release/ogmara-node /usr/local/bin/ogmara-node
sudo systemctl start ogmara-node
```

Or use the provided script: `sudo ./scripts/update-node.sh`

## Docker

### Pre-built image

```bash
docker pull ogmara/ogmara:l2-node-latest
```

Images are tagged by version (`ogmara/ogmara:l2-node-0.17.0`) and
`l2-node-latest` for the most recent.

### Run with Docker

The Docker image is network-agnostic — your `ogmara.toml` config file
determines whether the node connects to testnet or mainnet. See
[Network selection](#network-selection) above.

```bash
# Create a config file (start from the example)
mkdir -p ~/ogmara-node
cp ogmara.example.toml ~/ogmara-node/ogmara.toml
# Mainnet is prefilled; edit ~/ogmara-node/ogmara.toml only for testnet

docker run -d \
  --name ogmara-node \
  -v ~/ogmara-node/ogmara.toml:/etc/ogmara/ogmara.toml:ro \
  -v ogmara-data:/data \
  -p 41720:41720/udp \
  -p 41720:41720/tcp \
  -p 41721:41721 \
  ogmara/ogmara:l2-node-latest
```

### Check logs

```bash
docker logs ogmara-node -f
docker logs ogmara-node 2>&1 | grep -i "peer\|connect\|error"
```

### Verify

```bash
curl -s http://localhost:41721/api/v1/health | jq .
curl -s http://localhost:41721/api/v1/network/stats | jq .
```

### Build image locally

```bash
docker build --network=host -t ogmara/ogmara:l2-node-latest .
```

Note: `--network=host` may be needed on some Linux distributions
where Docker bridge networking has iptables issues.

### Multi-node setup

To connect a second node to an existing one, add the first node as
a bootstrap peer in the config:

```toml
[network]
bootstrap_nodes = ["/ip4/<NODE1_IP>/tcp/41720/p2p/<NODE1_PEER_ID>"]
```

Find a node's peer ID in its startup logs:
```bash
docker logs ogmara-node 2>&1 | grep "local_peer_id"
```

The peer ID is stable across restarts (identity key persisted to disk).

### Docker Hub

All Ogmara images share a single Docker Hub repository with tags:
- `ogmara/ogmara:l2-node-0.17.0`
- `ogmara/ogmara:l2-node-latest`

## Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 41720 | UDP/TCP | libp2p peer communication |
| 41721 | TCP | REST/WebSocket API (localhost only) |

## RocksDB compatibility note

The `rocksdb` crate version may differ between systems. If you see
`Arc<BoundColumnFamily>` type errors during build, ensure `cf_handle`
calls pass references (`&cf_handle`) to batch operations.
