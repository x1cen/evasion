# evasion

<p align="center">
  <img src="assets/logo.png" width="200" alt="evasion logo">
</p>

A high-performance Linux packet injection and tunneling tool written in Rust.

Operates at L2 via AF_PACKET raw sockets. Supports multi-peer routing, IP fragmentation,
policy-based filtering, and hot config reload — all without stopping traffic.

---

## Features

- **L2 raw sockets** — `AF_PACKET` (`recvmmsg` batching, `PACKET_OUTGOING` self-echo filtering), dual-NIC `incoming`/`outgoing` support
- **Bidirectional port forwarding** — client-side `forwards` (`bind` → `redirect`) supporting `udp` (default), `tcp` (reliable ordered stream), and `both`
- **Multi-peer routing** — O(1) `[u8; 10]` HID-based dispatch
- **Packet crafting & fragmentation** — 9 Internet-routable outer protocols (`udp`, `tcp`, `icmp`, `gre`, `ipip`, `esp`, `tls`, `quic`, `dns`) with configurable IPv4/L4 header options, random padding, and MTU-aware IPv4 fragmentation & reassembly
- **Optional negotiated encryption** — disabled by default; when enabled per policy, client and server automatically negotiate session keys via X25519 with lightweight ciphers (`chacha20-poly1305`, `aes-128-gcm`, `ascon-128a`, `chacha20`) and periodic rekeying
- **Policy & source pools** — CIDR source pools with exclusions/deduplication and per-tag `policy` rules applied on wire TX/RX
- **Lock-free memory pool** — fixed-size slab buffer recycling via `crossbeam-channel`
- **Async ring logger** — bounded MPSC channel, batched flushes, `0600` + `O_NOFOLLOW` file rotation
- **Hot reload** — `SIGHUP` or `POST /reload` swaps config, forwarders & API token atomically, zero downtime
- **Management API** — HTTP/1.1 on loopback, Bearer token, `/status`, `/metrics`, `/metrics/json`, `/reload`, `/loglevel`
- **AF_XDP stub** — opt-in `xdp` feature flag *(compile-time stub; not yet wired to libbpf)*

---

## Requirements

- Linux kernel ≥ 4.11 (`AF_PACKET` + BPF; ≥ 4.20 for in-kernel `PACKET_IGNORE_OUTGOING`)
- Rust 1.82+
- Root or `CAP_NET_RAW` capability

---

## Build

```bash
# debug
cargo build

# release (LTO, stripped)
cargo build --release

# with AF_XDP stub feature
cargo build --release --features xdp
```

---

## Usage

```
evasion [OPTIONS]
evasion <COMMAND>
```

### Daemon mode

```bash
# server
sudo evasion run --mode server --config examples/server.json

# client
sudo evasion run --mode client --config examples/client.json

# legacy flat flags (equivalent)
sudo evasion --mode server --config examples/server.json

# reload config without restart (no downtime)
kill -HUP $(pidof evasion)
```

### Management subcommands

#### `list-ifaces`
List all network interfaces with index, MAC, flags, state and MTU.

```bash
evasion list-ifaces
```

```
Index  Interface            MAC                  Flags
──────────────────────────────────────────────────────────────────────
1      lo                   00:00:00:00:00:00    UP,LOOPBACK state=unknown mtu=65536
4      eth0                 02:fc:00:00:00:01    UP,MULTICAST state=up mtu=1400
```

---

#### `gen-hid`
Generate one or more cryptographically random 10-character HIDs.

```bash
evasion gen-hid              # one HID
evasion gen-hid --count 5   # five HIDs
```

```
Options:
  -c, --count <COUNT>  How many HIDs to generate [default: 1]
```

Uses `getrandom(2)` with a charset that excludes ambiguous characters (`0/O`, `1/l/I`).

---

#### `check-config`
Validate a config file and print a summary. Exits `0` on success, `1` on error. Does **not** start the daemon.

```bash
evasion check-config --config examples/server.json --mode server
evasion check-config --config examples/client.json --mode client
```

```
Options:
  -c, --config <CONFIG>  Path to config file [default: config.json]
  -m, --mode <MODE>      client | server [default: server]
```

Example output:
```
config: OK
INFO config loaded: mode=Server peers=2 policy_rules=2 interfaces=1
```

---

#### `status`
Fetch live status and metrics from a running evasion instance via its management API.

```bash
EVASION_API_TOKEN=<token> evasion status --addr 127.0.0.1:8080
evasion status --addr 127.0.0.1:8080 --token-file /etc/evasion/api.token --json
```

```
Options:
  -a, --addr <ADDR>            Management API address [default: 127.0.0.1:8080]
  -t, --token <TOKEN>          Bearer token (prefer EVASION_API_TOKEN or --token-file)
      --token-file <PATH>      Read Bearer token from file
      --json                   Fetch /metrics/json instead of Prometheus text
```

Prints `/status` (uptime) followed by `/metrics` (or `/metrics/json` with `--json`). Note that `api.port` defaults to `9090` if omitted in config (the example configs use `8080`/`8081`).

---

#### `reload` & `loglevel`
Trigger a hot config reload or change log verbosity at runtime via the management API:

```bash
EVASION_API_TOKEN=<token> evasion reload --addr 127.0.0.1:8080
EVASION_API_TOKEN=<token> evasion loglevel --addr 127.0.0.1:8080 --level debug
```

---

#### `fastpath-info`
Show whether the AF_XDP fastpath feature is compiled in.

```bash
evasion fastpath-info
```

```
fastpath: AF_XDP fastpath not compiled (enable feature 'xdp')
# or, when compiled with --features xdp:
fastpath: AF_XDP fastpath compiled as stub (not yet implemented; falling back to AF_PACKET)
```

---

### `run` flags

| Flag | Default | Description |
|------|---------|-------------|
| `-c, --config` | `config.json` | Path to JSON config file |
| `-m, --mode` | — | `client` or `server` (required) |
| `-l, --log-level` | from config | Override: `trace` `debug` `info` `warn` `error` |

---

## Configuration

See [`examples/`](examples/) for annotated server and client configs.

### Top-level keys

| Key | Description |
|-----|-------------|
| `interfaces` | Network interfaces (`incoming`, `outgoing`, `gateway_mac`, `fragment_size`) |
| `peers` | Remote peers with 10-char ASCII `hid`, `address`, `policy`, `interface`, and client-side `forwards` (`bind`, `redirect`, `protocol`: `udp`\|`tcp`\|`both`) |
| `policy` | Named rules with `outgoing` / `incoming` source CIDR pools and protocol options |
| `logger` | Log level, driver, file, format, rotation, async mode |
| `api` | Management HTTP server settings (`enabled`, `address`, `port`, `token`) |
| `fastpath` | AF_XDP options (stub; requires `xdp` feature) |

### Logger

```json
"logger": {
  "level":  "info",
  "driver": "console+file",
  "file":   "/var/log/evasion.log",
  "format": "text",
  "rotate": { "max_size_mb": 100, "keep": 5 },
  "async":  true
}
```

| Field | Values | Description |
|-------|--------|-------------|
| `level` | `trace` `debug` `info` `warn` `error` | Minimum log level |
| `driver` | `console` `file` `console+file` | Output destination |
| `file` | path string | Log file path (required when driver includes `file`) |
| `format` | `text` `json` | Log line format |
| `rotate.max_size_mb` | integer | Rotate when file exceeds this size |
| `rotate.keep` | integer | Number of rotated files to keep |
| `async` | bool | Non-blocking ring-buffer writer (recommended) |

### Policy

```json
"policy": [
  {
    "tag": "default",
    "outgoing": {
      "source": {
        "subnets": ["10.0.0.0/8"],
        "strategy": "round_robin",
        "exclude_private": false
      },
      "protocol": {
        "name": "udp",
        "options": {}
      }
    },
    "incoming": {
      "source": {
        "subnets": ["0.0.0.0/0"]
      },
      "protocol": {
        "name": "udp",
        "options": {}
      }
    }
  }
]
```

A peer references a policy via its `policy` field (legacy `rule` is also accepted as an alias). Policy rules are validated at load/reload time and enforced on wire TX/RX (see `examples/server.json` for TCP flag and sequence options).

---

## Management API

Runs on `127.0.0.1:9090` by default when `api.enabled` is `true`. All endpoints require `Authorization: Bearer <token>` (rotated live on hot reload).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/status` | Plain text: `OK uptime=<N>s` |
| `GET` | `/metrics` | Prometheus text counters (`text/plain; version=0.0.4`) |
| `GET` | `/metrics/json` | JSON metrics snapshot (`application/json`) |
| `POST` | `/reload` | Queue config hot-reload from disk |
| `POST` | `/loglevel` | Change log level at runtime (`{"level":"debug"}`) |

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                      main                           │
│  CLI parse → config load → mode dispatch → signal   │
└──────────────┬──────────────────────┬───────────────┘
               │                      │
        ┌──────▼──────┐        ┌──────▼──────┐
        │   server    │        │   client    │
        │  epoll loop │        │  epoll loop │
        └──────┬──────┘        └──────┬──────┘
               │                      │
        ┌──────▼──────────────────────▼──────┐
        │          raw_socket (AF_PACKET)     │
        │   BPF filter · sendmmsg · recvmmsg  │
        └──────────────────────┬─────────────┘
                               │
                 ┌─────────────▼──────────────┐
                 │   packet   │   pool         │
                 │  build/frag│  lock-free buf │
                 └────────────┴────────────────┘
```

---

## Donations & Support

If you find evasion useful and want to support development:

* **TON / GRAM**:
  ```
  UQCyGgaTKVc4U2db4fO6T2HlhEcRjDrCzQudpLjRdOYnAlye
  ```

* **USDT (BEP-20) / ETH**:
  ```
  0xfB7e73F63C3A22BcbffF5A9f5452D9f6c95a2772
  ```

* **BTC**:
  ```
  bc1qr4njyyu9a3w5lckhlws68xrfy0d0dy7vdfy2qa
  ```

* **TRX**:
  ```
  TNaktPgTmzpz8LUYexmTY9Tfi5yK6JLbVp
  ```

---

## License

MIT
