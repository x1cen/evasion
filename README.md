# evasion

<p align="center">
  <img src="assets/logo.png" width="200" alt="evasion logo">
</p>

A high-performance Linux packet injection and tunneling tool written in Rust.

Operates at L2 via AF_PACKET raw sockets. Supports multi-peer routing, IP fragmentation,
policy-based filtering, and hot config reload — all without stopping traffic.

---

## Features

- **L2 raw sockets** — AF_PACKET, bypass kernel TCP/IP stack
- **Multi-peer routing** — O(1) HID-based dispatch, up to 65 k peers
- **Packet crafting** — Ethernet / IP / TCP / UDP / ICMP, custom TTL, seq, flags
- **IP fragmentation** — automatic MTU-aware splitting on send
- **Policy engine** — per-tag allow/deny rules, protocol and port filters
- **Source spoofing** — round-robin or random selection from subnet pools
- **Lock-free memory pool** — fixed-size buffer recycling, zero allocation on fast path
- **Async ring logger** — MPSC channel, drop-on-full, file rotation
- **Hot reload** — SIGHUP swaps config atomically via RCU, zero downtime
- **Management API** — HTTP/1.1 on loopback, Bearer token, metrics + reload endpoints
- **AF_XDP stub** — opt-in `xdp` feature flag for zero-copy fast path (kernel ≥ 5.10)

---

## Requirements

- Linux kernel ≥ 4.11 (AF_PACKET + BPF)
- Rust 1.75+
- Root or `CAP_NET_RAW` capability

---

## Build

```bash
# debug
cargo build

# release (LTO, stripped)
cargo build --release

# with AF_XDP fast path (kernel ≥ 5.10, libbpf-dev required)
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
evasion status --addr 127.0.0.1:8080 --token <token>
```

```
Options:
  -a, --addr <ADDR>    Management API address [default: 127.0.0.1:8080]
  -t, --token <TOKEN>  Bearer token (required)
```

Prints `/status` (uptime) followed by all `/metrics` counters.

---

#### `fastpath-info`
Show whether the AF_XDP fastpath is compiled in and available.

```bash
evasion fastpath-info
```

```
fastpath: AF_XDP fastpath not compiled (enable feature 'xdp')
# or, when compiled with --features xdp:
fastpath: AF_XDP fastpath available (zero-copy=true busy-poll=false queues=4)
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
| `mode` | `"client"` or `"server"` |
| `interfaces` | Network interfaces (incoming / outgoing) |
| `peers` | Remote peers with HID, address, rule tag |
| `policy` | Filtering rules — allow/deny by protocol, port, direction |
| `source` | Source IP/port pool for spoofing |
| `logger` | Log level, driver, file, rotation |
| `api` | Management HTTP server settings |
| `fastpath` | AF_XDP options (requires `xdp` feature) |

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
    "tag":      "default",
    "action":   "allow",
    "proto":    "udp",
    "dst_port": null
  }
]
```

Rules are matched top-down by `tag`. A peer references a rule via its `rule` field.

---

## Management API

Runs on `127.0.0.1` by default. All endpoints require `Authorization: Bearer <token>`.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/status` | JSON: uptime, counters, log level |
| `POST` | `/reload` | Hot-reload config from disk |
| `POST` | `/loglevel` | Change log level at runtime |
| `GET` | `/metrics` | Prometheus-style counters |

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
