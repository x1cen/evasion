# evasion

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

```bash
# server mode
sudo ./target/release/evasion --config examples/server.json --mode server

# client mode
sudo ./target/release/evasion --config examples/client.json --mode client

# reload config without restart
kill -HUP $(pidof evasion)
```

### CLI flags

| Flag | Default | Description |
|------|---------|-------------|
| `-c, --config` | `config.json` | Path to JSON config file |
| `-m, --mode` | `client` | `client` or `server` |
| `-v, --verbose` | off | Override log level to debug |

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

## License

MIT
