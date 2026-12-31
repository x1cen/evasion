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
- **Active white-IP probing & smart failover (`--probe` + `--signature`)** — discovers reachable asymmetric source IPs from CIDR/IP/range `.txt` lists using HMAC-SHA256-authenticated probes, establishes a control link, gently discovers backup IPs in the background, and automatically fails over on directional blockage without slowing down data forwarding
- **Policy & source pools** — CIDR source pools with exclusions/deduplication and per-tag `policy` rules supporting multi-protocol `incoming` lists applied on wire TX/RX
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

#### `gen-signature`
Generate one or more cryptographically random hex signatures for `--probe` authentication.

```bash
evasion gen-signature              # one 64-char (256-bit) hex signature
evasion gen-signature --count 3    # three signatures
evasion gen-signature --bytes 24   # 48-char (192-bit) hex signature
```

```
Options:
  -c, --count <COUNT>  How many signatures to generate [default: 1]
  -b, --bytes <BYTES>  Random entropy in bytes (16..=64) [default: 32]
```

Use the same signature on both client and server with `--probe`:

```bash
SIG=$(evasion gen-signature)

# server
sudo evasion run --mode server --config examples/server.json \
  --probe server-ips.txt --signature "$SIG"

# client
sudo evasion run --mode client --config examples/client.json \
  --probe client-ips.txt --signature "$SIG"
```

Each line in the `--probe` `.txt` file accepts single IPv4s, CIDRs (`203.0.113.0/24`), ranges (`198.51.100.10-198.51.100.50` or `198.51.100.10-50`), multiple whitespace/comma/semicolon-separated entries per line, and `#` / `//` comments. To avoid exposing the secret in `ps`, pass `--signature-file <PATH>` or set `EVASION_PROBE_SIGNATURE`.

---

#### `check-config`
Validate a config file with strict schema checking (rejecting typos/unknown keys, mismatched protocol options, server-side forwards, and bind port collisions), print all errors/warnings with actionable hints, and display a config summary. Exits `0` on success, `1` on error. Does **not** start the daemon.

```bash
evasion check-config --config examples/server.json --mode server
evasion check-config --config examples/client.json --mode client

# Validate on a workstation or in CI without probing local host NICs
evasion check-config --config examples/scenarios/wireguard-quic/client.json --mode client --offline

# Treat warnings (e.g. placeholder tokens or missing gateway_mac) as errors
evasion check-config --config my-server.json --mode server --offline --strict
```

```
Options:
  -c, --config <CONFIG>  Path to config file [default: config.json]
  -m, --mode <MODE>      client | server [default: server]
      --offline          Validate schema, options, policies, and forwards without probing local host NICs
      --strict           Treat configuration warnings as errors (non-zero exit code)
```

Example output:
```
config: OK (0 errors, 0 warnings, offline mode)
  mode=Client interfaces=1 policy=1 peers=1
  interface 'wan': in=eth0 out=eth0 frag=1400
  policy 'wg_quic': out=quic in=quic encryption=off
  peer 'wgquic0001': addr=198.51.100.10 policy='wg_quic' iface='wan' forwards=1
    forward 127.0.0.1:51820 -> 127.0.0.1:51820 (udp)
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
| `--probe <FILE>` | off | Enable active white-IP probing & backup failover using an IP/CIDR/range `.txt` list |
| `--signature <SIG>` | — | Shared probe authentication secret (required with `--probe`; generated via `gen-signature`) |
| `--signature-file <FILE>` | — | Read probe signature from file (or set `EVASION_PROBE_SIGNATURE`) |

---

## Configuration

See [`examples/`](examples/) for annotated server/client starter configs and ready-to-use scenario pairs in [`examples/scenarios/`](examples/scenarios/) (WireGuard over QUIC, encrypted SOCKS5 over TLS 1.3, GRE site-to-site with `ascon-128a`, IPsec ESP with `aes-128-gcm`, asymmetric DNS EDNS0, and dual-NIC CIDR rotation).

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
      "protocol": [
        { "name": "udp", "options": {} },
        { "name": "tls", "options": { "flags": "psh+ack" } },
        "quic"
      ]
    }
  }
]
```

`incoming.protocol` (or alias `incoming.protocols`) accepts a single protocol object (`{ "name": "udp" }`), a bare protocol name (`"udp"`), an array of protocol names (`["udp", "tls", "quic"]`), an array of protocol objects with per-protocol options, or `{ "name": ["tcp", "tls"], "options": { "flags": "psh+ack" } }`. A peer references a policy via its `policy` field (legacy `rule` is also accepted as an alias). Policy rules are validated at load/reload time and enforced on wire TX/RX (see `examples/server.json` for TCP flag and sequence options).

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

## Benchmarks & Stress Testing

Heavy-load benchmarks (release build, 3-namespace routed Linux L3 IPv4 topology with `ip_forward=1`, real `microsocks` SOCKS5 proxy and `wireguard-go` + `iperf3` VPN):

| Workload | Outer Profile | Peak Throughput | Stress / Reliability |
|---|---|---:|---|
| **SOCKS5 (`microsocks`, TCP)** | UDP plaintext (64 parallel streams, 1 GiB) | **902 Mbps Down / 941 Mbps Up** | 100% SHA-256 OK, **0 drops**, 6,375 conn/s (`1000/1000`) |
| **SOCKS5 (`microsocks`, TCP)** | QUIC + `aes-128-gcm` (64 parallel streams, 512 MiB) | **519 Mbps Down / 616 Mbps Up** | 100% SHA-256 OK, **0 drops**, 6,132 conn/s (`1000/1000`) |
| **SOCKS5 (`microsocks`, TCP)** | TLS 1.3 + `chacha20-poly1305` (16 streams) | **341 Mbps Down / 404 Mbps Up** | 100% SHA-256 OK, **0 drops**, 4,972 conn/s (`300/300`) |
| **WireGuard VPN (`iperf3`, UDP)** | UDP outer, MTU 1280 (`encryption=off`) | **836.8 Mbps bidir** (706 Mbps 8-stream) | 0% ping loss (1.30 ms RTT), **0 drops** (2.11M pkts) |
| **WireGuard VPN (`iperf3`, UDP)** | QUIC outer, MTU 1280 (`encryption=off`) | **815.3 Mbps bidir** (716 Mbps 1-stream) | 0% ping loss (1.15 ms RTT), **0 drops** (2.11M pkts) |
| **WireGuard VPN (`iperf3`, UDP)** | GRE outer, MTU 1420 > `frag=1400` *(fragmented)* | **781.4 Mbps bidir** (713 Mbps 1-stream) | 0% ping loss, **3.29M IPv4 fragments**, **0 drops** |

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the complete testbed topology, baseline comparisons, metrics snapshots, and MTU/encryption tuning recommendations.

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
