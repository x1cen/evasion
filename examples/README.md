# evasion — example & ready-to-use scenario configs

## Quick-Start & Ready-to-Use Scenarios

All configs below are strictly validated in CI via `evasion check-config --offline`. Before deploying, replace `eth0`, `gateway_mac` (`ip neigh show`), peer IPv4 addresses, `hid` (`evasion gen-hid`), and `api.token`.

| Scenario | Client Config | Server Config | Outer Protocol | Encryption | Typical Use Case |
|---|---|---|---|---|---|
| **General quick-start** | [`client.json`](client.json) | [`server.json`](server.json) | `udp` / `tls` | Off (default) / On (`strict`) | Multi-port `udp` + `tcp` + `both` starter |
| **WireGuard VPN over QUIC** | [`scenarios/wireguard-quic/client.json`](scenarios/wireguard-quic/client.json) | [`scenarios/wireguard-quic/server.json`](scenarios/wireguard-quic/server.json) | `quic` (UDP/443) | Off *(WG encrypts)* | High-speed WireGuard (`MTU=1280`, zero frags) |
| **SOCKS5 Proxy over TLS 1.3** | [`scenarios/socks5-tls/client.json`](scenarios/socks5-tls/client.json) | [`scenarios/socks5-tls/server.json`](scenarios/socks5-tls/server.json) | `tls` (TCP/443) | **On** (`chacha20-poly1305` / `aes-128-gcm` / `ascon-128a`) | Encrypted `microsocks` / Dante proxy on `127.0.0.1:1080` |
| **Site-to-Site over GRE** | [`scenarios/site-to-site-gre/client.json`](scenarios/site-to-site-gre/client.json) | [`scenarios/site-to-site-gre/server.json`](scenarios/site-to-site-gre/server.json) | `gre` (IP proto 47) | **On** (`ascon-128a`) | Multi-service SSH + DNS (`both`) + UDP forwarding |
| **IPsec ESP + AES-128-GCM** | [`scenarios/esp-aes-gcm/client.json`](scenarios/esp-aes-gcm/client.json) | [`scenarios/esp-aes-gcm/server.json`](scenarios/esp-aes-gcm/server.json) | `esp` (IP proto 50) | **On** (`aes-128-gcm`) | Hardware-accelerated AEAD over IPsec ESP framing |
| **Asymmetric DNS EDNS0** | [`scenarios/dns-edns/client.json`](scenarios/dns-edns/client.json) | [`scenarios/dns-edns/server.json`](scenarios/dns-edns/server.json) | `dns` (UDP/53) | **On** (`chacha20`) | Query (C→S) / Response (S→C) DNS EDNS0 framing |
| **Dual-NIC Source Pool** | [`scenarios/dual-nic-pool/client.json`](scenarios/dual-nic-pool/client.json) | [`scenarios/dual-nic-pool/server.json`](scenarios/dual-nic-pool/server.json) | `icmp` ↔ `udp` | Off | Separate `incoming`/`outgoing` NICs + CIDR rotation |

---

## Usage & Validation

```bash
# Validate any config offline (before copying to the target host)
evasion check-config --config examples/scenarios/wireguard-quic/client.json --mode client --offline
evasion check-config --config examples/scenarios/wireguard-quic/server.json --mode server --offline

# Validate on the target host (also checks real NIC existence, UP state, and MTU vs fragment_size)
evasion check-config --config /etc/evasion/server.json --mode server --strict

# Run server / client
sudo evasion run --mode server --config examples/scenarios/wireguard-quic/server.json
sudo evasion run --mode client --config examples/scenarios/wireguard-quic/client.json
```

### Quick Setup: WireGuard over `evasion` (`scenarios/wireguard-quic/`)

1. **Server side**: Run WireGuard listening on `51820` with `MTU = 1280` (avoids outer IPv4 fragmentation at `fragment_size: 1400`):
   ```ini
   [Interface]
   Address = 10.66.0.1/24
   ListenPort = 51820
   MTU = 1280
   PrivateKey = <SERVER_PRIVKEY>

   [Peer]
   PublicKey = <CLIENT_PUBKEY>
   AllowedIPs = 10.66.0.2/32
   ```
   Start `evasion run --mode server --config examples/scenarios/wireguard-quic/server.json`.
2. **Client side**: Point WireGuard's `Endpoint` to `evasion`'s local UDP forward `127.0.0.1:51820`:
   ```ini
   [Interface]
   Address = 10.66.0.2/24
   MTU = 1280
   PrivateKey = <CLIENT_PRIVKEY>

   [Peer]
   PublicKey = <SERVER_PUBKEY>
   Endpoint = 127.0.0.1:51820
   AllowedIPs = 10.66.0.0/24
   PersistentKeepalive = 25
   ```
   Start `evasion run --mode client --config examples/scenarios/wireguard-quic/client.json`.

### Quick Setup: SOCKS5 over `evasion` (`scenarios/socks5-tls/`)

1. **Server side**: Start a local SOCKS5 proxy (e.g. `microsocks -i 127.0.0.1 -p 1080`) and `evasion run --mode server --config examples/scenarios/socks5-tls/server.json`.
2. **Client side**: Start `evasion run --mode client --config examples/scenarios/socks5-tls/client.json`, then test:
   ```bash
   curl --proxy socks5h://127.0.0.1:1080 https://ifconfig.me
   ```

---

## Config Reference

> **Strict validation:** Unknown or misspelled JSON keys are rejected at load time. Optional `"_comment"` keys are accepted on top-level config, `interfaces[]`, `policy[]`, `peers[]`, and `forwards[]`.

### `logger`

```json
"logger": {
  "level":  "trace | debug | info | warn | error | fatal",
  "driver": "console | file | console+file",
  "file":   "/var/log/evasion/server.log",
  "format": "text | json",
  "rotate": {
    "max_size_mb": 200,
    "keep":        7
  },
  "async": true
}
```

| Field | Default | Description |
|---|---|---|
| `level` | `info` | Minimum log level |
| `driver` | `console` | Output destination (`console`, `file`, `console+file`) |
| `file` | — | File path (required when `driver` includes `file`) |
| `format` | `text` | Output format (`text` or `json`) |
| `rotate.max_size_mb` | `0` (off) | Rotate file after this many MB |
| `rotate.keep` | `5` | Number of rotated files to keep |
| `async` | `true` | Non-blocking ring-buffer writer thread |

---

### `api` — management HTTP server

```json
"api": {
  "enabled": true,
  "address": "127.0.0.1",
  "port":    8080,
  "token":   "REPLACE_WITH_32_CHAR_RANDOM_SECRET"
}
```

**Endpoints:**
- `GET /status` — uptime and status
- `GET /metrics` — Prometheus text format
- `GET /metrics/json` — JSON snapshot
- `POST /reload` — hot-reload config
- `POST /loglevel` — change log level: `{"level":"debug"}`

All requests require: `Authorization: Bearer <token>` (default `port` is `9090` when omitted).

---

### `interfaces`

```json
"interfaces": [
  {
    "tag":           "wan",
    "incoming":      "eth0",
    "outgoing":      "eth0",
    "gateway_mac":   "02:aa:bb:cc:dd:ee",
    "fragment_size": 1400
  }
]
```

| Field | Description |
|---|---|
| `tag` | Unique internal name referenced by `peers[].interface` |
| `incoming` | Receive NIC (`AF_PACKET`, 1–15 chars) |
| `outgoing` | Send NIC (`AF_PACKET`, 1–15 chars) |
| `gateway_mac` | Unicast next-hop gateway MAC address (`ip neigh show`) |
| `fragment_size` | Max L2 frame size before IPv4 fragmentation (default `1400`) |

---

### `peers`

```json
"peers": [
  {
    "hid":       "servernode",
    "address":   "198.51.100.1",
    "policy":    "default",
    "interface": "wan",
    "forwards":  [
      { "bind": "0.0.0.0:9000", "redirect": "192.168.1.100:9000", "protocol": "udp" },
      { "bind": "0.0.0.0:8443", "redirect": "192.168.1.100:443",  "protocol": "tcp" },
      { "bind": "0.0.0.0:5353", "redirect": "192.168.1.100:53",   "protocol": "both" }
    ]
  }
]
```

| Field | Description |
|---|---|
| `hid` | Unique 10-char printable ASCII identifier (`evasion gen-hid`) |
| `address` | Remote peer unicast IPv4 address |
| `policy` | Policy rule tag from `policy[]` (`rule` accepted as legacy alias) |
| `interface` | Interface tag from `interfaces[]` |
| `forwards` | **Client-only** port-forward list (`bind`, `redirect`, optional `protocol`: `"udp"` default \| `"tcp"` \| `"both"`). Rejected in server mode. |

---

### `policy`

```json
"policy": [
  {
    "tag": "default",
    "encryption": {
      "enabled": false,
      "ciphers": ["chacha20-poly1305", "aes-128-gcm", "ascon-128a", "chacha20"],
      "rekey_interval_secs": 3600
    },
    "outgoing": {
      "source": {
        "subnets":           ["198.51.100.0/24"],
        "ports":             { "src": [40000, 40001], "dst": [443] },
        "strategy":          "round_robin",
        "exclude_private":   false,
        "exclude_reserved":  false,
        "exclude_multicast": false
      },
      "protocol": {
        "name": "tls",
        "options": {
          "ttl":            "48-128",
          "dscp":           0,
          "df":             false,
          "ip_id":          "random",
          "pad_min":        0,
          "pad_max":        32,
          "tls_version":    "1.3",
          "flags":          "psh+ack",
          "tcp_seq":        "sequential",
          "window":         "16384-65535",
          "tcp_mss":        1460,
          "tcp_wscale":     7,
          "tcp_sack":       true,
          "tcp_timestamps": true
        }
      }
    },
    "incoming": {
      "source": { "subnets": ["0.0.0.0/0"] },
      "protocol": { "name": "tls", "options": {} }
    }
  }
]
```

**Supported outer protocols (all L3 IPv4 routable; protocol-specific options are strictly checked against `protocol.name`):**
- `udp` — UDP (`udp_checksum`: bool)
- `tcp` — TCP (`flags`, `tcp_seq`, `tcp_seq_base`, `tcp_ack_base`, `window`, `tcp_mss`, `tcp_wscale`, `tcp_sack`, `tcp_timestamps`)
- `icmp` — ICMP (`icmp_type`, `icmp_code`, `icmp_id`: u16 \| `"random"`, `icmp_seq`: `sequential` \| `random` \| `fixed`)
- `gre` — RFC 2784/2890 GRE (`gre_proto`, `gre_key`, `gre_seq`)
- `ipip` — RFC 2003 IP-in-IP (`inner_src`, `inner_dst`, `inner_ttl`)
- `esp` — RFC 4303 IPsec ESP (`esp_spi`: u32/hex \| `"random"`, `esp_seq`: `sequential` \| `random`)
- `tls` — TLS record framing over TCP/443 (`tls_record_type`: 20–23, `tls_version`: `"1.0"`–`"1.3"` \| `"0x0303"`, plus all TCP options)
- `quic` — RFC 9000 QUIC 1-RTT Short Header over UDP/443 (`quic_dcid`, `quic_dcid_len`: 4–20, `quic_spin`, `udp_checksum`)
- `dns` — RFC 1035/6891 DNS EDNS0 framing over UDP/53 (`dns_domain`, `dns_qtype`, `dns_mode`: `"query"` \| `"response"`, `udp_checksum`)
- `any` — wildcard (valid for `incoming` only)

**Common options (valid on all protocols):**
- `ttl`: `1..=255`, `"min-max"` (e.g. `"48-128"`), or `"random"`
- `dscp` (`0..=63`, shifted into the upper 6 bits) **or** raw `tos` (`0..=255`) — mutually exclusive
- `df`: bool (automatically cleared on fragmented IPv4 datagrams per RFC 791)
- `ip_id`: `"sequential"` | `"random"`
- `pad_min` / `pad_max`: `0 <= pad_min <= pad_max <= 256` random trailing padding bytes

**Optional `encryption` (disabled by default):**
- When `enabled: true`, client and server automatically perform an X25519 key exchange (`KeyInit`/`KeyResp`) and agree on the highest-priority common cipher from `ciphers` (or `cipher`), with automatic periodic rekeying (`rekey_interval_secs`, default `3600`, min `10`) and `KeyReset` recovery.
- Lightweight ciphers: `none`, `chacha20-poly1305` (AEAD), `aes-128-gcm` (AEAD), `ascon-128a` (NIST lightweight AEAD), `chacha20` (zero-tag stream cipher).

---

### `fastpath` — AF_XDP zero-copy (optional)

```json
"fastpath": {
  "mode":      "disabled | auto | xdp",
  "zero_copy": false,
  "busy_poll": false,
  "queues":    1
}
```
