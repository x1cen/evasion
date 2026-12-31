# evasion — example configs

## Files

| File | Description |
|---|---|
| `server.json` | Example config for server mode |
| `client.json` | Example config for client mode |

## Usage

```bash
# Server
evasion --mode server --config examples/server.json

# Client
evasion --mode client --config examples/client.json

# Override log level
evasion --mode server --config examples/server.json --log-level debug
```

---

## Config reference

### `logger`

```json
"logger": {
  "level":  "trace|debug|info|warn|error",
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
| `driver` | `console` | Output destination |
| `file` | — | File path (required when driver includes `file`) |
| `format` | `text` | Output format |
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
  "token":   "SECRET"
}
```

**Endpoints:**
- `GET /status` — uptime and status
- `GET /metrics` — Prometheus text format
- `GET /metrics/json` — JSON snapshot
- `POST /reload` — hot-reload config
- `POST /loglevel` — change log level: `{"level":"debug"}`

All requests require: `Authorization: Bearer SECRET` (default `port` is `9090` when omitted).

---

### `interfaces`

```json
"interfaces": [
  {
    "tag":           "wan",
    "incoming":      "eth0",
    "outgoing":      "eth0",
    "gateway_mac":   "aa:bb:cc:dd:ee:ff",
    "fragment_size": 1400
  }
]
```

| Field | Description |
|---|---|
| `tag` | Internal name referenced by peers |
| `incoming` | Receive interface (AF_PACKET) |
| `outgoing` | Send interface (AF_PACKET) |
| `gateway_mac` | Next-hop gateway MAC address |
| `fragment_size` | IP fragment size in bytes |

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
| `hid` | 10-character ASCII identifier (10 raw wire bytes; generate with `evasion gen-hid`) — must be unique per peer. |
| `address` | Remote peer IPv4 address (server IP in client config; client IP in server config) |
| `policy` | Policy rule tag from `policy[]` |
| `interface` | Interface tag from `interfaces[]` |
| `forwards` | Client-side port-forward list (`bind`, `redirect`, optional `protocol`: `"udp"` default \| `"tcp"` \| `"both"`) |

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
        "subnets":           ["10.0.0.0/8"],
        "strategy":          "round_robin | random",
        "exclude_private":   false,
        "exclude_multicast": false
      },
      "protocol": {
        "name": "udp | tcp | icmp | gre | ipip | esp | tls | quic | dns",
        "options": {
          "ttl":            "48-128",
          "dscp":           0,
          "df":             false,
          "ip_id":          "sequential | random",
          "pad_min":        0,
          "pad_max":        32,
          "flags":          "psh+ack",
          "tcp_seq":        "fixed | random | sequential",
          "window":         "16384-65535",
          "tcp_mss":        1460,
          "tcp_wscale":     7,
          "tcp_sack":       true,
          "tcp_timestamps": true
        }
      }
    },
    "incoming": { }
  }
]
```

**Supported outer protocols (all L3 IPv4 routable):**
- `udp` — UDP (`udp_checksum`: bool)
- `tcp` — TCP (`flags`, `tcp_seq`, `tcp_seq_base`, `tcp_ack_base`, `window`, `tcp_mss`, `tcp_wscale`, `tcp_sack`, `tcp_timestamps`)
- `icmp` — ICMP (`icmp_type`, `icmp_code`, `icmp_id`: u16 \| `"random"`, `icmp_seq`: `sequential` \| `random` \| `fixed`)
- `gre` — RFC 2784/2890 GRE (`gre_proto`, `gre_key`, `gre_seq`)
- `ipip` — RFC 2003 IP-in-IP (`inner_src`, `inner_dst`, `inner_ttl`)
- `esp` — RFC 4303 IPsec ESP (`esp_spi`: u32/hex \| `"random"`, `esp_seq`: `sequential` \| `random`)
- `tls` — TLS record framing over TCP/443 (`tls_record_type`, `tls_version`: `"1.2"`\|`"1.3"`\|`"0x0303"`, plus all TCP options)
- `quic` — RFC 9000 QUIC 1-RTT Short Header over UDP/443 (`quic_dcid`, `quic_dcid_len`: 4–20, `quic_spin`)
- `dns` — RFC 1035/6891 DNS EDNS0 framing over UDP/53 (`dns_domain`, `dns_qtype`, `dns_mode`: `"query"`\|`"response"`)
- `any` — wildcard (valid for `incoming` only)

**Optional `encryption` (disabled by default):**
- When `enabled: true`, client and server automatically perform an X25519 key exchange (`KeyInit`/`KeyResp`) and agree on the highest-priority common cipher from `ciphers` (or `cipher`), with automatic periodic rekeying (`rekey_interval_secs`, default `3600`, min `10`).
- Lightweight ciphers: `none`, `chacha20-poly1305` (AEAD), `aes-128-gcm` (AEAD), `ascon-128a` (NIST lightweight AEAD), `chacha20` (zero-tag stream cipher).

**TCP flags:** `syn`, `ack`, `psh`, `fin`, `rst`, `urg` or combinations like `psh+ack`

---

### `fastpath` — AF_XDP zero-copy (optional)

```json
"fastpath": {
  "mode":      "disabled | xdp",
  "zero_copy": true,
  "busy_poll": false,
  "queues":    4
}
```

> AF_XDP requires compiling with the `xdp` feature:
> ```bash
> cargo build --release --features xdp
> ```
