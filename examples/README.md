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
    "address":   "10.0.0.2",
    "rule":      "default",
    "interface": "wan",
    "forwards":  [
      { "bind": "0.0.0.0:9000", "redirect": "192.168.1.1:9000" }
    ]
  }
]
```

| Field | Description |
|---|---|
| `hid` | 10-character ASCII identifier (10 raw wire bytes; generate with `evasion gen-hid`) — must be unique per peer. Wire tunnel header is 16 bytes: `10B HID + 4B redirect IPv4 + 2B redirect port`. |
| `address` | Peer IP address |
| `rule` | Firewall rule tag |
| `interface` | Interface tag |
| `forwards` | Optional port-forward list |

---

### `policy`

```json
"policy": [
  {
    "tag": "default",
    "outgoing": {
      "source": {
        "subnets":           ["10.0.0.0/8"],
        "strategy":          "round_robin | random",
        "exclude_private":   false,
        "exclude_multicast": false
      },
      "protocol": {
        "name": "tcp | udp | icmp",
        "options": {
          "flags":   "psh+ack",
          "tcp_seq": "fixed | random | sequential"
        }
      }
    },
    "incoming": { }
  }
]
```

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
