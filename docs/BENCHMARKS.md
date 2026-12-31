# Benchmarks & Heavy-Load Stress Testing

This document summarizes reproducible heavy-load stress benchmarks of `evasion` (compiled with `cargo build --release`) carrying real **SOCKS5 (`microsocks`)** and **WireGuard (`wireguard-go` + `iperf3`)** workloads across a routed Layer-3 IPv4 network.

---

## Testbed Topology

All tests were executed in an isolated 3-namespace Linux virtual network with real IPv4 routing (`ip_forward=1`, distinct L2 MAC hops, `fragment_size=1400`):

```text
[ns-client: 10.1.0.2/24] <---veth---> [ns-router: 10.1.0.1 | 10.2.0.1 (ip_forward=1)] <---veth---> [ns-server: 10.2.0.2/24]
```

- **Build**: `cargo build --release` (Rust, LTO, single epoll dataplane thread per daemon).
- **Outer L3 Routing**: Every frame traverses a separate Linux L3 router namespace that decrements IPv4 TTL, verifies checksums, rewrites Ethernet MACs, and forwards/fragments IPv4 datagrams.
- **Verification**:
  - SOCKS5 streams verify end-to-end **SHA-256** digests on every stream.
  - WireGuard benchmarks use real Noise_IKpsk2 ChaCha20-Poly1305 encryption (`wireguard-go` + `wg`) with `iperf3` and `ping` inside the VPN tunnel (`10.66.0.2` ↔ `10.66.0.1`).
  - Daemon `/metrics/json` counters (`drop_parse`, `drop_filter`, `drop_send`, `drop_oversize`, `frags_sent`) are collected after every run.

---

## 1. SOCKS5 Proxy Under Heavy Load (`microsocks` over TCP Forward)

**Path**: Go load generator → `127.0.0.1:1080` (`evasion` client TCP forward) → L3 router → `evasion` server → `127.0.0.1:1080` (`microsocks`) → local TCP SHA-256 sink (`127.0.0.1:18080`).

### Throughput, Concurrency & Connection Churn

| Profile | 1-Stream Down / Up | Multi-Stream Down | Multi-Stream Up | Connection Churn | SHA-256 / Drops |
|---|---:|---:|---:|---:|---|
| **Baseline (Direct `microsocks`, no `evasion`)** | 1688 / 5509 Mbps | 7201 Mbps *(16 streams)* | 10893 Mbps *(16 streams)* | 12,445 conn/s (`300/300`, p99=5.7 ms) | 100% OK |
| **UDP outer, plaintext (64 streams, 1 GiB)** | 788 / 636 Mbps | **902.1 Mbps** *(64/64, 512 MiB)* | **941.1 Mbps** *(64/64, 512 MiB)* | **6,375 conn/s** (`1000/1000`, p99=11.4 ms) | 100% OK / **0 drops** |
| **QUIC outer, plaintext (16 streams)** | 428 / 494 Mbps | **571.5 Mbps** *(16/16, 128 MiB)* | **669.4 Mbps** *(16/16, 128 MiB)* | **3,150 conn/s** (`300/300`) | 100% OK / **0 drops** |
| **QUIC + `aes-128-gcm` (64 streams, 512 MiB)** | 332 / 429 Mbps | **519.2 Mbps** *(64/64, 256 MiB)* | **615.8 Mbps** *(64/64, 256 MiB)* | **6,132 conn/s** (`1000/1000`, p99=18.2 ms) | 100% OK / **0 drops** |
| **TLS 1.3 + `chacha20-poly1305` (16 streams)** | 418 / 397 Mbps | **341.0 Mbps** *(16/16, 128 MiB)* | **403.7 Mbps** *(16/16, 128 MiB)* | **4,972 conn/s** (`300/300`, p99=10.0 ms) | 100% OK / **0 drops** |
| **GRE + `ascon-128a` (16 streams)** | 389 / 376 Mbps | **406.0 Mbps** *(16/16, 128 MiB)* | **469.7 Mbps** *(16/16, 128 MiB)* | **2,688 conn/s** (`300/300`) | 100% OK / **0 drops** |

**Key Metrics (64-stream extreme runs):**
- **UDP plaintext**: `2.37M` packets (~1.26 GB wire bytes), `drop_parse=0`, `drop_filter=0`, `drop_send=0`, `drop_oversize=0`, `1000/1000` rapid connections (`conc=50`).
- **QUIC + `aes-128-gcm`**: `1.21M` encrypted packets (~680 MB wire bytes), `drop_* = 0`, `1000/1000` rapid connections (`conc=50`).

---

## 2. WireGuard VPN Under Heavy Load (`wireguard-go` + `iperf3` over UDP Forward)

**Path**: `iperf3` (`10.66.0.2` ↔ `10.66.0.1`) → `wg-cli` → `127.0.0.1:51820` (`evasion` client UDP forward, `encryption.enabled: false` because WireGuard encrypts) → L3 router → `evasion` server → `127.0.0.1:51820` (`wg-srv`) → `iperf3 -s`.

Over **13.6 GB** of live WireGuard traffic was transferred across the 4 outer protocols:

| Profile | Ping RTT / Loss (30 pkts) | TCP 1-Stream (UP / DOWN) | TCP 8-Stream UP | TCP Full-Duplex (`--bidir -P 4`) | `evasion` Drops & Fragments |
|---|---:|---:|---:|---:|---|
| **Baseline (Direct WireGuard, MTU 1280, no `evasion`)** | 0.77 ms / 0% | 969.5 / 972.4 Mbps | 909.7 Mbps | **1020.8 Mbps** (520 TX + 501 RX) | — |
| **WireGuard over `evasion` [UDP, MTU 1280]** | **1.30 ms / 0%** | **683.8 / 702.5 Mbps** | **705.5 Mbps** | **836.8 Mbps** (422 TX + 415 RX) | **0 drops**, 0 frags (2.11M pkts) |
| **WireGuard over `evasion` [QUIC, MTU 1280]** | **1.15 ms / 0%** | **716.4 / 682.2 Mbps** | **714.1 Mbps** | **815.3 Mbps** (404 TX + 412 RX) | **0 drops**, 0 frags (2.11M pkts) |
| **WireGuard over `evasion` [GRE, MTU 1420 → Fragmented]** | **1.05 ms / 0%** | **713.2 / 703.3 Mbps** | **696.1 Mbps** | **781.4 Mbps** (390 TX + 391 RX) | **0 drops**, **3.29M IPv4 frags** |
| **WireGuard over `evasion` [TLS/443, MTU 1280]** | **1.39 ms / 0%** | **658.3 / 668.7 Mbps** | **692.8 Mbps** | **802.8 Mbps** (391 TX + 412 RX) | **0 drops**, 0 frags (2.04M pkts) |

### Observations & Production Tuning

1. **~82% of Direct WireGuard Throughput with ~0.4–0.6 ms Added Latency**: Even with userspace `wireguard-go` in the test VM, `evasion` sustained **836.8 Mbps full-duplex** with byte-for-byte delivery (`client bytes_out == server bytes_in`, zero `evasion` drops). On bare-metal/VM hosts with in-kernel WireGuard (`wireguard.ko`), ceiling throughput approaches `evasion`'s ~900–940+ Mbps single-core raw socket rate.
2. **Avoid Double Encryption**: When carrying already-encrypted protocols such as WireGuard, TLS, or SSH, keep `policy[].encryption.enabled: false` (the default) for maximum throughput and minimal latency. Enable `policy[].encryption` for unencrypted protocols (such as plain SOCKS5 or HTTP).
3. **Zero-Fragmentation MTU Sizing**: Set the WireGuard interface MTU to **`1280`** when `evasion` uses `fragment_size: 1400` so every outer packet fits inside a single Ethernet frame (`frags_sent = 0`).
4. **Heavy IPv4 Fragmentation Stability**: When MTU exceeds `fragment_size` (e.g., WireGuard `MTU 1420` over `GRE` with `fragment_size: 1400`), `evasion`'s MTU-aware IPv4 fragmenter and bounded reassembler sustained **781.4 Mbps bidirectional** across **3.29 million live IPv4 fragments** with **0 drops**.
