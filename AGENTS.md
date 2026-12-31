# AGENTS.md — Contributor & Agent Guide for `evasion`

`evasion` is a Linux L2 `AF_PACKET` raw-socket packet injection and tunneling daemon written in Rust (edition 2021, MSRV 1.82).

## Module Map

- `src/lib.rs` — library root exporting all core modules.
- `src/main.rs` — thin CLI entrypoint (`run`, `list-ifaces`, `gen-hid`, `gen-signature`, `check-config`, `status`, `reload`, `loglevel`, `fastpath-info`), signal handling, hot-reload watcher, and periodic `metrics::Reporter`.
- `src/config.rs` — JSON config parsing (including multi-protocol `incoming` lists), interface probing (`ioctl`), CIDR/source-pool logic, and validation.
- `src/server.rs` / `src/client.rs` — level-triggered epoll loops, dual-NIC `incoming`/`outgoing` socket pairs, `recvmmsg` batching, and bidirectional UDP/TCP/both port forwarding.
- `src/tunnel.rs` — shared tunnel wire header, 9-protocol L3-routable outer encapsulation/decapsulation (`udp`/`tcp`/`icmp`/`gre`/`ipip`/`esp`/`tls`/`quic`/`dns`), bounded IPv4 fragment reassembly, non-blocking socket helpers, and ordered reliable TCP stream state.
- `src/probe.rs` — active white-IP probing (`--probe` + `--signature`), CIDR/IP/range file parsing, RFC 2104 HMAC-SHA256 probe authentication, low-bandwidth background backup IP discovery, and directional failover.
- `src/crypto.rs` — optional lightweight cipher suites (`chacha20-poly1305`, `aes-128-gcm`, `ascon-128a`, `chacha20`), automatic X25519 key negotiation, 64-packet sliding anti-replay window, and periodic rekeying.
- `src/raw_socket.rs` — `AF_PACKET` / `SOCK_RAW` wrapper, `PACKET_IGNORE_OUTGOING` + `sll_pkttype` self-echo filtering, BPF EtherType filter, and reusable `RxBatch`/`TxBatch`.
- `src/epoll.rs` — RAII `OwnedFd` wrapper around Linux `epoll(7)`.
- `src/packet.rs` — Ethernet/IPv4/TCP/UDP/ICMP/GRE/IPIP/ESP/TLS/QUIC/DNS builders & parsers, RFC 1071/768 checksums, configurable header options, and MTU-aware IPv4 fragmentation.
- `src/pool.rs` — lock-free fixed-size slab buffer pool backed by `crossbeam_channel::bounded`.
- `src/rcu.rs` — zero-`unsafe` `RwLock<Arc<T>>` + monotonic generation epoch for hot config reload.
- `src/logger.rs` — async ring-buffer structured logger (`text`/`json`), `0o600` + `O_NOFOLLOW` file rotation, and clean `LogMsg::Shutdown` termination.
- `src/api.rs` — embedded non-blocking HTTP/1.1 management API with dynamic RCU Bearer token rotation, `Content-Length` framing, and idle-connection eviction.
- `src/metrics.rs` — atomic counters, monotonic uptime, Prometheus/JSON snapshots, and periodic `Reporter`.
- `src/rng.rs` — thread-local `xorshift64*` PRNG for non-cryptographic packet fields.
- `src/fastpath.rs` — compile-time `xdp` feature stub.
- `src/error.rs` — crate `Error` enum preserving `std::io::Error` / `errno`.
- `tests/integration.rs` — rootless integration test suite.

## Verification Commands

Run from the repository root:

```bash
cargo fmt --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo test --locked --features xdp
```

## Privilege Boundaries & Safety Invariants

- All unit and integration tests in `cargo test --locked` run **rootless** (loopback `127.0.0.1:0` and `lo` interface probing only). Tests requiring `CAP_NET_RAW` are marked `#[ignore]`.
- Cross-compilation targets include `x86_64` and `aarch64` for both `gnu` and `musl`:
  - Always zero-initialize C structs (`libc::mmsghdr`, `libc::iovec`, `libc::sockaddr_ll`, `libc::ifreq`) via `std::mem::zeroed()`.
  - Use `libc::c_char` (not `i8`) for `ifr_name` / C string pointers (`aarch64` uses unsigned `char`).
- Never suppress warnings crate-wide; use targeted item-level `#[allow(dead_code)]` with a short comment only on intentionally retained building blocks.

## Release Checklist

1. Bump `version` in `Cargo.toml` and regenerate `Cargo.lock` (CI enforces `Cargo.toml` version == `inputs.version`).
2. Verify `cargo fmt --check`, `clippy`, and `cargo test --locked` (default + `--features xdp`).
3. Dispatch `.github/workflows/ci.yml` with the matching semver `version` input.
