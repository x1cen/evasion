//! Active white-IP probing, signature-authenticated control channel, background
//! backup IP discovery, and seamless directional failover (`--probe` + `--signature`).
//!
//! # Protocol Flow
//! 1. **Client Discovery (`ProbeReq`, C→S):** Client samples candidate source IPs
//!    from its `--probe` list using a fair multi-block coprime-stride cursor and
//!    sends HMAC-SHA256-authenticated probes encapsulated with the peer's
//!    configured `outgoing` protocol.
//! 2. **Server Reply (`ProbeResp`, S→C):** Server remains silent until a valid,
//!    signature-verified, policy- and encryption-compatible `ProbeReq` arrives
//!    for a configured peer. Server records the observed client source IP as a
//!    C→S white IP and responds using candidate source IPs from its own `--probe`
//!    list, telling the client which of its IPs succeeded (`observed_peer_ip`).
//! 3. **Client Confirm (`ProbeAck`, C→S):** Client receives `ProbeResp`, learns
//!    its own C→S white IP (`observed_peer_ip`) and the server's S→C white IP
//!    (outer IPv4 `src_ip`), locks onto the active pair, and immediately confirms
//!    the server's white IP back to the server using its verified C→S white IP.
//! 4. **Steady-State Backups & Smart Failover (`ProbeCtrl`):** While data flows
//!    uninterrupted over the active white IP pair, both sides gently discover up
//!    to `MAX_BACKUP_IPS` backup white IPs (~1 tiny packet/sec, dropping to 0
//!    once full). Passive data-driven liveness avoids unnecessary keepalives;
//!    one-way blockage triggers `FLAG_PEER_SUSPECT` so the affected sender
//!    switches to a verified backup in 1 RTT.

use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::config::{Cidr, Config, FirewallRule, Mode, HID_LEN};
use crate::crypto::{fill_os_random, CipherSuite};
use crate::error::{Error, Result};
use crate::metrics;
use crate::rng::random_u32;
use crate::tunnel::{MsgType, TunnelHeader};

// ---- Constants ----

pub const PROBE_WIRE_VERSION: u8 = 1;
pub const MAX_BACKUP_IPS: usize = 4;
pub const PROBE_MAC_LEN: usize = 16;
const PROBE_FIXED_BODY_LEN: usize = 25; // version(1)+flags(1)+enc(1)+mask(1)+nonce(8)+obs(4)+self(4)+susp(4)+bcnt(1)
const MAX_PROBE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PROBE_BLOCKS: usize = 131_072;
const MAX_RAW_PROBE_ENTRIES: usize = 524_288;
const MAX_COOLDOWN_ENTRIES: usize = 1024;
const MAX_IN_FLIGHT: usize = 64;

// Probe payload flags
pub const FLAG_BACKUP: u8 = 0x01;
pub const FLAG_SWITCH: u8 = 0x02;
pub const FLAG_PEER_SUSPECT: u8 = 0x04;
pub const FLAG_NEED_REPLY: u8 = 0x08;
pub const FLAG_ESTABLISHED: u8 = 0x10;

// Timing & pacing:
// - Fast initial discovery (~20 pkts/s = ~1.5 KB/s)
// - Ultra-low-bandwidth backup discovery (<=1 pkt/s = ~70 B/s, 0 once full)
// - Passive data-driven liveness (0 keepalives while data flows)
// - Failover completes under the 3.0s TCP retransmit timeout so active TCP
//   streams survive mid-transfer directional IP blockage without disconnecting.
pub const DISCOVERY_PROBE_INTERVAL: Duration = Duration::from_millis(50);
pub const BACKUP_PROBE_INTERVAL: Duration = Duration::from_millis(1000);
pub const KEEPALIVE_IDLE_THRESHOLD: Duration = Duration::from_millis(1000);
pub const KEEPALIVE_TX_INTERVAL: Duration = Duration::from_millis(500);
pub const PEER_SUSPECT_AFTER: Duration = Duration::from_millis(1500);
pub const SELF_FAILOVER_AFTER: Duration = Duration::from_millis(2200);
pub const BACKUP_VERIFY_INTERVAL: Duration = Duration::from_secs(30);
pub const BACKUP_STALE_AFTER: Duration = Duration::from_secs(90);
pub const FAILED_IP_COOLDOWN: Duration = Duration::from_secs(15);
const IN_FLIGHT_TTL: Duration = Duration::from_secs(5);
const REPROBE_UNCONFIRMED_INTERVAL: Duration = Duration::from_millis(1000);

// ---- RFC 2104 HMAC-SHA256 ----

/// Zero-allocation streaming RFC 2104 HMAC-SHA256 over multiple slices.
fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Standard RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

// ---- Signature ----

/// Cryptographically derived 32-byte key from the user's `--signature` secret.
/// The raw secret string is never stored or transmitted on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct ProbeSignature {
    key: [u8; 32],
}

impl fmt::Debug for ProbeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeSignature(<redacted>)")
    }
}

impl ProbeSignature {
    /// Derive a 32-byte authentication key from a non-empty `--signature` string.
    pub fn from_secret(secret: &str) -> Result<Self> {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            return Err(Error::Config(
                "probe signature must not be empty (generate one with: evasion gen-signature)"
                    .into(),
            ));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Error::Config(
                "probe signature must not contain whitespace or control characters".into(),
            ));
        }
        let mut h = Sha256::new();
        h.update(b"evasion-probe-sig-v1:");
        h.update(trimmed.as_bytes());
        Ok(Self {
            key: h.finalize().into(),
        })
    }

    /// Compute the 16-byte truncated HMAC-SHA256 tag over a probe header + body
    /// without heap allocation.
    pub fn compute_tag(&self, hdr_aad: &[u8; 26], body_without_mac: &[u8]) -> [u8; PROBE_MAC_LEN] {
        let full = hmac_sha256_parts(
            &self.key,
            &[b"evasion-probe-mac-v1", hdr_aad, body_without_mac],
        );
        let mut tag = [0u8; PROBE_MAC_LEN];
        tag.copy_from_slice(&full[..PROBE_MAC_LEN]);
        tag
    }

    pub fn verify_tag(
        &self,
        hdr_aad: &[u8; 26],
        body_without_mac: &[u8],
        tag: &[u8; PROBE_MAC_LEN],
    ) -> bool {
        let expected = self.compute_tag(hdr_aad, body_without_mac);
        constant_time_eq_16(&expected, tag)
    }
}

/// Generate a cryptographically random lowercase hex signature (`num_bytes * 2` chars).
pub fn generate_signature_hex(num_bytes: usize) -> std::io::Result<String> {
    let mut raw = vec![0u8; num_bytes];
    fill_os_random(&mut raw)?;
    let mut out = String::with_capacity(num_bytes * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

// ---- Probe IP Pool ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeBlock {
    cidr: Cidr,
    stride: u32,
}

/// Parsed, normalized, memory-compact pool of candidate probe IPv4 addresses/CIDRs.
#[derive(Debug, Clone)]
pub struct ProbePool {
    blocks: Vec<ProbeBlock>,
    total_hosts: u64,
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Pick a stride coprime to `n` near the golden ratio so probing spreads
/// evenly across a CIDR block while visiting every host exactly once.
fn compute_coprime_stride(n: u32) -> u32 {
    if n <= 2 {
        return 1;
    }
    let n64 = n as u64;
    let mut cand = ((n64 * 618_033_989) / 1_000_000_000).max(1) | 1;
    if cand >= n64 {
        cand = 1;
    }
    while gcd_u64(cand, n64) != 1 {
        cand += 1;
        if cand >= n64 {
            cand = 1;
        }
    }
    cand as u32
}

fn is_disallowed_probe_ip(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast()
}

/// Parse a single probe token: IPv4 (`1.2.3.4`), CIDR (`1.2.3.0/24`),
/// full IPv4 range (`1.2.3.10-1.2.3.50`), or last-octet shorthand (`1.2.3.10-50`).
fn parse_probe_token(token: &str) -> std::result::Result<Cidr, String> {
    if let Some((ip_str, pf_str)) = token.split_once('/') {
        let prefix: u32 = pf_str
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in '{}'", token))?;
        if prefix == 0 || prefix > 32 {
            return Err(format!(
                "invalid CIDR prefix /{} in '{}' (must be /1..=/32; 0.0.0.0/0 is not allowed in probe lists)",
                prefix, token
            ));
        }
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv4 address in '{}'", token))?;
        if ip.is_multicast() {
            return Err(format!(
                "multicast CIDR '{}' is not valid for probing",
                token
            ));
        }
        let base = u32::from(ip);
        let mask: u32 = !0u32 << (32 - prefix);
        let network = base & mask;
        let broadcast = network | !mask;
        let cidr = if prefix == 32 {
            if is_disallowed_probe_ip(ip) {
                return Err(format!(
                    "IPv4 '{}' is unspecified/broadcast/multicast",
                    token
                ));
            }
            Cidr {
                first_ip: base,
                last_ip: base,
                host_count: 1,
            }
        } else if prefix == 31 {
            if is_disallowed_probe_ip(Ipv4Addr::from(network))
                || is_disallowed_probe_ip(Ipv4Addr::from(broadcast))
            {
                return Err(format!(
                    "/31 CIDR '{}' contains unspecified/broadcast/multicast address",
                    token
                ));
            }
            Cidr {
                first_ip: network,
                last_ip: broadcast,
                host_count: 2,
            }
        } else {
            let first = network.saturating_add(1);
            let last = broadcast.saturating_sub(1);
            if first == 0 || last < first {
                return Err(format!(
                    "CIDR '{}' contains no usable host addresses",
                    token
                ));
            }
            Cidr {
                first_ip: first,
                last_ip: last,
                host_count: (last - first).saturating_add(1),
            }
        };
        return Ok(cidr);
    }

    if let Some((start_str, end_str)) = token.split_once('-') {
        let start_ip: Ipv4Addr = start_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid start IPv4 in range '{}'", token))?;
        let end_ip: Ipv4Addr = if let Ok(full) = end_str.trim().parse::<Ipv4Addr>() {
            full
        } else if let Ok(last_octet) = end_str.trim().parse::<u8>() {
            let octs = start_ip.octets();
            Ipv4Addr::new(octs[0], octs[1], octs[2], last_octet)
        } else {
            return Err(format!("invalid end IPv4 in range '{}'", token));
        };
        if is_disallowed_probe_ip(start_ip) || is_disallowed_probe_ip(end_ip) {
            return Err(format!(
                "IPv4 range '{}' contains unspecified/broadcast/multicast address",
                token
            ));
        }
        let first = u32::from(start_ip);
        let last = u32::from(end_ip);
        if first > last {
            return Err(format!(
                "IPv4 range '{}' has start > end ({} > {})",
                token, start_ip, end_ip
            ));
        }
        let count_u64 = (last as u64) - (first as u64) + 1;
        if count_u64 > u32::MAX as u64 {
            return Err(format!("IPv4 range '{}' is too large", token));
        }
        return Ok(Cidr {
            first_ip: first,
            last_ip: last,
            host_count: count_u64 as u32,
        });
    }

    let ip: Ipv4Addr = token
        .parse()
        .map_err(|_| format!("invalid IPv4/CIDR/range '{}'", token))?;
    if is_disallowed_probe_ip(ip) {
        return Err(format!(
            "IPv4 '{}' is unspecified/broadcast/multicast",
            token
        ));
    }
    let val = u32::from(ip);
    Ok(Cidr {
        first_ip: val,
        last_ip: val,
        host_count: 1,
    })
}

impl ProbePool {
    /// Load and parse a probe IP list `.txt` file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|e| {
            Error::Config(format!(
                "cannot stat probe file '{}': {}",
                path.display(),
                e
            ))
        })?;
        if !meta.is_file() {
            return Err(Error::Config(format!(
                "probe path '{}' is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_PROBE_FILE_BYTES {
            return Err(Error::Config(format!(
                "probe file '{}' exceeds 32 MiB size limit",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!(
                "cannot read probe file '{}': {}",
                path.display(),
                e
            ))
        })?;
        Self::parse_str(&text, &path.display().to_string())
    }

    /// Parse probe IPs/CIDRs/ranges from text (supports multiple entries per line,
    /// whitespace/comma/semicolon delimiters, and `#` or `//` comments).
    pub fn parse_str(text: &str, source: &str) -> Result<Self> {
        let mut raw: Vec<Cidr> = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            // Strip inline `#` or `//` comments
            let without_hash = line.split('#').next().unwrap_or("");
            let cleaned = without_hash.split("//").next().unwrap_or("").trim();
            if cleaned.is_empty() {
                continue;
            }
            for tok in cleaned.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                let tok = tok.trim();
                if tok.is_empty() {
                    continue;
                }
                let cidr = parse_probe_token(tok).map_err(|msg| {
                    Error::Config(format!("probe file '{}' line {}: {}", source, line_no, msg))
                })?;
                raw.push(cidr);
                if raw.len() > MAX_RAW_PROBE_ENTRIES {
                    return Err(Error::Config(format!(
                        "probe file '{}' exceeds maximum entry limit ({})",
                        source, MAX_RAW_PROBE_ENTRIES
                    )));
                }
            }
        }

        if raw.is_empty() {
            return Err(Error::Config(format!(
                "probe file '{}' contains no valid IPv4 addresses or CIDRs",
                source
            )));
        }

        // Sort & merge overlapping ranges (keeping disjoint blocks separate so
        // round-robin-across-blocks gives every entry immediate fair exposure).
        raw.sort_unstable_by_key(|c| (c.first_ip, c.last_ip));
        let mut merged: Vec<Cidr> = Vec::with_capacity(raw.len());
        for cur in raw {
            if let Some(last) = merged.last_mut() {
                if cur.first_ip <= last.last_ip {
                    if cur.last_ip > last.last_ip {
                        last.last_ip = cur.last_ip;
                    }
                    let span = (last.last_ip as u64) - (last.first_ip as u64) + 1;
                    last.host_count = span.min(u32::MAX as u64) as u32;
                    continue;
                }
            }
            merged.push(cur);
        }

        if merged.len() > MAX_PROBE_BLOCKS {
            return Err(Error::Config(format!(
                "probe file '{}' has {} distinct IP blocks (maximum is {})",
                source,
                merged.len(),
                MAX_PROBE_BLOCKS
            )));
        }

        let mut total_hosts = 0u64;
        let blocks: Vec<ProbeBlock> = merged
            .into_iter()
            .map(|cidr| {
                total_hosts = total_hosts.saturating_add(cidr.host_count as u64);
                let stride = compute_coprime_stride(cidr.host_count);
                ProbeBlock { cidr, stride }
            })
            .collect();

        Ok(Self {
            blocks,
            total_hosts,
        })
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn total_hosts(&self) -> u64 {
        self.total_hosts
    }

    /// O(log B) check whether `ip_host` is contained in this probe pool.
    /// Ensures a peer cannot coerce us into spoofing an IP outside our own `--probe` list.
    pub fn contains(&self, ip_host: u32) -> bool {
        let pos = self.blocks.partition_point(|b| b.cidr.first_ip <= ip_host);
        if pos == 0 {
            return false;
        }
        let b = &self.blocks[pos - 1];
        ip_host >= b.cidr.first_ip && ip_host <= b.cidr.last_ip
    }

    fn sample_block(&self, block_idx: usize, round: u64, seed: u32) -> u32 {
        let b = &self.blocks[block_idx];
        let n = b.cidr.host_count as u128;
        if n <= 1 {
            return b.cidr.first_ip;
        }
        let step = b.stride as u128;
        let start = (seed as u128) % n;
        let off = (start + ((round as u128) % n) * step) % n;
        b.cidr.first_ip.wrapping_add(off as u32)
    }
}

/// Runtime probe configuration attached to `Config` when `--probe` is enabled.
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub file_path: String,
    pub pool: Arc<ProbePool>,
    pub signature: ProbeSignature,
}

impl ProbeConfig {
    pub fn load(path: &Path, signature_secret: &str) -> Result<Self> {
        let signature = ProbeSignature::from_secret(signature_secret)?;
        let pool = Arc::new(ProbePool::from_file(path)?);
        Ok(Self {
            file_path: path.to_string_lossy().into_owned(),
            pool,
            signature,
        })
    }
}

// ---- Wire Control Message ----

/// Compact signature-authenticated probe control message carried inside a
/// `TunnelHeader` with `MsgType::{ProbeReq, ProbeResp, ProbeAck, ProbeCtrl}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeMessage {
    pub version: u8,
    pub flags: u8,
    pub enc_enabled: bool,
    pub cipher_mask: u8,
    pub nonce: u64,
    /// Peer source IPv4 (host order) that the sender observed arriving cleanly.
    pub observed_peer_ip: u32,
    /// Sender's active outgoing IPv4 (host order), or `0` while discovering.
    pub self_active_ip: u32,
    /// Peer outgoing IPv4 (host order) suspected blocked when `FLAG_PEER_SUSPECT` is set.
    pub suspect_peer_ip: u32,
    /// Up to `MAX_BACKUP_IPS` verified backup source IPv4s observed from the peer.
    pub backup_ips: Vec<u32>,
}

impl ProbeMessage {
    pub fn encode_signed(&self, hdr: &TunnelHeader, sig: &ProbeSignature) -> Vec<u8> {
        let backup_count = self.backup_ips.len().min(MAX_BACKUP_IPS);
        let body_len = PROBE_FIXED_BODY_LEN + backup_count * 4;
        let mut out = Vec::with_capacity(body_len + PROBE_MAC_LEN);

        out.push(self.version);
        out.push(self.flags);
        out.push(u8::from(self.enc_enabled));
        out.push(self.cipher_mask);
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.observed_peer_ip.to_be_bytes());
        out.extend_from_slice(&self.self_active_ip.to_be_bytes());
        out.extend_from_slice(&self.suspect_peer_ip.to_be_bytes());
        out.push(backup_count as u8);
        for &ip in self.backup_ips.iter().take(backup_count) {
            out.extend_from_slice(&ip.to_be_bytes());
        }

        let tag = sig.compute_tag(&hdr.aad_bytes(), &out);
        out.extend_from_slice(&tag);
        out
    }

    pub fn decode_verified(
        payload: &[u8],
        hdr: &TunnelHeader,
        sig: &ProbeSignature,
    ) -> Option<Self> {
        if payload.len() < PROBE_FIXED_BODY_LEN + PROBE_MAC_LEN {
            return None;
        }
        let version = payload[0];
        if version != PROBE_WIRE_VERSION {
            return None;
        }
        let backup_count = payload[24] as usize;
        if backup_count > MAX_BACKUP_IPS {
            return None;
        }
        let body_len = PROBE_FIXED_BODY_LEN + backup_count * 4;
        if payload.len() != body_len + PROBE_MAC_LEN {
            return None;
        }

        let body = &payload[..body_len];
        let tag: [u8; PROBE_MAC_LEN] = payload[body_len..].try_into().ok()?;
        if !sig.verify_tag(&hdr.aad_bytes(), body, &tag) {
            return None;
        }

        let flags = payload[1];
        let enc_enabled = (payload[2] & 0x01) != 0;
        let cipher_mask = payload[3];
        let nonce = u64::from_be_bytes(payload[4..12].try_into().ok()?);
        let observed_peer_ip = u32::from_be_bytes(payload[12..16].try_into().ok()?);
        let self_active_ip = u32::from_be_bytes(payload[16..20].try_into().ok()?);
        let suspect_peer_ip = u32::from_be_bytes(payload[20..24].try_into().ok()?);

        let mut backup_ips = Vec::with_capacity(backup_count);
        for i in 0..backup_count {
            let off = PROBE_FIXED_BODY_LEN + i * 4;
            let ip = u32::from_be_bytes(payload[off..off + 4].try_into().ok()?);
            if ip != 0 {
                backup_ips.push(ip);
            }
        }

        Some(Self {
            version,
            flags,
            enc_enabled,
            cipher_mask,
            nonce,
            observed_peer_ip,
            self_active_ip,
            suspect_peer_ip,
            backup_ips,
        })
    }
}

/// Encode a peer's encryption policy as `(enabled, cipher_bitmask)` for compatibility checks.
pub fn policy_encryption_compat(policy: Option<&FirewallRule>) -> (bool, u8) {
    let Some(rule) = policy else {
        return (false, 0);
    };
    if !rule.encryption.enabled {
        return (false, 0);
    }
    let mut mask = 0u8;
    for &c in &rule.encryption.ciphers {
        let bit = c as u8;
        if (1..=7).contains(&bit) {
            mask |= 1u8 << bit;
        }
    }
    (true, mask)
}

/// Check whether local and remote encryption configs can interoperate.
pub fn is_encryption_compatible(
    local_enabled: bool,
    local_mask: u8,
    remote_enabled: bool,
    remote_mask: u8,
) -> bool {
    if local_enabled != remote_enabled {
        return false;
    }
    if !local_enabled {
        return true;
    }
    (local_mask & remote_mask) != 0
}

// ---- Per-Peer Probe State Machine ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbePhase {
    /// Server-side initial state: passive until a verified client `ProbeReq` arrives.
    Idle,
    /// Actively pacing candidate IPs from `--probe` list to establish a white IP.
    Discovering,
    /// Active white IP pair established; tunnel data flows at full line rate while
    /// lightweight background probing fills up to `MAX_BACKUP_IPS` backups.
    Established,
}

#[derive(Debug, Clone, Copy)]
pub struct VerifiedIp {
    pub ip: u32,
    pub last_confirmed: Instant,
    pub rtt_us: u32,
}

#[derive(Debug, Clone, Copy)]
struct InFlightProbe {
    candidate_ip: u32,
    sent_at: Instant,
}

#[derive(Debug, Clone)]
struct ProbeCursor {
    block_idx: usize,
    round: u64,
    seed: u32,
}

impl ProbeCursor {
    fn new() -> Self {
        Self {
            block_idx: 0,
            round: 0,
            seed: random_u32(),
        }
    }
}

/// Outbound probe control packet produced by `ProbeManager` for the dataplane to transmit.
#[derive(Debug, Clone)]
pub struct ProbeTxAction {
    pub hid: [u8; HID_LEN],
    pub msg_type: MsgType,
    pub src_ip: u32,
    pub payload: Vec<u8>,
}

/// Result of handling an inbound probe packet.
#[derive(Debug, Default)]
pub struct ProbeRxOutcome {
    pub actions: Vec<ProbeTxAction>,
    /// Set to `true` when this packet transitioned the peer into `Established`
    /// (signaling client to flush pending packets & initiate X25519 handshake).
    pub newly_established: bool,
}

#[derive(Debug, Clone)]
pub struct PeerProbeSnapshot {
    pub phase: ProbePhase,
    pub self_active_ip: Option<u32>,
    pub self_backups: Vec<u32>,
    pub peer_active_ip: Option<u32>,
    pub peer_backups: Vec<u32>,
    pub failover_count: u64,
}

struct PeerProbeState {
    phase: ProbePhase,
    /// Our confirmed active outgoing white IP.
    self_active_ip: Option<u32>,
    /// Our confirmed backup outgoing white IPs (best / lowest-RTT first).
    self_backups: Vec<VerifiedIp>,
    /// Peer's active source IP observed reaching us.
    peer_active_ip: Option<u32>,
    /// Peer's backup source IPs observed reaching us.
    peer_backups: Vec<VerifiedIp>,
    cursor: ProbeCursor,
    failed_cooldown: HashMap<u32, Instant>,
    in_flight: HashMap<u64, InFlightProbe>,
    last_probe_tx: Option<Instant>,
    last_rx: Option<Instant>,
    last_keepalive_tx: Option<Instant>,
    last_backup_verify: Option<Instant>,
    /// On server: when a client re-discovering `ProbeReq` arrived without yet getting `ProbeAck`.
    reprobe_since: Option<Instant>,
    peer_suspect_sent: bool,
    failover_count: u64,
}

impl PeerProbeState {
    fn new(mode: Mode) -> Self {
        let phase = match mode {
            Mode::Client => ProbePhase::Discovering,
            Mode::Server => ProbePhase::Idle,
        };
        Self {
            phase,
            self_active_ip: None,
            self_backups: Vec::new(),
            peer_active_ip: None,
            peer_backups: Vec::new(),
            cursor: ProbeCursor::new(),
            failed_cooldown: HashMap::new(),
            in_flight: HashMap::new(),
            last_probe_tx: None,
            last_rx: None,
            last_keepalive_tx: None,
            last_backup_verify: None,
            reprobe_since: None,
            peer_suspect_sent: false,
            failover_count: 0,
        }
    }

    fn snapshot(&self) -> PeerProbeSnapshot {
        PeerProbeSnapshot {
            phase: self.phase,
            self_active_ip: self.self_active_ip,
            self_backups: self.self_backups.iter().map(|b| b.ip).collect(),
            peer_active_ip: self.peer_active_ip,
            peer_backups: self.peer_backups.iter().map(|b| b.ip).collect(),
            failover_count: self.failover_count,
        }
    }

    fn is_known_self_ip(&self, ip: u32) -> bool {
        self.self_active_ip == Some(ip) || self.self_backups.iter().any(|b| b.ip == ip)
    }

    fn mark_cooldown(&mut self, ip: u32, now: Instant) {
        if ip == 0 {
            return;
        }
        if self.failed_cooldown.len() >= MAX_COOLDOWN_ENTRIES {
            self.failed_cooldown
                .retain(|_, t| now.saturating_duration_since(*t) < FAILED_IP_COOLDOWN);
            if self.failed_cooldown.len() >= MAX_COOLDOWN_ENTRIES {
                if let Some(oldest) = self
                    .failed_cooldown
                    .iter()
                    .min_by_key(|(_, t)| *t)
                    .map(|(&k, _)| k)
                {
                    self.failed_cooldown.remove(&oldest);
                }
            }
        }
        self.failed_cooldown.insert(ip, now);
    }

    fn is_in_cooldown(&self, ip: u32, now: Instant) -> bool {
        self.failed_cooldown
            .get(&ip)
            .is_some_and(|t| now.saturating_duration_since(*t) < FAILED_IP_COOLDOWN)
    }

    fn record_in_flight(&mut self, nonce: u64, ip: u32, now: Instant) {
        if self.in_flight.len() >= MAX_IN_FLIGHT {
            self.expire_in_flight(now);
            if self.in_flight.len() >= MAX_IN_FLIGHT {
                if let Some(oldest) = self
                    .in_flight
                    .iter()
                    .min_by_key(|(_, p)| p.sent_at)
                    .map(|(&k, _)| k)
                {
                    if let Some(evicted) = self.in_flight.remove(&oldest) {
                        if !self.is_known_self_ip(evicted.candidate_ip) {
                            self.mark_cooldown(evicted.candidate_ip, now);
                        }
                    }
                }
            }
        }
        self.in_flight.insert(
            nonce,
            InFlightProbe {
                candidate_ip: ip,
                sent_at: now,
            },
        );
    }

    fn expire_in_flight(&mut self, now: Instant) {
        let mut timed_out = Vec::new();
        self.in_flight.retain(|_, p| {
            let keep = now.saturating_duration_since(p.sent_at) < IN_FLIGHT_TTL;
            if !keep {
                timed_out.push(p.candidate_ip);
            }
            keep
        });
        for ip in timed_out {
            if !self.is_known_self_ip(ip) {
                self.mark_cooldown(ip, now);
            }
        }
    }

    /// Pick the next candidate IP from `pool`, fairly interleaving across CIDR blocks
    /// and avoiding active, backup, and cooldown IPs when alternatives exist.
    fn next_candidate(&mut self, pool: &ProbePool, now: Instant) -> Option<u32> {
        let block_count = pool.block_count();
        if block_count == 0 {
            return None;
        }
        let max_tries = (block_count * 4).clamp(8, 256);
        let mut fallback_cooldown: Option<u32> = None;

        for _ in 0..max_tries {
            let b_idx = self.cursor.block_idx % block_count;
            let round = self.cursor.round;
            self.cursor.block_idx += 1;
            if self.cursor.block_idx >= block_count {
                self.cursor.block_idx = 0;
                self.cursor.round = self.cursor.round.wrapping_add(1);
            }

            let ip = pool.sample_block(b_idx, round, self.cursor.seed);
            if ip == 0 || self.is_known_self_ip(ip) {
                continue;
            }
            if !self.is_in_cooldown(ip, now) {
                return Some(ip);
            }
            if fallback_cooldown.is_none() {
                fallback_cooldown = Some(ip);
            }
        }

        // If all non-active IPs are currently in cooldown (e.g. a small probe file),
        // retry the first candidate instead of stalling indefinitely.
        fallback_cooldown
    }

    fn record_peer_ip(&mut self, ip: u32, promote_active: bool, now: Instant) {
        if ip == 0 {
            return;
        }
        if self.peer_active_ip.is_none() || promote_active {
            if let Some(prev) = self.peer_active_ip {
                if prev != ip {
                    self.upsert_peer_backup(prev, now);
                }
            }
            self.peer_backups.retain(|b| b.ip != ip);
            self.peer_active_ip = Some(ip);
        } else if self.peer_active_ip != Some(ip) {
            self.upsert_peer_backup(ip, now);
        }
    }

    fn upsert_peer_backup(&mut self, ip: u32, now: Instant) {
        if ip == 0 || self.peer_active_ip == Some(ip) {
            return;
        }
        if let Some(entry) = self.peer_backups.iter_mut().find(|b| b.ip == ip) {
            entry.last_confirmed = now;
            return;
        }
        if self.peer_backups.len() >= MAX_BACKUP_IPS {
            if let Some((idx, _)) = self
                .peer_backups
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| b.last_confirmed)
            {
                self.peer_backups.remove(idx);
            }
        }
        self.peer_backups.push(VerifiedIp {
            ip,
            last_confirmed: now,
            rtt_us: 0,
        });
    }

    /// Record a peer-confirmed self outgoing IP (either active or backup).
    /// Returns `true` if this newly added a backup or promoted a new active IP.
    fn record_self_confirmed(
        &mut self,
        ip: u32,
        rtt_us: u32,
        as_backup_only: bool,
        now: Instant,
    ) -> bool {
        if ip == 0 {
            return false;
        }
        self.failed_cooldown.remove(&ip);
        if self.self_active_ip.is_none() && !as_backup_only {
            self.self_backups.retain(|b| b.ip != ip);
            self.self_active_ip = Some(ip);
            return true;
        }
        if self.self_active_ip == Some(ip) {
            return false;
        }
        if let Some(entry) = self.self_backups.iter_mut().find(|b| b.ip == ip) {
            entry.last_confirmed = now;
            if rtt_us > 0 {
                entry.rtt_us = rtt_us;
            }
            return false;
        }
        if self.self_backups.len() >= MAX_BACKUP_IPS {
            // Evict stalest / slowest backup
            if let Some((idx, _)) = self
                .self_backups
                .iter()
                .enumerate()
                .max_by_key(|(_, b)| b.rtt_us)
            {
                self.self_backups.remove(idx);
            }
        }
        self.self_backups.push(VerifiedIp {
            ip,
            last_confirmed: now,
            rtt_us,
        });
        // Keep best (lowest RTT, then freshest) backup at index 0 for O(1) failover
        self.self_backups.sort_by(|a, b| {
            a.rtt_us
                .cmp(&b.rtt_us)
                .then(b.last_confirmed.cmp(&a.last_confirmed))
        });
        true
    }

    /// Fail over from the current active outgoing IP to the best verified backup.
    /// Returns `Some(new_ip)` if promoted from backup, or `None` if no backups remain
    /// (caller enters `Discovering` mode).
    fn failover_self_ip(&mut self, now: Instant) -> Option<u32> {
        if let Some(old) = self.self_active_ip.take() {
            self.mark_cooldown(old, now);
        }
        self.self_backups
            .retain(|b| now.saturating_duration_since(b.last_confirmed) < BACKUP_STALE_AFTER);
        self.failover_count = self.failover_count.saturating_add(1);
        self.peer_suspect_sent = false;
        metrics::global()
            .probe_failovers
            .fetch_add(1, Ordering::Relaxed);
        if !self.self_backups.is_empty() {
            let next = self.self_backups.remove(0);
            self.self_active_ip = Some(next.ip);
            Some(next.ip)
        } else {
            self.phase = ProbePhase::Discovering;
            None
        }
    }

    fn peer_backup_list(&self) -> Vec<u32> {
        self.peer_backups.iter().map(|b| b.ip).collect()
    }
}

/// Manages white-IP probing, control channel establishment, background backup
/// discovery, and automatic directional failover across all configured peers.
pub struct ProbeManager {
    mode: Mode,
    direction: u8,
    config: ProbeConfig,
    peers: HashMap<[u8; HID_LEN], PeerProbeState>,
}

fn random_nonce() -> u64 {
    let hi = random_u32() as u64;
    let lo = random_u32() as u64;
    let n = (hi << 32) | lo;
    if n == 0 {
        1
    } else {
        n
    }
}

impl ProbeManager {
    pub fn new(mode: Mode, direction: u8, config: ProbeConfig) -> Self {
        Self {
            mode,
            direction,
            config,
            peers: HashMap::new(),
        }
    }

    /// Update pool/signature cleanly across hot-reload without disrupting active white IPs
    /// that remain valid in the reloaded pool.
    pub fn update_config(&mut self, config: ProbeConfig) {
        self.config = config;
        for st in self.peers.values_mut() {
            if let Some(active) = st.self_active_ip {
                if !self.config.pool.contains(active) {
                    st.self_active_ip = None;
                    st.phase = match self.mode {
                        Mode::Client => ProbePhase::Discovering,
                        Mode::Server => ProbePhase::Idle,
                    };
                }
            }
            st.self_backups.retain(|b| self.config.pool.contains(b.ip));
        }
    }

    /// O(1) hot-path lookup: returns our active white outgoing IP for `hid` when established.
    #[inline]
    pub fn active_src_ip(&self, hid: &[u8; HID_LEN]) -> Option<u32> {
        self.peers
            .get(hid)
            .filter(|st| st.phase == ProbePhase::Established)
            .and_then(|st| st.self_active_ip)
    }

    /// Returns `true` when the peer's probe control channel is established.
    #[inline]
    pub fn is_established(&self, hid: &[u8; HID_LEN]) -> bool {
        self.peers
            .get(hid)
            .is_some_and(|st| st.phase == ProbePhase::Established && st.self_active_ip.is_some())
    }

    /// Snapshot per-peer probe status (for diagnostics, logging, and tests).
    pub fn peer_snapshot(&self, hid: &[u8; HID_LEN]) -> Option<PeerProbeSnapshot> {
        self.peers.get(hid).map(PeerProbeState::snapshot)
    }

    /// Passive zero-overhead liveness update called whenever ANY valid non-probe
    /// tunnel packet arrives from `hid` with outer IPv4 source `src_ip`.
    #[inline]
    pub fn on_data_rx(&mut self, hid: &[u8; HID_LEN], src_ip: u32, now: Instant) {
        if let Some(st) = self.peers.get_mut(hid) {
            st.last_rx = Some(now);
            st.peer_suspect_sent = false;
            if src_ip != 0 && st.peer_active_ip != Some(src_ip) {
                st.record_peer_ip(src_ip, true, now);
            }
        }
    }

    fn build_action(
        &self,
        hid: [u8; HID_LEN],
        msg_type: MsgType,
        src_ip: u32,
        msg: &ProbeMessage,
    ) -> ProbeTxAction {
        build_probe_action(
            self.direction,
            &self.config.signature,
            hid,
            msg_type,
            src_ip,
            msg,
        )
    }
}

fn build_probe_action(
    direction: u8,
    sig: &ProbeSignature,
    hid: [u8; HID_LEN],
    msg_type: MsgType,
    src_ip: u32,
    msg: &ProbeMessage,
) -> ProbeTxAction {
    let hdr = TunnelHeader {
        hid,
        redirect_ip: [0; 4],
        redirect_port: 0,
        direction,
        msg_type,
        crypto_suite: CipherSuite::None,
        session_id: 0,
        seq: 0,
        payload_len: 0,
    };
    let payload = msg.encode_signed(&hdr, sig);
    metrics::global().probe_tx.fetch_add(1, Ordering::Relaxed);
    ProbeTxAction {
        hid,
        msg_type,
        src_ip,
        payload,
    }
}

impl ProbeManager {
    /// Handle an incoming `ProbeReq` / `ProbeResp` / `ProbeAck` / `ProbeCtrl` frame
    /// that already passed `decode_wire_frame` (known peer HID + incoming policy).
    pub fn on_probe_rx(
        &mut self,
        peer_idx: usize,
        src_ip: u32,
        hdr: &TunnelHeader,
        wire_payload: &[u8],
        cfg: &Config,
        now: Instant,
    ) -> ProbeRxOutcome {
        let mut outcome = ProbeRxOutcome::default();

        let Some(peer) = cfg.peers.get(peer_idx) else {
            return outcome;
        };
        let policy = (peer.policy_index >= 0)
            .then(|| cfg.policy.get(peer.policy_index as usize))
            .flatten();

        // 1. Verify HMAC-SHA256 signature in constant time
        let Some(msg) = ProbeMessage::decode_verified(wire_payload, hdr, &self.config.signature)
        else {
            metrics::global()
                .probe_drop_sig
                .fetch_add(1, Ordering::Relaxed);
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            log_debug_rate!(
                1000,
                "probe: rejected packet with invalid signature for peer {}...",
                String::from_utf8_lossy(&hdr.hid[..4])
            );
            return outcome;
        };

        // 2. Verify encryption configuration compatibility
        let (local_enc, local_mask) = policy_encryption_compat(policy);
        if !is_encryption_compatible(local_enc, local_mask, msg.enc_enabled, msg.cipher_mask) {
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            log_warn!(
                "probe: peer {}... config incompatible (local enc={} mask=0x{:02x}, remote enc={} mask=0x{:02x})",
                String::from_utf8_lossy(&hdr.hid[..4]),
                local_enc,
                local_mask,
                msg.enc_enabled,
                msg.cipher_mask
            );
            return outcome;
        }

        metrics::global().probe_rx.fetch_add(1, Ordering::Relaxed);

        match self.mode {
            Mode::Server => self.handle_server_probe(
                &hdr.hid,
                hdr.msg_type,
                src_ip,
                &msg,
                local_enc,
                local_mask,
                now,
                &mut outcome,
            ),
            Mode::Client => self.handle_client_probe(
                &hdr.hid,
                hdr.msg_type,
                src_ip,
                &msg,
                local_enc,
                local_mask,
                now,
                &mut outcome,
            ),
        }

        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_server_probe(
        &mut self,
        hid: &[u8; HID_LEN],
        msg_type: MsgType,
        src_ip: u32,
        msg: &ProbeMessage,
        local_enc: bool,
        local_mask: u8,
        now: Instant,
        outcome: &mut ProbeRxOutcome,
    ) {
        let mode = self.mode;
        let pool = Arc::clone(&self.config.pool);
        let hid_short = String::from_utf8_lossy(&hid[..4]).into_owned();

        let st = self
            .peers
            .entry(*hid)
            .or_insert_with(|| PeerProbeState::new(mode));
        st.last_rx = Some(now);
        st.peer_suspect_sent = false;

        let is_backup = (msg.flags & FLAG_BACKUP) != 0;
        let is_switch = (msg.flags & FLAG_SWITCH) != 0;
        let peer_suspect = (msg.flags & FLAG_PEER_SUSPECT) != 0;
        let peer_established = (msg.flags & FLAG_ESTABLISHED) != 0;

        // Record observed client source IP
        let promote_peer =
            !is_backup && (st.peer_active_ip.is_none() || is_switch || !peer_established);
        let prev_peer_ip = st.peer_active_ip;
        st.record_peer_ip(src_ip, promote_peer, now);
        if is_switch && prev_peer_ip != Some(src_ip) {
            log_info!(
                "probe: server peer {}... switched client white IP to {}",
                hid_short,
                Ipv4Addr::from(src_ip)
            );
        }

        // Absorb any verified self IPs echoed back by client (only if in our own probe pool!)
        let rtt_us = st
            .in_flight
            .remove(&msg.nonce)
            .map(|p| {
                now.saturating_duration_since(p.sent_at)
                    .as_micros()
                    .min(u32::MAX as u128) as u32
            })
            .unwrap_or(0);

        let accept_self_confirmation =
            msg_type == MsgType::ProbeAck || st.phase == ProbePhase::Established;
        if accept_self_confirmation {
            if msg.observed_peer_ip != 0 && pool.contains(msg.observed_peer_ip) {
                let as_backup_only = is_backup && st.self_active_ip.is_some();
                let added =
                    st.record_self_confirmed(msg.observed_peer_ip, rtt_us, as_backup_only, now);
                if added && st.self_active_ip != Some(msg.observed_peer_ip) {
                    log_info!(
                        "probe: server peer {}... confirmed S2C backup white IP {} (backups={}/{})",
                        hid_short,
                        Ipv4Addr::from(msg.observed_peer_ip),
                        st.self_backups.len(),
                        MAX_BACKUP_IPS
                    );
                }
            }
            for &bip in &msg.backup_ips {
                if bip != 0 && pool.contains(bip) {
                    st.record_self_confirmed(bip, 0, true, now);
                }
            }
        }

        match msg_type {
            MsgType::ProbeReq => {
                // Handle client reporting our outgoing S2C IP appears blocked!
                if peer_suspect
                    && (msg.suspect_peer_ip == 0 || st.self_active_ip == Some(msg.suspect_peer_ip))
                {
                    if let Some(new_ip) = st.failover_self_ip(now) {
                        log_warn!(
                            "probe: server peer {}... S2C IP {} reported blocked; failed over to backup {}",
                            hid_short,
                            Ipv4Addr::from(msg.suspect_peer_ip),
                            Ipv4Addr::from(new_ip)
                        );
                        let resp = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_SWITCH | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: new_ip,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeResp,
                            new_ip,
                            &resp,
                        ));
                        return;
                    } else {
                        log_warn!(
                            "probe: server peer {}... S2C IP reported blocked and no backups left; re-probing",
                            hid_short
                        );
                    }
                }

                // If server already has an established S2C white IP:
                if st.phase == ProbePhase::Established {
                    if let Some(active_self) = st.self_active_ip {
                        // If client is restarting/re-discovering, remember when it started so
                        // server falls back to probing if client never confirms `active_self`.
                        if !peer_established && st.reprobe_since.is_none() {
                            st.reprobe_since = Some(now);
                        }
                        let mut resp_flags = FLAG_ESTABLISHED;
                        if is_backup {
                            resp_flags |= FLAG_BACKUP;
                        }
                        let resp = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: resp_flags,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeResp,
                            active_self,
                            &resp,
                        ));
                        return;
                    }
                }

                // Server is Idle or Discovering: start probing back immediately using our `--probe` list!
                if st.phase == ProbePhase::Idle {
                    st.phase = ProbePhase::Discovering;
                    log_info!(
                        "probe: server peer {}... discovered client C2S white IP {}; probing S2C candidates",
                        hid_short,
                        Ipv4Addr::from(src_ip)
                    );
                }

                // Pace immediate ProbeResp so rapid client ProbeReqs don't amplify traffic.
                // If an established client hinted its previously-working S2C IP (e.g. right
                // after a server restart) and it's in our pool, probe that hint first!
                let can_send_now = st
                    .last_probe_tx
                    .is_none_or(|t| now.saturating_duration_since(t) >= DISCOVERY_PROBE_INTERVAL);
                if can_send_now {
                    let hint_ip = (msg.observed_peer_ip != 0
                        && pool.contains(msg.observed_peer_ip)
                        && !st.is_in_cooldown(msg.observed_peer_ip, now)
                        && !st
                            .in_flight
                            .values()
                            .any(|p| p.candidate_ip == msg.observed_peer_ip))
                    .then_some(msg.observed_peer_ip);
                    if let Some(cand_ip) = hint_ip.or_else(|| st.next_candidate(&pool, now)) {
                        st.last_probe_tx = Some(now);
                        let nonce = random_nonce();
                        st.record_in_flight(nonce, cand_ip, now);
                        let resp = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_NEED_REPLY,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: cand_ip,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeResp,
                            cand_ip,
                            &resp,
                        ));
                    }
                }
            }
            MsgType::ProbeAck => {
                // Client confirmed our white IP!
                st.reprobe_since = None;
                let was_established = st.phase == ProbePhase::Established;
                if let Some(active_self) = st.self_active_ip {
                    st.phase = ProbePhase::Established;
                    if !was_established {
                        outcome.newly_established = true;
                        log_info!(
                            "probe: server peer {}... control link ESTABLISHED (S2C={}, C2S={}, rtt={:.1}ms)",
                            hid_short,
                            Ipv4Addr::from(active_self),
                            Ipv4Addr::from(st.peer_active_ip.unwrap_or(src_ip)),
                            rtt_us as f64 / 1000.0
                        );
                    }
                    // Send a compact confirmation when newly established or explicitly requested
                    if !was_established || (msg.flags & FLAG_NEED_REPLY) != 0 || is_switch {
                        let ctrl = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_ESTABLISHED,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeCtrl,
                            active_self,
                            &ctrl,
                        ));
                    }
                }
            }
            MsgType::ProbeCtrl => {
                // Handle peer suspect / keepalive / switch notifications
                if peer_suspect
                    && (msg.suspect_peer_ip == 0 || st.self_active_ip == Some(msg.suspect_peer_ip))
                {
                    if let Some(new_ip) = st.failover_self_ip(now) {
                        log_warn!(
                            "probe: server peer {}... S2C IP {} reported blocked; failed over to backup {}",
                            hid_short,
                            Ipv4Addr::from(msg.suspect_peer_ip),
                            Ipv4Addr::from(new_ip)
                        );
                        let resp = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_SWITCH | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: new_ip,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeResp,
                            new_ip,
                            &resp,
                        ));
                        return;
                    }
                }
                if st.phase == ProbePhase::Idle {
                    // Server likely restarted while client was still established; recover!
                    st.phase = ProbePhase::Discovering;
                    log_info!(
                        "probe: server peer {}... received ctrl from {} after restart; probing S2C",
                        hid_short,
                        Ipv4Addr::from(src_ip)
                    );
                } else if (msg.flags & FLAG_NEED_REPLY) != 0 {
                    if let Some(active_self) = st.self_active_ip {
                        let reply = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_ESTABLISHED,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeCtrl,
                            active_self,
                            &reply,
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_client_probe(
        &mut self,
        hid: &[u8; HID_LEN],
        msg_type: MsgType,
        src_ip: u32,
        msg: &ProbeMessage,
        local_enc: bool,
        local_mask: u8,
        now: Instant,
        outcome: &mut ProbeRxOutcome,
    ) {
        let mode = self.mode;
        let pool = Arc::clone(&self.config.pool);
        let hid_short = String::from_utf8_lossy(&hid[..4]).into_owned();

        let st = self
            .peers
            .entry(*hid)
            .or_insert_with(|| PeerProbeState::new(mode));
        st.last_rx = Some(now);
        st.peer_suspect_sent = false;

        let is_backup = (msg.flags & FLAG_BACKUP) != 0;
        let is_switch = (msg.flags & FLAG_SWITCH) != 0;
        let peer_suspect = (msg.flags & FLAG_PEER_SUSPECT) != 0;

        // 1. Record server's outer source IP (`src_ip`) as a confirmed S2C white IP!
        let promote_peer = !is_backup && (st.peer_active_ip.is_none() || is_switch);
        let prev_peer_ip = st.peer_active_ip;
        st.record_peer_ip(src_ip, promote_peer, now);
        if is_switch && prev_peer_ip != Some(src_ip) {
            log_info!(
                "probe: client peer {}... server switched S2C white IP to {}",
                hid_short,
                Ipv4Addr::from(src_ip)
            );
        }

        // 2. Absorb our own C2S white IP(s) observed by server (only if in our own probe pool!)
        let rtt_us = st
            .in_flight
            .remove(&msg.nonce)
            .map(|p| {
                now.saturating_duration_since(p.sent_at)
                    .as_micros()
                    .min(u32::MAX as u128) as u32
            })
            .unwrap_or(0);

        if msg.observed_peer_ip != 0 && pool.contains(msg.observed_peer_ip) {
            let as_backup_only = is_backup && st.self_active_ip.is_some();
            let added = st.record_self_confirmed(msg.observed_peer_ip, rtt_us, as_backup_only, now);
            if added && st.self_active_ip != Some(msg.observed_peer_ip) {
                log_info!(
                    "probe: client peer {}... confirmed C2S backup white IP {} (backups={}/{})",
                    hid_short,
                    Ipv4Addr::from(msg.observed_peer_ip),
                    st.self_backups.len(),
                    MAX_BACKUP_IPS
                );
            }
        }
        for &bip in &msg.backup_ips {
            if bip != 0 && pool.contains(bip) {
                st.record_self_confirmed(bip, 0, true, now);
            }
        }

        match msg_type {
            MsgType::ProbeResp => {
                let was_established = st.phase == ProbePhase::Established;
                if let Some(active_self) = st.self_active_ip {
                    st.phase = ProbePhase::Established;
                    if !was_established {
                        outcome.newly_established = true;
                        log_info!(
                            "probe: client peer {}... control link ESTABLISHED (C2S={}, S2C={}, rtt={:.1}ms)",
                            hid_short,
                            Ipv4Addr::from(active_self),
                            Ipv4Addr::from(st.peer_active_ip.unwrap_or(src_ip)),
                            rtt_us as f64 / 1000.0
                        );
                    }

                    // Reply with ProbeAck whenever:
                    // - newly established, or
                    // - server explicitly requested reply (initial discovery or backup test or switch), or
                    // - this was a server backup probe (so server learns `src_ip` is a valid S2C backup!).
                    let should_ack = !was_established
                        || (msg.flags & FLAG_NEED_REPLY) != 0
                        || is_switch
                        || (is_backup && st.peer_active_ip != Some(src_ip));

                    if should_ack {
                        let mut ack_flags = FLAG_ESTABLISHED;
                        if is_backup && st.peer_active_ip != Some(src_ip) {
                            ack_flags |= FLAG_BACKUP;
                        }
                        let ack = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: ack_flags,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeAck,
                            active_self,
                            &ack,
                        ));
                    }
                }
            }
            MsgType::ProbeCtrl => {
                // If server reports our C2S IP suspect, immediately fail over to a backup
                if peer_suspect
                    && (msg.suspect_peer_ip == 0 || st.self_active_ip == Some(msg.suspect_peer_ip))
                {
                    if let Some(new_ip) = st.failover_self_ip(now) {
                        log_warn!(
                            "probe: client peer {}... C2S IP {} reported blocked; failed over to backup {}",
                            hid_short,
                            Ipv4Addr::from(msg.suspect_peer_ip),
                            Ipv4Addr::from(new_ip)
                        );
                        let ack = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_SWITCH | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: new_ip,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeAck,
                            new_ip,
                            &ack,
                        ));
                        return;
                    }
                }
                if (msg.flags & FLAG_NEED_REPLY) != 0 {
                    if let Some(active_self) = st.self_active_ip {
                        let reply = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_ESTABLISHED,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: msg.nonce,
                            observed_peer_ip: src_ip,
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        outcome.actions.push(self.build_action(
                            *hid,
                            MsgType::ProbeCtrl,
                            active_self,
                            &reply,
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    /// Periodic tick driven from the main epoll loop (called every ~50ms).
    /// Handles paced initial discovery, ultra-lightweight background backup discovery,
    /// passive-aware keepalives, stale backup re-verification, and automatic failover.
    pub fn tick(&mut self, cfg: &Config, now: Instant) -> Vec<ProbeTxAction> {
        if self.peers.len() > cfg.peers.len() {
            self.peers.retain(|hid, _| cfg.hid_map.contains_key(hid));
        }
        let mut actions = Vec::new();
        let pool = Arc::clone(&self.config.pool);
        let mode = self.mode;

        for peer in &cfg.peers {
            let Ok(hid) = <[u8; HID_LEN]>::try_from(peer.hid.as_bytes()) else {
                continue;
            };
            let policy = (peer.policy_index >= 0)
                .then(|| cfg.policy.get(peer.policy_index as usize))
                .flatten();
            let (local_enc, local_mask) = policy_encryption_compat(policy);
            let hid_short = String::from_utf8_lossy(&hid[..4]).into_owned();

            let st = self
                .peers
                .entry(hid)
                .or_insert_with(|| PeerProbeState::new(mode));

            // Expire old in-flight probe records and place unanswered candidates in cooldown
            st.expire_in_flight(now);

            match st.phase {
                ProbePhase::Idle => {
                    // Server stays completely silent until a verified client ProbeReq arrives.
                }
                ProbePhase::Discovering => {
                    let due = st.last_probe_tx.is_none_or(|t| {
                        now.saturating_duration_since(t) >= DISCOVERY_PROBE_INTERVAL
                    });
                    if !due {
                        continue;
                    }
                    let Some(cand_ip) = st.next_candidate(&pool, now) else {
                        continue;
                    };
                    st.last_probe_tx = Some(now);
                    let nonce = random_nonce();
                    st.record_in_flight(nonce, cand_ip, now);

                    match mode {
                        Mode::Client => {
                            let req = ProbeMessage {
                                version: PROBE_WIRE_VERSION,
                                flags: FLAG_NEED_REPLY,
                                enc_enabled: local_enc,
                                cipher_mask: local_mask,
                                nonce,
                                observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                self_active_ip: 0,
                                suspect_peer_ip: 0,
                                backup_ips: st.peer_backup_list(),
                            };
                            actions.push(self.build_action(hid, MsgType::ProbeReq, cand_ip, &req));
                        }
                        Mode::Server => {
                            let Some(obs_client) = st.peer_active_ip else {
                                st.phase = ProbePhase::Idle;
                                continue;
                            };
                            let resp = ProbeMessage {
                                version: PROBE_WIRE_VERSION,
                                flags: FLAG_NEED_REPLY,
                                enc_enabled: local_enc,
                                cipher_mask: local_mask,
                                nonce,
                                observed_peer_ip: obs_client,
                                self_active_ip: cand_ip,
                                suspect_peer_ip: 0,
                                backup_ips: st.peer_backup_list(),
                            };
                            actions.push(self.build_action(
                                hid,
                                MsgType::ProbeResp,
                                cand_ip,
                                &resp,
                            ));
                        }
                    }
                }
                ProbePhase::Established => {
                    let Some(active_self) = st.self_active_ip else {
                        st.phase = ProbePhase::Discovering;
                        continue;
                    };

                    // Server-side restart recovery: if client sent non-established ProbeReq and
                    // still hasn't ACKed our active S2C IP after REPROBE_UNCONFIRMED_INTERVAL,
                    // our active S2C IP may be blocked -> fail over or re-probe!
                    if mode == Mode::Server {
                        if let Some(since) = st.reprobe_since {
                            if now.saturating_duration_since(since) >= REPROBE_UNCONFIRMED_INTERVAL
                            {
                                st.reprobe_since = None;
                                if let Some(new_ip) = st.failover_self_ip(now) {
                                    log_warn!(
                                        "probe: server peer {}... reconnecting client did not ACK S2C {}; failing over to {}",
                                        hid_short,
                                        Ipv4Addr::from(active_self),
                                        Ipv4Addr::from(new_ip)
                                    );
                                    let resp = ProbeMessage {
                                        version: PROBE_WIRE_VERSION,
                                        flags: FLAG_SWITCH | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                                        enc_enabled: local_enc,
                                        cipher_mask: local_mask,
                                        nonce: random_nonce(),
                                        observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                        self_active_ip: new_ip,
                                        suspect_peer_ip: 0,
                                        backup_ips: st.peer_backup_list(),
                                    };
                                    actions.push(self.build_action(
                                        hid,
                                        MsgType::ProbeResp,
                                        new_ip,
                                        &resp,
                                    ));
                                } else {
                                    log_warn!(
                                        "probe: server peer {}... reconnecting client did not ACK S2C {}; re-probing candidates",
                                        hid_short,
                                        Ipv4Addr::from(active_self)
                                    );
                                }
                                continue;
                            }
                        }
                    }

                    // 1. Data-driven liveness & automatic failover
                    let silent_for = st
                        .last_rx
                        .map(|t| now.saturating_duration_since(t))
                        .unwrap_or(Duration::ZERO);

                    if silent_for >= SELF_FAILOVER_AFTER {
                        // Fail over OUR outgoing IP to best verified backup (or re-probe if none left)
                        let old_ip = active_self;
                        if let Some(new_ip) = st.failover_self_ip(now) {
                            st.last_rx = Some(now); // reset silence timer for new active IP
                            st.last_keepalive_tx = Some(now);
                            log_warn!(
                                "probe: {:?} peer {}... active IP {} unresponsive ({:.1}s silence); switched to backup {} (remaining backups={})",
                                mode,
                                hid_short,
                                Ipv4Addr::from(old_ip),
                                silent_for.as_secs_f64(),
                                Ipv4Addr::from(new_ip),
                                st.self_backups.len()
                            );
                            let (mt, flags) = match mode {
                                Mode::Client => (
                                    MsgType::ProbeAck,
                                    FLAG_SWITCH
                                        | FLAG_ESTABLISHED
                                        | FLAG_NEED_REPLY
                                        | FLAG_PEER_SUSPECT,
                                ),
                                Mode::Server => (
                                    MsgType::ProbeResp,
                                    FLAG_SWITCH | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                                ),
                            };
                            let switch_msg = ProbeMessage {
                                version: PROBE_WIRE_VERSION,
                                flags,
                                enc_enabled: local_enc,
                                cipher_mask: local_mask,
                                nonce: random_nonce(),
                                observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                self_active_ip: new_ip,
                                suspect_peer_ip: st.peer_active_ip.unwrap_or(0),
                                backup_ips: st.peer_backup_list(),
                            };
                            actions.push(self.build_action(hid, mt, new_ip, &switch_msg));
                        } else {
                            log_warn!(
                                "probe: {:?} peer {}... active IP {} unresponsive and no backups left; re-entering discovery",
                                mode,
                                hid_short,
                                Ipv4Addr::from(old_ip)
                            );
                        }
                        continue;
                    } else if silent_for >= PEER_SUSPECT_AFTER && !st.peer_suspect_sent {
                        // Before switching our own IP, tell the peer we suspect ITS outgoing IP
                        // is blocked (if our outgoing IP still works, peer switches in 1 RTT!).
                        st.peer_suspect_sent = true;
                        st.last_keepalive_tx = Some(now);
                        let mt = match mode {
                            Mode::Client => MsgType::ProbeReq,
                            Mode::Server => MsgType::ProbeCtrl,
                        };
                        let suspect_msg = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_ESTABLISHED | FLAG_NEED_REPLY | FLAG_PEER_SUSPECT,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: random_nonce(),
                            observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                            self_active_ip: active_self,
                            suspect_peer_ip: st.peer_active_ip.unwrap_or(0),
                            backup_ips: st.peer_backup_list(),
                        };
                        actions.push(self.build_action(hid, mt, active_self, &suspect_msg));
                        continue;
                    } else if silent_for >= KEEPALIVE_IDLE_THRESHOLD
                        && st.last_keepalive_tx.is_none_or(|t| {
                            now.saturating_duration_since(t) >= KEEPALIVE_TX_INTERVAL
                        })
                    {
                        // Ultra-lightweight 1-packet keepalive ONLY when no data arrived recently
                        st.last_keepalive_tx = Some(now);
                        let mt = match mode {
                            Mode::Client => MsgType::ProbeReq,
                            Mode::Server => MsgType::ProbeCtrl,
                        };
                        let ka = ProbeMessage {
                            version: PROBE_WIRE_VERSION,
                            flags: FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                            enc_enabled: local_enc,
                            cipher_mask: local_mask,
                            nonce: random_nonce(),
                            observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                            self_active_ip: active_self,
                            suspect_peer_ip: 0,
                            backup_ips: st.peer_backup_list(),
                        };
                        actions.push(build_probe_action(
                            self.direction,
                            &self.config.signature,
                            hid,
                            mt,
                            active_self,
                            &ka,
                        ));
                    }

                    // 2. Evict stale backups & gently discover fresh backups (<= 1 pkt/sec, 0 when full!)
                    st.self_backups.retain(|b| {
                        now.saturating_duration_since(b.last_confirmed) < BACKUP_STALE_AFTER
                    });
                    st.peer_backups.retain(|b| {
                        now.saturating_duration_since(b.last_confirmed) < BACKUP_STALE_AFTER
                    });

                    // Only need more backups if our pool has more than (1 + current backups) hosts
                    let desired_backups =
                        MAX_BACKUP_IPS.min(pool.total_hosts().saturating_sub(1) as usize);

                    if st.self_backups.len() < desired_backups {
                        let backup_due = st.last_probe_tx.is_none_or(|t| {
                            now.saturating_duration_since(t) >= BACKUP_PROBE_INTERVAL
                        });
                        if backup_due {
                            if let Some(cand_ip) = st.next_candidate(&pool, now) {
                                st.last_probe_tx = Some(now);
                                let nonce = random_nonce();
                                st.record_in_flight(nonce, cand_ip, now);
                                let (mt, msg) = match mode {
                                    Mode::Client => (
                                        MsgType::ProbeReq,
                                        ProbeMessage {
                                            version: PROBE_WIRE_VERSION,
                                            flags: FLAG_BACKUP | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                                            enc_enabled: local_enc,
                                            cipher_mask: local_mask,
                                            nonce,
                                            observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                            self_active_ip: active_self,
                                            suspect_peer_ip: 0,
                                            backup_ips: st.peer_backup_list(),
                                        },
                                    ),
                                    Mode::Server => (
                                        MsgType::ProbeResp,
                                        ProbeMessage {
                                            version: PROBE_WIRE_VERSION,
                                            flags: FLAG_BACKUP | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                                            enc_enabled: local_enc,
                                            cipher_mask: local_mask,
                                            nonce,
                                            observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                            self_active_ip: active_self,
                                            suspect_peer_ip: 0,
                                            backup_ips: st.peer_backup_list(),
                                        },
                                    ),
                                };
                                actions.push(self.build_action(hid, mt, cand_ip, &msg));
                            }
                        }
                    } else if !st.self_backups.is_empty() {
                        // All backup slots full: periodically refresh the oldest backup (~1 pkt / 30s)
                        let verify_due = st.last_backup_verify.is_none_or(|t| {
                            now.saturating_duration_since(t) >= BACKUP_VERIFY_INTERVAL
                        });
                        if verify_due {
                            if let Some(oldest_ip) = st
                                .self_backups
                                .iter()
                                .min_by_key(|b| b.last_confirmed)
                                .filter(|b| {
                                    now.saturating_duration_since(b.last_confirmed)
                                        >= BACKUP_VERIFY_INTERVAL
                                })
                                .map(|b| b.ip)
                            {
                                st.last_backup_verify = Some(now);
                                let nonce = random_nonce();
                                st.record_in_flight(nonce, oldest_ip, now);
                                let mt = match mode {
                                    Mode::Client => MsgType::ProbeReq,
                                    Mode::Server => MsgType::ProbeResp,
                                };
                                let verify_msg = ProbeMessage {
                                    version: PROBE_WIRE_VERSION,
                                    flags: FLAG_BACKUP | FLAG_ESTABLISHED | FLAG_NEED_REPLY,
                                    enc_enabled: local_enc,
                                    cipher_mask: local_mask,
                                    nonce,
                                    observed_peer_ip: st.peer_active_ip.unwrap_or(0),
                                    self_active_ip: active_self,
                                    suspect_peer_ip: 0,
                                    backup_ips: st.peer_backup_list(),
                                };
                                actions.push(self.build_action(hid, mt, oldest_ip, &verify_msg));
                            }
                        }
                    }
                }
            }
        }

        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, Mode};
    use crate::tunnel::{DIR_C2S, DIR_S2C};
    use std::collections::HashSet;

    fn hex_str(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_hmac_sha256_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hex_str(&hmac_sha256(&key1, data1)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        assert_eq!(
            hex_str(&hmac_sha256(key2, data2)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key > 64-byte block size)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex_str(&hmac_sha256(&key6, data6)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn test_probe_pool_parses_single_cidr_range_multi_and_comments() {
        let text = r#"
            # Header comment
            198.51.100.10   # inline hash comment
            198.51.100.20, 198.51.100.21; 198.51.100.22 // inline slash comment
            203.0.113.0/29
            192.0.2.10-192.0.2.15
            192.0.2.20-25
        "#;
        let pool = ProbePool::parse_str(text, "test.txt").unwrap();
        // 1 + 3 + 6 (/29 hosts) + 6 (10..=15) + 6 (20..=25) = 22
        assert_eq!(pool.total_hosts(), 22);
        assert!(pool.contains(u32::from(Ipv4Addr::new(198, 51, 100, 10))));
        assert!(pool.contains(u32::from(Ipv4Addr::new(198, 51, 100, 21))));
        assert!(pool.contains(u32::from(Ipv4Addr::new(203, 0, 113, 1))));
        assert!(pool.contains(u32::from(Ipv4Addr::new(203, 0, 113, 6))));
        assert!(!pool.contains(u32::from(Ipv4Addr::new(203, 0, 113, 7)))); // broadcast of /29
        assert!(pool.contains(u32::from(Ipv4Addr::new(192, 0, 2, 15))));
        assert!(pool.contains(u32::from(Ipv4Addr::new(192, 0, 2, 25))));
        assert!(!pool.contains(u32::from(Ipv4Addr::new(192, 0, 2, 16))));

        // Reject empty, /0, multicast, invalid
        assert!(ProbePool::parse_str("# only comments\n", "empty.txt").is_err());
        assert!(ProbePool::parse_str("0.0.0.0/0\n", "wild.txt").is_err());
        assert!(ProbePool::parse_str("224.0.0.1\n", "mc.txt").is_err());
        assert!(ProbePool::parse_str("192.0.2.50-192.0.2.10\n", "rev.txt").is_err());
        assert!(ProbePool::parse_str("not-an-ip\n", "bad.txt").is_err());
    }

    #[test]
    fn test_probe_cursor_fairly_interleaves_large_cidr_and_single_ip() {
        let text = "10.10.0.0/16\n198.51.100.77\n203.0.113.0/24\n";
        let pool = ProbePool::parse_str(text, "mixed.txt").unwrap();
        let mut st = PeerProbeState::new(Mode::Client);
        let now = Instant::now();

        // Within the very first 3 samples, the single IP 198.51.100.77 MUST be tried
        // (never starved behind the 65,534 hosts of 10.10.0.0/16).
        let first_three: Vec<u32> = (0..3)
            .filter_map(|_| st.next_candidate(&pool, now))
            .collect();
        let single_ip = u32::from(Ipv4Addr::new(198, 51, 100, 77));
        assert!(
            first_three.contains(&single_ip),
            "single IP should be sampled immediately alongside /16: {:?}",
            first_three
        );

        // And across a small /29 block, coprime stride visits all 6 hosts without duplicates
        let small = ProbePool::parse_str("203.0.113.0/29", "small.txt").unwrap();
        let mut st2 = PeerProbeState::new(Mode::Client);
        let mut seen = HashSet::new();
        for _ in 0..6 {
            let ip = st2.next_candidate(&small, now).unwrap();
            assert!(
                seen.insert(ip),
                "duplicate IP before full pass: {}",
                Ipv4Addr::from(ip)
            );
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn test_probe_message_signature_and_tamper_rejection() {
        let sig_ok = ProbeSignature::from_secret("my-strong-shared-signature-123456").unwrap();
        let sig_bad = ProbeSignature::from_secret("wrong-signature-secret-999999").unwrap();
        let hdr = TunnelHeader {
            hid: *b"peer000001",
            redirect_ip: [0; 4],
            redirect_port: 0,
            direction: DIR_C2S,
            msg_type: MsgType::ProbeReq,
            crypto_suite: CipherSuite::None,
            session_id: 0,
            seq: 0,
            payload_len: 0,
        };
        let msg = ProbeMessage {
            version: PROBE_WIRE_VERSION,
            flags: FLAG_ESTABLISHED | FLAG_NEED_REPLY,
            enc_enabled: true,
            cipher_mask: 0b0001_1110,
            nonce: 0x0123_4567_89ab_cdef,
            observed_peer_ip: u32::from(Ipv4Addr::new(198, 51, 100, 5)),
            self_active_ip: u32::from(Ipv4Addr::new(203, 0, 113, 9)),
            suspect_peer_ip: 0,
            backup_ips: vec![
                u32::from(Ipv4Addr::new(198, 51, 100, 6)),
                u32::from(Ipv4Addr::new(198, 51, 100, 7)),
            ],
        };

        let wire = msg.encode_signed(&hdr, &sig_ok);
        let decoded = ProbeMessage::decode_verified(&wire, &hdr, &sig_ok).unwrap();
        assert_eq!(decoded, msg);

        // Wrong signature rejected
        assert!(ProbeMessage::decode_verified(&wire, &hdr, &sig_bad).is_none());

        // Tampered payload rejected
        let mut tampered = wire.clone();
        tampered[15] ^= 0x01;
        assert!(ProbeMessage::decode_verified(&tampered, &hdr, &sig_ok).is_none());

        // Different HID in header AAD rejected
        let mut other_hdr = hdr;
        other_hdr.hid = *b"peer000002";
        assert!(ProbeMessage::decode_verified(&wire, &other_hdr, &sig_ok).is_none());
    }

    fn make_pair_configs(cli_enc: bool, srv_enc: bool) -> (Config, Config) {
        let cli_json = format!(
            r#"{{
                "interfaces": [{{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }}],
                "policy": [{{
                    "tag": "p",
                    "encryption": {{ "enabled": {} }},
                    "outgoing": {{ "protocol": {{ "name": "udp" }} }},
                    "incoming": {{ "protocol": ["udp", "tls", "quic"] }}
                }}],
                "peers": [{{
                    "hid": "probepeer1",
                    "address": "203.0.113.1",
                    "policy": "p",
                    "interface": "wan",
                    "forwards": [{{ "bind": "127.0.0.1:9000", "redirect": "127.0.0.1:9000", "protocol": "udp" }}]
                }}]
            }}"#,
            cli_enc
        );
        let srv_json = format!(
            r#"{{
                "interfaces": [{{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:02" }}],
                "policy": [{{
                    "tag": "p",
                    "encryption": {{ "enabled": {} }},
                    "outgoing": {{ "protocol": {{ "name": "quic" }} }},
                    "incoming": {{ "protocol": ["udp", "tcp"] }}
                }}],
                "peers": [{{
                    "hid": "probepeer1",
                    "address": "198.51.100.1",
                    "policy": "p",
                    "interface": "wan"
                }}]
            }}"#,
            srv_enc
        );
        let (cli, r1) = config::validate_str(&cli_json, Mode::Client, false);
        assert!(!r1.has_errors(), "{}", r1.format_human());
        let (srv, r2) = config::validate_str(&srv_json, Mode::Server, false);
        assert!(!r2.has_errors(), "{}", r2.format_human());
        (cli.unwrap(), srv.unwrap())
    }

    fn deliver_actions(
        actions: Vec<ProbeTxAction>,
        dir: u8,
        allowlist: &HashSet<u32>,
        receiver: &mut ProbeManager,
        receiver_cfg: &Config,
        now: Instant,
    ) -> (Vec<ProbeTxAction>, bool) {
        let mut replies = Vec::new();
        let mut any_established = false;
        for act in actions {
            if !allowlist.contains(&act.src_ip) {
                continue; // simulated firewall drops non-white source IP
            }
            let hdr = TunnelHeader {
                hid: act.hid,
                redirect_ip: [0; 4],
                redirect_port: 0,
                direction: dir,
                msg_type: act.msg_type,
                crypto_suite: CipherSuite::None,
                session_id: 0,
                seq: 0,
                payload_len: act.payload.len() as u16,
            };
            let out = receiver.on_probe_rx(0, act.src_ip, &hdr, &act.payload, receiver_cfg, now);
            if out.newly_established {
                any_established = true;
            }
            replies.extend(out.actions);
        }
        (replies, any_established)
    }

    #[test]
    fn test_probe_end_to_end_discovery_backups_and_directional_failover() {
        let (cli_cfg, srv_cfg) = make_pair_configs(false, false);
        let sig = ProbeSignature::from_secret("shared-probe-secret-abcdef0123456789").unwrap();
        let hid = *b"probepeer1";

        let cli_pool =
            Arc::new(ProbePool::parse_str("198.51.100.1-198.51.100.20", "cli.txt").unwrap());
        let srv_pool =
            Arc::new(ProbePool::parse_str("203.0.113.1-203.0.113.20", "srv.txt").unwrap());

        let mut client = ProbeManager::new(
            Mode::Client,
            DIR_C2S,
            ProbeConfig {
                file_path: "cli.txt".into(),
                pool: cli_pool,
                signature: sig.clone(),
            },
        );
        let mut server = ProbeManager::new(
            Mode::Server,
            DIR_S2C,
            ProbeConfig {
                file_path: "srv.txt".into(),
                pool: srv_pool,
                signature: sig,
            },
        );

        // Asymmetric network allowlists: only 3 IPs pass C2S, 3 different IPs pass S2C!
        let c1 = u32::from(Ipv4Addr::new(198, 51, 100, 7));
        let c2 = u32::from(Ipv4Addr::new(198, 51, 100, 14));
        let c3 = u32::from(Ipv4Addr::new(198, 51, 100, 19));
        let s1 = u32::from(Ipv4Addr::new(203, 0, 113, 4));
        let s2 = u32::from(Ipv4Addr::new(203, 0, 113, 12));
        let s3 = u32::from(Ipv4Addr::new(203, 0, 113, 18));

        let mut c2s_white: HashSet<u32> = [c1, c2, c3].into_iter().collect();
        let mut s2c_white: HashSet<u32> = [s1, s2, s3].into_iter().collect();

        let mut now = Instant::now();

        // Server must stay completely silent before hearing from client
        assert!(server.tick(&srv_cfg, now).is_empty());

        // Pump ticks until both client and server establish the white-IP control link
        for _ in 0..60 {
            let c_acts = client.tick(&cli_cfg, now);
            let (s_replies, _) =
                deliver_actions(c_acts, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let (c_replies, _) =
                deliver_actions(s_replies, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let (s_replies2, _) =
                deliver_actions(c_replies, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let _ = deliver_actions(s_replies2, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);

            let s_acts = server.tick(&srv_cfg, now);
            let (c_replies3, _) =
                deliver_actions(s_acts, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let (s_replies3, _) =
                deliver_actions(c_replies3, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let _ = deliver_actions(s_replies3, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);

            if client.is_established(&hid) && server.is_established(&hid) {
                break;
            }
            now += Duration::from_millis(60);
        }

        assert!(client.is_established(&hid), "client did not establish");
        assert!(server.is_established(&hid), "server did not establish");

        let active_c = client.active_src_ip(&hid).unwrap();
        let active_s = server.active_src_ip(&hid).unwrap();
        assert!(c2s_white.contains(&active_c));
        assert!(s2c_white.contains(&active_s));

        // Phase 2: Continue gentle background probing while established to discover backups
        for _ in 0..45 {
            now += Duration::from_millis(1050);
            // Simulate active data packets arriving so keepalive stays quiet
            client.on_data_rx(&hid, active_s, now);
            server.on_data_rx(&hid, active_c, now);

            let c_acts = client.tick(&cli_cfg, now);
            assert!(
                c_acts.len() <= 1,
                "background probe must stay ultra low-bandwidth (<=1 pkt/sec)"
            );
            let (s_r, _) = deliver_actions(c_acts, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let (c_r, _) = deliver_actions(s_r, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let _ = deliver_actions(c_r, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);

            let s_acts = server.tick(&srv_cfg, now);
            assert!(
                s_acts.len() <= 1,
                "server background probe must stay ultra low-bandwidth (<=1 pkt/sec)"
            );
            let (c_r2, _) =
                deliver_actions(s_acts, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let _ = deliver_actions(c_r2, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);

            let cs = client.peer_snapshot(&hid).unwrap();
            let ss = server.peer_snapshot(&hid).unwrap();
            if cs.self_backups.len() >= 2 && ss.self_backups.len() >= 2 {
                break;
            }
        }

        let cs_before = client.peer_snapshot(&hid).unwrap();
        let ss_before = server.peer_snapshot(&hid).unwrap();
        assert!(
            !cs_before.self_backups.is_empty(),
            "client should have discovered C2S backups"
        );
        assert!(
            !ss_before.self_backups.is_empty(),
            "server should have discovered S2C backups"
        );

        // Phase 3: Simulate ONE-WAY S2C blockage of server's active IP `active_s`!
        // Client's C2S active IP still works -> client sends FLAG_PEER_SUSPECT ->
        // server must immediately fail over to one of its verified S2C backups without
        // dropping client's working C2S IP!
        s2c_white.remove(&active_s);
        for _ in 0..20 {
            now += Duration::from_millis(500);
            let c_acts = client.tick(&cli_cfg, now);
            let (s_r, _) = deliver_actions(c_acts, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let (c_r, _) = deliver_actions(s_r, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let (s_r2, _) = deliver_actions(c_r, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let _ = deliver_actions(s_r2, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);

            if server.active_src_ip(&hid) != Some(active_s)
                && server
                    .active_src_ip(&hid)
                    .is_some_and(|ip| s2c_white.contains(&ip))
            {
                break;
            }
        }

        let new_active_s = server.active_src_ip(&hid).unwrap();
        assert_ne!(new_active_s, active_s);
        assert!(s2c_white.contains(&new_active_s));
        assert_eq!(
            client.active_src_ip(&hid),
            Some(active_c),
            "client C2S IP was healthy and should not have needlessly changed"
        );

        // Phase 4: Simulate ONE-WAY C2S blockage of client's active IP `active_c`!
        c2s_white.remove(&active_c);
        for _ in 0..20 {
            now += Duration::from_millis(500);
            let c_acts = client.tick(&cli_cfg, now);
            let (s_r, _) = deliver_actions(c_acts, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);
            let (c_r, _) = deliver_actions(s_r, DIR_S2C, &s2c_white, &mut client, &cli_cfg, now);
            let _ = deliver_actions(c_r, DIR_C2S, &c2s_white, &mut server, &srv_cfg, now);

            if client.active_src_ip(&hid) != Some(active_c)
                && client
                    .active_src_ip(&hid)
                    .is_some_and(|ip| c2s_white.contains(&ip))
            {
                break;
            }
        }

        let new_active_c = client.active_src_ip(&hid).unwrap();
        assert_ne!(new_active_c, active_c);
        assert!(c2s_white.contains(&new_active_c));
        assert_eq!(
            server.peer_snapshot(&hid).unwrap().peer_active_ip,
            Some(new_active_c)
        );
    }

    #[test]
    fn test_probe_rejects_incompatible_encryption_and_wrong_signature() {
        let (cli_cfg, srv_cfg) = make_pair_configs(true, false); // mismatched encryption!
        let sig = ProbeSignature::from_secret("same-secret-key-0123456789abcdef").unwrap();
        let pool = Arc::new(ProbePool::parse_str("198.51.100.10", "p.txt").unwrap());

        let mut client = ProbeManager::new(
            Mode::Client,
            DIR_C2S,
            ProbeConfig {
                file_path: "p.txt".into(),
                pool: Arc::clone(&pool),
                signature: sig.clone(),
            },
        );
        let mut server = ProbeManager::new(
            Mode::Server,
            DIR_S2C,
            ProbeConfig {
                file_path: "p.txt".into(),
                pool,
                signature: sig,
            },
        );

        let now = Instant::now();
        let acts = client.tick(&cli_cfg, now);
        assert_eq!(acts.len(), 1);
        let allow: HashSet<u32> = [acts[0].src_ip].into_iter().collect();
        let (replies, _) = deliver_actions(acts, DIR_C2S, &allow, &mut server, &srv_cfg, now);
        assert!(
            replies.is_empty(),
            "server must reject probe when encryption config is incompatible"
        );
    }

    #[test]
    fn test_probe_ignores_spoofed_observed_ip_outside_own_pool() {
        let (cli_cfg, _) = make_pair_configs(false, false);
        let sig = ProbeSignature::from_secret("secret-key-0123456789abcdef").unwrap();
        let pool = Arc::new(ProbePool::parse_str("198.51.100.10", "cli.txt").unwrap());
        let mut client = ProbeManager::new(
            Mode::Client,
            DIR_C2S,
            ProbeConfig {
                file_path: "cli.txt".into(),
                pool,
                signature: sig.clone(),
            },
        );

        let hdr = TunnelHeader {
            hid: *b"probepeer1",
            redirect_ip: [0; 4],
            redirect_port: 0,
            direction: DIR_S2C,
            msg_type: MsgType::ProbeResp,
            crypto_suite: CipherSuite::None,
            session_id: 0,
            seq: 0,
            payload_len: 0,
        };
        // Attacker tries to steer client to use 8.8.8.8 which is NOT in client's --probe list
        let bad_resp = ProbeMessage {
            version: PROBE_WIRE_VERSION,
            flags: FLAG_NEED_REPLY,
            enc_enabled: false,
            cipher_mask: 0,
            nonce: 1,
            observed_peer_ip: u32::from(Ipv4Addr::new(8, 8, 8, 8)),
            self_active_ip: u32::from(Ipv4Addr::new(203, 0, 113, 5)),
            suspect_peer_ip: 0,
            backup_ips: vec![],
        };
        let wire = bad_resp.encode_signed(&hdr, &sig);
        let out = client.on_probe_rx(
            0,
            u32::from(Ipv4Addr::new(203, 0, 113, 5)),
            &hdr,
            &wire,
            &cli_cfg,
            Instant::now(),
        );
        assert!(out.actions.is_empty());
        assert!(!client.is_established(b"probepeer1"));
        assert_eq!(client.active_src_ip(b"probepeer1"), None);
    }
}
