//! Shared tunnel wire protocol, outer L3/L4 encapsulation & decapsulation
//! across 9 Internet-routable protocols (`udp`, `tcp`, `icmp`, `gre`, `ipip`,
//! `esp`, `tls`, `quic`, `dns`), optional negotiated lightweight encryption,
//! bounded IPv4 fragment reassembly, non-blocking socket helpers, and reliable
//! ordered TCP-over-tunnel stream state.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::{
    config::{
        ipv4_be_to_host, Config, FirewallRule, Interface, Peer, Protocol, TcpSeqMode, HID_LEN,
    },
    crypto::{CipherSuite, PeerCryptoState},
    error::{Error, Result},
    metrics,
    packet::{
        self, parse_tcp_flags, IcmpHeaderOpts, IpOptions, TcpHeaderOpts, UdpHeaderOpts, ETH_HLEN,
        ETH_P_IP, ICMP_HLEN, IPPROTO_ESP, IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_IPIP, IPPROTO_TCP,
        IPPROTO_UDP, IP_HLEN, TCP_ACK, TCP_HLEN, TCP_PSH, UDP_HLEN,
    },
    raw_socket::RawSocket,
    rng::random_u32,
};

// ---- Wire constants ----

/// Tunnel header layout (28 bytes):
/// - `[0..10]`  10-byte ASCII peer HID
/// - `[10..14]` 4-byte target IPv4 address (network byte order)
/// - `[14..16]` 2-byte target port (big-endian)
/// - `[16]`     version & flags: bit7 = direction (`0` C2S, `1` S2C), bits6..4 = version (`1`), bits3..0 = `MsgType`
/// - `[17]`     `CipherSuite` ID (`0` = plaintext, `1..=4` = negotiated cipher)
/// - `[18..22]` 4-byte session ID (big-endian)
/// - `[22..26]` 4-byte sequence / ack number (big-endian)
/// - `[26..28]` 2-byte wire payload length (big-endian)
pub const TUNNEL_HLEN: usize = 28;

pub const DIR_C2S: u8 = 0x00;
pub const DIR_S2C: u8 = 0x80;
const DIR_MASK: u8 = 0x80;
const TUNNEL_VERSION: u8 = 0x10;
const VERSION_MASK: u8 = 0x70;
const MSG_TYPE_MASK: u8 = 0x0F;

pub const DEFAULT_UDP_TUNNEL_PORT: u16 = 4500;
pub const DEFAULT_TCP_TUNNEL_PORT: u16 = 443;
pub const DEFAULT_QUIC_TUNNEL_PORT: u16 = 443;
pub const DEFAULT_DNS_TUNNEL_PORT: u16 = 53;

pub const MAX_TCP_CHUNK: usize = 1200;
pub const MAX_UDP_PAYLOAD: usize = 8192;
pub const MAX_TCP_WINDOW: usize = 64;
pub const MAX_OOO_CHUNKS: usize = 64;
pub const MAX_TX_LOCAL_BYTES: usize = 256 * 1024;

pub const TCP_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(250);
pub const TCP_MAX_RETRIES: u8 = 12;
pub const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
pub const TCP_SESSION_TIMEOUT: Duration = Duration::from_secs(120);

const FRAG_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FRAG_ENTRIES: usize = 256;
const MAX_DATAGRAM_BYTES: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    UdpData = 1,
    TcpOpen = 2,
    TcpOpenAck = 3,
    TcpData = 4,
    TcpAck = 5,
    TcpClose = 6,
    TcpFin = 7,
    KeyInit = 8,
    KeyResp = 9,
    KeyReset = 10,
    ProbeReq = 11,
    ProbeResp = 12,
    ProbeAck = 13,
    ProbeCtrl = 14,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::UdpData),
            2 => Some(Self::TcpOpen),
            3 => Some(Self::TcpOpenAck),
            4 => Some(Self::TcpData),
            5 => Some(Self::TcpAck),
            6 => Some(Self::TcpClose),
            7 => Some(Self::TcpFin),
            8 => Some(Self::KeyInit),
            9 => Some(Self::KeyResp),
            10 => Some(Self::KeyReset),
            11 => Some(Self::ProbeReq),
            12 => Some(Self::ProbeResp),
            13 => Some(Self::ProbeAck),
            14 => Some(Self::ProbeCtrl),
            _ => None,
        }
    }

    #[inline]
    pub fn is_handshake(self) -> bool {
        matches!(self, Self::KeyInit | Self::KeyResp | Self::KeyReset)
    }

    #[inline]
    pub fn is_probe(self) -> bool {
        matches!(
            self,
            Self::ProbeReq | Self::ProbeResp | Self::ProbeAck | Self::ProbeCtrl
        )
    }

    #[inline]
    pub fn is_control(self) -> bool {
        self.is_handshake() || self.is_probe()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelHeader {
    pub hid: [u8; HID_LEN],
    pub redirect_ip: [u8; 4],
    pub redirect_port: u16,
    pub direction: u8,
    pub msg_type: MsgType,
    pub crypto_suite: CipherSuite,
    pub session_id: u32,
    pub seq: u32,
    pub payload_len: u16,
}

impl TunnelHeader {
    /// First 26 immutable header bytes used as AEAD Associated Data (AAD).
    pub fn aad_bytes(&self) -> [u8; 26] {
        let mut aad = [0u8; 26];
        aad[0..HID_LEN].copy_from_slice(&self.hid);
        aad[10..14].copy_from_slice(&self.redirect_ip);
        aad[14..16].copy_from_slice(&self.redirect_port.to_be_bytes());
        aad[16] = (self.direction & DIR_MASK) | TUNNEL_VERSION | (self.msg_type as u8);
        aad[17] = self.crypto_suite as u8;
        aad[18..22].copy_from_slice(&self.session_id.to_be_bytes());
        aad[22..26].copy_from_slice(&self.seq.to_be_bytes());
        aad
    }

    pub fn encode_into(&self, dst: &mut [u8], payload: &[u8]) -> Option<usize> {
        if payload.len() > u16::MAX as usize {
            return None;
        }
        let total = TUNNEL_HLEN.checked_add(payload.len())?;
        if total > dst.len() {
            return None;
        }
        let aad = self.aad_bytes();
        dst[0..26].copy_from_slice(&aad);
        dst[26..28].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        dst[TUNNEL_HLEN..total].copy_from_slice(payload);
        Some(total)
    }

    pub fn decode(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < TUNNEL_HLEN {
            return None;
        }
        let vf = buf[16];
        if (vf & VERSION_MASK) != TUNNEL_VERSION {
            return None;
        }
        let msg_type = MsgType::from_u8(vf & MSG_TYPE_MASK)?;
        let crypto_suite = CipherSuite::from_u8(buf[17])?;
        let direction = vf & DIR_MASK;
        let payload_len = u16::from_be_bytes([buf[26], buf[27]]) as usize;
        if buf.len() < TUNNEL_HLEN + payload_len {
            return None;
        }
        let hid: [u8; HID_LEN] = buf[0..HID_LEN].try_into().ok()?;
        let redirect_ip: [u8; 4] = buf[10..14].try_into().ok()?;
        let redirect_port = u16::from_be_bytes([buf[14], buf[15]]);
        let session_id = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]);
        let seq = u32::from_be_bytes([buf[22], buf[23], buf[24], buf[25]]);

        let hdr = Self {
            hid,
            redirect_ip,
            redirect_port,
            direction,
            msg_type,
            crypto_suite,
            session_id,
            seq,
            payload_len: payload_len as u16,
        };
        Some((hdr, &buf[TUNNEL_HLEN..TUNNEL_HLEN + payload_len]))
    }

    pub fn redirect_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(self.redirect_ip), self.redirect_port)
    }
}

// ---- Per-Peer Transmit & Crypto State ----

pub struct PeerTxState {
    pub tcp_seq_walk: u32,
    pub icmp_seq: u16,
    pub gre_seq: u32,
    pub esp_seq: u32,
    pub quic_pn: u32,
    pub dns_tx_id: u16,
    pub tcp_ts: u32,
    pub crypto: PeerCryptoState,
    pub last_key_reset: Option<Instant>,
}

impl Default for PeerTxState {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerTxState {
    pub fn new() -> Self {
        Self {
            tcp_seq_walk: 0,
            icmp_seq: 1,
            gre_seq: 1,
            esp_seq: 1,
            quic_pn: 1,
            dns_tx_id: (random_u32() as u16).max(1),
            tcp_ts: random_u32(),
            crypto: PeerCryptoState::new(),
            last_key_reset: None,
        }
    }
}

// ---- Bounded IPv4 Fragment Reassembler ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    src_ip: u32,
    dst_ip: u32,
    ip_id: u16,
    proto: u8,
}

struct FragEntry {
    created: Instant,
    total_len: Option<usize>,
    stored_bytes: usize,
    chunks: BTreeMap<usize, Vec<u8>>,
}

pub struct FragReassembler {
    entries: HashMap<FragKey, FragEntry>,
}

impl Default for FragReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FragReassembler {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn gc(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.created) < FRAG_TIMEOUT);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        src_ip: u32,
        dst_ip: u32,
        ip_id: u16,
        proto: u8,
        offset: usize,
        more_frags: bool,
        data: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        if data.is_empty() {
            return None;
        }
        let end = offset.checked_add(data.len())?;
        if end > MAX_DATAGRAM_BYTES {
            return None;
        }

        let key = FragKey {
            src_ip,
            dst_ip,
            ip_id,
            proto,
        };

        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_FRAG_ENTRIES {
                self.gc(now);
            }
            if self.entries.len() >= MAX_FRAG_ENTRIES {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.created)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest_key);
                }
            }
            self.entries.insert(
                key,
                FragEntry {
                    created: now,
                    total_len: None,
                    stored_bytes: 0,
                    chunks: BTreeMap::new(),
                },
            );
        }

        let entry = self.entries.get_mut(&key)?;
        if !more_frags {
            entry.total_len = Some(end);
        }
        if !entry.chunks.contains_key(&offset) {
            if entry.stored_bytes.saturating_add(data.len()) > MAX_DATAGRAM_BYTES {
                self.entries.remove(&key);
                return None;
            }
            entry.stored_bytes += data.len();
            entry.chunks.insert(offset, data.to_vec());
        }

        let total = entry.total_len?;
        let mut covered = 0usize;
        for (&c_off, c_data) in &entry.chunks {
            if c_off > covered {
                return None;
            }
            let c_end = c_off + c_data.len();
            if c_end > covered {
                covered = c_end;
            }
        }
        if covered < total {
            return None;
        }

        let done = self.entries.remove(&key)?;
        let mut out = vec![0u8; total];
        for (c_off, c_data) in done.chunks {
            let copy_len = c_data.len().min(total.saturating_sub(c_off));
            if copy_len > 0 {
                out[c_off..c_off + copy_len].copy_from_slice(&c_data[..copy_len]);
            }
        }
        Some(out)
    }
}

// ---- Reusable scratch buffers for wire TX/RX ----

pub struct WireScratch {
    pub inner: Vec<u8>,
    pub wrapped: Vec<u8>,
    pub crypto_buf: Vec<u8>,
    pub frames: Vec<u8>,
    pub reassembled: Vec<u8>,
}

impl Default for WireScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl WireScratch {
    pub fn new() -> Self {
        Self {
            inner: vec![0u8; MAX_UDP_PAYLOAD + TUNNEL_HLEN + 512],
            wrapped: Vec::with_capacity(MAX_UDP_PAYLOAD + 1024),
            crypto_buf: Vec::with_capacity(MAX_UDP_PAYLOAD + 64),
            frames: vec![0u8; 64 * 1024],
            reassembled: Vec::new(),
        }
    }
}

// ---- Outer Encapsulation & Transmission ----

#[inline]
pub fn resolve_iface_index(peer_iface_idx: i32, iface_count: usize) -> Option<usize> {
    if iface_count == 0 {
        return None;
    }
    if peer_iface_idx >= 0 && (peer_iface_idx as usize) < iface_count {
        Some(peer_iface_idx as usize)
    } else {
        Some(0)
    }
}

fn pick_u8_range(lo: u8, hi: u8) -> u8 {
    if lo >= hi {
        lo
    } else {
        lo + (random_u32() % ((hi - lo) as u32 + 1)) as u8
    }
}

fn pick_u16_range(lo: u16, hi: u16) -> u16 {
    if lo >= hi {
        lo
    } else {
        lo + (random_u32() % ((hi - lo) as u32 + 1)) as u16
    }
}

fn build_ip_opts(proto: &Protocol) -> IpOptions {
    IpOptions {
        ttl: pick_u8_range(proto.ttl_min, proto.ttl_max),
        dscp_tos: proto.dscp_tos,
        dont_fragment: proto.dont_fragment,
        ip_id: if proto.ip_id_random {
            Some(random_u32() as u16)
        } else {
            None
        },
    }
}

fn build_tcp_opts(proto: &Protocol, tx: &mut PeerTxState, payload_len: usize) -> TcpHeaderOpts {
    let flags = parse_tcp_flags(&proto.flags);
    let flags = if flags == 0 { TCP_PSH | TCP_ACK } else { flags };
    let (seq, ack) = match proto.tcp_seq_mode {
        TcpSeqMode::Random => (random_u32(), random_u32()),
        TcpSeqMode::Sequential => {
            if tx.tcp_seq_walk == 0 {
                tx.tcp_seq_walk = proto.tcp_seq_base;
            }
            let seq = tx.tcp_seq_walk;
            tx.tcp_seq_walk = seq.wrapping_add(payload_len as u32);
            (seq, proto.tcp_ack_base)
        }
        TcpSeqMode::Fixed => (proto.tcp_seq_base, proto.tcp_ack_base),
    };
    let timestamps = if proto.tcp_timestamps {
        tx.tcp_ts = tx.tcp_ts.wrapping_add(1);
        Some((tx.tcp_ts, tx.tcp_ts.wrapping_sub(5)))
    } else {
        None
    };
    TcpHeaderOpts {
        flags,
        seq,
        ack,
        window: pick_u16_range(proto.tcp_win_min, proto.tcp_win_max),
        mss: proto.tcp_mss,
        wscale: proto.tcp_wscale,
        sack_perm: proto.tcp_sack,
        timestamps,
    }
}

fn append_optional_padding(buf: &mut [u8], cur_len: usize, proto: &Protocol) -> usize {
    if proto.pad_max == 0 {
        return cur_len;
    }
    let pad_len = pick_u16_range(proto.pad_min, proto.pad_max) as usize;
    if pad_len == 0 || cur_len + pad_len > buf.len() {
        return cur_len;
    }
    let mut off = cur_len;
    let end = cur_len + pad_len;
    while off < end {
        let r = random_u32().to_ne_bytes();
        let take = (end - off).min(4);
        buf[off..off + take].copy_from_slice(&r[..take]);
        off += take;
    }
    end
}

/// Encapsulate `hdr + payload` (with optional negotiated encryption and padding)
/// into outer Ethernet + IPv4 + configured protocol frame(s) and transmit on `sock`.
#[allow(clippy::too_many_arguments)]
pub fn send_tunnel_packet(
    sock: &RawSocket,
    iface: &Interface,
    peer: &Peer,
    policy: Option<&FirewallRule>,
    hdr: &TunnelHeader,
    payload: &[u8],
    tx: &mut PeerTxState,
    scratch: &mut WireScratch,
) -> bool {
    send_tunnel_packet_with_src(sock, iface, peer, policy, hdr, payload, tx, scratch, None)
}

/// Same as `send_tunnel_packet`, with an optional explicit outer IPv4 source
/// address override (host byte order) used by `--probe` white-IP routing.
#[allow(clippy::too_many_arguments)]
pub fn send_tunnel_packet_with_src(
    sock: &RawSocket,
    iface: &Interface,
    peer: &Peer,
    policy: Option<&FirewallRule>,
    hdr: &TunnelHeader,
    payload: &[u8],
    tx: &mut PeerTxState,
    scratch: &mut WireScratch,
    src_ip_override: Option<u32>,
) -> bool {
    let mut wire_hdr = *hdr;
    let enc_enabled = policy.is_some_and(|r| r.encryption.enabled);

    let wire_payload: &[u8] = if enc_enabled && !wire_hdr.msg_type.is_control() {
        let Some(active_cipher) = tx.crypto.active.as_ref().map(|k| k.cipher) else {
            return false;
        };
        wire_hdr.crypto_suite = active_cipher;
        let aad = wire_hdr.aad_bytes();
        if tx
            .crypto
            .encrypt(&aad, payload, &mut scratch.crypto_buf)
            .is_none()
        {
            metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        scratch.crypto_buf.as_slice()
    } else {
        wire_hdr.crypto_suite = CipherSuite::None;
        payload
    };

    let Some(encoded_len) = wire_hdr.encode_into(&mut scratch.inner, wire_payload) else {
        metrics::global()
            .drop_oversize
            .fetch_add(1, Ordering::Relaxed);
        return false;
    };

    let default_proto = Protocol::default();
    let out_proto = policy.map(|r| &r.outgoing_proto).unwrap_or(&default_proto);
    let inner_len = append_optional_padding(&mut scratch.inner, encoded_len, out_proto);
    let inner = &scratch.inner[..inner_len];

    let src_ip = src_ip_override
        .filter(|&ip| ip != 0)
        .or_else(|| {
            policy
                .map(|r| r.outgoing_pool.next_src_ip())
                .filter(|&ip| ip != 0)
        })
        .or_else(|| (iface.outgoing_ip != 0).then_some(iface.outgoing_ip))
        .unwrap_or_else(|| u32::from(Ipv4Addr::LOCALHOST));
    let dst_ip = ipv4_be_to_host(peer.addr_be);
    let ip_opts = build_ip_opts(out_proto);

    let views = match out_proto.mode.as_str() {
        "tcp" => {
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_TCP_TUNNEL_PORT))
                .unwrap_or(DEFAULT_TCP_TUNNEL_PORT);
            let tcp_opts = build_tcp_opts(out_proto, tx, inner.len());
            packet::build_tcp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_opts,
                tcp_opts,
                inner,
                iface.fragment_size,
            )
        }
        "tls" => {
            if !packet::wrap_tls_record(
                out_proto.tls_record_type,
                out_proto.tls_version,
                inner,
                &mut scratch.wrapped,
            ) {
                metrics::global()
                    .drop_oversize
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_TCP_TUNNEL_PORT))
                .unwrap_or(DEFAULT_TCP_TUNNEL_PORT);
            let tcp_opts = build_tcp_opts(out_proto, tx, scratch.wrapped.len());
            packet::build_tcp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_opts,
                tcp_opts,
                &scratch.wrapped,
                iface.fragment_size,
            )
        }
        "icmp" => {
            let icmp_id = out_proto.icmp_id.unwrap_or_else(|| random_u32() as u16);
            let icmp_seq = match out_proto.icmp_seq_mode {
                TcpSeqMode::Random => random_u32() as u16,
                TcpSeqMode::Fixed => 1,
                TcpSeqMode::Sequential => {
                    let s = tx.icmp_seq;
                    tx.icmp_seq = s.wrapping_add(1);
                    s
                }
            };
            let icmp_opts = IcmpHeaderOpts {
                icmp_type: out_proto.icmp_type,
                icmp_code: out_proto.icmp_code,
                icmp_id,
                icmp_seq,
            };
            packet::build_icmp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                ip_opts,
                icmp_opts,
                inner,
                iface.fragment_size,
            )
        }
        "gre" => {
            let seq = if out_proto.gre_seq {
                let s = tx.gre_seq;
                tx.gre_seq = s.wrapping_add(1);
                Some(s)
            } else {
                None
            };
            packet::build_gre_fragments(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                ip_opts,
                out_proto.gre_proto,
                out_proto.gre_key,
                seq,
                inner,
                iface.fragment_size,
            )
        }
        "ipip" => {
            let inner_src = out_proto.inner_src.unwrap_or(src_ip);
            let inner_dst = out_proto.inner_dst.unwrap_or(dst_ip);
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_UDP_TUNNEL_PORT))
                .unwrap_or(DEFAULT_UDP_TUNNEL_PORT);
            packet::build_ipip_fragments(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                ip_opts,
                inner_src,
                inner_dst,
                src_port,
                dst_port,
                out_proto.inner_ttl,
                inner,
                iface.fragment_size,
            )
        }
        "esp" => {
            let spi = out_proto.esp_spi.unwrap_or_else(random_u32);
            let seq = if out_proto.esp_seq_random {
                random_u32()
            } else {
                let s = tx.esp_seq;
                tx.esp_seq = s.wrapping_add(1);
                s
            };
            packet::build_esp_fragments(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                ip_opts,
                spi,
                seq,
                inner,
                iface.fragment_size,
            )
        }
        "quic" => {
            let mut dcid_buf = [0u8; 20];
            let dcid: &[u8] = if let Some(ref fixed) = out_proto.quic_dcid {
                fixed.as_slice()
            } else {
                let len = out_proto.quic_dcid_len.clamp(4, 20);
                // Derive stable-looking DCID bytes from HID + random tail
                for i in 0..len {
                    dcid_buf[i] = hdr.hid[i % HID_LEN] ^ (0xA5u8.wrapping_add(i as u8));
                }
                &dcid_buf[..len]
            };
            let pn = tx.quic_pn;
            tx.quic_pn = pn.wrapping_add(1);
            if !packet::wrap_quic_short(out_proto.quic_spin, dcid, pn, inner, &mut scratch.wrapped)
            {
                metrics::global()
                    .drop_oversize
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_QUIC_TUNNEL_PORT))
                .unwrap_or(DEFAULT_QUIC_TUNNEL_PORT);
            packet::build_udp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_opts,
                UdpHeaderOpts {
                    compute_checksum: out_proto.udp_checksum,
                },
                &scratch.wrapped,
                iface.fragment_size,
            )
        }
        "dns" => {
            let tx_id = tx.dns_tx_id;
            tx.dns_tx_id = tx_id.wrapping_add(1);
            if !packet::wrap_dns_edns(
                tx_id,
                out_proto.dns_is_response,
                &out_proto.dns_domain,
                out_proto.dns_qtype,
                inner,
                &mut scratch.wrapped,
            ) {
                metrics::global()
                    .drop_oversize
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_DNS_TUNNEL_PORT))
                .unwrap_or(DEFAULT_DNS_TUNNEL_PORT);
            packet::build_udp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_opts,
                UdpHeaderOpts {
                    compute_checksum: out_proto.udp_checksum,
                },
                &scratch.wrapped,
                iface.fragment_size,
            )
        }
        _ => {
            let src_port = policy
                .map(|r| r.outgoing_pool.next_src_port())
                .unwrap_or_else(|| 1024 + (random_u32() % (65535 - 1024 + 1)) as u16);
            let dst_port = policy
                .map(|r| r.outgoing_pool.next_dst_port(DEFAULT_UDP_TUNNEL_PORT))
                .unwrap_or(DEFAULT_UDP_TUNNEL_PORT);
            packet::build_udp_fragments_ex(
                &mut scratch.frames,
                &iface.outgoing_mac,
                &iface.outgoing_gateway_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_opts,
                UdpHeaderOpts {
                    compute_checksum: out_proto.udp_checksum,
                },
                inner,
                iface.fragment_size,
            )
        }
    };

    if views.is_empty() {
        metrics::global()
            .drop_oversize
            .fetch_add(1, Ordering::Relaxed);
        return false;
    }

    if views.len() > 1 {
        metrics::global()
            .frags_sent
            .fetch_add(views.len() as u64, Ordering::Relaxed);
    }

    let mut all_ok = true;
    for v in &views {
        let frame = &scratch.frames[v.offset..v.offset + v.len];
        match sock.send(frame) {
            Ok(n) => {
                metrics::global()
                    .pkts_out_wire
                    .fetch_add(1, Ordering::Relaxed);
                metrics::global().pkts_out.fetch_add(1, Ordering::Relaxed);
                metrics::global()
                    .bytes_out
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) => {
                all_ok = false;
                if let Some(errno) = e.raw_os_error() {
                    metrics::global().account_send_errno(errno);
                } else {
                    metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
                }
                log_debug!(
                    "tunnel: send peer {}...: {}",
                    &peer.hid[..peer.hid.len().min(4)],
                    e
                );
            }
        }
    }
    all_ok
}

// ---- Outer Decapsulation & Policy Verification ----

pub enum DecodeOutcome<'a> {
    Matched {
        peer_idx: usize,
        /// Outer IPv4 source address in host byte order (`u32::from(Ipv4Addr)`).
        src_ip: u32,
        header: TunnelHeader,
        payload: &'a [u8],
    },
    Ignored,
    DroppedFilter,
    DroppedParse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedProto {
    Udp,
    Tcp,
    Icmp,
    Gre,
    Ipip,
    Esp,
    Tls,
    Quic,
    Dns,
}

impl DetectedProto {
    fn matches_mode(self, mode: &str) -> bool {
        match mode {
            "" | "any" => true,
            "udp" => self == Self::Udp,
            "tcp" => self == Self::Tcp,
            "icmp" => self == Self::Icmp,
            "gre" => self == Self::Gre,
            "ipip" => self == Self::Ipip,
            "esp" => self == Self::Esp,
            "tls" => self == Self::Tls,
            "quic" => self == Self::Quic,
            "dns" => self == Self::Dns,
            _ => true,
        }
    }
}

struct UnwrappedMeta<'a> {
    detected: DetectedProto,
    inner: &'a [u8],
    l4_src_port: u16,
    tcp_flags: u8,
    gre_key: Option<u32>,
    esp_spi: Option<u32>,
    quic_dcid: Option<&'a [u8]>,
}

impl<'a> UnwrappedMeta<'a> {
    fn matches_incoming_proto(&self, inc: &Protocol) -> bool {
        if !self.detected.matches_mode(&inc.mode) {
            return false;
        }
        if matches!(self.detected, DetectedProto::Tcp | DetectedProto::Tls) && !inc.flags.is_empty()
        {
            let required = parse_tcp_flags(&inc.flags);
            if (self.tcp_flags & required) != required {
                return false;
            }
        }
        if self.detected == DetectedProto::Gre {
            if let Some(expected_key) = inc.gre_key {
                if self.gre_key != Some(expected_key) {
                    return false;
                }
            }
        }
        if self.detected == DetectedProto::Esp {
            if let Some(expected_spi) = inc.esp_spi {
                if self.esp_spi != Some(expected_spi) {
                    return false;
                }
            }
        }
        if self.detected == DetectedProto::Quic {
            if let Some(ref expected_dcid) = inc.quic_dcid {
                if self.quic_dcid != Some(expected_dcid.as_slice()) {
                    return false;
                }
            }
        }
        true
    }
}

fn try_extract_udp<'a>(
    udp_payload: &'a [u8],
    sp: u16,
    expected_dir: u8,
    cfg: &Config,
) -> Option<(UnwrappedMeta<'a>, TunnelHeader, &'a [u8])> {
    // 1. Direct raw UDP tunnel header
    if let Some((hdr, pl)) = TunnelHeader::decode(udp_payload) {
        if hdr.direction == expected_dir
            && (cfg.hid_map.contains_key(&hdr.hid) || hdr.hid.iter().all(|b| b.is_ascii_graphic()))
        {
            return Some((
                UnwrappedMeta {
                    detected: DetectedProto::Udp,
                    inner: udp_payload,
                    l4_src_port: sp,
                    tcp_flags: 0,
                    gre_key: None,
                    esp_spi: None,
                    quic_dcid: None,
                },
                hdr,
                pl,
            ));
        }
    }

    // 2. DNS EDNS0 framing
    if let Some(dns_inner) = packet::unwrap_dns_edns(udp_payload) {
        if let Some((hdr, pl)) = TunnelHeader::decode(dns_inner) {
            if hdr.direction == expected_dir {
                return Some((
                    UnwrappedMeta {
                        detected: DetectedProto::Dns,
                        inner: dns_inner,
                        l4_src_port: sp,
                        tcp_flags: 0,
                        gre_key: None,
                        esp_spi: None,
                        quic_dcid: None,
                    },
                    hdr,
                    pl,
                ));
            }
        }
    }

    // 3. QUIC Short Header framing (try default DCID length 8 + any configured policy DCID lengths)
    let mut tried = [0usize; 16];
    let mut tried_n = 0usize;
    let mut try_len = |dcid_len: usize| -> Option<(UnwrappedMeta<'a>, TunnelHeader, &'a [u8])> {
        if tried[..tried_n].contains(&dcid_len) {
            return None;
        }
        if tried_n < tried.len() {
            tried[tried_n] = dcid_len;
            tried_n += 1;
        }
        let (dcid, _pn, q_inner) = packet::unwrap_quic_short(udp_payload, dcid_len)?;
        let (hdr, pl) = TunnelHeader::decode(q_inner)?;
        if hdr.direction != expected_dir {
            return None;
        }
        Some((
            UnwrappedMeta {
                detected: DetectedProto::Quic,
                inner: q_inner,
                l4_src_port: sp,
                tcp_flags: 0,
                gre_key: None,
                esp_spi: None,
                quic_dcid: Some(dcid),
            },
            hdr,
            pl,
        ))
    };

    if let Some(found) = try_len(8) {
        return Some(found);
    }
    for rule in &cfg.policy {
        for inc in &rule.incoming_protos {
            if let Some(found) = try_len(inc.quic_dcid_len) {
                return Some(found);
            }
        }
        if let Some(found) = try_len(rule.outgoing_proto.quic_dcid_len) {
            return Some(found);
        }
    }

    None
}

fn try_extract_tcp<'a>(
    tcp_payload: &'a [u8],
    sp: u16,
    flags: u8,
    expected_dir: u8,
    cfg: &Config,
) -> Option<(UnwrappedMeta<'a>, TunnelHeader, &'a [u8])> {
    // 1. TLS 5-byte record framing
    if let Some((_rt, _ver, tls_inner)) = packet::unwrap_tls_record(tcp_payload) {
        if let Some((hdr, pl)) = TunnelHeader::decode(tls_inner) {
            if hdr.direction == expected_dir {
                return Some((
                    UnwrappedMeta {
                        detected: DetectedProto::Tls,
                        inner: tls_inner,
                        l4_src_port: sp,
                        tcp_flags: flags,
                        gre_key: None,
                        esp_spi: None,
                        quic_dcid: None,
                    },
                    hdr,
                    pl,
                ));
            }
        }
    }

    // 2. Direct raw TCP tunnel header
    if let Some((hdr, pl)) = TunnelHeader::decode(tcp_payload) {
        if hdr.direction == expected_dir
            && (cfg.hid_map.contains_key(&hdr.hid) || hdr.hid.iter().all(|b| b.is_ascii_graphic()))
        {
            return Some((
                UnwrappedMeta {
                    detected: DetectedProto::Tcp,
                    inner: tcp_payload,
                    l4_src_port: sp,
                    tcp_flags: flags,
                    gre_key: None,
                    esp_spi: None,
                    quic_dcid: None,
                },
                hdr,
                pl,
            ));
        }
    }

    None
}

/// Decode an inbound L2 Ethernet frame from an `AF_PACKET` socket across all 9
/// supported outer protocols, reassembling IPv4 fragments if needed and enforcing
/// peer HID and incoming policy checks (including multi-protocol incoming lists).
pub fn decode_wire_frame<'a>(
    frame: &'a [u8],
    expected_dir: u8,
    cfg: &Config,
    reassembler: &mut FragReassembler,
    reassembled_buf: &'a mut Vec<u8>,
    now: Instant,
) -> DecodeOutcome<'a> {
    if frame.len() < ETH_HLEN + IP_HLEN {
        return DecodeOutcome::Ignored;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_IP {
        return DecodeOutcome::Ignored;
    }

    let ip = &frame[ETH_HLEN..];
    let version = ip[0] >> 4;
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if version != 4 || ihl < IP_HLEN || ip.len() < ihl {
        return DecodeOutcome::DroppedParse;
    }

    let ip_total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ip_total_len < ihl || ip_total_len > ip.len() {
        return DecodeOutcome::DroppedParse;
    }

    let ip_id = u16::from_be_bytes([ip[4], ip[5]]);
    let frag_field = u16::from_be_bytes([ip[6], ip[7]]);
    let more_frags = (frag_field & 0x2000) != 0;
    let frag_off = ((frag_field & 0x1FFF) as usize) * 8;
    let ip_proto = ip[9];
    let src_ip = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
    let dst_ip = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]);

    if !matches!(
        ip_proto,
        IPPROTO_UDP | IPPROTO_TCP | IPPROTO_ICMP | IPPROTO_GRE | IPPROTO_IPIP | IPPROTO_ESP
    ) {
        return DecodeOutcome::Ignored;
    }

    let l4_slice: &[u8] = if more_frags || frag_off > 0 {
        let Some(done) = reassembler.push(
            src_ip,
            dst_ip,
            ip_id,
            ip_proto,
            frag_off,
            more_frags,
            &ip[ihl..ip_total_len],
            now,
        ) else {
            return DecodeOutcome::Ignored;
        };
        *reassembled_buf = done;
        reassembled_buf.as_slice()
    } else {
        &ip[ihl..ip_total_len]
    };

    let (meta, header, payload) = match ip_proto {
        IPPROTO_UDP => {
            if l4_slice.len() < UDP_HLEN {
                return DecodeOutcome::Ignored;
            }
            let sp = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let udp_len = u16::from_be_bytes([l4_slice[4], l4_slice[5]]) as usize;
            if udp_len < UDP_HLEN || udp_len > l4_slice.len() {
                return DecodeOutcome::DroppedParse;
            }
            let Some(found) = try_extract_udp(&l4_slice[UDP_HLEN..udp_len], sp, expected_dir, cfg)
            else {
                return DecodeOutcome::Ignored;
            };
            found
        }
        IPPROTO_TCP => {
            if l4_slice.len() < TCP_HLEN {
                return DecodeOutcome::Ignored;
            }
            let sp = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let data_off = ((l4_slice[12] >> 4) as usize) * 4;
            if data_off < TCP_HLEN || data_off > l4_slice.len() {
                return DecodeOutcome::DroppedParse;
            }
            let flags = l4_slice[13];
            let Some(found) = try_extract_tcp(&l4_slice[data_off..], sp, flags, expected_dir, cfg)
            else {
                return DecodeOutcome::Ignored;
            };
            found
        }
        IPPROTO_ICMP => {
            if l4_slice.len() < ICMP_HLEN {
                return DecodeOutcome::Ignored;
            }
            let inner = &l4_slice[ICMP_HLEN..];
            let Some((hdr, pl)) = TunnelHeader::decode(inner) else {
                return DecodeOutcome::Ignored;
            };
            if hdr.direction != expected_dir {
                return DecodeOutcome::Ignored;
            }
            (
                UnwrappedMeta {
                    detected: DetectedProto::Icmp,
                    inner,
                    l4_src_port: 0,
                    tcp_flags: 0,
                    gre_key: None,
                    esp_spi: None,
                    quic_dcid: None,
                },
                hdr,
                pl,
            )
        }
        IPPROTO_GRE => {
            let Some(gre) = packet::unwrap_gre(l4_slice) else {
                return DecodeOutcome::Ignored;
            };
            let Some((hdr, pl)) = TunnelHeader::decode(gre.payload) else {
                return DecodeOutcome::Ignored;
            };
            if hdr.direction != expected_dir {
                return DecodeOutcome::Ignored;
            }
            (
                UnwrappedMeta {
                    detected: DetectedProto::Gre,
                    inner: gre.payload,
                    l4_src_port: 0,
                    tcp_flags: 0,
                    gre_key: gre.key,
                    esp_spi: None,
                    quic_dcid: None,
                },
                hdr,
                pl,
            )
        }
        IPPROTO_IPIP => {
            let Some(inner) = packet::unwrap_ipip(l4_slice) else {
                return DecodeOutcome::Ignored;
            };
            let Some((hdr, pl)) = TunnelHeader::decode(inner) else {
                return DecodeOutcome::Ignored;
            };
            if hdr.direction != expected_dir {
                return DecodeOutcome::Ignored;
            }
            (
                UnwrappedMeta {
                    detected: DetectedProto::Ipip,
                    inner,
                    l4_src_port: 0,
                    tcp_flags: 0,
                    gre_key: None,
                    esp_spi: None,
                    quic_dcid: None,
                },
                hdr,
                pl,
            )
        }
        IPPROTO_ESP => {
            let Some((spi, _seq, inner)) = packet::unwrap_esp(l4_slice) else {
                return DecodeOutcome::Ignored;
            };
            let Some((hdr, pl)) = TunnelHeader::decode(inner) else {
                return DecodeOutcome::Ignored;
            };
            if hdr.direction != expected_dir {
                return DecodeOutcome::Ignored;
            }
            (
                UnwrappedMeta {
                    detected: DetectedProto::Esp,
                    inner,
                    l4_src_port: 0,
                    tcp_flags: 0,
                    gre_key: None,
                    esp_spi: Some(spi),
                    quic_dcid: None,
                },
                hdr,
                pl,
            )
        }
        _ => return DecodeOutcome::Ignored,
    };

    let Some(&peer_idx) = cfg.hid_map.get(&header.hid) else {
        if header.hid.iter().all(|b| b.is_ascii_graphic())
            && meta.inner.len() >= TUNNEL_HLEN + header.payload_len as usize
        {
            log_debug_rate!(
                1000,
                "tunnel: unknown HID '{}' dropped",
                String::from_utf8_lossy(&header.hid).escape_debug()
            );
            return DecodeOutcome::DroppedFilter;
        }
        return DecodeOutcome::Ignored;
    };

    let Some(peer) = cfg.peers.get(peer_idx) else {
        return DecodeOutcome::DroppedFilter;
    };

    // Enforce incoming policy rules if configured on peer.
    if peer.policy_index >= 0 {
        if let Some(rule) = cfg.policy.get(peer.policy_index as usize) {
            let proto_ok = rule.incoming_protos.is_empty()
                || rule
                    .incoming_protos
                    .iter()
                    .any(|inc| meta.matches_incoming_proto(inc));
            if !proto_ok {
                return DecodeOutcome::DroppedFilter;
            }
            if !rule.incoming_pool.matches_host(src_ip, meta.l4_src_port) {
                return DecodeOutcome::DroppedFilter;
            }
        }
    }

    DecodeOutcome::Matched {
        peer_idx,
        src_ip,
        header,
        payload,
    }
}

pub enum DecryptResult {
    Plaintext,
    Decrypted(Vec<u8>),
    Handshake,
    Probe,
    DropFilter,
    KeyMismatch,
}

/// Verify and (when policy encryption is enabled) decrypt a matched wire packet.
pub fn decrypt_if_needed(
    policy: Option<&FirewallRule>,
    header: &TunnelHeader,
    wire_payload: &[u8],
    tx_state: &mut PeerTxState,
    now: Instant,
) -> DecryptResult {
    if header.msg_type.is_handshake() {
        return DecryptResult::Handshake;
    }
    if header.msg_type.is_probe() {
        return DecryptResult::Probe;
    }

    let enc_enabled = policy.is_some_and(|r| r.encryption.enabled);
    if !enc_enabled {
        if header.crypto_suite != CipherSuite::None {
            return DecryptResult::DropFilter;
        }
        return DecryptResult::Plaintext;
    }

    if header.crypto_suite == CipherSuite::None {
        return DecryptResult::DropFilter;
    }

    let aad = header.aad_bytes();
    let mut pt = Vec::with_capacity(wire_payload.len());
    if tx_state
        .crypto
        .decrypt(header.crypto_suite, &aad, wire_payload, &mut pt, now)
    {
        DecryptResult::Decrypted(pt)
    } else {
        DecryptResult::KeyMismatch
    }
}

// ---- Non-blocking Socket Helpers ----

fn set_reuseaddr(fd: RawFd) {
    let yes: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &yes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

pub fn bind_udp_nonblocking(addr: SocketAddrV4) -> Result<UdpSocket> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::socket_io("socket(UDP)", io::Error::last_os_error()));
    }
    set_reuseaddr(fd);

    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = addr.port().to_be();
    sin.sin_addr = libc::in_addr {
        s_addr: u32::from(*addr.ip()).to_be(),
    };

    let rc = unsafe {
        libc::bind(
            fd,
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(Error::socket_io("bind(udp)", e));
    }

    // SAFETY: `fd` is a newly created, bound AF_INET SOCK_DGRAM descriptor.
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

pub fn bind_tcp_listener_nonblocking(addr: SocketAddrV4) -> Result<TcpListener> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::socket_io("socket(TCP)", io::Error::last_os_error()));
    }
    set_reuseaddr(fd);

    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = addr.port().to_be();
    sin.sin_addr = libc::in_addr {
        s_addr: u32::from(*addr.ip()).to_be(),
    };

    let rc = unsafe {
        libc::bind(
            fd,
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(Error::socket_io("bind(tcp)", e));
    }

    let rc = unsafe { libc::listen(fd, 128) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(Error::socket_io("listen(tcp)", e));
    }

    // SAFETY: `fd` is a newly created, listening AF_INET SOCK_STREAM descriptor.
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

/// Initiate a non-blocking TCP connection. Returns `(stream, is_connected_immediately)`.
pub fn connect_tcp_nonblocking(addr: SocketAddrV4) -> io::Result<(TcpStream, bool)> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let nodelay: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &nodelay as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = addr.port().to_be();
    sin.sin_addr = libc::in_addr {
        s_addr: u32::from(*addr.ip()).to_be(),
    };

    let rc = unsafe {
        libc::connect(
            fd,
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };

    if rc == 0 {
        // SAFETY: `fd` is a valid connected TCP socket.
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, true));
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINPROGRESS) {
        // SAFETY: `fd` is a valid non-blocking TCP socket with connect in progress.
        return Ok((unsafe { TcpStream::from_raw_fd(fd) }, false));
    }

    unsafe {
        libc::close(fd);
    }
    Err(err)
}

pub fn check_tcp_connect_error(fd: RawFd) -> io::Result<()> {
    let mut err_val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut err_val as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if err_val != 0 {
        return Err(io::Error::from_raw_os_error(err_val));
    }
    Ok(())
}

// ---- Reliable Ordered TCP-over-Tunnel Stream State ----

#[derive(Debug, Clone)]
pub struct SentChunk {
    pub seq: u32,
    pub msg_type: MsgType,
    pub data: Vec<u8>,
    pub last_sent: Instant,
    pub retries: u8,
}

#[derive(Debug)]
pub struct TcpStreamState {
    pub tx_local: VecDeque<u8>,
    pub next_send_seq: u32,
    pub unacked: VecDeque<SentChunk>,
    pub next_recv_seq: u32,
    pub ooo_buf: BTreeMap<u32, Vec<u8>>,
    pub remote_fin_seq: Option<u32>,
    pub remote_fin_delivered: bool,
    pub local_eof: bool,
    pub local_fin_sent: bool,
    pub open_acked: bool,
    pub open_last_sent: Instant,
    pub open_retries: u8,
    pub last_activity: Instant,
}

impl TcpStreamState {
    pub fn new(open_acked: bool, now: Instant) -> Self {
        Self {
            tx_local: VecDeque::new(),
            next_send_seq: 0,
            unacked: VecDeque::new(),
            next_recv_seq: 0,
            ooo_buf: BTreeMap::new(),
            remote_fin_seq: None,
            remote_fin_delivered: false,
            local_eof: false,
            local_fin_sent: false,
            open_acked,
            open_last_sent: now,
            open_retries: 0,
            last_activity: now,
        }
    }

    pub fn can_send_more(&self) -> bool {
        self.open_acked && !self.local_eof && self.unacked.len() < MAX_TCP_WINDOW
    }

    pub fn push_outbound_chunk(&mut self, data: Vec<u8>, now: Instant) -> u32 {
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        self.unacked.push_back(SentChunk {
            seq,
            msg_type: MsgType::TcpData,
            data,
            last_sent: now,
            retries: 0,
        });
        self.last_activity = now;
        seq
    }

    pub fn push_outbound_fin(&mut self, now: Instant) -> Option<u32> {
        if self.local_fin_sent {
            return None;
        }
        self.local_eof = true;
        self.local_fin_sent = true;
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        self.unacked.push_back(SentChunk {
            seq,
            msg_type: MsgType::TcpFin,
            data: Vec::new(),
            last_sent: now,
            retries: 0,
        });
        self.last_activity = now;
        Some(seq)
    }

    pub fn on_ack(&mut self, ack_seq: u32, now: Instant) {
        self.last_activity = now;
        while let Some(front) = self.unacked.front() {
            if seq_lt(front.seq, ack_seq) {
                self.unacked.pop_front();
            } else {
                break;
            }
        }
    }

    /// Process an inbound `TcpData` chunk. Returns `(should_send_ack, ack_seq)`.
    pub fn on_data(&mut self, seq: u32, data: &[u8], now: Instant) -> (bool, u32) {
        self.last_activity = now;
        if seq == self.next_recv_seq {
            if self.tx_local.len().saturating_add(data.len()) <= MAX_TX_LOCAL_BYTES {
                self.tx_local.extend(data);
                self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
                while let Some(next_chunk) = self.ooo_buf.remove(&self.next_recv_seq) {
                    if self.tx_local.len().saturating_add(next_chunk.len()) > MAX_TX_LOCAL_BYTES {
                        self.ooo_buf.insert(self.next_recv_seq, next_chunk);
                        break;
                    }
                    self.tx_local.extend(&next_chunk);
                    self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
                }
                self.advance_fin_if_ready();
            }
            (true, self.next_recv_seq)
        } else if seq_lt(self.next_recv_seq, seq) {
            if self.ooo_buf.len() < MAX_OOO_CHUNKS {
                self.ooo_buf.entry(seq).or_insert_with(|| data.to_vec());
            }
            (true, self.next_recv_seq)
        } else {
            (true, self.next_recv_seq)
        }
    }

    /// Process an inbound `TcpFin` at sequence `seq`. Returns `(should_send_ack, ack_seq)`.
    pub fn on_fin(&mut self, seq: u32, now: Instant) -> (bool, u32) {
        self.last_activity = now;
        if self.remote_fin_seq.is_none() {
            self.remote_fin_seq = Some(seq);
        }
        self.advance_fin_if_ready();
        (true, self.next_recv_seq)
    }

    fn advance_fin_if_ready(&mut self) {
        if let Some(fin_seq) = self.remote_fin_seq {
            if self.next_recv_seq == fin_seq {
                self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
            }
        }
    }

    pub fn flush_local(&mut self, stream: &mut TcpStream) -> io::Result<()> {
        while !self.tx_local.is_empty() {
            let (front, _) = self.tx_local.as_slices();
            if front.is_empty() {
                self.tx_local.make_contiguous();
                continue;
            }
            match stream.write(front) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tcp local write returned 0",
                    ));
                }
                Ok(n) => {
                    self.tx_local.drain(..n);
                    metrics::global()
                        .pkts_out_local
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }

        if let Some(fin_seq) = self.remote_fin_seq {
            if !self.remote_fin_delivered
                && self.tx_local.is_empty()
                && !seq_lt(self.next_recv_seq, fin_seq.wrapping_add(1))
            {
                let _ = stream.shutdown(Shutdown::Write);
                self.remote_fin_delivered = true;
            }
        }

        Ok(())
    }

    pub fn is_fully_closed(&self) -> bool {
        self.local_fin_sent && self.unacked.is_empty() && self.remote_fin_delivered
    }

    pub fn is_timed_out(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity) > TCP_SESSION_TIMEOUT
    }

    pub fn desired_epoll_events(&self, connected: bool) -> u32 {
        let mut ev = 0u32;
        if !connected || !self.tx_local.is_empty() {
            ev |= libc::EPOLLOUT as u32;
        }
        if connected && self.can_send_more() {
            ev |= libc::EPOLLIN as u32;
        }
        ev | (libc::EPOLLRDHUP as u32)
    }
}

/// Serial-number comparison (`a < b` modulo 2^32).
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub fn make_tcp_stream_nonblocking(stream: &TcpStream) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.set_nodelay(true);
    let _ = stream.as_raw_fd();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tunnel_header_roundtrip() {
        let hdr = TunnelHeader {
            hid: *b"servernode",
            redirect_ip: [192, 168, 1, 100],
            redirect_port: 9000,
            direction: DIR_C2S,
            msg_type: MsgType::UdpData,
            crypto_suite: CipherSuite::ChaCha20Poly1305,
            session_id: 0x1122_3344,
            seq: 42,
            payload_len: 5,
        };
        let mut buf = [0u8; 128];
        let n = hdr.encode_into(&mut buf, b"hello").unwrap();
        assert_eq!(n, TUNNEL_HLEN + 5);

        let (dec, pl) = TunnelHeader::decode(&buf[..n]).unwrap();
        assert_eq!(dec, hdr);
        assert_eq!(pl, b"hello");

        // Trailing random padding bytes beyond payload_len are ignored cleanly.
        buf[n..n + 20].fill(0xAA);
        let (dec2, pl2) = TunnelHeader::decode(&buf[..n + 20]).unwrap();
        assert_eq!(dec2, hdr);
        assert_eq!(pl2, b"hello");
    }

    #[test]
    fn test_frag_reassembler_out_of_order_and_duplicate() {
        let mut r = FragReassembler::new();
        let now = Instant::now();
        let full = b"0123456789abcdef01234567";
        assert!(r
            .push(1, 2, 77, IPPROTO_UDP, 16, false, &full[16..], now)
            .is_none());
        assert!(r
            .push(1, 2, 77, IPPROTO_UDP, 8, true, &full[8..16], now)
            .is_none());
        assert!(r
            .push(1, 2, 77, IPPROTO_UDP, 8, true, &full[8..16], now)
            .is_none());
        let out = r
            .push(1, 2, 77, IPPROTO_UDP, 0, true, &full[0..8], now)
            .expect("should reassemble");
        assert_eq!(out.as_slice(), full);
    }

    #[test]
    fn test_tcp_stream_state_reordering_and_fin() {
        let now = Instant::now();
        let mut st = TcpStreamState::new(true, now);

        let (ack1, seq1) = st.on_data(1, b"world", now);
        assert!(ack1);
        assert_eq!(seq1, 0);
        assert!(st.tx_local.is_empty());

        let (_, seq_fin) = st.on_fin(2, now);
        assert_eq!(seq_fin, 0);

        let (ack0, seq0) = st.on_data(0, b"hello", now);
        assert!(ack0);
        assert_eq!(seq0, 3);
        let collected: Vec<u8> = st.tx_local.iter().copied().collect();
        assert_eq!(collected, b"helloworld");

        let (_, seq_dup) = st.on_data(0, b"hello", now);
        assert_eq!(seq_dup, 3);
        assert_eq!(st.tx_local.len(), 10);
    }
}
