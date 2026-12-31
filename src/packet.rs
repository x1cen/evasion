//! Raw Ethernet/IP/TCP/UDP/ICMP packet builder.
//!
//! All single-frame builders write into caller-supplied byte slices with zero
//! heap allocation on the hot path. Fragmentation helpers lay every fragment
//! contiguously inside a caller-supplied buffer.

use crate::rng::random_u32;
use std::sync::atomic::{AtomicI32, AtomicU16, AtomicU32, Ordering};

// ---- wire constants ----
pub const ETH_HLEN: usize = 14;
pub const IP_HLEN: usize = 20;
pub const TCP_HLEN: usize = 20;
pub const UDP_HLEN: usize = 8;
pub const ICMP_HLEN: usize = 8;
pub const HID_HLEN: usize = 16;
pub const MAX_PACKET: usize = 9216;
pub const PKT_MAX_FRAGS: usize = 64;

pub const ETH_P_IP: u16 = 0x0800;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_IPIP: u8 = 4;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_GRE: u8 = 47;
pub const IPPROTO_ESP: u8 = 50;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

// ---- TCP seq/ack policy ----

#[allow(dead_code)] // Legacy global TCP seq policy API retained for unit tests
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPolicy {
    Fixed,
    Random,
    Sequential,
}

static G_TCP_POLICY: AtomicI32 = AtomicI32::new(0);
static G_TCP_SEQ_BASE: AtomicU32 = AtomicU32::new(0x1234_5678);
static G_TCP_ACK_BASE: AtomicU32 = AtomicU32::new(0x8765_4321);
static G_TCP_SEQ_WALK: AtomicU32 = AtomicU32::new(0x1234_5678);

#[allow(dead_code)] // Legacy global TCP seq policy API retained for unit tests
pub fn set_tcp_policy(mode: TcpPolicy, base_seq: u32, base_ack: u32) {
    G_TCP_POLICY.store(mode as i32, Ordering::Relaxed);
    G_TCP_SEQ_BASE.store(base_seq, Ordering::Relaxed);
    G_TCP_ACK_BASE.store(base_ack, Ordering::Relaxed);
    G_TCP_SEQ_WALK.store(base_seq, Ordering::Relaxed);
}

#[allow(dead_code)] // Used by legacy build_tcp / build_tcp_fragments wrappers
fn tcp_seq_ack(payload_len: u16) -> (u32, u32) {
    let policy = G_TCP_POLICY.load(Ordering::Relaxed);
    match policy {
        1 => (random_u32(), random_u32()),
        2 => {
            let seq = G_TCP_SEQ_WALK.fetch_add(payload_len as u32, Ordering::Relaxed);
            (seq, G_TCP_ACK_BASE.load(Ordering::Relaxed))
        }
        _ => (
            G_TCP_SEQ_BASE.load(Ordering::Relaxed),
            G_TCP_ACK_BASE.load(Ordering::Relaxed),
        ),
    }
}

// ---- atomic IP ID ----
static G_IP_ID: AtomicU16 = AtomicU16::new(0);
static G_ICMP_SEQ: AtomicU16 = AtomicU16::new(0);

fn next_ip_id() -> u16 {
    G_IP_ID.fetch_add(1, Ordering::Relaxed)
}

fn next_icmp_seq() -> u16 {
    G_ICMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

// ---- Internet checksum (RFC 1071) ----

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn tcp_udp_checksum(src_ip: u32, dst_ip: u32, proto: u8, segment: &[u8]) -> u16 {
    // pseudo-header: src(4) dst(4) zero(1) proto(1) len(2)
    let len = segment.len() as u16;
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.to_be_bytes());
    pseudo[4..8].copy_from_slice(&dst_ip.to_be_bytes());
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&len.to_be_bytes());

    let mut sum: u32 = 0;
    for chunk in pseudo.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in segment.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            (chunk[0] as u16) << 8
        };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    // RFC 768: a computed UDP checksum of 0x0000 MUST be transmitted as 0xFFFF.
    if proto == IPPROTO_UDP && csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

// ---- Ethernet header ----

fn write_eth(buf: &mut [u8], src_mac: &[u8; 6], dst_mac: &[u8; 6]) {
    buf[0..6].copy_from_slice(dst_mac);
    buf[6..12].copy_from_slice(src_mac);
    buf[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
}

// ---- IPv4 header ----

#[allow(clippy::too_many_arguments)]
fn write_ip(
    buf: &mut [u8],
    src_ip: u32,
    dst_ip: u32,
    proto: u8,
    total_len: u16,
    ip_id: u16,
    frag_off: u16,
    more_frags: bool,
) {
    buf[0] = 0x45; // version=4, IHL=5
    buf[1] = 0x00; // DSCP/ECN
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&ip_id.to_be_bytes());
    let frag_field = (frag_off & 0x1FFF) | if more_frags { 0x2000 } else { 0 };
    buf[6..8].copy_from_slice(&frag_field.to_be_bytes());
    buf[8] = 64; // TTL
    buf[9] = proto;
    buf[10..12].copy_from_slice(&[0, 0]); // checksum placeholder
    buf[12..16].copy_from_slice(&src_ip.to_be_bytes());
    buf[16..20].copy_from_slice(&dst_ip.to_be_bytes());
    let csum = checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
}

// ---- TCP ----

#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: &[u8],
) -> usize {
    let (seq, ack) = tcp_seq_ack(payload.len().min(u16::MAX as usize) as u16);
    build_tcp_with_seq(
        buf, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, flags, seq, ack, payload,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_with_seq(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> usize {
    let pl_len = payload.len();
    let ip_total = match IP_HLEN
        .checked_add(TCP_HLEN)
        .and_then(|v| v.checked_add(pl_len))
    {
        Some(v) if v <= u16::MAX as usize => v,
        _ => return 0,
    };
    let total = ETH_HLEN + ip_total;
    if total > buf.len() {
        return 0;
    }

    write_eth(&mut buf[..ETH_HLEN], src_mac, dst_mac);
    write_ip(
        &mut buf[ETH_HLEN..ETH_HLEN + IP_HLEN],
        src_ip,
        dst_ip,
        IPPROTO_TCP,
        ip_total as u16,
        next_ip_id(),
        0,
        false,
    );

    let tcp = &mut buf[ETH_HLEN + IP_HLEN..ETH_HLEN + IP_HLEN + TCP_HLEN];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&8192u16.to_be_bytes()); // window
    tcp[16..18].copy_from_slice(&[0, 0]); // checksum placeholder
    tcp[18..20].copy_from_slice(&[0, 0]); // urgent pointer

    buf[ETH_HLEN + IP_HLEN + TCP_HLEN..total].copy_from_slice(payload);

    let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_TCP, &buf[ETH_HLEN + IP_HLEN..total]);
    buf[ETH_HLEN + IP_HLEN + 16..ETH_HLEN + IP_HLEN + 18].copy_from_slice(&csum.to_be_bytes());

    total
}

// ---- UDP ----

#[allow(clippy::too_many_arguments)]
pub fn build_udp(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> usize {
    let pl_len = payload.len();
    let ip_total = match IP_HLEN
        .checked_add(UDP_HLEN)
        .and_then(|v| v.checked_add(pl_len))
    {
        Some(v) if v <= u16::MAX as usize => v,
        _ => return 0,
    };
    let total = ETH_HLEN + ip_total;
    if total > buf.len() {
        return 0;
    }

    write_eth(&mut buf[..ETH_HLEN], src_mac, dst_mac);
    write_ip(
        &mut buf[ETH_HLEN..ETH_HLEN + IP_HLEN],
        src_ip,
        dst_ip,
        IPPROTO_UDP,
        ip_total as u16,
        next_ip_id(),
        0,
        false,
    );

    let udp = &mut buf[ETH_HLEN + IP_HLEN..ETH_HLEN + IP_HLEN + UDP_HLEN];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&((UDP_HLEN + pl_len) as u16).to_be_bytes());
    udp[6..8].copy_from_slice(&[0, 0]); // checksum placeholder

    buf[ETH_HLEN + IP_HLEN + UDP_HLEN..total].copy_from_slice(payload);

    let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_UDP, &buf[ETH_HLEN + IP_HLEN..total]);
    buf[ETH_HLEN + IP_HLEN + 6..ETH_HLEN + IP_HLEN + 8].copy_from_slice(&csum.to_be_bytes());

    total
}

// ---- ICMP ----

#[allow(clippy::too_many_arguments)]
pub fn build_icmp(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    icmp_type: u8,
    icmp_code: u8,
    payload: &[u8],
) -> usize {
    let pl_len = payload.len();
    let ip_total = match IP_HLEN
        .checked_add(ICMP_HLEN)
        .and_then(|v| v.checked_add(pl_len))
    {
        Some(v) if v <= u16::MAX as usize => v,
        _ => return 0,
    };
    let total = ETH_HLEN + ip_total;
    if total > buf.len() {
        return 0;
    }

    write_eth(&mut buf[..ETH_HLEN], src_mac, dst_mac);
    write_ip(
        &mut buf[ETH_HLEN..ETH_HLEN + IP_HLEN],
        src_ip,
        dst_ip,
        IPPROTO_ICMP,
        ip_total as u16,
        next_ip_id(),
        0,
        false,
    );

    let icmp = &mut buf[ETH_HLEN + IP_HLEN..ETH_HLEN + IP_HLEN + ICMP_HLEN];
    icmp[0] = icmp_type;
    icmp[1] = icmp_code;
    icmp[2..4].copy_from_slice(&[0, 0]); // checksum placeholder
    icmp[4..6].copy_from_slice(&1u16.to_be_bytes()); // id
    icmp[6..8].copy_from_slice(&next_icmp_seq().to_be_bytes());

    buf[ETH_HLEN + IP_HLEN + ICMP_HLEN..total].copy_from_slice(payload);

    let icmp_start = ETH_HLEN + IP_HLEN;
    let csum = checksum(&buf[icmp_start..total]);
    buf[icmp_start + 2..icmp_start + 4].copy_from_slice(&csum.to_be_bytes());

    total
}

// ---- Fragmentation ----

/// A view into a contiguous buffer at a specific offset + length.
#[derive(Debug, Clone, Copy)]
pub struct FrameView {
    pub offset: usize,
    pub len: usize,
}

/// Build IP-fragmented TCP frames into `buf`.
/// Returns an empty `Vec` if `fragment_size` is invalid, payload exceeds IPv4
/// limits, or `buf` / `PKT_MAX_FRAGS` is insufficient.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let (seq, ack) = tcp_seq_ack(payload.len().min(u16::MAX as usize) as u16);
    build_tcp_fragments_with_seq(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        seq,
        ack,
        payload,
        fragment_size,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_fragments_with_seq(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    build_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_TCP,
        src_port,
        dst_port,
        flags,
        seq,
        ack,
        0,
        0,
        payload,
        fragment_size,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_udp_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    build_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_UDP,
        src_port,
        dst_port,
        0,
        0,
        0,
        0,
        0,
        payload,
        fragment_size,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_icmp_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    icmp_type: u8,
    icmp_code: u8,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    build_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_ICMP,
        0,
        0,
        0,
        0,
        0,
        icmp_type,
        icmp_code,
        payload,
        fragment_size,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    tcp_seq: u32,
    tcp_ack: u32,
    icmp_type: u8,
    icmp_code: u8,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let transport_hlen = match proto {
        IPPROTO_TCP => TCP_HLEN,
        IPPROTO_UDP => UDP_HLEN,
        IPPROTO_ICMP => ICMP_HLEN,
        _ => return Vec::new(),
    };

    let transport_payload = payload;
    let total_transport = match transport_hlen.checked_add(transport_payload.len()) {
        Some(v) if IP_HLEN + v <= u16::MAX as usize => v,
        _ => return Vec::new(),
    };

    let ip_mtu = (fragment_size as usize).saturating_sub(ETH_HLEN + IP_HLEN);
    if total_transport <= ip_mtu {
        let len = match proto {
            IPPROTO_TCP => build_tcp_with_seq(
                buf,
                src_mac,
                dst_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
                tcp_seq,
                tcp_ack,
                transport_payload,
            ),
            IPPROTO_UDP => build_udp(
                buf,
                src_mac,
                dst_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                transport_payload,
            ),
            IPPROTO_ICMP => build_icmp(
                buf,
                src_mac,
                dst_mac,
                src_ip,
                dst_ip,
                icmp_type,
                icmp_code,
                transport_payload,
            ),
            _ => 0,
        };
        if len == 0 {
            return Vec::new();
        }
        return vec![FrameView { offset: 0, len }];
    }

    // IPv4 fragment offset is in 8-byte units; require at least one 8-byte chunk.
    let max_data_per_frag = (ip_mtu / 8) * 8;
    if max_data_per_frag == 0 {
        return Vec::new();
    }

    let mut scratch = vec![0u8; total_transport];
    match proto {
        IPPROTO_TCP => {
            scratch[0..2].copy_from_slice(&src_port.to_be_bytes());
            scratch[2..4].copy_from_slice(&dst_port.to_be_bytes());
            scratch[4..8].copy_from_slice(&tcp_seq.to_be_bytes());
            scratch[8..12].copy_from_slice(&tcp_ack.to_be_bytes());
            scratch[12] = 0x50;
            scratch[13] = tcp_flags;
            scratch[14..16].copy_from_slice(&8192u16.to_be_bytes());
            scratch[16..18].copy_from_slice(&[0, 0]);
            scratch[18..20].copy_from_slice(&[0, 0]);
            scratch[TCP_HLEN..].copy_from_slice(transport_payload);
            let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_TCP, &scratch);
            scratch[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        IPPROTO_UDP => {
            scratch[0..2].copy_from_slice(&src_port.to_be_bytes());
            scratch[2..4].copy_from_slice(&dst_port.to_be_bytes());
            scratch[4..6].copy_from_slice(&(total_transport as u16).to_be_bytes());
            scratch[6..8].copy_from_slice(&[0, 0]);
            scratch[UDP_HLEN..].copy_from_slice(transport_payload);
            let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_UDP, &scratch);
            scratch[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        IPPROTO_ICMP => {
            scratch[0] = icmp_type;
            scratch[1] = icmp_code;
            scratch[2..4].copy_from_slice(&[0, 0]);
            scratch[4..6].copy_from_slice(&1u16.to_be_bytes());
            scratch[6..8].copy_from_slice(&next_icmp_seq().to_be_bytes());
            scratch[ICMP_HLEN..].copy_from_slice(transport_payload);
            let csum = checksum(&scratch);
            scratch[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        _ => return Vec::new(),
    }

    let ip_id = next_ip_id();
    let mut views = Vec::new();
    let mut offset_8 = 0usize;
    let mut buf_offset = 0usize;

    let data = &scratch;
    let mut remaining = data.len();
    let mut pos = 0usize;

    while remaining > 0 {
        if views.len() >= PKT_MAX_FRAGS || (offset_8 / 8) > 0x1FFF {
            return Vec::new();
        }
        let chunk_len = remaining.min(max_data_per_frag);
        let more = remaining > chunk_len;
        let frame_len = ETH_HLEN + IP_HLEN + chunk_len;
        let Some(end) = buf_offset.checked_add(frame_len) else {
            return Vec::new();
        };
        if end > buf.len() {
            return Vec::new();
        }

        let frame = &mut buf[buf_offset..end];
        write_eth(&mut frame[..ETH_HLEN], src_mac, dst_mac);
        write_ip(
            &mut frame[ETH_HLEN..ETH_HLEN + IP_HLEN],
            src_ip,
            dst_ip,
            proto,
            (IP_HLEN + chunk_len) as u16,
            ip_id,
            (offset_8 / 8) as u16,
            more,
        );
        frame[ETH_HLEN + IP_HLEN..frame_len].copy_from_slice(&data[pos..pos + chunk_len]);

        views.push(FrameView {
            offset: buf_offset,
            len: frame_len,
        });

        pos += chunk_len;
        offset_8 += chunk_len;
        remaining -= chunk_len;
        buf_offset = end;
    }

    views
}

// ---- TCP flags parser ----

pub fn parse_tcp_flags(s: &str) -> u8 {
    let mut flags = 0u8;
    for token in s.split(['+', ',', '|', ' ']) {
        flags |= match token.trim().to_lowercase().as_str() {
            "fin" => TCP_FIN,
            "syn" => TCP_SYN,
            "rst" => TCP_RST,
            "psh" => TCP_PSH,
            "ack" => TCP_ACK,
            "urg" => TCP_URG,
            _ => 0,
        };
    }
    flags
}

// ---- Extended IPv4 / L4 Options & Additional Internet-Routable Protocols ----

pub const EDNS_OPT_TUNNEL: u16 = 65001;

/// Configurable outer IPv4 header fields applied across all protocols.
#[derive(Debug, Clone, Copy)]
pub struct IpOptions {
    pub ttl: u8,
    pub dscp_tos: u8,
    pub dont_fragment: bool,
    /// Explicit IPv4 Identification; `None` uses the atomic sequential counter.
    pub ip_id: Option<u16>,
}

impl Default for IpOptions {
    fn default() -> Self {
        Self {
            ttl: 64,
            dscp_tos: 0,
            dont_fragment: false,
            ip_id: None,
        }
    }
}

/// Configurable TCP header fields and optional RFC 793/2018/7323 options.
#[derive(Debug, Clone, Copy)]
pub struct TcpHeaderOpts {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_perm: bool,
    pub timestamps: Option<(u32, u32)>,
}

impl Default for TcpHeaderOpts {
    fn default() -> Self {
        Self {
            flags: TCP_PSH | TCP_ACK,
            seq: 0x1234_5678,
            ack: 0x8765_4321,
            window: 8192,
            mss: None,
            wscale: None,
            sack_perm: false,
            timestamps: None,
        }
    }
}

/// Configurable ICMP header fields.
#[derive(Debug, Clone, Copy)]
pub struct IcmpHeaderOpts {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
}

impl Default for IcmpHeaderOpts {
    fn default() -> Self {
        Self {
            icmp_type: 8,
            icmp_code: 0,
            icmp_id: 1,
            icmp_seq: 1,
        }
    }
}

/// Configurable UDP header fields.
#[derive(Debug, Clone, Copy)]
pub struct UdpHeaderOpts {
    /// When `false`, sets UDP checksum to `0x0000` (allowed on IPv4 per RFC 768).
    pub compute_checksum: bool,
}

impl Default for UdpHeaderOpts {
    fn default() -> Self {
        Self {
            compute_checksum: true,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_ip_ex(
    buf: &mut [u8],
    src_ip: u32,
    dst_ip: u32,
    proto: u8,
    total_len: u16,
    ip_id: u16,
    frag_off: u16,
    more_frags: bool,
    ip_opts: IpOptions,
) {
    buf[0] = 0x45; // version=4, IHL=5
    buf[1] = ip_opts.dscp_tos;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&ip_id.to_be_bytes());
    let df_bit = if ip_opts.dont_fragment && !more_frags && frag_off == 0 {
        0x4000u16
    } else {
        0u16
    };
    let frag_field = (frag_off & 0x1FFF) | if more_frags { 0x2000 } else { 0 } | df_bit;
    buf[6..8].copy_from_slice(&frag_field.to_be_bytes());
    buf[8] = ip_opts.ttl.max(1);
    buf[9] = proto;
    buf[10..12].copy_from_slice(&[0, 0]);
    buf[12..16].copy_from_slice(&src_ip.to_be_bytes());
    buf[16..20].copy_from_slice(&dst_ip.to_be_bytes());
    let csum = checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// Generic Ethernet + IPv4 framing + MTU-aware IPv4 fragmentation for any L4 byte slice.
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_l4_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    ip_proto: u8,
    ip_opts: IpOptions,
    l4_data: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    if IP_HLEN
        .checked_add(l4_data.len())
        .is_none_or(|v| v > u16::MAX as usize)
    {
        return Vec::new();
    }
    let ip_mtu = (fragment_size as usize).saturating_sub(ETH_HLEN + IP_HLEN);
    let ip_id = ip_opts.ip_id.unwrap_or_else(next_ip_id);

    if l4_data.len() <= ip_mtu {
        let frame_len = ETH_HLEN + IP_HLEN + l4_data.len();
        if frame_len > buf.len() {
            return Vec::new();
        }
        write_eth(&mut buf[..ETH_HLEN], src_mac, dst_mac);
        write_ip_ex(
            &mut buf[ETH_HLEN..ETH_HLEN + IP_HLEN],
            src_ip,
            dst_ip,
            ip_proto,
            (IP_HLEN + l4_data.len()) as u16,
            ip_id,
            0,
            false,
            ip_opts,
        );
        buf[ETH_HLEN + IP_HLEN..frame_len].copy_from_slice(l4_data);
        return vec![FrameView {
            offset: 0,
            len: frame_len,
        }];
    }

    let max_data_per_frag = (ip_mtu / 8) * 8;
    if max_data_per_frag == 0 {
        return Vec::new();
    }

    let mut views = Vec::new();
    let mut offset_8 = 0usize;
    let mut buf_offset = 0usize;
    let mut remaining = l4_data.len();
    let mut pos = 0usize;

    while remaining > 0 {
        if views.len() >= PKT_MAX_FRAGS || (offset_8 / 8) > 0x1FFF {
            return Vec::new();
        }
        let chunk_len = remaining.min(max_data_per_frag);
        let more = remaining > chunk_len;
        let frame_len = ETH_HLEN + IP_HLEN + chunk_len;
        let Some(end) = buf_offset.checked_add(frame_len) else {
            return Vec::new();
        };
        if end > buf.len() {
            return Vec::new();
        }

        let frame = &mut buf[buf_offset..end];
        write_eth(&mut frame[..ETH_HLEN], src_mac, dst_mac);
        write_ip_ex(
            &mut frame[ETH_HLEN..ETH_HLEN + IP_HLEN],
            src_ip,
            dst_ip,
            ip_proto,
            (IP_HLEN + chunk_len) as u16,
            ip_id,
            (offset_8 / 8) as u16,
            more,
            ip_opts,
        );
        frame[ETH_HLEN + IP_HLEN..frame_len].copy_from_slice(&l4_data[pos..pos + chunk_len]);

        views.push(FrameView {
            offset: buf_offset,
            len: frame_len,
        });

        pos += chunk_len;
        offset_8 += chunk_len;
        remaining -= chunk_len;
        buf_offset = end;
    }

    views
}

/// Build UDP L4 segment + Ethernet/IPv4 (with `IpOptions` & `UdpHeaderOpts`).
#[allow(clippy::too_many_arguments)]
pub fn build_udp_fragments_ex(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    ip_opts: IpOptions,
    udp_opts: UdpHeaderOpts,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let Some(udp_total) = UDP_HLEN.checked_add(payload.len()) else {
        return Vec::new();
    };
    if IP_HLEN + udp_total > u16::MAX as usize {
        return Vec::new();
    }
    let mut seg = vec![0u8; udp_total];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..6].copy_from_slice(&(udp_total as u16).to_be_bytes());
    seg[6..8].copy_from_slice(&[0, 0]);
    seg[UDP_HLEN..].copy_from_slice(payload);
    if udp_opts.compute_checksum {
        let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_UDP, &seg);
        seg[6..8].copy_from_slice(&csum.to_be_bytes());
    }
    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_UDP,
        ip_opts,
        &seg,
        fragment_size,
    )
}

/// Build TCP L4 segment with optional RFC options + Ethernet/IPv4.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_fragments_ex(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    ip_opts: IpOptions,
    tcp_opts: TcpHeaderOpts,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let mut opt_bytes = [0u8; 40];
    let mut opt_len = 0usize;

    if let Some(mss) = tcp_opts.mss {
        opt_bytes[opt_len] = 2;
        opt_bytes[opt_len + 1] = 4;
        opt_bytes[opt_len + 2..opt_len + 4].copy_from_slice(&mss.to_be_bytes());
        opt_len += 4;
    }
    if tcp_opts.sack_perm && opt_len + 2 <= 40 {
        opt_bytes[opt_len] = 4;
        opt_bytes[opt_len + 1] = 2;
        opt_len += 2;
    }
    if let Some((tsval, tsecr)) = tcp_opts.timestamps {
        if opt_len + 10 <= 40 {
            opt_bytes[opt_len] = 8;
            opt_bytes[opt_len + 1] = 10;
            opt_bytes[opt_len + 2..opt_len + 6].copy_from_slice(&tsval.to_be_bytes());
            opt_bytes[opt_len + 6..opt_len + 10].copy_from_slice(&tsecr.to_be_bytes());
            opt_len += 10;
        }
    }
    if let Some(wscale) = tcp_opts.wscale {
        if opt_len + 3 <= 40 {
            opt_bytes[opt_len] = 3;
            opt_bytes[opt_len + 1] = 3;
            opt_bytes[opt_len + 2] = wscale.min(14);
            opt_len += 3;
        }
    }
    // Pad options to a 4-byte word boundary with NOP (0x01).
    while opt_len % 4 != 0 {
        opt_bytes[opt_len] = 1;
        opt_len += 1;
    }

    let hdr_len = TCP_HLEN + opt_len;
    let Some(tcp_total) = hdr_len.checked_add(payload.len()) else {
        return Vec::new();
    };
    if IP_HLEN + tcp_total > u16::MAX as usize {
        return Vec::new();
    }

    let mut seg = vec![0u8; tcp_total];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&tcp_opts.seq.to_be_bytes());
    seg[8..12].copy_from_slice(&tcp_opts.ack.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = tcp_opts.flags;
    seg[14..16].copy_from_slice(&tcp_opts.window.to_be_bytes());
    seg[16..18].copy_from_slice(&[0, 0]);
    seg[18..20].copy_from_slice(&[0, 0]);
    if opt_len > 0 {
        seg[TCP_HLEN..hdr_len].copy_from_slice(&opt_bytes[..opt_len]);
    }
    seg[hdr_len..].copy_from_slice(payload);

    let csum = tcp_udp_checksum(src_ip, dst_ip, IPPROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());

    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_TCP,
        ip_opts,
        &seg,
        fragment_size,
    )
}

/// Build ICMP L4 segment with configurable `IcmpHeaderOpts` + Ethernet/IPv4.
#[allow(clippy::too_many_arguments)]
pub fn build_icmp_fragments_ex(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    ip_opts: IpOptions,
    icmp_opts: IcmpHeaderOpts,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let Some(icmp_total) = ICMP_HLEN.checked_add(payload.len()) else {
        return Vec::new();
    };
    if IP_HLEN + icmp_total > u16::MAX as usize {
        return Vec::new();
    }
    let mut seg = vec![0u8; icmp_total];
    seg[0] = icmp_opts.icmp_type;
    seg[1] = icmp_opts.icmp_code;
    seg[2..4].copy_from_slice(&[0, 0]);
    seg[4..6].copy_from_slice(&icmp_opts.icmp_id.to_be_bytes());
    seg[6..8].copy_from_slice(&icmp_opts.icmp_seq.to_be_bytes());
    seg[ICMP_HLEN..].copy_from_slice(payload);
    let csum = checksum(&seg);
    seg[2..4].copy_from_slice(&csum.to_be_bytes());

    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_ICMP,
        ip_opts,
        &seg,
        fragment_size,
    )
}

/// Build RFC 2784 / 2890 GRE packet (IP protocol 47) with optional Key and Sequence Number.
#[allow(clippy::too_many_arguments)]
pub fn build_gre_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    ip_opts: IpOptions,
    gre_proto: u16,
    gre_key: Option<u32>,
    gre_seq: Option<u32>,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let mut flags: u16 = 0;
    let mut hdr_len = 4usize;
    if gre_key.is_some() {
        flags |= 0x2000;
        hdr_len += 4;
    }
    if gre_seq.is_some() {
        flags |= 0x1000;
        hdr_len += 4;
    }
    let Some(total) = hdr_len.checked_add(payload.len()) else {
        return Vec::new();
    };
    if IP_HLEN + total > u16::MAX as usize {
        return Vec::new();
    }

    let mut seg = vec![0u8; total];
    seg[0..2].copy_from_slice(&flags.to_be_bytes());
    seg[2..4].copy_from_slice(&gre_proto.to_be_bytes());
    let mut off = 4usize;
    if let Some(k) = gre_key {
        seg[off..off + 4].copy_from_slice(&k.to_be_bytes());
        off += 4;
    }
    if let Some(s) = gre_seq {
        seg[off..off + 4].copy_from_slice(&s.to_be_bytes());
        off += 4;
    }
    seg[off..].copy_from_slice(payload);

    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_GRE,
        ip_opts,
        &seg,
        fragment_size,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreFrame<'a> {
    pub proto: u16,
    pub key: Option<u32>,
    pub seq: Option<u32>,
    pub payload: &'a [u8],
}

/// Unwrap RFC 2784/2890 GRE header into a `GreFrame`.
pub fn unwrap_gre(l4: &[u8]) -> Option<GreFrame<'_>> {
    if l4.len() < 4 {
        return None;
    }
    let flags = u16::from_be_bytes([l4[0], l4[1]]);
    // Version bits (low 3 bits) must be 0 for standard GRE.
    if (flags & 0x0007) != 0 {
        return None;
    }
    let gre_proto = u16::from_be_bytes([l4[2], l4[3]]);
    let has_csum = (flags & 0x8000) != 0;
    let has_key = (flags & 0x2000) != 0;
    let has_seq = (flags & 0x1000) != 0;

    let mut off = 4usize;
    if has_csum {
        if l4.len() < off + 4 {
            return None;
        }
        off += 4;
    }
    let key = if has_key {
        if l4.len() < off + 4 {
            return None;
        }
        let k = u32::from_be_bytes([l4[off], l4[off + 1], l4[off + 2], l4[off + 3]]);
        off += 4;
        Some(k)
    } else {
        None
    };
    let seq = if has_seq {
        if l4.len() < off + 4 {
            return None;
        }
        let s = u32::from_be_bytes([l4[off], l4[off + 1], l4[off + 2], l4[off + 3]]);
        off += 4;
        Some(s)
    } else {
        None
    };
    Some(GreFrame {
        proto: gre_proto,
        key,
        seq,
        payload: &l4[off..],
    })
}

/// Build RFC 2003 IP-in-IP packet (IP protocol 4) containing an inner IPv4 + UDP header.
#[allow(clippy::too_many_arguments)]
pub fn build_ipip_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    ip_opts: IpOptions,
    inner_src_ip: u32,
    inner_dst_ip: u32,
    inner_src_port: u16,
    inner_dst_port: u16,
    inner_ttl: u8,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let Some(inner_udp_len) = UDP_HLEN.checked_add(payload.len()) else {
        return Vec::new();
    };
    let Some(inner_ip_len) = IP_HLEN.checked_add(inner_udp_len) else {
        return Vec::new();
    };
    if IP_HLEN + inner_ip_len > u16::MAX as usize {
        return Vec::new();
    }

    let mut seg = vec![0u8; inner_ip_len];
    write_ip_ex(
        &mut seg[..IP_HLEN],
        inner_src_ip,
        inner_dst_ip,
        IPPROTO_UDP,
        inner_ip_len as u16,
        next_ip_id(),
        0,
        false,
        IpOptions {
            ttl: inner_ttl.max(1),
            ..Default::default()
        },
    );
    let udp = &mut seg[IP_HLEN..];
    udp[0..2].copy_from_slice(&inner_src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&inner_dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(inner_udp_len as u16).to_be_bytes());
    udp[6..8].copy_from_slice(&[0, 0]);
    udp[UDP_HLEN..].copy_from_slice(payload);
    let csum = tcp_udp_checksum(inner_src_ip, inner_dst_ip, IPPROTO_UDP, udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_IPIP,
        ip_opts,
        &seg,
        fragment_size,
    )
}

/// Unwrap RFC 2003 IP-in-IP inner IPv4 + UDP -> inner payload slice.
pub fn unwrap_ipip(l4: &[u8]) -> Option<&[u8]> {
    if l4.len() < IP_HLEN {
        return None;
    }
    let ver = l4[0] >> 4;
    let ihl = ((l4[0] & 0x0F) as usize) * 4;
    if ver != 4 || ihl < IP_HLEN || l4.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([l4[2], l4[3]]) as usize;
    if total_len < ihl || total_len > l4.len() {
        return None;
    }
    if l4[9] != IPPROTO_UDP {
        return None;
    }
    let udp = &l4[ihl..total_len];
    if udp.len() < UDP_HLEN {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < UDP_HLEN || udp_len > udp.len() {
        return None;
    }
    Some(&udp[UDP_HLEN..udp_len])
}

/// Build RFC 4303 ESP wire format packet (IP protocol 50): `SPI(4B) | Seq(4B) | payload`.
#[allow(clippy::too_many_arguments)]
pub fn build_esp_fragments(
    buf: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: u32,
    dst_ip: u32,
    ip_opts: IpOptions,
    spi: u32,
    seq: u32,
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let Some(total) = 8usize.checked_add(payload.len()) else {
        return Vec::new();
    };
    if IP_HLEN + total > u16::MAX as usize {
        return Vec::new();
    }
    let mut seg = vec![0u8; total];
    seg[0..4].copy_from_slice(&spi.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..].copy_from_slice(payload);

    build_ipv4_l4_fragments(
        buf,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        IPPROTO_ESP,
        ip_opts,
        &seg,
        fragment_size,
    )
}

/// Unwrap RFC 4303 ESP header -> `(spi, seq, payload)`.
pub fn unwrap_esp(l4: &[u8]) -> Option<(u32, u32, &[u8])> {
    if l4.len() < 8 {
        return None;
    }
    let spi = u32::from_be_bytes([l4[0], l4[1], l4[2], l4[3]]);
    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    Some((spi, seq, &l4[8..]))
}

/// Wrap payload inside a 5-byte TLS record header (`[type(1) | version(2) | len(2)]`).
pub fn wrap_tls_record(record_type: u8, version: u16, payload: &[u8], out: &mut Vec<u8>) -> bool {
    if payload.len() > u16::MAX as usize {
        return false;
    }
    out.clear();
    out.reserve(5 + payload.len());
    out.push(record_type);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    true
}

/// Unwrap a 5-byte TLS record header -> `(record_type, version, payload)`.
pub fn unwrap_tls_record(tcp_payload: &[u8]) -> Option<(u8, u16, &[u8])> {
    if tcp_payload.len() < 5 {
        return None;
    }
    let record_type = tcp_payload[0];
    let version = u16::from_be_bytes([tcp_payload[1], tcp_payload[2]]);
    let len = u16::from_be_bytes([tcp_payload[3], tcp_payload[4]]) as usize;
    if !(0x14..=0x17).contains(&record_type)
        || (version >> 8) != 0x03
        || tcp_payload.len() < 5 + len
    {
        return None;
    }
    Some((record_type, version, &tcp_payload[5..5 + len]))
}

/// Wrap payload inside an RFC 9000 QUIC 1-RTT Short Header (`[flags(1) | dcid(N) | pn(4)]`).
pub fn wrap_quic_short(
    spin: bool,
    dcid: &[u8],
    pkt_num: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    if dcid.is_empty() || dcid.len() > 20 {
        return false;
    }
    out.clear();
    out.reserve(1 + dcid.len() + 4 + payload.len());
    let first = 0x40u8 | if spin { 0x20 } else { 0x00 } | 0x03; // short header, fixed bit=1, 4B PN
    out.push(first);
    out.extend_from_slice(dcid);
    out.extend_from_slice(&pkt_num.to_be_bytes());
    out.extend_from_slice(payload);
    true
}

/// Unwrap an RFC 9000 QUIC 1-RTT Short Header -> `(dcid, pkt_num, payload)`.
pub fn unwrap_quic_short(udp_payload: &[u8], dcid_len: usize) -> Option<(&[u8], u32, &[u8])> {
    if dcid_len == 0 || dcid_len > 20 || udp_payload.len() < 1 + dcid_len + 4 {
        return None;
    }
    let first = udp_payload[0];
    // Header form bit (0x80) must be 0, Fixed bit (0x40) must be 1, PN len bits (0x03) == 3 (4B PN)
    if (first & 0xC3) != 0x43 {
        return None;
    }
    let dcid = &udp_payload[1..1 + dcid_len];
    let pn_off = 1 + dcid_len;
    let pkt_num = u32::from_be_bytes([
        udp_payload[pn_off],
        udp_payload[pn_off + 1],
        udp_payload[pn_off + 2],
        udp_payload[pn_off + 3],
    ]);
    Some((dcid, pkt_num, &udp_payload[pn_off + 4..]))
}

fn encode_dns_name(domain: &str, out: &mut Vec<u8>) {
    for label in domain.trim_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while off < buf.len() {
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if off + 2 <= buf.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// Wrap payload inside a syntactically valid RFC 1035 DNS message + RFC 6891 EDNS0 OPT record.
pub fn wrap_dns_edns(
    tx_id: u16,
    is_response: bool,
    domain: &str,
    qtype: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Some(rdlen) = 4usize.checked_add(payload.len()) else {
        return false;
    };
    if rdlen > u16::MAX as usize {
        return false;
    }

    out.clear();
    out.reserve(64 + domain.len() + payload.len());
    // 12-byte RFC 1035 DNS header
    out.extend_from_slice(&tx_id.to_be_bytes());
    let flags: u16 = if is_response { 0x8180 } else { 0x0100 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    // Question section
    let name = if domain.is_empty() {
        "cdn.example.com"
    } else {
        domain
    };
    encode_dns_name(name, out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    // Additional section: RFC 6891 OPT pseudo-RR
    out.push(0x00); // NAME = root
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT (41)
    out.extend_from_slice(&4096u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE + flags
    out.extend_from_slice(&(rdlen as u16).to_be_bytes()); // RDLENGTH
    out.extend_from_slice(&EDNS_OPT_TUNNEL.to_be_bytes()); // OPTION-CODE
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes()); // OPTION-LENGTH
    out.extend_from_slice(payload);
    true
}

/// Unwrap payload from an RFC 1035 DNS message carrying our RFC 6891 EDNS0 OPT option.
pub fn unwrap_dns_edns(udp_payload: &[u8]) -> Option<&[u8]> {
    if udp_payload.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([udp_payload[4], udp_payload[5]]) as usize;
    let ancount = u16::from_be_bytes([udp_payload[6], udp_payload[7]]) as usize;
    let nscount = u16::from_be_bytes([udp_payload[8], udp_payload[9]]) as usize;
    let arcount = u16::from_be_bytes([udp_payload[10], udp_payload[11]]) as usize;
    if arcount == 0 || qdcount > 8 || ancount + nscount + arcount > 32 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(udp_payload, off)?;
        if off + 4 > udp_payload.len() {
            return None;
        }
        off += 4; // QTYPE + QCLASS
    }
    // Skip AN + NS records if present
    for _ in 0..(ancount + nscount) {
        off = skip_dns_name(udp_payload, off)?;
        if off + 10 > udp_payload.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([udp_payload[off + 8], udp_payload[off + 9]]) as usize;
        off = off.checked_add(10 + rdlen)?;
        if off > udp_payload.len() {
            return None;
        }
    }
    // Inspect AR records for OPT (TYPE=41) with EDNS_OPT_TUNNEL
    for _ in 0..arcount {
        off = skip_dns_name(udp_payload, off)?;
        if off + 10 > udp_payload.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([udp_payload[off], udp_payload[off + 1]]);
        let rdlen = u16::from_be_bytes([udp_payload[off + 8], udp_payload[off + 9]]) as usize;
        let rdata_start = off + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > udp_payload.len() {
            return None;
        }
        if rr_type == 41 {
            let mut opt_off = rdata_start;
            while opt_off + 4 <= rdata_end {
                let code = u16::from_be_bytes([udp_payload[opt_off], udp_payload[opt_off + 1]]);
                let olen = u16::from_be_bytes([udp_payload[opt_off + 2], udp_payload[opt_off + 3]])
                    as usize;
                let data_start = opt_off + 4;
                let data_end = data_start.checked_add(olen)?;
                if data_end > rdata_end {
                    return None;
                }
                if code == EDNS_OPT_TUNNEL {
                    return Some(&udp_payload[data_start..data_end]);
                }
                opt_off = data_end;
            }
        }
        off = rdata_end;
    }
    None
}

#[cfg(test)]
mod extended_tests {
    use super::*;

    #[test]
    fn test_extended_ip_and_tcp_options_checksum() {
        let mut buf = vec![0u8; 1024];
        let src_ip = 0x0A00_0001;
        let dst_ip = 0x0A00_0002;
        let ip_opts = IpOptions {
            ttl: 118,
            dscp_tos: 0x28,
            dont_fragment: true,
            ip_id: Some(0xBEEF),
        };
        let tcp_opts = TcpHeaderOpts {
            flags: TCP_PSH | TCP_ACK,
            seq: 1111,
            ack: 2222,
            window: 64240,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            timestamps: Some((123456, 654321)),
        };
        let views = build_tcp_fragments_ex(
            &mut buf,
            &[1; 6],
            &[2; 6],
            src_ip,
            dst_ip,
            40000,
            443,
            ip_opts,
            tcp_opts,
            b"hello-tcp-opts",
            1400,
        );
        assert_eq!(views.len(), 1);
        let f = &buf[views[0].offset..views[0].offset + views[0].len];
        assert_eq!(f[ETH_HLEN + 1], 0x28);
        assert_eq!(f[ETH_HLEN + 8], 118);
        assert_eq!(
            u16::from_be_bytes([f[ETH_HLEN + 4], f[ETH_HLEN + 5]]),
            0xBEEF
        );
        assert_ne!(
            u16::from_be_bytes([f[ETH_HLEN + 6], f[ETH_HLEN + 7]]) & 0x4000,
            0
        );
        assert_eq!(checksum(&f[ETH_HLEN..ETH_HLEN + IP_HLEN]), 0);
        let tcp_seg = &f[ETH_HLEN + IP_HLEN..];
        let data_off = ((tcp_seg[12] >> 4) as usize) * 4;
        assert!(data_off > TCP_HLEN);
        assert_eq!(u16::from_be_bytes([tcp_seg[14], tcp_seg[15]]), 64240);
        assert_eq!(tcp_udp_checksum(src_ip, dst_ip, IPPROTO_TCP, tcp_seg), 0);
        assert_eq!(&tcp_seg[data_off..], b"hello-tcp-opts");
    }

    #[test]
    fn test_gre_ipip_esp_tls_quic_dns_roundtrip() {
        let mut buf = vec![0u8; 4096];
        let payload = b"evasion-new-proto-payload";

        // GRE with key + seq
        let v = build_gre_fragments(
            &mut buf,
            &[1; 6],
            &[2; 6],
            0x0A00_0001,
            0x0A00_0002,
            IpOptions::default(),
            0x6558,
            Some(0x1234_5678),
            Some(7),
            payload,
            1400,
        );
        assert_eq!(v.len(), 1);
        let f = &buf[v[0].offset..v[0].offset + v[0].len];
        assert_eq!(f[ETH_HLEN + 9], IPPROTO_GRE);
        let gre = unwrap_gre(&f[ETH_HLEN + IP_HLEN..]).unwrap();
        assert_eq!(
            gre,
            GreFrame {
                proto: 0x6558,
                key: Some(0x1234_5678),
                seq: Some(7),
                payload: payload.as_slice(),
            }
        );

        // IPIP
        let v = build_ipip_fragments(
            &mut buf,
            &[1; 6],
            &[2; 6],
            0x0A00_0001,
            0x0A00_0002,
            IpOptions::default(),
            0xC0A8_0101,
            0xC0A8_0102,
            5000,
            6000,
            64,
            payload,
            1400,
        );
        assert_eq!(v.len(), 1);
        let f = &buf[v[0].offset..v[0].offset + v[0].len];
        assert_eq!(f[ETH_HLEN + 9], IPPROTO_IPIP);
        assert_eq!(unwrap_ipip(&f[ETH_HLEN + IP_HLEN..]).unwrap(), payload);

        // ESP
        let v = build_esp_fragments(
            &mut buf,
            &[1; 6],
            &[2; 6],
            0x0A00_0001,
            0x0A00_0002,
            IpOptions::default(),
            0xDEAD_BEEF,
            42,
            payload,
            1400,
        );
        assert_eq!(v.len(), 1);
        let f = &buf[v[0].offset..v[0].offset + v[0].len];
        assert_eq!(f[ETH_HLEN + 9], IPPROTO_ESP);
        assert_eq!(
            unwrap_esp(&f[ETH_HLEN + IP_HLEN..]).unwrap(),
            (0xDEAD_BEEF, 42, payload.as_slice())
        );

        // TLS record wrapper
        let mut wrapped = Vec::new();
        assert!(wrap_tls_record(0x17, 0x0303, payload, &mut wrapped));
        assert_eq!(
            unwrap_tls_record(&wrapped).unwrap(),
            (0x17, 0x0303, payload.as_slice())
        );

        // QUIC short header wrapper
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        assert!(wrap_quic_short(true, &dcid, 99, payload, &mut wrapped));
        assert_eq!(
            unwrap_quic_short(&wrapped, 8).unwrap(),
            (dcid.as_slice(), 99, payload.as_slice())
        );

        // DNS EDNS0 wrapper
        assert!(wrap_dns_edns(
            0xABCD,
            false,
            "assets.example.org",
            16,
            payload,
            &mut wrapped
        ));
        assert_eq!(unwrap_dns_edns(&wrapped).unwrap(), payload.as_slice());
    }
}
