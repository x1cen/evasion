//! Raw Ethernet/IP/TCP/UDP/ICMP packet builder.
//!
//! All single-frame builders write into caller-supplied byte slices with zero
//! heap allocation on the hot path. Fragmentation helpers lay every fragment
//! contiguously inside a caller-supplied buffer.

#![allow(dead_code)] // Retained building blocks for dataplane packet crafting (Plan 022)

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
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMP: u8 = 1;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

// ---- TCP seq/ack policy ----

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

pub fn set_tcp_policy(mode: TcpPolicy, base_seq: u32, base_ack: u32) {
    G_TCP_POLICY.store(mode as i32, Ordering::Relaxed);
    G_TCP_SEQ_BASE.store(base_seq, Ordering::Relaxed);
    G_TCP_ACK_BASE.store(base_ack, Ordering::Relaxed);
    G_TCP_SEQ_WALK.store(base_seq, Ordering::Relaxed);
}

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

    let (seq, ack) = tcp_seq_ack(pl_len as u16);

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
    payload: &[u8],
    fragment_size: u16,
) -> Vec<FrameView> {
    let transport_hlen = match proto {
        IPPROTO_TCP => TCP_HLEN,
        IPPROTO_UDP => UDP_HLEN,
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
            IPPROTO_TCP => build_tcp(
                buf,
                src_mac,
                dst_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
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
            let (seq, ack) = tcp_seq_ack(transport_payload.len() as u16);
            scratch[0..2].copy_from_slice(&src_port.to_be_bytes());
            scratch[2..4].copy_from_slice(&dst_port.to_be_bytes());
            scratch[4..8].copy_from_slice(&seq.to_be_bytes());
            scratch[8..12].copy_from_slice(&ack.to_be_bytes());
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
