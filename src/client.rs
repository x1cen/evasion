//! Client mode — level-triggered epoll loop, dual-NIC incoming/outgoing support,
//! `recvmmsg` batching, and zero-allocation multi-peer forwarding.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use libc::EPOLLIN;

use crate::{
    config::{ipv4_be_to_bytes, Config, Peer, HID_LEN},
    epoll::Epoll,
    error::{Error, Result},
    metrics,
    packet::{ETH_HLEN, HID_HLEN, MAX_PACKET},
    pool::DEFAULT_BUF_SIZE,
    raw_socket::{RawSocket, RxBatch, MAX_BATCH},
    rcu::RcuCell,
};

const EPOLL_EVENTS: usize = 64;
const MAX_BATCHES_PER_POLL: usize = 2;

struct IfaceSockets {
    incoming: RawSocket,
    /// Dedicated wire socket when `outgoing_index != incoming_index`.
    outgoing: Option<RawSocket>,
}

impl IfaceSockets {
    fn rx_local(&self) -> &RawSocket {
        &self.incoming
    }

    fn tx_wire(&self) -> &RawSocket {
        self.outgoing.as_ref().unwrap_or(&self.incoming)
    }
}

#[inline]
fn resolve_iface_index(peer_iface_idx: i32, iface_count: usize) -> Option<usize> {
    if iface_count == 0 {
        return None;
    }
    if peer_iface_idx >= 0 && (peer_iface_idx as usize) < iface_count {
        Some(peer_iface_idx as usize)
    } else {
        Some(0)
    }
}

/// Encode `(iface_idx, is_dedicated_wire)` into `epoll_event.u64`.
#[inline]
fn encode_token(iface_idx: usize, is_wire: bool) -> u64 {
    ((iface_idx as u64) << 1) | u64::from(is_wire)
}

#[inline]
fn decode_token(token: u64) -> (usize, bool) {
    ((token >> 1) as usize, (token & 1) != 0)
}

/// Serialize an encapsulated client-to-peer frame into `out`.
/// Returns total frame length on success, or `None` if `out` is too small.
fn build_peer_frame_into(
    out: &mut [u8],
    frame: &[u8],
    hid_bytes: &[u8],
    our_mac: &[u8; 6],
    gw_mac: &[u8; 6],
    redirect_ip_be: u32,
    redirect_port: u16,
) -> Option<usize> {
    if hid_bytes.len() != HID_LEN {
        return None;
    }
    let payload_len = frame.len().saturating_sub(ETH_HLEN);
    let total = ETH_HLEN + HID_HLEN + payload_len;
    if total > out.len() {
        return None;
    }

    out[..6].copy_from_slice(gw_mac);
    out[6..12].copy_from_slice(our_mac);
    if frame.len() >= ETH_HLEN {
        out[12..14].copy_from_slice(&frame[12..14]);
    } else {
        out[12..14].copy_from_slice(&[0x08, 0x00]);
    }
    out[ETH_HLEN..ETH_HLEN + HID_LEN].copy_from_slice(hid_bytes);
    out[ETH_HLEN + HID_LEN..ETH_HLEN + HID_LEN + 4]
        .copy_from_slice(&ipv4_be_to_bytes(redirect_ip_be));
    out[ETH_HLEN + HID_LEN + 4..ETH_HLEN + HID_HLEN].copy_from_slice(&redirect_port.to_be_bytes());
    if frame.len() > ETH_HLEN {
        out[ETH_HLEN + HID_HLEN..total].copy_from_slice(&frame[ETH_HLEN..]);
    }
    Some(total)
}

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let mut cfg = rcu_cfg.load();
    if cfg.interfaces.is_empty() {
        return Err(Error::Config("client: no interfaces configured".into()));
    }

    let mut sockets: Vec<IfaceSockets> = Vec::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        let incoming = RawSocket::open(
            &iface.incoming_name,
            iface.incoming_index,
            Some(8 * 1024 * 1024),
            Some(8 * 1024 * 1024),
        )?;
        let outgoing = if iface.outgoing_index != iface.incoming_index {
            Some(RawSocket::open(
                &iface.outgoing_name,
                iface.outgoing_index,
                Some(8 * 1024 * 1024),
                Some(8 * 1024 * 1024),
            )?)
        } else {
            None
        };
        sockets.push(IfaceSockets { incoming, outgoing });
    }

    let epoll = Epoll::new()?;
    for (idx, pair) in sockets.iter().enumerate() {
        epoll.add(pair.incoming.fd(), EPOLLIN as u32, encode_token(idx, false))?;
        if let Some(ref wire) = pair.outgoing {
            epoll.add(wire.fd(), EPOLLIN as u32, encode_token(idx, true))?;
        }
    }

    log_info!(
        "client: started on {} interface(s), {} peer(s)",
        sockets.len(),
        cfg.peers.len()
    );

    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS];
    let mut rx_batch = RxBatch::new(MAX_BATCH, DEFAULT_BUF_SIZE as usize);
    let mut tx_buf = vec![0u8; MAX_PACKET];
    let mut last_epoch = crate::rcu::current_epoch();

    while running.load(Ordering::Acquire) {
        let n = match epoll.wait(&mut events, 500) {
            Ok(n) => n,
            Err(e) => {
                log_error!("client: {}", e);
                break;
            }
        };

        let cur_epoch = crate::rcu::current_epoch();
        if cur_epoch != last_epoch {
            cfg = rcu_cfg.load();
            last_epoch = cur_epoch;
        }

        for ev in &events[..n] {
            let (idx, is_wire) = decode_token(ev.u64);
            let Some(pair) = sockets.get(idx) else {
                continue;
            };
            let rx_sock = if is_wire {
                match pair.outgoing.as_ref() {
                    Some(w) => w,
                    None => continue,
                }
            } else {
                &pair.incoming
            };

            for _ in 0..MAX_BATCHES_PER_POLL {
                match rx_sock.recv_into(&mut rx_batch) {
                    Ok(0) => break,
                    Ok(rcvd) => {
                        for i in 0..rcvd {
                            let frame = rx_batch.frame_mut(i);
                            if frame.is_empty() {
                                continue;
                            }
                            metrics::global()
                                .pkts_in_wire
                                .fetch_add(1, Ordering::Relaxed);
                            metrics::global()
                                .bytes_in
                                .fetch_add(frame.len() as u64, Ordering::Relaxed);
                            process_rx_frame(frame, is_wire, &sockets, &cfg, &mut tx_buf);
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(e) => {
                        log_error!("client: recv: {}", e);
                        break;
                    }
                }
            }
        }
    }

    log_info!("client: stopped");
    Ok(())
}

fn process_rx_frame(
    frame: &[u8],
    from_dedicated_wire: bool,
    sockets: &[IfaceSockets],
    cfg: &Config,
    tx_buf: &mut [u8],
) {
    if frame.len() < ETH_HLEN || cfg.interfaces.is_empty() || sockets.is_empty() {
        return;
    }

    if frame.len() >= ETH_HLEN + HID_HLEN {
        let hid_key: [u8; HID_LEN] = frame[ETH_HLEN..ETH_HLEN + HID_LEN]
            .try_into()
            .expect("slice length equals HID_LEN");
        if let Some(&peer_idx) = cfg.hid_map.get(&hid_key) {
            let inner = &frame[ETH_HLEN + HID_HLEN..];
            let iface_idx = cfg
                .peers
                .get(peer_idx)
                .and_then(|p| {
                    resolve_iface_index(p.interface_index, sockets.len().min(cfg.interfaces.len()))
                })
                .unwrap_or(0);
            forward_to_app(inner, iface_idx, sockets, cfg, tx_buf);
            return;
        }
    }

    // Do not encapsulate unrelated WAN background frames arriving on a dedicated wire NIC.
    if from_dedicated_wire {
        metrics::global()
            .drop_filter
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    // Fan-out to all server peers using each peer's resolved interface.
    for peer in &cfg.peers {
        send_to_peer(frame, peer, sockets, cfg, tx_buf);
    }
}

fn forward_to_app(
    payload: &[u8],
    iface_idx: usize,
    sockets: &[IfaceSockets],
    cfg: &Config,
    tx_buf: &mut [u8],
) {
    let Some(pair) = sockets.get(iface_idx) else {
        return;
    };
    let Some(iface) = cfg.interfaces.get(iface_idx) else {
        return;
    };
    let total = ETH_HLEN + payload.len();
    if total > tx_buf.len() {
        metrics::global()
            .drop_oversize
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    tx_buf[..6].copy_from_slice(&iface.outgoing_mac);
    tx_buf[6..12].copy_from_slice(&iface.outgoing_gateway_mac);
    tx_buf[12..14].copy_from_slice(&[0x08, 0x00]);
    tx_buf[ETH_HLEN..total].copy_from_slice(payload);
    if pair.rx_local().send(&tx_buf[..total]).is_ok() {
        metrics::global()
            .pkts_out_local
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn send_to_peer(
    frame: &[u8],
    peer: &Peer,
    sockets: &[IfaceSockets],
    cfg: &Config,
    tx_buf: &mut [u8],
) {
    let iface_count = sockets.len().min(cfg.interfaces.len());
    let Some(iface_idx) = resolve_iface_index(peer.interface_index, iface_count) else {
        return;
    };
    let iface = &cfg.interfaces[iface_idx];
    let sock = sockets[iface_idx].tx_wire();

    let (redirect_ip_be, redirect_port) = peer
        .forwards
        .first()
        .map(|f| (f.redirect.addr_be, f.redirect.port))
        .unwrap_or((peer.addr_be, 0));

    let Some(total) = build_peer_frame_into(
        tx_buf,
        frame,
        peer.hid.as_bytes(),
        &iface.outgoing_mac,
        &iface.outgoing_gateway_mac,
        redirect_ip_be,
        redirect_port,
    ) else {
        metrics::global()
            .drop_oversize
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    match sock.send(&tx_buf[..total]) {
        Ok(n) => {
            metrics::global()
                .pkts_out_wire
                .fetch_add(1, Ordering::Relaxed);
            metrics::global()
                .bytes_out
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        Err(e) => {
            if let Some(errno) = e.raw_os_error() {
                metrics::global().account_send_errno(errno);
            } else {
                metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
            }
            log_debug!(
                "client: send_to_peer {}...: {}",
                &peer.hid[..peer.hid.len().min(4)],
                e
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_host_port;

    #[test]
    fn test_resolve_iface_index_bounds() {
        assert_eq!(resolve_iface_index(1, 2), Some(1));
        assert_eq!(resolve_iface_index(-1, 2), Some(0));
        assert_eq!(resolve_iface_index(5, 2), Some(0));
        assert_eq!(resolve_iface_index(0, 0), None);
    }

    #[test]
    fn test_build_peer_frame_into_serializes_redirect_ip_and_port_in_wire_order() {
        let ep = parse_host_port("192.168.1.100:9000", "test").unwrap();
        let mut inner = vec![0u8; ETH_HLEN + 4];
        inner[12..14].copy_from_slice(&[0x08, 0x00]);
        inner[ETH_HLEN..].copy_from_slice(b"PING");

        let mut out = vec![0u8; 256];
        let our_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let gw_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let n = build_peer_frame_into(
            &mut out,
            &inner,
            b"servernode",
            &our_mac,
            &gw_mac,
            ep.addr_be,
            ep.port,
        )
        .expect("build_peer_frame_into failed");

        assert_eq!(n, ETH_HLEN + HID_HLEN + 4);
        assert_eq!(&out[0..6], &gw_mac);
        assert_eq!(&out[6..12], &our_mac);
        assert_eq!(&out[12..14], &[0x08, 0x00]);
        assert_eq!(&out[14..24], b"servernode");
        assert_eq!(&out[24..28], &[192, 168, 1, 100]);
        assert_eq!(&out[28..30], &9000u16.to_be_bytes());
        assert_eq!(&out[30..34], b"PING");

        // Undersized buffer returns None cleanly.
        let mut tiny = [0u8; 10];
        assert!(build_peer_frame_into(
            &mut tiny,
            &inner,
            b"servernode",
            &our_mac,
            &gw_mac,
            ep.addr_be,
            ep.port,
        )
        .is_none());
    }
}
