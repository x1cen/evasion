//! Server mode — level-triggered epoll loop, `recvmmsg` batching, and zero-alloc
//! in-place HID-based frame routing.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use libc::EPOLLIN;

use crate::{
    config::{Config, HID_LEN},
    epoll::Epoll,
    error::{Error, Result},
    metrics,
    packet::{ETH_HLEN, HID_HLEN},
    pool::DEFAULT_BUF_SIZE,
    raw_socket::{RawSocket, RxBatch, MAX_BATCH},
    rcu::RcuCell,
};

const EPOLL_EVENTS: usize = 128;
const MAX_BATCHES_PER_POLL: usize = 2;

struct IfaceSockets {
    incoming: RawSocket,
    outgoing: Option<RawSocket>,
}

impl IfaceSockets {
    fn tx(&self) -> &RawSocket {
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

/// Rewrite the Ethernet header in-place at `frame[HID_HLEN..HID_HLEN + ETH_HLEN]`
/// so `&frame[HID_HLEN..]` is ready to transmit with zero allocations and zero copies.
#[inline]
fn rewrite_eth_in_place<'a>(frame: &'a mut [u8], gw_mac: &[u8; 6], out_mac: &[u8; 6]) -> &'a [u8] {
    const { assert!(HID_HLEN >= ETH_HLEN) };
    debug_assert!(frame.len() >= ETH_HLEN + HID_HLEN);
    let out = &mut frame[HID_HLEN..];
    out[..6].copy_from_slice(gw_mac);
    out[6..12].copy_from_slice(out_mac);
    out[12..14].copy_from_slice(&[0x08, 0x00]);
    out
}

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let mut cfg = rcu_cfg.load();
    if cfg.interfaces.is_empty() {
        return Err(Error::Config("server: no interfaces configured".into()));
    }

    let mut sockets: Vec<IfaceSockets> = Vec::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        let incoming = RawSocket::open(
            &iface.incoming_name,
            iface.incoming_index,
            Some(16 * 1024 * 1024),
            Some(16 * 1024 * 1024),
        )?;
        let outgoing = if iface.outgoing_index != iface.incoming_index {
            Some(RawSocket::open(
                &iface.outgoing_name,
                iface.outgoing_index,
                Some(16 * 1024 * 1024),
                Some(16 * 1024 * 1024),
            )?)
        } else {
            None
        };
        sockets.push(IfaceSockets { incoming, outgoing });
    }

    let epoll = Epoll::new()?;
    for (idx, pair) in sockets.iter().enumerate() {
        epoll.add(pair.incoming.fd(), EPOLLIN as u32, idx as u64)?;
    }

    log_info!(
        "server: started on {} interface(s), {} peer(s)",
        sockets.len(),
        cfg.peers.len()
    );

    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS];
    let mut rx_batch = RxBatch::new(MAX_BATCH, DEFAULT_BUF_SIZE as usize);
    let mut last_epoch = crate::rcu::current_epoch();

    while running.load(Ordering::Acquire) {
        let n = match epoll.wait(&mut events, 500) {
            Ok(n) => n,
            Err(e) => {
                log_error!("server: {}", e);
                break;
            }
        };

        let cur_epoch = crate::rcu::current_epoch();
        if cur_epoch != last_epoch {
            cfg = rcu_cfg.load();
            last_epoch = cur_epoch;
        }

        for ev in &events[..n] {
            let Some(pair) = sockets.get(ev.u64 as usize) else {
                continue;
            };
            for _ in 0..MAX_BATCHES_PER_POLL {
                match pair.incoming.recv_into(&mut rx_batch) {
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
                            route_frame(frame, &sockets, &cfg);
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(e) => {
                        log_error!("server: recv: {}", e);
                        break;
                    }
                }
            }
        }
    }

    log_info!("server: stopped");
    Ok(())
}

fn route_frame(frame: &mut [u8], sockets: &[IfaceSockets], cfg: &Config) {
    if frame.len() < ETH_HLEN + HID_HLEN {
        metrics::global()
            .drop_filter
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let hid_key: [u8; HID_LEN] = frame[ETH_HLEN..ETH_HLEN + HID_LEN]
        .try_into()
        .expect("slice length equals HID_LEN");

    let peer_idx = match cfg.hid_map.get(&hid_key) {
        Some(&i) => i,
        None => {
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            log_debug_rate!(
                1000,
                "server: unknown HID '{}' dropped",
                String::from_utf8_lossy(&hid_key).escape_debug()
            );
            return;
        }
    };

    let Some(peer) = cfg.peers.get(peer_idx) else {
        metrics::global()
            .drop_filter
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    let iface_count = sockets.len().min(cfg.interfaces.len());
    let Some(iface_idx) = resolve_iface_index(peer.interface_index, iface_count) else {
        metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let sock = sockets[iface_idx].tx();
    let iface = &cfg.interfaces[iface_idx];
    let out = rewrite_eth_in_place(frame, &iface.outgoing_gateway_mac, &iface.outgoing_mac);

    match sock.send(out) {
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
                "server: send peer {}...: {}",
                &peer.hid[..peer.hid.len().min(4)],
                e
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_iface_index_bounds() {
        assert_eq!(resolve_iface_index(1, 2), Some(1));
        assert_eq!(resolve_iface_index(-1, 2), Some(0));
        assert_eq!(resolve_iface_index(5, 2), Some(0));
        assert_eq!(resolve_iface_index(0, 0), None);
    }

    #[test]
    fn test_rewrite_eth_in_place_layout() {
        let mut frame = vec![0xAAu8; ETH_HLEN + HID_HLEN + 5];
        frame[ETH_HLEN + HID_HLEN..].copy_from_slice(b"hello");
        let gw = [1, 2, 3, 4, 5, 6];
        let out_mac = [7, 8, 9, 10, 11, 12];

        let out = rewrite_eth_in_place(&mut frame, &gw, &out_mac);
        assert_eq!(out.len(), ETH_HLEN + 5);
        assert_eq!(&out[0..6], &gw);
        assert_eq!(&out[6..12], &out_mac);
        assert_eq!(&out[12..14], &[0x08, 0x00]);
        assert_eq!(&out[ETH_HLEN..], b"hello");
    }
}
