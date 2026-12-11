//! Client mode — epoll event loop, multi-peer forwarder.

use libc::{EPOLLET, EPOLLIN, EPOLL_CLOEXEC};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::{
    config::{Config, HID_LEN},
    error::{Error, Result},
    metrics,
    packet::{ETH_HLEN, HID_HLEN},
    pool::{Pool, DEFAULT_BUF_SIZE, DEFAULT_COUNT},
    raw_socket::RawSocket,
    rcu::{RcuCell, Reader},
};

const EPOLL_EVENTS: usize = 64;

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let cfg = rcu_cfg.load();
    let pool = Pool::new(DEFAULT_COUNT, DEFAULT_BUF_SIZE)
        .map_err(|e| Error::Socket(format!("pool: {}", e)))?;

    let mut sockets: Vec<RawSocket> = Vec::new();
    for iface in &cfg.interfaces {
        let rs = RawSocket::open(
            &iface.outgoing_name,
            iface.outgoing_index,
            Some(8 * 1024 * 1024),
            Some(8 * 1024 * 1024),
        )?;
        sockets.push(rs);
    }

    if sockets.is_empty() {
        return Err(Error::Config("client: no interfaces configured".into()));
    }

    let epfd = unsafe { libc::epoll_create1(EPOLL_CLOEXEC) };
    if epfd < 0 {
        return Err(Error::Socket("epoll_create1".into()));
    }

    for sock in &sockets {
        let fd = sock.fd();
        let mut ev = libc::epoll_event {
            events: (EPOLLIN | EPOLLET) as u32,
            u64: fd as u64,
        };
        unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev);
        }
    }

    log_info!(
        "client: started on {} interface(s), {} peer(s)",
        sockets.len(),
        cfg.peers.len()
    );

    let rcu_reader = Reader::register().ok_or_else(|| Error::Config("rcu: no slot".into()))?;
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS];

    let mut last_epoch = 0u64;
    let mut cfg = rcu_cfg.load();
    while running.load(Ordering::Acquire) {
        let n = unsafe { libc::epoll_wait(epfd, events.as_mut_ptr(), EPOLL_EVENTS as i32, 500) };
        rcu_reader.quiescent();
        let cur_epoch = crate::rcu::current_epoch();
        if cur_epoch != last_epoch {
            cfg = rcu_cfg.load();
            last_epoch = cur_epoch;
        }

        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log_error!("client: epoll_wait: {}", e);
            break;
        }

        for ev in &events[..n as usize] {
            let fd = ev.u64 as i32;
            if let Some(sock) = sockets.iter().find(|s| s.fd() == fd) {
                loop {
                    let mut buf = match pool.alloc() {
                        Some(b) => b,
                        None => {
                            metrics::global().drop_pool.fetch_add(1, Ordering::Relaxed);
                            log_warn!("client: pool exhausted");
                            break;
                        }
                    };
                    let slice = buf.as_mut_slice();
                    match sock.recv(slice) {
                        Ok(0) => break,
                        Ok(n) => {
                            metrics::global()
                                .pkts_in_wire
                                .fetch_add(1, Ordering::Relaxed);
                            metrics::global()
                                .bytes_in
                                .fetch_add(n as u64, Ordering::Relaxed);
                            process_rx_frame(&slice[..n], &sockets, &cfg);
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
    }

    unsafe {
        libc::close(epfd);
    }
    log_info!("client: stopped");
    Ok(())
}

fn process_rx_frame(frame: &[u8], sockets: &[RawSocket], cfg: &Config) {
    if frame.len() < ETH_HLEN {
        return;
    }

    if frame.len() >= ETH_HLEN + HID_HLEN {
        let hid = &frame[ETH_HLEN..ETH_HLEN + HID_LEN];
        let hid_str = std::str::from_utf8(hid).unwrap_or_default();
        if let Some(&_peer_idx) = cfg.hid_map.get(hid_str) {
            let inner = &frame[ETH_HLEN + HID_HLEN..];
            forward_to_app(inner, sockets, cfg);
            return;
        }
    }

    // Fan-out to all server peers
    for peer in &cfg.peers {
        send_to_peer(
            frame,
            &peer.hid,
            &cfg.interfaces[0].outgoing_mac,
            sockets,
            cfg,
        );
    }
}

fn forward_to_app(payload: &[u8], sockets: &[RawSocket], cfg: &Config) {
    if let Some(sock) = sockets.first() {
        let iface = &cfg.interfaces[0];
        let mut out = vec![0u8; ETH_HLEN + payload.len()];
        out[..6].copy_from_slice(&iface.outgoing_mac);
        out[6..12].copy_from_slice(&iface.outgoing_gateway_mac);
        out[12..14].copy_from_slice(&[0x08, 0x00]);
        out[ETH_HLEN..].copy_from_slice(payload);
        if sock.send(&out).is_ok() {
            metrics::global()
                .pkts_out_local
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn send_to_peer(frame: &[u8], hid: &str, our_mac: &[u8; 6], sockets: &[RawSocket], cfg: &Config) {
    if sockets.is_empty() {
        return;
    }
    if hid.len() != HID_LEN {
        log_warn!("client: invalid HID length {}", hid);
        return;
    }
    let hid_bytes = hid.as_bytes();

    // Look up peer to get redirect IP + port for bytes 19-24 of the wire header.
    let (redirect_ip_be, redirect_port) = cfg
        .hid_map
        .get(hid)
        .and_then(|&idx| cfg.peers.get(idx))
        .map(|p| {
            p.forwards
                .first()
                .map(|f| (f.redirect.addr_be, f.redirect.port))
                .unwrap_or((p.addr_be, 0))
        })
        .unwrap_or((0, 0));

    let total = ETH_HLEN + HID_HLEN + (frame.len().saturating_sub(ETH_HLEN));
    let mut out = vec![0u8; total];
    out[..6].copy_from_slice(&cfg.interfaces[0].outgoing_gateway_mac);
    out[6..12].copy_from_slice(our_mac);
    if frame.len() >= 14 {
        out[12..14].copy_from_slice(&frame[12..14]);
    }
    out[14..14 + HID_LEN].copy_from_slice(hid_bytes);
    out[14 + HID_LEN..14 + HID_LEN + 4].copy_from_slice(&redirect_ip_be.to_be_bytes());
    out[14 + HID_LEN + 4..14 + HID_HLEN].copy_from_slice(&redirect_port.to_be_bytes());
    if frame.len() > ETH_HLEN {
        out[14 + HID_HLEN..].copy_from_slice(&frame[ETH_HLEN..]);
    }

    match sockets[0].send(&out) {
        Ok(n) => {
            metrics::global()
                .pkts_out_wire
                .fetch_add(1, Ordering::Relaxed);
            metrics::global()
                .bytes_out
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        Err(e) => {
            metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
            log_debug!("client: send_to_peer {}: {}", hid, e);
        }
    }
}
