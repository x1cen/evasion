//! Server mode — epoll event loop, HID-based routing.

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

const EPOLL_EVENTS: usize = 128;

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let cfg = rcu_cfg.load();
    let pool = Pool::new(DEFAULT_COUNT, DEFAULT_BUF_SIZE)
        .map_err(|e| Error::Socket(format!("pool: {}", e)))?;

    let mut sockets: Vec<RawSocket> = Vec::new();
    for iface in &cfg.interfaces {
        let rs = RawSocket::open(
            &iface.incoming_name,
            iface.incoming_index,
            Some(16 * 1024 * 1024),
            Some(16 * 1024 * 1024),
        )?;
        sockets.push(rs);
    }

    if sockets.is_empty() {
        return Err(Error::Config("server: no interfaces configured".into()));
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
        "server: started on {} interface(s), {} peer(s)",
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
            log_error!("server: epoll_wait: {}", e);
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
                            log_warn!("server: pool exhausted");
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
                            route_frame(&slice[..n], &sockets, &cfg);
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
    }

    unsafe {
        libc::close(epfd);
    }
    log_info!("server: stopped");
    Ok(())
}

fn route_frame(frame: &[u8], sockets: &[RawSocket], cfg: &Config) {
    if frame.len() < ETH_HLEN + HID_HLEN {
        metrics::global()
            .drop_filter
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let hid = &frame[ETH_HLEN..ETH_HLEN + HID_LEN];
    let hid_str = match std::str::from_utf8(hid) {
        Ok(s) => s,
        Err(_) => {
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let peer_idx = match cfg.hid_map.get(hid_str) {
        Some(&i) => i,
        None => {
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            log_debug!("server: unknown HID {} dropped", hid_str);
            return;
        }
    };

    let peer = &cfg.peers[peer_idx];
    let payload = &frame[ETH_HLEN + HID_HLEN..];

    let iface_idx = peer.interface_index.max(0) as usize % sockets.len();
    let sock = &sockets[iface_idx];
    let iface = &cfg.interfaces[iface_idx % cfg.interfaces.len()];

    let mut out = vec![0u8; ETH_HLEN + payload.len()];
    out[..6].copy_from_slice(&iface.outgoing_gateway_mac);
    out[6..12].copy_from_slice(&iface.outgoing_mac);
    out[12..14].copy_from_slice(&[0x08, 0x00]);
    out[ETH_HLEN..].copy_from_slice(payload);

    match sock.send(&out) {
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
            log_debug!("server: send peer {}: {}", peer.hid, e);
        }
    }
}
