//! AF_PACKET raw socket — L2 frame send/receive with optional BPF filter and
//! zero-allocation `recvmmsg`/`sendmmsg` batching.

use std::os::unix::io::{AsRawFd, RawFd};

use libc::{
    c_int, c_void, sockaddr_ll, socklen_t, AF_PACKET, ETH_P_ALL, SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
    SO_SNDBUF,
};

use crate::error::{Error, Result};
use crate::metrics;

pub const DEFAULT_RCVBUF: usize = 8 * 1024 * 1024;
pub const DEFAULT_SNDBUF: usize = 8 * 1024 * 1024;
pub const MAX_BATCH: usize = 128;

// Linux >= 4.20: suppress PACKET_OUTGOING frames in-kernel on AF_PACKET sockets.
const PACKET_IGNORE_OUTGOING: c_int = 23;

// ---- BPF constants missing from libc ----
const SO_ATTACH_FILTER: c_int = 26;
const SO_DETACH_FILTER: c_int = 27;
const BPF_LD: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BpfInsn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct BpfProg {
    len: u16,
    filter: *const BpfInsn,
}

#[inline]
fn is_outgoing_pkttype(pkttype: u8) -> bool {
    pkttype == libc::PACKET_OUTGOING
}

fn build_bpf_ethertype_insns(ethertype_list: &[u16]) -> Result<Vec<BpfInsn>> {
    if ethertype_list.len() > 255 {
        return Err(Error::Socket(
            "BPF ethertype filter supports at most 255 entries".into(),
        ));
    }
    let n = ethertype_list.len();
    let mut insns: Vec<BpfInsn> = Vec::with_capacity(n + 3);

    // LD H [12]
    insns.push(BpfInsn {
        code: BPF_LD | BPF_H | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 12,
    });

    for (i, &et) in ethertype_list.iter().enumerate() {
        let remaining = (n - i) as u8;
        insns.push(BpfInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: remaining,
            jf: 0,
            k: et as u32,
        });
    }
    // RET 0 (drop)
    insns.push(BpfInsn {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // RET -1 (accept all)
    insns.push(BpfInsn {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: 0xFFFF_FFFF,
    });
    Ok(insns)
}

/// Reusable zero-allocation receive batch for `recvmmsg(2)`.
pub struct RxBatch {
    bufs: Vec<Vec<u8>>,
    lens: [usize; MAX_BATCH],
    addrs: [sockaddr_ll; MAX_BATCH],
    iovs: [libc::iovec; MAX_BATCH],
    hdrs: [libc::mmsghdr; MAX_BATCH],
    batch_size: usize,
}

impl RxBatch {
    pub fn new(batch_size: usize, buf_size: usize) -> Self {
        let batch_size = batch_size.clamp(1, MAX_BATCH);
        let buf_size = buf_size.max(64);
        let bufs = (0..batch_size).map(|_| vec![0u8; buf_size]).collect();
        // SAFETY: C POD structs (`sockaddr_ll`, `iovec`, `mmsghdr`) are valid zero-initialized.
        let addrs = unsafe { std::mem::zeroed() };
        let iovs = unsafe { std::mem::zeroed() };
        let hdrs = unsafe { std::mem::zeroed() };
        Self {
            bufs,
            lens: [0; MAX_BATCH],
            addrs,
            iovs,
            hdrs,
            batch_size,
        }
    }

    #[inline]
    pub fn frame_mut(&mut self, idx: usize) -> &mut [u8] {
        let len = self.lens[idx];
        &mut self.bufs[idx][..len]
    }
}

/// Reusable zero-allocation transmit batch for `sendmmsg(2)`.
#[allow(dead_code)]
pub struct TxBatch {
    iovs: [libc::iovec; MAX_BATCH],
    hdrs: [libc::mmsghdr; MAX_BATCH],
}

#[allow(dead_code)]
impl TxBatch {
    pub fn new() -> Self {
        // SAFETY: C POD structs (`iovec`, `mmsghdr`) are valid zero-initialized.
        Self {
            iovs: unsafe { std::mem::zeroed() },
            hdrs: unsafe { std::mem::zeroed() },
        }
    }
}

impl Default for TxBatch {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RawSocket {
    fd: RawFd,
    if_index: i32,
}

impl RawSocket {
    /// Open an AF_PACKET / SOCK_RAW socket bound to `iface`.
    pub fn open(
        iface: &str,
        if_index: i32,
        rcvbuf: Option<usize>,
        sndbuf: Option<usize>,
    ) -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                AF_PACKET,
                SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                (ETH_P_ALL as u16).to_be() as c_int,
            )
        };
        if fd < 0 {
            return Err(Error::socket_io(
                "socket(AF_PACKET)",
                std::io::Error::last_os_error(),
            ));
        }

        let rcvbuf = rcvbuf.unwrap_or(DEFAULT_RCVBUF) as c_int;
        let sndbuf = sndbuf.unwrap_or(DEFAULT_SNDBUF) as c_int;
        unsafe {
            libc::setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &rcvbuf as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
            libc::setsockopt(
                fd,
                SOL_SOCKET,
                SO_SNDBUF,
                &sndbuf as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
        }

        // Best-effort in-kernel suppression of PACKET_OUTGOING echoes (Linux >= 4.20).
        let ignore_outgoing: c_int = 1;
        let rc_ignore = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                PACKET_IGNORE_OUTGOING,
                &ignore_outgoing as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            )
        };
        if rc_ignore < 0 {
            let e = std::io::Error::last_os_error();
            log_debug!(
                "raw_socket: PACKET_IGNORE_OUTGOING not enabled on {}: {} (using sll_pkttype filter)",
                iface,
                e
            );
        }

        // Bind to interface
        let sll = sockaddr_ll {
            sll_family: AF_PACKET as u16,
            sll_protocol: (ETH_P_ALL as u16).to_be(),
            sll_ifindex: if_index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0u8; 8],
        };
        let rc = unsafe {
            libc::bind(
                fd,
                &sll as *const sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<sockaddr_ll>() as socklen_t,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(Error::Socket(format!("bind({}): {}", iface, e)));
        }

        log_info!(
            "raw_socket: opened fd={} iface={} ifindex={}",
            fd,
            iface,
            if_index
        );
        Ok(Self { fd, if_index })
    }

    /// Install a classic BPF filter that accepts only frames whose EtherType
    /// matches one of `ethertype_list`. Pass an empty slice to detach any filter.
    #[allow(dead_code)]
    pub fn set_bpf_ethertype_filter(&self, ethertype_list: &[u16]) -> Result<()> {
        if ethertype_list.is_empty() {
            let rc = unsafe {
                libc::setsockopt(self.fd, SOL_SOCKET, SO_DETACH_FILTER, std::ptr::null(), 0)
            };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(Error::socket_io("SO_DETACH_FILTER", e));
                }
            }
            return Ok(());
        }

        let insns = build_bpf_ethertype_insns(ethertype_list)?;
        let prog = BpfProg {
            len: insns.len() as u16,
            filter: insns.as_ptr(),
        };
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                SOL_SOCKET,
                SO_ATTACH_FILTER,
                &prog as *const BpfProg as *const c_void,
                std::mem::size_of::<BpfProg>() as socklen_t,
            )
        };
        if rc < 0 {
            return Err(Error::socket_io(
                "SO_ATTACH_FILTER",
                std::io::Error::last_os_error(),
            ));
        }
        log_debug!(
            "raw_socket: BPF filter installed ({} EtherTypes)",
            ethertype_list.len()
        );
        Ok(())
    }

    /// Send one Ethernet frame. Returns bytes sent on success.
    pub fn send(&self, frame: &[u8]) -> Result<usize> {
        loop {
            let n = unsafe {
                libc::send(
                    self.fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error();
                if raw == Some(libc::EINTR) {
                    continue;
                }
                if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                    return Err(Error::WouldBlock);
                }
                return Err(Error::socket_io("send", e));
            }
            return Ok(n as usize);
        }
    }

    /// Batch-send using `sendmmsg(2)` with reusable descriptor arrays.
    #[allow(dead_code)]
    pub fn send_batch_with(&self, tx: &mut TxBatch, frames: &[&[u8]]) -> Result<usize> {
        let count = frames.len().min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }

        for (i, frame) in frames[..count].iter().enumerate() {
            tx.iovs[i] = libc::iovec {
                iov_base: frame.as_ptr() as *mut c_void,
                iov_len: frame.len(),
            };
            let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
            hdr.msg_hdr.msg_iov = &mut tx.iovs[i] as *mut libc::iovec;
            hdr.msg_hdr.msg_iovlen = 1;
            tx.hdrs[i] = hdr;
        }

        loop {
            metrics::global()
                .sendmmsg_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sent = unsafe {
                libc::sendmmsg(
                    self.fd,
                    tx.hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if sent < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error();
                if raw == Some(libc::EINTR) {
                    continue;
                }
                if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                    return Ok(0);
                }
                return Err(Error::socket_io("sendmmsg", e));
            }
            return Ok(sent as usize);
        }
    }

    /// Receive one non-outgoing Ethernet frame into `buf`.
    /// Returns bytes received, or `0` on `EAGAIN` (socket drained).
    #[allow(dead_code)]
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        const MAX_SKIP_OUTGOING: usize = 4096;
        let mut skipped = 0usize;

        loop {
            let mut sll: sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut sll_len: socklen_t = std::mem::size_of::<sockaddr_ll>() as socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut sll as *mut sockaddr_ll as *mut libc::sockaddr,
                    &mut sll_len,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error();
                if raw == Some(libc::EINTR) {
                    continue;
                }
                if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                    return Ok(0);
                }
                return Err(Error::socket_io("recvfrom", e));
            }
            if is_outgoing_pkttype(sll.sll_pkttype) {
                skipped += 1;
                if skipped >= MAX_SKIP_OUTGOING {
                    log_debug!(
                        "raw_socket: skipped {} PACKET_OUTGOING frames on fd={}, yielding",
                        skipped,
                        self.fd
                    );
                    return Ok(0);
                }
                continue;
            }
            return Ok(n as usize);
        }
    }

    /// Batch receive into a reusable `RxBatch` using `recvmmsg(2)`.
    /// Filters `PACKET_OUTGOING` frames by marking their slot length as `0`.
    /// Returns the number of slots populated (callers should skip `len == 0`).
    pub fn recv_into(&self, batch: &mut RxBatch) -> Result<usize> {
        let count = batch.batch_size;
        for i in 0..count {
            batch.addrs[i] = unsafe { std::mem::zeroed() };
            batch.iovs[i] = libc::iovec {
                iov_base: batch.bufs[i].as_mut_ptr() as *mut c_void,
                iov_len: batch.bufs[i].len(),
            };
            let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
            hdr.msg_hdr.msg_name = &mut batch.addrs[i] as *mut sockaddr_ll as *mut c_void;
            hdr.msg_hdr.msg_namelen = std::mem::size_of::<sockaddr_ll>() as socklen_t;
            hdr.msg_hdr.msg_iov = &mut batch.iovs[i] as *mut libc::iovec;
            hdr.msg_hdr.msg_iovlen = 1;
            batch.hdrs[i] = hdr;
        }

        loop {
            metrics::global()
                .recvmmsg_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let rcvd = unsafe {
                libc::recvmmsg(
                    self.fd,
                    batch.hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if rcvd < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error();
                if raw == Some(libc::EINTR) {
                    continue;
                }
                if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                    return Ok(0);
                }
                return Err(Error::socket_io("recvmmsg", e));
            }

            let rcvd = (rcvd as usize).min(count);
            for i in 0..rcvd {
                if is_outgoing_pkttype(batch.addrs[i].sll_pkttype) {
                    batch.lens[i] = 0;
                } else {
                    let msg_len = batch.hdrs[i].msg_len as usize;
                    batch.lens[i] = msg_len.min(batch.bufs[i].len());
                }
            }
            return Ok(rcvd);
        }
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    #[allow(dead_code)]
    pub fn if_index(&self) -> i32 {
        self.if_index
    }
}

impl AsRawFd for RawSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
        log_debug!("raw_socket: closed fd={}", self.fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_outgoing_pkttype_filters_only_packet_outgoing() {
        assert_eq!(libc::PACKET_OUTGOING, 4);
        assert!(is_outgoing_pkttype(libc::PACKET_OUTGOING));
        assert!(!is_outgoing_pkttype(libc::PACKET_HOST));
        assert!(!is_outgoing_pkttype(libc::PACKET_BROADCAST));
        assert!(!is_outgoing_pkttype(libc::PACKET_MULTICAST));
        assert!(!is_outgoing_pkttype(libc::PACKET_OTHERHOST));
    }

    #[test]
    fn test_linux_uapi_constants() {
        assert_eq!(PACKET_IGNORE_OUTGOING, 23);
        assert_eq!(libc::SOL_PACKET, 263);
        assert_eq!(SO_DETACH_FILTER, 27);
    }

    #[test]
    fn test_rx_batch_clamps_size_and_preserves_buffer_len() {
        let mut batch = RxBatch::new(MAX_BATCH + 50, 2048);
        assert_eq!(batch.batch_size, MAX_BATCH);
        assert_eq!(batch.bufs.len(), MAX_BATCH);
        assert!(batch.bufs.iter().all(|b| b.len() == 2048));
        batch.lens[0] = 64;
        assert_eq!(batch.frame_mut(0).len(), 64);
        assert_eq!(batch.bufs[0].len(), 2048);
    }

    #[test]
    fn test_bpf_ethertype_insns_and_max_limit() {
        let insns = build_bpf_ethertype_insns(&[0x0800, 0x86DD]).unwrap();
        assert_eq!(insns.len(), 5);
        assert_eq!(insns[1].jt, 2);
        assert_eq!(insns[2].jt, 1);
        assert_eq!(insns[3].k, 0);
        assert_eq!(insns[4].k, 0xFFFF_FFFF);

        assert!(build_bpf_ethertype_insns(&[0x0800; 256]).is_err());
    }

    #[test]
    #[ignore = "requires CAP_NET_RAW on Linux"]
    fn test_raw_socket_does_not_receive_own_outgoing_frame() {
        let sock = RawSocket::open("lo", 1, None, None).expect("open lo raw socket");
        // Use IEEE 802.1 local experimental EtherType (0x88B5) so unrelated traffic does not match.
        let mut frame = [0u8; 60];
        frame[12..14].copy_from_slice(&[0x88, 0xB5]);
        frame[14..22].copy_from_slice(b"EVASION!");
        let _ = sock.send(&frame);

        let mut buf = [0u8; 256];
        let mut matched = 0usize;
        for _ in 0..8 {
            let n = sock.recv(&mut buf).expect("recv failed");
            if n == 0 {
                break;
            }
            if n >= 22 && buf[12..22] == frame[12..22] {
                matched += 1;
            }
        }
        // On Linux `lo`, the loopback driver loops a transmitted frame back as an
        // incoming `PACKET_HOST` frame (1 copy), while `PACKET_OUTGOING` suppression
        // prevents the duplicate outgoing tap copy (which would yield 2 copies).
        assert!(
            matched <= 1,
            "expected at most 1 looped-back ingress copy (no PACKET_OUTGOING echo), got {}",
            matched
        );
    }
}
