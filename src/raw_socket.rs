//! AF_PACKET raw socket — L2 frame send/receive with optional BPF filter.

use crate::error::{Error, Result};
use libc::{
    c_int, c_void, sockaddr_ll, socklen_t, AF_PACKET, ETH_P_ALL, SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
    SO_SNDBUF,
};
use std::os::unix::io::{AsRawFd, RawFd};

pub const DEFAULT_RCVBUF: usize = 8 * 1024 * 1024;
pub const DEFAULT_SNDBUF: usize = 8 * 1024 * 1024;
pub const MAX_BATCH: usize = 128;

// ---- BPF constants missing from libc ----
const SO_ATTACH_FILTER: c_int = 26;
const BPF_LD: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;

#[repr(C)]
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
            return Err(Error::Socket(format!(
                "socket(AF_PACKET): {}",
                std::io::Error::last_os_error()
            )));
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
            unsafe {
                libc::close(fd);
            }
            return Err(Error::Socket(format!(
                "bind({}): {}",
                iface,
                std::io::Error::last_os_error()
            )));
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
    /// matches one of `ethertype_list`.  Pass an empty slice to remove any filter.
    pub fn set_bpf_ethertype_filter(&self, ethertype_list: &[u16]) -> Result<()> {
        if ethertype_list.is_empty() {
            return Ok(());
        }

        // Build: load h[12], JEQ ethertype[i] jump-to-accept, ..., ret 0, ret -1
        // Pattern: LD H ABS 12 / JEQ type N 0 (hit) / ... / RET 0 / RET MAX
        let n = ethertype_list.len();
        let mut insns: Vec<BpfInsn> = Vec::with_capacity(2 + n + 2);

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
            return Err(Error::Socket(format!(
                "SO_ATTACH_FILTER: {}",
                std::io::Error::last_os_error()
            )));
        }
        log_debug!("raw_socket: BPF filter installed ({} EtherTypes)", n);
        Ok(())
    }

    /// Send one Ethernet frame.  Returns bytes sent on success.
    pub fn send(&self, frame: &[u8]) -> Result<usize> {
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
            if e.raw_os_error() == Some(libc::EAGAIN) {
                return Err(Error::WouldBlock);
            }
            return Err(Error::Socket(format!("send: {}", e)));
        }
        Ok(n as usize)
    }

    /// Batch-send using `sendmmsg`.  Returns number of messages sent.
    pub fn send_batch(&self, frames: &[&[u8]]) -> Result<usize> {
        let count = frames.len().min(MAX_BATCH);
        let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(count);
        let mut iovs: Vec<libc::iovec> = Vec::with_capacity(count);

        for frame in &frames[..count] {
            iovs.push(libc::iovec {
                iov_base: frame.as_ptr() as *mut c_void,
                iov_len: frame.len(),
            });
        }
        for iov in &mut iovs {
            hdrs.push(libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: std::ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: iov as *mut _,
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            });
        }

        let sent = unsafe {
            libc::sendmmsg(
                self.fd,
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as libc::c_int,
            )
        };
        if sent < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EAGAIN) {
                return Ok(0);
            }
            return Err(Error::Socket(format!("sendmmsg: {}", e)));
        }
        Ok(sent as usize)
    }

    /// Receive one Ethernet frame into `buf`.  Returns bytes received or 0 on EAGAIN.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let n = unsafe {
            libc::recv(
                self.fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EAGAIN) {
                return Ok(0);
            }
            return Err(Error::Socket(format!("recv: {}", e)));
        }
        Ok(n as usize)
    }

    /// Batch receive up to `max` frames.  Returns count received.
    pub fn recv_batch(&self, bufs: &mut [Vec<u8>], max: usize) -> Result<usize> {
        let count = max.min(bufs.len()).min(MAX_BATCH);
        let mut iovs: Vec<libc::iovec> = Vec::with_capacity(count);
        let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(count);

        for buf in bufs[..count].iter_mut() {
            iovs.push(libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut c_void,
                iov_len: buf.len(),
            });
        }
        for iov in &mut iovs {
            hdrs.push(libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: std::ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: iov as *mut _,
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            });
        }

        let rcvd = unsafe {
            libc::recvmmsg(
                self.fd,
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as libc::c_int,
                std::ptr::null_mut(),
            )
        };
        if rcvd < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EAGAIN) {
                return Ok(0);
            }
            return Err(Error::Socket(format!("recvmmsg: {}", e)));
        }

        // Trim each buffer to actual received length
        for i in 0..rcvd as usize {
            let len = hdrs[i].msg_len as usize;
            bufs[i].truncate(len);
        }
        Ok(rcvd as usize)
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }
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
