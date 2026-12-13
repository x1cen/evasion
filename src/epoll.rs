//! Safe RAII wrapper around Linux `epoll(7)` using `OwnedFd`.

use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::error::{Error, Result};

pub struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    pub fn new() -> Result<Self> {
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(Error::socket_io(
                "epoll_create1",
                std::io::Error::last_os_error(),
            ));
        }
        // SAFETY: `raw` is a newly created valid epoll file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    pub fn add(&self, target_fd: RawFd, events: u32, token: u64) -> Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        let rc = unsafe {
            libc::epoll_ctl(self.fd.as_raw_fd(), libc::EPOLL_CTL_ADD, target_fd, &mut ev)
        };
        if rc < 0 {
            return Err(Error::socket_io(
                "epoll_ctl(ADD)",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    pub fn modify(&self, target_fd: RawFd, events: u32, token: u64) -> Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        let rc = unsafe {
            libc::epoll_ctl(self.fd.as_raw_fd(), libc::EPOLL_CTL_MOD, target_fd, &mut ev)
        };
        if rc < 0 {
            return Err(Error::socket_io(
                "epoll_ctl(MOD)",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    pub fn del(&self, target_fd: RawFd) -> Result<()> {
        let rc = unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                target_fd,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(Error::socket_io(
                "epoll_ctl(DEL)",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    /// Wait for events. Returns `Ok(0)` on timeout or `EINTR`.
    pub fn wait(&self, events: &mut [libc::epoll_event], timeout_ms: i32) -> Result<usize> {
        let n = unsafe {
            libc::epoll_wait(
                self.fd.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                timeout_ms,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                return Ok(0);
            }
            return Err(Error::socket_io("epoll_wait", e));
        }
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_epoll_new_and_timeout_wait() {
        let ep = Epoll::new().expect("epoll_create1 failed");
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let n = ep.wait(&mut events, 0).expect("epoll_wait failed");
        assert_eq!(n, 0);
    }
}
