//! AF_XDP zero-copy fastpath (feature-gated, Linux ≥ 5.4).
//!
//! Currently a compile-time stub until real `TPACKET_V3` or `AF_XDP` linkage is
//! implemented (see `plans/025-fastpath-strategy-spike.md`).

#[cfg(not(feature = "xdp"))]
pub mod stub {
    pub fn available() -> bool {
        false
    }
    pub fn describe() -> &'static str {
        "AF_XDP fastpath not compiled (enable feature 'xdp')"
    }
}

#[cfg(not(feature = "xdp"))]
pub use stub::*;

#[cfg(feature = "xdp")]
pub mod xdp_impl {
    //! Placeholder AF_XDP UMEM + socket wrapper (not yet wired to libbpf/libxdp).

    use crate::error::{Error, Result};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    pub fn available() -> bool {
        false
    }

    pub fn describe() -> &'static str {
        "AF_XDP fastpath compiled as stub (not yet implemented; falling back to AF_PACKET)"
    }

    #[allow(dead_code)]
    pub struct XdpSocket {
        _fd: i32,
    }

    #[allow(dead_code)]
    impl XdpSocket {
        pub fn open(_iface: &str, _queue: u32) -> Result<Self> {
            Err(Error::Socket(
                "AF_XDP socket: libbpf FFI not wired (stub)".into(),
            ))
        }

        pub fn run(&self, _running: Arc<AtomicBool>) {
            log_error!("fastpath: AF_XDP stub — not implemented");
        }
    }
}

#[cfg(feature = "xdp")]
pub use xdp_impl::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fastpath_stub_reports_unavailable() {
        assert!(!available());
        assert!(!describe().is_empty());
        #[cfg(feature = "xdp")]
        {
            assert!(describe().contains("not yet implemented"));
            assert!(XdpSocket::open("lo", 0).is_err());
        }
    }
}
