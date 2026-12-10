//! AF_XDP zero-copy fastpath (feature-gated, Linux ≥ 5.4).
//!
//! This module is compiled only when the `xdp` Cargo feature is enabled.
//! Without the feature it exports a no-op stub so the rest of the codebase
//! can reference `fastpath::available()` unconditionally.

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
    //! Minimal AF_XDP UMEM + socket wrapper.
    //! Full implementation requires libbpf / libxdp linkage configured in build.rs.

    use crate::{
        error::{Error, Result},
        log_error, log_info,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    pub fn available() -> bool {
        true
    }
    pub fn describe() -> &'static str {
        "AF_XDP fastpath enabled"
    }

    pub struct XdpSocket {
        // Placeholder — real fields require unsafe FFI into libbpf structs
        _fd: i32,
    }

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
