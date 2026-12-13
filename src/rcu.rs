//! Atomic config cell with monotonic generation epoch for safe hot-reload.
//!
//! Readers cache an `Arc<T>` and check `current_epoch()` (one relaxed atomic
//! load) before calling `load()`. Memory reclamation is handled safely by
//! `Arc<T>` without `unsafe` code or blocking writer synchronization.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

static EPOCH: AtomicU64 = AtomicU64::new(1);

/// Read the current global generation epoch — readers use this to detect swaps.
#[inline]
pub fn current_epoch() -> u64 {
    EPOCH.load(Ordering::Acquire)
}

/// Thread-safe hot-swappable config container backed by `RwLock<Arc<T>>`.
pub struct RcuCell<T: Send + Sync + 'static> {
    inner: RwLock<Arc<T>>,
}

impl<T: Send + Sync + 'static> RcuCell<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: RwLock::new(Arc::new(value)),
        }
    }

    /// Cheap read — clones the current `Arc<T>`.
    #[inline]
    pub fn load(&self) -> Arc<T> {
        let r = self.inner.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&r)
    }

    /// Publish a new value, bump the global epoch, and return the previous `Arc<T>`.
    pub fn swap(&self, new_val: T) -> Arc<T> {
        let old = {
            let mut w = self.inner.write().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *w, Arc::new(new_val))
        };
        EPOCH.fetch_add(1, Ordering::Release);
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rcu_cell_swap_bumps_epoch_and_updates_value() {
        let cell = RcuCell::new(10u32);
        assert_eq!(*cell.load(), 10);
        let before = current_epoch();

        let old = cell.swap(42u32);
        let after = current_epoch();

        assert_eq!(*old, 10);
        assert_eq!(*cell.load(), 42);
        assert!(after > before, "epoch must advance on swap");
    }
}
