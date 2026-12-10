//! Quiescent-State-Based RCU (QSBR) for safe hot-reload of config.
//!
//! Each reader thread registers once with `Reader::register()`.
//! On each pass through its main loop it calls `reader.quiescent()`.
//! The writer calls `synchronize()` which blocks until every registered
//! reader has passed through at least one quiescent state since the call.
//!
//! This is the simplest correct QSBR: a global counter (epoch) that is
//! bumped by the writer, and per-reader observed-epoch stored in a
//! globally-visible array.  `synchronize()` busy-waits (with yield) until
//! every reader's observed epoch equals the current one.

use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_READERS: usize = 128;

static EPOCH: AtomicU64 = AtomicU64::new(1);

struct Slot {
    epoch: AtomicU64,
    active: AtomicU64, // 1 = registered, 0 = unregistered
}

impl Slot {
    const fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            active: AtomicU64::new(0),
        }
    }
}

struct Registry {
    slots: [Slot; MAX_READERS],
}

impl Registry {
    const fn new() -> Self {
        // Can't use array init with non-Copy types in const fn pre-1.79,
        // but AtomicU64 IS Copy — so this is safe.
        Self {
            slots: {
                let mut arr: [std::mem::MaybeUninit<Slot>; MAX_READERS] =
                    unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                let mut i = 0;
                while i < MAX_READERS {
                    arr[i] = std::mem::MaybeUninit::new(Slot::new());
                    i += 1;
                }
                unsafe {
                    std::mem::transmute::<
                        [std::mem::MaybeUninit<Slot>; MAX_READERS],
                        [Slot; MAX_READERS],
                    >(arr)
                }
            },
        }
    }
}

static REGISTRY: Registry = Registry::new();

static ALLOC_LOCK: Mutex<()> = Mutex::new(());

fn alloc_slot() -> Option<usize> {
    let _g = ALLOC_LOCK.lock();
    for (i, slot) in REGISTRY.slots.iter().enumerate() {
        if slot.active.load(Ordering::Relaxed) == 0 {
            slot.active.store(1, Ordering::Release);
            slot.epoch
                .store(EPOCH.load(Ordering::Acquire), Ordering::Release);
            return Some(i);
        }
    }
    None
}

fn free_slot(idx: usize) {
    REGISTRY.slots[idx].active.store(0, Ordering::Release);
}

// ---- Reader ----

/// Per-thread reader handle.  Drop to unregister.
pub struct Reader {
    idx: usize,
}

impl Reader {
    pub fn register() -> Option<Self> {
        let idx = alloc_slot()?;
        log_debug!("rcu: reader registered slot={}", idx);
        Some(Self { idx })
    }

    /// Call at every quiescent point in the reader's main loop.
    #[inline]
    pub fn quiescent(&self) {
        let e = EPOCH.load(Ordering::Acquire);
        REGISTRY.slots[self.idx].epoch.store(e, Ordering::Release);
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        free_slot(self.idx);
        log_debug!("rcu: reader unregistered slot={}", self.idx);
    }
}

// ---- Synchronize ----

/// Block until every registered reader has observed the current epoch.
/// Called by the writer after publishing a new config pointer.
pub fn synchronize() {
    // Bump epoch so readers know there is a new version.
    let target = EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    log_debug!("rcu: synchronize epoch={}", target);

    loop {
        let mut all_quiescent = true;
        for slot in &REGISTRY.slots {
            if slot.active.load(Ordering::Acquire) == 0 {
                continue; // unregistered
            }
            if slot.epoch.load(Ordering::Acquire) < target {
                all_quiescent = false;
                break;
            }
        }
        if all_quiescent {
            break;
        }
        std::thread::yield_now();
    }
    log_debug!("rcu: synchronize done epoch={}", target);
}

// ---- RcuCell — atomic config pointer ----

use std::sync::atomic::AtomicPtr;

/// Atomic-pointer cell for a hot-reloadable value.
/// Readers call `load()` to get an Arc; writer calls `swap()`.
pub struct RcuCell<T: Send + Sync + 'static> {
    ptr: AtomicPtr<Arc<T>>,
}

impl<T: Send + Sync + 'static> RcuCell<T> {
    pub fn new(value: T) -> Self {
        let arc = Box::new(Arc::new(value));
        Self {
            ptr: AtomicPtr::new(Box::into_raw(arc)),
        }
    }

    /// Fast-path read; safe to call from any thread.
    pub fn load(&self) -> Arc<T> {
        let raw = self.ptr.load(Ordering::Acquire);
        // SAFETY: pointer is always valid (we never free until after synchronize).
        let arc = unsafe { &*raw };
        Arc::clone(arc)
    }

    /// Publish a new value.  Caller must call `synchronize()` before freeing
    /// the old Arc — this method does it for you and returns the old Arc.
    pub fn swap(&self, new_val: T) -> Arc<T> {
        let new_arc = Box::new(Arc::new(new_val));
        let new_raw = Box::into_raw(new_arc);
        let old_raw = self.ptr.swap(new_raw, Ordering::AcqRel);
        // Wait until all readers have seen the new pointer.
        synchronize();
        // Now safe to drop the old Arc.
        // SAFETY: old_raw was created by Box::into_raw above and no longer used.
        let old_box = unsafe { Box::from_raw(old_raw) };
        Arc::clone(&*old_box)
    }
}

impl<T: Send + Sync + 'static> Drop for RcuCell<T> {
    fn drop(&mut self) {
        let raw = self.ptr.load(Ordering::Acquire);
        if !raw.is_null() {
            unsafe {
                drop(Box::from_raw(raw));
            }
        }
    }
}

// SAFETY: RcuCell only exposes Arc<T> which is Send+Sync.
unsafe impl<T: Send + Sync + 'static> Send for RcuCell<T> {}
unsafe impl<T: Send + Sync + 'static> Sync for RcuCell<T> {}
