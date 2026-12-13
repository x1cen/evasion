//! Lock-free fixed-size buffer pool.
//!
//! Pre-allocates a contiguous, page-aligned slab of equal-sized buffers and
//! manages free buffer indices through a bounded lock-free MPMC channel
//! (`crossbeam_channel`), guaranteeing race-free concurrent allocation and
//! recycling with zero heap traffic on the hot path.

use crossbeam_channel::{bounded, Receiver, Sender};
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_COUNT: u32 = 1024;
pub const DEFAULT_BUF_SIZE: u32 = 9216; // jumbo-safe

pub struct Pool {
    block: *mut u8,
    free_tx: Sender<u32>,
    free_rx: Receiver<u32>,
    count: u32,
    buf_size: u32,
    hits: AtomicU64,
    misses: AtomicU64,
}

// SAFETY: `block` is owned by `Pool` and outlives all `PoolBuf<'_>` borrows.
// Each index `0..count` is handed out exclusively via the bounded MPMC channel,
// so no two `PoolBuf` instances can ever alias the same slice.
unsafe impl Send for Pool {}
unsafe impl Sync for Pool {}

impl Pool {
    /// Allocate a new pool. `buf_size` is rounded up to a multiple of 8 bytes.
    pub fn new(count: u32, buf_size: u32) -> std::io::Result<Self> {
        if count == 0 || buf_size == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "pool count and buf_size must be non-zero",
            ));
        }

        let buf_size = buf_size.checked_add(7).map(|v| v & !7).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "buf_size overflow")
        })?;
        let total = (count as usize)
            .checked_mul(buf_size as usize)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "pool size overflow")
            })?;
        let aligned = total.checked_add(4095).map(|v| v & !4095).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "aligned size overflow")
        })?;

        let block = unsafe {
            let ptr = libc::aligned_alloc(4096, aligned) as *mut u8;
            if ptr.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            // Zero-initialize the slab once so every buffer is initialized for
            // its lifetime before being exposed as `&[u8]` / `&mut [u8]`.
            std::ptr::write_bytes(ptr, 0, aligned);
            ptr
        };

        let (free_tx, free_rx) = bounded(count as usize);
        for i in 0..count {
            free_tx
                .try_send(i)
                .expect("fresh bounded channel has exact capacity");
        }

        log_info!(
            "pool: {} buffers × {} B = {} KiB",
            count,
            buf_size,
            total / 1024
        );

        Ok(Self {
            block,
            free_tx,
            free_rx,
            count,
            buf_size,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    /// Borrow one buffer. Returns a RAII guard that recycles the buffer on drop.
    ///
    /// Note: recycled buffers retain previous contents; callers must write into
    /// the slice and read only the bytes written (e.g. `&slice[..n]`).
    #[inline]
    pub fn alloc(&self) -> Option<PoolBuf<'_>> {
        match self.free_rx.try_recv() {
            Ok(idx) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                let ptr = unsafe { self.block.add(idx as usize * self.buf_size as usize) };
                Some(PoolBuf {
                    pool: self,
                    idx,
                    ptr,
                    len: self.buf_size as usize,
                })
            }
            Err(_) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn return_buf(&self, idx: u32) {
        if self.free_tx.try_send(idx).is_err() {
            log_error!("pool: double free of buffer {}", idx);
        }
    }

    #[allow(dead_code)]
    pub fn available(&self) -> u32 {
        self.free_rx.len() as u32
    }

    #[allow(dead_code)]
    pub fn capacity(&self) -> u32 {
        self.count
    }

    #[allow(dead_code)]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Fill level as a percentage (0–100).
    #[allow(dead_code)]
    pub fn fill_pct(&self) -> u32 {
        let avail = self.available();
        if self.count == 0 {
            return 0;
        }
        100 - ((avail as u64 * 100) / self.count as u64) as u32
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        unsafe {
            libc::free(self.block as *mut _);
        }
    }
}

// ---- RAII buffer guard ----

pub struct PoolBuf<'a> {
    pool: &'a Pool,
    idx: u32,
    ptr: *mut u8,
    len: usize,
}

impl<'a> PoolBuf<'a> {
    #[allow(dead_code)]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for PoolBuf<'_> {
    fn drop(&mut self) {
        self.pool.return_buf(self.idx);
    }
}

// SAFETY: PoolBuf holds an exclusive raw pointer into pool-owned memory;
// Pool lifetime outlives PoolBuf (enforced by the `'a` lifetime).
unsafe impl Send for PoolBuf<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;

    #[test]
    fn test_pool_rejects_zero_dimensions() {
        assert!(Pool::new(0, 64).is_err());
        assert!(Pool::new(4, 0).is_err());
    }

    #[test]
    fn test_pool_exhaustion_and_return() {
        let pool = Pool::new(4, 64).expect("pool alloc failed");
        let mut bufs = Vec::new();
        let mut ptrs = HashSet::new();
        for _ in 0..4 {
            let b = pool.alloc().expect("expected available buffer");
            assert!(ptrs.insert(b.as_slice().as_ptr() as usize));
            bufs.push(b);
        }
        assert!(pool.alloc().is_none());
        assert_eq!(pool.misses(), 1);
        assert_eq!(pool.available(), 0);
        assert_eq!(pool.fill_pct(), 100);

        drop(bufs);
        assert_eq!(pool.available(), 4);
        assert_eq!(pool.fill_pct(), 0);
    }

    #[test]
    fn test_pool_concurrent_no_aliasing_or_leaks() {
        let pool = Arc::new(Pool::new(16, 128).expect("pool alloc failed"));
        let mut handles = Vec::new();
        for tid in 0u8..8 {
            let p = Arc::clone(&pool);
            handles.push(std::thread::spawn(move || {
                let marker = tid.wrapping_add(1);
                for _ in 0..4000 {
                    if let Some(mut buf) = p.alloc() {
                        let s = buf.as_mut_slice();
                        s.fill(marker);
                        std::hint::black_box(&s);
                        assert!(
                            s.iter().all(|&b| b == marker),
                            "buffer aliasing detected on thread {}",
                            tid
                        );
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(pool.available(), 16, "leaked buffer indices");
        assert!(pool.hits() > 0);
    }
}
