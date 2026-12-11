//! Lock-free fixed-size buffer pool.
//!
//! Pre-allocates a contiguous, page-aligned block of equal-sized buffers.
//! Alloc/free use a CAS-based stack (top index stored as AtomicU32) —
//! zero mutex, zero heap traffic on the hot path.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const DEFAULT_COUNT: u32 = 1024;
pub const DEFAULT_BUF_SIZE: u32 = 9216; // jumbo-safe

pub struct Pool {
    block: *mut u8,
    free_stack: *mut u32,
    top: AtomicU32,
    count: u32,
    buf_size: u32,
    hits: AtomicU64,
    misses: AtomicU64,
}

// SAFETY: Pool is used only from threads that hold a & reference.
// The raw pointers are always valid for the pool's lifetime.
unsafe impl Send for Pool {}
unsafe impl Sync for Pool {}

impl Pool {
    /// Allocate a new pool.  `buf_size` is rounded up to 8 bytes.
    pub fn new(count: u32, buf_size: u32) -> std::io::Result<Self> {
        let buf_size = (buf_size + 7) & !7;
        let total = count as usize * buf_size as usize;
        // Page-aligned allocation
        let aligned = (total + 4095) & !4095;
        let block = unsafe {
            let ptr = libc::aligned_alloc(4096, aligned) as *mut u8;
            if ptr.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            ptr
        };

        let free_stack = unsafe {
            let ptr = libc::malloc(count as usize * std::mem::size_of::<u32>()) as *mut u32;
            if ptr.is_null() {
                libc::free(block as *mut _);
                return Err(std::io::Error::last_os_error());
            }
            for i in 0..count {
                *ptr.add(i as usize) = i;
            }
            ptr
        };

        log_info!(
            "pool: {} buffers × {} B = {} KiB",
            count,
            buf_size,
            total / 1024
        );

        Ok(Self {
            block,
            free_stack,
            top: AtomicU32::new(count),
            count,
            buf_size,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    /// Borrow one buffer.  Returns a RAII guard that returns the buffer on drop.
    #[inline]
    pub fn alloc(&self) -> Option<PoolBuf<'_>> {
        loop {
            let cur = self.top.load(Ordering::Acquire);
            if cur == 0 {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let new = cur - 1;
            if self
                .top
                .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.hits.fetch_add(1, Ordering::Relaxed);
                let idx = unsafe { *self.free_stack.add(new as usize) };
                let ptr = unsafe { self.block.add(idx as usize * self.buf_size as usize) };
                // SAFETY: zeroing our own allocated block before handing it out.
                unsafe { std::ptr::write_bytes(ptr, 0, self.buf_size as usize) };
                return Some(PoolBuf {
                    pool: self,
                    idx,
                    ptr,
                    len: self.buf_size as usize,
                });
            }
            std::hint::spin_loop();
        }
    }

    fn return_buf(&self, idx: u32) {
        loop {
            let cur = self.top.load(Ordering::Acquire);
            if cur >= self.count {
                log_error!("pool: double free of buffer {}", idx);
                return;
            }
            // Write slot BEFORE CAS so alloc cannot observe an uninitialised entry.
            // A Release fence ensures the write is visible to any thread that
            // subsequently reads top via an Acquire load after the CAS succeeds.
            unsafe { std::ptr::write_volatile(self.free_stack.add(cur as usize), idx) };
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            if self
                .top
                .compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            std::hint::spin_loop();
        }
    }

    pub fn available(&self) -> u32 {
        self.top.load(Ordering::Relaxed)
    }
    pub fn capacity(&self) -> u32 {
        self.count
    }
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Fill level as a percentage (0–100).
    pub fn fill_pct(&self) -> u32 {
        let avail = self.available();
        if self.count == 0 {
            return 0;
        }
        100 - avail * 100 / self.count
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        unsafe {
            libc::free(self.free_stack as *mut _);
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
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
}

impl<'a> Drop for PoolBuf<'a> {
    fn drop(&mut self) {
        self.pool.return_buf(self.idx);
    }
}

// SAFETY: PoolBuf holds a raw pointer into pool-owned memory.
// Pool lifetime outlives PoolBuf (enforced by the 'a lifetime).
unsafe impl Send for PoolBuf<'_> {}
