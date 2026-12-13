//! Fast thread-local PRNG (`xorshift64*`) for non-cryptographic packet fields
//! (spoofed source IP/port selection, TCP sequence randomization).

use std::cell::Cell;

pub fn random_u32() -> u32 {
    thread_local! {
        static STATE: Cell<u64> = const { Cell::new(0) };
    }
    STATE.with(|s| {
        let mut x = s.get();
        if x == 0 {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            // SAFETY: pthread_self() is always safe to call from any thread.
            let tid = unsafe { libc::pthread_self() } as u64;
            x = ns.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ (std::process::id() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
                ^ tid.wrapping_mul(0x6C62_272E_07BB_0142);
            if x == 0 {
                x = 0xDEAD_BEEF_CAFE_BABE;
            }
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        s.set(x);
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_u32_produces_varying_values() {
        let first = random_u32();
        let any_different = (0..16).any(|_| random_u32() != first);
        assert!(any_different, "random_u32 returned constant values");
    }
}
