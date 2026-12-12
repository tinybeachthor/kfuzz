//! The comparisons of one execution in the order they ran, from the hooks in
//! `src/cmp_hooks.c` (which also fill LibAFL's cmplog map).

use crate::solve::{Cmp, Key};

#[repr(C)]
#[derive(Clone, Copy)]
struct Raw {
    site: u32,
    size: u32,
    a: u64,
    b: u64,
}

/// The buffer's length in `cmp_hooks.c`.
const CAPACITY: usize = 65536;

unsafe extern "C" {
    static mut kfuzz_cmps: [Raw; CAPACITY];
    static mut kfuzz_cmps_len: u32;
    static mut kfuzz_cmps_on: u8;
}

/// Starts recording, from an empty buffer.
pub fn start() {
    // SAFETY: the hooks run on this thread only (the harness runs in-process, single-threaded).
    unsafe {
        kfuzz_cmps_len = 0;
        kfuzz_cmps_on = 1;
    }
}

/// Stops recording and returns what was recorded: each comparison keyed by its site and
/// how many times the site ran before it. `None` when the buffer filled up, so the order
/// of what ran later is unknown.
pub fn stop() -> Option<Vec<Cmp>> {
    // SAFETY: as in `start`; nothing writes the buffer while recording is off.
    let (raw, full) = unsafe {
        kfuzz_cmps_on = 0;
        let n = (kfuzz_cmps_len as usize).min(CAPACITY);
        let buf = &*std::ptr::addr_of!(kfuzz_cmps);
        (buf[..n].to_vec(), n == CAPACITY)
    };
    if full {
        return None;
    }
    let mut hits: std::collections::HashMap<u32, u16> = std::collections::HashMap::new();
    Some(
        raw.iter()
            .filter(|r| matches!(r.size, 1 | 2 | 4 | 8))
            .map(|r| {
                let h = hits.entry(r.site).or_insert(0);
                let key = Key { site: r.site, hit: *h };
                *h = h.saturating_add(1);
                Cmp { key, width: r.size as u8, a: r.a, b: r.b }
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn __sanitizer_cov_trace_cmp4(a: u32, b: u32);
        fn __sanitizer_cov_trace_const_cmp1(a: u8, b: u8);
        fn __sanitizer_cov_trace_switch(val: u64, cases: *const u64);
    }

    #[inline(never)]
    fn site_a(a: u32, b: u32) {
        unsafe { __sanitizer_cov_trace_cmp4(a, b) }
    }

    #[inline(never)]
    fn site_b(a: u8) {
        unsafe { __sanitizer_cov_trace_const_cmp1(7, a) }
    }

    #[test]
    fn comparisons_come_back_in_order_with_their_hit_counts() {
        site_a(1, 2);
        start();
        site_a(3, 4);
        site_b(9);
        site_a(5, 6);
        let cases = [2u64, 16, 10, 20];
        unsafe { __sanitizer_cov_trace_switch(20, cases.as_ptr()) };
        let got = stop().expect("far from full");
        // nothing from before `start` or after `stop`
        site_a(7, 8);
        let shape: Vec<(u16, u8, u64, u64)> = got.iter().map(|c| (c.key.hit, c.width, c.a, c.b)).collect();
        assert_eq!(shape, [(0, 4, 3, 4), (0, 1, 7, 9), (1, 4, 5, 6), (0, 2, 10, 20), (0, 2, 20, 20)]);
        assert_eq!(got[0].key.site, got[2].key.site, "one call site, two hits");
        assert_ne!(got[0].key.site, got[1].key.site);
        assert_ne!(got[3].key.site, got[4].key.site, "each case of a switch is its own site");
    }
}
