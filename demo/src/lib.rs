//! Three functions with different kinds of bugs (or none).

pub mod proofs;

/// No bug: the fuzzer should run clean on this.
#[kfuzz::contract(ensures(|r: &u32| *r >= a.min(b) && *r <= a.max(b)))]
pub fn midpoint(a: u32, b: u32) -> u32 {
    a.min(b) + (a.max(b) - a.min(b)) / 2
}

/// The bug sits behind a 32-bit magic value plus a flag combination: slow for
/// blind mutation, quick for a comparison-aware fuzzer.
///
/// Header layout: magic (4 bytes LE), version, flags, length (2 bytes LE).
#[kfuzz::contract(ensures(|r: &Option<usize>| r.map_or(true, |n| n <= 64)))]
pub fn header_payload_len(h: [u8; 8]) -> Option<usize> {
    let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    if magic != 0x4B46_555A {
        return None;
    }
    let len = u16::from_le_bytes([h[6], h[7]]) as usize;
    if h[4] >= 2 && h[5] & 0x80 != 0 {
        // v2 extended header: length is stored in 4-byte units.
        // BUG: the limit is checked before scaling, so 17..=64 escapes the bound.
        if len > 64 {
            return None;
        }
        return Some(len * 4);
    }
    if len > 64 { None } else { Some(len) }
}

/// Loops up to 16 x 255 times. The bug is shallow for a fuzzer: any input whose
/// counts sum past 512 hits it.
#[kfuzz::contract(ensures(|n: &usize| *n <= 512))]
pub fn rle_decoded_len(data: [u8; 32]) -> usize {
    let mut out = [0u8; 512];
    let mut n = 0;
    for pair in data.chunks_exact(2) {
        let (count, byte) = (pair[0], pair[1]);
        for _ in 0..count {
            // BUG: should be `n >= out.len()`; writing at n == 512 panics.
            if n > out.len() {
                return n;
            }
            out[n] = byte;
            n += 1;
        }
    }
    n
}
