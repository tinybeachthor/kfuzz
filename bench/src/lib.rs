//! Functions whose bugs sit behind comparisons that plain coverage guidance (and
//! cmplog's copy-the-constant trick) does not solve, to compare fuzzing engines on.
//! Each returns `true` when the bug is hit; the contract says it never is.

pub mod proofs;

/// A transformed equality: the compared value is `13 * x + 7`, never `x` itself, so
/// no constant in the comparison appears in the input. Linear mod 2^32.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn affine(x: u32) -> bool {
    x.wrapping_mul(13).wrapping_add(7) == 0xC0FF_EE42
}

/// A length field scaled before it is checked, in a parsed header: the bug needs
/// `len * 12 + off == 5000`, with `off` another header field.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn scaled_offset(h: [u8; 4]) -> bool {
    let len = u16::from_le_bytes([h[0], h[1]]) as u32;
    let off = u16::from_le_bytes([h[2], h[3]]) as u32;
    len * 12 + off == 5000 && off != 0
}

/// A value assembled from separate bytes and compared by magnitude: a smooth
/// landscape (`|v - K|`), reached by descent, not by copying a constant.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn assembled(b: [u8; 4]) -> bool {
    let v = (u32::from(b[0]) << 24) | (u32::from(b[1]) << 16) | (u32::from(b[2]) << 8) | u32::from(b[3]);
    (v ^ 0x5A5A_5A5A) == 0x1234_5678
}

/// A comparison against bytes that were xor-ed with a key first.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn xored(b: [u8; 8]) -> bool {
    let v = u64::from_le_bytes(b);
    v.rotate_left(13) ^ 0x9E37_79B9_7F4A_7C15 == 0x0123_4567_89AB_CDEF
}

/// A checksum of the whole input compared to a constant: no search can invert it, so
/// the solver should recognise it as hash-like and hand it off, not burn its budget.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn checksum(d: [u8; 8]) -> bool {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in &d {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc == 0xDEAD_BEEF
}
