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

/// The same checksum without branches: the reflected CRC32 step written with a mask. A
/// solver that follows the path sees one expression of the input, so it can invert it
/// (the branching `checksum` above is a different path per input, so it cannot).
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn checksum_masked(d: [u8; 8]) -> bool {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in &d {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc == 0xDEAD_BEEF
}

/// Two input fields multiplied: moving either one alone says nothing about the other,
/// so descent has no gradient to follow, while a solver factors it at once.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn product(a: u16, b: u16) -> bool {
    u32::from(a) * u32::from(b) == 0xBEEF * 0xCAFE && a > 1 && b > 1
}

/// A comparison on floats, which the integer comparison hooks of the fast build never see.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn float_affine(x: f64) -> bool {
    x * 3.0 - 1.5 == 4.5
}

/// A float through a function the concolic replay cannot follow (`sqrt` is a call it
/// does not model): Z3 sees no input in the comparison, and the fast build's hooks see
/// no float comparison at all. The gradient stage reads its operands from the MIR trace
/// and descends the distance between them (`x` must be exactly 16).
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn root(x: f64) -> bool {
    x.sqrt() * 3.0 == 12.0
}

/// Three nested conditions, each on a differently transformed field: reaching the bug
/// takes the right value for each, in turn.
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn nested(a: u8, b: u8, c: u16) -> bool {
    a == 0x41 && b.wrapping_add(a) == 0x7F && c.wrapping_mul(3) == 0x1234
}

/// One of `dispatch`'s eight ladders: each rung is an affine check on the next field
/// (`v[i] * K + C == T`), reachable only from the rung before; it returns how many
/// rungs the input climbed. A solver climbs one rung per run.
macro_rules! ladder {
    ($name:ident, $k:expr) => {
        #[inline(never)]
        pub fn $name(v: &[u32; 6]) -> u32 {
            let rung = |i: usize| v[i].wrapping_mul(0x9E37_79B1).wrapping_add($k * (i as u32 + 1)) == 0x0BAD_F00D ^ $k;
            let mut depth = 0;
            if rung(0) {
                depth += 1;
                if rung(1) {
                    depth += 1;
                    if rung(2) {
                        depth += 1;
                        if rung(3) {
                            depth += 1;
                            if rung(4) {
                                depth += 1;
                                if rung(5) {
                                    depth += 1;
                                }
                            }
                        }
                    }
                }
            }
            depth
        }
    };
}

ladder!(ladder_0, 0x1111);
ladder!(ladder_1, 0x2222);
ladder!(ladder_2, 0x3333);
ladder!(ladder_3, 0x4444);
ladder!(ladder_4, 0x5555);
ladder!(ladder_5, 0x6666);
ladder!(ladder_6, 0x7777);
ladder!(ladder_7, 0x8888);

/// A selector picks one of eight ladders of six affine checks; the bug is the top of
/// `ladder_7`. Every rung of every ladder is new coverage, so an undirected search
/// climbs all eight (48 solves); steered to `ladder_7`, as `cargo kfuzz ci` steers to
/// the functions a change touched, it can climb that one first (6).
#[kfuzz::contract(ensures(|bug: &bool| !*bug))]
pub fn dispatch(sel: u8, v: [u32; 6]) -> bool {
    match sel % 8 {
        0 => ladder_0(&v) == 7,
        1 => ladder_1(&v) == 7,
        2 => ladder_2(&v) == 7,
        3 => ladder_3(&v) == 7,
        4 => ladder_4(&v) == 7,
        5 => ladder_5(&v) == 7,
        6 => ladder_6(&v) == 7,
        _ => ladder_7(&v) == 6,
    }
}
