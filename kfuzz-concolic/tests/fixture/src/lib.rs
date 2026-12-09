//! The program the concolic end-to-end test traces. Each function hides a panic behind
//! something a different part of the machinery has to follow: arithmetic, calls, aggregates,
//! memory, loops, casts, floats, `match`, and a failing overflow check.

use std::future::Future;

use kfuzz::Input;

#[derive(Clone, Copy)]
struct Pair {
    lo: u16,
    hi: u16,
}

fn mix(p: Pair) -> u32 {
    (u32::from(p.hi) << 16 | u32::from(p.lo)).wrapping_mul(2_654_435_761)
}

fn add_k(x: u32) -> u32 {
    x.wrapping_add(0x1234_5678)
}

pub fn affine(a: u32) {
    if a.wrapping_mul(13).wrapping_add(7) == 0xC0FF_EE42 {
        panic!("affine");
    }
}

/// Through a struct, two calls and a return value.
pub fn calls(a: u16, b: u16) {
    if add_k(mix(Pair { lo: a, hi: b })) == 0xDEAD_BEEF {
        panic!("calls");
    }
}

/// Through an array, written and read by index.
pub fn array(d: [u8; 4]) {
    let mut buf = [0u8; 4];
    for i in 0..4 {
        buf[i] = d[3 - i] ^ 0x5A;
    }
    if u32::from_le_bytes(buf) == 0x0102_0304 {
        panic!("array");
    }
}

/// Only the overflow check can fail.
pub fn overflow(a: u8, b: u8) {
    let _ = a + b;
}

pub fn float(x: f64) {
    if x * 3.0 - 1.5 == 4.5 {
        panic!("float");
    }
}

/// A rolling hash of six bytes with no branch in it.
pub fn rolling(d: [u8; 6]) {
    let mut s = 0u32;
    for b in d {
        s = s.wrapping_mul(31).wrapping_add(u32::from(b));
    }
    if s == 0xA1B2_C3D4 {
        panic!("rolling");
    }
}

pub fn tagged(tag: u8, v: u16) {
    match tag % 3 {
        1 if v == 0x7777 => panic!("tagged"),
        _ => {}
    }
}

/// A sign-extending multiplication.
pub fn signed(a: i16) {
    if i32::from(a) * -7 == 700 {
        panic!("signed");
    }
}

async fn widen(a: u16, b: u16) {
    std::future::ready(()).await;
    // rustc does not inline into a coroutine, so `u32::from` and `wrapping_mul` stay calls here
    if u32::from(a).wrapping_mul(u32::from(b)) == 0xBEEF_u32 * 0xCAFE_u32 && a > 1 && b > 1 {
        panic!("coroutine");
    }
}

/// An `async fn`, polled by hand.
pub fn coroutine(a: u16, b: u16) {
    let mut fut = std::pin::pin!(widen(a, b));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    while fut.as_mut().poll(&mut cx).is_pending() {}
}

/// A byte buffer: its length byte and its elements, read through the slice.
pub fn buffer(v: Vec<u8>) {
    if v.len() >= 3 && v[0] == b'K' && v[1].wrapping_mul(3) == 0x9C && v[2] ^ v[0] == 0x11 {
        panic!("buffer");
    }
}

/// `Ord::min`/`max` on integers: calls to intrinsics, modelled by the driver.
pub fn extremes(a: u32, b: u32) {
    if a.max(b) - a.min(b) == 0x1234_5678 && a.min(b) > 0x100 {
        panic!("extremes");
    }
}

/// The input's first byte picks the function; the rest are its arguments.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    match input.any::<u8>() % 11 {
        0 => affine(input.any()),
        1 => calls(input.any(), input.any()),
        2 => array(input.any()),
        3 => overflow(input.any(), input.any()),
        4 => float(input.any()),
        5 => rolling(input.any()),
        6 => tagged(input.any(), input.any()),
        7 => signed(input.any()),
        8 => coroutine(input.any(), input.any()),
        9 => buffer(input.any()),
        _ => extremes(input.any(), input.any()),
    }
}
