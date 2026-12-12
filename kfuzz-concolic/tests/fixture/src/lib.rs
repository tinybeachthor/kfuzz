//! The program the concolic end-to-end test traces. Each function hides a panic behind
//! something a different part of the machinery has to follow: arithmetic, calls, aggregates,
//! memory, loops, casts, floats, `match`, and a failing overflow check.

use std::future::Future;
use std::num::NonZeroU32;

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

/// Nothing branches on `x` before the `match`: `NonZeroU32::new` reinterprets the number,
/// and `None` is a zero in its place.
pub fn niche(x: u32) {
    match NonZeroU32::new(x ^ 0x5EED_CAFE) {
        Some(_) => {}
        None => panic!("niche"),
    }
}

#[repr(u8)]
#[allow(dead_code)]
enum Packet {
    Ping(u8),
    Data(u8),
    Stop(u8),
}

/// An enum with data whose tag byte is computed, with no branch, from the input.
pub fn packet(code: u32, body: u8) {
    let tag = u8::from(code == 0x0BAD_F00D) * 2;
    let bytes = [tag, body];
    // SAFETY: a `repr(u8)` enum with fields is its tag byte followed by the variant's
    // fields, and `tag`, 0 or 2, names a variant. (Read through a reference: after a
    // `transmute`, the debug check of the tag is a branch the search could use instead.)
    let p = unsafe { &*bytes.as_ptr().cast::<Packet>() };
    match *p {
        Packet::Stop(b) if b == 0x42 => panic!("packet"),
        _ => {}
    }
}

/// One function for each kind of blind spot the driver records, and one with none. They
/// are only compiled, never run.
pub mod blind {
    use std::collections::HashMap;

    pub trait Shape {
        fn area(&self) -> u32;
    }

    pub union Bits {
        pub int: u32,
        pub float: f32,
    }

    pub fn clean(a: u32, d: [u8; 4]) -> u32 {
        let mut s = a.wrapping_mul(3);
        for b in d {
            s ^= u32::from(b);
        }
        assert!(s != 7, "seven");
        s
    }

    pub fn dynamic(s: &dyn Shape) -> u32 {
        s.area()
    }

    pub fn through_pointer(f: fn(u32) -> u32, x: u32) -> u32 {
        f(x)
    }

    pub fn mapped(f: fn(u32) -> u32, x: Option<u32>) -> Option<u32> {
        x.map(f)
    }

    /// Allocation and `std`'s own function pointers: neither is foreign code, or a
    /// pointer call of this crate's.
    pub fn collected(v: Vec<u32>) -> Box<Vec<(u32, bool)>> {
        Box::new(v.into_iter().map(|c| (c, false)).collect())
    }

    pub fn hashed(k: u32) -> usize {
        let mut m = HashMap::new();
        m.insert(k, k);
        m.len()
    }

    pub fn timed() -> u64 {
        std::time::Instant::now().elapsed().as_secs()
    }

    pub fn spawned() {
        std::thread::spawn(|| {});
    }

    pub fn caught(x: u8) -> bool {
        std::panic::catch_unwind(|| assert!(x > 1)).is_ok()
    }

    pub fn root(x: f64) -> bool {
        x.sqrt() > 2.0
    }

    pub fn product(x: f64, y: f64) -> f64 {
        x * y
    }

    pub fn union(a: u32) -> f32 {
        let b = Bits { int: a };
        unsafe { b.float }
    }

    pub fn address(x: &u32) -> usize {
        x as *const u32 as usize
    }

    extern "C" {
        fn abs(x: i32) -> i32;
    }

    pub fn foreign(x: i32) -> i32 {
        unsafe { abs(x) }
    }

    pub fn assembly() {
        unsafe { std::arch::asm!("nop") }
    }

    pub fn even(n: u32) -> bool {
        n == 0 || odd(n - 1)
    }

    pub fn odd(n: u32) -> bool {
        n != 0 && even(n - 1)
    }

    pub fn depth(n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            depth(n / 2) + 1
        }
    }

    /// The layout of `Option<T>`, and so where its variant is written, is not known here.
    pub fn variant<T>(x: Option<T>) -> u32 {
        match x {
            Some(_) => 1,
            None => 0,
        }
    }

    /// Layouts that are known, in a tag of their own or in a niche: followed, not lost.
    pub fn followed(a: Option<u32>, b: Result<std::num::NonZeroU32, bool>, c: Option<&u8>) -> u32 {
        let first = match a {
            Some(v) => v,
            None => 0,
        };
        let second = match b {
            Ok(v) => v.get(),
            Err(e) => u32::from(e),
        };
        first ^ second ^ u32::from(c.is_some())
    }

    pub fn length(s: &[u8]) -> bool {
        s.len() == 3
    }

    pub fn repeated(x: u8) -> [u8; 4] {
        [x; 4]
    }

    pub fn text(x: u32) -> String {
        x.to_string()
    }

    pub fn formatted(x: u32) {
        assert!(x < 10, "too large: {x}");
    }

    pub fn pushed(v: &mut Vec<u8>, x: u8) {
        v.push(x);
    }

    pub fn sorted(mut d: [u8; 8]) -> [u8; 8] {
        d.sort_by(|a, b| b.cmp(a));
        d
    }
}

/// The input's first byte picks the function; the rest are its arguments.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    match input.any::<u8>() % 13 {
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
        10 => extremes(input.any(), input.any()),
        11 => niche(input.any()),
        _ => packet(input.any(), input.any()),
    }
}
