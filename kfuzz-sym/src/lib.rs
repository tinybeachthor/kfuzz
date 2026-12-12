//! The runtime of kfuzz's concolic build.
//!
//! `kfuzz-rustc` (the MIR driver, `kfuzz-mir`) rewrites the crates under test so that
//! before each interesting MIR statement they call one of the hooks below, passing the
//! *addresses* of the operands. A hook reads the operands' concrete values and appends
//! an [`Event`] to the thread's trace; nothing symbolic happens here. After the run,
//! [`write_trace`] saves the trace and `kfuzz-concolic` replays it.
//!
//! The hooks are generic over the operand types, so one definition serves every
//! monomorphization (including generic code in the program under test), and
//! `size_of::<T>()` is the operand's size.
//!
//! Recording is off until [`start`] is called, and stops by itself at [`MAX_EVENTS`]
//! (the trace is then marked truncated). Only the thread that called `start` records:
//! a multi-threaded runtime's other threads run uninstrumented as far as the trace
//! is concerned.

pub mod blind;
pub mod trace;

use std::cell::RefCell;
use std::mem::size_of;
use std::path::Path;

use trace::{Event, Niche, Opd};

/// Events recorded before the run is cut short. A trace this long is one the solver
/// could not use anyway.
pub const MAX_EVENTS: u64 = 3_000_000;

struct Recorder {
    on: bool,
    buf: Vec<u8>,
    count: u64,
    truncated: bool,
}

thread_local! {
    static REC: RefCell<Recorder> = const { RefCell::new(Recorder { on: false, buf: Vec::new(), count: 0, truncated: false }) };
}

/// Starts recording on this thread, discarding what was recorded before.
pub fn start() {
    REC.with(|r| *r.borrow_mut() = Recorder { on: true, buf: Vec::new(), count: 0, truncated: false });
}

/// Stops recording and returns the trace file's bytes.
pub fn finish() -> Vec<u8> {
    REC.with(|r| {
        let mut r = r.borrow_mut();
        r.on = false;
        let out = trace::encode_file(&r.buf, r.count, r.truncated);
        r.buf = Vec::new();
        out
    })
}

pub fn write_trace(path: &Path) -> std::io::Result<()> {
    std::fs::write(path, finish())
}

/// Pauses or resumes recording (the harness's own bookkeeping is not part of the trace).
pub fn set_recording(on: bool) {
    let _ = REC.try_with(|r| {
        if let Ok(mut r) = r.try_borrow_mut() {
            r.on = on && !r.truncated;
        }
    });
}

#[inline]
fn push(e: Event) {
    let _ = REC.try_with(|r| {
        // `try_borrow_mut`: a hook must never panic, and none re-enters another
        let Ok(mut r) = r.try_borrow_mut() else { return };
        if !r.on {
            return;
        }
        if r.count >= MAX_EVENTS {
            r.on = false;
            r.truncated = true;
            return;
        }
        e.encode(&mut r.buf);
        r.count += 1;
    });
}

fn enabled() -> bool {
    REC.try_with(|r| r.try_borrow().is_ok_and(|r| r.on)).unwrap_or(false)
}

/// The value at `p` as an operand: `konst` for a constant of the program text.
/// Only scalars (at most 16 bytes) are read; anything else gets a zero value.
fn opd<T>(p: *const T, konst: bool) -> Opd {
    // SAFETY: the driver passes the address of a live scalar place of type `T`.
    unsafe { opd_bytes(p.cast(), size_of::<T>(), konst) }
}

/// The `n` bytes at `p` as an operand (none of them if there are more than 16).
///
/// # Safety
/// `n` initialized bytes are readable at `p`.
unsafe fn opd_bytes(p: *const u8, n: usize, konst: bool) -> Opd {
    let mut v = [0u8; 16];
    if n <= 16 && n > 0 {
        // SAFETY: by this function's contract.
        unsafe { std::ptr::copy_nonoverlapping(p, v.as_mut_ptr(), n) };
    }
    let len = if n <= 16 { n as u8 } else { 0 };
    Opd { addr: p as usize as u64, konst, val: u128::from_le_bytes(v), len }
}

fn addr<T>(p: *const T) -> u64 {
    p as usize as u64
}

/// `meta` of the binary and unary hooks: `op | ta << 8 | tb << 16 | flags << 24`.
fn unpack(meta: u32) -> (u8, u8, u8, u8) {
    (meta as u8, (meta >> 8) as u8, (meta >> 16) as u8, (meta >> 24) as u8)
}

pub const A_CONST: u8 = 1;
pub const B_CONST: u8 = 2;

/// Bytes `[addr, addr + len)` of the input were just copied there from input offset `offset`.
/// Called by `kfuzz::Input`, the one place input bytes enter the program.
#[inline(never)]
pub fn input(addr: *const u8, offset: usize, len: usize) {
    push(Event::Input { addr: self::addr(addr), offset: offset as u32, len: len as u32 });
}

/// `*d = a <op> b` (comparisons write a `bool`).
#[inline(never)]
pub fn bin<A, B, D>(meta: u32, a: *const A, b: *const B, d: *const D) {
    if !enabled() {
        return;
    }
    let (op, ta, tb, fl) = unpack(meta);
    push(Event::Bin { op, ta, tb, a: opd(a, fl & A_CONST != 0), b: opd(b, fl & B_CONST != 0), d: addr(d), flag: 0 });
}

/// `(*d, *flag) = a <op> b` with the overflow flag (`AddWithOverflow` and friends).
#[inline(never)]
pub fn bin_ovf<A, B, D, F>(meta: u32, a: *const A, b: *const B, d: *const D, flag: *const F) {
    if !enabled() {
        return;
    }
    let (op, ta, tb, fl) = unpack(meta);
    push(Event::Bin { op, ta, tb, a: opd(a, fl & A_CONST != 0), b: opd(b, fl & B_CONST != 0), d: addr(d), flag: addr(flag) });
}

/// `*d = <op> a`.
#[inline(never)]
pub fn un<A, D>(meta: u32, a: *const A, d: *const D) {
    if !enabled() {
        return;
    }
    let (op, ta, _, fl) = unpack(meta);
    push(Event::Un { op, ta, a: opd(a, fl & A_CONST != 0), d: addr(d) });
}

/// `*d = a as <td>`; `meta` is `kind | ta << 8 | td << 16 | flags << 24`.
#[inline(never)]
pub fn cast<A, D>(meta: u32, a: *const A, d: *const D) {
    if !enabled() {
        return;
    }
    let (kind, ta, td, fl) = unpack(meta);
    push(Event::Cast { kind, ta, td, a: opd(a, fl & A_CONST != 0), d: addr(d) });
}

/// `*d = discriminant(*e)` for an enum whose variant is encoded in the integer `offset`
/// bytes into it. `meta` is `ta | td << 8 | niche << 16`: the type codes of that integer
/// and of the discriminant, and whether the encoding is a [`Niche`], which `start`,
/// `first`, `span` and `untagged` then describe.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn discr<E, D>(meta: u32, offset: u32, start: u128, first: u32, span: u32, untagged: u32, e: *const E, d: *const D) {
    if !enabled() {
        return;
    }
    let (ta, td, niche, _) = unpack(meta);
    // SAFETY: the driver takes `offset` and the size in `ta` from the layout of `E`, and
    // passes the address of a live `E`, whose tag is initialized.
    let tag = unsafe { opd_bytes(e.cast::<u8>().add(offset as usize), trace::ty::bytes(ta) as usize, false) };
    let niche = (niche != 0).then_some(Niche { start, first, span, untagged });
    push(Event::Discr { ta, td, tag, d: addr(d), niche });
}

/// `len` bytes, `offset` bytes into `*e`, were written with something that is not tracked
/// (the tag of a variant written in place).
#[inline(never)]
pub fn clobber_at<E>(offset: u32, len: u32, e: *const E) {
    if !enabled() {
        return;
    }
    push(Event::Clobber { dst: addr(e) + u64::from(offset), len });
}

/// `*dst = *src` for a value of any type (the shorter of the two sizes when a transmute
/// changes it); `konst` when `src` is a constant temporary.
#[inline(never)]
pub fn copy<A, D>(konst: bool, src: *const A, dst: *const D) {
    if !enabled() {
        return;
    }
    let len = size_of::<A>().min(size_of::<D>()) as u32;
    if len == 0 {
        return;
    }
    push(if konst { Event::Clobber { dst: addr(dst), len } } else { Event::Copy { src: addr(src), dst: addr(dst), len } });
}

/// `*dst` was written with something that is not tracked.
#[inline(never)]
pub fn clobber<T>(dst: *const T) {
    if !enabled() {
        return;
    }
    let len = size_of::<T>() as u32;
    if len > 0 {
        push(Event::Clobber { dst: addr(dst), len });
    }
}

/// A `switchInt` on `*discr` at branch site `loc`; `ta` is the discriminant's type code.
#[inline(never)]
pub fn branch<T>(loc: u64, ta: u32, discr: *const T) {
    if !enabled() {
        return;
    }
    push(Event::Branch { loc, ta: ta as u8, a: opd(discr, false) });
}

/// An `assert` at `loc`: `meta` is `expected | kind << 1`.
#[inline(never)]
pub fn check<T>(loc: u64, meta: u32, cond: *const T) {
    if !enabled() {
        return;
    }
    push(Event::Check { loc, kind: (meta >> 1) as u8, expected: meta & 1 != 0, a: opd(cond, false) });
}

#[inline(never)]
pub fn call_begin(callee: u64, nargs: u32) {
    push(Event::CallBegin { callee, nargs });
}

#[inline(never)]
pub fn call_arg<T>(konst: bool, p: *const T) {
    push(Event::CallArg { addr: addr(p), len: size_of::<T>() as u32, konst });
}

#[inline(never)]
pub fn call_end<T>(dst: *const T) {
    push(Event::CallEnd { dst: addr(dst), len: size_of::<T>() as u32 });
}

/// After a call, for each `&mut T` argument: what the callee wrote through it is not
/// tracked unless the callee was instrumented (the replay decides).
///
/// # Safety
/// `r` points to a live value of type `T` (the driver passes `&raw const *arg`).
#[inline(never)]
pub unsafe fn call_mut<T: ?Sized>(r: *const T) {
    if !enabled() {
        return;
    }
    // SAFETY: by this function's contract.
    let len = unsafe { std::mem::size_of_val(&*r) } as u32;
    if len > 0 {
        push(Event::CallMut { addr: r.cast::<u8>() as usize as u64, len });
    }
}

#[inline(never)]
pub fn fn_entry(f: u64, nparams: u32) {
    push(Event::FnEntry { f, nparams });
}

#[inline(never)]
pub fn fn_param<T>(p: *const T) {
    push(Event::Param { addr: addr(p), len: size_of::<T>() as u32 });
}

#[inline(never)]
pub fn fn_exit<T>(p: *const T) {
    push(Event::FnExit { addr: addr(p), len: size_of::<T>() as u32 });
}

#[cfg(test)]
mod tests {
    use super::*;
    use trace::{op, ty};

    fn events() -> Vec<Event> {
        trace::decode_file(&finish()).unwrap().events
    }

    #[test]
    fn nothing_is_recorded_until_start() {
        let (a, b, d) = (1u32, 2u32, 0u32);
        bin(u32::from(op::ADD), &a, &b, &d);
        start();
        assert!(events().is_empty());
    }

    #[test]
    fn a_binary_op_records_both_operand_values_and_where_the_result_goes() {
        start();
        let (a, b, d) = (7u32, 0x1_0000u32, 0u32);
        let t = ty::code(ty::UINT, 4);
        bin(u32::from(op::MUL) | u32::from(t) << 8 | u32::from(t) << 16 | u32::from(B_CONST) << 24, &a, &b, &d);
        let e = events();
        assert_eq!(e.len(), 1);
        match &e[0] {
            Event::Bin { op: o, a: x, b: y, d: dd, flag, .. } => {
                assert_eq!(*o, op::MUL);
                assert_eq!((x.val, x.len, x.konst, x.addr), (7, 4, false, &a as *const u32 as u64));
                assert_eq!((y.val, y.konst), (0x1_0000, true));
                assert_eq!((*dd, *flag), (&d as *const u32 as u64, 0));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn copies_and_constants() {
        start();
        let (s, d) = ([1u8; 12], [0u8; 12]);
        copy(false, &s, &d);
        copy(true, &s, &d);
        clobber(&d);
        let e = events();
        assert!(matches!(e[0], Event::Copy { len: 12, .. }));
        assert!(matches!(e[1], Event::Clobber { len: 12, .. }));
        assert!(matches!(e[2], Event::Clobber { len: 12, .. }));
    }

    #[test]
    fn wide_values_are_not_read_as_operands() {
        start();
        let big = [0xAAu8; 40];
        branch(1, 0, &big);
        match &events()[0] {
            Event::Branch { a, .. } => assert_eq!((a.len, a.val), (0, 0)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_recording_stops_at_the_limit_and_says_so() {
        start();
        let x = 1u8;
        for _ in 0..MAX_EVENTS + 10 {
            branch(0, 0, &x);
        }
        let t = trace::decode_file(&finish()).unwrap();
        assert_eq!(t.events.len() as u64, MAX_EVENTS);
        assert!(t.truncated);
    }
}
