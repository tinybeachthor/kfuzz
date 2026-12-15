//! The trace the instrumented program writes and `kfuzz-concolic` replays.
//!
//! The program only *logs*: what it did, to which addresses, with which concrete
//! values. Everything symbolic (expressions, shadow memory, path constraints, the
//! solver) happens afterwards on the recorded events, so the runtime in the program
//! under test stays tiny, and the symbolic side can be tested on hand-made traces.
//!
//! Operations are named by the codes in [`op`], [`un`], [`cast`] and [`ty`]; the MIR
//! driver (`kfuzz-mir`) and the replay both use them.

/// Binary operations (`mir::BinOp`). The unchecked and overflow-reporting variants
/// share the code of the plain one: the event says whether a flag is written.
pub mod op {
    pub const ADD: u8 = 0;
    pub const SUB: u8 = 1;
    pub const MUL: u8 = 2;
    pub const DIV: u8 = 3;
    pub const REM: u8 = 4;
    pub const XOR: u8 = 5;
    pub const AND: u8 = 6;
    pub const OR: u8 = 7;
    pub const SHL: u8 = 8;
    pub const SHR: u8 = 9;
    pub const EQ: u8 = 10;
    pub const NE: u8 = 11;
    pub const LT: u8 = 12;
    pub const LE: u8 = 13;
    pub const GT: u8 = 14;
    pub const GE: u8 = 15;
    /// Three-way comparison (`Ord::cmp` on integers): an `Ordering`, one byte, -1, 0 or 1.
    pub const CMP: u8 = 16;
    /// The smaller of two integers (the `integer_min` intrinsic behind `Ord::min`).
    pub const MIN: u8 = 17;
    /// The larger of two integers.
    pub const MAX: u8 = 18;
}

/// Unary operations.
pub mod un {
    pub const NOT: u8 = 0;
    pub const NEG: u8 = 1;
}

/// Casts.
pub mod cast {
    pub const INT_TO_INT: u8 = 0;
    pub const INT_TO_FLOAT: u8 = 1;
    pub const FLOAT_TO_INT: u8 = 2;
    pub const FLOAT_TO_FLOAT: u8 = 3;
}

/// What a `Check` (a MIR `Assert`) guards.
pub mod check {
    pub const OVERFLOW: u8 = 0;
    pub const BOUNDS: u8 = 1;
    pub const DIV_ZERO: u8 = 2;
    pub const OTHER: u8 = 3;
}

/// A scalar type: kind in the high bits, `log2(bytes)` in the low three.
pub mod ty {
    pub const OTHER: u8 = 0;
    pub const UINT: u8 = 1;
    pub const SINT: u8 = 2;
    pub const FLOAT: u8 = 3;
    pub const BOOL: u8 = 4;
    pub const CHAR: u8 = 5;

    pub const fn code(kind: u8, bytes: u8) -> u8 {
        (kind << 3) | (bytes.trailing_zeros() as u8 & 7)
    }
    pub const fn kind(code: u8) -> u8 {
        code >> 3
    }
    /// Size in bytes; 0 for [`OTHER`], whose size the code does not give.
    pub const fn bytes(code: u8) -> u32 {
        if kind(code) == OTHER {
            0
        } else {
            1 << (code & 7)
        }
    }
    pub const fn bits(code: u8) -> u32 {
        bytes(code) * 8
    }
}

/// An operand as it was when its statement ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opd {
    /// Where it lived: the key of its shadow. Meaningless when `konst`.
    pub addr: u64,
    /// A constant of the program text, not a value computed from the input.
    pub konst: bool,
    /// Its value, little-endian, zero-extended. `len` is the size in bytes it was read with.
    pub val: u128,
    pub len: u8,
}

impl Opd {
    pub fn konst(val: u128, len: u8) -> Opd {
        Opd { addr: 0, konst: true, val, len }
    }
    pub fn at(addr: u64, val: u128, len: u8) -> Opd {
        Opd { addr, konst: false, val, len }
    }
}

/// An enum variant encoded in a niche: in values that a field of the `untagged` variant
/// cannot hold. A tag of `start + k`, for `k <= span`, is variant `first + k`; any other
/// tag is variant `untagged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Niche {
    pub start: u128,
    pub first: u32,
    pub span: u32,
    pub untagged: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `len` bytes at `addr` now hold input bytes `offset..offset + len`.
    Input { addr: u64, offset: u32, len: u32 },
    /// `*d = a op b`; for the overflow-reporting forms also `*flag = overflowed` (`flag != 0`).
    Bin { op: u8, ta: u8, tb: u8, a: Opd, b: Opd, d: u64, flag: u64 },
    Un { op: u8, ta: u8, a: Opd, d: u64 },
    Cast { kind: u8, ta: u8, td: u8, a: Opd, d: u64 },
    /// `*d` is the discriminant (of type `td`) of an enum whose variant is encoded in the
    /// integer `tag` (of type `ta`): the discriminant itself, or a [`Niche`].
    Discr { ta: u8, td: u8, tag: Opd, d: u64, niche: Option<Niche> },
    /// `len` bytes at `dst` are now a copy of those at `src`.
    Copy { src: u64, dst: u64, len: u32 },
    /// `len` bytes at `dst` were written with something that is not symbolic.
    Clobber { dst: u64, len: u32 },
    /// A `switchInt` on `a`.
    Branch { loc: u64, ta: u8, a: Opd },
    /// An `assert`: the program checked that `a == expected`, or it panics.
    Check { loc: u64, kind: u8, expected: bool, a: Opd },
    /// A call is about to be made: its arguments follow, then (if the callee is
    /// instrumented) its `FnEntry` ... `FnExit`, then `CallEnd`.
    CallBegin { callee: u64, nargs: u32 },
    CallArg { addr: u64, len: u32, konst: bool },
    CallEnd { dst: u64, len: u32 },
    /// Bytes the call may have written through a `&mut` argument.
    CallMut { addr: u64, len: u32 },
    FnEntry { f: u64, nparams: u32 },
    Param { addr: u64, len: u32 },
    FnExit { addr: u64, len: u32 },
}

const MAGIC: &[u8; 8] = b"KFSYM001";

/// A whole trace file: magic, flags (bit 0: the recording hit its size limit and stops
/// short), the event count, then the events.
pub fn encode_file(events: &[u8], count: u64, truncated: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(events.len() + 17);
    out.extend_from_slice(MAGIC);
    out.push(u8::from(truncated));
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(events);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub events: Vec<Event>,
    pub truncated: bool,
}

pub fn decode_file(buf: &[u8]) -> Result<Trace, String> {
    if buf.len() < 17 || &buf[..8] != MAGIC {
        return Err("not a kfuzz trace".into());
    }
    let truncated = buf[8] & 1 != 0;
    let count = u64::from_le_bytes(buf[9..17].try_into().unwrap());
    let mut r = Reader { buf: &buf[17..], pos: 0 };
    let mut events = Vec::with_capacity(count.min(1 << 22) as usize);
    for _ in 0..count {
        events.push(r.event()?);
    }
    Ok(Trace { events, truncated })
}

impl Event {
    pub fn encode(&self, w: &mut Vec<u8>) {
        fn opd(w: &mut Vec<u8>, o: &Opd) {
            w.extend_from_slice(&o.addr.to_le_bytes());
            w.push(o.len | if o.konst { 0x80 } else { 0 });
            w.extend_from_slice(&o.val.to_le_bytes()[..usize::from(o.len)]);
        }
        fn u32s(w: &mut Vec<u8>, v: u32) {
            w.extend_from_slice(&v.to_le_bytes());
        }
        fn u64s(w: &mut Vec<u8>, v: u64) {
            w.extend_from_slice(&v.to_le_bytes());
        }
        match self {
            Event::Input { addr, offset, len } => {
                w.push(0);
                u64s(w, *addr);
                u32s(w, *offset);
                u32s(w, *len);
            }
            Event::Bin { op, ta, tb, a, b, d, flag } => {
                w.extend_from_slice(&[1, *op, *ta, *tb]);
                opd(w, a);
                opd(w, b);
                u64s(w, *d);
                u64s(w, *flag);
            }
            Event::Un { op, ta, a, d } => {
                w.extend_from_slice(&[2, *op, *ta]);
                opd(w, a);
                u64s(w, *d);
            }
            Event::Cast { kind, ta, td, a, d } => {
                w.extend_from_slice(&[3, *kind, *ta, *td]);
                opd(w, a);
                u64s(w, *d);
            }
            Event::Discr { ta, td, tag, d, niche } => {
                w.extend_from_slice(&[15, *ta, *td, u8::from(niche.is_some())]);
                opd(w, tag);
                u64s(w, *d);
                if let Some(n) = niche {
                    w.extend_from_slice(&n.start.to_le_bytes());
                    u32s(w, n.first);
                    u32s(w, n.span);
                    u32s(w, n.untagged);
                }
            }
            Event::Copy { src, dst, len } => {
                w.push(4);
                u64s(w, *src);
                u64s(w, *dst);
                u32s(w, *len);
            }
            Event::Clobber { dst, len } => {
                w.push(5);
                u64s(w, *dst);
                u32s(w, *len);
            }
            Event::Branch { loc, ta, a } => {
                w.extend_from_slice(&[6, *ta]);
                u64s(w, *loc);
                opd(w, a);
            }
            Event::Check { loc, kind, expected, a } => {
                w.extend_from_slice(&[7, *kind, u8::from(*expected)]);
                u64s(w, *loc);
                opd(w, a);
            }
            Event::CallBegin { callee, nargs } => {
                w.push(8);
                u64s(w, *callee);
                u32s(w, *nargs);
            }
            Event::CallArg { addr, len, konst } => {
                w.extend_from_slice(&[9, u8::from(*konst)]);
                u64s(w, *addr);
                u32s(w, *len);
            }
            Event::CallEnd { dst, len } => {
                w.push(10);
                u64s(w, *dst);
                u32s(w, *len);
            }
            Event::CallMut { addr, len } => {
                w.push(14);
                u64s(w, *addr);
                u32s(w, *len);
            }
            Event::FnEntry { f, nparams } => {
                w.push(11);
                u64s(w, *f);
                u32s(w, *nparams);
            }
            Event::Param { addr, len } => {
                w.push(12);
                u64s(w, *addr);
                u32s(w, *len);
            }
            Event::FnExit { addr, len } => {
                w.push(13);
                u64s(w, *addr);
                u32s(w, *len);
            }
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len()).ok_or("the trace ends in the middle of an event")?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u128(&mut self) -> Result<u128, String> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn opd(&mut self) -> Result<Opd, String> {
        let addr = self.u64()?;
        let f = self.u8()?;
        let len = f & 0x7f;
        if len > 16 {
            return Err("operand longer than 16 bytes".into());
        }
        let mut v = [0u8; 16];
        v[..usize::from(len)].copy_from_slice(self.take(usize::from(len))?);
        Ok(Opd { addr, konst: f & 0x80 != 0, val: u128::from_le_bytes(v), len })
    }
    fn event(&mut self) -> Result<Event, String> {
        Ok(match self.u8()? {
            0 => Event::Input { addr: self.u64()?, offset: self.u32()?, len: self.u32()? },
            1 => {
                let (op, ta, tb) = (self.u8()?, self.u8()?, self.u8()?);
                Event::Bin { op, ta, tb, a: self.opd()?, b: self.opd()?, d: self.u64()?, flag: self.u64()? }
            }
            2 => {
                let (op, ta) = (self.u8()?, self.u8()?);
                Event::Un { op, ta, a: self.opd()?, d: self.u64()? }
            }
            3 => {
                let (kind, ta, td) = (self.u8()?, self.u8()?, self.u8()?);
                Event::Cast { kind, ta, td, a: self.opd()?, d: self.u64()? }
            }
            4 => Event::Copy { src: self.u64()?, dst: self.u64()?, len: self.u32()? },
            5 => Event::Clobber { dst: self.u64()?, len: self.u32()? },
            6 => {
                let ta = self.u8()?;
                Event::Branch { loc: self.u64()?, ta, a: self.opd()? }
            }
            7 => {
                let (kind, expected) = (self.u8()?, self.u8()? != 0);
                Event::Check { loc: self.u64()?, kind, expected, a: self.opd()? }
            }
            8 => Event::CallBegin { callee: self.u64()?, nargs: self.u32()? },
            9 => {
                let konst = self.u8()? != 0;
                Event::CallArg { addr: self.u64()?, len: self.u32()?, konst }
            }
            10 => Event::CallEnd { dst: self.u64()?, len: self.u32()? },
            11 => Event::FnEntry { f: self.u64()?, nparams: self.u32()? },
            12 => Event::Param { addr: self.u64()?, len: self.u32()? },
            13 => Event::FnExit { addr: self.u64()?, len: self.u32()? },
            14 => Event::CallMut { addr: self.u64()?, len: self.u32()? },
            15 => {
                let (ta, td, has_niche) = (self.u8()?, self.u8()?, self.u8()? != 0);
                let (tag, d) = (self.opd()?, self.u64()?);
                let niche = if has_niche { Some(Niche { start: self.u128()?, first: self.u32()?, span: self.u32()?, untagged: self.u32()? }) } else { None };
                Event::Discr { ta, td, tag, d, niche }
            }
            t => return Err(format!("unknown event tag {t}")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(events: Vec<Event>) {
        let mut w = Vec::new();
        for e in &events {
            e.encode(&mut w);
        }
        let file = encode_file(&w, events.len() as u64, false);
        let t = decode_file(&file).unwrap();
        assert_eq!(t.events, events);
        assert!(!t.truncated);
    }

    #[test]
    fn every_event_survives_a_round_trip() {
        roundtrip(vec![
            Event::Input { addr: 0x1000, offset: 3, len: 8 },
            Event::Bin { op: op::ADD, ta: ty::code(ty::UINT, 4), tb: ty::code(ty::UINT, 4), a: Opd::at(0x20, 7, 4), b: Opd::konst(0xFFFF_FFFF, 4), d: 0x30, flag: 0x38 },
            Event::Un { op: un::NEG, ta: ty::code(ty::SINT, 8), a: Opd::at(8, u128::from(u64::MAX), 8), d: 16 },
            Event::Cast { kind: cast::INT_TO_FLOAT, ta: ty::code(ty::UINT, 2), td: ty::code(ty::FLOAT, 8), a: Opd::at(1, 513, 2), d: 2 },
            Event::Discr { ta: ty::code(ty::UINT, 4), td: ty::code(ty::SINT, 8), tag: Opd::at(3, 7, 4), d: 4, niche: None },
            Event::Discr { ta: ty::code(ty::UINT, 16), td: ty::code(ty::SINT, 8), tag: Opd::at(3, 0, 16), d: 4, niche: Some(Niche { start: u128::MAX, first: 1, span: 2, untagged: 0 }) },
            Event::Copy { src: 1, dst: 2, len: 12 },
            Event::Clobber { dst: 5, len: 1 },
            Event::Branch { loc: u64::MAX, ta: ty::code(ty::BOOL, 1), a: Opd::at(9, 1, 1) },
            Event::Check { loc: 4, kind: check::BOUNDS, expected: true, a: Opd::at(9, 0, 1) },
            Event::CallBegin { callee: 77, nargs: 2 },
            Event::CallArg { addr: 5, len: 4, konst: false },
            Event::CallArg { addr: 6, len: 8, konst: true },
            Event::CallEnd { dst: 7, len: 4 },
            Event::CallMut { addr: 8, len: 32 },
            Event::FnEntry { f: 1, nparams: 1 },
            Event::Param { addr: 3, len: 16 },
            Event::FnExit { addr: 4, len: 0 },
        ]);
    }

    #[test]
    fn a_16_byte_operand_keeps_every_byte() {
        let v = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128;
        roundtrip(vec![Event::Un { op: un::NOT, ta: ty::code(ty::UINT, 16), a: Opd::at(8, v, 16), d: 0 }]);
    }

    #[test]
    fn a_damaged_file_is_an_error_not_a_panic() {
        assert!(decode_file(b"").is_err());
        assert!(decode_file(b"KFSYM001\0\x01\0\0\0\0\0\0\0").is_err(), "claims one event, has none");
        let mut w = Vec::new();
        Event::Copy { src: 1, dst: 2, len: 3 }.encode(&mut w);
        let file = encode_file(&w[..w.len() - 1], 1, false);
        assert!(decode_file(&file).is_err());
        assert!(decode_file(&encode_file(&[99], 1, false)).is_err());
    }

    #[test]
    fn type_codes() {
        let c = ty::code(ty::SINT, 4);
        assert_eq!((ty::kind(c), ty::bytes(c), ty::bits(c)), (ty::SINT, 4, 32));
        assert_eq!(ty::bytes(ty::code(ty::OTHER, 1)), 0);
        assert_eq!(ty::bytes(ty::code(ty::UINT, 16)), 16);
        assert_eq!(ty::bytes(ty::code(ty::BOOL, 1)), 1);
    }
}
