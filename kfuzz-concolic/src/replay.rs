//! Replays a trace symbolically.
//!
//! The trace says what the program did, to which addresses, with which values; this
//! module keeps a *shadow* of memory (which bytes hold an expression over the input
//! bytes) and builds, for each branch and assertion it passes, the condition that held
//! and the conditions of the directions not taken.
//!
//! What is tracked: integers, `bool`, `char` and floats, through arithmetic, casts,
//! copies, aggregates, memory and calls into instrumented code. What is not: anything
//! that goes through uninstrumented code (the result of such a call is concrete),
//! pointer values and symbolic addresses (an index is taken at its concrete value).

use std::collections::HashMap;

use kfuzz_sym::trace::{self, cast, op, ty, un, Event, Niche, Opd};

use crate::expr::{Arena, BinOp, CmpOp, FpCmpOp, FpOp, Id, UnOp};
use crate::sites::{SiteKind, Sites};

/// One way out of a decision. Every bit pattern of a `switchInt`'s operand can be a listed
/// value (-1 is all ones), so what is not a value is not a number either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dir {
    /// A `switchInt` value, masked to the operand's width; for an assertion, the
    /// condition's truth (0 or 1).
    Value(u128),
    /// A `switchInt` that matched no listed value.
    Otherwise,
    /// At a site the inventory does not know: "not what happened".
    OtherWay,
    /// A function was entered. No site has it: it lets function entries be minimized
    /// along with branch directions.
    Entered,
}

impl std::fmt::Display for Dir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Dir::Value(v) => write!(f, "{v:#x}"),
            Dir::Otherwise => f.write_str("otherwise"),
            Dir::OtherWay => f.write_str("other way"),
            Dir::Entered => f.write_str("entered"),
        }
    }
}

/// Longest path constraint list kept, and most expression nodes built: beyond them the
/// replay goes on, but everything is concrete.
pub const MAX_CONSTRAINTS: usize = 40_000;
pub const MAX_NODES: usize = 4_000_000;
/// Arguments and results larger than this are not followed through calls.
const MAX_SNAPSHOT: u32 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Branch,
    /// An assertion of the given `trace::check` kind: its other direction is a panic.
    Check(u8),
}

/// A direction of a site other than the one taken, and the condition that selects it.
#[derive(Debug, Clone, Copy)]
pub struct Alt {
    pub dir: Dir,
    pub cond: Id,
}

/// A decision the traced run made that depends on the input.
#[derive(Debug, Clone)]
pub struct Constraint {
    pub loc: u64,
    pub what: What,
    /// 1 bit wide; true for the input of the run.
    pub cond: Id,
    pub taken: Dir,
    pub alts: Vec<Alt>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ReplayStats {
    pub events: u64,
    pub symbolic_ops: u64,
    pub branches: u64,
    pub concrete_branches: u64,
    pub entered_calls: u64,
    pub opaque_calls: u64,
}

pub struct Analysis {
    pub arena: Arena,
    pub constraints: Vec<Constraint>,
    /// Every `(site, direction)` the run took, symbolic or not.
    pub visited: Vec<(u64, Dir)>,
    /// Input bytes the program read.
    pub input_len: u32,
    pub truncated: bool,
    pub stats: ReplayStats,
}

/// Byte `idx` of expression `id`.
type Entry = (Id, u8);

struct Pending {
    callee: u64,
    nargs: u32,
    args: Vec<Vec<Option<Entry>>>,
    entered: bool,
}

pub fn replay(trace: &trace::Trace, sites: &Sites) -> Analysis {
    let mut r = Replayer {
        sites,
        arena: Arena::new(),
        shadow: HashMap::new(),
        constraints: Vec::new(),
        visited: Vec::new(),
        input_len: 0,
        pending: Vec::new(),
        binding: None,
        last_ret: None,
        last_call_entered: false,
        flag_set: false,
        stats: ReplayStats::default(),
    };
    for e in &trace.events {
        r.stats.events += 1;
        r.event(e);
    }
    Analysis { arena: r.arena, constraints: r.constraints, visited: r.visited, input_len: r.input_len, truncated: trace.truncated, stats: r.stats }
}

struct Replayer<'s> {
    sites: &'s Sites,
    arena: Arena,
    shadow: HashMap<u64, Entry>,
    constraints: Vec<Constraint>,
    visited: Vec<(u64, Dir)>,
    input_len: u32,
    pending: Vec<Pending>,
    /// While the `Param` events of a bound `FnEntry` arrive: the arguments, and the next one.
    binding: Option<(Vec<Vec<Option<Entry>>>, usize)>,
    last_ret: Option<Vec<Option<Entry>>>,
    last_call_entered: bool,
    /// Set by `int_bin` when it wrote the overflow flag, so `bin` need not clear it.
    flag_set: bool,
    stats: ReplayStats,
}

/// The width an expression of this type has: a `bool` is one bit.
fn ew(code: u8) -> u16 {
    if ty::kind(code) == ty::BOOL {
        1
    } else {
        ty::bits(code) as u16
    }
}

fn signed(code: u8) -> bool {
    ty::kind(code) == ty::SINT
}

fn mask_w(w: u16) -> u128 {
    crate::expr::mask(w)
}

impl Replayer<'_> {
    // --- shadow memory -----------------------------------------------------------

    fn clear(&mut self, addr: u64, len: u32) {
        if self.shadow.is_empty() {
            return;
        }
        for k in 0..u64::from(len) {
            self.shadow.remove(&(addr + k));
        }
    }

    /// The shadow of `len` bytes at `addr`, or `None` if none of them is symbolic.
    /// `val` is their concrete value (little-endian), which fills the concrete bytes.
    fn read(&mut self, addr: u64, len: u32, val: u128) -> Option<Id> {
        let entries: Vec<Option<Entry>> = (0..u64::from(len)).map(|k| self.shadow.get(&(addr + k)).copied()).collect();
        if entries.iter().all(Option::is_none) {
            return None;
        }
        // the whole expression, in place: nothing to rebuild
        if let Some((id, 0)) = entries[0] {
            if u32::from(self.arena.width(id)) == len * 8 && entries.iter().enumerate().all(|(k, e)| *e == Some((id, k as u8))) {
                return Some(id);
            }
        }
        let mut acc: Option<Id> = None;
        for (k, e) in entries.iter().enumerate() {
            let byte = match e {
                Some((id, idx)) => {
                    let (hi, lo) = (u16::from(*idx) * 8 + 7, u16::from(*idx) * 8);
                    self.arena.extract(*id, hi, lo)
                }
                None => self.arena.konst(8, (val >> (8 * k)) & 0xff),
            };
            // little-endian: byte k is more significant than every byte before it
            acc = Some(match acc {
                None => byte,
                Some(lo) => self.arena.concat(byte, lo),
            });
        }
        acc
    }

    /// `len` bytes at `addr` now hold `e` (zero-extended if it is narrower), or are concrete.
    fn write(&mut self, addr: u64, len: u32, e: Option<Id>) {
        self.clear(addr, len);
        let Some(mut id) = e else { return };
        if self.arena.as_const(id).is_some() {
            return;
        }
        let have = u32::from(self.arena.width(id));
        if have < len * 8 {
            id = self.arena.zext(id, (len * 8) as u16);
        } else if have > len * 8 {
            return;
        }
        for k in 0..len {
            self.shadow.insert(addr + u64::from(k), (id, k as u8));
        }
    }

    fn snapshot(&self, addr: u64, len: u32) -> Vec<Option<Entry>> {
        if len > MAX_SNAPSHOT {
            return Vec::new();
        }
        (0..u64::from(len)).map(|k| self.shadow.get(&(addr + k)).copied()).collect()
    }

    fn restore(&mut self, addr: u64, len: u32, s: &[Option<Entry>]) {
        self.clear(addr, len);
        if s.len() != len as usize {
            return;
        }
        for (k, e) in s.iter().enumerate() {
            if let Some(e) = e {
                self.shadow.insert(addr + k as u64, *e);
            }
        }
    }

    fn copy(&mut self, src: u64, dst: u64, len: u32) {
        let s = self.snapshot(src, len);
        if s.is_empty() && len > 0 {
            return self.clear(dst, len);
        }
        self.restore(dst, len, &s);
    }

    // --- values ------------------------------------------------------------------

    fn full(&self) -> bool {
        self.arena.len() > MAX_NODES
    }

    /// The expression of an operand of type `code`, and whether it is symbolic.
    fn opd(&mut self, o: &Opd, code: u8) -> (Id, bool) {
        let w = ew(code);
        let concrete = |me: &mut Self| me.arena.konst(w, o.val & mask_w(w));
        if o.konst || o.len == 0 || self.full() {
            return (concrete(self), false);
        }
        match self.read(o.addr, u32::from(o.len), o.val) {
            None => (concrete(self), false),
            Some(e) => {
                let e = if w == 1 { self.arena.extract(e, 0, 0) } else { e };
                (e, self.arena.as_const(e).is_none())
            }
        }
    }

    fn store(&mut self, addr: u64, code: u8, e: Id) {
        let len = if ty::kind(code) == ty::BOOL { 1 } else { ty::bytes(code) };
        self.write(addr, len, Some(e));
    }

    fn clear_result(&mut self, addr: u64, code: u8) {
        let len = if ty::kind(code) == ty::BOOL { 1 } else { ty::bytes(code) };
        self.clear(addr, len);
    }

    // --- events ------------------------------------------------------------------

    fn event(&mut self, e: &Event) {
        match e {
            Event::Input { addr, offset, len } => {
                self.clear(*addr, *len);
                for k in 0..*len {
                    let v = self.arena.var(offset + k);
                    self.shadow.insert(addr + u64::from(k), (v, 0));
                }
                self.input_len = self.input_len.max(offset + len);
            }
            Event::Bin { op, ta, tb, a, b, d, flag } => self.bin(*op, (*ta, *tb), (a, b), (*d, *flag)),
            Event::Un { op, ta, a, d } => self.un(*op, *ta, a, *d),
            Event::Cast { kind, ta, td, a, d } => self.cast(*kind, *ta, *td, a, *d),
            Event::Discr { ta, td, tag, d, niche } => self.discr(*ta, *td, tag, *d, *niche),
            Event::Copy { src, dst, len } => self.copy(*src, *dst, *len),
            Event::Clobber { dst, len } => self.clear(*dst, *len),
            Event::Branch { loc, ta, a } => self.branch(*loc, *ta, a),
            Event::Check { loc, kind, expected, a } => self.check(*loc, *kind, *expected, a),
            Event::CallBegin { callee, nargs } => self.pending.push(Pending { callee: *callee, nargs: *nargs, args: Vec::new(), entered: false }),
            Event::CallArg { addr, len, konst } => {
                let s = if *konst { Vec::new() } else { self.snapshot(*addr, *len) };
                if let Some(p) = self.pending.last_mut() {
                    p.args.push(s);
                }
            }
            Event::FnEntry { f, nparams } => {
                self.binding = None;
                if let Some(p) = self.pending.last_mut() {
                    if !p.entered && (p.callee == 0 || p.callee == *f) && p.nargs == *nparams && p.args.len() == *nparams as usize {
                        p.entered = true;
                        self.binding = Some((std::mem::take(&mut p.args), 0));
                        self.stats.entered_calls += 1;
                    }
                }
            }
            Event::Param { addr, len } => match &mut self.binding {
                Some((args, i)) => {
                    let s = args.get(*i).cloned().unwrap_or_default();
                    *i += 1;
                    self.restore(*addr, *len, &s);
                }
                None => self.clear(*addr, *len),
            },
            Event::FnExit { addr, len } => self.last_ret = Some(self.snapshot(*addr, *len)),
            Event::CallEnd { dst, len } => {
                let entered = self.pending.pop().is_some_and(|p| p.entered);
                self.last_call_entered = entered;
                if entered {
                    let ret = self.last_ret.take().unwrap_or_default();
                    self.restore(*dst, *len, &ret);
                } else {
                    self.stats.opaque_calls += 1;
                    self.clear(*dst, *len);
                }
                self.binding = None;
            }
            Event::CallMut { addr, len } => {
                if !self.last_call_entered {
                    self.clear(*addr, *len);
                }
            }
        }
    }

    /// `types`, `operands`: those of the two operands; `dest`: where the result and the overflow flag (0: none) go.
    fn bin(&mut self, opc: u8, types: (u8, u8), operands: (&Opd, &Opd), dest: (u64, u64)) {
        let ((ta, tb), (a, b), (d, flag)) = (types, operands, dest);
        let result_ty = if (op::EQ..=op::GE).contains(&opc) {
            ty::code(ty::BOOL, 1)
        } else if opc == op::CMP {
            ty::code(ty::SINT, 1)
        } else {
            ta
        };
        let (x, sx) = self.opd(a, ta);
        let (y, sy) = self.opd(b, tb);
        if (!sx && !sy) || self.full() {
            self.clear_result(d, result_ty);
            if flag != 0 {
                self.clear(flag, 1);
            }
            return;
        }
        self.stats.symbolic_ops += 1;
        let r = if ty::kind(ta) == ty::FLOAT { self.float_bin(opc, x, y) } else { self.int_bin(opc, ta, tb, x, y, flag) };
        match r {
            Some(e) => self.store(d, result_ty, e),
            None => self.clear_result(d, result_ty),
        }
        if flag != 0 && !self.flag_set {
            self.clear(flag, 1);
        }
        self.flag_set = false;
    }

    fn float_bin(&mut self, opc: u8, x: Id, y: Id) -> Option<Id> {
        let ar = &mut self.arena;
        Some(match opc {
            op::ADD => ar.fp(FpOp::Add, x, y),
            op::SUB => ar.fp(FpOp::Sub, x, y),
            op::MUL => ar.fp(FpOp::Mul, x, y),
            op::DIV => ar.fp(FpOp::Div, x, y),
            op::EQ => ar.fp_cmp(FpCmpOp::Eq, x, y),
            op::NE => {
                let e = ar.fp_cmp(FpCmpOp::Eq, x, y);
                ar.un(UnOp::Not, e)
            }
            op::LT => ar.fp_cmp(FpCmpOp::Lt, x, y),
            op::LE => ar.fp_cmp(FpCmpOp::Le, x, y),
            op::GT => ar.fp_cmp(FpCmpOp::Lt, y, x),
            op::GE => ar.fp_cmp(FpCmpOp::Le, y, x),
            _ => return None,
        })
    }

    fn int_bin(&mut self, opc: u8, ta: u8, tb: u8, x: Id, y: Id, flag: u64) -> Option<Id> {
        let w = ew(ta);
        let s = signed(ta);
        let ar = &mut self.arena;
        let arith = |ar: &mut Arena, bop: BinOp| ar.bin(bop, x, y);
        Some(match opc {
            op::ADD | op::SUB | op::MUL => {
                let bop = match opc {
                    op::ADD => BinOp::Add,
                    op::SUB => BinOp::Sub,
                    _ => BinOp::Mul,
                };
                let res = arith(ar, bop);
                if flag != 0 {
                    if let Some(f) = overflow(ar, opc, s, w, x, y, res) {
                        self.write(flag, 1, Some(f));
                        self.flag_set = true;
                    }
                }
                res
            }
            op::DIV => arith(ar, if s { BinOp::SDiv } else { BinOp::UDiv }),
            op::REM => arith(ar, if s { BinOp::SRem } else { BinOp::URem }),
            op::AND => arith(ar, BinOp::And),
            op::OR => arith(ar, BinOp::Or),
            op::XOR => arith(ar, BinOp::Xor),
            op::SHL | op::SHR => {
                // the amount is masked to the width (the overflow check came before)
                let wb = ar.width(y);
                let m = ar.konst(wb, u128::from(w.saturating_sub(1)) & mask_w(wb));
                let amt = ar.bin(BinOp::And, y, m);
                let amt = if wb > w {
                    ar.extract(amt, w - 1, 0)
                } else if wb < w {
                    ar.zext(amt, w)
                } else {
                    amt
                };
                let _ = tb;
                let bop = if opc == op::SHL {
                    BinOp::Shl
                } else if s {
                    BinOp::AShr
                } else {
                    BinOp::LShr
                };
                ar.bin(bop, x, amt)
            }
            op::EQ => ar.cmp(CmpOp::Eq, x, y),
            op::NE => {
                let e = ar.cmp(CmpOp::Eq, x, y);
                ar.un(UnOp::Not, e)
            }
            op::LT => ar.cmp(if s { CmpOp::Slt } else { CmpOp::Ult }, x, y),
            op::LE => ar.cmp(if s { CmpOp::Sle } else { CmpOp::Ule }, x, y),
            op::GT => ar.cmp(if s { CmpOp::Slt } else { CmpOp::Ult }, y, x),
            op::GE => ar.cmp(if s { CmpOp::Sle } else { CmpOp::Ule }, y, x),
            op::CMP => {
                let lt = ar.cmp(if s { CmpOp::Slt } else { CmpOp::Ult }, x, y);
                let eq = ar.cmp(CmpOp::Eq, x, y);
                let (less, equal, greater) = (ar.konst(8, 0xFF), ar.konst(8, 0), ar.konst(8, 1));
                let not_less = ar.ite(eq, equal, greater);
                ar.ite(lt, less, not_less)
            }
            op::MIN | op::MAX => {
                let lt = ar.cmp(if s { CmpOp::Slt } else { CmpOp::Ult }, x, y);
                if opc == op::MIN {
                    ar.ite(lt, x, y)
                } else {
                    ar.ite(lt, y, x)
                }
            }
            _ => return None,
        })
    }

    fn un(&mut self, opc: u8, ta: u8, a: &Opd, d: u64) {
        let (x, sx) = self.opd(a, ta);
        if !sx || self.full() {
            return self.clear_result(d, ta);
        }
        self.stats.symbolic_ops += 1;
        let r = match (opc, ty::kind(ta)) {
            (un::NOT, ty::FLOAT) => None,
            (un::NOT, _) => Some(self.arena.un(UnOp::Not, x)),
            (un::NEG, ty::FLOAT) => Some(self.arena.fp_neg(x)),
            (un::NEG, _) => Some(self.arena.un(UnOp::Neg, x)),
            _ => None,
        };
        match r {
            Some(e) => self.store(d, ta, e),
            None => self.clear_result(d, ta),
        }
    }

    fn cast(&mut self, kind: u8, ta: u8, td: u8, a: &Opd, d: u64) {
        let (x, sx) = self.opd(a, ta);
        if !sx || self.full() {
            return self.clear_result(d, td);
        }
        self.stats.symbolic_ops += 1;
        let (w1, w2) = (ew(ta), ew(td));
        let e = match kind {
            cast::INT_TO_INT => {
                if w2 < w1 {
                    self.arena.extract(x, w2 - 1, 0)
                } else if w2 > w1 {
                    if signed(ta) { self.arena.sext(x, w2) } else { self.arena.zext(x, w2) }
                } else {
                    x
                }
            }
            cast::INT_TO_FLOAT => self.arena.int_to_fp(x, signed(ta), w2),
            cast::FLOAT_TO_INT => self.arena.fp_to_int(x, signed(td), w2),
            cast::FLOAT_TO_FLOAT => self.arena.fp_to_fp(x, w2),
            _ => return self.clear_result(d, td),
        };
        self.store(d, td, e);
    }

    /// The discriminant that the tag stands for. Which variant an enum is follows from the
    /// input when the tag does: a niche in a field that holds input, or bytes of the input
    /// read as an enum. A variant chosen by a branch has a constant tag, and is reached
    /// through that branch.
    fn discr(&mut self, ta: u8, td: u8, tag: &Opd, d: u64, niche: Option<Niche>) {
        let (x, sym) = self.opd(tag, ta);
        if !sym || self.full() {
            return self.clear_result(d, td);
        }
        self.stats.symbolic_ops += 1;
        let (w1, w2) = (ew(ta), ew(td));
        let e = match niche {
            // the tag is the discriminant, possibly narrower than its type
            None if w2 > w1 && signed(ta) => self.arena.sext(x, w2),
            None if w2 > w1 => self.arena.zext(x, w2),
            None if w2 < w1 => self.arena.extract(x, w2 - 1, 0),
            None => x,
            // in a niche encoding a variant's discriminant is its index
            Some(n) => {
                let start = self.arena.konst(w1, n.start);
                let first = self.arena.konst(w2, u128::from(n.first));
                let (inside, variant) = if n.span == 0 {
                    (self.arena.cmp(CmpOp::Eq, x, start), first)
                } else {
                    // `span` fits in the tag's width: the tag has that many spare values
                    let k = self.arena.bin(BinOp::Sub, x, start);
                    let span = self.arena.konst(w1, u128::from(n.span));
                    let inside = self.arena.cmp(CmpOp::Ule, k, span);
                    let k = if w2 > w1 {
                        self.arena.zext(k, w2)
                    } else if w2 < w1 {
                        self.arena.extract(k, w2 - 1, 0)
                    } else {
                        k
                    };
                    (inside, self.arena.bin(BinOp::Add, k, first))
                };
                let untagged = self.arena.konst(w2, u128::from(n.untagged));
                self.arena.ite(inside, variant, untagged)
            }
        };
        self.store(d, td, e);
    }

    /// `x == k` for the switch value `k`.
    fn is(&mut self, x: Id, k: u128) -> Id {
        let c = self.arena.konst(self.arena.width(x), k);
        self.arena.cmp(CmpOp::Eq, x, c)
    }

    fn branch(&mut self, loc: u64, ta: u8, a: &Opd) {
        self.stats.branches += 1;
        let w = ew(ta);
        let v = a.val & mask_w(w);
        let site = self.sites.get(loc).map(|s| s.kind.clone());
        let (values, otherwise) = match &site {
            Some(SiteKind::Switch { values, otherwise }) => (Some(values.clone()), *otherwise),
            _ => (None, true),
        };
        let taken = match &values {
            Some(vs) if vs.iter().any(|k| *k & mask_w(w) == v) => Dir::Value(v),
            Some(_) => Dir::Otherwise,
            None => Dir::Value(v),
        };
        self.visited.push((loc, taken));
        let (x, sym) = self.opd(a, ta);
        if !sym || self.constraints.len() >= MAX_CONSTRAINTS {
            self.stats.concrete_branches += 1;
            return;
        }
        let Some(values) = values else {
            // unknown site: only "something else than this value" is known
            let cond = self.is(x, v);
            let other = self.arena.un(UnOp::Not, cond);
            self.constraints.push(Constraint { loc, what: What::Branch, cond, taken, alts: vec![Alt { dir: Dir::OtherWay, cond: other }] });
            return;
        };
        let masked: Vec<u128> = values.iter().map(|k| k & mask_w(w)).collect();
        // `otherwise`: none of the listed values
        let none_of = |me: &mut Self| -> Id {
            let mut acc: Option<Id> = None;
            for k in &masked {
                let is = me.is(x, *k);
                let not = me.arena.un(UnOp::Not, is);
                acc = Some(match acc {
                    None => not,
                    Some(p) => me.arena.bin(BinOp::And, p, not),
                });
            }
            acc.unwrap_or_else(|| me.arena.konst(1, 1))
        };
        // a listed direction is only taken when the run had that value
        let cond = if taken == Dir::Otherwise { none_of(self) } else { self.is(x, v) };
        let mut alts = Vec::new();
        for k in &masked {
            let dir = Dir::Value(*k);
            if dir != taken {
                alts.push(Alt { dir, cond: self.is(x, *k) });
            }
        }
        if otherwise && taken != Dir::Otherwise {
            alts.push(Alt { dir: Dir::Otherwise, cond: none_of(self) });
        }
        self.constraints.push(Constraint { loc, what: What::Branch, cond, taken, alts });
    }

    fn check(&mut self, loc: u64, kind: u8, expected: bool, a: &Opd) {
        self.stats.branches += 1;
        self.visited.push((loc, Dir::Value(u128::from(expected))));
        let (x, sym) = self.opd(a, ty::code(ty::BOOL, 1));
        if !sym || self.constraints.len() >= MAX_CONSTRAINTS {
            self.stats.concrete_branches += 1;
            return;
        }
        let not = self.arena.un(UnOp::Not, x);
        let (held, fails) = if expected { (x, not) } else { (not, x) };
        self.constraints.push(Constraint { loc, what: What::Check(kind), cond: held, taken: Dir::Value(u128::from(expected)), alts: vec![Alt { dir: Dir::Value(u128::from(!expected)), cond: fails }] });
    }
}

/// The overflow flag of `x op y = res` at width `w`, or `None` when it cannot be expressed.
fn overflow(ar: &mut Arena, opc: u8, signed: bool, w: u16, x: Id, y: Id, res: Id) -> Option<Id> {
    Some(match (opc, signed) {
        (op::ADD, false) => ar.cmp(CmpOp::Ult, res, x),
        (op::SUB, false) => ar.cmp(CmpOp::Ult, x, y),
        (op::ADD, true) | (op::SUB, true) => {
            // add: the operands agree in sign and the result does not; sub: they differ
            // and the result's sign is not the minuend's
            let (p, q) = if opc == op::ADD {
                (ar.bin(BinOp::Xor, x, res), ar.bin(BinOp::Xor, y, res))
            } else {
                (ar.bin(BinOp::Xor, x, y), ar.bin(BinOp::Xor, x, res))
            };
            let both = ar.bin(BinOp::And, p, q);
            ar.extract(both, w - 1, w - 1)
        }
        (op::MUL, _) if w <= 64 => {
            let w2 = 2 * w;
            let (wx, wy) = if signed { (ar.sext(x, w2), ar.sext(y, w2)) } else { (ar.zext(x, w2), ar.zext(y, w2)) };
            let wide = ar.bin(BinOp::Mul, wx, wy);
            if signed {
                let back = ar.sext(res, w2);
                let same = ar.cmp(CmpOp::Eq, wide, back);
                ar.un(UnOp::Not, same)
            } else {
                let high = ar.extract(wide, w2 - 1, w);
                ar.nonzero(high)
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use trace::check;

    const U8: u8 = ty::code(ty::UINT, 1);
    const U16: u8 = ty::code(ty::UINT, 2);
    const U32: u8 = ty::code(ty::UINT, 4);
    const I8: u8 = ty::code(ty::SINT, 1);
    const BOOL: u8 = ty::code(ty::BOOL, 1);
    const F64: u8 = ty::code(ty::FLOAT, 8);

    fn run(events: Vec<Event>, sites: &Sites) -> Analysis {
        replay(&trace::Trace { events, truncated: false }, sites)
    }

    fn switch_site(loc: u64, values: &[u128], otherwise: bool) -> Sites {
        let mut s = Sites::default();
        let vals: Vec<String> = values.iter().map(u128::to_string).collect();
        s.parse(&format!("{loc:x}\tS\tf\tsrc:1\t{}\t{}\n", vals.join(","), u8::from(otherwise)));
        s
    }

    fn input(addr: u64, offset: u32, len: u32) -> Event {
        Event::Input { addr, offset, len }
    }

    fn bin(opc: u8, ta: u8, a: Opd, b: Opd, d: u64) -> Event {
        Event::Bin { op: opc, ta, tb: ta, a, b, d, flag: 0 }
    }

    fn holds(a: &Analysis, id: Id, input: &[u8]) -> bool {
        a.arena.eval(id, input) == 1
    }

    #[test]
    fn a_discriminant_in_a_niche_follows_the_tag() {
        const I64: u8 = ty::code(ty::SINT, 8);
        // as `enum { A(bool), B, C, D }` over one input byte: the tags 2, 3 and 4 are the
        // variants 1, 2 and 3, and any other tag is variant 0. Then one niche value, as
        // `Option<NonZeroU32>`: 0 is variant 0, anything else is variant 1
        let niche = Niche { start: 2, first: 1, span: 2, untagged: 0 };
        let option = Niche { start: 0, first: 0, span: 0, untagged: 1 };
        let events = vec![
            input(0x1000, 0, 1),
            input(0x1100, 1, 4),
            Event::Discr { ta: U8, td: I64, tag: Opd::at(0x1000, 0, 1), d: 0x2000, niche: Some(niche) },
            Event::Branch { loc: 0xA, ta: I64, a: Opd::at(0x2000, 0, 8) },
            Event::Discr { ta: U32, td: I64, tag: Opd::at(0x1100, 7, 4), d: 0x2000, niche: Some(option) },
            Event::Branch { loc: 0xB, ta: I64, a: Opd::at(0x2000, 1, 8) },
        ];
        let mut sites = switch_site(0xA, &[0, 1, 2, 3], false);
        sites.parse("b\tS\tf\tsrc:2\t0,1\t0\t19\n");
        let a = run(events, &sites);
        let [first, second] = &a.constraints[..] else { panic!("{:?}", a.constraints) };
        assert_eq!((first.taken, second.taken), (Dir::Value(0), Dir::Value(1)));
        for byte in 0..=255u8 {
            let variant = if (2..=4).contains(&byte) { u64::from(byte) - 1 } else { 0 };
            let input = [byte, 7, 0, 0, 0];
            assert_eq!(holds(&a, first.cond, &input), variant == 0, "{byte}");
            for alt in &first.alts {
                assert_eq!(holds(&a, alt.cond, &input), alt.dir == Dir::Value(variant.into()), "{byte} {}", alt.dir);
            }
        }
        assert!(holds(&a, second.cond, &[0, 7, 0, 0, 0]));
        assert!(holds(&a, second.alts[0].cond, &[0, 0, 0, 0, 0]), "only a zero is `None`");
        assert!(!holds(&a, second.alts[0].cond, &[0, 0, 0, 0, 1]));
    }

    #[test]
    fn a_direct_tag_widens_to_its_discriminant_and_a_constant_one_is_forgotten() {
        const I64: u8 = ty::code(ty::SINT, 8);
        let minus_two = 0xFFFF_FFFF_FFFF_FFFE_u128;
        let discr = |addr| Event::Discr { ta: I8, td: I64, tag: Opd::at(addr, 0, 1), d: 0x2000, niche: None };
        let branch = Event::Branch { loc: 0xA, ta: I64, a: Opd::at(0x2000, 0, 8) };
        let sites = switch_site(0xA, &[0, minus_two], false);
        let a = run(vec![input(0x1000, 0, 1), discr(0x1000), branch.clone()], &sites);
        assert!(holds(&a, a.constraints[0].alts[0].cond, &[0xFE]), "sign-extended");
        assert!(!holds(&a, a.constraints[0].alts[0].cond, &[2]));
        // the tag at 0x1001 was never input: what `d` held before must not stay
        let a = run(vec![input(0x1000, 0, 1), discr(0x1000), discr(0x1001), branch], &sites);
        assert!(a.constraints.is_empty(), "{:?}", a.constraints);
    }

    #[test]
    fn an_affine_comparison_becomes_a_constraint_and_its_flip() {
        // x = input u32; (x * 13 + 7) == 0xC0FFEE42; branch on the bool
        let k = 0xC0FF_EE42u32;
        let events = vec![
            input(0x1000, 0, 4),
            bin(op::MUL, U32, Opd::at(0x1000, 7, 4), Opd::konst(13, 4), 0x2000),
            bin(op::ADD, U32, Opd::at(0x2000, 91, 4), Opd::konst(7, 4), 0x2004),
            bin(op::EQ, U32, Opd::at(0x2004, 98, 4), Opd::konst(u128::from(k), 4), 0x2008),
            Event::Branch { loc: 0xA, ta: BOOL, a: Opd::at(0x2008, 0, 1) },
        ];
        let a = run(events, &switch_site(0xA, &[0], true));
        assert_eq!(a.constraints.len(), 1);
        let c = &a.constraints[0];
        assert_eq!((c.taken, c.alts.len()), (Dir::Value(0), 1));
        let seven = 7u32.to_le_bytes();
        assert!(holds(&a, c.cond, &seven), "the run's own input satisfies the constraint it made");
        assert!(!holds(&a, c.alts[0].cond, &seven));
        // 13 is odd, so the equation has exactly one solution mod 2^32
        let inv = (0..32).fold(1u32, |x, _| x.wrapping_mul(2u32.wrapping_sub(13u32.wrapping_mul(x))));
        let solution = k.wrapping_sub(7).wrapping_mul(inv);
        assert_eq!(solution.wrapping_mul(13).wrapping_add(7), k);
        assert!(holds(&a, c.alts[0].cond, &solution.to_le_bytes()), "the flip is solved by the true solution");
        assert!(!holds(&a, c.cond, &solution.to_le_bytes()));
        assert_eq!(a.input_len, 4);
        assert_eq!(a.visited, [(0xA, Dir::Value(0))]);
    }

    #[test]
    fn concrete_decisions_leave_no_constraint_but_are_remembered() {
        let events = vec![
            bin(op::LT, U32, Opd::at(0x10, 3, 4), Opd::konst(5, 4), 0x20),
            Event::Branch { loc: 1, ta: BOOL, a: Opd::at(0x20, 1, 1) },
        ];
        let a = run(events, &switch_site(1, &[0], true));
        assert!(a.constraints.is_empty());
        assert_eq!(a.visited, [(1, Dir::Otherwise)]);
    }

    #[test]
    fn a_switch_has_one_alternative_per_other_value_and_one_for_otherwise() {
        // match input byte { 3 => .., 9 => .., _ => .. }, run with 9
        let sites = switch_site(5, &[3, 9], true);
        let mk = |v: u128| vec![input(0x100, 0, 1), Event::Branch { loc: 5, ta: U8, a: Opd::at(0x100, v, 1) }];
        let a = run(mk(9), &sites);
        let c = &a.constraints[0];
        assert_eq!(c.taken, Dir::Value(9));
        let dirs: Vec<Dir> = c.alts.iter().map(|x| x.dir).collect();
        assert_eq!(dirs, [Dir::Value(3), Dir::Otherwise]);
        assert!(holds(&a, c.cond, &[9]));
        assert!(holds(&a, c.alts[0].cond, &[3]) && !holds(&a, c.alts[0].cond, &[4]));
        assert!(holds(&a, c.alts[1].cond, &[4]) && !holds(&a, c.alts[1].cond, &[3]) && !holds(&a, c.alts[1].cond, &[9]));
        // run with a value that matches nothing: the alternatives are the two listed values
        let a = run(mk(4), &sites);
        let c = &a.constraints[0];
        assert_eq!(c.taken, Dir::Otherwise);
        assert_eq!(c.alts.iter().map(|x| x.dir).collect::<Vec<_>>(), [Dir::Value(3), Dir::Value(9)]);
        assert!(holds(&a, c.cond, &[4]) && !holds(&a, c.cond, &[3]));
    }

    #[test]
    fn an_overflow_check_negates_into_the_overflowing_input() {
        // (x + 1) with the overflow flag, then assert(!flag)
        let events = vec![
            input(0x100, 0, 1),
            Event::Bin { op: op::ADD, ta: U8, tb: U8, a: Opd::at(0x100, 5, 1), b: Opd::konst(1, 1), d: 0x200, flag: 0x201 },
            Event::Check { loc: 7, kind: check::OVERFLOW, expected: false, a: Opd::at(0x201, 0, 1) },
        ];
        let a = run(events, &Sites::default());
        let c = &a.constraints[0];
        assert_eq!(c.what, What::Check(check::OVERFLOW));
        assert!(holds(&a, c.cond, &[5]) && holds(&a, c.cond, &[254]));
        assert!(holds(&a, c.alts[0].cond, &[255]), "255 + 1 overflows a u8");
        assert!(!holds(&a, c.alts[0].cond, &[254]));
    }

    #[test]
    fn signed_overflow_and_multiplication_overflow_flags() {
        let flag_alt = |opc: u8, t: u8, b: u128, input_byte: u8| -> Vec<bool> {
            let events = vec![
                input(0x100, 0, 1),
                Event::Bin { op: opc, ta: t, tb: t, a: Opd::at(0x100, u128::from(input_byte), 1), b: Opd::konst(b, 1), d: 0x200, flag: 0x201 },
                Event::Check { loc: 7, kind: check::OVERFLOW, expected: false, a: Opd::at(0x201, 0, 1) },
            ];
            let a = run(events, &Sites::default());
            let c = &a.constraints[0];
            (0..=255u8).map(|x| holds(&a, c.alts[0].cond, &[x])).collect()
        };
        // i8: x + 100 overflows for x > 27
        let v = flag_alt(op::ADD, I8, 100, 0);
        for x in 0..=255u8 {
            assert_eq!(v[x as usize], (i16::from(x as i8) + 100).checked_abs().is_some() && !(-128..=127).contains(&(i16::from(x as i8) + 100)), "i8 add {x}");
        }
        // i8: x - 100
        let v = flag_alt(op::SUB, I8, 100, 0);
        for x in 0..=255u8 {
            assert_eq!(v[x as usize], x.checked_sub(0).is_some() && (x as i8).checked_sub(100).is_none(), "i8 sub {x}");
        }
        // u8: x * 3
        let v = flag_alt(op::MUL, U8, 3, 0);
        for x in 0..=255u8 {
            assert_eq!(v[x as usize], x.checked_mul(3).is_none(), "u8 mul {x}");
        }
        // i8: x * -3
        let v = flag_alt(op::MUL, I8, 0xFD, 0);
        for x in 0..=255u8 {
            assert_eq!(v[x as usize], (x as i8).checked_mul(-3).is_none(), "i8 mul {x}");
        }
        // u8: x - 7
        let v = flag_alt(op::SUB, U8, 7, 0);
        for x in 0..=255u8 {
            assert_eq!(v[x as usize], x.checked_sub(7).is_none(), "u8 sub {x}");
        }
    }

    #[test]
    fn bytes_copied_around_keep_their_meaning() {
        // 4 input bytes; the middle two are copied to another place and read as a u16
        let events = vec![
            input(0x100, 0, 4),
            Event::Copy { src: 0x101, dst: 0x500, len: 2 },
            bin(op::ADD, U16, Opd::at(0x500, 0x0302, 2), Opd::konst(1, 2), 0x600),
            bin(op::EQ, U16, Opd::at(0x600, 0x0303, 2), Opd::konst(0x1235, 2), 0x700),
            Event::Branch { loc: 3, ta: BOOL, a: Opd::at(0x700, 0, 1) },
        ];
        let a = run(events, &switch_site(3, &[0], true));
        let c = &a.constraints[0];
        // bytes 1 and 2 are the u16 (little-endian): 0x1234 + 1 == 0x1235
        assert!(holds(&a, c.alts[0].cond, &[0xAA, 0x34, 0x12, 0xBB]));
        assert!(holds(&a, c.cond, &[0, 2, 3, 0]));
        assert_eq!(a.arena.vars(c.cond), [1, 2], "only the copied bytes matter");
    }

    #[test]
    fn a_partly_overwritten_value_mixes_symbolic_and_concrete_bytes() {
        let events = vec![
            input(0x100, 0, 2),
            Event::Clobber { dst: 0x101, len: 1 },
            bin(op::EQ, U16, Opd::at(0x100, 0x00AB, 2), Opd::konst(0x00CD, 2), 0x200),
            Event::Branch { loc: 3, ta: BOOL, a: Opd::at(0x200, 0, 1) },
        ];
        let a = run(events, &switch_site(3, &[0], true));
        let c = &a.constraints[0];
        assert_eq!(a.arena.vars(c.cond), [0]);
        assert!(holds(&a, c.alts[0].cond, &[0xCD]));
        assert!(!holds(&a, c.alts[0].cond, &[0xCE]));
    }

    #[test]
    fn values_flow_through_instrumented_calls_and_stop_at_opaque_ones() {
        let call = |callee: u64, enter: bool| {
            let mut v = vec![Event::CallBegin { callee, nargs: 1 }, Event::CallArg { addr: 0x100, len: 4, konst: false }];
            if enter {
                v.push(Event::FnEntry { f: callee, nparams: 1 });
                v.push(Event::Param { addr: 0x900, len: 4 });
                v.push(bin(op::ADD, U32, Opd::at(0x900, 5, 4), Opd::konst(1, 4), 0x904));
                v.push(Event::FnExit { addr: 0x904, len: 4 });
            }
            v.push(Event::CallEnd { dst: 0x300, len: 4 });
            v.push(bin(op::EQ, U32, Opd::at(0x300, 6, 4), Opd::konst(9, 4), 0x400));
            v.push(Event::Branch { loc: 2, ta: BOOL, a: Opd::at(0x400, 0, 1) });
            v
        };
        let sites = switch_site(2, &[0], true);
        let mut events = vec![input(0x100, 0, 4)];
        events.extend(call(77, true));
        let a = run(events, &sites);
        assert_eq!(a.constraints.len(), 1, "the callee's addition was followed");
        assert!(holds(&a, a.constraints[0].alts[0].cond, &8u32.to_le_bytes()));
        assert_eq!(a.stats.entered_calls, 1);

        let mut events = vec![input(0x100, 0, 4)];
        events.extend(call(77, false));
        let a = run(events, &sites);
        assert!(a.constraints.is_empty(), "the result of an uninstrumented call is concrete");
        assert_eq!(a.stats.opaque_calls, 1);
    }

    #[test]
    fn a_callback_from_opaque_code_does_not_take_the_pending_call_s_arguments() {
        // a call to something opaque (callee 0) with 2 args runs a closure that takes 1
        let events = vec![
            input(0x100, 0, 4),
            Event::CallBegin { callee: 0, nargs: 2 },
            Event::CallArg { addr: 0x100, len: 4, konst: false },
            Event::CallArg { addr: 0x200, len: 4, konst: false },
            Event::FnEntry { f: 5, nparams: 1 },
            Event::Param { addr: 0x900, len: 4 },
            bin(op::EQ, U32, Opd::at(0x900, 1, 4), Opd::konst(0, 4), 0x910),
            Event::Branch { loc: 2, ta: BOOL, a: Opd::at(0x910, 0, 1) },
            Event::FnExit { addr: 0x920, len: 0 },
            Event::CallEnd { dst: 0x300, len: 4 },
        ];
        let a = run(events, &switch_site(2, &[0], true));
        assert!(a.constraints.is_empty());
    }

    #[test]
    fn mutable_arguments_of_opaque_calls_are_forgotten() {
        let events = vec![
            input(0x100, 0, 4),
            Event::CallBegin { callee: 0, nargs: 1 },
            Event::CallArg { addr: 0x700, len: 8, konst: false },
            Event::CallEnd { dst: 0x800, len: 0 },
            Event::CallMut { addr: 0x100, len: 2 },
            bin(op::EQ, U8, Opd::at(0x100, 1, 1), Opd::konst(0, 1), 0x200),
            Event::Branch { loc: 2, ta: BOOL, a: Opd::at(0x200, 0, 1) },
            bin(op::EQ, U8, Opd::at(0x102, 1, 1), Opd::konst(0, 1), 0x210),
            Event::Branch { loc: 3, ta: BOOL, a: Opd::at(0x210, 0, 1) },
        ];
        let mut sites = switch_site(2, &[0], true);
        sites.0.extend(switch_site(3, &[0], true).0);
        let a = run(events, &sites);
        assert_eq!(a.constraints.len(), 1, "bytes 0..2 were handed to the callee; byte 2 was not");
        assert_eq!(a.constraints[0].loc, 3);
    }

    #[test]
    fn a_three_way_comparison_is_an_ordering_byte() {
        // `match x.cmp(&10)` on a signed byte: the result is -1, 0 or 1 in one byte
        let events = vec![
            input(0x100, 0, 1),
            bin(op::CMP, I8, Opd::at(0x100, 3, 1), Opd::konst(10, 1), 0x200),
            Event::Branch { loc: 6, ta: I8, a: Opd::at(0x200, 0xFF, 1) },
        ];
        let a = run(events, &switch_site(6, &[0xFF, 0, 1], false));
        assert_eq!(a.constraints.len(), 1);
        let c = &a.constraints[0];
        assert!(holds(&a, c.cond, &[3]), "3 < 10: Less, the direction taken");
        let way = |v: u128| c.alts.iter().find(|x| x.dir == Dir::Value(v)).map(|x| x.cond).unwrap();
        assert!(holds(&a, way(0), &[10]) && !holds(&a, way(0), &[11]));
        assert!(holds(&a, way(1), &[11]) && !holds(&a, way(1), &[0x80]), "0x80 is -128: less, signed");
    }

    #[test]
    fn min_and_max_follow_the_sign_of_their_type() {
        // min(x, 5) == -128 on i8, then max(x, 5) == 5 on u8; the run had x = 9
        let events = vec![
            input(0x100, 0, 1),
            bin(op::MIN, I8, Opd::at(0x100, 9, 1), Opd::konst(5, 1), 0x200),
            bin(op::EQ, I8, Opd::at(0x200, 5, 1), Opd::konst(0x80, 1), 0x300),
            Event::Branch { loc: 7, ta: BOOL, a: Opd::at(0x300, 0, 1) },
            bin(op::MAX, U8, Opd::at(0x100, 9, 1), Opd::konst(5, 1), 0x201),
            bin(op::EQ, U8, Opd::at(0x201, 9, 1), Opd::konst(5, 1), 0x301),
            Event::Branch { loc: 8, ta: BOOL, a: Opd::at(0x301, 0, 1) },
        ];
        let mut sites = switch_site(7, &[0], true);
        sites.0.extend(switch_site(8, &[0], true).0);
        let a = run(events, &sites);
        assert_eq!(a.constraints.len(), 2);
        let (min_is_low, max_is_five) = (a.constraints[0].alts[0].cond, a.constraints[1].alts[0].cond);
        assert!(holds(&a, min_is_low, &[0x80]), "0x80 is -128 as i8, below 5");
        assert!(!holds(&a, min_is_low, &[0x81]) && !holds(&a, min_is_low, &[5]));
        for x in [0u8, 3, 5] {
            assert!(holds(&a, max_is_five, &[x]), "max({x}, 5) == 5");
        }
        for x in [6u8, 0x80, 0xFF] {
            assert!(!holds(&a, max_is_five, &[x]), "max({x:#x}, 5) is {x:#x} on u8");
        }
    }

    #[test]
    fn casts_widen_by_the_source_sign_and_narrow_by_truncation() {
        let events = vec![
            input(0x100, 0, 1),
            Event::Cast { kind: cast::INT_TO_INT, ta: I8, td: ty::code(ty::SINT, 4), a: Opd::at(0x100, 0x80, 1), d: 0x200 },
            bin(op::EQ, ty::code(ty::SINT, 4), Opd::at(0x200, 0xFFFF_FF80, 4), Opd::konst(0xFFFF_FFF0, 4), 0x300),
            Event::Branch { loc: 4, ta: BOOL, a: Opd::at(0x300, 0, 1) },
            Event::Cast { kind: cast::INT_TO_INT, ta: U32, td: U8, a: Opd::at(0x200, 0xFFFF_FF80, 4), d: 0x400 },
            bin(op::EQ, U8, Opd::at(0x400, 0x80, 1), Opd::konst(0x11, 1), 0x500),
            Event::Branch { loc: 5, ta: BOOL, a: Opd::at(0x500, 0, 1) },
        ];
        let mut sites = switch_site(4, &[0], true);
        sites.0.extend(switch_site(5, &[0], true).0);
        let a = run(events, &sites);
        assert_eq!(a.constraints.len(), 2);
        // sign extension: -16 as i32 comes from the byte 0xF0 (= -16 as i8)
        assert!(holds(&a, a.constraints[0].alts[0].cond, &[0xF0]));
        assert!(!holds(&a, a.constraints[0].alts[0].cond, &[0x70]));
        // truncation: the low byte of the extended value is the input byte itself
        assert!(holds(&a, a.constraints[1].alts[0].cond, &[0x11]));
    }

    #[test]
    fn float_comparisons_are_tracked() {
        // f = (input u64 bits as f64) * 3.0; f == 4.5
        let events = vec![
            input(0x100, 0, 8),
            bin(op::MUL, F64, Opd::at(0x100, u128::from(1.0f64.to_bits()), 8), Opd::konst(u128::from(3.0f64.to_bits()), 8), 0x200),
            bin(op::EQ, F64, Opd::at(0x200, u128::from(3.0f64.to_bits()), 8), Opd::konst(u128::from(4.5f64.to_bits()), 8), 0x300),
            Event::Branch { loc: 6, ta: BOOL, a: Opd::at(0x300, 0, 1) },
        ];
        let a = run(events, &switch_site(6, &[0], true));
        let c = &a.constraints[0];
        assert!(holds(&a, c.alts[0].cond, &1.5f64.to_bits().to_le_bytes()));
        assert!(!holds(&a, c.alts[0].cond, &1.0f64.to_bits().to_le_bytes()));
    }

    #[test]
    fn shifts_take_the_amount_modulo_the_width() {
        let events = vec![
            input(0x100, 0, 1),
            Event::Bin { op: op::SHL, ta: U32, tb: U8, a: Opd::konst(1, 4), b: Opd::at(0x100, 3, 1), d: 0x200, flag: 0 },
            bin(op::EQ, U32, Opd::at(0x200, 8, 4), Opd::konst(1 << 5, 4), 0x300),
            Event::Branch { loc: 4, ta: BOOL, a: Opd::at(0x300, 0, 1) },
        ];
        let a = run(events, &switch_site(4, &[0], true));
        let alt = a.constraints[0].alts[0].cond;
        assert!(holds(&a, alt, &[5]));
        assert!(holds(&a, alt, &[37]), "37 % 32 == 5");
        assert!(!holds(&a, alt, &[3]));
    }

    #[test]
    fn a_listed_minus_one_is_not_the_otherwise_direction() {
        // `match a.cmp(&b)`: the discriminant is an `isize`, and `Less` is -1
        let i64_code = ty::code(ty::SINT, 8);
        let minus_one = u128::from(u64::MAX);
        let events = vec![
            input(0x100, 0, 1),
            Event::Cast { kind: cast::INT_TO_INT, ta: I8, td: i64_code, a: Opd::at(0x100, 0xFF, 1), d: 0x200 },
            Event::Branch { loc: 6, ta: i64_code, a: Opd::at(0x200, minus_one, 8) },
        ];
        let a = run(events, &switch_site(6, &[0, 1, minus_one], true));
        let c = &a.constraints[0];
        assert!(holds(&a, c.cond, &[0xFF]), "the run's own input takes the direction it took");
        assert_eq!(c.taken, Dir::Value(minus_one));
        assert_eq!(c.alts.iter().map(|x| x.dir).collect::<Vec<_>>(), [Dir::Value(0), Dir::Value(1), Dir::Otherwise]);
        let otherwise = c.alts[2].cond;
        assert!(holds(&a, otherwise, &[2]) && !holds(&a, otherwise, &[0xFF]));
    }

    #[test]
    fn a_128_bit_value_is_not_cut_to_64_bits() {
        // 1 << 64 and 0 have the same low 64 bits
        let u128_code = ty::code(ty::UINT, 16);
        let events = vec![
            input(0x100, 0, 16),
            Event::Branch { loc: 6, ta: u128_code, a: Opd::at(0x100, 1 << 64, 16) },
        ];
        let a = run(events, &switch_site(6, &[0, 1 << 64, u128::MAX], true));
        let c = &a.constraints[0];
        assert_eq!(c.taken, Dir::Value(1 << 64));
        assert!(holds(&a, c.cond, &(1u128 << 64).to_le_bytes()));
        assert_eq!(c.alts.iter().map(|x| x.dir).collect::<Vec<_>>(), [Dir::Value(0), Dir::Value(u128::MAX), Dir::Otherwise]);
        assert!(holds(&a, c.alts[0].cond, &0u128.to_le_bytes()));
        assert!(holds(&a, c.alts[1].cond, &u128::MAX.to_le_bytes()));
    }

    #[test]
    fn a_site_the_inventory_does_not_know_still_flips() {
        let events = vec![input(0x100, 0, 1), Event::Branch { loc: 99, ta: U8, a: Opd::at(0x100, 7, 1) }];
        let a = run(events, &Sites::default());
        let c = &a.constraints[0];
        assert!(holds(&a, c.cond, &[7]));
        assert!(holds(&a, c.alts[0].cond, &[8]) && !holds(&a, c.alts[0].cond, &[7]));
        assert_eq!(c.alts[0].dir, Dir::OtherWay);
    }
}
