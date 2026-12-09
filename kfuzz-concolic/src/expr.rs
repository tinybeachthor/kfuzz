//! Bit-vector expressions over the input bytes, hash-consed in an [`Arena`].
//!
//! Every expression has a width in bits (1 to 128): a comparison is a 1-bit value, a
//! `bool` in memory is that bit zero-extended to a byte. Floats are their IEEE bit
//! patterns (32 or 64 wide) under the `Fp*` operations. Values are `u128`, zero-extended
//! and masked to the width. [`Arena::eval`] gives every node a meaning independent of
//! the solver, which is how the tests check the SMT encoding and the models.

use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct Id(pub u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum UnOp {
    Not,
    Neg,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    UDiv,
    URem,
    SDiv,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CmpOp {
    Eq,
    Ult,
    Ule,
    Slt,
    Sle,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FpOp {
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FpCmpOp {
    Eq,
    Lt,
    Le,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Node {
    Const { w: u16, v: u128 },
    /// Input byte `i`.
    Var(u32),
    Un(UnOp, Id),
    Bin(BinOp, Id, Id),
    /// 1 bit wide.
    Cmp(CmpOp, Id, Id),
    ZExt(Id, u16),
    SExt(Id, u16),
    Extract(Id, u16, u16),
    /// `Concat(high, low)`.
    Concat(Id, Id),
    /// `Ite(c, then, else)`; `c` is 1 bit wide.
    Ite(Id, Id, Id),
    Fp(FpOp, Id, Id),
    /// 1 bit wide.
    FpCmp(FpCmpOp, Id, Id),
    FpNeg(Id),
    /// `a` as an integer converted to the float of width `to`.
    IntToFp { a: Id, signed: bool, to: u16 },
    /// A float to an integer of width `to`, as Rust's `as`: truncating, saturating, NaN is 0.
    FpToInt { a: Id, signed: bool, to: u16 },
    FpToFp { a: Id, to: u16 },
}

pub fn mask(w: u16) -> u128 {
    if w >= 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    }
}

fn sext(v: u128, w: u16) -> i128 {
    if w >= 128 {
        v as i128
    } else {
        ((v << (128 - w)) as i128) >> (128 - w)
    }
}

#[derive(Default)]
pub struct Arena {
    nodes: Vec<Node>,
    widths: Vec<u16>,
    intern: HashMap<Node, Id>,
}

impl Arena {
    pub fn new() -> Arena {
        Arena::default()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn node(&self, id: Id) -> &Node {
        &self.nodes[id.0 as usize]
    }

    pub fn width(&self, id: Id) -> u16 {
        self.widths[id.0 as usize]
    }

    pub fn as_const(&self, id: Id) -> Option<u128> {
        match self.node(id) {
            Node::Const { v, .. } => Some(*v),
            _ => None,
        }
    }

    fn add(&mut self, n: Node, w: u16) -> Id {
        if let Some(id) = self.intern.get(&n) {
            return *id;
        }
        let id = Id(self.nodes.len() as u32);
        self.nodes.push(n.clone());
        self.widths.push(w);
        self.intern.insert(n, id);
        id
    }

    pub fn konst(&mut self, w: u16, v: u128) -> Id {
        self.add(Node::Const { w, v: v & mask(w) }, w)
    }

    pub fn var(&mut self, i: u32) -> Id {
        self.add(Node::Var(i), 8)
    }

    /// Adds `n` of width `w`, folding it to a constant when all its operands are.
    fn mk(&mut self, n: Node, w: u16) -> Id {
        let children = children(&n);
        if !children.is_empty() && children.iter().all(|c| self.as_const(*c).is_some()) {
            let v = self.apply(&n, w, &|a: &Arena, c: Id| a.as_const(c).unwrap_or(0));
            return self.konst(w, v);
        }
        self.add(n, w)
    }

    pub fn un(&mut self, op: UnOp, a: Id) -> Id {
        let w = self.width(a);
        // `!!x` and `--x`
        if let Node::Un(o2, inner) = self.node(a) {
            if *o2 == op {
                return *inner;
            }
        }
        self.mk(Node::Un(op, a), w)
    }

    pub fn bin(&mut self, op: BinOp, a: Id, b: Id) -> Id {
        let w = self.width(a);
        debug_assert_eq!(w, self.width(b), "{op:?}");
        let (ca, cb) = (self.as_const(a), self.as_const(b));
        use BinOp::*;
        match (op, ca, cb) {
            (Add | Or | Xor | Sub | Shl | LShr | AShr, _, Some(0)) => return a,
            (Add | Or | Xor, Some(0), _) => return b,
            (Mul, _, Some(1)) | (UDiv | SDiv, _, Some(1)) => return a,
            (Mul, Some(1), _) => return b,
            (Mul | And, _, Some(0)) | (Mul | And, Some(0), _) => return self.konst(w, 0),
            (And, _, Some(m)) if m == mask(w) => return a,
            (And, Some(m), _) if m == mask(w) => return b,
            (Xor | Sub, _, _) if a == b => return self.konst(w, 0),
            (And | Or, _, _) if a == b => return a,
            _ => {}
        }
        // commutative operations: a constant goes second, so `0 + x` and `x + 0` are one node
        let (a, b) = if matches!(op, Add | Mul | And | Or | Xor) && ca.is_some() && cb.is_none() { (b, a) } else { (a, b) };
        self.mk(Node::Bin(op, a, b), w)
    }

    pub fn cmp(&mut self, op: CmpOp, a: Id, b: Id) -> Id {
        debug_assert_eq!(self.width(a), self.width(b), "{op:?}");
        if a == b {
            let v = matches!(op, CmpOp::Eq | CmpOp::Ule | CmpOp::Sle);
            return self.konst(1, u128::from(v));
        }
        self.mk(Node::Cmp(op, a, b), 1)
    }

    pub fn zext(&mut self, a: Id, to: u16) -> Id {
        let w = self.width(a);
        if to == w {
            return a;
        }
        debug_assert!(to > w);
        if let Node::ZExt(inner, _) = self.node(a) {
            let inner = *inner;
            return self.zext(inner, to);
        }
        self.mk(Node::ZExt(a, to), to)
    }

    pub fn sext(&mut self, a: Id, to: u16) -> Id {
        let w = self.width(a);
        if to == w {
            return a;
        }
        debug_assert!(to > w);
        self.mk(Node::SExt(a, to), to)
    }

    pub fn extract(&mut self, a: Id, hi: u16, lo: u16) -> Id {
        let w = self.width(a);
        debug_assert!(lo <= hi && hi < w, "extract {hi}:{lo} of {w}");
        if lo == 0 && hi + 1 == w {
            return a;
        }
        match self.node(a).clone() {
            Node::Extract(inner, _, l2) => return self.extract(inner, hi + l2, lo + l2),
            // the bits of a zero-extension: some are the original's, the rest are 0
            Node::ZExt(inner, _) => {
                let iw = self.width(inner);
                if hi < iw {
                    return self.extract(inner, hi, lo);
                }
                if lo >= iw {
                    return self.konst(hi - lo + 1, 0);
                }
            }
            Node::Concat(h, l) => {
                let lw = self.width(l);
                if hi < lw {
                    return self.extract(l, hi, lo);
                }
                if lo >= lw {
                    return self.extract(h, hi - lw, lo - lw);
                }
            }
            _ => {}
        }
        self.mk(Node::Extract(a, hi, lo), hi - lo + 1)
    }

    pub fn concat(&mut self, hi: Id, lo: Id) -> Id {
        let w = self.width(hi) + self.width(lo);
        debug_assert!(w <= 128);
        // `x[a:b] ++ x[b-1:c]` is `x[a:c]`: re-joining what was split gives the original back
        if let (Node::Extract(x1, h1, l1), Node::Extract(x2, h2, l2)) = (self.node(hi).clone(), self.node(lo).clone()) {
            if x1 == x2 && l1 == h2 + 1 {
                return self.extract(x1, h1, l2);
            }
        }
        self.mk(Node::Concat(hi, lo), w)
    }

    pub fn ite(&mut self, c: Id, t: Id, e: Id) -> Id {
        debug_assert_eq!(self.width(c), 1);
        if t == e {
            return t;
        }
        if let Some(v) = self.as_const(c) {
            return if v != 0 { t } else { e };
        }
        let w = self.width(t);
        self.mk(Node::Ite(c, t, e), w)
    }

    pub fn fp(&mut self, op: FpOp, a: Id, b: Id) -> Id {
        let w = self.width(a);
        self.mk(Node::Fp(op, a, b), w)
    }

    pub fn fp_cmp(&mut self, op: FpCmpOp, a: Id, b: Id) -> Id {
        self.mk(Node::FpCmp(op, a, b), 1)
    }

    pub fn fp_neg(&mut self, a: Id) -> Id {
        let w = self.width(a);
        self.mk(Node::FpNeg(a), w)
    }

    pub fn int_to_fp(&mut self, a: Id, signed: bool, to: u16) -> Id {
        self.mk(Node::IntToFp { a, signed, to }, to)
    }

    pub fn fp_to_int(&mut self, a: Id, signed: bool, to: u16) -> Id {
        self.mk(Node::FpToInt { a, signed, to }, to)
    }

    pub fn fp_to_fp(&mut self, a: Id, to: u16) -> Id {
        if self.width(a) == to {
            return a;
        }
        self.mk(Node::FpToFp { a, to }, to)
    }

    /// `x != 0` as a 1-bit value.
    pub fn nonzero(&mut self, a: Id) -> Id {
        let w = self.width(a);
        if w == 1 {
            return a;
        }
        let z = self.konst(w, 0);
        let eq = self.cmp(CmpOp::Eq, a, z);
        self.un(UnOp::Not, eq)
    }

    /// The input bytes an expression depends on, ascending.
    pub fn vars(&self, root: Id) -> Vec<u32> {
        let mut seen = vec![false; self.nodes.len()];
        let mut out = Vec::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if std::mem::replace(&mut seen[id.0 as usize], true) {
                continue;
            }
            if let Node::Var(i) = self.node(id) {
                out.push(*i);
            }
            stack.extend(children(self.node(id)));
        }
        out.sort_unstable();
        out
    }

    /// The value of `root` when input byte `i` is `input[i]` (bytes past the end are 0).
    pub fn eval(&self, root: Id, input: &[u8]) -> u128 {
        let mut memo: HashMap<Id, u128> = HashMap::new();
        self.eval_memo(root, input, &mut memo)
    }

    fn eval_memo(&self, id: Id, input: &[u8], memo: &mut HashMap<Id, u128>) -> u128 {
        if let Some(v) = memo.get(&id) {
            return *v;
        }
        let n = self.node(id).clone();
        // children first, iteratively enough: recursion depth is the expression depth, so
        // evaluate them in a loop to keep the stack flat on deep chains
        let mut pending: Vec<Id> = Vec::new();
        for c in children(&n) {
            if !memo.contains_key(&c) {
                pending.push(c);
            }
        }
        // post-order with an explicit stack
        let mut stack: Vec<(Id, bool)> = pending.into_iter().map(|c| (c, false)).collect();
        while let Some((c, done)) = stack.pop() {
            if memo.contains_key(&c) {
                continue;
            }
            let cn = self.node(c).clone();
            if done {
                let v = self.apply_input(&cn, self.width(c), input, memo);
                memo.insert(c, v);
            } else {
                stack.push((c, true));
                for gc in children(&cn) {
                    if !memo.contains_key(&gc) {
                        stack.push((gc, false));
                    }
                }
            }
        }
        let v = self.apply_input(&n, self.width(id), input, memo);
        memo.insert(id, v);
        v
    }

    fn apply_input(&self, n: &Node, w: u16, input: &[u8], memo: &HashMap<Id, u128>) -> u128 {
        match n {
            Node::Var(i) => u128::from(input.get(*i as usize).copied().unwrap_or(0)),
            _ => self.apply(n, w, &|_: &Arena, c: Id| memo[&c]),
        }
    }

    /// The value of `n` (of width `w`) given its children's values.
    fn apply(&self, n: &Node, w: u16, val: &dyn Fn(&Arena, Id) -> u128) -> u128 {
        let v = |c: Id| val(self, c);
        let bw = |c: Id| self.width(c);
        let r = match n {
            Node::Const { v, .. } => *v,
            Node::Var(_) => 0,
            Node::Un(UnOp::Not, a) => !v(*a),
            Node::Un(UnOp::Neg, a) => v(*a).wrapping_neg(),
            Node::Bin(op, a, b) => {
                let (x, y, w) = (v(*a), v(*b), bw(*a));
                match op {
                    BinOp::Add => x.wrapping_add(y),
                    BinOp::Sub => x.wrapping_sub(y),
                    BinOp::Mul => x.wrapping_mul(y),
                    BinOp::UDiv => x.checked_div(y).unwrap_or(mask(w)),
                    BinOp::URem => x.checked_rem(y).unwrap_or(x),
                    BinOp::SDiv => {
                        let (sx, sy) = (sext(x, w), sext(y, w));
                        if sy == 0 {
                            if sx < 0 { 1 } else { u128::MAX }
                        } else {
                            sx.wrapping_div(sy) as u128
                        }
                    }
                    BinOp::SRem => {
                        let (sx, sy) = (sext(x, w), sext(y, w));
                        if sy == 0 { x } else { sx.wrapping_rem(sy) as u128 }
                    }
                    BinOp::And => x & y,
                    BinOp::Or => x | y,
                    BinOp::Xor => x ^ y,
                    // SMT-LIB: a shift of `w` or more gives 0 (or the sign for `ashr`)
                    BinOp::Shl => if y >= u128::from(w) { 0 } else { x << y },
                    BinOp::LShr => if y >= u128::from(w) { 0 } else { x >> y },
                    BinOp::AShr => {
                        let sx = sext(x, w);
                        (if y >= u128::from(w) { sx >> 127 } else { sx >> y }) as u128
                    }
                }
            }
            Node::Cmp(op, a, b) => {
                let (x, y, w) = (v(*a), v(*b), bw(*a));
                u128::from(match op {
                    CmpOp::Eq => x == y,
                    CmpOp::Ult => x < y,
                    CmpOp::Ule => x <= y,
                    CmpOp::Slt => sext(x, w) < sext(y, w),
                    CmpOp::Sle => sext(x, w) <= sext(y, w),
                })
            }
            Node::ZExt(a, _) => v(*a),
            Node::SExt(a, to) => (sext(v(*a), bw(*a)) as u128) & mask(*to),
            Node::Extract(a, hi, lo) => (v(*a) >> lo) & mask(hi - lo + 1),
            Node::Concat(h, l) => (v(*h) << bw(*l)) | v(*l),
            Node::Ite(c, t, e) => if v(*c) != 0 { v(*t) } else { v(*e) },
            Node::Fp(op, a, b) => {
                let (x, y) = (v(*a), v(*b));
                if bw(*a) == 32 {
                    let (x, y) = (f32::from_bits(x as u32), f32::from_bits(y as u32));
                    u128::from(match op { FpOp::Add => x + y, FpOp::Sub => x - y, FpOp::Mul => x * y, FpOp::Div => x / y }.to_bits())
                } else {
                    let (x, y) = (f64::from_bits(x as u64), f64::from_bits(y as u64));
                    u128::from(match op { FpOp::Add => x + y, FpOp::Sub => x - y, FpOp::Mul => x * y, FpOp::Div => x / y }.to_bits())
                }
            }
            Node::FpCmp(op, a, b) => {
                let (x, y) = (self.as_f64(*a, v(*a)), self.as_f64(*b, v(*b)));
                u128::from(match op { FpCmpOp::Eq => x == y, FpCmpOp::Lt => x < y, FpCmpOp::Le => x <= y })
            }
            Node::FpNeg(a) => {
                let sign = 1u128 << (bw(*a) - 1);
                v(*a) ^ sign
            }
            Node::IntToFp { a, signed, to } => {
                let (x, from) = (v(*a), bw(*a));
                if *to == 32 {
                    u128::from(if *signed { sext(x, from) as f32 } else { x as f32 }.to_bits())
                } else {
                    u128::from(if *signed { sext(x, from) as f64 } else { x as f64 }.to_bits())
                }
            }
            Node::FpToInt { a, signed, to } => {
                let f = self.as_f64(*a, v(*a));
                if *signed {
                    let (lo, hi) = (-(1i128 << (to - 1).min(126)) , (1i128 << (to - 1).min(126)) - 1);
                    let i = if f.is_nan() { 0 } else { (f as i128).clamp(lo, hi) };
                    (i as u128) & mask(*to)
                } else if f.is_nan() || f <= 0.0 {
                    0
                } else {
                    let max = mask(*to);
                    if f >= max as f64 { max } else { f as u128 }
                }
            }
            Node::FpToFp { a, to } => {
                let f = self.as_f64(*a, v(*a));
                if *to == 32 { u128::from((f as f32).to_bits()) } else { u128::from(f.to_bits()) }
            }
        };
        r & mask(w)
    }

    fn as_f64(&self, id: Id, bits: u128) -> f64 {
        if self.width(id) == 32 { f64::from(f32::from_bits(bits as u32)) } else { f64::from_bits(bits as u64) }
    }
}

pub fn children(n: &Node) -> Vec<Id> {
    match n {
        Node::Const { .. } | Node::Var(_) => vec![],
        Node::Un(_, a) | Node::ZExt(a, _) | Node::SExt(a, _) | Node::Extract(a, _, _) | Node::FpNeg(a) => vec![*a],
        Node::IntToFp { a, .. } | Node::FpToInt { a, .. } | Node::FpToFp { a, .. } => vec![*a],
        Node::Bin(_, a, b) | Node::Cmp(_, a, b) | Node::Concat(a, b) | Node::Fp(_, a, b) | Node::FpCmp(_, a, b) => vec![*a, *b],
        Node::Ite(c, t, e) => vec![*c, *t, *e],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_are_shared_and_constants_fold() {
        let mut a = Arena::new();
        let (x, y) = (a.var(0), a.var(1));
        let s1 = a.bin(BinOp::Add, x, y);
        let s2 = a.bin(BinOp::Add, x, y);
        assert_eq!(s1, s2);
        let (c1, c2) = (a.konst(8, 200), a.konst(8, 100));
        let sum = a.bin(BinOp::Add, c1, c2);
        assert_eq!(a.as_const(sum), Some(44), "wraps at the width");
        let z = a.konst(8, 0);
        assert_eq!(a.bin(BinOp::Add, x, z), x, "x + 0");
        assert_eq!(a.bin(BinOp::Add, z, x), x, "0 + x");
        assert_eq!(a.bin(BinOp::Xor, x, x), z);
    }

    #[test]
    fn split_and_rejoined_bytes_give_back_the_original() {
        let mut a = Arena::new();
        let (b0, b1) = (a.var(0), a.var(1));
        let word = a.concat(b1, b0); // 16 bits, little-endian bytes 0, 1
        assert_eq!(a.width(word), 16);
        let lo = a.extract(word, 7, 0);
        let hi = a.extract(word, 15, 8);
        assert_eq!((lo, hi), (b0, b1), "extracting a concat's parts");
        let again = a.concat(hi, lo);
        assert_eq!(again, word);
        // a value split from one wide expression and put back together
        let w32 = {
            let (b2, b3) = (a.var(2), a.var(3));
            let hi16 = a.concat(b3, b2);
            a.concat(hi16, word)
        };
        let parts: Vec<Id> = (0..4).map(|k| a.extract(w32, 8 * k + 7, 8 * k)).collect();
        let mut back = parts[0];
        for p in &parts[1..] {
            back = a.concat(*p, back);
        }
        // concatenation is not re-associated, so the nodes differ; the values do not
        for input in [[1u8, 2, 3, 4], [255, 0, 128, 7]] {
            assert_eq!(a.eval(back, &input), a.eval(w32, &input));
        }
    }

    #[test]
    fn zero_extension_hides_nothing() {
        let mut a = Arena::new();
        let b = a.var(0);
        let wide = a.zext(b, 32);
        assert_eq!(a.extract(wide, 7, 0), b);
        let top = a.extract(wide, 31, 8);
        assert_eq!(a.as_const(top), Some(0));
    }

    #[test]
    fn evaluation_follows_the_bit_vector_rules() {
        let mut a = Arena::new();
        let (x, y) = (a.var(0), a.var(1));
        let input = [200u8, 100];
        let add = a.bin(BinOp::Add, x, y);
        assert_eq!(a.eval(add, &input), 44);
        let lt = a.cmp(CmpOp::Ult, x, y);
        assert_eq!(a.eval(lt, &input), 0);
        let slt = a.cmp(CmpOp::Slt, x, y);
        assert_eq!(a.eval(slt, &input), 1, "200 is -56 as i8");
        let sx = a.sext(x, 16);
        assert_eq!(a.eval(sx, &input), 0xFFC8);
        let sh = {
            let k = a.konst(8, 9);
            a.bin(BinOp::Shl, x, k)
        };
        assert_eq!(a.eval(sh, &input), 0, "SMT-LIB shifts by the width or more give 0");
        let d0 = {
            let z = a.konst(8, 0);
            a.bin(BinOp::UDiv, x, z)
        };
        assert_eq!(a.eval(d0, &input), 255, "SMT-LIB division by zero");
    }

    #[test]
    fn floats_follow_ieee() {
        let mut a = Arena::new();
        let (x, y) = (a.konst(64, u128::from(1.5f64.to_bits())), a.konst(64, u128::from(2.0f64.to_bits())));
        let m = a.fp(FpOp::Mul, x, y);
        assert_eq!(f64::from_bits(a.as_const(m).unwrap() as u64), 3.0);
        let lt = a.fp_cmp(FpCmpOp::Lt, x, y);
        assert_eq!(a.as_const(lt), Some(1));
        let t = a.fp_to_int(m, false, 8);
        assert_eq!(a.as_const(t), Some(3));
        let big = a.konst(64, u128::from(300.0f64.to_bits()));
        let sat = a.fp_to_int(big, false, 8);
        assert_eq!(a.as_const(sat), Some(255), "saturates");
        let nan = a.konst(64, u128::from(f64::NAN.to_bits()));
        let n0 = a.fp_to_int(nan, true, 32);
        assert_eq!(a.as_const(n0), Some(0));
    }

    #[test]
    fn vars_lists_the_bytes_an_expression_reads() {
        let mut a = Arena::new();
        let (x, z) = (a.var(3), a.var(1));
        let e = a.bin(BinOp::Mul, x, z);
        assert_eq!(a.vars(e), [1, 3]);
        let c = a.konst(8, 5);
        assert!(a.vars(c).is_empty());
    }

    #[test]
    fn a_deep_chain_evaluates_without_deep_recursion() {
        let mut a = Arena::new();
        let mut e = a.var(0);
        let one = a.konst(8, 1);
        for i in 0..200_000u32 {
            let k = if i % 2 == 0 { one } else { a.konst(8, 3) };
            e = a.bin(BinOp::Add, e, k);
        }
        assert_eq!(a.eval(e, &[0]), ((100_000u32 * 4) % 256) as u128);
    }
}
