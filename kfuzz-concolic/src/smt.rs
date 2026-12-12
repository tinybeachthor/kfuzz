//! SMT-LIB 2 for [`Arena`] expressions: one `define-fun` per node, so a shared
//! sub-expression is stated once however often it is used.

use std::collections::HashSet;

use crate::expr::{children, Arena, BinOp, CmpOp, FpCmpOp, FpOp, Id, Node, UnOp};

pub fn sort(w: u16) -> String {
    format!("(_ BitVec {w})")
}

pub fn lit(w: u16, v: u128) -> String {
    let v = v & crate::expr::mask(w);
    if w.is_multiple_of(4) {
        format!("#x{v:0width$x}", width = usize::from(w / 4))
    } else {
        format!("#b{v:0width$b}", width = usize::from(w))
    }
}

/// The name of input byte `i`.
pub fn var_name(i: u32) -> String {
    format!("b{i}")
}

/// The SMT-LIB term for an expression: constants and input bytes inline, everything else by name.
pub fn name(arena: &Arena, id: Id) -> String {
    match arena.node(id) {
        Node::Const { w, v } => lit(*w, *v),
        Node::Var(i) => var_name(*i),
        _ => format!("n{}", id.0),
    }
}

fn fp_sort(w: u16) -> &'static str {
    if w == 32 {
        "8 24"
    } else {
        "11 53"
    }
}

/// `name` (a bit pattern of width `w`) read as a float.
fn as_fp(w: u16, name: &str) -> String {
    format!("((_ to_fp {}) {name})", fp_sort(w))
}

fn fp_bits(t: &str) -> String {
    format!("(fp.to_ieee_bv {t})")
}

fn real(v: i128) -> String {
    if v < 0 {
        format!("(- {}.0)", -v)
    } else {
        format!("{v}.0")
    }
}

fn node_term(a: &Arena, id: Id) -> String {
    let n = |c: Id| name(a, c);
    let w = a.width(id);
    match a.node(id) {
        Node::Const { .. } | Node::Var(_) => name(a, id),
        Node::Un(UnOp::Not, x) => format!("(bvnot {})", n(*x)),
        Node::Un(UnOp::Neg, x) => format!("(bvneg {})", n(*x)),
        Node::Bin(op, x, y) => {
            let f = match op {
                BinOp::Add => "bvadd",
                BinOp::Sub => "bvsub",
                BinOp::Mul => "bvmul",
                BinOp::UDiv => "bvudiv",
                BinOp::URem => "bvurem",
                BinOp::SDiv => "bvsdiv",
                BinOp::SRem => "bvsrem",
                BinOp::And => "bvand",
                BinOp::Or => "bvor",
                BinOp::Xor => "bvxor",
                BinOp::Shl => "bvshl",
                BinOp::LShr => "bvlshr",
                BinOp::AShr => "bvashr",
            };
            format!("({f} {} {})", n(*x), n(*y))
        }
        Node::Cmp(op, x, y) => {
            let test = match op {
                CmpOp::Eq => "=",
                CmpOp::Ult => "bvult",
                CmpOp::Ule => "bvule",
                CmpOp::Slt => "bvslt",
                CmpOp::Sle => "bvsle",
            };
            format!("(ite ({test} {} {}) #b1 #b0)", n(*x), n(*y))
        }
        Node::ZExt(x, to) => format!("((_ zero_extend {}) {})", to - a.width(*x), n(*x)),
        Node::SExt(x, to) => format!("((_ sign_extend {}) {})", to - a.width(*x), n(*x)),
        Node::Extract(x, hi, lo) => format!("((_ extract {hi} {lo}) {})", n(*x)),
        Node::Concat(h, l) => format!("(concat {} {})", n(*h), n(*l)),
        Node::Ite(c, t, e) => format!("(ite (= {} #b1) {} {})", n(*c), n(*t), n(*e)),
        Node::Fp(op, x, y) => {
            let f = match op {
                FpOp::Add => "fp.add",
                FpOp::Sub => "fp.sub",
                FpOp::Mul => "fp.mul",
                FpOp::Div => "fp.div",
            };
            fp_bits(&format!("({f} RNE {} {})", as_fp(w, &n(*x)), as_fp(w, &n(*y))))
        }
        Node::FpCmp(op, x, y) => {
            let fw = a.width(*x);
            let f = match op {
                FpCmpOp::Eq => "fp.eq",
                FpCmpOp::Lt => "fp.lt",
                FpCmpOp::Le => "fp.leq",
            };
            format!("(ite ({f} {} {}) #b1 #b0)", as_fp(fw, &n(*x)), as_fp(fw, &n(*y)))
        }
        Node::FpNeg(x) => format!("(bvxor {} {})", n(*x), lit(w, 1u128 << (w - 1))),
        Node::IntToFp { a: x, signed, to } => {
            let conv = if *signed { "to_fp" } else { "to_fp_unsigned" };
            fp_bits(&format!("((_ {conv} {}) RNE {})", fp_sort(*to), n(*x)))
        }
        Node::FpToInt { a: x, signed, to } => {
            let f = as_fp(a.width(*x), &n(*x));
            let fs = fp_sort(a.width(*x));
            let konst = |v: i128| format!("((_ to_fp {fs}) RNE {})", real(v));
            let to = *to;
            if *signed {
                let (lo, hi) = (-(1i128 << (to - 1)), (1i128 << (to - 1)) - 1);
                format!(
                    "(ite (fp.isNaN {f}) {zero} (ite (fp.leq {f} {lo}) {lo_bv} (ite (fp.geq {f} {hi}) {hi_bv} ((_ fp.to_sbv {to}) RTZ {f}))))",
                    zero = lit(to, 0),
                    lo = konst(lo),
                    hi = konst(hi),
                    lo_bv = lit(to, lo as u128),
                    hi_bv = lit(to, hi as u128),
                )
            } else {
                let max = (1i128 << to) - 1;
                format!(
                    "(ite (fp.isNaN {f}) {zero} (ite (fp.leq {f} {z}) {zero} (ite (fp.geq {f} {hi}) {max_bv} ((_ fp.to_ubv {to}) RTZ {f}))))",
                    zero = lit(to, 0),
                    z = konst(0),
                    hi = konst(max),
                    max_bv = lit(to, max as u128),
                )
            }
        }
        Node::FpToFp { a: x, to } => {
            let from = a.width(*x);
            fp_bits(&format!("((_ to_fp {}) RNE {})", fp_sort(*to), as_fp(from, &n(*x))))
        }
    }
}

/// Emits the `define-fun`s a query needs, each node at most once over the printer's life.
#[derive(Default)]
pub struct Printer {
    defined: HashSet<Id>,
}

impl Printer {
    /// The commands defining everything `root` uses that is not defined yet.
    pub fn define(&mut self, a: &Arena, root: Id) -> String {
        let mut out = String::new();
        let mut stack = vec![(root, false)];
        while let Some((id, expanded)) = stack.pop() {
            if matches!(a.node(id), Node::Const { .. } | Node::Var(_)) || self.defined.contains(&id) {
                continue;
            }
            if expanded {
                self.defined.insert(id);
                out.push_str(&format!("(define-fun n{} () {} {})\n", id.0, sort(a.width(id)), node_term(a, id)));
            } else {
                stack.push((id, true));
                for c in children(a.node(id)) {
                    stack.push((c, false));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_have_the_right_width() {
        assert_eq!(lit(8, 0xAB), "#xab");
        assert_eq!(lit(1, 1), "#b1");
        assert_eq!(lit(12, 0x123), "#x123");
        assert_eq!(lit(3, 5), "#b101");
        assert_eq!(lit(8, 0x1AB), "#xab", "masked to the width");
    }

    #[test]
    fn a_shared_node_is_defined_once() {
        let mut a = Arena::new();
        let (x, y) = (a.var(0), a.var(1));
        let s = a.bin(BinOp::Add, x, y);
        let t = a.bin(BinOp::Mul, s, s);
        let mut p = Printer::default();
        let text = p.define(&a, t);
        assert_eq!(text.matches("define-fun").count(), 2, "{text}");
        assert!(text.find(&format!("n{}", s.0)).unwrap() < text.find(&format!("n{}", t.0)).unwrap(), "children come first: {text}");
        assert_eq!(p.define(&a, t), "", "nothing is defined twice");
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// A random expression over input bytes 0..3, every operator but the float ones.
    fn random_expr(a: &mut Arena, r: &mut Rng, depth: u32) -> Id {
        if depth == 0 || r.below(5) == 0 {
            return if r.below(4) == 0 { a.konst(8, u128::from(r.next() as u8)) } else { a.var(r.below(3) as u32) };
        }
        let x = random_expr(a, r, depth - 1);
        let wx = a.width(x);
        // a second operand of the same width: another expression, widened or narrowed to fit
        let fit = |a: &mut Arena, e: Id, w: u16| -> Id {
            let we = a.width(e);
            if we == w {
                e
            } else if we > w {
                a.extract(e, w - 1, 0)
            } else {
                a.zext(e, w)
            }
        };
        let y = random_expr(a, r, depth - 1);
        let y = fit(a, y, wx);
        match r.below(12) {
            0 => a.bin(BinOp::Add, x, y),
            1 => a.bin(BinOp::Sub, x, y),
            2 => a.bin(BinOp::Mul, x, y),
            3 => a.bin([BinOp::UDiv, BinOp::URem, BinOp::SDiv, BinOp::SRem][r.below(4)], x, y),
            4 => a.bin([BinOp::And, BinOp::Or, BinOp::Xor][r.below(3)], x, y),
            5 => a.bin([BinOp::Shl, BinOp::LShr, BinOp::AShr][r.below(3)], x, y),
            6 => {
                let c = a.cmp([CmpOp::Eq, CmpOp::Ult, CmpOp::Ule, CmpOp::Slt, CmpOp::Sle][r.below(5)], x, y);
                let (t, e) = (a.konst(wx, u128::from(r.next() as u8)), a.un(UnOp::Not, x));
                a.ite(c, t, e)
            }
            7 if wx <= 32 => {
                let w2 = wx * 2;
                if r.below(2) == 0 { a.zext(x, w2) } else { a.sext(x, w2) }
            }
            8 if wx >= 16 => {
                let hi = r.below(usize::from(wx)) as u16;
                let lo = r.below(usize::from(hi) + 1) as u16;
                let e = a.extract(x, hi, lo);
                fit(a, e, wx)
            }
            9 if wx <= 32 => a.concat(x, y),
            10 => a.un(UnOp::Neg, x),
            _ => a.un(UnOp::Not, x),
        }
    }

    #[test]
    fn the_smt_encoding_agrees_with_the_evaluator_on_random_expressions() {
        let Some(mut z) = crate::z3::Z3::spawn("z3", 10_000) else {
            eprintln!("z3 is not installed: skipping");
            return;
        };
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        let mut a = Arena::new();
        z.run("(declare-const b0 (_ BitVec 8))\n(declare-const b1 (_ BitVec 8))\n(declare-const b2 (_ BitVec 8))\n").unwrap();
        let mut p = Printer::default();
        let mut checked = 0;
        for _ in 0..300 {
            let e = random_expr(&mut a, &mut r, 4);
            let w = a.width(e);
            let defs = p.define(&a, e);
            for _ in 0..3 {
                let input = [r.next() as u8, r.next() as u8, r.next() as u8];
                let want = a.eval(e, &input);
                let script = format!(
                    "{defs}(push 1)\n(assert (= b0 {}))\n(assert (= b1 {}))\n(assert (= b2 {}))\n(assert (distinct {} {}))\n",
                    lit(8, u128::from(input[0])),
                    lit(8, u128::from(input[1])),
                    lit(8, u128::from(input[2])),
                    name(&a, e),
                    lit(w, want)
                );
                z.run(&script).unwrap();
                let (v, _) = z.check(&[]).unwrap();
                z.run("(pop 1)\n").unwrap();
                assert_eq!(v, crate::z3::Verdict::Unsat, "z3 disagrees with eval on {input:?}: {:?} = {want:#x}", a.node(e));
                checked += 1;
            }
        }
        assert!(checked >= 900);
    }

    #[test]
    fn float_operations_agree_with_the_evaluator() {
        let Some(mut z) = crate::z3::Z3::spawn("z3", 10_000) else { return };
        z.run("(declare-const b0 (_ BitVec 8))\n").unwrap();
        let mut a = Arena::new();
        let mut p = Printer::default();
        // (b0 as f64 * 1.5 - 7.25), compared and converted back, for every byte
        let b = a.var(0);
        let f = a.int_to_fp(b, false, 64);
        let k = a.konst(64, u128::from(1.5f64.to_bits()));
        let m = a.fp(FpOp::Mul, f, k);
        let c = a.konst(64, u128::from(7.25f64.to_bits()));
        let s = a.fp(FpOp::Sub, m, c);
        let lt = a.fp_cmp(FpCmpOp::Lt, s, k);
        let back = a.fp_to_int(s, true, 8);
        let ub = a.fp_to_int(s, false, 8);
        let f32v = a.fp_to_fp(s, 32);
        let roots = [s, lt, back, ub, f32v];
        let mut defs = String::new();
        for r in roots {
            defs.push_str(&p.define(&a, r));
        }
        z.run(&defs).unwrap();
        for x in (0..=255u8).step_by(5) {
            for r in roots {
                let want = a.eval(r, &[x]);
                z.run(&format!("(push 1)\n(assert (= b0 {}))\n(assert (distinct {} {}))\n", lit(8, u128::from(x)), name(&a, r), lit(a.width(r), want))).unwrap();
                let (v, _) = z.check(&[]).unwrap();
                z.run("(pop 1)\n").unwrap();
                assert_eq!(v, crate::z3::Verdict::Unsat, "x = {x}, node {:?}, eval {want:#x}", a.node(r));
            }
        }
    }
}
