//! From a replayed trace to new inputs: pick the decisions whose other direction has
//! not been seen, and ask Z3 for an input that reaches it.
//!
//! A query is the path to the decision (restricted to the constraints that share input
//! bytes with it: the rest cannot matter) plus the other direction. When that is
//! unsatisfiable, or Z3 times out, the query is asked again with only the other
//! direction, which finds inputs that reach it *if* the path before it were different:
//! the model is only a guess, and the caller runs it to see (as SymCC does).
//! Every model is checked against [`Arena::eval`] before it is returned, so an input
//! that does not satisfy the condition it was made for (a bug in the encoding) is dropped.

use std::collections::{HashMap, HashSet};
use std::io;

use crate::expr::Id;
use crate::replay::{Analysis, Dir, What};
use crate::smt::{self, Printer};
use crate::z3::{Verdict, Z3};

/// Occurrences of one site-and-direction tried per trace (a loop would otherwise ask the
/// same question once per iteration).
pub const PER_SITE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    /// The constraint whose direction is flipped...
    pub k: usize,
    /// ...and which of its alternatives.
    pub alt: usize,
}

/// The questions worth asking of this trace, deepest decision first. `covered(site,
/// direction)`: that direction is known to have been taken already.
pub fn plan(an: &Analysis, covered: &dyn Fn(u64, Dir) -> bool, max: usize) -> Vec<Query> {
    let mut per_site: HashMap<(u64, Dir), usize> = HashMap::new();
    let mut out = Vec::new();
    for k in (0..an.constraints.len()).rev() {
        for (a, alt) in an.constraints[k].alts.iter().enumerate() {
            if covered(an.constraints[k].loc, alt.dir) {
                continue;
            }
            let n = per_site.entry((an.constraints[k].loc, alt.dir)).or_default();
            if *n >= PER_SITE {
                continue;
            }
            *n += 1;
            out.push(Query { k, alt: a });
            if out.len() >= max {
                return out;
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flip {
    pub query: Query,
    pub loc: u64,
    pub dir: Dir,
    pub what: What,
    /// An input that satisfies the other direction's condition, if one was found.
    pub input: Option<Vec<u8>>,
    /// The input satisfies the condition but not the path before it: a guess.
    pub optimistic: bool,
    /// What Z3 said to the question with the path (`Unknown`: timeout).
    pub with_path: Verdict,
    /// What it said to the question without the path, when that was asked.
    pub without_path: Option<Verdict>,
    /// A model that did not satisfy its own condition was thrown away.
    pub bad_model: bool,
}

pub struct Solver<'a> {
    an: &'a Analysis,
    z3: Z3,
    printer: Printer,
    /// The input bytes each constraint reads.
    reads: Vec<Vec<u32>>,
}

impl<'a> Solver<'a> {
    /// `None` when Z3 cannot be run.
    pub fn new(an: &'a Analysis, z3_program: &str, timeout_ms: u64) -> Option<Solver<'a>> {
        let mut z3 = Z3::spawn(z3_program, timeout_ms)?;
        let decls: String = (0..an.input_len).map(|i| format!("(declare-const {} {})\n", smt::var_name(i), smt::sort(8))).collect();
        z3.run(&decls).ok()?;
        let reads = an.constraints.iter().map(|c| an.arena.vars(c.cond)).collect();
        Some(Solver { an, z3, printer: Printer::default(), reads })
    }

    /// The constraints before `k` that the condition depends on, directly or through others.
    fn relevant(&self, k: usize, vars: &[u32]) -> (Vec<usize>, Vec<u32>) {
        let mut set: HashSet<u32> = vars.iter().copied().collect();
        let mut taken = vec![false; k];
        loop {
            let mut changed = false;
            for i in (0..k).rev() {
                if !taken[i] && self.reads[i].iter().any(|v| set.contains(v)) {
                    taken[i] = true;
                    set.extend(self.reads[i].iter().copied());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let included = (0..k).filter(|i| taken[*i]).collect();
        let mut vars: Vec<u32> = set.into_iter().collect();
        vars.sort_unstable();
        (included, vars)
    }

    fn ask(&mut self, path: &[usize], goal: Id, vars: &[u32]) -> io::Result<(Verdict, Vec<u8>)> {
        let a = &self.an.arena;
        let mut script = String::new();
        for i in path {
            script.push_str(&self.printer.define(a, self.an.constraints[*i].cond));
        }
        script.push_str(&self.printer.define(a, goal));
        script.push_str("(push 1)\n");
        for i in path {
            script.push_str(&format!("(assert (= {} #b1))\n", smt::name(a, self.an.constraints[*i].cond)));
        }
        script.push_str(&format!("(assert (= {} #b1))\n", smt::name(a, goal)));
        self.z3.run(&script)?;
        let names: Vec<String> = vars.iter().map(|v| smt::var_name(*v)).collect();
        let r = self.z3.check(&names);
        self.z3.run("(pop 1)\n")?;
        r
    }

    /// Looks for an input, derived from `base`, that takes the other direction.
    pub fn flip(&mut self, q: Query, base: &[u8]) -> io::Result<Flip> {
        let c = &self.an.constraints[q.k];
        let alt = c.alts[q.alt];
        let mut flip = Flip { query: q, loc: c.loc, dir: alt.dir, what: c.what, input: None, optimistic: false, with_path: Verdict::Unknown, without_path: None, bad_model: false };
        let goal_vars = self.an.arena.vars(alt.cond);
        let (path, vars) = self.relevant(q.k, &goal_vars);
        let (v, model) = self.ask(&path, alt.cond, &vars)?;
        flip.with_path = v;
        let mut found = (v == Verdict::Sat).then_some((vars, model));
        if found.is_none() {
            let (v2, model2) = self.ask(&[], alt.cond, &goal_vars)?;
            flip.without_path = Some(v2);
            if v2 == Verdict::Sat {
                flip.optimistic = true;
                found = Some((goal_vars, model2));
            }
        }
        if let Some((vars, model)) = found {
            let mut input = base.to_vec();
            if input.len() < self.an.input_len as usize {
                input.resize(self.an.input_len as usize, 0);
            }
            for (v, byte) in vars.iter().zip(model) {
                input[*v as usize] = byte;
            }
            if self.an.arena.eval(alt.cond, &input) == 1 {
                flip.input = Some(input);
            } else {
                flip.bad_model = true;
            }
        }
        Ok(flip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::{Arena, BinOp, CmpOp, UnOp};
    use crate::replay::{replay, Constraint, Dir, ReplayStats};
    use crate::sites::Sites;
    use kfuzz_sym::trace::{op, ty, Event, Opd, Trace};

    const U8: u8 = ty::code(ty::UINT, 1);
    const U32: u8 = ty::code(ty::UINT, 4);
    const BOOL: u8 = ty::code(ty::BOOL, 1);

    fn z3() -> bool {
        let ok = Z3::spawn("z3", 1000).is_some();
        if !ok {
            eprintln!("z3 is not installed: skipping");
        }
        ok
    }

    fn analysis(events: Vec<Event>, sites: &str) -> Analysis {
        let mut s = Sites::default();
        s.parse(sites);
        replay(&Trace { events, truncated: false }, &s)
    }

    fn bin(opc: u8, ta: u8, a: Opd, b: Opd, d: u64) -> Event {
        Event::Bin { op: opc, ta, tb: ta, a, b, d, flag: 0 }
    }

    #[test]
    fn a_comparison_against_a_constant_is_solved_through_arithmetic() {
        if !z3() {
            return;
        }
        let k = 0xC0FF_EE42u32;
        let events = vec![
            Event::Input { addr: 0x1000, offset: 0, len: 4 },
            bin(op::MUL, U32, Opd::at(0x1000, 7, 4), Opd::konst(13, 4), 0x2000),
            bin(op::ADD, U32, Opd::at(0x2000, 91, 4), Opd::konst(7, 4), 0x2004),
            bin(op::EQ, U32, Opd::at(0x2004, 98, 4), Opd::konst(u128::from(k), 4), 0x2008),
            Event::Branch { loc: 0xA, ta: BOOL, a: Opd::at(0x2008, 0, 1) },
        ];
        let an = analysis(events, "a\tS\tf\tsrc:1\t0\t1\n");
        let qs = plan(&an, &|_, _| false, 10);
        assert_eq!(qs, [Query { k: 0, alt: 0 }]);
        let mut s = Solver::new(&an, "z3", 5000).unwrap();
        let f = s.flip(qs[0], &7u32.to_le_bytes()).unwrap();
        let input = f.input.expect("a solution exists");
        assert!(!f.optimistic && !f.bad_model);
        let x = u32::from_le_bytes(input[..4].try_into().unwrap());
        assert_eq!(x.wrapping_mul(13).wrapping_add(7), k);
    }

    #[test]
    fn an_unreachable_flip_falls_back_to_a_guess_that_ignores_the_path() {
        if !z3() {
            return;
        }
        // the run took `x < 5` and then asked whether `x > 10`: the second flip needs
        // x > 10 and x < 5, which has no solution; without the path, x = 11 will do
        let events = vec![
            Event::Input { addr: 0x100, offset: 0, len: 1 },
            bin(op::LT, U8, Opd::at(0x100, 3, 1), Opd::konst(5, 1), 0x200),
            Event::Branch { loc: 1, ta: BOOL, a: Opd::at(0x200, 1, 1) },
            bin(op::GT, U8, Opd::at(0x100, 3, 1), Opd::konst(10, 1), 0x210),
            Event::Branch { loc: 2, ta: BOOL, a: Opd::at(0x210, 0, 1) },
        ];
        let an = analysis(events, "1\tS\tf\ta\t0\t1\n2\tS\tf\tb\t0\t1\n");
        assert_eq!(an.constraints.len(), 2);
        let mut s = Solver::new(&an, "z3", 5000).unwrap();
        let f = s.flip(Query { k: 1, alt: 0 }, &[3]).unwrap();
        assert_eq!(f.with_path, Verdict::Unsat);
        assert!(f.optimistic);
        let input = f.input.unwrap();
        assert!(input[0] > 10);
        // the first decision's flip has no path before it
        let f = s.flip(Query { k: 0, alt: 0 }, &[3]).unwrap();
        assert!(!f.optimistic && f.input.unwrap()[0] >= 5);
    }

    #[test]
    fn only_constraints_that_share_input_bytes_are_in_the_query() {
        if !z3() {
            return;
        }
        // byte 0 is compared to 1 (taken), byte 1 to 2: flipping the second leaves the first out
        let events = vec![
            Event::Input { addr: 0x100, offset: 0, len: 2 },
            bin(op::EQ, U8, Opd::at(0x100, 1, 1), Opd::konst(1, 1), 0x200),
            Event::Branch { loc: 1, ta: BOOL, a: Opd::at(0x200, 1, 1) },
            bin(op::EQ, U8, Opd::at(0x101, 9, 1), Opd::konst(2, 1), 0x210),
            Event::Branch { loc: 2, ta: BOOL, a: Opd::at(0x210, 0, 1) },
        ];
        let an = analysis(events, "1\tS\tf\ta\t0\t1\n2\tS\tf\tb\t0\t1\n");
        let s = Solver::new(&an, "z3", 5000).unwrap();
        let (path, vars) = s.relevant(1, &an.arena.vars(an.constraints[1].alts[0].cond));
        assert!(path.is_empty());
        assert_eq!(vars, [1]);
        let (path, _) = s.relevant(1, &[0]);
        assert_eq!(path, [0]);
    }

    #[test]
    fn a_branchless_checksum_is_inverted_in_one_query() {
        if !z3() {
            return;
        }
        // crc = !crc32(bytes) == K, written without branches: the mask trick
        let target = 0xDEAD_BEEFu32;
        let mut events = vec![Event::Input { addr: 0x100, offset: 0, len: 4 }];
        let mut crc = 0xFFFF_FFFFu32;
        let (crc_at, tmp, mask_at) = (0x300u64, 0x400u64, 0x500u64);
        events.push(Event::Clobber { dst: crc_at, len: 4 });
        let mut cur_crc_sym = false;
        for i in 0..4u64 {
            let byte = 0u8;
            // crc ^= byte as u32
            events.push(Event::Cast { kind: kfuzz_sym::trace::cast::INT_TO_INT, ta: U8, td: U32, a: Opd::at(0x100 + i, u128::from(byte), 1), d: tmp });
            events.push(bin(op::XOR, U32, Opd::at(crc_at, u128::from(crc), 4), Opd::at(tmp, u128::from(byte), 4), crc_at));
            crc ^= u32::from(byte);
            cur_crc_sym = true;
            for _ in 0..8 {
                // mask = 0 - (crc & 1); crc = (crc >> 1) ^ (0xEDB88320 & mask)
                events.push(bin(op::AND, U32, Opd::at(crc_at, u128::from(crc), 4), Opd::konst(1, 4), tmp));
                events.push(bin(op::SUB, U32, Opd::konst(0, 4), Opd::at(tmp, u128::from(crc & 1), 4), mask_at));
                let mask = 0u32.wrapping_sub(crc & 1);
                events.push(bin(op::AND, U32, Opd::konst(0xEDB8_8320, 4), Opd::at(mask_at, u128::from(mask), 4), tmp));
                events.push(Event::Bin { op: op::SHR, ta: U32, tb: U32, a: Opd::at(crc_at, u128::from(crc), 4), b: Opd::konst(1, 4), d: crc_at, flag: 0 });
                events.push(bin(op::XOR, U32, Opd::at(crc_at, u128::from(crc >> 1), 4), Opd::at(tmp, u128::from(0xEDB8_8320 & mask), 4), crc_at));
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        assert!(cur_crc_sym);
        events.push(Event::Un { op: kfuzz_sym::trace::un::NOT, ta: U32, a: Opd::at(crc_at, u128::from(crc), 4), d: crc_at });
        events.push(bin(op::EQ, U32, Opd::at(crc_at, u128::from(!crc), 4), Opd::konst(u128::from(target), 4), tmp));
        events.push(Event::Branch { loc: 9, ta: BOOL, a: Opd::at(tmp, 0, 1) });
        let an = analysis(events, "9\tS\tf\tcrc\t0\t1\n");
        assert_eq!(an.constraints.len(), 1);
        let mut s = Solver::new(&an, "z3", 20_000).unwrap();
        let f = s.flip(Query { k: 0, alt: 0 }, &[0, 0, 0, 0]).unwrap();
        let input = f.input.expect("CRC32 of 4 bytes is invertible");
        // check against an independent CRC32
        let mut c = 0xFFFF_FFFFu32;
        for b in &input[..4] {
            c ^= u32::from(*b);
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        assert_eq!(!c, target);
    }

    #[test]
    fn plan_skips_covered_directions_and_limits_repeats_per_site() {
        let mut arena = Arena::new();
        let x = arena.var(0);
        let c5 = arena.konst(8, 5);
        let lt = arena.cmp(CmpOp::Ult, x, c5);
        let ge = arena.un(UnOp::Not, lt);
        let _ = BinOp::Add;
        let mk = |loc: u64| Constraint { loc, what: What::Branch, cond: lt, taken: Dir::Value(1), alts: vec![crate::replay::Alt { dir: Dir::Value(0), cond: ge }] };
        let an = Analysis {
            arena,
            constraints: vec![mk(1), mk(1), mk(1), mk(2)],
            visited: vec![],
            input_len: 1,
            truncated: false,
            stats: ReplayStats::default(),
        };
        let all = plan(&an, &|_, _| false, 100);
        // deepest first; site 1 is asked at most PER_SITE times
        assert_eq!(all, [Query { k: 3, alt: 0 }, Query { k: 2, alt: 0 }, Query { k: 1, alt: 0 }]);
        let skip1 = plan(&an, &|loc, dir| loc == 1 && dir == Dir::Value(0), 100);
        assert_eq!(skip1, [Query { k: 3, alt: 0 }]);
        assert_eq!(plan(&an, &|_, _| false, 2).len(), 2);
    }
}
