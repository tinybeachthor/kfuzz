//! The float comparisons of a traced run, with their operands, for the gradient stage:
//! the fast build's comparison hooks see only integers, the MIR sees every comparison.
//! Each is the comparison a `switchInt` decided on, keyed by that branch's site and how
//! many times the site ran before, with both operands mapped to integers that order the
//! same way as the floats (see [`ordered`]), so that "how far from equal" is a distance
//! the solver can descend. A value computed by something the replay cannot follow
//! (`sqrt`, a `libm` call) is still here: only its concrete value is needed.

use std::collections::HashMap;

use kfuzz_sym::trace::{op, ty, Event, Opd, Trace};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatCmp {
    /// The branch site that decided on it, and which execution of that site.
    pub loc: u64,
    pub hit: u32,
    /// 4 or 8.
    pub bytes: u8,
    /// The operands, through [`ordered`].
    pub a: u64,
    pub b: u64,
}

/// A float's bits as an unsigned integer that orders the same way: `x < y` exactly when
/// `ordered(x) < ordered(y)`, for every pair that is not NaN (and -0 just below +0).
/// The distance between two of them counts the floats in between.
pub fn ordered(bits: u64, bytes: u8) -> u64 {
    let width = u32::from(bytes.clamp(1, 8)) * 8;
    let mask = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
    let sign = 1u64 << (width - 1);
    let bits = bits & mask;
    if bits & sign != 0 {
        !bits & mask
    } else {
        bits | sign
    }
}

/// The float comparisons `trace` branched on, in the order they ran. A comparison's
/// result is followed as the replay follows values: through copies, `!`, arguments
/// into the parameters of an instrumented callee, and its return value back out (a
/// contract's `ensures(|r| !*r)` branches on a `!` of a returned comparison, in another
/// function).
pub fn float_compares(trace: &Trace) -> Vec<FloatCmp> {
    type Result = (u8, Opd, Opd);
    // where the result of a float comparison is now, and its operands
    let mut results: HashMap<u64, Result> = HashMap::new();
    // per call being made: its arguments' comparisons, and whether its callee was entered
    let mut pending: Vec<(Vec<Option<Result>>, bool)> = Vec::new();
    let mut binding: Option<(Vec<Option<Result>>, usize)> = None;
    let mut last_ret: Option<Result> = None;
    let mut hits: HashMap<u64, u32> = HashMap::new();
    let mut out = Vec::new();
    let put = |results: &mut HashMap<u64, Result>, at: u64, r: Option<Result>| match r {
        Some(r) => {
            results.insert(at, r);
        }
        None => {
            results.remove(&at);
        }
    };
    for e in &trace.events {
        match e {
            Event::Bin { op, ta, a, b, d, .. } if (op::EQ..=op::GE).contains(op) && ty::kind(*ta) == ty::FLOAT => {
                results.insert(*d, (ty::bytes(*ta) as u8, *a, *b));
            }
            Event::Un { op: kfuzz_sym::trace::un::NOT, a, d, .. } if !a.konst => {
                let r = results.get(&a.addr).copied();
                put(&mut results, *d, r);
            }
            Event::Bin { d, .. } | Event::Un { d, .. } | Event::Cast { d, .. } => {
                results.remove(d);
            }
            Event::Copy { src, dst, .. } => {
                let r = results.get(src).copied();
                put(&mut results, *dst, r);
            }
            Event::Clobber { dst, .. } => {
                results.remove(dst);
            }
            Event::CallBegin { .. } => pending.push((Vec::new(), false)),
            Event::CallArg { addr, konst, .. } => {
                let r = if *konst { None } else { results.get(addr).copied() };
                if let Some(p) = pending.last_mut() {
                    p.0.push(r);
                }
            }
            Event::FnEntry { nparams, .. } => {
                binding = None;
                if let Some(p) = pending.last_mut() {
                    if !p.1 && p.0.len() == *nparams as usize {
                        p.1 = true;
                        binding = Some((std::mem::take(&mut p.0), 0));
                    }
                }
            }
            Event::Param { addr, .. } => {
                let r = binding.as_mut().and_then(|(args, i)| {
                    *i += 1;
                    args.get(*i - 1).copied().flatten()
                });
                put(&mut results, *addr, r);
            }
            Event::FnExit { addr, .. } => last_ret = results.get(addr).copied(),
            Event::CallEnd { dst, .. } => {
                let entered = pending.pop().is_some_and(|p| p.1);
                let r = if entered { last_ret.take() } else { None };
                put(&mut results, *dst, r);
                binding = None;
            }
            Event::Branch { loc, a, .. } if !a.konst => {
                if let Some(&(bytes, x, y)) = results.get(&a.addr) {
                    let h = hits.entry(*loc).or_insert(0);
                    out.push(FloatCmp { loc: *loc, hit: *h, bytes, a: ordered(x.val as u64, bytes), b: ordered(y.val as u64, bytes) });
                    *h += 1;
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_bits_sort_like_the_floats() {
        let xs = [f64::NEG_INFINITY, -1e300, -2.5, -1.0, -f64::MIN_POSITIVE, -0.0, 0.0, f64::MIN_POSITIVE, 1.0, 1.0 + f64::EPSILON, 2.5, 1e300, f64::INFINITY];
        let keys: Vec<u64> = xs.iter().map(|x| ordered(x.to_bits(), 8)).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:x?}");
        // neighbouring floats are neighbouring integers
        assert_eq!(ordered((1.0 + f64::EPSILON).to_bits(), 8) - ordered(1.0f64.to_bits(), 8), 1);
        let ys = [-3.5f32, -0.0, 0.0, 1.0, 7.25];
        let keys: Vec<u64> = ys.iter().map(|y| ordered(u64::from(y.to_bits()), 4)).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:x?}");
        assert!(keys.iter().all(|k| *k <= u64::from(u32::MAX)));
    }

    #[test]
    fn a_branch_on_a_float_comparison_gives_its_operands() {
        let f64t = ty::code(ty::FLOAT, 8);
        let x = Opd::at(0x100, 3.0f64.to_bits() as u128, 8);
        let k = Opd::konst(4.5f64.to_bits() as u128, 8);
        let ints = Opd::at(0x108, 7, 4);
        let trace = Trace {
            events: vec![
                // an integer comparison: not ours
                Event::Bin { op: op::EQ, ta: ty::code(ty::UINT, 4), tb: ty::code(ty::UINT, 4), a: ints, b: Opd::konst(9, 4), d: 0x200, flag: 0 },
                Event::Branch { loc: 1, ta: ty::code(ty::BOOL, 1), a: Opd::at(0x200, 0, 1) },
                // x == 4.5, stored at 0x300, copied to 0x308, branched on twice
                Event::Bin { op: op::EQ, ta: f64t, tb: f64t, a: x, b: k, d: 0x300, flag: 0 },
                Event::Copy { src: 0x300, dst: 0x308, len: 1 },
                Event::Branch { loc: 2, ta: ty::code(ty::BOOL, 1), a: Opd::at(0x308, 0, 1) },
                Event::Branch { loc: 2, ta: ty::code(ty::BOOL, 1), a: Opd::at(0x300, 0, 1) },
                // overwritten by something else: no longer the comparison
                Event::Clobber { dst: 0x300, len: 1 },
                Event::Branch { loc: 3, ta: ty::code(ty::BOOL, 1), a: Opd::at(0x300, 0, 1) },
            ],
            truncated: false,
        };
        let got = float_compares(&trace);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].loc, got[0].hit, got[1].hit, got[0].bytes), (2, 0, 1, 8));
        assert_eq!((got[0].a, got[0].b), (ordered(3.0f64.to_bits(), 8), ordered(4.5f64.to_bits(), 8)));
    }

    /// `fn f(x) -> bool { x == 4.5 }` and `check(&f(x), |r| !*r)`: the comparison is
    /// returned, passed by reference, negated in a closure that returns it, and branched
    /// on after that call.
    #[test]
    fn a_comparison_is_followed_through_calls_and_a_negation() {
        let f64t = ty::code(ty::FLOAT, 8);
        let boolt = ty::code(ty::BOOL, 1);
        let x = Opd::at(0x100, 3.0f64.to_bits() as u128, 8);
        let k = Opd::konst(4.5f64.to_bits() as u128, 8);
        let trace = Trace {
            events: vec![
                Event::CallBegin { callee: 7, nargs: 1 },
                Event::CallArg { addr: 0x100, len: 8, konst: false },
                Event::FnEntry { f: 7, nparams: 1 },
                Event::Param { addr: 0x500, len: 8 },
                Event::Bin { op: op::EQ, ta: f64t, tb: f64t, a: x, b: k, d: 0x508, flag: 0 },
                Event::FnExit { addr: 0x508, len: 1 },
                Event::CallEnd { dst: 0x200, len: 1 },
                // the closure, given `&ret` (a pointer: its argument is not the bool)
                Event::CallBegin { callee: 8, nargs: 1 },
                Event::CallArg { addr: 0x300, len: 8, konst: false },
                Event::FnEntry { f: 8, nparams: 1 },
                Event::Param { addr: 0x600, len: 8 },
                Event::Un { op: kfuzz_sym::trace::un::NOT, ta: boolt, a: Opd::at(0x200, 0, 1), d: 0x608 },
                Event::FnExit { addr: 0x608, len: 1 },
                Event::CallEnd { dst: 0x210, len: 1 },
                Event::Branch { loc: 9, ta: boolt, a: Opd::at(0x210, 1, 1) },
                // an uninstrumented call returns something else to the same place
                Event::CallBegin { callee: 0, nargs: 0 },
                Event::CallEnd { dst: 0x210, len: 1 },
                Event::Branch { loc: 10, ta: boolt, a: Opd::at(0x210, 1, 1) },
            ],
            truncated: false,
        };
        let got = float_compares(&trace);
        assert_eq!(got.iter().map(|c| c.loc).collect::<Vec<_>>(), [9]);
        assert_eq!((got[0].a, got[0].b), (ordered(3.0f64.to_bits(), 8), ordered(4.5f64.to_bits(), 8)));
    }
}
