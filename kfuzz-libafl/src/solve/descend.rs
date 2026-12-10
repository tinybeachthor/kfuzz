//! Solving a classified comparison: a one-step linear solve, or coordinate descent
//! (Section 3.1, step 4). Everything is verified by running the program: a model is
//! only ever a way to pick the next input to try.

use super::{Cmp, Exec, Key, Meter, Probe, Reason};

/// The comparison to solve and what we know about it.
pub struct Target<'a> {
    pub key: Key,
    /// The path to the comparison in the unperturbed run. A step that leaves it counts
    /// as infinitely bad: the comparison would no longer be reached the same way.
    pub path: &'a [Key],
    /// Input bytes that move the operands.
    pub bytes: &'a [usize],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    /// Circular difference of the operands: for smooth, arithmetic relationships.
    Distance,
    /// Number of differing bits, descended by flipping input bits: for `x ^ K == C`.
    Hamming,
}

#[derive(Debug)]
pub struct Hit {
    pub input: Vec<u8>,
    /// Success came from new coverage rather than from the operands becoming equal.
    pub coverage: bool,
}

#[derive(Debug)]
pub enum Result {
    Solved(Hit),
    /// Gave up: why, the distance at the start and the closest it got, and the input
    /// that got there.
    Stuck { reason: Reason, start: u64, best: u64, at: Vec<u8> },
}

enum Eval {
    Solved(bool),
    Loss(u64),
    /// The program no longer reaches the comparison the same way.
    Gone,
}

fn evaluate(exec: &Exec, target: &Target<'_>, metric: Metric) -> Eval {
    if exec.path_to(target.key).as_deref() != Some(target.path) {
        return Eval::Gone;
    }
    let cmp: &Cmp = exec.get(target.key).expect("path_to found it");
    if cmp.equal() {
        return Eval::Solved(false);
    }
    if exec.new_coverage {
        return Eval::Solved(true);
    }
    Eval::Loss(match metric {
        Metric::Distance => cmp.distance(),
        Metric::Hamming => u64::from(cmp.hamming()),
    })
}

/// `Err(())` when the budget is gone.
fn eval<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], target: &Target<'_>, metric: Metric) -> std::result::Result<Eval, ()> {
    let exec = meter.run(input).ok_or(())?;
    Ok(evaluate(&exec, target, metric))
}

/// Inverse of an odd number modulo 256.
fn inverse_mod_256(u: u8) -> u8 {
    let mut inv = u;
    for _ in 0..4 {
        inv = inv.wrapping_mul(2u8.wrapping_sub(u.wrapping_mul(inv)));
    }
    inv
}

/// One step from the fitted model `diff(x) = diff(x0) + sum k_i (x_i - x0_i)` (mod
/// 2^width): choose new byte values so the sum is zero, lowest powers of two first.
/// Handles multi-byte little-endian fields and odd multipliers alike.
pub fn linear_solve<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], target: &Target<'_>, base: &Cmp, coeffs: &[(usize, u64)]) -> Option<Hit> {
    let m = base.mask();
    let mut terms: Vec<(usize, u64)> = coeffs.iter().copied().filter(|&(_, k)| k != 0).collect();
    terms.sort_by_key(|&(_, k)| k.trailing_zeros());

    // Need sum k_i * y_i == sum k_i * x_i - diff0 (mod 2^width).
    let mut residual = terms.iter().fold(0u64, |acc, &(pos, k)| acc.wrapping_add(k.wrapping_mul(u64::from(input[pos])))).wrapping_sub(base.diff()) & m;
    let mut out = input.to_vec();
    for &(pos, k) in &terms {
        let e = k.trailing_zeros();
        if e >= base.bits() || residual & ((1u64 << e) - 1) != 0 {
            return None; // the equation has no solution in whole bytes
        }
        let u = (k >> e) as u8; // odd
        let y = ((residual >> e) as u8).wrapping_mul(inverse_mod_256(u));
        out[pos] = y;
        residual = residual.wrapping_sub(k.wrapping_mul(u64::from(y))) & m;
    }
    if residual != 0 || out == input {
        return None;
    }
    match eval(meter, &out, target, Metric::Distance) {
        Ok(Eval::Solved(coverage)) => Some(Hit { input: out, coverage }),
        _ => None,
    }
}

/// Coordinate descent over the influencing bytes. `cap` bounds the executions spent
/// here; the search also ends at the first round in which nothing got closer.
pub fn descend<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], target: &Target<'_>, metric: Metric, cap: usize) -> Result {
    let started = meter.used;
    let out_of_budget = |meter: &Meter<'_, P>| meter.left() == 0 || meter.used - started >= cap;
    let mut cur = input.to_vec();
    let mut cur_loss = match eval(meter, &cur, target, metric) {
        Ok(Eval::Loss(l)) => l,
        Ok(Eval::Solved(c)) => return Result::Solved(Hit { input: cur, coverage: c }),
        Ok(Eval::Gone) => return Result::Stuck { reason: Reason::TargetGone, start: 0, best: 0, at: cur },
        Err(()) => return Result::Stuck { reason: Reason::Budget, start: 0, best: 0, at: cur },
    };
    let start = cur_loss;

    loop {
        let mut improved = false;
        for &pos in target.bytes {
            if out_of_budget(meter) {
                return Result::Stuck { reason: Reason::Budget, start, best: cur_loss, at: cur };
            }
            let step = match metric {
                Metric::Distance => arithmetic_search(meter, &mut cur, (pos, 1), cur_loss, target, metric, &out_of_budget),
                Metric::Hamming => bit_search(meter, &mut cur, pos, cur_loss, target, metric, &out_of_budget),
            };
            match step {
                Step::Solved(c) => return Result::Solved(Hit { input: cur, coverage: c }),
                Step::Better(l) => {
                    cur_loss = l;
                    improved = true;
                }
                Step::Same => {}
                Step::Budget => return Result::Stuck { reason: Reason::Budget, start, best: cur_loss, at: cur },
            }
        }
        // a field of several bytes, stepped as one little-endian integer: a step that
        // carries (0x2FFF -> 0x3000) changes every byte at once
        if !improved && metric == Metric::Distance {
            for field in fields(target.bytes) {
                match arithmetic_search(meter, &mut cur, field, cur_loss, target, metric, &out_of_budget) {
                    Step::Solved(c) => return Result::Solved(Hit { input: cur, coverage: c }),
                    Step::Better(l) => {
                        cur_loss = l;
                        improved = true;
                    }
                    Step::Same => {}
                    Step::Budget => return Result::Stuck { reason: Reason::Budget, start, best: cur_loss, at: cur },
                }
            }
        }
        if !improved {
            return Result::Stuck { reason: Reason::LocalMinimum, start, best: cur_loss, at: cur };
        }
    }
}

/// The runs of 2 to 8 adjacent positions among `bytes`, as (start, length); a longer run
/// is cut into 8-byte pieces from its start.
fn fields(bytes: &[usize]) -> Vec<(usize, usize)> {
    let mut sorted = bytes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let mut j = i + 1;
        while j < sorted.len() && sorted[j] == sorted[j - 1] + 1 && j - i < 8 {
            j += 1;
        }
        if j - i >= 2 {
            out.push((sorted[i], j - i));
        }
        i = j;
    }
    out
}

fn read_le(cur: &[u8], (pos, len): (usize, usize)) -> i128 {
    (0..len).map(|i| i128::from(cur[pos + i]) << (8 * i)).sum()
}

fn write_le(cur: &mut [u8], (pos, len): (usize, usize), v: i128) {
    for i in 0..len {
        cur[pos + i] = (v >> (8 * i)) as u8;
    }
}

enum Step {
    Solved(bool),
    Better(u64),
    Same,
    Budget,
}

/// Moves `field` (a byte, or a little-endian integer of `len` bytes at `pos`) up or
/// down, doubling the step while the loss keeps falling, then
/// bisecting back from the first step that overshot (Angora-style). A step that leaves
/// the loss as it was, before any improvement, doubles too: the byte may be on flat
/// ground (a run of NaNs, a function that maps neighbouring inputs to one value).
fn arithmetic_search<P: Probe>(meter: &mut Meter<'_, P>, cur: &mut [u8], field: (usize, usize), cur_loss: u64, target: &Target<'_>, metric: Metric, out_of_budget: &dyn Fn(&Meter<'_, P>) -> bool) -> Step {
    let x = read_le(cur, field);
    let max = (1i128 << (8 * field.1)) - 1;
    for dir in [1i128, -1] {
        let mut best: Option<(i128, u64)> = None;
        let mut bad = None; // first position that was no better
        let mut step = 1;
        loop {
            let y = (x + dir * step).clamp(0, max);
            if y == x || best.is_some_and(|(b, _)| b == y) {
                break;
            }
            if out_of_budget(meter) {
                return Step::Budget;
            }
            write_le(cur, field, y);
            match eval(meter, cur, target, metric) {
                Err(()) => {
                    write_le(cur, field, x);
                    return Step::Budget;
                }
                Ok(Eval::Solved(c)) => return Step::Solved(c),
                Ok(Eval::Loss(l)) if l < best.map_or(cur_loss, |(_, bl)| bl) => {
                    best = Some((y, l));
                    if y == 0 || y == max {
                        break;
                    }
                    step *= 2;
                }
                Ok(Eval::Loss(l)) if best.is_none() && l == cur_loss => {
                    if y == 0 || y == max {
                        break;
                    }
                    step *= 2;
                }
                Ok(_) => {
                    bad = Some(y);
                    break;
                }
            }
        }
        if let (Some((mut lo, mut lo_loss)), Some(mut hi)) = (best, bad) {
            while (hi - lo).abs() > 1 {
                let mid = (lo + hi) / 2;
                if out_of_budget(meter) {
                    write_le(cur, field, lo);
                    return Step::Better(lo_loss);
                }
                write_le(cur, field, mid);
                match eval(meter, cur, target, metric) {
                    Err(()) => {
                        write_le(cur, field, lo);
                        return Step::Better(lo_loss);
                    }
                    Ok(Eval::Solved(c)) => return Step::Solved(c),
                    Ok(Eval::Loss(l)) if l < lo_loss => {
                        lo = mid;
                        lo_loss = l;
                    }
                    Ok(_) => hi = mid,
                }
            }
            best = Some((lo, lo_loss));
        }
        if let Some((y, l)) = best {
            write_le(cur, field, y);
            return Step::Better(l);
        }
        write_le(cur, field, x);
    }
    Step::Same
}

/// Flips the bits of byte `pos` one at a time, keeping each flip that lowers the loss.
fn bit_search<P: Probe>(meter: &mut Meter<'_, P>, cur: &mut [u8], pos: usize, cur_loss: u64, target: &Target<'_>, metric: Metric, out_of_budget: &dyn Fn(&Meter<'_, P>) -> bool) -> Step {
    let mut loss = cur_loss;
    let mut moved = false;
    for bit in 0..8 {
        if out_of_budget(meter) {
            return Step::Budget;
        }
        cur[pos] ^= 1 << bit;
        match eval(meter, cur, target, metric) {
            Err(()) => {
                cur[pos] ^= 1 << bit;
                return Step::Budget;
            }
            Ok(Eval::Solved(c)) => return Step::Solved(c),
            Ok(Eval::Loss(l)) if l < loss => {
                loss = l;
                moved = true;
            }
            Ok(_) => cur[pos] ^= 1 << bit, // undo
        }
    }
    if moved {
        Step::Better(loss)
    } else {
        Step::Same
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_bytes_make_fields_of_up_to_eight() {
        assert_eq!(fields(&[3, 0, 1, 2, 7, 9, 10]), [(0, 4), (9, 2)]);
        assert_eq!(fields(&(0..10).collect::<Vec<_>>()), [(0, 8), (8, 2)]);
        let mut b = [0xFF, 0xFF, 0x2F, 9];
        let v = read_le(&b, (0, 3));
        write_le(&mut b, (0, 3), v + 1);
        assert_eq!(b, [0, 0, 0x30, 9]);
    }

    #[test]
    fn the_inverse_of_every_odd_byte() {
        for u in (1u8..=255).step_by(2) {
            assert_eq!(u.wrapping_mul(inverse_mod_256(u)), 1, "u = {u}");
        }
    }
}
