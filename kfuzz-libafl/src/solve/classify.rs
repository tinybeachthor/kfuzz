//! What the landscape of a comparison looks like, decided from the influence probes
//! alone (Section 4): no fixed step budget, no wasted descent on hashes.
//!
//! In order:
//! * **Linear**: the difference `a - b` (mod 2^width) is an exact linear function of the
//!   influencing bytes. Checked per byte from the +1, +2, +4, +8 probes. Exact modular
//!   linearity includes multiplying by an odd constant, so `x * 13 + 7 == K` is Linear.
//! * **HashLike**: a single flipped input bit changes about half the operand bits,
//!   whichever bit it was (avalanche). Needs a wide operand and enough samples.
//! * **Smooth**: the arithmetic steps move the distance consistently in one direction
//!   and by more for larger steps, for at least one influencing byte.
//! * **BitSmooth**: not smooth, but flipping one input bit changes only a bit or two
//!   of the operands, so Hamming distance can be descended bit by bit (`x ^ K == C`).
//! * **Rugged**: none of the above.

use super::influence::{Influence, Kind};
use super::{mask, Cmp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Landscape {
    /// `diff(x) = diff(x0) + sum k_i * (x_i - x0_i)` (mod 2^width), with these `(pos, k)`.
    Linear { coeffs: Vec<(usize, u64)> },
    Smooth,
    BitSmooth,
    HashLike,
    Rugged,
}

/// The signed value of `v` taken modulo `2^bits`.
fn signed(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else if v >> (bits - 1) & 1 == 1 {
        (v as i64) - (1i64 << bits)
    } else {
        v as i64
    }
}

pub fn classify(inf: &Influence, base: &Cmp) -> Landscape {
    let m = base.mask();
    let bits = base.bits();

    // --- linear -------------------------------------------------------------------
    // Per byte: the +/-1 step gives the coefficient k (k * d = change of the difference),
    // and every other probe of the byte, bit flips included, must agree with k * delta.
    let mut coeffs = Vec::new();
    let mut linear = true;
    for &pos in &inf.bytes {
        let moves: Vec<(i16, u64)> = inf.of(pos).filter_map(|s| s.cmp.map(|c| (s.delta(), c.diff().wrapping_sub(base.diff()) & m))).collect();
        let Some((d1, change1)) = inf.of(pos).filter(|s| matches!(s.kind, Kind::Step(_))).filter_map(|s| s.cmp.map(|c| (s.delta(), c.diff().wrapping_sub(base.diff()) & m))).find(|&(d, _)| d.abs() == 1) else {
            linear = false;
            break;
        };
        let k = change1.wrapping_mul(d1 as i64 as u64) & m;
        if moves.len() < 2 || !moves.iter().all(|&(d, change)| k.wrapping_mul(d as i64 as u64) & m == change) {
            linear = false;
            break;
        }
        coeffs.push((pos, k));
    }
    if linear && coeffs.iter().any(|&(_, k)| k != 0) {
        return Landscape::Linear { coeffs };
    }

    // --- avalanche ----------------------------------------------------------------
    if base.width >= 2 {
        let fractions: Vec<f64> = inf
            .samples
            .iter()
            .filter(|s| matches!(s.kind, Kind::Bit { .. }) && inf.bytes.contains(&s.pos))
            .filter_map(|s| s.cmp)
            .map(|c| {
                let fa = ((c.a ^ base.a) & m).count_ones();
                let fb = ((c.b ^ base.b) & m).count_ones();
                f64::from(fa.max(fb)) / f64::from(bits)
            })
            .collect();
        if fractions.len() >= 6 {
            let mean = fractions.iter().sum::<f64>() / fractions.len() as f64;
            let min = fractions.iter().cloned().fold(f64::INFINITY, f64::min);
            if (0.3..=0.7).contains(&mean) && min >= 0.15 {
                return Landscape::HashLike;
            }
        }
    }

    // --- smooth in arithmetic steps ---------------------------------------------------
    let smooth = inf.bytes.iter().any(|&pos| {
        let steps: Vec<(i16, i64)> = inf
            .of(pos)
            .filter_map(|s| match (s.kind, s.cmp) {
                (Kind::Step(d), Some(c)) => Some((d, signed(c.diff().wrapping_sub(base.diff()) & m, bits))),
                _ => None,
            })
            .collect();
        if steps.len() < 3 {
            return false;
        }
        // Normalise to "moving the byte up": a step of -s moves the opposite way.
        let ups: Vec<i64> = steps.iter().map(|&(d, v)| if d < 0 { -v } else { v }).collect();
        let sign = ups[0].signum();
        sign != 0 && ups.iter().all(|v| v.signum() == sign) && ups.windows(2).all(|w| w[1].abs() >= w[0].abs())
    });
    if smooth {
        return Landscape::Smooth;
    }

    // --- smooth in bit flips ----------------------------------------------------------
    let bit_samples: Vec<&Cmp> = inf.samples.iter().filter(|s| matches!(s.kind, Kind::Bit { .. }) && inf.bytes.contains(&s.pos)).filter_map(|s| s.cmp.as_ref()).collect();
    if !bit_samples.is_empty() {
        let small = bit_samples.iter().filter(|c| {
            let before = ((base.a ^ base.b) & mask(base.width)).count_ones() as i32;
            let after = ((c.a ^ c.b) & mask(base.width)).count_ones() as i32;
            (after - before).abs() <= 2
        });
        if small.count() * 5 >= bit_samples.len() * 4 {
            return Landscape::BitSmooth;
        }
    }
    Landscape::Rugged
}
