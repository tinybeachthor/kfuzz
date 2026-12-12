//! Which input bytes move a comparison's operands, and how (Section 3.1, step 2).
//!
//! Each byte is perturbed a few ways, the program re-run, and the operand pair at the
//! target compared with the original. The perturbations are chosen so that the same
//! data classifies the landscape afterwards (Section 4.1): arithmetic steps of
//! +1, +2, +4, +8 (towards the other end if the byte is near 255) show linearity and
//! sign consistency, single-bit flips show avalanche.

use super::{Cmp, Key, Meter, Probe};

/// Only this many leading bytes are probed (harness inputs are small, fixed layouts).
pub const MAX_BYTES: usize = 64;

pub const STEPS: [u8; 4] = [1, 2, 4, 8];
pub const BITS: [u8; 3] = [0, 3, 7];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The byte moved by this signed amount.
    Step(i16),
    /// This bit of the byte was flipped, which moved the byte by `delta`.
    Bit { bit: u8, delta: i16 },
}

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub pos: usize,
    pub kind: Kind,
    /// The operand pair after the perturbation; `None` if the program no longer reached
    /// the target along the same path.
    pub cmp: Option<Cmp>,
}

#[derive(Clone, Debug, Default)]
pub struct Influence {
    /// Positions where at least one perturbation changed the operands.
    pub bytes: Vec<usize>,
    pub samples: Vec<Sample>,
    /// Some perturbation made the program leave the path to the target.
    pub path_changed: bool,
}

impl Sample {
    /// By how much the byte moved.
    pub fn delta(&self) -> i16 {
        match self.kind {
            Kind::Step(d) | Kind::Bit { delta: d, .. } => d,
        }
    }
}

impl Influence {
    pub fn of(&self, pos: usize) -> impl Iterator<Item = &Sample> {
        self.samples.iter().filter(move |s| s.pos == pos)
    }
}

/// The byte value after a step of `step` that stays inside 0..=255.
pub fn stepped(x: u8, step: u8) -> (u8, i16) {
    if u16::from(x) + u16::from(step) <= 255 {
        (x + step, i16::from(step))
    } else {
        (x - step, -i16::from(step))
    }
}

pub fn probe<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], key: Key, base: &Cmp, path: &[Key]) -> Influence {
    let mut out = Influence::default();
    let mut buf = input.to_vec();
    for pos in 0..input.len().min(MAX_BYTES) {
        let x = input[pos];
        let mut perturbations: Vec<(Kind, u8)> = STEPS
            .iter()
            .map(|&s| {
                let (y, d) = stepped(x, s);
                (Kind::Step(d), y)
            })
            .collect();
        perturbations.extend(BITS.iter().map(|&b| (Kind::Bit { bit: b, delta: i16::from(x ^ (1 << b)) - i16::from(x) }, x ^ (1 << b))));

        let mut moved = false;
        for (kind, y) in perturbations {
            buf[pos] = y;
            let Some(exec) = meter.run(&buf) else {
                return out; // out of budget: report what we have
            };
            let cmp = exec.get(key).copied().filter(|_| exec.path_to(key).is_some_and(|p| p == path));
            if cmp.is_none() {
                out.path_changed = true;
            }
            if cmp.is_some_and(|c| c.a != base.a || c.b != base.b) {
                moved = true;
            }
            out.samples.push(Sample { pos, kind, cmp });
        }
        buf[pos] = x;
        if moved {
            out.bytes.push(pos);
        }
    }
    out
}
