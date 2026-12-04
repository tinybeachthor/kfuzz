//! Solving stuck comparisons without a solver (the doc's Sections 3 and 4).
//!
//! A *stuck* comparison is one the fuzzer keeps reaching without ever seeing its two
//! operands equal. Everything here works on what cmplog already records for each
//! execution: the operand pair of every comparison, keyed by `(site, hit index)`.
//! Nothing here knows about LibAFL: the program under test is a [`Probe`], so the
//! whole pipeline is tested against synthetic programs.
//!
//! The pipeline for one target comparison ([`solve_target`]):
//!
//! 1. **influence**: perturb each input byte a few ways and see which bytes move the
//!    operands (a cheap stand-in for taint tracking);
//! 2. **classify** the landscape from those same probes: exactly *linear* in the bytes
//!    (solved in one step), *smooth* (worth gradient descent), *bit-smooth* (smooth
//!    under Hamming distance, descend by bit flips), *hash-like* (avalanche: hand off
//!    at once) or *rugged* (try briefly);
//! 3. **solve**: linear solve, then descent, each verified by running the program;
//! 4. otherwise report why it was handed off, so the caller can send it on
//!    (`cargo kfuzz assist`, i.e. Kani, is the next tool).
//!
//! Goal of every solve: make the operands equal while the program still reaches the
//! comparison along the same path. sancov doesn't say which predicate the program
//! tests (`==`, `<`, ...), but driving the operands together crosses every boundary
//! on the way, and a step also counts as success if it brings new coverage.

pub mod budget;
pub mod classify;
pub mod descend;
pub mod influence;

use classify::Landscape;

/// A comparison site and which execution of it (loops hit the same site repeatedly).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub site: u32,
    pub hit: u16,
}

/// One logged comparison: the operand pair at `key`, `width` bytes wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cmp {
    pub key: Key,
    pub width: u8,
    pub a: u64,
    pub b: u64,
}

impl Cmp {
    pub fn mask(&self) -> u64 {
        mask(self.width)
    }
    pub fn bits(&self) -> u32 {
        u32::from(self.width) * 8
    }
    pub fn equal(&self) -> bool {
        (self.a ^ self.b) & self.mask() == 0
    }
    /// `a - b` modulo the operand width.
    pub fn diff(&self) -> u64 {
        self.a.wrapping_sub(self.b) & self.mask()
    }
    /// How far from equal, going whichever way round the modulus is shorter.
    pub fn distance(&self) -> u64 {
        let d = self.diff();
        d.min(d.wrapping_neg() & self.mask())
    }
    pub fn hamming(&self) -> u32 {
        ((self.a ^ self.b) & self.mask()).count_ones()
    }
}

pub fn mask(width: u8) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(width) * 8)) - 1
    }
}

/// What one execution showed.
#[derive(Clone, Debug, Default)]
pub struct Exec {
    /// Every comparison, in execution order (see `unordered`).
    pub cmps: Vec<Cmp>,
    pub new_coverage: bool,
    pub crashed: bool,
    /// The comparisons are not in execution order (cmplog's map keeps a count per
    /// site, not the order across sites), so the path to a comparison is unknown and
    /// only its presence can be checked.
    pub unordered: bool,
}

impl Exec {
    pub fn get(&self, key: Key) -> Option<&Cmp> {
        self.cmps.iter().find(|c| c.key == key)
    }

    /// The comparisons up to and including `key`, as keys: the path that led there.
    pub fn path_to(&self, key: Key) -> Option<Vec<Key>> {
        let i = self.cmps.iter().position(|c| c.key == key)?;
        if self.unordered {
            return Some(vec![key]);
        }
        Some(self.cmps[..=i].iter().map(|c| c.key).collect())
    }
}

/// The program under test.
pub trait Probe {
    fn run(&mut self, input: &[u8]) -> Exec;
}

/// Counts executions against a limit; every probe goes through one.
pub struct Meter<'p, P: Probe> {
    probe: &'p mut P,
    pub used: usize,
    pub limit: usize,
}

impl<'p, P: Probe> Meter<'p, P> {
    pub fn new(probe: &'p mut P, limit: usize) -> Self {
        Meter { probe, used: 0, limit }
    }
    /// `None` once the budget is spent.
    pub fn run(&mut self, input: &[u8]) -> Option<Exec> {
        if self.used >= self.limit {
            return None;
        }
        self.used += 1;
        Some(self.probe.run(input))
    }
    pub fn left(&self) -> usize {
        self.limit - self.used
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// One step from a fitted linear model.
    Linear,
    /// Gradient / bit-flip descent.
    Descent,
    /// A probe found new coverage on the way.
    Coverage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The operands avalanche: no gradient to follow. Concolic / Kani territory.
    HashLike,
    /// No input byte we can change moves the operands.
    NoInfluence,
    /// Perturbing the input stops the program from reaching the comparison.
    TargetGone,
    /// Descent reached a point where no single move gets closer.
    LocalMinimum,
    /// Out of executions.
    Budget,
    /// The operands are already equal: nothing to solve.
    AlreadyEqual,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Solved { input: Vec<u8>, how: How, execs: usize },
    /// `progress` is the distance to equal before and after (0, 0 when nothing was
    /// descended): what the bandit learns from.
    HandedOff { reason: Reason, landscape: Option<Landscape>, execs: usize, progress: (u64, u64) },
}

impl Outcome {
    pub fn execs(&self) -> usize {
        match self {
            Outcome::Solved { execs, .. } | Outcome::HandedOff { execs, .. } => *execs,
        }
    }
    pub fn solved(&self) -> bool {
        matches!(self, Outcome::Solved { .. })
    }
}

/// Tries to make the comparison `key` equal, starting from `input`, within
/// `max_execs` executions of the program.
pub fn solve_target<P: Probe>(probe: &mut P, input: &[u8], key: Key, max_execs: usize) -> Outcome {
    let mut meter = Meter::new(probe, max_execs);
    let off = |meter: &Meter<'_, P>, reason, landscape| Outcome::HandedOff { reason, landscape, execs: meter.used, progress: (0, 0) };

    let Some(base) = meter.run(input) else { return off(&meter, Reason::Budget, None) };
    let Some(&base_cmp) = base.get(key) else { return off(&meter, Reason::TargetGone, None) };
    if base_cmp.equal() {
        return off(&meter, Reason::AlreadyEqual, None);
    }
    let path = base.path_to(key).unwrap_or_default();

    let inf = influence::probe(&mut meter, input, key, &base_cmp, &path);
    if inf.bytes.is_empty() {
        let reason = if inf.path_changed { Reason::TargetGone } else { Reason::NoInfluence };
        return off(&meter, reason, None);
    }
    let landscape = classify::classify(&inf, &base_cmp);

    let target = descend::Target { key, path: &path, bytes: &inf.bytes };
    let solved = |meter: &Meter<'_, P>, input: Vec<u8>, how| Outcome::Solved { input, how, execs: meter.used };
    match &landscape {
        Landscape::HashLike => off(&meter, Reason::HashLike, Some(landscape)),
        Landscape::Linear { coeffs } => {
            if let Some(hit) = descend::linear_solve(&mut meter, input, &target, &base_cmp, coeffs) {
                return solved(&meter, hit.input, if hit.coverage { How::Coverage } else { How::Linear });
            }
            finish(&mut meter, input, &target, descend::Metric::Distance, usize::MAX, landscape)
        }
        Landscape::Smooth => finish(&mut meter, input, &target, descend::Metric::Distance, usize::MAX, landscape),
        Landscape::BitSmooth => finish(&mut meter, input, &target, descend::Metric::Hamming, usize::MAX, landscape),
        // Not promising: spend a quarter of what is left, not all of it.
        Landscape::Rugged => {
            let cap = meter.left() / 4;
            finish(&mut meter, input, &target, descend::Metric::Distance, cap, landscape)
        }
    }
}

fn finish<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], target: &descend::Target<'_>, metric: descend::Metric, cap: usize, landscape: Landscape) -> Outcome {
    match descend::descend(meter, input, target, metric, cap) {
        descend::Result::Solved(hit) => Outcome::Solved { input: hit.input, how: if hit.coverage { How::Coverage } else { How::Descent }, execs: meter.used },
        descend::Result::Stuck { reason, start, best } => Outcome::HandedOff { reason, landscape: Some(landscape), execs: meter.used, progress: (start, best) },
    }
}

#[cfg(test)]
pub(crate) mod testutil;
#[cfg(test)]
mod tests;
