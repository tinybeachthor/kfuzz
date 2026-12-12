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
//!    (concolic execution is the next tool).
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
    /// The operands avalanche: no gradient to follow. Concolic territory.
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

/// Zero bytes appended to an input whose own bytes do not move the target.
pub const PAD: usize = 8;

/// Tries to make the comparison `key` equal, starting from `input`, within
/// `max_execs` executions of the program.
///
/// When no byte of the input moves the target's operands, or its last byte does, the
/// input is tried once more with [`PAD`] zero bytes appended, if the program does the
/// same with them: kfuzz's decoder reads zeros past the end, so a short input can reach
/// a comparison on a field it has no bytes for, or only some of them, and only bytes
/// that exist can be changed.
pub fn solve_target<P: Probe>(probe: &mut P, input: &[u8], key: Key, max_execs: usize) -> Outcome {
    solve(probe, input, key, max_execs, false)
}

/// [`solve_target`] for operands that are an order rather than numbers computed by
/// arithmetic (floats mapped through `kfuzz_concolic::floats::ordered`). Flipping an
/// exponent bit moves a float by orders of magnitude, so it can look hash-like or rugged
/// where it is monotone: such a target is descended all the same, on the whole budget.
pub fn solve_ordered_target<P: Probe>(probe: &mut P, input: &[u8], key: Key, max_execs: usize) -> Outcome {
    solve(probe, input, key, max_execs, true)
}

fn solve<P: Probe>(probe: &mut P, input: &[u8], key: Key, max_execs: usize, ordered: bool) -> Outcome {
    let mut meter = Meter::new(probe, max_execs);
    let off = |meter: &Meter<'_, P>, reason, landscape| Outcome::HandedOff { reason, landscape, execs: meter.used, progress: (0, 0) };

    let Some(base) = meter.run(input) else { return off(&meter, Reason::Budget, None) };
    let Some(&base_cmp) = base.get(key) else { return off(&meter, Reason::TargetGone, None) };
    if base_cmp.equal() {
        return off(&meter, Reason::AlreadyEqual, None);
    }
    let path = base.path_to(key).unwrap_or_default();

    let mut inf = influence::probe(&mut meter, input, key, &base_cmp, &path);
    let mut padded = Vec::new();
    let cut_off = inf.bytes.contains(&input.len().wrapping_sub(1)) && (ordered || !matches!(classify::classify(&inf, &base_cmp), Landscape::HashLike));
    if inf.bytes.is_empty() || cut_off {
        let longer = [input, &[0; PAD]].concat();
        let same = meter.run(&longer).is_some_and(|e| e.get(key) == Some(&base_cmp) && e.path_to(key).as_deref() == Some(&path[..]));
        if same {
            let more = influence::probe(&mut meter, &longer, key, &base_cmp, &path);
            if more.bytes.len() > inf.bytes.len() {
                (inf, padded) = (more, longer);
            }
        }
        if inf.bytes.is_empty() {
            let reason = if inf.path_changed { Reason::TargetGone } else { Reason::NoInfluence };
            return off(&meter, reason, None);
        }
    }
    let input = if padded.is_empty() { input } else { &padded[..] };
    let landscape = classify::classify(&inf, &base_cmp);

    let target = descend::Target { key, path: &path, bytes: &inf.bytes };
    let solved = |meter: &Meter<'_, P>, input: Vec<u8>, how| Outcome::Solved { input, how, execs: meter.used };
    match &landscape {
        Landscape::HashLike | Landscape::Rugged if ordered => finish(&mut meter, input, &target, descend::Metric::Distance, usize::MAX, landscape),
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

/// Descents started again from where one got stuck, at most.
const RESTARTS: usize = 3;

/// Descends; when that gets closer but stops, probes again which bytes move the
/// operands where it stopped and, if there are new ones, descends from there. The
/// bytes that matter can change on the way: at a NaN only the sign bit moves the
/// operand, at a finite value every byte of the float does. `cap` is for all of it.
fn finish<P: Probe>(meter: &mut Meter<'_, P>, input: &[u8], target: &descend::Target<'_>, metric: descend::Metric, cap: usize, landscape: Landscape) -> Outcome {
    let started = meter.used;
    let (mut input, mut bytes) = (input.to_vec(), target.bytes.to_vec());
    let mut first = None;
    for round in 0..=RESTARTS {
        let t = descend::Target { key: target.key, path: target.path, bytes: &bytes };
        match descend::descend(meter, &input, &t, metric, cap.saturating_sub(meter.used - started)) {
            descend::Result::Solved(hit) => return Outcome::Solved { input: hit.input, how: if hit.coverage { How::Coverage } else { How::Descent }, execs: meter.used },
            descend::Result::Stuck { reason, start, best, at } => {
                let start = *first.get_or_insert(start);
                if reason == Reason::LocalMinimum && best < start && round < RESTARTS {
                    let here = meter.run(&at).and_then(|e| e.get(target.key).copied());
                    if let Some(here) = here {
                        let inf = influence::probe(meter, &at, target.key, &here, target.path);
                        if inf.bytes.iter().any(|b| !bytes.contains(b)) {
                            (input, bytes) = (at, inf.bytes);
                            continue;
                        }
                    }
                }
                return Outcome::HandedOff { reason, landscape: Some(landscape), execs: meter.used, progress: (start, best) };
            }
        }
    }
    unreachable!("the last round returns")
}

#[cfg(test)]
pub(crate) mod testutil;
#[cfg(test)]
mod tests;
