//! The stage that applies [`crate::solve`] inside LibAFL.
//!
//! For each corpus entry: run it with cmplog on to see which comparisons it reaches,
//! note which have been seen equal (not stuck) and which never have, pick stuck ones
//! with the bandit (the newest first: the frontier), and run the solver on them. A
//! solved input is solved on from at once, since it reaches comparisons its parent
//! did not. Probes go through the fuzzer's own `evaluate_input`, so a probe that finds
//! new coverage lands in the corpus and one that crashes becomes a solution, exactly
//! as in the main loop.
//!
//! The stage goes over the corpus in passes: once every entry has had one, the next
//! starts, trying on each entry the comparisons not yet tried on it, until none is
//! left (a comparison handed off on one input often gives way on another).
//!
//! The probes read the comparisons in execution order (see [`crate::ordered`]), so the
//! solver checks that a changed input reaches the target along the same path. With
//! `-ordered=0` they read cmplog's map instead, which keeps the operands of a site's
//! first few executions but no order across sites: the probes are then `unordered`, and
//! only the target's presence is checked. Only integer comparisons are logged (sancov
//! has no float compares).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use libafl::{
    corpus::CorpusId,
    executors::Executor,
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{BytesInput, HasTargetBytes},
    observers::cmp::{CmpMap, CmpValues},
    stages::{Restartable, Stage},
    state::{HasCorpus, HasCurrentTestcase},
    Error, HasMetadata,
};
use kfuzz_concolic::coverage::run_traced;
use kfuzz_concolic::floats::float_compares;
use libafl_bolts::Named;
use libafl_targets::{CMPLOG_ENABLED, CMPLOG_MAP_PTR};

use crate::solve::budget::Bandit;
use crate::solve::{self, Cmp, Exec, Key, Outcome, Probe};

/// Executions one target may cost.
const TARGET_EXECS: usize = 1500;
/// Targets attempted per corpus entry and pass (solves that lead on are not counted).
const PER_ENTRY: usize = 2;
/// Solves one entry may lead to, each solved on from its predecessor.
const CHAIN: usize = 4;
/// Passes over the corpus at most.
const MAX_PASSES: u32 = 8;
/// Float comparisons attempted per corpus entry and pass, and what one may cost (each
/// execution is also a run of the concolic build: slower).
const FLOAT_PER_ENTRY: usize = 1;
const FLOAT_EXECS: usize = 400;
/// Entries traced for float comparisons before the stage stops looking, if none had any.
const FLOAT_LOOKS: u32 = 16;
/// How long one traced run may take.
const TRACE_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Attempts at a target (on different inputs) before it is retired.
const MAX_PULLS: u32 = 4;
/// How many solve results are printed as they happen.
const VERBOSE_FIRST: u64 = 25;

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub targets: u64,
    pub solved_linear: u64,
    pub solved_descent: u64,
    pub solved_coverage: u64,
    pub hash_like: u64,
    pub no_influence: u64,
    pub target_gone: u64,
    pub local_minimum: u64,
    pub out_of_budget: u64,
    pub execs: u64,
    /// Of `targets`, the float comparisons (through the concolic build), and those solved.
    pub float_targets: u64,
    pub float_solved: u64,
}

static STATS: Mutex<Stats> = Mutex::new(Stats {
    targets: 0,
    solved_linear: 0,
    solved_descent: 0,
    solved_coverage: 0,
    hash_like: 0,
    no_influence: 0,
    target_gone: 0,
    local_minimum: 0,
    out_of_budget: 0,
    execs: 0,
    float_targets: 0,
    float_solved: 0,
});

pub fn stats() -> Stats {
    STATS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl Stats {
    pub fn record(&mut self, o: &Outcome) {
        use solve::{How, Reason};
        self.targets += 1;
        self.execs += o.execs() as u64;
        match o {
            Outcome::Solved { how: How::Linear, .. } => self.solved_linear += 1,
            Outcome::Solved { how: How::Descent, .. } => self.solved_descent += 1,
            Outcome::Solved { how: How::Coverage, .. } => self.solved_coverage += 1,
            Outcome::HandedOff { reason, .. } => match reason {
                Reason::HashLike => self.hash_like += 1,
                Reason::NoInfluence | Reason::AlreadyEqual => self.no_influence += 1,
                Reason::TargetGone => self.target_gone += 1,
                Reason::LocalMinimum => self.local_minimum += 1,
                Reason::Budget => self.out_of_budget += 1,
            },
        }
    }

    pub fn solved(&self) -> u64 {
        self.solved_linear + self.solved_descent + self.solved_coverage
    }

    /// One line for the end of a run; `None` if the stage never had anything to do.
    pub fn summary(&self) -> Option<String> {
        if self.targets == 0 {
            return None;
        }
        Some(format!(
            "gradient: {} stuck comparison(s) tried in {} execs: {} solved (linear {}, descent {}, new coverage {}); handed off {} (hash-like {}, input-independent {}, path lost {}, local minimum {}, out of budget {}){}",
            self.targets,
            self.execs,
            self.solved(),
            self.solved_linear,
            self.solved_descent,
            self.solved_coverage,
            self.targets - self.solved(),
            self.hash_like,
            self.no_influence,
            self.target_gone,
            self.local_minimum,
            self.out_of_budget,
            if self.float_targets > 0 { format!("; {} of them on floats, {} solved", self.float_targets, self.float_solved) } else { String::new() },
        ))
    }
}

/// Reads the cmplog map into the solver's terms. `unordered`: see the module docs.
fn read_cmps() -> Vec<Cmp> {
    // SAFETY: the map is only written by the target's comparison hooks, and nothing
    // runs concurrently with the stage.
    let map = unsafe { &*CMPLOG_MAP_PTR };
    let mut out = Vec::new();
    for slot in 0..map.len() {
        for hit in 0..map.usable_executions_for(slot) {
            let (width, a, b) = match map.values_of(slot, hit) {
                Some(CmpValues::U8((a, b, _))) => (1, u64::from(a), u64::from(b)),
                Some(CmpValues::U16((a, b, _))) => (2, u64::from(a), u64::from(b)),
                Some(CmpValues::U32((a, b, _))) => (4, u64::from(a), u64::from(b)),
                Some(CmpValues::U64((a, b, _))) => (8, a, b),
                _ => continue,
            };
            out.push(Cmp { key: Key { site: slot as u32, hit: hit as u16 }, width, a, b });
        }
    }
    out
}

/// A probe the stage can tell has hit an error (and should stop).
trait Failing {
    fn failed(&self) -> bool;
}

impl<E, EM, S, Z> Failing for LiveProbe<'_, E, EM, S, Z> {
    fn failed(&self) -> bool {
        self.error.is_some()
    }
}

/// Runs an input through the fuzzer (for its coverage and crashes) and on the concolic
/// build, whose trace gives the float comparisons the fast build's hooks do not see.
struct TraceProbe<'p, P> {
    live: &'p mut P,
    bin: &'p Path,
    scratch: &'p Path,
}

/// Float comparisons get keys of their own (cmplog's sites are below 2^16).
fn float_key(loc: u64, hit: u32) -> Key {
    Key { site: 0x8000_0000 | ((loc ^ (loc >> 32)) as u32 & 0x7FFF_FFFF), hit: hit.min(u32::from(u16::MAX)) as u16 }
}

impl<P: Probe> Probe for TraceProbe<'_, P> {
    fn run(&mut self, input: &[u8]) -> Exec {
        let fast = self.live.run(input);
        let cmps = run_traced(self.bin, self.scratch, input, TRACE_LIMIT)
            .map(|t| float_compares(&t.trace).into_iter().map(|f| Cmp { key: float_key(f.loc, f.hit), width: f.bytes, a: f.a, b: f.b }).collect())
            .unwrap_or_default();
        Exec { cmps, new_coverage: fast.new_coverage, crashed: fast.crashed, unordered: false }
    }
}

impl<P: Failing> Failing for TraceProbe<'_, P> {
    fn failed(&self) -> bool {
        self.live.failed()
    }
}

struct LiveProbe<'a, E, EM, S, Z> {
    fuzzer: &'a mut Z,
    executor: &'a mut E,
    state: &'a mut S,
    mgr: &'a mut EM,
    error: Option<Error>,
    ordered: bool,
}

impl<E, EM, S, Z> Probe for LiveProbe<'_, E, EM, S, Z>
where
    E: Executor<EM, BytesInput, S, Z>,
    Z: Evaluator<E, EM, BytesInput, S>,
{
    fn run(&mut self, input: &[u8]) -> Exec {
        // SAFETY: as in `read_cmps`. The hooks log only while the flag is set.
        unsafe {
            let _ = (&mut *CMPLOG_MAP_PTR).reset();
            CMPLOG_ENABLED = 1;
        }
        if self.ordered {
            crate::ordered::start();
        }
        let res = self.fuzzer.evaluate_input(self.state, self.executor, self.mgr, &BytesInput::new(input.to_vec()));
        unsafe { CMPLOG_ENABLED = 0 };
        // (a full buffer: back to the map)
        let in_order = if self.ordered { crate::ordered::stop() } else { None };
        if matches!(res, Ok((ExecuteInputResult::Corpus, _))) {
            crate::plateau::solver_added();
        }
        match res {
            Ok((kind, _)) => {
                let unordered = in_order.is_none();
                Exec {
                    cmps: in_order.unwrap_or_else(read_cmps),
                    new_coverage: matches!(kind, ExecuteInputResult::Corpus | ExecuteInputResult::Solution),
                    crashed: matches!(kind, ExecuteInputResult::Solution),
                    unordered,
                }
            }
            Err(e) => {
                self.error.get_or_insert(e);
                Exec { unordered: true, ..Exec::default() }
            }
        }
    }
}

#[derive(Debug)]
pub struct GradientStage {
    enabled: bool,
    /// Probes read the comparisons in execution order (`-ordered`).
    ordered: bool,
    bandit: Bandit,
    /// Comparisons seen equal in some run: not stuck.
    seen_equal: HashSet<Key>,
    /// Solved, or given up on for good.
    retired: HashSet<Key>,
    /// The last pass each entry had.
    done: HashMap<CorpusId, u32>,
    /// The pass under way (from 1), and how many entries have had it.
    pass: u32,
    done_this_pass: usize,
    /// What was tried on which entry: the solver would answer the same again.
    tried: HashSet<(CorpusId, Key)>,
    /// The concolic build (`KFUZZ_CONCOLIC_BIN`), whose traces show float comparisons.
    trace_bin: Option<PathBuf>,
    scratch: PathBuf,
    floats_found: bool,
    float_misses: u32,
}

impl GradientStage {
    pub fn new(enabled: bool, ordered: bool) -> Self {
        GradientStage {
            enabled,
            ordered,
            bandit: Bandit::default(),
            seen_equal: HashSet::new(),
            retired: HashSet::new(),
            done: HashMap::new(),
            pass: 1,
            done_this_pass: 0,
            tried: HashSet::new(),
            trace_bin: std::env::var_os("KFUZZ_CONCOLIC_BIN").map(PathBuf::from).filter(|p| p.is_file()),
            scratch: std::env::temp_dir().join(format!("kfuzz-gradient-{}", std::process::id())),
            floats_found: false,
            float_misses: 0,
        }
    }

    /// Whether `id` is due in this pass; starts the next pass when every entry has had
    /// this one and something is left to try.
    fn due(&mut self, id: CorpusId, entries: usize) -> bool {
        if self.done.get(&id).is_some_and(|&p| p >= self.pass) {
            if self.done_this_pass < entries || self.pass >= MAX_PASSES || self.bandit.live() == 0 {
                return false;
            }
            self.pass += 1;
            self.done_this_pass = 0;
        }
        self.done.insert(id, self.pass);
        self.done_this_pass += 1;
        true
    }

    /// Notes what a run reached: comparisons seen equal are not stuck, the others are arms.
    fn note(&mut self, run: &Exec) {
        for c in &run.cmps {
            if c.equal() {
                self.seen_equal.insert(c.key);
            }
        }
        for c in &run.cmps {
            if !c.equal() && !self.seen_equal.contains(&c.key) && !self.retired.contains(&c.key) {
                self.bandit.add(c.key);
            }
        }
    }
}

impl Named for GradientStage {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GradientStage");
        &NAME
    }
}

impl<S: HasMetadata> Restartable<S> for GradientStage {
    fn should_restart(&mut self, _: &mut S) -> Result<bool, Error> {
        Ok(true)
    }
    fn clear_progress(&mut self, _: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for GradientStage
where
    E: Executor<EM, BytesInput, S, Z>,
    Z: Evaluator<E, EM, BytesInput, S>,
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput> + libafl::corpus::HasCurrentCorpusId + HasMetadata,
{
    fn perform(&mut self, fuzzer: &mut Z, executor: &mut E, state: &mut S, mgr: &mut EM) -> Result<(), Error> {
        // off until havoc stalls; the entry stays to be done when the stage comes on
        if !self.enabled || !crate::plateau::solvers_on() || crate::plateau::deadline_passed() {
            return Ok(());
        }
        let Some(id) = state.current_corpus_id()? else { return Ok(()) };
        let entries = libafl::corpus::Corpus::count(state.corpus());
        if !self.due(id, entries) {
            return Ok(());
        }
        // (the fixpoint waits for the first pass only)
        crate::plateau::set_done(crate::plateau::Solver::Gradient, self.done.len());
        let bytes = state.current_input_cloned()?.target_bytes().to_vec();

        let mut probe = LiveProbe { fuzzer, executor, state, mgr, error: None, ordered: self.ordered };
        let base = probe.run(&bytes);
        self.note(&base);
        self.work(&mut probe, id, bytes.clone(), base, PER_ENTRY, TARGET_EXECS, false);

        // the float comparisons, which only the concolic build's trace shows
        if let Some(bin) = self.trace_bin.clone().filter(|_| probe.error.is_none() && (self.floats_found || self.float_misses < FLOAT_LOOKS)) {
            let scratch = self.scratch.clone();
            let mut traced = TraceProbe { live: &mut probe, bin: &bin, scratch: &scratch };
            let base = traced.run(&bytes);
            if base.cmps.is_empty() {
                self.float_misses += 1;
            } else {
                self.floats_found = true;
                self.note(&base);
                self.work(&mut traced, id, bytes, base, FLOAT_PER_ENTRY, FLOAT_EXECS, true);
            }
        }
        match probe.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl GradientStage {
    /// Solves up to `per_entry` stuck comparisons `base` (the run of `bytes`, corpus
    /// entry `id`) reaches, going on from each solved input to what it reaches.
    #[allow(clippy::too_many_arguments)]
    fn work<P: Probe + Failing>(&mut self, probe: &mut P, id: CorpusId, mut bytes: Vec<u8>, mut base: Exec, per_entry: usize, execs: usize, floats: bool) {
        // on the entry itself (`chained == 0`), keys tried on it in earlier passes are skipped
        let (mut picks, mut chained) = (0, 0);
        let mut tried_here: HashSet<Key> = HashSet::new();
        while picks < per_entry {
            let reached = |k: Key| base.get(k).is_some_and(|c| !c.equal()) && !self.seen_equal.contains(&k) && !tried_here.contains(&k) && (chained > 0 || !self.tried.contains(&(id, k)));
            let Some(key) = self.bandit.pick_where(reached) else { break };
            tried_here.insert(key);
            if chained == 0 {
                self.tried.insert((id, key));
            }
            picks += 1;
            let outcome = if floats { solve::solve_ordered_target(probe, &bytes, key, execs) } else { solve::solve_target(probe, &bytes, key, execs) };

            let mut stats = STATS.lock().unwrap_or_else(|e| e.into_inner());
            stats.record(&outcome);
            if floats {
                stats.float_targets += 1;
                stats.float_solved += u64::from(outcome.solved());
            }
            if stats.targets <= VERBOSE_FIRST {
                let what = if floats { "float comparison" } else { "comparison" };
                eprintln!("kfuzz-libafl: gradient: {what} {}#{}: {}", key.site, key.hit, describe(&outcome));
            }
            drop(stats);

            match &outcome {
                Outcome::Solved { input, .. } => {
                    self.bandit.retire(key);
                    self.retired.insert(key);
                    // go on from the solved input: what it reaches now is the frontier
                    if chained < CHAIN && !probe.failed() {
                        chained += 1;
                        picks -= 1;
                        bytes = input.clone();
                        base = probe.run(&bytes);
                        self.note(&base);
                        tried_here.clear();
                    }
                }
                Outcome::HandedOff { reason, progress: (start, best), execs, .. } => {
                    self.bandit.record(key, *start, *best, *execs);
                    // Only a hash-like landscape is a property of the comparison itself.
                    // "No influence" may just be this input (an empty one, say), and
                    // other corpus entries may reach the comparison differently.
                    if matches!(reason, solve::Reason::HashLike) || self.bandit.pulls(key) >= MAX_PULLS {
                        self.bandit.retire(key);
                        self.retired.insert(key);
                    }
                }
            }
            if probe.failed() {
                break;
            }
        }
    }
}

fn describe(o: &Outcome) -> String {
    match o {
        Outcome::Solved { how, execs, .. } => format!("solved ({how:?}, {execs} execs)"),
        Outcome::HandedOff { reason, landscape, execs, .. } => {
            format!("handed off ({reason:?}{}, {execs} execs)", landscape.as_ref().map_or(String::new(), |l| format!(", {}", landscape_name(l))))
        }
    }
}

fn landscape_name(l: &solve::classify::Landscape) -> &'static str {
    use solve::classify::Landscape::*;
    match l {
        Linear { .. } => "linear",
        Smooth => "smooth",
        BitSmooth => "bit-smooth",
        HashLike => "hash-like",
        Rugged => "rugged",
    }
}
