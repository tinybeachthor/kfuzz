//! The stage that applies [`crate::solve`] inside LibAFL.
//!
//! For each corpus entry (once): run it with cmplog on to see which comparisons it
//! reaches, note which have been seen equal (not stuck) and which never have, pick
//! stuck ones with the bandit, and run the solver on them. Probes go through the
//! fuzzer's own `evaluate_input`, so a probe that finds new coverage lands in the
//! corpus and one that crashes becomes a solution, exactly as in the main loop.
//!
//! cmplog's map keeps, per site, the operands of its first few executions, but not
//! the order of comparisons across sites, so the probes report `unordered` and the
//! solver can only check that the target is still reached (not the path to it).
//! Only integer comparisons are logged (sancov has no float compares).

use std::borrow::Cow;
use std::collections::HashSet;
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
use libafl_bolts::Named;
use libafl_targets::{CMPLOG_ENABLED, CMPLOG_MAP_PTR};

use crate::solve::budget::Bandit;
use crate::solve::{self, Cmp, Exec, Key, Outcome, Probe};

/// Executions one target may cost.
const TARGET_EXECS: usize = 1500;
/// Targets attempted per corpus entry.
const PER_ENTRY: usize = 2;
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
            "gradient: {} stuck comparison(s) tried in {} execs: {} solved (linear {}, descent {}, new coverage {}); handed off {} (hash-like {}, input-independent {}, path lost {}, local minimum {}, out of budget {})",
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
            self.out_of_budget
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

struct LiveProbe<'a, E, EM, S, Z> {
    fuzzer: &'a mut Z,
    executor: &'a mut E,
    state: &'a mut S,
    mgr: &'a mut EM,
    error: Option<Error>,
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
        let res = self.fuzzer.evaluate_input(self.state, self.executor, self.mgr, &BytesInput::new(input.to_vec()));
        unsafe { CMPLOG_ENABLED = 0 };
        if matches!(res, Ok((ExecuteInputResult::Corpus, _))) {
            crate::plateau::solver_added();
        }
        match res {
            Ok((kind, _)) => Exec {
                cmps: read_cmps(),
                new_coverage: matches!(kind, ExecuteInputResult::Corpus | ExecuteInputResult::Solution),
                crashed: matches!(kind, ExecuteInputResult::Solution),
                unordered: true,
            },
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
    bandit: Bandit,
    /// Comparisons seen equal in some run: not stuck.
    seen_equal: HashSet<Key>,
    /// Solved, or given up on for good.
    retired: HashSet<Key>,
    done: HashSet<CorpusId>,
}

impl GradientStage {
    pub fn new(enabled: bool) -> Self {
        GradientStage { enabled, bandit: Bandit::default(), seen_equal: HashSet::new(), retired: HashSet::new(), done: HashSet::new() }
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
        if !self.done.insert(id) {
            return Ok(());
        }
        crate::plateau::set_done(crate::plateau::Solver::Gradient, self.done.len());
        let bytes = state.current_input_cloned()?.target_bytes().to_vec();

        let mut probe = LiveProbe { fuzzer, executor, state, mgr, error: None };
        let base = probe.run(&bytes);
        for c in &base.cmps {
            if c.equal() {
                self.seen_equal.insert(c.key);
            }
        }
        for c in &base.cmps {
            if !c.equal() && !self.seen_equal.contains(&c.key) && !self.retired.contains(&c.key) {
                self.bandit.add(c.key);
            }
        }

        let mut tried_here: HashSet<Key> = HashSet::new();
        for _ in 0..PER_ENTRY {
            let reached = |k: Key| base.get(k).is_some_and(|c| !c.equal()) && !self.seen_equal.contains(&k) && !tried_here.contains(&k);
            let Some(key) = self.bandit.pick_where(reached) else { break };
            tried_here.insert(key);
            let outcome = solve::solve_target(&mut probe, &bytes, key, TARGET_EXECS);

            let mut stats = STATS.lock().unwrap_or_else(|e| e.into_inner());
            stats.record(&outcome);
            if stats.targets <= VERBOSE_FIRST {
                eprintln!("kfuzz-libafl: gradient: comparison {}#{}: {}", key.site, key.hit, describe(&outcome));
            }
            drop(stats);

            match &outcome {
                Outcome::Solved { .. } => {
                    self.bandit.retire(key);
                    self.retired.insert(key);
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
            if probe.error.is_some() {
                break;
            }
        }
        match probe.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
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
