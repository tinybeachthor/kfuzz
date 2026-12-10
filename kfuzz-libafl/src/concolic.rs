//! The stage that applies [`kfuzz_concolic`] inside LibAFL.
//!
//! For each corpus entry (once): run the *concolic build* of the target on it, which
//! writes a trace of what the run did to the input bytes; replay the trace symbolically;
//! then, for each decision of the run whose other direction nobody has taken yet (the
//! deepest first), ask Z3 for an input that takes it. Each answer goes through the
//! fuzzer's own `evaluate_input`, so one that finds new coverage lands in the corpus
//! (and gets its own trace run later, which is how the frontier moves) and one that
//! crashes becomes a solution, exactly as in the main loop.
//!
//! Like the gradient stage, it waits for havoc to stall (see [`crate::plateau`]), and
//! what it learns (directions taken, Z3's answers) lives in a memory the engine can keep
//! between runs (`-concolic_state`), so a question asked enough times is not asked again.
//!
//! The concolic build is a second binary of the same harness, built with `kfuzz-rustc`
//! (see `cargo kfuzz`); its path is `KFUZZ_CONCOLIC_BIN`, the branch inventory is read
//! from `KFUZZ_INVENTORY_DIR`, and `KFUZZ_Z3` names the solver (default `z3`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kfuzz_concolic::coverage::run_traced;
use kfuzz_concolic::memory::Memory;
use kfuzz_concolic::replay::{replay, What};
use kfuzz_concolic::sites::Sites;
use kfuzz_concolic::solve::{self, Solver};
use kfuzz_concolic::z3::Verdict;
use libafl::{
    corpus::CorpusId,
    executors::Executor,
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{BytesInput, HasTargetBytes},
    stages::{Restartable, Stage},
    state::{HasCorpus, HasCurrentTestcase},
    Error, HasMetadata,
};
use libafl_bolts::Named;

use crate::focus;
use crate::plateau::{self, Solver as Which};

/// Questions asked of Z3 per corpus entry.
const MAX_QUERIES: usize = 32;
/// What one question may cost.
const QUERY_TIMEOUT_MS: u64 = 2000;
/// What one corpus entry may cost in all.
const ENTRY_BUDGET: Duration = Duration::from_secs(30);
/// How long the traced run of an input may take.
const RUN_LIMIT: Duration = Duration::from_secs(10);
/// Tries at one direction of one decision (over all corpus entries) before it is left alone.
const MAX_ATTEMPTS: u32 = 3;
/// How many individual answers are printed as they happen.
const VERBOSE_FIRST: u64 = 12;

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub traces: u64,
    pub trace_failures: u64,
    pub events: u64,
    pub decisions: u64,
    pub queries: u64,
    pub solved: u64,
    pub guessed: u64,
    pub unsat: u64,
    pub timeouts: u64,
    pub bad_models: u64,
    pub executed: u64,
    pub new_coverage: u64,
    /// Inputs kept for a MIR direction alone (no new edge in the fuzzing build).
    pub mir_only: u64,
    pub crashes: u64,
}

static STATS: Mutex<Option<Stats>> = Mutex::new(None);

fn stats_mut<R>(f: impl FnOnce(&mut Stats) -> R) -> R {
    let mut g = STATS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Stats::default))
}

pub fn stats() -> Stats {
    stats_mut(|s| s.clone())
}

static ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the stage runs at all (switched on, and its concolic build found).
pub fn active() -> bool {
    ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

/// What the stage has learned: directions taken, answers per question. Kept outside the
/// stage so the engine can load and save it (`-concolic_state`).
static MEMORY: Mutex<Option<Memory>> = Mutex::new(None);

fn memory<R>(f: impl FnOnce(&mut Memory) -> R) -> R {
    let mut g = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Memory::default))
}

/// Adds what an earlier run learned (a missing file adds nothing).
pub fn load_memory(path: &Path) {
    let m = Memory::load(path);
    memory(|mem| mem.merge(&m));
}

pub fn save_memory(path: &Path) {
    let m = memory(|mem| mem.clone());
    if let Err(e) = m.save(path) {
        eprintln!("kfuzz-libafl: concolic: cannot write {}: {e}", path.display());
    }
}

impl Stats {
    /// One line for the end of a run; `None` if the stage never had anything to do.
    pub fn summary(&self) -> Option<String> {
        if self.traces == 0 && self.trace_failures == 0 {
            return None;
        }
        Some(format!(
            "concolic: {} trace(s) ({} events, {} input-dependent decisions); {} question(s): {} solved, {} guessed without the path, {} unsat, {} timeout; {} input(s) run, {} found new coverage ({} of them only in the MIR), {} crashed{}{}",
            self.traces,
            self.events,
            self.decisions,
            self.queries,
            self.solved,
            self.guessed,
            self.unsat,
            self.timeouts,
            self.executed,
            self.new_coverage,
            self.mir_only,
            self.crashes,
            if self.trace_failures > 0 { format!("; {} traced run(s) failed", self.trace_failures) } else { String::new() },
            if self.bad_models > 0 { format!("; {} model(s) rejected", self.bad_models) } else { String::new() },
        ))
    }
}

/// Where the concolic build, its inventory and the solver are.
#[derive(Debug, Clone)]
pub struct Config {
    pub bin: PathBuf,
    pub inventory: Option<PathBuf>,
    pub z3: String,
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let bin = std::env::var_os("KFUZZ_CONCOLIC_BIN").map(PathBuf::from).ok_or("KFUZZ_CONCOLIC_BIN is not set (`cargo kfuzz fuzz --concolic` builds the concolic target and sets it)")?;
        if !bin.is_file() {
            return Err(format!("the concolic target {} does not exist", bin.display()));
        }
        Ok(Config { bin, inventory: std::env::var_os("KFUZZ_INVENTORY_DIR").map(PathBuf::from), z3: std::env::var("KFUZZ_Z3").unwrap_or_else(|_| "z3".into()) })
    }
}

#[derive(Debug)]
pub struct ConcolicStage {
    cfg: Option<Config>,
    sites: Sites,
    scratch: PathBuf,
    done: HashSet<CorpusId>,
}

impl ConcolicStage {
    pub fn new(enabled: bool) -> Self {
        let cfg = if enabled {
            match Config::from_env() {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("kfuzz-libafl: concolic: {e}; the stage is off");
                    None
                }
            }
        } else {
            None
        };
        ACTIVE.store(cfg.is_some(), std::sync::atomic::Ordering::Relaxed);
        let sites = cfg.as_ref().and_then(|c| c.inventory.as_deref()).map(Sites::load).unwrap_or_default();
        ConcolicStage { cfg, sites, scratch: std::env::temp_dir().join(format!("kfuzz-concolic-{}", std::process::id())), done: HashSet::new() }
    }

    /// Traces `bytes` and returns the inputs worth running, each with what it aims at.
    fn candidates(&mut self, bytes: &[u8]) -> Vec<(Vec<u8>, What, bool, String)> {
        let Some(cfg) = &self.cfg else { return Vec::new() };
        let trace = match run_traced(&cfg.bin, &self.scratch, bytes, RUN_LIMIT) {
            Ok(t) => t.trace,
            Err(e) => {
                stats_mut(|s| s.trace_failures += 1);
                if stats().trace_failures <= 3 {
                    eprintln!("kfuzz-libafl: concolic: {e}");
                }
                return Vec::new();
            }
        };
        let an = replay(&trace, &self.sites);
        stats_mut(|s| {
            s.traces += 1;
            s.events += an.stats.events;
            s.decisions += an.constraints.len() as u64;
        });
        let plan = memory(|m| {
            m.covered.extend(an.visited.iter().copied());
            solve::plan(&an, &|loc, dir| m.covered.contains(&(loc, dir)) || m.outcomes.get(&(loc, dir)).is_some_and(|o| o.asked >= MAX_ATTEMPTS), usize::MAX)
        });
        // with a focus, the branches of the functions nearest to it first
        let mut plan = plan;
        focus::order(&mut plan, |q| self.sites.get(an.constraints[q.k].loc).and_then(|s| focus::get()?.of_function_named(&s.func)));
        plan.truncate(MAX_QUERIES);
        if plan.is_empty() {
            return Vec::new();
        }
        let Some(mut solver) = Solver::new(&an, &cfg.z3, QUERY_TIMEOUT_MS) else {
            eprintln!("kfuzz-libafl: concolic: cannot run `{}`", cfg.z3);
            return Vec::new();
        };
        let started = Instant::now();
        let mut out = Vec::new();
        for q in plan {
            if started.elapsed() > ENTRY_BUDGET || plateau::deadline_passed() {
                break;
            }
            let Ok(f) = solver.flip(q, bytes) else { break };
            memory(|m| m.outcomes.entry((f.loc, f.dir)).or_default().record(&f));
            let site = self.sites.get(f.loc).map_or_else(|| format!("{:x}", f.loc), |s| format!("{} {}", s.func, s.span));
            stats_mut(|s| {
                s.queries += 1;
                match (&f.input, f.optimistic, f.with_path) {
                    (Some(_), false, _) => s.solved += 1,
                    (Some(_), true, _) => s.guessed += 1,
                    (None, _, Verdict::Unknown) => s.timeouts += 1,
                    (None, _, _) => s.unsat += 1,
                }
                s.bad_models += u64::from(f.bad_model);
            });
            if let Some(input) = f.input {
                out.push((input, f.what, f.optimistic, site));
            }
        }
        out
    }
}

impl ConcolicStage {
    /// Whether the traced run of `input` takes a `(site, direction)` no traced run took.
    fn takes_new_direction(&self, input: &[u8]) -> bool {
        let Some(cfg) = &self.cfg else { return false };
        let Ok(t) = run_traced(&cfg.bin, &self.scratch, input, RUN_LIMIT) else { return false };
        let an = replay(&t.trace, &self.sites);
        memory(|m| {
            let new = an.visited.iter().any(|d| !m.covered.contains(d));
            if new {
                m.covered.extend(an.visited.iter().copied());
            }
            new
        })
    }
}

impl Named for ConcolicStage {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ConcolicStage");
        &NAME
    }
}

impl<S: HasMetadata> Restartable<S> for ConcolicStage {
    fn should_restart(&mut self, _: &mut S) -> Result<bool, Error> {
        Ok(true)
    }
    fn clear_progress(&mut self, _: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for ConcolicStage
where
    E: Executor<EM, BytesInput, S, Z>,
    Z: Evaluator<E, EM, BytesInput, S>,
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput> + libafl::corpus::HasCurrentCorpusId + HasMetadata,
{
    fn perform(&mut self, fuzzer: &mut Z, executor: &mut E, state: &mut S, mgr: &mut EM) -> Result<(), Error> {
        if self.cfg.is_none() {
            return Ok(());
        }
        // off until havoc stalls; the entry stays to be done when the stage comes on
        if !plateau::solvers_on() || plateau::deadline_passed() {
            return Ok(());
        }
        let Some(id) = state.current_corpus_id()? else { return Ok(()) };
        if !self.done.insert(id) {
            return Ok(());
        }
        plateau::set_done(Which::Concolic, self.done.len());
        let bytes = state.current_input_cloned()?.target_bytes().to_vec();
        for (input, what, guess, site) in self.candidates(&bytes) {
            // before running it: an input that crashes the target ends this process
            if stats_mut(|s| {
                s.executed += 1;
                s.executed <= VERBOSE_FIRST
            }) {
                let aim = match what {
                    What::Check(_) => "an assertion's failing side",
                    What::Branch => "a branch",
                };
                eprintln!("kfuzz-libafl: concolic: running an input {} {aim} at {site}", if guess { "guessed for" } else { "solved for" });
            }
            let (kind, _) = fuzzer.evaluate_input(state, executor, mgr, &BytesInput::new(input.clone()))?;
            let (mut cov, crash) = (matches!(kind, ExecuteInputResult::Corpus), matches!(kind, ExecuteInputResult::Solution));
            // LLVM often turns a small MIR branch into branch-free code, so taking it adds no
            // edge the fuzzer can see: keep the input anyway if its trace takes a direction
            // no run had (the corpus is what the next traces and the closure report start from)
            if !cov && !crash && self.takes_new_direction(&input) {
                fuzzer.add_input(state, executor, mgr, BytesInput::new(input))?;
                stats_mut(|s| s.mir_only += 1);
                cov = true;
            }
            if cov {
                plateau::solver_added();
            }
            stats_mut(|s| {
                s.new_coverage += u64::from(cov || crash);
                s.crashes += u64::from(crash);
            });
        }
        Ok(())
    }
}
