//! `cargo kfuzz explore`: per harness, rounds of the LibAFL engine with both solver stages
//! until a round takes no MIR branch direction the earlier ones had not, then a corpus cut
//! down to the inputs that keep that coverage, and the closure report: every branch
//! direction of the crate under test, taken or not, with the reason for each one not taken.
//!
//! A round is one engine run with `-fixpoint=1`: it stops by itself once havoc has stalled,
//! the gradient and concolic stages have been through every corpus entry, and nothing new
//! has turned up for a while. What the concolic stage learned (directions taken, Z3's
//! answers) is kept between rounds, so a later round does not ask the same questions again.
//! After each round every corpus entry is run through the concolic build and its trace
//! replayed, which gives the MIR branch coverage the rounds are compared on.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use kfuzz_concolic::callgraph;
use kfuzz_concolic::closure::{self, Reason, Report};
use kfuzz_concolic::coverage::{self, Coverage};
use kfuzz_concolic::memory::Memory;
use kfuzz_concolic::replay::{replay, Dir};
use kfuzz_concolic::sites::{self, BlindSpot, Function, Sites};
use serde_json::{json, Value};

use crate::auto::Config;
use crate::lint;
use crate::{absolute, build_concolic, build_libafl, concolic_bin, corpus_dir, crate_name, fuzzout, inventory_dir, libafl_bin, proc, run_jobs, selected, snapshot, state_dir, Engine, FuzzJob, Opts, EXIT_CRASHES, EXIT_FAILED};

/// How long one traced run of a corpus entry may take.
const TRACE_LIMIT: Duration = Duration::from_secs(10);
/// Open directions listed on the terminal (all of them are in the JSON report).
const SHOWN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// A round took nothing new.
    Fixpoint,
    /// `--time` ran out first.
    Budget,
    Crash,
    Failed,
}

impl Stop {
    pub fn code(self) -> &'static str {
        match self {
            Stop::Fixpoint => "fixpoint",
            Stop::Budget => "budget",
            Stop::Crash => "crash",
            Stop::Failed => "failed",
        }
    }
}

/// One harness, explored.
pub struct Explored {
    pub stop: Stop,
    pub rounds: u32,
    pub seconds: f64,
    /// Restricted to the crate under test.
    pub coverage: Coverage,
    pub memory: Memory,
    /// For a crash or a failure: the engine's summary of it (panic location, message, input).
    pub summary: Vec<String>,
}

impl Explored {
    pub fn head(&self) -> String {
        match self.stop {
            Stop::Fixpoint => format!("fixpoint after {} round(s)", self.rounds),
            Stop::Budget => format!("out of time after {} round(s)", self.rounds),
            Stop::Crash => "CRASH".into(),
            Stop::Failed => "FAILED to run".into(),
        }
    }
}

/// What every harness shares: where things are, and the crate's inventory.
pub struct Ctx {
    pub root: PathBuf,
    pub krate: String,
    /// Every instrumented crate's sites (the replay needs them all).
    pub all: Sites,
    /// The crate under test's: what coverage and the report count.
    pub mine: Sites,
    /// The crate under test's functions (harness glue left out), by inventory id.
    pub functions: HashMap<u64, Function>,
    /// Where the analysis of the crate under test loses track.
    pub blind: Vec<BlindSpot>,
    /// `kfuzz.toml`.
    pub config: Config,
}

/// Where one harness is explored, and how.
pub struct Plan {
    /// The corpus the rounds start from and add to.
    pub corpus: PathBuf,
    /// `<state>/<harness>/` holds what the solver learned, `<state>/<harness>.json` the report.
    pub state: PathBuf,
    /// The log is `.kfuzz/logs/<log>-<harness>.log`.
    pub log: &'static str,
    /// Cut the corpus down to the inputs that keep its coverage, deleting the others.
    pub minimize: bool,
    pub budget: Duration,
    /// What the engine is steered towards.
    pub steer: Steer,
}

/// The functions the engine steers towards (`-focus`): it fuzzes more often the corpus
/// entries that get close to them in the call graph, and asks Z3 about them first.
#[derive(Debug, Clone)]
pub enum Steer {
    /// Before each round, the functions with a branch direction the search may still
    /// take (see [`frontier`]).
    Frontier,
    /// These functions (`ci`: the ones the change touched).
    Functions(BTreeSet<u64>),
}

/// The functions of the crate with a branch direction the search may still take: never
/// reached, not asked about, or one Z3 has not settled (timeouts, answers that did not
/// work). Unsat and input-independent directions are not worth steering to.
pub fn frontier(ctx: &Ctx, cov: &Coverage, mem: &Memory) -> BTreeSet<u64> {
    let report = closure::report(&ctx.mine, cov, mem);
    let open: HashSet<&str> = report
        .functions
        .iter()
        .filter(|f| f.open.iter().any(|o| matches!(o.reason, Reason::FunctionNeverReached | Reason::NeverReached | Reason::NotAsked | Reason::Timeout { .. } | Reason::SolvedNotTaken { .. })))
        .map(|f| f.name.as_str())
        .collect();
    ctx.functions.iter().filter(|(_, f)| open.contains(f.name.as_str())).map(|(id, _)| *id).collect()
}

/// What `explore` and `ci` both need first: z3, both builds of the targets, and the
/// crate's inventory.
pub fn setup(o: &Opts, cmd: &str) -> Result<(Vec<FuzzJob>, Ctx), String> {
    if o.engine_set && o.engine != Engine::Libafl {
        return Err(format!("{cmd} runs the libafl engine (with its gradient and concolic stages); drop --engine"));
    }
    let z3 = std::env::var("KFUZZ_Z3").unwrap_or_else(|_| "z3".into());
    if Command::new(&z3).arg("-version").output().map(|out| !out.status.success()).unwrap_or(true) {
        return Err(format!("{cmd} asks Z3 for inputs, and `{z3} -version` does not run: install z3 (`brew install z3`, `apt install z3`) or point KFUZZ_Z3 at it"));
    }
    // a mistake in kfuzz.toml is told before the builds, not after them
    let config = Config::load(&o.root)?;
    let jobs: Vec<FuzzJob> = selected(o)?.into_iter().map(|name| FuzzJob { name }).collect();
    build_libafl(o, &jobs)?;
    build_concolic(o, &jobs)?;
    let root = absolute(&o.root)?;
    let krate = crate_name(o);
    let inv = inventory_dir(&root);
    // the `#[kfuzz::harness]` functions are test glue, not the crate's code
    let glue = lint::glue(&o.root)?;
    let mut mine = Sites::load_crate(&inv, &krate);
    let mut functions = sites::functions(&inv, &krate);
    // the dependencies `kfuzz.toml` asks for are part of what is explored and reported
    for extra in &config.instrument {
        let name = extra.replace('-', "_");
        let sites = Sites::load_crate(&inv, &name);
        if sites.0.is_empty() {
            eprintln!("warning: `{extra}` (`instrument` in kfuzz.toml) has no instrumented branches: is it a dependency, under that package name?");
        }
        mine.0.extend(sites.0);
        functions.extend(sites::functions(&inv, &name));
    }
    mine.0.retain(|_, s| !glue.contains(&closure::display_name(&s.func)));
    functions.retain(|_, f| !glue.contains(&closure::display_name(&f.name)));
    let blind = lint::collect(&inv, &krate, &glue);
    let ctx = Ctx { all: Sites::load(&inv), mine, functions, blind, config, root, krate };
    if ctx.mine.0.is_empty() {
        eprintln!("warning: the inventory has no branches of `{}`: the closure report will be empty", ctx.krate);
    }
    Ok((jobs, ctx))
}

pub fn explore(o: &Opts) -> Result<i32, String> {
    let (jobs, ctx) = setup(o, "explore")?;
    let budget = Duration::from_secs(o.fuzz_time);
    let state = absolute(&state_dir(o))?.join("explore");

    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let workers = o.jobs.unwrap_or(cpus).clamp(1, jobs.len().max(1));
    println!(
        "exploring {} harness(es), {workers} at a time, until a round finds nothing new or {}s per harness; logs in {}/logs/explore-<harness>.log",
        jobs.len(),
        o.fuzz_time,
        state_dir(o).display()
    );
    fs::create_dir_all(state_dir(o).join("logs")).map_err(|e| e.to_string())?;
    let results = run_jobs(
        &jobs,
        workers,
        &|job, say| {
            let plan = Plan { corpus: absolute(&corpus_dir(o, &job.name))?, state: state.clone(), log: "explore", minimize: !o.keep_corpus, budget, steer: Steer::Frontier };
            explore_one(o, &ctx, job, &plan, say)
        },
        &|r: &Explored| r.head(),
    )?;

    let mut cov = Coverage::default();
    let mut mem = Memory::default();
    let (mut crashed, mut failed, mut fixpoint, mut budget) = (Vec::new(), Vec::new(), 0, 0);
    let mut harnesses = Vec::new();
    for (job, r) in jobs.iter().zip(&results) {
        let Some(r) = r else { continue };
        cov.merge(&r.coverage);
        mem.merge(&r.memory);
        match r.stop {
            Stop::Crash => crashed.push(job.name.clone()),
            Stop::Failed => failed.push(job.name.clone()),
            Stop::Fixpoint => fixpoint += 1,
            Stop::Budget => budget += 1,
        }
        harnesses.push(json!({ "name": job.name, "stop": r.stop.code(), "rounds": r.rounds, "seconds": round1(r.seconds) }));
    }
    let report = closure::report(&ctx.mine, &cov, &mem);
    let out_dir = state_dir(o).join("explore");
    let path = out_dir.join("report.json");
    let mut doc = report_json(&report, &ctx);
    doc["harnesses"] = Value::Array(harnesses);
    let spots: Vec<&BlindSpot> = ctx.blind.iter().collect();
    doc["blind_spots"] = lint::to_json(&spots, &ctx.config, &ctx.krate, &ctx.root);
    write_json(&path, &doc)?;

    println!();
    println!("explored {} harness(es): {fixpoint} at a fixpoint, {budget} out of time, {} crashed, {} could not run", jobs.len(), crashed.len(), failed.len());
    print!("{}", closure::render(&report, &ctx.krate, &|p| shorten(&ctx.root, p), SHOWN));
    if !spots.is_empty() {
        println!("blind spots: {} (`cargo kfuzz lint` lists them)", lint::counts(&spots));
    }
    println!("report: {} (one per harness next to it)", path.display());
    if !crashed.is_empty() {
        println!("crashes in: {}  (inputs under fuzz/artifacts/<harness>/)", crashed.join(", "));
    }
    if !failed.is_empty() {
        println!("could not run: {}  (see .kfuzz/logs/explore-<harness>.log)", failed.join(", "));
    }
    if o.record {
        let recorded: Vec<&FuzzJob> = jobs.iter().zip(&results).filter(|(_, r)| r.as_ref().is_some_and(|r| r.stop != Stop::Failed)).map(|(j, _)| j).collect();
        snapshot::record_all(o, &ctx.root, &recorded)?;
    }
    Ok(if !crashed.is_empty() {
        EXIT_CRASHES
    } else if !failed.is_empty() {
        EXIT_FAILED
    } else {
        0
    })
}

pub fn explore_one(o: &Opts, ctx: &Ctx, job: &FuzzJob, plan: &Plan, say: &mut dyn FnMut(String)) -> Result<Explored, String> {
    let started = Instant::now();
    let budget = plan.budget;
    let dir = plan.state.join(&job.name);
    // what the solver learned belongs to this build of the crate: start afresh
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let memory_file = dir.join("concolic.tsv");
    let corpus = plan.corpus.clone();
    fs::create_dir_all(&corpus).map_err(|e| format!("create {}: {e}", corpus.display()))?;
    let artifacts = ctx.root.join("fuzz").join("artifacts").join(&job.name);
    fs::create_dir_all(&artifacts).map_err(|e| format!("create {}: {e}", artifacts.display()))?;
    let log_path = state_dir(o).join("logs").join(format!("{}-{}.log", plan.log, job.name));
    let mut log = String::new();
    let bin = concolic_bin(&ctx.root, &job.name);
    let scratch = dir.join("scratch");

    // what the corpus already covers: a round that adds nothing to it is a fixpoint
    let (mut entries, _) = trace_corpus(ctx, &bin, &scratch, &corpus);
    let mut taken: BTreeSet<(u64, Dir)> = union(&entries).visited;
    let mut rounds = 0;
    let mut summary = Vec::new();
    // what the crashing inputs cover (they are not in the corpus)
    let mut crashing = Coverage::default();
    let graph = callgraph::CallGraph::load(&inventory_dir(&ctx.root));
    let stop = loop {
        let left = budget.saturating_sub(started.elapsed()).as_secs();
        if left == 0 {
            break Stop::Budget;
        }
        rounds += 1;
        let covered = union(&entries);
        let targets = match &plan.steer {
            Steer::Functions(f) => f.clone(),
            Steer::Frontier => frontier(ctx, &covered, &Memory::load(&memory_file)),
        };
        // only what this harness can get to: the open functions are the whole crate's
        let targets = graph.within_reach(&covered.functions, &targets);
        let mut cmd = Command::new(libafl_bin(&ctx.root, &job.name));
        // steering towards every function is not steering
        if !targets.is_empty() && targets.len() < ctx.functions.len() {
            let focus_file = dir.join("focus.txt");
            let named: Vec<(u64, String)> = targets.iter().map(|id| (*id, ctx.functions.get(id).map_or_else(String::new, |f| f.name.clone()))).collect();
            fs::write(&focus_file, callgraph::render_targets(&named)).map_err(|e| format!("write {}: {e}", focus_file.display()))?;
            cmd.arg(format!("-focus={}", focus_file.display()));
        }
        cmd.args(["-concolic=1", "-fixpoint=1"])
            .arg(format!("-concolic_state={}", memory_file.display()))
            .arg(format!("-max_total_time={left}"))
            .arg(format!("-artifact_prefix={}/", artifacts.display()))
            .arg(&corpus)
            .env("KFUZZ_CONCOLIC_BIN", &bin)
            .env("KFUZZ_INVENTORY_DIR", inventory_dir(&ctx.root))
            .current_dir(&ctx.root);
        let out = proc::run(cmd, Duration::from_secs(left + 60), Duration::from_secs(10)).map_err(|e| match e {
            proc::RunError::Spawn(e) => format!("could not run {}: {e}", libafl_bin(&ctx.root, &job.name).display()),
            proc::RunError::Interrupted => e.to_string(),
        })?;
        log.push_str(&format!("==== round {rounds} ({left}s left)\n{}\n", out.output));
        fs::write(&log_path, &log).map_err(|e| format!("write {}: {e}", log_path.display()))?;
        let kind = fuzzout::classify(out.success, out.timed_out, &out.output);
        if kind != fuzzout::Kind::Clean {
            summary = fuzzout::summarize(kind, &out.output);
            for l in &summary {
                say(l.clone());
            }
            say(format!("log: {}", log_path.display()));
            if kind != fuzzout::Kind::Crash {
                return Ok(Explored { stop: Stop::Failed, rounds, seconds: started.elapsed().as_secs_f64(), coverage: union(&entries), memory: Memory::load(&memory_file), summary });
            }
            // what the run found before it stopped, and the crashing inputs themselves
            entries = trace_corpus(ctx, &bin, &scratch, &corpus).0;
            crashing = union(&trace_corpus(ctx, &bin, &scratch, &artifacts).0);
            break Stop::Crash;
        }
        let at_fixpoint = out.output.contains("kfuzz-libafl: fixpoint:");
        let (traced, failures) = trace_corpus(ctx, &bin, &scratch, &corpus);
        entries = traced;
        let now = union(&entries).visited;
        let new = now.difference(&taken).count();
        taken.extend(now);
        say(format!(
            "round {rounds}: {} input(s), {} branch and check direction(s) taken, {new} new{}; {}",
            entries.len(),
            taken.len(),
            if failures > 0 { format!(" ({failures} input(s) could not be traced)") } else { String::new() },
            if at_fixpoint { "the engine reached its fixpoint" } else { "time ran out" },
        ));
        if !at_fixpoint {
            break Stop::Budget;
        }
        if new == 0 {
            break Stop::Fixpoint;
        }
    };

    if plan.minimize {
        // the functions an input enters count too: `ci` picks harnesses by them
        let covers: Vec<BTreeSet<(u64, Dir)>> = entries.iter().map(|e| e.cov.visited.iter().copied().chain(e.cov.functions.iter().map(|f| (*f, Dir::Entered))).collect()).collect();
        let mut keep = coverage::minimize(&entries.iter().zip(&covers).map(|(e, c)| (e.len, c)).collect::<Vec<_>>());
        // the snapshot of this corpus is what `ci` checks behaviour against, and a change
        // can keep every branch and still change a result: keep a few more inputs, each
        // with an output none of the others has
        let files: Vec<PathBuf> = entries.iter().map(|e| e.path.clone()).collect();
        let mut extra = 0;
        if let Ok(outs) = snapshot::outcomes(&libafl_bin(&ctx.root, &job.name), &files, &dir.join("outcomes")) {
            let mut seen: HashSet<&snapshot::Outcome> = keep.iter().map(|i| &outs[*i]).collect();
            let mut rest: Vec<usize> = (0..entries.len()).filter(|i| !keep.contains(i)).collect();
            rest.sort_by_key(|i| (entries[*i].len, *i));
            for i in rest {
                if extra == EXTRA_OUTPUTS {
                    break;
                }
                if !outs[i].is_failure() && seen.insert(&outs[i]) {
                    keep.push(i);
                    extra += 1;
                }
            }
        }
        let keep: HashSet<usize> = keep.into_iter().collect();
        let mut removed = 0;
        for (i, e) in entries.iter().enumerate() {
            if !keep.contains(&i) && fs::remove_file(&e.path).is_ok() {
                removed += 1;
            }
        }
        if removed > 0 {
            let more = if extra > 0 { format!(", and {extra} more with outputs of their own") } else { String::new() };
            say(format!("corpus: {} input(s) kept of {} (the same MIR branch coverage{more})", entries.len() - removed, entries.len()));
            entries = entries.into_iter().enumerate().filter(|(i, _)| keep.contains(i)).map(|(_, e)| e).collect();
        }
    }
    let mut coverage = union(&entries);
    coverage.merge(&crashing);
    let memory = Memory::load(&memory_file);
    let report = closure::report(&ctx.mine, &coverage, &memory);
    let reached = Report { functions: report.functions.into_iter().filter(|f| f.reached).collect() };
    let mut doc = report_json(&reached, ctx);
    doc["harness"] = json!(job.name);
    doc["stop"] = json!(stop.code());
    doc["rounds"] = json!(rounds);
    doc["seconds"] = json!(round1(started.elapsed().as_secs_f64()));
    let path = plan.state.join(format!("{}.json", job.name));
    write_json(&path, &doc)?;
    say(format!("{} of {} direction(s) taken in the {} function(s) it reached; log: {}", reached.taken(), reached.directions(), reached.functions.len(), log_path.display()));
    Ok(Explored { stop, rounds, seconds: started.elapsed().as_secs_f64(), coverage, memory, summary })
}

/// Inputs the minimization keeps beyond coverage, for outputs no kept input has.
const EXTRA_OUTPUTS: usize = 8;

/// A corpus entry and what its run covered of the crate under test.
pub struct Entry {
    pub path: PathBuf,
    pub len: usize,
    pub cov: Coverage,
}

/// Runs every corpus entry through the concolic build. Entries that cannot be traced are
/// left out (and counted): they are never removed by the minimization either.
pub fn trace_corpus(ctx: &Ctx, bin: &Path, scratch: &Path, corpus: &Path) -> (Vec<Entry>, usize) {
    let mut files: Vec<PathBuf> = fs::read_dir(corpus).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default();
    files.sort();
    let mut out = Vec::new();
    let mut failures = 0;
    for path in files {
        let Ok(bytes) = fs::read(&path) else {
            failures += 1;
            continue;
        };
        match coverage::run_traced(bin, scratch, &bytes, TRACE_LIMIT) {
            Ok(t) => {
                let an = replay(&t.trace, &ctx.all);
                let cov = Coverage::of(&t.trace, &an).restrict(&|s| ctx.mine.0.contains_key(&s), &|f| ctx.functions.contains_key(&f));
                out.push(Entry { path, len: bytes.len(), cov });
            }
            Err(_) => failures += 1,
        }
    }
    (out, failures)
}

pub fn union(entries: &[Entry]) -> Coverage {
    let mut c = Coverage::default();
    for e in entries {
        c.merge(&e.cov);
    }
    c
}

pub fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// A source path as shown: relative to the crate root when it is under it.
pub fn shorten(root: &Path, path: &str) -> String {
    let p = Path::new(path);
    p.strip_prefix(root).map_or_else(|_| path.to_string(), |r| r.display().to_string())
}

pub fn report_json(r: &Report, ctx: &Ctx) -> Value {
    let short = |p: &str| shorten(&ctx.root, p);
    let functions: Vec<Value> = r
        .functions
        .iter()
        .map(|f| {
            let open: Vec<Value> = f
                .open
                .iter()
                .map(|o| json!({ "at": short(closure::span_start(&o.span)), "direction": o.label, "reason": o.reason.code(), "detail": o.reason.describe(), "site": format!("{:x}", o.site) }))
                .collect();
            let checks: Vec<Value> = f
                .checks
                .iter()
                .map(|c| {
                    json!({
                        "at": short(closure::span_start(&c.span)),
                        "kind": c.kind,
                        "reached": c.reached,
                        "failing": c.failing.map_or(Value::Null, |r| json!({ "reason": r.code(), "detail": r.describe() })),
                        "site": format!("{:x}", c.site),
                    })
                })
                .collect();
            json!({ "name": f.name, "file": short(&f.file), "reached": f.reached, "directions": f.directions, "taken": f.taken, "open": open, "checks": checks })
        })
        .collect();
    json!({
        "crate": ctx.krate,
        "directions": r.directions(),
        "taken": r.taken(),
        "functions_reached": r.functions_reached(),
        "functions": functions.len(),
        "checks": r.checks(),
        "checks_reached": r.checks_reached(),
        "checks_unsat": r.checks_unsat(),
        "note": "taken/open are MIR branch directions of the crate under test; \"unsat\" means no input on the paths the runs took, not a proof",
        "by_function": functions,
    })
}

pub fn write_json(path: &Path, v: &Value) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    fs::write(path, text + "\n").map_err(|e| format!("write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_under_the_root_are_shown_relative() {
        let root = Path::new("/home/me/crate");
        assert_eq!(shorten(root, "/home/me/crate/src/lib.rs:3:5"), "src/lib.rs:3:5");
        assert_eq!(shorten(root, "/rustc/abc/library/core/src/option.rs:9:1"), "/rustc/abc/library/core/src/option.rs:9:1");
    }

    #[test]
    fn rounding_keeps_one_decimal() {
        assert_eq!(round1(12.345), 12.3);
        assert_eq!(round1(0.06), 0.1);
    }
}
