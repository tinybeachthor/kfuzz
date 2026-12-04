//! cargo-kfuzz: Kani triage, then solver-seeded, target-scoped fuzzing.
//!
//!   cargo kfuzz init                      generate fuzz/ targets from #[kfuzz::harness] fns
//!   cargo kfuzz triage                    run Kani per harness, sort into proved / counterexample /
//!                                         inconclusive, write solver inputs into the fuzz corpus
//!   cargo kfuzz fuzz                      fuzz every harness that isn't proved
//!   cargo kfuzz assist <harness> <file:line>
//!                                         ask Kani for an input that reaches a line the fuzzer
//!                                         can't, and add it to the corpus

mod discover;
mod fuzzout;
mod gen;
mod kani;
mod proc;
mod reach;
mod triage;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use triage::Verdict;

const USAGE: &str = "\
usage: cargo kfuzz <init|triage|fuzz|assist> [options]

  assist <harness> <file:line>   ask Kani for an input reaching <file:line>

options:
  --root DIR            crate root (default: .)
  --harness NAME        only this harness (triage, fuzz)
  --timeout SECS        Kani budget per harness (default: 60)
  --fuzz-time SECS      fuzzing budget per harness (default: 300)
  -j, --jobs N          harnesses to run at once. triage: default half the CPUs
                        (CBMC can need a lot of memory). fuzz: default all CPUs;
                        1 = one at a time, with live fuzzer output
  --all                 fuzz proved harnesses too
  --no-reach            skip checking which triage targets the corpus reaches
  --kani-args \"...\"     replace the default Kani arguments
  --assist-args \"...\"   replace the extra arguments used for assist queries
  --fuzz-cmd \"...\"      fuzzer command (default: \"cargo +nightly fuzz\")
  --engine NAME         fuzz with `libfuzzer` (default, through cargo-fuzz) or `libafl`
                        (kfuzz-libafl: comparison-aware, much faster per input; built
                        with cargo using the toolchain of --fuzz-cmd, +nightly by default)

exit status: 0 success. 1 an error, an interrupt, or (fuzz) a fuzz command that
could not run. 2 (fuzz) a crash was found.";

// Check these against your Kani version: unstable flag names have changed over time.
const DEFAULT_KANI_ARGS: &str = "-Z function-contracts -Z concrete-playback --concrete-playback=print";
// Reachability queries don't need complete unwinding: any input found within a
// small bound is a real input. "Not found" is NOT a proof of unreachability.
const DEFAULT_ASSIST_ARGS: &str = "--unwind 8 --no-unwinding-checks";

struct Opts {
    root: PathBuf,
    harness: Option<String>,
    timeout: u64,
    fuzz_time: u64,
    jobs: Option<usize>,
    all: bool,
    no_reach: bool,
    kani_args: Vec<String>,
    assist_args: Vec<String>,
    fuzz_cmd: Vec<String>,
    engine: Engine,
    positional: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Engine {
    Libfuzzer,
    Libafl,
}

fn split(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        root: PathBuf::from("."),
        harness: None,
        timeout: 60,
        fuzz_time: 300,
        jobs: None,
        all: false,
        no_reach: false,
        kani_args: split(DEFAULT_KANI_ARGS),
        assist_args: split(DEFAULT_ASSIST_ARGS),
        fuzz_cmd: split("cargo +nightly fuzz"),
        engine: Engine::Libfuzzer,
        positional: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |flag: &str| it.next().cloned().ok_or(format!("{flag} needs a value"));
        match a.as_str() {
            "--root" => o.root = PathBuf::from(val(a)?),
            "--harness" => o.harness = Some(val(a)?),
            "--timeout" => o.timeout = val(a)?.parse().map_err(|_| "--timeout: not a number")?,
            "--fuzz-time" => o.fuzz_time = val(a)?.parse().map_err(|_| "--fuzz-time: not a number")?,
            "-j" | "--jobs" => {
                let n: usize = val(a)?.parse().map_err(|_| format!("{a}: not a number"))?;
                if n == 0 {
                    return Err(format!("{a}: must be at least 1"));
                }
                o.jobs = Some(n);
            }
            "--all" => o.all = true,
            "--no-reach" => o.no_reach = true,
            "--kani-args" => o.kani_args = split(&val(a)?),
            "--assist-args" => o.assist_args = split(&val(a)?),
            "--fuzz-cmd" => o.fuzz_cmd = split(&val(a)?),
            "--engine" => {
                o.engine = match val(a)?.as_str() {
                    "libfuzzer" => Engine::Libfuzzer,
                    "libafl" => Engine::Libafl,
                    other => return Err(format!("--engine: `{other}` is not `libfuzzer` or `libafl`")),
                }
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n\n{USAGE}")),
            _ => o.positional.push(a.clone()),
        }
    }
    Ok(o)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "kfuzz") {
        args.remove(0); // invoked as `cargo kfuzz ...`
    }
    let result: Result<i32, String> = match args.split_first() {
        None => Err(USAGE.to_string()),
        Some((cmd, rest)) => parse_opts(rest).and_then(|o| match cmd.as_str() {
            "init" => init(&o).map(|()| 0),
            "triage" => triage(&o).map(|()| 0),
            "fuzz" => fuzz(&o),
            "assist" => assist(&o).map(|()| 0),
            "help" | "-h" | "--help" => {
                println!("{USAGE}");
                Ok(0)
            }
            other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
        }),
    };
    match result {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn state_dir(o: &Opts) -> PathBuf {
    o.root.join(".kfuzz")
}

fn corpus_dir(o: &Opts, harness: &str) -> PathBuf {
    o.root.join("fuzz").join("corpus").join(harness)
}

fn targets_path(o: &Opts, harness: &str) -> PathBuf {
    state_dir(o).join("targets").join(format!("{harness}.txt"))
}

fn selected(o: &Opts) -> Result<Vec<discover::Harness>, String> {
    let all = discover::find(&o.root)?;
    if all.is_empty() {
        return Err("no #[kfuzz::harness] functions found under src/".into());
    }
    let Some(want) = &o.harness else { return Ok(all) };
    let known: Vec<String> = all.iter().map(|h| h.name.clone()).collect();
    // Short name or module-qualified (`proofs::check_rle`); short names are unique.
    let hit: Vec<_> = all.into_iter().filter(|x| &x.name == want || &x.qualified() == want).collect();
    if hit.is_empty() {
        return Err(format!("no harness named `{want}`; found: {}", known.join(", ")));
    }
    Ok(hit)
}

// ---------------------------------------------------------------- init

fn init(o: &Opts) -> Result<(), String> {
    let manifest_path = o.root.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let pkg = util::package_name(&manifest).ok_or("no [package] name in Cargo.toml")?;
    let krate = pkg.replace('-', "_");
    let harnesses = selected(o)?;

    let fuzz = o.root.join("fuzz");
    fs::create_dir_all(fuzz.join("fuzz_targets")).map_err(|e| e.to_string())?;

    let mut names = Vec::new();
    for h in &harnesses {
        let path = if h.module.is_empty() { format!("{krate}::{}", h.name) } else { format!("{krate}::{}::{}", h.module, h.name) };
        let target = gen::fuzz_target(&path, &h.file.display().to_string());
        fs::write(fuzz.join("fuzz_targets").join(format!("{}.rs", h.name)), target).map_err(|e| e.to_string())?;
        fs::create_dir_all(corpus_dir(o, &h.name)).map_err(|e| e.to_string())?;
        names.push(h.name.clone());
        println!("  target {path}");
    }
    let toml = gen::cargo_toml(&pkg, &util::kfuzz_dep_line(&manifest), &util::kfuzz_libafl_dep_line(&manifest), &names);
    fs::write(fuzz.join("Cargo.toml"), toml).map_err(|e| e.to_string())?;
    println!("wrote {} fuzz target(s) to {}", harnesses.len(), fuzz.display());
    Ok(())
}

// ---------------------------------------------------------------- triage

/// Runs Kani on one harness and records everything that depends on it: the log,
/// the seeds Kani's inputs become, and the targets file.
fn triage_one(o: &Opts, h: &discover::Harness) -> Result<(Verdict, usize), String> {
    let state = state_dir(o);
    let run = kani::run(&o.root, &h.qualified(), o.timeout, &o.kani_args)?;
    fs::write(state.join("logs").join(format!("{}.log", h.name)), &run.raw).map_err(|e| e.to_string())?;
    let verdict = triage::classify(&run);

    // Every concrete input Kani produced is a valid, precondition-respecting
    // starting point for the fuzzer.
    let mut seeds = 0;
    for pb in &run.playbacks {
        if util::write_seed(&corpus_dir(o, &h.name), "kani", &pb.concat())? {
            seeds += 1;
        }
    }
    let targets_file = targets_path(o, &h.name);
    if let Verdict::Inconclusive { targets, .. } = &verdict {
        let mut text = targets.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        fs::write(&targets_file, text).map_err(|e| e.to_string())?;
    } else {
        // `fuzz` reads this file, so a harness that is now proved (or has a
        // counterexample) must not keep targets from an earlier inconclusive run.
        let _ = fs::remove_file(&targets_file);
    }
    Ok((verdict, seeds))
}

fn triage(o: &Opts) -> Result<(), String> {
    let harnesses = selected(o)?;
    let state = state_dir(o);
    fs::create_dir_all(state.join("targets")).map_err(|e| e.to_string())?;
    fs::create_dir_all(state.join("logs")).map_err(|e| e.to_string())?;

    // CBMC can use a lot of memory, so by default only half the CPUs run Kani at once.
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let workers = o.jobs.unwrap_or((cpus / 2).max(1)).clamp(1, harnesses.len());
    let parallel = workers > 1;
    if parallel {
        eprintln!("triaging {} harness(es), {workers} at a time, up to {}s each", harnesses.len(), o.timeout);
    }

    let next = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let print = Mutex::new(());
    let done: Mutex<Vec<(usize, triage::Row)>> = Mutex::new(Vec::new());
    let error: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(h) = harnesses.get(i) else { break };
                    if parallel {
                        eprintln!("start  {}", h.name);
                    } else {
                        eprint!("kani {:<28} ", h.name);
                    }
                    let started = Instant::now();
                    match triage_one(o, h) {
                        Ok((verdict, seeds)) => {
                            lock(&done).push((i, triage::Row::new(&h.name, &verdict)));
                            let n = finished.fetch_add(1, Ordering::SeqCst) + 1;
                            let _p = lock(&print);
                            if parallel {
                                eprintln!("[{n}/{}] {}: {} seeds+{seeds} ({}s)", harnesses.len(), h.name, verdict.label(), started.elapsed().as_secs());
                            } else {
                                eprintln!("{:<15} seeds+{seeds}", verdict.label());
                            }
                        }
                        Err(e) => {
                            if !parallel {
                                eprintln!("{e}");
                            }
                            stop.store(true, Ordering::SeqCst);
                            lock(&error).get_or_insert(e);
                        }
                    }
                }
            });
        }
    });

    // Merge whatever finished into the earlier results, even if the run was
    // interrupted or failed part-way: a long run shouldn't lose its finished work.
    // Rows are in harness order whatever order they completed in.
    let mut fresh: Vec<(usize, triage::Row)> = std::mem::take(&mut *lock(&done));
    fresh.sort_by_key(|(i, _)| *i);
    let fresh: Vec<triage::Row> = fresh.into_iter().map(|(_, r)| r).collect();
    let tsv = state.join("triage.tsv");
    let old = triage::parse_rows(&fs::read_to_string(&tsv).unwrap_or_default());
    let order: Vec<String> = discover::find(&o.root)?.into_iter().map(|h| h.name).collect();
    let rows = triage::merge_rows(&order, old, fresh.clone());
    if !fresh.is_empty() {
        // Write-then-rename so an interrupted run can't leave a truncated table behind.
        let tmp = state.join("triage.tsv.tmp");
        fs::write(&tmp, triage::format_rows(&rows)).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &tsv).map_err(|e| e.to_string())?;
    }
    if let Some(e) = lock(&error).take() {
        if !fresh.is_empty() {
            eprintln!("{} of {} harness(es) finished; their results were saved to {}", fresh.len(), harnesses.len(), tsv.display());
        }
        return Err(e);
    }

    println!("\n{:<28} {:<15} detail", "harness", "verdict");
    for r in &rows {
        println!("{:<28} {:<15} {}", r.name, r.label, r.detail);
    }
    let kept: Vec<&str> = rows.iter().filter(|r| !fresh.iter().any(|f| f.name == r.name)).map(|r| r.name.as_str()).collect();
    if !kept.is_empty() {
        println!("\n(not re-run; earlier verdicts kept for: {})", kept.join(", "));
    }
    println!("\nlogs: {}/logs   targets: {}/targets", state.display(), state.display());
    Ok(())
}

fn read_triage(o: &Opts) -> Result<Vec<(String, String)>, String> {
    let path = state_dir(o).join("triage.tsv");
    let text = fs::read_to_string(&path).map_err(|_| "no triage results yet; run `cargo kfuzz triage` first".to_string())?;
    Ok(triage::parse_rows(&text).into_iter().map(|r| (r.name, r.label)).collect())
}

// ---------------------------------------------------------------- fuzz

/// One harness to fuzz, with what `triage` recorded for it.
struct FuzzJob {
    name: String,
    verdict: String,
    targets: Vec<reach::Target>,
    unlocated: usize,
}

#[derive(Default)]
struct Findings {
    crashed: Vec<String>,
    /// Fuzz commands that failed without finding anything (build error, missing tool).
    failed: Vec<String>,
}

/// Added to `--fuzz-time` as the runner's own safety timeout, to cover building the target.
const BUILD_SLACK: u64 = 1200;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Exit status of `cargo kfuzz fuzz`: 0 when every harness ran clean, 2 when a crash
/// was found (the actionable result, so it wins), 1 for anything else that went
/// wrong: a fuzz command that could not run, an error, an interrupt.
const EXIT_FAILED: i32 = 1;
const EXIT_CRASHES: i32 = 2;

fn fuzz(o: &Opts) -> Result<i32, String> {
    if o.fuzz_cmd.is_empty() {
        return Err("--fuzz-cmd is empty".into());
    }
    let results = read_triage(o)?;
    if let Some(h) = &o.harness {
        if !results.iter().any(|(n, _)| n == h) {
            return Err(format!("no triage result for `{h}`; run `cargo kfuzz triage --harness {h}` first"));
        }
    }
    let jobs: Vec<FuzzJob> = results
        .into_iter()
        .filter(|(name, verdict)| !(o.harness.as_ref().is_some_and(|h| h != name) || (verdict == "proved" && !o.all)))
        .map(|(name, verdict)| {
            let (targets, unlocated) = read_targets(o, &name);
            FuzzJob { name, verdict, targets, unlocated }
        })
        .collect();

    if o.engine == Engine::Libafl && !jobs.is_empty() {
        build_libafl(o, &jobs)?;
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let workers = o.jobs.unwrap_or(cpus).clamp(1, jobs.len().max(1));
    let found = if workers == 1 { fuzz_sequential(o, &jobs)? } else { fuzz_parallel(o, &jobs, workers)? };

    if found.crashed.is_empty() && found.failed.is_empty() {
        println!("no crashes");
    }
    if !found.crashed.is_empty() {
        println!("crashes in: {}  (inputs under fuzz/artifacts/<harness>/)", found.crashed.join(", "));
    }
    if !found.failed.is_empty() {
        println!("could not run: {}  (see .kfuzz/logs/fuzz-<harness>.log)", found.failed.join(", "));
    }
    Ok(if !found.crashed.is_empty() {
        EXIT_CRASHES
    } else if !found.failed.is_empty() {
        EXIT_FAILED
    } else {
        0
    })
}

fn record(found: &mut Findings, name: &str, kind: fuzzout::Kind) {
    match kind {
        fuzzout::Kind::Crash => found.crashed.push(name.to_string()),
        fuzzout::Kind::Failed => found.failed.push(name.to_string()),
        fuzzout::Kind::Clean => {}
    }
}

/// One harness at a time, with the fuzzer's own output live on the terminal.
fn fuzz_sequential(o: &Opts, jobs: &[FuzzJob]) -> Result<Findings, String> {
    let mut found = Findings::default();
    for job in jobs {
        println!("fuzz {} ({}) for {}s", job.name, job.verdict, o.fuzz_time);
        if !job.targets.is_empty() {
            let list: Vec<String> = job.targets.iter().map(|t| t.label()).collect();
            println!("  triage targets: {}", list.join(", "));
        }
        let kind = fuzz_one(o, job, true, &mut |l| println!("{l}"))?;
        record(&mut found, &job.name, kind);
    }
    Ok(found)
}

/// Several harnesses at once. Each fuzzer is its own process group under `proc::run`
/// (so an interrupt stops them all), its output goes to `.kfuzz/logs/fuzz-<h>.log`,
/// and a short summary block is printed as each one finishes.
fn fuzz_parallel(o: &Opts, jobs: &[FuzzJob], workers: usize) -> Result<Findings, String> {
    let rounds = jobs.len().div_ceil(workers) as u64;
    println!(
        "fuzzing {} harness(es), {workers} at a time, {}s each (about {}s in all); raw output in {}/logs/fuzz-<harness>.log",
        jobs.len(),
        o.fuzz_time,
        rounds * o.fuzz_time,
        state_dir(o).display()
    );
    fs::create_dir_all(state_dir(o).join("logs")).map_err(|e| e.to_string())?;

    let next = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let print = Mutex::new(());
    let kinds: Mutex<Vec<Option<fuzzout::Kind>>> = Mutex::new(vec![None; jobs.len()]);
    let error: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(job) = jobs.get(i) else { break };
                    {
                        let _p = lock(&print);
                        println!("start  {} ({})", job.name, job.verdict);
                        if !job.targets.is_empty() {
                            let list: Vec<String> = job.targets.iter().map(|t| t.label()).collect();
                            println!("         triage targets: {}", list.join(", "));
                        }
                    }
                    let started = Instant::now();
                    let mut lines: Vec<String> = Vec::new();
                    match fuzz_one(o, job, false, &mut |l| lines.push(l)) {
                        Ok(kind) => {
                            lock(&kinds)[i] = Some(kind);
                            let n = finished.fetch_add(1, Ordering::SeqCst) + 1;
                            // One block per harness, so concurrent finishes don't interleave.
                            let _p = lock(&print);
                            println!("[{n}/{}] {}: {} ({}s)", jobs.len(), job.name, kind.label(), started.elapsed().as_secs());
                            for l in lines {
                                println!("  {l}");
                            }
                        }
                        Err(e) => {
                            stop.store(true, Ordering::SeqCst);
                            lock(&error).get_or_insert(e);
                        }
                    }
                }
            });
        }
    });

    if let Some(e) = lock(&error).take() {
        return Err(e);
    }
    let mut found = Findings::default();
    for (job, kind) in jobs.iter().zip(lock(&kinds).iter()) {
        if let Some(kind) = kind {
            record(&mut found, &job.name, *kind);
        }
    }
    Ok(found)
}

/// Runs one harness and reports on it through `say`: the fuzzer's output goes to the
/// terminal as it arrives when `live` (a single harness), otherwise only into the
/// log, with a short summary. Either way the output is captured, classified and
/// logged. `Err` is fatal (interrupted, or the command couldn't be started); a crash
/// is a normal result.
fn fuzz_one(o: &Opts, job: &FuzzJob, live: bool, say: &mut dyn FnMut(String)) -> Result<fuzzout::Kind, String> {
    let (cmd, margin) = fuzz_command(o, job)?;
    let limit = Duration::from_secs(o.fuzz_time + margin);
    let run = if live { proc::run_live } else { proc::run };
    let out = run(cmd, limit, Duration::from_secs(10)).map_err(|e| match e {
        proc::RunError::Spawn(e) => format!("could not run {}: {e}", o.fuzz_cmd.join(" ")),
        proc::RunError::Interrupted => e.to_string(),
    })?;

    fs::create_dir_all(state_dir(o).join("logs")).map_err(|e| e.to_string())?;
    let log = state_dir(o).join("logs").join(format!("fuzz-{}.log", job.name));
    fs::write(&log, &out.output).map_err(|e| format!("write {}: {e}", log.display()))?;
    let kind = fuzzout::classify(out.success, out.timed_out, &out.output);
    if out.timed_out {
        say(format!("  killed: no result within {}s (--fuzz-time plus a safety margin)", o.fuzz_time + margin));
    }
    if live {
        say(format!("  result: {}", kind.label()));
    } else {
        for l in fuzzout::summarize(kind, &out.output) {
            say(format!("  {l}"));
        }
    }
    say(format!("  log: {}", log.display()));
    if !o.no_reach {
        report_reach(o, &job.name, &job.targets, job.unlocated, say)?;
    }
    Ok(kind)
}

/// The command that fuzzes one harness, and the safety margin (seconds) added to
/// `--fuzz-time` before the runner gives up on it: building is part of `cargo fuzz run`,
/// but `--engine libafl` builds all its targets beforehand (`build_libafl`).
fn fuzz_command(o: &Opts, job: &FuzzJob) -> Result<(Command, u64), String> {
    match o.engine {
        Engine::Libfuzzer => {
            let (prog, base) = o.fuzz_cmd.split_first().ok_or("--fuzz-cmd is empty")?;
            let mut cmd = Command::new(prog);
            cmd.args(base).args(["run", &job.name, "--", &format!("-max_total_time={}", o.fuzz_time)]).current_dir(&o.root);
            Ok((cmd, BUILD_SLACK))
        }
        Engine::Libafl => {
            let root = absolute(&o.root)?;
            let artifacts = root.join("fuzz").join("artifacts").join(&job.name);
            fs::create_dir_all(&artifacts).map_err(|e| format!("create {}: {e}", artifacts.display()))?;
            let mut cmd = Command::new(libafl_bin(&root, &job.name));
            cmd.arg(format!("-max_total_time={}", o.fuzz_time))
                .arg(format!("-artifact_prefix={}/", artifacts.display()))
                .arg(root.join("fuzz").join("corpus").join(&job.name))
                .current_dir(&root);
            Ok((cmd, 60))
        }
    }
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Where `build_libafl` puts the binary of a harness.
fn libafl_bin(root: &Path, harness: &str) -> PathBuf {
    root.join("fuzz").join("target").join(gen::LIBAFL_PROFILE).join(harness)
}

/// The toolchain selector of `--fuzz-cmd` (`+nightly` by default): instrumentation
/// flags and `-Zprofile-rustflags` need nightly.
fn toolchain(o: &Opts) -> String {
    o.fuzz_cmd.iter().find(|a| a.starts_with('+')).cloned().unwrap_or_else(|| "+nightly".into())
}

/// Builds the `--engine libafl` binaries of all `jobs` in one cargo invocation.
fn build_libafl(o: &Opts, jobs: &[FuzzJob]) -> Result<(), String> {
    let root = absolute(&o.root)?;
    let mut cmd = Command::new("cargo");
    cmd.arg(toolchain(o))
        .args(["build", "--profile", gen::LIBAFL_PROFILE, "-Zprofile-rustflags", "--no-default-features", "--features", "libafl"])
        .arg("--target-dir")
        .arg(root.join("fuzz").join("target"))
        .current_dir(root.join("fuzz"));
    for j in jobs {
        cmd.args(["--bin", &j.name]);
    }
    println!("building {} libafl target(s) (log: {}/logs/build-libafl.log)", jobs.len(), state_dir(o).display());
    let out = proc::run(cmd, Duration::from_secs(BUILD_SLACK), Duration::from_secs(10)).map_err(|e| match e {
        proc::RunError::Spawn(e) => format!("could not run cargo: {e}"),
        proc::RunError::Interrupted => e.to_string(),
    })?;
    fs::create_dir_all(state_dir(o).join("logs")).map_err(|e| e.to_string())?;
    let log = state_dir(o).join("logs").join("build-libafl.log");
    fs::write(&log, &out.output).map_err(|e| format!("write {}: {e}", log.display()))?;
    if !out.success {
        let tail: Vec<&str> = out.output.lines().rev().take(15).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        let hint = if out.output.contains("kfuzz-libafl") { "" } else { "\n(was fuzz/ generated by this version? run `cargo kfuzz init` again)" };
        return Err(format!(
            "building the libafl targets failed{}:\n{}\n(full log: {}){hint}",
            if out.timed_out { " (timed out)" } else { "" },
            tail.join("\n"),
            log.display()
        ));
    }
    Ok(())
}

/// The locations `triage` recorded for a harness (empty if none, or never triaged
/// as inconclusive), and how many entries had no usable `file:line`.
fn read_targets(o: &Opts, harness: &str) -> (Vec<reach::Target>, usize) {
    fs::read_to_string(targets_path(o, harness)).map(|t| reach::parse_targets(&t)).unwrap_or_default()
}

/// After fuzzing: which target lines does the corpus now reach? Unreached ones are
/// what `assist` is for, so say the command. Lines go to `say` (the terminal when
/// fuzzing one harness at a time, a per-harness buffer when in parallel). Problems
/// here never fail the run.
fn report_reach(o: &Opts, harness: &str, targets: &[reach::Target], unlocated: usize, say: &mut dyn FnMut(String)) -> Result<(), String> {
    if unlocated > 0 {
        say(format!("  ({unlocated} triage target(s) have no source line and are ignored)"));
    }
    if targets.is_empty() {
        return Ok(());
    }
    let scratch = state_dir(o).join("reach").join(harness);
    fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
    say(format!("  checking which of the {} target line(s) the corpus reaches ...", targets.len()));
    let m = match reach::measure(&o.root, &o.fuzz_cmd, harness, &scratch)? {
        reach::Measure::Done(m) => m,
        reach::Measure::Unavailable(why) => {
            say(format!("  reach check skipped: {why}"));
            return Ok(());
        }
    };

    let results = reach::check(&o.root, targets, &m.lcov);
    let mut tsv = String::new();
    for (t, r) in &results {
        let hits = if let reach::Reach::Hit(n) = r { *n } else { 0 };
        tsv.push_str(&format!("{}\t{}\t{hits}\n", t.label(), r.label()));
        say(match r {
            reach::Reach::Hit(n) => format!("    {:<28} reached ({n} hits)", t.label()),
            reach::Reach::Missed => format!("    {:<28} NOT reached   -> cargo kfuzz assist {harness} {}", t.label(), t.label()),
            reach::Reach::NoData => format!("    {:<28} no line data (blank, comment, or not compiled in)", t.label()),
        });
    }
    fs::write(scratch.parent().unwrap_or(&scratch).join(format!("{harness}.tsv")), tsv).map_err(|e| e.to_string())?;
    if m.crashing > 0 {
        say(format!(
            "    note: {} of {} corpus inputs crash the harness and are not counted; a line only they reach shows as NOT reached",
            m.crashing, m.corpus
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- assist

/// Restores the edited source file even if Kani fails.
struct Restore {
    path: PathBuf,
    original: String,
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = fs::write(&self.path, &self.original) {
            eprintln!("error: could not restore {}: {e}; a backup is in .kfuzz/backup/", self.path.display());
        }
    }
}

const MARKER: &str = "kfuzz-assist: reached";

fn assist(o: &Opts) -> Result<(), String> {
    let [harness, loc] = o.positional.as_slice() else {
        return Err(format!("assist needs <harness> <file:line>\n\n{USAGE}"));
    };
    // Resolve the harness first, before the source file is touched. Short or
    // module-qualified names are accepted; everything keyed by name below uses the short one.
    let all = discover::find(&o.root)?;
    let resolved = all
        .iter()
        .find(|h| &h.name == harness || &h.qualified() == harness)
        .ok_or_else(|| format!("no harness named `{harness}`; found: {}", all.iter().map(|h| h.name.as_str()).collect::<Vec<_>>().join(", ")))?;
    let (harness, qualified) = (resolved.name.as_str(), resolved.qualified());
    let (file, line) = loc.rsplit_once(':').ok_or("expected <file:line>")?;
    let line: usize = line.parse().map_err(|_| "line must be a number")?;
    // Targets are written relative to --root, but a path copied from a raw Kani
    // log is workspace-relative; accept both, preferring the one that exists here.
    let rebased = if o.root.join(file).exists() { None } else { kani::Rebase::detect(&o.root).and_then(|r| r.file(file)) };
    let file = rebased.as_deref().unwrap_or(file);
    let path = o.root.join(file);
    let original = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;

    // Back up first, then splice `assert!(false)` before the target line. A failed
    // assertion always gets a concrete-playback test, which is the input we want.
    let backup = state_dir(o).join("backup");
    fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
    let name = Path::new(file).file_name().ok_or("bad file name")?;
    fs::write(backup.join(name), &original).map_err(|e| e.to_string())?;

    let mut lines: Vec<&str> = original.lines().collect();
    if line == 0 || line > lines.len() {
        return Err(format!("{file} has {} lines", lines.len()));
    }
    let target = lines[line - 1];
    let indent = &target[..target.len() - target.trim_start().len()];
    let probe = format!("{indent}assert!(false, \"{MARKER}\");");
    lines.insert(line - 1, &probe);

    let guard = Restore { path: path.clone(), original: original.clone() };
    fs::write(&path, lines.join("\n") + "\n").map_err(|e| e.to_string())?;

    let mut args = o.kani_args.clone();
    args.extend(o.assist_args.iter().cloned());
    eprintln!("asking Kani for an input reaching {loc} ...");
    let run = kani::run(&o.root, &qualified, o.timeout, &args);
    drop(guard); // restore the source before anything else can fail
    let run = run?;
    let log = state_dir(o).join("logs").join(format!("assist-{harness}.log"));
    fs::create_dir_all(log.parent().unwrap()).map_err(|e| e.to_string())?;
    fs::write(&log, &run.raw).map_err(|e| e.to_string())?;

    // Kani's contract instrumentation clones the function body into several
    // variants, so the probe shows up as several checks (some UNREACHABLE).
    // Any one of them failing means the line was reached.
    let probes: Vec<&kani::Status> =
        run.checks.iter().filter(|c| c.description.contains(MARKER)).map(|c| &c.status).collect();
    let reached = probes.iter().any(|s| **s == kani::Status::Failure);
    match probes.first() {
        Some(_) if reached => {
            let mut n = 0;
            for pb in &run.playbacks {
                if util::write_seed(&corpus_dir(o, harness), "assist", &pb.concat())? {
                    n += 1;
                }
            }
            println!("reached {loc}: added {n} seed(s) to fuzz/corpus/{harness}/");
        }
        _ if run.timed_out => println!("timed out; try a smaller --assist-args bound"),
        Some(_) => println!(
            "not reached within the assist bound ({}); NOT a proof of unreachability",
            o.assist_args.join(" ")
        ),
        None => println!("probe check not found in Kani output; see {}", log.display()),
    }
    Ok(())
}
