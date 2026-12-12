//! cargo-kfuzz: comparison-aware fuzzing of a crate's public functions and of the
//! functions you mark with `#[kfuzz::harness]`.
//!
//!   cargo kfuzz init                      generate fuzz/ targets: your #[kfuzz::harness] fns,
//!                                         plus one auto-harness per public function kfuzz can feed
//!   cargo kfuzz fuzz                      fuzz every target
//!   cargo kfuzz explore                   fuzz + gradient + concolic rounds until nothing new,
//!                                         then the closure report
//!   cargo kfuzz lint                      where the analysis loses track, against kfuzz.toml's deny

mod auto;
mod discover;
mod ci;
mod explore;
mod snapshot;
mod fuzzout;
mod gen;
mod lint;
mod proc;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: cargo kfuzz <init|fuzz|explore|ci|lint> [options]

  init      generate fuzz/: a target per #[kfuzz::harness], and auto-harnesses
  fuzz      fuzz every target for --time seconds
  explore   per target, rounds of the libafl engine with the gradient and concolic
            stages until a round takes no new MIR branch direction (or --time runs
            out); then cut the corpus down to the inputs that keep that coverage, and
            report every branch direction of the crate not taken, with the reason
            (.kfuzz/explore/report.json). Needs what --concolic needs.
  ci        for a pull request: replay the committed corpus against the committed
            snapshots (fuzz/snapshots/), explore the harnesses that reach the
            functions changed since --base, and list their branches no run took
            (.kfuzz/ci/report.json). Needs what explore needs.
  lint      list where the analysis of the crate loses track (dyn calls, opaque std
            calls, nondeterminism, ...); builds what --concolic builds, runs nothing.
            Exit 2 if one is in the `deny` of kfuzz.toml (.kfuzz/lint/report.json).

options:
  --root DIR            crate root (default: .)
  --harness NAME        only this harness: its name, `module::name`, or for an
                        auto-harness the function's path (`parse::header`)
  --no-auto             init: only the #[kfuzz::harness] functions, no auto-harnesses
                        (auto-harnesses read rustdoc's JSON, which needs a nightly
                        toolchain and a library target; skips and expected panics are
                        configured in kfuzz.toml)
  --time SECS           budget per harness (default: 300; explore stops earlier at
                        a fixpoint); --fuzz-time is the same
  --keep-corpus         explore: leave the corpus as the rounds left it (by default
                        it is cut down to the inputs that keep its MIR coverage)
  --record              explore: then write fuzz/snapshots/<harness>.tsv, what each
                        corpus input does (for `ci`; commit it with fuzz/corpus/)
  --base REF            ci: compare with the merge base of REF and HEAD (required)
  --strict              ci: each branch direction of a changed function that no run
                        took is a finding, not a warning
  --accept              ci: rewrite the snapshots with what the corpus does now,
                        after a reviewed behaviour change
  --ci                  init: also write .github/workflows/kfuzz.yml (unless it exists)
  -j, --jobs N          harnesses to run at once (default: all CPUs);
                        1 = one at a time, with live fuzzer output
  --fuzz-cmd \"...\"      fuzzer command (default: \"cargo +nightly fuzz\")
  --engine NAME         fuzz with `libfuzzer` (default, through cargo-fuzz) or `libafl`
                        (kfuzz-libafl: comparison-aware, much faster per input; built
                        with cargo using the toolchain of --fuzz-cmd, +nightly by default)
  --concolic            with --engine libafl: also build each target through `kfuzz-rustc`
                        (a rustc driver that instruments the MIR; needs a nightly with
                        the rustc-dev component and `z3` on the PATH) and let the fuzzer
                        solve for inputs that flip the branches a traced run took

exit status: 0 success. 1 an error, an interrupt, or a fuzz command that
could not run. 2 a crash was found.";

struct Opts {
    root: PathBuf,
    harness: Option<String>,
    fuzz_time: u64,
    jobs: Option<usize>,
    fuzz_cmd: Vec<String>,
    engine: Engine,
    auto: bool,
    concolic: bool,
    /// `--engine` was given (explore refuses libfuzzer, but not the default).
    engine_set: bool,
    keep_corpus: bool,
    /// `--time` was given (`ci` has its own default).
    time_set: bool,
    record: bool,
    base: Option<String>,
    strict: bool,
    accept: bool,
    /// `init --ci`
    ci_workflow: bool,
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
        fuzz_time: 300,
        jobs: None,
        fuzz_cmd: split("cargo +nightly fuzz"),
        engine: Engine::Libfuzzer,
        auto: true,
        concolic: false,
        engine_set: false,
        keep_corpus: false,
        time_set: false,
        record: false,
        base: None,
        strict: false,
        accept: false,
        ci_workflow: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |flag: &str| it.next().cloned().ok_or(format!("{flag} needs a value"));
        match a.as_str() {
            "--root" => o.root = PathBuf::from(val(a)?),
            "--harness" => o.harness = Some(val(a)?),
            "--fuzz-time" | "--time" => {
                o.fuzz_time = val(a)?.parse().map_err(|_| format!("{a}: not a number"))?;
                o.time_set = true;
            }
            "--keep-corpus" => o.keep_corpus = true,
            "--record" => o.record = true,
            "--base" => o.base = Some(val(a)?),
            "--strict" => o.strict = true,
            "--accept" => o.accept = true,
            "--ci" => o.ci_workflow = true,
            "-j" | "--jobs" => {
                let n: usize = val(a)?.parse().map_err(|_| format!("{a}: not a number"))?;
                if n == 0 {
                    return Err(format!("{a}: must be at least 1"));
                }
                o.jobs = Some(n);
            }
            "--timeout" | "--all" | "--no-reach" | "--kani-args" | "--assist-args" => {
                return Err(format!("{a} belonged to the Kani pipeline, which has been removed"));
            }
            "--no-auto" => o.auto = false,
            "--concolic" => o.concolic = true,
            "--fuzz-cmd" => o.fuzz_cmd = split(&val(a)?),
            "--engine" => {
                o.engine_set = true;
                o.engine = match val(a)?.as_str() {
                    "libfuzzer" => Engine::Libfuzzer,
                    "libafl" => Engine::Libafl,
                    other => return Err(format!("--engine: `{other}` is not `libfuzzer` or `libafl`")),
                }
            }
            s => return Err(format!("unknown option {s}\n\n{USAGE}")),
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
            "fuzz" => fuzz(&o),
            "explore" => explore::explore(&o),
            "ci" => ci::ci(&o),
            "lint" => lint::lint(&o),
            "triage" | "assist" => Err(format!("`{cmd}` was part of the Kani pipeline, which has been removed; `cargo kfuzz fuzz` runs everything now")),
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

/// The library's name as code refers to it (`kfuzz-demo` is `kfuzz_demo`); empty when
/// the manifest cannot be read, which only costs `--harness` its crate-name prefix.
fn crate_name(o: &Opts) -> String {
    fs::read_to_string(o.root.join("Cargo.toml")).ok().and_then(|m| util::package_name(&m)).map_or(String::new(), |p| p.replace('-', "_"))
}

fn preview(names: &[String]) -> String {
    const SHOWN: usize = 20;
    match names.len() {
        n if n > SHOWN => format!("{}, and {} more", names[..SHOWN].join(", "), n - SHOWN),
        _ => names.join(", "),
    }
}

/// Does `--harness` select the hand-written harness `h`?
/// Short name or module-qualified (`proofs::check_rle`); short names are unique.
fn wants_hand(o: &Opts, h: &discover::Harness) -> bool {
    o.harness.as_ref().is_none_or(|w| &h.name == w || &h.qualified() == w)
}

/// Names of the fuzz targets to run: the `#[kfuzz::harness]` functions found under
/// `src/`, then the auto-harnesses `init` recorded; `--harness` narrows them.
fn selected(o: &Opts) -> Result<Vec<String>, String> {
    let hand = discover::find(&o.root)?;
    let auto = auto::read_list(&o.root);
    let mut known: Vec<String> = hand.iter().map(|h| h.name.clone()).collect();
    known.extend(auto.iter().map(|a| a.name.clone()));
    if known.is_empty() {
        return Err("no fuzz targets: add #[kfuzz::harness] functions under src/, or run `cargo kfuzz init` to generate auto-harnesses".into());
    }
    let Some(want) = &o.harness else { return Ok(known) };
    let krate = crate_name(o);
    let mut hit: Vec<String> = hand.iter().filter(|h| wants_hand(o, h)).map(|h| h.name.clone()).collect();
    hit.extend(auto.iter().filter(|a| auto::matches(want, &krate, &a.name, &a.path)).map(|a| a.name.clone()));
    if hit.is_empty() {
        return Err(format!("no harness named `{want}`; found: {}", preview(&known)));
    }
    Ok(hit)
}

// ---------------------------------------------------------------- init

fn init(o: &Opts) -> Result<(), String> {
    let manifest_path = o.root.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let pkg = util::package_name(&manifest).ok_or("no [package] name in Cargo.toml")?;
    let krate = pkg.replace('-', "_");

    let all_hand = discover::find(&o.root)?;
    let cfg = auto::Config::load(&o.root)?;
    let found = if o.auto {
        let json = auto::run_rustdoc(&o.root, &toolchain(o), &pkg)?;
        let doc = auto::load(&json)?;
        let has_harness: Vec<String> = all_hand.iter().map(|h| h.target.clone()).filter(|t| !t.is_empty()).collect();
        auto::discover(&doc, &cfg, &has_harness)
    } else {
        auto::Found::default()
    };
    let hand: Vec<discover::Harness> = all_hand.into_iter().filter(|h| wants_hand(o, h)).collect();
    let targets: Vec<auto::Target> = found
        .targets
        .into_iter()
        .filter(|t| o.harness.as_ref().is_none_or(|w| auto::matches(w, &krate, &t.name, &t.path)))
        .collect();
    if let Some(clash) = targets.iter().find(|t| hand.iter().any(|h| h.name == t.name)) {
        return Err(format!("the harness name `{}` is also the name kfuzz gives the auto-harness for `{}`: rename the harness", clash.name, clash.path));
    }
    if hand.is_empty() && targets.is_empty() {
        for s in &found.skipped {
            println!("  skip   {}: {}", s.path, s.reason);
        }
        return Err(match &o.harness {
            Some(w) => format!("no harness named `{w}`"),
            None if o.auto => format!("no fuzz targets: no #[kfuzz::harness] functions, and none of the {} public function(s) of `{pkg}` can be fed by kfuzz (see the skipped list above)", found.skipped.len()),
            None => "no #[kfuzz::harness] functions found under src/ (without --no-auto there are auto-harnesses for public functions)".into(),
        });
    }

    let fuzz = o.root.join("fuzz");
    let targets_dir = fuzz.join("fuzz_targets");
    fs::create_dir_all(&targets_dir).map_err(|e| e.to_string())?;
    remove_stale_auto_targets(&targets_dir);

    let mut names = Vec::new();
    for h in &hand {
        let path = if h.module.is_empty() { format!("{krate}::{}", h.name) } else { format!("{krate}::{}::{}", h.module, h.name) };
        let target = gen::fuzz_target(&path, &h.file.display().to_string());
        fs::write(targets_dir.join(format!("{}.rs", h.name)), target).map_err(|e| e.to_string())?;
        fs::create_dir_all(corpus_dir(o, &h.name)).map_err(|e| e.to_string())?;
        names.push(h.name.clone());
        println!("  target {path}{}", if h.is_async { "  (async)" } else { "" });
    }
    for t in &targets {
        fs::write(targets_dir.join(format!("{}.rs", t.name)), gen::auto_target(&krate, t)).map_err(|e| e.to_string())?;
        fs::create_dir_all(corpus_dir(o, &t.name)).map_err(|e| e.to_string())?;
        names.push(t.name.clone());
        let mut notes = Vec::new();
        if t.is_async {
            notes.push(if t.expect_hang { "async, may hang" } else { "async" });
        }
        if t.expect_panic {
            notes.push("panics expected");
        }
        if t.pre.is_some() {
            notes.push("precondition filtered");
        }
        let notes = if notes.is_empty() { String::new() } else { format!("  ({})", notes.join(", ")) };
        println!("  auto   {krate}::{}{notes}", t.path);
    }
    if o.auto {
        auto::write_list(&o.root, &targets)?;
    } else {
        auto::clear_list(&o.root);
    }
    for s in &found.skipped {
        println!("  skip   {}: {}", s.path, s.reason);
    }
    let tokio = hand.iter().any(|h| h.is_async) || targets.iter().any(|t| t.is_async);
    let deps_from = util::manifest_with_kfuzz(&manifest, util::kfuzz_checkout().as_deref());
    let toml = gen::cargo_toml(&pkg, &util::kfuzz_dep_line(&deps_from), &util::kfuzz_libafl_dep_line(&deps_from), &util::kfuzz_sym_dep_line(&deps_from), &names, tokio, &cfg.instrument);
    fs::write(fuzz.join("Cargo.toml"), toml).map_err(|e| e.to_string())?;
    println!(
        "wrote {} fuzz target(s) to {}: {} hand-written, {} auto ({} public function(s) skipped)",
        hand.len() + targets.len(),
        fuzz.display(),
        hand.len(),
        targets.len(),
        found.skipped.len()
    );
    if o.ci_workflow {
        ci::write_workflow(&o.root)?;
    }
    Ok(())
}

/// Auto-harness targets of an earlier `init`: functions since removed, or `--no-auto`. Only
/// files carrying the generated mark go, so a hand-written target named `auto_*` stays.
fn remove_stale_auto_targets(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let is_auto = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("auto_") && n.ends_with(".rs"));
        if is_auto && fs::read_to_string(&p).is_ok_and(|t| t.contains(auto::GENERATED_MARK)) {
            let _ = fs::remove_file(&p);
        }
    }
}

// ---------------------------------------------------------------- fuzz

/// One harness to fuzz.
struct FuzzJob {
    name: String,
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
    if o.concolic && o.engine != Engine::Libafl {
        return Err("--concolic needs --engine libafl: the concolic stage is part of that engine".into());
    }
    let jobs: Vec<FuzzJob> = selected(o)?.into_iter().map(|name| FuzzJob { name }).collect();

    if o.engine == Engine::Libafl && !jobs.is_empty() {
        build_libafl(o, &jobs)?;
        if o.concolic {
            build_concolic(o, &jobs)?;
        }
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
        println!("fuzz {} for {}s", job.name, o.fuzz_time);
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
    let kinds = run_jobs(jobs, workers, &|job, say| fuzz_one(o, job, false, say), &|kind| kind.label().to_string())?;
    let mut found = Findings::default();
    for (job, kind) in jobs.iter().zip(kinds.iter()) {
        if let Some(kind) = kind {
            record(&mut found, &job.name, *kind);
        }
    }
    Ok(found)
}

/// What `run_jobs` runs per job: the job, and a sink for the lines to print under it.
type JobFn<'a, T> = dyn Fn(&FuzzJob, &mut dyn FnMut(String)) -> Result<T, String> + Sync + 'a;

/// Runs `work` on each job, `workers` at a time, and prints one block per job as it
/// finishes: `[n/N] name: <head of its result> (seconds)`, then the lines it said (so
/// concurrent finishes don't interleave). The first `Err` stops the jobs not yet started
/// and is returned; otherwise each job's result, in job order.
fn run_jobs<T: Send>(
    jobs: &[FuzzJob],
    workers: usize,
    work: &JobFn<'_, T>,
    head: &(dyn Fn(&T) -> String + Sync),
) -> Result<Vec<Option<T>>, String> {
    let next = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let print = Mutex::new(());
    let results: Mutex<Vec<Option<T>>> = Mutex::new((0..jobs.len()).map(|_| None).collect());
    let error: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(job) = jobs.get(i) else { break };
                    {
                        let _p = lock(&print);
                        println!("start  {}", job.name);
                    }
                    let started = Instant::now();
                    let mut lines: Vec<String> = Vec::new();
                    match work(job, &mut |l| lines.push(l)) {
                        Ok(result) => {
                            let n = finished.fetch_add(1, Ordering::SeqCst) + 1;
                            let _p = lock(&print);
                            println!("[{n}/{}] {}: {} ({}s)", jobs.len(), job.name, head(&result), started.elapsed().as_secs());
                            for l in lines {
                                println!("  {l}");
                            }
                            lock(&results)[i] = Some(result);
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
    Ok(results.into_inner().unwrap_or_else(|e| e.into_inner()))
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
            if has_async_targets(o) {
                // `cargo fuzz` builds with the RUSTFLAGS it is given, plus its own: this is how
                // Tokio and kfuzz see the cfg that seeds the scheduler (the libafl profile
                // sets it per package instead)
                let existing = std::env::var("RUSTFLAGS").unwrap_or_default();
                cmd.env("RUSTFLAGS", format!("{existing} {}", gen::TOKIO_CFG).trim());
            }
            Ok((cmd, BUILD_SLACK))
        }
        Engine::Libafl => {
            let root = absolute(&o.root)?;
            let artifacts = root.join("fuzz").join("artifacts").join(&job.name);
            fs::create_dir_all(&artifacts).map_err(|e| format!("create {}: {e}", artifacts.display()))?;
            let mut cmd = Command::new(libafl_bin(&root, &job.name));
            if o.concolic {
                cmd.arg("-concolic=1").env("KFUZZ_CONCOLIC_BIN", concolic_bin(&root, &job.name)).env("KFUZZ_INVENTORY_DIR", inventory_dir(&root));
            }
            cmd.arg(format!("-max_total_time={}", o.fuzz_time))
                .arg(format!("-artifact_prefix={}/", artifacts.display()))
                .arg(root.join("fuzz").join("corpus").join(&job.name))
                .current_dir(&root);
            Ok((cmd, 60))
        }
    }
}

/// Did `init` generate a fuzz crate with async targets?
fn has_async_targets(o: &Opts) -> bool {
    fs::read_to_string(o.root.join("fuzz").join("Cargo.toml")).is_ok_and(|t| t.contains(gen::TOKIO_MARK))
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Where `build_libafl` puts the binary of a harness.
fn libafl_bin(root: &Path, harness: &str) -> PathBuf {
    root.join("fuzz").join("target").join(gen::LIBAFL_PROFILE).join(harness)
}

/// Where the concolic targets are built: its own target directory, since they are
/// compiled by another compiler (`kfuzz-rustc`) and cargo does not track that.
fn concolic_dir(root: &Path) -> PathBuf {
    root.join("fuzz").join("target").join("concolic")
}

/// Where `build_concolic` puts the binary of a harness.
fn concolic_bin(root: &Path, harness: &str) -> PathBuf {
    concolic_dir(root).join(gen::CONCOLIC_PROFILE).join(harness)
}

/// Where `kfuzz-rustc` writes the branch inventories of the crates it instruments.
fn inventory_dir(root: &Path) -> PathBuf {
    concolic_dir(root).join("inventory")
}

/// The source of `kfuzz-rustc`: next to this tool's own in a checkout, or `KFUZZ_MIR_DIR`.
fn mir_dir() -> Result<PathBuf, String> {
    let dir = std::env::var_os("KFUZZ_MIR_DIR").map_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../kfuzz-mir")), PathBuf::from);
    if dir.join("Cargo.toml").is_file() {
        Ok(dir)
    } else {
        Err(format!("the source of kfuzz-rustc is not at {} (set KFUZZ_MIR_DIR to the kfuzz-mir directory of a kfuzz checkout)", dir.display()))
    }
}

fn run_cargo(mut cmd: Command, what: &str, log: &Path) -> Result<String, String> {
    cmd.stdin(std::process::Stdio::null());
    let out = proc::run(cmd, Duration::from_secs(BUILD_SLACK), Duration::from_secs(10)).map_err(|e| match e {
        proc::RunError::Spawn(e) => format!("could not run cargo: {e}"),
        proc::RunError::Interrupted => e.to_string(),
    })?;
    if let Some(dir) = log.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::write(log, &out.output).map_err(|e| format!("write {}: {e}", log.display()))?;
    if out.success {
        return Ok(out.output);
    }
    let tail: Vec<&str> = out.output.lines().rev().take(15).collect();
    let tail: Vec<&str> = tail.into_iter().rev().collect();
    Err(format!("{what} failed{}:\n{}\n(full log: {})", if out.timed_out { " (timed out)" } else { "" }, tail.join("\n"), log.display()))
}

/// Builds `kfuzz-rustc` and returns its path. It links rustc's own libraries, so it needs
/// a nightly with the `rustc-dev` component, and it is rebuilt only when its source changes.
fn build_driver(o: &Opts) -> Result<PathBuf, String> {
    let dir = mir_dir()?;
    let mut cmd = Command::new("cargo");
    cmd.arg(toolchain(o)).args(["build", "--release", "--manifest-path"]).arg(dir.join("Cargo.toml"));
    println!("building kfuzz-rustc (log: {}/logs/build-driver.log)", state_dir(o).display());
    run_cargo(cmd, "building kfuzz-rustc (it needs a nightly toolchain with the rustc-dev component: `rustup component add rustc-dev --toolchain nightly`)", &state_dir(o).join("logs").join("build-driver.log"))?;
    let bin = dir.join("target").join("release").join("kfuzz-rustc");
    if bin.is_file() {
        Ok(bin)
    } else {
        Err(format!("kfuzz-rustc was built but {} does not exist", bin.display()))
    }
}

/// Builds the concolic binaries of all `jobs` with `kfuzz-rustc` as the compiler wrapper.
/// Only the crate under test, `kfuzz` and the generated targets are instrumented.
fn build_concolic(o: &Opts, jobs: &[FuzzJob]) -> Result<(), String> {
    let root = absolute(&o.root)?;
    let manifest = fs::read_to_string(root.join("Cargo.toml")).map_err(|e| format!("read {}: {e}", root.join("Cargo.toml").display()))?;
    let krate = util::package_name(&manifest).ok_or("no [package] name in Cargo.toml")?.replace('-', "_");
    let driver = build_driver(o)?;
    // cargo notices neither that the compiler wrapper changed nor that the environment it
    // reads did, so a build made by another `kfuzz-rustc`, or for another set of crates, is
    // thrown away
    let instrument = instrument_list(&krate, &auto::Config::load(&root)?.instrument, jobs);
    let stamp = format!("{}|{instrument}|{}", driver_stamp(&driver), std::env::var("KFUZZ_INLINE_THRESHOLD").unwrap_or_default());
    let stamp_file = concolic_dir(&root).join("driver.stamp");
    if fs::read_to_string(&stamp_file).ok().as_deref() != Some(stamp.as_str()) {
        let _ = fs::remove_dir_all(concolic_dir(&root));
    }
    let cargo = || {
        let mut cmd = Command::new("cargo");
        cmd.arg(toolchain(o))
            .args(["build", "--profile", gen::CONCOLIC_PROFILE, "-Zprofile-rustflags", "--message-format=json-render-diagnostics"])
            .arg("--target-dir")
            .arg(concolic_dir(&root))
            .current_dir(root.join("fuzz"))
            .env("RUSTC_WRAPPER", &driver)
            .env("KFUZZ_INSTRUMENT", &instrument)
            .env("KFUZZ_INVENTORY_DIR", inventory_dir(&root))
            .env("CARGO_INCREMENTAL", "0");
        cmd
    };
    let logs = state_dir(o).join("logs");
    // The hooks are in kfuzz-sym, and an instrumented crate that does not use kfuzz would not
    // load it: kfuzz-rustc makes each one load it by path, so it is built first.
    let mut sym = cargo();
    sym.args(["-p", "kfuzz-sym"]);
    let out = run_cargo(sym, "building kfuzz-sym for the concolic targets (was fuzz/ generated by this version? run `cargo kfuzz init` again: the fuzz crate depends on kfuzz-sym now)", &logs.join("build-concolic-runtime.log"))?;
    let rlib = artifact(&out, "kfuzz-sym").ok_or("building kfuzz-sym for the concolic targets: cargo named no library")?;
    let mut cmd = cargo();
    cmd.args(["--no-default-features", "--features", "concolic"]).env("KFUZZ_SYM_RLIB", &rlib);
    for j in jobs {
        cmd.args(["--bin", &j.name]);
    }
    println!("building {} concolic target(s) (log: {}/logs/build-concolic.log)", jobs.len(), state_dir(o).display());
    let out = run_cargo(cmd, "building the concolic targets (was fuzz/ generated by this version? run `cargo kfuzz init` again; the crate under test must build with the nightly of kfuzz-rustc)", &logs.join("build-concolic.log"))?;
    // the targets must link the very kfuzz-sym the crates were made to load: two copies
    // would mean two recorders, and traces missing half their events
    match artifact(&out, "kfuzz-sym") {
        Some(again) if again != rlib => return Err(format!("the concolic build made a second kfuzz-sym ({again}, besides {rlib}): please report this")),
        _ => {}
    }
    fs::create_dir_all(concolic_dir(&root)).map_err(|e| e.to_string())?;
    fs::write(&stamp_file, stamp).map_err(|e| format!("write {}: {e}", stamp_file.display()))
}

/// The library file cargo reported for `package` in its JSON messages: the `.rmeta`
/// when there is one (cargo may leave only a metadata stub in the `.rlib`; the full
/// metadata a dependent crate compiles against is in the `.rmeta`), else the `.rlib`.
fn artifact(cargo_output: &str, package: &str) -> Option<String> {
    cargo_output.lines().filter(|l| l.starts_with('{')).filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).find_map(|v| {
        if v["reason"] != "compiler-artifact" || v["target"]["name"] != package.replace('-', "_") && v["target"]["name"] != package {
            return None;
        }
        let files: Vec<&str> = v["filenames"].as_array()?.iter().filter_map(|f| f.as_str()).collect();
        files.iter().find(|f| f.ends_with(".rmeta")).or_else(|| files.iter().find(|f| f.ends_with(".rlib"))).map(|f| f.to_string())
    })
}

/// The crates `kfuzz-rustc` instruments: the crate under test, the dependencies named by
/// `instrument` in `kfuzz.toml`, `kfuzz`, and each generated
/// target (a binary crate named after its harness, whose `run` decodes the input and calls
/// the function under test: if it were not instrumented, the values would lose their
/// symbolic state at the first call).
fn instrument_list(krate: &str, extra: &[String], jobs: &[FuzzJob]) -> String {
    let mut names = vec![krate.to_string(), "kfuzz".to_string()];
    names.extend(extra.iter().map(|e| e.replace('-', "_")));
    names.extend(jobs.iter().map(|j| j.name.replace('-', "_")));
    names.join(",")
}

/// Identifies one build of the driver: its size and last write.
fn driver_stamp(driver: &Path) -> String {
    let m = fs::metadata(driver).ok();
    let modified = m.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    format!("{}:{modified}", m.map_or(0, |m| m.len()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generated_targets_are_instrumented_with_the_crate_and_kfuzz() {
        let jobs: Vec<FuzzJob> = ["auto_f", "check-g"].iter().map(|n| FuzzJob { name: n.to_string() }).collect();
        assert_eq!(instrument_list("my_crate", &[], &jobs), "my_crate,kfuzz,auto_f,check_g");
        assert_eq!(instrument_list("my_crate", &["my-core".to_string()], &[]), "my_crate,kfuzz,my_core");
        assert_eq!(instrument_list("my_crate", &[], &[]), "my_crate,kfuzz");
    }

    #[test]
    fn the_runtime_library_is_read_from_cargo_s_messages() {
        let out = concat!(
            "   Compiling kfuzz-sym v0.1.0\n",
            r#"{"reason":"compiler-artifact","target":{"name":"kfuzz_sym","kind":["lib"]},"filenames":["/t/deps/libkfuzz_sym-1.rmeta","/t/deps/libkfuzz_sym-1.rlib"]}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"other","kind":["lib"]},"filenames":["/t/deps/libother-2.rlib"]}"#,
            "\n{not json\n",
        );
        assert_eq!(artifact(out, "kfuzz-sym").as_deref(), Some("/t/deps/libkfuzz_sym-1.rmeta"));
        assert_eq!(artifact(out, "other").as_deref(), Some("/t/deps/libother-2.rlib"), "no .rmeta: the .rlib");
        assert_eq!(artifact(out, "missing"), None);
    }

    #[test]
    fn a_rebuilt_driver_has_another_stamp() {
        let dir = std::env::temp_dir().join(format!("kfuzz-stamp-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let driver = dir.join("kfuzz-rustc");
        fs::write(&driver, b"one").unwrap();
        let first = driver_stamp(&driver);
        assert_eq!(first, driver_stamp(&driver), "stable while the file is untouched");
        fs::write(&driver, b"another build").unwrap();
        assert_ne!(first, driver_stamp(&driver));
        assert_eq!(driver_stamp(&dir.join("missing")), "0:0");
        let _ = fs::remove_dir_all(&dir);
    }
}
