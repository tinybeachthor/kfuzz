//! cargo-kfuzz: comparison-aware fuzzing of the functions you mark with `#[kfuzz::harness]`.
//!
//!   cargo kfuzz init                      generate fuzz/ targets from #[kfuzz::harness] fns
//!   cargo kfuzz fuzz                      fuzz every harness

mod discover;
mod fuzzout;
mod gen;
mod proc;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: cargo kfuzz <init|fuzz> [options]

options:
  --root DIR            crate root (default: .)
  --harness NAME        only this harness
  --fuzz-time SECS      fuzzing budget per harness (default: 300)
  -j, --jobs N          harnesses to run at once (default: all CPUs);
                        1 = one at a time, with live fuzzer output
  --fuzz-cmd \"...\"      fuzzer command (default: \"cargo +nightly fuzz\")
  --engine NAME         fuzz with `libfuzzer` (default, through cargo-fuzz) or `libafl`
                        (kfuzz-libafl: comparison-aware, much faster per input; built
                        with cargo using the toolchain of --fuzz-cmd, +nightly by default)

exit status: 0 success. 1 an error, an interrupt, or a fuzz command that
could not run. 2 a crash was found.";

struct Opts {
    root: PathBuf,
    harness: Option<String>,
    fuzz_time: u64,
    jobs: Option<usize>,
    fuzz_cmd: Vec<String>,
    engine: Engine,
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
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |flag: &str| it.next().cloned().ok_or(format!("{flag} needs a value"));
        match a.as_str() {
            "--root" => o.root = PathBuf::from(val(a)?),
            "--harness" => o.harness = Some(val(a)?),
            "--fuzz-time" => o.fuzz_time = val(a)?.parse().map_err(|_| "--fuzz-time: not a number")?,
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
            "--fuzz-cmd" => o.fuzz_cmd = split(&val(a)?),
            "--engine" => {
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
    let jobs: Vec<FuzzJob> = selected(o)?.into_iter().map(|h| FuzzJob { name: h.name }).collect();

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
                        println!("start  {}", job.name);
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
