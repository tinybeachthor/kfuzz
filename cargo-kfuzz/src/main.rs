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
mod kani;
mod proc;
mod reach;
mod triage;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use triage::Verdict;

const USAGE: &str = "\
usage: cargo kfuzz <init|triage|fuzz|assist> [options]

  assist <harness> <file:line>   ask Kani for an input reaching <file:line>

options:
  --root DIR            crate root (default: .)
  --harness NAME        only this harness (triage, fuzz)
  --timeout SECS        Kani budget per harness (default: 60)
  --fuzz-time SECS      fuzzing budget per harness (default: 300)
  --all                 fuzz proved harnesses too
  --no-reach            skip checking which triage targets the corpus reaches
  --kani-args \"...\"     replace the default Kani arguments
  --assist-args \"...\"   replace the extra arguments used for assist queries
  --fuzz-cmd \"...\"      fuzzer command (default: \"cargo +nightly fuzz\")";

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
    all: bool,
    no_reach: bool,
    kani_args: Vec<String>,
    assist_args: Vec<String>,
    fuzz_cmd: Vec<String>,
    positional: Vec<String>,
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
        all: false,
        no_reach: false,
        kani_args: split(DEFAULT_KANI_ARGS),
        assist_args: split(DEFAULT_ASSIST_ARGS),
        fuzz_cmd: split("cargo +nightly fuzz"),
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
            "--all" => o.all = true,
            "--no-reach" => o.no_reach = true,
            "--kani-args" => o.kani_args = split(&val(a)?),
            "--assist-args" => o.assist_args = split(&val(a)?),
            "--fuzz-cmd" => o.fuzz_cmd = split(&val(a)?),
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
    let result = match args.split_first() {
        None => Err(USAGE.to_string()),
        Some((cmd, rest)) => parse_opts(rest).and_then(|o| match cmd.as_str() {
            "init" => init(&o),
            "triage" => triage(&o),
            "fuzz" => fuzz(&o),
            "assist" => assist(&o),
            "help" | "-h" | "--help" => {
                println!("{USAGE}");
                Ok(())
            }
            other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
        }),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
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

    let mut toml = format!(
        "# Generated by cargo-kfuzz. Regenerate with `cargo kfuzz init`.\n\
         [package]\nname = \"{pkg}-fuzz\"\nversion = \"0.0.0\"\npublish = false\nedition = \"2021\"\n\n\
         [package.metadata]\ncargo-fuzz = true\n\n\
         [dependencies]\nlibfuzzer-sys = \"0.4\"\n{pkg} = {{ path = \"..\" }}\n{}\n\n\
         [workspace]\nmembers = [\".\"]\n",
        util::kfuzz_dep_line(&manifest)
    );

    for h in &harnesses {
        let path = if h.module.is_empty() { format!("{krate}::{}", h.name) } else { format!("{krate}::{}::{}", h.module, h.name) };
        let target = format!(
            "#![no_main]\n\
             // Generated by cargo-kfuzz from {file}.\n\
             // Decodes the input in the same order as the harness's kani::any() calls,\n\
             // so Kani's concrete-playback values replay unchanged.\n\
             libfuzzer_sys::fuzz_target!(|data: &[u8]| {{\n    \
                 let mut input = kfuzz::Input::new(data);\n    \
                 {path}(&mut input);\n\
             }});\n",
            file = h.file.display()
        );
        fs::write(fuzz.join("fuzz_targets").join(format!("{}.rs", h.name)), target).map_err(|e| e.to_string())?;
        fs::create_dir_all(corpus_dir(o, &h.name)).map_err(|e| e.to_string())?;
        toml.push_str(&format!(
            "\n[[bin]]\nname = \"{0}\"\npath = \"fuzz_targets/{0}.rs\"\ntest = false\ndoc = false\nbench = false\n",
            h.name
        ));
        println!("  target {path}");
    }
    fs::write(fuzz.join("Cargo.toml"), toml).map_err(|e| e.to_string())?;
    println!("wrote {} fuzz target(s) to {}", harnesses.len(), fuzz.display());
    Ok(())
}

// ---------------------------------------------------------------- triage

fn triage(o: &Opts) -> Result<(), String> {
    let harnesses = selected(o)?;
    let state = state_dir(o);
    fs::create_dir_all(state.join("targets")).map_err(|e| e.to_string())?;
    fs::create_dir_all(state.join("logs")).map_err(|e| e.to_string())?;

    let mut fresh = Vec::new();
    for h in &harnesses {
        eprint!("kani {:<28} ", h.name);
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
        eprintln!("{:<15} seeds+{seeds}", verdict.label());
        fresh.push(triage::Row::new(&h.name, &verdict));
    }

    // Merge into the earlier results: triaging one harness must not forget the rest.
    let tsv = state.join("triage.tsv");
    let old = triage::parse_rows(&fs::read_to_string(&tsv).unwrap_or_default());
    let order: Vec<String> = discover::find(&o.root)?.into_iter().map(|h| h.name).collect();
    let rows = triage::merge_rows(&order, old, fresh.clone());
    // Write-then-rename so an interrupted run can't leave a truncated table behind.
    let tmp = state.join("triage.tsv.tmp");
    fs::write(&tmp, triage::format_rows(&rows)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &tsv).map_err(|e| e.to_string())?;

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

fn fuzz(o: &Opts) -> Result<(), String> {
    let (prog, base) = o.fuzz_cmd.split_first().ok_or("--fuzz-cmd is empty")?;
    let mut crashed = Vec::new();
    let results = read_triage(o)?;
    if let Some(h) = &o.harness {
        if !results.iter().any(|(n, _)| n == h) {
            return Err(format!("no triage result for `{h}`; run `cargo kfuzz triage --harness {h}` first"));
        }
    }
    for (name, verdict) in results {
        if o.harness.as_ref().is_some_and(|h| h != &name) || (verdict == "proved" && !o.all) {
            continue;
        }
        let (targets, unlocated) = read_targets(o, &name);
        println!("fuzz {name} ({verdict}) for {}s", o.fuzz_time);
        if !targets.is_empty() {
            let list: Vec<String> = targets.iter().map(|t| t.label()).collect();
            println!("  triage targets: {}", list.join(", "));
        }
        let status = Command::new(prog)
            .args(base)
            .args(["run", &name, "--", &format!("-max_total_time={}", o.fuzz_time)])
            .current_dir(&o.root)
            .status()
            .map_err(|e| format!("could not run {}: {e}", o.fuzz_cmd.join(" ")))?;
        if !status.success() {
            crashed.push(name.clone());
        }
        if !o.no_reach {
            report_reach(o, &name, &targets, unlocated)?;
        }
    }
    if crashed.is_empty() {
        println!("no crashes");
    } else {
        println!("crashes in: {}  (inputs under fuzz/artifacts/<harness>/)", crashed.join(", "));
    }
    Ok(())
}

/// The locations `triage` recorded for a harness (empty if none, or never triaged
/// as inconclusive), and how many entries had no usable `file:line`.
fn read_targets(o: &Opts, harness: &str) -> (Vec<reach::Target>, usize) {
    fs::read_to_string(targets_path(o, harness)).map(|t| reach::parse_targets(&t)).unwrap_or_default()
}

/// After fuzzing: which target lines does the corpus now reach? Unreached ones are
/// what `assist` is for, so print the command. Problems here never fail the run.
fn report_reach(o: &Opts, harness: &str, targets: &[reach::Target], unlocated: usize) -> Result<(), String> {
    if unlocated > 0 {
        println!("  ({unlocated} triage target(s) have no source line and are ignored)");
    }
    if targets.is_empty() {
        return Ok(());
    }
    let scratch = state_dir(o).join("reach").join(harness);
    fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
    println!("  checking which of the {} target line(s) the corpus reaches ...", targets.len());
    let m = match reach::measure(&o.root, &o.fuzz_cmd, harness, &scratch)? {
        reach::Measure::Done(m) => m,
        reach::Measure::Unavailable(why) => {
            println!("  reach check skipped: {why}");
            return Ok(());
        }
    };

    let results = reach::check(&o.root, targets, &m.lcov);
    let mut tsv = String::new();
    for (t, r) in &results {
        let hits = if let reach::Reach::Hit(n) = r { *n } else { 0 };
        tsv.push_str(&format!("{}\t{}\t{hits}\n", t.label(), r.label()));
        match r {
            reach::Reach::Hit(n) => println!("    {:<28} reached ({n} hits)", t.label()),
            reach::Reach::Missed => {
                println!("    {:<28} NOT reached   -> cargo kfuzz assist {harness} {}", t.label(), t.label())
            }
            reach::Reach::NoData => println!("    {:<28} no line data (blank, comment, or not compiled in)", t.label()),
        }
    }
    fs::write(scratch.parent().unwrap_or(&scratch).join(format!("{harness}.tsv")), tsv).map_err(|e| e.to_string())?;
    if m.crashing > 0 {
        println!(
            "    note: {} of {} corpus inputs crash the harness and are not counted; a line only they reach shows as NOT reached",
            m.crashing, m.corpus
        );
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
