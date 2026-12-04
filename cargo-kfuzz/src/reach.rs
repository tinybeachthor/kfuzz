//! Checks whether the fuzzer's corpus reaches the lines `triage` named as targets.
//!
//! libFuzzer can't be steered toward a line (that's the directed-fuzzing roadmap
//! item), but it can be *measured*: replay the corpus with source coverage on and
//! see which target lines ever execute. The ones that don't are exactly what
//! `cargo kfuzz assist` is for.
//!
//! Pipeline, all through `cargo fuzz` and the LLVM tools that ship with rustc:
//! 1. replay every corpus input against the normal fuzz binary and set aside the
//!    ones that crash (libFuzzer writes no coverage profile for a crashing run, and
//!    Kani counterexample seeds crash by design);
//! 2. `cargo fuzz coverage` over the survivors;
//! 3. `llvm-cov export --format=lcov`, then look the target lines up.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::proc;

/// A `file:line` target, with `file` relative to `--root` as `triage` writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub file: String,
    pub line: u32,
}

impl Target {
    pub fn label(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// Parses a targets file. Entries without a numeric line are counted but dropped:
/// when Kani gives a failing check no location, `triage` records the check's name.
pub fn parse_targets(text: &str) -> (Vec<Target>, usize) {
    let (mut targets, mut skipped) = (Vec::new(), 0);
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match l.rsplit_once(':').and_then(|(f, n)| Some((f, n.parse::<u32>().ok()?))) {
            Some((file, line)) if line > 0 && !file.is_empty() => {
                let t = Target { file: file.to_string(), line };
                if !targets.contains(&t) {
                    targets.push(t);
                }
            }
            _ => skipped += 1,
        }
    }
    (targets, skipped)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Executed this many times across the replayed corpus.
    Hit(u64),
    /// The line has code and no input executed it.
    Missed,
    /// The line isn't in the coverage data (blank, comment, or not compiled in).
    NoData,
}

impl Reach {
    pub fn label(&self) -> &'static str {
        match self {
            Reach::Hit(_) => "reached",
            Reach::Missed => "missed",
            Reach::NoData => "no-data",
        }
    }
}

/// file -> line -> hits.
pub type Lcov = BTreeMap<PathBuf, BTreeMap<u32, u64>>;

pub fn parse_lcov(text: &str) -> Lcov {
    let mut out = Lcov::new();
    let mut cur: Option<PathBuf> = None;
    for l in text.lines() {
        if let Some(p) = l.strip_prefix("SF:") {
            let p = PathBuf::from(p);
            let p = fs::canonicalize(&p).unwrap_or(p);
            out.entry(p.clone()).or_default();
            cur = Some(p);
        } else if let Some(d) = l.strip_prefix("DA:") {
            let mut f = d.split(',');
            if let (Some(file), Some(n), Some(c)) = (&cur, f.next().and_then(|n| n.parse().ok()), f.next().and_then(|c| c.parse::<u64>().ok())) {
                // The same line can appear once per monomorphization.
                *out.entry(file.clone()).or_default().entry(n).or_insert(0) += c;
            }
        } else if l == "end_of_record" {
            cur = None;
        }
    }
    out
}

pub fn check(root: &Path, targets: &[Target], lcov: &Lcov) -> Vec<(Target, Reach)> {
    targets
        .iter()
        .map(|t| {
            let p = root.join(&t.file);
            let p = fs::canonicalize(&p).unwrap_or(p);
            let r = match lcov.get(&p).and_then(|f| f.get(&t.line)) {
                Some(&n) if n > 0 => Reach::Hit(n),
                Some(_) => Reach::Missed,
                None => Reach::NoData,
            };
            (t.clone(), r)
        })
        .collect()
}

pub struct Measured {
    pub lcov: Lcov,
    pub corpus: usize,
    /// Corpus inputs that crash the harness and so aren't counted.
    pub crashing: usize,
}

pub enum Measure {
    Done(Measured),
    /// Couldn't measure (tools missing, empty corpus, build failure): say why and move on.
    Unavailable(String),
}

const REPLAY_TIMEOUT: Duration = Duration::from_secs(20);
const TOOL_TIMEOUT: Duration = Duration::from_secs(900);
const GRACE: Duration = Duration::from_secs(5);

fn tail(s: &str) -> String {
    let lines: Vec<&str> = s.lines().rev().take(6).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
}

/// `rustc --print sysroot` for the toolchain the fuzz command selects (`+nightly`),
/// then the `llvm-cov` under it (installed by `rustup component add llvm-tools-preview`).
fn find_llvm_cov(fuzz_cmd: &[String]) -> Option<PathBuf> {
    let mut c = Command::new("rustc");
    if let Some(tc) = fuzz_cmd.iter().find(|a| a.starts_with('+')) {
        c.arg(tc);
    }
    let out = c.args(["--print", "sysroot"]).output().ok()?;
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    fs::read_dir(sysroot.join("lib").join("rustlib"))
        .ok()?
        .flatten()
        .map(|e| e.path().join("bin").join("llvm-cov"))
        .find(|p| p.is_file())
}

fn subdirs(base: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(base).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    v.sort();
    v
}

pub fn measure(root: &Path, fuzz_cmd: &[String], harness: &str, scratch: &Path) -> Result<Measure, String> {
    let interrupted = |e: proc::RunError| e.to_string();
    let unavailable = |s: String| Ok(Measure::Unavailable(s));

    let Some(llvm_cov) = find_llvm_cov(fuzz_cmd) else {
        return unavailable("llvm-cov not found; install it with `rustup component add llvm-tools-preview --toolchain nightly`".into());
    };
    let (prog, base) = fuzz_cmd.split_first().ok_or("--fuzz-cmd is empty")?;
    let fuzz = |args: &[&str]| {
        let mut c = Command::new(prog);
        c.args(base).args(args).current_dir(root);
        c
    };

    let corpus = root.join("fuzz").join("corpus").join(harness);
    let inputs: Vec<PathBuf> = fs::read_dir(&corpus).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    if inputs.is_empty() {
        return unavailable(format!("no corpus inputs in {}", corpus.display()));
    }

    // 1. The plain fuzz binary, used only to find out which inputs crash.
    let built = proc::run(fuzz(&["build", harness]), TOOL_TIMEOUT, GRACE).map_err(interrupted)?;
    if !built.success {
        return unavailable(format!("`{} build {harness}` failed:\n{}", fuzz_cmd.join(" "), tail(&built.output)));
    }
    let Some(replay) = subdirs(&root.join("fuzz").join("target")).into_iter().map(|t| t.join("release").join(harness)).find(|p| p.is_file()) else {
        return unavailable(format!("built fuzz binary for {harness} not found under fuzz/target"));
    };

    // A crashing replay makes libFuzzer write `crash-<hash>` into its artifact
    // prefix, which defaults to the current directory: send those to the scratch dir.
    let artifacts = scratch.join("artifacts");
    fs::create_dir_all(&artifacts).map_err(|e| e.to_string())?;
    let prefix = format!("-artifact_prefix={}/", artifacts.display());

    // Everything at once if it all passes; otherwise one input at a time.
    let mut all = Command::new(&replay);
    all.arg(&prefix).arg("-runs=0").arg(&corpus);
    let (good_dir, crashing) = if proc::run(all, TOOL_TIMEOUT, GRACE).map_err(interrupted)?.success {
        (corpus.clone(), 0)
    } else {
        let good = scratch.join("good");
        let _ = fs::remove_dir_all(&good);
        fs::create_dir_all(&good).map_err(|e| e.to_string())?;
        let mut crashing = 0;
        for f in &inputs {
            let mut one = Command::new(&replay);
            one.arg(&prefix).arg(f);
            if proc::run(one, REPLAY_TIMEOUT, Duration::from_secs(1)).map_err(interrupted)?.success {
                fs::copy(f, good.join(f.file_name().ok_or("bad corpus file name")?)).map_err(|e| e.to_string())?;
            } else {
                crashing += 1;
            }
        }
        if crashing == inputs.len() {
            return unavailable("every corpus input crashes the harness, so there is no coverage to measure".into());
        }
        (good, crashing)
    };

    // 2. Coverage over the inputs that run to completion.
    // `cargo fuzz` runs inside `root`, so a path relative to our own directory
    // (`--root demo` makes the scratch dir `demo/.kfuzz/...`) would not resolve there.
    let good_dir_s = std::path::absolute(&good_dir).unwrap_or(good_dir.clone()).to_string_lossy().into_owned();
    let cov = proc::run(fuzz(&["coverage", harness, &good_dir_s]), TOOL_TIMEOUT, GRACE).map_err(interrupted)?;
    if !cov.success {
        return unavailable(format!("`{} coverage {harness}` failed:\n{}", fuzz_cmd.join(" "), tail(&cov.output)));
    }
    let profdata = root.join("fuzz").join("coverage").join(harness).join("coverage.profdata");
    let bin = [root.join("target"), root.join("fuzz").join("target")]
        .iter()
        .flat_map(|b| subdirs(b))
        .flat_map(|t| subdirs(&t.join("coverage")))
        .map(|t| t.join("release").join(harness))
        .find(|p| p.is_file());
    let Some(bin) = bin.filter(|_| profdata.is_file()) else {
        return unavailable("`cargo fuzz coverage` produced no profile or instrumented binary where expected".into());
    };

    // 3. Line data.
    let out = Command::new(&llvm_cov)
        .args(["export", "--format=lcov"])
        .arg(format!("--instr-profile={}", profdata.display()))
        .arg(&bin)
        .output()
        .map_err(|e| format!("could not run {}: {e}", llvm_cov.display()))?;
    if !out.status.success() {
        return unavailable(format!("llvm-cov export failed:\n{}", tail(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(Measure::Done(Measured { lcov: parse_lcov(&String::from_utf8_lossy(&out.stdout)), corpus: inputs.len(), crashing }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_and_counts_unlocated_ones() {
        let text = "src/lib.rs:42\n\nsrc/lib.rs:44\nsrc/lib.rs:42\n../kfuzz/src/rt.rs:9\nheader_payload_len::{closure#2}.assertion.1\nsrc/lib.rs:0\n";
        let (t, skipped) = parse_targets(text);
        assert_eq!(
            t,
            vec![
                Target { file: "src/lib.rs".into(), line: 42 },
                Target { file: "src/lib.rs".into(), line: 44 },
                Target { file: "../kfuzz/src/rt.rs".into(), line: 9 },
            ]
        );
        assert_eq!(skipped, 2); // a check name, and line 0
        assert_eq!(parse_targets(""), (vec![], 0));
    }

    const LCOV: &str = "\
SF:/ws/demo/src/lib.rs
FNDA:2,f
DA:42,2
DA:44,32
DA:47,0
DA:47,0
DA:50,3
DA:50,4
end_of_record
SF:/ws/kfuzz/src/rt.rs
DA:9,1
end_of_record
";

    #[test]
    fn parses_lcov_and_sums_repeated_lines() {
        let l = parse_lcov(LCOV);
        let lib = &l[Path::new("/ws/demo/src/lib.rs")];
        assert_eq!(lib[&42], 2);
        assert_eq!(lib[&47], 0);
        assert_eq!(lib[&50], 7); // two monomorphizations
        assert_eq!(l[Path::new("/ws/kfuzz/src/rt.rs")][&9], 1);
    }

    #[test]
    fn classifies_targets() {
        let l = parse_lcov(LCOV);
        let t = |f: &str, n| Target { file: f.into(), line: n };
        let got = check(
            Path::new("/ws/demo"),
            &[t("src/lib.rs", 44), t("src/lib.rs", 47), t("src/lib.rs", 45), t("src/other.rs", 1), t("src/lib.rs", 42)],
            &l,
        );
        let r: Vec<Reach> = got.into_iter().map(|(_, r)| r).collect();
        assert_eq!(r, vec![Reach::Hit(32), Reach::Missed, Reach::NoData, Reach::NoData, Reach::Hit(2)]);
    }
}
