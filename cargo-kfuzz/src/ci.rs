//! `cargo kfuzz ci --base REF`: the check a pull request runs.
//!
//! 1. **Replay.** Every harness's committed corpus (`fuzz/corpus/<h>/`) runs once, and
//!    what each input does is compared with the committed snapshot
//!    (`fuzz/snapshots/<h>.tsv`). An input that does something else now, or a new input
//!    that fails, is a finding; `--accept` rewrites the snapshots instead.
//! 2. **What changed.** `git diff` against the merge base of `REF` and `HEAD` (the working
//!    tree, so uncommitted edits count), mapped onto the functions of the crate under
//!    test through the inventory's function spans.
//! 3. **Explore.** The harnesses whose corpus reaches a changed function (from traced
//!    runs), and the auto-harnesses of the changed functions, are explored as `explore`
//!    does, for `--time` seconds each (default 60), on a copy of their corpus. A crash is
//!    a finding.
//! 4. **Report.** Every branch direction at the changed lines of a changed function (the
//!    decision's span within 2 lines of a changed line) that no run took, with its
//!    reason, and every changed function no run called. Warnings, unless `--strict`,
//!    which makes each one a finding.
//!
//! 5. **Blind spots.** Where the analysis of a changed function loses track (see `lint`):
//!    a warning, or a finding if `kfuzz.toml` denies its category.
//!
//! Exit status: 0 nothing found, 2 a finding, 1 an error. Under GitHub Actions
//! (`GITHUB_ACTIONS=true`) findings and warnings are also printed as annotations.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use kfuzz_concolic::closure;
use kfuzz_concolic::coverage::Coverage;
use kfuzz_concolic::memory::Memory;
use kfuzz_concolic::sites::{BlindSpot, Function, Kind, Sites};
use serde_json::{json, Value};

use crate::explore::{self, Ctx, Explored, Plan, Steer, Stop};
use crate::lint;
use crate::snapshot::{self, Change};
use crate::{absolute, auto, concolic_bin, corpus_dir, libafl_bin, run_jobs, state_dir, FuzzJob, Opts, EXIT_CRASHES, EXIT_FAILED};

/// `--time` when it is not given: per harness explored.
pub const DEFAULT_TIME: u64 = 60;

pub fn ci(o: &Opts) -> Result<i32, String> {
    let base = o.base.clone().ok_or("ci needs --base REF: the branch or commit the change is compared with (e.g. origin/main)")?;
    let root = absolute(&o.root)?;
    let top = PathBuf::from(git(&root, &["rev-parse", "--show-toplevel"])?.trim());
    let merge_base = git(&root, &["merge-base", &base, "HEAD"]).map_err(|e| format!("no merge base of {base} and HEAD (is {base} fetched? a shallow clone needs `fetch-depth: 0`): {e}"))?.trim().to_string();
    let diff = git(&top, &["diff", "-U0", "--no-color", "--no-ext-diff", "--no-renames", &merge_base, "--"]).map_err(|e| format!("git diff: {e}"))?;
    let changed_lines = changed_lines(&top, &parse_diff(&diff));

    let (jobs, ctx) = explore::setup(o, "ci")?;
    let changed = changed_functions(&ctx.functions, &|f| source_path(&ctx.root, f), &changed_lines);
    let names: Vec<String> = changed.iter().map(|id| closure::display_name(&ctx.functions[id].name)).collect();
    println!(
        "ci: compared with {base} (merge base {}): {} function(s) of {} changed{}",
        &merge_base[..merge_base.len().min(10)],
        changed.len(),
        ctx.krate,
        if names.is_empty() { String::new() } else { format!(": {}", preview(&names)) }
    );
    let state = absolute(&state_dir(o))?.join("ci");
    let _ = fs::remove_dir_all(&state);
    fs::create_dir_all(&state).map_err(|e| format!("create {}: {e}", state.display()))?;
    let notes = Notes::new(&top);

    // 1. replay the committed corpora against their snapshots
    let mut findings = 0;
    let mut replayed = Vec::new();
    let (mut inputs, mut changes_total) = (0, 0);
    for j in &jobs {
        let corpus = absolute(&corpus_dir(o, &j.name))?;
        let now = snapshot::current(&libafl_bin(&ctx.root, &j.name), &corpus, &state.join("replay").join(&j.name))?;
        inputs += now.0.len();
        let old = snapshot::load(&ctx.root, &j.name);
        let changes = snapshot::diff(old.as_ref(), &now);
        if o.accept {
            if !changes.is_empty() || old.is_none() {
                let rec = snapshot::record(&libafl_bin(&ctx.root, &j.name), &corpus, &state.join("replay").join(&j.name))?;
                snapshot::save(&ctx.root, &j.name, &rec)?;
                println!("  {}: snapshot rewritten ({} input(s), {} change(s) accepted)", j.name, rec.0.len(), changes.iter().filter(|c| c.is_finding()).count());
            }
        } else {
            // which file each input is (the names are usually the SHA-1 already)
            let file_of: HashMap<String, String> = snapshot::corpus_files(&corpus)
                .iter()
                .filter_map(|f| Some((snapshot::sha1_hex(&fs::read(f).ok()?), format!("fuzz/corpus/{}/{}", j.name, f.file_name()?.to_string_lossy()))))
                .collect();
            for c in changes.iter().filter(|c| c.is_finding()) {
                findings += 1;
                changes_total += 1;
                let input = |sha: &String| file_of.get(sha).cloned().unwrap_or_else(|| short(sha).to_string());
                let msg = match c {
                    Change::Changed { sha, was, now } => format!("input {} was `{}`, now `{}`", input(sha), was.show(), now.show()),
                    Change::NewFailure { sha, now } => format!("input {} (not in the snapshot) fails: `{}`", input(sha), now.show()),
                    _ => unreachable!(),
                };
                println!("  {}: {msg}", j.name);
                notes.error(None, &format!("{}: behaviour change", j.name), &msg);
            }
            if old.is_none() && !now.0.is_empty() {
                println!("  {}: no snapshot (fuzz/snapshots/{}.tsv): run `cargo kfuzz explore --record` and commit it", j.name, j.name);
            }
        }
        let new = changes.iter().filter(|c| matches!(c, Change::New { .. })).count();
        let missing = changes.iter().filter(|c| matches!(c, Change::Missing { .. })).count();
        if !o.accept && old.is_some() && new + missing > 0 {
            println!("  {}: {new} input(s) not in the snapshot, {missing} snapshot input(s) not in the corpus (`ci --accept` updates it)", j.name);
        }
        replayed.push(json!({ "harness": j.name, "inputs": now.0.len(), "snapshot": old.is_some(), "changes": changes.iter().map(change_json).collect::<Vec<_>>() }));
    }
    println!("replay: {inputs} input(s) of {} harness(es): {changes_total} behaviour change(s){}", jobs.len(), if o.accept { " (--accept: snapshots updated)" } else { "" });

    // 2. which harnesses reach the changed functions
    let mut cov = Coverage::default();
    let mut reaching = Vec::new();
    if !changed.is_empty() {
        let auto_of: HashMap<String, String> = auto::read_list(&ctx.root).into_iter().map(|l| (l.name, l.path)).collect();
        for j in &jobs {
            let (entries, _) = explore::trace_corpus(&ctx, &concolic_bin(&ctx.root, &j.name), &state.join("trace").join(&j.name), &absolute(&corpus_dir(o, &j.name))?);
            let c = explore::union(&entries);
            let own = auto_of.get(&j.name).is_some_and(|p| names.contains(p));
            if own || c.functions.iter().any(|f| changed.contains(f)) {
                reaching.push(j);
            }
            cov.merge(&c);
        }
    }

    // 3. explore them
    let budget = Duration::from_secs(if o.time_set { o.fuzz_time } else { DEFAULT_TIME });
    let mut mem = Memory::default();
    let mut explored = Vec::new();
    let mut failed = 0;
    if changed.is_empty() {
        println!("explore: nothing to explore (no function of {} changed)", ctx.krate);
    } else if reaching.is_empty() {
        println!("explore: no harness reaches the changed functions");
    } else {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        let workers = o.jobs.unwrap_or(cpus).clamp(1, reaching.len());
        println!("explore: {} harness(es) reach the changed functions, {}s each: {}", reaching.len(), budget.as_secs(), reaching.iter().map(|j| j.name.as_str()).collect::<Vec<_>>().join(", "));
        let picked: Vec<FuzzJob> = reaching.iter().map(|j| FuzzJob { name: j.name.clone() }).collect();
        let results = run_jobs(
            &picked,
            workers,
            &|job, say| {
                // a copy: what the rounds add is not the committed corpus's business
                let corpus = state.join("corpus").join(&job.name);
                copy_dir(&absolute(&corpus_dir(o, &job.name))?, &corpus)?;
                let plan = Plan { corpus, state: state.join("explore"), log: "ci", minimize: false, budget, steer: Steer::Functions(changed.clone()) };
                explore::explore_one(o, &ctx, job, &plan, say)
            },
            &|r: &Explored| r.head(),
        )?;
        for (j, r) in picked.iter().zip(&results) {
            let Some(r) = r else { continue };
            cov.merge(&r.coverage);
            mem.merge(&r.memory);
            match r.stop {
                Stop::Crash => {
                    findings += 1;
                    let (at, msg) = crash_note(&r.summary);
                    notes.error(at.as_ref().map(|(f, l, c)| (f.as_path(), *l, *c)), &format!("{}: crash", j.name), &format!("{msg} (input under fuzz/artifacts/{}/)", j.name));
                }
                Stop::Failed => failed += 1,
                _ => {}
            }
            explored.push(json!({ "harness": j.name, "stop": r.stop.code(), "rounds": r.rounds, "seconds": explore::round1(r.seconds) }));
        }
    }

    // 4. what of the changed functions no run took
    let changed_names: HashSet<&str> = changed.iter().map(|id| ctx.functions[id].name.as_str()).collect();
    // of a changed function, the decisions at the changed lines: a change in a long
    // function is not a reason to list every branch the function has
    let path_of = |f: &str| source_path(&ctx.root, f);
    let sites = Sites(ctx.mine.0.iter().filter(|(_, s)| changed_names.contains(s.func.as_str()) && near_a_change(&s.span, &path_of, &changed_lines)).map(|(k, s)| (*k, s.clone())).collect());
    let report = closure::report(&sites, &cov, &mem);
    let mut open = 0;
    for f in &report.functions {
        for d in &f.open {
            open += 1;
            let at = location(&ctx, closure::span_start(&d.span));
            let msg = format!("{}: branch `{}` not taken: {}", closure::display_name(&f.name), d.label, d.reason.describe());
            notes.unreached(o.strict, at.as_ref().map(|(p, l, c)| (p.as_path(), *l, *c)), &msg);
        }
    }
    // changed functions with no branch: all that can be said is whether any run got there
    let mut unreached_fns = Vec::new();
    for id in &changed {
        let f = &ctx.functions[id];
        if !cov.functions.contains(id) && !report.functions.iter().any(|r| r.name == f.name) {
            open += 1;
            unreached_fns.push(closure::display_name(&f.name));
            let at = source_path(&ctx.root, &f.file).map(|p| (p, f.lines.0, 1));
            notes.unreached(o.strict, at.as_ref().map(|(p, l, c)| (p.as_path(), *l, *c)), &format!("{}: changed, and no run called it", closure::display_name(&f.name)));
        }
    }
    if !changed.is_empty() {
        println!();
        print!("{}", closure::render(&report, &ctx.krate, &|p| explore::shorten(&ctx.root, p), 40).replace("closure of", "changed code of"));
        for n in &unreached_fns {
            println!("  {n}: changed, and no run called it");
        }
    }
    if o.strict {
        findings += open;
    }

    // 5. blind spots of the changed functions: a denied one is a finding
    let spots: Vec<&BlindSpot> = ctx.blind.iter().filter(|s| changed_names.contains(s.func.as_str())).collect();
    let mut denied = 0;
    for s in spots.iter().filter(|s| s.category.kind() == Kind::Code) {
        let forbidden = lint::denied(&ctx.config, &ctx.krate, s);
        denied += usize::from(forbidden);
        let at = location(&ctx, closure::span_start(&s.span));
        notes.blind(forbidden, at.as_ref().map(|(p, l, c)| (p.as_path(), *l, *c)), s.category.code(), &format!("{}: {}", closure::display_name(&s.func), lint::message(s)));
    }
    findings += denied;
    if !changed.is_empty() {
        println!();
        print!("{}", lint::render(&spots, &ctx.config, &ctx.krate, &ctx.root).replace("blind spots in", "blind spots of changed functions in"));
    }

    let result = if findings > 0 {
        "FAIL"
    } else if failed > 0 {
        "ERROR"
    } else {
        "PASS"
    };
    let doc = json!({
        "base": base,
        "merge_base": merge_base,
        "changed_functions": changed.iter().map(|id| { let f = &ctx.functions[id]; json!({ "name": closure::display_name(&f.name), "file": explore::shorten(&ctx.root, &f.file), "lines": [f.lines.0, f.lines.1], "reached": cov.functions.contains(id) }) }).collect::<Vec<_>>(),
        "replay": replayed,
        "explored": explored,
        "closure": explore::report_json(&report, &ctx),
        "blind_spots": lint::to_json(&spots, &ctx.config, &ctx.krate, &ctx.root),
        "strict": o.strict,
        "findings": findings,
        "result": result,
    });
    let path = state.join("report.json");
    explore::write_json(&path, &doc)?;
    println!();
    println!(
        "ci: {result}: {changes_total} behaviour change(s), {} crash(es), {denied} denied blind spot(s), {open} untaken branch direction(s) in changed code{}; report: {}",
        explored.iter().filter(|e| e["stop"] == "crash").count(),
        if o.strict { " (--strict: each is a finding)" } else { " (warnings; --strict makes them findings)" },
        path.display()
    );
    Ok(if findings > 0 {
        EXIT_CRASHES
    } else if failed > 0 {
        EXIT_FAILED
    } else {
        0
    })
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}

fn preview(names: &[String]) -> String {
    match names.len() {
        n if n > 8 => format!("{}, and {} more", names[..8].join(", "), n - 8),
        _ => names.join(", "),
    }
}

fn change_json(c: &Change) -> Value {
    match c {
        Change::Changed { sha, was, now } => json!({ "input": sha, "change": "changed", "was": was.show(), "now": now.show() }),
        Change::NewFailure { sha, now } => json!({ "input": sha, "change": "new-failure", "now": now.show() }),
        Change::New { sha } => json!({ "input": sha, "change": "new" }),
        Change::Missing { sha } => json!({ "input": sha, "change": "missing" }),
    }
}

/// The lines each file's new version changed: `+++ b/<path>` and `@@ -a,b +c,d @@`
/// headers of a `-U0` diff. A hunk that only deletes (`d` = 0) marks the lines around
/// where it was.
pub fn parse_diff(diff: &str) -> BTreeMap<String, BTreeSet<u32>> {
    let mut out: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut file: Option<String> = None;
    for line in diff.lines() {
        if let Some(p) = line.strip_prefix("+++ ") {
            let p = p.trim_matches('"');
            file = p.strip_prefix("b/").map(String::from);
        } else if let (Some(f), Some(h)) = (&file, line.strip_prefix("@@ ")) {
            let Some(new) = h.split_whitespace().find(|w| w.starts_with('+')) else { continue };
            let mut it = new[1..].split(',');
            let Some(start) = it.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let count = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(1);
            let lines = out.entry(f.clone()).or_default();
            if count == 0 {
                lines.extend([start.max(1), start + 1]);
            } else {
                lines.extend(start..start + count);
            }
        }
    }
    out
}

/// The changed lines by file, keyed by the file's canonical path.
fn changed_lines(top: &Path, diff: &BTreeMap<String, BTreeSet<u32>>) -> HashMap<PathBuf, BTreeSet<u32>> {
    diff.iter().filter_map(|(f, l)| top.join(f).canonicalize().ok().map(|p| (p, l.clone()))).collect()
}

/// How many lines around a changed line still count as changed code: the decision that
/// guards a changed block is a line or two above it.
const CONTEXT: u32 = 2;

/// Whether a decision's source span is on or within [`CONTEXT`] lines of a changed line.
fn near_a_change(span: &str, path_of: &dyn Fn(&str) -> Option<PathBuf>, changed: &HashMap<PathBuf, BTreeSet<u32>>) -> bool {
    let Some((file, first, last)) = closure::span_lines(span) else { return false };
    let Some(lines) = path_of(file).and_then(|p| changed.get(&p)) else { return false };
    lines.range(first.saturating_sub(CONTEXT)..=last.saturating_add(CONTEXT)).next().is_some()
}

/// A source path as the inventory has it (absolute for the crate under test, which is a
/// path dependency of the fuzz workspace), canonical.
fn source_path(root: &Path, file: &str) -> Option<PathBuf> {
    let p = Path::new(file);
    if p.is_absolute() {
        return p.canonicalize().ok();
    }
    root.join(p).canonicalize().or_else(|_| root.join("fuzz").join(p).canonicalize()).ok()
}

/// A function's id and its first and last line.
type Extent = (u64, (u32, u32));

/// The functions whose own lines the change touched: a change inside a closure is the
/// closure's, not the function around it, unless lines of that function changed too.
pub fn changed_functions(functions: &HashMap<u64, Function>, path_of: &dyn Fn(&str) -> Option<PathBuf>, changed: &HashMap<PathBuf, BTreeSet<u32>>) -> BTreeSet<u64> {
    let mut by_file: HashMap<PathBuf, Vec<Extent>> = HashMap::new();
    for (id, f) in functions {
        if let Some(p) = path_of(&f.file) {
            by_file.entry(p).or_default().push((*id, f.lines));
        }
    }
    let mut out = BTreeSet::new();
    for (file, fns) in &by_file {
        let Some(lines) = changed.get(file) else { continue };
        for (id, (a, b)) in fns {
            let inner: Vec<(u32, u32)> = fns.iter().map(|(_, l)| *l).filter(|(c, d)| (c, d) != (a, b) && a <= c && d <= b).collect();
            if lines.range(*a..=*b).any(|l| !inner.iter().any(|(c, d)| c <= l && l <= d)) {
                out.insert(*id);
            }
        }
    }
    out
}

/// `path:line:col` from the inventory → the canonical file, line and column.
fn location(ctx: &Ctx, at: &str) -> Option<(PathBuf, u32, u32)> {
    let mut it = at.rsplitn(3, ':');
    let (col, line, file) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?);
    Some((source_path(&ctx.root, file)?, line, col))
}

/// Where a crash happened, from the engine's summary (`panicked at path:line:col:`), and
/// its message.
fn crash_note(summary: &[String]) -> (Option<(PathBuf, u32, u32)>, String) {
    let at = summary.iter().find_map(|l| {
        let rest = &l[l.find("panicked at ")? + 12..];
        let rest = rest.trim_end_matches(':');
        let mut it = rest.rsplitn(3, ':');
        let (col, line, file) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?);
        Some((Path::new(file).canonicalize().ok()?, line, col))
    });
    let msg = summary.iter().find(|l| !l.contains("panicked at ") && !l.starts_with("failing input") && !l.starts_with("log:")).cloned().unwrap_or_else(|| "the harness crashed".into());
    (at, msg)
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
    for f in snapshot::corpus_files(from) {
        if let Some(name) = f.file_name() {
            fs::copy(&f, to.join(name)).map_err(|e| format!("copy {}: {e}", f.display()))?;
        }
    }
    Ok(())
}

/// GitHub annotations, when running under GitHub Actions.
struct Notes {
    on: bool,
    top: PathBuf,
}

impl Notes {
    fn new(top: &Path) -> Notes {
        Notes { on: std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true"), top: top.canonicalize().unwrap_or_else(|_| top.to_path_buf()) }
    }

    fn error(&self, at: Option<(&Path, u32, u32)>, title: &str, msg: &str) {
        self.print("error", at, title, msg);
    }

    fn blind(&self, denied: bool, at: Option<(&Path, u32, u32)>, category: &str, msg: &str) {
        self.print(if denied { "error" } else { "warning" }, at, &format!("kfuzz: {}{category}", if denied { "denied " } else { "" }), msg);
    }

    fn unreached(&self, strict: bool, at: Option<(&Path, u32, u32)>, msg: &str) {
        self.print(if strict { "error" } else { "warning" }, at, "kfuzz: branch not taken", msg);
    }

    fn print(&self, level: &str, at: Option<(&Path, u32, u32)>, title: &str, msg: &str) {
        if !self.on {
            return;
        }
        println!("{}", annotation(level, at.and_then(|(p, l, c)| p.strip_prefix(&self.top).ok().map(|r| (r, l, c))), title, msg));
    }
}

/// One `::error`/`::warning` workflow command; `at` is relative to the repository root.
pub fn annotation(level: &str, at: Option<(&Path, u32, u32)>, title: &str, msg: &str) -> String {
    let prop = |s: &str| s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A").replace(':', "%3A").replace(',', "%2C");
    let data = msg.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    let mut props = Vec::new();
    if let Some((f, l, c)) = at {
        props.push(format!("file={}", prop(&f.to_string_lossy())));
        props.push(format!("line={l}"));
        props.push(format!("col={c}"));
    }
    props.push(format!("title={}", prop(title)));
    format!("::{level} {}::{data}", props.join(","))
}

/// `.github/workflows/kfuzz.yml` for a crate at `crate_dir` (relative to the repository
/// root; `.` for the root itself).
pub fn workflow(crate_dir: &str) -> String {
    let repo = env!("CARGO_PKG_REPOSITORY");
    let (repo, note) = if repo.is_empty() { ("https://github.com/OWNER/kfuzz", "  # set this: the git repository cargo-kfuzz is installed from\n") } else { (repo, "") };
    let dir = if crate_dir.is_empty() { "." } else { crate_dir };
    format!(
        r#"# Generated by `cargo kfuzz init --ci`. Edit freely: init does not overwrite it.
#
# On each pull request: replay the committed corpus (fuzz/corpus/) against the committed
# snapshots (fuzz/snapshots/), explore the harnesses that reach the functions the pull
# request changed, and list the branches of those functions no run took. Record the
# corpus and snapshots locally with `cargo kfuzz explore --record`, and commit them.
name: kfuzz

on:
  pull_request:
  workflow_dispatch:

env:
  KFUZZ_GIT: {repo}
{note}
jobs:
  kfuzz:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # `ci` diffs against the merge base with the base branch

      - name: Nightly with rustc-dev, and z3
        run: |
          rustup toolchain install nightly --profile minimal --component rustc-dev,llvm-tools,rust-src
          sudo apt-get update
          sudo apt-get install -y z3

      - uses: actions/cache@v4
        with:
          path: |
            ~/.cargo/bin/cargo-kfuzz
            ~/.cargo/git
            ~/.cargo/registry
            {dir}/fuzz/target
          key: kfuzz-${{{{ runner.os }}}}-${{{{ hashFiles('**/Cargo.lock') }}}}
          restore-keys: kfuzz-${{{{ runner.os }}}}-

      - name: Install cargo-kfuzz
        run: command -v cargo-kfuzz || cargo +nightly install --locked --git "$KFUZZ_GIT" cargo-kfuzz

      - name: cargo kfuzz ci
        working-directory: {dir}
        run: cargo kfuzz ci --base "origin/${{{{ github.base_ref || 'main' }}}}" --time 60

      - name: Keep the failing inputs and the report
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: kfuzz
          path: |
            {dir}/fuzz/artifacts
            {dir}/.kfuzz/ci/report.json
            {dir}/.kfuzz/logs
"#
    )
}

/// `init --ci`: writes the workflow at the repository root, unless one is there.
pub fn write_workflow(root: &Path) -> Result<(), String> {
    let root = absolute(root)?;
    let top = git(&root, &["rev-parse", "--show-toplevel"]).map(|t| PathBuf::from(t.trim())).map_err(|_| format!("init --ci: {} is not in a git repository", root.display()))?;
    let rel = root.canonicalize().ok().and_then(|r| r.strip_prefix(top.canonicalize().ok()?).ok().map(|p| p.to_string_lossy().into_owned())).unwrap_or_default();
    let path = top.join(".github").join("workflows").join("kfuzz.yml");
    if path.exists() {
        println!("ci workflow: {} exists, left alone", path.display());
        return Ok(());
    }
    fs::create_dir_all(path.parent().unwrap()).map_err(|e| format!("create {}: {e}", path.display()))?;
    fs::write(&path, workflow(&rel)).map_err(|e| format!("write {}: {e}", path.display()))?;
    println!("ci workflow: wrote {}", path.display());
    if env!("CARGO_PKG_REPOSITORY").is_empty() {
        println!("  set KFUZZ_GIT in it to the git repository cargo-kfuzz comes from");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_diff_gives_the_new_lines_of_each_file() {
        let d = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -3 +3 @@ fn f\n-a\n+b\n@@ -10,0 +11,2 @@\n+x\n+y\n@@ -20,3 +21,0 @@\n-p\n\
                 diff --git a/gone.rs b/gone.rs\n--- a/gone.rs\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-x\n\
                 diff --git a/src/new.rs b/src/new.rs\n--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1,3 @@\n+a\n";
        let m = parse_diff(d);
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m["src/lib.rs"].iter().copied().collect::<Vec<_>>(), [3, 11, 12, 21, 22]);
        assert_eq!(m["src/new.rs"].iter().copied().collect::<Vec<_>>(), [1, 2, 3]);
    }

    #[test]
    fn a_change_inside_a_closure_belongs_to_the_closure() {
        let f = |name: &str, a, b| Function { name: name.into(), file: "/r/src/lib.rs".into(), lines: (a, b) };
        let fns: HashMap<u64, Function> = [(1, f("outer", 10, 30)), (2, f("outer::{closure#0}", 15, 18)), (3, f("other", 40, 50)), (4, f("same", 10, 30))].into_iter().collect();
        let path_of = |s: &str| Some(PathBuf::from(s));
        let at = |lines: &[u32]| -> HashMap<PathBuf, BTreeSet<u32>> { [(PathBuf::from("/r/src/lib.rs"), lines.iter().copied().collect())].into_iter().collect() };
        assert_eq!(changed_functions(&fns, &path_of, &at(&[16])), [2].into_iter().collect(), "only the closure");
        assert_eq!(changed_functions(&fns, &path_of, &at(&[12, 16])), [1, 2, 4].into_iter().collect(), "the function itself too (and one with the same span)");
        assert_eq!(changed_functions(&fns, &path_of, &at(&[35])), BTreeSet::new(), "between functions");
        assert_eq!(changed_functions(&fns, &path_of, &at(&[50])), [3].into_iter().collect());
    }

    #[test]
    fn only_decisions_at_the_changed_lines_are_changed_code() {
        let path_of = |s: &str| Some(PathBuf::from(s));
        let changed: HashMap<PathBuf, BTreeSet<u32>> = [(PathBuf::from("/r/src/lib.rs"), [100, 101, 300].into_iter().collect())].into_iter().collect();
        let near = |span: &str| near_a_change(span, &path_of, &changed);
        assert!(near("/r/src/lib.rs:101:8: 101:30"), "on a changed line");
        assert!(near("/r/src/lib.rs:98:8: 98:20"), "the `if` just above a changed block");
        assert!(near("/r/src/lib.rs:297:5: 303:6"), "a span that reaches a changed line");
        assert!(!near("/r/src/lib.rs:50:8: 50:20"), "elsewhere in the function");
        assert!(!near("/r/src/other.rs:101:8: 101:20"), "another file");
        assert!(!near("nonsense"));
    }

    #[test]
    fn annotations_escape_what_github_would_read_as_syntax() {
        let a = annotation("warning", Some((Path::new("src/lib.rs"), 10, 8)), "kfuzz: branch", "f: 50% done\nnext");
        assert_eq!(a, "::warning file=src/lib.rs,line=10,col=8,title=kfuzz%3A branch::f: 50%25 done%0Anext");
        assert_eq!(annotation("error", None, "t", "m"), "::error title=t::m");
    }

    #[test]
    fn a_crash_summary_gives_the_panic_location() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let file = dir.join("kfuzz-ci-crash-note.rs");
        fs::write(&file, "").unwrap();
        let summary = vec![format!("thread 'main' (7) panicked at {}:17:5:", file.display()), "attempt to add with overflow".to_string(), "failing input: x".to_string()];
        let (at, msg) = crash_note(&summary);
        assert_eq!(at, Some((file.clone(), 17, 5)));
        assert_eq!(msg, "attempt to add with overflow");
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn the_workflow_runs_ci_in_the_crate_directory() {
        let w = workflow("crates/parser");
        assert!(w.contains("working-directory: crates/parser"));
        assert!(w.contains("crates/parser/fuzz/target"));
        assert!(w.contains("cargo kfuzz ci --base \"origin/${{ github.base_ref || 'main' }}\""));
        assert!(w.contains("fetch-depth: 0"));
        assert!(w.contains("key: kfuzz-${{ runner.os }}-${{ hashFiles('**/Cargo.lock') }}"));
        assert!(workflow("").contains("working-directory: ."));
    }
}
