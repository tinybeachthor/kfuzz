//! Runs `cargo kani` on one harness and parses its text output.
//!
//! The parser targets Kani's default human-readable report:
//!
//! ```text
//! Check 3: header_payload_len.assertion.1
//!          - Status: FAILURE
//!          - Description: "kfuzz: postcondition ..."
//!          - Location: src/lib.rs:12:5 in function header_payload_len
//! ```
//!
//! plus the unit tests printed by `--concrete-playback=print`. Flag names have
//! moved between Kani releases, so all Kani arguments are passed through from
//! the command line (see `DEFAULT_*` in main.rs).

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::proc;

/// Kani reports source locations relative to the Cargo *workspace* root
/// (`demo/src/lib.rs`), but everything else in kfuzz (`assist`, the targets
/// files) works relative to the crate root given by `--root` (`src/lib.rs`).
/// `Rebase` converts the former into the latter; it is applied once, when Kani's
/// output is parsed, so no other code has to know about the difference.
#[derive(Debug, Clone)]
pub struct Rebase {
    ws_root: PathBuf,
    /// The crate root relative to the workspace root; empty when they coincide.
    prefix: PathBuf,
}

impl Rebase {
    /// `None` when the workspace root can't be determined; locations are then
    /// left exactly as Kani printed them.
    pub fn detect(root: &Path) -> Option<Self> {
        let root = fs::canonicalize(root).ok()?;
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let out = Command::new(cargo)
            .args(["locate-project", "--workspace", "--message-format", "plain"])
            .current_dir(&root)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let manifest = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        let ws_root = fs::canonicalize(manifest.parent()?).ok()?;
        let prefix = root.strip_prefix(&ws_root).ok()?.to_path_buf();
        Some(Self { ws_root, prefix })
    }

    /// Rebases the file part of a Kani location (`file:line:col in function f`).
    /// Paths that don't name a real file under the workspace (absolute std paths,
    /// `<builtin-library-..>`) are left alone.
    pub fn location(&self, loc: &str) -> String {
        let (file, rest) = match loc.split_once(':') {
            Some((f, r)) => (f, format!(":{r}")),
            None => (loc, String::new()),
        };
        if Path::new(file).is_absolute() || !self.ws_root.join(file).exists() {
            return loc.to_string();
        }
        format!("{}{rest}", rebase_path(&self.prefix, file))
    }

    /// Same conversion for a bare `file` argument typed by the user: accepts a
    /// path as Kani printed it (workspace-relative) and returns it relative to
    /// the crate root, or `None` if it isn't a workspace file.
    pub fn file(&self, file: &str) -> Option<String> {
        (!Path::new(file).is_absolute() && self.ws_root.join(file).exists())
            .then(|| rebase_path(&self.prefix, file))
    }
}

/// Lexically re-expresses the workspace-relative `file` relative to `prefix`
/// (the crate root's path inside the workspace): `demo` + `demo/src/lib.rs` ->
/// `src/lib.rs`, and a sibling crate `demo` + `kfuzz/src/rt.rs` -> `../kfuzz/src/rt.rs`.
fn rebase_path(prefix: &Path, file: &str) -> String {
    let file = Path::new(file);
    let pre: Vec<Component> = prefix.components().collect();
    let f: Vec<Component> = file.components().collect();
    let common = pre.iter().zip(&f).take_while(|(a, b)| a == b).count();
    let mut out = PathBuf::new();
    for _ in common..pre.len() {
        out.push("..");
    }
    out.extend(&f[common..]);
    out.to_string_lossy().into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Success,
    Failure,
    Unreachable,
    Undetermined,
    Satisfied,
    Unsatisfiable,
    Other(String),
}

impl Status {
    fn parse(s: &str) -> Self {
        match s.trim() {
            "SUCCESS" => Self::Success,
            "FAILURE" => Self::Failure,
            "UNREACHABLE" => Self::Unreachable,
            "UNDETERMINED" => Self::Undetermined,
            "SATISFIED" => Self::Satisfied,
            "UNSATISFIABLE" => Self::Unsatisfiable,
            other => Self::Other(other.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub description: String,
    pub location: Option<String>,
}

impl Check {
    /// `src/lib.rs:12:5 in function f` -> `src/lib.rs:12` (AFLGo-style target).
    pub fn file_line(&self) -> Option<String> {
        let loc = self.location.as_deref()?;
        let loc = loc.split(" in function").next()?;
        let mut parts = loc.split(':');
        Some(format!("{}:{}", parts.next()?, parts.next()?))
    }

    pub fn is_unwinding(&self) -> bool {
        self.name.contains("unwind") || self.description.contains("unwinding assertion")
    }

    pub fn is_unsupported(&self) -> bool {
        self.description.to_ascii_lowercase().contains("unsupported")
    }
}

#[derive(Debug)]
pub struct Run {
    pub timed_out: bool,
    pub exit_ok: bool,
    pub checks: Vec<Check>,
    /// One entry per playback test; each is the byte vectors of its `any()` calls.
    pub playbacks: Vec<Vec<Vec<u8>>>,
    /// `file:line` of the loops CBMC was unrolling, relative to `--root`. Kani only
    /// prints its `Check N:` results at the end, so a run killed by the timeout has no
    /// checks; these progress lines are the only locations it leaves, and they point
    /// at the code that made the proof expensive.
    pub loops: Vec<String>,
    pub raw: String,
}

/// Runs one harness, given by its module-qualified name (`proofs::check_rle`, see
/// `Harness::qualified`). `--exact` matters: Kani's `--harness` filter is a
/// substring match by default, so `check_rle` would also run `check_rle_v2`, and
/// the results of several harnesses would be mixed into one verdict.
pub fn run(root: &Path, harness: &str, timeout_secs: u64, kani_args: &[String]) -> Result<Run, String> {
    // Kani runs in its own process group, which is killed on timeout, on interrupt,
    // and after exit if anything (typically cbmc) is left; see proc.rs.
    let mut cmd = Command::new("cargo");
    cmd.args(["kani", "--harness", harness, "--exact"]).args(kani_args).current_dir(root);
    let out = proc::run(cmd, Duration::from_secs(timeout_secs), Duration::from_secs(10)).map_err(|e| match e {
        proc::RunError::Spawn(e) => format!("could not run `cargo kani` (is Kani installed?): {e}"),
        proc::RunError::Interrupted => e.to_string(),
    })?;

    let raw = out.output;
    let mut checks = parse_checks(&raw);
    let mut loops = parse_unwound_loops(&raw);
    if let Some(rebase) = Rebase::detect(root) {
        for c in &mut checks {
            c.location = c.location.take().map(|l| rebase.location(&l));
        }
        for l in &mut loops {
            *l = rebase.location(l);
        }
        loops.sort();
        loops.dedup();
    }
    Ok(Run {
        timed_out: out.timed_out,
        exit_ok: out.success,
        checks,
        playbacks: parse_playbacks(&raw),
        loops,
        raw,
    })
}

/// Reads CBMC's unrolling progress:
///
/// ```text
/// Unwinding loop <id> iteration 168 file demo/src/lib.rs line 44 column 9 function f thread 0
/// Not unwinding loop <id> iteration 257 file demo/src/lib.rs line 44 column 9 function f thread 0
/// ```
///
/// Returns the distinct `file:line` pairs, as Kani printed them (workspace-relative).
/// Locations outside the workspace (std, dependencies: absolute or `<builtin..>`) and
/// compiler-generated ones (`line 0`) are skipped: they aren't places to aim a fuzzer.
pub fn parse_unwound_loops(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in raw.lines() {
        if !(line.starts_with("Unwinding loop ") || line.starts_with("Not unwinding loop ")) {
            continue;
        }
        let Some((_, rest)) = line.split_once(" file ") else { continue };
        let mut words = rest.split_whitespace();
        let (Some(file), Some("line"), Some(n)) = (words.next(), words.next(), words.next()) else { continue };
        if n.parse::<u32>().map_or(true, |n| n == 0) || file.starts_with('/') || file.starts_with('<') {
            continue;
        }
        let loc = format!("{file}:{n}");
        if !out.contains(&loc) {
            out.push(loc);
        }
    }
    out
}

pub fn parse_checks(raw: &str) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut cur: Option<Check> = None;
    for line in raw.lines() {
        let t = line.trim();
        if let Some((_, name)) = t.strip_prefix("Check ").and_then(|r| r.split_once(": ")) {
            checks.extend(cur.take());
            cur = Some(Check {
                name: name.to_string(),
                status: Status::Other(String::new()),
                description: String::new(),
                location: None,
            });
        } else if let Some(c) = cur.as_mut() {
            if let Some(s) = t.strip_prefix("- Status:") {
                c.status = Status::parse(s);
            } else if let Some(d) = t.strip_prefix("- Description:") {
                c.description = d.trim().trim_matches('"').to_string();
            } else if let Some(l) = t.strip_prefix("- Location:") {
                c.location = Some(l.trim().to_string());
            } else if t.is_empty() || !t.starts_with('-') {
                checks.extend(cur.take());
            }
        }
    }
    checks.extend(cur);
    checks
}

pub fn parse_playbacks(raw: &str) -> Vec<Vec<Vec<u8>>> {
    let mut all = Vec::new();
    let mut cur: Option<Vec<Vec<u8>>> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.contains("concrete_vals") && t.contains("vec![") {
            cur = Some(Vec::new());
        } else if let Some(vals) = cur.as_mut() {
            if let Some(inner) = t.strip_prefix("vec![") {
                let inner = inner.trim_end_matches(',').trim_end_matches(']');
                vals.push(inner.split(',').filter_map(|s| s.trim().parse::<u8>().ok()).collect());
            } else if t.starts_with("];") {
                all.extend(cur.take());
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
Checking harness proofs::check_header...
RESULTS:
Check 1: header_payload_len.assertion.1
	 - Status: SUCCESS
	 - Description: "index out of bounds: the length is less than or equal to the given index"
	 - Location: src/lib.rs:20:17 in function header_payload_len

Check 2: proofs::check_header.assertion.1
	 - Status: FAILURE
	 - Description: "|r: &Option<usize>| r.map_or(true, |n| n <= 64)"
	 - Location: src/proofs.rs:7:1 in function proofs::check_header

Check 3: rle_decoded_len.unwind.0
	 - Status: FAILURE
	 - Description: "unwinding assertion loop 0"
	 - Location: src/lib.rs:44:9 in function rle_decoded_len

SUMMARY:
 ** 2 of 3 failed

#[test]
fn kani_concrete_playback_check_header_123() {
    let concrete_vals: Vec<Vec<u8>> = vec![
        // [90, 85, 70, 75, 2, 128, 17, 0]
        vec![90, 85, 70, 75, 2, 128, 17, 0],
    ];
    kani::concrete_playback_run(concrete_vals, check_header);
}
VERIFICATION:- FAILED
"#;

    #[test]
    fn parses_checks() {
        let checks = parse_checks(SAMPLE);
        assert_eq!(checks.len(), 3);
        assert_eq!(checks[1].status, Status::Failure);
        assert_eq!(checks[1].file_line().as_deref(), Some("src/proofs.rs:7"));
        assert!(checks[2].is_unwinding());
        assert!(!checks[1].is_unwinding());
    }

    #[test]
    fn rebases_paths() {
        let demo = Path::new("demo");
        assert_eq!(rebase_path(demo, "demo/src/lib.rs"), "src/lib.rs");
        assert_eq!(rebase_path(demo, "kfuzz/src/rt.rs"), "../kfuzz/src/rt.rs");
        assert_eq!(rebase_path(Path::new("crates/a"), "crates/b/src/x.rs"), "../b/src/x.rs");
        assert_eq!(rebase_path(Path::new("crates/a"), "crates/a/src/x.rs"), "src/x.rs");
        // crate root == workspace root: nothing to do
        assert_eq!(rebase_path(Path::new(""), "src/lib.rs"), "src/lib.rs");
    }

    #[test]
    fn rebases_locations_in_a_real_workspace() {
        let ws = std::env::temp_dir().join(format!("kfuzz-rebase-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        for krate in ["a", "b"] {
            fs::create_dir_all(ws.join(krate).join("src")).unwrap();
            fs::write(ws.join(krate).join("src/lib.rs"), "").unwrap();
            fs::write(
                ws.join(krate).join("Cargo.toml"),
                format!("[package]\nname = \"{krate}\"\nversion = \"0.0.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
        }
        fs::write(ws.join("Cargo.toml"), "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n").unwrap();

        let rb = Rebase::detect(&ws.join("a")).expect("workspace root found");
        // The checked file, a sibling crate's file, and things that aren't workspace files.
        assert_eq!(rb.location("a/src/lib.rs:12:5 in function f"), "src/lib.rs:12:5 in function f");
        assert_eq!(rb.location("b/src/lib.rs:3:1 in function g"), "../b/src/lib.rs:3:1 in function g");
        assert_eq!(rb.location("/rustc/abc/library/core/src/x.rs:1:1 in function h"), "/rustc/abc/library/core/src/x.rs:1:1 in function h");
        assert_eq!(rb.location("<builtin-library-foo>:0:0"), "<builtin-library-foo>:0:0");
        assert_eq!(rb.file("a/src/lib.rs").as_deref(), Some("src/lib.rs"));
        assert_eq!(rb.file("src/lib.rs"), None); // not a workspace-relative path

        // From the workspace root itself nothing is rewritten.
        let top = Rebase::detect(&ws).unwrap();
        assert_eq!(top.location("a/src/lib.rs:1:1"), "a/src/lib.rs:1:1");
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn parses_unwinding_progress() {
        let raw = "\
Starting Bounded Model Checking
Unwinding loop _RNCNC_demo.0 iteration 1 file demo/src/lib.rs line 42 column 5 function f::{closure#1} thread 0
aborting path on assume(false) at file demo/src/lib.rs line 0 column 0 function f::{closure#1} thread 0
Unwinding loop _RNCNC_demo.1 iteration 7 file demo/src/lib.rs line 44 column 9 function f::{closure#1} thread 0
Unwinding loop _RNCNC_demo.1 iteration 8 file demo/src/lib.rs line 44 column 9 function f::{closure#1} thread 0
Not unwinding loop _RNCNC_demo.1 iteration 257 file demo/src/lib.rs line 44 column 9 function f::{closure#1} thread 0
Unwinding loop _x.0 iteration 3 file /rustc/abc/library/core/src/iter.rs line 10 column 1 function g thread 0
Unwinding loop _y.0 iteration 3 file <builtin-library-memcpy> line 2 column 1 function h thread 0
Unwinding loop garbled line
";
        assert_eq!(parse_unwound_loops(raw), vec!["demo/src/lib.rs:42", "demo/src/lib.rs:44"]);
        assert!(parse_unwound_loops("").is_empty());
    }

    #[test]
    fn parses_playback() {
        let pb = parse_playbacks(SAMPLE);
        assert_eq!(pb, vec![vec![vec![90, 85, 70, 75, 2, 128, 17, 0]]]);
    }
}
