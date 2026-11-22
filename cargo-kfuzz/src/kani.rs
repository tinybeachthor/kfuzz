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
    pub raw: String,
}

/// Runs one harness, given by its module-qualified name (`proofs::check_rle`, see
/// `Harness::qualified`). `--exact` matters: Kani's `--harness` filter is a
/// substring match by default, so `check_rle` would also run `check_rle_v2`, and
/// the results of several harnesses would be mixed into one verdict.
pub fn run(root: &Path, harness: &str, timeout_secs: u64, kani_args: &[String]) -> Result<Run, String> {
    // `timeout -k` escalates to SIGKILL. CBMC children can still outlive cargo-kani;
    // a process-group kill is on the roadmap.
    let out = Command::new("timeout")
        .args(["-k", "10", &timeout_secs.to_string(), "cargo", "kani", "--harness", harness, "--exact"])
        .args(kani_args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("could not run `timeout cargo kani` (is Kani installed?): {e}"))?;

    let mut raw = String::from_utf8_lossy(&out.stdout).into_owned();
    raw.push_str(&String::from_utf8_lossy(&out.stderr));
    let code = out.status.code();
    let mut checks = parse_checks(&raw);
    if let Some(rebase) = Rebase::detect(root) {
        for c in &mut checks {
            c.location = c.location.take().map(|l| rebase.location(&l));
        }
    }
    Ok(Run {
        timed_out: matches!(code, Some(124) | Some(137)),
        exit_ok: out.status.success(),
        checks,
        playbacks: parse_playbacks(&raw),
        raw,
    })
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
    fn parses_playback() {
        let pb = parse_playbacks(SAMPLE);
        assert_eq!(pb, vec![vec![vec![90, 85, 70, 75, 2, 128, 17, 0]]]);
    }
}
