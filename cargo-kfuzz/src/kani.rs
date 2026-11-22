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

use std::path::Path;
use std::process::Command;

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

pub fn run(root: &Path, harness: &str, timeout_secs: u64, kani_args: &[String]) -> Result<Run, String> {
    // `timeout -k` escalates to SIGKILL. CBMC children can still outlive cargo-kani;
    // a process-group kill is on the roadmap.
    let out = Command::new("timeout")
        .args(["-k", "10", &timeout_secs.to_string(), "cargo", "kani", "--harness", harness])
        .args(kani_args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("could not run `timeout cargo kani` (is Kani installed?): {e}"))?;

    let mut raw = String::from_utf8_lossy(&out.stdout).into_owned();
    raw.push_str(&String::from_utf8_lossy(&out.stderr));
    let code = out.status.code();
    Ok(Run {
        timed_out: matches!(code, Some(124) | Some(137)),
        exit_ok: out.status.success(),
        checks: parse_checks(&raw),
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
    fn parses_playback() {
        let pb = parse_playbacks(SAMPLE);
        assert_eq!(pb, vec![vec![vec![90, 85, 70, 75, 2, 128, 17, 0]]]);
    }
}
