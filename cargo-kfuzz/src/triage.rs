//! Turns a Kani run into a verdict and a list of fuzz targets.

use crate::kani::{Run, Status};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every check passed, including unwinding assertions: no need to fuzz.
    Proved,
    /// A real property failed. Either the code or the contract is wrong.
    Counterexample { failures: Vec<String> },
    /// Kani couldn't decide. `targets` are `file:line` locations to aim fuzzing at;
    /// empty means "no location information, fuzz the whole harness".
    Inconclusive { reason: String, targets: Vec<String> },
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Proved => "proved",
            Verdict::Counterexample { .. } => "counterexample",
            Verdict::Inconclusive { .. } => "inconclusive",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Verdict::Proved => String::new(),
            Verdict::Counterexample { failures } => failures.join("; "),
            Verdict::Inconclusive { reason, targets } if targets.is_empty() => reason.clone(),
            Verdict::Inconclusive { reason, targets } => format!("{reason}: {}", targets.join(", ")),
        }
    }
}

pub fn classify(run: &Run) -> Verdict {
    if run.timed_out {
        return Verdict::Inconclusive { reason: "timeout".into(), targets: vec![] };
    }
    if run.checks.is_empty() {
        let reason = if run.exit_ok { "no checks reported" } else { "kani failed before verification (build error?)" };
        return Verdict::Inconclusive { reason: reason.into(), targets: vec![] };
    }

    let mut failures = Vec::new();
    let mut targets = Vec::new();
    for c in &run.checks {
        let loc = c.file_line().unwrap_or_else(|| c.name.clone());
        match c.status {
            // Hitting the unwind bound or an unsupported construct says nothing about
            // the property itself: hand that region to the fuzzer.
            Status::Failure if c.is_unwinding() || c.is_unsupported() => targets.push(loc),
            Status::Failure => failures.push(format!("{loc}: {}", c.description)),
            Status::Undetermined => targets.push(loc),
            _ => {}
        }
    }
    targets.sort();
    targets.dedup();

    if !failures.is_empty() {
        Verdict::Counterexample { failures }
    } else if !targets.is_empty() {
        Verdict::Inconclusive { reason: "bounded/undetermined".into(), targets }
    } else if run.exit_ok {
        Verdict::Proved
    } else {
        Verdict::Inconclusive { reason: "kani exited with an error".into(), targets: vec![] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kani::{parse_checks, Check};

    fn run_with(checks: Vec<Check>, timed_out: bool, exit_ok: bool) -> Run {
        Run { timed_out, exit_ok, checks, playbacks: vec![], raw: String::new() }
    }

    fn check(name: &str, status: Status, desc: &str) -> Check {
        Check { name: name.into(), status, description: desc.into(), location: Some("src/lib.rs:9:1 in function f".into()) }
    }

    #[test]
    fn verdicts() {
        let ok = run_with(vec![check("f.assertion.1", Status::Success, "x")], false, true);
        assert_eq!(classify(&ok), Verdict::Proved);

        let unwind = run_with(vec![check("f.unwind.0", Status::Failure, "unwinding assertion loop 0")], false, false);
        assert_eq!(
            classify(&unwind),
            Verdict::Inconclusive { reason: "bounded/undetermined".into(), targets: vec!["src/lib.rs:9".into()] }
        );

        let bug = run_with(vec![check("f.assertion.1", Status::Failure, "postcondition")], false, false);
        assert!(matches!(classify(&bug), Verdict::Counterexample { .. }));

        let slow = run_with(parse_checks(""), true, false);
        assert_eq!(classify(&slow).label(), "inconclusive");
    }
}
