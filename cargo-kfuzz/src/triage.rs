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

/// One line of `.kfuzz/triage.tsv`: `harness <TAB> verdict <TAB> detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub label: String,
    pub detail: String,
}

impl Row {
    pub fn new(name: &str, v: &Verdict) -> Self {
        Self { name: name.to_string(), label: v.label().to_string(), detail: v.detail().replace(['\t', '\n'], " ") }
    }
}

pub fn parse_rows(text: &str) -> Vec<Row> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.splitn(3, '\t');
            Some(Row { name: f.next()?.to_string(), label: f.next()?.to_string(), detail: f.next().unwrap_or("").to_string() })
        })
        .collect()
}

pub fn format_rows(rows: &[Row]) -> String {
    rows.iter().map(|r| format!("{}\t{}\t{}\n", r.name, r.label, r.detail)).collect()
}

/// Combines earlier results with the ones just produced. A fresh row replaces the
/// old row for the same harness; every other harness keeps its earlier verdict, so
/// triaging one harness never forgets the rest. Rows follow `order` (the harnesses
/// currently in the source), which also drops harnesses that no longer exist.
pub fn merge_rows(order: &[String], old: Vec<Row>, fresh: Vec<Row>) -> Vec<Row> {
    order
        .iter()
        .filter_map(|name| {
            fresh.iter().rev().find(|r| &r.name == name).or_else(|| old.iter().rev().find(|r| &r.name == name)).cloned()
        })
        .collect()
}

pub fn classify(run: &Run) -> Verdict {
    if run.timed_out {
        // No checks exist yet; the loops Kani was still unrolling are what to fuzz.
        // Empty means it never got that far (compiling, or no loops): fuzz the whole harness.
        let mut targets = run.loops.clone();
        targets.sort();
        targets.dedup();
        return Verdict::Inconclusive { reason: "timeout".into(), targets };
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
        Run { timed_out, exit_ok, checks, playbacks: vec![], loops: vec![], raw: String::new() }
    }

    fn check(name: &str, status: Status, desc: &str) -> Check {
        Check { name: name.into(), status, description: desc.into(), location: Some("src/lib.rs:9:1 in function f".into()) }
    }

    fn row(name: &str, label: &str, detail: &str) -> Row {
        Row { name: name.into(), label: label.into(), detail: detail.into() }
    }

    #[test]
    fn merge_keeps_other_harnesses() {
        let order: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        let old = vec![row("a", "proved", ""), row("b", "counterexample", "x"), row("c", "inconclusive", "timeout")];
        let fresh = vec![row("b", "proved", "")];
        assert_eq!(
            merge_rows(&order, old, fresh),
            vec![row("a", "proved", ""), row("b", "proved", ""), row("c", "inconclusive", "timeout")]
        );
    }

    #[test]
    fn merge_follows_current_harnesses() {
        let order: Vec<String> = ["a", "new"].map(String::from).to_vec();
        // `gone` no longer exists in the source; `new` was never triaged, so it has no row yet.
        let old = vec![row("gone", "proved", ""), row("a", "proved", "")];
        assert_eq!(merge_rows(&order, old, vec![]), vec![row("a", "proved", "")]);
        // first ever run
        let first = vec![row("a", "proved", ""), row("new", "inconclusive", "timeout")];
        assert_eq!(merge_rows(&order, vec![], first.clone()), first);
    }

    #[test]
    fn tsv_round_trip() {
        let rows = vec![row("a", "proved", ""), row("b", "counterexample", "src/lib.rs:17: r.map_or(true, |n| n <= 64)")];
        assert_eq!(parse_rows(&format_rows(&rows)), rows);
        // Row::new keeps a detail on one line so it survives the round trip
        let v = Verdict::Counterexample { failures: vec!["a\tb\nc".into()] };
        assert_eq!(parse_rows(&format_rows(&[Row::new("h", &v)])), vec![row("h", "counterexample", "a b c")]);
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

    #[test]
    fn timeout_targets_the_loops_kani_was_unrolling() {
        let mut slow = run_with(vec![], true, false);
        // Nothing unrolled yet: no locations, fuzz the whole harness.
        assert_eq!(classify(&slow), Verdict::Inconclusive { reason: "timeout".into(), targets: vec![] });

        slow.loops = vec!["src/lib.rs:44".into(), "src/lib.rs:42".into(), "src/lib.rs:44".into()];
        let v = classify(&slow);
        assert_eq!(
            v,
            Verdict::Inconclusive { reason: "timeout".into(), targets: vec!["src/lib.rs:42".into(), "src/lib.rs:44".into()] }
        );
        assert_eq!(v.detail(), "timeout: src/lib.rs:42, src/lib.rs:44");
    }
}
