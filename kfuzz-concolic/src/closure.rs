//! The closure report: every branch direction of a crate, taken or not, and for each one
//! not taken, the best reason the runs and the solver give for it.
//!
//! The denominator is the crate's branch inventory: each direction of each `switchInt`
//! (the `otherwise` direction only where it is reachable). Asserts (overflow, bounds,
//! division) are counted apart: their failing side is a bug, so "every direction" is not
//! the goal there; what the report says about them is whether they were reached, and what
//! Z3 answered when asked to make them fail.
//!
//! None of it is a proof. "unsat" means no input takes the direction *on the paths the
//! runs took*, with the values the replay could not see fixed to what they were.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use kfuzz_sym::trace::{check, ty};

use crate::coverage::Coverage;
use crate::memory::{Memory, Outcome};
use crate::replay::Dir;
use crate::sites::{Site, SiteKind, Sites};

/// Why a direction was not taken, from the strongest evidence down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No run entered the function.
    FunctionNeverReached,
    /// Runs entered the function, but none reached this decision.
    NeverReached,
    /// Reached, but the decision never depended on the input as far as the replay could see.
    NotInputDependent,
    /// Z3 found inputs for it that did not take it when run.
    SolvedNotTaken { times: u32 },
    /// Z3: no input, on every path it was asked on.
    Unsat { paths: u32, timeouts: u32 },
    /// Z3 ran out of time every time it was asked.
    Timeout { times: u32 },
    /// Z3's models failed kfuzz's own check of the condition (an encoding bug).
    ModelRejected { times: u32 },
    /// Input-dependent, but never asked about (time ran out, a crash ended the run, or the
    /// per-entry caps left it out).
    NotAsked,
}

impl Reason {
    pub fn code(&self) -> &'static str {
        match self {
            Reason::FunctionNeverReached => "function-never-reached",
            Reason::NeverReached => "never-reached",
            Reason::NotInputDependent => "not-input-dependent",
            Reason::SolvedNotTaken { .. } => "solved-not-taken",
            Reason::Unsat { .. } => "unsat",
            Reason::Timeout { .. } => "solver-timeout",
            Reason::ModelRejected { .. } => "model-rejected",
            Reason::NotAsked => "not-asked",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Reason::FunctionNeverReached => "the function was never called".into(),
            Reason::NeverReached => "no run got as far as this decision".into(),
            Reason::NotInputDependent => "the condition did not depend on the input on any run that reached it".into(),
            Reason::SolvedNotTaken { times } => format!("Z3 found {times} input(s) for it, but none took it when run"),
            Reason::Unsat { paths, timeouts: 0 } => format!("unsat on the {paths} path(s) asked: no input takes it along them (another path may)"),
            Reason::Unsat { paths, timeouts } => format!("unsat on the {paths} path(s) asked, and Z3 timed out on {timeouts}"),
            Reason::Timeout { times } => format!("Z3 timed out ({times} time(s))"),
            Reason::ModelRejected { times } => format!("Z3's model failed kfuzz's own check ({times} time(s)): a bug in kfuzz"),
            Reason::NotAsked => "input-dependent, but never asked about (the run stopped first, or the per-input question limit)".into(),
        }
    }
}

/// A direction not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub site: u64,
    pub dir: Dir,
    /// How the source reads it: `true`, `false`, `== 3`, `otherwise`.
    pub label: String,
    pub span: String,
    pub reason: Reason,
}

/// An assert and what is known of its failing side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub site: u64,
    /// `overflow`, `bounds`, `division by zero`, `assert`.
    pub kind: &'static str,
    pub span: String,
    pub reached: bool,
    /// Why the failing side was not taken (`None`: it was, so some run failed it).
    pub failing: Option<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    /// The file of its first site.
    pub file: String,
    pub directions: usize,
    pub taken: usize,
    pub reached: bool,
    pub open: Vec<Open>,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub functions: Vec<Function>,
}

impl Report {
    pub fn directions(&self) -> usize {
        self.functions.iter().map(|f| f.directions).sum()
    }
    pub fn taken(&self) -> usize {
        self.functions.iter().map(|f| f.taken).sum()
    }
    pub fn checks(&self) -> usize {
        self.functions.iter().map(|f| f.checks.len()).sum()
    }
    pub fn checks_reached(&self) -> usize {
        self.functions.iter().flat_map(|f| &f.checks).filter(|c| c.reached).count()
    }
    /// Reached checks whose failing side Z3 found no input for, on every path asked.
    pub fn checks_unsat(&self) -> usize {
        self.functions.iter().flat_map(|f| &f.checks).filter(|c| matches!(c.failing, Some(Reason::Unsat { timeouts: 0, .. }))).count()
    }
    pub fn functions_reached(&self) -> usize {
        self.functions.iter().filter(|f| f.reached).count()
    }
}

/// The name a function goes by in the report: `#[kfuzz::contract]` moves the body of `f`
/// into `__kfuzz_impl_f`.
pub fn display_name(func: &str) -> String {
    match func.rsplit_once("__kfuzz_impl_") {
        Some((prefix, rest)) => format!("{prefix}{rest}"),
        None => func.to_string(),
    }
}

/// The directions of a site: each listed value, then `otherwise` where it can happen.
pub fn directions(site: &Site) -> Vec<Dir> {
    match &site.kind {
        SiteKind::Switch { values, otherwise } => {
            let mut d: Vec<Dir> = values.iter().map(|v| Dir::Value(*v)).collect();
            if *otherwise {
                d.push(Dir::Otherwise);
            }
            d
        }
        SiteKind::Assert { .. } => Vec::new(),
    }
}

pub fn label(site: &Site, dir: Dir) -> String {
    let is_bool = ty::kind(site.ty) == ty::BOOL;
    match (is_bool, dir) {
        (true, Dir::Value(0)) => "false".into(),
        (true, Dir::Otherwise) => "true".into(),
        // a large constant is more likely written in hex in the source
        (_, Dir::Value(v)) if v > 0xFFFF => format!("== {v:#x}"),
        (_, Dir::Value(v)) => format!("== {v}"),
        (_, d) => d.to_string(),
    }
}

fn check_kind(kind: u8) -> &'static str {
    match kind {
        check::OVERFLOW => "overflow",
        check::BOUNDS => "bounds",
        check::DIV_ZERO => "division by zero",
        _ => "assert",
    }
}

/// The reason for a direction of a reached, symbolic decision, from Z3's answers.
fn from_answers(o: Option<&Outcome>) -> Reason {
    let Some(o) = o else { return Reason::NotAsked };
    if o.solved + o.guessed > 0 {
        Reason::SolvedNotTaken { times: o.solved + o.guessed }
    } else if o.unsat > 0 {
        Reason::Unsat { paths: o.unsat, timeouts: o.timeout }
    } else if o.timeout > 0 {
        Reason::Timeout { times: o.timeout }
    } else if o.bad > 0 {
        Reason::ModelRejected { times: o.bad }
    } else {
        Reason::NotAsked
    }
}

/// The report for the sites in `sites`, from what the runs covered and what the solver
/// learned. Functions are sorted by name, their open directions and checks by site order
/// in the source.
pub fn report(sites: &Sites, cov: &Coverage, mem: &Memory) -> Report {
    let taken: HashSet<(u64, Dir)> = cov.visited.iter().chain(mem.covered.iter()).copied().collect();
    let reached_sites: HashSet<u64> = taken.iter().map(|(s, _)| *s).collect();
    let mut by_func: BTreeMap<String, Vec<(u64, &Site)>> = BTreeMap::new();
    for (loc, site) in &sites.0 {
        by_func.entry(display_name(&site.func)).or_default().push((*loc, site));
    }
    let mut functions = Vec::new();
    for (name, mut list) in by_func {
        list.sort_by(|a, b| span_key(&a.1.span).cmp(&span_key(&b.1.span)).then(a.0.cmp(&b.0)));
        let reached = list.iter().any(|(loc, _)| reached_sites.contains(loc));
        let file = list.first().map(|(_, s)| span_file(&s.span).to_string()).unwrap_or_default();
        let mut f = Function { name, file, directions: 0, taken: 0, reached, open: Vec::new(), checks: Vec::new() };
        for (loc, site) in list {
            let site_reached = reached_sites.contains(&loc);
            let unreached_reason = if !reached {
                Reason::FunctionNeverReached
            } else {
                Reason::NeverReached
            };
            match &site.kind {
                SiteKind::Switch { .. } => {
                    for dir in directions(site) {
                        f.directions += 1;
                        if taken.contains(&(loc, dir)) {
                            f.taken += 1;
                            continue;
                        }
                        let reason = if !site_reached {
                            unreached_reason
                        } else if !cov.symbolic.contains(&loc) {
                            Reason::NotInputDependent
                        } else {
                            from_answers(mem.outcomes.get(&(loc, dir)))
                        };
                        f.open.push(Open { site: loc, dir, label: label(site, dir), span: site.span.clone(), reason });
                    }
                }
                SiteKind::Assert { kind } => {
                    let dirs: BTreeSet<Dir> = taken.iter().filter(|(s, _)| *s == loc).map(|(_, d)| *d).collect();
                    let failing = if !site_reached {
                        Some(unreached_reason)
                    } else if dirs.len() > 1 {
                        None // held on some run and failed on another
                    } else if !cov.symbolic.contains(&loc) {
                        Some(Reason::NotInputDependent)
                    } else {
                        let held = dirs.first().copied().unwrap_or(Dir::Value(0));
                        Some(from_answers(mem.outcomes.get(&(loc, Dir::Value(u128::from(held == Dir::Value(0)))))))
                    };
                    f.checks.push(Check { site: loc, kind: check_kind(*kind), span: site.span.clone(), reached: site_reached, failing });
                }
            }
        }
        functions.push(f);
    }
    Report { functions }
}

/// `path:line:col: line:col` → `path`.
pub fn span_file(span: &str) -> &str {
    span.split(':').next().unwrap_or(span)
}

/// `path:line:col: ...` → `path:line:col`.
pub fn span_start(span: &str) -> &str {
    span.split(": ").next().unwrap_or(span)
}

/// `path:line:col: line:col` → (`path`, first line, last line).
pub fn span_lines(span: &str) -> Option<(&str, u32, u32)> {
    let (_, first, _) = span_key(span);
    let last = span.split_once(": ").and_then(|(_, end)| end.split(':').next()).and_then(|l| l.parse().ok()).unwrap_or(first);
    (first > 0).then_some((span_file(span), first, last.max(first)))
}

/// Sorts spans by file, then line and column as numbers.
fn span_key(span: &str) -> (String, u32, u32) {
    let start = span_start(span);
    let mut parts = start.rsplitn(3, ':');
    let col = parts.next().and_then(|c| c.parse().ok()).unwrap_or(0);
    let line = parts.next().and_then(|l| l.parse().ok()).unwrap_or(0);
    (parts.next().unwrap_or("").to_string(), line, col)
}

/// The report as text: a summary line, then each function with open directions, each
/// direction with its reason. `shorten` turns a source path into how it is shown
/// (relative to the crate root, say); at most `max_lines` direction lines are listed.
pub fn render(r: &Report, krate: &str, shorten: &dyn Fn(&str) -> String, max_lines: usize) -> String {
    let pct = |a: usize, b: usize| if b == 0 { 100.0 } else { 100.0 * a as f64 / b as f64 };
    let mut out = format!(
        "closure of {krate}: {} of {} branch directions taken ({:.0}%) in {} of {} functions with branches or checks; {} of {} checks reached, {} with no failing input found on any path asked\n",
        r.taken(),
        r.directions(),
        pct(r.taken(), r.directions()),
        r.functions_reached(),
        r.functions.len(),
        r.checks_reached(),
        r.checks(),
        r.checks_unsat(),
    );
    let mut lines = 0;
    let mut hidden = 0;
    for f in &r.functions {
        if f.open.is_empty() {
            continue;
        }
        if !f.reached {
            if lines < max_lines {
                out.push_str(&format!("  {} ({}): never called, {} direction(s)\n", f.name, shorten(&f.file), f.directions));
                lines += 1;
            } else {
                hidden += f.open.len();
            }
            continue;
        }
        if lines >= max_lines {
            hidden += f.open.len();
            continue;
        }
        out.push_str(&format!("  {} ({}): {}/{} taken\n", f.name, shorten(&f.file), f.taken, f.directions));
        for o in &f.open {
            if lines >= max_lines {
                hidden += 1;
                continue;
            }
            out.push_str(&format!("    {} {}: {}\n", shorten(span_start(&o.span)), o.label, o.reason.describe()));
            lines += 1;
        }
    }
    if hidden > 0 {
        out.push_str(&format!("  ... and {hidden} more (see the JSON report)\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOL: u8 = ty::code(ty::BOOL, 1);
    const V0: Dir = Dir::Value(0);

    #[test]
    fn a_span_gives_its_lines() {
        assert_eq!(span_lines("src/a.rs:12:5: 15:6"), Some(("src/a.rs", 12, 15)));
        assert_eq!(span_lines("src/a.rs:12:5"), Some(("src/a.rs", 12, 12)));
        assert_eq!(span_lines("nonsense"), None);
    }

    #[test]
    fn a_direction_reads_as_the_source_would() {
        let mut s = Sites::default();
        let u32_code = ty::code(ty::UINT, 4);
        s.parse(&format!("1\tS\tf\tx\t0\t1\t{BOOL}\n2\tS\tf\tx\t4,3735928559\t1\t{u32_code}\n"));
        let (b, n) = (s.get(1).unwrap(), s.get(2).unwrap());
        assert_eq!((label(b, Dir::Value(0)), label(b, Dir::Otherwise)), ("false".to_string(), "true".to_string()));
        assert_eq!((label(n, Dir::Value(4)), label(n, Dir::Value(0xDEAD_BEEF)), label(n, Dir::Otherwise)), ("== 4".to_string(), "== 0xdeadbeef".to_string(), "otherwise".to_string()));
    }

    fn sites() -> Sites {
        let mut s = Sites::default();
        let lines = [
            // f: an `if` taken both ways, an `if` taken one way, a never-reached `if`, a check
            format!("1\tS\t__kfuzz_impl_f\t/r/src/lib.rs:3:5: 3:9\t0\t1\t{BOOL}"),
            format!("2\tS\t__kfuzz_impl_f\t/r/src/lib.rs:4:5: 4:9\t0\t1\t{BOOL}"),
            format!("3\tS\t__kfuzz_impl_f\t/r/src/lib.rs:5:5: 5:9\t0\t1\t{BOOL}"),
            "4\tA\t__kfuzz_impl_f\t/r/src/lib.rs:6:5: 6:9\t0".to_string(),
            // g: never called; a three-way match on an integer with a dead `otherwise`
            "5\tS\tg\t/r/src/lib.rs:20:5: 20:9\t0,1,2\t0\t9".to_string(),
        ];
        s.parse(&lines.join("\n"));
        s
    }

    fn cov(visited: &[(u64, Dir)], symbolic: &[u64]) -> Coverage {
        Coverage { visited: visited.iter().copied().collect(), symbolic: symbolic.iter().copied().collect(), functions: Default::default() }
    }

    #[test]
    fn each_open_direction_gets_the_strongest_reason_there_is() {
        let c = cov(&[(1, V0), (1, Dir::Otherwise), (2, V0), (4, V0)], &[1, 4]);
        let mut m = Memory::default();
        m.outcomes.insert((4, Dir::Value(1)), Outcome { asked: 2, unsat: 2, ..Outcome::default() });
        let r = report(&sites(), &c, &m);
        assert_eq!(r.functions.len(), 2);
        let f = &r.functions[0];
        assert_eq!((f.name.as_str(), f.file.as_str(), f.directions, f.taken, f.reached), ("f", "/r/src/lib.rs", 6, 3, true));
        let open: Vec<(u64, &str, Reason)> = f.open.iter().map(|o| (o.site, o.label.as_str(), o.reason)).collect();
        assert_eq!(open, [(2, "true", Reason::NotInputDependent), (3, "false", Reason::NeverReached), (3, "true", Reason::NeverReached)]);
        assert_eq!(f.checks, [Check { site: 4, kind: "overflow", span: "/r/src/lib.rs:6:5: 6:9".into(), reached: true, failing: Some(Reason::Unsat { paths: 2, timeouts: 0 }) }]);
        let g = &r.functions[1];
        assert_eq!((g.directions, g.taken, g.reached), (3, 0, false), "a dead `otherwise` is not a direction");
        assert!(g.open.iter().all(|o| o.reason == Reason::FunctionNeverReached));
        assert_eq!(g.open.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["== 0", "== 1", "== 2"]);
        assert_eq!((r.directions(), r.taken(), r.checks(), r.checks_reached(), r.checks_unsat(), r.functions_reached()), (9, 3, 1, 1, 1, 1));
    }

    #[test]
    fn the_answers_rank_solved_over_unsat_over_timeout() {
        let o = |solved, unsat, timeout, bad| Some(Outcome { asked: 1, solved, guessed: 0, unsat, timeout, bad });
        assert_eq!(from_answers(None), Reason::NotAsked);
        assert_eq!(from_answers(o(1, 3, 1, 0).as_ref()), Reason::SolvedNotTaken { times: 1 });
        assert_eq!(from_answers(o(0, 3, 1, 0).as_ref()), Reason::Unsat { paths: 3, timeouts: 1 });
        assert_eq!(from_answers(o(0, 0, 2, 0).as_ref()), Reason::Timeout { times: 2 });
        assert_eq!(from_answers(o(0, 0, 0, 1).as_ref()), Reason::ModelRejected { times: 1 });
    }

    #[test]
    fn what_the_engine_remembers_counts_as_taken() {
        let mut m = Memory::default();
        m.covered.insert((2, Dir::Otherwise));
        let r = report(&sites(), &cov(&[(2, V0)], &[2]), &m);
        assert_eq!(r.functions[0].taken, 2);
    }

    #[test]
    fn contract_bodies_go_by_the_function_s_name() {
        assert_eq!(display_name("__kfuzz_impl_midpoint"), "midpoint");
        assert_eq!(display_name("parse::__kfuzz_impl_header"), "parse::header");
        assert_eq!(display_name("midpoint::{closure#0}"), "midpoint::{closure#0}");
        assert_eq!(span_start("/r/src/lib.rs:3:5: 3:9"), "/r/src/lib.rs:3:5");
        assert!(span_key("/r/a.rs:10:2: 1:1") > span_key("/r/a.rs:9:30: 1:1"), "line 10 after line 9");
    }

    #[test]
    fn the_text_lists_open_directions_up_to_a_limit() {
        let r = report(&sites(), &cov(&[(1, V0), (2, V0)], &[1, 2]), &Memory::default());
        let short = |p: &str| p.trim_start_matches("/r/").to_string();
        let text = render(&r, "demo", &short, 100);
        assert!(text.starts_with("closure of demo: 2 of 9 branch directions taken (22%) in 1 of 2 functions"), "{text}");
        assert!(text.contains("  f (src/lib.rs): 2/6 taken\n    src/lib.rs:3:5 true: input-dependent, but never asked about (the run stopped first, or the per-input question limit)\n"), "{text}");
        assert!(text.contains("  g (src/lib.rs): never called, 3 direction(s)\n"), "{text}");
        let cut = render(&r, "demo", &short, 2);
        assert!(cut.contains("... and 5 more"), "two of f's four, and g's three: {cut}");
    }
}
