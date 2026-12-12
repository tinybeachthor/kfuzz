//! MIR branch coverage: which `(site, direction)`s a run took, read from its trace, and a
//! corpus cut down to the fewest inputs that take them all.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use kfuzz_sym::trace::{Event, Trace};

use crate::replay::{Analysis, Dir};

/// The status `kfuzz::concolic::main` exits with when the harness panicked.
pub const EXIT_PANIC: i32 = 77;

/// A traced run: its trace, and whether the harness panicked.
pub struct Traced {
    pub trace: Trace,
    pub panicked: bool,
}

/// Runs the concolic build `bin` on `input` (written under `scratch`), and reads the trace
/// it wrote. A panicking input still has a trace; a run that takes longer than `limit`
/// is killed.
pub fn run_traced(bin: &Path, scratch: &Path, input: &[u8], limit: Duration) -> Result<Traced, String> {
    std::fs::create_dir_all(scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let (in_file, trace_file) = (scratch.join("input"), scratch.join("trace"));
    std::fs::write(&in_file, input).map_err(|e| format!("{}: {e}", in_file.display()))?;
    let _ = std::fs::remove_file(&trace_file);
    let mut child = Command::new(bin).arg(&in_file).arg("--trace").arg(&trace_file).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| format!("{}: {e}", bin.display()))?;
    let start = Instant::now();
    let panicked = loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => break false,
            Ok(Some(st)) if st.code() == Some(EXIT_PANIC) => break true,
            Ok(Some(st)) => return Err(format!("the concolic target exited with {st}")),
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the traced run timed out".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(1)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let bytes = std::fs::read(&trace_file).map_err(|e| format!("{}: {e}", trace_file.display()))?;
    Ok(Traced { trace: kfuzz_sym::trace::decode_file(&bytes)?, panicked })
}

/// What one run covered.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// Every `(site, direction)` taken (for an assert, the direction is whether it held).
    pub visited: BTreeSet<(u64, Dir)>,
    /// The sites where the decision depended on the input in this run.
    pub symbolic: BTreeSet<u64>,
    /// The instrumented functions the run entered (their inventory ids).
    pub functions: BTreeSet<u64>,
}

impl Coverage {
    /// What the run that wrote `trace` covered, `an` being its replay.
    pub fn of(trace: &Trace, an: &Analysis) -> Coverage {
        let functions = trace.events.iter().filter_map(|e| if let Event::FnEntry { f, .. } = e { Some(*f) } else { None }).collect();
        Coverage { visited: an.visited.iter().copied().collect(), symbolic: an.constraints.iter().map(|c| c.loc).collect(), functions }
    }

    pub fn merge(&mut self, other: &Coverage) {
        self.visited.extend(other.visited.iter().copied());
        self.symbolic.extend(other.symbolic.iter().copied());
        self.functions.extend(other.functions.iter().copied());
    }

    /// Only the sites `keep` accepts, and the functions `keep_fn` accepts.
    pub fn restrict(&self, keep: &dyn Fn(u64) -> bool, keep_fn: &dyn Fn(u64) -> bool) -> Coverage {
        Coverage {
            visited: self.visited.iter().filter(|(s, _)| keep(*s)).copied().collect(),
            symbolic: self.symbolic.iter().filter(|s| keep(**s)).copied().collect(),
            functions: self.functions.iter().filter(|f| keep_fn(**f)).copied().collect(),
        }
    }
}

/// The inputs to keep: the fewest that together take every `(site, direction)` any of them
/// takes, picked greedily (most new directions first; on a tie, the shorter input, then
/// the earlier one). `entries` are `(input length, its directions)`; the result is indices
/// into it, in the order picked.
pub fn minimize(entries: &[(usize, &BTreeSet<(u64, Dir)>)]) -> Vec<usize> {
    let mut left: BTreeSet<(u64, Dir)> = entries.iter().flat_map(|(_, v)| v.iter().copied()).collect();
    let mut picked = Vec::new();
    let mut used = vec![false; entries.len()];
    while !left.is_empty() {
        let best = (0..entries.len()).filter(|i| !used[*i]).map(|i| (entries[i].1.intersection(&left).count(), std::cmp::Reverse(entries[i].0), std::cmp::Reverse(i))).max();
        let Some((gain, _, std::cmp::Reverse(i))) = best else { break };
        if gain == 0 {
            break;
        }
        used[i] = true;
        picked.push(i);
        for d in entries[i].1 {
            left.remove(d);
        }
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[(u64, u128)]) -> BTreeSet<(u64, Dir)> {
        v.iter().map(|(s, d)| (*s, Dir::Value(*d))).collect()
    }

    #[test]
    fn the_fewest_inputs_that_cover_everything_are_kept() {
        let a = set(&[(1, 0), (2, 0)]);
        let b = set(&[(1, 0), (2, 1), (3, 0)]);
        let c = set(&[(1, 0)]);
        let d = set(&[(2, 0), (4, 0)]);
        let picked = minimize(&[(10, &a), (10, &b), (1, &c), (10, &d)]);
        assert_eq!(picked, [1, 3], "b brings three, then d brings the last two; a and c add nothing");
    }

    #[test]
    fn on_a_tie_the_shorter_input_wins() {
        let a = set(&[(1, 0)]);
        let b = set(&[(1, 0)]);
        assert_eq!(minimize(&[(8, &a), (3, &b)]), [1]);
        assert_eq!(minimize(&[(3, &a), (3, &b)]), [0], "then the earlier one");
        assert_eq!(minimize(&[]), Vec::<usize>::new());
        let none = set(&[]);
        assert_eq!(minimize(&[(1, &none)]), Vec::<usize>::new(), "an input that covers nothing is not kept");
    }

    #[test]
    fn coverage_is_restricted_to_the_sites_asked_for() {
        let c = Coverage { visited: set(&[(1, 0), (2, 1)]), symbolic: [1, 2].into_iter().collect(), functions: [7, 8].into_iter().collect() };
        let r = c.restrict(&|s| s == 2, &|f| f == 8);
        assert_eq!(r.visited, set(&[(2, 1)]));
        assert_eq!(r.symbolic, [2].into_iter().collect());
        assert_eq!(r.functions, [8].into_iter().collect());
    }
}
