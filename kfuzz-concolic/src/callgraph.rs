//! The call graph `kfuzz-rustc` writes to the inventory (`C` lines: caller, callee), and
//! distances on it: how many calls a function is from the nearest *target*, a function
//! the search should get to (one with branch directions no run took, or one a change
//! touched). The fuzzer steers its corpus scheduling and its questions to Z3 by them
//! (`-focus`).
//!
//! The graph is what the MIR shows: direct calls, trait calls whose implementation the
//! types fix (a closure called through `Fn::call`, a trait impl), and the closures and
//! coroutines a function creates. Calls through `dyn` or a generic parameter are missing,
//! so a function can reach a target the graph does not know about.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct CallGraph {
    /// Callee → its callers.
    callers: HashMap<u64, Vec<u64>>,
    /// Function name (as the inventory gives it) → ids.
    ids: HashMap<String, Vec<u64>>,
}

impl CallGraph {
    /// Reads the `C` and `F` lines of every `*.tsv` in `dir`.
    pub fn load(dir: &Path) -> CallGraph {
        let mut g = CallGraph::default();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "tsv") {
                    if let Ok(t) = std::fs::read_to_string(e.path()) {
                        g.parse(&t);
                    }
                }
            }
        }
        g
    }

    pub fn parse(&mut self, text: &str) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                [caller, "C", callee] => {
                    if let (Ok(a), Ok(b)) = (u64::from_str_radix(caller, 16), u64::from_str_radix(callee, 16)) {
                        let v = self.callers.entry(b).or_default();
                        if !v.contains(&a) {
                            v.push(a);
                        }
                    }
                }
                [id, "F", name, _] => {
                    if let Ok(id) = u64::from_str_radix(id, 16) {
                        let v = self.ids.entry(name.to_string()).or_default();
                        if !v.contains(&id) {
                            v.push(id);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.callers.is_empty()
    }

    /// The ids of the functions named `name` (several crates can have a `main`).
    pub fn ids_of(&self, name: &str) -> &[u64] {
        self.ids.get(name).map_or(&[], |v| v.as_slice())
    }

    /// The functions that can call themselves, directly or through others.
    pub fn recursive(&self) -> BTreeSet<u64> {
        let is_recursive = |f: u64| {
            let mut seen = BTreeSet::new();
            let mut queue = vec![f];
            while let Some(g) = queue.pop() {
                for &caller in self.callers.get(&g).map_or(&[][..], |v| v.as_slice()) {
                    if caller == f {
                        return true;
                    }
                    if seen.insert(caller) {
                        queue.push(caller);
                    }
                }
            }
            false
        };
        self.callers.keys().copied().filter(|&f| is_recursive(f)).collect()
    }

    /// The targets that some function of `from` reaches through calls (or is).
    pub fn within_reach(&self, from: &BTreeSet<u64>, targets: &BTreeSet<u64>) -> BTreeSet<u64> {
        targets.iter().copied().filter(|t| self.distances(&BTreeSet::from([*t])).keys().any(|f| from.contains(f))).collect()
    }

    /// For every function that reaches a target through calls, the fewest calls it takes
    /// (0 for a target itself). Functions that reach none are left out.
    pub fn distances(&self, targets: &BTreeSet<u64>) -> HashMap<u64, u32> {
        let mut dist: HashMap<u64, u32> = targets.iter().map(|&t| (t, 0)).collect();
        let mut queue: VecDeque<u64> = targets.iter().copied().collect();
        while let Some(f) = queue.pop_front() {
            let d = dist[&f] + 1;
            for &caller in self.callers.get(&f).map_or(&[][..], |v| v.as_slice()) {
                if let std::collections::hash_map::Entry::Vacant(e) = dist.entry(caller) {
                    e.insert(d);
                    queue.push_back(caller);
                }
            }
        }
        dist
    }
}

/// Reads a focus file: one target function id (hex) per line; `#` starts a comment.
pub fn parse_targets(text: &str) -> BTreeSet<u64> {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()).filter_map(|l| u64::from_str_radix(l, 16).ok()).collect()
}

/// Writes a focus file for `targets`, each with its name as a comment.
pub fn render_targets(targets: &[(u64, String)]) -> String {
    let mut s = String::from("# kfuzz focus: the functions the fuzzer steers towards (inventory ids)\n");
    for (id, name) in targets {
        s.push_str(&format!("{id:x}  # {name}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_counts_calls_to_the_nearest_target() {
        // main → run → {parse, check}; parse → header; check → header; lone
        let mut g = CallGraph::default();
        g.parse("1\tF\tmain\tx\n1\tC\t2\n2\tC\t3\n2\tC\t4\n3\tC\t5\n4\tC\t5\n4\tC\t5\n6\tF\tlone\tx\n2\tF\trun\tx\n9\tS\trun\tx\t0\t1\n");
        let d = g.distances(&BTreeSet::from([5]));
        assert_eq!((d[&5], d[&3], d[&4], d[&2], d[&1]), (0, 1, 1, 2, 3));
        assert!(!d.contains_key(&6), "a function that reaches no target has no distance");
        let d = g.distances(&BTreeSet::from([3, 1]));
        assert_eq!((d[&3], d[&2], d[&1]), (0, 1, 0), "the nearest target counts");
        assert!(!d.contains_key(&5));
        assert_eq!(g.ids_of("run"), &[2]);
        assert!(g.ids_of("nothing").is_empty());
        // from `check`, only what it calls (and itself) is within reach
        assert_eq!(g.within_reach(&BTreeSet::from([4]), &BTreeSet::from([3, 4, 5, 6])), BTreeSet::from([4, 5]));
        assert!(g.within_reach(&BTreeSet::new(), &BTreeSet::from([5])).is_empty());
    }

    #[test]
    fn recursion_is_direct_or_through_others() {
        // 1 → 1; 2 → 3 → 4 → 2; 5 → 2; 6 → 7
        let mut g = CallGraph::default();
        g.parse("1\tC\t1\n2\tC\t3\n3\tC\t4\n4\tC\t2\n5\tC\t2\n6\tC\t7\n");
        assert_eq!(g.recursive(), BTreeSet::from([1, 2, 3, 4]));
    }

    #[test]
    fn a_focus_file_round_trips() {
        let t = render_targets(&[(0xab, "m::f".into()), (0x1, "g::{closure#0}".into())]);
        assert_eq!(parse_targets(&t), BTreeSet::from([0xab, 0x1]));
        assert_eq!(parse_targets("zz\n\n  # only a comment\n10 # f\n"), BTreeSet::from([0x10]));
    }
}
