//! Directed scheduling (`-focus=FILE`): fuzz more often the corpus entries that get close
//! to some target functions, and ask Z3 about the targets' branches first.
//!
//! The targets come from `cargo kfuzz`: in `explore`, the functions with branch
//! directions the search may still take; in `ci`, the functions a change touched. Their
//! distance in the call graph (see [`kfuzz_concolic::callgraph`]) gives each function a
//! distance, and each corpus entry takes the smallest distance of the functions its run
//! entered, found by running it once on the concolic build when it joins the corpus.
//! This is AFLGo's idea at function granularity, with the MIR's call graph.
//!
//! Scheduling: three picks in four are weighted by `1 / (1 + distance)^2` (an entry that
//! reaches no target, or could not be traced, counts as far away), and every fourth
//! takes the next entry in queue order, so every entry still gets its turn, which the
//! solver stages (one pass per entry) depend on.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use kfuzz_concolic::callgraph::{self, CallGraph};
use kfuzz_concolic::coverage::run_traced;
use kfuzz_sym::trace::Event;
use libafl::{
    corpus::{Corpus, CorpusId},
    inputs::{BytesInput, HasTargetBytes},
    schedulers::{RemovableScheduler, Scheduler},
    state::{HasCorpus, HasRand},
    Error,
};
use libafl_bolts::rands::Rand;

/// How long tracing one new corpus entry may take.
const TRACE_LIMIT: Duration = Duration::from_secs(10);
/// One pick in this many is in queue order.
const QUEUE_EVERY: u64 = 4;

/// Distances to the targets, by function.
#[derive(Debug, Default)]
pub struct Focus {
    by_id: HashMap<u64, u32>,
    by_name: HashMap<String, u32>,
    targets: usize,
}

impl Focus {
    pub fn new(graph: &CallGraph, targets: &BTreeSet<u64>, names: impl IntoIterator<Item = (String, u64)>) -> Focus {
        let by_id = graph.distances(targets);
        let mut by_name: HashMap<String, u32> = HashMap::new();
        for (name, id) in names {
            if let Some(&d) = by_id.get(&id) {
                let e = by_name.entry(name).or_insert(d);
                *e = (*e).min(d);
            }
        }
        Focus { by_id, by_name, targets: targets.len() }
    }

    /// The distance of a run that entered `functions`: the nearest of them.
    pub fn of_functions(&self, functions: impl IntoIterator<Item = u64>) -> Option<u32> {
        functions.into_iter().filter_map(|f| self.by_id.get(&f).copied()).min()
    }

    /// The distance of the function a branch site is in (sites carry its name).
    pub fn of_function_named(&self, name: &str) -> Option<u32> {
        self.by_name.get(name).copied()
    }
}

/// How much more often an entry at distance `d` is picked.
pub fn weight(d: Option<u32>) -> f64 {
    match d {
        Some(d) => 1.0 / f64::from(1 + d.min(1000)).powi(2),
        None => 1.0 / 64.0,
    }
}

static FOCUS: OnceLock<Option<Focus>> = OnceLock::new();

/// Reads the focus file and the call graph of the inventory; `None` (with a note) when
/// either is missing.
pub fn init(file: Option<&Path>) -> Option<&'static Focus> {
    FOCUS
        .get_or_init(|| {
            let file = file?;
            let targets = match std::fs::read_to_string(file) {
                Ok(t) => callgraph::parse_targets(&t),
                Err(e) => {
                    eprintln!("kfuzz-libafl: focus: {}: {e}; not steering", file.display());
                    return None;
                }
            };
            let Some(inv) = std::env::var_os("KFUZZ_INVENTORY_DIR").map(PathBuf::from) else {
                eprintln!("kfuzz-libafl: focus: KFUZZ_INVENTORY_DIR is not set (the call graph is in the inventory); not steering");
                return None;
            };
            let graph = CallGraph::load(&inv);
            let names = kfuzz_concolic::sites::all_functions(&inv).into_iter().map(|(id, f)| (f.name, id));
            let f = Focus::new(&graph, &targets, names);
            eprintln!("kfuzz-libafl: focus: {} target function(s), {} function(s) reach them", f.targets, f.by_id.len());
            (f.targets > 0).then_some(f)
        })
        .as_ref()
}

pub fn get() -> Option<&'static Focus> {
    FOCUS.get().and_then(|f| f.as_ref())
}

/// A queue scheduler that, given a focus, prefers the entries closest to it.
#[derive(Debug, Default)]
pub struct FocusScheduler {
    /// Each entry's distance (`None`: reaches no target, or was not traced).
    dist: HashMap<CorpusId, Option<u32>>,
    picks: u64,
    /// The concolic build, to see which functions a new entry enters.
    bin: Option<PathBuf>,
    scratch: PathBuf,
}

impl FocusScheduler {
    pub fn new() -> FocusScheduler {
        FocusScheduler {
            dist: HashMap::new(),
            picks: 0,
            bin: std::env::var_os("KFUZZ_CONCOLIC_BIN").map(PathBuf::from).filter(|p| p.is_file()),
            scratch: std::env::temp_dir().join(format!("kfuzz-focus-{}", std::process::id())),
        }
    }

    /// The functions a run of `input` enters, by their inventory ids.
    fn entered(&self, input: &[u8]) -> Option<Vec<u64>> {
        let t = run_traced(self.bin.as_ref()?, &self.scratch, input, TRACE_LIMIT).ok()?;
        Some(t.trace.events.iter().filter_map(|e| if let Event::FnEntry { f, .. } = e { Some(*f) } else { None }).collect())
    }

    /// The entry picked by weight: `r` in `0..1`.
    fn weighted(entries: &[(CorpusId, f64)], r: f64) -> Option<CorpusId> {
        let total: f64 = entries.iter().map(|e| e.1).sum();
        let mut at = r * total;
        for &(id, w) in entries {
            if at < w {
                return Some(id);
            }
            at -= w;
        }
        entries.last().map(|e| e.0)
    }
}

impl<S> RemovableScheduler<BytesInput, S> for FocusScheduler {}

impl<S> Scheduler<BytesInput, S> for FocusScheduler
where
    S: HasCorpus<BytesInput> + HasRand,
{
    fn on_add(&mut self, state: &mut S, id: CorpusId) -> Result<(), Error> {
        let parent = *state.corpus().current();
        state.corpus().get(id)?.borrow_mut().set_parent_id_optional(parent);
        if let Some(focus) = get() {
            let input = state.corpus().cloned_input_for_id(id)?;
            let d = match self.entered(input.target_bytes().as_ref()) {
                Some(fns) => focus.of_functions(fns),
                // not traced: as close as the entry it came from
                None => parent.and_then(|p| self.dist.get(&p).copied().flatten()),
            };
            self.dist.insert(id, d);
        }
        Ok(())
    }

    fn next(&mut self, state: &mut S) -> Result<CorpusId, Error> {
        let corpus = state.corpus();
        if corpus.count() == 0 {
            return Err(Error::empty("no entries in the corpus (is the target instrumented?)"));
        }
        self.picks += 1;
        let queued = || corpus.current().and_then(|c| corpus.next(c)).or_else(|| corpus.first());
        let id = if get().is_none() || self.picks.is_multiple_of(QUEUE_EVERY) {
            queued()
        } else {
            let mut entries = Vec::with_capacity(corpus.count());
            let mut i = corpus.first();
            while let Some(c) = i {
                entries.push((c, weight(self.dist.get(&c).copied().flatten())));
                i = corpus.next(c);
            }
            let r = state.rand_mut().next_float();
            Self::weighted(&entries, r)
        };
        let id = id.ok_or_else(|| Error::empty("no entries in the corpus"))?;
        self.set_current_scheduled(state, Some(id))?;
        Ok(id)
    }

    fn set_current_scheduled(&mut self, state: &mut S, next_id: Option<CorpusId>) -> Result<(), Error> {
        *state.corpus_mut().current_mut() = next_id;
        Ok(())
    }
}

/// Puts the questions about focused functions first (stable: deepest first within).
pub fn order<T>(items: &mut [T], distance: impl Fn(&T) -> Option<u32>) {
    if get().is_none() {
        return;
    }
    items.sort_by_key(|q| distance(q).unwrap_or(u32::MAX));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closer_entries_weigh_more_and_unknown_ones_little() {
        assert_eq!(weight(Some(0)), 1.0);
        assert_eq!(weight(Some(1)), 0.25);
        assert!(weight(Some(3)) > weight(None));
        assert!(weight(Some(1000)) > 0.0 && weight(Some(u32::MAX)) > 0.0);
    }

    #[test]
    fn picks_follow_the_weights() {
        let (a, b) = (CorpusId(0), CorpusId(1));
        let entries = [(a, 3.0), (b, 1.0)];
        assert_eq!(FocusScheduler::weighted(&entries, 0.0), Some(a));
        assert_eq!(FocusScheduler::weighted(&entries, 0.74), Some(a));
        assert_eq!(FocusScheduler::weighted(&entries, 0.76), Some(b));
        assert_eq!(FocusScheduler::weighted(&entries, 0.9999), Some(b));
        assert_eq!(FocusScheduler::weighted(&[], 0.5), None);
    }

    #[test]
    fn a_run_is_as_close_as_the_nearest_function_it_entered() {
        let mut g = CallGraph::default();
        // run (1) → parse (2) → target (3); run → other (4)
        g.parse("1\tC\t2\n2\tC\t3\n1\tC\t4\n");
        let f = Focus::new(&g, &BTreeSet::from([3]), [("run".to_string(), 1), ("parse".to_string(), 2), ("target".to_string(), 3), ("other".to_string(), 4)]);
        assert_eq!(f.of_functions([1, 4]), Some(2));
        assert_eq!(f.of_functions([1, 2]), Some(1));
        assert_eq!(f.of_functions([4]), None);
        assert_eq!((f.of_function_named("target"), f.of_function_named("other")), (Some(0), None));
    }
}
