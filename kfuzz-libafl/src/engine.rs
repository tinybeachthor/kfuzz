//! The fuzzing loop: coverage-guided havoc plus comparison logging and input-to-state
//! replacement, under LibAFL's restarting event manager (a parent process restarts the
//! fuzzing child after a crash, and the child stops at the first crash it finds).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libafl::{
    corpus::{Corpus, InMemoryCorpus},
    events::SimpleRestartingEventManager,
    executors::{ExitKind, InProcessExecutor, ShadowExecutor},
    feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    generators::RandBytesGenerator,
    inputs::{BytesInput, HasTargetBytes},
    monitors::SimpleMonitor,
    mutators::{havoc_mutations, HavocScheduledMutator, I2SRandReplace},
    observers::{CanTrack, HitcountsMapObserver, StdMapObserver},
    stages::{ShadowTracingStage, StdMutationalStage},
    state::{HasCorpus, HasExecutions, HasMaxSize, HasRand, HasSolutions, StdState},
    Error,
};
use libafl_bolts::{
    nonzero,
    rands::StdRand,
    shmem::{MmapShMemProvider, ShMemProvider},
    tuples::tuple_list,
};
use libafl_targets::{extra_counters, CmpLogObserver};

use crate::cli::{self, Options};
use crate::concolic::{self, ConcolicStage};
use crate::files;
use crate::focus::{self, FocusScheduler};
use crate::gradient::{self, GradientStage};
use crate::narrow::NarrowCmps;
use crate::plateau::{self, Plateau};

/// Exit status libFuzzer uses when it finds a failing input.
const EXIT_CRASH: i32 = 77;
/// Parent and child agree on the outcome through a file named by this variable.
const RESULT_ENV: &str = "KFUZZ_LIBAFL_RESULT";
const DEADLINE_ENV: &str = "KFUZZ_LIBAFL_DEADLINE_MS";

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

pub fn main(harness: fn(&[u8])) -> ! {
    let opts = match cli::parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("kfuzz-libafl: {e}");
            process::exit(1);
        }
    };
    let code = if opts.files.is_empty() { fuzz(harness, &opts) } else { replay(harness, &opts) };
    process::exit(code)
}

/// `target FILE...`: run each file once. A panic exits with 77, like a libFuzzer crash.
fn replay(harness: fn(&[u8]), o: &Options) -> i32 {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        process::exit(EXIT_CRASH);
    }));
    for f in &o.files {
        match fs::read(f) {
            Ok(bytes) => {
                eprintln!("Running: {}", f.display());
                harness(&bytes);
            }
            Err(e) => {
                eprintln!("kfuzz-libafl: cannot read {}: {e}", f.display());
                return 1;
            }
        }
    }
    0
}

fn fuzz(harness: fn(&[u8]), o: &Options) -> i32 {
    if !o.ignored.is_empty() {
        eprintln!("kfuzz-libafl: ignoring libFuzzer options: {}", o.ignored.join(" "));
    }
    // Parent and child share these through the environment.
    let result = PathBuf::from(std::env::var(RESULT_ENV).unwrap_or_else(|_| {
        let p = std::env::temp_dir().join(format!("kfuzz-libafl-{}.result", process::id()));
        // SAFETY: single-threaded at this point, before the child is forked.
        unsafe { std::env::set_var(RESULT_ENV, &p) };
        p.to_string_lossy().into_owned()
    }));
    if std::env::var(DEADLINE_ENV).is_err() && o.max_total_time > 0 {
        let deadline = now_ms() + u128::from(o.max_total_time) * 1000;
        // SAFETY: as above.
        unsafe { std::env::set_var(DEADLINE_ENV, deadline.to_string()) };
    }

    let mut shmem = match MmapShMemProvider::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("kfuzz-libafl: shared memory: {e}");
            return 1;
        }
    };
    let monitor: SimpleMonitor<fn(&str)> = SimpleMonitor::new(status_line);
    let launched: Result<(Option<StdState<_, _, _, _>>, SimpleRestartingEventManager<_, _, StdState<_, _, _, _>, _>), Error> =
        SimpleRestartingEventManager::launch(monitor, &mut shmem, true);
    match launched {
        // We are the parent, and the child has finished: its result file says how.
        Err(Error::ShuttingDown) => {
            let r = fs::read_to_string(&result).unwrap_or_default();
            let _ = fs::remove_file(&result);
            if r.starts_with("crash") {
                EXIT_CRASH
            } else if r.starts_with("done") {
                0
            } else {
                eprintln!("kfuzz-libafl: the fuzzing process ended without a result");
                1
            }
        }
        Err(e) => {
            eprintln!("kfuzz-libafl: {e}");
            1
        }
        // We are the child (the first one, or one restarted after a crash).
        Ok((state, mgr)) => {
            let outcome = child(harness, o, state, mgr, &result);
            match outcome {
                Ok(()) => 0, // unreachable: `child` exits the process itself
                Err(e) => {
                    eprintln!("kfuzz-libafl: {e}");
                    1
                }
            }
        }
    }
}

/// LibAFL reports progress after every fuzzing round (about 100 times a second here);
/// print the periodic lines at most every 5 seconds, and new corpus entries and
/// solutions always.
fn status_line(s: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let periodic = s.starts_with("[Client Heartbeat") || s.starts_with("[UserStats");
    if periodic {
        let now = now_ms() as u64;
        let last = LAST.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 5000 {
            return;
        }
        LAST.store(now, Ordering::Relaxed);
    }
    eprintln!("{s}");
}

fn deadline_passed() -> bool {
    plateau::deadline_passed()
}

/// Writes the corpus entries that aren't on disk yet into the first corpus directory.
fn sync_corpus<S: HasCorpus<BytesInput>>(state: &S, dir: &Path, known: &mut HashSet<String>) {
    let corpus = state.corpus();
    let mut id = corpus.first();
    while let Some(i) = id {
        if let Ok(input) = corpus.cloned_input_for_id(i) {
            let bytes = input.target_bytes();
            let _ = files::add_to_corpus(dir, known, bytes.as_ref());
        }
        id = corpus.next(i);
    }
}

fn child<EM>(harness: fn(&[u8]), o: &Options, state: Option<StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>>, mut mgr: EM, result: &Path) -> Result<(), Error>
where
    EM: libafl::events::EventFirer<BytesInput, StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>>
        + libafl::events::EventRestarter<StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>>
        + libafl::events::EventReceiver<BytesInput, StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>>
        + libafl::events::ProgressReporter<StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>>
        + libafl::events::SendExiting,
{
    let counters = unsafe { extra_counters() }.into_iter().next().ok_or_else(|| Error::illegal_state("the target has no coverage instrumentation (built without the kfuzz-libafl profile?)"))?;
    let edges = HitcountsMapObserver::new(StdMapObserver::from_mut_slice("edges", counters)).track_indices();
    let cmplog = CmpLogObserver::new("cmplog", true);

    let mut feedback = MaxMapFeedback::new(&edges);
    let mut objective = feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new());
    let mut state = match state {
        Some(s) => s,
        None => {
            let mut s = StdState::new(StdRand::new(), InMemoryCorpus::new(), InMemoryCorpus::new(), &mut feedback, &mut objective)?;
            if let Some(seed) = o.seed {
                use libafl_bolts::rands::Rand;
                s.rand_mut().set_seed(seed);
            }
            s.set_max_size(o.max_len);
            s
        }
    };

    let corpus_dir = o.dirs.first().cloned();
    let mut known = corpus_dir.as_deref().map(files::known_contents).unwrap_or_default();

    // Restarted after a crash: the crashing input is in the solutions. Report and stop.
    if state.solutions().count() > 0 {
        let mut lines = String::from("crash\n");
        let sols = state.solutions();
        let mut id = sols.first();
        while let Some(i) = id {
            if let Ok(input) = sols.cloned_input_for_id(i) {
                let bytes = input.target_bytes();
                match files::write_artifact(&o.artifact_prefix, "crash", bytes.as_ref()) {
                    Ok(p) => {
                        eprintln!("==kfuzz-libafl== ERROR: the harness failed");
                        eprintln!("Test unit written to {}", p.display());
                        lines.push_str(&format!("{}\n", p.display()));
                    }
                    Err(e) => eprintln!("kfuzz-libafl: cannot write the artifact: {e}"),
                }
            }
            id = sols.next(i);
        }
        if let Some(dir) = &corpus_dir {
            sync_corpus(&state, dir, &mut known);
        }
        let _ = fs::write(result, lines);
        mgr.send_exiting()?;
        process::exit(EXIT_CRASH);
    }

    // before the corpus is loaded: the scheduler weighs each entry as it is added
    focus::init(o.focus.as_deref());
    let mut fuzzer = StdFuzzer::new(FocusScheduler::new(), feedback, objective);
    let mut harness_fn = |input: &BytesInput| {
        let t = input.target_bytes();
        harness(t.as_ref());
        ExitKind::Ok
    };
    let mut executor = InProcessExecutor::builder()
        .timeout(Duration::from_secs(o.timeout))
        .crashdump(false)
        .harness(&mut harness_fn)
        .observers(tuple_list!(edges))
        .fuzzer(&mut fuzzer)
        .state(&mut state)
        .event_mgr(&mut mgr)
        .build()?;

    if state.must_load_initial_inputs() {
        if !o.dirs.is_empty() {
            let dirs: Vec<PathBuf> = o.dirs.iter().filter(|d| d.is_dir()).cloned().collect();
            if !dirs.is_empty() {
                state.load_initial_inputs_forced(&mut fuzzer, &mut executor, &mut mgr, &dirs)?;
            }
        }
        eprintln!("kfuzz-libafl: {} input(s) loaded from disk", state.corpus().count());
        if state.corpus().count() == 0 {
            // libFuzzer starts from the empty input; add a few random ones too.
            use libafl::Evaluator;
            fuzzer.add_input(&mut state, &mut executor, &mut mgr, BytesInput::new(Vec::new()))?;
            let mut generator = RandBytesGenerator::new(nonzero!(32));
            state.generate_initial_inputs_forced(&mut fuzzer, &mut executor, &mut generator, &mut mgr, 8)?;
        }
    }

    let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog));
    if let Some(d) = std::env::var(DEADLINE_ENV).ok().and_then(|v| v.parse::<u64>().ok()) {
        plateau::set_deadline_ms(d);
    }
    if let Some(path) = &o.concolic_state {
        concolic::load_memory(path);
    }
    let save_memory = || {
        if let Some(path) = &o.concolic_state {
            concolic::save_memory(path);
        }
    };
    let mut stages = tuple_list!(
        ShadowTracingStage::new(),
        NarrowCmps,
        StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(I2SRandReplace::new()))),
        GradientStage::new(o.gradient, o.ordered),
        ConcolicStage::new(o.concolic),
        StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations())),
    );

    let started = std::time::Instant::now();
    let start_execs = *state.executions();
    let mut last_sync = std::time::Instant::now();
    let mut plateau = Plateau::new(Duration::from_millis(o.plateau_ms), state.corpus().count(), started);
    let concolic_on = concolic::active();
    let mut fixpoint = None;
    loop {
        if let Some(runs) = o.runs {
            if *state.executions() - start_execs >= runs {
                break;
            }
        }
        if deadline_passed() {
            break;
        }
        if o.runs != Some(0) {
            fuzzer.fuzz_loop_for(&mut stages, &mut executor, &mut state, &mut mgr, 32)?;
        }
        let now = std::time::Instant::now();
        plateau.observe(state.corpus().count(), now);
        if last_sync.elapsed() >= Duration::from_secs(2) || o.runs == Some(0) {
            if let Some(dir) = &corpus_dir {
                sync_corpus(&state, dir, &mut known);
            }
            save_memory();
            last_sync = std::time::Instant::now();
        }
        if o.fixpoint && plateau.fixpoint(state.corpus().count(), o.gradient, concolic_on, now) {
            fixpoint = Some(plateau.quiet_for(now));
            break;
        }
        if o.runs == Some(0) {
            break;
        }
    }
    if let Some(dir) = &corpus_dir {
        sync_corpus(&state, dir, &mut known);
    }
    save_memory();
    if let Some(quiet) = fixpoint {
        eprintln!(
            "kfuzz-libafl: fixpoint: every corpus entry has been through the solver stages and nothing new was found for {:.1}s",
            quiet.as_secs_f64()
        );
    }
    if let Some(line) = gradient::stats().summary() {
        eprintln!("kfuzz-libafl: {line}");
    }
    if let Some(line) = concolic::stats().summary() {
        eprintln!("kfuzz-libafl: {line}");
    }
    println!("Done {} runs in {} second(s)", *state.executions() - start_execs, started.elapsed().as_secs());
    let _ = fs::write(result, "done\n");
    mgr.send_exiting()?;
    process::exit(0);
}
