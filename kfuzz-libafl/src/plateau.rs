//! When the solver stages run, and when the whole engine has nothing left to find.
//!
//! The gradient and concolic stages cost far more per input than havoc, so they wait for
//! a *plateau*: no input found by the fuzzer's own mutations for a while (the longer of a
//! minimum, `-plateau_ms`, and a fifth of the time fuzzed so far). Inputs the solver stages
//! add themselves do not end the plateau: a solved branch usually opens code with more
//! branches to solve. Havoc finding something again does, and the stages wait again.
//!
//! The *fixpoint* (`-fixpoint=1`): the solver stages are on, every corpus entry has been
//! through each of them, and nothing at all has been added for another such while.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Inputs the solver stages added to the corpus (the rest came from havoc).
static SOLVER_ADDED: AtomicU64 = AtomicU64::new(0);
/// Whether the solver stages may run now; set by [`Plateau::observe`].
static ON: Mutex<bool> = Mutex::new(true);
/// Corpus entries each solver stage has finished with.
static GRADIENT_DONE: AtomicUsize = AtomicUsize::new(0);
static CONCOLIC_DONE: AtomicUsize = AtomicUsize::new(0);
/// Milliseconds since the epoch after which the run is over (0: no deadline).
static DEADLINE_MS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Solver {
    Gradient,
    Concolic,
}

/// A solver stage added an input to the corpus.
pub fn solver_added() {
    SOLVER_ADDED.fetch_add(1, Ordering::Relaxed);
}

/// A solver stage has now finished with `n` corpus entries.
pub fn set_done(which: Solver, n: usize) {
    match which {
        Solver::Gradient => GRADIENT_DONE.store(n, Ordering::Relaxed),
        Solver::Concolic => CONCOLIC_DONE.store(n, Ordering::Relaxed),
    }
}

/// May the solver stages run now?
pub fn solvers_on() -> bool {
    *ON.lock().unwrap_or_else(|e| e.into_inner())
}

fn set_on(on: bool) {
    *ON.lock().unwrap_or_else(|e| e.into_inner()) = on;
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn set_deadline_ms(ms: u64) {
    DEADLINE_MS.store(ms, Ordering::Relaxed);
}

/// The run's time is up: long stages stop early rather than overrun it.
pub fn deadline_passed() -> bool {
    let d = DEADLINE_MS.load(Ordering::Relaxed);
    d != 0 && now_ms() >= d
}

#[derive(Debug)]
pub struct Plateau {
    /// The minimum quiet time; zero keeps the solver stages on all the time.
    min: Duration,
    start: Instant,
    last_count: usize,
    last_solver_added: u64,
    /// When the fuzzer's own mutations last added an input.
    last_havoc: Instant,
    /// When anything last added an input.
    last_any: Instant,
}

impl Plateau {
    pub fn new(min: Duration, count: usize, now: Instant) -> Plateau {
        let p = Plateau { min, start: now, last_count: count, last_solver_added: SOLVER_ADDED.load(Ordering::Relaxed), last_havoc: now, last_any: now };
        set_on(min.is_zero());
        p
    }

    /// How long "quiet" has to last at `now`.
    pub fn window(&self, now: Instant) -> Duration {
        self.min.max(now.saturating_duration_since(self.start) / 5)
    }

    /// Takes in the corpus size and updates whether the solver stages run.
    pub fn observe(&mut self, count: usize, now: Instant) {
        let solver = SOLVER_ADDED.load(Ordering::Relaxed);
        let added = count.saturating_sub(self.last_count) as u64;
        let by_solvers = solver.saturating_sub(self.last_solver_added);
        if added > by_solvers {
            self.last_havoc = now;
        }
        if added > 0 {
            self.last_any = now;
        }
        self.last_count = count;
        self.last_solver_added = solver;
        set_on(self.min.is_zero() || now.saturating_duration_since(self.last_havoc) >= self.window(now));
    }

    /// The fixpoint: solver stages on, no entry waiting for one of the enabled ones, and
    /// nothing new for a whole window.
    pub fn fixpoint(&self, count: usize, gradient: bool, concolic: bool, now: Instant) -> bool {
        let waiting = |on: bool, done: &AtomicUsize| on && done.load(Ordering::Relaxed) < count;
        solvers_on() && !waiting(gradient, &GRADIENT_DONE) && !waiting(concolic, &CONCOLIC_DONE) && now.saturating_duration_since(self.last_any) >= self.window(now)
    }

    pub fn quiet_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_any)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // the detector shares statics with the stages, so its tests run one at a time
    static SERIAL: Mutex<()> = Mutex::new(());

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    #[test]
    fn the_solvers_wait_for_havoc_to_stall_and_not_for_their_own_finds() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let mut p = Plateau::new(secs(1.0), 10, t0);
        assert!(!solvers_on(), "off at the start");
        p.observe(12, t0 + secs(0.5));
        p.observe(12, t0 + secs(1.2));
        assert!(!solvers_on(), "havoc found something 0.7 s ago");
        p.observe(12, t0 + secs(1.6));
        assert!(solvers_on(), "quiet for 1.1 s");
        solver_added();
        p.observe(13, t0 + secs(2.0));
        assert!(solvers_on(), "the solvers' own input does not stop them");
        p.observe(14, t0 + secs(2.1));
        assert!(!solvers_on(), "havoc found one: wait again");
        // after 20 s, quiet must last a fifth of the run (over 4 s), not 1 s
        p.observe(14, t0 + secs(20.0));
        p.observe(15, t0 + secs(20.0));
        p.observe(15, t0 + secs(24.0));
        assert!(!solvers_on());
        p.observe(15, t0 + secs(25.5));
        assert!(solvers_on());
    }

    #[test]
    fn a_zero_minimum_keeps_the_solvers_on() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let mut p = Plateau::new(Duration::ZERO, 0, t0);
        assert!(solvers_on());
        p.observe(5, t0 + secs(0.1));
        assert!(solvers_on());
    }

    #[test]
    fn the_fixpoint_needs_every_entry_through_the_solvers_and_a_quiet_window() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let mut p = Plateau::new(secs(1.0), 4, t0);
        set_done(Solver::Gradient, 4);
        set_done(Solver::Concolic, 3);
        p.observe(4, t0 + secs(1.5));
        assert!(solvers_on());
        assert!(!p.fixpoint(4, true, true, t0 + secs(1.5)), "one entry still waits for the concolic stage");
        assert!(p.fixpoint(4, true, false, t0 + secs(1.5)), "unless that stage is off");
        set_done(Solver::Concolic, 4);
        assert!(p.fixpoint(4, true, true, t0 + secs(1.5)));
        solver_added();
        p.observe(5, t0 + secs(1.8));
        assert!(!p.fixpoint(5, true, true, t0 + secs(2.0)), "something new 0.2 s ago, and an entry no stage has seen");
        set_done(Solver::Gradient, 5);
        set_done(Solver::Concolic, 5);
        assert!(p.fixpoint(5, true, true, t0 + secs(2.9)));
        set_done(Solver::Gradient, 0);
        set_done(Solver::Concolic, 0);
    }
}
