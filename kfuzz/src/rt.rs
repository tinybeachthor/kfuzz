//! Runtime contract checks, used when the code is built for fuzzing or testing.
//!
//! The fuzz harness filters inputs that violate the target's own precondition
//! before calling it, so a precondition panic here always comes from an internal
//! call site: either the caller is wrong or the precondition is stronger than
//! the code actually needs. Both are worth a report.

#[track_caller]
pub fn check_pre(ok: bool, func: &str, cond: &str) {
    if !ok {
        panic!("kfuzz: precondition of `{func}` violated by a caller: {cond}");
    }
}

#[track_caller]
pub fn check_post(ok: bool, func: &str, cond: &str) {
    if !ok {
        panic!("kfuzz: postcondition of `{func}` violated: {cond}");
    }
}

// ---- outcomes -------------------------------------------------------------------

pub use crate::outcome::{outcomes_or, Out, OutputDebug, OutputOpaque};

// ---- expected panics ----------------------------------------------------------

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe, PanicHookInfo};
use std::sync::Once;

thread_local! {
    static EXPECTING: Cell<bool> = const { Cell::new(false) };
}

/// Panics raised by kfuzz itself ("kfuzz: ..."): contract violations (see
/// `check_pre`/`check_post`) and futures that never complete (see `block_on`). They are
/// never "expected": a function documented to panic on bad input still must keep its
/// postcondition and must not hang.
fn is_contract_violation(payload: &(dyn std::any::Any + Send)) -> bool {
    let text = payload.downcast_ref::<String>().map(String::as_str).or_else(|| payload.downcast_ref::<&str>().copied());
    text.is_some_and(|t| t.starts_with("kfuzz: "))
}

fn install_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Chain to whatever hook is installed now: the fuzzer's, which reports the
        // crash, or the default one.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info: &PanicHookInfo<'_>| {
            if EXPECTING.with(Cell::get) && !is_contract_violation(info.payload()) {
                return;
            }
            previous(info);
        }));
    });
}

/// Runs `f`, treating an ordinary panic as an expected outcome rather than a bug:
/// for functions whose documentation says they panic on some inputs. The panic is
/// swallowed (the fuzzer's own panic hook never sees it). A contract violation, or a
/// future that never completes, still counts as a failure and propagates.
pub fn expecting_panic(f: impl FnOnce()) {
    install_hook();
    EXPECTING.with(|e| e.set(true));
    let r = catch_unwind(AssertUnwindSafe(f));
    EXPECTING.with(|e| e.set(false));
    if let Err(payload) = r {
        if is_contract_violation(&*payload) {
            std::panic::resume_unwind(payload);
        }
        crate::outcome::record(crate::outcome::Recorded::ExpectedPanic(crate::outcome::message(&*payload)));
    }
}

// ---- async --------------------------------------------------------------------

/// Whether the Tokio scheduler is seeded from the input: only when kfuzz is built with
/// `--cfg tokio_unstable` (`cargo kfuzz` does that for the fuzz crate). Without it the
/// `select!` branch order and similar choices are random per run, so a crash found by
/// one run may not reproduce.
pub const SEEDED: bool = cfg!(tokio_unstable);

/// How long, in the runtime's paused (virtual) time, a future may stay pending before
/// `block_on` calls it a hang. Paused time jumps forward whenever the runtime has
/// nothing to run, so waiting this long takes microseconds.
#[cfg(feature = "tokio")]
pub const HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// Runs `fut` to completion on a fresh single-threaded Tokio runtime with paused time:
/// `sleep`s and timeouts take no real time, and the order in which ready tasks run
/// follows from `seed` (8 bytes of the fuzz input), so the same input replays the same
/// interleaving. Panics, with a message that `expecting_panic` does not swallow, if
/// the future is still pending after [`HANG_AFTER`] of virtual time: nothing left that
/// could wake it, which is a deadlock, a lost wakeup, or a wait for something that
/// never happens.
///
/// Only what Tokio schedules is explored. Threads, `spawn_blocking`, real I/O and
/// `std::time` are outside it and are not deterministic.
#[cfg(feature = "tokio")]
pub fn block_on<F: std::future::Future>(seed: [u8; 8], fut: F) -> F::Output {
    match run(seed, fut) {
        Some(out) => out,
        None => panic!("kfuzz: never completes: the future was still pending after {HANG_AFTER:?} of virtual time (a deadlock, a lost wakeup, or a wait for something that never happens)"),
    }
}

/// [`block_on`] for a future that is allowed not to complete: `None` instead of a panic.
#[cfg(feature = "tokio")]
pub fn block_on_expecting_hang<F: std::future::Future>(seed: [u8; 8], fut: F) -> Option<F::Output> {
    let out = run(seed, fut);
    if out.is_none() {
        crate::outcome::record(crate::outcome::Recorded::ExpectedHang);
    }
    out
}

#[cfg(feature = "tokio")]
fn run<F: std::future::Future>(seed: [u8; 8], fut: F) -> Option<F::Output> {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().start_paused(true);
    #[cfg(tokio_unstable)]
    builder.rng_seed(tokio::runtime::RngSeed::from_bytes(&seed));
    #[cfg(not(tokio_unstable))]
    let _ = seed;
    let runtime = builder.build().expect("kfuzz: cannot build the tokio runtime");
    // The future is put on the heap here, in this crate's own code, and polled where it
    // lies: Tokio moves a future it is given by value (in code the concolic build does not
    // see), and a move there would leave the arguments the future captured without the
    // symbolic values they came with. It is dropped inside the runtime, as it was when it
    // was moved in.
    let mut fut = Box::pin(fut);
    runtime.block_on(async move {
        let out = tokio::time::timeout(HANG_AFTER, fut.as_mut()).await.ok();
        drop(fut);
        out
    })
}

/// Stand-ins for when kfuzz is built without its `tokio` feature, so that a crate with
/// async harnesses still compiles; running one says what to turn on. `cargo kfuzz init`
/// turns the feature on in the fuzz crate.
#[cfg(not(feature = "tokio"))]
pub fn block_on<F: std::future::Future>(_seed: [u8; 8], _fut: F) -> F::Output {
    panic!("kfuzz: async harnesses need kfuzz's `tokio` feature (kfuzz = {{ features = [\"tokio\"] }}); `cargo kfuzz init` enables it in fuzz/")
}

#[cfg(not(feature = "tokio"))]
pub fn block_on_expecting_hang<F: std::future::Future>(_seed: [u8; 8], _fut: F) -> Option<F::Output> {
    panic!("kfuzz: async harnesses need kfuzz's `tokio` feature (kfuzz = {{ features = [\"tokio\"] }}); `cargo kfuzz init` enables it in fuzz/")
}
