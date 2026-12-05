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

// ---- expected panics ----------------------------------------------------------

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe, PanicHookInfo};
use std::sync::Once;

thread_local! {
    static EXPECTING: Cell<bool> = const { Cell::new(false) };
}

/// Contract violations (see `check_pre`/`check_post`) are never "expected": a
/// function documented to panic on bad input still must keep its postcondition.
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
/// swallowed (the fuzzer's own panic hook never sees it). A contract violation
/// still counts as a failure and propagates.
pub fn expecting_panic(f: impl FnOnce()) {
    install_hook();
    EXPECTING.with(|e| e.set(true));
    let r = catch_unwind(AssertUnwindSafe(f));
    EXPECTING.with(|e| e.set(false));
    if let Err(payload) = r {
        if is_contract_violation(&*payload) {
            std::panic::resume_unwind(payload);
        }
    }
}
