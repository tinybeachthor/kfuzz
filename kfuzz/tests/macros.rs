//! Behavioural tests for `#[kfuzz::contract]` and `#[kfuzz::harness]`: the code the
//! macros generate for the non-Kani build, compiled and run. (The shape of the
//! expansion itself, including the `cfg(kani)` half that can't run here, is
//! unit-tested in kfuzz-macros.)
//!
//! `deny(warnings)` is deliberate: the macros must not make user code warn.
#![deny(warnings)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use kfuzz::Input;

/// Panic message of a closure, or `None` if it returned normally.
fn panic_message(f: impl FnOnce()) -> Option<String> {
    std::panic::set_hook(Box::new(|_| {})); // keep expected panics out of the test output
    let r = catch_unwind(AssertUnwindSafe(f));
    let _ = std::panic::take_hook();
    r.err().map(|e| e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default())
}

// The panic hook is process-wide, and `SEEN` is shared, so such tests take turns.
static HOOK: Mutex<()> = Mutex::new(());
fn lock() -> std::sync::MutexGuard<'static, ()> {
    HOOK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- contract: runtime checks -------------------------------------------------

#[kfuzz::contract(requires(divisor != 0), ensures(|r: &u32| *r <= dividend))]
fn div(dividend: u32, divisor: u32) -> u32 {
    dividend / divisor
}

#[test]
fn a_call_that_meets_the_contract_returns_normally() {
    assert_eq!(div(10, 3), 3);
}

#[test]
fn a_violated_precondition_panics_and_names_the_function_and_condition() {
    let _l = lock();
    let msg = panic_message(|| {
        div(10, 0);
    })
    .expect("must panic");
    assert!(msg.contains("precondition of `div`"), "{msg}");
    assert!(msg.contains("divisor != 0"), "{msg}");
    // it fired *before* the body ran: a division by zero would say something else
    assert!(!msg.contains("divide by zero"), "{msg}");
}

#[kfuzz::contract(ensures(|r: &u32| *r <= limit))]
fn broken_clamp(x: u32, limit: u32) -> u32 {
    let _ = limit;
    x // BUG: doesn't clamp
}

#[test]
fn a_violated_postcondition_panics_and_may_mention_copy_parameters() {
    let _l = lock();
    assert_eq!(broken_clamp(3, 5), 3);
    let msg = panic_message(|| {
        broken_clamp(9, 5);
    })
    .expect("must panic");
    assert!(msg.contains("postcondition of `broken_clamp`"), "{msg}");
    assert!(msg.contains("limit"), "{msg}");
}

#[test]
fn the_precondition_helper_is_a_plain_predicate() {
    assert!(__kfuzz_pre_div(10, 2));
    assert!(!__kfuzz_pre_div(10, 0));
    // no requires at all: always true
    assert!(__kfuzz_pre_broken_clamp(0, 0));
}

// ---- contract: function shapes the macro has to carry through -------------------

/// A doc comment and a visibility the macro must preserve.
#[kfuzz::contract(requires(n > 0))]
pub(crate) fn next(mut n: u32) -> u32 {
    n += 1; // `mut` parameter, forwarded by the wrapper
    n
}

#[test]
fn mut_parameters_and_visibility_work_and_do_not_warn() {
    assert_eq!(next(4), 5);
}

#[kfuzz::contract(requires(true))]
const fn double(a: u8) -> u8 {
    a.wrapping_mul(2)
}

#[test]
fn const_fn_contracts_compile_and_run_at_runtime() {
    assert_eq!(double(21), 42);
}

#[kfuzz::contract(requires(!p.is_null()), ensures(|r: &u8| *r == 7))]
unsafe fn read(p: *const u8) -> u8 {
    *p
}

#[test]
fn unsafe_fn_contracts_keep_their_unsafety() {
    let x = 7u8;
    assert_eq!(unsafe { read(&x) }, 7);
    assert!(!__kfuzz_pre_read(std::ptr::null()));
}

#[kfuzz::contract(requires(std::mem::size_of::<T>() > 0), ensures(|r: &T| *r == x))]
fn same<T: Copy + PartialEq>(x: T) -> T {
    x
}

#[test]
fn generic_functions_are_supported() {
    assert_eq!(same(3u8), 3);
    assert_eq!(same('a'), 'a');
}

#[kfuzz::contract(requires(a < 100), requires(b < 100), requires(a + b < 150))]
fn add(a: u32, b: u32) -> u32 {
    a + b
}

#[test]
fn several_requires_are_all_enforced() {
    let _l = lock();
    assert_eq!(add(10, 20), 30);
    for (a, b) in [(100, 1), (1, 100), (99, 99)] {
        let msg = panic_message(|| {
            add(a, b);
        })
        .unwrap_or_else(|| panic!("add({a}, {b}) should violate a precondition"));
        assert!(msg.contains("precondition of `add`"), "{msg}");
    }
}

// ---- harness: the fuzz entry point ---------------------------------------------

static SEEN: Mutex<Vec<(u32, u8, bool)>> = Mutex::new(Vec::new());

#[kfuzz::contract(requires(b != 0))]
fn record(a: u32, b: u8, c: bool) -> u8 {
    SEEN.lock().unwrap().push((a, b, c));
    b
}

mod proofs {
    #[kfuzz::harness(crate::record)]
    fn check_record(a: u32, b: u8, c: bool) {}

    #[kfuzz::harness(crate::div, unwind = 4)]
    fn check_div(a: u32, b: u32) {}

    #[kfuzz::harness(crate::broken_clamp)]
    fn check_broken_clamp(x: u32, limit: u32) {}
}

fn run(entry: fn(&mut Input<'_>), bytes: &[u8]) {
    entry(&mut Input::new(bytes));
}

#[test]
fn the_harness_decodes_inputs_in_parameter_order_little_endian() {
    let _l = lock(); // SEEN is shared: tests that read it take turns
    // Serialized exactly as Kani's playback lists the values: a (4 bytes LE), b, c.
    let seed = [[0x78, 0x56, 0x34, 0x12].as_slice(), &[9], &[1]].concat();
    let before = SEEN.lock().unwrap().len();
    run(proofs::check_record, &seed);
    let seen = SEEN.lock().unwrap();
    assert_eq!(seen[before..], [(0x1234_5678, 9, true)]);
}

#[test]
fn inputs_outside_the_precondition_are_discarded_not_reported() {
    let _l = lock(); // SEEN is shared: tests that read it take turns
    // b == 0 violates `requires(b != 0)`. The harness must drop the input silently
    // (Kani assumes the precondition away too) rather than reach the wrapper's check.
    let before = SEEN.lock().unwrap().len();
    run(proofs::check_record, &[1, 0, 0, 0, 0, 0]);
    run(proofs::check_record, &[]); // empty input decodes to all zeros: also filtered
    assert_eq!(SEEN.lock().unwrap().len(), before);
}

#[test]
fn short_inputs_are_zero_padded_and_still_run() {
    let _l = lock(); // SEEN is shared: tests that read it take turns
    let before = SEEN.lock().unwrap().len();
    run(proofs::check_record, &[5, 0, 0, 0, 3]); // c is missing: false
    assert_eq!(SEEN.lock().unwrap()[before..], [(5, 3, false)]);
}

#[test]
fn a_harness_never_trips_over_inputs_its_precondition_excludes() {
    let _l = lock();
    // `div` requires divisor != 0; the harness filters that out, so no input panics
    for bytes in [&[][..], &[1, 0, 0, 0], &[255; 8], &[10, 0, 0, 0, 0, 0, 0, 0]] {
        assert_eq!(panic_message(|| run(proofs::check_div, bytes)), None, "{bytes:?}");
    }
    assert_eq!(panic_message(|| run(proofs::check_div, &[10, 0, 0, 0, 2, 0, 0, 0])), None);
}

#[test]
fn a_harness_surfaces_postcondition_failures() {
    let _l = lock();
    // x = 9 > limit = 5: valid input, wrong result. This is the bug the fuzzer reports.
    let msg = panic_message(|| run(proofs::check_broken_clamp, &[9, 0, 0, 0, 5, 0, 0, 0])).expect("must panic");
    assert!(msg.contains("postcondition of `broken_clamp`"), "{msg}");
    // an input where the buggy function happens to be right is fine
    assert_eq!(panic_message(|| run(proofs::check_broken_clamp, &[3, 0, 0, 0, 5, 0, 0, 0])), None);
}
