//! `kfuzz::rt::expecting_panic`: swallows ordinary panics, still reports contract
//! violations, and leaves the panic hook working for everything else.
//! The panic hook is process-wide, so the tests take turns.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static TURN: Mutex<()> = Mutex::new(());
/// How many panics reached the hook that was installed before `expecting_panic`'s.
static REPORTED: AtomicUsize = AtomicUsize::new(0);

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = TURN.lock().unwrap_or_else(|e| e.into_inner());
    // Stands in for the fuzzer's hook; `expecting_panic` must chain to it.
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|_| {
            REPORTED.fetch_add(1, Ordering::SeqCst);
        }));
    });
    g
}

#[kfuzz::contract(ensures(|r: &u32| *r < 10))]
fn bad_post(x: u32) -> u32 {
    x
}

#[test]
fn an_ordinary_panic_is_swallowed_and_never_reaches_the_hook() {
    let _g = setup();
    let before = REPORTED.load(Ordering::SeqCst);
    kfuzz::rt::expecting_panic(|| panic!("index out of bounds, as documented"));
    kfuzz::rt::expecting_panic(|| {
        let v: Vec<u8> = Vec::new();
        let _ = v[3];
    });
    assert_eq!(REPORTED.load(Ordering::SeqCst), before);
}

#[test]
fn a_call_that_does_not_panic_is_fine() {
    let _g = setup();
    let mut ran = false;
    kfuzz::rt::expecting_panic(|| ran = true);
    assert!(ran);
}

#[test]
fn a_contract_violation_still_fails_and_reaches_the_hook() {
    let _g = setup();
    let before = REPORTED.load(Ordering::SeqCst);
    let r = catch_unwind(AssertUnwindSafe(|| kfuzz::rt::expecting_panic(|| {
        let _ = bad_post(50);
    })));
    assert!(r.is_err(), "a postcondition violation must propagate");
    assert_eq!(REPORTED.load(Ordering::SeqCst), before + 1, "and be reported by the fuzzer's hook");
}

#[test]
fn panics_outside_the_wrapper_are_reported_again_afterwards() {
    let _g = setup();
    kfuzz::rt::expecting_panic(|| panic!("expected"));
    let before = REPORTED.load(Ordering::SeqCst);
    let r = catch_unwind(|| panic!("a real bug"));
    assert!(r.is_err());
    assert_eq!(REPORTED.load(Ordering::SeqCst), before + 1, "expectation must end with the call");
}
