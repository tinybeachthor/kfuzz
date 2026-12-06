//! The code `#[kfuzz::contract]` and `#[kfuzz::harness]` generate for `async fn`s,
//! compiled under `deny(warnings)` and run: the contract checks around an awaited body,
//! the precondition filter, the runtime's seed taken after the arguments, and a target
//! that never completes.

#![cfg(feature = "tokio")]
#![deny(warnings)]

use std::future::pending;
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use kfuzz::rt::{block_on, SEEDED};
use kfuzz::Input;

static CALLS: AtomicUsize = AtomicUsize::new(0);
/// Every test that runs `double` takes a turn: `CALLS` counts calls from all of them.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

#[kfuzz::contract(requires(n > 0), ensures(|r: &u32| *r >= 1))]
pub async fn double(n: u32) -> u32 {
    CALLS.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    n * 2 // overflows from 2^31, after the await
}

#[kfuzz::contract(ensures(|r: &u8| *r == 0))]
pub async fn wrong_post(x: u8) -> u8 {
    x
}

#[kfuzz::harness(crate::double)]
async fn check_double(n: u32) {}

#[kfuzz::harness(crate::wrong_post)]
async fn check_wrong_post(x: u8) {}

// a harness filters on its target's precondition helper, so the target needs a (here empty) contract
#[kfuzz::contract()]
pub async fn stuck(x: u8) {
    if x == 42 {
        pending::<()>().await;
    }
}

#[kfuzz::harness(crate::stuck)]
async fn check_stuck(x: u8) {}

static WINNER: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Which of two ready futures `select!` takes depends on the scheduler's seed.
#[kfuzz::contract()]
pub async fn race(_x: u8) {
    let w = tokio::select! {
        _ = async {} => 1u8,
        _ = async {} => 2u8,
    };
    WINNER.lock().unwrap().push(w);
}

#[kfuzz::harness(crate::race)]
async fn check_race(x: u8) {}

fn run(harness: fn(&mut Input<'_>), bytes: &[u8]) {
    harness(&mut Input::new(bytes));
}

fn panic_message(r: std::thread::Result<()>) -> String {
    let payload = r.expect_err("expected a panic");
    payload.downcast_ref::<String>().cloned().or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_default()
}

#[test]
fn the_entry_point_is_a_plain_function_that_runs_the_async_target() {
    let _t = turn();
    CALLS.store(0, Ordering::SeqCst);
    // n = 7, then 8 bytes of seed
    run(check_double, &[7, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    run(check_double, &[]); // short input: n = 0 is outside the precondition
    assert_eq!(CALLS.load(Ordering::SeqCst), 1, "inputs outside the precondition are discarded before the runtime starts");
}

#[test]
fn a_bug_after_an_await_is_a_panic_of_the_entry_point() {
    let _t = turn();
    let msg = panic_message(catch_unwind(|| run(check_double, &[0, 0, 0, 0x80])));
    assert!(msg.contains("overflow"), "{msg}");
}

#[test]
fn contracts_wrap_an_awaited_body() {
    let _t = turn();
    let msg = panic_message(catch_unwind(|| run(check_wrong_post, &[5])));
    assert!(msg.contains("postcondition of `wrong_post` violated"), "{msg}");
    run(check_wrong_post, &[0]);
    // a caller that breaks the precondition is reported, as for a sync function
    let msg = panic_message(catch_unwind(|| block_on([0; 8], async { double(0).await }).to_string()).map(|_| ()));
    assert!(msg.contains("precondition of `double` violated by a caller"), "{msg}");
    // and the predicate is usable without a runtime
    assert!(__kfuzz_pre_double(1) && !__kfuzz_pre_double(0));
}

#[test]
fn a_target_that_never_completes_is_reported_not_hung() {
    run(check_stuck, &[1]);
    let started = std::time::Instant::now();
    let msg = panic_message(catch_unwind(|| run(check_stuck, &[42])));
    assert!(msg.starts_with("kfuzz: never completes"), "{msg}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_seed_after_the_arguments_picks_the_interleaving() {
    if !SEEDED {
        return;
    }
    let outcome = |seed: u8| {
        WINNER.lock().unwrap().clear();
        run(check_race, &[0, seed, 0, 0, 0, 0, 0, 0, 0]); // x = 0, then the seed
        let w = WINNER.lock().unwrap().clone();
        w
    };
    let all: Vec<Vec<u8>> = (0..=u8::MAX).map(outcome).collect();
    assert_eq!(all, (0..=u8::MAX).map(outcome).collect::<Vec<_>>(), "the same bytes replay the same choice");
    assert!(all.contains(&vec![1]) && all.contains(&vec![2]), "256 seeds should take both branches");
}
