//! `kfuzz::rt::block_on`: a single-threaded Tokio runtime with paused time and a scheduler
//! seeded from the fuzz input. Needs the `tokio` feature (the crate's dev-dependencies turn
//! it on) and, for the seed tests, `--cfg tokio_unstable` (this workspace's
//! `.cargo/config.toml` sets it).

#![cfg(feature = "tokio")]

use std::any::Any;
use std::future::pending;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kfuzz::rt::{block_on, block_on_expecting_hang, expecting_panic, HANG_AFTER, SEEDED};

const SEED: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn message(payload: Box<dyn Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(p) => p.downcast_ref::<&str>().map(|s| (*s).to_string()).unwrap_or_default(),
    }
}

#[test]
fn virtual_time_makes_long_sleeps_free() {
    let started = Instant::now();
    let out = block_on(SEED, async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        tokio::time::sleep(Duration::from_secs(600)).await;
        7
    });
    assert_eq!(out, 7);
    assert!(started.elapsed() < Duration::from_secs(5), "20 virtual minutes took {:?}", started.elapsed());
}

#[test]
fn spawned_tasks_wake_in_virtual_time_order() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let seen = order.clone();
    block_on(SEED, async move {
        let tasks: Vec<_> = [3u64, 1, 2]
            .into_iter()
            .map(|secs| {
                let order = seen.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    order.lock().unwrap().push(secs);
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
    });
    assert_eq!(*order.lock().unwrap(), [1, 2, 3]);
}

#[test]
fn a_future_that_never_completes_is_a_finding_after_a_virtual_hour() {
    let started = Instant::now();
    let r = catch_unwind(|| block_on(SEED, pending::<()>()));
    let msg = message(r.expect_err("a pending future must not return"));
    assert!(msg.starts_with("kfuzz: never completes"), "{msg}");
    assert!(msg.contains(&format!("{HANG_AFTER:?}")), "{msg}");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn a_lost_wakeup_is_a_hang_too() {
    // the sender is alive but never sends: nothing will ever wake the receiver
    let (tx, rx) = tokio::sync::oneshot::channel::<u8>();
    let r = catch_unwind(AssertUnwindSafe(|| {
        block_on(SEED, async move {
            let _keep_alive = tx;
            rx.await
        })
    }));
    assert!(message(r.expect_err("must hang")).starts_with("kfuzz: never completes"));
}

#[test]
fn a_dropped_sender_is_not_a_hang() {
    let (tx, rx) = tokio::sync::oneshot::channel::<u8>();
    drop(tx);
    assert!(block_on(SEED, rx).is_err());
}

#[test]
fn a_hang_can_be_allowed() {
    assert_eq!(block_on_expecting_hang(SEED, pending::<u8>()), None);
    assert_eq!(block_on_expecting_hang(SEED, async { 3 }), Some(3));
}

#[test]
fn a_panic_in_the_future_reaches_the_caller_with_its_message() {
    let r = catch_unwind(|| block_on(SEED, async { panic!("oops, 42") }));
    assert_eq!(message(r.unwrap_err()), "oops, 42");
}

#[test]
fn expecting_panic_swallows_a_documented_panic_but_not_a_hang() {
    expecting_panic(|| block_on(SEED, async { panic!("documented") }));
    let r = catch_unwind(|| expecting_panic(|| block_on(SEED, pending::<()>())));
    assert!(message(r.expect_err("a hang is never expected")).starts_with("kfuzz: never completes"));
}

#[test]
fn the_seed_decides_which_ready_branch_select_takes() {
    if !SEEDED {
        eprintln!("skipped: kfuzz was built without --cfg tokio_unstable, so the scheduler cannot be seeded");
        return;
    }
    let pick = |seed: u8| {
        block_on([seed, 0, 0, 0, 0, 0, 0, 0], async {
            tokio::select! {
                _ = async {} => 0u8,
                _ = async {} => 1u8,
            }
        })
    };
    let first: Vec<u8> = (0..=u8::MAX).map(pick).collect();
    for round in 0..3 {
        assert_eq!((0..=u8::MAX).map(pick).collect::<Vec<_>>(), first, "round {round}: the same seed must replay the same choice");
    }
    assert!(first.contains(&0) && first.contains(&1), "256 seeds should take both branches: {first:?}");
}

#[test]
fn the_seed_decides_the_order_of_ready_tasks_too() {
    if !SEEDED {
        return;
    }
    // Two tasks that are ready at once; which `select!` arm a task takes depends on the seed.
    let run = |seed: u8| -> Vec<u8> {
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        block_on([seed, 9, 0, 0, 0, 0, 0, 0], async move {
            let mut tasks = Vec::new();
            for id in 0..3u8 {
                let log = seen.clone();
                tasks.push(tokio::spawn(async move {
                    let arm = tokio::select! {
                        _ = async {} => 10,
                        _ = async {} => 20,
                    };
                    log.lock().unwrap().push(id + arm);
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });
        let out = log.lock().unwrap().clone();
        out
    };
    let a: Vec<Vec<u8>> = (0..64).map(run).collect();
    assert_eq!(a, (0..64).map(run).collect::<Vec<_>>(), "replay");
    let distinct: std::collections::HashSet<_> = a.iter().collect();
    assert!(distinct.len() > 1, "64 seeds, one interleaving: {distinct:?}");
}
