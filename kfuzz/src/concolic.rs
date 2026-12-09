//! The entry point of a harness built for concolic execution.
//!
//! `<binary> INPUT [--trace FILE]` runs the harness once on the bytes of `INPUT`, with
//! `kfuzz-sym` recording, and writes the trace to `FILE` (default: `INPUT.trace`). The
//! exit status says what the run did: 0 returned, 77 panicked (the same status the
//! fuzzing engines use for a failing input), 1 could not run.

use std::path::PathBuf;
use std::process;

/// Exit status of a run that panicked.
pub const EXIT_PANIC: i32 = 77;

pub fn main(harness: fn(&[u8])) -> ! {
    let mut args = std::env::args().skip(1);
    let (mut input, mut trace) = (None, None);
    while let Some(a) = args.next() {
        if a == "--trace" {
            trace = args.next().map(PathBuf::from);
        } else {
            input = Some(PathBuf::from(a));
        }
    }
    let Some(input) = input else {
        eprintln!("usage: <binary> INPUT [--trace FILE]");
        process::exit(1);
    };
    let trace = trace.unwrap_or_else(|| input.with_extension("trace"));
    let bytes = match std::fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("kfuzz: cannot read {}: {e}", input.display());
            process::exit(1);
        }
    };
    kfuzz_sym::start();
    let outcome = std::panic::catch_unwind(|| harness(&bytes));
    let written = kfuzz_sym::write_trace(&trace);
    if let Err(e) = written {
        eprintln!("kfuzz: cannot write {}: {e}", trace.display());
        process::exit(1);
    }
    process::exit(if outcome.is_ok() { 0 } else { EXIT_PANIC })
}
