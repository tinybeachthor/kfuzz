//! What a run of a harness did, for the snapshots `cargo kfuzz ci` compares against: the
//! target's return value as `Debug` prints it, the message of a panic (without its file
//! and line), or that its future never completed.
//!
//! A generated target hands its result to [`Out`] (see `kfuzz_output`), which formats it
//! only while outcomes are being recorded, so fuzzing pays one thread-local check. The
//! binary records them when it runs as `<target> -outcomes=FILE INPUT...` (see
//! [`outcomes_or`]): each input once, in this process, one line per input in `FILE`:
//! `<index> TAB <kind> TAB <text>`, written as soon as the input is done, so that the
//! caller knows which input a process that died was running.

use std::cell::{Cell, RefCell};
use std::fs::OpenOptions;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

thread_local! {
    static RECORDING: Cell<bool> = const { Cell::new(false) };
    static RECORDED: RefCell<Option<Recorded>> = const { RefCell::new(None) };
}

/// What the target code reported about one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// It returned this (`Debug`), or `(no Debug)`.
    Value(String),
    /// It panicked, and the panic was expected (`expect_panic`): the message.
    ExpectedPanic(String),
    /// Its future never completed, and that was allowed (`expect_hang`).
    ExpectedHang,
}

/// Whether this run's outcome is being recorded.
pub fn recording() -> bool {
    RECORDING.with(Cell::get)
}

pub(crate) fn record(r: Recorded) {
    if recording() {
        RECORDED.with(|x| *x.borrow_mut() = Some(r));
    }
}

/// A target's result, on its way to the snapshot. Generated code calls
/// `(&Out(&result)).kfuzz_output()` with both traits in scope: the `Debug` one applies
/// when the type has `Debug`, the other one otherwise (method resolution tries the
/// receiver as it is before it adds a `&`).
pub struct Out<'a, T: ?Sized>(pub &'a T);

pub trait OutputDebug {
    fn kfuzz_output(&self);
}

impl<T: std::fmt::Debug + ?Sized> OutputDebug for Out<'_, T> {
    fn kfuzz_output(&self) {
        if recording() {
            record(Recorded::Value(format!("{:?}", self.0)));
        }
    }
}

pub trait OutputOpaque {
    fn kfuzz_output(&self);
}

impl<T: ?Sized> OutputOpaque for &Out<'_, T> {
    fn kfuzz_output(&self) {
        if recording() {
            record(Recorded::Value(NO_DEBUG.into()));
        }
    }
}

/// What a value without `Debug` is recorded as: that the function returned, and no more.
pub const NO_DEBUG: &str = "(no Debug)";

/// Exit status of a `-outcomes` run that stopped because an input ran too long (the line
/// for that input is written).
pub const EXIT_TIMEOUT: i32 = 70;

/// Text longer than this is cut, and a hash of the whole is appended (so a change past
/// the cut still shows).
pub const MAX_TEXT: usize = 256;

/// The entry point of a generated target: with `-outcomes=FILE`, records what each input
/// given does (see the module docs); otherwise runs `engine`, the fuzzer.
pub fn outcomes_or(harness: fn(&[u8]), engine: fn(fn(&[u8])) -> !) -> ! {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(out) = args.iter().find_map(|a| a.strip_prefix("-outcomes=")) else { engine(harness) };
    let timeout = args.iter().find_map(|a| a.strip_prefix("-timeout=")).and_then(|t| t.parse().ok()).unwrap_or(10);
    let files: Vec<&str> = args.iter().filter(|a| !a.starts_with('-')).map(String::as_str).collect();
    process::exit(replay(harness, &files, Path::new(out), Duration::from_secs(timeout)))
}

/// When the current input started (ms since the epoch; 0: none is running), and its index.
static STARTED: AtomicU64 = AtomicU64::new(0);
static CURRENT: AtomicUsize = AtomicUsize::new(0);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn replay(harness: fn(&[u8]), files: &[&str], out: &Path, timeout: Duration) -> i32 {
    let open = || OpenOptions::new().create(true).append(true).open(out);
    let mut sink = match open() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("kfuzz: cannot write {}: {e}", out.display());
            return 1;
        }
    };
    // the message is in the payload; nothing to print
    std::panic::set_hook(Box::new(|_| {}));
    RECORDING.with(|r| r.set(true));
    let limit = timeout.as_millis() as u64;
    let out_path = out.to_path_buf();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(20));
        let started = STARTED.load(Ordering::SeqCst);
        if started != 0 && now_ms().saturating_sub(started) > limit {
            let i = CURRENT.load(Ordering::SeqCst);
            if let Ok(mut f) = OpenOptions::new().append(true).open(&out_path) {
                let _ = writeln!(f, "{i}\ttimeout\t");
            }
            process::exit(EXIT_TIMEOUT);
        }
    });
    for (i, file) in files.iter().enumerate() {
        let (kind, text) = match std::fs::read(file) {
            Ok(bytes) => run_one(harness, &bytes, i),
            Err(e) => ("error", format!("cannot read {file}: {e}")),
        };
        if writeln!(sink, "{i}\t{kind}\t{}", escape(&cut(&text))).and_then(|()| sink.flush()).is_err() {
            eprintln!("kfuzz: cannot write {}", out.display());
            return 1;
        }
    }
    0
}

fn run_one(harness: fn(&[u8]), bytes: &[u8], i: usize) -> (&'static str, String) {
    RECORDED.with(|r| *r.borrow_mut() = None);
    CURRENT.store(i, Ordering::SeqCst);
    STARTED.store(now_ms().max(1), Ordering::SeqCst);
    let r = catch_unwind(AssertUnwindSafe(|| harness(bytes)));
    STARTED.store(0, Ordering::SeqCst);
    match r {
        Ok(()) => match RECORDED.with(|r| r.borrow_mut().take()) {
            Some(Recorded::Value(v)) => ("ok", v),
            Some(Recorded::ExpectedPanic(m)) => ("expected-panic", m),
            Some(Recorded::ExpectedHang) => ("expected-hang", String::new()),
            // returned before calling the target: its precondition said no
            None => ("skipped", String::new()),
        },
        Err(payload) => {
            let m = message(&*payload);
            if m.starts_with("kfuzz: never completes") {
                ("never-completes", String::new())
            } else {
                ("panic", m)
            }
        }
    }
}

/// A panic's message (the payload of `panic!` is a `String` or a `&str`).
pub(crate) fn message(payload: &(dyn std::any::Any + Send)) -> String {
    payload.downcast_ref::<String>().cloned().or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "(a panic with a payload that is not text)".into())
}

/// `text`, or its first [`MAX_TEXT`] characters with the length and a hash of all of it.
pub fn cut(text: &str) -> String {
    if text.chars().count() <= MAX_TEXT {
        return text.to_string();
    }
    let head: String = text.chars().take(MAX_TEXT).collect();
    // FNV-1a: stable across builds and platforms, which `DefaultHasher` does not promise
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{head}… ({} bytes, fnv {hash:016x})", text.len())
}

/// Tabs, newlines and backslashes as `\t`, `\n`, `\\`: one outcome per line.
pub fn escape(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '\t' => s.push_str("\\t"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            c => s.push(c),
        }
    }
    s
}

#[cfg(test)]
// the `&` is what picks `OutputOpaque` for a type without `Debug`; with a concrete type
// clippy sees only that it is not needed for the `Debug` case
#[allow(clippy::needless_borrow)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_formatted_with_debug_when_it_has_it() {
        #[allow(dead_code)]
        struct Opaque(u8);
        RECORDING.with(|r| r.set(true));
        {
            (&Out(&Some(3u8))).kfuzz_output();
        }
        assert_eq!(RECORDED.with(|r| r.borrow_mut().take()), Some(Recorded::Value("Some(3)".into())));
        (&Out(&Opaque(1))).kfuzz_output();
        assert_eq!(RECORDED.with(|r| r.borrow_mut().take()), Some(Recorded::Value(NO_DEBUG.into())));
        RECORDING.with(|r| r.set(false));
        (&Out(&5u8)).kfuzz_output();
        assert_eq!(RECORDED.with(|r| r.borrow_mut().take()), None, "nothing is formatted while fuzzing");
    }

    #[test]
    fn long_text_is_cut_and_keeps_a_hash_of_the_rest() {
        assert_eq!(cut("short"), "short");
        let (a, b) = ("x".repeat(300), format!("{}y", "x".repeat(299)));
        assert!(cut(&a).starts_with(&"x".repeat(MAX_TEXT)) && cut(&a).contains("(300 bytes, fnv "));
        assert_ne!(cut(&a), cut(&b), "a change past the cut still shows");
        assert_eq!(escape("a\tb\nc\\"), "a\\tb\\nc\\\\");
    }

    #[test]
    fn each_kind_of_run_has_its_outcome() {
        fn returns(_: &[u8]) {
            (&Out(&7u32)).kfuzz_output();
        }
        fn panics(d: &[u8]) {
            let _ = d[10];
        }
        fn hangs(_: &[u8]) {
            panic!("kfuzz: never completes: still pending");
        }
        fn filtered(_: &[u8]) {}
        RECORDING.with(|r| r.set(true));
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(run_one(returns, b"", 0), ("ok", "7".to_string()));
        assert_eq!(run_one(panics, b"ab", 1), ("panic", "index out of bounds: the len is 2 but the index is 10".to_string()));
        assert_eq!(run_one(hangs, b"", 2), ("never-completes", String::new()));
        assert_eq!(run_one(filtered, b"", 3), ("skipped", String::new()));
        std::panic::set_hook(hook);
        RECORDING.with(|r| r.set(false));
    }
}
