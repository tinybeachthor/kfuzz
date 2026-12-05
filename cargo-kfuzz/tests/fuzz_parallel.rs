//! `cargo kfuzz fuzz` against a fake fuzzer: a shell script standing in for
//! `cargo fuzz`, so timing, the concurrency cap, output handling and interrupts
//! can be checked deterministically and quickly. The real cargo-fuzz is exercised
//! by hand on the demo (see the README).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Plays the part of `cargo fuzz run <name> -- -max_total_time=<secs>`.
const FAKE: &str = r#"#!/bin/sh
name=$2
secs=${4#-max_total_time=}
echo "start $name" >> events
sleep "$secs" &
echo $$ > "pid-$name"
echo $! > "sleeppid-$name"
wait
echo "end $name" >> events
case $name in
  crashy)
    echo "thread '<unnamed>' panicked at src/lib.rs:1:1:"
    echo "boom"
    echo "ERROR: libFuzzer: deadly signal"
    echo "Failing input:"
    printf '\tfuzz/artifacts/crashy/crash-1\n'
    exit 77 ;;
  broken)
    echo "error: could not compile"
    exit 101 ;;
esac
echo "Done 100 runs in $secs second(s)"
"#;

struct Project {
    root: PathBuf,
}

impl Project {
    /// A crate root with one `#[kfuzz::harness]` per name in `names`, and the fake fuzzer.
    fn new(test: &str, names: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!("kfuzz-it-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let src: String = names.iter().map(|n| format!("#[kfuzz::harness(crate::f)]\nfn {n}() {{}}\n")).collect();
        fs::write(root.join("src/proofs.rs"), src).unwrap();
        fs::write(root.join("fake.sh"), FAKE).unwrap();
        Self { root }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"));
        c.arg("fuzz").arg("--root").arg(&self.root).args(["--fuzz-cmd", "sh fake.sh"]).args(args);
        c
    }

    fn run(&self, args: &[&str]) -> (Output, Duration) {
        let start = Instant::now();
        let out = self.command(args).output().expect("run cargo-kfuzz");
        (out, start.elapsed())
    }

    /// The most fuzzers that were ever running at the same time, from the fake's start/end log.
    fn max_concurrency(&self) -> usize {
        let events = fs::read_to_string(self.root.join("events")).unwrap_or_default();
        let (mut now, mut max) = (0usize, 0usize);
        for l in events.lines() {
            if l.starts_with("start ") {
                now += 1;
                max = max.max(now);
            } else if l.starts_with("end ") {
                now -= 1;
            }
        }
        max
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn alive(pid: i32) -> bool {
    Command::new("kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn read_pid(root: &Path, file: &str) -> Option<i32> {
    fs::read_to_string(root.join(file)).ok()?.trim().parse().ok()
}

const FOUR: [&str; 4] = ["alpha", "beta", "crashy", "broken"];

#[test]
fn runs_all_harnesses_at_once_and_is_much_faster_than_one_at_a_time() {
    let p = Project::new("speed", &FOUR);
    let (out, took) = p.run(&["--fuzz-time", "2", "--jobs", "4"]);
    let t = text(&out);
    assert!(took < Duration::from_secs(6), "4 x 2s in parallel took {took:?}\n{t}");
    assert_eq!(p.max_concurrency(), 4, "\n{t}");

    // the same work, one at a time, cannot beat the sum of the budgets
    let q = Project::new("speed-seq", &FOUR);
    let (_, took_seq) = q.run(&["--fuzz-time", "2", "--jobs", "1"]);
    assert!(took_seq >= Duration::from_secs(8), "sequential took {took_seq:?}");
    assert_eq!(q.max_concurrency(), 1);
}

#[test]
fn the_job_count_caps_how_many_run_at_once() {
    let p = Project::new("cap", &FOUR);
    let (out, took) = p.run(&["--fuzz-time", "1", "-j", "2"]);
    assert_eq!(p.max_concurrency(), 2, "\n{}", text(&out));
    // two rounds of 1s
    assert!(took >= Duration::from_secs(2), "{took:?}");
}

#[test]
fn each_harness_gets_a_summary_a_log_and_the_right_result() {
    let p = Project::new("summary", &FOUR);
    let (out, _) = p.run(&["--fuzz-time", "1", "--jobs", "4"]);
    let t = text(&out);

    assert!(t.contains("fuzzing 4 harness(es), 4 at a time, 1s each"), "{t}");
    assert!(t.contains("alpha: clean"), "{t}");
    assert!(t.contains("beta: clean"), "{t}");
    assert!(t.contains("Done 100 runs in 1 second(s)"), "{t}");
    assert!(t.contains("crashy: CRASH"), "{t}");
    assert!(t.contains("panicked at src/lib.rs:1:1:") && t.contains("boom"), "{t}");
    assert!(t.contains("failing input: fuzz/artifacts/crashy/crash-1"), "{t}");
    // a build failure is reported as such, not as a finding
    assert!(t.contains("broken: FAILED to run") && t.contains("error: could not compile"), "{t}");
    assert!(t.contains("crashes in: crashy  (inputs under"), "{t}");
    assert!(t.contains("could not run: broken"), "{t}");
    assert!(!t.contains("crashes in: crashy, broken"), "{t}");

    // the raw output went to per-harness logs, not the terminal
    let log = fs::read_to_string(p.root.join(".kfuzz/logs/fuzz-crashy.log")).unwrap();
    assert!(log.contains("ERROR: libFuzzer: deadly signal"), "{log}");
    assert!(!t.contains("ERROR: libFuzzer: deadly signal"), "raw fuzzer output leaked to the terminal:\n{t}");
    assert!(p.root.join(".kfuzz/logs/fuzz-alpha.log").is_file());
}

#[test]
fn a_clean_parallel_run_says_so() {
    let p = Project::new("clean", &["alpha", "beta"]);
    let (out, _) = p.run(&["--fuzz-time", "1", "--jobs", "2"]);
    let t = text(&out);
    assert!(t.contains("no crashes") && !t.contains("crashes in:"), "{t}");
    assert!(out.status.success());
}

#[test]
fn the_harness_filter_runs_just_that_harness() {
    let p = Project::new("filters", &["alpha", "beta", "c"]);
    let (out, _) = p.run(&["--fuzz-time", "1", "--jobs", "4"]);
    assert!(text(&out).contains("fuzzing 3 harness(es)"), "{}", text(&out));
    // a single harness never needs more than one worker; the module-qualified name works too
    for name in ["alpha", "proofs::alpha"] {
        let (out, _) = p.run(&["--fuzz-time", "1", "--harness", name]);
        let t = text(&out);
        assert!(t.contains("fuzz alpha for 1s") && !t.contains("beta"), "{t}");
    }
    let (out, _) = p.run(&["--fuzz-time", "1", "--harness", "nope"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("no harness named `nope`; found: alpha, beta, c"), "{}", text(&out));
}

#[test]
fn the_removed_kani_commands_and_options_say_so() {
    let p = Project::new("removed", &["alpha"]);
    for args in [["--timeout", "5"], ["--all", ""], ["--no-reach", ""], ["--kani-args", "x"], ["--assist-args", "x"]] {
        let args: Vec<&str> = args.iter().copied().filter(|a| !a.is_empty()).collect();
        let (out, _) = p.run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(text(&out).contains("belonged to the Kani pipeline"), "{args:?}: {}", text(&out));
    }
    for cmd in ["triage", "assist"] {
        let out = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz")).arg(cmd).arg("--root").arg(&p.root).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        assert!(text(&out).contains("was part of the Kani pipeline"), "{cmd}: {}", text(&out));
    }
}

#[test]
fn bad_job_counts_are_rejected() {
    let p = Project::new("badjobs", &["alpha"]);
    for bad in ["0", "many", "-1"] {
        let (out, _) = p.run(&["--jobs", bad]);
        assert!(!out.status.success(), "--jobs {bad} was accepted");
    }
    assert!(text(&p.run(&["--jobs", "0"]).0).contains("must be at least 1"));
}

#[test]
fn interrupting_stops_every_fuzzer_and_exits_with_an_error() {
    let p = Project::new("interrupt", &["alpha", "beta", "gamma"]);
    let child = p
        .command(&["--fuzz-time", "60", "--jobs", "3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cargo-kfuzz");

    // wait until all three fakes (and their sleeps) are really running
    let names = ["alpha", "beta", "gamma"];
    let up = Instant::now();
    while !names.iter().all(|n| read_pid(&p.root, &format!("pid-{n}")).is_some() && read_pid(&p.root, &format!("sleeppid-{n}")).is_some()) {
        assert!(up.elapsed() < Duration::from_secs(15), "fuzzers did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pids: Vec<i32> = names.iter().flat_map(|n| [read_pid(&p.root, &format!("pid-{n}")).unwrap(), read_pid(&p.root, &format!("sleeppid-{n}")).unwrap()]).collect();
    assert!(pids.iter().all(|&p| alive(p)), "fakes should be running before the interrupt");

    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("interrupted"), "{}", text(&out));

    // every fuzzer and its child is gone
    let gone = Instant::now();
    while pids.iter().any(|&p| alive(p)) {
        assert!(gone.elapsed() < Duration::from_secs(5), "fuzzer processes survived the interrupt: {:?}", pids.iter().filter(|&&p| alive(p)).collect::<Vec<_>>());
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- exit status ---------------------------------------------------------------
// 0 clean, 2 a crash was found, 1 anything else that went wrong. Checked in both
// modes: `-j 1` (live output) and parallel share one runner.

fn code(p: &Project, names_args: &[&str]) -> (Option<i32>, String) {
    let (out, _) = p.run(names_args);
    (out.status.code(), text(&out))
}

#[test]
fn exits_zero_when_every_harness_runs_clean() {
    for jobs in ["1", "2"] {
        let p = Project::new(&format!("exit-clean-{jobs}"), &["alpha", "beta"]);
        let (c, t) = code(&p, &["--fuzz-time", "1", "--jobs", jobs]);
        assert_eq!(c, Some(0), "-j {jobs}\n{t}");
        assert!(t.contains("no crashes"), "{t}");
    }
}

#[test]
fn exits_two_when_a_crash_is_found() {
    for jobs in ["1", "2"] {
        let p = Project::new(&format!("exit-crash-{jobs}"), &["alpha", "crashy"]);
        let (c, t) = code(&p, &["--fuzz-time", "1", "--jobs", jobs]);
        assert_eq!(c, Some(2), "-j {jobs}\n{t}");
        assert!(t.contains("crashes in: crashy"), "{t}");
    }
}

#[test]
fn a_fuzz_command_that_cannot_run_exits_one_and_is_not_called_a_crash() {
    // In both modes: `-j 1` used to count any non-zero exit as a crash.
    for jobs in ["1", "2"] {
        let p = Project::new(&format!("exit-broken-{jobs}"), &["alpha", "broken"]);
        let (c, t) = code(&p, &["--fuzz-time", "1", "--jobs", jobs]);
        assert_eq!(c, Some(1), "-j {jobs}\n{t}");
        assert!(t.contains("could not run: broken"), "{t}");
        assert!(!t.contains("crashes in:") && !t.contains("no crashes"), "{t}");
    }
}

#[test]
fn a_crash_wins_over_a_command_that_could_not_run() {
    for jobs in ["1", "4"] {
        let p = Project::new(&format!("exit-both-{jobs}"), &FOUR);
        let (c, t) = code(&p, &["--fuzz-time", "1", "--jobs", jobs]);
        assert_eq!(c, Some(2), "-j {jobs}\n{t}");
        assert!(t.contains("crashes in: crashy") && t.contains("could not run: broken"), "{t}");
    }
}

#[test]
fn errors_before_any_fuzzing_exit_one() {
    let p = Project::new("exit-error", &["alpha"]);
    fs::write(p.root.join("src/proofs.rs"), "pub fn f() {}\n").unwrap();
    let (c, t) = code(&p, &["--jobs", "2"]);
    assert_eq!(c, Some(1), "{t}");
    assert!(t.contains("no fuzz targets") && t.contains("#[kfuzz::harness]") && t.contains("cargo kfuzz init"), "{t}");
}

#[test]
fn one_at_a_time_still_shows_the_fuzzers_output_live_and_logs_it() {
    let p = Project::new("live", &["alpha"]);
    let (out, _) = p.run(&["--fuzz-time", "1", "--jobs", "1"]);
    let t = text(&out);
    assert!(t.contains("fuzz alpha for 1s"), "{t}");
    assert!(t.contains("Done 100 runs in 1 second(s)"), "the fuzzer's own output should reach the terminal: {t}");
    assert!(t.contains("result: clean") && t.contains("log: "), "{t}");
    let log = fs::read_to_string(p.root.join(".kfuzz/logs/fuzz-alpha.log")).unwrap();
    assert!(log.contains("Done 100 runs in 1 second(s)"), "{log}");
}

#[test]
fn interrupting_a_one_at_a_time_run_stops_the_fuzzer_and_skips_the_rest() {
    let p = Project::new("interrupt-seq", &["alpha", "beta"]);
    let child = p.command(&["--fuzz-time", "60", "--jobs", "1"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let up = Instant::now();
    while !(read_pid(&p.root, "pid-alpha").is_some() && read_pid(&p.root, "sleeppid-alpha").is_some()) {
        assert!(up.elapsed() < Duration::from_secs(15), "fuzzer did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pids = [read_pid(&p.root, "pid-alpha").unwrap(), read_pid(&p.root, "sleeppid-alpha").unwrap()];
    assert!(pids.iter().all(|&p| alive(p)));

    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("interrupted"), "{}", text(&out));
    assert!(read_pid(&p.root, "pid-beta").is_none(), "the next harness must not start after an interrupt");

    let gone = Instant::now();
    while pids.iter().any(|&p| alive(p)) {
        assert!(gone.elapsed() < Duration::from_secs(5), "the fuzzer survived the interrupt");
        std::thread::sleep(Duration::from_millis(50));
    }
}
