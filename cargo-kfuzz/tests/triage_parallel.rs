//! `cargo kfuzz triage` against a fake Kani: a `cargo` script placed first on PATH
//! that answers `cargo kani --harness <qualified> --exact ...` with canned output.
//! Harness names pick the behaviour: `proved_*`, `cex_*` (a counterexample with a
//! playback input), `slow_*` (prints unwinding progress and never finishes).
//! Real Kani is exercised by hand on the demo (see the README).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const FAKE_CARGO: &str = r#"#!/bin/sh
[ "$1" = "locate-project" ] && exit 1
full=$3
name=${full#proofs::}
echo "start $name" >> events
case $name in
  slow_*)
    echo "Checking harness $full..."
    echo "Unwinding loop _x.0 iteration 1 file src/lib.rs line 7 column 1 function f thread 0"
    sleep 300 &
    echo $$ > "pid-$name"
    echo $! > "sleeppid-$name"
    wait
    exit 0 ;;
esac
sleep "${FAKE_SECS:-0}" &
echo $$ > "pid-$name"
echo $! > "sleeppid-$name"
wait
echo "end $name" >> events
echo "Checking harness $full..."
case $name in
  cex_*)
    cat <<'OUT'
RESULTS:
Check 1: f.assertion.1
	 - Status: FAILURE
	 - Description: "postcondition"
	 - Location: src/lib.rs:12:5 in function f

SUMMARY:
 ** 1 of 1 failed

#[test]
fn kani_concrete_playback_x_1() {
    let concrete_vals: Vec<Vec<u8>> = vec![
        // 7
        vec![7],
    ];
    kani::concrete_playback_run(concrete_vals, x);
}
VERIFICATION:- FAILED
OUT
    exit 1 ;;
  *)
    cat <<'OUT'
RESULTS:
Check 1: f.assertion.1
	 - Status: SUCCESS
	 - Description: "ok"
	 - Location: src/lib.rs:3:1 in function f

SUMMARY:
 ** 0 of 1 failed

VERIFICATION:- SUCCESSFUL
OUT
    exit 0 ;;
esac
"#;

struct Project {
    root: PathBuf,
}

impl Project {
    fn new(test: &str, harnesses: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!("kfuzz-tri-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        let src: String = harnesses.iter().map(|n| format!("#[kfuzz::harness(crate::f)]\nfn {n}() {{}}\n")).collect();
        fs::write(root.join("src/proofs.rs"), src).unwrap();
        let cargo = root.join("bin/cargo");
        fs::write(&cargo, FAKE_CARGO).unwrap();
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root }
    }

    fn command(&self, secs: &str, args: &[&str]) -> Command {
        let path = format!("{}:{}", self.root.join("bin").display(), std::env::var("PATH").unwrap_or_default());
        let mut c = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"));
        c.arg("triage").arg("--root").arg(&self.root).args(args).env("PATH", path).env("FAKE_SECS", secs).env_remove("CARGO");
        c
    }

    fn run(&self, secs: &str, args: &[&str]) -> (Output, Duration) {
        let start = Instant::now();
        let out = self.command(secs, args).output().expect("run cargo-kfuzz");
        (out, start.elapsed())
    }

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

    fn table(&self) -> String {
        fs::read_to_string(self.root.join(".kfuzz/triage.tsv")).unwrap_or_default()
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

const FOUR: [&str; 4] = ["proved_a", "proved_b", "cex_c", "proved_d"];

#[test]
fn runs_harnesses_at_once_and_is_much_faster_than_one_at_a_time() {
    let p = Project::new("speed", &FOUR);
    let (out, took) = p.run("2", &["--timeout", "30", "--jobs", "4"]);
    assert!(took < Duration::from_secs(6), "4 x 2s in parallel took {took:?}\n{}", text(&out));
    assert_eq!(p.max_concurrency(), 4, "\n{}", text(&out));

    let q = Project::new("speed-seq", &FOUR);
    let (_, took_seq) = q.run("2", &["--timeout", "30", "--jobs", "1"]);
    assert!(took_seq >= Duration::from_secs(8), "sequential took {took_seq:?}");
    assert_eq!(q.max_concurrency(), 1);
}

#[test]
fn the_job_count_caps_how_many_run_at_once() {
    let p = Project::new("cap", &FOUR);
    let (out, took) = p.run("1", &["--timeout", "30", "-j", "2"]);
    assert_eq!(p.max_concurrency(), 2, "\n{}", text(&out));
    assert!(took >= Duration::from_secs(2), "{took:?}");
}

#[test]
fn by_default_only_half_the_cpus_run_kani_at_once() {
    let names: Vec<String> = (0..8).map(|i| format!("proved_{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let p = Project::new("default", &refs);
    let (out, _) = p.run("1", &["--timeout", "30"]);
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    assert_eq!(p.max_concurrency(), (cpus / 2).clamp(1, 8), "{cpus} cpus\n{}", text(&out));
}

#[test]
fn every_harness_gets_its_own_verdict_seed_and_targets() {
    let p = Project::new("results", &["proved_a", "cex_b", "slow_c"]);
    let (out, _) = p.run("0", &["--timeout", "2", "--jobs", "3"]);
    let t = text(&out);

    // rows come out in harness order, whichever finished first
    let table = p.table();
    let rows: Vec<Vec<&str>> = table.lines().map(|l| l.split('\t').collect()).collect();
    assert_eq!(rows[0][..2], ["proved_a", "proved"], "{table}");
    assert_eq!(rows[1][..2], ["cex_b", "counterexample"], "{table}");
    assert!(rows[1][2].contains("src/lib.rs:12"), "{table}");
    assert_eq!(rows[2][..2], ["slow_c", "inconclusive"], "{table}");
    assert_eq!(rows[2][2], "timeout: src/lib.rs:7", "{table}");

    // the counterexample's input became a corpus seed for that harness only
    let seeds: Vec<_> = fs::read_dir(p.root.join("fuzz/corpus/cex_b")).unwrap().flatten().collect();
    assert_eq!(seeds.len(), 1);
    assert_eq!(fs::read(seeds[0].path()).unwrap(), [7]);
    assert!(!p.root.join("fuzz/corpus/proved_a").exists() || fs::read_dir(p.root.join("fuzz/corpus/proved_a")).unwrap().next().is_none());

    // only the timed-out harness has targets
    assert_eq!(fs::read_to_string(p.root.join(".kfuzz/targets/slow_c.txt")).unwrap(), "src/lib.rs:7\n");
    assert!(!p.root.join(".kfuzz/targets/proved_a.txt").exists() && !p.root.join(".kfuzz/targets/cex_b.txt").exists());

    // per-harness logs, and the timed-out harness's process tree is gone
    for n in ["proved_a", "cex_b", "slow_c"] {
        assert!(p.root.join(format!(".kfuzz/logs/{n}.log")).is_file(), "{n}");
    }
    let sleeper = read_pid(&p.root, "sleeppid-slow_c").expect("slow harness started");
    let gone = Instant::now();
    while alive(sleeper) {
        assert!(gone.elapsed() < Duration::from_secs(5), "the timed-out harness's child survived");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(t.contains("[3/3]") && t.contains("slow_c: inconclusive"), "{t}");
}

#[test]
fn triaging_one_harness_keeps_the_others_verdicts() {
    let p = Project::new("keep", &["proved_a", "cex_b"]);
    fs::create_dir_all(p.root.join(".kfuzz")).unwrap();
    fs::write(p.root.join(".kfuzz/triage.tsv"), "proved_a\tproved\t\ncex_b\tcounterexample\told detail\n").unwrap();
    // targets left over from an earlier, inconclusive run of the same harness
    fs::create_dir_all(p.root.join(".kfuzz/targets")).unwrap();
    fs::write(p.root.join(".kfuzz/targets/cex_b.txt"), "src/lib.rs:99\n").unwrap();
    let (out, _) = p.run("0", &["--timeout", "30", "--harness", "cex_b"]);
    assert!(!p.root.join(".kfuzz/targets/cex_b.txt").exists(), "stale targets must not outlive a conclusive verdict");
    let table = p.table();
    assert!(table.starts_with("proved_a\tproved\t\n"), "{table}");
    assert!(table.contains("cex_b\tcounterexample\tsrc/lib.rs:12"), "the fresh row replaces the old one: {table}");
    assert!(text(&out).contains("earlier verdicts kept for: proved_a"), "{}", text(&out));
}

#[test]
fn interrupting_stops_kani_everywhere_but_keeps_what_had_finished() {
    let p = Project::new("interrupt", &["proved_a", "slow_b", "slow_c"]);
    let child = p.command("0", &["--timeout", "120", "--jobs", "3"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();

    // proved_a finishes at once; wait until it is recorded and both slow ones are running
    let up = Instant::now();
    while !(p.root.join(".kfuzz/logs/proved_a.log").is_file() && read_pid(&p.root, "sleeppid-slow_b").is_some() && read_pid(&p.root, "sleeppid-slow_c").is_some()) {
        assert!(up.elapsed() < Duration::from_secs(15), "did not get going");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pids: Vec<i32> = ["slow_b", "slow_c"].iter().flat_map(|n| [read_pid(&p.root, &format!("pid-{n}")).unwrap(), read_pid(&p.root, &format!("sleeppid-{n}")).unwrap()]).collect();
    assert!(pids.iter().all(|&p| alive(p)));

    Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("interrupted"), "{}", text(&out));
    assert!(text(&out).contains("1 of 3 harness(es) finished; their results were saved"), "{}", text(&out));

    // the finished harness's verdict survived the interrupt
    assert_eq!(p.table(), "proved_a\tproved\t\n");
    let gone = Instant::now();
    while pids.iter().any(|&p| alive(p)) {
        assert!(gone.elapsed() < Duration::from_secs(5), "Kani processes survived the interrupt");
        std::thread::sleep(Duration::from_millis(50));
    }
}
