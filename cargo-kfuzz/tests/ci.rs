//! `cargo kfuzz ci` for real, on a fixture git repository: a base commit with its corpus
//! and snapshots recorded by `explore --record`, then three pull requests made from it:
//! a refactor (passes), a behaviour change (fails, names the input; `--accept` takes it),
//! a new branch that no input reaches (a warning; a finding with `--strict`), and a new
//! `HashMap` (a finding once `kfuzz.toml` denies nondeterminism; `lint` says the same).
//! Needs a
//! nightly with `rustc-dev`, `z3` and `git`, and skips itself without them. The fixture
//! lives under the workspace's `target/`, so later runs reuse its builds.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const BASE: &str = r#"pub fn classify(a: u16, b: u16) -> u32 {
    let mut score = 0u32;
    if a.wrapping_mul(7) == 0x1234 {
        score += 1;
        if b > a {
            score += 2;
        }
    }
    if b & 0xff == 0x41 {
        score += 10;
    }
    score
}

pub fn scale(x: u8) -> u16 {
    u16::from(x) * 3
}
"#;

/// The same results, written differently.
const REFACTOR: &str = r#"pub fn classify(a: u16, b: u16) -> u32 {
    let hit = a.wrapping_mul(7) == 0x1234;
    let mut score = if hit { 1 } else { 0 };
    if hit && b > a {
        score += 2;
    }
    if b & 0xff == 0x41 {
        score += 10;
    }
    score
}

pub fn scale(x: u8) -> u16 {
    u16::from(x) * 3
}
"#;

/// One result differs: 11 instead of 10.
const BEHAVIOUR: &str = r#"pub fn classify(a: u16, b: u16) -> u32 {
    let mut score = 0u32;
    if a.wrapping_mul(7) == 0x1234 {
        score += 1;
        if b > a {
            score += 2;
        }
    }
    if b & 0xff == 0x41 {
        score += 11;
    }
    score
}

pub fn scale(x: u8) -> u16 {
    u16::from(x) * 3
}
"#;

/// A new branch behind a CRC32 of the arguments, computed with a branch per bit: no
/// search in a few seconds takes it (line 19).
const UNREACHED: &str = r#"pub fn classify(a: u16, b: u16) -> u32 {
    let mut score = 0u32;
    if a.wrapping_mul(7) == 0x1234 {
        score += 1;
        if b > a {
            score += 2;
        }
    }
    if b & 0xff == 0x41 {
        score += 10;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for byte in [a as u8, (a >> 8) as u8, b as u8, (b >> 8) as u8] {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    if !crc == 0xDEAD_BEEF {
        score += 1000;
    }
    score
}

pub fn scale(x: u8) -> u16 {
    u16::from(x) * 3
}
"#;

/// `scale` gives the same results, through a `HashMap` (line 15).
const BLIND: &str = r#"pub fn classify(a: u16, b: u16) -> u32 {
    let mut score = 0u32;
    if a.wrapping_mul(7) == 0x1234 {
        score += 1;
        if b > a {
            score += 2;
        }
    }
    if b & 0xff == 0x41 {
        score += 10;
    }
    score
}

pub fn scale(x: u8) -> u16 { let mut m = std::collections::HashMap::new();
    m.insert(x, 3u16);
    u16::from(x) * m[&x]
}
"#;

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// What ci needs: a nightly with rustc's own libraries, z3, and git.
fn can_run() -> bool {
    let sysroot = Command::new("rustc").args(["+nightly", "--print", "sysroot"]).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let rustc_dev = sysroot.is_some_and(|s| {
        fs::read_dir(Path::new(&s).join("lib/rustlib")).map(|rd| rd.flatten().any(|e| fs::read_dir(e.path().join("lib")).map(|l| l.flatten().any(|f| f.file_name().to_string_lossy().starts_with("librustc_middle"))).unwrap_or(false))).unwrap_or(false)
    });
    let z3 = Command::new("z3").arg("-version").output().is_ok_and(|o| o.status.success());
    let git = Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success());
    if !(rustc_dev && z3 && git) {
        eprintln!("skipping: ci needs a nightly with rustc-dev ({rustc_dev}), z3 ({z3}) and git ({git})");
    }
    rustc_dev && z3 && git
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(root).args(["-c", "user.name=kfuzz test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", text(&out));
}

/// A fresh repository (the builds under fuzz/target/ are kept).
fn fixture() -> PathBuf {
    let root = workspace().join("target").join("ci-fixture");
    for d in [".git", "fuzz/corpus", "fuzz/snapshots", "fuzz/artifacts", ".kfuzz", ".github"] {
        let _ = fs::remove_dir_all(root.join(d));
    }
    let _ = fs::remove_file(root.join("kfuzz.toml"));
    fs::create_dir_all(root.join("src")).unwrap();
    let manifest = format!(
        "[package]\nname = \"ci-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nkfuzz = {{ path = \"{}\" }}\n\n[workspace]\n",
        workspace().join("kfuzz").display()
    );
    fs::write(root.join("Cargo.toml"), manifest).unwrap();
    fs::write(root.join(".gitignore"), "/target/\n/fuzz/target/\n/fuzz/artifacts/\n/.kfuzz/\nCargo.lock\n").unwrap();
    fs::write(root.join("src/lib.rs"), BASE).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    root
}

fn kfuzz(root: &Path, args: &[&str], github: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"));
    cmd.args(args).arg("--root").arg(root).env_remove("CARGO").env_remove("GITHUB_ACTIONS");
    if github {
        cmd.env("GITHUB_ACTIONS", "true");
    }
    cmd.output().expect("run cargo-kfuzz")
}

/// A pull request: a branch from `base` whose only change is `lib`.
fn pull_request(root: &Path, name: &str, lib: &str) {
    git(root, &["checkout", "-q", "-f", "-b", name, "base"]);
    fs::write(root.join("src/lib.rs"), lib).unwrap();
    git(root, &["commit", "-q", "-am", name]);
}

#[test]
fn ci_passes_a_refactor_fails_a_behaviour_change_and_reports_an_unreached_branch() {
    if !can_run() {
        return;
    }
    let root = fixture();

    // the base: harnesses, a corpus and its snapshots, committed
    let init = kfuzz(&root, &["init", "--ci"], false);
    assert!(init.status.success(), "{}", text(&init));
    let workflow = fs::read_to_string(root.join(".github/workflows/kfuzz.yml")).expect("init --ci writes the workflow");
    assert!(workflow.contains("cargo kfuzz ci --base") && workflow.contains("working-directory: ."), "{workflow}");
    let rec = kfuzz(&root, &["explore", "--time", "60", "--record"], false);
    assert_eq!(rec.status.code(), Some(0), "{}", text(&rec));
    let snap = fs::read_to_string(root.join("fuzz/snapshots/auto_classify.tsv")).expect("a snapshot per harness");
    assert!(snap.lines().any(|l| l.ends_with("\tok\t10") || l.ends_with("\tok\t13")), "the corpus reaches `score += 10`:\n{snap}");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "base"]);
    git(&root, &["tag", "base"]);

    // 1. a refactor: classify changed, nothing behaves differently
    pull_request(&root, "refactor", REFACTOR);
    let out = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], false);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("1 function(s) of ci_fixture changed: classify"), "{t}");
    assert!(t.contains(": 0 behaviour change(s)"), "{t}");
    assert!(t.contains("explore: 1 harness(es) reach the changed functions, 30s each: auto_classify"), "only classify's harness: {t}");
    assert!(t.contains("ci: PASS"), "{t}");

    // 2. a behaviour change: the input that gave 10 (or 13) now gives 11 (or 14)
    pull_request(&root, "behaviour", BEHAVIOUR);
    let out = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], true);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("now `ok 11`") || t.contains("now `ok 14`"), "{t}");
    assert!(t.contains("::error title=auto_classify%3A behaviour change::input "), "a GitHub annotation: {t}");
    assert!(t.contains("ci: FAIL: 1 behaviour change(s)"), "{t}");
    let report: Value = serde_json::from_str(&fs::read_to_string(root.join(".kfuzz/ci/report.json")).unwrap()).unwrap();
    assert_eq!(report["result"], "FAIL");
    // reviewed and accepted: the snapshot is rewritten, and the next run passes
    let accepted = kfuzz(&root, &["ci", "--base", "base", "--time", "30", "--accept"], false);
    assert_eq!(accepted.status.code(), Some(0), "{}", text(&accepted));
    let again = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], false);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again));

    // 3. a branch no run takes: reported with its reason, a finding only with --strict
    pull_request(&root, "unreached", UNREACHED);
    let out = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], true);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("::warning file=src/lib.rs,line=19,"), "an annotation on the new branch: {t}");
    let report: Value = serde_json::from_str(&fs::read_to_string(root.join(".kfuzz/ci/report.json")).unwrap()).unwrap();
    let open: Vec<&str> = report["closure"]["by_function"].as_array().unwrap().iter().flat_map(|f| f["open"].as_array().unwrap()).filter_map(|o| o["at"].as_str()).collect();
    assert!(open.iter().any(|a| a.starts_with("src/lib.rs:19:")), "{open:?}\n{t}");
    let strict = kfuzz(&root, &["ci", "--base", "base", "--time", "30", "--strict"], false);
    let ts = text(&strict);
    assert_eq!(strict.status.code(), Some(2), "{ts}");
    assert!(ts.contains("ci: FAIL"), "{ts}");

    // 4. a blind spot in a changed function: listed, and a finding once it is denied
    pull_request(&root, "blind", BLIND);
    let out = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], true);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "not denied: {t}");
    assert!(t.contains("::warning file=src/lib.rs,line=15,") && t.contains("title=kfuzz%3A nondeterministic::scale"), "{t}");
    fs::write(root.join("kfuzz.toml"), "deny = [\"nondeterministic\"]\n").unwrap();
    let out = kfuzz(&root, &["ci", "--base", "base", "--time", "30"], true);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("::error file=src/lib.rs,line=15,") && t.contains("title=kfuzz%3A denied nondeterministic::scale"), "{t}");
    assert!(t.contains("1 denied blind spot(s)"), "{t}");
    let report: Value = serde_json::from_str(&fs::read_to_string(root.join(".kfuzz/ci/report.json")).unwrap()).unwrap();
    assert!(report["blind_spots"].as_array().unwrap().iter().any(|s| s["category"] == "nondeterministic" && s["denied"] == true && s["function"] == "scale"), "{t}");
    let lint = kfuzz(&root, &["lint"], false);
    let t = text(&lint);
    assert_eq!(lint.status.code(), Some(2), "{t}");
    assert!(t.contains("denied src/lib.rs:15:") && t.contains("nondeterministic in scale"), "{t}");
    fs::write(root.join("kfuzz.toml"), "deny = [\"nondeterministic\"]\nallow = [\"scale\"]\n").unwrap();
    let lint = kfuzz(&root, &["lint"], false);
    assert_eq!(lint.status.code(), Some(0), "{}", text(&lint));
    fs::write(root.join("kfuzz.toml"), "deny = [\"hashmap\"]\n").unwrap();
    let lint = kfuzz(&root, &["lint"], false);
    assert!(lint.status.code() == Some(1) && text(&lint).contains("no category `hashmap`"), "{}", text(&lint));
    fs::remove_file(root.join("kfuzz.toml")).unwrap();
}
