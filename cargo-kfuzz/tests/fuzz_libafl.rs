//! `cargo kfuzz fuzz --engine libafl` against a fake `cargo` (placed first on PATH) that
//! "builds" scripts into `fuzz/target/kfuzz-libafl/<bin>`, which behave like the real
//! engine's binaries: `crashy` fails the way kfuzz-libafl does, `broken_build` makes the
//! build fail, anything else runs clean. Real LibAFL is exercised by hand on the demo
//! (see the README).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const FAKE_CARGO: &str = r#"#!/bin/sh
echo "$PWD :: $*" >> "$KFUZZ_TEST_ROOT/cargo-calls"
[ "$1" = "locate-project" ] && exit 1
case "$*" in *broken_build*) echo "error: could not compile broken_build"; exit 101;; esac
dir=$KFUZZ_TEST_ROOT/fuzz/target/kfuzz-libafl
mkdir -p "$dir"
while [ $# -gt 0 ]; do
  if [ "$1" = "--bin" ]; then
    name=$2
    cat > "$dir/$name" <<'BIN'
#!/bin/sh
echo "$PWD :: $*" >> "$KFUZZ_TEST_ROOT/bin-calls-$(basename "$0")"
case $(basename "$0") in
  crashy)
    echo "thread 'main' (1) panicked at src/lib.rs:1:1:"
    echo "boom"
    echo "==kfuzz-libafl== ERROR: the harness failed"
    echo "Test unit written to ${2#-artifact_prefix=}crash-abc"
    exit 77 ;;
  *)
    echo "Done 100 runs in 1 second(s)"
    exit 0 ;;
esac
BIN
    chmod +x "$dir/$name"
    shift
  fi
  shift
done
exit 0
"#;

struct Project {
    root: PathBuf,
}

impl Project {
    fn new(test: &str, rows: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!("kfuzz-libafl-it-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".kfuzz")).unwrap();
        fs::create_dir_all(root.join("fuzz")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        let triage: String = rows.iter().map(|(n, v)| format!("{n}\t{v}\t\n")).collect();
        fs::write(root.join(".kfuzz/triage.tsv"), triage).unwrap();
        let cargo = root.join("bin/cargo");
        fs::write(&cargo, FAKE_CARGO).unwrap();
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root }
    }

    fn fuzz(&self, args: &[&str]) -> Output {
        let path = format!("{}:{}", self.root.join("bin").display(), std::env::var("PATH").unwrap_or_default());
        Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"))
            .arg("fuzz")
            .arg("--root")
            .arg(&self.root)
            .args(["--engine", "libafl", "--no-reach", "--fuzz-time", "1"])
            .args(args)
            .env("PATH", path)
            .env("KFUZZ_TEST_ROOT", &self.root)
            .env_remove("CARGO")
            .output()
            .expect("run cargo-kfuzz")
    }

    fn read(&self, f: &str) -> String {
        fs::read_to_string(self.root.join(f)).unwrap_or_default()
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

#[test]
fn builds_every_target_at_once_with_the_instrumentation_profile() {
    let p = Project::new("build", &[("alpha", "inconclusive"), ("crashy", "counterexample"), ("proved_one", "proved")]);
    let out = p.fuzz(&[]);
    let calls = p.read("cargo-calls");
    let build: Vec<&str> = calls.lines().filter(|l| l.contains(" build ")).collect();
    assert_eq!(build.len(), 1, "one cargo build for all targets:\n{calls}\n{}", text(&out));
    let b = build[0];
    let physical = p.root.canonicalize().unwrap(); // $PWD is the resolved path (/private/var on macOS)
    // run from the fuzz crate, nightly, the profile, the flags that need nightly, libafl only
    let want = format!(
        "{} :: +nightly build --profile kfuzz-libafl -Zprofile-rustflags --no-default-features --features libafl --target-dir {}",
        physical.join("fuzz").display(),
        p.root.join("fuzz/target").display()
    );
    assert!(b.starts_with(&want), "{b}\nwant: {want}");
    // only the harnesses that are fuzzed: the proved one is skipped
    assert!(b.contains("--bin alpha") && b.contains("--bin crashy") && !b.contains("proved_one"), "{b}");
}

#[test]
fn runs_the_built_binary_like_libfuzzer_with_a_prefix_and_a_corpus() {
    let p = Project::new("run", &[("alpha", "inconclusive")]);
    let out = p.fuzz(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let call = p.read("bin-calls-alpha");
    let want_args = format!(
        "-max_total_time=1 -artifact_prefix={}/ {}",
        p.root.join("fuzz/artifacts/alpha").display(),
        p.root.join("fuzz/corpus/alpha").display()
    );
    assert!(call.trim_end().ends_with(&want_args), "{call}\nwant args: {want_args}");
    let physical = p.root.canonicalize().unwrap();
    assert!(call.starts_with(&format!("{} ::", physical.display())), "run from the crate root: {call}");
    assert!(p.root.join("fuzz/artifacts/alpha").is_dir(), "the artifact directory is created for the engine");
    assert!(text(&out).contains("result: clean"), "{}", text(&out));
}

#[test]
fn a_crash_is_reported_with_its_input_and_exits_with_status_2() {
    let p = Project::new("crash", &[("crashy", "counterexample"), ("alpha", "inconclusive")]);
    let out = p.fuzz(&["-j", "1"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("crashy"), "{t}");
    assert!(t.contains("CRASH"), "{t}");
    assert!(t.contains("crash-abc"), "the failing input path is shown: {t}");
    assert!(t.contains("crashes in: crashy"), "{t}");
}

#[test]
fn a_crash_in_parallel_mode_is_summarized_and_logged() {
    let p = Project::new("crash-par", &[("crashy", "counterexample"), ("alpha", "inconclusive")]);
    let out = p.fuzz(&["-j", "2"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("[") && t.contains("crashy: CRASH"), "{t}");
    assert!(t.contains("failing input: ") && t.contains("panicked at src/lib.rs:1:1"), "{t}");
    assert!(p.read(".kfuzz/logs/fuzz-crashy.log").contains("Test unit written to"));
    assert!(!t.contains("Test unit written to"), "raw engine output stays in the log in parallel mode: {t}");
}

#[test]
fn a_failed_build_stops_the_run_with_the_end_of_the_log() {
    let p = Project::new("buildfail", &[("broken_build", "inconclusive"), ("alpha", "inconclusive")]);
    let out = p.fuzz(&[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("building the libafl targets failed") && t.contains("could not compile broken_build"), "{t}");
    assert!(p.read(".kfuzz/logs/build-libafl.log").contains("could not compile broken_build"));
    assert!(!p.root.join("fuzz/target/kfuzz-libafl/alpha").exists(), "nothing was run");
}

#[test]
fn the_toolchain_of_fuzz_cmd_is_used_for_the_build() {
    let p = Project::new("toolchain", &[("alpha", "inconclusive")]);
    let out = p.fuzz(&["--fuzz-cmd", "cargo +nightly-2030-01-01 fuzz"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(p.read("cargo-calls").contains(":: +nightly-2030-01-01 build "), "{}", p.read("cargo-calls"));
}

#[test]
fn an_unknown_engine_is_rejected() {
    let p = Project::new("badengine", &[("alpha", "inconclusive")]);
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz")).args(["fuzz", "--engine", "afl"]).arg("--root").arg(&p.root).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("--engine") && text(&out).contains("libfuzzer"), "{}", text(&out));
}

#[test]
fn init_writes_a_crate_that_builds_for_both_engines() {
    let root = std::env::temp_dir().join(format!("kfuzz-libafl-init-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"my-crate\"\nversion = \"0.1.0\"\n\n[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n").unwrap();
    fs::write(root.join("src/proofs.rs"), "#[kfuzz::harness(crate::f)]\nfn check_f() {}\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz")).arg("init").arg("--root").arg(&root).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let toml = fs::read_to_string(root.join("fuzz/Cargo.toml")).unwrap();
    assert!(toml.starts_with("cargo-features = [\"profile-rustflags\"]"), "{toml}");
    assert!(toml.contains("kfuzz-libafl = { path = \"../../kfuzz-libafl\", optional = true }"), "{toml}");
    assert!(toml.contains("[profile.kfuzz-libafl.package.my-crate]") && toml.contains("[profile.kfuzz-libafl.package.my-crate-fuzz]"), "{toml}");
    let target = fs::read_to_string(root.join("fuzz/fuzz_targets/check_f.rs")).unwrap();
    assert!(target.contains("my_crate::proofs::check_f(&mut input);") && target.contains("kfuzz_libafl::main(run)"), "{target}");
    let _ = fs::remove_dir_all(&root);
}
