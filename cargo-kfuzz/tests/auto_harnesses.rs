//! `cargo kfuzz init` on a real crate: which public functions become auto-harnesses, why
//! the others are skipped, what the generated targets look like, and how `fuzz` picks them.
//! The function list comes from the real nightly's rustdoc JSON, so these tests need a
//! nightly toolchain (the first one builds the fixture's dependencies, which takes a while).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn nightly_available() -> bool {
    Command::new("cargo").args(["+nightly", "--version"]).output().is_ok_and(|o| o.status.success())
}

fn scratch(test: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("kfuzz-auto-it-{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    root
}

fn kfuzz(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz")).args(args).arg("--root").arg(root).env_remove("CARGO").output().expect("run cargo-kfuzz")
}

const LIB: &str = r#"
pub mod proofs;

mod inner {
    pub fn hidden(x: u16) -> u16 {
        x
    }
}
pub use inner::hidden;

#[derive(kfuzz::Arbitrary)]
pub struct Header {
    pub magic: u32,
}
pub struct Opaque;

#[kfuzz::contract(requires(true))]
pub fn add(a: u8, b: u8) -> u8 {
    a.wrapping_add(b)
}

pub fn parse(h: Header, data: Vec<u8>, s: &str, w: &mut [u8]) -> usize {
    h.magic as usize + data.len() + s.len() + w.len()
}

/// Returns the first byte.
///
/// # Panics
///
/// When `v` is empty.
pub fn head(v: &[u8]) -> u8 {
    v[0]
}

pub fn listed_panics(x: u8) -> u8 {
    x
}
pub fn skipped_by_config(x: u8) -> u8 {
    x
}

#[kfuzz::contract(requires(n > 10))]
pub fn contracted(n: u32) -> u32 {
    n - 10
}

pub fn generic<T>(_t: T) {}
pub unsafe fn raw(_p: *const u8) {}
pub async fn later() {}
pub fn takes_opaque(_o: Opaque) {}

pub struct Counter(u32);
impl Counter {
    pub fn new(n: u32) -> Counter {
        Counter(n)
    }
    pub fn bump(&mut self) {
        self.0 += 1;
    }
}

pub mod nested {
    pub fn deep(x: i32) -> i32 {
        x / (x - 5)
    }
}
"#;

fn fixture(test: &str) -> PathBuf {
    let root = scratch(test);
    let kfuzz_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kfuzz");
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"auto-it\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nkfuzz = {{ path = {:?} }}\n", kfuzz_path.display().to_string()),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), LIB).unwrap();
    fs::write(root.join("src/proofs.rs"), "#[kfuzz::harness(crate::add)]\nfn check_add(a: u8, b: u8) {}\n").unwrap();
    fs::write(root.join("kfuzz.toml"), "skip = [\"skipped_by_config\"]\nexpect_panic = [\"crate::listed_panics\"]\n").unwrap();
    root
}

fn names(root: &Path) -> BTreeSet<String> {
    fs::read_to_string(root.join("fuzz/auto-harnesses.tsv"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').next().unwrap().to_string())
        .collect()
}

#[test]
fn init_makes_a_target_for_every_function_it_can_feed_and_says_why_not_for_the_rest() {
    if !nightly_available() {
        eprintln!("skipped: no nightly toolchain with rustdoc");
        return;
    }
    let root = fixture("init");
    let out = kfuzz(&root, &["init"]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(0), "{said}");

    let want: BTreeSet<String> =
        ["auto_Counter__new", "auto_contracted", "auto_head", "auto_hidden", "auto_listed_panics", "auto_nested__deep", "auto_parse"].map(String::from).into();
    assert_eq!(names(&root), want, "{said}");
    for n in &want {
        assert!(root.join("fuzz/fuzz_targets").join(format!("{n}.rs")).is_file(), "{n}");
        assert!(root.join("fuzz/corpus").join(n).is_dir(), "{n}");
    }
    // the hand-written harness is a target too, and is not auto-harnessed itself
    assert!(root.join("fuzz/fuzz_targets/check_add.rs").is_file());
    assert!(!root.join("fuzz/fuzz_targets/auto_proofs__check_add.rs").exists() && !root.join("fuzz/fuzz_targets/auto_add.rs").exists(), "{said}");

    // skip reasons
    for want in [
        "skip   add: has a hand-written #[kfuzz::harness]",
        "skip   skipped_by_config: skipped by kfuzz.toml",
        "skip   generic: generic",
        "skip   raw: unsafe",
        "skip   later: async",
        "skip   Counter::bump: takes `self`",
        "skip   takes_opaque: parameter `_o`: `Opaque` does not implement `kfuzz::Arbitrary`",
    ] {
        assert!(said.contains(want), "missing `{want}` in\n{said}");
    }
    assert!(!said.contains("skip   hidden") && !said.contains("__kfuzz"), "{said}");
    assert!(!said.contains("check_add:"), "the generated harness function is not reported as skipped:\n{said}");
    assert!(said.contains("1 hand-written, 7 auto (7 public function(s) skipped)"), "{said}");

    // expected panics: the `# Panics` section, and kfuzz.toml
    let tsv = fs::read_to_string(root.join("fuzz/auto-harnesses.tsv")).unwrap();
    assert!(tsv.contains("auto_head\thead\t1") && tsv.contains("auto_listed_panics\tlisted_panics\t1"), "{tsv}");
    assert!(tsv.contains("auto_parse\tparse\t0") && tsv.contains("auto_hidden\thidden\t0"), "{tsv}");

    // the generated sources
    let src = |n: &str| fs::read_to_string(root.join("fuzz/fuzz_targets").join(format!("{n}.rs"))).unwrap();
    let parse = src("auto_parse");
    for want in [
        "let a0 = input.any();",
        "let a1 = input.any();",
        "let a2: String = input.any();",
        "let mut a3: Vec<_> = input.any();",
        "auto_it::parse(a0, a1, &a2, &mut a3)",
    ] {
        assert!(parse.contains(want), "missing `{want}` in\n{parse}");
    }
    assert!(src("auto_head").contains("kfuzz::rt::expecting_panic("));
    assert!(!parse.contains("expecting_panic"));
    let contracted = src("auto_contracted");
    assert!(contracted.contains("auto_it::__kfuzz_pre_contracted(p0)"), "{contracted}");
    assert!(src("auto_Counter__new").contains("auto_it::Counter::new(a0)"));
    assert!(src("auto_hidden").contains("auto_it::hidden(a0)"), "a re-exported function is called by its public path");
    assert!(src("auto_nested__deep").contains("auto_it::nested::deep(a0)"));

    // the manifest builds all of them
    let manifest = fs::read_to_string(root.join("fuzz/Cargo.toml")).unwrap();
    for n in want.iter().map(String::as_str).chain(["check_add"]) {
        assert!(manifest.contains(&format!("name = \"{n}\"")), "{n} in\n{manifest}");
    }

    // a hand-written target that happens to be called auto_* survives a re-init, a stale
    // generated one does not
    fs::write(root.join("fuzz/fuzz_targets/auto_mine.rs"), "// mine\n").unwrap();
    fs::write(root.join("fuzz/fuzz_targets/auto_gone.rs"), format!("{}\n", "// Generated by cargo-kfuzz (auto-harness) for auto_it::gone.")).unwrap();
    let again = kfuzz(&root, &["init", "--no-auto"]);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again));
    assert!(root.join("fuzz/fuzz_targets/auto_mine.rs").is_file());
    assert!(!root.join("fuzz/fuzz_targets/auto_gone.rs").exists() && !root.join("fuzz/fuzz_targets/auto_parse.rs").exists());
    assert!(!root.join("fuzz/auto-harnesses.tsv").exists());
    assert!(root.join("fuzz/fuzz_targets/check_add.rs").is_file());
    let manifest = fs::read_to_string(root.join("fuzz/Cargo.toml")).unwrap();
    assert!(manifest.contains("name = \"check_add\"") && !manifest.contains("auto_parse"), "{manifest}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fuzz_picks_auto_harnesses_by_name_or_by_function_path() {
    if !nightly_available() {
        eprintln!("skipped: no nightly toolchain with rustdoc");
        return;
    }
    let root = fixture("select");
    assert_eq!(kfuzz(&root, &["init"]).status.code(), Some(0));

    // a fake fuzzer that records what it was asked to run
    let fake = root.join("fake-fuzz.sh");
    fs::write(&fake, "#!/bin/sh\necho \"$*\" >> \"$KFUZZ_TEST_CALLS\"\necho 'Done 1 runs in 1 second(s)'\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let calls = root.join("calls");
    let run = |harness: &str| {
        let _ = fs::remove_file(&calls);
        let out = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"))
            .args(["fuzz", "--fuzz-time", "1", "-j", "1", "--fuzz-cmd"])
            .arg(&fake)
            .args(["--harness", harness])
            .arg("--root")
            .arg(&root)
            .env("KFUZZ_TEST_CALLS", &calls)
            .output()
            .unwrap();
        (out.status.code(), text(&out), fs::read_to_string(&calls).unwrap_or_default())
    };

    for want in ["nested::deep", "auto_it::nested::deep", "crate::nested::deep", "auto_nested__deep"] {
        let (code, said, ran) = run(want);
        assert_eq!(code, Some(0), "{want}: {said}");
        assert!(ran.contains("run auto_nested__deep ") && ran.lines().count() == 1, "{want}: {ran}");
    }
    let (code, _, ran) = run("check_add");
    assert_eq!(code, Some(0));
    assert!(ran.contains("run check_add ") && ran.lines().count() == 1, "{ran}");

    let (code, said, _) = run("no::such");
    assert_eq!(code, Some(1));
    assert!(said.contains("no harness named `no::such`") && said.contains("auto_parse") && said.contains("check_add"), "{said}");

    // with no filter every target runs: the hand-written one and all seven auto ones
    let _ = fs::remove_file(&calls);
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"))
        .args(["fuzz", "--fuzz-time", "1", "-j", "1", "--fuzz-cmd"])
        .arg(&fake)
        .arg("--root")
        .arg(&root)
        .env("KFUZZ_TEST_CALLS", &calls)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let ran = fs::read_to_string(&calls).unwrap_or_else(|e| panic!("the fake fuzzer never ran ({e}):\n{}", text(&out)));
    assert_eq!(ran.lines().count(), 8, "{ran}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_bad_kfuzz_toml_is_an_error_before_anything_is_written() {
    let root = scratch("badtoml");
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"bad-toml\"\nversion = \"0.1.0\"\n").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
    fs::write(root.join("kfuzz.toml"), "skp = [\"f\"]\n").unwrap();
    let out = kfuzz(&root, &["init"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("unknown key `skp`"), "{}", text(&out));
    assert!(!root.join("fuzz").exists(), "nothing is generated from a config that does not parse");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_crate_without_a_library_says_to_use_no_auto() {
    if !nightly_available() {
        eprintln!("skipped: no nightly toolchain with rustdoc");
        return;
    }
    let root = scratch("nolib");
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"no-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    let out = kfuzz(&root, &["init"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("--no-auto"), "{}", text(&out));
    let _ = fs::remove_dir_all(&root);
}
