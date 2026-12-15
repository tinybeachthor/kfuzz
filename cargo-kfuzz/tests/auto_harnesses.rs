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
pub fn takes_opaque(_o: Opaque) {}

pub async fn later() {}
pub fn boxed(x: u8) -> impl std::future::Future<Output = u8> {
    async move { x }
}
pub async fn serve(_x: u8) {
    std::future::pending::<()>().await
}
#[kfuzz::contract(requires(true))]
pub async fn slow(n: u8) -> u8 {
    n
}

pub struct Counter(u32);
impl Counter {
    pub fn new(n: u32) -> Counter {
        Counter(n)
    }
    pub fn bump(&mut self, by: u32) {
        self.0 += by;
    }
}

pub mod nested {
    pub fn deep(x: i32) -> i32 {
        x / (x - 5)
    }
}

// generic parameters, as parsers take their input
pub fn view(text: impl AsRef<str>, raw: &[u8]) -> usize {
    text.as_ref().len() + raw.len()
}
pub fn utf8<I: AsRef<[u8]> + ?Sized>(input: &I) -> Option<&str> {
    std::str::from_utf8(input.as_ref()).ok()
}
pub fn owned<S>(s: S) -> String
where
    S: Into<String>,
{
    s.into()
}
pub fn open(_path: impl AsRef<std::path::Path>) {}

// methods, on a type with a `new()` and on one with only `Default`
pub struct Parser;
impl Parser {
    pub fn new() -> Self {
        Parser
    }
    pub fn parse<I: AsRef<[u8]>>(&self, input: I) -> usize {
        input.as_ref().len()
    }
    pub async fn fetch(&self, key: impl AsRef<str>) -> usize {
        key.as_ref().len()
    }
    // nothing but `self`: left out, unless the scheduler's seed has something to vary
    pub fn version(&self) -> u8 {
        1
    }
    pub async fn flush(&self) {}
}
#[derive(Default)]
pub struct Tally(u32);
impl Tally {
    pub fn add(&mut self, n: u8) {
        self.0 += u32::from(n);
    }
    pub fn seen(&self, _from: u8) -> &u32 {
        &self.0
    }
    pub fn total(self, extra: u32) -> u32 {
        self.0.wrapping_add(extra)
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
    fs::write(
        root.join("src/proofs.rs"),
        "#[kfuzz::harness(crate::add)]\nfn check_add(a: u8, b: u8) {}\n\n#[kfuzz::harness(crate::slow)]\nasync fn check_slow(n: u8) {}\n",
    )
    .unwrap();
    fs::write(root.join("kfuzz.toml"), "skip = [\"skipped_by_config\"]\nexpect_panic = [\"crate::listed_panics\"]\nexpect_hang = [\"serve\"]\n").unwrap();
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

    let want: BTreeSet<String> = [
        "auto_Counter__new",
        "auto_Parser__fetch",
        "auto_Parser__flush",
        "auto_Parser__new",
        "auto_Parser__parse",
        "auto_Tally__add",
        "auto_Tally__seen",
        "auto_Tally__total",
        "auto_owned",
        "auto_utf8",
        "auto_view",
        "auto_boxed",
        "auto_contracted",
        "auto_head",
        "auto_hidden",
        "auto_later",
        "auto_listed_panics",
        "auto_nested__deep",
        "auto_parse",
        "auto_serve",
    ]
    .map(String::from)
    .into();
    assert_eq!(names(&root), want, "{said}");
    for n in &want {
        assert!(root.join("fuzz/fuzz_targets").join(format!("{n}.rs")).is_file(), "{n}");
        assert!(root.join("fuzz/corpus").join(n).is_dir(), "{n}");
    }
    // the hand-written harnesses are targets too, and are not auto-harnessed themselves
    for hand in ["check_add", "check_slow"] {
        assert!(root.join("fuzz/fuzz_targets").join(format!("{hand}.rs")).is_file(), "{hand}");
    }
    assert!(!root.join("fuzz/fuzz_targets/auto_proofs__check_add.rs").exists() && !root.join("fuzz/fuzz_targets/auto_add.rs").exists(), "{said}");
    assert!(!root.join("fuzz/fuzz_targets/auto_slow.rs").exists(), "slow has a hand-written async harness: {said}");
    assert!(said.contains("check_slow  (async)"), "{said}");

    // skip reasons
    for want in [
        "skip   add: has a hand-written #[kfuzz::harness]",
        "skip   skipped_by_config: skipped by kfuzz.toml",
        "skip   generic: parameter `_t`: generic parameter `T` has no bound kfuzz can decode",
        "skip   open: parameter `_path`: `impl Trait`: a file name, which kfuzz does not make up",
        "skip   raw: unsafe",
        "skip   slow: has a hand-written #[kfuzz::harness]",
        "skip   Counter::bump: takes `self`: `Counter` has no public `new()` without arguments that returns it, and does not implement `Default`",
        "skip   takes_opaque: parameter `_o`: `Opaque` does not implement `kfuzz::Arbitrary`",
        "skip   Parser::version: takes only `self`: nothing for the fuzzer to vary",
    ] {
        assert!(said.contains(want), "missing `{want}` in\n{said}");
    }
    assert!(!said.contains("skip   hidden") && !said.contains("__kfuzz"), "{said}");
    assert!(!said.contains("check_add:"), "the generated harness function is not reported as skipped:\n{said}");
    assert!(said.contains("2 hand-written, 20 auto (9 public function(s) skipped)"), "{said}");
    for async_note in ["auto   auto_it::later  (async)", "auto   auto_it::boxed  (async)", "auto   auto_it::serve  (async, may hang)", "auto   auto_it::Parser::flush  (async)"] {
        assert!(said.contains(async_note), "missing `{async_note}` in\n{said}");
    }
    assert!(!said.contains("skip   later") && !said.contains("skip   boxed"), "async functions are fuzzed now: {said}");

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

    // a generic parameter is given the type its bounds accept
    for (name, wants) in [
        ("auto_view", ["let a0: String = input.any();", "auto_it::view(a0, &a1)"]),
        ("auto_utf8", ["let a0: Vec<u8> = input.any();", "auto_it::utf8(&a0)"]),
        ("auto_owned", ["let a0: String = input.any();", "auto_it::owned(a0)"]),
        // and a method is called on a value of its type
        ("auto_Parser__parse", ["let mut recv = auto_it::Parser::new();", "auto_it::Parser::parse(&recv, a0)"]),
        ("auto_Tally__add", ["let mut recv = <auto_it::Tally as std::default::Default>::default();", "auto_it::Tally::add(&mut recv, a0)"]),
        ("auto_Tally__total", ["<auto_it::Tally as std::default::Default>::default();", "auto_it::Tally::total(recv, a0)"]),
        ("auto_Tally__seen", ["let a0 = input.any();", "auto_it::Tally::seen(&recv, a0)"]),
        ("auto_Parser__flush", ["let seed = input.bytes::<8>();", "auto_it::Parser::flush(&recv).await"]),
        ("auto_Parser__fetch", ["let a0: String = input.any();", "auto_it::Parser::fetch(&recv, a0).await"]),
    ] {
        let s = src(name);
        for want in wants {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
    }
    // the targets compile: the calls, the types named and the borrows of the receivers
    let check = Command::new("cargo")
        .args(["+nightly", "check", "-Zprofile-rustflags", "--bins", "--no-default-features", "--features", "concolic"])
        .current_dir(root.join("fuzz"))
        .env_remove("CARGO")
        .output()
        .unwrap();
    assert!(check.status.success(), "{}", text(&check));

    // async targets: awaited on the runtime, seed after the arguments, a hang is a finding unless allowed
    let boxed = src("auto_boxed");
    assert!(boxed.contains("let a0 = input.any();") && boxed.contains("let seed = input.bytes::<8>();"), "{boxed}");
    assert!(boxed.contains("kfuzz::rt::block_on(seed, async {") && boxed.contains("auto_it::boxed(a0).await"), "a function returning impl Future is awaited:\n{boxed}");
    assert!(src("auto_later").contains("auto_it::later().await"));
    let serve = src("auto_serve");
    assert!(serve.contains("kfuzz::rt::block_on_expecting_hang(seed, async {"), "{serve}");
    assert!(!src("auto_parse").contains("block_on") && !src("auto_parse").contains("bytes::<8>"), "sync targets start no runtime");

    // an async target switches kfuzz's tokio feature on for both engines and seeds Tokio's scheduler
    let toml = fs::read_to_string(root.join("fuzz/Cargo.toml")).unwrap();
    assert!(toml.contains("# kfuzz: async targets") && toml.contains("\"kfuzz/tokio\""), "{toml}");
    assert!(toml.contains("[profile.kfuzz-libafl.package.tokio]") && toml.contains("--cfg=tokio_unstable"), "{toml}");

    // the manifest builds all of them
    let manifest = fs::read_to_string(root.join("fuzz/Cargo.toml")).unwrap();
    for n in want.iter().map(String::as_str).chain(["check_add", "check_slow"]) {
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
    assert!(manifest.contains("\"kfuzz/tokio\""), "the hand-written async harness still needs the runtime:\n{manifest}");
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
    fs::write(&fake, "#!/bin/sh\necho \"$* RUSTFLAGS=[$RUSTFLAGS]\" >> \"$KFUZZ_TEST_CALLS\"\necho 'Done 1 runs in 1 second(s)'\n").unwrap();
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
    let (code, said, ran) = run("Parser::parse");
    assert_eq!(code, Some(0), "{said}");
    assert!(ran.contains("run auto_Parser__parse ") && ran.lines().count() == 1, "a method by its path: {ran}");
    let (code, _, ran) = run("check_add");
    assert_eq!(code, Some(0));
    assert!(ran.contains("run check_add ") && ran.lines().count() == 1, "{ran}");

    let (code, said, _) = run("no::such");
    assert_eq!(code, Some(1));
    assert!(said.contains("no harness named `no::such`") && said.contains("auto_parse") && said.contains("check_add"), "{said}");

    // an async crate: `cargo fuzz` is given the cfg that seeds the scheduler, on top of whatever RUSTFLAGS it had
    let (_, _, ran) = run("check_slow");
    assert!(ran.contains("RUSTFLAGS=[--cfg=tokio_unstable]"), "{ran}");

    // with no filter every target runs: the hand-written ones and all the auto ones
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
    assert_eq!(ran.lines().count(), names(&root).len() + 2, "{ran}");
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

#[test]
fn only_crates_with_async_targets_get_the_tokio_cfg_in_the_rustflags_of_cargo_fuzz() {
    let run = |test: &str, harness_src: &str, existing: Option<&str>| -> String {
        let root = scratch(test);
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"cfg-test\"\nversion = \"0.1.0\"\n\n[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n").unwrap();
        fs::write(root.join("src/proofs.rs"), harness_src).unwrap();
        let init = kfuzz(&root, &["init", "--no-auto"]);
        assert_eq!(init.status.code(), Some(0), "{}", text(&init));
        let fake = root.join("fake-fuzz.sh");
        fs::write(&fake, "#!/bin/sh\necho \"[$RUSTFLAGS]\" > \"$KFUZZ_TEST_CALLS\"\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz"));
        cmd.args(["fuzz", "--fuzz-time", "1", "--fuzz-cmd"]).arg(&fake).arg("--root").arg(&root).env("KFUZZ_TEST_CALLS", root.join("rustflags"));
        match existing {
            Some(v) => cmd.env("RUSTFLAGS", v),
            None => cmd.env_remove("RUSTFLAGS"),
        };
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let flags = fs::read_to_string(root.join("rustflags")).unwrap().trim().to_string();
        let _ = fs::remove_dir_all(&root);
        flags
    };
    assert_eq!(run("cfg-sync", "#[kfuzz::harness(crate::f)]\nfn check_f() {}\n", None), "[]");
    assert_eq!(run("cfg-sync-env", "#[kfuzz::harness(crate::f)]\nfn check_f() {}\n", Some("-Cdebuginfo=0")), "[-Cdebuginfo=0]", "RUSTFLAGS the user set are not touched");
    assert_eq!(run("cfg-async", "#[kfuzz::harness(crate::f)]\nasync fn check_f() {}\n", None), "[--cfg=tokio_unstable]");
    assert_eq!(run("cfg-async-env", "#[kfuzz::harness(crate::f)]\nasync fn check_f() {}\n", Some("-Cdebuginfo=0")), "[-Cdebuginfo=0 --cfg=tokio_unstable]");
}
