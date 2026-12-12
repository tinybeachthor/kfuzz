//! `cargo kfuzz explore` for real: the fixture crate is built with the real engine and the
//! real `kfuzz-rustc`, explored to a fixpoint, and its closure report checked. It needs a
//! nightly with the `rustc-dev` component and `z3`, and skips itself without them. The
//! fixture lives under the workspace's `target/`, so later runs reuse its builds (the first
//! one compiles LibAFL and takes a few minutes).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// No bug, and four kinds of branch: one only a solver takes (`a * 7 == 0x1234`), easy ones,
/// one no input takes (`2a + 1` is odd, 4 is not), and one decided by a value that does not
/// depend on the input as the replay sees it (`n` is 3 or 5, chosen by a branch).
const LIB: &str = r#"
pub fn classify(a: u16, b: u16) -> u32 {
    let mut score = 0u32;
    if a.wrapping_mul(7) == 0x1234 {
        score += 1;
        if b > a {
            score += 2;
        }
    }
    if u32::from(a) * 2 + 1 == 4 {
        score += 100;
    }
    let n = if b % 2 == 0 { 3 } else { 5 };
    if n > 10 {
        score += 1000;
    }
    score
}
"#;

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// What explore needs: a nightly with rustc's own libraries, and z3.
fn can_run() -> bool {
    let sysroot = Command::new("rustc").args(["+nightly", "--print", "sysroot"]).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let rustc_dev = sysroot.is_some_and(|s| {
        fs::read_dir(Path::new(&s).join("lib/rustlib")).map(|rd| rd.flatten().any(|e| fs::read_dir(e.path().join("lib")).map(|l| l.flatten().any(|f| f.file_name().to_string_lossy().starts_with("librustc_middle"))).unwrap_or(false))).unwrap_or(false)
    });
    let z3 = Command::new("z3").arg("-version").output().is_ok_and(|o| o.status.success());
    if !(rustc_dev && z3) {
        eprintln!("skipping: explore needs a nightly with rustc-dev ({rustc_dev}) and z3 ({z3})");
    }
    rustc_dev && z3
}

fn fixture() -> PathBuf {
    let root = workspace().join("target").join("explore-fixture");
    fs::create_dir_all(root.join("src")).unwrap();
    let manifest = format!(
        "[package]\nname = \"explore-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nkfuzz = {{ path = \"{}\" }}\n\n[workspace]\n",
        workspace().join("kfuzz").display()
    );
    fs::write(root.join("Cargo.toml"), manifest).unwrap();
    fs::write(root.join("src/lib.rs"), LIB).unwrap();
    // each test starts from an empty corpus and no earlier report
    let _ = fs::remove_dir_all(root.join("fuzz/corpus"));
    let _ = fs::remove_dir_all(root.join(".kfuzz/explore"));
    root
}

fn kfuzz(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-kfuzz")).args(args).arg("--root").arg(root).env_remove("CARGO").output().expect("run cargo-kfuzz")
}

fn corpus_size(root: &Path) -> usize {
    fs::read_dir(root.join("fuzz/corpus/auto_classify")).map(|rd| rd.count()).unwrap_or(0)
}

#[test]
fn explore_reaches_a_fixpoint_and_explains_every_branch_it_did_not_take() {
    if !can_run() {
        return;
    }
    let root = fixture();
    let init = kfuzz(&root, &["init"]);
    assert!(init.status.success(), "{}", text(&init));

    let out = kfuzz(&root, &["explore", "--time", "120"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("auto_classify: fixpoint after"), "{t}");

    let report: Value = serde_json::from_str(&fs::read_to_string(root.join(".kfuzz/explore/report.json")).unwrap()).unwrap();
    assert_eq!(report["crate"], "explore_fixture");
    assert_eq!(report["harnesses"][0]["stop"], "fixpoint", "{report:#}");
    let f = report["by_function"].as_array().unwrap().iter().find(|f| f["name"] == "classify").expect("classify is in the report");
    let open: Vec<(String, String, String)> = f["open"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (o["at"].as_str().unwrap().to_string(), o["direction"].as_str().unwrap().to_string(), o["reason"].as_str().unwrap().to_string()))
        .collect();
    // everything else was taken, the solver-only branch included
    assert_eq!(
        open,
        // (MIR turns `if x == K` into a switch on `x`: the direction is `== K`)
        [("src/lib.rs:10:8".to_string(), "== 4".to_string(), "unsat".to_string()), ("src/lib.rs:14:8".to_string(), "true".to_string(), "not-input-dependent".to_string())],
        "{f:#}"
    );
    assert_eq!(f["taken"].as_u64().unwrap() + 2, f["directions"].as_u64().unwrap(), "{f:#}");
    // the corpus is cut down to what keeps that coverage, and a few inputs with outputs
    // of their own
    let kept = corpus_size(&root);
    assert!((1..=12).contains(&kept), "{kept} inputs kept\n{t}");

    // nothing changed: the corpus already covers everything, so one round settles it
    let again = kfuzz(&root, &["explore", "--time", "120"]);
    let t2 = text(&again);
    assert_eq!(again.status.code(), Some(0), "{t2}");
    assert!(t2.contains("auto_classify: fixpoint after 1 round(s)"), "{t2}");
    assert!(t2.contains("closure of explore_fixture:"), "{t2}");
    assert!(t2.contains("src/lib.rs:10:8 == 4: unsat on"), "{t2}");
}

/// The bug is in a dependency, behind a condition only the solver gets past. Without
/// `instrument` the dependency is a black box: no coverage, no constraint. Neither crate
/// names kfuzz, so nothing but the driver tells rustc where its runtime is.
#[test]
fn a_dependency_named_in_kfuzz_toml_is_explored_like_the_crate() {
    if !can_run() {
        return;
    }
    let root = workspace().join("target").join("explore-deps-fixture");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("core/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"deps-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndeps-core = { path = \"core\" }\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn entry(a: u32) -> u32 {\n    deps_core::check(a)\n}\n").unwrap();
    fs::write(root.join("core/Cargo.toml"), "[package]\nname = \"deps-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    fs::write(
        root.join("core/src/lib.rs"),
        "pub fn check(a: u32) -> u32 {\n    if a.wrapping_mul(0x9E37_79B1) == 0x1234_5678 {\n        panic!(\"found in the dependency\");\n    }\n    a / 2\n}\n",
    )
    .unwrap();
    fs::write(root.join("kfuzz.toml"), "instrument = [\"deps-core\"]\n").unwrap();
    let _ = fs::remove_dir_all(root.join("fuzz/corpus"));
    let _ = fs::remove_dir_all(root.join(".kfuzz/explore"));

    let init = kfuzz(&root, &["init"]);
    assert!(init.status.success(), "{}", text(&init));
    let out = kfuzz(&root, &["explore", "--time", "120"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("found in the dependency"), "{t}");
    let report: Value = serde_json::from_str(&fs::read_to_string(root.join(".kfuzz/explore/report.json")).unwrap()).unwrap();
    let names: Vec<&str> = report["by_function"].as_array().unwrap().iter().filter_map(|f| f["name"].as_str()).collect();
    assert!(names.contains(&"check"), "the dependency's function is in the closure report: {names:?}");
}
