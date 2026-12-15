//! End to end: a real program, compiled by `kfuzz-rustc`, run on an input to leave a trace,
//! replayed and solved, and the solved inputs run again, until the hidden panic is reached.
//! The inventory the build leaves (call graph, blind spots) is checked too.
//!
//! Needs a nightly toolchain with the `rustc-dev` component (it builds `kfuzz-mir`) and
//! `z3`; without them the test says so and passes.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use kfuzz_concolic::replay::Dir;
use kfuzz_concolic::replay::replay;
use kfuzz_concolic::sites::Sites;
use kfuzz_concolic::solve::{plan, Solver};

const EXIT_PANIC: i32 = 77;
/// Most cases need two runs; `Vec<u8>` about a hundred: its length is a counter that each
/// `push` increments, so a condition on `v.len()` is concrete and is reached through the
/// loop's own decisions, one more iteration per run.
const MAX_RUNS: usize = 300;

struct Built {
    bin: PathBuf,
    inventory: PathBuf,
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn have_rustc_dev() -> bool {
    let sysroot = Command::new("rustc").args(["+nightly", "--print", "sysroot"]).output();
    let Ok(sysroot) = sysroot else { return false };
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim());
    // `rustc-dev` is what puts the compiler's own crates (and their `.rmeta`) in the sysroot
    let Ok(libs) = std::fs::read_dir(sysroot.join("lib/rustlib")) else { return false };
    libs.flatten().any(|target| {
        std::fs::read_dir(target.path().join("lib"))
            .is_ok_and(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("librustc_middle")))
    })
}

/// Seconds since the epoch at which `path` was last written.
fn mtime(path: &Path) -> u64 {
    std::fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

fn have_z3() -> bool {
    Command::new("z3").arg("--version").output().is_ok_and(|o| o.status.success())
}

/// The fixture, built once for every test of this file.
fn built() -> &'static Built {
    static BUILT: OnceLock<Result<Built, String>> = OnceLock::new();
    BUILT.get_or_init(build).as_ref().unwrap_or_else(|e| panic!("{e}"))
}

/// Builds the driver, then the fixture through it.
fn build() -> Result<Built, String> {
    let ws = workspace();
    let run = |mut cmd: Command, what: &str| -> Result<(), String> {
        let out = cmd.output().map_err(|e| format!("{what}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("{what} failed:\n{}", String::from_utf8_lossy(&out.stderr)))
        }
    };
    let mut cmd = Command::new("cargo");
    cmd.args(["+nightly", "build", "--release", "--manifest-path"]).arg(ws.join("kfuzz-mir/Cargo.toml"));
    run(cmd, "building kfuzz-rustc")?;
    let driver = ws.join("kfuzz-mir/target/release/kfuzz-rustc");

    let dir = ws.join("target").join("concolic-fixture");
    let src = dir.join("crate");
    std::fs::create_dir_all(src.join("src")).map_err(|e| e.to_string())?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture");
    for f in ["src/lib.rs", "src/main.rs"] {
        std::fs::copy(fixture.join(f), src.join(f)).map_err(|e| e.to_string())?;
    }
    std::fs::write(
        src.join("Cargo.toml"),
        format!(
            "[package]\nname = \"concolic-fixture\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\nkfuzz = {{ path = \"{}\", features = [\"concolic\"] }}\n\n[workspace]\n\n[profile.release]\ndebug-assertions = true\noverflow-checks = true\n",
            ws.join("kfuzz").display()
        ),
    )
    .map_err(|e| e.to_string())?;
    let inventory = dir.join("inventory");
    let mut cmd = Command::new("cargo");
    cmd.args(["+nightly", "build", "--release", "--manifest-path"])
        .arg(src.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .env("RUSTC_WRAPPER", &driver)
        .env("KFUZZ_INSTRUMENT", "concolic_fixture,kfuzz")
        .env("KFUZZ_INVENTORY_DIR", &inventory)
        .env("CARGO_INCREMENTAL", "0")
        // cargo does not notice that the wrapper changed; a flag that carries its timestamp does
        .env("RUSTFLAGS", format!("--cfg kfuzz_driver=\"{}\"", mtime(&driver)));
    run(cmd, "building the fixture through kfuzz-rustc")?;
    Ok(Built { bin: dir.join("target/release/concolic-fixture"), inventory })
}

/// Runs `input`; the exit status, what it printed to stderr (the panic message) and the trace.
fn trace(b: &Built, input: &[u8], scratch: &Path) -> (i32, String, kfuzz_sym::trace::Trace) {
    std::fs::create_dir_all(scratch).unwrap();
    let (i, t) = (scratch.join("input"), scratch.join("trace"));
    std::fs::write(&i, input).unwrap();
    let out = Command::new(&b.bin).arg(&i).arg("--trace").arg(&t).output().unwrap();
    let trace = kfuzz_sym::trace::decode_file(&std::fs::read(&t).unwrap()).unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned(), trace)
}

/// A small concolic search: trace an input, solve for its decisions' other directions,
/// run what comes out, repeat. Returns the input whose panic message contains `want` (another
/// function's panic does not count), and how many runs it took.
fn search(b: &Built, start: Vec<u8>, want: &str, scratch: &Path) -> Option<(Vec<u8>, usize)> {
    let sites = Sites::load(&b.inventory);
    let (mut queue, mut seen): (VecDeque<Vec<u8>>, HashSet<Vec<u8>>) = (VecDeque::from([start.clone()]), HashSet::from([start]));
    let mut covered: HashSet<(u64, Dir)> = HashSet::new();
    let mut runs = 0;
    while let Some(input) = queue.pop_front() {
        runs += 1;
        if runs > MAX_RUNS {
            return None;
        }
        let (code, stderr, t) = trace(b, &input, scratch);
        if code == EXIT_PANIC && stderr.contains(want) {
            return Some((input, runs));
        }
        assert!(code == 0 || code == EXIT_PANIC, "the fixture exited abnormally on {input:?}: {stderr}");
        let an = replay(&t, &sites);
        covered.extend(an.visited.iter().copied());
        let qs = plan(&an, &|loc, dir| covered.contains(&(loc, dir)), 64);
        let mut solver = Solver::new(&an, "z3", 5000).expect("z3");
        for q in qs {
            let f = solver.flip(q, &input).unwrap();
            assert!(!f.bad_model, "the solver's model contradicted the evaluator");
            if let Some(next) = f.input {
                if seen.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }
    None
}

#[test]
fn the_fixture_is_traced_replayed_and_solved_to_each_of_its_panics() {
    if !have_rustc_dev() || !have_z3() {
        eprintln!("needs a nightly with rustc-dev, and z3: skipping");
        return;
    }
    let b = built();
    let scratch = workspace().join("target/concolic-fixture/run");
    // the first byte picks the function (see `run`)
    let cases = [
        (0u8, "affine", "affine"),
        (1, "calls", "calls"),
        (2, "array", "array"),
        (3, "overflow check", "overflow"),
        (4, "float", "float"),
        (5, "rolling hash", "rolling"),
        (6, "tagged enum", "tagged"),
        (7, "signed multiplication", "signed"),
        (8, "async fn", "coroutine"),
        (9, "Vec<u8>", "buffer"),
        (10, "min and max", "extremes"),
        (11, "variant in a niche", "niche"),
        (12, "variant in a tag", "packet"),
    ];
    let mut failures = Vec::new();
    for (sel, name, want) in cases {
        let mut start = vec![0u8; 12];
        start[0] = sel;
        match search(b, start, want, &scratch) {
            Some((input, runs)) => eprintln!("{name}: reached the panic in {runs} run(s) with {input:02x?}"),
            None => failures.push(name),
        }
    }
    assert!(failures.is_empty(), "no input found for: {failures:?}");
}

#[test]
fn a_trace_replays_to_the_decisions_of_the_source() {
    if !have_rustc_dev() || !have_z3() {
        eprintln!("needs a nightly with rustc-dev, and z3: skipping");
        return;
    }
    let b = built();
    let scratch = workspace().join("target/concolic-fixture/run-affine");
    let (code, _, t) = trace(b, &[0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0], &scratch);
    assert_eq!(code, 0);
    assert!(!t.truncated);
    let an = replay(&t, &Sites::load(&b.inventory));
    // the selector `% 8` is not a decision, its `match` is; so is the affine comparison
    assert!(!an.constraints.is_empty());
    assert_eq!(an.input_len, 5, "the selector byte and the u32");
    let sites = Sites::load(&b.inventory);
    assert!(an.constraints.iter().any(|c| sites.get(c.loc).is_some_and(|s| s.func.contains("affine"))), "the affine comparison is among the decisions");
}

/// The inventory's call graph: direct calls, an `async fn` to the coroutine it creates,
/// and a poll of that coroutine to its body.
#[test]
fn the_inventory_has_the_call_graph() {
    if !have_rustc_dev() {
        eprintln!("needs a nightly with rustc-dev: skipping");
        return;
    }
    let b = built();
    let graph = kfuzz_concolic::callgraph::CallGraph::load(&b.inventory);
    let one = |name: &str| -> u64 {
        let ids = graph.ids_of(name);
        assert_eq!(ids.len(), 1, "{name}: {ids:x?}");
        ids[0]
    };
    let d = graph.distances(&[one("add_k")].into());
    assert_eq!((d.get(&one("add_k")), d.get(&one("calls")), d.get(&one("run"))), (Some(&0), Some(&1), Some(&2)));
    assert_eq!(d.get(&one("affine")), None, "affine calls nothing that leads there");
    // `widen` creates the coroutine; `coroutine` polls it, a `Future::poll` that resolves
    // to the coroutine's body
    let d = graph.distances(&[one("widen::{closure#0}")].into());
    assert_eq!((d.get(&one("widen")), d.get(&one("coroutine")), d.get(&one("run"))), (Some(&1), Some(&1), Some(&2)));
}

/// Each kind of blind spot, in the function that has it and on its line.
#[test]
fn the_inventory_has_each_blind_spot_where_it_is() {
    if !have_rustc_dev() {
        eprintln!("needs a nightly with rustc-dev: skipping");
        return;
    }
    use kfuzz_concolic::sites::{blind_spots, functions, span_lines, Category as C};
    let b = built();
    let source = include_str!("fixture/src/lib.rs");
    let line = |text: &str| -> u32 {
        let found: Vec<usize> = source.lines().enumerate().filter(|(_, l)| l.contains(text)).map(|(i, _)| i + 1).collect();
        assert_eq!(found.len(), 1, "{text}: on lines {found:?} of the fixture");
        found[0] as u32
    };
    let spots = blind_spots(&b.inventory, "concolic_fixture");
    let cases = [
        ("dynamic", C::DynCall, "s.area()"),
        ("through_pointer", C::FnPtr, "f(x)\n"),
        ("hashed", C::Nondeterministic, "HashMap::new()"),
        ("hashed", C::OpaqueCall, "m.insert(k, k)"),
        ("timed", C::Nondeterministic, "Instant::now()"),
        ("spawned", C::Nondeterministic, "thread::spawn"),
        ("caught", C::CatchUnwind, "catch_unwind"),
        ("root", C::FloatMath, "x.sqrt()"),
        ("product", C::Float, "x * y"),
        ("union", C::Union, "Bits { int: a }"),
        ("address", C::PointerCast, "x as *const u32"),
        ("foreign", C::Ffi, "abs(x) }"),
        ("assembly", C::InlineAsm, "asm!(\"nop\")"),
        ("variant", C::EnumDiscriminant, "match x {"),
        ("length", C::SliceLength, "s.len() == 3"),
        ("repeated", C::ArrayRepeat, "[x; 4]\n"),
        ("text", C::OpaqueCall, "x.to_string()"),
    ];
    let mut missing = Vec::new();
    for (func, category, text) in cases {
        // a trailing newline: the text is the whole end of its line
        let at = match text.strip_suffix('\n') {
            Some(end) => source.lines().position(|l| l.trim() == end).expect("the line is in the fixture") as u32 + 1,
            None => line(text),
        };
        let found = spots.iter().any(|s| s.func == format!("blind::{func}") && s.category == category && span_lines(&s.span).is_some_and(|(_, l)| l.0 == at));
        if !found {
            missing.push((func, category.code(), at));
        }
    }
    assert!(missing.is_empty(), "not recorded: {missing:?}\nrecorded: {spots:#?}");
    let clean: Vec<_> = spots.iter().filter(|s| s.func == "blind::clean").collect();
    assert!(clean.is_empty(), "arithmetic, a loop and an assert lose nothing: {clean:?}");
    let followed: Vec<_> = spots.iter().filter(|s| ["blind::followed", "niche", "packet"].contains(&s.func.as_str()) && s.category == C::EnumDiscriminant).collect();
    assert!(followed.is_empty(), "variants of known layouts are followed: {followed:?}");
    // neither does a panic message count, in the functions the search solves
    for s in &spots {
        if ["affine", "calls", "array", "signed", "extremes", "tagged", "rolling", "niche"].contains(&s.func.as_str()) {
            panic!("{s:?}");
        }
    }
    // `std`'s allocator and function pointers, inlined, are not the crate's
    for (category, only) in [(C::Ffi, &["blind::foreign"][..]), (C::FnPtr, &["blind::through_pointer", "blind::mapped"])] {
        let mut funcs: Vec<&str> = spots.iter().filter(|s| s.category == category).map(|s| s.func.as_str()).collect();
        funcs.sort();
        funcs.dedup();
        let mut want = only.to_vec();
        want.sort();
        assert_eq!(funcs, want, "{}", category.code());
    }
    // recursion is the call graph's to say: through another function, and direct
    let recursive = kfuzz_concolic::callgraph::CallGraph::load(&b.inventory).recursive();
    let mut names: Vec<String> = functions(&b.inventory, "concolic_fixture").into_iter().filter(|(id, _)| recursive.contains(id)).map(|(_, f)| f.name).collect();
    names.sort();
    assert_eq!(names, ["blind::depth", "blind::even", "blind::odd"]);
}
