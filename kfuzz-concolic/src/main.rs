//! `kfuzz-concolic TRACE [--inventory DIR] [--input FILE] [--out DIR] [--verbose]`
//!
//! Replays a trace written by a concolic build, lists the decisions it depends on the
//! input for, and asks Z3 for an input for each one's other direction. Inputs found go
//! to `--out`. Mostly a debugging tool: the fuzzer links the library instead.

use std::path::PathBuf;

use kfuzz_concolic::{replay::replay, sites::Sites, solve};

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut trace, mut inv, mut input, mut out, mut verbose) = (None, None, None, None, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--inventory" => inv = args.next().map(PathBuf::from),
            "--input" => input = args.next().map(PathBuf::from),
            "--out" => out = args.next().map(PathBuf::from),
            "--verbose" => verbose = true,
            _ => trace = Some(PathBuf::from(a)),
        }
    }
    let Some(trace) = trace else {
        eprintln!("usage: kfuzz-concolic TRACE [--inventory DIR] [--input FILE] [--out DIR] [--verbose]");
        std::process::exit(1);
    };
    let t = match std::fs::read(&trace).map_err(|e| e.to_string()).and_then(|b| kfuzz_sym::trace::decode_file(&b)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("kfuzz-concolic: {}: {e}", trace.display());
            std::process::exit(1);
        }
    };
    let sites = inv.map(|d| Sites::load(&d)).unwrap_or_default();
    let an = replay(&t, &sites);
    println!(
        "{} event(s){}, {} input byte(s), {} decision(s) depend on the input ({} did not), {} nodes",
        an.stats.events,
        if an.truncated { " (truncated)" } else { "" },
        an.input_len,
        an.constraints.len(),
        an.stats.concrete_branches,
        an.arena.len()
    );
    let base = input.and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    let queries = solve::plan(&an, &|_, _| false, 200);
    let Some(mut solver) = solve::Solver::new(&an, "z3", 3000) else {
        eprintln!("kfuzz-concolic: cannot run z3");
        std::process::exit(1);
    };
    let (mut sat, mut optimistic, mut other) = (0, 0, 0);
    for (n, q) in queries.iter().enumerate() {
        let f = match solver.flip(*q, &base) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("kfuzz-concolic: z3: {e}");
                break;
            }
        };
        let site = sites.get(f.loc).map_or(String::from("?"), |s| format!("{} {}", s.func, s.span));
        let what = match (&f.input, f.optimistic) {
            (Some(_), false) => {
                sat += 1;
                "solved"
            }
            (Some(_), true) => {
                optimistic += 1;
                "guess"
            }
            _ => {
                other += 1;
                "no input"
            }
        };
        if verbose || f.input.is_some() {
            println!("  {what}: {:?} {site} -> direction {:#x} (with the path: {:?})", f.what, f.dir, f.with_path);
        }
        if let (Some(input), Some(dir)) = (&f.input, &out) {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::write(dir.join(format!("flip-{n}")), input);
        }
    }
    println!("{} question(s): {sat} solved with the path, {optimistic} guessed without it, {other} unanswered", queries.len());
}
