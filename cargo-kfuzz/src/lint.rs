//! Blind spots (see `kfuzz_sym::blind`): where the analysis of the crate under test loses
//! track, what `kfuzz.toml` denies of it, and `cargo kfuzz lint`, which only looks for
//! them: it builds the concolic targets and runs nothing.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use kfuzz_concolic::callgraph::CallGraph;
use kfuzz_concolic::closure;
use kfuzz_concolic::sites::{self, BlindSpot, Category, Kind};
use serde_json::{json, Value};

use crate::auto::{self, Config};
use crate::explore::{shorten, write_json};
use crate::{absolute, build_concolic, crate_name, discover, inventory_dir, selected, state_dir, FuzzJob, Opts, EXIT_CRASHES};

/// Spots listed on the terminal (all of them are in the JSON report).
const SHOWN: usize = 60;

/// The blind spots of `krate`: what the driver found, and the recursion the call graph
/// shows. Those of `glue` (the `#[kfuzz::harness]` functions) are not the crate's.
pub fn collect(inventory: &Path, krate: &str, glue: &HashSet<String>) -> Vec<BlindSpot> {
    let mut spots = sites::blind_spots(inventory, krate);
    let recursive = CallGraph::load(inventory).recursive();
    for (id, f) in sites::functions(inventory, krate) {
        if recursive.contains(&id) {
            let span = format!("{}:{}:1: {}:1", f.file, f.lines.0, f.lines.1);
            spots.push(BlindSpot { func: f.name, span, category: Category::Recursion, detail: String::new() });
        }
    }
    spots.retain(|s| !glue.contains(&closure::display_name(&s.func)));
    spots.sort();
    spots
}

/// The `#[kfuzz::harness]` functions, as [`collect`] wants them.
pub fn glue(root: &Path) -> Result<HashSet<String>, String> {
    Ok(discover::find(root)?.iter().map(|h| h.qualified()).collect())
}

/// Whether `kfuzz.toml` forbids this one: its category is in `deny`, and neither its
/// function nor one around it is in `allow`.
pub fn denied(cfg: &Config, krate: &str, spot: &BlindSpot) -> bool {
    let name = closure::display_name(&spot.func);
    cfg.deny.contains(&spot.category)
        && !cfg.allow.iter().any(|a| {
            let a = auto::normalize(a, krate);
            name.strip_prefix(&a).is_some_and(|rest| rest.is_empty() || rest.starts_with("::{"))
        })
}

/// `path:line:col` of the spot, relative to the crate where it is in it.
pub fn at(root: &Path, spot: &BlindSpot) -> String {
    shorten(root, closure::span_start(&spot.span))
}

/// What a spot means, with what it is about.
pub fn message(spot: &BlindSpot) -> String {
    let what = spot.category.describe();
    if spot.detail.is_empty() {
        what.to_string()
    } else {
        format!("`{}`: {what}", spot.detail)
    }
}

/// `dyn-call 2, float 1`.
pub fn counts(spots: &[&BlindSpot]) -> String {
    let mut n: BTreeMap<Category, usize> = BTreeMap::new();
    for s in spots {
        *n.entry(s.category).or_default() += 1;
    }
    n.iter().map(|(c, n)| format!("{} {n}", c.code())).collect::<Vec<_>>().join(", ")
}

/// The spots by function, the denied ones first; gaps of kfuzz's own are only counted.
pub fn render(spots: &[&BlindSpot], cfg: &Config, krate: &str, root: &Path) -> String {
    if spots.is_empty() {
        return "blind spots: none\n".into();
    }
    let (mut own, gaps): (Vec<&BlindSpot>, Vec<&BlindSpot>) = spots.iter().partition(|s| s.category.kind() == Kind::Code);
    own.sort_by_key(|s| !denied(cfg, krate, s));
    let n_denied = own.iter().filter(|s| denied(cfg, krate, s)).count();
    let mut out = format!("blind spots in {krate}: {} the code can avoid ({n_denied} denied)", own.len());
    if !own.is_empty() {
        out.push_str(&format!(": {}", counts(&own)));
    }
    out.push('\n');
    for s in own.iter().take(SHOWN) {
        let mark = if denied(cfg, krate, s) { "denied " } else { "" };
        out.push_str(&format!("  {mark}{} {} in {}: {}\n", at(root, s), s.category.code(), closure::display_name(&s.func), message(s)));
    }
    if own.len() > SHOWN {
        out.push_str(&format!("  ... and {} more\n", own.len() - SHOWN));
    }
    if !gaps.is_empty() {
        out.push_str(&format!("  gaps in kfuzz itself (not deniable): {}\n", counts(&gaps)));
    }
    out
}

pub fn to_json(spots: &[&BlindSpot], cfg: &Config, krate: &str, root: &Path) -> Value {
    Value::Array(
        spots
            .iter()
            .map(|s| {
                json!({
                    "function": closure::display_name(&s.func),
                    "category": s.category.code(),
                    "kind": match s.category.kind() { Kind::Code => "code", Kind::Kfuzz => "kfuzz" },
                    "at": at(root, s),
                    "detail": message(s),
                    "denied": denied(cfg, krate, s),
                })
            })
            .collect(),
    )
}

/// `cargo kfuzz lint`.
pub fn lint(o: &Opts) -> Result<i32, String> {
    let root = absolute(&o.root)?;
    // a mistake in kfuzz.toml is told before the build, not after it
    let cfg = Config::load(&root)?;
    let jobs: Vec<FuzzJob> = selected(o)?.into_iter().map(|name| FuzzJob { name }).collect();
    build_concolic(o, &jobs)?;
    let krate = crate_name(o);
    let spots = collect(&inventory_dir(&root), &krate, &glue(&o.root)?);
    let spots: Vec<&BlindSpot> = spots.iter().collect();
    let path = absolute(&state_dir(o))?.join("lint").join("report.json");
    write_json(&path, &json!({ "crate": krate, "blind_spots": to_json(&spots, &cfg, &krate, &root) }))?;
    println!();
    print!("{}", render(&spots, &cfg, &krate, &root));
    println!("report: {}", path.display());
    Ok(if spots.iter().any(|s| denied(&cfg, &krate, s)) { EXIT_CRASHES } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spot(category: Category, func: &str) -> BlindSpot {
        BlindSpot { func: func.into(), span: "/c/src/lib.rs:3:5: 3:9".into(), category, detail: String::new() }
    }

    #[test]
    fn deny_names_categories_and_allow_exempts_functions_and_their_closures() {
        let cfg = Config { deny: vec![Category::DynCall], allow: vec!["crate::m::ok".into()], ..Config::default() };
        let is = |c, f| denied(&cfg, "k", &spot(c, f));
        assert!(is(Category::DynCall, "m::f"));
        assert!(!is(Category::Float, "m::f"), "not in deny");
        assert!(!is(Category::DynCall, "m::ok"));
        assert!(!is(Category::DynCall, "m::ok::{closure#0}"));
        assert!(!is(Category::DynCall, "m::__kfuzz_impl_ok"), "a contract's body is the function");
        assert!(is(Category::DynCall, "m::okay"), "a prefix of the name is not the name");
    }

    #[test]
    fn gaps_of_kfuzz_are_counted_and_denied_spots_come_first() {
        let cfg = Config { deny: vec![Category::Ffi], ..Config::default() };
        let spots = [spot(Category::DynCall, "a"), spot(Category::Ffi, "b"), spot(Category::SliceLength, "c")];
        let text = render(&spots.iter().collect::<Vec<_>>(), &cfg, "k", Path::new("/c"));
        assert!(text.starts_with("blind spots in k: 2 the code can avoid (1 denied): dyn-call 1, ffi 1\n  denied src/lib.rs:3:5 ffi in b"), "{text}");
        assert!(text.ends_with("  gaps in kfuzz itself (not deniable): slice-length 1\n"), "{text}");
    }
}
