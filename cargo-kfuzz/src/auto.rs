//! Auto-harnesses: a fuzz target for every public function kfuzz can feed.
//!
//! The function list comes from rustdoc's JSON output (nightly), which knows what
//! is public, which names are re-exports, and the real signatures. A function is
//! a candidate when it is a safe free function or an associated function (on a
//! non-generic type), and every parameter is a type `kfuzz::Arbitrary` can build.
//! A generic parameter (`impl AsRef<str>`, `I: AsRef<[u8]>`) is built as the
//! `String` or `Vec<u8>` its bounds accept. A method is called on a `new()` or
//! `Default` value of its type; one that takes only `self` has nothing to vary and
//! is left out, unless it is async. An `async fn`, or a function returning `impl
//! Future`, is awaited on kfuzz's Tokio runtime. Everything else is reported with
//! the reason it was left out.
//!
//! The generated target does not name a parameter's type where it need not: it
//! writes `let a0 = input.any();` and lets the call to the function fix the type.
//! That keeps the generator independent of how the type is spelled or imported.
//! Only a generic parameter, which the call does not fix, is named.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use kfuzz_concolic::sites::{Category, Kind};
use rustdoc_types::{Crate, Function, GenericArg, GenericArgs, GenericBound, GenericParamDefKind, Generics, Id, Item, ItemEnum, TraitBoundModifier, Type, Visibility, WherePredicate};

/// The rustdoc JSON format `rustdoc-types` (pinned in Cargo.toml) understands.
/// A nightly that writes another version needs a matching `rustdoc-types`.
pub const FORMAT_VERSION: u32 = 61;

/// How the generated target builds one argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    /// `let a = input.any();` then `f(a)`.
    Owned,
    /// `let a = input.any();` then `f(&a)` or `f(&mut a)`.
    Ref { mutable: bool },
    /// `let a: Vec<_> = input.any();` then `f(&a)`: for `&[T]` and `&mut [T]`.
    RefSlice { mutable: bool },
    /// `let a: String = input.any();` then `f(&a)`.
    RefStr,
    /// A generic parameter (`impl AsRef<str>`, `I: AsRef<[u8]>`): the call does not fix
    /// its type, so the target names it. `let a: String = input.any();` then `f(a)`.
    Named(Concrete),
    /// The same behind a reference: `f(&a)` or `f(&mut a)`.
    RefNamed { ty: Concrete, mutable: bool },
}

/// What a generic parameter is built as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Concrete {
    String,
    /// `Vec<u8>`
    Bytes,
}

/// The value a method is called on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receiver {
    pub make: Make,
    pub takes: SelfKind,
}

/// How the target builds that value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Make {
    /// `Type::new()`
    New,
    /// `<Type as Default>::default()`
    Default,
}

/// How the method takes `self`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfKind {
    Value,
    Ref,
    RefMut,
}

#[derive(Debug, Clone)]
pub struct Target {
    /// The path below the crate root: `m::f`, or `Type::new` for an associated function.
    pub path: String,
    /// The fuzz target (and corpus directory) name.
    pub name: String,
    /// A method: how to build the value it is called on. `path` is then `Type::method`.
    pub receiver: Option<Receiver>,
    /// The parameters other than `self`.
    pub args: Vec<Arg>,
    /// The `#[kfuzz::contract]` precondition helper (`__kfuzz_pre_f`), when the function
    /// has one and it can be named from outside the crate. Inputs that violate it are
    /// discarded, as a hand-written harness does.
    pub pre: Option<String>,
    /// An `async fn`, or a function returning `impl Future`: the target awaits it on
    /// kfuzz's Tokio runtime.
    pub is_async: bool,
    /// Panics are expected: documented under `# Panics`, or listed in `kfuzz.toml`.
    pub expect_panic: bool,
    /// Never completing is expected (an async function that waits for something that
    /// never comes): listed in `kfuzz.toml`.
    pub expect_hang: bool,
}

#[derive(Debug, Clone)]
pub struct Skip {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Found {
    pub targets: Vec<Target>,
    pub skipped: Vec<Skip>,
}

/// `kfuzz.toml` at the crate root.
///
/// ```toml
/// skip = ["internal::dangerous"]       # never fuzz these
/// expect_panic = ["parse::strict"]     # a panic is not a failure
/// expect_hang = ["serve"]              # an async fn that is not meant to complete
/// instrument = ["my-core"]             # dependencies to explore along with the crate
/// deny = ["dyn-call", "ffi"]           # blind spots that fail `lint` and `ci`
/// allow = ["ffi::wrapper"]             # functions `deny` does not apply to
/// ```
#[derive(Debug, Default, PartialEq)]
pub struct Config {
    pub skip: Vec<String>,
    pub expect_panic: Vec<String>,
    pub expect_hang: Vec<String>,
    /// Packages that get coverage and concolic instrumentation like the crate under test.
    pub instrument: Vec<String>,
    pub deny: Vec<Category>,
    pub allow: Vec<String>,
}

/// A `deny` entry: a category that code can avoid.
fn deniable(code: &str) -> Result<Category, String> {
    let valid = || Category::ALL.iter().filter(|c| c.kind() == Kind::Code).map(|c| c.code()).collect::<Vec<_>>().join(", ");
    match Category::from_code(code) {
        Some(c) if c.kind() == Kind::Code => Ok(c),
        Some(_) => Err(format!("kfuzz.toml: `deny`: `{code}` is a gap in kfuzz, not in your code, and cannot be denied (deniable: {})", valid())),
        None => Err(format!("kfuzz.toml: `deny`: there is no category `{code}` (deniable: {})", valid())),
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let table: toml::Table = text.parse().map_err(|e| format!("kfuzz.toml: {e}"))?;
        let mut cfg = Config::default();
        for (key, value) in &table {
            let list = || -> Result<Vec<String>, String> {
                value
                    .as_array()
                    .and_then(|a| a.iter().map(|v| v.as_str().map(String::from)).collect())
                    .ok_or_else(|| format!("kfuzz.toml: `{key}` must be a list of strings"))
            };
            match key.as_str() {
                "skip" => cfg.skip = list()?,
                "expect_panic" => cfg.expect_panic = list()?,
                "expect_hang" => cfg.expect_hang = list()?,
                "instrument" => cfg.instrument = list()?,
                "deny" => cfg.deny = list()?.iter().map(|c| deniable(c)).collect::<Result<_, _>>()?,
                "allow" => cfg.allow = list()?,
                other => return Err(format!("kfuzz.toml: unknown key `{other}` (expected `skip`, `expect_panic`, `expect_hang`, `instrument`, `deny` or `allow`)")),
            }
        }
        Ok(cfg)
    }

    pub fn load(root: &Path) -> Result<Config, String> {
        match fs::read_to_string(root.join("kfuzz.toml")) {
            Ok(text) => Config::parse(&text),
            Err(_) => Ok(Config::default()),
        }
    }
}

/// `crate_name::m::f`, `crate::m::f` and `m::f` all name the same function.
pub fn normalize(path: &str, krate: &str) -> String {
    let p = path.trim();
    for prefix in ["crate::", "self::"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    p.strip_prefix(&format!("{krate}::")).unwrap_or(p).to_string()
}

fn listed(list: &[String], krate: &str, path: &str) -> bool {
    list.iter().any(|e| normalize(e, krate) == path)
}

/// Does `--harness want` select the auto-harness `name` for `path`?
pub fn matches(want: &str, krate: &str, name: &str, path: &str) -> bool {
    want == name || normalize(want, krate) == path
}

// ---------------------------------------------------------------- the list `init` leaves behind

/// An auto-harness as `init` recorded it, for `fuzz` to pick from.
#[derive(Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub path: String,
    pub expect_panic: bool,
}

fn list_file(root: &Path) -> PathBuf {
    root.join("fuzz").join("auto-harnesses.tsv")
}

pub fn write_list(root: &Path, targets: &[Target]) -> Result<(), String> {
    let mut text = String::from("# Written by `cargo kfuzz init`: name, function, expected panics (1/0)\n");
    for t in targets {
        text.push_str(&format!("{}\t{}\t{}\n", t.name, t.path, u8::from(t.expect_panic)));
    }
    fs::write(list_file(root), text).map_err(|e| format!("write {}: {e}", list_file(root).display()))
}

pub fn clear_list(root: &Path) {
    let _ = fs::remove_file(list_file(root));
}

pub fn read_list(root: &Path) -> Vec<Listed> {
    let Ok(text) = fs::read_to_string(list_file(root)) else { return Vec::new() };
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some(Listed { name: f.next()?.to_string(), path: f.next()?.to_string(), expect_panic: f.next()? == "1" })
        })
        .collect()
}

/// First line of every file `init` generates for an auto-harness: how stale ones are told
/// from a hand-written target that happens to start with `auto_`.
pub const GENERATED_MARK: &str = "// Generated by cargo-kfuzz (auto-harness)";

// ---------------------------------------------------------------- running rustdoc

/// Runs `cargo rustdoc` for the library with JSON output and returns the JSON file.
pub fn run_rustdoc(root: &Path, toolchain: &str, pkg: &str) -> Result<PathBuf, String> {
    let target = std::path::absolute(root.join(".kfuzz").join("doc")).map_err(|e| e.to_string())?;
    let out = Command::new("cargo")
        .arg(toolchain)
        .args(["rustdoc", "--lib", "--target-dir"])
        .arg(&target)
        // hidden items too: `#[kfuzz::contract]` hides its `__kfuzz_pre_<f>` helper
        .args(["--", "-Zunstable-options", "--output-format", "json", "--document-hidden-items"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("could not run cargo rustdoc: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(12).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return Err(format!(
            "`cargo {toolchain} rustdoc --lib` failed (auto-harnesses need a library target and a nightly toolchain; pass --no-auto to skip them):\n{}",
            tail.join("\n")
        ));
    }
    let json = target.join("doc").join(format!("{}.json", pkg.replace('-', "_")));
    if json.is_file() {
        return Ok(json);
    }
    // a `[lib] name = ...` differs from the package name: take the only JSON file
    let found: Vec<PathBuf> = fs::read_dir(target.join("doc"))
        .map_err(|e| format!("read {}: {e}", target.join("doc").display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!("rustdoc wrote no unambiguous JSON file under {}", target.join("doc").display())),
    }
}

pub fn load(json: &Path) -> Result<Crate, String> {
    let text = fs::read_to_string(json).map_err(|e| format!("read {}: {e}", json.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))?;
    let version = value.get("format_version").and_then(serde_json::Value::as_u64).unwrap_or(0);
    if version != u64::from(FORMAT_VERSION) {
        return Err(format!(
            "this nightly writes rustdoc JSON format {version}, but cargo-kfuzz understands format {FORMAT_VERSION}: use the nightly it was built for (see `--fuzz-cmd`), or rebuild cargo-kfuzz with the matching `rustdoc-types`"
        ));
    }
    serde_json::from_value(value).map_err(|e| format!("{}: {e}", json.display()))
}

// ---------------------------------------------------------------- discovery

/// `hand_written` are the targets (normalized paths) of the crate's own
/// `#[kfuzz::harness]` functions: they get no auto-harness.
pub fn discover(krate: &Crate, cfg: &Config, hand_written: &[String]) -> Found {
    let d = Discovery { k: krate, name: crate_name(krate) };
    let hand: Vec<String> = hand_written.iter().map(|p| normalize(p, &d.name)).collect();

    let mut fns: Vec<(Id, Vec<String>)> = Vec::new();
    let mut types: Vec<(Id, Vec<String>)> = Vec::new();
    d.walk(krate.root, &mut Vec::new(), &mut Vec::new(), &mut fns, &mut types);

    // methods: functions in the inherent impls of public types
    let mut owner: HashMap<Id, Id> = HashMap::new();
    for (tid, tpath) in &types {
        for mid in d.inherent_items(*tid) {
            if let Some(name) = krate.index.get(&mid).and_then(|m| m.name.as_deref()) {
                fns.push((mid, with(tpath, Some(name))));
                owner.insert(mid, *tid);
            }
        }
    }

    // one entry per function, under its shortest public path
    let mut best: HashMap<Id, Vec<String>> = HashMap::new();
    for (id, path) in fns {
        match best.get(&id) {
            Some(old) if old.len() <= path.len() => {}
            _ => {
                best.insert(id, path);
            }
        }
    }
    let mut entries: Vec<(Id, Vec<String>)> = best.into_iter().collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1));

    // The module or impl that defines each function: `f` and `__kfuzz_pre_f` are siblings.
    let mut parent: HashMap<Id, Id> = HashMap::new();
    for (id, item) in &krate.index {
        let children: &[Id] = match &item.inner {
            ItemEnum::Module(m) => &m.items,
            ItemEnum::Impl(i) => &i.items,
            _ => continue,
        };
        for c in children {
            parent.insert(*c, *id);
        }
    }
    let mut pre_helpers: HashMap<(Id, String), String> = HashMap::new();
    for (id, segs) in &entries {
        let defined_as = krate.index.get(id).and_then(|i| i.name.as_deref());
        if let (Some(name), Some(p)) = (defined_as.and_then(|n| n.strip_prefix("__kfuzz_pre_")), parent.get(id)) {
            pre_helpers.insert((*p, name.to_string()), segs.join("::"));
        }
    }

    let mut found = Found::default();
    let mut used_names: HashSet<String> = HashSet::new();
    for (id, segs) in entries {
        let Some(item) = krate.index.get(&id) else { continue };
        let ItemEnum::Function(f) = &item.inner else { continue };
        // `__`-prefixed names are macro and contract plumbing, not an API
        if item.visibility != Visibility::Public || segs.last().is_some_and(|n| n.starts_with("__")) || item.name.as_deref().is_some_and(|n| n.starts_with("__")) {
            continue;
        }
        let path = segs.join("::");
        if d.is_kfuzz_harness(f) {
            continue; // generated by #[kfuzz::harness]: not a function to fuzz
        }
        if listed(&cfg.skip, &d.name, &path) {
            found.skipped.push(Skip { path, reason: "skipped by kfuzz.toml".into() });
            continue;
        }
        if hand.contains(&path) {
            found.skipped.push(Skip { path, reason: "has a hand-written #[kfuzz::harness]".into() });
            continue;
        }
        let type_path = segs[..segs.len() - 1].join("::");
        match d.classify(f, owner.get(&id).map(|t| (*t, type_path.as_str()))) {
            Err(reason) => found.skipped.push(Skip { path, reason }),
            Ok(Shape { receiver, args, is_async }) => {
                let mut name = format!("auto_{}", segs.join("__"));
                while !used_names.insert(name.clone()) {
                    name.push('_');
                }
                let expect_panic = listed(&cfg.expect_panic, &d.name, &path) || documents_panics(item.docs.as_deref());
                let pre = parent.get(&id).zip(item.name.clone()).and_then(|(p, n)| pre_helpers.get(&(*p, n))).cloned();
                let expect_hang = listed(&cfg.expect_hang, &d.name, &path);
                found.targets.push(Target { path, name, receiver, args, pre, is_async, expect_panic, expect_hang });
            }
        }
    }
    found
}

fn crate_name(krate: &Crate) -> String {
    krate.index.get(&krate.root).and_then(|i| i.name.clone()).unwrap_or_default()
}

fn has_type_params(g: &Generics) -> bool {
    g.params.iter().any(|p| !matches!(p.kind, GenericParamDefKind::Lifetime { .. }))
}

/// A rustdoc `# Panics` section: the author says this function panics on bad input.
fn documents_panics(docs: Option<&str>) -> bool {
    docs.is_some_and(|d| d.lines().any(|l| l.trim().eq_ignore_ascii_case("# panics")))
}

/// The bounds a `String` and a `Vec<u8>` both meet, whatever their arguments.
const MET_BY_BOTH: &[&str] = &[
    "core::clone::Clone",
    "core::cmp::Eq",
    "core::cmp::Ord",
    "core::cmp::PartialEq",
    "core::cmp::PartialOrd",
    "core::default::Default",
    "core::fmt::Debug",
    "core::hash::Hash",
    "core::marker::Send",
    "core::marker::Sized",
    "core::marker::Sync",
    "core::marker::Unpin",
    "core::panic::unwind_safe::RefUnwindSafe",
    "core::panic::unwind_safe::UnwindSafe",
];

/// What a fuzz target needs to know about a signature.
#[derive(Debug, PartialEq)]
struct Shape {
    receiver: Option<Receiver>,
    args: Vec<Arg>,
    is_async: bool,
}

struct Discovery<'a> {
    k: &'a Crate,
    name: String,
}

impl Discovery<'_> {
    fn item(&self, id: &Id) -> Option<&Item> {
        self.k.index.get(id)
    }

    /// Collects the public functions and types reachable from module `id`, with the
    /// public path each is reachable by. `stack` breaks re-export cycles.
    fn walk(&self, id: Id, path: &mut Vec<String>, stack: &mut Vec<Id>, fns: &mut Vec<(Id, Vec<String>)>, types: &mut Vec<(Id, Vec<String>)>) {
        let Some(Item { inner: ItemEnum::Module(m), .. }) = self.item(&id) else { return };
        if stack.contains(&id) || stack.len() > 16 {
            return;
        }
        stack.push(id);
        for child in &m.items {
            let Some(item) = self.item(child) else { continue };
            match &item.inner {
                ItemEnum::Module(_) if item.visibility == Visibility::Public => {
                    path.push(item.name.clone().unwrap_or_default());
                    self.walk(*child, path, stack, fns, types);
                    path.pop();
                }
                ItemEnum::Function(_) if item.visibility == Visibility::Public => {
                    fns.push((*child, with(path, item.name.as_deref())));
                }
                ItemEnum::Struct(_) | ItemEnum::Enum(_) if item.visibility == Visibility::Public => {
                    types.push((*child, with(path, item.name.as_deref())));
                }
                ItemEnum::Use(u) if item.visibility == Visibility::Public => {
                    let Some(target) = u.id.as_ref().and_then(|t| self.item(t).map(|i| (t, i))) else { continue };
                    match &target.1.inner {
                        ItemEnum::Function(_) if !u.is_glob => fns.push((*target.0, with(path, Some(&u.name)))),
                        // `pub use Enum::*` re-exports the variants, not the enum
                        ItemEnum::Struct(_) | ItemEnum::Enum(_) if !u.is_glob => types.push((*target.0, with(path, Some(&u.name)))),
                        ItemEnum::Module(_) if u.is_glob => self.walk(*target.0, path, stack, fns, types),
                        ItemEnum::Module(_) => {
                            path.push(u.name.clone());
                            self.walk(*target.0, path, stack, fns, types);
                            path.pop();
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        stack.pop();
    }

    /// True for the `pub fn check_x(input: &mut kfuzz::Input)` that `#[kfuzz::harness]` writes.
    fn is_kfuzz_harness(&self, f: &Function) -> bool {
        f.sig.inputs.first().is_some_and(|(_, t)| match t {
            Type::BorrowedRef { type_, is_mutable: true, .. } => {
                matches!(&**type_, Type::ResolvedPath(p) if self.canonical(&p.id).is_some_and(|c| c.starts_with("kfuzz::") && c.ends_with("::Input")))
            }
            _ => false,
        })
    }

    fn canonical(&self, id: &Id) -> Option<String> {
        self.k.paths.get(id).map(|s| s.path.join("::"))
    }

    /// Does `f` return an `impl Future`? Such a function is awaited like an `async fn`.
    fn returns_future(&self, f: &Function) -> bool {
        let Some(Type::ImplTrait(bounds)) = &f.sig.output else { return false };
        bounds.iter().any(|b| match b {
            GenericBound::TraitBound { trait_, .. } => self.canonical(&trait_.id).is_some_and(|c| c.starts_with("core::future::") && c.ends_with("::Future")),
            _ => false,
        })
    }

    /// The functions of the inherent impls of the type `id`, those over type parameters
    /// left out: there is nothing to instantiate them with.
    fn inherent_items(&self, id: Id) -> Vec<Id> {
        let Some((_, impls)) = self.type_parts(id) else { return Vec::new() };
        impls
            .iter()
            .filter_map(|i| match self.item(i).map(|i| &i.inner) {
                Some(ItemEnum::Impl(imp)) => Some(imp),
                _ => None,
            })
            .filter(|imp| imp.trait_.is_none() && !imp.is_synthetic && imp.blanket_impl.is_none() && !imp.is_negative)
            .filter(|imp| !has_type_params(&imp.generics))
            .flat_map(|imp| imp.items.iter().copied())
            .collect()
    }

    fn type_parts(&self, id: Id) -> Option<(&Generics, &[Id])> {
        match &self.item(&id)?.inner {
            ItemEnum::Struct(s) => Some((&s.generics, &s.impls)),
            ItemEnum::Enum(e) => Some((&e.generics, &e.impls)),
            _ => None,
        }
    }

    /// Is `ty` the type `id`, written as `Self` or by name?
    fn is_self(&self, ty: &Type, id: Id) -> bool {
        match ty {
            Type::Generic(n) => n == "Self",
            Type::ResolvedPath(p) => p.id == id,
            _ => false,
        }
    }

    /// How a target can build a value of the type `id`: its `new()`, else its `Default`.
    fn constructor(&self, id: Id, name: &str) -> Result<Make, String> {
        let Some((generics, impls)) = self.type_parts(id) else { return Err(format!("`{name}` is not a struct or an enum")) };
        if has_type_params(generics) {
            return Err(format!("`{name}` is generic"));
        }
        let new = self.inherent_items(id).iter().filter_map(|i| self.item(i)).any(|item| {
            let ItemEnum::Function(f) = &item.inner else { return false };
            item.name.as_deref() == Some("new")
                && item.visibility == Visibility::Public
                && !f.header.is_unsafe
                && !f.header.is_async
                && matches!(f.header.abi, rustdoc_types::Abi::Rust)
                && !has_type_params(&f.generics)
                && f.sig.inputs.is_empty()
                && f.sig.output.as_ref().is_some_and(|t| self.is_self(t, id))
        });
        if new {
            return Ok(Make::New);
        }
        let default = impls.iter().any(|i| match self.item(i).map(|i| &i.inner) {
            Some(ItemEnum::Impl(imp)) => !imp.is_negative && imp.trait_.as_ref().is_some_and(|t| self.canonical(&t.id).as_deref() == Some("core::default::Default")),
            _ => false,
        });
        if default {
            return Ok(Make::Default);
        }
        Err(format!("`{name}` has no public `new()` without arguments that returns it, and does not implement `Default`"))
    }

    /// The value to call a method on whose `self` is written as `ty`.
    fn receiver(&self, ty: &Type, owner: Option<(Id, &str)>) -> Result<Receiver, String> {
        let Some((id, name)) = owner else { return Err("not in an inherent impl".into()) };
        let takes = match ty {
            t if self.is_self(t, id) => SelfKind::Value,
            Type::BorrowedRef { lifetime: Some(l), .. } if l == "'static" => return Err("a `&'static` receiver cannot be built".into()),
            Type::BorrowedRef { type_, is_mutable, .. } if self.is_self(type_, id) => {
                if *is_mutable {
                    SelfKind::RefMut
                } else {
                    SelfKind::Ref
                }
            }
            _ => return Err("only `self`, `&self` and `&mut self` are supported".into()),
        };
        Ok(Receiver { make: self.constructor(id, name)?, takes })
    }

    /// How to fuzz `f`, or why it cannot be. `owner`: the type whose impl `f` is in, and
    /// its path.
    fn classify(&self, f: &Function, owner: Option<(Id, &str)>) -> Result<Shape, String> {
        if f.header.is_unsafe {
            return Err("unsafe".into());
        }
        if !matches!(f.header.abi, rustdoc_types::Abi::Rust) {
            return Err("not a Rust-ABI function".into());
        }
        if f.sig.is_c_variadic {
            return Err("variadic".into());
        }
        let is_async = f.header.is_async || self.returns_future(f);
        let (receiver, params) = match f.sig.inputs.split_first() {
            Some(((name, ty), rest)) if name == "self" => {
                // one run on one value, unless the scheduler's seed varies an async one
                if rest.is_empty() && !is_async {
                    return Err("takes only `self`: nothing for the fuzzer to vary".into());
                }
                (Some(self.receiver(ty, owner).map_err(|why| format!("takes `self`: {why}"))?), rest)
            }
            _ => (None, f.sig.inputs.as_slice()),
        };
        self.check_generics(&f.generics, params)?;
        let args = params.iter().map(|(name, ty)| self.arg(ty, &f.generics).map_err(|why| format!("parameter `{name}`: {why}"))).collect::<Result<Vec<_>, _>>()?;
        Ok(Shape { receiver, args, is_async })
    }

    /// A target can only choose a type parameter that is the type of an argument, or what
    /// an argument refers to. [`Self::arg`] then looks at its bounds.
    fn check_generics(&self, g: &Generics, params: &[(String, Type)]) -> Result<(), String> {
        let mut declared = HashSet::new();
        for p in &g.params {
            match &p.kind {
                GenericParamDefKind::Lifetime { .. } => {}
                GenericParamDefKind::Const { .. } => return Err(format!("generic: const parameter `{}`", p.name)),
                // `impl Trait`: the parameter is written where it is used
                GenericParamDefKind::Type { is_synthetic: true, .. } => {}
                GenericParamDefKind::Type { .. } => {
                    let used = params.iter().any(|(_, t)| match t {
                        Type::BorrowedRef { type_, .. } => matches!(&**type_, Type::Generic(n) if *n == p.name),
                        other => matches!(other, Type::Generic(n) if *n == p.name),
                    });
                    if !used {
                        return Err(format!("generic: `{}` is not the type of any argument", p.name));
                    }
                    declared.insert(p.name.as_str());
                }
            }
        }
        // a bound on anything else would go unchecked, and the target might not compile
        let read = g.where_predicates.iter().all(|w| match w {
            WherePredicate::LifetimePredicate { .. } => true,
            WherePredicate::BoundPredicate { type_: Type::Generic(n), .. } => n == "Self" || declared.contains(n.as_str()),
            _ => false,
        });
        if read {
            Ok(())
        } else {
            Err("generic: a `where` clause on something other than a type parameter".into())
        }
    }

    fn arg(&self, ty: &Type, generics: &Generics) -> Result<Arg, String> {
        let (inner, borrowed) = match ty {
            // what the target decodes lives only as long as one run
            Type::BorrowedRef { lifetime: Some(l), .. } if l == "'static" => return Err("a `&'static` reference cannot be built".into()),
            Type::BorrowedRef { type_, is_mutable, .. } => (&**type_, Some(*is_mutable)),
            other => (other, None),
        };
        let bounds: Option<(String, Vec<&GenericBound>)> = match inner {
            Type::ImplTrait(bounds) => Some(("`impl Trait`".into(), bounds.iter().collect())),
            Type::Generic(n) if n != "Self" => Some((format!("generic parameter `{n}`"), bounds_of(n, generics))),
            _ => None,
        };
        if let Some((what, bounds)) = bounds {
            let ty = self.concrete(&what, &bounds)?;
            return Ok(match borrowed {
                None => Arg::Named(ty),
                Some(mutable) => Arg::RefNamed { ty, mutable },
            });
        }
        match (inner, borrowed) {
            (Type::Primitive(p), Some(mutable)) if p == "str" => {
                if mutable {
                    Err("`&mut str` cannot be built".into())
                } else {
                    Ok(Arg::RefStr)
                }
            }
            (Type::Slice(elem), Some(mutable)) => {
                self.decodable(elem, 0)?;
                Ok(Arg::RefSlice { mutable })
            }
            (inner, borrowed) => {
                self.decodable(inner, 0)?;
                Ok(match borrowed {
                    None => Arg::Owned,
                    Some(mutable) => Arg::Ref { mutable },
                })
            }
        }
    }

    /// The type that meets all of `bounds`, the bounds of `what`. `Vec<u8>` where both
    /// would do: it can hold any bytes, a `String` only UTF-8.
    fn concrete(&self, what: &str, bounds: &[&GenericBound]) -> Result<Concrete, String> {
        // which of the two still meets every bound, and whether any bound asks for either
        let (mut string, mut bytes, mut asked) = (true, true, false);
        for bound in bounds {
            // an owned `String` or `Vec<u8>` outlives any lifetime
            let GenericBound::TraitBound { trait_, modifier, .. } = bound else { continue };
            if *modifier == TraitBoundModifier::Maybe {
                continue; // `?Sized`
            }
            let canon = self.canonical(&trait_.id).unwrap_or_default();
            let to = first_type_arg(trait_.args.as_deref());
            if to.is_none() && MET_BY_BOTH.contains(&canon.as_str()) {
                continue;
            }
            if to.is_none() && matches!(canon.as_str(), "core::fmt::Display" | "alloc::string::ToString") {
                bytes = false;
                continue;
            }
            // what the argument of `AsRef<..>` and friends is
            let target = match to {
                Some(Type::Primitive(p)) => p.clone(),
                Some(Type::Slice(t)) if is_u8(t) => "[u8]".to_string(),
                Some(Type::ResolvedPath(p)) => match self.canonical(&p.id).unwrap_or_default().as_str() {
                    "alloc::vec::Vec" if first_type_arg(p.args.as_deref()).is_some_and(is_u8) => "Vec<u8>".to_string(),
                    "alloc::string::String" => "String".to_string(),
                    "std::path::Path" | "std::path::PathBuf" | "std::ffi::OsStr" | "std::ffi::OsString" | "std::ffi::os_str::OsStr" | "std::ffi::os_str::OsString" => {
                        // a function that takes a path may well create or delete what is there
                        return Err(format!("{what}: a file name, which kfuzz does not make up"));
                    }
                    _ => p.path.clone(),
                },
                _ => "..".to_string(),
            };
            let (by_string, by_bytes) = match (canon.as_str(), target.as_str()) {
                ("core::convert::AsRef", "str") | ("core::borrow::Borrow", "str") | ("core::convert::Into", "String") => (true, false),
                ("core::convert::AsRef", "[u8]") | ("core::convert::Into", "Vec<u8>") => (true, true),
                ("core::borrow::Borrow", "[u8]") => (false, true),
                _ => {
                    let name = trait_.path.rsplit("::").next().unwrap_or(&trait_.path);
                    let arg = if to.is_some() { format!("<{target}>") } else { String::new() };
                    return Err(format!("{what}: kfuzz cannot meet the bound `{name}{arg}`"));
                }
            };
            asked = true;
            string &= by_string;
            bytes &= by_bytes;
        }
        match (asked, bytes, string) {
            (false, ..) => Err(format!("{what} has no bound kfuzz can decode (`AsRef<str>`, `AsRef<[u8]>`, `Into<String>`, `Into<Vec<u8>>`)")),
            (true, true, _) => Ok(Concrete::Bytes),
            (true, false, true) => Ok(Concrete::String),
            (true, false, false) => Err(format!("{what}: neither `String` nor `Vec<u8>` meets all its bounds")),
        }
    }

    /// Can `kfuzz::Arbitrary` build a value of this type?
    fn decodable(&self, ty: &Type, depth: usize) -> Result<(), String> {
        if depth > 8 {
            return Err("type nested too deeply".into());
        }
        match ty {
            Type::Primitive(p) => match p.as_str() {
                "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "f32" | "f64" | "bool" | "char" => Ok(()),
                other => Err(format!("`{other}` cannot be built by value")),
            },
            Type::Tuple(ts) => {
                if ts.len() > 4 {
                    return Err("tuple of more than 4 elements".into());
                }
                ts.iter().try_for_each(|t| self.decodable(t, depth + 1))
            }
            Type::Array { type_, len } => match len.trim().parse::<usize>() {
                Ok(n) if n <= 4096 => self.decodable(type_, depth + 1),
                Ok(n) => Err(format!("array of {n} elements")),
                Err(_) => Err(format!("array length `{len}` is not a literal")),
            },
            Type::ResolvedPath(p) => self.decodable_path(p, depth),
            Type::BorrowedRef { .. } => Err("a reference inside another type".into()),
            Type::Slice(_) => Err("a slice by value".into()),
            Type::Generic(n) if n == "Self" => Err("`Self` as a parameter is not supported".into()),
            Type::Generic(n) => Err(format!("generic parameter `{n}` inside another type")),
            Type::ImplTrait(_) => Err("`impl Trait` inside another type".into()),
            Type::DynTrait(_) => Err("`dyn Trait`".into()),
            Type::FunctionPointer(_) => Err("function pointer".into()),
            Type::RawPointer { .. } => Err("raw pointer".into()),
            Type::QualifiedPath { name, .. } => Err(format!("associated type `{name}`")),
            Type::Infer | Type::Pat { .. } => Err("unsupported type".into()),
        }
    }

    fn decodable_path(&self, p: &rustdoc_types::Path, depth: usize) -> Result<(), String> {
        let first_arg = || first_type_arg(p.args.as_deref());
        let canon = self.canonical(&p.id).unwrap_or_default();
        match canon.as_str() {
            "alloc::string::String" => return Ok(()),
            "core::option::Option" | "alloc::vec::Vec" => return first_arg().map_or(Err("missing type argument".into()), |t| self.decodable(t, depth + 1)),
            "alloc::boxed::Box" => {
                return match first_arg() {
                    Some(Type::Slice(t)) => self.decodable(t, depth + 1),
                    Some(t) => self.decodable(t, depth + 1),
                    None => Err("missing type argument".into()),
                }
            }
            _ => {}
        }
        // a type defined in this crate
        let Some(item) = self.item(&p.id) else {
            return Err(format!("type `{}` is not defined in this crate and has no `kfuzz::Arbitrary`", if canon.is_empty() { &p.path } else { &canon }));
        };
        match &item.inner {
            ItemEnum::Struct(s) => self.local_type(&p.path, &s.generics, &s.impls),
            ItemEnum::Enum(e) => self.local_type(&p.path, &e.generics, &e.impls),
            ItemEnum::TypeAlias(a) if !has_type_params(&a.generics) => self.decodable(&a.type_, depth + 1),
            _ => Err(format!("type `{}` cannot be built", p.path)),
        }
    }

    fn local_type(&self, name: &str, generics: &rustdoc_types::Generics, impls: &[Id]) -> Result<(), String> {
        if has_type_params(generics) {
            return Err(format!("generic type `{name}`"));
        }
        let derives = impls.iter().any(|i| match self.item(i).map(|i| &i.inner) {
            Some(ItemEnum::Impl(imp)) => imp
                .trait_
                .as_ref()
                .and_then(|t| self.canonical(&t.id))
                .is_some_and(|c| c.starts_with("kfuzz::") && c.ends_with("::Arbitrary")),
            _ => false,
        });
        if derives {
            Ok(())
        } else {
            Err(format!("`{name}` does not implement `kfuzz::Arbitrary` (add `#[derive(kfuzz::Arbitrary)]`)"))
        }
    }
}

/// The first type among the generic arguments: the `T` of `Vec<T>` or `AsRef<T>`.
fn first_type_arg(args: Option<&GenericArgs>) -> Option<&Type> {
    match args {
        Some(GenericArgs::AngleBracketed { args, .. }) => args.iter().find_map(|a| match a {
            GenericArg::Type(t) => Some(t),
            _ => None,
        }),
        _ => None,
    }
}

fn is_u8(ty: &Type) -> bool {
    matches!(ty, Type::Primitive(p) if p == "u8")
}

/// The bounds of the type parameter `name`, written on it or in the `where` clause.
fn bounds_of<'g>(name: &str, g: &'g Generics) -> Vec<&'g GenericBound> {
    let on_it = g.params.iter().filter(|p| p.name == name).filter_map(|p| match &p.kind {
        GenericParamDefKind::Type { bounds, .. } => Some(bounds),
        _ => None,
    });
    let in_where = g.where_predicates.iter().filter_map(|w| match w {
        WherePredicate::BoundPredicate { type_: Type::Generic(n), bounds, .. } if n == name => Some(bounds),
        _ => None,
    });
    on_it.chain(in_where).flatten().collect()
}

fn with(path: &[String], name: Option<&str>) -> Vec<String> {
    let mut p = path.to_vec();
    p.extend(name.map(String::from));
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_compared_without_the_crate_prefix() {
        assert_eq!(normalize("my_crate::m::f", "my_crate"), "m::f");
        assert_eq!(normalize("crate::m::f", "my_crate"), "m::f");
        assert_eq!(normalize("self::f", "my_crate"), "f");
        assert_eq!(normalize("m::f", "my_crate"), "m::f");
        assert!(listed(&["crate::S::new".into()], "my_crate", "S::new"));
        assert!(!listed(&["S::new".into()], "my_crate", "S::newer"));
    }

    #[test]
    fn the_config_takes_its_lists_and_rejects_everything_else() {
        let c = Config::parse("skip = [\"a::b\"]\nexpect_panic = [\"c\", \"D::e\"]\nexpect_hang = [\"serve\"]\ninstrument = [\"my-core\"]\n").unwrap();
        assert_eq!(c, Config { skip: vec!["a::b".into()], expect_panic: vec!["c".into(), "D::e".into()], expect_hang: vec!["serve".into()], instrument: vec!["my-core".into()], ..Config::default() });
        assert_eq!(Config::parse("").unwrap(), Config::default());
        assert!(Config::parse("skp = []").unwrap_err().contains("unknown key `skp`"));
        assert!(Config::parse("skip = \"a\"").unwrap_err().contains("must be a list of strings"));
        assert!(Config::parse("skip = [1]").unwrap_err().contains("must be a list of strings"));
        assert!(Config::parse("skip = [").unwrap_err().contains("kfuzz.toml"));
        let c = Config::parse("deny = [\"dyn-call\", \"recursion\"]\nallow = [\"m::f\"]").unwrap();
        assert_eq!((c.deny, c.allow), (vec![Category::DynCall, Category::Recursion], vec!["m::f".to_string()]));
        let unknown = Config::parse("deny = [\"unsafe\"]").unwrap_err();
        assert!(unknown.contains("no category `unsafe`") && unknown.contains("dyn-call"), "{unknown}");
        let gap = Config::parse("deny = [\"slice-length\"]").unwrap_err();
        assert!(gap.contains("gap in kfuzz") && !gap.contains("slice-length,"), "{gap}");
    }

    #[test]
    fn rustdoc_json_of_another_format_version_is_refused_and_says_what_to_do() {
        let dir = std::env::temp_dir().join(format!("kfuzz-auto-format-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let json = dir.join("old.json");
        fs::write(&json, "{\"format_version\": 1}").unwrap();
        let err = load(&json).unwrap_err();
        assert!(err.contains("format 1") && err.contains(&format!("format {FORMAT_VERSION}")) && err.contains("rustdoc-types"), "{err}");
        fs::write(&json, "{}").unwrap();
        assert!(load(&json).unwrap_err().contains("format 0"));
        fs::write(&json, "not json").unwrap();
        assert!(load(&json).unwrap_err().contains("old.json"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_harness_is_selected_by_name_or_by_path() {
        assert!(matches("auto_m__f", "c", "auto_m__f", "m::f"));
        assert!(matches("m::f", "c", "auto_m__f", "m::f"));
        assert!(matches("c::m::f", "c", "auto_m__f", "m::f"));
        assert!(!matches("m::g", "c", "auto_m__f", "m::f"));
    }

    #[test]
    fn the_list_round_trips() {
        let dir = std::env::temp_dir().join(format!("kfuzz-auto-list-{}", std::process::id()));
        fs::create_dir_all(dir.join("fuzz")).unwrap();
        assert!(read_list(&dir).is_empty(), "no file, no targets");
        let t = |name: &str, path: &str, expect_panic| Target { path: path.into(), name: name.into(), receiver: None, args: vec![], pre: None, is_async: false, expect_panic, expect_hang: false };
        write_list(&dir, &[t("auto_f", "f", false), t("auto_S__new", "S::new", true)]).unwrap();
        assert_eq!(
            read_list(&dir),
            [
                Listed { name: "auto_f".into(), path: "f".into(), expect_panic: false },
                Listed { name: "auto_S__new".into(), path: "S::new".into(), expect_panic: true },
            ]
        );
        clear_list(&dir);
        assert!(read_list(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panics_heading_marks_the_function_as_expected_to_panic() {
        assert!(documents_panics(Some("Does a thing.\n\n# Panics\n\nWhen empty.")));
        assert!(documents_panics(Some("  # panics")));
        assert!(!documents_panics(Some("Panics are fine here.")));
        assert!(!documents_panics(Some("## Panics later")));
        assert!(!documents_panics(None));
    }

    // ---- discovery, on crates written out as rustdoc would describe them

    use serde_json::{json, Value};

    fn item(id: u32, name: Option<&str>, inner: Value) -> Value {
        json!({"id": id, "crate_id": 0, "name": name, "span": null, "visibility": "public", "docs": null, "links": {}, "attrs": [], "deprecation": null, "inner": inner})
    }

    /// The crate `c`: `top` are the ids in its root module, `items` everything local.
    fn crate_of(top: &[u32], items: Vec<Value>) -> Crate {
        let root = item(0, Some("c"), json!({"module": {"is_crate": true, "items": top, "is_stripped": false}}));
        let index: serde_json::Map<String, Value> = std::iter::once(root).chain(items).map(|i| (i["id"].to_string(), i)).collect();
        let external = [
            (100, "core::convert::AsRef"),
            (101, "core::convert::Into"),
            (102, "core::clone::Clone"),
            (103, "core::default::Default"),
            (104, "alloc::string::String"),
            (105, "alloc::vec::Vec"),
            (106, "std::path::Path"),
            (107, "core::borrow::Borrow"),
            (108, "core::fmt::Display"),
            (109, "std::io::Read"),
            (110, "alloc::boxed::Box"),
        ];
        let paths: serde_json::Map<String, Value> = external.iter().map(|(id, p)| (id.to_string(), json!({"crate_id": 1, "path": p.split("::").collect::<Vec<_>>(), "kind": "trait"}))).collect();
        serde_json::from_value(json!({"root": 0, "crate_version": null, "includes_private": false, "index": index, "paths": paths, "external_crates": {}, "target": {"triple": "", "target_features": []}, "format_version": FORMAT_VERSION})).unwrap()
    }

    fn function(inputs: &[(&str, Value)], output: Value, params: Value, wheres: Value) -> Value {
        json!({"function": {"sig": {"inputs": inputs, "output": output, "is_c_variadic": false}, "generics": {"params": params, "where_predicates": wheres}, "header": {"is_const": false, "is_unsafe": false, "is_async": false, "abi": "Rust"}, "has_body": true}})
    }

    fn plain(inputs: &[(&str, Value)]) -> Value {
        function(inputs, json!(null), json!([]), json!([]))
    }

    fn path(id: u32, name: &str, arg: Option<Value>) -> Value {
        json!({"path": name, "id": id, "args": arg.map(|a| json!({"angle_bracketed": {"args": [{"type": a}], "constraints": []}}))})
    }

    fn bound(id: u32, name: &str, arg: Option<Value>) -> Value {
        json!({"trait_bound": {"trait": path(id, name, arg), "generic_params": [], "modifier": "none"}})
    }

    fn maybe_sized() -> Value {
        json!({"trait_bound": {"trait": path(120, "Sized", None), "generic_params": [], "modifier": "maybe"}})
    }

    fn str_() -> Value {
        json!({"primitive": "str"})
    }
    fn u8_() -> Value {
        json!({"primitive": "u8"})
    }
    fn bytes() -> Value {
        json!({"slice": u8_()})
    }
    fn string() -> Value {
        json!({"resolved_path": path(104, "String", None)})
    }
    fn vec_u8() -> Value {
        json!({"resolved_path": path(105, "Vec", Some(u8_()))})
    }
    fn generic(name: &str) -> Value {
        json!({"generic": name})
    }
    fn refer(mutable: bool, to: Value) -> Value {
        json!({"borrowed_ref": {"lifetime": null, "is_mutable": mutable, "type": to}})
    }
    fn impl_trait(bounds: &[Value]) -> Value {
        json!({"impl_trait": bounds})
    }
    fn type_param(name: &str, bounds: &[Value]) -> Value {
        json!({"name": name, "kind": {"type": {"bounds": bounds, "default": null, "is_synthetic": false}}})
    }

    fn as_ref(arg: Value) -> Value {
        bound(100, "AsRef", Some(arg))
    }
    fn into(arg: Value) -> Value {
        bound(101, "Into", Some(arg))
    }

    /// The one free function `f`, as `discover` sees it: its arguments, or why it is skipped.
    fn free(f: Value) -> Result<Vec<Arg>, String> {
        let found = discover(&crate_of(&[1], vec![item(1, Some("f"), f)]), &Config::default(), &[]);
        match (found.targets.as_slice(), found.skipped.as_slice()) {
            ([t], []) => Ok(t.args.clone()),
            ([], [s]) => Err(s.reason.clone()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_generic_parameter_is_built_as_the_string_or_the_bytes_its_bounds_accept() {
        use Concrete::{Bytes, String as Text};
        let by_impl = plain(&[
            ("a", impl_trait(&[as_ref(str_())])),
            ("b", refer(false, impl_trait(&[as_ref(bytes())]))),
            ("c", impl_trait(&[into(string()), bound(102, "Clone", None)])),
            ("d", impl_trait(&[into(vec_u8())])),
            ("e", impl_trait(&[bound(107, "Borrow", Some(str_()))])),
        ]);
        assert_eq!(free(by_impl).unwrap(), [Arg::Named(Text), Arg::RefNamed { ty: Bytes, mutable: false }, Arg::Named(Text), Arg::Named(Bytes), Arg::Named(Text)]);

        // bounds on the parameter and in the `where` clause count together
        let by_name = function(
            &[("i", refer(true, generic("I"))), ("j", generic("J")), ("k", generic("J")), ("l", generic("L"))],
            json!(null),
            json!([type_param("I", &[as_ref(bytes()), maybe_sized()]), type_param("J", &[as_ref(str_())]), type_param("L", &[as_ref(bytes())])]),
            json!([
                {"bound_predicate": {"type": generic("J"), "bounds": [as_ref(bytes()), {"outlives": "'static"}], "generic_params": []}},
                {"bound_predicate": {"type": generic("L"), "bounds": [bound(108, "Display", None)], "generic_params": []}},
            ]),
        );
        assert_eq!(free(by_name).unwrap(), [Arg::RefNamed { ty: Bytes, mutable: true }, Arg::Named(Text), Arg::Named(Text), Arg::Named(Text)]);
    }

    #[test]
    fn a_generic_kfuzz_cannot_choose_a_type_for_is_skipped_and_says_why() {
        let one = |ty: Value| plain(&[("x", ty)]);
        let named = |ty: Value, params: Value, wheres: Value| function(&[("x", ty)], json!(null), params, wheres);
        let t = |bounds: &[Value]| json!([type_param("T", bounds)]);
        let path_ref = as_ref(json!({"resolved_path": path(106, "Path", None)}));
        for (f, why) in [
            (named(generic("T"), t(&[]), json!([])), "parameter `x`: generic parameter `T` has no bound kfuzz can decode"),
            (one(impl_trait(&[bound(102, "Clone", None)])), "parameter `x`: `impl Trait` has no bound"),
            (one(impl_trait(&[path_ref])), "a file name, which kfuzz does not make up"),
            (one(impl_trait(&[bound(109, "std::io::Read", None)])), "kfuzz cannot meet the bound `Read`"),
            (one(impl_trait(&[as_ref(json!({"primitive": "u32"}))])), "kfuzz cannot meet the bound `AsRef<u32>`"),
            (one(impl_trait(&[as_ref(str_()), bound(107, "Borrow", Some(bytes()))])), "neither `String` nor `Vec<u8>` meets all its bounds"),
            (one(json!({"slice": impl_trait(&[as_ref(str_())])})), "a slice by value"),
            (one(refer(false, json!({"slice": impl_trait(&[as_ref(str_())])}))), "`impl Trait` inside another type"),
            (named(refer(false, json!({"slice": generic("T")})), t(&[as_ref(str_())]), json!([])), "generic: `T` is not the type of any argument"),
            (function(&[], generic("T"), t(&[]), json!([])), "generic: `T` is not the type of any argument"),
            (named(u8_(), json!([{"name": "N", "kind": {"const": {"type": u8_(), "default": null}}}]), json!([])), "generic: const parameter `N`"),
            (
                named(generic("T"), t(&[as_ref(str_())]), json!([{"bound_predicate": {"type": u8_(), "bounds": [into(generic("T"))], "generic_params": []}}])),
                "generic: a `where` clause on something other than a type parameter",
            ),
            (one(json!({"borrowed_ref": {"lifetime": "'static", "is_mutable": false, "type": str_()}})), "a `&'static` reference cannot be built"),
        ] {
            let said = free(f).expect_err(why);
            assert!(said.contains(why), "want `{why}`, got `{said}`");
        }
    }

    /// A struct: name, generic parameters, functions of its inherent impl, `Default` or not.
    type Ty<'a> = (&'a str, Value, Vec<(&'a str, Value)>, bool);

    /// The crate `c` with these structs.
    fn types(types: &[Ty]) -> Found {
        let (mut top, mut items, mut next) = (Vec::new(), Vec::new(), 1);
        for (name, params, fns, default) in types {
            let (id, inherent, trait_impl) = (next, next + 1, next + 2);
            next += 3;
            // `@` stands for the type itself in a signature
            let for_ = json!({"resolved_path": path(id, name, None)});
            let mut methods = Vec::new();
            for (fname, f) in fns {
                let f = serde_json::from_str(&f.to_string().replace("\"@\"", &for_.to_string())).unwrap();
                items.push(item(next, Some(fname), f));
                methods.push(next);
                next += 1;
            }
            let imp = |trait_: Value, items: &[u32]| json!({"impl": {"is_unsafe": false, "generics": {"params": [], "where_predicates": []}, "provided_trait_methods": [], "trait": trait_, "for": for_, "items": items, "is_negative": false, "is_synthetic": false, "blanket_impl": null}});
            let mut impls = vec![inherent];
            items.push(item(inherent, None, imp(json!(null), &methods)));
            if *default {
                impls.push(trait_impl);
                items.push(item(trait_impl, None, imp(path(103, "Default", None), &[])));
            }
            items.push(item(id, Some(name), json!({"struct": {"kind": "unit", "generics": {"params": params, "where_predicates": []}, "impls": impls}})));
            top.push(id);
        }
        discover(&crate_of(&top, items), &Config::default(), &[])
    }

    fn me() -> Value {
        refer(false, generic("Self"))
    }
    fn new_returning(output: Value) -> Value {
        function(&[], output, json!([]), json!([]))
    }

    #[test]
    fn a_method_is_fuzzed_when_its_type_has_a_new_or_a_default() {
        let parse = function(&[("self", me()), ("input", generic("I"))], json!(null), json!([type_param("I", &[as_ref(bytes())])]), json!([]));
        // nothing but `self`, and async: the scheduler's seed still varies the runs
        let mut flush = plain(&[("self", me())]);
        flush["function"]["header"]["is_async"] = json!(true);
        let found = types(&[
            (
                "Parser",
                json!([]),
                vec![
                    ("new", new_returning(generic("Self"))),
                    ("parse", parse),
                    ("push", plain(&[("self", refer(true, generic("Self"))), ("b", u8_())])),
                    ("finish", plain(&[("self", generic("Self")), ("n", u8_())])),
                    // `self: &Parser`, the type by name
                    ("named", plain(&[("self", refer(false, json!("@"))), ("n", u8_())])),
                    ("flush", flush),
                    ("len", plain(&[("self", me())])),
                ],
                true,
            ),
            ("Options", json!([]), vec![("get", plain(&[("self", me()), ("n", u8_())]))], true),
            // a `new` that takes something is not used, and `Default` is
            ("Buffer", json!([]), vec![("new", plain(&[("n", u8_())])), ("at", plain(&[("self", me()), ("n", u8_())]))], true),
        ]);
        let got: Vec<(&str, Option<Receiver>)> = found.targets.iter().map(|t| (t.path.as_str(), t.receiver)).collect();
        let on = |make, takes| Some(Receiver { make, takes });
        assert_eq!(
            got,
            [
                ("Buffer::at", on(Make::Default, SelfKind::Ref)),
                ("Buffer::new", None),
                ("Options::get", on(Make::Default, SelfKind::Ref)),
                ("Parser::finish", on(Make::New, SelfKind::Value)),
                ("Parser::flush", on(Make::New, SelfKind::Ref)),
                ("Parser::named", on(Make::New, SelfKind::Ref)),
                ("Parser::new", None),
                ("Parser::parse", on(Make::New, SelfKind::Ref)),
                ("Parser::push", on(Make::New, SelfKind::RefMut)),
            ],
            "{:?}",
            found.skipped
        );
        let parse = found.targets.iter().find(|t| t.path == "Parser::parse").unwrap();
        assert_eq!((parse.name.as_str(), parse.args.as_slice()), ("auto_Parser__parse", &[Arg::Named(Concrete::Bytes)][..]), "`self` is not an argument");
        let skipped: Vec<(&str, &str)> = found.skipped.iter().map(|s| (s.path.as_str(), s.reason.as_str())).collect();
        assert_eq!(skipped, [("Parser::len", "takes only `self`: nothing for the fuzzer to vary")]);
    }

    #[test]
    fn a_method_that_cannot_be_called_says_why() {
        let get = || ("get", plain(&[("self", me()), ("n", u8_())]));
        let boxed = json!({"resolved_path": path(110, "Box", Some(generic("Self")))});
        let forever = json!({"borrowed_ref": {"lifetime": "'static", "is_mutable": false, "type": generic("Self")}});
        let found = types(&[
            // `new` takes an argument, or returns something else
            // with only `self` there is nothing to fuzz, whether or not a value can be built
            ("Strict", json!([]), vec![("new", plain(&[("n", u8_())])), get(), ("peek", plain(&[("self", me())]))], false),
            ("Maybe", json!([]), vec![("new", new_returning(json!({"resolved_path": path(110, "Box", Some(generic("Self")))}))), get()], false),
            ("Wrapper", json!([type_param("T", &[])]), vec![get()], true),
            (
                "Odd",
                json!([]),
                vec![("boxed", plain(&[("self", boxed), ("n", u8_())])), ("forever", plain(&[("self", forever), ("n", u8_())])), ("same", plain(&[("self", me()), ("other", me())]))],
                true,
            ),
        ]);
        let reason = |path: &str| found.skipped.iter().find(|s| s.path == path).map_or_else(|| panic!("{path} was not skipped: {found:?}"), |s| s.reason.as_str());
        let none = "has no public `new()` without arguments that returns it, and does not implement `Default`";
        assert_eq!(reason("Strict::get"), format!("takes `self`: `Strict` {none}"));
        assert_eq!(reason("Strict::peek"), "takes only `self`: nothing for the fuzzer to vary");
        assert_eq!(reason("Maybe::get"), format!("takes `self`: `Maybe` {none}"));
        assert_eq!(reason("Wrapper::get"), "takes `self`: `Wrapper` is generic");
        assert_eq!(reason("Odd::boxed"), "takes `self`: only `self`, `&self` and `&mut self` are supported");
        assert_eq!(reason("Odd::forever"), "takes `self`: a `&'static` receiver cannot be built");
        assert_eq!(reason("Odd::same"), "parameter `other`: `Self` as a parameter is not supported");
    }
}
