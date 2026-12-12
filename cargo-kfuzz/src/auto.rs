//! Auto-harnesses: a fuzz target for every public function kfuzz can feed.
//!
//! The function list comes from rustdoc's JSON output (nightly), which knows what
//! is public, which names are re-exports, and the real signatures. A function is
//! a candidate when it is a safe, non-generic free function or an associated
//! function without `self` (on a non-generic type), and every parameter is a type
//! `kfuzz::Arbitrary` can build. An `async fn`, or a function returning `impl
//! Future`, is awaited on kfuzz's Tokio runtime. Everything else is reported with
//! the reason it was left out.
//!
//! The generated target never names a parameter's type: it writes `let a0 =
//! input.any();` and lets the call to the function fix the type. That keeps the
//! generator independent of how the type is spelled or imported.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use kfuzz_concolic::sites::{Category, Kind};
use rustdoc_types::{Crate, Function, GenericArg, GenericArgs, GenericBound, GenericParamDefKind, Id, Item, ItemEnum, Type, Visibility};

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
}

#[derive(Debug, Clone)]
pub struct Target {
    /// The path below the crate root: `m::f`, or `Type::new` for an associated function.
    pub path: String,
    /// The fuzz target (and corpus directory) name.
    pub name: String,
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
    for (tid, tpath) in &types {
        let impls = match krate.index.get(tid).map(|i| &i.inner) {
            Some(ItemEnum::Struct(s)) => &s.impls,
            Some(ItemEnum::Enum(e)) => &e.impls,
            _ => continue,
        };
        for iid in impls {
            let Some(Item { inner: ItemEnum::Impl(imp), .. }) = krate.index.get(iid) else { continue };
            if imp.trait_.is_some() || imp.is_synthetic || imp.blanket_impl.is_some() || imp.is_negative {
                continue;
            }
            if has_type_params(&imp.generics) {
                continue; // an impl over a generic type: nothing to instantiate
            }
            for mid in &imp.items {
                let mut path = tpath.clone();
                if let Some(name) = krate.index.get(mid).and_then(|m| m.name.clone()) {
                    path.push(name);
                    fns.push((*mid, path));
                }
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
        match d.classify(f) {
            Err(reason) => found.skipped.push(Skip { path, reason }),
            Ok((args, is_async)) => {
                let mut name = format!("auto_{}", segs.join("__"));
                while !used_names.insert(name.clone()) {
                    name.push('_');
                }
                let expect_panic = listed(&cfg.expect_panic, &d.name, &path) || documents_panics(item.docs.as_deref());
                let pre = parent.get(&id).zip(item.name.clone()).and_then(|(p, n)| pre_helpers.get(&(*p, n))).cloned();
                let expect_hang = listed(&cfg.expect_hang, &d.name, &path);
                found.targets.push(Target { path, name, args, pre, is_async, expect_panic, expect_hang });
            }
        }
    }
    found
}

fn crate_name(krate: &Crate) -> String {
    krate.index.get(&krate.root).and_then(|i| i.name.clone()).unwrap_or_default()
}

fn has_type_params(g: &rustdoc_types::Generics) -> bool {
    g.params.iter().any(|p| !matches!(p.kind, GenericParamDefKind::Lifetime { .. }))
}

/// A rustdoc `# Panics` section: the author says this function panics on bad input.
fn documents_panics(docs: Option<&str>) -> bool {
    docs.is_some_and(|d| d.lines().any(|l| l.trim().eq_ignore_ascii_case("# panics")))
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

    /// The arguments to build for `f` and whether it is async, or why it cannot be fuzzed.
    fn classify(&self, f: &Function) -> Result<(Vec<Arg>, bool), String> {
        if f.header.is_unsafe {
            return Err("unsafe".into());
        }
        if !matches!(f.header.abi, rustdoc_types::Abi::Rust) {
            return Err("not a Rust-ABI function".into());
        }
        if has_type_params(&f.generics) {
            return Err("generic".into());
        }
        if f.sig.inputs.iter().any(|(n, _)| n == "self") {
            return Err("takes `self` (methods are not supported yet)".into());
        }
        if f.sig.is_c_variadic {
            return Err("variadic".into());
        }
        let args = f.sig.inputs.iter().map(|(name, ty)| self.arg(ty).map_err(|why| format!("parameter `{name}`: {why}"))).collect::<Result<Vec<_>, _>>()?;
        Ok((args, f.header.is_async || self.returns_future(f)))
    }

    fn arg(&self, ty: &Type) -> Result<Arg, String> {
        match ty {
            Type::BorrowedRef { type_, is_mutable, .. } => match &**type_ {
                Type::Primitive(p) if p == "str" => {
                    if *is_mutable {
                        Err("`&mut str` cannot be built".into())
                    } else {
                        Ok(Arg::RefStr)
                    }
                }
                Type::Slice(elem) => {
                    self.decodable(elem, 0)?;
                    Ok(Arg::RefSlice { mutable: *is_mutable })
                }
                inner => {
                    self.decodable(inner, 0)?;
                    Ok(Arg::Ref { mutable: *is_mutable })
                }
            },
            other => {
                self.decodable(other, 0)?;
                Ok(Arg::Owned)
            }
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
            Type::Generic(n) => Err(format!("generic parameter `{n}`")),
            Type::ImplTrait(_) => Err("`impl Trait`".into()),
            Type::DynTrait(_) => Err("`dyn Trait`".into()),
            Type::FunctionPointer(_) => Err("function pointer".into()),
            Type::RawPointer { .. } => Err("raw pointer".into()),
            Type::QualifiedPath { name, .. } => Err(format!("associated type `{name}`")),
            Type::Infer | Type::Pat { .. } => Err("unsupported type".into()),
        }
    }

    fn decodable_path(&self, p: &rustdoc_types::Path, depth: usize) -> Result<(), String> {
        let first_arg = || -> Option<&Type> {
            match p.args.as_deref() {
                Some(GenericArgs::AngleBracketed { args, .. }) => args.iter().find_map(|a| match a {
                    GenericArg::Type(t) => Some(t),
                    _ => None,
                }),
                _ => None,
            }
        };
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
        let t = |name: &str, path: &str, expect_panic| Target { path: path.into(), name: name.into(), args: vec![], pre: None, is_async: false, expect_panic, expect_hang: false };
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
}
