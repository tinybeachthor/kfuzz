//! `kfuzz-rustc`: rustc with one extra step. For the crates named in `KFUZZ_INSTRUMENT`
//! (comma-separated crate names) it rewrites each function's optimized MIR so that,
//! before every statement that moves or computes a value and every branch, it calls a
//! hook of `kfuzz-sym` with the operands' addresses. Every other crate compiles exactly
//! as with plain rustc.
//!
//! Use it as `RUSTC_WRAPPER`: cargo then passes the real rustc as the first argument.
//! `KFUZZ_INVENTORY_DIR` (optional) is where the list of the instrumented crate's
//! branches goes: one `<crate>.tsv`, one line per `switchInt` or `assert`.

#![feature(rustc_private)]

extern crate rustc_abi;
extern crate rustc_attr_ir;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_index;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

mod instrument;

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use rustc_attr_ir::InlineAttr;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{LocalDefId, LOCAL_CRATE};
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrs;
use rustc_middle::mir::Body;
use rustc_middle::ty::TyCtxt;

type OptimizedMir = for<'tcx> fn(TyCtxt<'tcx>, LocalDefId) -> &'tcx Body<'tcx>;
static ORIGINAL: OnceLock<OptimizedMir> = OnceLock::new();

type FnAttrs = for<'tcx> fn(TyCtxt<'tcx>, LocalDefId) -> CodegenFnAttrs;
static ORIGINAL_ATTRS: OnceLock<FnAttrs> = OnceLock::new();

/// Every function of an instrumented crate is `#[inline(never)]`.
///
/// The instrumented body is what rustc stores as the function's optimized MIR, so a caller
/// that inlined it (the MIR inliner, in this crate or in a crate that depends on it) would
/// get the callee's hooks and then have its own pass instrument the same statements a
/// second time, and its frame events would have no call site: a call is a
/// `call_begin`/`fn_entry`/`fn_exit`/`call_end` protocol that needs the call to still be one.
/// The attribute is encoded in the crate's metadata, so crates built later see it too.
fn codegen_fn_attrs(tcx: TyCtxt<'_>, def_id: LocalDefId) -> CodegenFnAttrs {
    let mut attrs = ORIGINAL_ATTRS.get().expect("the original provider is set before any query runs")(tcx, def_id);
    if wanted(tcx) && matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn | DefKind::Closure) {
        attrs.inline = InlineAttr::Never;
    }
    attrs
}

fn optimized_mir<'tcx>(tcx: TyCtxt<'tcx>, def_id: LocalDefId) -> &'tcx Body<'tcx> {
    let orig = ORIGINAL.get().expect("the original provider is set before any query runs")(tcx, def_id);
    match instrument::function(tcx, def_id, orig) {
        Some(body) => tcx.arena.alloc(body),
        None => orig,
    }
}

struct Callbacks;

impl rustc_driver::Callbacks for Callbacks {
    fn config(&mut self, config: &mut rustc_interface::Config) {
        config.override_queries = Some(|_sess, providers| {
            let _ = ORIGINAL.set(providers.queries.optimized_mir);
            providers.queries.optimized_mir = optimized_mir;
            let _ = ORIGINAL_ATTRS.set(providers.queries.codegen_fn_attrs);
            providers.queries.codegen_fn_attrs = codegen_fn_attrs;
        });
    }
}

fn is_rustc(arg: &str) -> bool {
    Path::new(arg).file_stem().is_some_and(|s| s == "rustc")
}

fn main() -> std::process::ExitCode {
    let mut args: Vec<String> = std::env::args().collect();
    // RUSTC_WRAPPER: argv[1] is the real rustc
    let real = if args.get(1).is_some_and(|a| is_rustc(a)) { Some(args.remove(1)) } else { None };
    if !args.iter().any(|a| a.starts_with("--sysroot")) {
        let rustc = real.unwrap_or_else(|| "rustc".to_string());
        match Command::new(&rustc).args(["--print", "sysroot"]).output() {
            Ok(o) if o.status.success() => args.push(format!("--sysroot={}", String::from_utf8_lossy(&o.stdout).trim())),
            _ => {
                eprintln!("kfuzz-rustc: cannot find the sysroot with `{rustc} --print sysroot`");
                std::process::exit(1);
            }
        }
    }
    // What the instrumented crates see of `core` is what the MIR inliner pulled into them
    // (`wrapping_mul`, `from_le_bytes`, iterator `next`...); a call it left alone is opaque
    // to the analysis. So these crates inline much more than rustc's default would.
    let compiling: Option<String> = args.iter().position(|a| a == "--crate-name").and_then(|i| args.get(i + 1)).map(|c| c.replace('-', "_"));
    if compiling.as_deref().is_some_and(instrumented) {
        let threshold = std::env::var("KFUZZ_INLINE_THRESHOLD").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(DEFAULT_INLINE_THRESHOLD);
        args.push(format!("-Zinline-mir-threshold={threshold}"));
        args.push(format!("-Zinline-mir-hint-threshold={}", threshold.saturating_mul(2)));
        // The hooks live in `kfuzz_sym`, which these crates reach through `kfuzz` only if
        // they use it: a crate fuzzed through auto-harnesses may not even depend on it.
        // `force:` loads the crate whether the code names it or not (cargo-kfuzz built it
        // first, and says where).
        if let Ok(rlib) = std::env::var("KFUZZ_SYM_RLIB") {
            let named = args.iter().any(|a| a.starts_with("kfuzz_sym=") || a.contains(":kfuzz_sym="));
            if !named && compiling.as_deref() != Some("kfuzz_sym") {
                args.push("-Zunstable-options".into());
                args.push("--extern".into());
                args.push(format!("force:kfuzz_sym={rlib}"));
            }
        }
    }
    // A crate that loads an instrumented one has to find `kfuzz_sym` too, and cargo, which
    // does not know of that dependency, gives it no search path for it: an instrumented
    // dependency would not load into the crate that uses it.
    if let Some(dir) = std::env::var_os("KFUZZ_SYM_RLIB").and_then(|r| Path::new(&r).parent().map(Path::to_path_buf)) {
        args.push("-L".into());
        args.push(format!("dependency={}", dir.display()));
    }
    rustc_driver::catch_with_exit_code(|| rustc_driver::compiler_entrypoint(&args, &mut Callbacks))
}

/// rustc's own thresholds are 50 and 100.
const DEFAULT_INLINE_THRESHOLD: u32 = 400;

/// Whether the crate called `name` is one of those in `KFUZZ_INSTRUMENT`.
pub fn instrumented(name: &str) -> bool {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| std::env::var("KFUZZ_INSTRUMENT").unwrap_or_default().split(',').map(|s| s.trim().replace('-', "_")).filter(|s| !s.is_empty()).collect());
    names.iter().any(|n| n == name)
}

/// The crate being compiled: whether it is one to instrument.
pub fn wanted(tcx: TyCtxt<'_>) -> bool {
    instrumented(tcx.crate_name(LOCAL_CRATE).as_str())
}
