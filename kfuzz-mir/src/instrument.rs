//! The MIR rewrite: before each statement or terminator worth tracking, a call to a
//! `kfuzz-sym` hook with the addresses of its operands.
//!
//! Every hook runs *before* the statement it describes, so an operand is read before
//! the statement overwrites it (`_1 = Add(_1, 1)`). A hook call is a MIR `Call`, which
//! ends a basic block, so a block with `n` hooks becomes a chain of `n + 1` blocks; the
//! original blocks keep their indices (their targets stay valid) and the extra ones are
//! appended.
//!
//! Not instrumented: cleanup (unwind) blocks, whose statements are drop glue, and
//! anything that is not a function body. A statement the rewrite does not model but
//! that writes a place gets a `clobber` for it, so that a stale symbolic value never
//! survives an overwrite.
//!
//! Every place where that happens to something input could matter to, and every use of a
//! feature that makes runs differ, goes to the inventory as a blind spot (`B` lines, see
//! `kfuzz_sym::blind`).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

use kfuzz_sym::blind::Category;
use kfuzz_sym::trace::{cast, check, op, un};
use kfuzz_sym::trace::ty as tycode;
use rustc_abi::{FieldIdx, Primitive, TagEncoding, VariantIdx, Variants};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId, LOCAL_CRATE};
use rustc_index::{IndexSlice, IndexVec};
use rustc_middle::mir::interpret::Scalar;
use rustc_middle::mir::*;
use rustc_middle::ty::{self, FloatTy, GenericArg, Ty, TyCtxt, TyKind};
use rustc_span::{Span, Spanned};

/// The hook functions of `kfuzz_sym`, found by name in the crate's root module.
struct Hooks {
    bin: DefId,
    bin_ovf: DefId,
    un: DefId,
    cast: DefId,
    copy: DefId,
    clobber: DefId,
    clobber_at: DefId,
    discr: DefId,
    branch: DefId,
    check: DefId,
    call_begin: DefId,
    call_arg: DefId,
    call_end: DefId,
    call_mut: DefId,
    fn_entry: DefId,
    fn_param: DefId,
    fn_exit: DefId,
}

fn find_hooks(tcx: TyCtxt<'_>) -> Option<Hooks> {
    let cnum = tcx.crates(()).iter().copied().find(|c| tcx.crate_name(*c).as_str() == "kfuzz_sym")?;
    let children = tcx.module_children(cnum.as_def_id());
    let get = |name: &str| -> Option<DefId> {
        children.iter().find_map(|c| match c.res {
            Res::Def(DefKind::Fn, id) if c.ident.as_str() == name => Some(id),
            _ => None,
        })
    };
    Some(Hooks {
        bin: get("bin")?,
        bin_ovf: get("bin_ovf")?,
        un: get("un")?,
        cast: get("cast")?,
        copy: get("copy")?,
        clobber: get("clobber")?,
        clobber_at: get("clobber_at")?,
        discr: get("discr")?,
        branch: get("branch")?,
        check: get("check")?,
        call_begin: get("call_begin")?,
        call_arg: get("call_arg")?,
        call_end: get("call_end")?,
        call_mut: get("call_mut")?,
        fn_entry: get("fn_entry")?,
        fn_param: get("fn_param")?,
        fn_exit: get("fn_exit")?,
    })
}

fn hooks(tcx: TyCtxt<'_>) -> Option<&'static Hooks> {
    static HOOKS: OnceLock<Option<Hooks>> = OnceLock::new();
    HOOKS.get_or_init(|| find_hooks(tcx)).as_ref()
}

/// The stable id of a function, the same in every crate that names it.
fn fn_id(tcx: TyCtxt<'_>, def_id: DefId) -> u64 {
    let h = tcx.def_path_hash(def_id);
    h.local_hash().as_u64() ^ h.stable_crate_id().as_u64().rotate_left(17)
}

/// The rewritten body of `def_id`, or `None` to leave it alone.
pub fn function<'tcx>(tcx: TyCtxt<'tcx>, def_id: LocalDefId, orig: &Body<'tcx>) -> Option<Body<'tcx>> {
    if !crate::wanted(tcx) {
        return None;
    }
    if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn | DefKind::Closure | DefKind::SyntheticCoroutineBody) {
        return None;
    }
    let hooks = hooks(tcx)?;
    let mut body = orig.clone();
    let blocks = std::mem::take(body.basic_blocks.as_mut());
    let decls = std::mem::take(&mut body.local_decls);
    // the function's whole extent, for `cargo kfuzz ci` to tell which functions a diff touched
    let span = tcx.sess.source_map().span_to_diagnostic_string(body.span.source_callsite());
    inventory(tcx, format!("{:x}\tF\t{}\t{span}", fn_id(tcx, def_id.to_def_id()), tcx.def_path_str(def_id.to_def_id())));
    call_graph(tcx, def_id.to_def_id(), orig);
    let unit = {
        let mut decls = decls;
        let unit = decls.push(LocalDecl::new(tcx.types.unit, body.span));
        let mut b = Builder {
            tcx,
            h: hooks,
            decls,
            blocks,
            unit,
            cur: START_BLOCK,
            stmts: Vec::new(),
            si: SourceInfo::outermost(body.span),
            def_id: def_id.to_def_id(),
            fn_hash: fn_id(tcx, def_id.to_def_id()),
            fn_name: tcx.def_path_str(def_id.to_def_id()),
            arg_count: body.arg_count,
            scopes: body.source_scopes.clone(),
            seen: BTreeSet::new(),
            own_fn_ptr: has_own_fn_ptr(tcx, def_id),
            cold: false,
        };
        b.inlined_calls();
        b.run();
        (b.blocks, b.decls)
    };
    *body.basic_blocks.as_mut() = unit.0;
    body.local_decls = unit.1;
    Some(body)
}

/// What `def_id` calls, and the closures and coroutines it creates (whose bodies it most
/// likely runs, through `std` or an executor), as `C` lines: the call graph that
/// `explore` and `ci` steer the fuzzer by. A trait method is resolved to its
/// implementation where the types say which one it is (a closure called through
/// `Fn::call`, a trait impl); calls through `dyn` or a generic parameter are not. A
/// function that calls itself has an edge to itself (that is how recursion is found).
fn call_graph<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId, body: &Body<'tcx>) {
    let caller = fn_id(tcx, def_id);
    let env = ty::TypingEnv::post_analysis(tcx, def_id);
    let mut callees = BTreeSet::new();
    for data in body.basic_blocks.iter() {
        for st in &data.statements {
            if let StatementKind::Assign(b) = &st.kind {
                if let Rvalue::Aggregate(kind, _) = &b.1 {
                    if let AggregateKind::Closure(id, _) | AggregateKind::Coroutine(id, _) | AggregateKind::CoroutineClosure(id, _) = **kind {
                        callees.insert(fn_id(tcx, id));
                    }
                }
            }
        }
        let Some(Terminator { kind: TerminatorKind::Call { func, .. }, .. }) = &data.terminator else { continue };
        let TyKind::FnDef(id, args) = *func.ty(body, tcx).kind() else { continue };
        let args = args.skip_binder();
        let callee = if tcx.trait_of_assoc(id).is_none() {
            Some(id)
        } else {
            match ty::Instance::try_resolve(tcx, env, id, args) {
                Ok(Some(inst)) => match inst.def {
                    ty::InstanceKind::Item(d) => Some(d),
                    // `FnOnce::call_once` on a closure: the closure's body
                    _ => args.types().next().and_then(|t| if let TyKind::Closure(c, _) = t.kind() { Some(*c) } else { None }),
                },
                _ => None,
            }
        };
        if let Some(c) = callee {
            callees.insert(fn_id(tcx, c));
        }
    }
    for c in callees {
        inventory(tcx, format!("{caller:x}\tC\t{c:x}"));
    }
}

/// One line per branch site of the crate, for `kfuzz-concolic` to learn the alternatives
/// of a `switchInt` and the source line of a site, one per instrumented function (`F`:
/// its id, name and whole span), one per call edge (`C`: caller and callee ids), and the
/// blind spots (`B`, see [`Builder::blind`]). The file is `<crate>.tsv`, or `<crate>.bin.tsv` for
/// a crate with a `main`: a package's `src/main.rs` has the same crate name as its
/// `src/lib.rs`, and would replace the library's inventory.
fn inventory(tcx: TyCtxt<'_>, line: String) {
    static FILE: Mutex<Option<File>> = Mutex::new(None);
    let Ok(dir) = std::env::var("KFUZZ_INVENTORY_DIR") else { return };
    let mut f = FILE.lock().unwrap_or_else(|e| e.into_inner());
    if f.is_none() {
        let _ = std::fs::create_dir_all(&dir);
        let kind = if tcx.entry_fn(()).is_some() { ".bin" } else { "" };
        let path = std::path::Path::new(&dir).join(format!("{}{kind}.tsv", tcx.crate_name(LOCAL_CRATE)));
        *f = File::create(path).ok();
    }
    if let Some(f) = f.as_mut() {
        let _ = writeln!(f, "{line}");
    }
}

fn ty_code<'tcx>(tcx: TyCtxt<'tcx>, t: Ty<'tcx>) -> u8 {
    let (kind, bytes) = match t.kind() {
        TyKind::Bool => (tycode::BOOL, 1),
        TyKind::Char => (tycode::CHAR, 4),
        TyKind::Int(_) => (tycode::SINT, t.primitive_size(tcx).bytes()),
        TyKind::Uint(_) => (tycode::UINT, t.primitive_size(tcx).bytes()),
        TyKind::Float(FloatTy::F32 | FloatTy::F64) => (tycode::FLOAT, t.primitive_size(tcx).bytes()),
        _ => return tycode::code(tycode::OTHER, 1),
    };
    tycode::code(kind, bytes as u8)
}

fn scalar(code: u8) -> bool {
    tycode::kind(code) != tycode::OTHER
}

/// The category of a `std` (or random number) function whose effect is not the same from
/// run to run, or is to stop a panic.
fn unrepeatable(tcx: TyCtxt<'_>, id: DefId) -> Option<Category> {
    let name = tcx.opt_item_name(id)?;
    let krate = tcx.crate_name(id.krate);
    let (krate, name) = (krate.as_str(), name.as_str());
    if !matches!(krate, "std" | "core" | "rand" | "fastrand" | "getrandom") {
        return None;
    }
    let path = tcx.def_path_str(id);
    Some(match (krate, name) {
        ("std" | "core", "catch_unwind") => Category::CatchUnwind,
        ("std", "new") if path.ends_with("RandomState::new") => Category::Nondeterministic,
        ("std", "now") if path.contains("Instant") || path.contains("SystemTime") => Category::Nondeterministic,
        ("std", "spawn" | "spawn_scoped" | "spawn_unchecked") if path.contains("thread") => Category::Nondeterministic,
        ("rand" | "fastrand" | "getrandom", "thread_rng" | "rng" | "random" | "from_entropy" | "from_os_rng" | "getrandom") => Category::Nondeterministic,
        _ => return None,
    })
}

/// Whether the function as written, inlined code aside, has a value that is or holds a
/// function pointer. (The MIR cannot say: the inliner leaves temporaries of its own in
/// the caller's scope.)
fn has_own_fn_ptr(tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
    let types = tcx.typeck(def_id).node_types();
    let found = types.items_in_stable_order().into_iter().any(|(_, t)| {
        let mut walker = t.walk();
        while let Some(part) = walker.next() {
            match part.as_type().map(|t| t.kind()) {
                Some(TyKind::FnPtr(..)) => return true,
                // their generic arguments spell their signature as a pointer type
                Some(TyKind::Closure(..) | TyKind::Coroutine(..) | TyKind::CoroutineClosure(..) | TyKind::FnDef(..)) => walker.skip_current_subtree(),
                _ => {}
            }
        }
        false
    });
    found
}

/// The blocks from which every path ends in a panic.
fn cold_blocks(blocks: &IndexSlice<BasicBlock, BasicBlockData<'_>>) -> BTreeSet<BasicBlock> {
    let mut cold = BTreeSet::new();
    loop {
        let before = cold.len();
        for (bb, data) in blocks.iter_enumerated() {
            let Some(term) = &data.terminator else { continue };
            let panics = match &term.kind {
                TerminatorKind::Call { target: None, .. } | TerminatorKind::Unreachable => true,
                _ => {
                    let mut next = term.successors().filter(|&s| !blocks[s].is_cleanup).peekable();
                    next.peek().is_some() && next.all(|s| cold.contains(&s))
                }
            };
            if panics {
                cold.insert(bb);
            }
        }
        if cold.len() == before {
            return cold;
        }
    }
}

/// What follows a call: the block the hooks go in, the call's real successor, the
/// pointees of its `&mut` arguments, and its destination.
type PostCall<'tcx> = (BasicBlock, BasicBlock, Vec<(Ty<'tcx>, Place<'tcx>)>, Place<'tcx>);

/// A `core` function the analysis understands without running its body.
enum Model {
    Bin(BinOp),
    /// A trace operation with no MIR `BinOp` of its own (`op::MIN`, `op::MAX`).
    Op(u8),
    Cast(CastKind),
    /// The result is the argument's bytes, unchanged.
    Copy,
}

/// How the variant of an enum lies in its bytes.
enum TagLayout {
    /// Only one variant can exist: nothing says which.
    Fixed,
    /// The integer of type `code`, `offset` bytes in: the discriminant itself, or a niche.
    Field { offset: u32, code: u8, niche: Option<TagNiche> },
}

/// `kfuzz_sym::trace::Niche`, as the layout gives it.
#[derive(Clone, Copy)]
struct TagNiche {
    start: u128,
    first: u32,
    span: u32,
    untagged: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Flavor {
    Plain,
    Overflow,
}

fn binop_code(b: BinOp) -> Option<(u8, Flavor)> {
    use BinOp::*;
    Some(match b {
        Add | AddUnchecked => (op::ADD, Flavor::Plain),
        AddWithOverflow => (op::ADD, Flavor::Overflow),
        Sub | SubUnchecked => (op::SUB, Flavor::Plain),
        SubWithOverflow => (op::SUB, Flavor::Overflow),
        Mul | MulUnchecked => (op::MUL, Flavor::Plain),
        MulWithOverflow => (op::MUL, Flavor::Overflow),
        Div => (op::DIV, Flavor::Plain),
        Rem => (op::REM, Flavor::Plain),
        BitXor => (op::XOR, Flavor::Plain),
        BitAnd => (op::AND, Flavor::Plain),
        BitOr => (op::OR, Flavor::Plain),
        Shl | ShlUnchecked => (op::SHL, Flavor::Plain),
        Shr | ShrUnchecked => (op::SHR, Flavor::Plain),
        Eq => (op::EQ, Flavor::Plain),
        Ne => (op::NE, Flavor::Plain),
        Lt => (op::LT, Flavor::Plain),
        Le => (op::LE, Flavor::Plain),
        Gt => (op::GT, Flavor::Plain),
        Ge => (op::GE, Flavor::Plain),
        Cmp => (op::CMP, Flavor::Plain),
        Offset => return None,
    })
}

struct Builder<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    h: &'a Hooks,
    decls: IndexVec<Local, LocalDecl<'tcx>>,
    blocks: IndexVec<BasicBlock, BasicBlockData<'tcx>>,
    /// Where the hooks' (unit) results go.
    unit: Local,
    /// The block being filled, and the statements that will go into it.
    cur: BasicBlock,
    stmts: Vec<Statement<'tcx>>,
    si: SourceInfo,
    def_id: DefId,
    fn_hash: u64,
    fn_name: String,
    arg_count: usize,
    /// The body's source scopes: where inlined code was called from.
    scopes: IndexVec<SourceScope, SourceScopeData<'tcx>>,
    /// The blind spots already written: one per category and line.
    seen: BTreeSet<(Category, String)>,
    /// Whether the function itself, inlined code aside, holds a function pointer.
    own_fn_ptr: bool,
    /// Whether the current block can only end in a panic: what is lost there (mostly
    /// building the message) does not matter to the search.
    cold: bool,
}

impl<'a, 'tcx> Builder<'a, 'tcx> {
    fn run(&mut self) {
        let originals = self.blocks.len();
        let cold = cold_blocks(&self.blocks);
        for i in 0..originals {
            let bb = BasicBlock::from_usize(i);
            if self.blocks[bb].is_cleanup {
                continue;
            }
            let stmts = std::mem::take(&mut self.blocks[bb].statements);
            let Some(term) = self.blocks[bb].terminator.take() else { continue };
            self.cur = bb;
            self.cold = cold.contains(&bb);
            self.stmts = Vec::new();
            if bb == START_BLOCK {
                self.si = term.source_info;
                self.entry();
            }
            for st in stmts {
                self.si = st.source_info;
                self.statement(&st);
                self.stmts.push(st);
            }
            self.si = term.source_info;
            self.terminator(term);
        }
    }

    // --- building blocks ---------------------------------------------------------

    fn tmp(&mut self, t: Ty<'tcx>) -> Local {
        self.decls.push(LocalDecl::new(t, self.si.span))
    }

    fn assign(&mut self, dest: Place<'tcx>, rv: Rvalue<'tcx>) {
        self.stmts.push(Statement::new(self.si, StatementKind::Assign(Box::new((dest, rv)))));
    }

    fn local_decls(&self) -> &IndexSlice<Local, LocalDecl<'tcx>> {
        &self.decls
    }

    fn place_ty(&self, p: Place<'tcx>) -> Ty<'tcx> {
        p.ty(self.local_decls(), self.tcx).ty
    }

    fn operand_ty(&self, o: &Operand<'tcx>) -> Ty<'tcx> {
        o.ty(self.local_decls(), self.tcx)
    }

    /// `&raw const place`, as an operand to pass to a hook.
    fn addr_of(&mut self, p: Place<'tcx>, t: Ty<'tcx>) -> Operand<'tcx> {
        let ptr = self.tmp(Ty::new_imm_ptr(self.tcx, t));
        self.assign(ptr.into(), Rvalue::RawPtr(RawPtrKind::Const, p));
        Operand::Move(ptr.into())
    }

    /// The address of an operand's value (a constant is first put in a temporary) and
    /// whether it is a constant.
    fn operand_addr(&mut self, o: &Operand<'tcx>) -> Option<(Operand<'tcx>, bool)> {
        let t = self.operand_ty(o);
        match o {
            Operand::Copy(p) | Operand::Move(p) if plain(*p) => Some((self.addr_of(*p, t), false)),
            Operand::Constant(_) => {
                let c = self.tmp(t);
                self.assign(c.into(), Rvalue::Use(o.clone(), WithRetag::Yes));
                Some((self.addr_of(c.into(), t), true))
            }
            _ => None,
        }
    }

    fn c_u64(&self, v: u64) -> Operand<'tcx> {
        Operand::const_from_scalar(self.tcx, self.tcx.types.u64, Scalar::from_u64(v), self.si.span)
    }

    fn c_u32(&self, v: u32) -> Operand<'tcx> {
        Operand::const_from_scalar(self.tcx, self.tcx.types.u32, Scalar::from_u32(v), self.si.span)
    }

    fn c_u128(&self, v: u128) -> Operand<'tcx> {
        Operand::const_from_scalar(self.tcx, self.tcx.types.u128, Scalar::from_u128(v), self.si.span)
    }

    fn c_bool(&self, v: bool) -> Operand<'tcx> {
        Operand::const_from_scalar(self.tcx, self.tcx.types.bool, Scalar::from_bool(v), self.si.span)
    }

    /// Ends the current block with a call to `hook::<targs>(args)` and continues in a new one.
    fn call(&mut self, hook: DefId, targs: &[Ty<'tcx>], args: Vec<Operand<'tcx>>) {
        let next = self.blocks.push(BasicBlockData::maybe_unterminated(None, false));
        let targs: Vec<GenericArg<'tcx>> = targs.iter().map(|t| (*t).into()).collect();
        let span = self.si.span;
        let term = Terminator {
            source_info: self.si,
            kind: TerminatorKind::Call {
                func: Operand::function_handle(self.tcx, hook, &targs, span),
                args: args.into_iter().map(|node| Spanned { node, span }).collect::<Vec<_>>().into_boxed_slice(),
                destination: Place::from(self.unit),
                target: Some(next),
                unwind: UnwindAction::Unreachable,
                call_source: CallSource::Misc,
                fn_span: span,
            },
        };
        let b = &mut self.blocks[self.cur];
        b.statements = std::mem::take(&mut self.stmts);
        b.terminator = Some(term);
        self.cur = next;
    }

    fn clobber(&mut self, dest: Place<'tcx>) {
        let t = self.place_ty(dest);
        if !plain(dest) {
            return;
        }
        let p = self.addr_of(dest, t);
        self.call(self.h.clobber, &[t], vec![p]);
    }

    /// `dest = src`, any type.
    fn copy(&mut self, src: &Operand<'tcx>, dest: Place<'tcx>) {
        if !plain(dest) {
            return;
        }
        let dt = self.place_ty(dest);
        let st = self.operand_ty(src);
        let Some((s, konst)) = self.operand_addr(src) else { return self.clobber(dest) };
        let d = self.addr_of(dest, dt);
        let k = self.c_bool(konst);
        self.call(self.h.copy, &[st, dt], vec![k, s, d]);
    }

    // --- entry and exit ----------------------------------------------------------

    fn entry(&mut self) {
        let f = self.c_u64(self.fn_hash);
        let n = self.c_u32(self.arg_count as u32);
        self.call(self.h.fn_entry, &[], vec![f, n]);
        for i in 1..=self.arg_count {
            let l = Local::from_usize(i);
            let t = self.decls[l].ty;
            let p = self.addr_of(l.into(), t);
            self.call(self.h.fn_param, &[t], vec![p]);
        }
    }

    // --- statements --------------------------------------------------------------

    fn statement(&mut self, st: &Statement<'tcx>) {
        match &st.kind {
            StatementKind::Assign(b) => {
                let (dest, rv) = &**b;
                self.assign_stmt(*dest, rv);
            }
            // an enum's tag is written with a constant: whatever was symbolic there is stale
            // (a coroutine's resume state is not data, and the place is the whole coroutine,
            // whose saved locals are where an `async fn` keeps its symbolic values)
            StatementKind::SetDiscriminant { place, variant_index } if !matches!(self.place_ty(**place).kind(), TyKind::Coroutine(..)) => {
                self.set_discriminant(**place, *variant_index)
            }
            _ => {}
        }
    }

    fn assign_stmt(&mut self, dest: Place<'tcx>, rv: &Rvalue<'tcx>) {
        if !plain(dest) {
            return;
        }
        match rv {
            Rvalue::Use(o, _) => self.copy(o, dest),
            Rvalue::CopyForDeref(p) => self.copy(&Operand::Copy(*p), dest),
            Rvalue::BinaryOp(b, ops) => self.binary(dest, *b, &ops.0, &ops.1),
            Rvalue::UnaryOp(u, o) => self.unary(dest, *u, o),
            Rvalue::Cast(kind, o, to) => self.cast(dest, *kind, o, *to),
            Rvalue::Aggregate(kind, fields) => self.aggregate(dest, kind, fields),
            Rvalue::Discriminant(p) => self.discriminant(dest, *p),
            Rvalue::Repeat(o, _) => {
                if !matches!(o, Operand::Constant(_)) {
                    self.blind(Category::ArrayRepeat, "");
                }
                self.clobber(dest)
            }
            Rvalue::WrapUnsafeBinder(..) => self.clobber(dest),
            // pointers and references are never symbolic
            Rvalue::Ref(..) | Rvalue::Reborrow(..) | Rvalue::RawPtr(..) | Rvalue::ThreadLocalRef(_) => {}
        }
    }

    /// How `t`, an enum, encodes its variant; `None` when that is not known here (the
    /// layout depends on a type parameter).
    fn tag_layout(&self, t: Ty<'tcx>) -> Option<TagLayout> {
        // a coroutine's layout is computed from its optimized MIR, which is what this pass
        // is in the middle of making: asking would be a query cycle
        let unsafe_to_ask = |t: Ty<'tcx>| matches!(t.kind(), TyKind::Coroutine(..) | TyKind::Alias(..));
        if t.walk().filter_map(|a| a.as_type()).any(unsafe_to_ask) {
            return None;
        }
        let env = ty::TypingEnv::post_analysis(self.tcx, self.def_id);
        let layout = self.tcx.layout_of(env.as_query_input(t)).ok()?;
        let Variants::Multiple { tag, tag_encoding, tag_field, .. } = &layout.variants else { return Some(TagLayout::Fixed) };
        let primitive = tag.primitive();
        let kind = if matches!(primitive, Primitive::Int(_, true)) { tycode::SINT } else { tycode::UINT };
        let niche = match tag_encoding {
            TagEncoding::Direct => None,
            TagEncoding::Niche { untagged_variant, niche_variants, niche_start } => Some(TagNiche {
                start: *niche_start,
                first: niche_variants.start.as_u32(),
                span: niche_variants.last.as_u32() - niche_variants.start.as_u32(),
                untagged: untagged_variant.as_u32(),
            }),
        };
        Some(TagLayout::Field {
            offset: layout.fields.offset(tag_field.as_usize()).bytes() as u32,
            code: tycode::code(kind, primitive.size(&self.tcx).bytes() as u8),
            niche,
        })
    }

    /// `dest = discriminant(of)`.
    fn discriminant(&mut self, dest: Place<'tcx>, of: Place<'tcx>) {
        let t = self.place_ty(of);
        // a coroutine's resume point is not data, and a type parameter is not an enum
        if !plain(of) || !matches!(t.kind(), TyKind::Adt(def, _) if def.is_enum()) {
            return self.clobber(dest);
        }
        let (offset, code, niche) = match self.tag_layout(t) {
            None => {
                self.blind(Category::EnumDiscriminant, "");
                return self.clobber(dest);
            }
            Some(TagLayout::Fixed) => return self.clobber(dest),
            Some(TagLayout::Field { offset, code, niche }) => (offset, code, niche),
        };
        let dt = self.place_ty(dest);
        let meta = u32::from(code) | u32::from(ty_code(self.tcx, dt)) << 8 | u32::from(niche.is_some()) << 16;
        let n = niche.unwrap_or(TagNiche { start: 0, first: 0, span: 0, untagged: 0 });
        let e = self.addr_of(of, t);
        let d = self.addr_of(dest, dt);
        let args = vec![self.c_u32(meta), self.c_u32(offset), self.c_u128(n.start), self.c_u32(n.first), self.c_u32(n.span), self.c_u32(n.untagged), e, d];
        self.call(self.h.discr, &[t, dt], args);
    }

    /// The tag of `variant` is written into `place`; the fields stay as they are.
    fn set_discriminant(&mut self, place: Place<'tcx>, variant: VariantIdx) {
        if !plain(place) {
            return;
        }
        let t = self.place_ty(place);
        match self.tag_layout(t) {
            None => {
                self.blind(Category::SetDiscriminant, "");
                self.clobber(place);
            }
            Some(TagLayout::Fixed) => {}
            // the variant with the niche in its own field has no tag to write
            Some(TagLayout::Field { niche: Some(n), .. }) if n.untagged == variant.as_u32() => {}
            Some(TagLayout::Field { offset, code, .. }) => {
                let p = self.addr_of(place, t);
                let args = vec![self.c_u32(offset), self.c_u32(tycode::bytes(code)), p];
                self.call(self.h.clobber_at, &[t], args);
            }
        }
    }

    fn binary(&mut self, dest: Place<'tcx>, b: BinOp, x: &Operand<'tcx>, y: &Operand<'tcx>) {
        match binop_code(b) {
            Some((opc, flavor)) => self.binary_op(dest, opc, flavor, x, y),
            None => self.clobber(dest),
        }
    }

    fn binary_op(&mut self, dest: Place<'tcx>, opc: u8, flavor: Flavor, x: &Operand<'tcx>, y: &Operand<'tcx>) {
        let (xt, yt) = (self.operand_ty(x), self.operand_ty(y));
        let (ca, cb) = (ty_code(self.tcx, xt), ty_code(self.tcx, yt));
        let (true, true) = (scalar(ca), scalar(cb)) else { return self.clobber(dest) };
        if tycode::kind(ca) == tycode::FLOAT && matches!(opc, op::ADD | op::SUB | op::MUL | op::DIV | op::REM) {
            // once per function: it is about the function, not the line
            if !self.seen.iter().any(|(c, ..)| *c == Category::Float) {
                self.blind(Category::Float, "");
            }
        }
        let (Some((a, ak)), Some((bb, bk))) = (self.operand_addr(x), self.operand_addr(y)) else { return self.clobber(dest) };
        let meta = u32::from(opc) | u32::from(ca) << 8 | u32::from(cb) << 16 | u32::from(u8::from(ak) | u8::from(bk) << 1) << 24;
        let meta = Operand::const_from_scalar(self.tcx, self.tcx.types.u32, Scalar::from_u32(meta), self.si.span);
        match flavor {
            Flavor::Plain => {
                let dt = self.place_ty(dest);
                let d = self.addr_of(dest, dt);
                self.call(self.h.bin, &[xt, yt, dt], vec![meta, a, bb, d]);
            }
            Flavor::Overflow => {
                let tcx = self.tcx;
                let (v, f) = (tcx.mk_place_field(dest, FieldIdx::from_u32(0), xt), tcx.mk_place_field(dest, FieldIdx::from_u32(1), tcx.types.bool));
                let (dv, df) = (self.addr_of(v, xt), self.addr_of(f, tcx.types.bool));
                self.call(self.h.bin_ovf, &[xt, yt, xt, tcx.types.bool], vec![meta, a, bb, dv, df]);
            }
        }
    }

    fn unary(&mut self, dest: Place<'tcx>, u: UnOp, x: &Operand<'tcx>) {
        let xt = self.operand_ty(x);
        let ca = ty_code(self.tcx, xt);
        let opc = match u {
            UnOp::Not => un::NOT,
            UnOp::Neg => un::NEG,
            UnOp::PtrMetadata => {
                // inlined `std` reads lengths all over; only `len` and `is_empty` are
                // the code under test asking for one
                if self.innermost_inlined().is_none_or(|f| matches!(self.tcx.opt_item_name(f).as_ref().map(|n| n.as_str()), Some("len" | "is_empty"))) {
                    self.blind(Category::SliceLength, "");
                }
                return self.clobber(dest);
            }
        };
        if !scalar(ca) {
            return self.clobber(dest);
        }
        let Some((a, ak)) = self.operand_addr(x) else { return self.clobber(dest) };
        let dt = self.place_ty(dest);
        let d = self.addr_of(dest, dt);
        let meta = u32::from(opc) | u32::from(ca) << 8 | u32::from(u8::from(ak)) << 24;
        let meta = Operand::const_from_scalar(self.tcx, self.tcx.types.u32, Scalar::from_u32(meta), self.si.span);
        self.call(self.h.un, &[xt, dt], vec![meta, a, d]);
    }

    fn cast(&mut self, dest: Place<'tcx>, kind: CastKind, x: &Operand<'tcx>, to: Ty<'tcx>) {
        let xt = self.operand_ty(x);
        let (ca, cd) = (ty_code(self.tcx, xt), ty_code(self.tcx, to));
        let code = match kind {
            CastKind::IntToInt => cast::INT_TO_INT,
            CastKind::IntToFloat => cast::INT_TO_FLOAT,
            CastKind::FloatToInt => cast::FLOAT_TO_INT,
            CastKind::FloatToFloat => cast::FLOAT_TO_FLOAT,
            // the same bytes under another type
            CastKind::Transmute => return self.copy(x, dest),
            // a `&T` to `&dyn Trait` and the like lose nothing; std's own pointer
            // plumbing, inlined, is not something the code under test chose
            CastKind::PtrToPtr | CastKind::PointerExposeProvenance | CastKind::PointerWithExposedProvenance | CastKind::FnPtrToPtr if !self.inlined() => {
                self.blind(Category::PointerCast, "");
                return self.clobber(dest);
            }
            _ => return self.clobber(dest),
        };
        if !scalar(ca) || !scalar(cd) {
            return self.clobber(dest);
        }
        let Some((a, ak)) = self.operand_addr(x) else { return self.clobber(dest) };
        let dt = self.place_ty(dest);
        let d = self.addr_of(dest, dt);
        let meta = u32::from(code) | u32::from(ca) << 8 | u32::from(cd) << 16 | u32::from(u8::from(ak)) << 24;
        let meta = Operand::const_from_scalar(self.tcx, self.tcx.types.u32, Scalar::from_u32(meta), self.si.span);
        self.call(self.h.cast, &[xt, dt], vec![meta, a, d]);
    }

    /// The whole value is cleared, then each field is copied in from its operand.
    fn aggregate(&mut self, dest: Place<'tcx>, kind: &AggregateKind<'tcx>, fields: &IndexVec<FieldIdx, Operand<'tcx>>) {
        self.clobber(dest);
        let tcx = self.tcx;
        let base = match kind {
            AggregateKind::Tuple | AggregateKind::Closure(..) | AggregateKind::Coroutine(..) | AggregateKind::CoroutineClosure(..) => dest,
            AggregateKind::Adt(def, variant, ..) => {
                let adt = tcx.adt_def(*def);
                if adt.is_union() {
                    if !self.inlined() {
                        self.blind(Category::Union, &tcx.def_path_str(*def));
                    }
                    return;
                }
                if adt.is_enum() {
                    tcx.mk_place_elem(dest, PlaceElem::Downcast(None, *variant))
                } else {
                    dest
                }
            }
            AggregateKind::Array(_) => dest,
            AggregateKind::RawPtr(..) => return,
        };
        let n = fields.len() as u64;
        for (i, f) in fields.iter_enumerated() {
            let ft = self.operand_ty(f);
            let place = match kind {
                AggregateKind::Array(_) => tcx.mk_place_elem(base, PlaceElem::ConstantIndex { offset: i.as_u32() as u64, min_length: n, from_end: false }),
                _ => tcx.mk_place_field(base, i, ft),
            };
            self.copy(f, place);
        }
        let _ = VariantIdx::from_u32(0);
    }

    // --- terminators -------------------------------------------------------------

    fn site(&self, bb: BasicBlock) -> u64 {
        self.fn_hash.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(u64::from(bb.as_u32()) + 1)
    }

    /// A call to the runtime itself: nothing to track.
    fn is_hook(&self, func: &Operand<'tcx>) -> bool {
        match self.operand_ty(func).kind() {
            TyKind::FnDef(id, _) => self.tcx.crate_name(id.krate).as_str() == "kfuzz_sym",
            _ => false,
        }
    }

    /// The function the current statement was written in, when the inliner copied it here.
    fn innermost_inlined(&self) -> Option<DefId> {
        let mut scope = Some(self.si.scope);
        while let Some(data) = scope.and_then(|sc| self.scopes.get(sc)) {
            if let Some((instance, _)) = data.inlined {
                return Some(instance.def_id());
            }
            scope = data.parent_scope;
        }
        None
    }

    fn inlined(&self) -> bool {
        self.innermost_inlined().is_some()
    }

    // --- blind spots ---------------------------------------------------------------

    /// Records that the analysis loses track at the current statement.
    fn blind(&mut self, category: Category, detail: &str) {
        if self.cold {
            return;
        }
        let at = self.describe();
        if self.seen.insert((category, at.clone())) {
            inventory(self.tcx, format!("{:x}\tB\t{}\t{at}\t{detail}", self.fn_hash, category.code()));
        }
    }

    /// The blind spots that show only in what the inliner brought in: `HashMap::new()`
    /// may leave no call behind, but the scopes still name the functions it ran.
    fn inlined_calls(&mut self) {
        let outer = self.si;
        let found: Vec<(Category, DefId, SourceInfo)> = self
            .scopes
            .iter()
            .filter_map(|data| {
                let (instance, call) = data.inlined?;
                let id = instance.def_id();
                let si = SourceInfo { span: call, scope: data.parent_scope.unwrap_or(outer.scope) };
                Some((unrepeatable(self.tcx, id)?, id, si))
            })
            .collect();
        for (category, id, si) in found {
            self.si = si;
            let detail = self.tcx.def_path_str(id);
            self.blind(category, &detail);
        }
        self.si = outer;
    }

    /// What is lost at a call the replay does not follow into.
    fn blind_call(&mut self, func: &Operand<'tcx>, args: &[Spanned<Operand<'tcx>>], dest: Place<'tcx>, diverges: bool) {
        let tcx = self.tcx;
        let fty = self.operand_ty(func);
        let (id, generics) = match fty.kind() {
            TyKind::FnDef(id, generics) => (*id, generics.skip_binder()),
            // in inlined code the pointer is `std`'s own (thread locals, in-place
            // collection), unless the function has one of its own to pass in
            TyKind::FnPtr(..) if self.inlined() && !self.own_fn_ptr => return,
            TyKind::FnPtr(..) => return self.blind(Category::FnPtr, ""),
            _ => return,
        };
        let callee = if tcx.trait_of_assoc(id).is_none() {
            id
        } else {
            let env = ty::TypingEnv::post_analysis(tcx, self.def_id);
            match ty::Instance::try_resolve(tcx, env, id, generics) {
                Ok(Some(inst)) => match inst.def {
                    ty::InstanceKind::Item(d) | ty::InstanceKind::Intrinsic(d) => d,
                    ty::InstanceKind::Virtual(..) => return self.blind(Category::DynCall, &tcx.def_path_str(id)),
                    ty::InstanceKind::Shim(ty::ShimKind::FnPtr(..)) => return self.blind(Category::FnPtr, ""),
                    _ => return,
                },
                // a call on a type parameter: which function it is depends on the caller
                _ => return,
            }
        };
        let path = tcx.def_path_str(callee);
        if tcx.is_foreign_item(callee) && crate::instrumented(tcx.crate_name(callee.krate).as_str()) {
            return self.blind(Category::Ffi, &path);
        }
        if let Some(category) = unrepeatable(tcx, callee) {
            return self.blind(category, &path);
        }
        // debug assertions of `std`, its allocator and growing a buffer move no values
        // of the program's, and neither do the SIMD and pointer arithmetic that inlined
        // containers and iterators are made of
        if crate::instrumented(tcx.crate_name(callee.krate).as_str()) || diverges || path.ends_with("precondition_check") || path.contains("raw_vec::") || path.contains("::__rust_") {
            return;
        }
        if self.inlined() && (path.starts_with("std::arch::") || path.starts_with("core::arch::") || path.contains("::ptr_offset_from")) {
            return;
        }
        let ret = self.place_ty(dest);
        if ret.walk().filter_map(|a| a.as_type()).any(|t| matches!(t.kind(), TyKind::Adt(d, _) if tcx.item_name(d.did()).as_str() == "RandomState")) {
            return self.blind(Category::Nondeterministic, &path);
        }
        let tys: Vec<Ty<'tcx>> = args.iter().map(|a| self.operand_ty(&a.node)).collect();
        let float = |t: Ty<'tcx>| matches!(t.peel_refs().kind(), TyKind::Float(_));
        if tys.iter().any(|&t| float(t)) && (float(ret) || ret.is_bool()) {
            return self.blind(Category::FloatMath, &path);
        }
        if tcx.is_foreign_item(callee) {
            return self.blind(Category::Ffi, &path);
        }
        // nothing of the input can be in constants and `()`
        if self.returns_pin(dest) || args.iter().all(|a| matches!(a.node, Operand::Constant(_)) || self.operand_ty(&a.node).is_unit()) {
            return;
        }
        // Lost: a result that could hold input (pointers are never symbolic, and what
        // they point to keeps its own shadow), what is written through `&mut`, and the
        // parameters of a closure called back from there.
        let result = !(ret.is_unit() || ret.is_never() || ret.is_ref() || ret.is_raw_ptr());
        let written = tys.iter().any(|t| matches!(t.kind(), TyKind::Ref(_, _, ty::Mutability::Mut) | TyKind::RawPtr(_, ty::Mutability::Mut)));
        let calls_back = tys.iter().any(|t| matches!(t.peel_refs().kind(), TyKind::Closure(..)));
        if result || written || calls_back {
            self.blind(Category::OpaqueCall, &path);
        }
    }

    /// The function and the source span of the current statement. Code the MIR inliner
    /// copied in (from `core`, say) is placed at the outermost call site in this crate:
    /// that is the line a reader can do something about.
    fn describe(&self) -> String {
        let sm = self.tcx.sess.source_map();
        format!("{}\t{}", self.fn_name, sm.span_to_diagnostic_string(self.call_site()))
    }

    /// The current statement's span, or, in inlined code, the span of the outermost call
    /// that brought it in (the inliner keeps the callee's spans and records each call site
    /// on the root scope of the code it inlined).
    fn call_site(&self) -> Span {
        let mut span = self.si.span;
        let mut scope = Some(self.si.scope);
        while let Some(sc) = scope {
            let Some(data) = self.scopes.get(sc) else { break };
            if let Some((_, call)) = data.inlined {
                span = call;
            }
            scope = data.parent_scope;
        }
        span.source_callsite()
    }

    /// What a call to a `core` function does, when it is one of the few whose meaning the
    /// analysis knows. rustc's MIR inliner never inlines into a coroutine, so in `async`
    /// code `u32::from(x)` and `x.wrapping_mul(y)` are calls, not the `Cast` and `Mul` they
    /// are everywhere else.
    fn model(&self, func: &Operand<'tcx>, args: &[Spanned<Operand<'tcx>>], dest: Place<'tcx>) -> Option<Model> {
        let tcx = self.tcx;
        let TyKind::FnDef(id, _) = self.operand_ty(func).kind() else { return None };
        if tcx.crate_name(id.krate).as_str() != "core" || !plain(dest) {
            return None;
        }
        let tys: Vec<Ty<'tcx>> = args.iter().map(|a| self.operand_ty(&a.node)).collect();
        let (name, dt) = (tcx.item_name(*id), self.place_ty(dest));
        let little = matches!(tcx.data_layout.endian, rustc_abi::Endian::Little);
        let kind = |t: Ty<'tcx>| tycode::kind(ty_code(tcx, t));
        let int = |t: Ty<'tcx>| matches!(kind(t), tycode::UINT | tycode::SINT);
        match (tcx.trait_of_assoc(*id), name.as_str(), tys.as_slice()) {
            // `x.await` is `IntoFuture::into_future(x)`, which for a future is `x`; `From<T> for T`
            // and `Into<T> for T` are identities too
            (Some(tr), "from" | "into" | "into_future", [s]) if *s == dt && matches!(tcx.item_name(tr).as_str(), "From" | "Into" | "IntoFuture") && tcx.crate_name(tr.krate).as_str() == "core" => Some(Model::Copy),
            (Some(tr), "from" | "into", [s]) if matches!(tcx.item_name(tr).as_str(), "From" | "Into") && tcx.crate_name(tr.krate).as_str() == "core" => {
                let (float_from, float_to) = (kind(*s) == tycode::FLOAT, kind(dt) == tycode::FLOAT);
                if !scalar(ty_code(tcx, *s)) || !scalar(ty_code(tcx, dt)) {
                    return None;
                }
                match (float_from, float_to) {
                    (false, false) => Some(Model::Cast(CastKind::IntToInt)),
                    (false, true) => Some(Model::Cast(CastKind::IntToFloat)),
                    (true, true) => Some(Model::Cast(CastKind::FloatToFloat)),
                    (true, false) => None,
                }
            }
            (None, "wrapping_add", [x, y]) if x == y && int(*x) => Some(Model::Bin(BinOp::Add)),
            (None, "wrapping_sub", [x, y]) if x == y && int(*x) => Some(Model::Bin(BinOp::Sub)),
            (None, "wrapping_mul", [x, y]) if x == y && int(*x) => Some(Model::Bin(BinOp::Mul)),
            // `Ord::min`/`max` and `cmp::min`/`max` on integers end in these intrinsics (calls even
            // after inlining); in a coroutine the trait methods themselves stay calls
            (None, "integer_min", [x, y]) if x == y && int(*x) => Some(Model::Op(op::MIN)),
            (None, "integer_max", [x, y]) if x == y && int(*x) => Some(Model::Op(op::MAX)),
            (Some(tr), "min" | "max", [x, y]) if x == y && int(*x) && tcx.item_name(tr).as_str() == "Ord" && tcx.crate_name(tr.krate).as_str() == "core" => {
                Some(Model::Op(if name.as_str() == "min" { op::MIN } else { op::MAX }))
            }
            // the bytes of an integer in the order they have in memory
            (None, "from_le_bytes" | "from_ne_bytes", [_]) if little && int(dt) => Some(Model::Copy),
            (None, "to_le_bytes" | "to_ne_bytes", [x]) if little && int(*x) => Some(Model::Copy),
            _ => None,
        }
    }

    /// Whether a call's result is a `core::pin::Pin`.
    fn returns_pin(&self, dest: Place<'tcx>) -> bool {
        match self.place_ty(dest).kind() {
            TyKind::Adt(def, _) => self.tcx.item_name(def.did()).as_str() == "Pin" && self.tcx.crate_name(def.did().krate).as_str() == "core",
            _ => false,
        }
    }

    fn terminator(&mut self, mut term: Terminator<'tcx>) {
        let here = self.cur;
        let mut post: Option<PostCall<'tcx>> = None;
        match &term.kind {
            TerminatorKind::Call { func, args, destination, target, .. } if !self.is_hook(func) && self.model(func, args, *destination).is_none() => {
                self.blind_call(func, args, *destination, target.is_none())
            }
            TerminatorKind::InlineAsm { .. } => self.blind(Category::InlineAsm, ""),
            _ => {}
        }
        match &mut term.kind {
            TerminatorKind::SwitchInt { discr, targets } => {
                let t = self.operand_ty(discr);
                let code = ty_code(self.tcx, t);
                if scalar(code) && !matches!(discr, Operand::Constant(_)) {
                    let loc = self.site(here);
                    if let Some((a, _)) = self.operand_addr(discr) {
                        let otherwise = &self.blocks[targets.otherwise()];
                        let live = !(otherwise.statements.is_empty() && matches!(otherwise.terminator.as_ref().map(|t| &t.kind), Some(TerminatorKind::Unreachable)));
                        let values: Vec<String> = targets.iter().map(|(v, _)| v.to_string()).collect();
                        inventory(self.tcx, format!("{loc:x}\tS\t{}\t{}\t{}\t{code}", self.describe(), values.join(","), u8::from(live)));
                        let (l, c) = (self.c_u64(loc), self.c_u32(u32::from(code)));
                        self.call(self.h.branch, &[t], vec![l, c, a]);
                    }
                }
            }
            TerminatorKind::Assert { cond, expected, msg, .. } => {
                let kind = match &**msg {
                    AssertKind::Overflow(..) | AssertKind::OverflowNeg(_) => check::OVERFLOW,
                    AssertKind::BoundsCheck { .. } => check::BOUNDS,
                    AssertKind::DivisionByZero(_) | AssertKind::RemainderByZero(_) => check::DIV_ZERO,
                    _ => check::OTHER,
                };
                let t = self.operand_ty(cond);
                if scalar(ty_code(self.tcx, t)) && !matches!(cond, Operand::Constant(_)) {
                    let loc = self.site(here);
                    if let Some((a, _)) = self.operand_addr(cond) {
                        inventory(self.tcx, format!("{loc:x}\tA\t{}\t{}", self.describe(), kind));
                        let (l, m) = (self.c_u64(loc), self.c_u32(u32::from(*expected) | u32::from(kind) << 1));
                        self.call(self.h.check, &[t], vec![l, m, a]);
                    }
                }
            }
            TerminatorKind::Call { func, args, destination, .. } if !self.is_hook(func) && self.model(func, args, *destination).is_some() => {
                // a std function with a known meaning: the hooks of the operation it
                // performs stand in for the call, which then runs without any protocol
                let (m, dest) = (self.model(func, args, *destination).expect("checked in the guard"), *destination);
                let a: Vec<Operand<'tcx>> = args.iter().map(|a| a.node.clone()).collect();
                match m {
                    Model::Bin(b) => self.binary(dest, b, &a[0], &a[1]),
                    Model::Op(opc) => self.binary_op(dest, opc, Flavor::Plain, &a[0], &a[1]),
                    Model::Cast(kind) => {
                        let to = self.place_ty(dest);
                        self.cast(dest, kind, &a[0], to)
                    }
                    Model::Copy => self.copy(&a[0], dest),
                }
            }
            TerminatorKind::Call { func, args, destination, target, .. } if !self.is_hook(func) => {
                let callee = match self.operand_ty(func).kind() {
                    TyKind::FnDef(id, _) if self.tcx.trait_of_assoc(*id).is_none() => fn_id(self.tcx, *id),
                    _ => 0,
                };
                let (c, n) = (self.c_u64(callee), self.c_u32(args.len() as u32));
                self.call(self.h.call_begin, &[], vec![c, n]);
                let mut muts = Vec::new();
                for a in args.iter() {
                    let t = self.operand_ty(&a.node);
                    if let Some((p, konst)) = self.operand_addr(&a.node) {
                        let k = self.c_bool(konst);
                        self.call(self.h.call_arg, &[t], vec![k, p]);
                    }
                    if let (Operand::Copy(p) | Operand::Move(p), TyKind::Ref(_, pointee, ty::Mutability::Mut) | TyKind::RawPtr(pointee, ty::Mutability::Mut)) = (&a.node, t.kind()) {
                        if plain(*p) {
                            muts.push((*pointee, *p));
                        }
                    }
                }
                // `Pin::new_unchecked(&mut fut)` and its kin only wrap the pointer: the future's
                // state, which is where an async fn keeps its symbolic arguments, stays as it is
                if self.returns_pin(*destination) {
                    muts.clear();
                }
                if let Some(next) = *target {
                    let post_bb = self.blocks.push(BasicBlockData::maybe_unterminated(None, false));
                    *target = Some(post_bb);
                    post = Some((post_bb, next, muts, *destination));
                }
            }
            TerminatorKind::Return => {
                let t = self.decls[RETURN_PLACE].ty;
                let p = self.addr_of(RETURN_PLACE.into(), t);
                self.call(self.h.fn_exit, &[t], vec![p]);
            }
            _ => {}
        }
        let b = &mut self.blocks[self.cur];
        b.statements = std::mem::take(&mut self.stmts);
        b.terminator = Some(term.clone());

        // after a call: the destination takes the callee's result, and what the callee
        // may have written through `&mut` arguments is no longer tracked
        if let Some((post_bb, next, muts, dest)) = post {
            self.cur = post_bb;
            self.stmts = Vec::new();
            self.si = term.source_info;
            if plain(dest) {
                let t = self.place_ty(dest);
                let p = self.addr_of(dest, t);
                self.call(self.h.call_end, &[t], vec![p]);
            }
            for (pointee, p) in muts {
                let tcx = self.tcx;
                let r = tcx.mk_place_deref(p);
                let ptr = self.tmp(Ty::new_imm_ptr(tcx, pointee));
                self.assign(ptr.into(), Rvalue::RawPtr(RawPtrKind::Const, r));
                self.call(self.h.call_mut, &[pointee], vec![Operand::Move(ptr.into())]);
            }
            let b = &mut self.blocks[self.cur];
            b.statements = std::mem::take(&mut self.stmts);
            b.terminator = Some(Terminator { source_info: term.source_info, kind: TerminatorKind::goto(next) });
        }
    }
}

/// A place the rewrite can take the address of: no projection that changes how the
/// address is computed in a way MIR would not allow on a raw pointer.
fn plain(p: Place<'_>) -> bool {
    p.projection.iter().all(|e| !matches!(e, PlaceElem::OpaqueCast(_) | PlaceElem::UnwrapUnsafeBinder(_)))
}
