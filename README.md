# kfuzz: comparison-aware fuzzing of a crate's public functions

kfuzz generates a fuzz crate for your library: one target per public function it
can feed with bytes (auto-harnesses), plus one per `#[kfuzz::harness]` you write
for the cases that need a precondition or a hand-built input. It fuzzes each
with libFuzzer (default) or its own LibAFL engine, which adds comparison
logging, input-to-state replacement, a solver stage for arithmetic that plain
mutation never guesses, and (opt-in, `--concolic`) concolic execution of the
program's MIR with Z3.

`cargo kfuzz explore` runs fuzzing and both solvers in rounds until a round takes
no new branch of the program's MIR, then reports every branch direction of the crate
that no run took, each with a reason: never reached, not input-dependent,
unsatisfiable on the paths asked, solver timeout. `cargo kfuzz ci` is the check
for a pull request: the committed corpus must still behave as its committed
snapshots say, the harnesses that reach the changed functions are explored, and
the branches of those functions that no run took are listed. kfuzz used to start
with a Kani proof pass; that has been removed. Nothing kfuzz prints is a proof.

```
 public functions (rustdoc JSON)  +  #[kfuzz::harness] (optional, for the rest)
              │
        cargo kfuzz init ──▶ fuzz/ (cargo-fuzz layout, libfuzzer + libafl features)
              │
        cargo kfuzz fuzz ──▶ crashes → fix the code or the contract
              │
   --engine libfuzzer   cargo-fuzz, libFuzzer
   --engine libafl      kfuzz-libafl: cmplog + I2S + gradient stage
        --concolic      + a MIR-instrumented build of each target, traced and solved with Z3
              │
        cargo kfuzz explore ──▶ rounds of libafl + gradient + concolic until nothing new
              │                 ──▶ minimized corpus, closure report (.kfuzz/explore/)
              │   --record      ──▶ fuzz/snapshots/: what each corpus input does (commit both)
              │
        cargo kfuzz ci --base origin/main ──▶ replay vs snapshots, explore what changed,
                                              untaken branches of changed functions
```

## Layout

| path | what |
|---|---|
| `kfuzz/` | runtime: `Input` byte decoder, `Arbitrary`, runtime contract checks, `rt::expecting_panic`, the deterministic Tokio runtime, outcome recording for snapshots |
| `kfuzz-macros/` | `#[kfuzz::contract(..)]`, `#[kfuzz::harness(..)]`, `#[derive(kfuzz::Arbitrary)]` |
| `kfuzz-libafl/` | the LibAFL engine and its solver (see Engines) |
| `kfuzz-sym/` | the concolic runtime: the hooks the instrumented MIR calls, and the trace format |
| `kfuzz-mir/` | `kfuzz-rustc`, a rustc driver that instruments MIR (its own workspace: it needs a nightly with `rustc-dev`) |
| `kfuzz-concolic/` | replays a trace into an expression DAG, builds path constraints, solves them with Z3 over SMT-LIB |
| `cargo-kfuzz/` | orchestrator: `init` (auto-harness discovery through rustdoc JSON), `fuzz`, `explore`, `ci`, `lint` |
| `demo/` | three functions (one clean, two with bugs), plus the generated `fuzz/` with a committed corpus and snapshots |
| `bench/` | harnesses for comparing engines, and `scripts/bench-engines.sh` |

## Usage

```rust
#[kfuzz::contract(
    requires(divisor != 0),
    ensures(|r: &u32| *r <= dividend),
)]
pub fn my_div(dividend: u32, divisor: u32) -> u32 { dividend / divisor }

// in a `pub mod proofs` file module:
#[kfuzz::harness(crate::my_div)]
fn check_my_div(dividend: u32, divisor: u32) {}
```

```sh
cargo install --path cargo-kfuzz
cd your-crate
cargo kfuzz init                          # generates fuzz/: auto-harnesses + your #[kfuzz::harness] fns
cargo kfuzz init --no-auto                # only the #[kfuzz::harness] fns (no nightly rustdoc needed)
cargo kfuzz fuzz --fuzz-time 300 -j 4     # fuzz every target, 4 at a time
cargo kfuzz fuzz --engine libafl          # the LibAFL engine instead of libFuzzer
cargo kfuzz fuzz --harness parse::header  # one target: its name, `module::name`, or the function's path
cargo kfuzz explore --time 120            # rounds until nothing new, then the closure report
cargo kfuzz explore --record              # ... and snapshot what each corpus input does
cargo kfuzz ci --base origin/main         # what a pull request runs (see CI)
cargo kfuzz lint                          # where the analysis loses track (see Blind spots)
cargo kfuzz init --ci                     # also write .github/workflows/kfuzz.yml
```

On the demo, `check_header` (a bug behind a 32-bit magic value and a flag
combination) and `check_rle` (an off-by-one that any input summing past 512
hits) crash within a second; `check_midpoint` runs clean.

A library with no harness at all works too. This one has a bug behind a magic
number inside a `Vec<u8>`, which `init` finds without being told about the function:

```rust
#[derive(kfuzz::Arbitrary)]
pub struct Header { pub magic: u32, pub len: u8 }

pub fn parse(h: Header, data: Vec<u8>) -> usize {
    if h.magic == 0xCAFE_BABE && data.len() > 3 && data[3] == 7 { panic!("boom"); }
    usize::from(h.len) + data.len()
}
```

`cargo kfuzz init` prints `auto   my_crate::parse`; `cargo kfuzz fuzz --engine
libafl` crashes it within a second.

A crate need not mention kfuzz at all: the generated `fuzz/` crate takes its
`kfuzz`, `kfuzz-libafl` and `kfuzz-sym` dependencies from the crate's own
`kfuzz = ...` line when it has one, and otherwise from the kfuzz sources
(`KFUZZ_DIR`, by default the checkout `cargo-kfuzz` was built from; kfuzz is not
on crates.io). That is how `miniz_oxide` was run (see Status).

## How the pieces fit

**Contracts.** `#[kfuzz::contract]` turns the clauses into runtime checks: a
wrapper with the original name checks `requires`, calls the original body, then
evaluates each `ensures` closure on `&result`. A failed check panics, which the
fuzzer reports as a crash. A failed precondition inside the program means a
*caller* broke the contract, or the precondition is stronger than the code needs.

**Harnesses.** The parameter list declares the inputs: `let x: T = input.any();`
per parameter, in order. Inputs that fail the target's precondition are
discarded, so top-level crashes are never caused by invalid inputs. The old
`unwind = N` option is still accepted and ignored.

**Auto-harnesses.** `init` runs `cargo +nightly rustdoc --lib` with JSON output
(`--document-hidden-items`, so it also sees the contract helpers) and reads the
crate's public API from it, which is why it needs a nightly toolchain and a
library target; `--no-auto` skips all of this. The format is the nightly's:
`cargo-kfuzz` pins `rustdoc-types` to one format version and says so if your
nightly writes another.

- **Which functions.** Public free functions, including re-exports, and the
  associated functions and methods in the inherent impls of public,
  non-generic types. Each becomes a target `auto_<path>` (`auto_parse`,
  `auto_Counter__new`) if every parameter can be built from bytes (see Byte
  layout): numbers, `bool`, `char`, `String`, `Vec<T>`, `Box<T>`, `Option<T>`,
  arrays and tuples of those, `&T`, `&mut T`, `&[T]`, `&str`, your structs and
  enums with `#[derive(kfuzz::Arbitrary)]`, and the generic parameters below.
- **Generic parameters.** An argument that is a type parameter, or a reference
  to one, is built as a `String` or a `Vec<u8>` when its bounds allow it:
  `impl AsRef<str>`, `impl AsRef<[u8]>`, `impl Into<String>`,
  `impl Into<Vec<u8>>`, `impl Borrow<str>` or `impl Borrow<[u8]>`, also written
  as `<I: AsRef<[u8]> + ?Sized>(input: &I)` or in a `where` clause. Further
  bounds that both types meet (`Clone`, `Debug`, `Send`, ...) are fine, and
  `Display` or `ToString` next to them make it a `String`. `AsRef<Path>` and
  `AsRef<OsStr>` are left out on purpose: kfuzz does not make up file names for
  a function that may write or delete them.
- **Methods.** A `self`, `&self` or `&mut self` method is called on a fresh
  value for every input: `Type::new()` when the type has a public `new()`
  without arguments that returns `Self`, else `Type::default()` when it
  implements `Default`. So `Parser::new().parse(input)` is fuzzed, as target
  `auto_Parser__parse` (written `Parser::parse(&recv, a0)`, so that a trait
  method of the same name is not called instead). Only that one state of the
  value is explored: a method that needs something set up first wants a
  hand-written harness. A method that takes only `self` has nothing for the
  fuzzer to vary and gets no target, unless it is async (the scheduler seed
  varies the interleavings).
- **Which not, and why.** `init` prints every public function it left out with
  the reason: a generic parameter it cannot choose a type for, a method on a
  type it cannot build or that takes only `self`, `unsafe`, non-Rust ABI, a
  type from another crate, a type without `Arbitrary`, a `&'static` reference,
  an array that is too long, and so on. Functions that have a hand-written `#[kfuzz::harness]` are left to
  it. The functions of an `impl` over type parameters (`impl<T> Wrapper<T>`) are
  not listed at all.
- **How the target is written.** It spells a type only where the call does not
  fix it, for a generic parameter: `let a0: Vec<u8> = input.any();`. Otherwise
  it is `let a0 = input.any();` and the call to the function decides what `a0`
  is. Arguments are decoded in parameter order, so the byte layout of a function
  is the layout of its signature; the value a method is called on takes no
  bytes. The return value is dropped. An `async fn`, or a function that returns
  an `impl Future`, is awaited on kfuzz's runtime (see Async code).
- **The oracle is the panic**: arithmetic overflow, out-of-bounds indexing,
  `unwrap`, `assert!`, and `ensures` clauses of contracts. Contract
  preconditions are filtered like in a hand-written harness, through the
  function's `__kfuzz_pre_<f>` helper, when that helper is exported where the
  function is (a function re-exported on its own, with the helper left behind
  in a private module, is fuzzed without the filter and will report
  precondition violations that the fuzzer made up).
- **Expected panics.** A function whose docs have a `# Panics` heading runs
  under `kfuzz::rt::expecting_panic`: an ordinary panic is swallowed and is not
  a finding. A contract violation inside it still is.
- **`kfuzz.toml`** at the crate root tunes this. Unknown keys are an error:

  ```toml
  skip = ["internal::dangerous"]    # never fuzz these
  expect_panic = ["parse::strict"]  # panics are not findings (as with `# Panics`)
  expect_hang = ["serve"]           # an async fn that is not meant to complete
  instrument = ["my-core"]          # dependencies to explore along with the crate
  deny = ["dyn-call", "ffi"]        # blind spots that fail `lint` and `ci` (see Blind spots)
  allow = ["ffi::wrapper"]          # functions `deny` does not apply to
  ```

  Paths are relative to the crate root; `crate::` and the crate's own name in
  front are accepted.
- **Only the crate under test is instrumented** (coverage, comparisons,
  concolic, closure report). A dependency, a sibling workspace crate included,
  is a black box: the fuzzer gets no feedback from inside it and Z3 sees none of
  its conditions. `instrument` takes package names to treat like the crate
  itself; run `init` again after changing it. `ci` instruments them too, but
  maps `git diff` only onto the crate under test. `lint` and `deny` likewise
  look for blind spots in the crate under test only.
- **Files.** The targets are `fuzz/fuzz_targets/auto_*.rs` and the list
  `fuzz/auto-harnesses.tsv`, which `fuzz` reads to know what to run. `init`
  rewrites them and deletes the ones of functions that are gone (only files it
  generated, recognised by their first comment line). Corpora under
  `fuzz/corpus/` are never touched.

**Async code.** An `async fn` target runs under `kfuzz::rt::block_on`: a fresh
single-threaded Tokio runtime for every input, with **paused time**. Virtual
time jumps forward whenever no task is ready, so a `sleep` of 30 s or a timeout
of an hour costs microseconds, and the same input behaves the same way every
time.

- **Interleavings.** Which ready task runs first, and which branch `select!`
  takes when several are ready, come from a scheduler seeded with the 8 bytes
  after the arguments. The fuzzer explores interleavings by mutating them, and
  a crash replays: the same input gives the same order. Tokio's seed API needs
  `--cfg tokio_unstable`; `init` sets it for the fuzz crate (for `--engine
  libafl` in the build profile, for `cargo fuzz` through the `RUSTFLAGS` that
  `cargo kfuzz fuzz` passes on, added to any you have set). Built without it,
  `kfuzz::rt::SEEDED` is `false`: everything still runs, but those choices are
  random per run and a crash may not replay.
- **Hangs.** If the future is still pending after one virtual hour, nothing is
  left that could wake it: a mutex locked twice, a channel nobody sends on, a
  lost wakeup. `block_on` panics with `kfuzz: never completes`, which counts as
  a crash and is not swallowed by `# Panics` or `expect_panic` (`expecting_panic`
  never swallows a panic whose message starts with `kfuzz:`). `expect_hang` in `kfuzz.toml`
  marks a function that is meant not to complete, such as a server loop.
- **Hand-written harnesses.** Write the harness as `async fn` to say that its
  target is async. The harness itself still becomes a plain
  `fn(&mut kfuzz::Input)`, so nothing else changes. `#[kfuzz::contract]` works on
  `async fn` too: the checks run around the awaited body, and `__kfuzz_pre_<f>`
  stays a plain predicate.

  ```rust
  #[kfuzz::contract(requires(n != 99))]   // a harness's target needs a contract; it may be empty
  pub async fn fetch(n: u8) -> u8 { /* ... */ }

  #[kfuzz::harness(crate::fetch)]
  async fn check_fetch(n: u8) {}
  ```
- **Setup.** `init` turns on kfuzz's `tokio` feature in the fuzz crate when any
  target is async. Your own crate need not enable it: a crate with async
  harnesses builds without the feature, and running one then panics with a
  message that says what to enable. Tokio comes from kfuzz, so a crate that does
  not depend on Tokio can have async targets too (they run on this runtime).
- **Speed.** A trivial async target ran at about 160 000 executions a second
  with `--engine libafl` (macOS arm64; the runtime is built for each input).
- **Limits.** Only what Tokio schedules on one thread is explored. Not covered:
  a multi-threaded runtime, OS threads, `spawn_blocking` (`block_in_place`
  panics on this runtime), real sockets and files, `std::time` and
  `std::thread::sleep` (real time, so not deterministic), and interleavings that
  need preemption between two awaits' worth of work (that takes loom or
  shuttle). A future that loops without ever yielding hangs the process instead
  of being reported by `block_on`; the fuzzer's own timeout is what ends it.

**Byte layout.** `kfuzz::Input` decodes values from a flat byte string:
integers and floats little-endian at their natural width, `bool` one byte,
arrays and tuples in order, `Option` a `bool` tag then the value. `Vec<T>`,
`Box<[T]>` and `String` are one length byte, capped at 64, then that many
elements (a `String` is lossy UTF-8, so no byte string is rejected); `Box<T>`
is a `T`. `#[derive(kfuzz::Arbitrary)]` on a struct draws its fields in order;
on an enum it reads a tag byte, takes it modulo the number of variants, then
reads that variant's fields. Running out of bytes yields zeros, so every byte
string is a valid input. Because the layout is fixed-width, a value's bytes sit
at a known offset, which is what lets the solver map a compared operand back to
input bytes. A length byte moves the offsets of everything after it; the
gradient stage has only been run on fixed-width harnesses (`bench/`), so how
well it does behind a `Vec` or `String` is not measured.

**Parallel fuzzing.** `fuzz` runs several harnesses at once: `-j N` / `--jobs N`
(default: the number of CPUs, capped at the number of harnesses; `-j 1` runs
them one at a time with the fuzzer's live output). `--fuzz-time` is per
harness, so the wall time is about `ceil(harnesses / jobs) × fuzz-time`. Each
fuzzer saturates one core, so lower `-j` on a busy machine. In parallel mode
each fuzzer's raw output goes to `.kfuzz/logs/fuzz-<harness>.log` and a short
summary (the panic, the failing input) is printed as each one finishes. A fuzz
command that fails without finding anything (a build error) is reported
separately as "could not run", not as a crash. Interrupting `cargo-kfuzz` stops
every fuzzer.

**Exit status of `fuzz`.** `0` when every harness ran clean, `2` when a crash was
found, `1` for anything else that went wrong (a fuzz command that could not run,
an error, an interrupt). A crash wins if both happen, so a CI job can tell "found
a bug" from "the tooling broke" and fails on both. The fuzzer's output is
classified the same way whether you run one harness at a time (shown live and
also logged) or several at once.

**Engines.** `fuzz` runs libFuzzer through cargo-fuzz by default. `--engine
libafl` runs `kfuzz-libafl` instead: an in-process LibAFL fuzzer with
libFuzzer's command line and output (`-max_total_time`, `-artifact_prefix`,
`crash-<sha1>` artifacts, `Done N runs`, exit status 77 on a crash), so
corpus layout, summaries, logs, `-j` and the exit status behave the same. What
it adds is comparison logging (cmplog) with input-to-state replacement, made
width-aware: LLVM often widens a masked 32-bit compare to 64 bits, which
LibAFL's stock replacement can't match in a random input (a small `NarrowCmps`
stage adds the narrower copies). Plain havoc never found the demo's 32-bit
magic value in 20 s; with that stage it takes under a second, every time.

The engine is built by `cargo-kfuzz` itself, not cargo-fuzz: `init` writes a
`kfuzz-libafl` cargo profile that puts coverage instrumentation on the crate
under test, `kfuzz` and the fuzz crate only, and `fuzz --engine libafl` builds
all targets in one `cargo build --profile kfuzz-libafl -Zprofile-rustflags`
(toolchain from `--fuzz-cmd`, `+nightly` by default). Under cargo-fuzz the
instrumentation flags apply to every crate, the engine included, which filled
the coverage map with the engine's own edges and ran about 50x slower.
**Third-party dependencies of your crate are not instrumented** (so their
branches give no guidance); add them to the generated profile by hand if you
need that. After changing an old `fuzz/` crate, run `cargo kfuzz init` again
(it now has a `libfuzzer` and a `libafl` feature). Not a speed win: on the demo's
trivial `check_midpoint`, libFuzzer does about 770k execs/s and `kfuzz-libafl`
about 240k.

**The gradient stage.** cmplog and input-to-state only help when a constant from
the comparison appears in the input. For `13 * x + 7 == K` it doesn't, and
neither libFuzzer nor LibAFL's havoc will ever guess it. After the input-to-state
stage, `GradientStage` takes corpus entries and picks comparisons they reach but
no run has seen satisfied: ones it has never tried first, the most recently seen
first (the frontier), then by a bandit over the progress earlier attempts made.
It then probes which input bytes move the compared operands and classifies the
landscape:

- *linear* (exact modulo 2^width, odd multipliers included): solved directly by
  2-adic elimination, usually in a few dozen executions;
- *smooth*: coordinate descent with doubling steps and bisection, over each
  byte, and when no byte step helps, over each run of adjacent bytes as one
  little-endian integer (so a step can carry: `0x2FFF` to `0x3000`). A step that
  leaves the distance as it was keeps doubling instead of ending the search,
  to cross flat ground. When the descent stalls after getting closer, it probes
  again which bytes matter where it stopped and goes on with those (up to 3
  times): the bytes that move a value can change on the way;
- *bit-smooth*: descent by bit flips;
- *hash-like* (flipping one input bit flips about half the operand's bits):
  given up on at once, so a checksum does not eat the budget.

Every probe goes through the fuzzer's own evaluation, so probes that find new
coverage join the corpus and crashes are recorded. The probes see the
comparisons in the order they ran: `kfuzz-libafl` has its own
`__sanitizer_cov_trace_cmp*` hooks (`src/cmp_hooks.c`, in C for the return
address that names a site), which fill LibAFL's cmplog map for input-to-state as
before and, while a probe runs, also append each comparison to a buffer. So a
step is accepted only if the comparisons before the target stay the same, not
merely if the target is still reached (`-ordered=0` reads cmplog's map instead,
which has no order across sites). A solved comparison is not the end of an
attempt: the stage goes on from the solved input to the comparisons that input
reaches now, up to 4 in a chain (nested conditions are solved one after the
other). Each entry gets 2 attempts per pass; once every entry has had its pass
and some comparison is still open, another pass starts (8 at most), skipping on
each entry what was already tried on it. A comparison on a field the input has
no bytes for (kfuzz reads zeros past the end) is tried again with 8 zero bytes
appended. The stage prints a one-line summary at the end of a run (targets
tried, solved by method, handed off by reason). `-gradient=0` turns it off. The
operand must depend on the input bytes (not on a hash of them).

**Float comparisons** are not traced by sancov, so the fast build has none. When
the concolic build is there (`--concolic`, `explore`, `ci`), the gradient stage
also runs entries on it: the MIR trace has every float comparison a branch
decided on, with both operands. It maps them to integers that order the same way
(the distance between two of them counts the floats in between) and descends
that distance as it does an integer one, one comparison per entry and pass, 400
executions each (each is also an instrumented run, so milliseconds). Flipping an
exponent bit moves a float by orders of magnitude, so a float comparison often
looks hash-like or rugged to the classifier; it is descended all the same. This is
for what the concolic stage cannot see into: in `x.sqrt() * 3.0 == 12.0` the
replay does not model `sqrt`, so the comparison does not depend on the input as
far as Z3 knows. If the first 16 entries traced have no float comparison, the
stage stops looking.

**Solvers wait for a plateau.** Both solver stages (gradient, concolic) stay off
while havoc and input-to-state keep finding coverage, and switch on once nothing
new has turned up for max(`-plateau_ms`, 20% of the run so far); `-plateau_ms`
defaults to 1000, and `-plateau_ms=0` runs them from the start. What the solvers
add themselves does not switch them off again; new coverage from havoc does. An
entry skipped while they are off is taken later. A solver costs milliseconds per
step where a havoc run costs microseconds, so this keeps them on the comparisons
that mutation alone did not get past.

**Concolic execution** (`fuzz --engine libafl --concolic`). The gradient stage
probes the program from outside; this stage reads the path it took. Next to each
fast binary, `cargo-kfuzz` builds a second one of the same target with
`kfuzz-rustc` as the compiler wrapper (`kfuzz-mir/`, a rustc driver; built on
first use). The driver rewrites the optimized MIR of the crate under test, `kfuzz`
and the generated targets: before every statement that computes or moves a value,
every `switchInt` and every `assert` (overflow, bounds, division by zero), it
calls a hook in `kfuzz-sym` with the operands' addresses. It also writes a branch
inventory (`fuzz/target/concolic/inventory/`): every decision with its function
and source span. Running the second binary on one input writes a trace.

`ConcolicStage` (after the gradient stage) takes each corpus entry once (at most
30 s per entry) once the solvers are on. It runs the concolic binary on it, replays the trace with a
shadow memory (each byte: an expression over the input bytes, or nothing), and
collects the decisions that depend on the input. For each direction no run has
taken yet (deepest first, at most two per site and 32 per entry; a direction is
given up after three attempts over all entries), it asks Z3 for an input
that takes it: the path up to it (only the decisions that share input bytes with
it) and the other direction, with a 2 s timeout. If that is unsatisfiable or
times out, it asks again without the path; that answer is a guess, which running
it confirms or not. Every model is checked against kfuzz's own evaluator of the
expression before it is used, and every input goes through the fuzzer's normal
evaluation, so new coverage joins the corpus and crashes are reported as usual.
The negation of an `assert` is a candidate panic: the stage asks for the overflow,
the out-of-bounds index and the zero divisor directly. A one-line summary is
printed at the end (traces, decisions, questions by answer, inputs run, new
coverage, crashes).

What the replay models: integer arithmetic (wrapping, and the overflow flags of
the checked forms), shifts, comparisons, casts, `bool`, `char`, `f32`/`f64`
(as IEEE terms), and values moving through locals, struct and enum fields,
arrays, tuples, references and calls between instrumented functions, and which
variant of an enum a `match` sees when that is in the value's bytes: a niche
(`NonZeroU32::new(x)` is `None` exactly when `x` is 0) or a tag read from the
input. `std` is
not instrumented: what it does is visible where rustc's MIR inliner copies it
into the instrumented crates (`wrapping_mul`, `from_le_bytes`, array iteration,
most small methods: the driver raises the inline threshold to 400 for them,
`KFUZZ_INLINE_THRESHOLD` changes it). rustc never inlines into a coroutine, so in
`async` code those stay calls; there a short table of `core` functions stands in
for them (`From`/`Into` between numbers, `wrapping_add/sub/mul`,
`from_le_bytes`/`to_le_bytes`, `.await`'s `into_future`). Integer `min`/`max`
(intrinsics, calls even after inlining) and `Ord::cmp` are modelled everywhere.
On the demo crate, `midpoint` (no bug) gives the stage 40 input-dependent
decisions, and Z3 answers unsatisfiable to all 12 questions: the postcondition
and the overflow checks cannot fail on those paths. That is evidence, not a proof:
paths the runs did not take are not covered.

Requirements: a nightly with the `rustc-dev` component
(`rustup component add rustc-dev --toolchain nightly`; `kfuzz-mir` pins no date,
and must be rebuilt, and maybe fixed, when the nightly moves), and `z3` on the
`PATH` (`KFUZZ_Z3` to use another). `KFUZZ_MIR_DIR` points `cargo-kfuzz` at
the `kfuzz-mir` sources when it is not run from this repository. The crate under
test must build with that nightly. It does not have to use `kfuzz`: the hooks are
in `kfuzz-sym`, which the generated fuzz crate depends on and `kfuzz-rustc` makes
every instrumented crate load (a `fuzz/` generated before that needs `cargo kfuzz
init` again). Debugging aids: `kfuzz-concolic TRACE
--inventory DIR --input FILE --verbose` replays one trace and prints each
question and answer, `KFUZZ_SMT_LOG=FILE` records every SMT-LIB exchange with Z3,
and `cargo run -p kfuzz-sym --example dump TRACE` prints a trace's events.

**Directed scheduling** (`-focus=FILE`). `kfuzz-rustc` also writes the MIR call
graph to the inventory: a line per call edge (direct calls, trait calls it can
resolve to an implementation, and the closures and coroutines a function
creates). Given a file of target functions (ids from the inventory, one per
line), the engine's scheduler measures each new corpus entry's distance to them:
it runs the entry once on the concolic build, takes the functions the run
entered, and finds the fewest calls from one of those to a target. It picks
entries with weight 1/(1+d)², and 1/64 for an entry that enters nothing leading
to a target; every fourth pick goes in queue order so that the rest of the corpus
still gets its turn. The concolic stage also asks first about the decisions in
the functions nearest the targets. Without `-focus` the order is LibAFL's queue.
`explore` writes a focus file each round with the functions that still have open
directions it might take (never reached, not asked, a solver timeout, solved but
not taken), and `ci` uses the changed functions; in both, only functions the
call graph leads to from what the harness's corpus already enters (an open
function the harness cannot call is no target).

**Benchmark** (`scripts/bench-engines.sh`, harnesses in `bench/`; empty corpus,
20 s budget, 3 seeds, macOS arm64; each cell is seeds that found the bug /
median seconds; "LibAFL" is cmplog + input-to-state + havoc, with each solver
stage added in the columns to its right; the solver columns are with the plateau
gate, at its default of 1 s; every LibAFL column has the concolic build at hand, so
the gradient stage's float probe runs in the "+ gradient" column too, which plain
`fuzz --engine libafl` without `--concolic` would not do; the last column adds
`-focus` at the function behind the bug, for the one harness that has one):

| harness | what guards the bug | libFuzzer (value profile) | LibAFL | + gradient | + concolic | + both | + both, steered |
|---|---|---|---|---|---|---|---|
| `check_affine` | `13*x + 7 == K` | 0/3 | 0/3 | **3/3**, 1.0 s | **3/3**, 1.0 s | 3/3, 1.0 s | |
| `check_scaled` | `len*12 + off == 5000` | 3/3, 0.3 s | 3/3, 0.9 s | 3/3, 0.9 s | 3/3, 0.9 s | 3/3, 0.9 s | |
| `check_assembled` | bytes assembled, xor, `== K` | 3/3, 0.2 s | 3/3, 0.0 s | 3/3, 0.0 s | 3/3, 0.0 s | 3/3, 0.0 s | |
| `check_xored` | rotate, xor, `== K` | 3/3, 0.3 s | 3/3, 0.0 s | 3/3, 0.0 s | 3/3, 0.0 s | 3/3, 0.0 s | |
| `check_checksum` | CRC32, a branch per bit, `== K` | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | |
| `check_checksum_masked` | the same CRC32 without branches | 0/3 | 0/3 | 0/3 | **3/3**, 1.1 s | 3/3, 1.1 s | |
| `check_product` | `a * b == K` (two fields) | 0/3 | 0/3 | 0/3 | **3/3**, 1.1 s | 3/3, 1.1 s | |
| `check_float` | `x*3.0 - 1.5 == 4.5` on `f64` | 3/3, 0.7 s | 3/3, 2.2 s | 3/3, 5.0 s | 3/3, 2.0 s | 3/3, 2.3 s | |
| `check_root` | `x.sqrt() * 3.0 == 12.0` on `f64` | 0/3 | 0/3 | **3/3**, 2.1 s | 0/3 | 3/3, 2.2 s | |
| `check_nested` | three conditions, each on a transformed field | 1/3, 4.2 s | 0/3 | **3/3**, 1.0 s | **3/3**, 1.1 s | 3/3, 1.0 s | |
| `check_dispatch` | a selector byte picks one of eight functions, each six nested conditions on its own field; the bug is through all six of the last | 0/3 | 0/3 | 1/3, 1.1 s | **3/3**, 1.8 s | 3/3, 1.4 s | 3/3, 1.3 s |

Read this carefully. The solver columns include the plateau gate's second: the
solvers start only after a second without new coverage, so a bug only a solver
finds takes about a second (without the gate, `-plateau_ms=0`, the same cells were
0.0 to 0.2 s). The gradient stage solves the arithmetic it was designed for
(`check_affine`, `check_nested`: on 8 seeds the gradient stage alone now finds
`check_nested` in all 8, against 5 and 7 in two earlier runs; the seed it kept
missing needed a field past the end of a short input, now padded), and the float
comparison behind `sqrt`
(`check_root`), which the concolic stage cannot: the replay does not model
`sqrt`, so to Z3 the comparison does not depend on the input. Concolic execution
solves what descent cannot: a product of two input fields, where moving one field
alone tells descent nothing; a branch-free CRC32, which is one bit-vector formula
for Z3; and the six conditions of `check_dispatch` (descent got through them once
in three). The CRC written with a branch per bit stays unsolved by every engine,
concolic included: each run's path fixes all 64 branches, and no single flip leads
to the target value. LLVM folds `rotate`/`xor` against a constant into a plain
equality, so `check_assembled` and `check_xored` are input-to-state cases that
every engine solves; times near zero are process start-up. `check_float` is found
by havoc on its own (the solution, 2.0, is a common value), and its times move
between runs (the "+ gradient" cell was 2.3 s in the run before this one).
Steering made no measurable difference on `check_dispatch`: the concolic stage
gets to the right function within its first questions either way; steering is
meant for corpora and call depths that these harnesses do not have, and has not
been measured on any. Nor did the order of comparisons: with `-ordered=0`,
`check_affine`, `check_scaled` and `check_nested` were found by the gradient
stage alone on 8 seeds out of 8, in the same times as with it. These are eleven
small harnesses written to exercise the solvers, not a sample of real code. Time
to first crash is not throughput: the LibAFL engine runs about 3x fewer
executions per second than libFuzzer on trivial targets, and a concolic run (a
second, instrumented binary per corpus entry, plus Z3) costs milliseconds where a
fuzzing run costs microseconds.

**Exploration** (`cargo kfuzz explore`). `fuzz` runs for a fixed time and says
nothing about what it did not reach. `explore` runs until a round finds nothing
new, then reports what is left. It needs what `--concolic` needs (nightly with
`rustc-dev`, `z3`) and uses the LibAFL engine. Per harness (several at once, `-j`):

1. **Trace the corpus.** Every entry of `fuzz/corpus/<h>/` runs on the concolic
   build, and its trace is replayed: the branch directions it takes (`switchInt`
   values, both sides of each `assert`) are the coverage everything else is
   measured in. This is MIR coverage of the crate under test, not LLVM edges:
   LLVM often turns a small MIR branch into branch-free code that a fuzzer's edge
   map cannot see.
2. **Rounds.** A round is one engine run with both solver stages and
   `-fixpoint=1`: the engine stops on its own once the solvers are on, every
   corpus entry has been through each of them, and nothing has been added for
   the plateau window. Then the corpus is traced again. A round that takes no
   direction the earlier ones had not ends the loop (**fixpoint**); otherwise the
   next round starts, until `--time` (per harness) runs out (**budget**). The
   concolic stage keeps what it learned in `.kfuzz/explore/<h>/concolic.tsv`
   (directions taken, Z3's answers per direction), so a later round does not ask
   again what an earlier one gave up on. A solved input that takes a new MIR
   direction is kept in the corpus even when the fast binary saw no new edge.
3. **A crash** stops that harness (fix it, then explore again); its coverage is
   taken from the corpus and the crash inputs.
4. **Minimization.** The corpus is cut down to the inputs that keep its MIR
   coverage and the functions it enters (greedy set cover; on a tie the shorter
   input wins), plus up to 8 inputs whose output no kept input has (the corpus
   is what `ci` checks behaviour against, and a change can keep every branch and
   still change a result). The others are deleted; `--keep-corpus` leaves it alone.
5. **The closure report.** Every branch direction of every function of the crate
   under test (harness glue left out) is either taken by some run or listed with
   its source line and a reason:

| reason | meaning |
|---|---|
| `function-never-reached` | no run called the function (in the summary, such functions are counted, not listed) |
| `never-reached` | the function ran, but no run got as far as this decision |
| `not-input-dependent` | every run that reached it computed the condition from constants or counters, not the input |
| `unsat` | Z3 found no input that takes it along the N paths asked. Often it is infeasible, but **not proved**: another path may reach it (a checksum with a branch per bit is the usual case) |
| `solver-timeout` | Z3 ran out of time on it |
| `solved-not-taken` | Z3 gave an input, but running it did not take the direction (something the replay does not model) |
| `model-rejected` | Z3's model failed kfuzz's own check of the expression: a kfuzz bug, please report |
| `not-asked` | input-dependent, but no question was asked (the run stopped first, or a per-input limit) |

`assert`s (overflow, bounds, division by zero, contracts) are counted apart as
checks: reached or not, and whether the failing side was found unsatisfiable. The
terminal shows a summary per function; `.kfuzz/explore/report.json` has all of it,
and `.kfuzz/explore/<h>.json` has each harness's part. On the demo:

```
[3/3] check_midpoint: fixpoint after 2 round(s) (3s)
  round 1: 9 input(s), 3 branch and check direction(s) taken, 3 new; the engine reached its fixpoint
  round 2: 10 input(s), 3 branch and check direction(s) taken, 0 new; the engine reached its fixpoint
  corpus: 9 input(s) kept of 10 (the same MIR branch coverage, and 8 more with outputs of their own)
closure of kfuzz_demo: 18 of 20 branch directions taken (90%) in 5 of 5 functions with branches or checks; 7 of 7 checks reached, 2 with no failing input found on any path asked
  midpoint::{closure#0} (src/lib.rs): 1/2 taken
    src/lib.rs:6:37 false: unsat on the 3 path(s) asked: no input takes it along them (another path may)
  rle_decoded_len (src/lib.rs): 5/6 taken
    src/lib.rs:43:16 true: the condition did not depend on the input on any run that reached it
```

(`check_header` and `check_rle` crash first, and their coverage counts.) The
`rle_decoded_len` line is the loop counter of the planted off-by-one, which no
input changes directly. Exit status: `0` when every harness ended at a fixpoint or
its budget, `2` on a crash, `1` when a harness could not run. Engine options for
the same loop by hand: `-plateau_ms=N`, `-fixpoint=1`, `-concolic_state=FILE`.

**Snapshots** (`explore --record`). After exploring, every input of
`fuzz/corpus/<h>/` runs once more and `fuzz/snapshots/<h>.tsv` records what it
did, keyed by the SHA-1 of the input:

| outcome | what the run did |
|---|---|
| `ok <value>` | the target returned this, as `Debug` prints it (`(no Debug)` for a type without it; past 256 characters, cut, with a hash of the whole) |
| `panic <message>` | it panicked: the message, without file and line (they move with every edit) |
| `never-completes` | its future was still pending after an hour of virtual time |
| `expected-panic <message>`, `expected-hang` | the same, for a function allowed to (`# Panics`, `expect_panic`, `expect_hang`) |
| `skipped` | its precondition rejected the input |
| `crash`, `timeout` | the process died (abort, stack overflow), or the input ran past 10 s |
| `unstable` | two recording runs disagreed (a `HashMap`'s order in the output, say): only "does it still not fail" is checked |

The generated targets record this themselves (`kfuzz::outcome`): run with
`-outcomes=FILE INPUT...`, a target writes one line per input, and only then
formats return values, so fuzzing pays nothing for it. Commit the corpus and the
snapshots: they are what `ci` compares against.

**CI** (`cargo kfuzz ci --base REF`). What a pull request runs, in five steps:

1. **Replay.** Every committed corpus runs against its snapshot. An input that
   does something else now, or a new input that fails, is a finding, named with
   its file and both outcomes. `--accept` rewrites the snapshots instead, once
   the change has been reviewed.
2. **What changed.** `git diff` from the merge base of `REF` and `HEAD` to the
   working tree, mapped to the functions of the crate under test through the
   function spans `kfuzz-rustc` writes to the inventory. A change inside a
   closure is the closure's.
3. **Explore what reaches it.** The harnesses whose committed corpus enters a
   changed function (from traced runs), and the auto-harnesses of the changed
   functions, are explored as `explore` does, `--time` seconds each (default 60),
   on a copy of their corpus. A crash is a finding.
4. **Report.** Every branch direction at the changed lines of a changed function
   (a decision whose source span is on, or within 2 lines of, a changed line:
   the `if` above a changed block counts) that no run took, with its reason, and
   every changed function no run called. A one-line change in a 700-line state
   machine lists its own decisions, not the whole function's. Warnings, unless
   `--strict`, which makes each a finding.
5. **Blind spots** of the changed functions (see below). A warning, or a finding
   if `kfuzz.toml` denies its category. This covers every such place in a changed
   function, not only the ones the change added.

Exit status: `0` nothing found, `2` a finding, `1` an error. The full report is
`.kfuzz/ci/report.json`. Under GitHub Actions (`GITHUB_ACTIONS=true`) each
finding and warning is also printed as an annotation, on the source line when
there is one. `init --ci` writes `.github/workflows/kfuzz.yml` at the root of the
repository (not over an existing one): Ubuntu, a nightly with `rustc-dev`, `z3`
from apt, cargo-kfuzz installed from git (set `KFUZZ_GIT` in it), a cache for the
builds, and the failing inputs and report kept as an artifact on failure.

On the demo, a one-character change to `midpoint`'s rounding
(`(a.max(b) - a.min(b) + 1) / 2`):

```
ci: compared with HEAD (merge base d13386f885): 1 function(s) of kfuzz_demo changed: midpoint
  check_midpoint: input fuzz/corpus/check_midpoint/379dc2b35a0f76121a0fcb7f465331fc58498c66 was `ok 633071232`, now `ok 633071233`
  ...
replay: 16 input(s) of 3 harness(es): 4 behaviour change(s)
explore: 1 harness(es) reach the changed functions, 20s each: check_midpoint
[1/1] check_midpoint: CRASH (0s)
  thread 'main' panicked at /path/to/kfuzz/demo/src/lib.rs:8:16:
  attempt to add with overflow
ci: FAIL: 4 behaviour change(s), 1 crash(es), 0 untaken branch direction(s) in changed code
```

The replay caught the changed results (the inputs whose two values differ by an
odd number), and exploring the changed function found the overflow the `+ 1`
brings in when the two values are far apart.

**Blind spots** (`cargo kfuzz lint`). Some Rust features hide a branch from the
solver, make it slow, or make a run not repeat. `kfuzz-rustc` records where the
crate under test uses them, with the line. `lint` lists them after building the
concolic targets (it runs nothing and needs no `z3`), exits `2` if one is denied,
and writes `.kfuzz/lint/report.json`. `ci` checks the changed functions, and
`explore` puts them in its report.

| category (deniable) | what is meant |
|---|---|
| `opaque-call` | a call into code that is not instrumented (`std` the inliner left alone, dependencies) whose result, `&mut` writes or closure calls are lost |
| `dyn-call`, `fn-ptr` | a call through `dyn Trait` or a function pointer: no call-graph edge to steer by |
| `ffi`, `inline-asm` | not visible at all |
| `nondeterministic` | `HashMap`/`HashSet` with the default hasher, `Instant::now`, `SystemTime::now`, spawning a thread, unseeded `rand` |
| `float-math` | `sqrt`, `sin`, `powf`, `max` and the rest: not modelled |
| `float` | float arithmetic: modelled, but Z3 is slow on it (once per function) |
| `catch-unwind` | unwind paths are not instrumented |
| `recursion` | a function that can call itself: path constraints grow with the depth |
| `union`, `pointer-cast` | the value is not followed |

Four more are gaps in kfuzz, not in your code. They are counted and listed in the
JSON report, and cannot be denied: `enum-discriminant` (a `match` on an enum
whose layout depends on a type parameter, such as `Option<T>` in generic code, or
on an `async` future, does not depend on the input as far as the replay sees), `slice-length`
(`s.len()` of a slice or `str` is concrete), `array-repeat` (`[x; n]`) and
`set-discriminant` (a variant of such an enum written in place).

```toml
# kfuzz.toml: a reasonable start for code that should be checkable
deny = ["nondeterministic", "dyn-call", "fn-ptr", "ffi", "inline-asm", "catch-unwind"]
allow = ["platform::clock"]   # a function, and its closures, that may
```

`opaque-call` is the one to try before denying: formatting and `HashMap` methods
are such calls. An unknown category in `deny` is an error.

What this does not see: anything inside a dependency (the call to it is
`opaque-call`), a call on a generic type parameter (which function it is depends
on the caller), other sources of nondeterminism (files, environment, sockets,
addresses), and what happens only on the way to a panic. A clean `lint` is not a
statement about correctness.

What needs only the source text is better left to rustc and clippy, which check
it without a build of kfuzz's:

```toml
# Cargo.toml
[lints.rust]
unsafe_code = "forbid"
```

```toml
# clippy.toml
disallowed-types = [
    { path = "std::collections::HashMap", reason = "a different order every run: use BTreeMap" },
    { path = "std::collections::HashSet", reason = "a different order every run: use BTreeSet" },
    { path = "std::time::Instant", reason = "take the time as an argument" },
    { path = "std::time::SystemTime", reason = "take the time as an argument" },
]
disallowed-methods = [
    { path = "std::thread::spawn", reason = "kfuzz explores one thread: use async tasks" },
    { path = "std::panic::catch_unwind", reason = "return a Result" },
]
```

**Default engine stays `libfuzzer`, and `--concolic` stays opt-in.** It needs a
nightly with `rustc-dev` and `z3`, builds every target twice, and has been run
only on macOS and on small harnesses. Use `--engine libafl` when the bug is
guarded by arithmetic on input fields, and add `--concolic` when it is guarded
by a relation between fields, a checksum without data-dependent branches, or a
float comparison inside a path the fuzzer does not reach.

## Status

Verified on macOS (arm64) with cargo-fuzz 0.13.2 and nightly
`rustc 1.102.0-nightly (2026-11-19)`.

| piece | state |
|---|---|
| `cargo-kfuzz` | 54 unit tests and 31 integration tests pass (the parallel `fuzz` runner against a fake fuzzer: timing, the job cap, summaries, interrupts, exit status, the removed Kani options; `--engine libafl` against a fake cargo: the build command, the run command, crash and failed-build handling, the generated crate; and 5 on a real fixture crate with the real nightly's rustdoc: which functions become auto-harnesses, the skip reasons, the generated sources including the async ones, `kfuzz.toml`, stale-file cleanup, selecting a target by name or path, and the tokio cfg that `fuzz` hands to `cargo fuzz`; and 2 for `explore` on fixture crates that do not use kfuzz, through the real driver and z3: a fixpoint, the two open directions with their reasons, a minimized corpus and a second run that ends after one round; and a bug inside a dependency named by `instrument`; and 1 for `ci` on a fixture git repository with four pull requests: a refactor passes, a changed result fails with the input and both outputs, also as a GitHub annotation, `--accept` rewrites the snapshot and the next run passes, and a new branch behind a CRC is reported with its line and reason, a failure only with `--strict`, and a new `HashMap` is warned about, then fails `ci` and `lint` once denied and passes once allowed; `init --ci`'s workflow is checked there too). Clippy is clean for these crates; it reports 2 lints in `demo/src/lib.rs` that predate this work. `lint` on the demo finds nothing the code can avoid; on a copy of `kfuzz-concolic` (17 auto-harnesses) it finds 373 such places, 343 of them `opaque-call`, and 54 `slice-length` gaps (and no `enum-discriminant` ones, of which there were 345 before variant tags were followed). `init` and `fuzz` run for real with both engines on the demo; `explore` on the demo and `bench/` (every planted bug found; the open directions are the ones described under Exploration). `ci` on the demo: the committed corpus (16 inputs) replays clean, and a one-character change to `midpoint` fails with 4 changed results and an overflow (see CI). The generated workflow parses as YAML; it has not run on GitHub. Auto-harnesses were run for real once, on a scratch crate of 17 public functions (macOS arm64, `--engine libafl`, 20 s each): 9 became targets, 8 were skipped with a reason, and the fuzzer found the 5 planted bugs (two overflows, two divisions by zero, a magic-number panic inside a `Vec<u8>`) and reported nothing for the other 4 (a `# Panics` function, a contract-filtered function, two clean ones). Async was run for real on two scratch crates (macOS arm64): one with seven async targets, where `--engine libafl` found six bugs within a second each (an overflow after a 30 s virtual sleep, a `select!` race that needs one input value and one scheduler seed, a mutex locked twice, a channel nobody sends on, an `unwrap` in a function returning `impl Future`, a division by zero in a hand-written async harness) and left the `expect_hang` target clean; and one with no Tokio dependency at all, whose overflow was found. The race crash replayed 40 times out of 40 on the libFuzzer-engine binary (`cargo fuzz`), and 40 different seeds with the same argument took both `select!` branches. Tried on two real crates (the "a real crate" and "a larger crate" rows). |
| `kfuzz-libafl` | 53 unit tests (command line, file naming and corpus writing, compare narrowing, the plateau gate and fixpoint, the comparison hooks' ordered buffer, the scheduler's weights and weighted pick, and the solver against synthetic programs: linear, smooth, hash-like, path preservation, budget, a field cut off by the end of the input, multi-byte fields, and `sqrt(x) * 3 == 12` from a NaN and from 20 random starts). The gradient stage was run only on `bench/` (see Engines). Run for real on the demo through `cargo kfuzz fuzz --engine libafl` (macOS arm64, LibAFL 0.16.1): both crashes found within a second, the clean harness runs clean (`Done N runs`), exit status 2 on a crash, replaying a crash file exits 77, `-runs=0` only runs the corpus, and an interrupt leaves no process behind. Not verified: Linux, a large crate, long runs (memory), a crash that is not a panic (stack overflow, abort). |
| concolic (`kfuzz-sym`, `kfuzz-mir`, `kfuzz-concolic`) | 10 unit tests of the runtime (trace format, recording, the blind-spot codes) and 61 of the replay, solver and closure report (enum variants from their tags, expression folding and evaluation, overflow flags checked exhaustively on 8-bit values, casts, floats, calls, shadow memory, three-way compares, `min`/`max`; 900 random expressions printed as SMT-LIB and checked against Z3; Z3 regressions such as the rolling hash; the concolic memory file, coverage and minimization, function extents, the reasons and the report's text; blind-spot lines; recursion; call-graph distances and the focus file; float comparisons followed through calls and `!`, and the float order). The driver has no unit tests: an end-to-end test builds a fixture crate through `kfuzz-rustc`, traces, replays and solves until it reaches each of 13 planted panics by its own message (arithmetic, calls through a struct, an array, an overflow check, a float, a rolling hash over by-value array iteration, an enum `match`, a signed multiply, an `async fn` polled by hand, a `Vec<u8>`, `min`/`max`, a variant in a niche and one in a tag), and checks the call graph it wrote (direct calls, an `async fn` to its coroutine, a poll to the coroutine's body) and the blind spots (a function per category, on its line, a function with none, and recursion); it skips itself without `rustc-dev` or `z3`. Run for real through `cargo kfuzz fuzz --engine libafl --concolic` on `bench/` (see Engines) and on a Tokio scratch crate: an `async fn` that panics when `a * b == K` after a virtual `sleep` was found by the concolic stage within 190 executions, and not by the gradient stage. Not verified: Linux, a large crate, long runs. |
| `kfuzz` runtime | 9 unit tests (byte decoding, including `Vec`/`String`/`Box`, length capping and invalid UTF-8; the outcome lines: escaping, cutting long values, `Debug` or `(no Debug)` chosen at compile time), 3 tests of the derive and 4 of `expecting_panic` (a panic is swallowed, a contract violation is not, the previous hook still reports everything else), and for async 10 tests of `rt::block_on` (virtual time, task order, a hang after one virtual hour, a lost wakeup, seeded `select!` replay) and 5 of the generated async contracts and harnesses. |
| `kfuzz-macros` | 26 unit tests check the expansion (generated items, parameter order, the derive for structs, enums and generics, error messages), and 14 behavioural tests in `kfuzz/tests/macros.rs` compile and run the generated code under `deny(warnings)`. |
| a real crate | `miniz_oxide` 0.9.1 (a DEFLATE/zlib implementation, 7,300 lines, one dependency; macOS arm64, from the local cargo registry, with its two optional `rustc-std-workspace-*` dependencies removed from the scratch copy's manifest so it resolves offline). `init`: 15 auto-harnesses, 29 public functions skipped with a reason (methods, types without `Arbitrary`, generics). `explore --time 60 -j 4`: 9 harnesses at a fixpoint, 6 out of time, no crash; 872 of 1,685 branch directions taken (52%) in 86 of 126 functions, 606 of 722 checks reached and 73 of them with no failing input found. No bug found, which is what a mature, heavily fuzzed crate should give. Most of what stays open is `not-input-dependent` (322 of 513; a `flags` argument the wrapper fixes, the `match state` of the inflate state machine, whose dispatch follows from the path, not from the input) and functions no harness calls (319: `Debug` impls, streaming and compressor-state APIs). The `decompress_to_vec` harness took 327 directions in 60 s and 328 in 120 s: it plateaus, and its concolic stage answered 83 of 88 questions unsat, most of them checks (no input makes the bounds or overflow check fail on the path asked). `ci` on a git repository of the crate, base with 244 corpus inputs and 4 recorded snapshots: a one-line equivalent rewrite of the stored-block length check passes (0 changes in 244 replays, the 4 harnesses that enter the function explored); rejecting empty stored blocks fails with 3 changed results, each naming the input and `FailedCannotMakeProgress` becoming `Failed`, exit 2. Two kfuzz problems showed up and are fixed: a crate that does not mention kfuzz could not be fuzzed (the fuzz crate asked crates.io for `kfuzz`), and `ci` listed every untaken direction of a changed function (59 for the one-line change) instead of those at the changed lines. |
| a larger crate | `jiff` 1.1.0 (dates and time zones, about 97,000 lines, with its parsers for TZif files and POSIX zone strings in a second crate, `jiff-core`, 15,000 lines). Its parsers take `impl AsRef<[u8]>` or `&self`, which auto-harnesses cannot call, so the scratch copy got 17 public wrapper functions asserting round trips. `init`: 94 auto-harnesses, 620 public functions skipped (472 methods, 131 generic). `explore --time 60 -j 6`: 71 harnesses at a fixpoint, 23 out of time, no crash; 4,538 of 13,519 directions (34%), and 6,878 of the 8,981 open ones in functions no harness reached. With `instrument = ["jiff-core"]` three time-zone wrappers went from 4 to 7 directions each to 481 to 685, and one found a bug: for a POSIX rule whose daylight saving ends, in UTC, before it starts (`AAA3BBB,40/3,40/3:30`), `to_ambiguous_timestamp` disagrees with `to_offset` (seen on the unmodified crate; the real-world rules tried agree; not reported upstream). `ci`: an equivalent rewrite of the `%l` formatter passes (1,829 inputs replayed, 2 harnesses explored, 198 s); `hour % 12` fails with exit 2 on the input that now prints midnight as ` 0` (147 s). One kfuzz bug, fixed: an instrumented dependency did not build. Limits seen: `--time` does not bound the tracing and recording after the engine stops (one harness took 170 s for a 60 s budget); what a crate initialises lazily is traced again for every input (`jiff` reading the system's zone list: 496,000 events a trace); selecting other harnesses rebuilds every concolic binary; the RFC 2822 parser never accepted an input in 64 s. |
| not verified | Linux (only macOS was tried; the concolic build too); Ctrl-C itself (SIGTERM and SIGHUP are tested, and share its handler); many harnesses at scale; a large codebase. |

## Known limitations

- **Not a proof.** A clean run means the fuzzer found nothing in the time it
  had. `explore`'s closure report says what no run reached and why, but `unsat`
  covers only the paths that were asked about, a fixpoint is "this search found
  nothing more", and directions inside `std` or dependencies are not counted at
  all. Auto-harnesses of functions with preconditions the types do not express
  (an index that must be in range, a state that must have been set up) will
  report panics that are the caller's fault: list those under `expect_panic` or
  `skip` in `kfuzz.toml`, or write a harness.
- **Contracts:** free functions only (no `self`). Parameters must be plain
  identifiers. `ensures` may mention parameters only if they are `Copy` or
  references. `old(..)` isn't supported yet. `const` is dropped (the checks
  panic with formatted messages). `async fn` is supported (see Async code).
- **Hand-written harness inputs** must be `Clone`, for the precondition filter.
  Supported types: numbers, bool, char, arrays and tuples (up to 4 for the
  auto-harnesses), `Option`, `Vec`, `Box`, `String`, and `#[derive(kfuzz::Arbitrary)]`
  structs and enums. The derive refuses unions and enums with no variants, and
  every field type must itself implement `Arbitrary` (type parameters get that
  bound). `HashMap`, `BTreeMap`, `Rc`, `Arc`, `PathBuf` and friends have no
  implementation yet.
- **Auto-harnesses** cover free functions, and the associated functions and
  methods of inherent impls. Not yet: methods of a type with neither a `new()`
  without arguments nor `Default`, other receivers (`self: Box<Self>`,
  `Pin<&mut Self>`), trait implementations, other generics (`impl Read`,
  `impl IntoIterator`, const parameters, generic types), `Self` as a parameter
  type, a function that returns a boxed or pinned future (only `async fn` and
  `-> impl Future` are awaited). They need a
  nightly rustdoc: the JSON format changes with the nightly, so `cargo-kfuzz`
  accepts exactly one (`rustdoc-types` 0.61, format 61).
- **Hand-written discovery** is a text scan of file modules under `src/`.
  Harnesses must be reachable through `pub mod`, and the attribute's target must
  be on the line of `#[kfuzz::harness(` for the matching auto-harness to be left out.
- **Old corpora.** `fuzz/corpus/<h>/` keeps whatever is in it, including seeds
  from the Kani era (`kani-*`, `assist-*`); they remain valid inputs.
- **Concolic execution** (`--concolic`) sees only what is instrumented: the crate
  under test, `kfuzz` and the generated targets. A value that goes through a
  dependency, or through a `std` function the MIR inliner did not copy in and the
  model table does not know (`memcmp`, `starts_with`, `contains`, hashing,
  sorting, a `Vec` built by `collect`, a closure called from inside `std`), comes
  out concrete, and a condition on it cannot be solved. An `&mut` passed to such a
  function makes the pointee concrete too. There are no symbolic addresses: `a[i]`
  with an input-dependent `i` reads the element `i` happened to pick (the bounds
  check on `i` is still solved). Which variant an enum is is not followed when the
  replay cannot be told its layout: `Option<T>` in generic code, or an enum that
  holds an `async` future. Nor is the length of a slice or `str`. A variant picked by a branch (`Some` in
  one arm of an `if`, `None` in the other) is reached through that branch, not
  through the `match` on it. A collection's length is a counter, not a
  function of the input: a condition on `v.len()` is reached through the
  decoding loop, one more element per solved run. Arithmetic in generic code on type parameters goes
  through trait calls and is concrete unless the implementation is instrumented.
  Only the harness's thread is traced (kfuzz's Tokio runtime is current-thread).
  A trace stops at 3 million events, 40,000 decisions or 4 million expression
  nodes. A checksum written with a branch per bit (`bench/check_checksum`) is not
  inverted: each run's path fixes every branch, and flipping one of them does not
  lead to the target value; the same CRC without branches (`check_checksum_masked`)
  is one formula that Z3 inverts. Models are checked against kfuzz's own evaluator,
  not proved: a wrong model only costs a wasted run. Only macOS (arm64) has run it.
- **Exploration** counts the branch directions of the crate under test's own
  functions, at the call site for what the MIR inliner copied in from `std` (so
  one source line can hold several decisions, e.g. a `for` loop's range checks).
  The concolic stage keys its questions by decision site, not by calling
  context, and gives up on a direction after three questions over all rounds. A
  round's coverage comes from tracing every corpus entry on the concolic build,
  which costs one instrumented run per entry per round.
- **CI** finds changed functions through the function spans of the crate under
  test. A change outside a function body (a struct, a `const`, a dependency,
  `kfuzz.toml`) changes no function, so nothing is explored for it, though the
  replay still runs every corpus. The diff is taken against the working tree, so
  uncommitted changes count. Outputs are compared as `Debug` prints them: a value
  whose `Debug` differs between machines (pointer widths, addresses) shows as a
  change, and one that differs between two runs is recorded as `unstable` and
  only checked for failure. Decisions are matched to changed lines by their source
  span, with 2 lines of margin: a guard further above a changed block is not
  listed. A replayed input may run 10 s. The workflow
  `init --ci` writes has not run on GitHub, and no part of `ci` has run on
  Linux (the podman machine here is not set up).
- **Directed scheduling** works at function granularity: the distance counts
  calls, not branches inside a function. A call through a `dyn` trait object or
  a function pointer is no edge (the driver does not know the callee), nor is a
  trait method called on a type parameter. An entry's distance
  is measured once, when it is added, by one run on the concolic build.
- **Ordered comparisons** are recorded only while the gradient stage probes
  (fuzzing runs pay nothing for them), up to 65,536 per run; a run with more
  falls back to cmplog's map, without order, for that probe. The float probe sees
  only the float comparisons of instrumented code that a branch decides on.
- **Process handling** is Unix-only. Each fuzzer runs in its own process group,
  which is killed (SIGTERM, then SIGKILL after 10 s) when `cargo-kfuzz` receives
  SIGINT/SIGTERM/SIGHUP or the safety timeout expires.

## Direction

Planned, in order, one phase at a time: ~~auto-generated harnesses for public
functions and richer input types (`Vec`, `String`, derive)~~ (done); ~~Tokio async
harnesses on a deterministic runtime~~ (done); ~~MIR-level concolic execution~~
(done, opt-in with `--concolic`; see Engines); ~~an exploration loop with a
closure report~~ (done, `cargo kfuzz explore`); ~~a CI mode that replays a
committed corpus against output snapshots and explores only the functions a change
touched~~ (done, `cargo kfuzz ci`); ~~scheduling directed at the functions with
unreached branches or a change, an ordered compare trace in the fast binary, and
the gradient stage on floats~~ (done, see Engines). Every planned phase is done.
Still open: a run on Linux; methods and trait
implementations as auto-harnesses; decisions keyed by calling context in the
concolic stage; symbolic indexing (`a[i]` with an input-dependent `i`).
