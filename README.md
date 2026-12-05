# kfuzz: comparison-aware fuzzing of a crate's public functions

kfuzz generates a fuzz crate for your library: one target per public function it
can feed with bytes (auto-harnesses), plus one per `#[kfuzz::harness]` you write
for the cases that need a precondition or a hand-built input. It fuzzes each
with libFuzzer (default) or its own LibAFL engine, which adds comparison
logging, input-to-state replacement and a solver stage for arithmetic that plain
mutation never guesses.

kfuzz used to start with a Kani proof pass (`triage`, `assist`). That has been
removed: the plan is to replace it with concolic execution and a coverage-closure
report (see Direction). Today kfuzz is a fuzzing tool; nothing it prints is a proof.

```
 public functions (rustdoc JSON)  +  #[kfuzz::harness] (optional, for the rest)
              │
        cargo kfuzz init ──▶ fuzz/ (cargo-fuzz layout, libfuzzer + libafl features)
              │
        cargo kfuzz fuzz ──▶ crashes → fix the code or the contract
              │
   --engine libfuzzer   cargo-fuzz, libFuzzer
   --engine libafl      kfuzz-libafl: cmplog + I2S + gradient stage
```

## Layout

| path | what |
|---|---|
| `kfuzz/` | runtime: `Input` byte decoder, `Arbitrary`, runtime contract checks, `rt::expecting_panic` |
| `kfuzz-macros/` | `#[kfuzz::contract(..)]`, `#[kfuzz::harness(..)]`, `#[derive(kfuzz::Arbitrary)]` |
| `kfuzz-libafl/` | the LibAFL engine and its solver (see Engines) |
| `cargo-kfuzz/` | orchestrator: `init` (auto-harness discovery through rustdoc JSON), `fuzz` |
| `demo/` | three functions (one clean, two with bugs), plus the generated `fuzz/` |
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

- **Which functions.** Public free functions, including re-exports, and
  associated functions without `self` in the inherent impls of public,
  non-generic types. Each becomes a target `auto_<path>` (`auto_parse`,
  `auto_Counter__new`) if every parameter can be built from bytes (see Byte
  layout): numbers, `bool`, `char`, `String`, `Vec<T>`, `Box<T>`, `Option<T>`,
  arrays and tuples of those, `&T`, `&mut T`, `&[T]`, `&str`, and your structs
  and enums with `#[derive(kfuzz::Arbitrary)]`.
- **Which not, and why.** `init` prints every public function it left out with
  the reason: generic, `async` (until the Tokio phase), `unsafe`, non-Rust ABI,
  takes `self`, a type from another crate, a type without `Arbitrary`, an array
  that is too long, and so on. Functions that have a hand-written
  `#[kfuzz::harness]` are left to it.
- **How the target is written.** It never spells a type: `let a0 = input.any();`
  and the call to the function decides what `a0` is. Arguments are decoded in
  parameter order, so the byte layout of a function is the layout of its
  signature. The return value is dropped.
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
  ```

  Paths are relative to the crate root; `crate::` and the crate's own name in
  front are accepted.
- **Files.** The targets are `fuzz/fuzz_targets/auto_*.rs` and the list
  `fuzz/auto-harnesses.tsv`, which `fuzz` reads to know what to run. `init`
  rewrites them and deletes the ones of functions that are gone (only files it
  generated, recognised by their first comment line). Corpora under
  `fuzz/corpus/` are never touched.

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
stage, `GradientStage` takes each corpus entry once and picks comparisons it
reaches but has never seen satisfied (a bandit decides which). It then probes
which input bytes move the compared operands and classifies the landscape:

- *linear* (exact modulo 2^width, odd multipliers included): solved directly by
  2-adic elimination, usually in a few dozen executions;
- *smooth*: coordinate descent with doubling steps and bisection;
- *bit-smooth*: descent by bit flips;
- *hash-like* (flipping one input bit flips about half the operand's bits):
  given up on at once, so a checksum does not eat the budget.

Every probe goes through the fuzzer's own evaluation, so probes that find new
coverage join the corpus and crashes are recorded. The solver prefers steps that
keep the earlier comparisons on the path satisfied, but cmplog has no order
across sites, so it can only check that the target comparison is still
reached. The stage prints a one-line summary at the end of a run (targets
tried, solved by method, handed off by reason). `-gradient=0` turns it off.
Only integer compares exist (sancov traces no float compares), and the
operand must depend on the input bytes (not on a hash of them).

**Benchmark** (`scripts/bench-engines.sh`, harnesses in `bench/`; empty corpus,
20 s budget, 5 seeds, macOS arm64; each cell is seeds that found the bug /
median seconds):

| harness | what guards the bug | libFuzzer (value profile) | LibAFL, no gradient | LibAFL + gradient |
|---|---|---|---|---|
| `check_affine` | `13*x + 7 == K` | 0/5 | 0/5 | **5/5**, under 0.1 s |
| `check_scaled` | `len*12 + off == 5000` | 5/5, 0.4 s | 5/5, 0.9 s | 5/5, under 0.1 s |
| `check_assembled` | bytes assembled, xor, `== K` | 5/5, 0.2 s | 5/5, under 0.1 s | 5/5, under 0.1 s |
| `check_xored` | rotate, xor, `== K` | 5/5, 0.4 s | 5/5, under 0.1 s | 5/5, under 0.1 s |
| `check_checksum` | CRC32 of the input `== K` | 0/5 | 0/5 | 0/5 |

Read this carefully. Only `check_affine` separates the engines: it is the one
case the stage was designed for, and the stage solves it every time. LLVM folds
`rotate`/`xor` against a constant into a plain equality, so `check_assembled` and
`check_xored` are just input-to-state cases and every engine solves them; times
near zero are process start-up. The CRC32 case is unsolved by all three, as
intended (the stage classifies it and moves on). These are five small
harnesses written to exercise the stage, not a sample of real code. Time to first
crash is not throughput: the LibAFL engine runs about 3x fewer executions per
second than libFuzzer on trivial targets.

**Default engine stays `libfuzzer`.** The evidence for switching is one
synthetic harness, the engine is slower per execution, it was only run on
macOS. Use `--engine libafl` when the bug is
guarded by arithmetic on input fields.

## Status

Verified on macOS (arm64) with cargo-fuzz 0.13.2 and nightly
`rustc 1.102.0-nightly (2026-11-19)`.

| piece | state |
|---|---|
| `cargo-kfuzz` | 30 unit tests and 27 integration tests pass (the parallel `fuzz` runner against a fake fuzzer: timing, the job cap, summaries, interrupts, exit status, the removed Kani options; `--engine libafl` against a fake cargo: the build command, the run command, crash and failed-build handling, the generated crate; and 4 on a real fixture crate with the real nightly's rustdoc: which functions become auto-harnesses, the skip reasons, the generated sources, `kfuzz.toml`, stale-file cleanup, selecting a target by name or path). Clippy is clean for these crates; it reports 2 lints in `demo/src/lib.rs` that predate this work. `init` and `fuzz` run for real with both engines on the demo. Auto-harnesses were run for real once, on a scratch crate of 17 public functions (macOS arm64, `--engine libafl`, 20 s each): 9 became targets, 8 were skipped with a reason, and the fuzzer found the 5 planted bugs (two overflows, two divisions by zero, a magic-number panic inside a `Vec<u8>`) and reported nothing for the other 4 (a `# Panics` function, a contract-filtered function, two clean ones). Not tried on a real crate. |
| `kfuzz-libafl` | 40 unit tests (command line, file naming and corpus writing, compare narrowing, and the solver against synthetic programs: linear, smooth, hash-like, path preservation, budget). The gradient stage was run only on `bench/` (see Engines). Run for real on the demo through `cargo kfuzz fuzz --engine libafl` (macOS arm64, LibAFL 0.16.1): both crashes found within a second, the clean harness runs clean (`Done N runs`), exit status 2 on a crash, replaying a crash file exits 77, `-runs=0` only runs the corpus, and an interrupt leaves no process behind. Not verified: Linux, a real or large crate, long runs (memory), a crash that is not a panic (stack overflow, abort). |
| `kfuzz` runtime | 6 unit tests (byte decoding, including `Vec`/`String`/`Box`, length capping and invalid UTF-8), 3 tests of the derive and 4 of `expecting_panic` (a panic is swallowed, a contract violation is not, the previous hook still reports everything else). |
| `kfuzz-macros` | 22 unit tests check the expansion (generated items, parameter order, the derive for structs, enums and generics, error messages), and 14 behavioural tests in `kfuzz/tests/macros.rs` compile and run the generated code under `deny(warnings)`. |
| not verified | Linux (only macOS was tried); Ctrl-C itself (SIGTERM and SIGHUP are tested, and share its handler); many harnesses at scale; a large codebase. |

## Known limitations

- **Not a proof.** A clean run means the fuzzer found nothing in the time it
  had. There is no coverage report yet, so kfuzz cannot say what it did not reach,
  and auto-harnesses of functions with preconditions the types do not express
  (an index that must be in range, a state that must have been set up) will
  report panics that are the caller's fault: list those under `expect_panic` or
  `skip` in `kfuzz.toml`, or write a harness.
- **Contracts:** free functions only (no `self`). Parameters must be plain
  identifiers. `ensures` may mention parameters only if they are `Copy` or
  references. `old(..)` isn't supported yet. `const` is dropped (the checks
  panic with formatted messages). **`async fn` is rejected** for now.
- **Hand-written harness inputs** must be `Clone`, for the precondition filter.
  Supported types: numbers, bool, char, arrays and tuples (up to 4 for the
  auto-harnesses), `Option`, `Vec`, `Box`, `String`, and `#[derive(kfuzz::Arbitrary)]`
  structs and enums. The derive refuses unions and enums with no variants, and
  every field type must itself implement `Arbitrary` (type parameters get that
  bound). `HashMap`, `BTreeMap`, `Rc`, `Arc`, `PathBuf` and friends have no
  implementation yet.
- **Auto-harnesses** cover free functions and `self`-less associated functions
  of inherent impls. Not yet: methods (`&self`, `&mut self`), trait
  implementations, generic functions, `Self` as a parameter type, `async fn`
  (Tokio phase), and what a function returns is not recorded. They need a
  nightly rustdoc: the JSON format changes with the nightly, so `cargo-kfuzz`
  accepts exactly one (`rustdoc-types` 0.61, format 61).
- **Hand-written discovery** is a text scan of file modules under `src/`.
  Harnesses must be reachable through `pub mod`, and the attribute's target must
  be on the line of `#[kfuzz::harness(` for the matching auto-harness to be left out.
- **Old corpora.** `fuzz/corpus/<h>/` keeps whatever is in it, including seeds
  from the Kani era (`kani-*`, `assist-*`); they remain valid inputs.
- **Process handling** is Unix-only. Each fuzzer runs in its own process group,
  which is killed (SIGTERM, then SIGKILL after 10 s) when `cargo-kfuzz` receives
  SIGINT/SIGTERM/SIGHUP or the safety timeout expires.

## Direction

Planned, in order, one phase at a time (none of it exists yet except where
noted): ~~auto-generated harnesses for public functions and richer input types
(`Vec`, `String`, derive)~~ (done); Tokio async harnesses on a deterministic runtime;
**MIR-level concolic execution** (a rustc driver that instruments MIR, Z3 over
the recorded path) for what the gradient stage cannot solve, such as the CRC
case above; an exploration loop that repeats fuzz, gradient and concolic rounds
and reports MIR branch coverage with a reason for each branch it did not reach;
and a CI mode that replays a committed corpus against output snapshots and
explores only the functions a change touched. A feasibility spike for the MIR
driver is done: it traces branches through async code, `std` arithmetic is
visible after MIR inlining, and Z3 inverts a CRC32 in 0.3 s.
