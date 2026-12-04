# kfuzz: Kani proofs + solver-seeded, target-scoped fuzzing

You write one harness per function, run Kani on it first, and fuzz only what
Kani couldn't settle. Kani's concrete inputs seed the fuzzer, and when the
fuzzer gets stuck on a branch it asks Kani for an input that reaches it.

```
            #[kfuzz::contract] + #[kfuzz::harness]
                          │
              ┌───────────┴────────────┐
        cfg(kani)                 not(kani)
   kani::requires/ensures     runtime pre/post checks
   proof_for_contract         fn(&mut Input) fuzz entry
              │                         │
   cargo kfuzz triage ─────────▶ fuzz/corpus/<h>/kani-*   (playback → seeds)
     ├─ proved          → skip  .kfuzz/targets/<h>.txt    (file:line of undecided checks)
     ├─ counterexample  → report + seed
     └─ inconclusive    → cargo kfuzz fuzz ──▶ crashes → fix code or contract
                                    │
                         stuck on a branch?
                                    ▼
                   cargo kfuzz assist <h> <file:line>
                   (Kani reachability query, small bound) ──▶ fuzz/corpus/<h>/assist-*
```

## Layout

| path | what |
|---|---|
| `kfuzz/` | runtime: `Input` byte decoder, `Arbitrary`, runtime contract checks |
| `kfuzz-macros/` | `#[kfuzz::contract(..)]`, `#[kfuzz::harness(..)]` |
| `cargo-kfuzz/` | orchestrator: `init`, `triage`, `fuzz`, `assist` (std only) |
| `demo/` | three functions, one per triage bucket, plus the generated `fuzz/` |

## Usage

```rust
#[kfuzz::contract(
    requires(divisor != 0),
    ensures(|r: &u32| *r <= dividend),
)]
pub fn my_div(dividend: u32, divisor: u32) -> u32 { dividend / divisor }

// in a `pub mod proofs` file module:
#[kfuzz::harness(crate::my_div)]           // add `, unwind = N` for loops
fn check_my_div(dividend: u32, divisor: u32) {}
```

The macros expand to `#[cfg(kani)]`, so declare that cfg in your crate's
`Cargo.toml`, or every use warns about an unexpected cfg condition (a macro
can't silence this for the crate it is used in):

```toml
[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }
```

```sh
cargo install --path cargo-kfuzz
cd your-crate
cargo kfuzz init                          # generates fuzz/ (cargo-fuzz layout)
cargo kfuzz triage --timeout 60 -j 4      # Kani per harness (4 at once) → verdicts, seeds, targets
cargo kfuzz fuzz --fuzz-time 300 -j 4    # fuzz everything not proved (4 at a time), then report which
                                          # triage targets the corpus reaches
cargo kfuzz assist check_rle src/lib.rs:49   # solver-assisted seed for a stuck line
```

Triage on the demo gives this (Kani 0.67.0):

| harness | verdict | why |
|---|---|---|
| `check_midpoint` | proved | arithmetic only (about a minute) |
| `check_header` | counterexample | the bug hides behind a 32-bit magic value, which is hard for blind mutation but instant for the solver. The playback input becomes a seed. |
| `check_rle` | inconclusive (timeout) | 16 × 255 unwinding is expensive, but the bug is shallow for a fuzzer. Targets: the two loops Kani was still unrolling (`src/lib.rs:42`, `:44`). |

## How the pieces fit

**Contracts.** Under `cfg(kani)` the clauses become `#[kani::requires]` and
`#[kani::ensures]`, so the proof is Kani's own. Otherwise the function becomes a
wrapper: it checks `requires`, calls the original body, then evaluates each
`ensures` closure on `&result`. A failed check panics, which the fuzzer reports
as a crash. A failed precondition inside the program means a *caller* broke the
contract, or the precondition is stronger than the code needs.

**Harnesses.** The parameter list declares the symbolic inputs. Under Kani:
`let x: T = kani::any();` per parameter, inside `proof_for_contract`. For the
fuzzer: `let x: T = input.any();` in the same order. Inputs that fail the
target's precondition are discarded, mirroring Kani's assumption, so top-level
crashes are never caused by invalid inputs.

**Byte layout = seed transfer.** Concrete playback prints one byte vector per
`kani::any()` call, little-endian for integers. `kfuzz::Input` decodes the
concatenation of those vectors to the same values (unit-tested against Kani's
documented playback format). So every input Kani produces, whether a
counterexample or an assist hit, replays exactly in the fuzzer.

**Triage rules.** A timeout makes the harness inconclusive. Kani prints no
results until it finishes, so the targets are the loops it was still unrolling
when time ran out (read from its progress output). If it never got that far,
the fuzzer gets the whole harness. A failed unwinding assertion, an `UNDETERMINED` check or an
unsupported construct also makes it inconclusive, with that location as a
target. Any other `FAILURE` is a counterexample. If everything passed, it's
proved.

**Assist.** This splices `assert!(false, "kfuzz-assist: reached")` before the
line, runs Kani with a *small* unwind and unwinding checks off, then restores
the file (a backup goes to `.kfuzz/backup/`). If the assertion fails, the
counterexample is a real input reaching that line, and it's added to the
corpus. If it doesn't fail, the line wasn't reached *within the bound*. That is
not a proof of unreachability. A reachability query like this is much cheaper
than the full proof, which is what makes the per-function solver useful even
where proofs time out.

**Targets and reachability.** `fuzz` reads `.kfuzz/targets/<h>.txt`, prints the
targets, and after fuzzing replays the corpus with source coverage to see which
target lines ever execute. A line no input reaches is reported as `NOT reached`
with the exact `assist` command for it; the results are also saved to
`.kfuzz/reach/<h>.tsv`. libFuzzer writes no coverage profile for a run that
crashes, so corpus inputs that crash the harness (Kani counterexample seeds,
`assist` seeds that reach a bug) are left out of the measurement and counted in
the report. This needs the LLVM tools (`rustup component add llvm-tools-preview
--toolchain nightly`); without them the check is skipped with a message.
`--no-reach` turns it off. `triage` deletes a harness's targets file whenever its
new verdict isn't inconclusive, so a stale file is never read.

**Parallel fuzzing.** `fuzz` runs several harnesses at once: `-j N` / `--jobs N`
(default: the number of CPUs, capped at the number of harnesses; `-j 1` runs
them one at a time with the fuzzer's live output). `--fuzz-time` is per
harness, so the wall time is about `ceil(harnesses / jobs) × fuzz-time`. Each
libFuzzer saturates one core, so lower `-j` on a busy machine. In parallel mode
each fuzzer's raw output goes to `.kfuzz/logs/fuzz-<harness>.log` and a short
summary (the panic, the failing input, the reach report) is printed as each one
finishes. A fuzz command that fails without finding anything (a build error) is
reported separately as "could not run", not as a crash. Interrupting
`cargo-kfuzz` stops every fuzzer.

**Exit status of `fuzz`.** `0` when every harness ran clean, `2` when a crash was
found, `1` for anything else that went wrong (a fuzz command that could not run,
an error, an interrupt). A crash wins if both happen, so a CI job can tell "found
a bug" from "the tooling broke" and fails on both. The fuzzer's output is
classified the same way whether you run one harness at a time (shown live and
also logged) or several at once. `triage` still exits `0` after reporting
counterexamples.

**Parallel triage.** `triage` takes the same `-j N` and runs one
`cargo kani --harness <h> --exact` per harness, up to N at once. The default is
**half the CPUs**, because CBMC can need a lot of memory: even the three trivial
demo harnesses peaked at about 3 GB together (1.8 GB for the largest), so on real
code, lower `-j` if the machine starts swapping. `--timeout` is per harness.
Separate Kani runs can share one `target/` directory (Cargo's lock serializes the
compile; the proofs then overlap). Kani has its own `-j`, but a single combined
run can't give each harness its own timeout, log and verdict, so kfuzz doesn't
use it. Interrupting `triage` stops every Kani process and still saves the
verdicts of the harnesses that had finished.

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
(it now has a `libfuzzer` and a `libafl` feature). `reach` checks still use
the libFuzzer build over the shared corpus. Not a speed win: on the demo's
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
macOS, and `reach` still uses libFuzzer. Use `--engine libafl` when the bug is
guarded by arithmetic on input fields.

## Status

Verified on macOS (arm64) with Kani 0.67.0, cargo-fuzz 0.13.2 and nightly
`rustc 1.102.0-nightly (2026-11-19)`.

| piece | state |
|---|---|
| `cargo-kfuzz` | 32 unit tests and 28 integration tests (the parallel `fuzz` and `triage` runners against a fake fuzzer and a fake Kani: timing, the job cap, summaries, merged results, interrupts; `--engine libafl` against a fake cargo: the build command, the run command, crash and failed-build handling, the generated crate) pass, and clippy is clean. `init`, `triage`, `fuzz` and `assist` all run against real Kani and cargo-fuzz on the demo. Beyond tests, the process handling was checked with real Kani: timeout, `cargo-kfuzz` killed mid-run (SIGTERM, SIGHUP) and a killed `assist` restoring the source. Parallel `fuzz` and `triage` were run with real cargo-fuzz and Kani on the demo (three harnesses at once, including a simultaneous rebuild; same verdicts as sequential, about half the wall time). |
| `kfuzz-libafl` | 40 unit tests (command line, file naming and corpus writing, compare narrowing, and the solver against synthetic programs: linear, smooth, hash-like, path preservation, budget). The gradient stage was run only on `bench/` (see Engines). Run for real on the demo through `cargo kfuzz fuzz --engine libafl` (macOS arm64, LibAFL 0.16.1): both crashes found within a second, the proved harness runs clean (`Done N runs`), exit status 2 on a crash, replaying a crash file exits 77, `-runs=0` only runs the corpus, and an interrupt leaves no process behind. Not verified: Linux, a real or large crate, long runs (memory), a crash that is not a panic (stack overflow, abort), or `reach` with this engine's corpus beyond the demo. |
| `kfuzz` runtime | 3 unit tests (playback layout decoding). Seed transfer is verified end to end for `[u8; N]` inputs: Kani's counterexample for `check_header` and the `assist` seed for `check_rle` crash their fuzz targets when replayed from the corpus. The layout for tuples, `Option`, `bool` and `char` is still assumed, not checked against real playback output. |
| `kfuzz-macros` | compiles (syn 2). 21 unit tests check the expansion for both builds (generated items and their `cfg`s, Kani attributes, parameter order, error messages), and 14 behavioural tests in `kfuzz/tests/macros.rs` compile and run the generated non-Kani code under `deny(warnings)`. The `cfg(kani)` half can only be checked for shape in tests; it was run for real on the demo. |
| Kani flags and parser | `DEFAULT_KANI_ARGS` and `DEFAULT_ASSIST_ARGS` work unchanged on 0.67.0, and a command-line `--unwind` does override `#[kani::unwind]`. The parser handles check records, concrete playback and unwinding progress. Unstable flag names do change between Kani releases, so recheck after upgrading. |
| demo | all three verdicts match the table above. The fuzzer finds the RLE panic within seconds; `assist` reaches `src/lib.rs:49` (inside the inner loop) in about 90 s. |
| not verified | Linux (only macOS was tried); Ctrl-C itself (SIGTERM and SIGHUP are tested, and share its handler); parallel `triage` and `fuzz` on many harnesses at scale (the default job count ignores available RAM); a large codebase. Kani took about a minute even on the trivial demo harnesses, so per-harness cost is the main open question. |

## Known limitations (v0)

- **"Directed" is coarse.** v0 restricts fuzzing to unproven harnesses and seeds
  it with solver inputs. libFuzzer isn't steered toward `targets.txt`: `fuzz`
  only measures afterwards whether the corpus reached them (see roadmap).
- **Contracts:** free functions only (no `self`). Parameters must be plain
  identifiers. `ensures` may mention parameters only if they are `Copy` or
  references. `old(..)` isn't supported at runtime yet. `async` and `const`
  semantics are dropped in fuzz builds.
- **Harness inputs** must be `Clone`, for the precondition filter. Only types
  with a fixed byte layout are supported: integers, floats, bool, char,
  arrays, tuples, `Option`. No `Vec`/`String` yet.
- **Discovery** is a text scan of file modules under `src/`. Harnesses must be
  reachable through `pub mod`.
- **Assist** inserts at line granularity. Point it at a statement inside the
  branch you want reached.
- **Process handling** is Unix-only. Kani runs in its own process group, which
  is killed (SIGTERM, then SIGKILL after 10 s) when the `--timeout` expires,
  when `cargo-kfuzz` receives SIGINT/SIGTERM/SIGHUP, and after Kani exits if
  anything is left over. No external `timeout` command is needed. An interrupt
  during `assist` still restores the edited source file.
- Inherits Kani's own gaps: no aliasing model (add Miri), no concurrency,
  per-monomorphization generics.

## Roadmap

1. **Real directed scheduling (LibAFL).** The engine exists now (see Engines);
   what's missing is the steering. Map `targets.txt` lines to coverage
   edges via debug info. Compute function-level distance to targets from a call
   graph extracted from LLVM IR (`--emit=llvm-ir`). Use an AFLGo-style power
   schedule that favors seeds nearer the targets. ISP RAS's LibAFL-DiFuzz is a
   reference design.
2. **Automatic assist.** Periodically export corpus coverage (`cargo fuzz
   coverage` + `llvm-cov export`). Find target-function lines that are never
   hit but have a predecessor that is hit, and run `assist` on each. That
   closes the solver↔fuzzer loop without manual line picking. The measuring
   half exists now (`fuzz` reports which target lines the corpus never reaches);
   what's left is the predecessor analysis and running `assist` automatically.
3. **Contracts:** `old(..)` (evaluate before the call), methods, bounded
   `Vec`/`String` via a length-prefixed `Arbitrary` that matches
   `kani::vec::any_vec`.
4. **Compositional mode:** emit `stub_verified` for proved callees in callers'
   Kani harnesses automatically (from triage results), while fuzz builds keep
   the real callee. That way fuzzing also tests what each proof abstracted
   away.
5. Parse Kani's structured output instead of text, once its format is stable.
