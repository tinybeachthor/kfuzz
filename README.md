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

```sh
cargo install --path cargo-kfuzz
cd your-crate
cargo kfuzz init                          # generates fuzz/ (cargo-fuzz layout)
cargo kfuzz triage --timeout 60           # Kani per harness → verdicts, seeds, targets
cargo kfuzz fuzz --fuzz-time 300          # fuzz everything not proved, then report which
                                          # triage targets the corpus reaches
cargo kfuzz assist check_rle src/lib.rs:44   # solver-assisted seed for a stuck line
```

Triage on the demo should come out roughly like this (expected, not yet run
against real Kani):

| harness | verdict | why |
|---|---|---|
| `check_midpoint` | proved | arithmetic only |
| `check_header` | counterexample | the bug hides behind a 32-bit magic value, which is hard for blind mutation but instant for the solver. The playback input becomes a seed. |
| `check_rle` | inconclusive (timeout) | 16 × 255 unwinding is expensive, but the bug is shallow for a fuzzer |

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

## Status

| piece | state |
|---|---|
| `cargo-kfuzz` | compiles warning-free, 6 unit tests pass (Kani output parsing, triage rules, discovery, manifest handling). `init` verified on the demo. |
| `kfuzz` runtime | compiles, 3 unit tests pass (playback layout decoding) |
| demo functions | bugs confirmed with a plain build: header gives `Some(68) > 64`, RLE panics at index 512 |
| `kfuzz-macros` | **not compiled yet.** The sandbox had no network to fetch `syn`/`quote`. Expect small fixes on the first `cargo build`. |
| real Kani / cargo-fuzz runs | **not run.** Check `DEFAULT_KANI_ARGS` and `DEFAULT_ASSIST_ARGS` in `main.rs` against your Kani version; unstable flag names have changed between releases. |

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

1. **Real directed scheduling (LibAFL).** Map `targets.txt` lines to coverage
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
