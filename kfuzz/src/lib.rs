//! kfuzz runtime.
//!
//! One harness, two engines:
//! - under `cfg(kani)` the macros emit Kani contracts and a `proof_for_contract` harness;
//! - everywhere else they emit runtime contract checks and a fuzz entry point that
//!   decodes the fuzz input with the same byte layout Kani's concrete playback uses,
//!   so solver-generated inputs can be dropped straight into the fuzz corpus.

#[cfg(feature = "macros")]
pub use kfuzz_macros::{contract, harness};

mod arbitrary;
mod input;
pub mod rt;

pub use arbitrary::Arbitrary;
pub use input::Input;
