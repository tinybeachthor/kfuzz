//! kfuzz runtime.
//!
//! The macros emit runtime contract checks (`requires` filters inputs, `ensures` is
//! an oracle) and a fuzz entry point that decodes the fuzz input into the target's
//! arguments, in parameter order, using the byte layout documented on [`Arbitrary`].

#[cfg(feature = "macros")]
pub use kfuzz_macros::{contract, harness};

mod arbitrary;
mod input;
pub mod rt;

pub use arbitrary::Arbitrary;
pub use input::Input;
