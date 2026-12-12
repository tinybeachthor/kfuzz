//! kfuzz runtime.
//!
//! The macros emit runtime contract checks (`requires` filters inputs, `ensures` is
//! an oracle) and a fuzz entry point that decodes the fuzz input into the target's
//! arguments, in parameter order, using the byte layout documented on [`Arbitrary`].

#[cfg(feature = "macros")]
pub use kfuzz_macros::{contract, harness, Arbitrary};

mod arbitrary;
mod input;
pub mod outcome;
pub mod rt;

#[cfg(feature = "concolic")]
pub mod concolic;

pub use arbitrary::{length, Arbitrary, MAX_LEN};
pub use input::Input;
