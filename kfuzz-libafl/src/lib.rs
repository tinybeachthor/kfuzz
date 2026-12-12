//! LibAFL engine for kfuzz harnesses.
//!
//! A generated fuzz target calls [`main`] with its harness function. The command line
//! is libFuzzer's (see [`cli`]), crash inputs are written as `crash-<sha1>` under
//! `-artifact_prefix`, and the output uses libFuzzer's phrases (`Done N runs in S
//! second(s)`, `Test unit written to ...`, exit status 77 on a crash), so cargo-kfuzz
//! reads this engine's output with the code it has for libFuzzer.
//!
//! What it adds over plain havoc: comparison logging (cmplog) with input-to-state
//! replacement, made width-aware by [`narrow`].
//!
//! The target must be built with coverage instrumentation on the user's crates only
//! (not on this one); `cargo kfuzz init` writes the profile that does that.

pub mod cli;
pub mod concolic;
mod engine;
pub mod files;
pub mod focus;
pub mod gradient;
pub mod narrow;
pub mod ordered;
pub mod plateau;
pub mod solve;

pub use engine::main;
