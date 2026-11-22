//! Harnesses. Each one is a Kani `proof_for_contract` under `cfg(kani)` and a
//! fuzz entry point otherwise. `cargo kfuzz init` finds them here.

#[kfuzz::harness(crate::midpoint)]
fn check_midpoint(a: u32, b: u32) {}

#[kfuzz::harness(crate::header_payload_len)]
fn check_header(h: [u8; 8]) {}

#[kfuzz::harness(crate::rle_decoded_len, unwind = 257)]
fn check_rle(data: [u8; 32]) {}
