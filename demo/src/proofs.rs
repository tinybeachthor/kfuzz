//! Harnesses: each one is a fuzz entry point that decodes its parameters from the
//! input bytes. `cargo kfuzz init` finds them here.

#[kfuzz::harness(crate::midpoint)]
fn check_midpoint(a: u32, b: u32) {}

#[kfuzz::harness(crate::header_payload_len)]
fn check_header(h: [u8; 8]) {}

#[kfuzz::harness(crate::rle_decoded_len)]
fn check_rle(data: [u8; 32]) {}
