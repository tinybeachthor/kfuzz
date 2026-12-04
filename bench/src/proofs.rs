//! Harnesses for the engine benchmark (`scripts/bench-engines.sh`).

#[kfuzz::harness(crate::affine)]
fn check_affine(x: u32) {}

#[kfuzz::harness(crate::scaled_offset)]
fn check_scaled(h: [u8; 4]) {}

#[kfuzz::harness(crate::assembled)]
fn check_assembled(b: [u8; 4]) {}

#[kfuzz::harness(crate::xored)]
fn check_xored(b: [u8; 8]) {}

#[kfuzz::harness(crate::checksum)]
fn check_checksum(d: [u8; 8]) {}
