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

#[kfuzz::harness(crate::checksum_masked)]
fn check_checksum_masked(d: [u8; 8]) {}

#[kfuzz::harness(crate::product)]
fn check_product(a: u16, b: u16) {}

#[kfuzz::harness(crate::float_affine)]
fn check_float(x: f64) {}

#[kfuzz::harness(crate::root)]
fn check_root(x: f64) {}

#[kfuzz::harness(crate::nested)]
fn check_nested(a: u8, b: u8, c: u16) {}

#[kfuzz::harness(crate::dispatch)]
fn check_dispatch(sel: u8, v: [u32; 6]) {}
