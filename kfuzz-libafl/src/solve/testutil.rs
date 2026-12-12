//! Synthetic programs for testing the solver: closures that report the comparisons
//! they make, with hit indices assigned the way cmplog does.

use std::collections::HashMap;

use super::{Cmp, Exec, Key, Probe};

#[derive(Default)]
pub struct Rec {
    pub cmps: Vec<Cmp>,
    pub cov: bool,
    hits: HashMap<u32, u16>,
}

impl Rec {
    pub fn cmp(&mut self, site: u32, width: u8, a: u64, b: u64) {
        let h = self.hits.entry(site).or_insert(0);
        self.cmps.push(Cmp { key: Key { site, hit: *h }, width, a, b });
        *h += 1;
    }
}

pub struct Synth<F: FnMut(&[u8], &mut Rec)> {
    f: F,
    pub runs: usize,
}

pub fn synth<F: FnMut(&[u8], &mut Rec)>(f: F) -> Synth<F> {
    Synth { f, runs: 0 }
}

impl<F: FnMut(&[u8], &mut Rec)> Probe for Synth<F> {
    fn run(&mut self, input: &[u8]) -> Exec {
        self.runs += 1;
        let mut r = Rec::default();
        (self.f)(input, &mut r);
        Exec { cmps: r.cmps, new_coverage: r.cov, crashed: false, unordered: false }
    }
}

pub fn k(site: u32, hit: u16) -> Key {
    Key { site, hit }
}

/// Reads `n` little-endian bytes of `input` (zero-padded) as an integer.
pub fn le(input: &[u8], at: usize, n: usize) -> u64 {
    (0..n).map(|i| u64::from(input.get(at + i).copied().unwrap_or(0)) << (8 * i)).sum()
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}
