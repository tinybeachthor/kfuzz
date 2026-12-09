//! The branch inventory `kfuzz-rustc` writes: what each `switchInt` and `assert` of the
//! instrumented crates can do, and where it is in the source.

use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteKind {
    /// A `switchInt`: the values with their own target, and whether `otherwise` can happen.
    Switch { values: Vec<u128>, otherwise: bool },
    /// An `assert`; the code is one of `kfuzz_sym::trace::check`.
    Assert { kind: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub kind: SiteKind,
    pub func: String,
    pub span: String,
    /// A switch's operand type (`kfuzz_sym::trace::ty` code; 0 when the inventory predates it).
    pub ty: u8,
}

#[derive(Debug, Default, Clone)]
pub struct Sites(pub HashMap<u64, Site>);

impl Sites {
    pub fn get(&self, loc: u64) -> Option<&Site> {
        self.0.get(&loc)
    }

    /// Adds the lines of one inventory file; malformed lines are skipped.
    pub fn parse(&mut self, text: &str) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 5 {
                continue;
            }
            let Ok(loc) = u64::from_str_radix(f[0], 16) else { continue };
            let ty = if f[1] == "S" { f.get(6).and_then(|t| t.parse().ok()).unwrap_or(0) } else { 0 };
            let kind = match (f[1], f.len()) {
                ("S", 6 | 7) => SiteKind::Switch {
                    values: f[4].split(',').filter(|v| !v.is_empty()).filter_map(|v| v.parse().ok()).collect(),
                    otherwise: f[5] != "0",
                },
                ("A", 5) => SiteKind::Assert { kind: f[4].parse().unwrap_or(3) },
                _ => continue,
            };
            self.0.insert(loc, Site { kind, func: f[2].to_string(), span: f[3].to_string(), ty });
        }
    }

    /// Reads the inventory of one crate (`krate` as code names it: `my_crate`).
    pub fn load_crate(dir: &Path, krate: &str) -> Sites {
        let mut s = Sites::default();
        if let Ok(t) = std::fs::read_to_string(dir.join(format!("{krate}.tsv"))) {
            s.parse(&t);
        }
        s
    }

    /// Reads every `*.tsv` in `dir`.
    pub fn load(dir: &Path) -> Sites {
        let mut s = Sites::default();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "tsv") {
                    if let Ok(t) = std::fs::read_to_string(e.path()) {
                        s.parse(&t);
                    }
                }
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_switches_and_asserts() {
        let mut s = Sites::default();
        s.parse("2a\tS\tm::f\tsrc/lib.rs:3:5: 3:9\t0,7\t1\nff\tA\tm::g\tsrc/lib.rs:9:1: 9:3\t1\nbad line\n10\tS\tf\tx\t\t0\n11\tS\tf\tx\t0\t1\t32\n");
        assert_eq!(s.0.len(), 4);
        assert_eq!((s.get(0x2a).unwrap().ty, s.get(0x11).unwrap().ty), (0, 32), "the type column is optional");
        assert_eq!(s.get(0x2a).unwrap().kind, SiteKind::Switch { values: vec![0, 7], otherwise: true });
        assert_eq!(s.get(0xff).unwrap().kind, SiteKind::Assert { kind: 1 });
        assert_eq!(s.get(0x10).unwrap().kind, SiteKind::Switch { values: vec![], otherwise: false });
        assert_eq!(s.get(0x2a).unwrap().func, "m::f");
    }
}
