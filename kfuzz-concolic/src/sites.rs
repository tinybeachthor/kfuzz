//! The branch inventory `kfuzz-rustc` writes: what each `switchInt` and `assert` of the
//! instrumented crates can do, and where it is in the source.

use std::collections::HashMap;
use std::path::Path;

pub use kfuzz_sym::blind::{Category, Kind};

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

/// An instrumented function, from the inventory's `F` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    /// The source file as rustc named it (absolute for a path dependency).
    pub file: String,
    /// First and last line of the whole function, 1-based, inclusive.
    pub lines: (u32, u32),
}

/// The functions of one crate's inventory, by id.
pub fn functions(dir: &Path, krate: &str) -> HashMap<u64, Function> {
    std::fs::read_to_string(dir.join(format!("{krate}.tsv"))).map(|t| parse_functions(&t)).unwrap_or_default()
}

/// The functions of every inventory in `dir`, by id.
pub fn all_functions(dir: &Path) -> HashMap<u64, Function> {
    let mut out = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "tsv") {
                if let Ok(t) = std::fs::read_to_string(e.path()) {
                    out.extend(parse_functions(&t));
                }
            }
        }
    }
    out
}

pub fn parse_functions(text: &str) -> HashMap<u64, Function> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 4 || f[1] != "F" {
            continue;
        }
        let (Ok(id), Some((file, lines))) = (u64::from_str_radix(f[0], 16), span_lines(f[3])) else { continue };
        out.insert(id, Function { name: f[2].to_string(), file, lines });
    }
    out
}

/// A place where the analysis loses track (see [`Category`]), from the inventory's `B` lines.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlindSpot {
    pub func: String,
    /// The source span, in rustc's diagnostic form.
    pub span: String,
    pub category: Category,
    /// What it is about (the function called), or empty.
    pub detail: String,
}

/// The blind spots of one crate's inventory, sorted, each once.
pub fn blind_spots(dir: &Path, krate: &str) -> Vec<BlindSpot> {
    std::fs::read_to_string(dir.join(format!("{krate}.tsv"))).map(|t| parse_blind_spots(&t)).unwrap_or_default()
}

pub fn parse_blind_spots(text: &str) -> Vec<BlindSpot> {
    let mut out: Vec<BlindSpot> = text
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let [_, "B", code, func, span, detail] = f.as_slice() else { return None };
            Some(BlindSpot { func: func.to_string(), span: span.to_string(), category: Category::from_code(code)?, detail: detail.to_string() })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `file:l1:c1: l2:c2` (rustc's diagnostic form of a span) → the file and both lines.
pub fn span_lines(span: &str) -> Option<(String, (u32, u32))> {
    let (start, end) = span.rsplit_once(": ")?;
    let mut s = start.rsplitn(3, ':');
    let (_col, line, file) = (s.next()?, s.next()?.parse().ok()?, s.next()?);
    let last = end.split(':').next()?.parse().ok()?;
    Some((file.to_string(), (line, last)))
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

    #[test]
    fn blind_spot_lines_are_read_once_each_and_are_not_sites() {
        let t = "a\tB\tdyn-call\tm::f\tsrc/lib.rs:3:5: 3:9\t\na\tB\tdyn-call\tm::f\tsrc/lib.rs:3:5: 3:9\t\na\tB\topaque-call\tm::f\tsrc/lib.rs:4:5: 4:9\tstd::f\na\tB\tnot-a-code\tm::f\tx\t\na\tB\tfloat\tshort\n";
        let b = parse_blind_spots(t);
        assert_eq!(b.len(), 2);
        assert_eq!((b[0].category, b[1].category, b[1].detail.as_str()), (Category::DynCall, Category::OpaqueCall, "std::f"));
        let mut s = Sites::default();
        s.parse(t);
        assert!(s.0.is_empty());
        assert!(parse_functions(t).is_empty());
    }

    #[test]
    fn function_lines_give_each_function_its_extent() {
        let t = "2a\tS\tm::f\tsrc/lib.rs:3:5: 3:9\t0,7\t1\nb7\tF\tm::f\t/r/src/lib.rs:2:1: 9:2\nc8\tF\tg::{closure#0}\tsrc/a b.rs:4:13: 4:30\nzz\tF\tbad\tx\n";
        let f = parse_functions(t);
        assert_eq!(f.len(), 2);
        assert_eq!(f[&0xb7], Function { name: "m::f".into(), file: "/r/src/lib.rs".into(), lines: (2, 9) });
        assert_eq!(f[&0xc8].file, "src/a b.rs");
        assert_eq!(f[&0xc8].lines, (4, 4));
        let mut s = Sites::default();
        s.parse(t);
        assert_eq!(s.0.len(), 1, "function lines are not sites");
    }
}
