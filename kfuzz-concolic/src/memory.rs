//! What the concolic stage has learned about a harness, kept in a file between engine runs:
//! which `(site, direction)`s some traced run took, and what Z3 answered each time it was
//! asked for one that no run had taken. The engine reads it at the start of a run (so a
//! question already asked enough times is not asked again) and writes it back; the closure
//! report reads it to say why a branch stayed unreached.
//!
//! Format, one record per line, tab-separated, sites in hex:
//!   `c SITE DIR`                                  a direction some run took
//!   `q SITE DIR ASKED SOLVED GUESSED UNSAT TIMEOUT BAD`  the answers to one question
//!
//! `DIR` is a switch value in hex, `*` for `otherwise` or `?` for the other way of a site
//! the inventory does not know.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::replay::Dir;
use crate::solve::Flip;
use crate::z3::Verdict;

/// What Z3 answered, over every time one `(site, direction)` was asked for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub asked: u32,
    /// An input that follows the path to the decision and takes the direction.
    pub solved: u32,
    /// An input that takes the direction if the path before it changes (a guess).
    pub guessed: u32,
    /// No input, with the path or without it.
    pub unsat: u32,
    /// Z3 ran out of time (with the path, or without it after an unsat).
    pub timeout: u32,
    /// A model that did not satisfy its own condition (an encoding bug), thrown away.
    pub bad: u32,
}

impl Outcome {
    pub fn add(&mut self, o: &Outcome) {
        self.asked += o.asked;
        self.solved += o.solved;
        self.guessed += o.guessed;
        self.unsat += o.unsat;
        self.timeout += o.timeout;
        self.bad += o.bad;
    }

    /// Counts one answer.
    pub fn record(&mut self, f: &Flip) {
        self.asked += 1;
        match (&f.input, f.optimistic) {
            (Some(_), false) => self.solved += 1,
            (Some(_), true) => self.guessed += 1,
            (None, _) if f.bad_model => self.bad += 1,
            (None, _) if f.with_path == Verdict::Unknown || f.without_path == Some(Verdict::Unknown) => self.timeout += 1,
            (None, _) => self.unsat += 1,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Memory {
    pub covered: HashSet<(u64, Dir)>,
    pub outcomes: HashMap<(u64, Dir), Outcome>,
}

fn parse_dir(s: &str) -> Option<Dir> {
    match s {
        "*" => Some(Dir::Otherwise),
        "?" => Some(Dir::OtherWay),
        _ => u128::from_str_radix(s, 16).ok().map(Dir::Value),
    }
}

/// `None` for a direction no file holds.
fn render_dir(d: Dir) -> Option<String> {
    match d {
        Dir::Value(v) => Some(format!("{v:x}")),
        Dir::Otherwise => Some("*".into()),
        Dir::OtherWay => Some("?".into()),
        Dir::Entered => None,
    }
}

impl Memory {
    /// A missing or unreadable file is an empty memory; malformed lines are skipped.
    pub fn load(path: &Path) -> Memory {
        std::fs::read_to_string(path).map(|t| Memory::parse(&t)).unwrap_or_default()
    }

    pub fn parse(text: &str) -> Memory {
        let mut m = Memory::default();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let (Some(site), Some(dir)) = (f.get(1).and_then(|s| u64::from_str_radix(s, 16).ok()), f.get(2).and_then(|s| parse_dir(s))) else { continue };
            match (f[0], f.len()) {
                ("c", 3) => {
                    m.covered.insert((site, dir));
                }
                ("q", 9) => {
                    let n: Vec<u32> = f[3..].iter().filter_map(|v| v.parse().ok()).collect();
                    if let [asked, solved, guessed, unsat, timeout, bad] = n[..] {
                        m.outcomes.entry((site, dir)).or_default().add(&Outcome { asked, solved, guessed, unsat, timeout, bad });
                    }
                }
                _ => {}
            }
        }
        m
    }

    /// Sorted, so the same memory is the same file.
    pub fn render(&self) -> String {
        let mut covered: Vec<&(u64, Dir)> = self.covered.iter().collect();
        covered.sort_unstable();
        let mut out = String::new();
        for (s, d) in covered {
            let Some(d) = render_dir(*d) else { continue };
            out.push_str(&format!("c\t{s:x}\t{d}\n"));
        }
        let mut qs: Vec<(&(u64, Dir), &Outcome)> = self.outcomes.iter().collect();
        qs.sort_unstable_by_key(|(k, _)| **k);
        for ((s, d), o) in qs {
            let Some(d) = render_dir(*d) else { continue };
            out.push_str(&format!("q\t{s:x}\t{d}\t{}\t{}\t{}\t{}\t{}\t{}\n", o.asked, o.solved, o.guessed, o.unsat, o.timeout, o.bad));
        }
        out
    }

    /// Written to a temporary file first and renamed, so a reader never sees half of it.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        std::fs::write(&tmp, self.render())?;
        std::fs::rename(&tmp, path)
    }

    pub fn merge(&mut self, other: &Memory) {
        self.covered.extend(other.covered.iter().copied());
        for (k, o) in &other.outcomes {
            self.outcomes.entry(*k).or_default().add(o);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::What;
    use crate::solve::Query;

    fn flip(input: bool, optimistic: bool, with_path: Verdict, without_path: Option<Verdict>, bad_model: bool) -> Flip {
        Flip { query: Query { k: 0, alt: 0 }, loc: 1, dir: Dir::Value(0), what: What::Branch, input: input.then(Vec::new), optimistic, with_path, without_path, bad_model }
    }

    #[test]
    fn each_answer_is_counted_once_under_its_kind() {
        let mut o = Outcome::default();
        o.record(&flip(true, false, Verdict::Sat, None, false));
        o.record(&flip(true, true, Verdict::Unsat, Some(Verdict::Sat), false));
        o.record(&flip(false, false, Verdict::Unsat, Some(Verdict::Unsat), false));
        o.record(&flip(false, false, Verdict::Unknown, Some(Verdict::Unsat), false));
        o.record(&flip(false, false, Verdict::Unsat, Some(Verdict::Unknown), false));
        o.record(&flip(false, false, Verdict::Sat, None, true));
        assert_eq!(o, Outcome { asked: 6, solved: 1, guessed: 1, unsat: 1, timeout: 2, bad: 1 });
    }

    #[test]
    fn a_memory_survives_its_file_and_merges_by_adding() {
        let mut m = Memory::default();
        m.covered.insert((0xab, Dir::Value(1)));
        m.covered.insert((0xab, Dir::Value(u128::MAX)));
        m.covered.insert((0xab, Dir::Otherwise));
        m.covered.insert((0xab, Dir::OtherWay));
        m.outcomes.insert((0xcd, Dir::Value(0)), Outcome { asked: 3, solved: 0, guessed: 1, unsat: 2, timeout: 0, bad: 0 });
        let text = m.render();
        assert_eq!(Memory::parse(&text), m);
        assert_eq!(Memory::parse(&format!("junk\nq\tcd\t0\t1\n{text}c\tzz\t1\n")), m, "malformed lines are skipped");
        let mut twice = m.clone();
        twice.merge(&m);
        assert_eq!(twice.covered, m.covered);
        assert_eq!(twice.outcomes[&(0xcd, Dir::Value(0))].asked, 6);
        let dir = std::env::temp_dir().join(format!("kfuzz-memory-{}", std::process::id()));
        let path = dir.join("state.tsv");
        m.save(&path).unwrap();
        assert_eq!(Memory::load(&path), m);
        assert_eq!(Memory::load(&dir.join("missing")), Memory::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
