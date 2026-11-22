//! Finds `#[kfuzz::harness(..)]` functions by scanning `src/`.
//!
//! A deliberately simple text scan: it handles harnesses declared in file
//! modules (`src/proofs.rs`, `src/a/mod.rs`, ...), which must be reachable via
//! `pub mod` from the crate root so the generated fuzz targets can call them.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Harness {
    pub name: String,
    /// Module path relative to the crate root, e.g. `proofs` (empty for the root).
    pub module: String,
    pub file: PathBuf,
}

pub fn find(root: &Path) -> Result<Vec<Harness>, String> {
    let src = root.join("src");
    let mut files = Vec::new();
    walk(&src, &mut files)?;
    files.sort();

    let mut out = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
        let rel = file.strip_prefix(&src).unwrap_or(&file);
        let module = module_path(rel);
        for name in scan(&text) {
            out.push(Harness { name, module: module.clone(), file: file.clone() });
        }
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn module_path(rel: &Path) -> String {
    let mut parts: Vec<String> = rel
        .with_extension("")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if matches!(parts.last().map(String::as_str), Some("lib" | "main" | "mod")) {
        parts.pop();
    }
    parts.join("::")
}

fn scan(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("#[kfuzz::harness(") {
            pending = true;
            continue;
        }
        if pending {
            if let Some(i) = t.find("fn ") {
                let name: String =
                    t[i + 3..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                if !name.is_empty() {
                    names.push(name);
                }
                pending = false;
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_harnesses() {
        let src = "#[kfuzz::harness(crate::f)]\nfn check_f(a: u32) {}\n\n#[kfuzz::harness(crate::g, unwind = 9)]\n#[allow(dead_code)]\npub fn check_g() {}\n";
        assert_eq!(scan(src), vec!["check_f", "check_g"]);
    }

    #[test]
    fn module_paths() {
        assert_eq!(module_path(Path::new("lib.rs")), "");
        assert_eq!(module_path(Path::new("proofs.rs")), "proofs");
        assert_eq!(module_path(Path::new("a/mod.rs")), "a");
        assert_eq!(module_path(Path::new("a/b.rs")), "a::b");
    }
}
