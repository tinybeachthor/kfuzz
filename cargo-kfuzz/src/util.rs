use std::fs;
use std::path::Path;

/// 64-bit FNV-1a, used to name corpus files by content.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Writes a seed into `dir` named `<prefix>-<hash>`. Returns false if it already existed.
pub fn write_seed(dir: &Path, prefix: &str, bytes: &[u8]) -> Result<bool, String> {
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(format!("{prefix}-{:016x}", fnv1a(bytes)));
    if path.exists() {
        return Ok(false);
    }
    fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(true)
}

/// Reads `[package] name = "..."` from a Cargo.toml.
pub fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = t.strip_prefix("name") {
                let rest = rest.trim_start().strip_prefix('=')?.trim();
                return Some(rest.trim_matches('"').to_string());
            }
        }
    }
    None
}

/// Finds the crate's `kfuzz = ...` dependency line, re-rooting a relative path
/// for use from the `fuzz/` subdirectory.
pub fn kfuzz_dep_line(manifest: &str) -> String {
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with("kfuzz ") || t.starts_with("kfuzz=") {
            return match t.find("path = \"") {
                Some(i) if !t[i + 8..].starts_with('/') => {
                    format!("{}path = \"../{}", &t[..i], &t[i + 8..])
                }
                _ => t.to_string(),
            };
        }
    }
    "kfuzz = \"0.1\"".to_string()
}

/// The `kfuzz-libafl` dependency line (optional: only the `libafl` feature uses it),
/// derived from the crate's `kfuzz` line: same path prefix or version.
pub fn kfuzz_libafl_dep_line(manifest: &str) -> String {
    let line = kfuzz_dep_line(manifest);
    let value = line.split_once('=').map_or("\"0.1\"", |(_, v)| v).trim().to_string();
    let mut table = if value.starts_with('{') { value.trim_start_matches('{').trim_end_matches('}').trim().to_string() } else { format!("version = {value}") };
    if let Some(i) = table.find("path = \"") {
        let s = i + 8;
        if let Some(j) = table[s..].find('"') {
            table.insert_str(s + j, "-libafl");
        }
    }
    // kfuzz's own features (e.g. macros) don't exist on kfuzz-libafl
    if let Some(i) = table.find("features = [") {
        if let Some(j) = table[i..].find(']') {
            let mut end = i + j + 1;
            if table[end..].trim_start().starts_with(',') {
                end += table[end..].find(',').unwrap() + 1;
            }
            table.replace_range(i..end, "");
        }
    }
    let parts: Vec<&str> = table.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
    let table = parts.join(", ");
    format!("kfuzz-libafl = {{ {table}, optional = true }}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_helpers() {
        let m = "[package]\nname = \"kfuzz-demo\"\n\n[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n";
        assert_eq!(package_name(m).as_deref(), Some("kfuzz-demo"));
        assert_eq!(kfuzz_dep_line(m), "kfuzz = { path = \"../../kfuzz\" }");
    }

    #[test]
    fn the_libafl_dependency_follows_the_kfuzz_one() {
        let path = "[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n";
        assert_eq!(kfuzz_libafl_dep_line(path), "kfuzz-libafl = { path = \"../../kfuzz-libafl\", optional = true }");
        let ver = "[dependencies]\nkfuzz = \"0.2\"\n";
        assert_eq!(kfuzz_libafl_dep_line(ver), "kfuzz-libafl = { version = \"0.2\", optional = true }");
        let feat = "[dependencies]\nkfuzz = { version = \"0.2\", features = [\"macros\"], default-features = false }\n";
        assert_eq!(kfuzz_libafl_dep_line(feat), "kfuzz-libafl = { version = \"0.2\", default-features = false, optional = true }");
        // no kfuzz line at all: same fallback as the kfuzz dependency
        assert_eq!(kfuzz_libafl_dep_line(""), "kfuzz-libafl = { version = \"0.1\", optional = true }");
    }
}
