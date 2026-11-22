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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_helpers() {
        let m = "[package]\nname = \"kfuzz-demo\"\n\n[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n";
        assert_eq!(package_name(m).as_deref(), Some("kfuzz-demo"));
        assert_eq!(kfuzz_dep_line(m), "kfuzz = { path = \"../../kfuzz\" }");
    }
}
