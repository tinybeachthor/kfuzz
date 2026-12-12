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

/// The crate's own `kfuzz = ...` dependency line, if it has one.
fn kfuzz_line(manifest: &str) -> Option<&str> {
    manifest.lines().map(str::trim).find(|t| t.starts_with("kfuzz ") || t.starts_with("kfuzz="))
}

/// Finds the crate's `kfuzz = ...` dependency line, re-rooting a relative path
/// for use from the `fuzz/` subdirectory.
pub fn kfuzz_dep_line(manifest: &str) -> String {
    match kfuzz_line(manifest) {
        Some(t) => match t.find("path = \"") {
            Some(i) if !t[i + 8..].starts_with('/') => format!("{}path = \"../{}", &t[..i], &t[i + 8..]),
            _ => t.to_string(),
        },
        None => "kfuzz = \"0.1\"".to_string(),
    }
}

/// Where the kfuzz sources are, for a crate whose manifest does not name them (kfuzz is
/// not published, so a version would not resolve): `KFUZZ_DIR`, else the checkout this
/// `cargo-kfuzz` was built from.
pub fn kfuzz_checkout() -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("KFUZZ_DIR").map_or_else(|| std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../kfuzz")), std::path::PathBuf::from);
    let dir = std::fs::canonicalize(dir).ok()?;
    dir.join("Cargo.toml").is_file().then_some(dir)
}

/// `manifest` with a `kfuzz` dependency on `checkout` added, when it has none and a
/// checkout is known: a third-party crate need not mention kfuzz to be fuzzed.
pub fn manifest_with_kfuzz(manifest: &str, checkout: Option<&std::path::Path>) -> String {
    match (kfuzz_line(manifest), checkout) {
        (None, Some(dir)) => format!("{manifest}\n[dependencies]\nkfuzz = {{ path = \"{}\" }}\n", dir.display()),
        _ => manifest.to_string(),
    }
}

/// The `kfuzz-libafl` dependency line (optional: only the `libafl` feature uses it),
/// derived from the crate's `kfuzz` line: same path prefix or version.
pub fn kfuzz_libafl_dep_line(manifest: &str) -> String {
    sibling_dep_line(manifest, "kfuzz-libafl", true)
}

/// The `kfuzz-sym` dependency line, derived the same way. Not optional: the concolic build
/// builds it on its own first (`cargo build -p kfuzz-sym`), which needs it in the graph
/// whatever the features (it is small and has no dependencies).
pub fn kfuzz_sym_dep_line(manifest: &str) -> String {
    sibling_dep_line(manifest, "kfuzz-sym", false)
}

/// A dependency on the kfuzz crate `name`, from the crate's own `kfuzz` line.
fn sibling_dep_line(manifest: &str, name: &str, optional: bool) -> String {
    let suffix = name.strip_prefix("kfuzz").unwrap_or(name);
    let line = kfuzz_dep_line(manifest);
    let value = line.split_once('=').map_or("\"0.1\"", |(_, v)| v).trim().to_string();
    let mut table = if value.starts_with('{') { value.trim_start_matches('{').trim_end_matches('}').trim().to_string() } else { format!("version = {value}") };
    if let Some(i) = table.find("path = \"") {
        let s = i + 8;
        if let Some(j) = table[s..].find('"') {
            table.insert_str(s + j, suffix);
        }
    }
    // kfuzz's own features (e.g. macros) don't exist on the other crates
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
    format!("{name} = {{ {table}{} }}", if optional { ", optional = true" } else { "" })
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

    #[test]
    fn a_crate_that_does_not_name_kfuzz_depends_on_the_checkout() {
        let m = "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\n";
        let with = manifest_with_kfuzz(m, Some(std::path::Path::new("/src/kfuzz")));
        assert_eq!(kfuzz_dep_line(&with), "kfuzz = { path = \"/src/kfuzz\" }");
        assert_eq!(kfuzz_libafl_dep_line(&with), "kfuzz-libafl = { path = \"/src/kfuzz-libafl\", optional = true }");
        assert_eq!(kfuzz_sym_dep_line(&with), "kfuzz-sym = { path = \"/src/kfuzz-sym\" }");
        // its own line wins, and without a checkout nothing is added
        let own = "[dependencies]\nkfuzz = \"0.2\"\n";
        assert_eq!(manifest_with_kfuzz(own, Some(std::path::Path::new("/src/kfuzz"))), own);
        assert_eq!(manifest_with_kfuzz(m, None), m);
    }

    #[test]
    fn the_runtime_dependency_follows_the_kfuzz_one_and_is_not_optional() {
        assert_eq!(kfuzz_sym_dep_line("[dependencies]\nkfuzz = { path = \"../kfuzz\" }\n"), "kfuzz-sym = { path = \"../../kfuzz-sym\" }");
        assert_eq!(kfuzz_sym_dep_line("[dependencies]\nkfuzz = \"0.2\"\n"), "kfuzz-sym = { version = \"0.2\" }");
    }
}
