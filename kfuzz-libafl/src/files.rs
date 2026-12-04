//! Naming and writing corpus entries and crash artifacts the way libFuzzer does:
//! the file name is a kind plus the SHA-1 of the content, so writing is idempotent.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

pub fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// `<prefix>crash-<sha1>`. `prefix` is libFuzzer's `-artifact_prefix` (a directory
/// with a trailing slash, or a file-name prefix).
pub fn artifact_path(prefix: &str, kind: &str, bytes: &[u8]) -> PathBuf {
    PathBuf::from(format!("{prefix}{kind}-{}", sha1_hex(bytes)))
}

/// Writes a crash artifact, creating the directory; returns its path.
pub fn write_artifact(prefix: &str, kind: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let path = artifact_path(prefix, kind, bytes);
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    fs::write(&path, bytes)?;
    Ok(path)
}

/// The set of contents already in a corpus directory, by SHA-1, so inputs that came
/// from a seed file (named `kani-...` or anything else) are not written a second time.
pub fn known_contents(dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                if let Ok(b) = fs::read(e.path()) {
                    set.insert(sha1_hex(&b));
                }
            }
        }
    }
    set
}

/// Writes `bytes` into `dir` as `<sha1>` unless that content is already known.
/// Returns whether a file was written.
pub fn add_to_corpus(dir: &Path, known: &mut HashSet<String>, bytes: &[u8]) -> io::Result<bool> {
    let h = sha1_hex(bytes);
    if !known.insert(h.clone()) {
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    fs::write(dir.join(h), bytes)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kfuzz-libafl-files-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn sha1_matches_the_known_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn artifact_names_follow_the_prefix() {
        assert_eq!(artifact_path("fuzz/artifacts/h/", "crash", b"abc"), PathBuf::from("fuzz/artifacts/h/crash-a9993e364706816aba3e25717850c26c9cd0d89d"));
        assert_eq!(artifact_path("x-", "oom", b"abc"), PathBuf::from("x-oom-a9993e364706816aba3e25717850c26c9cd0d89d"));
    }

    #[test]
    fn artifacts_are_written_idempotently_and_create_their_directory() {
        let d = tmp("art");
        let prefix = format!("{}/a/b/", d.display());
        let p1 = write_artifact(&prefix, "crash", &[1, 2, 3]).unwrap();
        let p2 = write_artifact(&prefix, "crash", &[1, 2, 3]).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(fs::read(&p1).unwrap(), [1, 2, 3]);
        assert_eq!(fs::read_dir(p1.parent().unwrap()).unwrap().count(), 1);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn corpus_entries_are_not_duplicated_against_existing_seeds() {
        let d = tmp("corpus");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("kani-0001"), [9, 9]).unwrap(); // a seed with a different name
        let mut known = known_contents(&d);
        assert!(!add_to_corpus(&d, &mut known, &[9, 9]).unwrap());
        assert!(add_to_corpus(&d, &mut known, &[1]).unwrap());
        assert!(!add_to_corpus(&d, &mut known, &[1]).unwrap());
        let mut names: Vec<String> = fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"kani-0001".to_string()));
        fs::remove_dir_all(d).unwrap();
    }
}
