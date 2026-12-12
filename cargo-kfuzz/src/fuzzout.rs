//! Reads the output of one `cargo fuzz run`, for the parallel runner, where the
//! raw libFuzzer output of several harnesses can't share the terminal: it goes
//! to a log file and what is shown is a short summary.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Ran to the end of its budget without finding anything.
    Clean,
    /// libFuzzer found a failing input (a panic, a sanitizer error, a timeout or OOM).
    Crash,
    /// The command itself failed (build error, missing tool) or was killed by the
    /// runner's safety timeout: not a finding.
    Failed,
}

impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Kind::Clean => "clean",
            Kind::Crash => "CRASH",
            Kind::Failed => "FAILED to run",
        }
    }
}

pub fn classify(success: bool, timed_out: bool, output: &str) -> Kind {
    if success {
        Kind::Clean
    } else if !timed_out && (output.contains("Failing input:") || output.contains("ERROR: libFuzzer") || output.contains("Test unit written to")) {
        Kind::Crash
    } else {
        Kind::Failed
    }
}

/// A few lines worth showing: for a crash the panic and the failing input, for a
/// clean run libFuzzer's own "Done ..." line, otherwise the tail of the output.
pub fn summarize(kind: Kind, output: &str) -> Vec<String> {
    let lines: Vec<&str> = output.lines().collect();
    let mut out = Vec::new();
    match kind {
        Kind::Clean => {
            out.extend(lines.iter().find(|l| l.starts_with("Done ")).map(|l| l.trim().to_string()));
        }
        Kind::Crash => {
            if let Some(i) = lines.iter().position(|l| l.contains("panicked at")) {
                out.push(lines[i].trim().to_string());
                out.extend(lines.get(i + 1).map(|l| l.trim().to_string()).filter(|l| !l.is_empty()));
            } else if let Some(l) = lines.iter().find(|l| l.contains("ERROR: libFuzzer") || l.starts_with("SUMMARY:")) {
                out.push(l.trim().to_string()); // a sanitizer report, a timeout or an OOM
            }
            if let Some(i) = lines.iter().position(|l| l.trim() == "Failing input:") {
                // cargo-fuzz leaves a blank line between the heading and the path
                let path = lines[i + 1..].iter().map(|l| l.trim()).find(|l| !l.is_empty());
                out.extend(path.map(|p| format!("failing input: {p}")));
            } else if let Some(p) = lines.iter().find_map(|l| l.trim().strip_prefix("Test unit written to ")) {
                // libFuzzer itself, and kfuzz-libafl, which has no cargo-fuzz around it
                out.push(format!("failing input: {p}"));
            }
        }
        Kind::Failed => {
            let start = lines.len().saturating_sub(6);
            out.extend(lines[start..].iter().map(|l| l.trim_end().to_string()).filter(|l| !l.is_empty()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Trimmed from a real `cargo fuzz run` that found a bug.
    const CRASH: &str = "\
INFO: seed corpus: files: 3 min: 6b max: 32b total: 45b rss: 36Mb
thread '<unnamed>' (6465965) panicked at /w/demo/src/lib.rs:17:1:
kfuzz: postcondition of `header_payload_len` violated: r.map_or(true, |n| n <= 64)
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
==26727== ERROR: libFuzzer: deadly signal
SUMMARY: libFuzzer: deadly signal
Failing input:

\tfuzz/artifacts/check_header/crash-bb30d1cd8bd23b54990d1d98ddb030eb342fe1c0

Output of `std::fmt::Debug`:
Error: Fuzz target exited with exit status: 77
";

    const CLEAN: &str = "#2\tINITED cov: 59 ft: 59 corp: 1/1b\nDone 523017 runs in 16 second(s)\n";

    #[test]
    fn classifies_runs() {
        assert_eq!(classify(true, false, CLEAN), Kind::Clean);
        assert_eq!(classify(false, false, CRASH), Kind::Crash);
        // a build failure exits non-zero too, but it is not a finding
        assert_eq!(classify(false, false, "error[E0432]: unresolved import\nerror: could not compile"), Kind::Failed);
        // killed by the runner's safety timeout: never reported as a crash
        assert_eq!(classify(false, true, CRASH), Kind::Failed);
        // other libFuzzer findings (timeouts, OOM) count as crashes
        assert_eq!(classify(false, false, "==1== ERROR: libFuzzer: out-of-memory\n"), Kind::Crash);
    }

    #[test]
    fn summarizes_a_crash_with_the_panic_and_the_input() {
        assert_eq!(
            summarize(Kind::Crash, CRASH),
            vec![
                "thread '<unnamed>' (6465965) panicked at /w/demo/src/lib.rs:17:1:",
                "kfuzz: postcondition of `header_payload_len` violated: r.map_or(true, |n| n <= 64)",
                "failing input: fuzz/artifacts/check_header/crash-bb30d1cd8bd23b54990d1d98ddb030eb342fe1c0",
            ]
        );
        // not a panic: fall back to the libFuzzer error line
        let s = summarize(Kind::Crash, "==1== ERROR: libFuzzer: out-of-memory (used: 2049Mb)\nFailing input:\n\tfuzz/artifacts/h/oom-1\n");
        assert_eq!(s[0], "==1== ERROR: libFuzzer: out-of-memory (used: 2049Mb)");
        assert_eq!(s[1], "failing input: fuzz/artifacts/h/oom-1");
    }

    #[test]
    fn a_crash_from_kfuzz_libafl_is_recognised_and_summarized() {
        let out = "thread 'main' (7) panicked at /w/demo/src/lib.rs:17:1:\nkfuzz: postcondition of `f` violated: x\n==kfuzz-libafl== ERROR: the harness failed\nTest unit written to /w/fuzz/artifacts/h/crash-abc\n";
        assert_eq!(classify(false, false, out), Kind::Crash);
        let s = summarize(Kind::Crash, out);
        assert_eq!(s.last().map(String::as_str), Some("failing input: /w/fuzz/artifacts/h/crash-abc"));
        assert_eq!(s[0], "thread 'main' (7) panicked at /w/demo/src/lib.rs:17:1:");
    }

    #[test]
    fn summarizes_clean_and_failed_runs() {
        assert_eq!(summarize(Kind::Clean, CLEAN), vec!["Done 523017 runs in 16 second(s)"]);
        assert!(summarize(Kind::Clean, "no done line").is_empty());
        let long: String = (1..=10).map(|i| format!("line {i}\n")).collect();
        let tail = summarize(Kind::Failed, &long);
        assert_eq!(tail.first().map(String::as_str), Some("line 5"));
        assert_eq!(tail.len(), 6);
    }
}
