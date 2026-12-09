//! The subset of libFuzzer's command line that kfuzz uses, so the engine is a drop-in
//! for `cargo fuzz run <target> -- <flags> <corpus dirs>`.
//!
//!   -max_total_time=N    stop after N seconds (0: no limit)
//!   -runs=N              stop after N executions (0: only run the corpus)
//!   -seed=N              random seed
//!   -artifact_prefix=P   where crashing inputs go (`P` + `crash-<sha1>`)
//!   -timeout=N           per-input time limit in seconds (default 10)
//!   -max_len=N           longest input (default 4096)
//!   -gradient=0|1        the comparison-solving stage (default 1; this engine's own flag)
//!   -concolic=0|1        the concolic stage: needs the concolic build of the target, whose
//!                        path is in KFUZZ_CONCOLIC_BIN (default 0; this engine's own flag)
//!   DIR...               corpus directories; new inputs go to the first
//!   FILE...              replay these inputs once and exit
//! Any other `-flag=value` is accepted and ignored (with a note), so scripts written
//! for libFuzzer keep working.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub max_total_time: u64,
    pub runs: Option<u64>,
    pub seed: Option<u64>,
    pub artifact_prefix: String,
    pub timeout: u64,
    pub max_len: usize,
    pub gradient: bool,
    pub concolic: bool,
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub ignored: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_total_time: 0,
            runs: None,
            seed: None,
            artifact_prefix: String::new(),
            timeout: 10,
            max_len: 4096,
            gradient: true,
            concolic: false,
            dirs: Vec::new(),
            files: Vec::new(),
            ignored: Vec::new(),
        }
    }
}

fn number(flag: &str, v: &str) -> Result<u64, String> {
    v.parse().map_err(|_| format!("{flag}: `{v}` is not a number"))
}

pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut o = Options::default();
    for a in args {
        if let Some(flag) = a.strip_prefix('-').filter(|f| !f.is_empty()) {
            let flag = flag.strip_prefix('-').unwrap_or(flag); // libFuzzer accepts -x and --x
            let (name, value) = flag.split_once('=').unwrap_or((flag, ""));
            match name {
                "max_total_time" => o.max_total_time = number(name, value)?,
                "runs" => {
                    // libFuzzer's -runs=-1 means "no limit"
                    o.runs = if value == "-1" { None } else { Some(number(name, value)?) };
                }
                "seed" => o.seed = Some(number(name, value)?),
                "artifact_prefix" => o.artifact_prefix = value.to_string(),
                "timeout" => o.timeout = number(name, value)?.max(1),
                "max_len" => o.max_len = number(name, value)?.max(1) as usize,
                "gradient" => o.gradient = number(name, value)? != 0,
                "concolic" => o.concolic = number(name, value)? != 0,
                _ => o.ignored.push(a.clone()),
            }
        } else {
            let p = PathBuf::from(&a);
            if p.is_file() {
                o.files.push(p);
            } else {
                o.dirs.push(p);
            }
        }
    }
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults() {
        let o = parse(args(&[])).unwrap();
        assert_eq!(o, Options::default());
        assert_eq!((o.max_total_time, o.runs, o.timeout, o.max_len), (0, None, 10, 4096));
    }

    #[test]
    fn the_flags_kfuzz_passes() {
        let o = parse(args(&["-max_total_time=30", "-artifact_prefix=/a/b/", "-seed=7", "-runs=5", "/c/dir"])).unwrap();
        assert_eq!(o.max_total_time, 30);
        assert_eq!(o.artifact_prefix, "/a/b/");
        assert_eq!((o.seed, o.runs), (Some(7), Some(5)));
        assert_eq!(o.dirs, [PathBuf::from("/c/dir")]);
        assert!(o.files.is_empty() && o.ignored.is_empty());
    }

    #[test]
    fn runs_minus_one_is_unlimited_and_zero_is_corpus_only() {
        assert_eq!(parse(args(&["-runs=-1"])).unwrap().runs, None);
        assert_eq!(parse(args(&["-runs=0"])).unwrap().runs, Some(0));
    }

    #[test]
    fn double_dash_is_accepted_and_unknown_flags_are_ignored_but_remembered() {
        let o = parse(args(&["--max_total_time=3", "-use_value_profile=1", "-print_final_stats=1"])).unwrap();
        assert_eq!(o.max_total_time, 3);
        assert_eq!(o.ignored, ["-use_value_profile=1", "-print_final_stats=1"]);
    }

    #[test]
    fn the_concolic_stage_is_off_unless_switched_on() {
        assert!(!parse(args(&[])).unwrap().concolic);
        assert!(parse(args(&["-concolic=1"])).unwrap().concolic);
        assert!(!parse(args(&["-concolic=0"])).unwrap().concolic);
        assert!(parse(args(&["-concolic=x"])).is_err());
    }

    #[test]
    fn the_gradient_stage_is_on_unless_switched_off() {
        assert!(parse(args(&[])).unwrap().gradient);
        assert!(!parse(args(&["-gradient=0"])).unwrap().gradient);
        assert!(parse(args(&["-gradient=1"])).unwrap().gradient);
    }

    #[test]
    fn bad_numbers_name_the_flag() {
        let e = parse(args(&["-max_total_time=soon"])).unwrap_err();
        assert!(e.contains("max_total_time") && e.contains("soon"), "{e}");
    }

    #[test]
    fn existing_files_are_replayed_and_everything_else_is_a_corpus_directory() {
        let dir = std::env::temp_dir().join(format!("kfuzz-libafl-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("input");
        std::fs::write(&f, b"x").unwrap();
        let o = parse(args(&[f.to_str().unwrap(), dir.to_str().unwrap(), "does-not-exist-yet"])).unwrap();
        assert_eq!(o.files, [f]);
        assert_eq!(o.dirs, [dir.clone(), PathBuf::from("does-not-exist-yet")]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_lone_dash_is_not_a_flag() {
        assert_eq!(parse(args(&["-"])).unwrap().dirs, [PathBuf::from("-")]);
    }
}
