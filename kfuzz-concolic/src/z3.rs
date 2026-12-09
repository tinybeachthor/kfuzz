//! A persistent `z3 -in` process, driven over SMT-LIB.
//!
//! Z3's library is not linked: the command-line tool is all a CI machine needs
//! (`apt install z3`), and it is fast enough here (queries are small bit-vector problems).
//! Each exchange ends with an `(echo ...)` sentinel, so a reply is always read to its
//! end whatever Z3 printed, errors included.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const END: &str = "KFUZZ-END";

pub struct Z3 {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    /// `KFUZZ_SMT_LOG=FILE`: every script sent, and every reply, for debugging an encoding.
    log: Option<std::fs::File>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Sat,
    Unsat,
    /// A timeout, or a problem Z3 gave up on.
    Unknown,
}

impl Z3 {
    /// Starts Z3 with `timeout_ms` per `check-sat`. `None` if the program cannot be run.
    pub fn spawn(program: &str, timeout_ms: u64) -> Option<Z3> {
        let mut child = Command::new(program).args(["-in", "-smt2"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let stdin = child.stdin.take()?;
        let stdout = BufReader::new(child.stdout.take()?);
        let log = std::env::var_os("KFUZZ_SMT_LOG").and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok());
        let mut z = Z3 { child, stdin, stdout, log };
        z.run(&format!("(set-option :timeout {timeout_ms})\n(set-option :model true)\n")).ok()?;
        Some(z)
    }

    /// Sends commands and returns what Z3 printed for them.
    pub fn run(&mut self, commands: &str) -> std::io::Result<Vec<String>> {
        if let Some(log) = &mut self.log {
            let _ = writeln!(log, "{commands}");
        }
        self.stdin.write_all(commands.as_bytes())?;
        self.stdin.write_all(format!("(echo \"{END}\")\n").as_bytes())?;
        self.stdin.flush()?;
        let mut out = Vec::new();
        loop {
            let mut line = String::new();
            if self.stdout.read_line(&mut line)? == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "z3 exited"));
            }
            let line = line.trim_end();
            if line == END {
                if let Some(log) = &mut self.log {
                    let _ = writeln!(log, "; z3: {}", out.join(" "));
                }
                return Ok(out);
            }
            out.push(line.to_string());
        }
    }

    /// `(check-sat)` and, when satisfiable, the values of `vars` (bit-vectors of 8 bits).
    ///
    /// The check uses the `qfbv` tactic (bit-blast, then a SAT solver). Inside `push`/`pop`
    /// a plain `check-sat` runs Z3's general incremental core, which gives up on chains of
    /// multiplications (a six-byte rolling hash `h*31 + b` comes back `unknown`; with the
    /// tactic it takes milliseconds), and it also handles the floating-point terms.
    pub fn check(&mut self, vars: &[String]) -> std::io::Result<(Verdict, Vec<u8>)> {
        let get = if vars.is_empty() { String::new() } else { format!("(get-value ({}))\n", vars.join(" ")) };
        let mut reply = self.run(&format!("(check-sat-using qfbv)\n{get}"))?;
        if reply.first().is_some_and(|l| l.starts_with("(error")) {
            // a Z3 without that tactic
            reply = self.run(&format!("(check-sat)\n{get}"))?;
        }
        let verdict = match reply.first().map(String::as_str) {
            Some("sat") => Verdict::Sat,
            Some("unsat") => Verdict::Unsat,
            _ => Verdict::Unknown,
        };
        if verdict != Verdict::Sat {
            return Ok((verdict, Vec::new()));
        }
        Ok((verdict, parse_bytes(&reply[1..].join(" "), vars.len())))
    }
}

impl Drop for Z3 {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"(exit)\n");
        let _ = self.child.wait();
    }
}

/// The byte values in `((b0 #x2a) (b1 #b00000001) ...)`, in order.
fn parse_bytes(s: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut rest = s;
    while let Some(i) = rest.find('#') {
        let lit = &rest[i..];
        let end = lit.find(|c: char| c == ')' || c.is_whitespace()).unwrap_or(lit.len());
        let t = &lit[..end];
        let v = match t.as_bytes().get(1) {
            Some(b'x') => u32::from_str_radix(&t[2..], 16).ok(),
            Some(b'b') => u32::from_str_radix(&t[2..], 2).ok(),
            _ => None,
        };
        out.push(v.unwrap_or(0) as u8);
        rest = &lit[end..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_values_are_read_in_either_notation() {
        assert_eq!(parse_bytes("((b0 #x2a)\n (b1 #b00000001) (b2 #xff))", 3), [0x2a, 1, 0xff]);
        assert!(parse_bytes("", 0).is_empty());
    }

    pub fn z3() -> Option<Z3> {
        let z = Z3::spawn("z3", 5000);
        if z.is_none() {
            eprintln!("z3 is not installed: skipping");
        }
        z
    }

    #[test]
    fn a_chain_of_multiplications_is_solved_inside_a_push() {
        let Some(mut z) = z3() else { return };
        // h = ((((b0 * 31 + b1) * 31 + b2) ...) + b5) == K: the general incremental core
        // answers `unknown` to this
        let mut script = String::new();
        for i in 0..6 {
            script.push_str(&format!("(declare-const b{i} (_ BitVec 8))\n"));
        }
        script.push_str("(define-fun h0 () (_ BitVec 32) ((_ zero_extend 24) b0))\n");
        for i in 1..6 {
            script.push_str(&format!("(define-fun h{i} () (_ BitVec 32) (bvadd (bvmul h{} #x0000001f) ((_ zero_extend 24) b{i})))\n", i - 1));
        }
        script.push_str("(push 1)\n(assert (= h5 #xa1b2c3d4))\n");
        z.run(&script).unwrap();
        let (v, bytes) = z.check(&(0..6).map(|i| format!("b{i}")).collect::<Vec<_>>()).unwrap();
        assert_eq!(v, Verdict::Sat);
        let h = bytes.iter().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(*b)));
        assert_eq!(h, 0xa1b2_c3d4);
    }

    #[test]
    fn z3_answers_sat_unsat_and_models() {
        let Some(mut z) = z3() else { return };
        z.run("(declare-const b0 (_ BitVec 8))\n(push 1)\n(assert (= (bvmul b0 #x0d) #x41))\n").unwrap();
        let (v, m) = z.check(&["b0".to_string()]).unwrap();
        assert_eq!(v, Verdict::Sat);
        assert_eq!(m[0].wrapping_mul(13), 0x41);
        z.run("(assert (= b0 #x00))\n").unwrap();
        assert_eq!(z.check(&[]).unwrap().0, Verdict::Unsat);
        z.run("(pop 1)\n").unwrap();
        assert_eq!(z.check(&[]).unwrap().0, Verdict::Sat, "pop removed the assertions");
    }

    #[test]
    fn a_syntax_error_does_not_desynchronise_the_conversation() {
        let Some(mut z) = z3() else { return };
        let reply = z.run("(assert (nonsense))\n").unwrap();
        assert!(reply.iter().any(|l| l.contains("error")), "{reply:?}");
        assert_eq!(z.check(&[]).unwrap().0, Verdict::Sat);
    }
}
