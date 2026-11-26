//! Runs a command in its own process group, with a deadline, and tears the whole
//! group down afterwards. Unix only, std only (libc's `kill` and `signal` are
//! declared directly, so there is no crate dependency).
//!
//! Why a group: `cargo kani` spawns `kani-driver`, `kani-compiler` and `cbmc`.
//! Killing only the direct child would leave the solver running. The child gets
//! its own group (`process_group(0)`), so one `kill(-pgid, ..)` reaches all of it.
//!
//! The same machinery handles `cargo-kfuzz` itself being interrupted. A terminal's
//! Ctrl-C goes to the *foreground* group, which no longer contains the child, so
//! SIGINT/SIGTERM/SIGHUP are caught here, the child group is stopped, and the
//! caller gets `RunError::Interrupted` and can unwind normally (for example, so
//! `assist` restores the source file it edited).

use std::fmt;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

// Same values on Linux and macOS.
const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

/// Set by the signal handler, polled by the wait loop. One run at a time: kfuzz
/// verifies harnesses sequentially.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Catches SIGINT/SIGTERM/SIGHUP for the duration of a run, then restores the
/// previous handlers. A signal the parent had deliberately ignored stays ignored.
struct SignalGuard([(i32, usize); 3]);

impl SignalGuard {
    fn install() -> Self {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let handler = on_signal as extern "C" fn(i32) as usize;
        let mut prev = [(SIGINT, SIG_DFL), (SIGTERM, SIG_DFL), (SIGHUP, SIG_DFL)];
        for (sig, old) in prev.iter_mut() {
            *old = unsafe { signal(*sig, handler) };
            if *old == SIG_IGN {
                unsafe { signal(*sig, SIG_IGN) };
            }
        }
        Self(prev)
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (sig, old) in self.0 {
            unsafe { signal(sig, old) };
        }
    }
}

#[derive(Debug)]
pub enum RunError {
    Spawn(io::Error),
    /// `cargo-kfuzz` was signalled (Ctrl-C, SIGTERM, SIGHUP); the child group was stopped.
    Interrupted,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Spawn(e) => write!(f, "{e}"),
            RunError::Interrupted => write!(f, "interrupted; the child processes were stopped"),
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    /// stdout followed by stderr.
    pub output: String,
    pub success: bool,
    pub timed_out: bool,
}

/// Collects a pipe on a thread, into a buffer that stays readable even if some
/// process that escaped the group keeps the pipe open.
struct Capture {
    buf: Arc<Mutex<Vec<u8>>>,
    handle: thread::JoinHandle<()>,
}

impl Capture {
    fn start<R: Read + Send + 'static>(mut pipe: R) -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buf);
        let handle = thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&chunk[..n]),
                }
            }
        });
        Self { buf, handle }
    }

    /// Waits briefly for the reader to hit EOF, then returns whatever it has.
    fn finish(self) -> Vec<u8> {
        let end = Instant::now() + Duration::from_secs(2);
        while !self.handle.is_finished() && Instant::now() < end {
            thread::sleep(Duration::from_millis(10));
        }
        let bytes = self.buf.lock().unwrap_or_else(|e| e.into_inner()).clone();
        bytes
    }
}

fn group_alive(pgid: i32) -> bool {
    unsafe { kill(-pgid, 0) == 0 }
}

fn signal_group(pgid: i32, sig: i32) {
    unsafe { kill(-pgid, sig) };
}

/// Leaves nothing of the group running. After a normal exit this only does
/// anything if orphans are left behind. Otherwise: SIGTERM so processes can clean
/// up, then SIGKILL once `grace` has passed. The child is reaped here, because an
/// unreaped zombie would keep the group looking alive.
fn stop_group(child: &mut Child, status: &mut Option<ExitStatus>, pgid: i32, grace: Duration) {
    if status.is_some() && !group_alive(pgid) {
        return;
    }
    signal_group(pgid, SIGTERM);
    let deadline = Instant::now() + grace;
    loop {
        if status.is_none() {
            if let Ok(Some(s)) = child.try_wait() {
                *status = Some(s);
            }
        }
        if status.is_some() && !group_alive(pgid) {
            return;
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    signal_group(pgid, SIGKILL);
    if status.is_none() {
        *status = child.wait().ok();
    }
}

/// Runs `cmd` to completion or until `timeout`, whichever comes first, and
/// guarantees that no process of its group outlives this call.
pub fn run(mut cmd: Command, timeout: Duration, grace: Duration) -> Result<Outcome, RunError> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);

    let _signals = SignalGuard::install();
    let mut child = cmd.spawn().map_err(RunError::Spawn)?;
    let pgid = child.id() as i32;
    let stdout = Capture::start(child.stdout.take().expect("piped"));
    let stderr = Capture::start(child.stderr.take().expect("piped"));

    let start = Instant::now();
    let mut status: Option<ExitStatus> = None;
    let (mut timed_out, mut interrupted) = (false, false);
    // Back off from 1 ms to 50 ms: short commands (replaying one fuzz input) return
    // promptly, long ones (Kani) aren't polled hard.
    let mut nap = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                status = Some(s);
                break;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            interrupted = true;
            break;
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            break;
        }
        thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(50));
    }
    stop_group(&mut child, &mut status, pgid, grace);

    let mut output = stdout.finish();
    output.extend(stderr.finish());
    if interrupted {
        return Err(RunError::Interrupted);
    }
    Ok(Outcome {
        output: String::from_utf8_lossy(&output).into_owned(),
        success: status.is_some_and(|s| s.success()),
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// `run` owns process-wide signal state, so tests that call it take turns.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    fn pid_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kfuzz-proc-test-{}-{name}", std::process::id()))
    }

    fn read_pid(file: &PathBuf) -> i32 {
        let pid = fs::read_to_string(file).expect("script wrote its child's pid").trim().parse().unwrap();
        let _ = fs::remove_file(file);
        pid
    }

    fn gone(pid: i32) -> bool {
        for _ in 0..300 {
            if unsafe { kill(pid, 0) } != 0 {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    const T: Duration = Duration::from_secs(30);
    const GRACE: Duration = Duration::from_millis(300);

    #[test]
    fn captures_output_and_status() {
        let _l = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let ok = run(sh("echo out; echo err >&2"), T, GRACE).unwrap();
        assert!(ok.success && !ok.timed_out);
        assert!(ok.output.contains("out") && ok.output.contains("err"));
        let bad = run(sh("exit 3"), T, GRACE).unwrap();
        assert!(!bad.success && !bad.timed_out);
        assert!(matches!(run(Command::new("/no/such/program"), T, GRACE), Err(RunError::Spawn(_))));
    }

    #[test]
    fn timeout_kills_the_whole_group() {
        let _l = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let file = pid_file("timeout");
        // A grandchild that would outlive its parent, like cbmc under cargo-kani.
        let script = format!("sleep 300 & echo $! > {}; wait", file.display());
        let start = Instant::now();
        let out = run(sh(&script), Duration::from_millis(500), GRACE).unwrap();
        assert!(out.timed_out && !out.success);
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(gone(read_pid(&file)), "grandchild survived the timeout");
    }

    #[test]
    fn sigterm_is_escalated_to_sigkill_after_the_grace_period() {
        let _l = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let file = pid_file("stubborn");
        // Ignores SIGTERM (and `sleep` inherits that), so only SIGKILL stops it.
        let script = format!("trap '' TERM; sleep 300 & echo $! > {}; wait", file.display());
        let out = run(sh(&script), Duration::from_millis(300), GRACE).unwrap();
        assert!(out.timed_out);
        assert!(gone(read_pid(&file)), "SIGTERM-proof grandchild survived");
    }

    #[test]
    fn orphans_are_swept_after_a_normal_exit() {
        let _l = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let file = pid_file("orphan");
        // The shell exits at once but leaves a background process holding the pipes.
        let script = format!("sleep 300 & echo $! > {}", file.display());
        let start = Instant::now();
        let out = run(sh(&script), T, GRACE).unwrap();
        assert!(out.success && !out.timed_out);
        assert!(start.elapsed() < Duration::from_secs(10), "waited for the orphan");
        assert!(gone(read_pid(&file)), "orphan survived a normal exit");
    }

    #[test]
    fn signalling_us_stops_the_group_and_returns_interrupted() {
        let _l = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let file = pid_file("interrupt");
        let script = format!("sleep 300 & echo $! > {}; wait", file.display());
        // `run` installs its handlers first thing, so by 400ms SIGTERM is caught, not fatal.
        let sender = thread::spawn(|| {
            thread::sleep(Duration::from_millis(400));
            unsafe { kill(std::process::id() as i32, SIGTERM) };
        });
        let res = run(sh(&script), T, GRACE);
        sender.join().unwrap();
        assert!(matches!(res, Err(RunError::Interrupted)), "{res:?}");
        assert!(gone(read_pid(&file)), "grandchild survived an interrupt");
    }
}
