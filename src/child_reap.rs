//! A child this process stops waiting for is still its child.
//!
//! On Unix a child that exits stays in the process table, `<defunct>`, until
//! its parent waits for it, and `std::process::Child` has no `Drop` that
//! waits. A caller that gives up at a deadline, kills the child and drops it
//! leaves one zombie per give-up for the life of the process.
//!
//! [`run_bounded`] waits a bounded time and, past it, kills the child and
//! reaps it. A killed child usually exits at once; one stuck in an
//! uninterruptible wait (a dead network mount) exits only when the kernel
//! lets it, and a caller waiting for it there would park for good, which is
//! what the deadline is for. Such a child goes to one reaper thread, which
//! waits for it without holding anyone up ([`reap_later`]). Its pipes are
//! closed before it is handed over: a child stuck for good would otherwise
//! keep our end of its stdout open, one descriptor per overrun.
//!
//! These functions block the calling thread: call them from a std thread or
//! a blocking task, not on an async worker.
//!
//! On Windows nothing becomes a zombie, but a process handle stays open while
//! a `Child` lives: the same functions close it once the child has exited
//! (dropped at once, or by the reaper when the child outlived its kill).

use std::io;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// How often a bounded wait looks at its child.
const POLL: Duration = Duration::from_millis(20);
/// How long a killed child is waited for in place before the reaper thread
/// takes it.
const REAP_GRACE: Duration = Duration::from_millis(500);
/// How often the reaper thread looks at the children it holds.
const REAPER_POLL: Duration = Duration::from_secs(1);

/// What became of a child run with a deadline.
#[derive(Debug)]
pub enum Bounded {
    /// It exited within the deadline; already waited for. The handle keeps
    /// its unread pipes.
    Exited(Child, ExitStatus),
    /// It was still running at the deadline (or could not be waited for):
    /// killed and reaped, or handed to the reaper thread.
    Overran {
        /// The child's process id, which no longer names it.
        pid: u32,
    },
}

/// Start `command` and wait at most `limit` for it to exit. Past the limit
/// the child is killed and reaped ([`kill_and_reap`]): no outcome leaves it
/// unwaited. `Err` only when the child could not be started.
///
/// Blocks the calling thread for up to `limit` plus the reap grace (500 ms):
/// not on an async worker.
pub fn run_bounded(command: &mut Command, limit: Duration) -> io::Result<Bounded> {
    run_bounded_noting_overrun(command, limit, |_| {})
}

/// [`run_bounded`], calling `overran` with the child's pid the moment the
/// limit has passed, before the kill and the reap grace: a caller that
/// stops starting such children (a suspension) says so before it spends
/// the grace, so a concurrent caller does not start another meanwhile.
pub fn run_bounded_noting_overrun(
    command: &mut Command,
    limit: Duration,
    overran: impl FnOnce(u32),
) -> io::Result<Bounded> {
    let mut child = command.spawn()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Bounded::Exited(child, status)),
            Ok(None) if started.elapsed() < limit => std::thread::sleep(POLL),
            Ok(None) | Err(_) => {
                let pid = child.id();
                overran(pid);
                kill_and_reap(child);
                return Ok(Bounded::Overran { pid });
            }
        }
    }
}

/// Kill `child` and wait for it: in place for a short grace, then on the
/// reaper thread. Its pipes are closed first ([`reap_later`]).
///
/// Blocks the calling thread for up to the grace (500 ms): not on an async
/// worker.
pub fn kill_and_reap(mut child: Child) {
    close_pipes(&mut child);
    // An error here means the child has already exited (and is still to be
    // reaped) or was reaped: waiting for it settles both.
    let _ = child.kill();
    let deadline = Instant::now() + REAP_GRACE;
    loop {
        match child.try_wait() {
            // Reaped; or nothing to reap any more (no such child).
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            Ok(None) => return reap_later(child),
        }
    }
}

/// Our ends of the child's pipes, closed: nobody reads or writes them any
/// more, and a child that never ends would hold them open for good.
fn close_pipes(child: &mut Child) {
    drop(child.stdin.take());
    drop(child.stdout.take());
    drop(child.stderr.take());
}

/// Hand `child` to the reaper thread, which waits for it whenever it exits.
/// For a child nobody waits for any more: one killed past its deadline, or
/// a program started to run on its own (a terminal window). Our ends of its
/// pipes are closed here, not when it is reaped: a child that never ends
/// would hold one descriptor of ours each.
pub fn reap_later(mut child: Child) {
    close_pipes(&mut child);
    static REAPER: OnceLock<Option<Sender<Child>>> = OnceLock::new();
    let reaper = REAPER.get_or_init(|| {
        let (sender, receiver) = channel::<Child>();
        std::thread::Builder::new()
            .name("child-reaper".into())
            .spawn(move || {
                let mut held: Vec<Child> = Vec::new();
                loop {
                    let next = if held.is_empty() {
                        // Nothing to look at: sleep until a child arrives.
                        receiver.recv().map_err(|_| RecvTimeoutError::Disconnected)
                    } else {
                        receiver.recv_timeout(REAPER_POLL)
                    };
                    match next {
                        Ok(child) => held.push(child),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                    // `Err`: no such child any more, nothing left to wait for.
                    held.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
                }
            })
            // Said once: the cell keeps the failure, and the later calls
            // only debug.
            .map_err(|error| {
                warn!(
                    "child reaper could not start ({}); children past their deadline stay unwaited",
                    error
                )
            })
            .ok()
            .map(|_| sender)
    });
    match reaper {
        Some(sender) => {
            if sender.send(child).is_err() {
                debug!("child reaper gone; a child is left unwaited");
            }
        }
        None => debug!("child reaper could not start; a child is left unwaited"),
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;

    /// The state letter of `pid` (`Z` for a zombie), or `None` once no
    /// process has that id. Read from `/proc`: BusyBox's `ps` takes no pid.
    #[cfg(target_os = "linux")]
    pub(crate) fn process_state(pid: u32) -> Option<String> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let stat = String::from_utf8_lossy(&stat);
        // The state follows the name, which is in brackets and may hold any.
        let (_, fields) = stat.rsplit_once(')')?;
        fields.split_whitespace().next().map(str::to_string)
    }

    /// What `ps` says of `pid`: its state letters (`Z` for a zombie), or
    /// `None` once no process has that id.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn process_state(pid: u32) -> Option<String> {
        let output = Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps runs");
        let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (!state.is_empty()).then_some(state)
    }

    fn gone_within(pid: u32, limit: Duration) -> Option<String> {
        let deadline = Instant::now() + limit;
        loop {
            match process_state(pid) {
                None => return None,
                Some(state) if Instant::now() >= deadline => return Some(state),
                Some(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    /// A child that overruns its deadline is killed and waited for before
    /// `run_bounded` returns: no `<defunct>` entry stays behind.
    #[test]
    fn a_child_past_its_deadline_leaves_no_zombie() {
        let started = Instant::now();
        let outcome = run_bounded(Command::new("sleep").arg("30"), Duration::from_millis(100))
            .expect("sleep starts");
        let pid = match outcome {
            Bounded::Overran { pid } => pid,
            Bounded::Exited(_, status) => panic!("sleep 30 exited early: {status}"),
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(process_state(pid), None, "child {pid} left behind");
    }

    /// A child that exits in time is waited for, and its output is still
    /// there to read.
    #[test]
    fn a_child_within_its_deadline_is_waited_for_and_keeps_its_output() {
        use std::io::Read;
        let outcome = run_bounded(
            Command::new("sh")
                .args(["-c", "echo answered"])
                .stdout(std::process::Stdio::piped()),
            Duration::from_secs(10),
        )
        .expect("sh starts");
        let Bounded::Exited(mut child, status) = outcome else {
            panic!("sh did not answer in time");
        };
        assert!(status.success());
        let mut out = String::new();
        child
            .stdout
            .take()
            .expect("piped")
            .read_to_string(&mut out)
            .expect("read");
        assert_eq!(out.trim(), "answered");
        assert_eq!(process_state(child.id()), None);
    }

    /// A child handed over unwaited is reaped by the reaper thread when it
    /// exits, not left `<defunct>`.
    #[test]
    fn a_child_handed_to_the_reaper_is_reaped_when_it_exits() {
        let child = Command::new("sleep").arg("0.3").spawn().expect("sleep");
        let pid = child.id();
        reap_later(child);
        assert_eq!(
            gone_within(pid, REAPER_POLL * 5 + Duration::from_secs(2)),
            None,
            "child {pid} left behind"
        );
    }

    /// A child handed to the reaper does not hold our end of its stdout: a
    /// write after the handover finds no reader. Measured on the child's
    /// side: a descriptor count of this process would read the other tests'
    /// pipes, which run in parallel.
    #[test]
    fn a_child_handed_to_the_reaper_no_longer_holds_our_end_of_its_pipe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let status = dir.path().join("write_status");
        // SIGPIPE ignored, so the write fails (EPIPE) instead of ending the
        // shell, and the shell records how it went.
        let script = format!(
            "trap '' PIPE; sleep 0.5; echo written 2>/dev/null; echo $? > '{}'",
            status.display()
        );
        let child = Command::new("sh")
            .args(["-c", &script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sh");
        let pid = child.id();
        reap_later(child);
        let deadline = Instant::now() + Duration::from_secs(20);
        let written = loop {
            match std::fs::read_to_string(&status) {
                Ok(text) if text.ends_with('\n') => break text.trim().to_string(),
                _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                _ => panic!("child {pid} never recorded its write"),
            }
        };
        assert_ne!(
            written, "0",
            "the child's write found our end of the pipe open"
        );
        assert_eq!(
            gone_within(pid, REAPER_POLL * 5 + Duration::from_secs(2)),
            None,
            "child {pid} left behind"
        );
    }

    /// The overrun is told to the caller before the kill and the grace, the
    /// child still running: a suspension stored there stops a concurrent
    /// caller from starting another child during the grace.
    #[test]
    fn an_overrun_is_noted_before_the_child_is_killed() {
        let mut seen = None;
        let outcome = run_bounded_noting_overrun(
            Command::new("sleep").arg("30"),
            Duration::from_millis(100),
            |pid| seen = Some((pid, process_state(pid))),
        )
        .expect("sleep starts");
        let Bounded::Overran { pid } = outcome else {
            panic!("sleep 30 exited early");
        };
        let (noted, state) = seen.expect("the overrun was noted");
        assert_eq!(noted, pid);
        let state = state.expect("the child still ran when the overrun was noted");
        assert!(!state.starts_with('Z'), "noted after the kill: {state}");
        assert_eq!(process_state(pid), None, "child {pid} left behind");
    }

    /// A killed child handed over without the in-place grace (the path of
    /// one that outlived it) is reaped by the reaper thread once it ends.
    #[test]
    fn a_running_child_handed_to_the_reaper_is_reaped_after_its_kill() {
        let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = child.id();
        child.kill().expect("kill");
        reap_later(child);
        assert_eq!(
            gone_within(pid, REAPER_POLL * 5 + Duration::from_secs(2)),
            None,
            "child {pid} left behind"
        );
    }
}
