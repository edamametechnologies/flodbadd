//! How a capture task ended.
//!
//! A capture runs one task for each device. A task ends when it is asked to,
//! and also by itself: its device does not open or goes away, the reads keep
//! failing, the process ends it. Only a task that has not ended counts as
//! running, and each end keeps its cause and its time, so a reader can tell
//! a capture that was stopped from one that stopped.
//!
//! What a reader gets (`CaptureRun`) is compiled everywhere: the application
//! reads it from its helper, and captures nothing itself. What writes it goes
//! with the capture.

use crate::capture_clock::CaptureClockLag;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub(crate) use of_task::{EndOfTask, TaskEnd, UnaskedEnds};

/// Why a capture task ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureEndCause {
    /// The capture was asked to stop or to restart.
    Asked,
    /// The device did not open: nothing was captured on it.
    NotOpened,
    /// The interface no longer exists: a tunnel was closed, an adapter was
    /// taken out.
    InterfaceGone,
    /// Reading the device kept failing.
    ReadFailed,
    /// The packets of the device ended without an error.
    StreamEnded,
    /// Nothing asked and nothing failed: the task was aborted or panicked,
    /// or the capture it belongs to was dropped.
    Killed,
}

/// The cause in words, as what became of the capture.
impl std::fmt::Display for CaptureEndCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CaptureEndCause::Asked => "it was asked to stop",
            CaptureEndCause::NotOpened => "the device did not open",
            CaptureEndCause::InterfaceGone => "the interface is gone",
            CaptureEndCause::ReadFailed => "reading the interface kept failing",
            CaptureEndCause::StreamEnded => "the interface gave no more packets",
            CaptureEndCause::Killed => "the capture was ended by something else",
        })
    }
}

/// One capture task that ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureEnd {
    /// The interface the task captured on.
    pub interface: String,
    pub cause: CaptureEndCause,
    pub at: DateTime<Utc>,
    /// The interface carried the host's default route while the task captured
    /// on it, or when it did not open: this is where the traffic to the
    /// internet went.
    pub default_route: bool,
    /// How many interfaces the capture still ran on after this end.
    pub interfaces_left: usize,
}

/// What a capture runs on, and what of it ended
/// (`FlodbaddCapture::capture_run`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRun {
    /// The interfaces a task captures on now.
    pub running: Vec<String>,
    /// The tasks of the last start or restart that ended since: traffic on
    /// their interfaces has not been captured from `at` on.
    pub ended: Vec<CaptureEnd>,
    /// How many tasks that captured ended without being asked, since this
    /// capture was created. It never goes down: a reader that keeps the
    /// value it saw first knows from a later one that the capture had a gap,
    /// also when it runs again.
    pub unasked_ends: u64,
    /// The last of them, the newest last ([`UNASKED_ENDS_KEPT`] at most). A
    /// reader that saw `n` of them before reads the ones after as the last
    /// `unasked_ends - n` of this list.
    pub recent_unasked_ends: Vec<CaptureEnd>,
    /// How far the clock that stamps the packets is behind the system's.
    /// `None` while nothing was read, and when the distance is no drift.
    pub clock: Option<CaptureClockLag>,
}

/// How many unasked ends a capture keeps with their cause.
pub const UNASKED_ENDS_KEPT: usize = 32;

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
mod of_task {
    use super::{CaptureEnd, CaptureEndCause, UNASKED_ENDS_KEPT};
    use arc_swap::{ArcSwap, ArcSwapOption};
    use chrono::Utc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// The ends of a capture's tasks that nobody asked for.
    #[derive(Debug, Default)]
    pub(crate) struct UnaskedEnds {
        /// The count and the list change together: a reader never sees one
        /// without the other.
        record: ArcSwap<UnaskedRecord>,
        /// The tasks that capture now.
        capturing: AtomicUsize,
    }

    #[derive(Debug, Clone, Default)]
    struct UnaskedRecord {
        total: u64,
        recent: Vec<CaptureEnd>,
    }

    impl UnaskedEnds {
        /// How many there were, and the last of them.
        pub(crate) fn told(&self) -> (u64, Vec<CaptureEnd>) {
            let record = self.record.load();
            (record.total, record.recent.clone())
        }

        fn add(&self, end: &CaptureEnd) {
            self.record.rcu(|record| {
                let mut record = UnaskedRecord::clone(record);
                record.total += 1;
                if record.recent.len() == UNASKED_ENDS_KEPT {
                    record.recent.remove(0);
                }
                record.recent.push(end.clone());
                record
            });
        }
    }

    /// How one task ended, `None` while it runs. Shared by the task and the
    /// capture that started it.
    pub(crate) type TaskEnd = Arc<ArcSwapOption<CaptureEnd>>;

    /// Held by a capture task for as long as it runs: writes how the task ended
    /// when it drops, on every way out. A task that leaves without naming a
    /// cause (aborted, panicked) was killed.
    pub(crate) struct EndOfTask {
        interface: String,
        cause: CaptureEndCause,
        captured: bool,
        default_route: bool,
        end: TaskEnd,
        unasked: Arc<UnaskedEnds>,
    }

    impl EndOfTask {
        pub(crate) fn new(interface: &str, end: TaskEnd, unasked: Arc<UnaskedEnds>) -> Self {
            Self {
                interface: interface.to_string(),
                cause: CaptureEndCause::Killed,
                captured: false,
                default_route: false,
                end,
                unasked,
            }
        }

        /// The device opened: from now on an end is a gap in the capture.
        pub(crate) fn capturing(&mut self) {
            if !self.captured {
                self.captured = true;
                self.unasked.capturing.fetch_add(1, Ordering::AcqRel);
            }
        }

        /// Whether the interface carries the default route now. Kept once it
        /// did: when it goes away, its route goes first.
        pub(crate) fn carries_default_route(&mut self, carries: bool) {
            self.default_route |= carries;
        }

        /// The task leaves, for `cause`.
        pub(crate) fn because(&mut self, cause: CaptureEndCause) {
            self.cause = cause;
        }
    }

    impl Drop for EndOfTask {
        fn drop(&mut self) {
            let own = usize::from(self.captured);
            let capturing = self.unasked.capturing.fetch_sub(own, Ordering::AcqRel);
            let end = CaptureEnd {
                interface: std::mem::take(&mut self.interface),
                cause: self.cause,
                at: Utc::now(),
                default_route: self.default_route,
                interfaces_left: capturing.saturating_sub(own),
            };
            if self.captured && self.cause != CaptureEndCause::Asked {
                self.unasked.add(&end);
            }
            self.end.store(Some(Arc::new(end)));
        }
    }
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn end_after(leave: impl FnOnce(&mut EndOfTask)) -> (CaptureEnd, Arc<UnaskedEnds>) {
        let end = TaskEnd::default();
        let unasked = Arc::new(UnaskedEnds::default());
        let mut of_task = EndOfTask::new("eth0", end.clone(), unasked.clone());
        assert!(end.load().is_none(), "a task that runs has not ended");
        leave(&mut of_task);
        drop(of_task);
        let ended = end.load_full().expect("an end");
        ((*ended).clone(), unasked)
    }

    #[test]
    fn an_end_nobody_asked_for_is_counted_and_an_asked_one_is_not() {
        for (cause, counted) in [
            (CaptureEndCause::Asked, 0),
            (CaptureEndCause::InterfaceGone, 1),
            (CaptureEndCause::ReadFailed, 1),
            (CaptureEndCause::StreamEnded, 1),
            (CaptureEndCause::Killed, 1),
        ] {
            let (end, unasked) = end_after(|task| {
                task.capturing();
                task.because(cause);
            });
            assert_eq!(end.interface, "eth0");
            assert_eq!(end.cause, cause);
            let (total, recent) = unasked.told();
            assert_eq!(total, counted, "{cause:?}");
            assert_eq!(recent.len(), counted as usize, "{cause:?}");
        }
    }

    /// A device that never opened captured nothing: its start failed, and no
    /// capture has a gap.
    #[test]
    fn a_device_that_did_not_open_is_no_gap() {
        let (end, unasked) = end_after(|task| task.because(CaptureEndCause::NotOpened));
        assert_eq!(end.cause, CaptureEndCause::NotOpened);
        assert_eq!(unasked.told(), (0, Vec::new()));
    }

    #[test]
    fn a_task_that_leaves_without_a_cause_was_killed() {
        let (end, unasked) = end_after(|task| task.capturing());
        assert_eq!(end.cause, CaptureEndCause::Killed);
        assert_eq!(unasked.told(), (1, vec![end]));
    }

    #[tokio::test]
    async fn an_aborted_or_panicking_task_reads_killed() {
        for panics in [false, true] {
            let end = TaskEnd::default();
            let unasked = Arc::new(UnaskedEnds::default());
            let mut of_task = EndOfTask::new("eth0", end.clone(), unasked.clone());
            let handle = tokio::spawn(async move {
                of_task.capturing();
                if panics {
                    panic!("the capture task panics (test)");
                }
                std::future::pending::<()>().await;
                of_task.because(CaptureEndCause::Asked);
            });
            tokio::task::yield_now().await;
            handle.abort();
            assert!(handle.await.is_err());
            let ended = end.load_full().expect("an end");
            assert_eq!(ended.cause, CaptureEndCause::Killed, "panics: {panics}");
            assert_eq!(unasked.told().0, 1);
        }
    }

    /// The count goes on when the list is full, and the list keeps the last
    /// ones: a reader that saw some before finds the new ones at its end.
    #[test]
    fn the_last_unasked_ends_are_kept_with_their_cause() {
        let unasked = Arc::new(UnaskedEnds::default());
        let ends = UNASKED_ENDS_KEPT + 3;
        for n in 0..ends {
            let mut of_task =
                EndOfTask::new(&format!("tun{n}"), TaskEnd::default(), unasked.clone());
            of_task.capturing();
            of_task.because(CaptureEndCause::InterfaceGone);
        }
        let (total, recent) = unasked.told();
        assert_eq!(total, ends as u64);
        assert_eq!(recent.len(), UNASKED_ENDS_KEPT);
        assert_eq!(recent[0].interface, "tun3");
        assert_eq!(
            recent[UNASKED_ENDS_KEPT - 1].interface,
            format!("tun{}", ends - 1)
        );
    }

    /// An end says what it took away: whether the default route went with
    /// the interface, and what the capture still runs on.
    #[test]
    fn an_end_says_what_it_leaves() {
        let unasked = Arc::new(UnaskedEnds::default());
        let start = |interface: &str| {
            let end = TaskEnd::default();
            let mut of_task = EndOfTask::new(interface, end.clone(), unasked.clone());
            of_task.capturing();
            (of_task, end)
        };
        let (mut wired, wired_end) = start("eth0");
        let (mut tunnel, tunnel_end) = start("tun0");
        // One that never opened captures nothing and leaves nothing.
        drop(EndOfTask::new("usb0", TaskEnd::default(), unasked.clone()));

        tunnel.carries_default_route(false);
        tunnel.because(CaptureEndCause::InterfaceGone);
        drop(tunnel);
        let end = tunnel_end.load_full().unwrap();
        assert!(!end.default_route);
        assert_eq!(end.interfaces_left, 1);

        // The route goes before the interface does.
        wired.carries_default_route(true);
        wired.carries_default_route(false);
        wired.because(CaptureEndCause::InterfaceGone);
        drop(wired);
        let end = wired_end.load_full().unwrap();
        assert!(end.default_route);
        assert_eq!(end.interfaces_left, 0);
    }

    /// The causes are read by other programs: their spelling is fixed.
    #[test]
    fn the_causes_keep_their_spelling() {
        let spelled = |cause| serde_json::to_string(&cause).unwrap();
        assert_eq!(spelled(CaptureEndCause::Asked), "\"asked\"");
        assert_eq!(spelled(CaptureEndCause::NotOpened), "\"not_opened\"");
        assert_eq!(
            spelled(CaptureEndCause::InterfaceGone),
            "\"interface_gone\""
        );
        assert_eq!(spelled(CaptureEndCause::ReadFailed), "\"read_failed\"");
        assert_eq!(spelled(CaptureEndCause::StreamEnded), "\"stream_ended\"");
        assert_eq!(spelled(CaptureEndCause::Killed), "\"killed\"");
    }
}
