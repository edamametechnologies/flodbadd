// Endpoint Security process and file attribution for macOS.
//
// Uses Apple's Endpoint Security framework to maintain:
//   1. A live process table populated by kernel-delivered FORK/EXEC/EXIT events.
//   2. A file attribution table populated by NOTIFY_CREATE/CLOSE/RENAME/UNLINK
//      events, mapping recently-touched file paths to the responsible process.
//
// The process table provides high-fidelity process metadata (executable path,
// parent chain, code signing, arguments) without the race conditions inherent
// in polling sysinfo after the fact.
//
// The file attribution table is consumed by the FIM subsystem to attribute
// file events to processes at kernel-delivered time, avoiding the racy lsof
// probe that misses short-lived writes.
//
// Socket-to-PID mapping still comes from libproc (l7_macos.rs). This module
// enriches the PID with process metadata from the ES-maintained table, avoiding
// the need for a full System::refresh_specifics() call.
//
// On non-macOS platforms or when the `endpointsecurity` feature is not enabled,
// all public functions gracefully fall back to no-op stubs so the rest of the
// codebase does not need to care whether ES is available.

use crate::sessions::SessionL7;
use es_epoch::ImageEpoch;
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Instant;
use tracing::info;

/// When a process-table row's image was recorded, and since when the row has
/// stood for the same process.
///
/// The L7 caches in `l7.rs` remember the moment they read a process
/// (`resolved_at`) and ask, on every hit, whether the table has since recorded
/// a newer image for the process they read (`exec_newer_than`). A process
/// whose first connection is seen before its EXEC event has been processed is
/// resolved from its fork-time row, which carries the forker's image; the
/// exec arm then overwrites the row, and the entry is re-read instead of
/// serving that image for the life of the flow. A row created after the entry
/// was resolved is a later occupant of the pid, not the process the entry
/// read, and never answers for it.
///
/// Pure so the rule is tested without Endpoint Security.
mod es_epoch {
    use std::time::Instant;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct ImageEpoch {
        /// Since when the row has stood for this process.
        pub known_since: Instant,
        /// When the image the row carries was recorded.
        pub image_since: Instant,
    }

    impl ImageEpoch {
        /// A fork row: the forker's image, recorded now, for a process known
        /// from now.
        pub(crate) fn fork(now: Instant) -> Self {
            Self {
                known_since: now,
                image_since: now,
            }
        }

        /// An exec row. `own_row` is the row already held for the pid, as
        /// `(ppid, known_since)`. It is the same process when it names the
        /// parent this exec names (`lineage_ppid`), and its `known_since`
        /// carries over. A row naming another parent, or none, belongs to an
        /// earlier occupant of the pid (see `es_lineage`), and no row at all
        /// is a process the table first sees now: both start a new epoch.
        pub(crate) fn exec(
            own_row: Option<(u32, Instant)>,
            lineage_ppid: Option<u32>,
            now: Instant,
        ) -> Self {
            let known_since = own_row
                .filter(|(ppid, _)| *ppid != 0 && Some(*ppid) == lineage_ppid)
                .map(|(_, since)| since)
                .unwrap_or(now);
            Self {
                known_since,
                image_since: now,
            }
        }

        /// Whether a reader that read the process at `since` may hold an
        /// older image: the row stood for the process then, and its image
        /// was recorded after. A fork row never does (its image is as old as
        /// the row), nor does a row for a later occupant of the pid.
        pub(crate) fn newer_than(&self, since: Instant) -> bool {
            self.known_since <= since && self.image_since > since
        }
    }
}

/// Parent and grandparent of a process as the Endpoint Security handler
/// records them on its FORK and EXEC rows.
///
/// In an Endpoint Security message, `msg.process()` is the process that
/// INSTIGATED the event. For `NOTIFY_FORK` that is the forker, the child's
/// parent. For `NOTIFY_EXEC` it is the exec'ing process itself, in its
/// pre-exec image: the same pid as `exec.target()`, never its parent. The
/// exec arm recorded it as the parent until 2.0.5, so every macOS exec named
/// its own pid as ppid (and its own previous image, or the forker's image
/// copy, as the parent image), so a consumer's lineage walk stopped at the
/// first step and macOS processes carried no `kernel_exec` ancestry.
///
/// Pure so it can be tested without Endpoint Security: the handler reads the
/// kernel facts from the message and hands a table lookup in.
#[cfg(any(test, all(target_os = "macos", feature = "endpointsecurity")))]
mod es_lineage {
    use crate::credential_opens::{ActedFor, ActedForReason, ImageSource};
    use std::time::Instant;

    pub(crate) fn extract_process_name(path: &str) -> String {
        std::path::Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    /// The lineage half of a process-table row.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct KnownProcess {
        /// The parent the row names; 0 when it names none.
        pub ppid: u32,
        pub path: String,
        pub args: Vec<String>,
        pub parent_name: String,
        pub parent_path: String,
        pub parent_args: Vec<String>,
        pub grandparent_pid: Option<u32>,
        pub grandparent_name: String,
        pub grandparent_path: String,
        pub grandparent_args: Vec<String>,
    }

    /// The kernel's parent facts on the process performing an exec (the
    /// message's `es_process_t`).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct ExecKernelFacts {
        /// The exec'ing pid (`exec.target()` has the same one).
        pub pid: u32,
        /// `original_ppid`: the process that created this one. Unchanged
        /// when the process is re-parented after its creator exits.
        pub original_ppid: u32,
        /// `parent_audit_token()` pid (message version 4+): the parent now.
        pub parent_token_pid: Option<u32>,
        /// `ppid`: the parent now (launchd once re-parented).
        pub ppid: u32,
    }

    /// Parent and grandparent recorded on a row and pushed on the event.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Lineage {
        /// `None` when no parent is known: never the process itself.
        pub ppid: Option<u32>,
        pub parent_name: String,
        pub parent_path: String,
        pub parent_args: Vec<String>,
        pub grandparent_pid: Option<u32>,
        pub grandparent_name: String,
        pub grandparent_path: String,
        pub grandparent_args: Vec<String>,
    }

    fn is_other_process(candidate: u32, pid: u32) -> bool {
        candidate != 0 && candidate != pid
    }

    /// The parent of an exec'ing process.
    ///
    /// The kernel's `original_ppid` is the process that created it, which is
    /// what the row the fork arm wrote for this pid records too. Where both
    /// exist and disagree, the row belongs to an earlier occupant of the pid
    /// whose exit (or this occupant's fork) was never seen, and the kernel
    /// wins. Without an `original_ppid`, the row (the forker as seen at fork
    /// time) comes before the current parent, which is launchd once the
    /// creator has exited. Nothing that names the pid itself is a parent.
    pub(crate) fn exec_parent_pid(facts: &ExecKernelFacts, row_ppid: Option<u32>) -> Option<u32> {
        let pid = facts.pid;
        if is_other_process(facts.original_ppid, pid) {
            return Some(facts.original_ppid);
        }
        row_ppid
            .into_iter()
            .chain(facts.parent_token_pid)
            .chain(std::iter::once(facts.ppid))
            .find(|candidate| is_other_process(*candidate, pid))
    }

    /// Parent and grandparent of an exec'ing process. `lookup` reads the
    /// process table (returning a copy, so no table guard is held across the
    /// caller's insert); `live_image` asks the kernel which image a pid runs
    /// now, for a parent the table never saw.
    ///
    /// The parent is named, in order, by its own row (its image now, as the
    /// Linux and Windows sensors name it), by the row the fork arm wrote for
    /// this pid when that row names the same parent (the forker's image at
    /// fork time), and by the parent's live image. The image this process ran
    /// before the exec is never used: after an exec in place it is the
    /// process's own previous image.
    pub(crate) fn exec_lineage(
        facts: &ExecKernelFacts,
        lookup: impl Fn(u32) -> Option<KnownProcess>,
        live_image: impl Fn(u32) -> Option<String>,
    ) -> Lineage {
        let pid = facts.pid;
        let own_row = lookup(pid);
        let Some(ppid) = exec_parent_pid(facts, own_row.as_ref().map(|row| row.ppid)) else {
            return Lineage::default();
        };
        let mut lineage = Lineage {
            ppid: Some(ppid),
            ..Lineage::default()
        };
        let grandparent = |candidate: Option<u32>| {
            candidate.filter(|gp| is_other_process(*gp, pid) && *gp != ppid)
        };
        if let Some(parent) = lookup(ppid) {
            lineage.parent_name = extract_process_name(&parent.path);
            lineage.parent_path = parent.path;
            lineage.parent_args = parent.args;
            lineage.grandparent_pid = grandparent(Some(parent.ppid));
            lineage.grandparent_name = parent.parent_name;
            lineage.grandparent_path = parent.parent_path;
            lineage.grandparent_args = parent.parent_args;
        } else if let Some(row) =
            own_row.filter(|row| row.ppid == ppid && !row.parent_path.is_empty())
        {
            lineage.parent_name = row.parent_name;
            lineage.parent_path = row.parent_path;
            lineage.parent_args = row.parent_args;
            lineage.grandparent_pid = grandparent(row.grandparent_pid);
            lineage.grandparent_name = row.grandparent_name;
            lineage.grandparent_path = row.grandparent_path;
            lineage.grandparent_args = row.grandparent_args;
        } else if let Some(path) = live_image(ppid).filter(|path| !path.is_empty()) {
            lineage.parent_name = extract_process_name(&path);
            lineage.parent_path = path;
        }
        lineage
    }

    /// The programs the process `pid` acted for when it opened a credential
    /// file: the one the message holds responsible for it, and the one that
    /// started it, by its own row, else by the parent the message names. Each
    /// is named by the process table (`lookup`: since when a row has stood
    /// for its process, and the row). Left out are one without a row, launchd,
    /// which starts every application, and a responsible one whose row is
    /// younger than the reader's: the system keeps naming a process that has
    /// ended, and its pid may be another's by now.
    pub(crate) fn opener_acted_for(
        pid: u32,
        responsible: Option<u32>,
        parent_token: Option<u32>,
        lookup: impl Fn(u32) -> Option<(Instant, KnownProcess)>,
    ) -> Vec<ActedFor> {
        let program = |other: u32, reason, path: Option<String>| {
            (other > 1 && other != pid)
                .then_some(path)
                .flatten()
                .filter(|path| !path.is_empty())
                .map(|process_path| ActedFor {
                    pid: other,
                    process_path,
                    reason,
                    image_source: ImageSource::ProcessRecord,
                })
        };
        let reader = lookup(pid);
        let responsible = responsible.and_then(|other| {
            let (known_since, _) = reader.as_ref()?;
            let (_, row) = lookup(other).filter(|(since, _)| since <= known_since)?;
            program(other, ActedForReason::Responsible, Some(row.path))
        });
        let parent = match reader.filter(|(_, row)| row.ppid != 0) {
            Some((_, row)) => program(row.ppid, ActedForReason::Parent, Some(row.parent_path)),
            None => parent_token.and_then(|other| {
                let path = lookup(other).map(|(_, row)| row.path);
                program(other, ActedForReason::Parent, path)
            }),
        };
        let parent =
            parent.filter(|parent| responsible.as_ref().map(|other| other.pid) != Some(parent.pid));
        responsible.into_iter().chain(parent).collect()
    }

    /// The image the process holding the parent's pid runs now, when that
    /// process is no younger than the child (`child_start`, milliseconds): a
    /// creator that has exited may have left its pid to a later process,
    /// which created nothing. `holder_start` is asked before and after
    /// `image`, so both answers are of one process. `None` when a start
    /// could not be read: the parent is not measured.
    pub(crate) fn parent_holder_image(
        child_start: Option<u64>,
        holder_start: impl Fn() -> Option<u64>,
        image: impl Fn() -> Option<String>,
    ) -> Option<String> {
        let started = holder_start().filter(|started| Some(*started) <= child_start)?;
        image().filter(|_| holder_start() == Some(started))
    }

    /// Parent and grandparent of a forked child: the forker (the message's
    /// process, whose image the kernel reports) and the forker's own parent
    /// from its row.
    pub(crate) fn fork_lineage(
        child_pid: u32,
        forker_pid: u32,
        forker_path: &str,
        lookup: impl Fn(u32) -> Option<KnownProcess>,
    ) -> Lineage {
        if !is_other_process(forker_pid, child_pid) {
            return Lineage::default();
        }
        let mut lineage = Lineage {
            ppid: Some(forker_pid),
            parent_name: extract_process_name(forker_path),
            parent_path: forker_path.to_string(),
            ..Lineage::default()
        };
        if let Some(forker) = lookup(forker_pid) {
            lineage.parent_args = forker.args;
            lineage.grandparent_pid = Some(forker.ppid)
                .filter(|gp| is_other_process(*gp, child_pid) && *gp != forker_pid);
            lineage.grandparent_name = forker.parent_name;
            lineage.grandparent_path = forker.parent_path;
            lineage.grandparent_args = forker.parent_args;
        }
        lineage
    }
}

/// Whether a task-access event for `key` (requester pid, target pid, mode)
/// repeats one pushed less than `window_ms` ago; `now_ms` is recorded for the
/// key otherwise. `recent` is bounded: past `max_entries` the stale entries
/// go, then the whole table (a repeat then counts as new: an edge is never
/// lost, only a repeat count). The detector reads task access as edges, which
/// the first event of a window carries (`process_lineage::task_access_edges`);
/// a monitor (`sysmond`, Activity Monitor, `ps`) that reads every process's
/// task port every few seconds filled the ring with the repeats (the operator
/// Mac, 2026-11-04: ~300 events/s, the ring turning over in ~27 s against the
/// core's 60 s relay, the exec records of short-lived writers gone unread).
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
pub(crate) fn task_access_repeats(
    recent: &mut HashMap<(u32, u32, u32), u64>,
    key: (u32, u32, u32),
    now_ms: u64,
    window_ms: u64,
    max_entries: usize,
) -> bool {
    if let Some(at) = recent.get(&key) {
        if now_ms.saturating_sub(*at) < window_ms {
            return true;
        }
    }
    if recent.len() >= max_entries {
        recent.retain(|_, at| now_ms.saturating_sub(*at) < window_ms);
        if recent.len() >= max_entries {
            recent.clear();
        }
    }
    recent.insert(key, now_ms);
    false
}

/// Whether a message's global sequence number `seq` follows `previous`, the
/// number of the message the client received before it (`u64::MAX` before
/// its first message). Each message carries the previous one's number plus
/// one.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
pub(crate) fn global_sequence_follows(previous: u64, seq: u64) -> bool {
    previous == u64::MAX || seq == previous.wrapping_add(1)
}

/// What the client's thread does about its extended file events
/// (TRUNCATE, LINK, CLONE, EXCHANGEDATA), which it asks for while stores are
/// published (`store_writers::is_configured`).
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtendedStep {
    Subscribe,
    Unsubscribe,
    Keep,
}

/// The step that brings the extended subscription (`subscribed`) in line with
/// whether stores are published (`wanted`).
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
pub(crate) fn extended_subscription_step(wanted: bool, subscribed: bool) -> ExtendedStep {
    match (wanted, subscribed) {
        (true, false) => ExtendedStep::Subscribe,
        (false, true) => ExtendedStep::Unsubscribe,
        _ => ExtendedStep::Keep,
    }
}

/// The order the rundown records the running processes in: oldest first by
/// their start in milliseconds (`None`, a start not read, last), then by pid.
/// A parent precedes its children, so their agent bindings read its record;
/// ordered by the second, a parent and a child started in the same second
/// went by pid, and a pid handed out again after a wrap put the child first.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
pub(crate) fn rundown_order<T>(rows: &mut [(u32, Option<u64>, T)]) {
    rows.sort_by_key(|(pid, start_ms, _)| (start_ms.unwrap_or(u64::MAX), *pid));
}

/// How often the client's thread looks at the published stores when nothing
/// woke it.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
pub(crate) const EXTENDED_RECHECK: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(test)]
mod rundown_order_tests {
    use super::rundown_order;

    /// Oldest first by the millisecond start: a parent and a child started
    /// in the same second, the child under a smaller pid (handed out again
    /// after a wrap), the parent first; a start not read last.
    #[test]
    fn the_rundown_records_a_parent_before_its_child_within_one_second() {
        let mut rows = vec![
            (100u32, Some(1_794_000_000_700u64), "child"),
            (90_000, Some(1_794_000_000_200), "parent"),
            (5, None, "unread"),
            (7, Some(1_793_999_999_999), "older"),
        ];
        rundown_order(&mut rows);
        let order: Vec<&str> = rows.iter().map(|(_, _, name)| *name).collect();
        assert_eq!(order, vec!["older", "parent", "child", "unread"]);
    }
}

#[cfg(test)]
mod global_sequence_tests {
    use super::*;

    #[test]
    fn the_extended_events_follow_the_published_stores() {
        // Stores published and not subscribed: subscribe. Also after a
        // refusal, at the next look.
        assert_eq!(
            extended_subscription_step(true, false),
            ExtendedStep::Subscribe
        );
        // Stores withdrawn and still subscribed: unsubscribe.
        assert_eq!(
            extended_subscription_step(false, true),
            ExtendedStep::Unsubscribe
        );
        // In line already: nothing is asked of the client.
        assert_eq!(extended_subscription_step(true, true), ExtendedStep::Keep);
        assert_eq!(extended_subscription_step(false, false), ExtendedStep::Keep);
    }

    #[test]
    fn a_sequence_number_follows_the_previous_one_plus_one() {
        // The first message of a client follows nothing.
        assert!(global_sequence_follows(u64::MAX, 0));
        assert!(global_sequence_follows(u64::MAX, 4_242));
        assert!(global_sequence_follows(0, 1));
        assert!(global_sequence_follows(41, 42));
        // A skipped number, a repeated one and one that went back do not.
        assert!(!global_sequence_follows(41, 43));
        assert!(!global_sequence_follows(41, 41));
        assert!(!global_sequence_follows(41, 7));
    }
}

#[cfg(test)]
mod task_access_coalescing_tests {
    use super::*;

    #[test]
    fn a_repeat_within_the_window_is_coalesced_and_an_edge_never_lost() {
        let mut recent = HashMap::new();
        let key = (100, 200, 2);
        assert!(!task_access_repeats(&mut recent, key, 1_000, 60_000, 4));
        assert!(task_access_repeats(&mut recent, key, 1_500, 60_000, 4));
        // Another target, another mode: their own first events.
        assert!(!task_access_repeats(
            &mut recent,
            (100, 201, 2),
            1_500,
            60_000,
            4
        ));
        assert!(!task_access_repeats(
            &mut recent,
            (100, 200, 1),
            1_500,
            60_000,
            4
        ));
        // The window over: the pair is reported again.
        assert!(!task_access_repeats(&mut recent, key, 61_001, 60_000, 4));
        assert_eq!(recent.len(), 3);
        // The bound: a full table drops its stale entries, then everything if
        // none is stale; either way the new pair is recorded, never dropped.
        assert!(!task_access_repeats(
            &mut recent,
            (300, 301, 2),
            200_000,
            60_000,
            4
        ));
        assert_eq!(recent.len(), 4);
        assert!(!task_access_repeats(
            &mut recent,
            (300, 302, 2),
            200_000,
            60_000,
            4
        ));
        assert_eq!(
            recent.len(),
            2,
            "the three stale entries went, the two live ones stay"
        );
        for target in 400..420 {
            assert!(!task_access_repeats(
                &mut recent,
                (300, target, 2),
                200_000,
                60_000,
                4
            ));
            assert!(recent.len() <= 4);
        }
    }
}

/// The state of one macOS Endpoint Security client, as the coverage record
/// reads it ([`client_states`]): beside the [`es_support`] line, the reason
/// a sensor that never delivered is off, and so what fixes it.
///
/// Serialized by name ([`EsClientState::as_str`]) and read by name, so that
/// a state a newer process sends (the helper's, through the coverage
/// snapshot) reads as [`EsClientState::Unknown`] and never fails the record
/// it arrives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EsClientState {
    /// macOS older than 13: the client is never created.
    Unsupported,
    /// `es_new_client` has not returned yet. Its Full Disk Access preflight
    /// can take minutes after an install (behind Gatekeeper's assessment of
    /// a freshly installed binary): not yet is not refused.
    Pending,
    /// Subscribed: the client delivers.
    Running,
    /// Endpoint Security refused the client, for this reason. A refused
    /// `es_new_client` is retried (every 5 minutes at most), so the state
    /// follows the host when the cause is fixed.
    Refused(EsRefusal),
    /// Not known: a state a newer process sent, a client whose thread could
    /// not be started, or a client whose thread left after it ran (a panic:
    /// [`RunningMark`]). Says nothing either way.
    Unknown,
}

/// Why Endpoint Security refused a client: the `es_new_client` result
/// (`es_new_client_result_t`), or a refusal after the client was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EsRefusal {
    /// `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`: TCC refused the process, which
    /// has no Full Disk Access.
    NotPermitted,
    /// `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`: the binary is not signed with
    /// the `com.apple.developer.endpoint-security.client` entitlement.
    NotEntitled,
    /// `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`: the process does not run as
    /// root.
    NotPrivileged,
    /// `ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS`: the system's limit of
    /// Endpoint Security clients is reached.
    TooManyClients,
    /// `ES_NEW_CLIENT_RESULT_ERR_INTERNAL`: an error inside Endpoint Security.
    Internal,
    /// Another `es_new_client` result: `ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT`,
    /// or a code this build does not know.
    Other,
    /// The client was created, but Endpoint Security refused its
    /// configuration: the event subscription, or for the credential-open
    /// client the inversion of its path muting or every path it selects
    /// (`es_mute_path` failed for each). The client is deleted and a new
    /// one asked for, with the refusals' backoff ([`retry_until_configured`]).
    Configuration,
}

impl EsRefusal {
    /// Whether the refusal is the product's own fault, logged as an error.
    /// A configuration is refused after `es_new_client` succeeded, so TCC,
    /// root and the entitlement passed: macOS refused what the product asked
    /// of it (an event it subscribes to, a path it selects), and every helper
    /// on that macOS fails the same way. A refusal of `es_new_client` is a
    /// condition of the host, a warning.
    #[cfg_attr(
        not(all(target_os = "macos", feature = "endpointsecurity")),
        allow(dead_code)
    )]
    fn is_product_fault(self) -> bool {
        matches!(self, EsRefusal::Configuration)
    }
}

/// The level a client thread logs a refusal at (`log_refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
enum RefusalLevel {
    /// A product fault, the first time ([`EsRefusal::is_product_fault`]):
    /// one Sentry event, with a constant text.
    Error,
    /// A condition of the host, the first time: the user's own log only.
    Warn,
    /// A refusal that is not news ([`RefusalLog`]).
    Debug,
}

/// How a refusal is logged: only news is logged above `debug!`, a product
/// fault as an `error!`, a refusal of `es_new_client` as a `warn!`.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
fn refusal_level(reason: EsRefusal, news: bool) -> RefusalLevel {
    if !news {
        RefusalLevel::Debug
    } else if reason.is_product_fault() {
        RefusalLevel::Error
    } else {
        RefusalLevel::Warn
    }
}

const ES_CLIENT_STATE_NAMES: &[(EsClientState, &str)] = &[
    (EsClientState::Unsupported, "unsupported"),
    (EsClientState::Pending, "pending"),
    (EsClientState::Running, "running"),
    (
        EsClientState::Refused(EsRefusal::NotPermitted),
        "refused_not_permitted",
    ),
    (
        EsClientState::Refused(EsRefusal::NotEntitled),
        "refused_not_entitled",
    ),
    (
        EsClientState::Refused(EsRefusal::NotPrivileged),
        "refused_not_privileged",
    ),
    (
        EsClientState::Refused(EsRefusal::TooManyClients),
        "refused_too_many_clients",
    ),
    (
        EsClientState::Refused(EsRefusal::Internal),
        "refused_internal",
    ),
    (EsClientState::Refused(EsRefusal::Other), "refused_other"),
    (
        EsClientState::Refused(EsRefusal::Configuration),
        "refused_configuration",
    ),
    (EsClientState::Unknown, "unknown"),
];

impl EsClientState {
    /// Stable name, for the coverage snapshot and logs.
    pub fn as_str(self) -> &'static str {
        ES_CLIENT_STATE_NAMES
            .iter()
            .find(|(state, _)| *state == self)
            .map_or("unknown", |(_, name)| name)
    }

    /// The state a name stands for; [`EsClientState::Unknown`] for a name
    /// this build does not know.
    pub fn from_name(name: &str) -> Self {
        ES_CLIENT_STATE_NAMES
            .iter()
            .find(|(_, known)| *known == name)
            .map_or(EsClientState::Unknown, |(state, _)| *state)
    }

    /// The code the client threads store (`0`: no client asked for yet).
    #[cfg_attr(
        not(all(target_os = "macos", feature = "endpointsecurity")),
        allow(dead_code)
    )]
    fn code(self) -> u8 {
        ES_CLIENT_STATE_NAMES
            .iter()
            .position(|(state, _)| *state == self)
            .map_or(u8::MAX, |index| index as u8 + 1)
    }

    /// The state a stored code stands for; `None` before a client was asked
    /// for.
    #[cfg_attr(
        not(all(target_os = "macos", feature = "endpointsecurity")),
        allow(dead_code)
    )]
    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => None,
            code => Some(
                ES_CLIENT_STATE_NAMES
                    .get(usize::from(code) - 1)
                    .map_or(EsClientState::Unknown, |(state, _)| *state),
            ),
        }
    }
}

impl serde::Serialize for EsClientState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for EsClientState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(EsClientState::from_name(&name))
    }
}

/// The two Endpoint Security clients of this process, which feed different
/// sensors and are refused or admitted separately.
///
/// Only a state's NAME is tolerant: a name this build does not know reads as
/// [`EsClientState::Unknown`]. A state sent as anything but a string, or a
/// missing client field, fails the whole snapshot it arrives in, on purpose:
/// that is not this type's shape, so the sender is broken, and a snapshot
/// that names no client's state is read as unmeasured, never as quiet. Both
/// fields stay for good; a new client of the process is a new field, which an
/// older reader ignores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EsClientStates {
    /// The main client: the process events (fork, exec, exit, the start
    /// rundown), task-port access, and the file events the file monitor's
    /// writer attribution reads.
    pub process_file: EsClientState,
    /// The cold credential-file open client (`crate::credential_opens`).
    pub credential_open: EsClientState,
}

/// The state of this process's Endpoint Security clients, read from two
/// atomics: cheap enough for any cadence. `None` where no client exists:
/// another platform, a build without `endpointsecurity`, or before anything
/// asked for the clients (the capture or the file monitor starts them).
pub fn client_states() -> Option<EsClientStates> {
    if let Some(states) = TEST_CLIENT_STATES.with(std::cell::Cell::get) {
        return Some(states);
    }

    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::client_states()
    }

    #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
    {
        None
    }
}

// A test's own client states, read before the clients' (`client_states_for_tests`):
// a consumer's test reads a state through its own collection path. Per thread,
// as the process table's, so parallel tests never see each other's; compiled
// in every build and on every platform, like the other test hooks.
thread_local! {
    static TEST_CLIENT_STATES: std::cell::Cell<Option<EsClientStates>> =
        const { std::cell::Cell::new(None) };
}

/// Test hook: until the guard drops, [`client_states`] on this thread reads
/// `states`, on every platform, instead of the clients' own.
pub fn client_states_for_tests(states: EsClientStates) -> ClientStatesGuard {
    TEST_CLIENT_STATES.with(|cell| cell.set(Some(states)));
    ClientStatesGuard(std::marker::PhantomData)
}

/// Ends this thread's client states (`client_states_for_tests`):
///
/// ```
/// use flodbadd::l7_es::{client_states, client_states_for_tests, EsClientState, EsClientStates};
/// let states = EsClientStates {
///     process_file: EsClientState::Pending,
///     credential_open: EsClientState::Pending,
/// };
/// let guard = client_states_for_tests(states);
/// assert_eq!(client_states(), Some(states));
/// drop(guard);
/// assert_ne!(client_states(), Some(states));
/// ```
///
/// Not `Send`: dropped on another thread, it would clear that thread's
/// states and leave the setter's.
///
/// ```compile_fail
/// use flodbadd::l7_es::{client_states_for_tests, EsClientState, EsClientStates};
/// let states = EsClientStates {
///     process_file: EsClientState::Pending,
///     credential_open: EsClientState::Pending,
/// };
/// let guard = client_states_for_tests(states);
/// std::thread::spawn(move || drop(guard));
/// ```
pub struct ClientStatesGuard(std::marker::PhantomData<*const ()>);

impl Drop for ClientStatesGuard {
    fn drop(&mut self) {
        TEST_CLIENT_STATES.with(|cell| cell.set(None));
    }
}

/// Whether a client's refusal is news for the log. A refused client is
/// retried every 5 minutes at most: the first refusal and each change of
/// reason are news, a repeat is not, and a client that was created and
/// configured forgets the reason, so a refusal after it is news again.
#[derive(Debug, Default)]
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
struct RefusalLog {
    last: Option<EsRefusal>,
}

#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
impl RefusalLog {
    /// Records the outcome; `true` when it is a refusal to log (at warn, or
    /// at error for a product fault: [`EsRefusal::is_product_fault`]).
    fn is_news(&mut self, outcome: Result<(), EsRefusal>) -> bool {
        match outcome {
            Ok(()) => {
                self.last = None;
                false
            }
            Err(refusal) => self.last.replace(refusal) != Some(refusal),
        }
    }
}

/// One refused attempt at a client: the reason, the constant line that names
/// it in the log, and the error's own words (logged beside the line, never
/// in an `error!`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
struct Refusal {
    reason: EsRefusal,
    cause: &'static str,
    error: String,
}

/// The first wait after a refusal, and the longest: the wait doubles from
/// the one to the other.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
const RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// The retry loop of a client thread, apart from Endpoint Security so that a
/// test drives it. `create` asks for a client (`es_new_client`), `configure`
/// subscribes it and selects its paths. A refusal of either is retried
/// after `pause`, the wait doubling from [`RETRY_FIRST`] to [`RETRY_MAX`]; a
/// client whose configuration was refused is dropped first (which deletes
/// it, `es_delete_client`), and the next attempt asks for a new one. `store`
/// takes each refusal's state, `report` each refusal with whether it is news
/// ([`RefusalLog`]) and the wait before the next attempt. Returns the
/// configured client.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
fn retry_until_configured<C>(
    mut create: impl FnMut() -> Result<C, Refusal>,
    mut configure: impl FnMut(&mut C) -> Result<(), Refusal>,
    mut store: impl FnMut(EsClientState),
    mut report: impl FnMut(&Refusal, bool, std::time::Duration),
    mut pause: impl FnMut(std::time::Duration),
) -> C {
    let mut wait = RETRY_FIRST;
    let mut logged = RefusalLog::default();
    loop {
        let refusal = match create() {
            Err(refusal) => refusal,
            Ok(mut client) => match configure(&mut client) {
                Ok(()) => {
                    logged.is_news(Ok(()));
                    return client;
                }
                Err(refusal) => {
                    drop(client);
                    refusal
                }
            },
        };
        store(EsClientState::Refused(refusal.reason));
        let news = logged.is_news(Err(refusal.reason));
        report(&refusal, news, wait);
        pause(wait);
        wait = (wait * 2).min(RETRY_MAX);
    }
}

/// What the credential-open client's configuration asks of Endpoint
/// Security (`es_invert_muting`, `es_mute_path`, `es_subscribe`), apart from
/// it so that a test drives [`credential_open_configure`] with a fake
/// client. An error is the call's own words.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
trait CredentialOpenSelection {
    /// Inverts target-path muting: only the muted paths are delivered.
    fn invert_path_muting(&mut self) -> Result<(), String>;
    /// Selects the opens under `prefix` (a target-path prefix mute).
    fn select_prefix(&mut self, prefix: &str) -> Result<(), String>;
    /// Subscribes to `NOTIFY_OPEN`.
    fn subscribe_opens(&mut self) -> Result<(), String>;
}

/// The credential-open client's `configure` for [`retry_until_configured`].
/// The paths are read again at every attempt (`prefixes`): a client that
/// waits days for Full Disk Access is configured with the homes and the
/// cold catalog of the attempt that succeeds, not of the thread's start. An
/// attempt that reads no path keeps the last list (`last`, first the list
/// the thread started with; the thread does not ask for a client without
/// one). `selected` takes the number of paths the last attempt selected.
/// With no path selected the inverted client would deliver nothing, so that
/// attempt is a refused configuration, never a subscription.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
fn credential_open_configure<'a, C: CredentialOpenSelection>(
    mut prefixes: impl FnMut() -> Vec<String> + 'a,
    mut last: Vec<String>,
    selected: &'a mut usize,
) -> impl FnMut(&mut C) -> Result<(), Refusal> + 'a {
    let refused = |cause: &'static str, error: String| Refusal {
        reason: EsRefusal::Configuration,
        cause,
        error,
    };
    move |client: &mut C| {
        let read = prefixes();
        if !read.is_empty() {
            last = read;
        }
        client.invert_path_muting().map_err(|error| {
            refused("ES credential-open client: muting inversion refused", error)
        })?;
        *selected = 0;
        for prefix in &last {
            match client.select_prefix(prefix) {
                Ok(()) => *selected += 1,
                Err(error) => {
                    tracing::debug!("ES credential-open: mute_path {} failed: {}", prefix, error)
                }
            }
        }
        if *selected == 0 {
            return Err(refused(
                "ES credential-open client: no credential path could be selected",
                format!("{} path(s) refused", last.len()),
            ));
        }
        client.subscribe_opens().map_err(|error| {
            refused(
                "ES credential-open subscribe refused: credential opens stay unrecorded until a retry succeeds",
                error,
            )
        })
    }
}

/// A client thread's `running` state: stored when the client subscribed,
/// and turned [`EsClientState::Unknown`] when the thread leaves it, by a
/// return or a panic. A client thread that ran parks for good, so only a
/// panic gets there; the record then reads the sensor by its counts again
/// instead of naming a dead client running. Only `running` is turned: a
/// state another write stored meanwhile stays.
#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
struct RunningMark(&'static std::sync::atomic::AtomicU8);

#[cfg_attr(
    not(all(target_os = "macos", feature = "endpointsecurity")),
    allow(dead_code)
)]
impl RunningMark {
    fn set(client: &'static std::sync::atomic::AtomicU8) -> Self {
        client.store(
            EsClientState::Running.code(),
            std::sync::atomic::Ordering::Release,
        );
        RunningMark(client)
    }
}

impl Drop for RunningMark {
    fn drop(&mut self) {
        let _ = self.0.compare_exchange(
            EsClientState::Running.code(),
            EsClientState::Unknown.code(),
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }
}

#[cfg(test)]
mod client_state_tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};

    #[test]
    fn a_refusal_is_logged_once_per_reason() {
        let mut log = RefusalLog::default();
        assert!(
            log.is_news(Err(EsRefusal::NotPermitted)),
            "the first refusal"
        );
        assert!(
            !log.is_news(Err(EsRefusal::NotPermitted)),
            "the same reason again"
        );
        assert!(log.is_news(Err(EsRefusal::TooManyClients)), "a new reason");
        assert!(
            log.is_news(Err(EsRefusal::NotPermitted)),
            "the earlier reason again, after another"
        );
        assert!(!log.is_news(Ok(())), "a created client logs no refusal");
        assert!(
            log.is_news(Err(EsRefusal::NotPermitted)),
            "a refusal after a created client"
        );
    }

    /// A refused client is asked for again after the wait; a client whose
    /// configuration was refused is dropped (deleted) before the next one is
    /// asked for. Each refusal's state is stored and reported once per
    /// reason, the wait doubling to its cap.
    #[test]
    fn a_refused_configuration_deletes_the_client_and_asks_for_a_new_one() {
        use std::cell::RefCell;
        struct Fake<'a> {
            id: u32,
            log: &'a RefCell<Vec<String>>,
        }
        impl Drop for Fake<'_> {
            fn drop(&mut self) {
                self.log.borrow_mut().push(format!("drop {}", self.id));
            }
        }
        let refusal = |reason| Refusal {
            reason,
            cause: "test",
            error: String::new(),
        };
        let log = RefCell::new(Vec::<String>::new());
        let mut creates = [
            Err(EsRefusal::NotPermitted),
            Err(EsRefusal::NotPermitted),
            Ok(1),
            Ok(2),
        ]
        .into_iter();
        let mut configures = [false, true].into_iter();
        let mut states = Vec::new();
        let mut reports = Vec::new();
        let client = retry_until_configured(
            || match creates.next().unwrap() {
                Ok(id) => {
                    log.borrow_mut().push(format!("create {id}"));
                    Ok(Fake { id, log: &log })
                }
                Err(reason) => {
                    log.borrow_mut().push("refused".to_string());
                    Err(refusal(reason))
                }
            },
            |client: &mut Fake<'_>| {
                log.borrow_mut().push(format!("configure {}", client.id));
                if configures.next().unwrap() {
                    Ok(())
                } else {
                    Err(refusal(EsRefusal::Configuration))
                }
            },
            |state| states.push(state),
            |refused, news, wait| reports.push((refused.reason, news, wait.as_secs())),
            |wait| log.borrow_mut().push(format!("pause {}", wait.as_secs())),
        );
        assert_eq!(client.id, 2);
        assert_eq!(
            states,
            [
                EsClientState::Refused(EsRefusal::NotPermitted),
                EsClientState::Refused(EsRefusal::NotPermitted),
                EsClientState::Refused(EsRefusal::Configuration),
            ]
        );
        assert_eq!(
            reports,
            [
                (EsRefusal::NotPermitted, true, 10),
                (EsRefusal::NotPermitted, false, 20),
                (EsRefusal::Configuration, true, 40),
            ]
        );
        assert_eq!(
            *log.borrow(),
            [
                "refused",
                "pause 10",
                "refused",
                "pause 20",
                "create 1",
                "configure 1",
                "drop 1",
                "pause 40",
                "create 2",
                "configure 2",
            ]
        );
    }

    #[test]
    fn the_wait_between_attempts_doubles_to_five_minutes() {
        let mut left = 7;
        let mut waits = Vec::new();
        retry_until_configured(
            || {
                if left == 0 {
                    return Ok(());
                }
                left -= 1;
                Err(Refusal {
                    reason: EsRefusal::Configuration,
                    cause: "test",
                    error: String::new(),
                })
            },
            |_: &mut ()| Ok(()),
            |_| {},
            |_, _, _| {},
            |wait| waits.push(wait.as_secs()),
        );
        assert_eq!(waits, [10, 20, 40, 80, 160, 300, 300]);
    }

    /// The credential-open client reads its paths at each attempt: a home
    /// created while it waited for Full Disk Access, or a published catalog,
    /// is selected by the attempt that succeeds. An attempt that reads no
    /// path keeps the last list; a client that could select none is refused
    /// and never subscribed.
    #[test]
    fn each_configuration_attempt_reads_the_credential_paths_again() {
        use std::cell::RefCell;
        struct Fake<'a> {
            id: u32,
            log: &'a RefCell<Vec<String>>,
            selects: bool,
            subscribes: bool,
        }
        impl CredentialOpenSelection for Fake<'_> {
            fn invert_path_muting(&mut self) -> Result<(), String> {
                self.log.borrow_mut().push(format!("invert {}", self.id));
                Ok(())
            }
            fn select_prefix(&mut self, prefix: &str) -> Result<(), String> {
                self.log
                    .borrow_mut()
                    .push(format!("select {} {prefix}", self.id));
                if self.selects {
                    Ok(())
                } else {
                    Err("refused".to_string())
                }
            }
            fn subscribe_opens(&mut self) -> Result<(), String> {
                self.log.borrow_mut().push(format!("subscribe {}", self.id));
                if self.subscribes {
                    Ok(())
                } else {
                    Err("refused".to_string())
                }
            }
        }
        let a = "/Users/a/.ssh/".to_string();
        let b = "/Users/b/.ssh/".to_string();
        let log = RefCell::new(Vec::<String>::new());
        let mut reads = [vec![a.clone()], vec![], vec![a.clone(), b.clone()]].into_iter();
        let mut ids = 0;
        let mut selected = 0;
        let mut states = Vec::new();
        let client = retry_until_configured(
            || {
                ids += 1;
                Ok(Fake {
                    id: ids,
                    log: &log,
                    selects: true,
                    subscribes: ids == 3,
                })
            },
            credential_open_configure(|| reads.next().unwrap(), vec![a.clone()], &mut selected),
            |state| states.push(state),
            |_, _, _| {},
            |_| {},
        );
        assert_eq!(client.id, 3);
        assert_eq!(selected, 2);
        assert_eq!(
            states,
            [EsClientState::Refused(EsRefusal::Configuration); 2]
        );
        assert_eq!(
            *log.borrow(),
            [
                "invert 1",
                "select 1 /Users/a/.ssh/",
                "subscribe 1",
                "invert 2",
                "select 2 /Users/a/.ssh/",
                "subscribe 2",
                "invert 3",
                "select 3 /Users/a/.ssh/",
                "select 3 /Users/b/.ssh/",
                "subscribe 3",
            ]
        );

        log.borrow_mut().clear();
        let mut none = 0;
        let mut refusing = Fake {
            id: 4,
            log: &log,
            selects: false,
            subscribes: true,
        };
        let refusal = credential_open_configure(|| vec![a.clone()], vec![a.clone()], &mut none)(
            &mut refusing,
        )
        .unwrap_err();
        assert_eq!(refusal.reason, EsRefusal::Configuration);
        assert_eq!(
            refusal.cause,
            "ES credential-open client: no credential path could be selected"
        );
        assert_eq!(*log.borrow(), ["invert 4", "select 4 /Users/a/.ssh/"]);
        assert_eq!(none, 0);
    }

    /// Only a refused configuration is the product's fault (an error); a
    /// refused `es_new_client` is a condition of the host (a warning). A
    /// repeat of either is not news (debug).
    #[test]
    fn only_a_refused_configuration_is_a_product_fault() {
        for refusal in [
            EsRefusal::NotPermitted,
            EsRefusal::NotEntitled,
            EsRefusal::NotPrivileged,
            EsRefusal::TooManyClients,
            EsRefusal::Internal,
            EsRefusal::Other,
        ] {
            assert!(!refusal.is_product_fault(), "{refusal:?}");
            assert_eq!(refusal_level(refusal, true), RefusalLevel::Warn);
            assert_eq!(refusal_level(refusal, false), RefusalLevel::Debug);
        }
        assert!(EsRefusal::Configuration.is_product_fault());
        assert_eq!(
            refusal_level(EsRefusal::Configuration, true),
            RefusalLevel::Error
        );
        assert_eq!(
            refusal_level(EsRefusal::Configuration, false),
            RefusalLevel::Debug
        );
    }

    #[test]
    fn a_client_thread_that_leaves_after_it_ran_is_no_longer_running() {
        static CLIENT: AtomicU8 = AtomicU8::new(0);
        let read = || EsClientState::from_code(CLIENT.load(Ordering::Acquire));

        let mark = RunningMark::set(&CLIENT);
        assert_eq!(read(), Some(EsClientState::Running));
        drop(mark);
        assert_eq!(read(), Some(EsClientState::Unknown), "a return");

        let unwound = std::panic::catch_unwind(|| {
            let _mark = RunningMark::set(&CLIENT);
            assert_eq!(read(), Some(EsClientState::Running));
            panic!("the client thread panics");
        });
        assert!(unwound.is_err());
        assert_eq!(read(), Some(EsClientState::Unknown), "a panic");

        // A state another write stored meanwhile stays.
        let mark = RunningMark::set(&CLIENT);
        CLIENT.store(
            EsClientState::Refused(EsRefusal::Internal).code(),
            Ordering::Release,
        );
        drop(mark);
        assert_eq!(read(), Some(EsClientState::Refused(EsRefusal::Internal)));
    }

    #[test]
    fn a_test_reads_the_states_it_set_on_its_own_thread() {
        // A pair no process holds: an unsupported macOS stops both clients.
        let states = EsClientStates {
            process_file: EsClientState::Running,
            credential_open: EsClientState::Unsupported,
        };
        let guard = client_states_for_tests(states);
        assert_eq!(client_states(), Some(states));
        std::thread::spawn(move || assert_ne!(client_states(), Some(states)))
            .join()
            .unwrap();
        drop(guard);
        assert_ne!(client_states(), Some(states));
    }

    /// Only a state's name is tolerant: another JSON type or a missing
    /// client fails the snapshot.
    #[test]
    fn a_state_that_is_no_name_or_a_missing_client_fails_the_states() {
        assert!(serde_json::from_value::<EsClientStates>(serde_json::json!({
            "process_file": 3,
            "credential_open": "running",
        }))
        .is_err());
        assert!(serde_json::from_value::<EsClientStates>(serde_json::json!({
            "process_file": "running",
        }))
        .is_err());
    }

    #[test]
    fn every_state_has_a_distinct_name_and_code_that_read_back() {
        let mut names = std::collections::HashSet::new();
        for (state, name) in ES_CLIENT_STATE_NAMES {
            assert!(names.insert(*name), "duplicate name {name}");
            assert_eq!(state.as_str(), *name);
            assert_eq!(EsClientState::from_name(name), *state);
            assert_ne!(state.code(), 0, "0 is no client asked for");
            assert_eq!(EsClientState::from_code(state.code()), Some(*state));
        }
        assert_eq!(EsClientState::from_code(0), None);
    }

    /// A state a newer process sends reads as unknown, and never fails the
    /// snapshot it arrives in.
    #[test]
    fn a_state_from_a_newer_process_reads_as_unknown() {
        let states: EsClientStates = serde_json::from_value(serde_json::json!({
            "process_file": "refused_not_permitted",
            "credential_open": "refused_by_a_later_reason",
        }))
        .unwrap();
        assert_eq!(
            states.process_file,
            EsClientState::Refused(EsRefusal::NotPermitted)
        );
        assert_eq!(states.credential_open, EsClientState::Unknown);
        assert_eq!(
            serde_json::to_value(states).unwrap(),
            serde_json::json!({
                "process_file": "refused_not_permitted",
                "credential_open": "unknown",
            })
        );
    }

    /// Each `es_new_client` result code names its refusal, through the
    /// crate's own reading of the code (`es_new_client_result_t::ok`).
    #[test]
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    fn each_new_client_result_names_its_refusal() {
        use endpoint_sec::sys::es_new_client_result_t as Code;
        for (code, refusal) in [
            (
                Code::ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED,
                EsRefusal::NotPermitted,
            ),
            (
                Code::ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED,
                EsRefusal::NotEntitled,
            ),
            (
                Code::ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED,
                EsRefusal::NotPrivileged,
            ),
            (
                Code::ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS,
                EsRefusal::TooManyClients,
            ),
            (Code::ES_NEW_CLIENT_RESULT_ERR_INTERNAL, EsRefusal::Internal),
            (
                Code::ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT,
                EsRefusal::Other,
            ),
            (Code(99), EsRefusal::Other),
        ] {
            let error = code.ok().expect_err("a refusal code");
            assert_eq!(super::macos::refusal_of(error), refusal, "{code:?}");
        }
    }
}

#[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
mod macos {
    use super::es_lineage::{self, extract_process_name, ExecKernelFacts, KnownProcess};
    use super::*;
    use dashmap::DashMap;
    use endpoint_sec::version;
    use endpoint_sec::{Client, Event};
    use once_cell::sync::{Lazy, OnceCell};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::panic::AssertUnwindSafe;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
    use std::sync::Arc;
    use std::time::Instant;
    use tracing::{debug, error, warn};
    use undeadlock::{CustomMutex, CustomMutexExt};

    use crate::process_events as proc_events;

    /// The clients' states ([`super::client_states`]), as
    /// [`EsClientState::code`]s: `0` until `FlodbaddL7Es::init` asks for the
    /// clients.
    static PROCESS_FILE_CLIENT: AtomicU8 = AtomicU8::new(0);
    static CREDENTIAL_OPEN_CLIENT: AtomicU8 = AtomicU8::new(0);

    fn set_state(client: &AtomicU8, state: EsClientState) {
        client.store(state.code(), Ordering::Release);
    }

    pub(super) fn client_states() -> Option<EsClientStates> {
        let process_file = EsClientState::from_code(PROCESS_FILE_CLIENT.load(Ordering::Acquire))?;
        let credential_open =
            EsClientState::from_code(CREDENTIAL_OPEN_CLIENT.load(Ordering::Acquire))
                .unwrap_or(EsClientState::Unknown);
        Some(EsClientStates {
            process_file,
            credential_open,
        })
    }

    /// The refusal an `es_new_client` result stands for.
    pub(super) fn refusal_of(error: endpoint_sec::sys::NewClientError) -> EsRefusal {
        use endpoint_sec::sys::NewClientError;
        match error {
            NewClientError::NotPermitted => EsRefusal::NotPermitted,
            NewClientError::NotEntitled => EsRefusal::NotEntitled,
            NewClientError::NotPrivileged => EsRefusal::NotPrivileged,
            NewClientError::TooManyClients => EsRefusal::TooManyClients,
            NewClientError::Internal => EsRefusal::Internal,
            NewClientError::InvalidArgument
            | NewClientError::Unknown(_)
            | NewClientError::ApiUnavailable => EsRefusal::Other,
        }
    }

    /// Logs a refusal the retry loop reports: news once per reason, a
    /// product fault (a refused configuration) at `error!` with its constant
    /// line and the error at debug, a condition of the host (a refused
    /// `es_new_client`) at `warn!` (the Error Reports rule).
    fn log_refusal(refusal: &Refusal, news: bool, wait: std::time::Duration) {
        match refusal_level(refusal.reason, news) {
            RefusalLevel::Debug => debug!(
                "{} again ({}); retrying in {}s",
                refusal.cause,
                refusal.error,
                wait.as_secs()
            ),
            RefusalLevel::Error => {
                error!("{}", refusal.cause);
                debug!("{}: {}", refusal.cause, refusal.error);
            }
            RefusalLevel::Warn => warn!(
                "{}: {}; retrying every {}s up to 5 min",
                refusal.cause,
                refusal.error,
                wait.as_secs()
            ),
        }
    }

    impl CredentialOpenSelection for Client<'_> {
        fn invert_path_muting(&mut self) -> Result<(), String> {
            use endpoint_sec::sys::es_mute_inversion_type_t;
            self.invert_muting(es_mute_inversion_type_t::ES_MUTE_INVERSION_TYPE_TARGET_PATH)
                .map_err(|e| format!("{:?}", e))
        }

        fn select_prefix(&mut self, prefix: &str) -> Result<(), String> {
            use endpoint_sec::sys::es_mute_path_type_t;
            self.mute_path(
                OsStr::new(prefix),
                es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX,
            )
            .map_err(|e| format!("{:?}", e))
        }

        fn subscribe_opens(&mut self) -> Result<(), String> {
            use endpoint_sec::sys::es_event_type_t;
            self.subscribe(&[es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPEN])
                .map_err(|e| format!("{:?}", e))
        }
    }

    /// One `TaskAccess` event per (requester, target, mode) per window
    /// (`task_access_repeats`): the repeats a process monitor produces every
    /// few seconds filled the ring. Sixty seconds keeps an edge's recency
    /// within the detector's windows.
    const TASK_ACCESS_COALESCE_MS: u64 = 60_000;
    const TASK_ACCESS_RECENT_MAX: usize = 4_096;
    static TASK_ACCESS_RECENT: Lazy<CustomMutex<HashMap<(u32, u32, u32), u64>>> =
        Lazy::new(|| CustomMutex::new(HashMap::new()));
    /// Repeats not pushed since start (status line).
    static TASK_ACCESS_COALESCED: AtomicU64 = AtomicU64::new(0);

    /// A signing identity a message names, trimmed; none when it is empty or
    /// when the process's code signing `flags` say the kernel does not hold
    /// the signature valid, as in the rundown of the running processes.
    fn optional_identity(flags: u32, value: std::borrow::Cow<'_, str>) -> Option<String> {
        let value = value.trim();
        (!value.is_empty() && crate::l7_macos::signature_vouches(flags)).then(|| value.to_string())
    }

    /// Task-port access, observed: `responsible` asked for `target`'s
    /// task port. Shared by the control-port (`GET_TASK`) and read-port
    /// (`GET_TASK_READ`) notifications: both hand out cross-process memory
    /// access, and `task_read_for_pid` is the primitive a modern reader
    /// uses, so watching only the control port misses it.
    /// `mode`: 2 for the control port (`GET_TASK`), 1 for the read-only
    /// port (`GET_TASK_READ`) -- the PTRACE_MODE vocabulary shared with the
    /// Linux kprobe (`ProcessEvent::task_access_mode`).
    fn push_task_access(
        responsible: &endpoint_sec::Process<'_>,
        responsible_pid: u32,
        target: &endpoint_sec::Process<'_>,
        mode: u32,
    ) {
        let target_pid = target.audit_token().pid() as u32;
        let now_ms = proc_events::now_ms();
        // A contended table (the handler never waits) pushes the event: a
        // repeat in the ring costs an entry, a lost first event an edge.
        let repeat = TASK_ACCESS_RECENT
            .try_with(|recent| {
                super::task_access_repeats(
                    recent,
                    (responsible_pid, target_pid, mode),
                    now_ms,
                    TASK_ACCESS_COALESCE_MS,
                    TASK_ACCESS_RECENT_MAX,
                )
            })
            .unwrap_or(false);
        if repeat {
            TASK_ACCESS_COALESCED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let requestor_path = responsible
            .executable()
            .path()
            .to_string_lossy()
            .to_string();
        let target_path = target.executable().path().to_string_lossy().to_string();
        proc_events::push(proc_events::ProcessEvent {
            timestamp_ms: now_ms,
            kind: proc_events::ProcessEventKind::TaskAccess,
            pid: responsible_pid,
            ppid: None,
            uid: Some(responsible.audit_token().euid()),
            process_name: extract_process_name(&requestor_path),
            process_path: requestor_path,
            parent_process_path: None,
            argv_sha256: None,
            argv_len: None,
            signing_id: optional_identity(
                responsible.codesigning_flags(),
                responsible.signing_id().to_string_lossy(),
            ),
            team_id: optional_identity(
                responsible.codesigning_flags(),
                responsible.team_id().to_string_lossy(),
            ),
            is_platform_binary: Some(responsible.is_platform_binary()),
            platform_path_marked: false,
            target_pid: Some(target_pid),
            target_process_path: Some(target_path),
            task_access_mode: Some(mode),
            task_access_mask: None,
            net_dst: None,
            process_start_ms: None,
            creator_verified: None,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            // The message names the requester's image as it was at the
            // access, not as it is when the event is read.
            image_verified: Some(true),
        });
    }

    const FILE_ATTR_MAX_ENTRIES: usize = 50_000;
    const FILE_ATTR_TTL_SECS: u64 = 30;
    const FILE_ATTR_PRUNE_INTERVAL: u64 = 1_000;

    /// The global sequence number of the last message the main client's
    /// handler received (`u64::MAX`: none yet). Each message carries the
    /// previous one's number plus one; another value means the kernel
    /// dropped messages for this client in between.
    static LAST_GLOBAL_SEQ: AtomicU64 = AtomicU64::new(u64::MAX);
    /// Times the sequence skipped.
    static GLOBAL_SEQ_GAPS: AtomicU64 = AtomicU64::new(0);
    /// Whether the main client also delivers TRUNCATE / LINK / CLONE /
    /// EXCHANGEDATA (subscribed after the first set, on their own).
    static EXTENDED_FILE_EVENTS: AtomicBool = AtomicBool::new(false);

    /// How far behind a message's time the client is taken to have
    /// delivered every earlier event.
    const ES_DELIVERY_SLACK_MS: u64 = 250;

    /// Whether the file the message names is a directory: the file type
    /// bits of its mode (POSIX `S_IFMT`, `S_IFDIR`).
    fn is_directory(file: &endpoint_sec::File<'_>) -> bool {
        u32::from(file.stat().st_mode) & 0o170_000 == 0o040_000
    }

    /// The moment the kernel generated a message, in epoch milliseconds.
    fn message_time_ms(msg: &endpoint_sec::Message) -> u64 {
        msg.time()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_else(|_| crate::store_writers::now_ms())
    }

    /// Feed the store-writer record (`crate::store_writers`) with one file
    /// operation of the message's process: its pid, the start the kernel
    /// gives for it, its image, and the time of the message.
    #[allow(clippy::too_many_arguments)]
    fn store_record(
        ops: u32,
        path: &str,
        responsible: &endpoint_sec::Process<'_>,
        pid: u32,
        at_ms: u64,
        size: Option<u64>,
        identity: Option<crate::store_writers::FileId>,
    ) {
        if !crate::store_writers::is_configured() {
            return;
        }
        let exe = responsible.executable().path().to_string_lossy();
        // The start the message reports, through the conversion every
        // reader of a process start shares.
        let started_at_ms = responsible
            .start_time()
            .and_then(crate::process_events::system_time_ms);
        crate::store_writers::record(&crate::store_writers::Operation {
            path,
            ops,
            pid,
            started_at_ms,
            process_path: &exe,
            at_ms,
            size,
            identity,
        });
    }

    /// The identity of an event's file.
    fn file_id(file: &endpoint_sec::File<'_>) -> crate::store_writers::FileId {
        let stat = file.stat();
        crate::store_writers::FileId {
            device: stat.st_dev as u64,
            inode: stat.st_ino,
        }
    }

    /// `<directory>/<name>`, as the CREATE and RENAME arms join a new path.
    fn join_new_path(directory: &OsStr, name: &OsStr) -> String {
        format!(
            "{}/{}",
            directory.to_string_lossy().trim_end_matches('/'),
            name.to_string_lossy()
        )
    }

    #[derive(Clone, Debug)]
    pub struct FimEsAttribution {
        pub pid: u32,
        pub process_name: String,
        pub process_path: String,
        pub recorded_at: Instant,
    }

    #[derive(Clone, Debug)]
    pub struct EsProcessInfo {
        pub pid: u32,
        /// The parent pid; 0 when no parent is known (never `pid` itself).
        pub ppid: u32,
        pub uid: u32,
        pub process_name: String,
        pub process_path: String,
        pub cwd: Option<String>,
        pub args: Vec<String>,
        pub username: String,
        pub start_time: u64,
        pub code_signing_flags: u32,
        pub is_platform_binary: bool,
        /// Kernel-vouched signing identity from the exec message (makes
        /// publisher attestation unforgeable and free on macOS). Empty when
        /// ES did not deliver one (fork-created entries before their exec).
        pub signing_id: String,
        pub team_id: String,
        pub parent_process_name: String,
        pub parent_process_path: String,
        pub parent_args: Vec<String>,
        pub grandparent_pid: Option<u32>,
        pub grandparent_process_name: String,
        pub grandparent_process_path: String,
        pub grandparent_args: Vec<String>,
        /// Since when the row has stood for this process (`es_epoch`): the
        /// fork that created it, carried across its execs.
        pub known_since: Instant,
        /// When the image the row carries was recorded: the fork, then each
        /// exec. The L7 caches compare it with the moment they read the
        /// process.
        pub image_since: Instant,
    }

    impl EsProcessInfo {
        fn epoch(&self) -> ImageEpoch {
            ImageEpoch {
                known_since: self.known_since,
                image_since: self.image_since,
            }
        }

        /// The row as a session's process.
        fn session_l7(&self, pid: u32) -> SessionL7 {
            let mut l7 = SessionL7 {
                pid,
                process_name: self.process_name.clone(),
                process_path: self.process_path.clone(),
                username: self.username.clone(),
                cmd: self.args.clone(),
                cwd: self.cwd.clone(),
                start_time: self.start_time,
                parent_pid: self.parent_pid(),
                parent_process_name: self.parent_process_name.clone(),
                parent_process_path: self.parent_process_path.clone(),
                parent_cmd: self.parent_args.clone(),
                grandparent_pid: self.grandparent_pid,
                grandparent_process_name: self.grandparent_process_name.clone(),
                grandparent_process_path: self.grandparent_process_path.clone(),
                grandparent_cmd: self.grandparent_args.clone(),
                ..Default::default()
            };
            l7.note_ancestor_scripts();
            l7
        }

        fn known(&self) -> KnownProcess {
            KnownProcess {
                ppid: self.ppid,
                path: self.process_path.clone(),
                args: self.args.clone(),
                parent_name: self.parent_process_name.clone(),
                parent_path: self.parent_process_path.clone(),
                parent_args: self.parent_args.clone(),
                grandparent_pid: self.grandparent_pid,
                grandparent_name: self.grandparent_process_name.clone(),
                grandparent_path: self.grandparent_process_path.clone(),
                grandparent_args: self.grandparent_args.clone(),
            }
        }

        /// `None` for a row that names no parent (`ppid` 0).
        fn parent_pid(&self) -> Option<u32> {
            (self.ppid != 0 && self.ppid != self.pid).then_some(self.ppid)
        }
    }

    fn resolve_username(uid: u32) -> String {
        uzers::get_user_by_uid(uid)
            .map(|u| u.name().to_string_lossy().to_string())
            .unwrap_or_else(|| format!("uid-{}", uid))
    }

    pub struct FlodbaddL7Es {
        process_table: Arc<DashMap<u32, EsProcessInfo>>,
        file_attribution_table: Arc<DashMap<String, FimEsAttribution>>,
        #[allow(dead_code)]
        file_insert_counter: Arc<AtomicU64>,
        available: Arc<AtomicBool>,
        /// macOS version for the status line ("unknown" when not read).
        version_str: String,
        /// Set when macOS refused the version (< 13): ES never starts.
        unsupported: Option<String>,
        /// The last error creating or subscribing the main client, cleared
        /// once it subscribes. `None` with `available == false` means the
        /// client is still being created: `es_new_client` can block for
        /// minutes in its Full Disk Access preflight (a macOS host,
        /// 2026-10-16: 35 min behind Gatekeeper's assessment of a freshly
        /// installed binary), so "not yet" is not "failed".
        last_error: Arc<arc_swap::ArcSwapOption<String>>,
        file_event_counters: Arc<FileEventCounters>,
    }

    pub struct FileEventCounters {
        pub create_received: AtomicU64,
        pub create_dest_some: AtomicU64,
        pub create_dest_none: AtomicU64,
        pub write_received: AtomicU64,
        pub close_received: AtomicU64,
        pub close_modified: AtomicU64,
        pub rename_received: AtomicU64,
        pub unlink_received: AtomicU64,
        pub other_event: AtomicU64,
    }

    impl Default for FileEventCounters {
        fn default() -> Self {
            Self {
                create_received: AtomicU64::new(0),
                create_dest_some: AtomicU64::new(0),
                create_dest_none: AtomicU64::new(0),
                write_received: AtomicU64::new(0),
                close_received: AtomicU64::new(0),
                close_modified: AtomicU64::new(0),
                rename_received: AtomicU64::new(0),
                unlink_received: AtomicU64::new(0),
                other_event: AtomicU64::new(0),
            }
        }
    }

    impl FlodbaddL7Es {
        fn init() -> Self {
            let os_version = Self::detect_macos_version();
            if let Some((major, minor)) = os_version {
                debug!("ES: macOS version {}.{}", major, minor);
                if major < 13 {
                    let msg = format!(
                        "Disabled: macOS {}.{} < 13.0 (Endpoint Security process events require macOS 13+)",
                        major, minor
                    );
                    warn!("ES disabled: {}", msg);
                    set_state(&PROCESS_FILE_CLIENT, EsClientState::Unsupported);
                    set_state(&CREDENTIAL_OPEN_CLIENT, EsClientState::Unsupported);
                    return Self {
                        process_table: Arc::new(DashMap::new()),
                        file_attribution_table: Arc::new(DashMap::new()),
                        file_insert_counter: Arc::new(AtomicU64::new(0)),
                        available: Arc::new(AtomicBool::new(false)),
                        version_str: format!("{}.{}", major, minor),
                        unsupported: Some(msg),
                        last_error: Arc::new(arc_swap::ArcSwapOption::empty()),
                        file_event_counters: Arc::new(FileEventCounters::default()),
                    };
                }
                version::set_runtime_version(major as u64, minor as u64, 0);
            } else {
                version::set_runtime_version(13, 0, 0);
            }

            let process_table = Arc::new(DashMap::new());
            let file_attribution_table = Arc::new(DashMap::new());
            let file_insert_counter = Arc::new(AtomicU64::new(0));
            let available = Arc::new(AtomicBool::new(false));
            let file_event_counters = Arc::new(FileEventCounters::default());
            let table_for_thread = Arc::clone(&process_table);
            let file_table_for_thread = Arc::clone(&file_attribution_table);
            let file_counter_for_thread = Arc::clone(&file_insert_counter);
            let available_for_thread = Arc::clone(&available);
            let counters_for_thread = Arc::clone(&file_event_counters);
            let table_for_opens = Arc::clone(&process_table);
            let last_error: Arc<arc_swap::ArcSwapOption<String>> =
                Arc::new(arc_swap::ArcSwapOption::empty());
            let last_error_for_thread = Arc::clone(&last_error);

            // Before the threads start: a thread's own state is never
            // overwritten by this one.
            set_state(&PROCESS_FILE_CLIENT, EsClientState::Pending);
            set_state(&CREDENTIAL_OPEN_CLIENT, EsClientState::Pending);
            if let Err(e) = std::thread::Builder::new()
                .name("es-client".into())
                .spawn(move || {
                    Self::run_es_client(
                        table_for_thread,
                        file_table_for_thread,
                        file_counter_for_thread,
                        available_for_thread,
                        counters_for_thread,
                        last_error_for_thread,
                    );
                })
            {
                error!("Failed to spawn ES client thread: {}", e);
                set_state(&PROCESS_FILE_CLIENT, EsClientState::Unknown);
            }
            if let Err(e) = std::thread::Builder::new()
                .name("es-credential-open".into())
                .spawn(move || Self::run_credential_open_client(table_for_opens))
            {
                error!("Failed to spawn ES credential-open client thread: {}", e);
                set_state(&CREDENTIAL_OPEN_CLIENT, EsClientState::Unknown);
            }

            // Give the ES thread a moment to start and report status
            std::thread::sleep(std::time::Duration::from_millis(200));

            let is_available = available.load(Ordering::Acquire);
            let version_str = os_version
                .map(|(maj, min)| format!("{}.{}", maj, min))
                .unwrap_or_else(|| "unknown".to_string());

            let this = Self {
                process_table,
                file_attribution_table,
                file_insert_counter,
                available,
                version_str,
                unsupported: None,
                last_error,
                file_event_counters,
            };
            // The client may still be in `es_new_client` (its Full Disk
            // Access preflight can take minutes): report what is known now,
            // and let the client thread log the outcome when it has one.
            let status = this.init_status();
            if is_available {
                info!("ES helper initialized: {}", status);
            } else if this.last_error.load().is_some() {
                warn!("ES helper: {}", status);
            } else {
                info!("ES helper: {}", status);
            }
            this
        }

        /// The processes already running when the client subscribes, recorded
        /// as the ETW rundown records them on Windows (`Process/DCStart`): a
        /// row in the process table and a `Running` event in the ring. Without
        /// it a process that predates the client had no kernel record: its
        /// sessions carried no `kernel_exec` (Zoom's helper, attributed to
        /// `xpcproxy`) and its children's ancestry stopped at it (the agent
        /// ancestry of a tool the harness started before the helper did;
        /// 2026-11-04). A row the handler
        /// already wrote (a fork or exec seen first) is left alone. Each row
        /// carries the signature of the code the process runs as the kernel
        /// holds it (`l7_macos::running_code_signature`, the start read before
        /// and after), the facts an exec message would have given; a process
        /// whose signature could not be read that way carries none
        /// (unmeasured, never unsigned), and which of the runtime switches
        /// the sensor looks for its environment holds, read from the area
        /// its exec left (`process_args::procargs2_runtime_switches`: names
        /// only; none where the area cannot be read). Their image epoch is
        /// the rundown itself, so no L7 cache entry is re-read from them
        /// (`ImageEpoch::newer_than`). The parent is named only when it is
        /// older than the child: a reused pid is not the parent. Rows are
        /// recorded oldest first by their start in milliseconds, so a
        /// parent's row is in the ring before its children's, a parent and a
        /// child started in the same second included, and their agent
        /// bindings can read it.
        fn rundown_running_processes(table: &DashMap<u32, EsProcessInfo>) -> usize {
            let now = Instant::now();
            let pids = crate::l7_macos::list_all_pids();
            // Each process's start in milliseconds (the reading every other
            // reader of a live process takes, seconds and microseconds; the
            // whole seconds where it cannot be read): a parent and a child
            // started in the same second are ordered by it.
            let mut starts: HashMap<u32, u64> = HashMap::with_capacity(pids.len());
            let mut rows: Vec<(u32, Option<u64>, (u32, u32, u64))> = Vec::with_capacity(pids.len());
            for pid in pids {
                if let Some((ppid, uid, start)) = crate::l7_macos::process_bsd_info(pid) {
                    let start_ms = crate::process_events::process_start_ms(pid)
                        .or_else(|| start.checked_mul(1_000));
                    starts.insert(pid, start_ms.unwrap_or(u64::MAX));
                    rows.push((pid, start_ms, (ppid, uid, start)));
                }
            }
            super::rundown_order(&mut rows);
            // The runtime switches looked for in each environment (names
            // only): none until foundation hands them over, and then no
            // environment is read.
            let switch_names = crate::process_events::runtime_switch_names();
            let mut recorded = 0usize;
            for (pid, process_start_ms, (ppid, uid, start_time)) in rows {
                if pid == 0 || table.contains_key(&pid) {
                    continue;
                }
                let Some((_, image)) =
                    crate::l7_macos::process_identity(pid).filter(|(_, path)| !path.is_empty())
                else {
                    continue;
                };
                let parent_older = ppid != 0
                    && ppid != pid
                    && process_start_ms.is_some_and(|start| {
                        starts
                            .get(&ppid)
                            .is_some_and(|parent_start| *parent_start <= start)
                    });
                let parent_path = if parent_older {
                    crate::l7_macos::process_identity(ppid)
                        .map(|(_, path)| path)
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let ppid = if parent_older { ppid } else { 0 };
                let username = uzers::get_user_by_uid(uid)
                    .map(|user| user.name().to_string_lossy().to_string())
                    .unwrap_or_default();
                // The arguments and the environment's runtime switches, from
                // one read of the process's area (names only).
                let (args, runtime_switches) =
                    crate::process_args::macos_command_line_and_runtime_switches(
                        pid,
                        &switch_names,
                    );
                let args = args.unwrap_or_default();
                let signature = process_start_ms
                    .and_then(|start| crate::l7_macos::running_code_signature(pid, start));
                let info = EsProcessInfo {
                    pid,
                    ppid,
                    uid,
                    process_name: extract_process_name(&image),
                    process_path: image.clone(),
                    cwd: None,
                    args: args.clone(),
                    username,
                    start_time,
                    code_signing_flags: 0,
                    is_platform_binary: signature
                        .as_ref()
                        .is_some_and(|signature| signature.is_platform_binary),
                    signing_id: signature
                        .as_ref()
                        .and_then(|signature| signature.signing_id.clone())
                        .unwrap_or_default(),
                    team_id: signature
                        .as_ref()
                        .and_then(|signature| signature.team_id.clone())
                        .unwrap_or_default(),
                    parent_process_name: if parent_path.is_empty() {
                        String::new()
                    } else {
                        extract_process_name(&parent_path)
                    },
                    parent_process_path: parent_path.clone(),
                    parent_args: Vec::new(),
                    grandparent_pid: None,
                    grandparent_process_name: String::new(),
                    grandparent_process_path: String::new(),
                    grandparent_args: Vec::new(),
                    known_since: now,
                    image_since: now,
                };
                let process_name = info.process_name.clone();
                table.insert(pid, info);
                proc_events::push(proc_events::ProcessEvent {
                    timestamp_ms: proc_events::now_ms(),
                    kind: proc_events::ProcessEventKind::Running,
                    pid,
                    ppid: (ppid != 0).then_some(ppid),
                    uid: Some(uid),
                    process_name,
                    process_path: image,
                    parent_process_path: (!parent_path.is_empty()).then_some(parent_path),
                    argv_sha256: if args.is_empty() {
                        None
                    } else {
                        proc_events::argv_digest(&args)
                    },
                    argv_len: (!args.is_empty()).then_some(args.len() as u32),
                    signing_id: signature
                        .as_ref()
                        .and_then(|signature| signature.signing_id.clone()),
                    team_id: signature
                        .as_ref()
                        .and_then(|signature| signature.team_id.clone()),
                    is_platform_binary: signature
                        .as_ref()
                        .map(|signature| signature.is_platform_binary),
                    platform_path_marked: false,
                    target_pid: None,
                    target_process_path: None,
                    task_access_mode: None,
                    task_access_mask: None,
                    net_dst: None,
                    // The same reading as every other reader of a
                    // live process (seconds and microseconds).
                    process_start_ms,
                    creator_verified: None,
                    creator_pid: None,
                    creator_start_ms: None,
                    runtime_switches,
                    image_identity: None,
                    image_verified: None,
                });
                recorded += 1;
            }
            recorded
        }

        fn record_file_attribution(
            file_table: &DashMap<String, FimEsAttribution>,
            file_counter: &AtomicU64,
            process_table: &DashMap<u32, EsProcessInfo>,
            path: String,
            responsible_pid: u32,
            responsible_exe_path: &str,
        ) {
            // The only reader of this table is `fim::kernel_table_attribution`,
            // and it is only ever asked about paths under a FIM watch root.
            // Recording anything else fills the table with entries that expire
            // unread. The hot WRITE / CLOSE arms answer this before they
            // allocate; this guard covers CREATE, RENAME and UNLINK too, so
            // the table is confined wherever the entry came from.
            if !crate::fim_attribution::is_attributable(&path) {
                return;
            }
            let (process_name, process_path) =
                if let Some(info) = process_table.get(&responsible_pid) {
                    (info.process_name.clone(), info.process_path.clone())
                } else {
                    (
                        extract_process_name(responsible_exe_path),
                        responsible_exe_path.to_string(),
                    )
                };

            file_table.insert(
                path,
                FimEsAttribution {
                    pid: responsible_pid,
                    process_name,
                    process_path,
                    recorded_at: Instant::now(),
                },
            );

            let count = file_counter.fetch_add(1, Ordering::Relaxed);
            if count % FILE_ATTR_PRUNE_INTERVAL == 0 && count > 0 {
                Self::prune_file_attribution_table(file_table);
            }
        }

        fn prune_file_attribution_table(table: &DashMap<String, FimEsAttribution>) {
            // `Instant::now() - TTL` panics within TTL seconds of boot
            // (monotonic-from-boot clock underflow); keep all entries when
            // uptime < TTL since nothing can be older than the window.
            if let Some(cutoff) =
                Instant::now().checked_sub(std::time::Duration::from_secs(FILE_ATTR_TTL_SECS))
            {
                table.retain(|_, v| v.recorded_at > cutoff);
            }

            if table.len() > FILE_ATTR_MAX_ENTRIES {
                let mut entries: Vec<_> = table
                    .iter()
                    .map(|e| (e.key().clone(), e.value().recorded_at))
                    .collect();
                entries.sort_by_key(|(_, ts)| *ts);
                let to_remove = entries.len() - FILE_ATTR_MAX_ENTRIES;
                for (key, _) in entries.into_iter().take(to_remove) {
                    table.remove(&key);
                }
            }
        }

        /// Hand a file event under a FIM root to the watcher (Endpoint
        /// Security as the FIM event source). Name / path come from the
        /// process table when the pid is known, else from the message.
        #[cfg(feature = "fim")]
        fn fim_source_push(
            kind: crate::fim_es::FimSourceKind,
            path: &str,
            pid: u32,
            exe: &str,
            table: &DashMap<u32, EsProcessInfo>,
        ) {
            if !crate::fim_es::is_active() {
                return;
            }
            let (name, process_path) = match table.get(&pid) {
                Some(info) if !info.process_path.is_empty() => {
                    (info.process_name.clone(), info.process_path.clone())
                }
                _ => (extract_process_name(exe), exe.to_string()),
            };
            crate::fim_es::push(kind, path, pid, &name, &process_path);
        }

        fn run_es_client(
            table: Arc<DashMap<u32, EsProcessInfo>>,
            file_table: Arc<DashMap<String, FimEsAttribution>>,
            file_counter: Arc<AtomicU64>,
            available: Arc<AtomicBool>,
            event_counters: Arc<FileEventCounters>,
            last_error: Arc<arc_swap::ArcSwapOption<String>>,
        ) {
            let started = Instant::now();
            // The client's messages move the process delivery mark from its
            // subscription on; the processes already running reach the
            // stream with the rundown after it: the mark is withheld until
            // then (`process_events::rundown_finished` below).
            crate::process_events::rundown_started();
            // A refused client (no Full Disk Access yet, say) is retried:
            // the operator may grant it while the daemon runs. So is a
            // refused configuration (`retry_until_configured`).
            let create = || {
                let table_for_handler = AssertUnwindSafe(Arc::clone(&table));
                let file_table_for_handler = AssertUnwindSafe(Arc::clone(&file_table));
                let file_counter_for_handler = AssertUnwindSafe(Arc::clone(&file_counter));
                let counters = AssertUnwindSafe(Arc::clone(&event_counters));

                let handler = move |_client: &mut Client<'_>, msg: endpoint_sec::Message| {
                    let responsible = msg.process();
                    let responsible_pid = responsible.audit_token().pid() as u32;
                    // The client's messages come in the order their events
                    // happened: every event up to this one's time, less a
                    // slack, was delivered. Recorded while stores are
                    // published.
                    let stores_published = crate::store_writers::is_configured();
                    let delivered_through =
                        message_time_ms(&msg).saturating_sub(ES_DELIVERY_SLACK_MS);
                    if stores_published {
                        crate::store_writers::note_delivered_through(delivered_through);
                    }
                    // The process events this client pushes come in the same
                    // order.
                    crate::process_events::note_delivered_through(delivered_through);

                    // A skipped sequence number is the kernel's report that
                    // it dropped messages for this client: the store-writer
                    // record is told, so its readers know its rows are
                    // complete from now only.
                    if let Some(seq) = msg.global_seq_num() {
                        let previous = LAST_GLOBAL_SEQ.swap(seq, Ordering::Relaxed);
                        if !global_sequence_follows(previous, seq) {
                            GLOBAL_SEQ_GAPS.fetch_add(1, Ordering::Relaxed);
                            crate::store_writers::note_lost(crate::store_writers::now_ms());
                        }
                    }

                    match msg.event() {
                        Some(Event::NotifyFork(fork)) => {
                            let child = fork.child();
                            let child_pid = child.audit_token().pid() as u32;

                            // The forker (the message's process) is the parent;
                            // its own row names the grandparent. The lookup
                            // copies the row, so no read guard is held across
                            // the insert below (DashMap same-shard deadlock, see
                            // the exec arm).
                            let forker_path = responsible
                                .executable()
                                .path()
                                .to_string_lossy()
                                .to_string();
                            let lineage = es_lineage::fork_lineage(
                                child_pid,
                                responsible_pid,
                                &forker_path,
                                |pid| table_for_handler.get(&pid).map(|row| row.known()),
                            );
                            let child_path =
                                child.executable().path().to_string_lossy().to_string();
                            // Fork-created entries carry the (pre-exec) child
                            // image's identity; the exec arm overwrites the row
                            // with the real target identity moments later.
                            let child_signing_id = optional_identity(
                                child.codesigning_flags(),
                                child.signing_id().to_string_lossy(),
                            )
                            .unwrap_or_default();
                            let child_team_id = optional_identity(
                                child.codesigning_flags(),
                                child.team_id().to_string_lossy(),
                            )
                            .unwrap_or_default();
                            let epoch = ImageEpoch::fork(Instant::now());

                            let info = EsProcessInfo {
                                pid: child_pid,
                                ppid: lineage.ppid.unwrap_or(0),
                                uid: child.audit_token().euid(),
                                process_name: extract_process_name(&child_path),
                                process_path: child_path,
                                cwd: None,
                                args: Vec::new(),
                                username: String::new(),
                                start_time: 0,
                                code_signing_flags: child.codesigning_flags(),
                                is_platform_binary: child.is_platform_binary(),
                                signing_id: child_signing_id,
                                team_id: child_team_id,
                                parent_process_name: lineage.parent_name,
                                parent_process_path: lineage.parent_path,
                                parent_args: lineage.parent_args,
                                grandparent_pid: lineage.grandparent_pid,
                                grandparent_process_name: lineage.grandparent_name,
                                grandparent_process_path: lineage.grandparent_path,
                                grandparent_args: lineage.grandparent_args,
                                known_since: epoch.known_since,
                                image_since: epoch.image_since,
                            };
                            let child_path_for_event = info.process_path.clone();
                            let child_name_for_event = info.process_name.clone();
                            let child_parent_path = (!info.parent_process_path.is_empty())
                                .then(|| info.parent_process_path.clone());
                            let child_uid = info.uid;
                            table_for_handler.insert(child_pid, info);
                            crate::process_events::push(crate::process_events::ProcessEvent {
                                timestamp_ms: crate::process_events::now_ms(),
                                kind: crate::process_events::ProcessEventKind::Fork,
                                pid: child_pid,
                                ppid: lineage.ppid,
                                uid: Some(child_uid),
                                process_name: child_name_for_event,
                                process_path: child_path_for_event,
                                parent_process_path: child_parent_path,
                                argv_sha256: None,
                                argv_len: None,
                                // The child runs its parent's code until it
                                // execs: the kernel's signing facts of the
                                // child, as on an exec.
                                signing_id: optional_identity(
                                    child.codesigning_flags(),
                                    child.signing_id().to_string_lossy(),
                                ),
                                team_id: optional_identity(
                                    child.codesigning_flags(),
                                    child.team_id().to_string_lossy(),
                                ),
                                is_platform_binary: Some(child.is_platform_binary()),
                                platform_path_marked: false,
                                target_pid: None,
                                target_process_path: None,
                                task_access_mode: None,
                                task_access_mask: None,
                                net_dst: None,
                                process_start_ms: child
                                    .start_time()
                                    .and_then(crate::process_events::system_time_ms),
                                creator_verified: None,
                                creator_pid: None,
                                creator_start_ms: None,
                                runtime_switches: None,
                                image_identity: None,
                                image_verified: None,
                            });
                        }
                        Some(Event::NotifyExec(exec)) => {
                            let target = exec.target();
                            let target_pid = target.audit_token().pid() as u32;
                            let target_path =
                                target.executable().path().to_string_lossy().to_string();

                            let args: Vec<String> = exec
                                .args()
                                .map(|a| {
                                    OsStr::from_bytes(a.as_bytes())
                                        .to_string_lossy()
                                        .to_string()
                                })
                                .collect();

                            // Which runtime switches the environment the
                            // kernel received holds: names only, no value
                            // is read or kept.
                            let runtime_switches = proc_events::runtime_switches_in(
                                exec.envs().map(|entry| entry.as_bytes()),
                                &proc_events::runtime_switch_names(),
                            );

                            let cs_flags = target.codesigning_flags();
                            let is_platform = target.is_platform_binary();
                            let signing_id =
                                optional_identity(cs_flags, target.signing_id().to_string_lossy())
                                    .unwrap_or_default();
                            let team_id =
                                optional_identity(cs_flags, target.team_id().to_string_lossy())
                                    .unwrap_or_default();

                            // The parent: `msg.process()` is the exec'ing
                            // process itself (pid == target pid), so it is never
                            // the parent (see `es_lineage`). The kernel's
                            // creator / parent facts and the rows the fork arm
                            // wrote name it instead.
                            //
                            // Every table read goes through `lookup`, which
                            // copies the row and drops the DashMap read guard
                            // BEFORE the insert below. Holding a `get()` Ref
                            // across `insert()` deadlocks DashMap whenever the
                            // target PID hashes to the read row's shard (same
                            // thread takes the shard read lock, then waits on its
                            // write lock). Inside the ES handler that freezes the
                            // serial dispatch queue and silently kills the whole
                            // event stream after the first colliding exec.
                            let facts = ExecKernelFacts {
                                pid: target_pid,
                                original_ppid: u32::try_from(responsible.original_ppid())
                                    .unwrap_or(0),
                                parent_token_pid: responsible
                                    .parent_audit_token()
                                    .and_then(|token| u32::try_from(token.pid()).ok()),
                                ppid: u32::try_from(responsible.ppid()).unwrap_or(0),
                            };
                            let lineage = es_lineage::exec_lineage(
                                &facts,
                                |pid| table_for_handler.get(&pid).map(|row| row.known()),
                                |pid| {
                                    es_lineage::parent_holder_image(
                                        target.start_time().and_then(proc_events::system_time_ms),
                                        || crate::l7_macos::process_start_ms(pid),
                                        || {
                                            crate::l7_macos::process_identity(pid)
                                                .map(|(_, path)| path)
                                        },
                                    )
                                },
                            );

                            let username = resolve_username(target.audit_token().euid());

                            // The row's epoch (`es_epoch`): the row the fork
                            // arm wrote keeps its `known_since` when it names
                            // the parent this exec names; the image is new
                            // from now. Copied out, guard dropped, before the
                            // insert below. Stamped last, after the lookups
                            // above, so a reader stamped between this instant
                            // and the insert is as narrow a window as the
                            // insert itself.
                            let own_row_epoch = table_for_handler
                                .get(&target_pid)
                                .map(|row| (row.ppid, row.known_since));
                            let epoch =
                                ImageEpoch::exec(own_row_epoch, lineage.ppid, Instant::now());

                            let info = EsProcessInfo {
                                pid: target_pid,
                                ppid: lineage.ppid.unwrap_or(0),
                                uid: target.audit_token().euid(),
                                process_name: extract_process_name(&target_path),
                                process_path: target_path,
                                cwd: None,
                                args,
                                username,
                                start_time: 0,
                                code_signing_flags: cs_flags,
                                is_platform_binary: is_platform,
                                signing_id,
                                team_id,
                                parent_process_name: lineage.parent_name,
                                parent_process_path: lineage.parent_path,
                                parent_args: lineage.parent_args,
                                grandparent_pid: lineage.grandparent_pid,
                                grandparent_process_name: lineage.grandparent_name,
                                grandparent_process_path: lineage.grandparent_path,
                                grandparent_args: lineage.grandparent_args,
                                known_since: epoch.known_since,
                                image_since: epoch.image_since,
                            };
                            // Process-event stream: exec with argv digested
                            // (argv carries secrets) and the kernel-vouched
                            // signing identity from the message itself.
                            let event_path = info.process_path.clone();
                            let event_name = info.process_name.clone();
                            let event_uid = info.uid;
                            let event_parent_path = (!info.parent_process_path.is_empty())
                                .then(|| info.parent_process_path.clone());
                            let event_argc = info.args.len() as u32;
                            let argv_sha256 = proc_events::argv_digest(&info.args);
                            table_for_handler.insert(target_pid, info);
                            proc_events::push(proc_events::ProcessEvent {
                                timestamp_ms: proc_events::now_ms(),
                                kind: proc_events::ProcessEventKind::Exec,
                                pid: target_pid,
                                ppid: lineage.ppid,
                                uid: Some(event_uid),
                                process_name: event_name,
                                process_path: event_path,
                                parent_process_path: event_parent_path,
                                argv_sha256,
                                argv_len: (event_argc > 0).then_some(event_argc),
                                signing_id: optional_identity(
                                    target.codesigning_flags(),
                                    target.signing_id().to_string_lossy(),
                                ),
                                team_id: optional_identity(
                                    target.codesigning_flags(),
                                    target.team_id().to_string_lossy(),
                                ),
                                is_platform_binary: Some(is_platform),
                                platform_path_marked: false,
                                target_pid: None,
                                target_process_path: None,
                                task_access_mode: None,
                                task_access_mask: None,
                                net_dst: None,
                                process_start_ms: target
                                    .start_time()
                                    .and_then(proc_events::system_time_ms),
                                creator_verified: None,
                                creator_pid: None,
                                creator_start_ms: None,
                                runtime_switches,
                                image_identity: None,
                                image_verified: None,
                            });
                        }
                        Some(Event::NotifyExit(_)) => {
                            let removed = table_for_handler.remove(&responsible_pid);
                            let (
                                exit_name,
                                exit_path,
                                exit_ppid,
                                exit_signing,
                                exit_team,
                                exit_platform,
                            ) = match removed {
                                Some((_, info)) => {
                                    // The exiting process is the message's own:
                                    // its signing facts come from the kernel here
                                    // too. A row the rundown wrote carries none
                                    // (`is_platform_binary` false there is
                                    // unmeasured, never a verdict).
                                    let ppid = info.parent_pid();
                                    (
                                        info.process_name,
                                        info.process_path,
                                        ppid,
                                        (!info.signing_id.is_empty())
                                            .then_some(info.signing_id)
                                            .or_else(|| {
                                                optional_identity(
                                                    responsible.codesigning_flags(),
                                                    responsible.signing_id().to_string_lossy(),
                                                )
                                            }),
                                        (!info.team_id.is_empty()).then_some(info.team_id).or_else(
                                            || {
                                                optional_identity(
                                                    responsible.codesigning_flags(),
                                                    responsible.team_id().to_string_lossy(),
                                                )
                                            },
                                        ),
                                        Some(responsible.is_platform_binary()),
                                    )
                                }
                                None => {
                                    // Untracked (predates the client): still
                                    // record the exit with what the message
                                    // itself vouches for.
                                    let path = responsible
                                        .executable()
                                        .path()
                                        .to_string_lossy()
                                        .to_string();
                                    (
                                        extract_process_name(&path),
                                        path,
                                        None,
                                        optional_identity(
                                            responsible.codesigning_flags(),
                                            responsible.signing_id().to_string_lossy(),
                                        ),
                                        optional_identity(
                                            responsible.codesigning_flags(),
                                            responsible.team_id().to_string_lossy(),
                                        ),
                                        Some(responsible.is_platform_binary()),
                                    )
                                }
                            };
                            proc_events::push(proc_events::ProcessEvent {
                                timestamp_ms: proc_events::now_ms(),
                                kind: proc_events::ProcessEventKind::Exit,
                                pid: responsible_pid,
                                ppid: exit_ppid,
                                uid: Some(responsible.audit_token().euid()),
                                process_name: exit_name,
                                process_path: exit_path,
                                parent_process_path: None,
                                argv_sha256: None,
                                argv_len: None,
                                signing_id: exit_signing,
                                team_id: exit_team,
                                is_platform_binary: exit_platform,
                                platform_path_marked: false,
                                target_pid: None,
                                target_process_path: None,
                                task_access_mode: None,
                                task_access_mask: None,
                                net_dst: None,
                                process_start_ms: None,
                                creator_verified: None,
                                creator_pid: None,
                                creator_start_ms: None,
                                runtime_switches: None,
                                image_identity: None,
                                image_verified: None,
                            });
                        }
                        Some(Event::NotifyGetTask(get_task)) => {
                            push_task_access(&responsible, responsible_pid, &get_task.target(), 2);
                        }
                        Some(Event::NotifyGetTaskRead(get_task_read)) => {
                            push_task_access(
                                &responsible,
                                responsible_pid,
                                &get_task_read.target(),
                                1,
                            );
                        }
                        Some(Event::NotifyCreate(ev)) => {
                            counters.create_received.fetch_add(1, Ordering::Relaxed);
                            if let Some(dest) = ev.destination() {
                                counters.create_dest_some.fetch_add(1, Ordering::Relaxed);
                                use endpoint_sec::EventCreateDestinationFile;
                                let path = match dest {
                                    EventCreateDestinationFile::ExistingFile(f) => {
                                        f.path().to_string_lossy().to_string()
                                    }
                                    EventCreateDestinationFile::NewPath {
                                        directory,
                                        filename,
                                        ..
                                    } => {
                                        let dir = directory.path().to_string_lossy();
                                        let name = filename.to_string_lossy();
                                        format!("{}/{}", dir.trim_end_matches('/'), name)
                                    }
                                };
                                let exe = responsible
                                    .executable()
                                    .path()
                                    .to_string_lossy()
                                    .to_string();
                                store_record(
                                    crate::store_writers::ops::CREATE,
                                    &path,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    None,
                                    None,
                                );
                                FlodbaddL7Es::record_file_attribution(
                                    &file_table_for_handler,
                                    &file_counter_for_handler,
                                    &table_for_handler,
                                    path.clone(),
                                    responsible_pid,
                                    &exe,
                                );
                                #[cfg(feature = "fim")]
                                FlodbaddL7Es::fim_source_push(
                                    crate::fim_es::FimSourceKind::Create,
                                    &path,
                                    responsible_pid,
                                    &exe,
                                    &table_for_handler,
                                );
                            } else {
                                counters.create_dest_none.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Some(Event::NotifyWrite(ev)) => {
                            counters.write_received.fetch_add(1, Ordering::Relaxed);
                            // NOTIFY_WRITE is the highest-volume event ES emits:
                            // every write syscall by every process on the machine.
                            // Nothing downstream is ever asked about a path outside
                            // a FIM watch root, so answer that on the borrowed path
                            // before allocating anything.
                            let target = ev.target().path().to_string_lossy();
                            if !crate::fim_attribution::is_attributable(&target) {
                                return;
                            }
                            let path = target.into_owned();
                            let exe = responsible
                                .executable()
                                .path()
                                .to_string_lossy()
                                .to_string();
                            store_record(
                                crate::store_writers::ops::WRITE,
                                &path,
                                &responsible,
                                responsible_pid,
                                message_time_ms(&msg),
                                None,
                                Some(file_id(&ev.target())),
                            );
                            FlodbaddL7Es::record_file_attribution(
                                &file_table_for_handler,
                                &file_counter_for_handler,
                                &table_for_handler,
                                path.clone(),
                                responsible_pid,
                                &exe,
                            );
                            #[cfg(feature = "fim")]
                            FlodbaddL7Es::fim_source_push(
                                crate::fim_es::FimSourceKind::Modify,
                                &path,
                                responsible_pid,
                                &exe,
                                &table_for_handler,
                            );
                        }
                        Some(Event::NotifyClose(ev)) => {
                            counters.close_received.fetch_add(1, Ordering::Relaxed);
                            // Only a modified close is a write. Recording every
                            // close made the last *reader* the writer: the FIM
                            // hash worker's own read of a freshly dropped
                            // `~/.env*` replaced the Python writer with
                            // `edamame_posture` (security gate `file_events`,
                            // macOS, 2026-09-08). New files are covered by
                            // CREATE and their first write by WRITE.
                            if ev.modified() {
                                counters.close_modified.fetch_add(1, Ordering::Relaxed);
                                let target = ev.target().path().to_string_lossy();
                                if !crate::fim_attribution::is_attributable(&target) {
                                    return;
                                }
                                let path = target.into_owned();
                                let exe = responsible
                                    .executable()
                                    .path()
                                    .to_string_lossy()
                                    .to_string();
                                // The close carries the file's size as it is
                                // left.
                                store_record(
                                    crate::store_writers::ops::WRITE,
                                    &path,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    u64::try_from(ev.target().stat().st_size).ok(),
                                    Some(file_id(&ev.target())),
                                );
                                FlodbaddL7Es::record_file_attribution(
                                    &file_table_for_handler,
                                    &file_counter_for_handler,
                                    &table_for_handler,
                                    path.clone(),
                                    responsible_pid,
                                    &exe,
                                );
                                #[cfg(feature = "fim")]
                                FlodbaddL7Es::fim_source_push(
                                    crate::fim_es::FimSourceKind::Modify,
                                    &path,
                                    responsible_pid,
                                    &exe,
                                    &table_for_handler,
                                );
                            }
                        }
                        Some(Event::NotifyRename(ev)) => {
                            counters.rename_received.fetch_add(1, Ordering::Relaxed);
                            let source = ev.source().path().to_string_lossy().to_string();
                            let exe = responsible
                                .executable()
                                .path()
                                .to_string_lossy()
                                .to_string();
                            // The destination is the path FIM reports for an
                            // atomic replace (`write tmp; rename tmp -> file`);
                            // recording only the source left such writers
                            // unattributed.
                            let destination = ev.destination().map(|dest| {
                                use endpoint_sec::EventRenameDestinationFile;
                                match dest {
                                    EventRenameDestinationFile::ExistingFile(f) => {
                                        f.path().to_string_lossy().to_string()
                                    }
                                    EventRenameDestinationFile::NewPath {
                                        directory,
                                        filename,
                                        ..
                                    } => {
                                        let dir = directory.path().to_string_lossy();
                                        let name = filename.to_string_lossy();
                                        format!("{}/{}", dir.trim_end_matches('/'), name)
                                    }
                                }
                            });
                            if stores_published {
                                crate::store_writers::note_rename(
                                    &source,
                                    destination.as_deref(),
                                    is_directory(&ev.source()),
                                    message_time_ms(&msg),
                                );
                            }
                            if crate::fim_attribution::is_attributable(&source) {
                                store_record(
                                    crate::store_writers::ops::RENAME_FROM,
                                    &source,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    None,
                                    None,
                                );
                            }
                            if let Some(dest) = destination.as_deref() {
                                if crate::fim_attribution::is_attributable(dest) {
                                    store_record(
                                        crate::store_writers::ops::RENAME_TO,
                                        dest,
                                        &responsible,
                                        responsible_pid,
                                        message_time_ms(&msg),
                                        None,
                                        None,
                                    );
                                }
                            }
                            #[cfg(feature = "fim")]
                            FlodbaddL7Es::fim_source_push(
                                crate::fim_es::FimSourceKind::Delete,
                                &source,
                                responsible_pid,
                                &exe,
                                &table_for_handler,
                            );
                            #[cfg(feature = "fim")]
                            if let Some(dest) = destination.as_deref() {
                                FlodbaddL7Es::fim_source_push(
                                    crate::fim_es::FimSourceKind::Rename,
                                    dest,
                                    responsible_pid,
                                    &exe,
                                    &table_for_handler,
                                );
                            }
                            for path in std::iter::once(source).chain(destination) {
                                FlodbaddL7Es::record_file_attribution(
                                    &file_table_for_handler,
                                    &file_counter_for_handler,
                                    &table_for_handler,
                                    path,
                                    responsible_pid,
                                    &exe,
                                );
                            }
                        }
                        Some(Event::NotifyUnlink(ev)) => {
                            counters.unlink_received.fetch_add(1, Ordering::Relaxed);
                            let path = ev.target().path().to_string_lossy().to_string();
                            let exe = responsible
                                .executable()
                                .path()
                                .to_string_lossy()
                                .to_string();
                            if stores_published {
                                crate::store_writers::note_removal(
                                    &path,
                                    is_directory(&ev.target()),
                                    message_time_ms(&msg),
                                );
                            }
                            if crate::fim_attribution::is_attributable(&path) {
                                store_record(
                                    crate::store_writers::ops::REMOVE,
                                    &path,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    None,
                                    None,
                                );
                            }
                            FlodbaddL7Es::record_file_attribution(
                                &file_table_for_handler,
                                &file_counter_for_handler,
                                &table_for_handler,
                                path.clone(),
                                responsible_pid,
                                &exe,
                            );
                            #[cfg(feature = "fim")]
                            FlodbaddL7Es::fim_source_push(
                                crate::fim_es::FimSourceKind::Delete,
                                &path,
                                responsible_pid,
                                &exe,
                                &table_for_handler,
                            );
                        }
                        // The four operations below feed the store-writer
                        // record only: the attribution table and the file
                        // monitor's event stream are as before.
                        Some(Event::NotifyTruncate(ev)) => {
                            let target = ev.target().path().to_string_lossy();
                            if crate::fim_attribution::is_attributable(&target) {
                                store_record(
                                    crate::store_writers::ops::TRUNCATE,
                                    &target,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    None,
                                    Some(file_id(&ev.target())),
                                );
                            }
                        }
                        Some(Event::NotifyLink(ev)) => {
                            let source = ev.source().path().to_string_lossy();
                            let at_ms = message_time_ms(&msg);
                            if crate::fim_attribution::is_attributable(&source) {
                                store_record(
                                    crate::store_writers::ops::LINK,
                                    &source,
                                    &responsible,
                                    responsible_pid,
                                    at_ms,
                                    None,
                                    Some(file_id(&ev.source())),
                                );
                            }
                            // The new name holds the linked file's content.
                            let target =
                                join_new_path(ev.target_dir().path(), ev.target_filename());
                            if crate::fim_attribution::is_attributable(&target) {
                                store_record(
                                    crate::store_writers::ops::LINK
                                        | crate::store_writers::ops::RENAME_TO,
                                    &target,
                                    &responsible,
                                    responsible_pid,
                                    at_ms,
                                    None,
                                    None,
                                );
                            }
                        }
                        Some(Event::NotifyClone(ev)) => {
                            let target = join_new_path(ev.target_dir().path(), ev.target_name());
                            if crate::fim_attribution::is_attributable(&target) {
                                store_record(
                                    crate::store_writers::ops::CLONE,
                                    &target,
                                    &responsible,
                                    responsible_pid,
                                    message_time_ms(&msg),
                                    None,
                                    None,
                                );
                            }
                        }
                        Some(Event::NotifyExchangeData(ev)) => {
                            let at_ms = message_time_ms(&msg);
                            for file in [ev.file1(), ev.file2()] {
                                let path = file.path().to_string_lossy();
                                if crate::fim_attribution::is_attributable(&path) {
                                    store_record(
                                        crate::store_writers::ops::EXCHANGE,
                                        &path,
                                        &responsible,
                                        responsible_pid,
                                        at_ms,
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                        _ => {
                            counters.other_event.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                };

                // A new client numbers its messages from its own start.
                LAST_GLOBAL_SEQ.store(u64::MAX, Ordering::Relaxed);
                Client::new(handler).map_err(|e| {
                    last_error.store(Some(Arc::new(format!("{:?}", e))));
                    Refusal {
                        reason: refusal_of(e),
                        cause: "ES client creation failed (needs the entitlement, root and Full Disk Access)",
                        error: format!("{:?}", e),
                    }
                })
            };

            use endpoint_sec::sys::es_event_type_t;
            let events = [
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
                // Cross-process memory access monitoring: task-port access
                // is the macOS primitive for reading another process's
                // memory.
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_GET_TASK,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_GET_TASK_READ,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_CREATE,
                // WRITE fires at the first write to an open file, i.e.
                // before the writer closes it. The FIM watcher (FSEvents)
                // wakes on the write, so a CLOSE-only table was empty when
                // the watcher looked -- every macOS temp-staging finding
                // carried a null writer (security gate, 2026-09-08).
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_WRITE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_CLOSE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_RENAME,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_UNLINK,
            ];
            let configure = |client: &mut Client<'_>| {
                client.subscribe(&events).map_err(|e| {
                    last_error.store(Some(Arc::new(format!("subscribe: {:?}", e))));
                    Refusal {
                        reason: EsRefusal::Configuration,
                        cause: "ES subscribe refused: process and file events stay off until a retry succeeds",
                        error: format!("{:?}", e),
                    }
                })
            };
            let mut client = retry_until_configured(
                create,
                configure,
                |state| set_state(&PROCESS_FILE_CLIENT, state),
                |refusal, news, wait| log_refusal(refusal, news, wait),
                std::thread::sleep,
            );

            // The operations that change a file's content or names without
            // a write, for the store-writer record: asked for while stores
            // are published and no longer once they are withdrawn (the loop
            // below), in a subscription of their own; `extended_file_events`
            // says whether it runs.
            let extended = [
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRUNCATE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_LINK,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_CLONE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA,
            ];
            EXTENDED_FILE_EVENTS.store(false, Ordering::Release);
            // Woken when the stores are published or withdrawn.
            crate::store_writers::wake_on_store_change(std::thread::current());

            last_error.store(None);
            available.store(true, Ordering::Release);
            // Held while the thread parks below: only a panic drops it.
            let _running = RunningMark::set(&PROCESS_FILE_CLIENT);
            info!(
                "ES client subscribed to FORK/EXEC/EXIT + GET_TASK(_READ) + CREATE/WRITE/CLOSE/RENAME/UNLINK"
            );
            let running = Self::rundown_running_processes(&table);
            crate::process_events::rundown_finished();
            info!(
                "ES rundown: {} process(es) already running recorded",
                running
            );
            let waited = started.elapsed().as_secs();
            if waited >= 2 {
                info!(
                    "ES helper: Enabled after {}s (process and file attribution from Endpoint Security from now on)",
                    waited
                );
            }

            // Park this thread -- the client must stay alive for events to be
            // delivered. The handler closure runs on Apple's ES dispatch queue,
            // not on this thread, so parking is fine. It wakes when the
            // stores are published or withdrawn (and every few seconds, in
            // case a wake-up was for something else) and brings the
            // extended subscription in line with them.
            let mut refusal_logged = false;
            loop {
                let wanted = crate::store_writers::is_configured();
                let subscribed = EXTENDED_FILE_EVENTS.load(Ordering::Acquire);
                match extended_subscription_step(wanted, subscribed) {
                    ExtendedStep::Subscribe => match client.subscribe(&extended) {
                        Ok(()) => {
                            EXTENDED_FILE_EVENTS.store(true, Ordering::Release);
                            refusal_logged = false;
                            info!("ES client subscribed to TRUNCATE/LINK/CLONE/EXCHANGEDATA (stores published)");
                        }
                        Err(e) => {
                            if !refusal_logged {
                                refusal_logged = true;
                                warn!(
                                    "ES subscribe to TRUNCATE/LINK/CLONE/EXCHANGEDATA failed: {:?}",
                                    e
                                );
                            }
                        }
                    },
                    ExtendedStep::Unsubscribe => match client.unsubscribe(&extended) {
                        Ok(()) => {
                            EXTENDED_FILE_EVENTS.store(false, Ordering::Release);
                            refusal_logged = false;
                            info!("ES client unsubscribed from TRUNCATE/LINK/CLONE/EXCHANGEDATA (stores withdrawn)");
                        }
                        Err(e) => {
                            // Still delivered: the flag stays, the handler
                            // records nothing while no store is published.
                            if !refusal_logged {
                                refusal_logged = true;
                                warn!(
                                    "ES unsubscribe from TRUNCATE/LINK/CLONE/EXCHANGEDATA failed: {:?}",
                                    e
                                );
                            }
                        }
                    },
                    ExtendedStep::Keep => {}
                }
                std::thread::park_timeout(EXTENDED_RECHECK);
            }
        }

        /// Cold credential-file opens: a second client for `NOTIFY_OPEN` on
        /// the cold credential set only (`crate::credential_opens`).
        /// Separate from the main client because target-path muting is
        /// inverted here: only opens under the muted prefixes are delivered,
        /// and inverting the main client's muting would starve its
        /// CREATE/WRITE/CLOSE stream. With no path muted the inverted client
        /// would deliver nothing, never every open on the machine, so a
        /// failed mute fails closed.
        fn run_credential_open_client(process_table: Arc<DashMap<u32, EsProcessInfo>>) {
            let watch_prefixes = || {
                crate::credential_opens::kernel_watch_prefixes(
                    &crate::credential_opens::user_homes(),
                )
            };
            let prefixes = watch_prefixes();
            if prefixes.is_empty() {
                // No prefix to watch is no refusal: the record keeps reading
                // the client by its counts.
                set_state(&CREDENTIAL_OPEN_CLIENT, EsClientState::Unknown);
                warn!("ES credential-open client: no credential path to watch; not subscribing");
                return;
            }
            let create = || {
                let process_table = AssertUnwindSafe(Arc::clone(&process_table));
                let handler = move |_client: &mut Client<'_>, msg: endpoint_sec::Message| {
                    if let Some(Event::NotifyOpen(open)) = msg.event() {
                        use crate::credential_opens::{ImageSource, Opener};
                        let process = msg.process();
                        let file = open.file();
                        let path = file.path().to_string_lossy();
                        let exe = process.executable().path().to_string_lossy();
                        let pid = process.audit_token().pid() as u32;
                        let pid_of = |token: Option<endpoint_sec::AuditToken>| {
                            token.and_then(|token| u32::try_from(token.pid()).ok())
                        };
                        let mut opener = Opener::new(exe, ImageSource::OpenEvent);
                        opener.acted_for = es_lineage::opener_acted_for(
                            pid,
                            pid_of(process.responsible_audit_token()),
                            pid_of(process.parent_audit_token()),
                            |pid| {
                                let row = process_table.get(&pid)?;
                                Some((row.known_since, row.known()))
                            },
                        );
                        crate::credential_opens::record_open(
                            pid,
                            Some(process.audit_token().euid()),
                            opener,
                            &path,
                        );
                    }
                };
                Client::new(handler).map_err(|e| Refusal {
                    reason: refusal_of(e),
                    cause: "ES credential-open client creation failed",
                    error: format!("{:?}", e),
                })
            };
            let mut muted = 0usize;
            let _client = retry_until_configured(
                create,
                // The paths are read again at each attempt.
                credential_open_configure(watch_prefixes, prefixes, &mut muted),
                |state| set_state(&CREDENTIAL_OPEN_CLIENT, state),
                |refusal, news, wait| log_refusal(refusal, news, wait),
                std::thread::sleep,
            );
            // Held while the thread parks below: only a panic drops it.
            let _running = RunningMark::set(&CREDENTIAL_OPEN_CLIENT);
            info!(
                "ES credential-open client subscribed to NOTIFY_OPEN on {} cold credential prefixes",
                muted
            );
            loop {
                std::thread::park();
            }
        }

        fn detect_macos_version() -> Option<(u32, u32)> {
            let output = std::process::Command::new("sw_vers")
                .arg("-productVersion")
                .output()
                .ok()?;
            let version_str = String::from_utf8_lossy(&output.stdout);
            let parts: Vec<&str> = version_str.trim().split('.').collect();
            let major = parts.first()?.parse::<u32>().ok()?;
            let minor = parts
                .get(1)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            Some((major, minor))
        }

        pub fn get_process_info(&self, pid: u32) -> Option<EsProcessInfo> {
            self.process_table.get(&pid).map(|e| e.value().clone())
        }

        pub fn is_available(&self) -> bool {
            self.available.load(Ordering::Acquire)
        }

        /// The client is meant to come up (supported macOS): until it does,
        /// what it would measure is missing, not absent.
        pub fn expected(&self) -> bool {
            self.unsupported.is_none()
        }

        /// The client's state now: Enabled once it subscribed, Disabled with
        /// the error while creation or subscription fails (retried), Pending
        /// while `es_new_client` has not returned yet.
        pub fn init_status(&self) -> String {
            if let Some(msg) = &self.unsupported {
                return msg.clone();
            }
            if self.available.load(Ordering::Acquire) {
                return format!(
                    "Enabled: macOS {} with ES process + file + task-port tracking (FORK/EXEC/EXIT + GET_TASK/GET_TASK_READ + CREATE/WRITE/CLOSE/RENAME/UNLINK)",
                    self.version_str
                );
            }
            match self.last_error.load_full() {
                Some(err) => format!(
                    "Disabled: ES client failed on macOS {}: {} (retrying; needs the entitlement, root and Full Disk Access)",
                    self.version_str, err
                ),
                None => format!(
                    "Pending: ES client not subscribed yet on macOS {} (its Full Disk Access check can take minutes after an install)",
                    self.version_str
                ),
            }
        }

        pub fn process_count(&self) -> usize {
            self.process_table.len()
        }

        pub fn get_file_attribution(&self, path: &str) -> Option<(u32, String, String)> {
            // ES records canonical paths (e.g. /private/tmp/...) while notify
            // may deliver user-provided paths (e.g. /tmp/...).  Try the raw
            // path first, then fall back to the canonicalized form.
            if let Some(hit) = self.lookup_file_attr(path) {
                return Some(hit);
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                let canonical_str = canonical.to_string_lossy();
                if canonical_str.as_ref() != path {
                    return self.lookup_file_attr(&canonical_str);
                }
            }
            None
        }

        fn lookup_file_attr(&self, key: &str) -> Option<(u32, String, String)> {
            let entry = self.file_attribution_table.get(key)?;
            let attr = entry.value();
            if attr.recorded_at.elapsed().as_secs() > FILE_ATTR_TTL_SECS {
                return None;
            }
            Some((
                attr.pid,
                attr.process_name.clone(),
                attr.process_path.clone(),
            ))
        }

        pub fn file_attribution_count(&self) -> usize {
            self.file_attribution_table.len()
        }

        pub fn file_event_stats(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
            let c = &self.file_event_counters;
            (
                c.create_received.load(Ordering::Relaxed),
                c.create_dest_some.load(Ordering::Relaxed),
                c.create_dest_none.load(Ordering::Relaxed),
                c.write_received.load(Ordering::Relaxed),
                c.close_received.load(Ordering::Relaxed),
                c.close_modified.load(Ordering::Relaxed),
                c.rename_received.load(Ordering::Relaxed),
                c.unlink_received.load(Ordering::Relaxed),
                c.other_event.load(Ordering::Relaxed),
            )
        }

        pub fn dump_file_attribution_paths(&self, max: usize) -> Vec<(String, u32, String)> {
            self.file_attribution_table
                .iter()
                .take(max)
                .map(|e| {
                    let v = e.value();
                    (e.key().clone(), v.pid, v.process_path.clone())
                })
                .collect()
        }

        /// Targeted session resolution: iterate ES-known PIDs and probe their
        /// sockets via libproc until the matching session is found.  Much faster
        /// than a full `scan_all_process_sockets()` because we only visit PIDs
        /// the kernel told us about and short-circuit on the first match.
        #[cfg(target_os = "macos")]
        pub fn get_l7_for_session(&self, session: &crate::sessions::Session) -> Option<SessionL7> {
            use crate::l7_macos;

            if !self.is_available() {
                return None;
            }

            // One shared libproc socket snapshot answers the lookup instead
            // of a sweep of every ES-known pid's socket fds per call. That
            // sweep ran on the packet task for each new session and again
            // for every parked entry on each populate pass; it was the
            // dominant helper cost on macOS (measured 2026-09-19).
            let pid = l7_macos::quick_lookup_session_pid(session)?;
            self.l7_for_pid(pid)
        }

        /// Whether the table records, for the process that was `pid` at
        /// `since`, an image newer than `since` (`es_epoch`): one table read,
        /// no system call.
        pub fn exec_newer_than(&self, pid: u32, since: Instant) -> bool {
            self.process_table
                .get(&pid)
                .is_some_and(|row| row.epoch().newer_than(since))
        }

        /// The process as the table records it now: image, arguments and
        /// lineage. What the eager path resolves once libproc has named the
        /// pid, and what an L7 cache entry is re-read from after an exec.
        pub fn l7_for_pid(&self, pid: u32) -> Option<SessionL7> {
            Some(self.process_table.get(&pid)?.session_l7(pid))
        }

        pub fn enrich_session_l7(&self, pid: u32, base_l7: &mut SessionL7) {
            if let Some(info) = self.process_table.get(&pid) {
                let info = info.value();
                if base_l7.process_path.is_empty() || base_l7.process_path.starts_with("/proc/") {
                    base_l7.process_path = info.process_path.clone();
                }
                if base_l7.process_name.is_empty() || base_l7.process_name.starts_with("pid-") {
                    base_l7.process_name = info.process_name.clone();
                }
                if base_l7.username.is_empty() || base_l7.username.starts_with("uid-") {
                    base_l7.username = info.username.clone();
                }
                if base_l7.cmd.is_empty() && !info.args.is_empty() {
                    base_l7.cmd = info.args.clone();
                }
                if base_l7.cwd.is_none() {
                    base_l7.cwd = info.cwd.clone();
                }
                if base_l7.parent_process_name.is_empty() {
                    base_l7.parent_pid = info.parent_pid();
                    base_l7.parent_process_name = info.parent_process_name.clone();
                    base_l7.parent_process_path = info.parent_process_path.clone();
                    base_l7.parent_cmd = info.parent_args.clone();
                }
                if base_l7.grandparent_process_name.is_empty() {
                    base_l7.grandparent_pid = info.grandparent_pid;
                    base_l7.grandparent_process_name = info.grandparent_process_name.clone();
                    base_l7.grandparent_process_path = info.grandparent_process_path.clone();
                    base_l7.grandparent_cmd = info.grandparent_args.clone();
                }
                base_l7.note_ancestor_scripts();
            }
        }
    }

    /// A row names the scripts its ancestors run, as the process list does:
    /// on macOS most sessions are answered from the table.
    #[cfg(test)]
    #[test]
    fn a_row_names_the_scripts_of_its_ancestors() {
        let argv = |words: &[&str]| words.iter().map(|word| word.to_string()).collect();
        let row = EsProcessInfo {
            pid: 300,
            ppid: 200,
            uid: 501,
            process_name: "node".into(),
            process_path: "/opt/homebrew/bin/node".into(),
            cwd: None,
            args: argv(&["node", "scripts/check.cjs"]),
            username: "me".into(),
            start_time: 0,
            code_signing_flags: 0,
            is_platform_binary: false,
            signing_id: String::new(),
            team_id: String::new(),
            parent_process_name: "bash".into(),
            parent_process_path: "/bin/bash".into(),
            parent_args: argv(&["/bin/bash", "/tmp/run.sh"]),
            grandparent_pid: Some(100),
            grandparent_process_name: "node".into(),
            grandparent_process_path: "/opt/homebrew/bin/node".into(),
            grandparent_args: argv(&["node", "/Users/me/.paseo/worker.mjs", "--worker"]),
            known_since: Instant::now(),
            image_since: Instant::now(),
        };
        let l7 = row.session_l7(300);
        assert_eq!(l7.parent_script_path.as_deref(), Some("/tmp/run.sh"));
        assert_eq!(
            l7.grandparent_script_path.as_deref(),
            Some("/Users/me/.paseo/worker.mjs")
        );
        assert!(l7.spawned_from_tmp);
    }

    // FlodbaddL7Es only holds Arc<DashMap> and Arc<AtomicBool>, which are
    // themselves Send + Sync. The !Send Client lives exclusively on the
    // dedicated es-client thread and is never accessed from the struct.
    unsafe impl Send for FlodbaddL7Es {}
    unsafe impl Sync for FlodbaddL7Es {}

    pub fn global() -> &'static FlodbaddL7Es {
        static INSTANCE: OnceCell<FlodbaddL7Es> = OnceCell::new();
        INSTANCE.get_or_init(FlodbaddL7Es::init)
    }

    pub fn dropped_message_gaps() -> u64 {
        GLOBAL_SEQ_GAPS.load(Ordering::Relaxed)
    }

    pub fn extended_file_events() -> bool {
        EXTENDED_FILE_EVENTS.load(Ordering::Acquire)
    }

    pub fn get_init_status() -> String {
        global().init_status()
    }
}

#[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
mod macos {
    #![allow(dead_code)]
    use super::*;

    #[derive(Clone, Debug)]
    pub struct EsProcessInfo;

    pub struct FlodbaddL7Es;

    impl FlodbaddL7Es {
        pub fn get_l7_for_session(&self, _session: &crate::sessions::Session) -> Option<SessionL7> {
            None
        }

        pub fn get_process_info(&self, _pid: u32) -> Option<EsProcessInfo> {
            None
        }

        pub fn exec_newer_than(&self, _pid: u32, _since: Instant) -> bool {
            false
        }

        pub fn l7_for_pid(&self, _pid: u32) -> Option<SessionL7> {
            None
        }

        pub fn is_available(&self) -> bool {
            false
        }

        pub fn init_status(&self) -> &str {
            "Not available: Endpoint Security requires macOS with 'endpointsecurity' feature"
        }

        pub fn process_count(&self) -> usize {
            0
        }

        pub fn get_file_attribution(&self, _path: &str) -> Option<(u32, String, String)> {
            None
        }

        pub fn file_attribution_count(&self) -> usize {
            0
        }

        pub fn file_event_stats(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
            (0, 0, 0, 0, 0, 0, 0, 0, 0)
        }

        pub fn dump_file_attribution_paths(&self, _max: usize) -> Vec<(String, u32, String)> {
            Vec::new()
        }

        pub fn enrich_session_l7(&self, _pid: u32, _base_l7: &mut SessionL7) {}
    }

    pub fn global() -> &'static FlodbaddL7Es {
        static INSTANCE: FlodbaddL7Es = FlodbaddL7Es;
        &INSTANCE
    }

    pub fn get_init_status() -> &'static str {
        global().init_status()
    }
}

pub use macos::EsProcessInfo;

pub fn get_l7_for_session(session: &crate::sessions::Session) -> Option<SessionL7> {
    #[cfg(target_os = "macos")]
    {
        macos::global().get_l7_for_session(session)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = session;
        None
    }
}

pub fn get_process_info(pid: u32) -> Option<EsProcessInfo> {
    macos::global().get_process_info(pid)
}

pub fn enrich_session_l7(pid: u32, base_l7: &mut SessionL7) {
    macos::global().enrich_session_l7(pid, base_l7);
}

// A test's own process table, read before the kernel's: a unit test stands
// in for the handler (`record_fork_for_tests` / `record_exec_for_tests`) and
// the L7 caches read it through the same `exec_newer_than` / `l7_for_pid`
// they read the kernel table through. Per thread, as the credential-open
// table's, so parallel tests never see each other's rows; compiled in every
// build like the other test hooks.
thread_local! {
    static TEST_TABLE: RefCell<Option<HashMap<u32, (ImageEpoch, SessionL7)>>> =
        const { RefCell::new(None) };
}

/// Test hook: until the guard drops, this thread's `exec_newer_than` and
/// `l7_for_pid` read a table of its own, filled by `record_fork_for_tests`
/// and `record_exec_for_tests`.
pub fn isolated_table_for_tests() -> IsolatedTableGuard {
    TEST_TABLE.with(|table| *table.borrow_mut() = Some(HashMap::new()));
    IsolatedTableGuard
}

/// Drops this thread's own table (`isolated_table_for_tests`).
pub struct IsolatedTableGuard;

impl Drop for IsolatedTableGuard {
    fn drop(&mut self) {
        TEST_TABLE.with(|table| *table.borrow_mut() = None);
    }
}

/// Test-only: the fork arm's row for `pid`, `l7` standing for the forker's
/// image the child carries until its exec.
pub fn record_fork_for_tests(pid: u32, l7: SessionL7) {
    TEST_TABLE.with(|table| {
        let mut table = table.borrow_mut();
        let table = table
            .as_mut()
            .expect("record_fork_for_tests needs isolated_table_for_tests");
        table.insert(pid, (ImageEpoch::fork(Instant::now()), l7));
    });
}

/// Test-only: the exec arm's row for `pid`, with the same epoch rule as the
/// handler: the row already held keeps its `known_since` when it names the
/// parent `l7` names.
pub fn record_exec_for_tests(pid: u32, l7: SessionL7) {
    TEST_TABLE.with(|table| {
        let mut table = table.borrow_mut();
        let table = table
            .as_mut()
            .expect("record_exec_for_tests needs isolated_table_for_tests");
        let own_row = table
            .get(&pid)
            .map(|(epoch, row)| (row.parent_pid.unwrap_or(0), epoch.known_since));
        let epoch = ImageEpoch::exec(own_row, l7.parent_pid, Instant::now());
        table.insert(pid, (epoch, l7));
    });
}

/// Whether the Endpoint Security process table records, for the process that
/// was `pid` at `since`, an image newer than `since`: it exec'd after a reader
/// stamped `since` read it, and that reader may hold its previous image. One
/// table read, no system call; `false` without a table (other platforms, no
/// client) or for a pid the table never saw.
pub fn exec_newer_than(pid: u32, since: Instant) -> bool {
    if let Some(answer) = TEST_TABLE.with(|table| {
        table.borrow().as_ref().map(|rows| {
            rows.get(&pid)
                .is_some_and(|(epoch, _)| epoch.newer_than(since))
        })
    }) {
        return answer;
    }
    macos::global().exec_newer_than(pid, since)
}

/// The process as the Endpoint Security table records it now (image,
/// arguments, lineage), `None` where no table holds the pid.
pub fn l7_for_pid(pid: u32) -> Option<SessionL7> {
    if let Some(answer) = TEST_TABLE.with(|table| {
        table
            .borrow()
            .as_ref()
            .map(|rows| rows.get(&pid).map(|(_, l7)| l7.clone()))
    }) {
        return answer;
    }
    macos::global().l7_for_pid(pid)
}

pub fn is_available() -> bool {
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::global().is_available()
    }

    #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
    {
        false
    }
}

/// Times the main client's message sequence skipped (the kernel dropped
/// messages for it), since the process started. 0 without a client.
pub fn dropped_message_gaps() -> u64 {
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::dropped_message_gaps()
    }

    #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
    {
        0
    }
}

/// Whether the main client delivers TRUNCATE / LINK / CLONE / EXCHANGEDATA
/// besides its first set of file events. `false` without a client: an absent
/// capability, nothing is delivered at all.
pub fn extended_file_events() -> bool {
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::extended_file_events()
    }

    #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
    {
        false
    }
}

/// Whether this build's Endpoint Security client is meant to run here (macOS
/// 13+, built with `endpointsecurity`), whether or not it has subscribed yet.
/// `false` elsewhere: no client is expected, so nothing it would measure is
/// missing (the conservative answer for [`crate::fim`]'s unmeasured-writer
/// flag, which only ever lowers confidence in an absent writer).
pub fn es_expected() -> bool {
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::global().expected()
    }

    #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
    {
        false
    }
}

pub fn init_and_log_status() {
    let available = is_available();
    if available {
        info!(
            "ES process + file tracking ENABLED - process and file attribution from Endpoint Security framework"
        );
    } else {
        #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
        {
            tracing::warn!(
                "ES process + file tracking not available yet ({}) - attribution uses the sysinfo/lsof fallback until it is",
                es_support()
            );
        }
        #[cfg(not(all(target_os = "macos", feature = "endpointsecurity")))]
        {
            info!(
                "ES process + file tracking not available on this platform (non-macOS or feature disabled)"
            );
        }
    }
}

pub fn es_support() -> String {
    #[cfg(not(target_os = "macos"))]
    {
        return "Not supported: Endpoint Security requires macOS".to_string();
    }

    #[cfg(all(target_os = "macos", not(feature = "endpointsecurity")))]
    {
        return "Not enabled: compiled without 'endpointsecurity' feature flag".to_string();
    }

    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    {
        macos::get_init_status().to_string()
    }
}

pub fn process_count() -> usize {
    macos::global().process_count()
}

pub fn get_file_attribution(path: &str) -> Option<(u32, String, String)> {
    macos::global().get_file_attribution(path)
}

pub fn file_attribution_count() -> usize {
    macos::global().file_attribution_count()
}

/// `(create, create_dest_some, create_dest_none, write, close, close_modified, rename, unlink, other)`.
pub fn file_event_stats() -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
    macos::global().file_event_stats()
}

pub fn dump_file_attribution_paths(max: usize) -> Vec<(String, u32, String)> {
    macos::global().dump_file_attribution_paths(max)
}

#[cfg(test)]
mod es_lineage_tests {
    //! The parent selection of the Endpoint Security handler, without
    //! Endpoint Security: a `HashMap` stands in for the process table and
    //! `apply_fork` / `apply_exec` write the rows the handler writes.
    use super::es_lineage::*;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    type Table = HashMap<u32, KnownProcess>;

    fn row_from(lineage: Lineage, path: &str, args: &[&str]) -> KnownProcess {
        KnownProcess {
            ppid: lineage.ppid.unwrap_or(0),
            path: path.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            parent_name: lineage.parent_name,
            parent_path: lineage.parent_path,
            parent_args: lineage.parent_args,
            grandparent_pid: lineage.grandparent_pid,
            grandparent_name: lineage.grandparent_name,
            grandparent_path: lineage.grandparent_path,
            grandparent_args: lineage.grandparent_args,
        }
    }

    /// The fork arm: the forker's image is the child's image until its exec.
    fn apply_fork(table: &mut Table, forker: u32, child: u32) -> Lineage {
        let forker_path = table
            .get(&forker)
            .map(|r| r.path.clone())
            .unwrap_or_default();
        let lineage = fork_lineage(child, forker, &forker_path, |pid| table.get(&pid).cloned());
        table.insert(child, row_from(lineage.clone(), &forker_path, &[]));
        lineage
    }

    /// The exec arm, with the kernel reporting `creator` as the original
    /// parent and `current` as the parent now.
    fn apply_exec(table: &mut Table, pid: u32, creator: u32, current: u32, image: &str) -> Lineage {
        let facts = ExecKernelFacts {
            pid,
            original_ppid: creator,
            parent_token_pid: Some(current),
            ppid: current,
        };
        let lineage = exec_lineage(&facts, |p| table.get(&p).cloned(), |_| None);
        table.insert(pid, row_from(lineage.clone(), image, &[image]));
        lineage
    }

    fn seed(table: &mut Table, pid: u32, ppid: u32, image: &str) {
        table.insert(
            pid,
            KnownProcess {
                ppid,
                path: image.to_string(),
                args: vec![image.to_string()],
                ..KnownProcess::default()
            },
        );
    }

    /// The lineage gate's chain: python -> edl_p (a shell) -> edl_c. Each
    /// exec names the process that forked it, never itself, and the
    /// grandparent is the parent's parent.
    #[test]
    fn an_exec_names_its_forker_never_itself() {
        let mut t = Table::new();
        seed(&mut t, 100, 50, "/usr/bin/python3");
        apply_fork(&mut t, 100, 200);
        let shell = apply_exec(&mut t, 200, 100, 100, "/work/edl_p");
        assert_eq!(shell.ppid, Some(100));
        assert_eq!(shell.parent_path, "/usr/bin/python3");
        assert_eq!(shell.grandparent_pid, Some(50));

        apply_fork(&mut t, 200, 300);
        let child = apply_exec(&mut t, 300, 200, 200, "/work/edl_c");
        assert_eq!(child.ppid, Some(200));
        assert_eq!(child.parent_name, "edl_p");
        assert_eq!(child.parent_path, "/work/edl_p");
        assert_eq!(child.parent_args, vec!["/work/edl_p".to_string()]);
        assert_eq!(child.grandparent_pid, Some(100));
        assert_eq!(child.grandparent_path, "/usr/bin/python3");
    }

    /// The pre-2.0.5 shape: the exec'ing process is the message's process,
    /// so every pid the message offers can be the exec'ing pid itself. None
    /// of them is a parent.
    #[test]
    fn a_self_referential_parent_is_no_parent() {
        let facts = ExecKernelFacts {
            pid: 200,
            original_ppid: 200,
            parent_token_pid: Some(200),
            ppid: 200,
        };
        assert_eq!(exec_parent_pid(&facts, Some(200)), None);
        let lineage = exec_lineage(&facts, |_| None, |_| Some("/bin/zsh".into()));
        assert_eq!(lineage, Lineage::default());
    }

    /// A shell that execs in place keeps its parent, and its previous image
    /// is not that parent.
    #[test]
    fn an_exec_in_place_keeps_the_parent_and_not_the_previous_image() {
        let mut t = Table::new();
        seed(&mut t, 100, 1, "/usr/bin/login");
        apply_fork(&mut t, 100, 200);
        apply_exec(&mut t, 200, 100, 100, "/bin/bash");
        let again = apply_exec(&mut t, 200, 100, 100, "/usr/bin/python3");
        assert_eq!(again.ppid, Some(100));
        assert_eq!(again.parent_path, "/usr/bin/login");
        assert_ne!(again.parent_path, "/bin/bash");
    }

    /// The creator exited before the child exec'd: the kernel's current
    /// parent is launchd, the creator stays the parent, named from the row
    /// the fork arm wrote.
    #[test]
    fn a_reparented_child_keeps_its_creator() {
        let mut t = Table::new();
        seed(&mut t, 100, 1, "/opt/homebrew/bin/claude");
        apply_fork(&mut t, 100, 200);
        t.remove(&100);
        let lineage = apply_exec(&mut t, 200, 100, 1, "/usr/bin/curl");
        assert_eq!(lineage.ppid, Some(100));
        assert_eq!(lineage.parent_path, "/opt/homebrew/bin/claude");

        // Without an original ppid the fork row still beats launchd.
        let facts = ExecKernelFacts {
            pid: 200,
            original_ppid: 0,
            parent_token_pid: Some(1),
            ppid: 1,
        };
        assert_eq!(exec_parent_pid(&facts, Some(100)), Some(100));
        assert_eq!(exec_parent_pid(&facts, None), Some(1));
    }

    /// A row left by an earlier occupant of the pid (its exit was never
    /// seen) names another parent: the kernel's creator wins and the stale
    /// row lends nothing.
    #[test]
    fn a_stale_row_for_the_pid_lends_nothing() {
        let mut t = Table::new();
        seed(&mut t, 300, 1, "/tmp/stale/launcher");
        apply_fork(&mut t, 300, 200);
        let facts = ExecKernelFacts {
            pid: 200,
            original_ppid: 100,
            parent_token_pid: Some(100),
            ppid: 100,
        };
        let lineage = exec_lineage(
            &facts,
            |p| t.get(&p).cloned(),
            |p| (p == 100).then(|| "/Applications/Cursor.app/Contents/MacOS/Cursor".into()),
        );
        assert_eq!(lineage.ppid, Some(100));
        assert_eq!(
            lineage.parent_path,
            "/Applications/Cursor.app/Contents/MacOS/Cursor"
        );
        assert_eq!(lineage.grandparent_pid, None);
        assert!(lineage.grandparent_path.is_empty());
    }

    /// The fork arm's grandparent is the forker's parent, not the forker.
    #[test]
    fn a_fork_names_the_forkers_parent_as_grandparent() {
        let mut t = Table::new();
        seed(&mut t, 50, 1, "/bin/zsh");
        apply_fork(&mut t, 50, 100);
        apply_exec(&mut t, 100, 50, 50, "/usr/bin/python3");
        let lineage = apply_fork(&mut t, 100, 200);
        assert_eq!(lineage.ppid, Some(100));
        assert_eq!(lineage.parent_path, "/usr/bin/python3");
        assert_eq!(lineage.grandparent_pid, Some(50));
        assert_eq!(lineage.grandparent_path, "/bin/zsh");
        assert_eq!(fork_lineage(7, 7, "/bin/sh", |_| None), Lineage::default());
    }

    /// A credential file's reader acts for the application the system holds
    /// responsible for it and for the program that started it, each once and
    /// only with a name.
    #[test]
    fn a_reader_is_named_with_the_programs_it_acts_for() {
        use crate::credential_opens::{ActedFor, ActedForReason, ImageSource};
        const TERMINAL: &str = "/Applications/Terminal.app/Contents/MacOS/Terminal";
        let started = Instant::now();
        let row = |after, ppid, path: &str, parent_path: &str| {
            let row = KnownProcess {
                ppid,
                path: path.to_string(),
                parent_path: parent_path.to_string(),
                ..KnownProcess::default()
            };
            (started + Duration::from_secs(after), row)
        };
        let table = HashMap::from([
            (400, row(0, 1, TERMINAL, "/sbin/launchd")),
            (690, row(0, 400, "/bin/zsh", TERMINAL)),
            (700, row(5, 690, "/bin/cat", "/bin/zsh")),
            (800, row(6, 1, "/usr/bin/later", "/sbin/launchd")),
        ]);
        let asked = |pid, responsible, parent| {
            opener_acted_for(pid, responsible, parent, |pid| table.get(&pid).cloned())
        };
        let program = |pid, path: &str, reason| ActedFor {
            pid,
            process_path: path.to_string(),
            reason,
            image_source: ImageSource::ProcessRecord,
        };
        let terminal = program(400, TERMINAL, ActedForReason::Responsible);
        let shell = program(690, "/bin/zsh", ActedForReason::Parent);
        let both = [terminal.clone(), shell.clone()];
        assert_eq!(asked(700, Some(400), Some(690)), both);
        let (terminal, shell) = ([terminal], [shell]);
        // The system names the process itself when nothing else is.
        assert_eq!(asked(700, Some(700), Some(690)), shell);
        assert_eq!(asked(700, None, None), shell);
        // Responsible and parent in one.
        assert_eq!(asked(690, Some(400), Some(400)), terminal);
        // launchd's own child, and a program without a row.
        assert!(asked(400, Some(400), Some(1)).is_empty());
        assert_eq!(asked(700, Some(999), None), shell);
        // The responsible one has ended, and a later process has its pid.
        assert_eq!(asked(700, Some(800), None), shell);
        // A reader the table does not hold: its parent by the message, and no
        // responsible one, whose age cannot be compared.
        assert_eq!(asked(701, Some(400), Some(690)), shell);
        assert!(asked(701, Some(701), Some(999)).is_empty());
    }

    /// A parent the table never saw is named by its pid's holder only when
    /// that holder is no younger than the child.
    #[test]
    fn a_later_holder_of_the_parents_pid_is_not_the_parent() {
        use std::cell::Cell;
        let image = || Some("/bin/zsh".to_string());
        let named = |child, holder| parent_holder_image(child, || holder, image);
        assert_eq!(named(Some(2_000), Some(1_000)), image());
        assert_eq!(named(Some(2_000), Some(2_000)), image());
        assert_eq!(named(Some(2_000), Some(2_001)), None);
        assert_eq!(named(Some(2_000), None), None);
        assert_eq!(named(None, Some(1_000)), None);
        // The parent exits while its image is read.
        let asked = Cell::new(0);
        let replaced = || {
            asked.set(asked.get() + 1);
            Some(if asked.get() == 1 { 1_000 } else { 9_000 })
        };
        assert_eq!(parent_holder_image(Some(2_000), replaced, image), None);
    }
}

#[cfg(test)]
mod es_epoch_tests {
    //! The epoch rule the L7 caches invalidate on, without Endpoint
    //! Security.
    use super::es_epoch::ImageEpoch;
    use std::time::{Duration, Instant};

    fn instants() -> (Instant, Instant, Instant) {
        let t0 = Instant::now();
        (
            t0,
            t0 + Duration::from_millis(10),
            t0 + Duration::from_millis(20),
        )
    }

    /// A reader that read the fork row holds the forker's image: the exec
    /// recorded after it is newer. A reader that read after the exec is not
    /// stale, and a fork row is never newer than anything.
    #[test]
    fn an_exec_after_the_read_is_newer_a_fork_row_never_is() {
        let (forked, read, exec) = instants();
        let fork_row = ImageEpoch::fork(forked);
        assert!(!fork_row.newer_than(read));
        assert!(!fork_row.newer_than(forked));

        let exec_row = ImageEpoch::exec(Some((100, forked)), Some(100), exec);
        assert_eq!(exec_row.known_since, forked);
        assert!(exec_row.newer_than(read));
        assert!(exec_row.newer_than(forked));
        assert!(!exec_row.newer_than(exec));
        assert!(!exec_row.newer_than(exec + Duration::from_millis(1)));
    }

    /// A row created after the read is a later occupant of the pid: its
    /// exec is not an exec of the process the reader read.
    #[test]
    fn a_later_occupant_of_the_pid_is_not_newer() {
        let (read, forked, exec) = instants();
        let occupant = ImageEpoch::exec(Some((100, forked)), Some(100), exec);
        assert_eq!(occupant.known_since, forked);
        assert!(!occupant.newer_than(read));
        assert!(occupant.newer_than(forked));
    }

    /// The row held for the pid lends its `known_since` only when it names
    /// the parent the exec names; a row naming another parent is an earlier
    /// occupant's, a row naming none and no row at all start a new epoch.
    #[test]
    fn the_known_since_carries_only_from_a_row_naming_the_same_parent() {
        let (forked, _, exec) = instants();
        assert_eq!(
            ImageEpoch::exec(Some((100, forked)), Some(100), exec).known_since,
            forked
        );
        assert_eq!(
            ImageEpoch::exec(Some((300, forked)), Some(100), exec).known_since,
            exec
        );
        assert_eq!(
            ImageEpoch::exec(Some((0, forked)), Some(100), exec).known_since,
            exec
        );
        assert_eq!(
            ImageEpoch::exec(Some((100, forked)), None, exec).known_since,
            exec
        );
        assert_eq!(ImageEpoch::exec(None, Some(100), exec).known_since, exec);
    }

    /// The test table applies the same rule through the public readers.
    #[test]
    fn the_test_table_answers_through_the_public_readers() {
        use crate::sessions::SessionL7;
        let _guard = super::isolated_table_for_tests();
        let pid = 4_000_010;
        let fork_image = SessionL7 {
            pid,
            process_path: "/opt/daemon/stand-in".into(),
            parent_pid: Some(100),
            ..Default::default()
        };
        super::record_fork_for_tests(pid, fork_image);
        std::thread::sleep(Duration::from_millis(2));
        let read = Instant::now();
        assert!(!super::exec_newer_than(pid, read));
        assert_eq!(
            super::l7_for_pid(pid).map(|l7| l7.process_path),
            Some("/opt/daemon/stand-in".to_string())
        );

        std::thread::sleep(Duration::from_millis(2));
        let exec_image = SessionL7 {
            pid,
            process_path: "/usr/bin/curl".into(),
            parent_pid: Some(100),
            ..Default::default()
        };
        super::record_exec_for_tests(pid, exec_image);
        assert!(super::exec_newer_than(pid, read));
        assert!(!super::exec_newer_than(pid, Instant::now()));
        assert_eq!(
            super::l7_for_pid(pid).map(|l7| l7.process_path),
            Some("/usr/bin/curl".to_string())
        );
        // A pid the table never saw answers nothing.
        assert!(!super::exec_newer_than(pid + 1, read));
        assert!(super::l7_for_pid(pid + 1).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_es_returns_none_without_entitlement() {
        assert!(get_process_info(1).is_none());
    }

    #[test]
    fn test_es_support_string() {
        let support = es_support();
        assert!(!support.is_empty());
    }

    /// Validates that the ES client initializes when the binary is codesigned
    /// with the Endpoint Security entitlement and running as root.
    ///
    /// Run via: make macos_test   (codesigns automatically)
    /// Or manually:
    ///   cargo test --features endpointsecurity,fim --no-run
    ///   codesign --force --sign - --entitlements ../edamame_helper/macos/edamame_helper.entitlements target/debug/deps/flodbadd-*
    ///   sudo -E target/debug/deps/flodbadd-* test_es_entitlement_active --nocapture
    #[test]
    #[cfg(all(target_os = "macos", feature = "endpointsecurity"))]
    fn test_es_entitlement_active() {
        let running_as_root = uzers::get_effective_uid() == 0;
        if !running_as_root {
            eprintln!("SKIP: test_es_entitlement_active requires root (run via `make macos_test`)");
            return;
        }

        init_and_log_status();

        let available = is_available();
        let support = es_support();

        eprintln!("ES available: {}", available);
        eprintln!("ES support:   {}", support);

        if !available {
            eprintln!(
                "SKIP: ES client could not initialize (SIP enabled + no Developer ID cert). \
                 ES validation will run in CI."
            );
            return;
        }

        // Give ES a moment to populate the process table from the running system
        std::thread::sleep(std::time::Duration::from_secs(2));

        let proc_count = process_count();
        eprintln!("ES processes after 2s: {}", proc_count);
        assert!(
            proc_count > 0,
            "ES initialized but process table is empty after 2s -- \
             FORK/EXEC events not being received"
        );

        let my_pid = std::process::id();
        eprintln!(
            "Own PID: {}, ES lookup: {:?}",
            my_pid,
            get_process_info(my_pid)
        );
    }
}
