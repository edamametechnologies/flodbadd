// Cross-platform process-lifecycle monitoring stream (MONITORING ROLE
// ONLY: it observes, it never blocks or authorizes).
//
// Kernel-event backends push here from their existing sensor threads:
//   - macOS: Endpoint Security FORK/EXEC/EXIT + GET_TASK (l7_es.rs)
//   - Windows: NT Kernel Logger Process/Start|End, plus the Process/DCStart
//     rundown of what was already running when the session started (l7_etw.rs)
//   - Linux: sched_process_exec/fork/exit tracepoints (l7_ebpf.rs)
//
// The stream is notify-only and fail-open: a backend that cannot start
// simply never pushes, and consumers observe that through the counters.
// Nothing in this module blocks, authorizes, or calls out (no I/O, no
// RPC, no LLM) -- it is a bounded in-memory ring plus atomic counters.
//
// argv routinely carries secrets, so raw argv NEVER enters the ring --
// only a SHA-256 digest and the argument count. The per-process tables
// that some backends keep for attribution (e.g. `EsProcessInfo.args`)
// are separate, in-memory-only structures and are not part of this
// stream.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use undeadlock::{CustomMutex, CustomMutexExt};

/// Bounded ring size: a window for the consumer's cadence, not a store.
/// The core drains it every 10 s on both paths (its own ring standalone,
/// the helper's over `process_events_since` on the app path) and at each
/// detector tick. With 8,192 entries and ~300 events/s on a macOS host
/// (task-port reads, since coalesced at the sensor) the ring turned over in
/// ~27 s against a 60 s drain, so the exec records of short-lived processes
/// were evicted unread: 43.6 million evictions in 40 h and no kernel fact
/// on the writes of `sed`, `cat` or a Python heredoc (2026-11-04). At the
/// coalesced rate 16,384 entries hold several minutes.
pub const PROCESS_EVENT_RING_MAX: usize = 16_384;

/// The most processes the live record keeps events of ([`EventStream`]): a
/// host runs a few hundred to a few thousand. Past it, a new process is not
/// kept, and counted ([`LiveProcessEvents::refused_total`]).
pub const LIVE_PROCESSES_MAX: usize = 8_192;

/// The events the live record keeps per process: the one that began its
/// record (its fork, its rundown row, or an exec whose fork was not seen),
/// and the three newest after it, so its latest image and the exec that
/// loaded it.
pub const LIVE_EVENTS_PER_PROCESS: usize = 4;

/// The most events one read of the live record returns
/// ([`since_with_live`]), whole processes only.
pub const LIVE_EVENTS_READ_MAX: usize = PROCESS_EVENT_RING_MAX;

/// How far apart two readings of one process's start
/// ([`ProcessEvent::process_start_ms`], [`process_start_ms`]) may be for the
/// live record to read them as the same process: one second on every
/// platform. The readings are exact on macOS and Windows and whole seconds
/// on Linux (the boot time they derive from), so the bound is Linux's; on
/// macOS and Windows two holders of one pid whose starts fall within a
/// second share a record, which the consumer tells apart again when it
/// ingests their events. Mechanics of the clocks, not detection data.
pub const LIVE_START_TOLERANCE_MS: u64 = 1_000;

/// Whether two starts, when both were read, belong to different processes.
/// Unknown on either side decides nothing.
pub fn starts_differ(a: Option<u64>, b: Option<u64>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if a.abs_diff(b) > LIVE_START_TOLERANCE_MS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessEventKind {
    Exec,
    Fork,
    Exit,
    /// Cross-process memory access, observed: another process requested
    /// this target's task port (macOS `GET_TASK`) or an equivalent
    /// memory-access primitive. The requestor is the event's `pid`; the
    /// victim is `target_pid`.
    TaskAccess,
    /// Kernel-time egress intent (Linux cgroup-BPF `connect` / `sendmsg`
    /// observe hooks): the process opened a flow toward `net_dst`.
    NetConnect,
    /// The process was already running when the sensor's session started
    /// (Windows ETW `Process/DCStart` rundown): its pid, image and -- only
    /// when the sensor verified that the process now holding it is older
    /// than this one -- its parent. Not an exec: a process that predates the
    /// sensor has no exec in the stream, and without this its children's
    /// ancestry stopped one step short of it.
    Running,
}

/// Destination of a `NetConnect` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDestination {
    pub ip: String,
    pub port: u16,
    /// IP protocol number (6 TCP, 17 UDP).
    pub proto: u8,
}

/// One kernel-delivered process event. Fields that a platform cannot
/// vouch for are `None` (unmeasured) -- never fabricated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessEvent {
    /// Unix epoch milliseconds at kernel delivery (wall clock, same
    /// clock family as sessions and FIM events for temporal joins).
    pub timestamp_ms: u64,
    pub kind: ProcessEventKind,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub process_name: String,
    pub process_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_path: Option<String>,
    /// SHA-256 over the NUL-joined argv (raw argv is never kept); `None`
    /// when the platform did not deliver argv for this event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_len: Option<u32>,
    /// Kernel-vouched signing identity (macOS ES delivers these in the
    /// exec message itself; `None` on other platforms = unmeasured,
    /// per the no-permissive-fallback rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_platform_binary: Option<bool>,
    /// Interim, PATH-shaped platform mark: the image sits under a root the
    /// OS owns (Windows ETW: `%SystemRoot%` / Defender roots). This is NOT
    /// a kernel fact -- `is_platform_binary` stays `None` on such events so
    /// no benign credit can derive from a path. Consumers may use it only
    /// as a ring pre-filter hint and only when no measured publisher
    /// verdict exists.
    pub platform_path_marked: bool,
    /// `TaskAccess` only: the victim process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_process_path: Option<String>,
    /// `TaskAccess` only: how much the requester obtained, in PTRACE_MODE
    /// terms so every backend speaks the same vocabulary -- `1` (READ: a
    /// macOS read-only task port from `GET_TASK_READ`, Linux
    /// `PTRACE_MODE_READ`) or `2` (ATTACH: the macOS control port from
    /// `GET_TASK`, Linux `PTRACE_MODE_ATTACH` -- `/proc/<pid>/mem`,
    /// `process_vm_readv`, ptrace attach). `None` when the backend cannot
    /// tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_access_mode: Option<u32>,
    /// `TaskAccess` only: the raw request the backend graded into
    /// `task_access_mode` -- the Windows `OpenProcess` desired-access mask,
    /// the Linux PTRACE_MODE word (with its _FSCREDS / _REALCREDS / _NOAUDIT
    /// flags) -- so a grading question can be answered from the event itself
    /// rather than inferred from the grade. `None` where the backend has no
    /// mask (macOS Endpoint Security: the event type is the grade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_access_mask: Option<u32>,
    /// `NetConnect` only: where the process connected / sent to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_dst: Option<NetDestination>,
    /// The process's start as the kernel records it, in milliseconds since
    /// the Unix epoch: its start time (macOS), its start ticks with the boot
    /// time (Linux), its creation time (Windows). Unlike `timestamp_ms` it
    /// does not depend on when the event was delivered, so two readers of one
    /// process agree on it ([`process_start_ms`]), and it stays the same
    /// across an exec: two events that name the same pid and the same start
    /// describe the same process. `None` when the sensor could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_ms: Option<u64>,
    /// A process start event that names its parent itself (Windows): whether
    /// the process that created it is the one named as its parent. `None`
    /// where the parent is the creating process by construction (a fork) or
    /// the check does not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_verified: Option<bool>,
    /// A process start event that names its parent itself (Windows): the
    /// process that created it, as the event records its writer, when that
    /// is a process. It differs from the parent the event names when the
    /// creator started the process on another's behalf (the service that
    /// starts an elevated process for the shell that asked for it) or named
    /// another parent. `None` where the parent is the creating process by
    /// construction (a fork) or the writer is no process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_pid: Option<u32>,
    /// The creator's start, in milliseconds since the Unix epoch, as
    /// [`process_start_ms`] reads it, kept only when the process holding
    /// `creator_pid` when the event was handled is no younger than the
    /// child: a creator that had exited and whose pid went to a later
    /// process is unmeasured, never that process's start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_start_ms: Option<u64>,
    /// Which of the runtime switches the sensor was told to look for
    /// ([`set_runtime_switch_names`]: environment variables that make an
    /// agent's signed binary run a program it is given) the process's
    /// environment holds: each name looked for, and whether it is there.
    /// Names only, never a value: an environment holds secrets. Read from
    /// the exec (macOS Endpoint Security's exec message carries the
    /// environment the kernel received) and, for a process older than the
    /// sensor, from the process's own argument and environment area (the
    /// rundown). `None` where the environment was not read (a fork, Linux,
    /// Windows, an area the sensor could not read) or no name was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_switches: Option<BTreeMap<String, bool>>,
    /// The kernel's identity of the process image, read at the event
    /// (Linux: the inode, its generation and the device of `mm->exe_file`):
    /// for an `Exec`, the
    /// image the exec loaded; for a `TaskAccess`, the requester's image at
    /// the access. Two events name the same file exactly when their
    /// identities are equal, whatever path each was reached by. `None` where
    /// the sensor does not read it (macOS, Windows, other kinds) or the read
    /// failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_identity: Option<ImageIdentity>,
    /// For an `Exec` or a `Running` on Windows: whether `process_path` is
    /// the path Windows gave for the image. `Some(false)`: it gave none (the
    /// process exited before its start was read and its image load was not
    /// seen, or it has no image file), and `process_path` is the path the
    /// command line names, else the bare image name: what the process's
    /// creator wrote, for a reader that raises on a location, never for one
    /// that trusts a path. `process_name` is Windows' own either way.
    ///
    /// For a `TaskAccess`: whether `process_path` names the image that made
    /// the access. `Some(true)`: the path is the access's own (macOS
    /// Endpoint Security names the process's image in the message) or was
    /// checked against it (Linux: the image the requester ran when its path
    /// was read is the one the access recorded, [`image_reads_name_access_image`];
    /// Windows: Windows gave the path, and the process it was read from
    /// existed at the access).
    /// `Some(false)`: the check failed or could not be made, so the path may
    /// name an image the requester took after the access (an exec in place)
    /// or another process's. `None`: the sensor does not check (one that
    /// predates the field), and every other kind and platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_verified: Option<bool>,
}

/// The kernel's identity of a process image: its inode number, the inode's
/// generation and the device of its filesystem, as the kernel holds them (not
/// as `stat` reports them: some filesystems report another device). The
/// generation tells apart two inodes that share a number and a device (btrfs
/// subvolumes share their superblock's device and number their inodes each
/// from its own counter). Only compared with another identity the same
/// sensor read the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageIdentity {
    pub inode: u64,
    pub device: u32,
    pub generation: u32,
}

/// Whether the path a sensor read for a task access's requester after the
/// access names the image that made it (Linux, where the path is read at
/// delivery from `/proc/<pid>/exe`): the two reads it made one after the
/// other returned the same path, and at each the requester ran the image the
/// access recorded (the kernel's identity at each read's access check). A
/// requester that took another image between the access and the first read
/// fails the first comparison; one that took another image during the first
/// read fails the second. Anything not read is no.
pub fn image_reads_name_access_image(
    at_access: Option<ImageIdentity>,
    reads: [(Option<&str>, Option<ImageIdentity>); 2],
) -> bool {
    let Some(at_access) = at_access else {
        return false;
    };
    let [(first_path, first_image), (second_path, second_image)] = reads;
    matches!(first_path, Some(path) if !path.trim().is_empty())
        && first_path == second_path
        && first_image == Some(at_access)
        && second_image == Some(at_access)
}

/// Milliseconds since the Unix epoch of a point in time; `None` before it.
pub fn system_time_ms(time: std::time::SystemTime) -> Option<u64> {
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    u64::try_from(since.as_millis()).ok()
}

/// A Linux process's start, in milliseconds since the Unix epoch, from its
/// `/proc/<pid>/stat` line (the start, field 22, in clock ticks since boot)
/// and the boot time (`btime` of `/proc/stat`, seconds). `None` when the
/// line does not parse.
pub fn proc_stat_start_ms(
    stat: &str,
    clock_ticks_per_sec: u64,
    boot_time_secs: u64,
) -> Option<u64> {
    ticks_to_unix_ms(
        proc_stat_start_ticks(stat)?,
        clock_ticks_per_sec,
        boot_time_secs,
    )
}

/// The start in a Linux `/proc/<pid>/stat` line (field 22), in clock ticks
/// since boot.
pub(crate) fn proc_stat_start_ticks(stat: &str) -> Option<u64> {
    // The command name may hold spaces and parentheses: the fields start
    // after the last `)`. Field 3 (the state) is the first one there.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn ticks_to_unix_ms(ticks: u64, clock_ticks_per_sec: u64, boot_time_secs: u64) -> Option<u64> {
    boot_time_secs
        .checked_mul(1_000)?
        .checked_add(ticks.checked_mul(1_000)?.checked_div(clock_ticks_per_sec)?)
}

/// A moment in clock ticks since boot, in milliseconds since the Unix epoch:
/// the derivation of [`process_start_ms`].
#[cfg(target_os = "linux")]
pub(crate) fn linux_ticks_to_unix_ms(ticks: u64) -> Option<u64> {
    ticks_to_unix_ms(ticks, 100, linux_boot_time_secs()?)
}

/// A Windows FILETIME (100 ns intervals since 1601-01-01) in milliseconds
/// since the Unix epoch; `None` before it.
pub fn filetime_unix_ms(filetime: u64) -> Option<u64> {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    filetime
        .checked_sub(UNIX_EPOCH_AS_FILETIME)
        .map(|since| since / 10_000)
}

/// How far apart, in milliseconds, a new process's creation time read
/// after its creation event and the event's own timestamp may be before the
/// reading is taken for another process's (the pid handed out again in
/// between): the published `process_start_event_tolerance_ms`, handed over by
/// foundation in whichever process runs the sensors (at that process's
/// start, at each capture or file monitor start, and after each params
/// update). Until then, one second.
static START_EVENT_TOLERANCE_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1_000);

/// Set the tolerance [`start_event_tolerance_ms`] reads.
pub fn set_start_event_tolerance_ms(tolerance_ms: u64) {
    START_EVENT_TOLERANCE_MS.store(tolerance_ms, std::sync::atomic::Ordering::Relaxed);
}

/// The environment variable names the sensors look for in a process's
/// environment (the agents' published runtime switches), handed over by
/// foundation in whichever process runs the sensors: at that process's
/// start and at each capture or file monitor start, before a sensor starts
/// and reads the running processes, and after each params update. Until
/// then none: no environment is read, and every event says so
/// (`runtime_switches` `None`).
static RUNTIME_SWITCH_NAMES: Lazy<arc_swap::ArcSwap<Vec<String>>> =
    Lazy::new(|| arc_swap::ArcSwap::from_pointee(Vec::new()));

/// Set the names [`runtime_switches_in`] looks for.
pub fn set_runtime_switch_names(names: &[String]) {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    RUNTIME_SWITCH_NAMES.store(std::sync::Arc::new(names));
}

/// The names the sensors look for now.
pub fn runtime_switch_names() -> std::sync::Arc<Vec<String>> {
    RUNTIME_SWITCH_NAMES.load_full()
}

/// Which of `names` an environment (`NAME=VALUE` entries, as the kernel
/// holds them) defines: each name, and whether an entry carries it. Only
/// the part before the first `=` of an entry is compared, exactly; no value
/// is read or kept. `None` when no name is looked for: nothing was measured.
pub fn runtime_switches_in<'a>(
    environment: impl IntoIterator<Item = &'a [u8]>,
    names: &[String],
) -> Option<BTreeMap<String, bool>> {
    if names.is_empty() {
        return None;
    }
    let mut present: BTreeMap<String, bool> =
        names.iter().map(|name| (name.clone(), false)).collect();
    for entry in environment {
        let name = entry.split(|byte| *byte == b'=').next().unwrap_or_default();
        if name.is_empty() || name.len() == entry.len() {
            continue;
        }
        if let Ok(name) = std::str::from_utf8(name) {
            if let Some(seen) = present.get_mut(name) {
                *seen = true;
            }
        }
    }
    Some(present)
}

/// The tolerance the sensors compare a creation time read after the event
/// with the event's own timestamp.
pub fn start_event_tolerance_ms() -> u64 {
    START_EVENT_TOLERANCE_MS.load(std::sync::atomic::Ordering::Relaxed)
}

/// A creation time read after the creation event (`read_start_ms`) kept only
/// when it lies within `tolerance_ms` of the event's own timestamp
/// (`event_ms`): the process read is then the one the event created. `None`
/// (unmeasured) otherwise, and when either is unknown.
pub fn start_matching_event(
    read_start_ms: Option<u64>,
    event_ms: Option<u64>,
    tolerance_ms: u64,
) -> Option<u64> {
    let (start, event) = (read_start_ms?, event_ms?);
    (start.abs_diff(event) <= tolerance_ms).then_some(start)
}

/// The process sensor's delivery mark: the time (Unix milliseconds) up to
/// which every process event the kernel generated has been pushed into the
/// stream, a slack behind the latest event read (each sensor knows its
/// own: Endpoint Security delivers in order, an ETW session flushes per
/// processor, the eBPF ring is drained to empty). Zero before the first.
static PROCESS_DELIVERY_THROUGH_MS: AtomicU64 = AtomicU64::new(0);

/// A sensor has pushed every process event up to `through_ms` (Unix
/// milliseconds). The mark moves forward, and back only when the clock
/// stepped back ([`crate::store_writers::advance_delivery`]).
pub fn note_delivered_through(through_ms: u64) {
    crate::store_writers::advance_delivery(&PROCESS_DELIVERY_THROUGH_MS, through_ms);
}

/// Up to when (Unix milliseconds) the process sensor has pushed every event
/// into the stream; `None` before its first mark, without a sensor, and
/// while a sensor's rundown of the running processes has not pushed all its
/// rows ([`rundown_started`]): a process older than the sensor is in the
/// stream only once its row is. A reader that needs the events of a moment
/// waits until the mark is past it (a consumer then drains the stream up to
/// the mark).
pub fn delivered_through_ms() -> Option<u64> {
    if RUNDOWNS_PENDING.load(Ordering::Acquire) > 0 {
        return None;
    }
    Some(PROCESS_DELIVERY_THROUGH_MS.load(Ordering::Acquire)).filter(|ms| *ms > 0)
}

/// Whether a process sensor feeds this process's stream: one has delivered
/// (its first delivery mark), whether or not its rundown is in yet
/// ([`delivered_through_ms`] says that). Once true it stays true until the
/// process ends, also when the Windows kernel session that delivered is gone
/// (`crate::l7_etw::session_states` says that): the mark then stays where it
/// was.
pub fn sensor_active() -> bool {
    PROCESS_DELIVERY_THROUGH_MS.load(Ordering::Acquire) > 0
}

/// The sensors' rundowns that have not pushed all their rows yet.
static RUNDOWNS_PENDING: AtomicU64 = AtomicU64::new(0);

/// A sensor is about to record the processes already running: until it calls
/// [`rundown_finished`], the delivery mark is withheld. Called before the
/// sensor delivers its first event, so no mark is read in between.
pub fn rundown_started() {
    RUNDOWNS_PENDING.fetch_add(1, Ordering::AcqRel);
}

/// A sensor's rundown has pushed its rows (or given up).
pub fn rundown_finished() {
    // An explicit compare-and-swap loop: never below zero.
    let mut current = RUNDOWNS_PENDING.load(Ordering::Acquire);
    while current > 0 {
        match RUNDOWNS_PENDING.compare_exchange_weak(
            current,
            current - 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// The parent pid in a Linux `/proc/<pid>/stat` line (field 4, after the
/// command name, which may hold spaces and parentheses).
pub fn proc_stat_ppid(stat: &str) -> Option<u32> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// The boot time of `/proc/stat` (`btime`, whole seconds), read once per
/// process.
#[cfg(target_os = "linux")]
fn linux_boot_time_secs() -> Option<u64> {
    static BOOT_TIME_SECS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *BOOT_TIME_SECS.get_or_init(|| {
        std::fs::read_to_string("/proc/stat").ok().and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime "))
                .and_then(|value| value.trim().parse().ok())
        })
    })
}

/// A Linux process's parent pid and start, from one read of
/// `/proc/<pid>/stat` (the start as [`process_start_ms`] reads it). `None`
/// for a process that is gone; the start `None` when it does not parse.
#[cfg(target_os = "linux")]
pub fn linux_parent_and_start(pid: u32) -> Option<(Option<u32>, Option<u64>)> {
    const USER_HZ: u64 = 100;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let start = linux_boot_time_secs().and_then(|boot| proc_stat_start_ms(&stat, USER_HZ, boot));
    Some((proc_stat_ppid(&stat), start))
}

/// Whether a rundown row describes the process it was read from: its start
/// read before the row's other facts and read again after them are the same
/// (both known). A process that exited in between, or whose pid went to
/// another process, gives no row.
pub fn rundown_row_holds(start_before: Option<u64>, start_after: Option<u64>) -> bool {
    matches!((start_before, start_after), (Some(before), Some(after)) if before == after)
}

/// The order a rundown records the running processes in: each process
/// after its parent, so a consumer binds a process through its parent's
/// record. A row is `(pid, ppid, start in milliseconds)`; the parent link
/// holds only when the parent's row is there and the parent started no
/// later than the child (a pid handed out again after the real parent
/// exited names a younger process, which is no parent). Roots, and the
/// children of each process, go oldest first (a start not read last), then
/// by pid. Returns the rows' indices in that order, each once.
pub fn parent_first_order(rows: &[(u32, Option<u32>, Option<u64>)]) -> Vec<usize> {
    let by_pid: HashMap<u32, usize> = rows
        .iter()
        .enumerate()
        .map(|(index, (pid, _, _))| (*pid, index))
        .collect();
    let parent_of = |index: usize| -> Option<usize> {
        let (pid, ppid, start) = rows[index];
        let parent = by_pid.get(&ppid?).copied()?;
        let (parent_pid, _, parent_start) = rows[parent];
        let older = matches!((parent_start, start), (Some(p), Some(c)) if p <= c);
        (parent_pid != pid && older).then_some(parent)
    };
    let key = |index: usize| (rows[index].2.unwrap_or(u64::MAX), rows[index].0);
    let mut children: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut roots = Vec::new();
    for index in 0..rows.len() {
        if by_pid.get(&rows[index].0) != Some(&index) {
            // A pid listed twice: the last row stands for it.
            continue;
        }
        match parent_of(index) {
            Some(parent) => children.entry(parent).or_default().push(index),
            None => roots.push(index),
        }
    }
    roots.sort_by_key(|index| key(*index));
    for list in children.values_mut() {
        list.sort_by_key(|index| key(*index));
    }
    // The parent links point to strictly older or equal starts; a cycle of
    // equal starts (pids naming each other) leaves its rows unreached, and
    // they are appended as roots below.
    let mut order = Vec::with_capacity(rows.len());
    let mut seen = vec![false; rows.len()];
    let mut stack: Vec<usize> = roots.into_iter().rev().collect();
    while let Some(index) = stack.pop() {
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        order.push(index);
        if let Some(list) = children.get(&index) {
            stack.extend(list.iter().rev());
        }
    }
    let mut rest: Vec<usize> = (0..rows.len())
        .filter(|index| !seen[*index] && by_pid.get(&rows[*index].0) == Some(index))
        .collect();
    rest.sort_by_key(|index| key(*index));
    order.extend(rest);
    order
}

/// The start of the live process `pid` as the kernel records it, in
/// milliseconds since the Unix epoch: the one derivation shared by every
/// reader of a live process (the sensors that fill
/// [`ProcessEvent::process_start_ms`] and any other component that names a
/// process by its pid and start), so their readings of one process agree.
///
/// - Linux: the start ticks of `/proc/<pid>/stat` (100 a second) with the
///   boot time of `/proc/stat` (whole seconds, read once per process). The
///   kernel derives that boot time from the current clock, so two processes
///   that read it at different moments can differ by a second: compare with
///   a tolerance of at least a second.
/// - Windows: the creation time of the process (`GetProcessTimes`), exact.
/// - macOS: the start `proc_pidinfo` gives (seconds and microseconds), the
///   start Endpoint Security reports as `start_time`, exact.
///
/// `None` for a process that is gone or cannot be opened: unmeasured, never
/// a guess.
pub fn process_start_ms(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        const USER_HZ: u64 = 100;
        let boot = linux_boot_time_secs()?;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        proc_stat_start_ms(&stat, USER_HZ, boot)
    }
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::{CloseHandle, FILETIME};
        use windows::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: the handle is opened, read and closed here; the out
        // parameters are local.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut created = FILETIME::default();
            let mut exited = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let ok =
                GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user).is_ok();
            let _ = CloseHandle(handle);
            if !ok {
                return None;
            }
            let filetime =
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
            filetime_unix_ms(filetime).filter(|ms| *ms > 0)
        }
    }
    #[cfg(target_os = "macos")]
    {
        crate::l7_macos::process_start_ms(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEventCountersSnapshot {
    pub exec: u64,
    pub fork: u64,
    pub exit: u64,
    pub task_access: u64,
    pub net_connect: u64,
    /// `Running` events: processes found running at sensor start (rundown).
    pub running: u64,
    /// Events evicted because the ring was full when they were pushed
    /// (the PUSH always succeeds; the oldest entry is dropped).
    pub evicted: u64,
    /// Events dropped because the ring lock was contended at push time.
    /// The push path is try-lock only -- a sensor thread (ES dispatch
    /// queue, eBPF consumer, ETW callback) must never block here -- so on
    /// the rare contention with a reader the event is dropped and counted.
    /// Expected to stay 0: pushes are effectively single-threaded per host.
    pub dropped_locked: u64,
}

struct Counters {
    exec: AtomicU64,
    fork: AtomicU64,
    exit: AtomicU64,
    task_access: AtomicU64,
    net_connect: AtomicU64,
    running: AtomicU64,
    evicted: AtomicU64,
    dropped_locked: AtomicU64,
    /// Windows: the `Exec` events whose image has no path from Windows
    /// ([`ProcessEvent::image_verified`] `Some(false)`). In the log line only:
    /// the snapshot is part of what a helper sends to another build.
    exec_without_path: AtomicU64,
}

/// What a read of the live record returns ([`since_with_live`]): the events
/// of the processes running now that the ring no longer holds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LiveProcessEvents {
    /// The kept events (see [`LIVE_EVENTS_PER_PROCESS`]) of the processes
    /// whose exit the stream has not delivered, delivered at or after the
    /// asked timestamp and evicted from the ring since, in the order they
    /// were pushed: a consumer reads them before the ring's events, as it
    /// would have read them from the ring. Whole processes only.
    pub events: Vec<ProcessEvent>,
    /// Processes left out to keep the read within [`LIVE_EVENTS_READ_MAX`]
    /// (taken the earliest begun first, a process that does not fit is left
    /// out whole).
    pub omitted_processes: u32,
    /// Processes the live record keeps events of now.
    pub tracked_processes: u32,
    /// Processes not kept since the record started: [`LIVE_PROCESSES_MAX`]
    /// was reached when they began.
    pub refused_total: u64,
    /// Processes left out because a listing of the running processes, taken
    /// by the process that serves the read, showed them gone or their pid
    /// held by a process with another start (an exit the stream did not
    /// deliver): `edamame_foundation::process_event_relay`. Zero where no
    /// listing was taken.
    pub pruned_processes: u32,
}

/// The kernel process-event stream of this process: the bounded ring every
/// consumer reads and, once asked for ([`keep_live_processes`]), the live
/// record: for each process whose exit the stream has not delivered, the
/// event that began its record and the newest after it (at most
/// [`LIVE_EVENTS_PER_PROCESS`]), with their place in the stream. The ring is
/// a window of minutes; a consumer in another process that starts after the
/// sensor (the app's core after a restart, the helper running on) reads from
/// the live record the creations and images of the processes still running
/// that the ring no longer holds: the rundown rows, the forks and the latest
/// execs of the editor, its extension hosts, the agent harnesses. Pure over
/// its own state, so the policy is tested without the global lock.
#[derive(Debug)]
pub struct EventStream {
    ring: VecDeque<ProcessEvent>,
    ring_max: usize,
    /// Events pushed since the stream was made: the place of the next one.
    /// The ring holds the places `pushed - ring.len()` to `pushed - 1`.
    pushed: u64,
    /// The live record is kept (asked for once, never stopped).
    keeps_live: bool,
    live: HashMap<u32, Vec<(u64, ProcessEvent)>>,
    live_max: usize,
    live_refused: u64,
}

impl EventStream {
    /// A stream whose ring holds `ring_max` events and whose live record
    /// keeps at most `live_max` processes.
    pub fn new(ring_max: usize, live_max: usize) -> Self {
        Self {
            ring: VecDeque::new(),
            ring_max: ring_max.max(1),
            pushed: 0,
            keeps_live: false,
            live: HashMap::new(),
            live_max,
            live_refused: 0,
        }
    }

    /// Push one event; `keep_live`: the live record is kept from now on.
    /// Returns whether the ring evicted its oldest event.
    pub fn push(&mut self, event: ProcessEvent, keep_live: bool) -> bool {
        self.keeps_live |= keep_live;
        let place = self.pushed;
        self.pushed = self.pushed.saturating_add(1);
        if self.keeps_live {
            self.note_live(place, &event);
        }
        ring_push_bounded(&mut self.ring, event, self.ring_max)
    }

    /// The live record after one event: a fork begins a process's record
    /// (a new process: a record its pid held before was of one whose exit
    /// was not delivered), an exec or a rundown row is kept with it (or
    /// begins it, when its fork was not seen, or when its start differs from
    /// the record's: the pid was handed out again and the exit of the
    /// process before was not delivered), an exit
    /// ends it. Task-port and connect events are no part of a process's
    /// record. A process past [`LIVE_PROCESSES_MAX`] is not kept, whichever
    /// event begins it.
    fn note_live(&mut self, place: u64, event: &ProcessEvent) {
        match event.kind {
            ProcessEventKind::Exit => {
                self.live.remove(&event.pid);
            }
            ProcessEventKind::Fork => {
                if !self.live.contains_key(&event.pid) && self.live.len() >= self.live_max {
                    self.live_refused = self.live_refused.saturating_add(1);
                    return;
                }
                self.live.insert(event.pid, vec![(place, event.clone())]);
            }
            ProcessEventKind::Exec | ProcessEventKind::Running => {
                let successor = self.live.get(&event.pid).is_some_and(|kept| {
                    starts_differ(
                        kept.iter().find_map(|(_, kept)| kept.process_start_ms),
                        event.process_start_ms,
                    )
                });
                if successor {
                    self.live.insert(event.pid, vec![(place, event.clone())]);
                } else if let Some(kept) = self.live.get_mut(&event.pid) {
                    kept.push((place, event.clone()));
                    if kept.len() > LIVE_EVENTS_PER_PROCESS {
                        // The first event begins the record; the newest
                        // carry its latest image.
                        kept.remove(1);
                    }
                } else if self.live.len() >= self.live_max {
                    self.live_refused = self.live_refused.saturating_add(1);
                } else {
                    self.live.insert(event.pid, vec![(place, event.clone())]);
                }
            }
            ProcessEventKind::TaskAccess | ProcessEventKind::NetConnect => {}
        }
    }

    /// The events at or after `since_ms`, oldest first, at most the newest
    /// `limit`, and the timestamp of the oldest event the ring holds.
    pub fn since(&self, since_ms: u64, limit: usize) -> (Vec<ProcessEvent>, Option<u64>) {
        (
            ring_since(&self.ring, since_ms, limit),
            ring_oldest_ms(&self.ring),
        )
    }

    /// The live record's events a consumer that has read the stream up to
    /// `since_ms` (0: nothing) lacks because the ring evicted them: the kept
    /// events of the processes still running, delivered at or after
    /// `since_ms` and pushed before the ring's oldest event, in push order,
    /// whole processes within `limit` events (the earliest begun first).
    /// `None` when the live record is not kept. Empty when the ring never
    /// evicted, or still holds the consumer's watermark.
    pub fn live_since(&self, since_ms: u64, limit: usize) -> Option<LiveProcessEvents> {
        if !self.keeps_live {
            return None;
        }
        let mut read = LiveProcessEvents {
            tracked_processes: u32::try_from(self.live.len()).unwrap_or(u32::MAX),
            refused_total: self.live_refused,
            ..LiveProcessEvents::default()
        };
        let first_in_ring = self.pushed.saturating_sub(self.ring.len() as u64);
        let watermark_in_ring =
            since_ms > 0 && ring_oldest_ms(&self.ring).is_some_and(|oldest| oldest <= since_ms);
        if first_in_ring == 0 || watermark_in_ring {
            return Some(read);
        }
        let mut processes: Vec<(u64, Vec<&(u64, ProcessEvent)>)> = self
            .live
            .values()
            .filter_map(|kept| {
                let missing: Vec<&(u64, ProcessEvent)> = kept
                    .iter()
                    .filter(|(place, event)| {
                        *place < first_in_ring && event.timestamp_ms >= since_ms
                    })
                    .collect();
                Some((missing.first()?.0, missing))
            })
            .collect();
        processes.sort_unstable_by_key(|(first, _)| *first);
        let mut kept: Vec<&(u64, ProcessEvent)> = Vec::new();
        for (_, missing) in processes {
            if kept.len() + missing.len() > limit {
                read.omitted_processes = read.omitted_processes.saturating_add(1);
                continue;
            }
            kept.extend(missing);
        }
        kept.sort_unstable_by_key(|(place, _)| *place);
        read.events = kept.into_iter().map(|(_, event)| event.clone()).collect();
        Some(read)
    }

    /// The processes the live record keeps events of.
    pub fn live_tracked(&self) -> usize {
        self.live.len()
    }

    /// Drop from the live record the processes of `gone`, each only while
    /// the record still holds the process that start names (a later holder
    /// of the pid keeps its record). Returns how many were dropped.
    fn forget_live(&mut self, gone: &[(u32, Option<u64>)]) -> usize {
        let mut forgotten = 0;
        for (pid, start) in gone {
            let same = self.live.get(pid).is_some_and(|kept| {
                kept.iter().find_map(|(_, event)| event.process_start_ms) == *start
            });
            if same {
                self.live.remove(pid);
                forgotten += 1;
            }
        }
        forgotten
    }

    fn clear(&mut self) {
        self.ring.clear();
        self.live.clear();
        self.pushed = 0;
        self.live_refused = 0;
    }
}

// undeadlock `CustomMutex` (not a raw `std::sync::Mutex`) so debug builds
// get the hold-time / contention diagnostics; accessed only through the
// non-blocking `try_with` (CustomMutexExt) because pushes come from
// synchronous kernel-callback threads that must never block or `.await`.
// `CustomMutex::new` is not const, so the ring is a `Lazy` static. The ring
// and the live record share the lock: a read sees them at one point of the
// stream.
static RING: Lazy<CustomMutex<EventStream>> =
    Lazy::new(|| CustomMutex::new(EventStream::new(PROCESS_EVENT_RING_MAX, LIVE_PROCESSES_MAX)));

/// The live record is kept ([`keep_live_processes`]).
static KEEP_LIVE: AtomicBool = AtomicBool::new(false);

/// Keep the live record from now on, for a consumer in another process
/// ([`since_with_live`]): asked for by the process that serves the stream to
/// another one (the helper, at its start, before any sensor runs), so a
/// rundown is kept. Never stopped. A process whose consumer reads the ring
/// in process (the posture daemon) does not keep it: its sensors and its
/// consumer start and stop together.
pub fn keep_live_processes() {
    KEEP_LIVE.store(true, Ordering::Release);
}

static COUNTERS: Counters = Counters {
    exec: AtomicU64::new(0),
    fork: AtomicU64::new(0),
    exit: AtomicU64::new(0),
    task_access: AtomicU64::new(0),
    net_connect: AtomicU64::new(0),
    running: AtomicU64::new(0),
    evicted: AtomicU64::new(0),
    dropped_locked: AtomicU64::new(0),
    exec_without_path: AtomicU64::new(0),
};

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Argv digest: SHA-256 over the NUL-joined argv, lowercase hex. `None`
/// for an empty argv so "no argv delivered" and "argv was empty" both
/// read as unmeasured rather than as a stable-but-meaningless hash.
pub fn argv_digest(args: &[String]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            hasher.update([0u8]);
        }
        hasher.update(arg.as_bytes());
    }
    Some(hex::encode(hasher.finalize()))
}

/// Push one event (called from kernel-event threads; must stay cheap and
/// never block). The ring is taken with a non-blocking try-lock: a sensor
/// thread must never stall, so on the (vanishingly rare) contention with a
/// reader the event is dropped and counted rather than blocking.
pub fn push(event: ProcessEvent) {
    push_with_attempts(event, 1);
}

/// [`push`] from a thread that may wait (a rundown's, not a kernel
/// callback's): on contention with another pusher or a reader it yields and
/// tries again, a bounded number of times, before the event is dropped and
/// counted. A rundown pushes while the sensor's own thread does, and a row
/// lost to that contention would leave a running process without a record.
pub fn push_retrying(event: ProcessEvent) {
    push_with_attempts(event, RETRYING_PUSH_ATTEMPTS);
}

/// Push an event the sensor held back. A consumer reads on from the last time
/// it saw, and drops what is older: the event is stamped with its delivery,
/// now, whatever time it was read at. Held events go out together, so a
/// reader's lock is waited for as in [`push_retrying`] (a reader copies the
/// ring in a few milliseconds) and does not take all of them.
pub fn push_held(mut event: ProcessEvent) {
    event.timestamp_ms = now_ms();
    push_retrying(event);
}

/// How many times [`push_retrying`] tries the ring's lock.
const RETRYING_PUSH_ATTEMPTS: usize = 1_000;

fn push_with_attempts(event: ProcessEvent, attempts: usize) {
    let total_before = match event.kind {
        ProcessEventKind::Exec => COUNTERS.exec.fetch_add(1, Ordering::Relaxed),
        ProcessEventKind::Fork => COUNTERS.fork.fetch_add(1, Ordering::Relaxed),
        ProcessEventKind::Exit => COUNTERS.exit.fetch_add(1, Ordering::Relaxed),
        ProcessEventKind::TaskAccess => COUNTERS.task_access.fetch_add(1, Ordering::Relaxed),
        ProcessEventKind::NetConnect => COUNTERS.net_connect.fetch_add(1, Ordering::Relaxed),
        ProcessEventKind::Running => COUNTERS.running.fetch_add(1, Ordering::Relaxed),
    };
    if event.kind == ProcessEventKind::Exec && event.image_verified == Some(false) {
        COUNTERS.exec_without_path.fetch_add(1, Ordering::Relaxed);
    }
    // Throttled visibility so a hosting daemon's logs show the stream is
    // alive without per-event noise (validation on entitled hosts reads
    // exactly these lines).
    if total_before % 5000 == 0 {
        let snapshot = counters();
        tracing::info!(
            "process_events: exec={} fork={} exit={} task_access={} net_connect={} running={} evicted={} dropped_locked={} exec_without_path={}",
            snapshot.exec,
            snapshot.fork,
            snapshot.exit,
            snapshot.task_access,
            snapshot.net_connect,
            snapshot.running,
            snapshot.evicted,
            snapshot.dropped_locked,
            COUNTERS.exec_without_path.load(Ordering::Relaxed)
        );
    }
    let keep_live = KEEP_LIVE.load(Ordering::Acquire);
    let mut event = Some(event);
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            std::thread::yield_now();
        }
        let stored = RING.try_with(|stream| {
            if let Some(event) = event.take() {
                if stream.push(event, keep_live) {
                    COUNTERS.evicted.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        if stored.is_some() {
            return;
        }
    }
    COUNTERS.dropped_locked.fetch_add(1, Ordering::Relaxed);
}

/// Newest-last copy of up to `limit` most recent events. Non-blocking:
/// returns empty if the ring lock is momentarily contended.
pub fn recent(limit: usize) -> Vec<ProcessEvent> {
    RING.try_with(|stream| ring_recent(&stream.ring, limit))
        .unwrap_or_default()
}

/// The events delivered at or after `since_ms`, oldest first, at most the
/// newest `limit` of them: what a consumer in another process (the core on
/// the app path, behind the helper) has not read yet. The consumer's table
/// deduplicates the events at its watermark, so asking again from the same
/// timestamp is harmless. `None` when the ring lock was contended (nothing
/// read: ask again), never an empty answer standing for "no events".
pub fn since(since_ms: u64, limit: usize) -> Option<(Vec<ProcessEvent>, Option<u64>)> {
    RING.try_with(|stream| stream.since(since_ms, limit))
}

/// What a consumer in another process reads ([`since`], the ring's events at
/// or after `since_ms` within `limit`, and the oldest event's timestamp),
/// with the live record's events it lacks because the ring evicted them
/// ([`EventStream::live_since`], within `live_limit`), both read at one
/// point of the stream. The live part is `None` where the live record is not
/// kept. `None` when the lock was contended (nothing read: ask again).
pub fn since_with_live(
    since_ms: u64,
    limit: usize,
    live_limit: usize,
) -> Option<(Vec<ProcessEvent>, Option<u64>, Option<LiveProcessEvents>)> {
    RING.try_with(|stream| {
        let (events, oldest_ms) = stream.since(since_ms, limit);
        (events, oldest_ms, stream.live_since(since_ms, live_limit))
    })
}

/// Drop from the live record the processes a listing showed gone (an exit
/// the stream did not deliver), each with the start its record carries: a
/// later holder of the pid keeps its record. Non-blocking: `None` when the
/// lock was contended (the next listing finds them again).
pub fn forget_live_processes(gone: &[(u32, Option<u64>)]) -> Option<usize> {
    if gone.is_empty() {
        return Some(0);
    }
    RING.try_with(|stream| stream.forget_live(gone))
}

/// Image (name, path) of the most recent `Exec` the ring holds for `pid`.
///
/// Searched in place, newest first, so the lock is held for a scan and one
/// record's two strings are copied, not the ring.
/// Non-blocking like [`recent`]: `None` when the lock is contended. By the
/// pid alone: after the pid went to another process, this is that one's
/// image; a reader that knows when its process existed asks
/// [`image_started_by`].
pub fn latest_exec_image(pid: u32) -> Option<(String, String)> {
    RING.try_with(|stream| ring_latest_exec_image(&stream.ring, pid))
        .flatten()
}

/// The newest `Exec` the ring holds for the process `pid` that started at
/// `start_ms` (its kernel creation time, within [`LIVE_START_TOLERANCE_MS`]):
/// the kernel's record of that process's creation, with the parent it names
/// and whether the creating process is that parent (`creator_verified`). A
/// record whose start was not read is not taken: it could be an earlier
/// holder of the pid. Non-blocking: `None` when the lock is contended or the
/// ring holds no such record.
pub fn exec_record(pid: u32, start_ms: u64) -> Option<ProcessEvent> {
    RING.try_with(|stream| ring_exec_record(&stream.ring, pid, start_ms))
        .flatten()
}

fn ring_exec_record(
    ring: &VecDeque<ProcessEvent>,
    pid: u32,
    start_ms: u64,
) -> Option<ProcessEvent> {
    ring.iter()
        .rev()
        .find(|event| {
            event.pid == pid
                && event.kind == ProcessEventKind::Exec
                && event
                    .process_start_ms
                    .is_some_and(|start| start.abs_diff(start_ms) <= LIVE_START_TOLERANCE_MS)
        })
        .cloned()
}

/// The process that held `pid` at `by_ms` (Unix milliseconds), from the
/// newest `Exec` or `Running` the ring holds of one that had started by then:
/// its image name, image path and start. A process that took the pid since
/// started later and is not taken, and neither is a record whose start was
/// not read. Searched in place: the fanotify writer resolution asks this for
/// every event whose writer already exited, so it runs often; the ring lock
/// is shared with the sensor threads that push into the ring, and a short
/// hold keeps it free for them. Non-blocking: `None` when the lock is
/// contended.
pub fn image_started_by(pid: u32, by_ms: u64) -> Option<(String, String, u64)> {
    RING.try_with(|stream| ring_image_started_by(&stream.ring, pid, by_ms))
        .flatten()
}

/// The whole record [`image_started_by`] reads the image of, for a reader
/// that runs rarely: it is copied under the ring's lock.
pub fn record_started_by(pid: u32, by_ms: u64) -> Option<ProcessEvent> {
    RING.try_with(|stream| ring_started_by(&stream.ring, pid, by_ms).cloned())
        .flatten()
}

fn ring_image_started_by(
    ring: &VecDeque<ProcessEvent>,
    pid: u32,
    by_ms: u64,
) -> Option<(String, String, u64)> {
    let event = ring_started_by(ring, pid, by_ms)?;
    Some((
        event.process_name.clone(),
        event.process_path.clone(),
        event.process_start_ms?,
    ))
}

fn ring_started_by(ring: &VecDeque<ProcessEvent>, pid: u32, by_ms: u64) -> Option<&ProcessEvent> {
    ring.iter().rev().find(|event| {
        event.pid == pid
            && matches!(
                event.kind,
                ProcessEventKind::Exec | ProcessEventKind::Running
            )
            && event.process_start_ms.is_some_and(|start| start <= by_ms)
    })
}

/// The image path of the process `pid` that started at `start_ms`, from the
/// newest `Exec` or `Running` the ring holds of it: the image it ran when the
/// sensor last saw it take one. The start is the record's own, exactly: this
/// process wrote the ring, so both are one derivation, and a pid handed out
/// again within the second is told apart (`LIVE_START_TOLERANCE_MS` is for
/// two processes' readings). A record whose start was not read is not taken.
/// Non-blocking: `None` when the lock is contended or nothing is recorded.
pub fn recorded_image(pid: u32, start_ms: u64) -> Option<String> {
    RING.try_with(|stream| ring_recorded_image(&stream.ring, pid, start_ms))
        .flatten()
}

fn ring_recorded_image(ring: &VecDeque<ProcessEvent>, pid: u32, start_ms: u64) -> Option<String> {
    ring.iter()
        .rev()
        .find(|event| {
            event.pid == pid
                && matches!(
                    event.kind,
                    ProcessEventKind::Exec | ProcessEventKind::Running
                )
                && event.process_start_ms == Some(start_ms)
        })
        .map(|event| event.process_path.clone())
        .filter(|path| !path.is_empty())
}

/// Bounded append: evicts the oldest entry when the ring is full. Returns
/// `true` when an eviction happened. Pure over the ring so the policy can be
/// tested without the global lock (whose `try_with` legitimately fails
/// under contention -- including undeadlock's debug-build diagnostics --
/// which made exact-count tests on the global flaky).
#[cfg(test)]
fn ring_push(ring: &mut VecDeque<ProcessEvent>, event: ProcessEvent) -> bool {
    ring_push_bounded(ring, event, PROCESS_EVENT_RING_MAX)
}

/// [`ring_push`] with the ring's bound given.
fn ring_push_bounded(ring: &mut VecDeque<ProcessEvent>, event: ProcessEvent, max: usize) -> bool {
    let evicted = if ring.len() >= max {
        ring.pop_front();
        true
    } else {
        false
    };
    ring.push_back(event);
    evicted
}

/// Newest `limit` entries, oldest first.
fn ring_recent(ring: &VecDeque<ProcessEvent>, limit: usize) -> Vec<ProcessEvent> {
    let skip = ring.len().saturating_sub(limit);
    ring.iter().skip(skip).cloned().collect()
}

/// Events of `ring` at or after `since_ms`, oldest first, the newest
/// `limit` of them. The ring is in push order, which is delivery order per
/// sensor thread; the scan does not assume timestamps are sorted.
fn ring_since(ring: &VecDeque<ProcessEvent>, since_ms: u64, limit: usize) -> Vec<ProcessEvent> {
    let matching = ring.iter().filter(|event| event.timestamp_ms >= since_ms);
    let count = matching.clone().count();
    matching
        .skip(count.saturating_sub(limit))
        .cloned()
        .collect()
}

/// Timestamp of the oldest event the ring still holds: a consumer whose
/// watermark is older lost the events evicted in between.
fn ring_oldest_ms(ring: &VecDeque<ProcessEvent>) -> Option<u64> {
    ring.front().map(|event| event.timestamp_ms)
}

/// The newest `Exec` of `pid` in `ring`: its image name and path.
fn ring_latest_exec_image(ring: &VecDeque<ProcessEvent>, pid: u32) -> Option<(String, String)> {
    ring.iter()
        .rev()
        .find(|event| event.pid == pid && event.kind == ProcessEventKind::Exec)
        .map(|event| (event.process_name.clone(), event.process_path.clone()))
}

pub fn counters() -> ProcessEventCountersSnapshot {
    ProcessEventCountersSnapshot {
        exec: COUNTERS.exec.load(Ordering::Relaxed),
        fork: COUNTERS.fork.load(Ordering::Relaxed),
        exit: COUNTERS.exit.load(Ordering::Relaxed),
        task_access: COUNTERS.task_access.load(Ordering::Relaxed),
        net_connect: COUNTERS.net_connect.load(Ordering::Relaxed),
        running: COUNTERS.running.load(Ordering::Relaxed),
        evicted: COUNTERS.evicted.load(Ordering::Relaxed),
        dropped_locked: COUNTERS.dropped_locked.load(Ordering::Relaxed),
    }
}

/// Test-only: drain the ring (counters keep their totals; they are
/// monotonic by design).
pub fn clear_ring_for_tests() {
    RING.try_with(|stream| stream.clear());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A task access's requester path read after the access names its image
    /// only when both reads agree and the kernel saw the access's image at
    /// each: an exec in place before the first read, or during it, names
    /// another image, and anything unread is no.
    #[test]
    fn a_requester_path_read_later_names_the_access_image_only_when_checked() {
        let evil = ImageIdentity {
            inode: 4_242,
            device: 2_049,
            generation: 7_301,
        };
        let platform = ImageIdentity {
            inode: 1_310_877,
            device: 2_049,
            generation: 112,
        };
        let path = Some("/usr/bin/true");
        // The requester ran the access's image at both reads.
        assert!(image_reads_name_access_image(
            Some(evil),
            [
                (Some("/tmp/x/evil"), Some(evil)),
                (Some("/tmp/x/evil"), Some(evil))
            ]
        ));
        // It exec'd another image before the first read.
        assert!(!image_reads_name_access_image(
            Some(evil),
            [(path, Some(platform)), (path, Some(platform))]
        ));
        // It exec'd during the first read: the second sees the new image.
        assert!(!image_reads_name_access_image(
            Some(evil),
            [(path, Some(evil)), (path, Some(platform))]
        ));
        // The two reads disagree.
        assert!(!image_reads_name_access_image(
            Some(evil),
            [(Some("/tmp/x/evil"), Some(evil)), (path, Some(evil))]
        ));
        // Unread: the access's identity, a view, or the path (gone).
        assert!(!image_reads_name_access_image(
            None,
            [(path, Some(platform)), (path, Some(platform))]
        ));
        assert!(!image_reads_name_access_image(
            Some(evil),
            [(path, None), (path, Some(evil))]
        ));
        assert!(!image_reads_name_access_image(
            Some(evil),
            [(None, Some(evil)), (None, Some(evil))]
        ));
    }

    /// One inode number on one device is two files when the generations
    /// differ (two btrfs subvolumes share their superblock's device and
    /// number their inodes each from its own counter): a payload numbered
    /// like a platform binary is not taken for it.
    #[test]
    fn an_identity_with_another_generation_is_another_image() {
        let platform = ImageIdentity {
            inode: 1_310_877,
            device: 2_049,
            generation: 112,
        };
        let same_number = ImageIdentity {
            generation: 3_904_221,
            ..platform
        };
        assert_ne!(platform, same_number);
        let path = Some("/usr/bin/true");
        assert!(!image_reads_name_access_image(
            Some(same_number),
            [(path, Some(platform)), (path, Some(platform))]
        ));
        assert!(!image_reads_name_access_image(
            Some(platform),
            [(path, Some(same_number)), (path, Some(platform))]
        ));
        assert!(image_reads_name_access_image(
            Some(platform),
            [(path, Some(platform)), (path, Some(platform))]
        ));
    }

    /// The kernel start of a process in the units each platform gives it.
    #[test]
    fn process_starts_read_in_milliseconds_since_the_epoch() {
        // A command name with a space and a parenthesis; start ticks 4_250
        // (field 22) at 100 ticks a second, booted at 1_794_000_000.
        let stat =
            "4242 (my (tool) x) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 4250 1000 10";
        assert_eq!(
            proc_stat_start_ms(stat, 100, 1_794_000_000),
            Some(1_794_000_000_000 + 42_500)
        );
        assert_eq!(proc_stat_start_ms("4242 (x) S", 100, 1), None);
        assert_eq!(proc_stat_start_ms(stat, 0, 1), None);
        // 2026-11-11T00:00:00Z as a FILETIME.
        assert_eq!(
            filetime_unix_ms(116_444_736_000_000_000 + 17_947_872_000_000_000),
            Some(1_794_787_200_000)
        );
        assert_eq!(filetime_unix_ms(5), None);
        assert_eq!(
            system_time_ms(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_234)),
            Some(1_234)
        );
    }

    /// A rundown goes parent first: a child started in the same tick as
    /// its parent under a smaller pid (handed out after a wrap) comes
    /// after it; a younger holder of a pid is no parent; a start not read
    /// orders last and links to nothing; pids naming each other are still
    /// all listed once.
    #[test]
    fn a_rundown_goes_parent_first() {
        let rows = vec![
            (300, Some(200), Some(5_000)), // 0: child of 200
            (100, Some(200), Some(5_000)), // 1: child of 200, smaller pid
            (200, Some(1), Some(5_000)),   // 2: parent, same tick
            (1, Some(0), Some(10)),        // 3: init
            (400, Some(500), Some(6_000)), // 4: names 500, which is younger
            (500, Some(1), Some(7_000)),   // 5
            (600, Some(1), None),          // 6: start not read
            (700, Some(600), Some(8_000)), // 7: parent's start not read
            (800, Some(801), Some(9_000)), // 8: a loop of equal starts
            (801, Some(800), Some(9_000)), // 9
        ];
        let order = parent_first_order(&rows);
        let pids: Vec<u32> = order.iter().map(|index| rows[*index].0).collect();
        // Each process after its parent (a parent's whole subtree before the
        // next root); the roots oldest first: init, 400 (its parent pid is
        // held by a younger process), 700 (its parent's start was not
        // read), 600 (its own start was not read); the loop last.
        assert_eq!(pids, vec![1, 200, 100, 300, 500, 400, 700, 600, 800, 801]);
    }

    /// A rundown in progress withholds the delivery mark; it comes back once
    /// every rundown finished (never counted below zero).
    #[test]
    #[serial_test::serial(process_delivery_mark)]
    fn a_rundown_in_progress_withholds_the_delivery_mark() {
        note_delivered_through(1_794_000_000_000);
        // A sensor another test of this process started can still be in its
        // rundown (a refused Endpoint Security client retries, its rundown
        // pending, on a runner without the entitlement): the mark is then
        // withheld throughout, and this test's rundowns leave its count as
        // they found it.
        let pending_elsewhere = RUNDOWNS_PENDING.load(Ordering::Acquire);
        if pending_elsewhere > 0 {
            assert_eq!(delivered_through_ms(), None);
            rundown_started();
            rundown_started();
            rundown_finished();
            rundown_finished();
            assert_eq!(delivered_through_ms(), None);
            assert_eq!(RUNDOWNS_PENDING.load(Ordering::Acquire), pending_elsewhere);
            println!("skipped the release: {pending_elsewhere} rundown(s) pending in this process");
            return;
        }
        assert!(delivered_through_ms().is_some());
        rundown_started();
        assert_eq!(delivered_through_ms(), None);
        rundown_started();
        rundown_finished();
        assert_eq!(delivered_through_ms(), None);
        rundown_finished();
        assert!(delivered_through_ms().is_some());
        rundown_finished();
        assert!(delivered_through_ms().is_some());
    }

    /// A Linux stat line gives its parent; a rundown row holds only when the
    /// start read before and after its facts is the same.
    #[test]
    fn a_rundown_row_is_read_once_and_checked_again() {
        let stat =
            "4242 (my (tool) x) S 77 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 4250 1000 10";
        assert_eq!(proc_stat_ppid(stat), Some(77));
        assert_eq!(proc_stat_ppid("4242 (x)"), None);
        assert!(rundown_row_holds(Some(5), Some(5)));
        assert!(!rundown_row_holds(Some(5), Some(6)));
        assert!(!rundown_row_holds(Some(5), None));
        assert!(!rundown_row_holds(None, None));
    }

    /// The delivery mark moves forward only (and back on a clock step).
    #[test]
    #[serial_test::serial(process_delivery_mark)]
    fn the_delivery_mark_moves_forward() {
        // The mark itself: `delivered_through_ms` withholds it while a
        // rundown another test started is pending.
        let mark =
            || Some(PROCESS_DELIVERY_THROUGH_MS.load(Ordering::Acquire)).filter(|ms| *ms > 0);
        note_delivered_through(1_794_000_000_000);
        let first = mark().expect("a mark");
        assert!(first >= 1_794_000_000_000);
        note_delivered_through(first.saturating_sub(10));
        assert_eq!(mark(), Some(first));
        note_delivered_through(first + 5);
        assert_eq!(mark(), Some(first + 5));
    }

    /// A start read after the event is kept only near the event's own
    /// timestamp: further away it is another process's, unmeasured.
    #[test]
    fn a_start_read_after_its_event_is_kept_only_near_the_event() {
        assert_eq!(
            start_matching_event(Some(10_000), Some(10_300), 1_000),
            Some(10_000)
        );
        assert_eq!(
            start_matching_event(Some(10_000), Some(9_000), 1_000),
            Some(10_000)
        );
        // A later occupant of the pid, read a second and a half after.
        assert_eq!(
            start_matching_event(Some(11_500), Some(10_000), 1_000),
            None
        );
        assert_eq!(start_matching_event(None, Some(10_000), 1_000), None);
        assert_eq!(start_matching_event(Some(10_000), None, 1_000), None);
        // The tolerance is the published one once handed over.
        let before = start_event_tolerance_ms();
        set_start_event_tolerance_ms(2_500);
        assert_eq!(start_event_tolerance_ms(), 2_500);
        set_start_event_tolerance_ms(before);
    }

    /// The shared reading of a live process: this process has a start,
    /// earlier than now, on the three desktop platforms.
    #[test]
    fn a_live_process_start_is_read_where_the_platform_gives_it() {
        let own = process_start_ms(std::process::id());
        let now = system_time_ms(std::time::SystemTime::now()).unwrap();
        if cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        )) {
            let start = own.expect("this process's start");
            assert!(start <= now + 1_000, "{start} {now}");
        } else {
            assert_eq!(own, None);
        }
        // A pid no process holds.
        assert_eq!(process_start_ms(u32::MAX - 1), None);
    }
    use serial_test::serial;

    /// The exec record of a process is the one with its pid and its start:
    /// an earlier holder of the pid, a record without a start, another
    /// kind, are not it; the newest matching record answers.
    #[test]
    fn the_exec_record_of_a_process_is_its_pid_and_its_start() {
        let mut ring = VecDeque::new();
        let mut with = |kind, pid, start: Option<u64>, ppid: u32| {
            let mut event = ev(kind, pid);
            event.process_start_ms = start;
            event.ppid = Some(ppid);
            ring.push_back(event);
        };
        with(ProcessEventKind::Exec, 40, Some(1_000), 7); // earlier holder
        with(ProcessEventKind::Exec, 40, None, 8); // start not read
        with(ProcessEventKind::Fork, 40, Some(90_000), 9);
        with(ProcessEventKind::Exec, 40, Some(90_200), 10);
        with(ProcessEventKind::Exec, 41, Some(90_000), 11);
        let found = ring_exec_record(&ring, 40, 90_000).expect("the record");
        assert_eq!(found.ppid, Some(10));
        assert_eq!(
            ring_exec_record(&ring, 40, 1_000).and_then(|e| e.ppid),
            Some(7)
        );
        assert!(ring_exec_record(&ring, 40, 50_000).is_none());
        assert!(ring_exec_record(&ring, 42, 90_000).is_none());
    }

    fn ev(kind: ProcessEventKind, pid: u32) -> ProcessEvent {
        ProcessEvent {
            timestamp_ms: now_ms(),
            kind,
            pid,
            ppid: Some(1),
            uid: Some(501),
            process_name: "t".into(),
            process_path: format!("/bin/t{pid}"),
            parent_process_path: None,
            argv_sha256: None,
            argv_len: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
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
        }
    }

    #[test]
    fn argv_digest_is_stable_and_separator_safe() {
        let a = argv_digest(&["a".into(), "b".into()]).unwrap();
        let b = argv_digest(&["a".into(), "b".into()]).unwrap();
        assert_eq!(a, b);
        // NUL joining must distinguish ["ab"] from ["a","b"].
        assert_ne!(argv_digest(&["ab".into()]).unwrap(), a);
        // Empty argv is unmeasured, not a constant hash.
        assert_eq!(argv_digest(&[]), None);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn ring_is_bounded_ordered_and_counts_evictions() {
        // Exercised on a local ring: the global goes through a try-lock that
        // can legitimately miss under contention, so exact counts belong to
        // the pure policy, not to the shared static.
        let mut ring: VecDeque<ProcessEvent> = VecDeque::new();
        let mut evicted = 0usize;
        for pid in 0..(PROCESS_EVENT_RING_MAX as u32 + 10) {
            if ring_push(&mut ring, ev(ProcessEventKind::Exec, pid)) {
                evicted += 1;
            }
        }
        let all = ring_recent(&ring, usize::MAX);
        assert_eq!(all.len(), PROCESS_EVENT_RING_MAX);
        // Oldest were evicted; newest-last ordering.
        assert_eq!(all.first().unwrap().pid, 10);
        assert_eq!(all.last().unwrap().pid, PROCESS_EVENT_RING_MAX as u32 + 9);
        assert_eq!(evicted, 10);
        // Bounded fetch takes the newest tail.
        let tail = ring_recent(&ring, 3);
        assert_eq!(tail.len(), 3);
        assert_eq!(tail.last().unwrap().pid, PROCESS_EVENT_RING_MAX as u32 + 9);
    }

    /// A consumer in another process reads what it has not read yet: the
    /// events at or after its watermark (the watermark itself included, its
    /// table deduplicates), oldest first, bounded to the newest `limit`.
    #[test]
    fn since_returns_the_unread_tail_in_order() {
        let mut ring: VecDeque<ProcessEvent> = VecDeque::new();
        for (ts, pid) in [(100, 1), (200, 2), (200, 3), (300, 4), (400, 5)] {
            let mut event = ev(ProcessEventKind::Exec, pid);
            event.timestamp_ms = ts;
            ring_push(&mut ring, event);
        }
        let pids = |events: Vec<ProcessEvent>| events.iter().map(|e| e.pid).collect::<Vec<_>>();
        assert_eq!(pids(ring_since(&ring, 0, usize::MAX)), vec![1, 2, 3, 4, 5]);
        assert_eq!(pids(ring_since(&ring, 200, usize::MAX)), vec![2, 3, 4, 5]);
        assert_eq!(pids(ring_since(&ring, 401, usize::MAX)), Vec::<u32>::new());
        // Bounded: the newest of the matching events.
        assert_eq!(pids(ring_since(&ring, 0, 2)), vec![4, 5]);
        assert_eq!(ring_oldest_ms(&ring), Some(100));
        assert_eq!(ring_oldest_ms(&VecDeque::new()), None);
    }

    /// An event of `pid` delivered at `ts`.
    fn at(kind: ProcessEventKind, ts: u64, pid: u32, ppid: u32, image: &str) -> ProcessEvent {
        let mut event = ev(kind, pid);
        event.timestamp_ms = ts;
        event.ppid = Some(ppid);
        event.process_path = image.to_string();
        event
    }

    fn kinds(events: &[ProcessEvent]) -> Vec<(ProcessEventKind, u32)> {
        events.iter().map(|e| (e.kind, e.pid)).collect()
    }

    /// A consumer that starts after the ring turned
    /// over (the app's core restarted, the helper running on) still reads
    /// the creations and images of the processes running now: the rundown
    /// row of the editor, the fork and exec of its extension host and of the
    /// harness the host started, in the order they were pushed, never the
    /// events of a process that exited, nor what the ring still holds (the
    /// exec of a process whose fork it evicted comes from the ring alone).
    #[test]
    fn the_live_record_serves_the_running_processes_the_ring_evicted() {
        use ProcessEventKind::{Exec, Exit, Fork, Running, TaskAccess};
        let mut stream = EventStream::new(4, 64);
        let lifetimes = [
            at(Running, 100, 20, 1, "Cursor"),
            at(Fork, 150, 80, 20, "Cursor"),
            at(Fork, 200, 30, 20, "Cursor"),
            at(Exec, 200, 30, 20, "Cursor Helper (Plugin)"),
            at(Fork, 300, 60, 20, "Cursor"),
            at(Exec, 301, 60, 20, "zsh"),
            at(Fork, 400, 50, 30, "Cursor Helper (Plugin)"),
            at(Exec, 405, 50, 30, "claude"),
            at(Exit, 500, 60, 20, "zsh"),
        ];
        for event in lifetimes {
            stream.push(event, true);
        }
        for ts in 600..610 {
            stream.push(at(TaskAccess, ts, 70, 1, "ps"), true);
        }
        // 80, forked before the ring turned over, execs after: its exec is
        // in the ring.
        stream.push(at(Exec, 610, 80, 20, "node"), true);
        let (ring, oldest) = stream.since(0, usize::MAX);
        assert_eq!(ring.len(), 4);
        assert_eq!(oldest, Some(607));
        assert_eq!(kinds(&ring).last(), Some(&(Exec, 80)));
        let live = stream.live_since(0, usize::MAX).expect("kept");
        let all = vec![
            (Running, 20),
            (Fork, 80),
            (Fork, 30),
            (Exec, 30),
            (Fork, 50),
            (Exec, 50),
        ];
        assert_eq!(kinds(&live.events), all);
        assert_eq!(live.tracked_processes, 4);
        assert_eq!((live.omitted_processes, live.refused_total), (0, 0));
        // A consumer that read up to the host's creation lacks what came at
        // or after it; one that read past it, the harness only.
        let later = stream.live_since(200, usize::MAX).unwrap();
        assert_eq!(kinds(&later.events), all[2..].to_vec());
        let after_host = stream.live_since(201, usize::MAX).unwrap();
        assert_eq!(kinds(&after_host.events), vec![(Fork, 50), (Exec, 50)]);
        // A consumer whose watermark the ring still holds lacks nothing.
        assert!(stream
            .live_since(608, usize::MAX)
            .unwrap()
            .events
            .is_empty());
        // Within the bound, whole processes only, the earliest begun first.
        let bounded = stream.live_since(0, 3).unwrap();
        assert_eq!(kinds(&bounded.events), all[..2].to_vec());
        assert_eq!(bounded.omitted_processes, 2);
        // A ring that never evicted holds everything itself.
        let mut fresh = EventStream::new(64, 64);
        fresh.push(at(Running, 100, 20, 1, "Cursor"), true);
        assert!(fresh.live_since(0, usize::MAX).unwrap().events.is_empty());
        // Not kept: no live part at all, and nothing is recorded.
        let mut plain = EventStream::new(1, 64);
        plain.push(at(Running, 100, 20, 1, "Cursor"), false);
        plain.push(at(Fork, 200, 30, 20, "Cursor"), false);
        assert_eq!(plain.live_since(0, usize::MAX), None);
        assert_eq!(plain.live_tracked(), 0);
    }

    /// The live record keeps per process the event that began it and the
    /// newest after it; a fork of a pid it still holds begins a new process
    /// (the exit of the one before was not delivered); past its bound a new
    /// process is not kept, and counted.
    #[test]
    fn the_live_record_is_bounded_per_process_and_in_processes() {
        use ProcessEventKind::{Exec, Fork, Running, TaskAccess};
        let mut stream = EventStream::new(1, 2);
        stream.push(at(Fork, 100, 30, 20, "zsh"), true);
        for (ts, image) in [(101, "a"), (102, "b"), (103, "c"), (104, "d"), (105, "e")] {
            stream.push(at(Exec, ts, 30, 20, image), true);
        }
        stream.push(at(TaskAccess, 200, 70, 1, "ps"), true);
        let images = |stream: &EventStream| -> Vec<String> {
            stream
                .live_since(0, usize::MAX)
                .unwrap()
                .events
                .iter()
                .map(|e| e.process_path.clone())
                .collect()
        };
        assert_eq!(images(&stream), vec!["zsh", "c", "d", "e"]);
        // The pid forked again: a new process, its own record.
        stream.push(at(Fork, 300, 30, 40, "bash"), true);
        stream.push(at(TaskAccess, 301, 70, 1, "ps"), true);
        assert_eq!(images(&stream), vec!["bash"]);
        // A second process fits; a third does not, and is counted.
        stream.push(at(Running, 400, 31, 1, "launchd"), true);
        stream.push(at(Exec, 401, 32, 1, "x"), true);
        stream.push(at(TaskAccess, 402, 70, 1, "ps"), true);
        let live = stream.live_since(0, usize::MAX).unwrap();
        assert_eq!(live.tracked_processes, 2);
        assert_eq!(live.refused_total, 1);
        assert_eq!(kinds(&live.events), vec![(Fork, 30), (Running, 31)]);
    }

    /// The bound holds whichever event begins a
    /// process, a fork included (the event Linux's fork tracepoint gives
    /// every thread): past it a newcomer is not kept and is counted, a pid
    /// the record holds is not refused, and nothing kept is pushed out.
    #[test]
    fn a_process_past_the_bound_is_not_kept_whichever_event_begins_it() {
        use ProcessEventKind::{Exec, Fork, Running, TaskAccess};
        let mut stream = EventStream::new(1, 2);
        stream.push(at(Fork, 100, 10, 1, "a"), true);
        stream.push(at(Fork, 101, 11, 1, "b"), true);
        for (kind, pid) in [(Fork, 12), (Fork, 13), (Exec, 14), (Running, 15)] {
            stream.push(at(kind, 102, pid, 1, "c"), true);
        }
        assert_eq!(stream.live_tracked(), 2);
        // A pid the record holds forks again: replaced, not refused.
        stream.push(at(Fork, 103, 10, 1, "d"), true);
        stream.push(at(TaskAccess, 200, 70, 1, "ps"), true);
        let live = stream.live_since(0, usize::MAX).unwrap();
        assert_eq!((live.tracked_processes, live.refused_total), (2, 4));
        let images: Vec<(u32, &str)> = live
            .events
            .iter()
            .map(|e| (e.pid, e.process_path.as_str()))
            .collect();
        assert_eq!(images, vec![(11, "b"), (10, "d")]);
    }

    /// An exec or a rundown row whose start differs
    /// from the record's begins a new record: the pid was handed out again
    /// and the exit of the process before was not delivered, so the new
    /// process does not take the old one's creation. The same start, or a
    /// start not read on either side, extends the record.
    #[test]
    fn a_gone_process_is_forgotten_and_a_later_holder_kept() {
        use ProcessEventKind::{Exec, Fork};
        let started = |mut event: ProcessEvent, start: Option<u64>| {
            event.process_start_ms = start;
            event
        };
        let mut stream = EventStream::new(1, 64);
        stream.push(started(at(Fork, 100, 30, 20, "a"), Some(100)), true);
        stream.push(started(at(Fork, 200, 31, 20, "b"), Some(200)), true);
        assert_eq!(stream.live.len(), 2);
        // 30 gone; 31 named with another start (its listing is older than
        // the record): kept.
        assert_eq!(stream.forget_live(&[(30, Some(100)), (31, Some(999))]), 1);
        assert!(!stream.live.contains_key(&30));
        assert!(stream.live.contains_key(&31));
        // A later holder of 30 begins a record; the stale listing of the
        // first holder does not drop it.
        stream.push(started(at(Exec, 5_000, 30, 90, "c"), Some(4_900)), true);
        assert_eq!(stream.forget_live(&[(30, Some(100))]), 0);
        assert!(stream.live.contains_key(&30));
        assert_eq!(
            stream.live_since(0, usize::MAX).unwrap().tracked_processes,
            2
        );
    }

    #[test]
    fn a_pid_held_by_a_process_with_another_start_begins_a_new_record() {
        use ProcessEventKind::{Exec, Fork, Running, TaskAccess};
        let started = |mut event: ProcessEvent, start: Option<u64>| {
            event.process_start_ms = start;
            event
        };
        let mut stream = EventStream::new(1, 64);
        stream.push(started(at(Fork, 100, 30, 20, "host"), Some(100)), true);
        stream.push(started(at(Exec, 110, 30, 20, "helper"), Some(100)), true);
        stream.push(started(at(Exec, 5_000, 30, 90, "x"), Some(4_900)), true);
        stream.push(started(at(Running, 5_100, 30, 90, "x"), Some(5_800)), true);
        stream.push(started(at(Exec, 5_200, 30, 90, "y"), None), true);
        stream.push(at(TaskAccess, 6_000, 70, 1, "ps"), true);
        let live = stream.live_since(0, usize::MAX).unwrap();
        let kept: Vec<(ProcessEventKind, &str)> = live
            .events
            .iter()
            .map(|e| (e.kind, e.process_path.as_str()))
            .collect();
        // The fork and exec of the first holder are gone; the second
        // holder's exec begins its record, a reading within the tolerance
        // and one not read extend it.
        assert_eq!(kept, vec![(Exec, "x"), (Running, "x"), (Exec, "y")]);
        assert!(starts_differ(Some(100), Some(1_101)));
        assert!(!starts_differ(Some(100), Some(1_100)));
        assert!(!starts_differ(None, Some(1)));
        assert!(!starts_differ(Some(1), None));
    }

    /// The in-place lookup answers what the copy-then-search it replaces
    /// answered (the fanotify writer resolution's
    /// `recent(MAX).iter().rev().find(..)`): the newest exec of the pid,
    /// never its fork / exit / other events nor another pid's exec.
    #[test]
    fn latest_exec_lookup_answers_like_the_ring_copy() {
        let mut ring: VecDeque<ProcessEvent> = VecDeque::new();
        let named = |kind, pid, name: &str| {
            let mut event = ev(kind, pid);
            event.process_name = name.to_string();
            event.process_path = format!("/usr/bin/{name}");
            event
        };
        for event in [
            named(ProcessEventKind::Fork, 100, "zsh"),
            named(ProcessEventKind::Exec, 100, "sh"),
            named(ProcessEventKind::Exec, 200, "node"),
            // An exec chain: the pid's newest image is the one that wrote.
            named(ProcessEventKind::Exec, 100, "python3"),
            named(ProcessEventKind::NetConnect, 100, "python3"),
            named(ProcessEventKind::Exit, 100, "python3"),
            named(ProcessEventKind::Fork, 300, "make"),
        ] {
            ring_push(&mut ring, event);
        }
        // Fill to the bound, so the search covers a full ring.
        for pid in 1_000..(1_000 + PROCESS_EVENT_RING_MAX as u32 - ring.len() as u32) {
            ring_push(&mut ring, ev(ProcessEventKind::Fork, pid));
        }
        assert_eq!(ring.len(), PROCESS_EVENT_RING_MAX);
        for pid in [100, 200, 300, 999_999] {
            let copied = ring_recent(&ring, PROCESS_EVENT_RING_MAX)
                .iter()
                .rev()
                .find(|e| e.pid == pid && e.kind == ProcessEventKind::Exec)
                .map(|e| (e.process_name.clone(), e.process_path.clone()));
            assert_eq!(ring_latest_exec_image(&ring, pid), copied, "pid {pid}");
        }
        assert_eq!(
            ring_latest_exec_image(&ring, 100),
            Some(("python3".to_string(), "/usr/bin/python3".to_string()))
        );
        assert_eq!(ring_latest_exec_image(&ring, 300), None, "a fork only");
    }

    /// The holder of a pid at a time is the newest one that had started by
    /// then: a later one, and a record without a start, are not taken.
    #[test]
    fn the_image_of_a_pids_holder_at_a_time_is_not_a_later_holders() {
        let mut ring: VecDeque<ProcessEvent> = VecDeque::new();
        for (kind, image, start) in [
            (ProcessEventKind::Running, "/usr/bin/first", Some(1_000)),
            (ProcessEventKind::Exec, "/usr/bin/second", Some(5_000)),
            (ProcessEventKind::Exec, "/usr/bin/second-again", Some(5_000)),
            (ProcessEventKind::Exit, "", Some(5_000)),
            (ProcessEventKind::Exec, "/usr/bin/third", Some(9_000)),
            (ProcessEventKind::Exec, "/usr/bin/unknown", None),
        ] {
            let mut event = ev(kind, 100);
            event.process_name = image.rsplit('/').next().unwrap().to_string();
            event.process_path = image.to_string();
            event.process_start_ms = start;
            ring_push(&mut ring, event);
        }
        let at = |by_ms| ring_image_started_by(&ring, 100, by_ms).map(|(_, path, _)| path);
        assert_eq!(at(999), None);
        assert_eq!(at(4_999).as_deref(), Some("/usr/bin/first"));
        assert_eq!(at(8_999).as_deref(), Some("/usr/bin/second-again"));
        assert_eq!(at(9_000).as_deref(), Some("/usr/bin/third"));
        assert_eq!(ring_image_started_by(&ring, 101, 9_000), None);
        // By its own start, a process is found whoever held the pid since.
        let of = |start_ms| ring_recorded_image(&ring, 100, start_ms);
        assert_eq!(of(5_000).as_deref(), Some("/usr/bin/second-again"));
        assert_eq!(of(1_000).as_deref(), Some("/usr/bin/first"));
        assert_eq!(of(5_010), None, "another process, a hundredth later");
    }

    #[test]
    #[serial]
    fn global_latest_exec_lookup_finds_a_pushed_exec() {
        clear_ring_for_tests();
        // A pid no live process holds; the push takes a try-lock that can
        // lose to a concurrent reader, so it is retried.
        let pid = 3_999_999_001;
        let mut exec = ev(ProcessEventKind::Exec, pid);
        exec.process_name = "sh".to_string();
        exec.process_path = "/bin/sh".to_string();
        let mut found = None;
        for _ in 0..100 {
            push(exec.clone());
            found = latest_exec_image(pid);
            if found.is_some() {
                break;
            }
        }
        assert_eq!(found, Some(("sh".to_string(), "/bin/sh".to_string())));
        assert_eq!(latest_exec_image(pid + 1), None);
        clear_ring_for_tests();
    }

    /// An access read before a process start and pushed after it reaches a
    /// consumer that has read the start.
    #[test]
    #[serial]
    fn a_held_event_reaches_a_consumer_that_read_past_its_time() {
        clear_ring_for_tests();
        let (start, access) = (3_999_999_011, 3_999_999_012);
        let mut held = ev(ProcessEventKind::TaskAccess, access);
        held.timestamp_ms = now_ms() - 2_000;
        let mut exec = ev(ProcessEventKind::Exec, start);
        exec.timestamp_ms = now_ms();
        let read = exec.timestamp_ms;
        push_retrying(exec);
        push_held(held);
        let (events, _) = (0..1_000)
            .find_map(|_| {
                std::thread::yield_now();
                since(read, usize::MAX)
            })
            .expect("the ring's lock");
        // The start is in the watermark's millisecond, the access after it.
        let of = |pid| events.iter().find(|event| event.pid == pid).cloned();
        assert!(of(start).is_some());
        assert!(of(access).is_some_and(|event| event.timestamp_ms >= read));
        clear_ring_for_tests();
    }

    /// The log line's count of starts without a path: a start Windows gave no
    /// path for, and nothing else that carries the mark or lacks it.
    #[test]
    #[serial]
    fn a_start_without_a_path_is_counted() {
        clear_ring_for_tests();
        let count = || COUNTERS.exec_without_path.load(Ordering::Relaxed);
        let before = count();
        for (kind, image_verified) in [
            (ProcessEventKind::Exec, Some(true)),
            (ProcessEventKind::Exec, None),
            (ProcessEventKind::Running, Some(false)),
            (ProcessEventKind::TaskAccess, Some(false)),
        ] {
            let mut event = ev(kind, 3_999_999_021);
            event.image_verified = image_verified;
            push(event);
        }
        assert_eq!(count(), before);
        let mut event = ev(ProcessEventKind::Exec, 3_999_999_022);
        event.image_verified = Some(false);
        push(event);
        assert_eq!(count(), before + 1);
        clear_ring_for_tests();
    }

    #[test]
    #[serial]
    fn global_ring_accepts_pushes_and_counts() {
        // Tolerant smoke test of the shared static: pushes that lose the
        // try-lock are counted in `dropped_locked`, never lost silently, and
        // the ring never exceeds its bound.
        clear_ring_for_tests();
        let before = counters();
        for pid in 0..50u32 {
            push(ev(ProcessEventKind::Fork, pid));
        }
        let after = counters();
        // At least ours: a live sensor elsewhere in the process may push too.
        assert!(after.fork - before.fork >= 50);
        let stored = recent(usize::MAX);
        assert!(stored.len() <= PROCESS_EVENT_RING_MAX);
        assert!(
            stored.len() as u64 + (after.dropped_locked - before.dropped_locked) >= 50
                || stored.is_empty(),
            "every push is stored or counted as dropped: stored={} dropped={}",
            stored.len(),
            after.dropped_locked - before.dropped_locked
        );
        clear_ring_for_tests();
    }

    #[test]
    #[serial]
    fn serde_roundtrip_skips_unmeasured_fields() {
        let mut event = ev(ProcessEventKind::TaskAccess, 42);
        event.target_pid = Some(7);
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            !json.contains("signing_id"),
            "unmeasured fields elided: {json}"
        );
        assert!(!json.contains("task_access_mask"), "{json}");
        assert!(json.contains("\"target_pid\":7"));
        let back: ProcessEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back, event);

        // The raw mask rides the wire when measured (helper -> core), and an
        // event from a helper that predates it still decodes (mask absent).
        event.task_access_mode = Some(1);
        event.task_access_mask = Some(0x001F_0FFF);
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"task_access_mask\":2035711"), "{json}");
        let back: ProcessEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back.task_access_mask, Some(0x001F_0FFF));
        let older = json.replace(",\"task_access_mask\":2035711", "");
        let back: ProcessEvent = serde_json::from_str(&older).unwrap();
        assert_eq!(back.task_access_mask, None);
        assert_eq!(back.task_access_mode, Some(1));
    }

    /// The runtime switches an environment defines: each name looked for
    /// and whether an entry carries it, by the entry's name only (a name
    /// that is a prefix of another, a value holding the name, an entry
    /// without `=` define nothing); nothing looked for is nothing measured.
    #[test]
    fn runtime_switches_are_read_by_name_only() {
        let names = vec![
            "BUN_OPTIONS".to_string(),
            "ELECTRON_RUN_AS_NODE".to_string(),
        ];
        let environment: Vec<&[u8]> = vec![
            b"HOME=/Users/u",
            b"BUN_OPTIONS_EXTRA=1",
            b"PATH=/bin:ELECTRON_RUN_AS_NODE=1",
            b"ELECTRON_RUN_AS_NODE",
            b"=C:",
            b"BUN_OPTIONS=--preload=./x.js",
        ];
        let present = runtime_switches_in(environment.iter().copied(), &names).unwrap();
        assert_eq!(present.get("BUN_OPTIONS"), Some(&true));
        assert_eq!(present.get("ELECTRON_RUN_AS_NODE"), Some(&false));
        assert_eq!(present.len(), 2);
        let clean = runtime_switches_in([b"HOME=/Users/u".as_slice()], &names).unwrap();
        assert!(clean.values().all(|seen| !seen));
        assert_eq!(runtime_switches_in(environment.iter().copied(), &[]), None);

        // The serialized event carries names and booleans, and an event
        // without the field (an older sensor) reads as unmeasured.
        let mut event = ev(ProcessEventKind::Exec, 7);
        event.runtime_switches = Some(present);
        let text = serde_json::to_string(&event).unwrap();
        assert!(text.contains(
            "\"runtime_switches\":{\"BUN_OPTIONS\":true,\"ELECTRON_RUN_AS_NODE\":false}"
        ));
        assert!(!text.contains("preload"));
        let older = serde_json::to_string(&ev(ProcessEventKind::Exec, 7)).unwrap();
        assert!(!older.contains("runtime_switches"));
        let back: ProcessEvent = serde_json::from_str(&older).unwrap();
        assert_eq!(back.runtime_switches, None);
    }
}
