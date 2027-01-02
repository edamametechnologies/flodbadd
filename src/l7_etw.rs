// Windows ETW (Event Tracing for Windows) process and file attribution.
//
// Uses the Windows kernel ETW providers (Microsoft-Windows-Kernel-Process,
// TCP/IP, and FileIo) to maintain:
//   1. A live process table populated by kernel Process Start/End events.
//   2. A connection-to-PID map from TCP/IP Connect/Accept events.
//   3. A file attribution table populated by FileIo Create / Write events,
//      mapping recently-written file paths to the process that wrote them.
//   4. A namespace table populated by FileIo Delete / Rename events (and
//      their DeletePath / RenamePath twins, and opens with
//      FILE_DELETE_ON_CLOSE), mapping recently deleted or renamed paths --
//      a rename's old and new name -- to the process that deleted or
//      renamed them. Kept apart from the writes so a delete never takes the
//      writer's identity, and a write looked up after the file was removed
//      never takes the remover's.
//   5. A creation table populated by the FileIo Create events that open a
//      file or create it when there is none: no write, but the only record
//      of who created a file its program writes to later or never.
//
// The file tables are the Windows counterpart of the ES file attribution
// table on macOS (l7_es.rs).  They are consumed by the FIM subsystem in
// fim.rs to attribute file events to processes at kernel-delivered time,
// avoiding the race conditions inherent in polling.
//
// On non-Windows platforms or when the `etw` feature is not enabled,
// all public functions gracefully fall back to no-op stubs so the rest of
// the codebase does not need to care whether ETW is available.

use crate::sessions::{Session, SessionL7};
#[cfg(all(target_os = "windows", feature = "etw"))]
use crate::win_path_normalize::normalize_win_path;
use tracing::info;

// PTRACE_MODE vocabulary the detector shares across backends
// (`ProcessEvent::task_access_mode`).
const TASK_ACCESS_READ: u32 = 1;
const TASK_ACCESS_ATTACH: u32 = 2;

// PROCESS_* access rights (winnt.h), plus the generic and special rights an
// `OpenProcess` caller may put in the same mask. The PTRACE_MODE vocabulary
// maps onto the mask like this:
//   ATTACH (2): VM_WRITE / VM_OPERATION / CREATE_THREAD asked for on their
//               own -- the debugger-grade opens (task_for_pid / ptrace attach)
//   READ   (1): VM_READ without any of the above -- the read-only task port
//               shape (macOS GET_TASK_READ), which updaters, crash handlers
//               and process monitors take on every process -- and the
//               blanket asks (every right at once, see below)
//   neither   : query-only opens, never forwarded
// Before 2026-09-08 VM_READ alone was ATTACH-grade, so Google Updater
// reading svchost graded like a scraper on the idle baseline.
const PROCESS_CREATE_THREAD: u32 = 0x0002;
const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
/// `PROCESS_ALL_ACCESS` as the pre-Vista SDK spells it:
/// `STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFF`. .NET Framework still
/// asks for exactly this (`NativeMethods.PROCESS_ALL_ACCESS`); the Vista+
/// value `0x1FFFFF` (0xFFFF specific rights) is a superset of it.
const PROCESS_ALL_ACCESS_LEGACY: u32 = 0x001F_0FFF;
const DEBUGGER_GRADE_RIGHTS: u32 = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;

/// Map an `OpenProcess` desired-access mask onto the PTRACE_MODE vocabulary
/// (`1` READ, `2` ATTACH). `None` is a query-only open, never forwarded.
///
/// Graded by the specific rights the mask carries:
///
/// - A blanket ask -- every right of the process object at once -- is READ,
///   not ATTACH. It is what managed frameworks request for any operation
///   (.NET's `System.Diagnostics.Process` asks for it to read a process name
///   or take `Process.Handle`), so grading it as an attach made every .NET
///   tool that walks processes a CRITICAL generator (Chocolatey opening the CI
///   runner worker on the `edamame_cli` / `edamame_helper` Windows gates). It
///   still carries VM_READ, so a named sensitive victim stays CRITICAL and
///   only the detector's enumeration breadth rule (>= 3 distinct read
///   targets) relieves it. Its spellings: the Vista+ `0x1FFFFF` and the
///   legacy `0x1F0FFF` that .NET Framework (Chocolatey) still sends -- until
///   2026-09-29 only the exact Vista value counted, so the legacy one graded
///   ATTACH and the read relief could never apply.
/// - A mask spelled only in generic rights or `MAXIMUM_ALLOWED` is not
///   forwarded. Expanding them (GENERIC_ALL / MAXIMUM_ALLOWED as the blanket
///   ask, GENERIC_READ / GENERIC_WRITE through the generic mapping) was tried
///   on 2026-09-29 and raised CRITICAL findings from benign helpers on an idle
///   Windows runner: conhost opening its console clients with
///   MAXIMUM_ALLOWED, Firefox's crashhelper opening firefox with GENERIC_ALL.
///   Forwarding them waits for a relief for a helper opening the program
///   that started it from the same install.
/// - The SPECIFIC rights a scrape or an injection needs -- VM_WRITE,
///   VM_OPERATION, CREATE_THREAD asked for on their own -- stay ATTACH.
/// - Read and query rights alone (VM_READ with or without
///   QUERY_[LIMITED_]INFORMATION) are READ; query rights alone are not
///   forwarded.
///
/// A READ-grade open is dropped before the ring only when its requester is
/// OS-shipped, and an image in a user-writable %SystemRoot% subtree never is
/// (`is_os_shipped_windows_image`).
///
/// DUP_HANDLE is not graded: the kernel's own System process (pid 4, no image
/// path) duplicates handles out of services all the time, so an ATTACH grade
/// would flood the stream with cross-process access records on an idle
/// Windows host (Windows CI, 2026-09-25). Handle theft out of lsass stays
/// an open gap.
///
/// Pure and platform-neutral so the mapping is unit-tested on every host, not
/// only on a Windows build with the `etw` feature.
pub fn task_access_mode_for_desired_access(desired_access: u32) -> Option<u32> {
    if desired_access & PROCESS_ALL_ACCESS_LEGACY == PROCESS_ALL_ACCESS_LEGACY {
        return Some(TASK_ACCESS_READ);
    }
    if desired_access & DEBUGGER_GRADE_RIGHTS != 0 {
        return Some(TASK_ACCESS_ATTACH);
    }
    if desired_access & PROCESS_VM_READ != 0 {
        return Some(TASK_ACCESS_READ);
    }
    None
}

/// Whether an `OpenProcess` mask that [`task_access_mode_for_desired_access`]
/// does not grade asks for memory rights in generic spelling only
/// (`GENERIC_ALL`, `GENERIC_READ`, `GENERIC_WRITE`, `MAXIMUM_ALLOWED`). Such
/// an open is not forwarded; it is counted
/// ([`generic_opens_not_graded`]), so its absence from the stream reads as
/// not measured. `GENERIC_EXECUTE` maps onto no memory right.
#[cfg(any(all(target_os = "windows", feature = "etw"), test))]
fn asks_in_generic_rights_only(desired_access: u32) -> bool {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    task_access_mode_for_desired_access(desired_access).is_none()
        && desired_access & (GENERIC_READ | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED) != 0
}

/// Whether a loss the kernel session reported at `last_loss_ms` (0: none)
/// can have taken operations around `at_ms`: the report arrives with or after
/// what it stands for, so a loss reported from a second before `at_ms` on (the
/// window a closer is looked for in) can.
#[cfg(any(all(target_os = "windows", feature = "etw"), test))]
fn loss_can_cover(last_loss_ms: u64, at_ms: u64) -> bool {
    last_loss_ms != 0 && last_loss_ms.saturating_add(1_000) >= at_ms
}

/// Whether a file event at `event_at` happened before the process now holding
/// its pid in the process table started (`process_started_at`); both are
/// FILETIMEs. Then the pid belonged to an earlier process at the time, and
/// the table's occupant is not the actor. `false` when either time is
/// unknown: the event is recorded as before, the occupant being the pid's
/// only candidate.
///
/// Pure and platform-neutral so it is unit-tested on every host.
pub fn file_event_predates_process(event_at: Option<i64>, process_started_at: Option<i64>) -> bool {
    matches!(
        (event_at, process_started_at),
        (Some(event_at), Some(started_at)) if event_at < started_at
    )
}

/// Whether the process-table row of a parent pid can be the parent of a
/// process started at `child_started_at`: a row that started later is of a
/// process the pid was handed to after the parent exited. Both are
/// FILETIMEs; `true` when either is unknown, the row being the pid's only
/// candidate.
pub fn row_can_be_parent(parent_started_at: Option<i64>, child_started_at: Option<i64>) -> bool {
    !matches!(
        (parent_started_at, child_started_at),
        (Some(parent), Some(child)) if parent > child
    )
}

/// A FILETIME (100 ns intervals since 1601-01-01, the clock of the event
/// header timestamps) as epoch milliseconds. `None` before the Unix epoch.
pub fn filetime_to_unix_ms(filetime: i64) -> Option<u64> {
    filetime_to_unix_us(filetime).map(|us| us / 1_000)
}

/// The same in epoch microseconds: the order of two operations a
/// millisecond apart or less (a handle's close and the first operation
/// after it) is read from it.
pub fn filetime_to_unix_us(filetime: i64) -> Option<u64> {
    const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
    let since_epoch = filetime.checked_sub(FILETIME_UNIX_EPOCH)?;
    u64::try_from(since_epoch / 10).ok()
}

/// The system time (FILETIME) of an event the kernel stamped with the
/// performance counter reading `raw_qpc`, against the counter and the system
/// clock read together now (`qpc_now`, `now_filetime`) at the counter's
/// frequency `qpc_frequency`: the system clock's present reading less the
/// time elapsed since the event by the counter. `None` for an unstamped event
/// or a reading that does not convert.
///
/// The sessions stamp events with the performance counter. Left to
/// ProcessTrace, the counter is converted from the session's start: once the
/// system clock has been adjusted since (time synchronization slews it and
/// steps it), every converted time is off by the adjustment, which grows
/// with the session's age, while the file monitor stamps its notifications
/// with the system clock's present reading and takes an operation as the one
/// behind a notification only within `EVENT_TIME_SLACK_MS` of it. Converted
/// against the present reading, the two share one clock, up to what the clock
/// itself moves while the event waits for delivery: its adjustment rate times
/// the delay (microseconds a second, milliseconds a second while time
/// synchronization corrects its phase), a whole step for an event in flight
/// when the clock is stepped, and the skew between the counter read and the
/// clock read (normally a fraction of a microsecond), which reads the event
/// later.
pub fn qpc_to_filetime_now(
    raw_qpc: i64,
    qpc_now: i64,
    now_filetime: i64,
    qpc_frequency: i64,
) -> Option<i64> {
    if raw_qpc <= 0 || qpc_frequency <= 0 || now_filetime <= 0 {
        return None;
    }
    let elapsed_100ns =
        (i128::from(qpc_now) - i128::from(raw_qpc)) * 10_000_000 / i128::from(qpc_frequency);
    i64::try_from(i128::from(now_filetime) - elapsed_100ns)
        .ok()
        .filter(|filetime| *filetime > 0)
}

/// How far after the present clock an event's counter reading may convert
/// before the counter the session stamps with and the one read at delivery
/// are taken not to share one timeline: an event is stamped before it is
/// delivered, so only the skew between the two reads of the conversion puts
/// it later, normally by a fraction of a microsecond.
pub const QPC_AHEAD_TOLERANCE_MS: i64 = 5;

/// How long before the present clock an event's counter reading may convert
/// before the same: a delivery backlog is seconds.
pub const QPC_BEHIND_TOLERANCE_MS: i64 = 600_000;

/// The time elapsed since an event by the counter, in milliseconds (negative
/// when the reading is after the present one), when it says the counter the
/// session stamped `raw_qpc` with and the one read at delivery (`qpc_now`,
/// at `qpc_frequency`) do not share one timeline: more than
/// [`QPC_AHEAD_TOLERANCE_MS`] after the present, or more than
/// [`QPC_BEHIND_TOLERANCE_MS`] before it. `None` for a plausible reading, and
/// for an unstamped event or no frequency, which do not convert at all.
pub fn implausible_counter_elapsed_ms(
    raw_qpc: i64,
    qpc_now: i64,
    qpc_frequency: i64,
) -> Option<i64> {
    if raw_qpc <= 0 || qpc_frequency <= 0 {
        return None;
    }
    let elapsed_ms =
        (i128::from(qpc_now) - i128::from(raw_qpc)) * 1_000 / i128::from(qpc_frequency);
    let plausible = (-i128::from(QPC_AHEAD_TOLERANCE_MS)..=i128::from(QPC_BEHIND_TOLERANCE_MS))
        .contains(&elapsed_ms);
    (!plausible).then(|| i64::try_from(elapsed_ms).unwrap_or(i64::MAX))
}

/// Where one of this process's two Windows trace sessions stands
/// ([`session_states`]): why a sensor that delivered, or never did, delivers
/// nothing now.
///
/// Serialized by name ([`EtwSessionState::as_str`]) and read by name, so that
/// a state a newer process sends (the helper's, through the coverage
/// snapshot) reads as [`EtwSessionState::Unknown`] and never fails the record
/// it arrives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtwSessionState {
    /// Not open: still starting, or its start was refused (it needs
    /// Administrator rights).
    NotOpen,
    /// Open, its events read.
    Running,
    /// It ended because this process shut its sessions down ([`shutdown`]).
    EndedHere,
    /// It was open and ended, and this process did not end it. Nothing opens
    /// it again in this process: what it fed is not measured from then until
    /// the process restarts.
    EndedElsewhere,
    /// A state a newer process sent. Says nothing either way.
    Unknown,
}

const ETW_SESSION_STATE_NAMES: &[(EtwSessionState, &str)] = &[
    (EtwSessionState::NotOpen, "not_open"),
    (EtwSessionState::Running, "running"),
    (EtwSessionState::EndedHere, "ended_here"),
    (EtwSessionState::EndedElsewhere, "ended_elsewhere"),
    (EtwSessionState::Unknown, "unknown"),
];

impl EtwSessionState {
    /// Stable name, for the coverage snapshot and logs.
    pub fn as_str(self) -> &'static str {
        ETW_SESSION_STATE_NAMES
            .iter()
            .find(|(state, _)| *state == self)
            .map_or("unknown", |(_, name)| name)
    }

    /// The state a name stands for; [`EtwSessionState::Unknown`] for a name
    /// this build does not know.
    pub fn from_name(name: &str) -> Self {
        ETW_SESSION_STATE_NAMES
            .iter()
            .find(|(_, known)| *known == name)
            .map_or(EtwSessionState::Unknown, |(state, _)| *state)
    }
}

impl serde::Serialize for EtwSessionState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for EtwSessionState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(EtwSessionState::from_name(&name))
    }
}

/// The two trace sessions of this process, which open and end separately.
/// Only a state's name is tolerant, as for the macOS clients
/// (`crate::l7_es::EsClientStates`): both fields stay for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EtwSessionStates {
    /// The kernel session: starts and ends of programs, connections, and the
    /// file operations the file monitor names a writer from.
    pub kernel: EtwSessionState,
    /// The audit session: opens of one process by another (task access).
    pub process_opens: EtwSessionState,
}

/// What a session's thread keeps of its [`EtwSessionState`]. Platform-neutral
/// so its rules are tested on every host.
#[cfg_attr(not(all(target_os = "windows", feature = "etw")), allow(dead_code))]
struct SessionStateCell(std::sync::atomic::AtomicU8);

#[cfg_attr(not(all(target_os = "windows", feature = "etw")), allow(dead_code))]
impl SessionStateCell {
    const NOT_OPEN: u8 = 0;
    const RUNNING: u8 = 1;
    const ENDED_HERE: u8 = 2;
    const ENDED_ELSEWHERE: u8 = 3;

    const fn new() -> Self {
        Self(std::sync::atomic::AtomicU8::new(Self::NOT_OPEN))
    }

    /// The session is open and its events are read, for the first time or
    /// again.
    fn opened(&self) {
        self.0
            .store(Self::RUNNING, std::sync::atomic::Ordering::Release);
    }

    /// Reading an open session's events returned: the session ended.
    /// `shut_down`: this process had shut its sessions down by then. Returns
    /// whether it ended without this process.
    fn ended(&self, shut_down: bool) -> bool {
        let code = if shut_down {
            Self::ENDED_HERE
        } else {
            Self::ENDED_ELSEWHERE
        };
        self.0.store(code, std::sync::atomic::Ordering::Release);
        !shut_down
    }

    fn state(&self) -> EtwSessionState {
        match self.0.load(std::sync::atomic::Ordering::Acquire) {
            Self::RUNNING => EtwSessionState::Running,
            Self::ENDED_HERE => EtwSessionState::EndedHere,
            Self::ENDED_ELSEWHERE => EtwSessionState::EndedElsewhere,
            _ => EtwSessionState::NotOpen,
        }
    }
}

/// `ERROR_SUCCESS` and `ERROR_WMI_INSTANCE_NOT_FOUND`, the two answers of
/// `ProcessTrace` that say its session is gone. Checked against the `windows`
/// crate where it is built.
#[cfg_attr(not(all(target_os = "windows", feature = "etw")), allow(dead_code))]
const TRACE_ENDED: u32 = 0;
#[cfg_attr(not(all(target_os = "windows", feature = "etw")), allow(dead_code))]
const TRACE_SESSION_NOT_FOUND: u32 = 4201;

/// Whether this process still has to close its session once `ProcessTrace`
/// returned `status`. A handle names a session only while that session is
/// open, so one that has ended is not stopped by its handle again:
///
/// - `closed_here`: `shutdown` already closed it;
/// - `status` says that it ended, or that it is no longer there.
///
/// With any other status reading its events failed and it may still be open.
/// Platform-neutral so its rules are tested on every host.
#[cfg_attr(not(all(target_os = "windows", feature = "etw")), allow(dead_code))]
fn session_left_to_close(status: u32, closed_here: bool) -> bool {
    !closed_here && !matches!(status, TRACE_ENDED | TRACE_SESSION_NOT_FOUND)
}

#[cfg(all(target_os = "windows", feature = "etw"))]
mod win {
    use super::*;
    use dashmap::DashMap;
    use once_cell::sync::OnceCell;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tracing::{debug, error, warn};

    use std::sync::atomic::{AtomicU32, AtomicU64};
    use std::time::Instant;

    use windows::core::{GUID, PCWSTR};
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_HEADER_FLAG_32_BIT_HEADER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_FILE_IO_INIT,
        EVENT_TRACE_FLAG_IMAGE_LOAD, EVENT_TRACE_FLAG_NETWORK_TCPIP, EVENT_TRACE_FLAG_PROCESS,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_RAW_TIMESTAMP,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };
    use windows::Win32::System::Threading::GetCurrentProcessId;

    use crate::etw_fileio_payload::{
        ActorRecord, DeleteOnCloseOpener, FileAccessTable, FileAccesses, ObjectName,
        PathActorRecords,
    };
    use crate::etw_pid_lives::{
        is_kept_image, operation_image, runs_since_start, PidHolder, PidLives,
    };
    use crate::process_events as proc_events;

    const _: () = {
        assert!(super::TRACE_ENDED == windows::Win32::Foundation::ERROR_SUCCESS.0);
        assert!(
            super::TRACE_SESSION_NOT_FOUND
                == windows::Win32::Foundation::ERROR_WMI_INSTANCE_NOT_FOUND.0
        );
    };

    const KERNEL_LOGGER_NAME: &str = "NT Kernel Logger";

    // Well-known GUIDs for kernel providers
    const SYSTEM_TRACE_CONTROL_GUID: GUID = GUID::from_u128(0x9e814aad_3204_11d2_9a82_006008a86939);

    // Event opcodes for TCP/IP events
    const EVENT_TRACE_TYPE_CONNECT: u8 = 12; // TcpIp/Connect (TCP connect complete)
    const EVENT_TRACE_TYPE_ACCEPT: u8 = 15; // TcpIp/Accept (incoming TCP accept)
    const EVENT_TRACE_TYPE_RECONNECT: u8 = 16; // TcpIp/Reconnect

    // Event opcodes for Process events
    const EVENT_TRACE_TYPE_START: u8 = 1; // Process/Start
    const EVENT_TRACE_TYPE_END: u8 = 2; // Process/End

    // Process/DCStart: the kernel logger's rundown, one per process already
    // running when the session starts (same payload as Process/Start).
    const EVENT_TRACE_TYPE_DC_START: u8 = 3;

    // FileIo event opcodes and payload layouts (all delivered by
    // EVENT_TRACE_FLAG_FILE_IO_INIT, i.e. initiation events in the caller's
    // process context) live in `crate::etw_fileio_payload`, which decodes
    // them on every host for the unit tests.

    // Open file objects seen at FileIo/Create by a foreign process, keyed by
    // the kernel `FileObject` pointer, so a later FileIo/Write on that
    // object can be attributed to the writer's path. Bounded; entries die
    // at Cleanup/Close, when an open reuses their address (2.3.3), or, once
    // the table is full, after `FILE_OBJECT_TTL_SECS`
    // (`etw_fileio_payload::FileObjectPaths`).
    //
    // 2.3.2: only objects under a FIM watch root are remembered, and a full
    // table evicts its oldest entries instead of refusing the new one. Until
    // then every FileIo/Create on the machine took a slot and a full table
    // dropped the newest object, the one about to be written: on a busy host
    // the write or rename that followed found no path, and about one Chrome
    // store write in a hundred reached the consumer with no writer (a
    // Windows 10 host, 2026-11-03: 2,168 of 2,186 attributed).
    const FILE_OBJECT_MAX_ENTRIES: usize = 65_536;
    const FILE_OBJECT_TTL_SECS: u64 = 120;

    // Provider GUIDs
    const TCP_IP_GUID: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
    const PROCESS_GUID: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
    const FILEIO_GUID: GUID = GUID::from_u128(0x90cbdc39_4a3e_11d1_84f4_0000f80464e3);
    /// The event-trace class a real-time consumer receives when the session
    /// lost events before delivering them (`RT_LostEvent`: RTLostEvent 32,
    /// RTLostBuffer 33).
    const RT_LOST_EVENT_GUID: GUID = GUID::from_u128(0x6a399ae0_4bc6_4de9_870b_3657f8947e7e);
    /// Lost-event reports the kernel session delivered.
    static LOST_EVENT_REPORTS: AtomicU64 = AtomicU64::new(0);
    /// When the last of them was received (Unix milliseconds); 0 before one.
    static LAST_LOST_EVENT_REPORT_MS: AtomicU64 = AtomicU64::new(0);
    /// Process opens left out of the stream because they ask in generic
    /// rights only (`super::asks_in_generic_rights_only`).
    static GENERIC_OPENS_NOT_GRADED: AtomicU64 = AtomicU64::new(0);
    /// Events whose counter reading converted implausibly far from the
    /// present clock (`super::implausible_counter_elapsed_ms`).
    static CLOCK_CONVERSION_ANOMALIES: AtomicU64 = AtomicU64::new(0);
    /// The clock the kernel session reported when it was opened
    /// (`LogfileHeader.ReservedFlags`, 1 for the performance counter); 0
    /// before.
    static KERNEL_SESSION_CLOCK: AtomicU32 = AtomicU32::new(0);

    // Task access (cross-process memory access monitoring) on Windows: the
    // kernel's Microsoft-Windows-Kernel-Audit-API-Calls manifest provider
    // reports every PsOpenProcess with the target pid and the desired-access mask.
    // A manifest provider cannot ride the NT Kernel Logger, so it gets its
    // own private real-time session. No driver, admin session only.
    const KERNEL_AUDIT_API_CALLS_GUID: GUID =
        GUID::from_u128(0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23);
    const AUDIT_SESSION_NAME: &str = "EDAMAME-KernelAuditApiCalls";
    /// Event id of `PsOpenProcess` in that provider; payload
    /// `TargetProcessId: u32, DesiredAccess: u32, ReturnCode: u32`. The mask
    /// is graded by `super::task_access_mode_for_desired_access`.
    const AUDIT_EVENT_PS_OPEN_PROCESS: u16 = 5;

    // Image loads ride the NT Kernel Logger (EVENT_TRACE_FLAG_IMAGE_LOAD).
    // Its `Process/Start` names an image by the bare `ImageFileName`: a
    // short-lived process started by bare name (`wmic process ...`) that is
    // gone before its Start event is consumed keeps only that name, and an
    // OS-shipped requester then reads as an unknown one (edamame_cli Windows
    // gate: `WMIC.exe` reading `Runner.Worker.exe`, CRITICAL, every run since
    // 2026-09-30). The program image mapped into a new process carries the
    // full NT path, logged as the process is created. (The Kernel-Process
    // manifest provider's ProcessStart would carry it too, but Windows 11
    // build 26200 delivers no ProcessStart to a user session.)
    const IMAGE_LOAD_GUID: GUID = GUID::from_u128(0x2cb15d1d_5fc1_11d2_abe1_00a0c911f518);
    const EVENT_TRACE_TYPE_LOAD: u8 = 10; // Image/Load
    /// Pids whose processes and program images are kept (`PID_LIVES`), and
    /// for how long after the last event of each. A record only ever serves
    /// the process it describes, so the bound is memory, not correctness.
    const PID_LIVES_MAX_ENTRIES: usize = 8_192;
    const PID_LIVES_TTL: std::time::Duration = std::time::Duration::from_secs(120);
    /// How long an open by a requester known only by a bare image name waits
    /// for that process's program-image record. The two sessions deliver
    /// per-CPU buffers about once a second each, so the record of a process's
    /// creation can arrive after its first open.
    const PENDING_TASK_ACCESS_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
    const PENDING_TASK_ACCESS_MAX: usize = 512;
    /// How many process events wait at most behind a start whose image is
    /// still to come (`etw_start_hold`), and how long each at most after it
    /// arrived. The usual end of a wait comes earlier: the image itself, or
    /// the session's delivery slack in event time (`event_record_callback`).
    const START_HOLD_MAX_EVENTS: usize = 4_096;
    const START_HOLD_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

    // File attribution table limits -- same as ES on macOS (l7_es.rs)
    const FILE_ATTR_MAX_ENTRIES: usize = 50_000;
    const FILE_ATTR_TTL_SECS: u64 = super::ETW_FILE_TABLE_TTL_SECS;
    const FILE_ATTR_PRUNE_INTERVAL: u64 = 1_000;

    /// FILETIME of the UNIX epoch (100 ns intervals since 1601-01-01).
    const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

    #[derive(Clone, Debug)]
    pub struct FimEtwAttribution {
        pub pid: u32,
        pub process_name: String,
        pub process_path: String,
        /// When the process held `pid` (FILETIME): the operation's kernel
        /// time. `None` for a process identified otherwise, whose name and
        /// path stand as they are.
        pub held_pid_at: Option<u64>,
        pub recorded_at: Instant,
        /// In the namespace table: the operation deleted the file (a delete
        /// through an object or by name, or the close of an object opened
        /// to delete its file), not a rename or an open to delete on close.
        pub deletes: bool,
    }

    /// An attribution table: per canonical path, the operations the session
    /// saw, each with its kernel time (`PathActorRecords`).
    type ActorTable = DashMap<String, PathActorRecords<FimEtwAttribution>>;

    fn record_is_fresh(attr: &FimEtwAttribution) -> bool {
        attr.recorded_at.elapsed().as_secs() <= FILE_ATTR_TTL_SECS
    }

    /// The access record's TTL: how long a file object last used counts.
    fn access_is_fresh(recorded_at: Instant) -> bool {
        recorded_at.elapsed().as_secs() <= FILE_ACCESS_TTL_SECS
    }

    /// How long the access record keeps a file object after its last
    /// operation. Its readers ask about events at most
    /// `fim::FIM_BACKFILL_MAX_EVENT_AGE_SECS` (30 s, the ETW tables' TTL) old
    /// (the drain-time backfill; the deferred lookups end at 8 s); an
    /// event's own operations are read up to a few seconds after it
    /// (`etw_fileio_payload::SESSION_DELIVERY_SLACK_MS`), and the record is
    /// pruned every five seconds: 30 + 5 + 5 s of margin. An object idle for
    /// longer answers nothing a reader asks. It was 120 s, the file-object
    /// table's TTL, until 2.3.4.
    const FILE_ACCESS_TTL_SECS: u64 = 40;

    // The record outlives every event a reader asks about, its delivery and
    // a prune period.
    const _: () = assert!(
        FILE_ACCESS_TTL_SECS * 1_000
            >= super::ETW_FILE_TABLE_TTL_SECS * 1_000
                + crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS
                + crate::etw_fileio_payload::FILE_ACCESS_PRUNE_PERIOD.as_millis() as u64
    );

    /// How many file keys the access record keeps named: twice the files it
    /// keeps (`etw_fileio_payload::FILE_ACCESS_MAX_PATHS`), a key of a file
    /// whose record went being of no use.
    const FILE_ACCESS_MAX_KEYS: usize = 2 * crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS;

    /// The process behind a recorded operation, as the session knows it by
    /// now: the events of a process and its operations are read in any order,
    /// and the pid may have been another process's when the operation was
    /// read (`etw_pid_lives`).
    fn etw_actor(record: &ActorRecord<FimEtwAttribution>) -> EtwActor {
        let actor = &record.actor;
        let holder = actor
            .held_pid_at
            .and_then(|at| PID_LIVES.get(&actor.pid).map(|lives| lives.holder_at(at)))
            .unwrap_or(PidHolder::Unrecorded);
        let (process_name, process_path) =
            operation_image(holder, actor.pid, &actor.process_name, &actor.process_path);
        EtwActor {
            pid: actor.pid,
            process_name,
            process_path,
            at_ms: record.at_ms,
        }
    }

    pub struct FileEventCounters {
        pub create_received: AtomicU64,
    }

    impl Default for FileEventCounters {
        fn default() -> Self {
            Self {
                create_received: AtomicU64::new(0),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct EtwProcessInfo {
        pub pid: u32,
        pub ppid: u32,
        pub process_name: String,
        pub process_path: String,
        pub username: String,
        pub session_id: u32,
        pub exit_code: Option<u32>,
        /// When this process came to exist, as a FILETIME (the clock of the
        /// event header timestamps): its Process/Start event's timestamp, or
        /// the kernel's creation time for a process found running. `None`
        /// when unknown. A file event older than this was not this
        /// process's: the pid was its predecessor's then.
        pub started_at: Option<i64>,
    }

    // 4-tuple key for TCP connection tracking
    #[derive(Clone, Debug, Hash, PartialEq, Eq)]
    pub struct TcpConnectionKey {
        pub src_ip: IpAddr,
        pub src_port: u16,
        pub dst_ip: IpAddr,
        pub dst_port: u16,
    }

    pub struct FlodbaddL7Etw {
        process_table: Arc<DashMap<u32, EtwProcessInfo>>,
        connection_table: Arc<DashMap<TcpConnectionKey, u32>>,
        file_attribution_table: Arc<ActorTable>,
        /// Who deleted or renamed a path (see the module header, table 4).
        file_namespace_table: Arc<ActorTable>,
        /// Who opened a path with a request that creates the file when there
        /// is none (`etw_fileio_payload::creation_behind`).
        file_creation_table: Arc<ActorTable>,
        /// Who touched a path, by the file's identity
        /// (`etw_fileio_payload::FileAccesses`).
        file_access_table: Arc<FileAccessTable>,
        // Diagnostics counter; the read path lives on the trace-thread
        // clone, so the struct's own handle is retention-only.
        #[allow(dead_code)]
        file_insert_counter: Arc<AtomicU64>,
        file_event_counters: Arc<FileEventCounters>,
        available: Arc<AtomicBool>,
    }

    /// How long `init` waits for the session thread to say whether the
    /// trace opened. StartTrace and OpenTrace answer within milliseconds;
    /// past this the status is read live and the start is logged as still
    /// under way.
    const SESSION_START_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

    /// The session thread's report to `init`: `true` once the trace is open
    /// and consuming, `false` when the thread gives up before that (sent on
    /// drop when the thread returns, or unwinds, unreported).
    struct SessionOutcome(Option<std::sync::mpsc::Sender<bool>>);

    impl SessionOutcome {
        fn report(&mut self, started: bool) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(started);
            }
        }
    }

    impl Drop for SessionOutcome {
        fn drop(&mut self) {
            self.report(false);
        }
    }

    /// What `init` learnt within its wait: `Some(started)`, or `None` while
    /// the thread is still starting. A dropped sender (the thread never ran)
    /// is a start that did not happen.
    fn session_start_outcome(
        received: Result<bool, std::sync::mpsc::RecvTimeoutError>,
    ) -> Option<bool> {
        match received {
            Ok(started) => Some(started),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Some(false),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
        }
    }

    /// The status text for the trace's state now. Computed when read: the
    /// session opens after `init` returns and ends when it is stopped, so a
    /// text frozen at `init` described neither.
    fn status_text(available: bool) -> &'static str {
        if available {
            "Enabled: Windows ETW kernel trace with TCP/IP, Process, and FileIo providers"
        } else {
            "Disabled: ETW kernel trace session is not running (needs Administrator)"
        }
    }

    #[cfg(test)]
    mod session_start_tests {
        use super::{session_start_outcome, status_text, SessionOutcome};
        use std::sync::mpsc::{channel, RecvTimeoutError};
        use std::time::Duration;

        #[test]
        fn the_status_follows_the_trace_state() {
            assert!(status_text(true).starts_with("Enabled"));
            assert!(status_text(false).starts_with("Disabled"));
        }

        #[test]
        fn the_start_outcome_is_what_the_thread_reported_or_a_timeout() {
            assert_eq!(session_start_outcome(Ok(true)), Some(true));
            assert_eq!(session_start_outcome(Ok(false)), Some(false));
            assert_eq!(
                session_start_outcome(Err(RecvTimeoutError::Disconnected)),
                Some(false)
            );
            assert_eq!(session_start_outcome(Err(RecvTimeoutError::Timeout)), None);
        }

        #[test]
        fn an_unreported_outcome_reads_as_not_started_and_a_report_is_sent_once() {
            let (tx, rx) = channel();
            drop(SessionOutcome(Some(tx)));
            assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(false));

            let (tx, rx) = channel();
            let mut outcome = SessionOutcome(Some(tx));
            outcome.report(true);
            drop(outcome);
            assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(true));
            assert!(rx.try_recv().is_err(), "the drop does not report again");
        }
    }

    // Raw event payloads from the kernel trace.
    // These are C-layout structs matching the ETW manifest definitions.
    #[repr(C, packed)]
    #[allow(dead_code)]
    struct TcpIpConnectV4 {
        pid: u32,
        size: u32,
        src_addr: u32,
        dst_addr: u32,
        src_port: u16,
        dst_port: u16,
    }

    #[repr(C, packed)]
    #[allow(dead_code)]
    struct TcpIpConnectV6 {
        pid: u32,
        size: u32,
        src_addr: [u8; 16],
        dst_addr: [u8; 16],
        src_port: u16,
        dst_port: u16,
    }

    #[repr(C, packed)]
    #[allow(dead_code)]
    struct ProcessStartEvent {
        // Page directory base (virtual address)
        _page_dir_base: usize,
        pid: u32,
        ppid: u32,
        session_id: u32,
        exit_status: i32,
        // Followed by variable-length SID then ImageFileName (null-terminated wide string)
    }

    impl FlodbaddL7Etw {
        fn init() -> Self {
            let process_table = Arc::new(DashMap::new());
            let connection_table = Arc::new(DashMap::new());
            let file_attribution_table = Arc::new(DashMap::new());
            let file_namespace_table = Arc::new(DashMap::new());
            let file_creation_table = Arc::new(DashMap::new());
            let file_access_table = Arc::new(FileAccessTable::new("etw_file_accesses"));
            let file_insert_counter = Arc::new(AtomicU64::new(0));
            let file_event_counters = Arc::new(FileEventCounters::default());
            let available = Arc::new(AtomicBool::new(false));

            let pt = Arc::clone(&process_table);
            let ct = Arc::clone(&connection_table);
            let ft = Arc::clone(&file_attribution_table);
            let nt = Arc::clone(&file_namespace_table);
            let creations = Arc::clone(&file_creation_table);
            let at = Arc::clone(&file_access_table);
            let fc = Arc::clone(&file_insert_counter);
            let av = Arc::clone(&available);
            let (outcome_tx, outcome_rx) = std::sync::mpsc::channel::<bool>();
            let outcome = SessionOutcome(Some(outcome_tx));

            // Statics are never dropped, so nothing stops the sessions when
            // the host exits unless it calls `shutdown`; the CRT's exit hook
            // covers a host whose `main` returns (the helper service) or a
            // DLL being unloaded. `std::process::exit` bypasses it
            // (`ExitProcess`): such hosts call `shutdown` themselves.
            // SAFETY: registers a plain `extern "C"` function with the CRT.
            if unsafe { atexit(shutdown_at_exit) } != 0 {
                warn!("ETW: could not register the exit hook; sessions stop only on an explicit shutdown()");
            }

            if let Err(e) = std::thread::Builder::new()
                .name("etw-client".into())
                .spawn(move || {
                    Self::run_etw_session(pt, ct, ft, nt, creations, at, fc, av, outcome);
                })
            {
                // The closure, and the outcome sender with it, is dropped:
                // the wait below reads a start that did not happen.
                error!("Failed to spawn ETW client thread: {}", e);
            }

            // Task-access watch on its own session and thread; failure only
            // means "no task-access stream" (monitoring role, fail-open).
            let audit_pt = Arc::clone(&process_table);
            if let Err(e) = std::thread::Builder::new()
                .name("etw-audit-api-calls".into())
                .spawn(move || {
                    Self::run_audit_session(audit_pt);
                })
            {
                warn!("Failed to spawn ETW audit-api-calls thread: {}", e);
            }

            // The session thread reports once it knows; a start that failed
            // has already logged its own warning (`run_etw_session`).
            match session_start_outcome(outcome_rx.recv_timeout(SESSION_START_WAIT)) {
                Some(true) => info!("ETW helper initialized: {}", status_text(true)),
                Some(false) => info!("ETW helper: {}", status_text(false)),
                None => info!("ETW helper: kernel trace session starting"),
            }

            Self {
                process_table,
                connection_table,
                file_attribution_table,
                file_namespace_table,
                file_creation_table,
                file_access_table,
                file_insert_counter,
                file_event_counters,
                available,
            }
        }

        /// Pre-populate `process_table` with all currently-running processes
        /// so subsequent FileIo/Create + TcpIp/Connect events can be attributed
        /// to processes that predate the ETW session start.
        ///
        /// Without this, `FileIo/Create` for a long-running process (e.g. an
        /// already-open Chrome / Edge that survives helper restart) gets
        /// attributed as `pid-XXXX` because the `Process/Start` ETW event for
        /// that process never fires (it happened before we started listening).
        /// `pid-XXXX` defeats the detector's identity-token self-access
        /// suppression because the token list `["pid", "XXXX"]` does not
        /// overlap path tokens like `["chrome", "user", "data", ...]`.
        ///
        /// One-time cost: ~50-100 ms whole-system enumeration via sysinfo,
        /// run on the helper's ETW worker thread before `ProcessTrace` blocks.
        fn prime_process_table_from_running_processes(
            process_table: &Arc<DashMap<u32, EtwProcessInfo>>,
        ) {
            use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System, Users};
            let started = std::time::Instant::now();
            let mut system = match System::new_with_specifics(
                RefreshKind::nothing()
                    .with_processes(ProcessRefreshKind::everything().without_cpu()),
            ) {
                Ok(system) => system,
                Err(error) => {
                    warn!("ETW process_table not primed: {error}");
                    return;
                }
            };
            system.refresh_specifics(
                RefreshKind::nothing()
                    .with_processes(ProcessRefreshKind::everything().without_cpu()),
            );
            let users = Users::new_with_refreshed_list().ok();

            let mut primed = 0u64;
            for (pid, proc_) in system.processes() {
                let pid_u32 = pid.as_u32();
                let process_name = proc_.name().to_string_lossy().to_string();
                let process_path = proc_
                    .exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let ppid = proc_.parent().map(Pid::as_u32).unwrap_or(0);
                let username = proc_
                    .user_id()
                    .and_then(|uid| users.as_ref()?.get_user_by_id(uid))
                    .map(|u| u.name().to_string())
                    .unwrap_or_default();
                let session_id = proc_.session_id().map(Pid::as_u32).unwrap_or(0);
                // Whole seconds, rounded down: never later than the real
                // start, and every primed process predates the session.
                let started_at = i64::try_from(proc_.start_time())
                    .ok()
                    .filter(|secs| *secs > 0)
                    .and_then(|secs| secs.checked_mul(10_000_000))
                    .and_then(|ticks| ticks.checked_add(FILETIME_UNIX_EPOCH));

                process_table.insert(
                    pid_u32,
                    EtwProcessInfo {
                        pid: pid_u32,
                        ppid,
                        process_name,
                        process_path,
                        username,
                        session_id,
                        exit_code: None,
                        started_at,
                    },
                );
                primed += 1;
            }
            info!(
                "ETW process_table primed with {} pre-existing processes in {:?}",
                primed,
                started.elapsed()
            );
        }

        /// Private real-time session for `Microsoft-Windows-Kernel-Audit-API-Calls`
        /// (PsOpenProcess). Runs on its own thread; `ProcessTrace` blocks.
        fn run_audit_session(process_table: Arc<DashMap<u32, EtwProcessInfo>>) {
            if SHUTDOWN.load(Ordering::SeqCst) {
                return;
            }
            THREAD_PROCESS_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&process_table));
            });
            unsafe {
                let name_wide: Vec<u16> = AUDIT_SESSION_NAME
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let buf_size =
                    std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (name_wide.len() * 2) + 1024;

                // Stop a stale session from a previous daemon instance.
                let mut stop_buf = vec![0u8; buf_size];
                let stop_props = &mut *(stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
                stop_props.Wnode.BufferSize = buf_size as u32;
                stop_props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
                let replaced = ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PCWSTR(name_wide.as_ptr()),
                    stop_props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                note_session_replaced("audit-api-calls", replaced.is_ok());

                let mut trace_buf = vec![0u8; buf_size];
                let props = &mut *(trace_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
                props.Wnode.BufferSize = buf_size as u32;
                props.Wnode.ClientContext = 1; // QPC
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
                std::ptr::copy_nonoverlapping(
                    name_wide.as_ptr() as *const u8,
                    trace_buf.as_mut_ptr().add(props.LoggerNameOffset as usize),
                    name_wide.len() * 2,
                );

                let mut session_handle = CONTROLTRACE_HANDLE::default();
                let start = StartTraceW(&mut session_handle, PCWSTR(name_wide.as_ptr()), props);
                if start.is_err() {
                    debug!(
                        "ETW audit-api-calls session not started: {:?} (task-access stream disabled)",
                        start
                    );
                    return;
                }
                if !AUDIT_SESSION.started(session_handle) {
                    // `shutdown` ran while the session was starting.
                    AUDIT_SESSION.ended();
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    return;
                }

                let mut params = ENABLE_TRACE_PARAMETERS::default();
                params.Version = 2;
                const ENABLE_PROVIDER: u32 = 1;
                let enabled = EnableTraceEx2(
                    session_handle,
                    &KERNEL_AUDIT_API_CALLS_GUID,
                    ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0xFFFFFFFF_FFFFFFFF,
                    0,
                    0,
                    Some(&params),
                );
                if enabled.is_err() {
                    debug!(
                        "ETW audit-api-calls provider not enabled: {:?} (task-access stream disabled)",
                        enabled
                    );
                    AUDIT_SESSION.ended();
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    return;
                }

                let mut logfile = EVENT_TRACE_LOGFILEW::default();
                logfile.LoggerName = windows::core::PWSTR(name_wide.as_ptr() as *mut u16);
                // The counter as the kernel read it: the callback converts it
                // against the present system clock (`at_system_time`).
                logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
                    | PROCESS_TRACE_MODE_EVENT_RECORD
                    | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
                logfile.Anonymous2.EventRecordCallback = Some(audit_record_callback);
                let trace_handle = OpenTraceW(&mut logfile);
                if trace_handle.Value == u64::MAX {
                    debug!("ETW audit-api-calls OpenTrace failed (task-access stream disabled)");
                    AUDIT_SESSION.ended();
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    return;
                }
                note_session_clock("audit", logfile.LogfileHeader.ReservedFlags);
                AUDIT_STATE.opened();
                info!("ETW audit-api-calls session open (PsOpenProcess task-access stream)");
                let handles = [trace_handle];
                let status = ProcessTrace(&handles, None, None).0;
                // The session ended (`shutdown`, or another controller stopped
                // it) and is no longer ours to stop, or reading it failed.
                let closed_here = !AUDIT_SESSION.ended();
                note_session_ended("audit-api-calls", &AUDIT_STATE);
                let _ = CloseTrace(trace_handle);
                if super::session_left_to_close(status, closed_here) {
                    debug!("ETW audit-api-calls: reading the session returned {status}");
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
            }
        }

        fn run_etw_session(
            process_table: Arc<DashMap<u32, EtwProcessInfo>>,
            connection_table: Arc<DashMap<TcpConnectionKey, u32>>,
            file_table: Arc<ActorTable>,
            namespace_table: Arc<ActorTable>,
            creation_table: Arc<ActorTable>,
            access_table: Arc<FileAccessTable>,
            file_counter: Arc<AtomicU64>,
            available: Arc<AtomicBool>,
            mut outcome: SessionOutcome,
        ) {
            if SHUTDOWN.load(Ordering::SeqCst) {
                return;
            }
            Self::prime_process_table_from_running_processes(&process_table);

            THREAD_PROCESS_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&process_table));
            });
            THREAD_CONNECTION_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&connection_table));
            });
            THREAD_FILE_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&file_table));
            });
            THREAD_FILE_COUNTER.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&file_counter));
            });
            THREAD_NAMESPACE_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&namespace_table));
            });
            THREAD_CREATION_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&creation_table));
            });
            THREAD_FILE_ACCESS_TABLE.with(|t| {
                *t.borrow_mut() = Some(Arc::clone(&access_table));
            });

            unsafe {
                // Encode logger name as wide string with null terminator
                let logger_name_wide: Vec<u16> = KERNEL_LOGGER_NAME
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();

                // Stop any pre-existing session
                let buf_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>()
                    + (logger_name_wide.len() * 2)
                    + 1024;
                let mut stop_buf = vec![0u8; buf_size];
                let stop_props = &mut *(stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
                stop_props.Wnode.BufferSize = buf_size as u32;
                stop_props.Wnode.Guid = SYSTEM_TRACE_CONTROL_GUID;
                stop_props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

                let replaced = ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PCWSTR(logger_name_wide.as_ptr()),
                    stop_props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                note_session_replaced("kernel trace", replaced.is_ok());

                // Allocate buffer for the new trace session
                let mut trace_buf = vec![0u8; buf_size];
                let props = &mut *(trace_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
                props.Wnode.BufferSize = buf_size as u32;
                props.Wnode.Guid = SYSTEM_TRACE_CONTROL_GUID;
                props.Wnode.ClientContext = 1; // QPC for timestamps
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                // EVENT_TRACE_FLAG_FILE_IO_INIT alone is sufficient: it delivers
                // the FileIo initiation events (Create=64, Cleanup=65, Close=66,
                // Write=68, Delete=70, Rename=71, DeletePath=79, RenamePath=80,
                // ...) in the caller's context; `handle_fileio_event` consumes
                // those and drops the rest at the decoder
                // (`etw_fileio_payload::decode`).
                //
                // EVENT_TRACE_FLAG_FILE_IO (TypeGroup1: Read/Write completion / OpEnd)
                // was previously also enabled, which made the NT Kernel Logger emit
                // an event for every file read/write completion across the entire
                // system. On Windows 10 hosts this produced ~6-7 MB/s of
                // kernel->user event traffic that was 100% discarded in user space,
                // pegging the helper at ~120% of one core with kernel-time dominant.
                // Drop the flag -- correctness is unchanged because we never read
                // those opcodes anyway.
                //
                // EVENT_TRACE_FLAG_IMAGE_LOAD: one event per image mapped
                // (`handle_image_load` keeps program images only), plus a
                // rundown of every loaded module when the session starts,
                // dropped at the opcode check. Measured on Windows Server 2022 CI:
                // no buffer lost, the extra buffers mostly that start-up
                // rundown.
                props.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP
                    | EVENT_TRACE_FLAG_PROCESS
                    | EVENT_TRACE_FLAG_FILE_IO_INIT
                    | EVENT_TRACE_FLAG_IMAGE_LOAD;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

                // Copy logger name into the buffer after the properties struct
                let name_offset = props.LoggerNameOffset as usize;
                let name_bytes_len = logger_name_wide.len() * 2;
                std::ptr::copy_nonoverlapping(
                    logger_name_wide.as_ptr() as *const u8,
                    trace_buf.as_mut_ptr().add(name_offset),
                    name_bytes_len,
                );

                let mut session_handle = CONTROLTRACE_HANDLE::default();
                let start_result = StartTraceW(
                    &mut session_handle,
                    PCWSTR(logger_name_wide.as_ptr()),
                    props,
                );

                if start_result.is_err() {
                    warn!(
                        "ETW StartTrace failed: {:?} (need Administrator privileges)",
                        start_result
                    );
                    return;
                }
                if !KERNEL_SESSION.started(session_handle) {
                    // `shutdown` ran while the session was starting.
                    KERNEL_SESSION.ended();
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    return;
                }

                debug!("ETW kernel trace session started");

                // Enable TCP/IP provider
                let mut tcp_params = ENABLE_TRACE_PARAMETERS::default();
                tcp_params.Version = 2;
                const ENABLE_PROVIDER: u32 = 1;
                let _ = EnableTraceEx2(
                    session_handle,
                    &TCP_IP_GUID,
                    ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0xFFFFFFFF_FFFFFFFF,
                    0,
                    0,
                    Some(&tcp_params),
                );

                // Enable Process provider
                let mut proc_params = ENABLE_TRACE_PARAMETERS::default();
                proc_params.Version = 2;
                let _ = EnableTraceEx2(
                    session_handle,
                    &PROCESS_GUID,
                    ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0xFFFFFFFF_FFFFFFFF,
                    0,
                    0,
                    Some(&proc_params),
                );

                // Open the trace for consumption
                let mut logfile = EVENT_TRACE_LOGFILEW::default();
                logfile.LoggerName = windows::core::PWSTR(logger_name_wide.as_ptr() as *mut u16);
                // The counter as the kernel read it: the callback converts it
                // against the present system clock (`at_system_time`).
                logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
                    | PROCESS_TRACE_MODE_EVENT_RECORD
                    | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
                logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);

                let trace_handle = OpenTraceW(&mut logfile);
                if trace_handle.Value == u64::MAX {
                    error!("ETW OpenTrace failed");
                    KERNEL_SESSION.ended();
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                    return;
                }

                KERNEL_SESSION_CLOCK.store(logfile.LogfileHeader.ReservedFlags, Ordering::Relaxed);
                note_session_clock("kernel", logfile.LogfileHeader.ReservedFlags);
                available.store(true, Ordering::Release);
                KERNEL_STATE.opened();
                outcome.report(true);
                info!("ETW trace session open and consuming events");

                // ProcessTrace blocks until the session is stopped or an error occurs
                let handles = [trace_handle];
                let status = ProcessTrace(&handles, None, None).0;
                // The session ended (`shutdown`, or another controller stopped
                // it) and is no longer ours to stop, or reading it failed;
                // nothing is feeding the tables any more.
                push_all(START_HOLD.with(|hold| hold.borrow_mut().drain()));
                let closed_here = !KERNEL_SESSION.ended();
                available.store(false, Ordering::Release);
                note_session_ended("kernel trace", &KERNEL_STATE);
                // Recorded as lost events: the store files are complete
                // from the next session's delivery.
                crate::store_writers::note_lost(crate::store_writers::now_ms());

                let _ = CloseTrace(trace_handle);
                if super::session_left_to_close(status, closed_here) {
                    debug!("ETW kernel trace: reading the session returned {status}");
                    let _ = ControlTraceW(
                        session_handle,
                        PCWSTR::null(),
                        props,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
            }
        }

        pub fn get_pid_for_session(&self, session: &Session) -> Option<u32> {
            let key = TcpConnectionKey {
                src_ip: session.src_ip,
                src_port: session.src_port,
                dst_ip: session.dst_ip,
                dst_port: session.dst_port,
            };
            self.connection_table.get(&key).map(|r| *r.value())
        }

        pub fn get_l7_for_session(&self, session: &Session) -> Option<SessionL7> {
            let pid = self.get_pid_for_session(session)?;
            let info = self.process_table.get(&pid)?;
            let info = info.value();

            Some(SessionL7 {
                pid,
                process_name: info.process_name.clone(),
                process_path: info.process_path.clone(),
                username: if info.username.is_empty() {
                    format!("sid-{}", info.session_id)
                } else {
                    info.username.clone()
                },
                parent_pid: Some(info.ppid),
                ..SessionL7::default()
            })
        }

        pub fn enrich_session_l7(&self, pid: u32, base_l7: &mut SessionL7) {
            if let Some(info) = self.process_table.get(&pid) {
                let info = info.value();
                if base_l7.process_path.is_empty() {
                    base_l7.process_path = info.process_path.clone();
                }
                if base_l7.process_name.is_empty() || base_l7.process_name.starts_with("pid-") {
                    base_l7.process_name = info.process_name.clone();
                }
                if base_l7.username.is_empty() || base_l7.username.starts_with("uid-") {
                    if !info.username.is_empty() {
                        base_l7.username = info.username.clone();
                    }
                }
                if base_l7.parent_process_name.is_empty() {
                    base_l7.parent_pid = Some(info.ppid);
                    let holder = |pid: u32, child_started_at: Option<i64>| {
                        self.process_table.get(&pid).filter(|row| {
                            super::row_can_be_parent(row.started_at, child_started_at)
                        })
                    };
                    if let Some(parent) = holder(info.ppid, info.started_at) {
                        base_l7.parent_process_name = parent.process_name.clone();
                        base_l7.parent_process_path = parent.process_path.clone();
                        if let Some(gp) = holder(parent.ppid, parent.started_at) {
                            base_l7.grandparent_pid = Some(parent.ppid);
                            base_l7.grandparent_process_name = gp.process_name.clone();
                            base_l7.grandparent_process_path = gp.process_path.clone();
                        }
                    }
                }
            }
        }

        pub fn is_available(&self) -> bool {
            self.available.load(Ordering::Acquire)
        }

        /// The trace's state now (see `status_text`).
        pub fn init_status(&self) -> &'static str {
            status_text(self.is_available())
        }

        pub fn process_count(&self) -> usize {
            self.process_table.len()
        }

        pub fn connection_count(&self) -> usize {
            self.connection_table.len()
        }

        pub fn get_file_attribution(&self, path: &str) -> Option<(u32, String, String)> {
            Self::lookup_latest(&self.file_attribution_table, path)
        }

        /// The process that deleted or renamed `path` (a rename's old or new
        /// name), never its writer: `(pid, process_name, process_path)`.
        pub fn get_file_namespace_attribution(&self, path: &str) -> Option<(u32, String, String)> {
            Self::lookup_latest(&self.file_namespace_table, path)
        }

        /// The write nearest before an event on `path` handled at
        /// `event_ms` (`PathActorRecords::explaining`).
        pub fn file_writer_at(&self, path: &str, event_ms: u64) -> Option<EtwActor> {
            Self::lookup_at(&self.file_attribution_table, path, event_ms)
        }

        /// Who is behind the creation of the file at `path`, notified at
        /// `event_ms` (`creation_behind`, `creation_or_write`).
        pub fn file_creator_at(&self, path: &str, event_ms: u64) -> Option<EtwActor> {
            let key = normalize_win_path(path);
            let removals = self.file_namespace_table.get(&key);
            let created = self.file_creation_table.get(&key).and_then(|asked| {
                crate::etw_fileio_payload::creation_behind(
                    asked.value(),
                    removals.as_ref().map(|removals| removals.value()),
                    event_ms,
                    |attr| attr.pid,
                    record_is_fresh,
                )
                .map(etw_actor)
            });
            crate::etw_fileio_payload::creation_or_write(
                created,
                self.file_writer_at(path, event_ms),
                |actor| actor.at_ms,
            )
        }

        /// The delete or rename nearest before an event on `path` handled
        /// at `event_ms`.
        pub fn file_namespace_actor_at(&self, path: &str, event_ms: u64) -> Option<EtwActor> {
            Self::lookup_at(&self.file_namespace_table, path, event_ms)
        }

        /// The namespace operation nearest before an event on `path`
        /// handled at `event_ms`, when it deleted the file.
        pub fn file_deletion_at(&self, path: &str, event_ms: u64) -> Option<EtwActor> {
            let entry = self.file_namespace_table.get(&normalize_win_path(path))?;
            entry
                .value()
                .explaining(event_ms, record_is_fresh)
                .filter(|record| record.actor.deletes)
                .map(etw_actor)
        }

        /// Whether `pid`, listed among the holders of the file at `path` at
        /// `held_ms`, is only a guess at the writer behind an event received
        /// at `event_ms`: `None` while no session runs.
        pub fn holder_is_a_guess(
            &self,
            path: &str,
            pid: u32,
            event_ms: u64,
            held_ms: u64,
        ) -> Option<bool> {
            if !self.is_available() {
                return None;
            }
            let key = normalize_win_path(path);
            let standing = crate::etw_fileio_payload::holder_standing(
                &self.file_access_table,
                &key,
                pid,
                event_ms,
                held_ms,
                access_is_fresh,
            );
            let wrote = self
                .file_attribution_table
                .get(&key)
                .is_some_and(|records| records.has_actor(pid, |attr| attr.pid, record_is_fresh));
            // A holder of a file the record has forgotten around that
            // moment (its bound), or may lack operations on then (a rename
            // undecided or given up, operations whose file could not be
            // told), is not named a measured writer either.
            Some(crate::etw_fileio_payload::holder_is_a_guess(
                standing, wrote,
            ))
        }

        /// Whether the access record may lack what the session saw of the
        /// file at `path` around an event handled at `at_ms`
        /// (`etw_fileio_payload::forgot_at`): `false` while no session runs.
        pub fn file_access_forgot(&self, path: &str, at_ms: u64) -> bool {
            self.is_available()
                && crate::etw_fileio_payload::forgot_at(
                    &self.file_access_table,
                    &normalize_win_path(path),
                    at_ms,
                )
        }

        /// The process that closed its last handle to the file at `path`
        /// nearest before `at_ms`, with the kernel time of that close and
        /// the image the session knew the pid by then (it has often exited
        /// by the time it is asked about), and whether the session vouches
        /// for its close as the one that raised the event, after the record
        /// of `after_ms` that answered it
        /// (`etw_fileio_payload::PathAccesses::closer`).
        pub fn file_closer_before(
            &self,
            path: &str,
            at_ms: u64,
            after_ms: Option<u64>,
        ) -> Option<FileCloser> {
            if !self.is_available() {
                return None;
            }
            let closer = crate::etw_fileio_payload::closer_at(
                &self.file_access_table,
                &normalize_win_path(path),
                at_ms,
                after_ms,
                access_is_fresh,
            )?;
            let closed_at_ms = closer.at_us / 1_000;
            let (process_name, process_path) = self.process_image_at(closer.pid, closed_at_ms)?;
            Some(FileCloser {
                actor: EtwActor {
                    pid: closer.pid,
                    process_name,
                    process_path,
                    at_ms: closed_at_ms,
                },
                measured: closer.measured,
            })
        }

        /// The image `pid` ran at `at_ms` (Unix milliseconds), also when it
        /// had ended a moment before: the kernel closes what a process left
        /// open. `None` when the pid is unknown or belonged to another
        /// process then.
        fn process_image_at(&self, pid: u32, at_ms: u64) -> Option<(String, String)> {
            // The same clock as the event header timestamps (FILETIME).
            let at = i64::try_from(at_ms)
                .ok()
                .map(|ms| ms * 10_000 + 116_444_736_000_000_000);
            let holder = at
                .and_then(|at| u64::try_from(at).ok())
                .and_then(|at| PID_LIVES.get(&pid).map(|lives| lives.closer_at(at)));
            match holder {
                Some(PidHolder::Process { name, path }) => {
                    let path = path.unwrap_or_else(|| name.clone());
                    return Some((name, path)).filter(|(name, _)| !name.is_empty());
                }
                Some(PidHolder::NotRead) => return None,
                Some(PidHolder::Unrecorded) | None => {}
            }
            self.process_table
                .get(&pid)
                .filter(|info| !super::file_event_predates_process(at, info.started_at))
                .map(|info| (info.process_name.clone(), info.process_path.clone()))
        }

        // The lookup key is the canonical form. Callers from the `notify`
        // side typically supply Win32-shaped paths (`C:\Users\...`), while
        // ETW recorded NT-object paths (`\Device\HarddiskVolume3\Users\...`).
        // Both sides are normalized through `normalize_win_path` so they
        // collide on a single key.
        fn lookup_latest(table: &ActorTable, path: &str) -> Option<(u32, String, String)> {
            let entry = table.get(&normalize_win_path(path))?;
            let actor = etw_actor(entry.value().latest(record_is_fresh)?);
            Some((actor.pid, actor.process_name, actor.process_path))
        }

        fn lookup_at(table: &ActorTable, path: &str, event_ms: u64) -> Option<EtwActor> {
            let entry = table.get(&normalize_win_path(path))?;
            entry
                .value()
                .explaining(event_ms, record_is_fresh)
                .map(etw_actor)
        }

        pub fn file_attribution_count(&self) -> usize {
            self.file_attribution_table.len()
        }

        pub fn file_access_stats(&self) -> crate::etw_fileio_payload::FileAccessStats {
            self.file_access_table.stats()
        }

        pub fn file_access_evictions(&self) -> (u64, u64) {
            self.file_access_table.evictions()
        }

        pub fn file_event_stats(&self) -> u64 {
            self.file_event_counters
                .create_received
                .load(Ordering::Relaxed)
        }

        /// `at`: the FileIo event's header timestamp. The pid is the
        /// kernel's (the event runs in the actor's context); the image is
        /// the process table's, unless the process holding the pid there
        /// started after the event: the pid was then still its
        /// predecessor's, and the successor must not lend its identity
        /// (the session delivers per-CPU buffers out of order, so a
        /// successor's Process/Start can be processed before its
        /// predecessor's last file operation). Then, as for a pid the table
        /// does not know, only the pid is recorded. The lookups name the
        /// operation's process by its time (`etw_actor`); this is what they
        /// answer with where the session recorded nothing else of the pid.
        fn record_file_attribution(
            file_table: &ActorTable,
            file_counter: &AtomicU64,
            process_table: &DashMap<u32, EtwProcessInfo>,
            path: String,
            pid: u32,
            at: Option<i64>,
            deletes: bool,
        ) {
            let (process_name, process_path) = match process_table.get(&pid) {
                Some(info) if !super::file_event_predates_process(at, info.started_at) => {
                    (info.process_name.clone(), info.process_path.clone())
                }
                _ => (format!("pid-{}", pid), String::new()),
            };
            Self::push_file_attribution(
                file_table,
                file_counter,
                path,
                pid,
                process_name,
                process_path,
                at,
                at,
                deletes,
            );
        }

        /// One operation of `pid`, known as `process_name` at
        /// `process_path`, at `at`, in an attribution table; `held_pid_at`
        /// is when that process held the pid; `deletes` for a delete in the
        /// namespace table.
        #[allow(clippy::too_many_arguments)]
        fn push_file_attribution(
            file_table: &ActorTable,
            file_counter: &AtomicU64,
            path: String,
            pid: u32,
            process_name: String,
            process_path: String,
            at: Option<i64>,
            held_pid_at: Option<i64>,
            deletes: bool,
        ) {
            // Store the canonical form so lookups from any path shape
            // (NT object manager, Win32, long-path-prefixed) collide on
            // the same key. The operation keeps the kernel's time, so a
            // lookup takes the operation behind its event, never a later
            // one; an event without a timestamp takes the time it is
            // handled, which is no earlier than the operation.
            let key = normalize_win_path(&path);
            let at_ms = at
                .and_then(super::filetime_to_unix_ms)
                .unwrap_or_else(crate::store_writers::now_ms);

            file_table.entry(key).or_default().push(
                at_ms,
                FimEtwAttribution {
                    pid,
                    process_name,
                    process_path,
                    held_pid_at: held_pid_at.and_then(|at| u64::try_from(at).ok()),
                    recorded_at: Instant::now(),
                    deletes,
                },
            );

            let count = file_counter.fetch_add(1, Ordering::Relaxed);
            if count % FILE_ATTR_PRUNE_INTERVAL == 0 && count > 0 {
                Self::prune_file_attribution_table(file_table);
            }
        }

        fn prune_file_attribution_table(table: &ActorTable) {
            // `Instant::now() - TTL` panics within TTL seconds of boot
            // (monotonic-from-boot clock underflow); keep all entries when
            // uptime < TTL since nothing can be older than the window.
            if let Some(cutoff) =
                Instant::now().checked_sub(std::time::Duration::from_secs(FILE_ATTR_TTL_SECS))
            {
                table.retain(|_, records| !records.retain(|attr| attr.recorded_at > cutoff));
            }

            if table.len() > FILE_ATTR_MAX_ENTRIES {
                let mut entries: Vec<_> = table
                    .iter()
                    .filter_map(|e| {
                        e.value()
                            .latest(|_| true)
                            .map(|record| (e.key().clone(), record.actor.recorded_at))
                    })
                    .collect();
                entries.sort_by_key(|(_, ts)| *ts);
                let to_remove = entries.len() - FILE_ATTR_MAX_ENTRIES;
                for (key, _) in entries.into_iter().take(to_remove) {
                    table.remove(&key);
                }
            }
        }
    }

    /// Inserts into the namespace table, for its prune cadence (the write
    /// table's count is `file_insert_counter`).
    static NAMESPACE_INSERTS: AtomicU64 = AtomicU64::new(0);
    /// The same for the creation table.
    static CREATION_INSERTS: AtomicU64 = AtomicU64::new(0);

    // Thread-local storage for the ETW callback to access the shared tables.
    // ETW callbacks are invoked on the ProcessTrace thread, so we set these
    // before calling ProcessTrace.
    thread_local! {
        static THREAD_PROCESS_TABLE: std::cell::RefCell<Option<Arc<DashMap<u32, EtwProcessInfo>>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_CONNECTION_TABLE: std::cell::RefCell<Option<Arc<DashMap<TcpConnectionKey, u32>>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_FILE_TABLE: std::cell::RefCell<Option<Arc<ActorTable>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_FILE_COUNTER: std::cell::RefCell<Option<Arc<AtomicU64>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_NAMESPACE_TABLE: std::cell::RefCell<Option<Arc<ActorTable>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_CREATION_TABLE: std::cell::RefCell<Option<Arc<ActorTable>>> =
            const { std::cell::RefCell::new(None) };
        static THREAD_FILE_ACCESS_TABLE: std::cell::RefCell<Option<Arc<FileAccessTable>>> =
            const { std::cell::RefCell::new(None) };
        // Only the ProcessTrace thread touches it: no lock needed.
        static THREAD_FILE_ACCESSES: std::cell::RefCell<FileAccesses> =
            std::cell::RefCell::new(
                FileAccesses::new(
                    FILE_ACCESS_MAX_KEYS,
                    std::time::Duration::from_secs(FILE_ACCESS_TTL_SECS),
                )
                .bounded(
                    crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS,
                    crate::etw_fileio_payload::access_class,
                ),
            );
        // Only the ProcessTrace thread touches it: no lock needed.
        static THREAD_FILE_OBJECTS: std::cell::RefCell<crate::etw_fileio_payload::FileObjectPaths> =
            std::cell::RefCell::new(crate::etw_fileio_payload::FileObjectPaths::new(
                FILE_OBJECT_MAX_ENTRIES,
                std::time::Duration::from_secs(FILE_OBJECT_TTL_SECS),
            ));
        // Kernel session thread only: the process events waiting for the
        // image of a start.
        static START_HOLD: std::cell::RefCell<crate::etw_start_hold::StartHold> =
            std::cell::RefCell::new(crate::etw_start_hold::StartHold::new(
                START_HOLD_MAX_EVENTS,
                START_HOLD_MAX_WAIT,
            ));
        // Audit session thread only: the opens waiting for a program image.
        static PENDING_TASK_ACCESS: std::cell::RefCell<std::collections::VecDeque<PendingTaskAccess>> =
            const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    }

    /// The processes and program images of a pid, and when its last event
    /// was read.
    struct RecentPid {
        lives: PidLives,
        seen: Instant,
    }

    impl std::ops::Deref for RecentPid {
        type Target = PidLives;
        fn deref(&self) -> &PidLives {
            &self.lives
        }
    }

    /// Which process held a pid when, with its image: written by the kernel
    /// session thread, read by it (`Process/Start`), by the audit session
    /// thread (bare-name requesters) and by the file lookups, which come
    /// seconds after the event, when the process is gone from the process
    /// table.
    static PID_LIVES: once_cell::sync::Lazy<DashMap<u32, RecentPid>> =
        once_cell::sync::Lazy::new(DashMap::new);

    /// Record an event of `pid`.
    fn note_pid<T>(pid: u32, note: impl FnOnce(&mut PidLives) -> T) -> T {
        if PID_LIVES.len() >= PID_LIVES_MAX_ENTRIES && !PID_LIVES.contains_key(&pid) {
            PID_LIVES.retain(|_, recent| recent.seen.elapsed() < PID_LIVES_TTL);
            if PID_LIVES.len() >= PID_LIVES_MAX_ENTRIES {
                PID_LIVES.clear();
            }
        }
        let mut recent = PID_LIVES.entry(pid).or_insert_with(|| RecentPid {
            lives: PidLives::default(),
            seen: Instant::now(),
        });
        recent.seen = Instant::now();
        note(&mut recent.lives)
    }

    /// The process that made a `PsOpenProcess` call, as the audit thread
    /// names it.
    #[derive(Clone, Default)]
    struct TaskAccessRequester {
        name: String,
        path: String,
        ppid: Option<u32>,
        /// Creation time (FILETIME) of the process-table entry it came from.
        started_at: Option<u64>,
    }

    impl TaskAccessRequester {
        /// Known by an image name but not a path: its program-image record
        /// may still be on its way.
        fn awaits_image(&self) -> bool {
            let has_path = self.path.contains('\\') || self.path.contains('/');
            !has_path && !(self.name.is_empty() && self.path.is_empty())
        }

        fn bare_name(&self) -> &str {
            if self.path.is_empty() {
                &self.name
            } else {
                &self.path
            }
        }

        fn take_path(&mut self, path: String) {
            self.name = std::path::Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            self.path = path;
        }
    }

    /// One graded `PsOpenProcess`, ready to forward.
    struct TaskAccessRecord {
        timestamp_ms: u64,
        /// When the open happened (the event's FILETIME): the requester the
        /// image is read from must have existed then.
        at_filetime: Option<u64>,
        requester_pid: u32,
        target_pid: u32,
        desired_access: u32,
        task_access_mode: u32,
    }

    struct PendingTaskAccess {
        queued: Instant,
        record: TaskAccessRecord,
        requester: TaskAccessRequester,
    }

    /// `Image/Load`: keep the path of a program image mapped into a process,
    /// and give it to the start of that process when it waits for it, and to
    /// the process table's entry for the same process when that entry has
    /// only a bare name. A waiting start takes its image whatever its
    /// extension: a program need not be named `.exe`.
    unsafe fn handle_image_load(event: &EVENT_RECORD) {
        let data_ptr = event.UserData as *const u8;
        let data_len = event.UserDataLength as usize;
        if data_ptr.is_null() || data_len == 0 {
            return;
        }
        let ptr_size = if (event.EventHeader.Flags as u32) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
            4
        } else {
            8
        };
        let data = std::slice::from_raw_parts(data_ptr, data_len);
        let Some((pid, image)) = crate::etw_process_payload::parse_image_load(data, ptr_size)
        else {
            return;
        };
        let awaited = || {
            PID_LIVES
                .get(&pid)
                .is_some_and(|lives| lives.awaits(&image))
        };
        if !is_kept_image(&image, awaited) {
            return;
        }
        let Some(loaded) = event_filetime(event) else {
            return;
        };
        let path = crate::win_path_normalize::nt_device_to_drive(&image);
        // The process it is the image of, by the kernel's times.
        let Some(started) = note_pid(pid, |lives| lives.image_mapped(loaded, &path)) else {
            return;
        };
        START_HOLD.with(|hold| {
            let mut hold = hold.borrow_mut();
            if hold.awaited_start(pid) == Some(started) {
                hold.image_loaded(pid, Some(loaded), &path);
            }
        });
        name_process_image(pid, started, &path);
    }

    /// Give the process that started at `started` its image path, in the
    /// process table when it still holds the pid there with only the bare
    /// name of the same image. The file lookups read `PID_LIVES`.
    fn name_process_image(pid: u32, started: u64, path: &str) {
        THREAD_PROCESS_TABLE.with(|t| {
            if let Some(mut info) = t.borrow().as_ref().and_then(|table| table.get_mut(&pid)) {
                if info.started_at.and_then(|s| u64::try_from(s).ok()) == Some(started)
                    && crate::etw_process_payload::kernel_image_path_upgrades(
                        &info.process_path,
                        path,
                    )
                {
                    info.process_name = crate::etw_process_payload::image_name(path).to_string();
                    info.process_path = path.to_string();
                }
            }
        });
    }

    /// The image path of the process that started at `started_at` under
    /// `pid`, when it is one of the same image as `bare`.
    fn program_image_for(pid: u32, started_at: Option<u64>, bare: &str) -> Option<String> {
        let recent = PID_LIVES.get(&pid)?;
        recent
            .path_of(started_at?)
            .filter(|path| crate::etw_process_payload::kernel_image_path_upgrades(bare, path))
            .map(str::to_string)
    }

    /// The image path of the process that started at `started_ms` (Unix
    /// milliseconds) under `pid`, as the session knows it by now.
    pub fn image_of_process(pid: u32, started_ms: u64) -> Option<String> {
        PID_LIVES
            .get(&pid)?
            .path_of_started_ms(started_ms)
            .map(str::to_string)
    }

    /// The requester of an open: the process table's entry (a live kernel
    /// query when the entry has no image), upgraded to the program image
    /// path of the same process when the entry has only a bare name.
    fn resolve_task_access_requester(
        table: &DashMap<u32, EtwProcessInfo>,
        pid: u32,
    ) -> TaskAccessRequester {
        let mut requester = table
            .get(&pid)
            .map(|p| TaskAccessRequester {
                name: p.process_name.clone(),
                path: p.process_path.clone(),
                ppid: Some(p.ppid),
                started_at: p.started_at.and_then(|s| u64::try_from(s).ok()),
            })
            .unwrap_or_default();
        if requester.path.is_empty() {
            // The opener is alive right now: ask the kernel, and take the
            // creation time of the process that answered: the open is the
            // requester's only if that process existed when it happened.
            let live = live_process(pid);
            if let Some(path) = live.image {
                requester.started_at = live.created;
                requester.take_path(path);
            }
        }
        if requester.awaits_image() {
            if let Some(path) = program_image_for(pid, requester.started_at, requester.bare_name())
            {
                requester.take_path(path);
            }
        }
        requester
    }

    /// The target of an open: the process table's path of its image, the
    /// image record's or the running process's when the entry has only the
    /// name of the same image, else that name.
    fn target_image(table: &DashMap<u32, EtwProcessInfo>, pid: u32) -> Option<String> {
        let known = table.get(&pid).map(|p| {
            let started_at = p.started_at.and_then(|s| u64::try_from(s).ok());
            (p.process_path.clone(), started_at)
        });
        let Some((bare, started_at)) = known.filter(|(path, _)| !path.is_empty()) else {
            return query_image_path(pid);
        };
        if crate::etw_process_payload::is_rooted_path(&bare) {
            return Some(bare);
        }
        program_image_for(pid, started_at, &bare)
            .or_else(|| {
                query_image_path(pid)
                    .filter(|path| crate::etw_process_payload::names_started_image(&bare, path))
            })
            .or(Some(bare))
    }

    /// The image the table has for the process that opens a credential file
    /// at `at`, and the program that started it: of the row, so none when the
    /// row's process started after the open, and from a row of the parent's
    /// pid that is no younger. A start nobody read names no parent.
    fn opener_in_table(
        table: &DashMap<u32, EtwProcessInfo>,
        pid: u32,
        at: Option<i64>,
    ) -> (String, Option<crate::credential_opens::ActedFor>) {
        use crate::credential_opens::{ActedFor, ActedForReason, ImageSource};
        // Copied out: the parent's row may be in the same shard.
        let Some((path, ppid, started_at)) = table
            .get(&pid)
            .map(|row| (row.process_path.clone(), row.ppid, row.started_at))
        else {
            return Default::default();
        };
        let started_by = |by: Option<i64>, row: Option<i64>| matches!((by, row), (Some(by), Some(started)) if started <= by);
        let parent = Some(ppid)
            .filter(|ppid| *ppid != 0 && started_by(at, started_at))
            .and_then(|ppid| table.get(&ppid))
            .filter(|parent| started_by(started_at, parent.started_at))
            .map(|parent| ActedFor {
                pid: ppid,
                process_path: parent.process_path.clone(),
                reason: ActedForReason::Parent,
                image_source: ImageSource::ProcessRecord,
            });
        (path, parent)
    }

    /// The requester's parent, named only when the process holding the
    /// parent pid already existed when the requester was created: a pid
    /// freed by an exited parent and taken by a later process names no
    /// parent (otherwise a `WMIC.exe` read was attributed to `cargo.exe` on
    /// one CI run and to another process on the next).
    /// The kernel's current occupant first, the table's entry when the
    /// parent has exited; an unknown creation time names nobody.
    fn verified_parent_path(
        table: &DashMap<u32, EtwProcessInfo>,
        ppid: u32,
        child_created: Option<u64>,
    ) -> Option<String> {
        let child_created = child_created?;
        if ppid == 0 {
            return None;
        }
        query_image_path_created_by(ppid, child_created)
            .filter(|path| !path.is_empty())
            .or_else(|| {
                table
                    .get(&ppid)
                    .filter(|parent| {
                        parent
                            .started_at
                            .and_then(|s| u64::try_from(s).ok())
                            .is_some_and(|created| occupant_predates(created, child_created))
                    })
                    .map(|parent| parent.process_path.clone())
                    .filter(|path| !path.is_empty())
            })
    }

    /// Ring-level pre-filter and push of one graded open, by `push`: at once
    /// (`proc_events::push`), or after it waited for its requester's image
    /// (`proc_events::push_held`).
    ///
    /// csrss, lsass, svchost and Defender's MsMpEng open every process with
    /// VM_READ, and Windows has no in-message signing fact like ES. A
    /// path-under-%SystemRoot% / Defender-root check keeps that background
    /// out of the ring; the grader in core does not trust it -- it attaches
    /// the requester's measured publisher verdict (in-process WinVerifyTrust
    /// + catalog, edamame_foundation::publisher_attestation) and drops an
    /// edge only for a Microsoft-signed binary at a canonical path. The mark
    /// deliberately excludes the user-writable subtrees of %SystemRoot%
    /// (Temp, Tasks, ...): a standard user can drop a binary there without
    /// elevation, so its path vouches for nothing (see
    /// is_os_shipped_windows_image).
    fn forward_task_access(
        table: &DashMap<u32, EtwProcessInfo>,
        record: TaskAccessRecord,
        requester: TaskAccessRequester,
        push: fn(proc_events::ProcessEvent),
    ) {
        let path_marked = is_os_shipped_windows_image(&requester.path);
        // Read-grade opens by OS-shipped requesters (csrss, lsass, svchost,
        // MsMpEng, ...) are the constant background the detector drops
        // anyway; keep them out of the ring. The mark rides the event as
        // `platform_path_marked`, never as `is_platform_binary`: a path is
        // not a kernel fact. Since the blanket asks grade READ, an OS-shipped
        // binary making one also stays out of the ring -- the same
        // background, and the detector drops a kernel-vouched platform
        // requester at a canonical path regardless of grade. A binary in a
        // user-writable %SystemRoot% subtree is not marked, so its opens
        // always reach the detector.
        if record.task_access_mode == TASK_ACCESS_READ && path_marked {
            return;
        }
        let target_path = target_image(table, record.target_pid);
        let parent_path = requester
            .ppid
            .and_then(|ppid| verified_parent_path(table, ppid, requester.started_at));
        // A Windows process never changes its image, but its pid is handed
        // out again once it exits: the image read here is the requester's
        // only if the process it was read from existed at the open. A bare
        // name is no image: Windows gave no path.
        let image_verified = crate::etw_process_payload::is_rooted_path(&requester.path)
            && crate::etw_process_payload::requester_existed_at_access(
                requester.started_at,
                record.at_filetime,
            );
        push(proc_events::ProcessEvent {
            timestamp_ms: record.timestamp_ms,
            kind: proc_events::ProcessEventKind::TaskAccess,
            pid: record.requester_pid,
            ppid: requester.ppid,
            uid: None,
            process_name: requester.name,
            process_path: requester.path,
            parent_process_path: parent_path,
            argv_sha256: None,
            argv_len: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
            platform_path_marked: path_marked,
            target_pid: Some(record.target_pid),
            target_process_path: target_path,
            task_access_mode: Some(record.task_access_mode),
            task_access_mask: Some(record.desired_access),
            net_dst: None,
            process_start_ms: None,
            creator_verified: None,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: Some(image_verified),
        });
    }

    /// Forward the waiting opens whose requester now has its program image
    /// path, and those that waited long enough (as they are: a bare name
    /// still reaches the detector, marked as no path from Windows).
    fn flush_pending_task_access(table: &DashMap<u32, EtwProcessInfo>) {
        let ready: Vec<PendingTaskAccess> = PENDING_TASK_ACCESS.with(|pending| {
            let mut pending = pending.borrow_mut();
            if pending.is_empty() {
                return Vec::new();
            }
            let mut ready = Vec::new();
            let mut waiting = std::collections::VecDeque::with_capacity(pending.len());
            while let Some(mut item) = pending.pop_front() {
                if let Some(path) = program_image_for(
                    item.record.requester_pid,
                    item.requester.started_at,
                    item.requester.bare_name(),
                ) {
                    item.requester.take_path(path);
                    ready.push(item);
                } else if item.queued.elapsed() >= PENDING_TASK_ACCESS_WAIT {
                    ready.push(item);
                } else {
                    waiting.push_back(item);
                }
            }
            *pending = waiting;
            ready
        });
        for item in ready {
            forward_task_access(table, item.record, item.requester, proc_events::push_held);
        }
    }

    fn defer_task_access(
        table: &DashMap<u32, EtwProcessInfo>,
        record: TaskAccessRecord,
        requester: TaskAccessRequester,
    ) {
        let overflow = PENDING_TASK_ACCESS.with(|pending| {
            let mut pending = pending.borrow_mut();
            pending.push_back(PendingTaskAccess {
                queued: Instant::now(),
                record,
                requester,
            });
            (pending.len() > PENDING_TASK_ACCESS_MAX)
                .then(|| pending.pop_front())
                .flatten()
        });
        if let Some(oldest) = overflow {
            forward_task_access(
                table,
                oldest.record,
                oldest.requester,
                proc_events::push_held,
            );
        }
    }

    /// The system clock's present reading, as a FILETIME
    /// (`SystemTime::now` reads GetSystemTimePreciseAsFileTime).
    fn now_filetime() -> Option<u64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_nanos() / 100).ok())
            .and_then(|ticks| ticks.checked_add(FILETIME_UNIX_EPOCH))
            .and_then(|filetime| u64::try_from(filetime).ok())
    }

    /// A copy of `record` whose timestamp, the performance counter reading
    /// the sessions deliver (`PROCESS_TRACE_MODE_RAW_TIMESTAMP`), is the
    /// system time of the event against the system clock's present reading
    /// (`super::qpc_to_filetime_now`); 0, read as unstamped, when it does
    /// not convert. Every reader of an event's time takes it from here: the
    /// attribution tables, the access record, the delivery mark, the process
    /// table, the task-access records and the ring.
    fn at_system_time(record: &EVENT_RECORD) -> EVENT_RECORD {
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryPerformanceCounter(count: *mut i64) -> i32;
            fn QueryPerformanceFrequency(frequency: *mut i64) -> i32;
        }
        static FREQUENCY: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        let frequency = *FREQUENCY.get_or_init(|| {
            let mut frequency = 0i64;
            // SAFETY: the call writes one i64 to a valid location.
            match unsafe { QueryPerformanceFrequency(&mut frequency) } {
                0 => 0,
                _ => frequency,
            }
        });
        let mut counter = 0i64;
        // SAFETY: the call writes one i64 to a valid location.
        let counted = unsafe { QueryPerformanceCounter(&mut counter) } != 0;
        if let Some(elapsed_ms) = counted
            .then(|| {
                super::implausible_counter_elapsed_ms(
                    record.EventHeader.TimeStamp,
                    counter,
                    frequency,
                )
            })
            .flatten()
        {
            // The event is still converted; the count says the times can be
            // off, the log names it once (a condition of the host).
            if CLOCK_CONVERSION_ANOMALIES.fetch_add(1, Ordering::Relaxed) == 0 {
                warn!(
                    "ETW: an event's counter reading converts {elapsed_ms} ms from the present clock; \
                     the session's event times may not match the file monitor's"
                );
            }
        }
        let now_filetime = now_filetime().and_then(|now| i64::try_from(now).ok());
        let mut event = *record;
        event.EventHeader.TimeStamp = match now_filetime {
            Some(now) if counted => {
                super::qpc_to_filetime_now(record.EventHeader.TimeStamp, counter, now, frequency)
                    .unwrap_or(0)
            }
            _ => 0,
        };
        event
    }

    /// `Microsoft-Windows-Kernel-Audit-API-Calls` callback (audit session
    /// thread). `PsOpenProcess` is graded by requested access mask and
    /// forwarded as a `TaskAccess` ring event carrying the requester (the
    /// event header's process) and the target from the payload; both images
    /// come from the ETW process table primed at start. Query-only masks are
    /// never forwarded; READ-grade opens are, except from OS-shipped
    /// requesters, which are dropped as ring pre-filtering (the constant
    /// csrss / lsass / svchost / MsMpEng background). ATTACH-grade opens are
    /// forwarded regardless of the requester's path.
    unsafe extern "system" fn audit_record_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // The event's time on the system clock as it reads now.
        let event = &at_system_time(&*record);
        let header = &event.EventHeader;
        if header.ProviderId != KERNEL_AUDIT_API_CALLS_GUID {
            return;
        }
        THREAD_PROCESS_TABLE.with(|t| {
            if let Some(table) = t.borrow().as_ref() {
                flush_pending_task_access(table);
            }
        });
        let data_ptr = event.UserData as *const u8;
        let data_len = event.UserDataLength as usize;
        // Bounded diagnostic of the provider's raw shape (event id, version,
        // payload) so a daemon log answers "what does this kernel deliver"
        // without a debugger -- the PsOpenProcess layout below is decoded
        // from documentation, not from an SDK header.
        static AUDIT_DIAG_LINES: AtomicU64 = AtomicU64::new(0);
        if AUDIT_DIAG_LINES.fetch_add(1, Ordering::Relaxed) < 12 {
            let preview_len = data_len.min(32);
            let preview: Vec<String> = if data_ptr.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(data_ptr, preview_len)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            };
            info!(
                "ETW audit-api-calls event id={} version={} opcode={} level={} keyword={:#x} pid={} len={} payload={}",
                header.EventDescriptor.Id,
                header.EventDescriptor.Version,
                header.EventDescriptor.Opcode,
                header.EventDescriptor.Level,
                header.EventDescriptor.Keyword,
                header.ProcessId,
                data_len,
                preview.join("")
            );
        }
        if header.EventDescriptor.Id != AUDIT_EVENT_PS_OPEN_PROCESS {
            return;
        }
        if data_ptr.is_null() || data_len < 12 {
            return;
        }
        let read_u32 = |off: usize| {
            u32::from_le_bytes([
                *data_ptr.add(off),
                *data_ptr.add(off + 1),
                *data_ptr.add(off + 2),
                *data_ptr.add(off + 3),
            ])
        };
        let target_pid = read_u32(0);
        let desired_access = read_u32(4);
        let requester_pid = header.ProcessId;
        let own_pid = GetCurrentProcessId();
        if target_pid == 0 || requester_pid == 0 || requester_pid == target_pid {
            return;
        }
        if requester_pid == own_pid || target_pid == own_pid {
            return;
        }
        // The return code is deliberately not consulted: like the Linux
        // `ptrace_may_access` kprobe this records the attempt, and a denied
        // open of a sensitive target is evidence in its own right.
        let Some(task_access_mode) = task_access_mode_for_desired_access(desired_access) else {
            if super::asks_in_generic_rights_only(desired_access) {
                GENERIC_OPENS_NOT_GRADED.fetch_add(1, Ordering::Relaxed);
            }
            return;
        };
        let record = TaskAccessRecord {
            timestamp_ms: proc_events::now_ms(),
            at_filetime: u64::try_from(header.TimeStamp).ok().filter(|t| *t > 0),
            requester_pid,
            target_pid,
            desired_access,
            task_access_mode,
        };
        THREAD_PROCESS_TABLE.with(|t| {
            if let Some(table) = t.borrow().as_ref() {
                let requester = resolve_task_access_requester(table, requester_pid);
                if requester.awaits_image() {
                    // Only a bare name so far: hold the open until the
                    // process's program-image record names its path.
                    defer_task_access(table, record, requester);
                } else {
                    forward_task_access(table, record, requester, proc_events::push);
                }
            }
        });
    }

    /// Read the process holding `pid` now through one query-limited handle
    /// (never an ATTACH-grade open, and our own opens are filtered by pid in
    /// the audit callback).
    fn with_process<T>(
        pid: u32,
        read: impl FnOnce(windows::Win32::Foundation::HANDLE) -> Option<T>,
    ) -> Option<T> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: the handle is opened, read and closed here.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let out = read(handle);
            let _ = CloseHandle(handle);
            out
        }
    }

    /// The image path the kernel holds for a process
    /// (`QueryFullProcessImageNameW`): the file Windows ran, whatever name it
    /// was started by.
    fn image_of(handle: windows::Win32::Foundation::HANDLE) -> Option<String> {
        use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: an open handle, and a buffer of the length given.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .is_ok();
        (ok && len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// A process's creation time, as a FILETIME (100 ns since 1601).
    fn creation_of(handle: windows::Win32::Foundation::HANDLE) -> Option<u64> {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::GetProcessTimes;
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: an open handle; the out parameters are local.
        unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }
            .ok()?;
        let filetime = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (filetime > 0).then_some(filetime)
    }

    /// The creation time and the image of one process.
    #[derive(Default)]
    struct LiveProcess {
        created: Option<u64>,
        image: Option<String>,
    }

    /// The process holding `pid` now, both facts through one handle, so they
    /// are the same process's; neither when it is gone or cannot be opened.
    fn live_process(pid: u32) -> LiveProcess {
        with_process(pid, |handle| {
            Some(LiveProcess {
                created: creation_of(handle),
                image: image_of(handle),
            })
        })
        .unwrap_or_default()
    }

    /// Full image path of a live process from the kernel.
    fn query_image_path(pid: u32) -> Option<String> {
        with_process(pid, image_of)
    }

    /// Creation time of the process holding `pid` now, from the kernel.
    fn process_creation_filetime(pid: u32) -> Option<u64> {
        with_process(pid, creation_of)
    }

    /// Image of the process holding `pid` now, provided it was created no
    /// later than `not_after` (a FILETIME): the parent of a process created
    /// at `not_after` is older than it, and a process that took the parent's
    /// pid after the parent exited is younger. `None` when the occupant is
    /// younger or its creation time cannot be read (unmeasured, never a
    /// guess).
    fn query_image_path_created_by(pid: u32, not_after: u64) -> Option<String> {
        live_process(pid).image_created_by(not_after)
    }

    impl LiveProcess {
        fn image_created_by(self, not_after: u64) -> Option<String> {
            let older = self
                .created
                .is_some_and(|created| occupant_predates(created, not_after));
            self.image.filter(|path| older && !path.is_empty())
        }
    }

    /// The parent of a process exists before it does.
    fn occupant_predates(occupant_created: u64, child_created: u64) -> bool {
        occupant_created <= child_created
    }

    #[cfg(test)]
    mod parent_occupant_tests {
        use super::{
            occupant_predates, process_creation_filetime, query_image_path_created_by,
            running_parent_verified,
        };

        #[test]
        fn a_parent_is_older_than_its_child_and_a_successor_is_not() {
            assert!(occupant_predates(100, 200));
            assert!(occupant_predates(200, 200));
            assert!(!occupant_predates(201, 200));
        }

        /// A process found running by the rundown keeps its parent pid only
        /// when the process holding that pid is verifiably no younger: a
        /// younger holder took the pid after the real parent exited, and an
        /// unreadable creation time is unmeasured, never a parent.
        #[test]
        fn a_running_process_names_only_a_verified_parent() {
            assert!(running_parent_verified(Some(200), Some(100)));
            assert!(running_parent_verified(Some(200), Some(200)));
            assert!(!running_parent_verified(Some(200), Some(201)));
            assert!(!running_parent_verified(None, Some(100)));
            assert!(!running_parent_verified(Some(200), None));
            assert!(!running_parent_verified(None, None));
        }

        /// Against the kernel: this test process is older than a child it
        /// spawns, so the child's parent pid verifies; the reverse does not.
        #[test]
        fn the_kernel_creation_times_verify_a_running_parent() {
            let own_created = process_creation_filetime(std::process::id());
            let mut child = std::process::Command::new("cmd")
                .args(["/c", "ping", "-n", "3", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn a child");
            let child_created = process_creation_filetime(child.id());
            assert!(running_parent_verified(child_created, own_created));
            assert!(!running_parent_verified(own_created, child_created));
            let _ = child.kill();
            let _ = child.wait();
        }

        /// Against the kernel: this test process is the parent of the child
        /// it spawns, and is refused as the parent of anything created before
        /// it (the shape of a successor holding a recycled parent pid).
        #[test]
        fn the_kernel_creation_time_tells_a_parent_from_a_successor() {
            let own = std::process::id();
            let own_created = process_creation_filetime(own).expect("own creation time");
            let mut child = std::process::Command::new("cmd")
                .args(["/c", "ping", "-n", "3", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn a child");
            let child_created = process_creation_filetime(child.id()).expect("child creation time");
            assert!(own_created <= child_created);
            let parent = query_image_path_created_by(own, child_created)
                .expect("the parent existed when the child was created");
            let own_exe = std::env::current_exe().unwrap();
            assert!(
                parent.eq_ignore_ascii_case(&own_exe.to_string_lossy()),
                "{parent} vs {own_exe:?}"
            );
            assert!(
                query_image_path_created_by(own, own_created - 1).is_none(),
                "a process younger than the child is not its parent"
            );
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Subtrees of the Windows directory that a standard (non-elevated) user
    /// can write to on a default Windows 10/11 install. `%SystemRoot%` as a
    /// whole is protected, but these leaf directories are created with ACLs
    /// that grant `BUILTIN\Users` / `NT AUTHORITY\Authenticated Users`
    /// create/write -- verifiable with `icacls` / `accesschk -w -d`, and the
    /// long-documented writable-`%WINDIR%` set used in DLL-search-order and
    /// privilege-escalation research. Paths are relative to the Windows
    /// directory, lowercased, `/`-separated, and matched as a prefix.
    ///
    /// Because a user can drop a binary here without elevation, an image
    /// under one of these does NOT count as OS-shipped: its path vouches for
    /// nothing. `serviceprofiles/` is writable by the LocalService /
    /// NetworkService accounts rather than an interactive user, but a helper
    /// a service unpacks there is likewise not something the path attests to,
    /// so it is treated the same way (conservative direction: fail toward
    /// NOT vouching).
    const USER_WRITABLE_WINDOWS_SUBTREES: &[&str] = &[
        "temp/",
        "tasks/",
        "tracing/",
        "debug/",
        "registration/crmlog/",
        "serviceprofiles/",
        "system32/tasks/",
        "system32/spool/drivers/color/",
        "system32/spool/printers/",
        "system32/fxstmp/",
        "system32/com/dmp/",
        "syswow64/tasks/",
        "syswow64/spool/drivers/color/",
        "syswow64/fxstmp/",
        "syswow64/com/dmp/",
    ];

    /// The portion of `p` (already lowercased, `/`-separated) below a Windows
    /// directory on any drive (`c:/windows/system32/csrss.exe` ->
    /// `system32/csrss.exe`), or `None` when `p` is not under one.
    fn windows_dir_relative(p: &str) -> Option<&str> {
        p.strip_prefix(|c: char| c.is_ascii_alphabetic())?
            .strip_prefix(":/windows/")
    }

    /// Windows has no kernel-vouched platform-binary fact; until the
    /// in-proc Authenticode check lands, an image under the Windows
    /// directory or the Defender platform roots counts as OS-shipped for
    /// the task-access stream. Interim and path-shaped by design -- the
    /// detector additionally requires `is_canonical_os_path`.
    ///
    /// The user-writable subtrees of `%SystemRoot%` are the one exception:
    /// an image sitting in `C:\Windows\Tasks`, `C:\Windows\Temp`, ... is
    /// under the Windows directory but was writable without elevation, so it
    /// is NOT treated as OS-shipped. Without this, an unsigned dumper staged
    /// in `C:\Windows\Tasks` opening lsass was pre-filtered out of the ring
    /// (mark set) and produced no finding.
    pub(crate) fn is_os_shipped_windows_image(path: &str) -> bool {
        let p = path.trim().to_ascii_lowercase().replace('\\', "/");
        if p.is_empty() {
            return false;
        }
        // Under the Windows directory (any drive): OS-shipped unless it sits
        // in a user-writable subtree of it.
        if let Some(win_relative) = windows_dir_relative(&p) {
            return !USER_WRITABLE_WINDOWS_SUBTREES
                .iter()
                .any(|sub| win_relative.starts_with(sub));
        }
        // Defender's engine lives outside %SystemRoot% but is OS-shipped
        // (c: only, as installed).
        const DEFENDER_ROOTS: [&str; 2] = [
            "c:/program files/windows defender/",
            "c:/programdata/microsoft/windows defender/",
        ];
        DEFENDER_ROOTS.iter().any(|r| p.starts_with(r))
    }

    #[cfg(test)]
    mod opener_tests {
        use super::*;

        fn row(pid: u32, ppid: u32, path: &str, started_at: Option<i64>) -> EtwProcessInfo {
            EtwProcessInfo {
                pid,
                ppid,
                process_name: String::new(),
                process_path: path.to_string(),
                username: String::new(),
                session_id: 0,
                exit_code: None,
                started_at,
            }
        }

        /// The reader of a credential file comes with the program that
        /// started it, when both starts say so.
        #[test]
        fn a_reader_is_named_with_the_program_that_started_it() {
            const SHELL: &str = r"C:\Windows\System32\cmd.exe";
            const TOOL: &str = r"C:\Tools\cat.exe";
            let table = DashMap::new();
            table.insert(40, row(40, 4, SHELL, Some(1_000)));
            table.insert(70, row(70, 40, TOOL, Some(2_000)));
            let parent_at = |at| opener_in_table(&table, 70, at).1;
            let parent = parent_at(Some(3_000)).expect("the shell");
            assert_eq!((parent.pid, parent.process_path.as_str()), (40, SHELL));
            assert_eq!(opener_in_table(&table, 70, None).0, TOOL);
            // The row is of a process that started after the open.
            assert!(parent_at(Some(1_999)).is_none());
            assert!(parent_at(None).is_none());
            // The parent's pid went to a later process, or nobody read its
            // start.
            table.insert(40, row(40, 4, SHELL, Some(2_001)));
            assert!(parent_at(Some(3_000)).is_none());
            table.insert(40, row(40, 4, SHELL, None));
            assert!(parent_at(Some(3_000)).is_none());
            assert_eq!(opener_in_table(&table, 71, Some(3_000)), Default::default());
        }
    }

    #[cfg(test)]
    mod os_shipped_tests {
        use super::is_os_shipped_windows_image;

        #[test]
        fn windows_and_defender_roots_are_os_shipped() {
            assert!(is_os_shipped_windows_image(
                r"C:\Windows\System32\csrss.exe"
            ));
            assert!(is_os_shipped_windows_image(
                r"D:\WINDOWS\System32\lsass.exe"
            ));
            assert!(is_os_shipped_windows_image(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"
            ));
            assert!(is_os_shipped_windows_image(
                r"C:\Program Files\Windows Defender\MsMpEng.exe"
            ));
            // Non-writable %SystemRoot% content stays OS-shipped even when a
            // writable-subtree name appears deeper in the path.
            assert!(is_os_shipped_windows_image(
                r"C:\Windows\System32\svchost.exe"
            ));
            assert!(is_os_shipped_windows_image(
                r"C:\Windows\SysWOW64\ntdll.dll"
            ));
            assert!(is_os_shipped_windows_image(
                r"C:\Windows\System32\drivers\ndis.sys"
            ));
        }

        #[test]
        fn user_writable_windows_subtrees_are_not_os_shipped() {
            // The evasion this guards: a dumper staged in a user-writable
            // subtree of %SystemRoot% must NOT be marked OS-shipped, or the
            // read-grade ring pre-filter silently drops its open of lsass.
            for path in [
                r"C:\Windows\Tasks\dumper.exe",
                r"C:\Windows\Temp\stealer.exe",
                r"C:\Windows\Tracing\payload.exe",
                r"C:\Windows\debug\WIA\evil.exe",
                r"C:\Windows\Registration\CRMLog\evil.exe",
                r"C:\Windows\ServiceProfiles\LocalService\evil.exe",
                r"C:\Windows\System32\Tasks\evil.exe",
                r"C:\Windows\System32\spool\drivers\color\evil.exe",
                r"C:\Windows\System32\spool\PRINTERS\evil.exe",
                r"C:\Windows\System32\FxsTmp\evil.exe",
                r"C:\Windows\System32\com\dmp\evil.exe",
                r"C:\Windows\SysWOW64\Tasks\evil.exe",
                r"C:\Windows\SysWOW64\spool\drivers\color\evil.exe",
                // Any drive, mixed case, forward slashes all normalize.
                r"D:/WINDOWS/Temp/evil.exe",
            ] {
                assert!(
                    !is_os_shipped_windows_image(path),
                    "must not be OS-shipped: {path}"
                );
            }
        }

        #[test]
        fn non_windows_paths_are_not_os_shipped() {
            assert!(!is_os_shipped_windows_image(
                r"C:\Users\me\AppData\Local\Temp\stealer.exe"
            ));
            assert!(!is_os_shipped_windows_image(
                r"C:\Program Files\Python312\python.exe"
            ));
            // "windows" only as a non-root path segment does not qualify.
            assert!(!is_os_shipped_windows_image(
                r"C:\Users\me\windows\thing.exe"
            ));
            assert!(!is_os_shipped_windows_image(""));
        }
    }

    /// The kernel session's high-water mark: every event up to it was read
    /// (`etw_fileio_payload::DeliveryMark`).
    static SESSION_DELIVERY: crate::etw_fileio_payload::DeliveryMark =
        crate::etw_fileio_payload::DeliveryMark::new();

    pub fn delivered_through_ms() -> Option<u64> {
        SESSION_DELIVERY.through_ms()
    }

    unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // The event's time on the system clock as it reads now.
        let event = &at_system_time(&*record);
        let header = &event.EventHeader;
        let provider = header.ProviderId;
        let opcode = header.EventDescriptor.Opcode;
        // The session's buffers are flushed per processor: every event up
        // to this one's time, less a slack of two flush periods, was
        // delivered. The file monitor settles a file's holders and closer
        // once the mark is past the event, the store-writer record reads the
        // same.
        if let Some(at_ms) = Some(header.TimeStamp)
            .filter(|t| *t > 0)
            .and_then(super::filetime_to_unix_ms)
        {
            SESSION_DELIVERY.note(at_ms);
            // What still waits for a start's image goes before the mark
            // vouches for its time.
            push_held(at_ms.saturating_sub(crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS));
            // The process events ride the same session.
            proc_events::note_delivered_through(
                at_ms.saturating_sub(crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS),
            );
            if crate::store_writers::is_configured() {
                crate::store_writers::note_delivered_through(
                    at_ms.saturating_sub(crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS),
                );
            }
        }

        if provider == TCP_IP_GUID {
            handle_tcp_event(event, opcode);
        } else if provider == PROCESS_GUID {
            handle_process_event(event, opcode);
        } else if provider == FILEIO_GUID {
            handle_fileio_event(event, opcode);
        } else if provider == IMAGE_LOAD_GUID && opcode == EVENT_TRACE_TYPE_LOAD {
            handle_image_load(event);
        } else if provider == RT_LOST_EVENT_GUID {
            // The session dropped events before this consumer read them:
            // the store-writer record is told, so its readers know its rows
            // are complete from now only.
            let now_ms = crate::store_writers::now_ms();
            LOST_EVENT_REPORTS.fetch_add(1, Ordering::Relaxed);
            LAST_LOST_EVENT_REPORT_MS.store(now_ms, Ordering::Relaxed);
            crate::store_writers::note_lost(now_ms);
        }
    }

    pub fn lost_event_reports() -> u64 {
        LOST_EVENT_REPORTS.load(Ordering::Relaxed)
    }

    pub fn may_have_lost_events_at(at_ms: u64) -> bool {
        super::loss_can_cover(LAST_LOST_EVENT_REPORT_MS.load(Ordering::Relaxed), at_ms)
    }

    pub fn generic_opens_not_graded() -> u64 {
        GENERIC_OPENS_NOT_GRADED.load(Ordering::Relaxed)
    }

    pub fn clock_conversion_anomalies() -> u64 {
        CLOCK_CONVERSION_ANOMALIES.load(Ordering::Relaxed)
    }

    pub fn kernel_session_clock() -> Option<u32> {
        Some(KERNEL_SESSION_CLOCK.load(Ordering::Relaxed)).filter(|clock| *clock != 0)
    }

    /// The clock a session reported when it was opened
    /// (`LogfileHeader.ReservedFlags`). Its events are converted as
    /// performance counter readings, which they are only with clock 1, the
    /// one both sessions ask for: another is logged once (a condition of the
    /// host).
    fn note_session_clock(session: &str, clock: u32) {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if clock != 1 && !WARNED.swap(true, Ordering::Relaxed) {
            warn!(
                "ETW: the {session} session reports clock type {clock}, not the performance \
                 counter; its event times are converted as counter readings"
            );
        }
    }

    /// Feed the store-writer record (`crate::store_writers`) with one
    /// operation of `pid` on `path` at the event's time. The process's start
    /// and image are the process table's, unless the process holding the pid
    /// there started after the event (as `record_file_attribution`): then
    /// only the pid is recorded.
    fn store_record(ops: u32, path: &str, pid: u32, at: Option<i64>) {
        if ops == 0 || crate::store_writers::classify(path).is_none() {
            return;
        }
        let (started_at_ms, process_path) = THREAD_PROCESS_TABLE.with(|pt| {
            let pt = pt.borrow();
            let Some(table) = pt.as_ref() else {
                return (None, String::new());
            };
            // Copied out, so the table's guard is released before the
            // closure returns.
            let known = table
                .get(&pid)
                .map(|info| (info.started_at, info.process_path.clone()));
            match known {
                Some((started_at, process_path))
                    if !super::file_event_predates_process(at, started_at) =>
                {
                    // The process's creation time, through the conversion
                    // every reader of a process start shares.
                    (
                        started_at
                            .and_then(|filetime| u64::try_from(filetime).ok())
                            .and_then(proc_events::filetime_unix_ms),
                        process_path,
                    )
                }
                _ => (None, String::new()),
            }
        });
        crate::store_writers::record(&crate::store_writers::Operation {
            path,
            ops,
            pid,
            started_at_ms,
            process_path: &process_path,
            at_ms: at
                .and_then(super::filetime_to_unix_ms)
                .unwrap_or_else(crate::store_writers::now_ms),
            size: None,
            identity: None,
        });
    }

    /// A path removed or renamed away: when it is a store directory (or
    /// holds a store root), every record below it is complete since then
    /// only. A file's path holds no records below it.
    fn store_tree_changed(path: &str, at: Option<i64>) {
        crate::store_writers::note_tree_changed(
            path,
            at.and_then(super::filetime_to_unix_ms)
                .unwrap_or_else(crate::store_writers::now_ms),
        );
        note_removed(path);
    }

    /// A path removed or renamed away was there, also for an open asked for
    /// just before whose event was read only after
    /// ([`crate::credential_opens::record_asked_open`]).
    fn note_removed(path: &str) {
        if crate::credential_opens::awaits_a_removal() {
            crate::credential_opens::note_removed(&crate::win_path_normalize::nt_device_to_drive(
                path,
            ));
        }
    }

    /// A path renamed into place: a directory there is a directory moved
    /// in ([`crate::store_writers::note_tree_moved_in`]).
    fn store_tree_moved_in(path: &str, at: Option<i64>) {
        // The filesystem is asked only about a path of a published store.
        if !crate::store_writers::is_configured() || !crate::store_writers::relates_to_a_store(path)
        {
            return;
        }
        let is_directory =
            std::fs::symlink_metadata(crate::win_path_normalize::nt_device_to_drive(path))
                .map(|meta| meta.is_dir())
                .unwrap_or(false);
        if is_directory {
            crate::store_writers::note_tree_moved_in(
                path,
                at.and_then(super::filetime_to_unix_ms)
                    .unwrap_or_else(crate::store_writers::now_ms),
            );
        }
    }

    unsafe fn handle_tcp_event(event: &EVENT_RECORD, opcode: u8) {
        match opcode {
            EVENT_TRACE_TYPE_CONNECT | EVENT_TRACE_TYPE_ACCEPT | EVENT_TRACE_TYPE_RECONNECT => {
                let data_ptr = event.UserData;
                let data_len = event.UserDataLength as usize;

                if data_ptr.is_null() {
                    return;
                }

                // Determine IPv4 vs IPv6 from event version
                let version = event.EventHeader.EventDescriptor.Version;

                if version <= 1 && data_len >= std::mem::size_of::<TcpIpConnectV4>() {
                    let ev = &*(data_ptr as *const TcpIpConnectV4);
                    let src_ip = IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(ev.src_addr)));
                    let dst_ip = IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(ev.dst_addr)));
                    let src_port = u16::from_be(ev.src_port);
                    let dst_port = u16::from_be(ev.dst_port);
                    let pid = ev.pid;

                    if pid != 0 {
                        THREAD_CONNECTION_TABLE.with(|t| {
                            if let Some(table) = t.borrow().as_ref() {
                                table.insert(
                                    TcpConnectionKey {
                                        src_ip,
                                        src_port,
                                        dst_ip,
                                        dst_port,
                                    },
                                    pid,
                                );
                            }
                        });
                    }
                } else if version >= 2 && data_len >= std::mem::size_of::<TcpIpConnectV6>() {
                    let ev = &*(data_ptr as *const TcpIpConnectV6);
                    let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(ev.src_addr));
                    let dst_ip = IpAddr::V6(std::net::Ipv6Addr::from(ev.dst_addr));
                    let src_port = u16::from_be(ev.src_port);
                    let dst_port = u16::from_be(ev.dst_port);
                    let pid = ev.pid;

                    if pid != 0 {
                        THREAD_CONNECTION_TABLE.with(|t| {
                            if let Some(table) = t.borrow().as_ref() {
                                table.insert(
                                    TcpConnectionKey {
                                        src_ip,
                                        src_port,
                                        dst_ip,
                                        dst_port,
                                    },
                                    pid,
                                );
                            }
                        });
                    }
                }
            }
            _ => {}
        }
    }

    /// What a `Process/Start` or `Process/DCStart` payload (MOF
    /// Process_TypeGroup1, shared by both) says about a process.
    struct DecodedProcess {
        pid: u32,
        ppid: u32,
        session_id: u32,
        /// The image as the kernel names it here: a bare `image.exe` on most
        /// kernels, occasionally a path.
        image_file_name: String,
        /// The path the command line names the program by.
        command_line_path: Option<String>,
        argv_sha256: Option<String>,
    }

    /// The image of a process as an event and the process table record it.
    struct RecordedImage {
        name: String,
        /// The path Windows gave; `None` when it gave none.
        path: Option<String>,
    }

    impl RecordedImage {
        /// The process table's: Windows's path, or the bare name. Every
        /// reader of the table (file writers, session owners, requesters,
        /// parents) takes a path from it as the program's.
        fn table_path(&self) -> String {
            self.path.clone().unwrap_or_else(|| self.name.clone())
        }

        /// The event's: without a path from Windows, the one the command line
        /// names, on an event marked `image_verified: Some(false)`.
        fn event_path(&self, decoded: &DecodedProcess) -> String {
            self.path
                .clone()
                .or_else(|| decoded.command_line_path.clone())
                .unwrap_or_else(|| self.name.clone())
        }
    }

    impl DecodedProcess {
        /// The process's image: the path the payload itself carries, or the
        /// one the kernel gave for this process (`kernel_path`) when it has
        /// the name the payload gives.
        fn image(&self, kernel_path: Option<String>) -> RecordedImage {
            let own = crate::etw_process_payload::is_rooted_path(&self.image_file_name)
                .then(|| crate::win_path_normalize::nt_device_to_drive(&self.image_file_name));
            let path = own.or_else(|| {
                kernel_path.filter(|path| {
                    crate::etw_process_payload::names_started_image(&self.image_file_name, path)
                })
            });
            let named = path.as_deref().unwrap_or(&self.image_file_name);
            RecordedImage {
                name: crate::etw_process_payload::image_name(named).to_string(),
                path,
            }
        }
    }

    unsafe fn decode_process_payload(event: &EVENT_RECORD) -> Option<DecodedProcess> {
        let data_ptr = event.UserData;
        let data_len = event.UserDataLength as usize;
        if data_ptr.is_null() || data_len < std::mem::size_of::<ProcessStartEvent>() {
            return None;
        }
        // Layout-aware decode (MOF Process_V3/V4, pointer size from
        // the header); the printable-run heuristics stay as a
        // fallback for kernels whose layout we have not seen.
        let full = std::slice::from_raw_parts(data_ptr as *const u8, data_len);
        let ptr_size = if (event.EventHeader.Flags as u32) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
            4
        } else {
            8
        };
        let version = event.EventHeader.EventDescriptor.Version;
        let parsed = crate::etw_process_payload::parse_process_start(full, version, ptr_size);
        let ev = &*(data_ptr as *const ProcessStartEvent);
        let (pid, ppid, session_id) = match parsed.as_ref() {
            Some(p) => (p.pid, p.ppid, p.session_id),
            None => (ev.pid, ev.ppid, ev.session_id),
        };

        let fixed_size = std::mem::size_of::<ProcessStartEvent>();
        let remaining_slice = &full[fixed_size.min(full.len())..];
        let (image_file_name, command_line) = match parsed.as_ref() {
            Some(p) if !p.image_file_name.is_empty() => (
                p.image_file_name.clone(),
                (!p.command_line.is_empty()).then(|| p.command_line.clone()),
            ),
            _ => (
                extract_image_path(remaining_slice),
                extract_command_line(remaining_slice),
            ),
        };
        let command_line_path = command_line.as_deref().and_then(|cmd| {
            crate::etw_process_payload::path_named_by_command_line(&image_file_name, cmd)
        });
        let argv_sha256 = command_line.and_then(|cmd| proc_events::argv_digest(&[cmd]));
        Some(DecodedProcess {
            pid,
            ppid,
            session_id,
            image_file_name,
            command_line_path,
            argv_sha256,
        })
    }

    /// An event's time (FILETIME), when it has one.
    fn event_filetime(event: &EVENT_RECORD) -> Option<u64> {
        u64::try_from(event.EventHeader.TimeStamp)
            .ok()
            .filter(|t| *t > 0)
    }

    /// Push a process event of the kernel session, logged at `logged`, in the
    /// order it was read: behind a start that waits for its image, or waiting
    /// itself (`awaits`).
    fn push_process_event(
        event: proc_events::ProcessEvent,
        logged: Option<u64>,
        awaits: Option<crate::etw_start_hold::AwaitedImage>,
    ) {
        let at_ms = logged
            .and_then(proc_events::filetime_unix_ms)
            .unwrap_or_else(proc_events::now_ms);
        let ready =
            START_HOLD.with(|hold| hold.borrow_mut().push(event, at_ms, awaits, Instant::now()));
        if let Some(event) = ready {
            proc_events::push(event);
        }
    }

    /// Push what waits no longer: every event up to `through_ms` at least.
    fn push_held(through_ms: u64) {
        let ready = START_HOLD.with(|hold| {
            let mut hold = hold.borrow_mut();
            if hold.is_empty() {
                return Vec::new();
            }
            hold.ready(through_ms, Instant::now())
        });
        push_all(ready);
    }

    fn push_all(events: Vec<proc_events::ProcessEvent>) {
        for event in events {
            proc_events::push_held(event);
        }
    }

    /// `Process/DCStart`: the rundown of a process that was already running
    /// when the session started. Its `Process/Start` is not in the stream, so
    /// without this record the ancestry of everything it starts afterwards
    /// stops one step short of it: a CI job's interpreter, started a few
    /// hundred milliseconds before the capture opened this session, never
    /// appeared above its own child (Windows CI).
    ///
    /// A running process's parent pid is its creator's, recorded at creation
    /// and never updated: the creator may have exited long ago and its pid
    /// gone to a later process. It names the parent only when the process
    /// holding it now is no younger than this one (both creation times from
    /// the kernel); otherwise, or when either time cannot be read, the parent
    /// is unknown, never guessed.
    unsafe fn handle_process_rundown(event: &EVENT_RECORD) {
        let Some(p) = decode_process_payload(event) else {
            return;
        };
        if p.pid == 0 || p.pid == GetCurrentProcessId() {
            return;
        }
        let live = live_process(p.pid);
        let created = live.created;
        // The process this row is about was running at the rundown: one
        // created since took its pid.
        let ran_then = now_filetime().is_some_and(|now| {
            crate::etw_process_payload::ran_at_rundown(created, event_filetime(event), now)
        });
        let image = p.image(live.image.filter(|_| ran_then));
        let parent = live_process(p.ppid);
        let parent_verified =
            p.ppid != 0 && p.ppid != p.pid && running_parent_verified(created, parent.created);
        let (ppid, parent_process_path) = if parent_verified {
            (Some(p.ppid), parent.image.filter(|path| !path.is_empty()))
        } else {
            (None, None)
        };
        THREAD_PROCESS_TABLE.with(|t| {
            if let Some(table) = t.borrow().as_ref() {
                let running = proc_events::ProcessEvent {
                    timestamp_ms: proc_events::now_ms(),
                    kind: proc_events::ProcessEventKind::Running,
                    pid: p.pid,
                    ppid,
                    uid: None,
                    process_name: image.name.clone(),
                    process_path: image.event_path(&p),
                    parent_process_path,
                    argv_sha256: p.argv_sha256,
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
                    process_start_ms: created.and_then(proc_events::filetime_unix_ms),
                    creator_verified: None,
                    creator_pid: None,
                    creator_start_ms: None,
                    runtime_switches: None,
                    image_identity: None,
                    image_verified: Some(image.path.is_some()),
                };
                push_process_event(running, event_filetime(event), None);
                // The attribution table was primed from a snapshot just before
                // the session started; it already holds this process (or a
                // Process/Start of it won the race). Only a gap is filled.
                table.entry(p.pid).or_insert_with(|| EtwProcessInfo {
                    pid: p.pid,
                    ppid: p.ppid,
                    process_path: image.table_path(),
                    process_name: image.name,
                    username: String::new(),
                    session_id: p.session_id,
                    exit_code: None,
                    started_at: created.and_then(|t| i64::try_from(t).ok()),
                });
            }
        });
    }

    /// The parent pid of a process found running names its parent only when
    /// both creation times are known and the parent's is no later than the
    /// child's.
    fn running_parent_verified(child_created: Option<u64>, parent_created: Option<u64>) -> bool {
        matches!(
            (child_created, parent_created),
            (Some(child), Some(parent)) if occupant_predates(parent, child)
        )
    }

    unsafe fn handle_process_event(event: &EVENT_RECORD, opcode: u8) {
        let data_ptr = event.UserData;
        let data_len = event.UserDataLength as usize;

        if data_ptr.is_null() {
            return;
        }

        match opcode {
            EVENT_TRACE_TYPE_START => {
                let Some(p) = decode_process_payload(event) else {
                    return;
                };
                let (pid, ppid) = (p.pid, p.ppid);

                // Skip our own process
                let own_pid = GetCurrentProcessId();
                if pid == own_pid {
                    return;
                }
                let logged = event_filetime(event);
                // The process this event created, while it runs: the one
                // holding the pid now when it was created as the event was
                // logged. A pid handed out again since gives another process.
                let live = live_process(pid);
                let started_ms = proc_events::start_matching_event(
                    live.created.and_then(proc_events::filetime_unix_ms),
                    logged.and_then(proc_events::filetime_unix_ms),
                    proc_events::start_event_tolerance_ms(),
                );
                let live = started_ms.is_some().then_some(live).unwrap_or_default();
                // The image is the one Windows gives: the running process's,
                // or the one mapped into it when that record is already in.
                // Without either, the event waits for that record
                // (`etw_start_hold`) and the table has the bare name.
                let given = p.image(
                    live.image
                        .filter(|_| runs_since_start(live.created, logged)),
                );
                let own = logged.and_then(|at| {
                    note_pid(pid, |lives| {
                        lives.started(at, &p.image_file_name, given.path.as_deref())
                    })
                });
                let image = p.image(own.or(given.path));

                // When the child came to exist: its own creation time while it
                // is alive (the same kernel clock as its parent's), else the
                // event's, a system time: the session delivers the counter and
                // the callback converts it at delivery (`at_system_time`).
                // The parent the payload names may differ from the creating
                // process; the event header names the process that wrote the
                // event, and a parent is verified only when it is that one.
                let creator_verified = crate::etw_process_payload::creator_is_parent(
                    event.EventHeader.ProcessId,
                    ppid,
                    pid,
                );
                let child_created = live.created.or(logged);
                // The writer of the event created the child, whatever parent
                // the payload names: recorded with its start when the
                // process holding its pid now was created no later than the
                // event itself (the child's creation as the kernel logged
                // it, not a reading taken now, which a pid handed out again
                // since would answer).
                let creator_pid =
                    crate::etw_process_payload::event_creator(event.EventHeader.ProcessId, pid);
                let parent = live_process(ppid);
                let creator_start_ms = creator_pid
                    .and_then(|creator| {
                        let created = if creator == ppid {
                            parent.created
                        } else {
                            process_creation_filetime(creator)
                        };
                        crate::etw_process_payload::creator_start_if_older(created, logged)
                    })
                    .and_then(proc_events::filetime_unix_ms);
                THREAD_PROCESS_TABLE.with(|t| {
                    if let Some(table) = t.borrow().as_ref() {
                        // The table is a pid -> image cache, and Windows
                        // recycles pids fast enough that a just-exited
                        // process can still hold the entry when its
                        // successor's child execs: an Azure
                        // `provjobd.exe<n>` under `\AppData\Local\Temp\`
                        // was attributed as the parent of cargo build
                        // scripts whose real parent is `cargo.exe`, and that
                        // Temp path then read as suspicious lineage on 48
                        // findings (`edamame_cli` Windows gate, 2026-09-18).
                        // Ask the kernel what currently owns the pid first;
                        // the cache is the fallback for a parent that has
                        // already exited.
                        //
                        // The kernel's answer is the pid's occupant NOW, which
                        // is the parent only if it already existed when the
                        // child was created: a launcher that exits right after
                        // CreateProcess frees its pid before this callback
                        // runs (the session delivers up to a second late), and
                        // the next process to take it is no parent. A later
                        // occupant is refused and the cache answers instead.
                        let parent_process_path = child_created
                            .and_then(|child_created| parent.image_created_by(child_created))
                            .or_else(|| {
                                table
                                    .get(&ppid)
                                    .map(|parent| parent.process_path.clone())
                                    .filter(|path| !path.is_empty())
                            });
                        let start = proc_events::ProcessEvent {
                            timestamp_ms: proc_events::now_ms(),
                            kind: proc_events::ProcessEventKind::Exec,
                            pid,
                            ppid: Some(ppid),
                            uid: None,
                            process_name: image.name.clone(),
                            process_path: image.event_path(&p),
                            parent_process_path,
                            argv_sha256: p.argv_sha256.clone(),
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
                            // The kernel's creation time only, never the
                            // event's delivery, and only when it lies near
                            // the event's own timestamp.
                            process_start_ms: started_ms,
                            creator_verified: Some(creator_verified),
                            creator_pid,
                            creator_start_ms,
                            runtime_switches: None,
                            image_identity: None,
                            image_verified: Some(image.path.is_some()),
                        };
                        let awaits =
                            image
                                .path
                                .is_none()
                                .then(|| crate::etw_start_hold::AwaitedImage {
                                    image_file_name: p.image_file_name.clone(),
                                    started: logged,
                                });
                        push_process_event(start, logged, awaits);
                        table.insert(
                            pid,
                            EtwProcessInfo {
                                pid,
                                ppid,
                                process_path: image.table_path(),
                                process_name: image.name,
                                username: String::new(),
                                session_id: p.session_id,
                                exit_code: None,
                                // The Start event's own timestamp: the same
                                // clock as the FileIo events it is compared
                                // with, and earlier than any of them.
                                started_at: Some(event.EventHeader.TimeStamp).filter(|t| *t > 0),
                            },
                        );
                    }
                });
            }
            EVENT_TRACE_TYPE_DC_START => handle_process_rundown(event),
            EVENT_TRACE_TYPE_END => {
                if data_len < 8 {
                    return;
                }
                // Process/End has the same layout prefix; pid is at offset of the struct
                let ev = &*(data_ptr as *const ProcessStartEvent);
                let pid = ev.pid;

                let at = event_filetime(event);
                THREAD_PROCESS_TABLE.with(|t| {
                    if let Some(table) = t.borrow().as_ref() {
                        // The pid's next process can be in the table by now,
                        // its start read before this end: it stays.
                        let ended_at = at.and_then(|at| i64::try_from(at).ok());
                        let ended = table.remove_if(&pid, |_, info| {
                            !super::file_event_predates_process(ended_at, info.started_at)
                        });
                        if let Some(at) = at {
                            let known = ended.as_ref().and_then(|(_, info)| {
                                let started = u64::try_from(info.started_at?).ok()?;
                                Some((
                                    started,
                                    info.process_name.as_str(),
                                    info.process_path.as_str(),
                                ))
                            });
                            note_pid(pid, |lives| lives.ended(at, known));
                        }
                        if let Some((_, info)) = ended {
                            let exit = proc_events::ProcessEvent {
                                timestamp_ms: proc_events::now_ms(),
                                kind: proc_events::ProcessEventKind::Exit,
                                pid,
                                ppid: Some(info.ppid),
                                uid: None,
                                process_name: info.process_name,
                                process_path: info.process_path,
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
                            };
                            push_process_event(exit, event_filetime(event), None);
                        }
                    }
                });

                // Also clean up any connection table entries for this PID
                THREAD_CONNECTION_TABLE.with(|t| {
                    if let Some(table) = t.borrow().as_ref() {
                        table.retain(|_, v| *v != pid);
                    }
                });
            }
            _ => {}
        }
    }

    fn remember_file_object(file_object: u64, path: String, at_us: u64) {
        // Only the objects a FIM lookup can ever ask about are kept: the
        // attribution tables are confined to the watch roots
        // (`record_file_actor`). An open elsewhere still ends what its
        // address named before (`FileObjectPaths::opened`).
        let attributable = crate::fim_attribution::is_attributable(&path);
        THREAD_FILE_OBJECTS.with(|objects| {
            objects
                .borrow_mut()
                .opened(file_object, path, attributable, at_us, Instant::now())
        });
    }

    /// An operation through `file_object` at `at_us` carried `file_key`:
    /// whether it shows a rename of the file, asked through another object,
    /// done or refused, while an object of the file from before the rename
    /// is still open in the access record (`FileObjectPaths::witness`,
    /// `etw_fileio_payload::holds_file_from_before`); and the renames the
    /// file-object table gave up for their age (`resolve_renames`).
    fn witness_file_object(file_object: u64, file_key: Option<u64>, at_us: u64) {
        let Some(key) = file_key else {
            return;
        };
        let outcomes = THREAD_FILE_ACCESS_TABLE.with(|t| {
            let t = t.borrow();
            let table = t.as_deref();
            THREAD_FILE_OBJECTS.with(|objects| {
                objects.borrow_mut().witness(
                    file_object,
                    key,
                    at_us,
                    Instant::now(),
                    |from, key, before_us, at_us| {
                        table.is_some_and(|table| {
                            crate::etw_fileio_payload::holds_file_from_before(
                                table, from, key, before_us, at_us,
                            )
                        })
                    },
                )
            })
        });
        resolve_renames(outcomes);
    }

    /// Renames the file-object table decided or gave up
    /// (`etw_fileio_payload::RenameOutcome`): the access record follows each
    /// (`FileAccesses::rename_resolved`), and the write a rename not shown
    /// done carried to its new name goes (`withdraw_carried_write`).
    fn resolve_renames(outcomes: Vec<crate::etw_fileio_payload::RenameOutcome>) {
        for outcome in outcomes {
            THREAD_FILE_ACCESS_TABLE.with(|t| {
                if let Some(table) = t.borrow().as_ref() {
                    THREAD_FILE_ACCESSES.with(|accesses| {
                        accesses
                            .borrow_mut()
                            .rename_resolved(&outcome, Instant::now(), table)
                    });
                }
            });
            let done = outcome.decision == crate::etw_fileio_payload::RenameDecision::Done;
            if let (false, Some(carried_ms)) = (done, outcome.carried_ms) {
                THREAD_FILE_TABLE.with(|ft| {
                    if let Some(table) = ft.borrow().as_ref() {
                        crate::etw_fileio_payload::withdraw_carried_write(
                            table,
                            &outcome.to,
                            carried_ms,
                            |attr| attr.pid == outcome.requester,
                        );
                    }
                });
            }
        }
    }

    /// The name an operation through `file_object` at `at_us`, carrying
    /// `file_key`, gives its file (`FileObjectPaths::name_at`).
    fn file_object_name(file_object: u64, file_key: Option<u64>, at_us: u64) -> ObjectName {
        THREAD_FILE_OBJECTS
            .with(|objects| objects.borrow_mut().name_at(file_object, file_key, at_us))
    }

    /// The same for the close of the object's last handle, which ends its
    /// entry (`FileObjectPaths::released_at`).
    fn release_file_object(file_object: u64, file_key: Option<u64>, at_us: u64) -> ObjectName {
        THREAD_FILE_OBJECTS.with(|objects| {
            objects
                .borrow_mut()
                .released_at(file_object, file_key, at_us)
        })
    }

    /// The process that opened `file_object` to delete its file when the
    /// object's last handle closes, for a close at `at_us`, if one did.
    fn delete_on_close_owner(file_object: u64, at_us: u64) -> Option<DeleteOnCloseOpener> {
        THREAD_FILE_OBJECTS
            .with(|objects| objects.borrow().delete_on_close_owner(file_object, at_us))
    }

    /// The process at `pid` as the process table knows it for an event at
    /// `at`: its start time and image, or none of them when the table does
    /// not know the pid or the process holding it started after the event
    /// (`record_file_attribution`).
    fn process_identity(pid: u32, at: Option<i64>) -> DeleteOnCloseOpener {
        THREAD_PROCESS_TABLE
            .with(|pt| {
                pt.borrow().as_ref().and_then(|table| {
                    table
                        .get(&pid)
                        .filter(|info| !super::file_event_predates_process(at, info.started_at))
                        .map(|info| DeleteOnCloseOpener {
                            pid,
                            started_at: info.started_at,
                            process_name: info.process_name.clone(),
                            process_path: info.process_path.clone(),
                        })
                })
            })
            .unwrap_or(DeleteOnCloseOpener {
                pid,
                started_at: None,
                process_name: format!("pid-{}", pid),
                process_path: String::new(),
            })
    }

    /// The start time of the process holding `pid` now, if the process
    /// table knows it.
    fn process_started_at(pid: u32) -> Option<i64> {
        THREAD_PROCESS_TABLE.with(|pt| {
            pt.borrow()
                .as_ref()
                .and_then(|table| table.get(&pid).and_then(|info| info.started_at))
        })
    }

    /// The object was freed (FileIo/Close) at `at_us`: its address names
    /// nothing until the next open reuses it.
    fn free_file_object(opcode: u8, file_object: u64, at_us: u64) {
        if opcode == crate::etw_fileio_payload::FILEIO_CLOSE {
            THREAD_FILE_OBJECTS.with(|objects| objects.borrow_mut().freed(file_object, at_us));
        }
    }

    /// The attribution table a FileIo event feeds.
    #[derive(Clone, Copy)]
    enum FileActorTable {
        /// Who created, truncated or wrote a path.
        Write,
        /// Who renamed it (either name), or opened it to delete it on
        /// close: the namespace table.
        Namespace,
        /// Who deleted it: a delete through an object or by name, or the
        /// close of an object opened to delete its file. The namespace
        /// table, marked as a delete (`file_deletion_at`).
        Delete,
        /// Who opened it with a request that creates the file when there is
        /// none (`create_disposition_opens_or_creates`): the creation table.
        Creation,
    }

    /// FileIo initiation events run in the calling process's context, so the
    /// header pid is the actor. Before 2026-09-08 every FileIo/Create -- a
    /// read-only open included -- overwrote the attribution table, so the
    /// last *reader* of a file became its writer (the FIM hash worker or any
    /// scanner replacing the real dropper). Now: a creating / truncating
    /// open records at once; a plain open is remembered by `FileObject` and
    /// recorded only when a FileIo/Write follows on that object.
    ///
    /// Deletes and renames go to the namespace table: FileIo/Delete and
    /// FileIo/Rename through the remembered object, FileIo/DeletePath and
    /// FileIo/RenamePath by name, and an open with `FILE_DELETE_ON_CLOSE`.
    /// Until 2026-10-06 they were dropped here, so the file monitor reported
    /// every Windows delete without a process: `git worktree remove` of a
    /// worktree in `%TEMP%` read as an unknown actor deleting its test and CI
    /// files (Windows CI, 2026-10-06), while the same scenario carried the
    /// remover on macOS (Endpoint Security UNLINK).
    unsafe fn handle_fileio_event(event: &EVENT_RECORD, opcode: u8) {
        use crate::etw_fileio_payload::{
            create_disposition_opens_or_creates, decode, open_create_options, store_ops_for_open,
            store_ops_for_set_info, FileIoAction,
        };
        use crate::store_writers::ops as store_ops;

        let data_ptr = event.UserData;
        let data_len = event.UserDataLength as usize;
        if data_ptr.is_null() || data_len == 0 {
            return;
        }

        let pid = event.EventHeader.ProcessId;
        if pid == 0 {
            return;
        }

        let data = std::slice::from_raw_parts(data_ptr as *const u8, data_len);
        let ptr_size = if (event.EventHeader.Flags as u32) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
            4
        } else {
            8
        };
        let Some(action) = decode(opcode, data, ptr_size) else {
            return;
        };
        // The marks of objects opened on unwatched files hold for the roots
        // they were made against (`FileObjectPaths::follow_roots`). Read
        // before an open of this event is classed against the roots.
        let roots = crate::fim_attribution::roots_version();
        THREAD_FILE_OBJECTS.with(|objects| objects.borrow_mut().follow_roots(roots));
        // The key of the file the event names, for the access record
        // (`note_access`).
        let file_key = crate::etw_fileio_payload::file_key(opcode, data, ptr_size);
        let at = Some(event.EventHeader.TimeStamp).filter(|t| *t > 0);
        // What the event did to which file object, and whether the write
        // table records it (`read_operation`); the kernel time of the
        // operation, in microseconds, for the access record and the
        // file-object table.
        let reading = crate::etw_fileio_payload::read_operation(opcode, &action, pid);
        let at_us = at
            .and_then(super::filetime_to_unix_us)
            .unwrap_or_else(|| crate::store_writers::now_ms().saturating_mul(1_000));
        // A keyed operation through an object opened after a rename of its
        // file shows whether the rename took (`witness_file_object`),
        // before any event reads a name.
        if let Some((file_object, _)) = reading.object {
            witness_file_object(file_object, file_key, at_us);
        }

        // Our own file I/O is no one's write and no holder's operation. It
        // still names files: the monitor's open of a file it watches (its
        // holder probe, its content hash) ties the file's key to its path,
        // which is how the file behind a handle older than the session is
        // known by the time its holders are settled, and shows a rename of
        // it done or refused.
        if pid == GetCurrentProcessId() {
            match action {
                FileIoAction::Open {
                    file_object: Some(file_object),
                    path,
                    ..
                } => remember_file_object(file_object, path, at_us),
                FileIoAction::Release { file_object } => {
                    let name = release_file_object(file_object, file_key, at_us);
                    note_access(None, None, file_key, &name, at_us);
                    free_file_object(opcode, file_object, at_us);
                }
                FileIoAction::Access { file_object }
                | FileIoAction::Write { file_object, .. }
                | FileIoAction::SetInfo { file_object, .. } => {
                    let name = file_object_name(file_object, file_key, at_us);
                    note_access(None, None, file_key, &name, at_us);
                }
                _ => {}
            }
            return;
        }

        let note = |name: &ObjectName| {
            note_access(Some(pid), reading.object, file_key, name, at_us);
        };

        match action {
            FileIoAction::Open {
                file_object,
                path,
                writes: _,
                deletes_on_close,
            } => {
                if let Some(file_object) = file_object {
                    remember_file_object(file_object, path.clone(), at_us);
                    if deletes_on_close {
                        // Its file goes when the object's last handle
                        // closes: the remover is named again then, as the
                        // process known here.
                        let opener = process_identity(pid, at);
                        THREAD_FILE_OBJECTS.with(|objects| {
                            objects
                                .borrow_mut()
                                .deletes_on_close(file_object, opener, at_us)
                        });
                    }
                    // The opener's own object (kept only for a path a
                    // lookup can ask about).
                    note(&file_object_name(file_object, None, at_us));
                }
                // The store-writer record: what the open is
                // (`store_ops_for_open`), and a delete on close.
                let open_ops = open_create_options(data, ptr_size)
                    .map(|options| store_ops_for_open(options, None))
                    .unwrap_or(0)
                    | if deletes_on_close {
                        store_ops::REMOVE
                    } else {
                        0
                    };
                store_record(open_ops, &path, pid, at);
                // Cold credential-file opens: reads count too (an in-process
                // key theft never writes), so this does not depend on
                // `writes`.
                // Every cold credential path is under a user profile; the
                // substring test (`credential_opens.windows_profile_marker`)
                // keeps label classification off the bulk of FileIo/Create
                // traffic (system DLLs, Program Files).
                let params = crate::sensitive_paths::credential_opens_params();
                let profile_marker = params.windows_profile_marker.as_str();
                if !profile_marker.is_empty()
                    && path.to_ascii_lowercase().contains(profile_marker)
                    && crate::credential_opens::is_cold_credential_path(&path)
                {
                    let (known, acted_for) = THREAD_PROCESS_TABLE
                        .with(|pt| {
                            pt.borrow()
                                .as_ref()
                                .map(|table| opener_in_table(table, pid, at))
                        })
                        .unwrap_or_default();
                    // The process that held the pid at the open, where the
                    // session's own events say it: the table can hold a
                    // later one, or have no path yet.
                    let holder = at
                        .and_then(|at| u64::try_from(at).ok())
                        .and_then(|at| PID_LIVES.get(&pid).map(|lives| lives.holder_at(at)))
                        .unwrap_or(PidHolder::Unrecorded);
                    let (_, process_path) = operation_image(holder, pid, "", &known);
                    let mut opener = crate::credential_opens::Opener::new(
                        process_path,
                        crate::credential_opens::ImageSource::ProcessRecord,
                    );
                    opener.acted_for = acted_for.into_iter().collect();
                    // The event is the request: a file that is not there was
                    // not read. One this open itself removes was.
                    let path = crate::win_path_normalize::nt_device_to_drive(&path);
                    if deletes_on_close {
                        crate::credential_opens::record_open(pid, None, opener, &path);
                    } else {
                        crate::credential_opens::record_asked_open(pid, None, opener, &path);
                    }
                }
                if deletes_on_close {
                    record_file_actor(FileActorTable::Namespace, path.clone(), pid, at);
                }
                // A creating or truncating open (`read_operation`), or one
                // that creates the file only when there is none.
                if reading.table_write {
                    record_file_actor(FileActorTable::Write, path, pid, at);
                } else if open_create_options(data, ptr_size)
                    .is_some_and(create_disposition_opens_or_creates)
                {
                    record_file_actor(FileActorTable::Creation, path, pid, at);
                }
            }
            FileIoAction::Write { file_object, .. } => {
                // A write through an object whose file the table cannot
                // name (an undecided rename of it) is no one's write.
                let name = file_object_name(file_object, file_key, at_us);
                note(&name);
                if let ObjectName::Known(path) = name {
                    store_record(store_ops::WRITE, &path, pid, at);
                    if reading.table_write {
                        record_file_actor(FileActorTable::Write, path, pid, at);
                    }
                }
            }
            FileIoAction::Release { file_object } => {
                // The object's path ends at the close of its last handle
                // (FileIo/Cleanup); the access record keeps the object until
                // FileIo/Close, by the file's key.
                let remover = (opcode == crate::etw_fileio_payload::FILEIO_CLEANUP)
                    .then(|| delete_on_close_owner(file_object, at_us))
                    .flatten();
                let name = release_file_object(file_object, file_key, at_us);
                note(&name);
                // An open with `FILE_DELETE_ON_CLOSE` deletes its file at
                // the close of its last handle, which can come long after
                // the open recorded its opener (past the table's TTL): the
                // opener is recorded again at the close, as the session knew
                // it at the open, and only while the pid is still its own
                // (once it exited, another process can hold the pid).
                if let (Some(remover), ObjectName::Known(path)) = (remover, name) {
                    note_removed(&path);
                    if remover.holds_pid(process_started_at(remover.pid)) {
                        record_file_actor_as(FileActorTable::Delete, path, &remover, at);
                    }
                }
                free_file_object(opcode, file_object, at_us);
            }
            FileIoAction::Access { file_object } => {
                note(&file_object_name(file_object, file_key, at_us));
            }
            FileIoAction::Delete { file_object } => {
                let name = file_object_name(file_object, file_key, at_us);
                note(&name);
                if let ObjectName::Known(path) = name {
                    store_record(store_ops::REMOVE, &path, pid, at);
                    store_tree_changed(&path, at);
                    record_file_actor(FileActorTable::Delete, path, pid, at);
                }
            }
            FileIoAction::Rename { file_object } => {
                let name = file_object_name(file_object, file_key, at_us);
                note(&name);
                if let ObjectName::Known(path) = name {
                    store_record(store_ops::RENAME_FROM, &path, pid, at);
                    store_tree_changed(&path, at);
                    record_file_actor(FileActorTable::Namespace, path, pid, at);
                }
            }
            FileIoAction::DeletePath { path, .. } => {
                store_record(store_ops::REMOVE, &path, pid, at);
                store_tree_changed(&path, at);
                record_file_actor(FileActorTable::Delete, path, pid, at);
            }
            FileIoAction::RenamePath {
                file_object,
                new_path,
            } => {
                // The session reads the request, not its outcome: the file
                // system can refuse it. A rename of a file the table names is
                // kept undecided (`FileObjectPaths::renamed`): every object of
                // the file opened before it, the renaming one included,
                // names the new name once the rename is shown done
                // (`witness`), and no file until then, nor ever once it is
                // given up; the access record is unsure of both names
                // meanwhile (`FileAccesses::rename_asked`). The renamer's own
                // write of the old name comes along to the new one, at its
                // own kernel time (`carry_write_actor`), and goes back unless
                // the rename is shown done (`resolve_renames`). The request
                // itself is an operation on the file under its old name.
                let attributable = crate::fim_attribution::is_attributable(&new_path);
                let mut request = if attributable {
                    ObjectName::Known(new_path.clone())
                } else {
                    ObjectName::Unknown
                };
                if let Some(file_object) = file_object {
                    let old = file_object_name(file_object, file_key, at_us);
                    let mut kept = false;
                    if let (Some(key), ObjectName::Known(old_path)) = (file_key, &old) {
                        let carried = attributable
                            .then(|| carry_write_actor(old_path, &new_path, at, pid))
                            .flatten();
                        let now = Instant::now();
                        let given_up = THREAD_FILE_OBJECTS.with(|objects| {
                            objects.borrow_mut().renamed(
                                key,
                                old_path,
                                new_path.clone(),
                                attributable,
                                at_us,
                                file_object,
                                pid,
                                carried,
                                now,
                            )
                        });
                        if let Some(given_up) = given_up {
                            kept = true;
                            THREAD_FILE_ACCESS_TABLE.with(|t| {
                                if let Some(table) = t.borrow().as_ref() {
                                    THREAD_FILE_ACCESSES.with(|accesses| {
                                        accesses.borrow_mut().rename_asked(
                                            key,
                                            normalize_win_path(old_path),
                                            attributable.then(|| normalize_win_path(&new_path)),
                                            at_us,
                                            now,
                                            table,
                                        )
                                    });
                                }
                            });
                            resolve_renames(given_up);
                        }
                    }
                    if let ObjectName::Known(old_path) = &old {
                        store_record(store_ops::RENAME_FROM, old_path, pid, at);
                        store_tree_changed(old_path, at);
                        record_file_actor(FileActorTable::Namespace, old_path.clone(), pid, at);
                    }
                    // A rename the table cannot keep (an object whose file
                    // it cannot name, no key, or the same file name): the
                    // object names no file from the request on, unless
                    // both names are the same file name, and neither does
                    // any other object of the file named before it when the
                    // request carried the file's key; the access record
                    // gives the key up (`FileObjectPaths::renamed_unkept`,
                    // `FileAccesses::rename_unkept`).
                    request = if kept {
                        old
                    } else {
                        let request = THREAD_FILE_OBJECTS.with(|objects| {
                            objects.borrow_mut().renamed_unkept(
                                file_object,
                                old,
                                new_path.clone(),
                                attributable,
                                file_key,
                                at_us,
                                Instant::now(),
                            )
                        });
                        if let (Some(key), ObjectName::Uncertain(names)) = (file_key, &request) {
                            THREAD_FILE_ACCESS_TABLE.with(|t| {
                                if let Some(table) = t.borrow().as_ref() {
                                    THREAD_FILE_ACCESSES.with(|accesses| {
                                        accesses.borrow_mut().rename_unkept(
                                            key,
                                            names.clone(),
                                            at_us,
                                            table,
                                        )
                                    });
                                }
                            });
                        }
                        request
                    };
                }
                note(&request);
                store_record(store_ops::RENAME_TO, &new_path, pid, at);
                store_tree_moved_in(&new_path, at);
                record_file_actor(FileActorTable::Namespace, new_path, pid, at);
            }
            FileIoAction::SetInfo {
                file_object,
                info_class,
            } => {
                // For the store-writer record and the access record only: the
                // attribution tables do not read this event.
                let ops = store_ops_for_set_info(info_class);
                let name = file_object_name(file_object, file_key, at_us);
                note(&name);
                if let ObjectName::Known(path) = name {
                    store_record(ops, &path, pid, at);
                }
            }
        }
    }

    /// One FileIo event for the access record
    /// (`etw_fileio_payload::FileAccesses::observe`): `pid` operated through
    /// `object` on the file `file_key` names, at `at_us`; `name` is what the
    /// file-object table says the operation's object names
    /// (`FileObjectPaths::name_at`). `pid` is `None` for the monitor's own
    /// events, which only name files. Only attributable paths are named: the
    /// file-object table keeps no other (`remember_file_object`), and a
    /// rename's new name is checked by the caller, so the path is not
    /// checked again for every operation. An operation through an object
    /// opened on a path that is not recorded goes by its key only to a file
    /// the key is shown to still belong to
    /// (`FileAccesses::observe_elsewhere`). An operation whose file the
    /// table cannot tell (`ObjectName::Uncertain`) is not taken: the files it
    /// could have been read as unsure around it (`FileAccesses::uncertain`).
    /// One whose object the table does not name goes by its key, and is not
    /// taken either while its file cannot be told.
    fn note_access(
        pid: Option<u32>,
        object: Option<(u64, crate::etw_fileio_payload::ObjectUse)>,
        file_key: Option<u64>,
        name: &ObjectName,
        at_us: u64,
    ) {
        let named = name.known().map(normalize_win_path);
        if file_key.is_none() && named.is_none() && !matches!(name, ObjectName::Uncertain(_)) {
            return;
        }
        THREAD_FILE_ACCESS_TABLE.with(|t| {
            let t = t.borrow();
            let Some(table) = t.as_ref() else {
                return;
            };
            THREAD_FILE_ACCESSES.with(|accesses| {
                let mut accesses = accesses.borrow_mut();
                match (name, pid, object) {
                    (ObjectName::Elsewhere, Some(pid), Some(object)) => accesses.observe_elsewhere(
                        pid,
                        object,
                        file_key,
                        at_us,
                        Instant::now(),
                        table,
                    ),
                    (ObjectName::Elsewhere, _, _) => {}
                    (ObjectName::Uncertain(names), _, _) => accesses.uncertain(
                        pid,
                        object,
                        file_key,
                        names,
                        at_us,
                        Instant::now(),
                        table,
                    ),
                    _ => {
                        accesses.observe(pid, object, file_key, named, at_us, Instant::now(), table)
                    }
                }
            });
        });
    }

    /// A rename asked at `at` by `renamer` moves the content written under
    /// `old_path` to `new_path`: the renamer's write of the old name nearest
    /// before the request becomes a write of the new name, with the kernel
    /// time of the write (`etw_fileio_payload::carry_write_record`). A file
    /// saved by renaming a temp file over it is written under the temp name
    /// only, and its own name had no writer. The carried write is older than
    /// any later write to the new name, so a lookup for a later event takes
    /// that write once it is delivered (and the file monitor reads the table
    /// again for an answer it got from an older write). Another process's
    /// write is not carried: the request can be refused. The kernel time
    /// (Unix milliseconds) of the write carried, if one was.
    fn carry_write_actor(
        old_path: &str,
        new_path: &str,
        at: Option<i64>,
        renamer: u32,
    ) -> Option<u64> {
        let at_ms = at
            .and_then(super::filetime_to_unix_ms)
            .unwrap_or_else(crate::store_writers::now_ms);
        THREAD_FILE_TABLE.with(|ft| {
            ft.borrow().as_ref().and_then(|table| {
                crate::etw_fileio_payload::carry_write_record(
                    table,
                    &normalize_win_path(old_path),
                    &normalize_win_path(new_path),
                    at_ms,
                    record_is_fresh,
                    |attr| attr.pid == renamer,
                )
            })
        })
    }

    /// The same as `record_file_actor`, for a process the caller already
    /// identified (`process_identity`): its image is not looked up again by
    /// pid.
    fn record_file_actor_as(
        table: FileActorTable,
        path: String,
        actor: &DeleteOnCloseOpener,
        at: Option<i64>,
    ) {
        if !crate::fim_attribution::is_attributable(&path) {
            return;
        }
        let deletes = matches!(table, FileActorTable::Delete);
        let push = |file_table: &ActorTable, counter: &AtomicU64| {
            FlodbaddL7Etw::push_file_attribution(
                file_table,
                counter,
                path.clone(),
                actor.pid,
                actor.process_name.clone(),
                actor.process_path.clone(),
                at,
                // The close can come after the process ended: it is the one
                // that opened the file.
                actor.started_at,
                deletes,
            );
        };
        match table {
            FileActorTable::Write => THREAD_FILE_TABLE.with(|ft| {
                THREAD_FILE_COUNTER.with(|fc| {
                    if let (Some(file_table), Some(file_counter)) =
                        (ft.borrow().as_ref(), fc.borrow().as_ref())
                    {
                        push(file_table, file_counter);
                    }
                })
            }),
            FileActorTable::Namespace | FileActorTable::Delete => {
                THREAD_NAMESPACE_TABLE.with(|nt| {
                    if let Some(namespace_table) = nt.borrow().as_ref() {
                        push(namespace_table, &NAMESPACE_INSERTS);
                    }
                })
            }
            FileActorTable::Creation => THREAD_CREATION_TABLE.with(|ct| {
                if let Some(creation_table) = ct.borrow().as_ref() {
                    push(creation_table, &CREATION_INSERTS);
                }
            }),
        }
    }

    fn record_file_actor(table: FileActorTable, path: String, pid: u32, at: Option<i64>) {
        // Same confinement as the macOS Endpoint Security path: the FileIo
        // session sees every file event on the machine, and the only readers
        // of these tables are `fim`'s kernel-table lookups, which are only
        // ever asked about paths under a FIM watch root.
        if !crate::fim_attribution::is_attributable(&path) {
            return;
        }

        THREAD_PROCESS_TABLE.with(|pt| {
            let pt = pt.borrow();
            let Some(proc_table) = pt.as_ref() else {
                return;
            };
            match table {
                FileActorTable::Write => THREAD_FILE_TABLE.with(|ft| {
                    THREAD_FILE_COUNTER.with(|fc| {
                        if let (Some(file_table), Some(file_counter)) =
                            (ft.borrow().as_ref(), fc.borrow().as_ref())
                        {
                            FlodbaddL7Etw::record_file_attribution(
                                file_table,
                                file_counter,
                                proc_table,
                                path,
                                pid,
                                at,
                                false,
                            );
                        }
                    })
                }),
                FileActorTable::Namespace | FileActorTable::Delete => {
                    THREAD_NAMESPACE_TABLE.with(|nt| {
                        if let Some(namespace_table) = nt.borrow().as_ref() {
                            FlodbaddL7Etw::record_file_attribution(
                                namespace_table,
                                &NAMESPACE_INSERTS,
                                proc_table,
                                path,
                                pid,
                                at,
                                matches!(table, FileActorTable::Delete),
                            );
                        }
                    })
                }
                FileActorTable::Creation => THREAD_CREATION_TABLE.with(|ct| {
                    if let Some(creation_table) = ct.borrow().as_ref() {
                        FlodbaddL7Etw::record_file_attribution(
                            creation_table,
                            &CREATION_INSERTS,
                            proc_table,
                            path,
                            pid,
                            at,
                            false,
                        );
                    }
                }),
            }
        });
    }

    fn extract_image_path(data: &[u8]) -> String {
        // The process image filename in kernel trace events is typically
        // a null-terminated ANSI string after the SID.
        // Try to find a printable ASCII sequence ending in null.
        if let Some(null_pos) = data.iter().position(|&b| b == 0) {
            if null_pos > 0 {
                let slice = &data[..null_pos];
                if slice.iter().all(|&b| b >= 0x20 && b < 0x7F) {
                    return String::from_utf8_lossy(slice).to_string();
                }
            }
        }
        // Fallback: try interpreting the whole buffer
        let s: String = data
            .iter()
            .take_while(|&&b| b >= 0x20 && b < 0x7F)
            .map(|&b| b as char)
            .collect();
        s
    }

    /// Best-effort CommandLine extraction from a `Process/Start`
    /// payload (process-event stream, monitoring role). The V3+ classic
    /// layout places a UTF-16LE null-terminated CommandLine after the
    /// ANSI ImageFileName; older layouts do not carry one, and the SID
    /// padding makes the wide string's alignment unreliable -- so both
    /// byte offsets are tried and the result is discarded unless it
    /// decodes as plausible text. `None` = unmeasured, never fabricated.
    fn extract_command_line(data: &[u8]) -> Option<String> {
        let null_pos = data.iter().position(|&b| b == 0)?;
        let mut rest = &data[null_pos + 1..];
        while rest.first() == Some(&0) {
            rest = &rest[1..];
        }
        if rest.len() < 4 {
            return None;
        }
        for offset in 0..=1usize {
            if rest.len() <= offset {
                break;
            }
            if let Some(cmd) = decode_wide_cstring(&rest[offset..]) {
                return Some(cmd);
            }
        }
        None
    }

    fn decode_wide_cstring(bytes: &[u8]) -> Option<String> {
        let mut wide: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.chunks_exact(2) {
            let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
            if ch == 0 {
                break;
            }
            wide.push(ch);
        }
        if wide.len() < 2 {
            return None;
        }
        let text = String::from_utf16_lossy(&wide);
        let total = text.chars().count();
        let printable = text
            .chars()
            .filter(|c| !c.is_control() && *c != '\u{FFFD}')
            .count();
        // >= 90% printable and no replacement chars in the first token:
        // the plausibility bar that separates a real command line from
        // mis-aligned binary tail bytes.
        if total == 0 || printable * 10 < total * 9 {
            return None;
        }
        let trimmed = text.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    }

    unsafe impl Send for FlodbaddL7Etw {}
    unsafe impl Sync for FlodbaddL7Etw {}

    static INSTANCE: OnceCell<FlodbaddL7Etw> = OnceCell::new();

    pub fn global() -> &'static FlodbaddL7Etw {
        INSTANCE.get_or_init(FlodbaddL7Etw::init)
    }

    pub fn get_init_status() -> &'static str {
        global().init_status()
    }

    /// Set by `shutdown`: no session starts after it, and a session that was
    /// starting while it ran stops itself (`SessionControl::started`).
    static SHUTDOWN: AtomicBool = AtomicBool::new(false);
    static KERNEL_SESSION: SessionControl = SessionControl::new();
    static AUDIT_SESSION: SessionControl = SessionControl::new();
    static KERNEL_STATE: super::SessionStateCell = super::SessionStateCell::new();
    static AUDIT_STATE: super::SessionStateCell = super::SessionStateCell::new();

    /// The states of the sessions, without asking for them: `None` before
    /// something did (the capture or the file monitor).
    pub fn session_states() -> Option<super::EtwSessionStates> {
        INSTANCE.get().map(|_| super::EtwSessionStates {
            kernel: KERNEL_STATE.state(),
            process_opens: AUDIT_STATE.state(),
        })
    }

    /// A session of the same name was open when this process opened its own
    /// in its place: another program's, or the one of an EDAMAME process that
    /// ended without closing it.
    fn note_session_replaced(session: &str, replaced: bool) {
        if replaced {
            info!("ETW: a {session} session was already open; this process opens its own instead");
        }
    }

    /// An open session's events stopped coming: whether this process ended it
    /// is kept for [`session_states`], whose reader says what it means.
    fn note_session_ended(session: &str, state: &super::SessionStateCell) {
        if state.ended(SHUTDOWN.load(Ordering::SeqCst)) {
            info!(
                "ETW {session} session ended, and not by this process: what it delivered is not \
                 measured until this process restarts"
            );
        } else {
            info!("ETW {session} session ended");
        }
    }

    /// One trace session this process started. ETW sessions are kernel
    /// objects that outlive the process that started them: a real-time
    /// session nobody stops keeps producing events for no consumer until the
    /// machine reboots, and the NT Kernel Logger stays taken.
    struct SessionControl {
        /// `CONTROLTRACE_HANDLE` returned by our `StartTraceW`.
        handle: AtomicU64,
        /// From our `StartTraceW` until our `ProcessTrace` returns. Cleared
        /// as soon as the session ends, whoever ended it, so `shutdown`
        /// never stops a session that a later EDAMAME process has started
        /// under the same name.
        live: AtomicBool,
    }

    impl SessionControl {
        const fn new() -> Self {
            Self {
                handle: AtomicU64::new(0),
                live: AtomicBool::new(false),
            }
        }

        /// Record a session this process just started. `false` when
        /// `shutdown` already ran: the caller stops the session at once.
        /// `live` is published before `SHUTDOWN` is read, and `shutdown`
        /// sets `SHUTDOWN` before reading `live`, so one of the two always
        /// sees the other and the session cannot outlive a shutdown.
        fn started(&self, handle: CONTROLTRACE_HANDLE) -> bool {
            self.handle.store(handle.Value, Ordering::SeqCst);
            self.live.store(true, Ordering::SeqCst);
            !SHUTDOWN.load(Ordering::SeqCst)
        }

        /// The session is no longer ours to stop from `shutdown`. `false`
        /// when `shutdown` had taken it already, and so closed it.
        fn ended(&self) -> bool {
            self.live.swap(false, Ordering::SeqCst)
        }

        /// Stop the session if this process still runs it. Returns whether a
        /// stop was issued.
        fn stop_if_live(&self, kernel_logger: bool) -> bool {
            if !self.live.swap(false, Ordering::SeqCst) {
                return false;
            }
            let handle = CONTROLTRACE_HANDLE {
                Value: self.handle.load(Ordering::SeqCst),
            };
            // Stop by handle, not by name: the name is shared with every
            // other EDAMAME process on the host. The properties buffer only
            // receives the final session statistics.
            let buf_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 1024;
            let mut buf = vec![0u8; buf_size];
            // SAFETY: `buf` is sized and zeroed for an EVENT_TRACE_PROPERTIES
            // plus the logger-name area ControlTraceW may write back.
            let status = unsafe {
                let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
                props.Wnode.BufferSize = buf_size as u32;
                if kernel_logger {
                    props.Wnode.Guid = SYSTEM_TRACE_CONTROL_GUID;
                }
                props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
                ControlTraceW(handle, PCWSTR::null(), props, EVENT_TRACE_CONTROL_STOP)
            };
            if status.is_err() {
                debug!(
                    "ETW: stopping session {:#x} returned {:?}",
                    handle.Value, status
                );
            }
            true
        }
    }

    /// Stop the kernel trace session and the audit-API-calls session this
    /// process started, so they do not outlive it. Idempotent and final:
    /// nothing restarts them in this process, and `is_available` reads
    /// `false` afterwards. Does not initialize ETW when it never ran.
    pub fn shutdown() {
        if SHUTDOWN.swap(true, Ordering::SeqCst) {
            return;
        }
        let kernel = KERNEL_SESSION.stop_if_live(true);
        let audit = AUDIT_SESSION.stop_if_live(false);
        if let Some(instance) = INSTANCE.get() {
            instance.available.store(false, Ordering::Release);
        }
        if kernel || audit {
            info!(
                "ETW sessions stopped on shutdown (kernel trace: {}, audit-api-calls: {})",
                kernel, audit
            );
        }
    }

    extern "C" {
        fn atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
    }

    extern "C" fn shutdown_at_exit() {
        shutdown();
    }
}

#[cfg(not(all(target_os = "windows", feature = "etw")))]
mod win {
    #![allow(dead_code)]
    use super::*;

    #[derive(Clone, Debug)]
    pub struct EtwProcessInfo;

    pub struct FlodbaddL7Etw;

    impl FlodbaddL7Etw {
        pub fn get_l7_for_session(&self, _session: &Session) -> Option<SessionL7> {
            None
        }

        pub fn enrich_session_l7(&self, _pid: u32, _base_l7: &mut SessionL7) {}

        pub fn is_available(&self) -> bool {
            false
        }

        pub fn init_status(&self) -> &str {
            "Not available: ETW requires Windows with 'etw' feature"
        }

        pub fn process_count(&self) -> usize {
            0
        }

        pub fn connection_count(&self) -> usize {
            0
        }

        pub fn get_file_attribution(&self, _path: &str) -> Option<(u32, String, String)> {
            None
        }

        pub fn get_file_namespace_attribution(&self, _path: &str) -> Option<(u32, String, String)> {
            None
        }

        pub fn file_writer_at(&self, _path: &str, _event_ms: u64) -> Option<EtwActor> {
            None
        }

        pub fn file_creator_at(&self, _path: &str, _event_ms: u64) -> Option<EtwActor> {
            None
        }

        pub fn file_namespace_actor_at(&self, _path: &str, _event_ms: u64) -> Option<EtwActor> {
            None
        }

        pub fn file_deletion_at(&self, _path: &str, _event_ms: u64) -> Option<EtwActor> {
            None
        }

        pub fn holder_is_a_guess(
            &self,
            _path: &str,
            _pid: u32,
            _event_ms: u64,
            _held_ms: u64,
        ) -> Option<bool> {
            None
        }

        pub fn file_closer_before(
            &self,
            _path: &str,
            _at_ms: u64,
            _after_ms: Option<u64>,
        ) -> Option<FileCloser> {
            None
        }

        pub fn file_access_forgot(&self, _path: &str, _at_ms: u64) -> bool {
            false
        }

        pub fn file_attribution_count(&self) -> usize {
            0
        }

        pub fn file_access_stats(&self) -> crate::etw_fileio_payload::FileAccessStats {
            crate::etw_fileio_payload::FileAccessStats::default()
        }

        pub fn file_access_evictions(&self) -> (u64, u64) {
            (0, 0)
        }

        pub fn file_event_stats(&self) -> u64 {
            0
        }
    }

    pub fn global() -> &'static FlodbaddL7Etw {
        static INSTANCE: FlodbaddL7Etw = FlodbaddL7Etw;
        &INSTANCE
    }

    pub fn get_init_status() -> &'static str {
        global().init_status()
    }

    pub fn lost_event_reports() -> u64 {
        0
    }

    pub fn session_states() -> Option<super::EtwSessionStates> {
        None
    }

    pub fn image_of_process(_pid: u32, _started_ms: u64) -> Option<String> {
        None
    }

    pub fn may_have_lost_events_at(_at_ms: u64) -> bool {
        false
    }

    pub fn generic_opens_not_graded() -> u64 {
        0
    }

    pub fn clock_conversion_anomalies() -> u64 {
        0
    }

    pub fn kernel_session_clock() -> Option<u32> {
        None
    }

    pub fn shutdown() {}
}

pub use win::EtwProcessInfo;

/// Stop the ETW trace sessions this process started (Windows with the `etw`
/// feature; a no-op elsewhere). ETW sessions are kernel objects that outlive
/// their process, so a host that ends with `std::process::exit` -- which
/// bypasses the CRT exit hook registered when the sessions start -- calls
/// this on its shutdown path. Idempotent and final for the process.
pub fn shutdown() {
    win::shutdown();
}

/// The states of this process's trace sessions, read from two atomics: cheap
/// enough for any cadence, and never what opens them (unlike
/// [`is_available`]). `None` where no session exists: another platform, a
/// build without `etw`, or before anything asked for them (the capture or the
/// file monitor opens them).
pub fn session_states() -> Option<EtwSessionStates> {
    if let Some(states) = TEST_SESSION_STATES.with(std::cell::Cell::get) {
        return Some(states);
    }
    win::session_states()
}

// A test's own session states, read before the sessions'
// (`session_states_for_tests`), as `crate::l7_es::client_states_for_tests`:
// per thread, compiled in every build and on every platform.
thread_local! {
    static TEST_SESSION_STATES: std::cell::Cell<Option<EtwSessionStates>> =
        const { std::cell::Cell::new(None) };
}

/// Test hook: until the guard drops, [`session_states`] on this thread reads
/// `states`, on every platform, instead of the sessions' own.
pub fn session_states_for_tests(states: EtwSessionStates) -> SessionStatesGuard {
    TEST_SESSION_STATES.with(|cell| cell.set(Some(states)));
    SessionStatesGuard(std::marker::PhantomData)
}

/// Ends this thread's session states (`session_states_for_tests`). Not
/// `Send`: dropped on another thread, it would clear that thread's states and
/// leave the setter's.
pub struct SessionStatesGuard(std::marker::PhantomData<*const ()>);

impl Drop for SessionStatesGuard {
    fn drop(&mut self) {
        TEST_SESSION_STATES.with(|cell| cell.set(None));
    }
}

pub fn get_l7_for_session(session: &Session) -> Option<SessionL7> {
    win::global().get_l7_for_session(session)
}

pub fn enrich_session_l7(pid: u32, base_l7: &mut SessionL7) {
    win::global().enrich_session_l7(pid, base_l7);
}

pub fn is_available() -> bool {
    #[cfg(all(target_os = "windows", feature = "etw"))]
    {
        win::global().is_available()
    }

    #[cfg(not(all(target_os = "windows", feature = "etw")))]
    {
        false
    }
}

pub fn init_and_log_status() {
    let available = is_available();
    if available {
        info!("ETW L7 process tracking is ENABLED - connection-to-PID mapping via kernel trace");
    } else {
        #[cfg(all(target_os = "windows", feature = "etw"))]
        {
            tracing::warn!(
                "ETW L7 process tracking is DISABLED - falling back to netstat-based resolution"
            );
        }
        #[cfg(not(all(target_os = "windows", feature = "etw")))]
        {
            info!(
                "ETW L7 process tracking not available on this platform (non-Windows or feature disabled)"
            );
        }
    }
}

pub fn etw_support() -> String {
    #[cfg(not(target_os = "windows"))]
    {
        return "Not supported: ETW requires Windows".to_string();
    }

    #[cfg(all(target_os = "windows", not(feature = "etw")))]
    {
        return "Not enabled: compiled without 'etw' feature flag".to_string();
    }

    #[cfg(all(target_os = "windows", feature = "etw"))]
    {
        win::get_init_status().to_string()
    }
}

pub fn process_count() -> usize {
    win::global().process_count()
}

pub fn connection_count() -> usize {
    win::global().connection_count()
}

/// Who last created, truncated or wrote `path`, seen by the FileIo session
/// within the table's TTL: `(pid, process_name, process_path)`.
pub fn get_file_attribution(path: &str) -> Option<(u32, String, String)> {
    win::global().get_file_attribution(path)
}

/// Who last deleted or renamed `path` -- for a rename, the old name and the
/// new one both answer -- seen by the FileIo session within the table's TTL:
/// `(pid, process_name, process_path)`. Never the path's writer: a delete
/// looked up in the write table would name whoever wrote the file, a
/// different process whenever one tool lays a tree down and another removes
/// it (`git worktree add` / `git worktree remove`).
pub fn get_file_namespace_attribution(path: &str) -> Option<(u32, String, String)> {
    win::global().get_file_namespace_attribution(path)
}

/// How long the FileIo session's attribution tables keep an operation, in
/// seconds (enforced on prune and again on read).
pub const ETW_FILE_TABLE_TTL_SECS: u64 = 30;

/// A process the FileIo session saw operate on a path, with the kernel time
/// of the operation (Unix milliseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwActor {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub at_ms: u64,
}

/// The write to `path` nearest before an event on it handled at `event_ms`
/// (Unix milliseconds), within the table's TTL. A write the kernel saw after
/// the event is never the answer (`etw_fileio_payload::record_explains_event`).
pub fn file_writer_at(path: &str, event_ms: u64) -> Option<EtwActor> {
    win::global().file_writer_at(path, event_ms)
}

/// Who is behind the creation of the file at `path`, notified at `event_ms`
/// (Unix milliseconds): its writer as [`file_writer_at`] gives it, or the
/// process whose open created it, when no write follows that open within the
/// clock slack. A program that asks for the file "or a new one" and writes
/// later, or never, has no write to be known by
/// (`etw_fileio_payload::creation_behind`).
pub fn file_creator_at(path: &str, event_ms: u64) -> Option<EtwActor> {
    win::global().file_creator_at(path, event_ms)
}

/// The delete or rename of `path` nearest before an event on it handled at
/// `event_ms`, within the table's TTL.
pub fn file_namespace_actor_at(path: &str, event_ms: u64) -> Option<EtwActor> {
    win::global().file_namespace_actor_at(path, event_ms)
}

/// The delete or rename of `path` nearest before an event on it handled at
/// `event_ms`, within the table's TTL, when it deleted the file: a delete
/// through an object or by name, or the close of an object opened to delete
/// its file. A rename (either name, refused ones included: the session
/// reads the request) and an open to delete on close are not deletes, and
/// answer `None`.
pub fn file_deletion_at(path: &str, event_ms: u64) -> Option<EtwActor> {
    win::global().file_deletion_at(path, event_ms)
}

/// Whether `pid`, listed among the holders of the file at `path` at
/// `held_ms`, is only a guess at the writer behind an event of the file
/// received at `event_ms` (Unix milliseconds): every operation the session
/// saw it make went through a file object another process used first, after
/// that object's last handle was closed
/// (`etw_fileio_payload::HolderStanding::AnothersObject`); or it opened what
/// it holds the file through after the event, and did not use the file in
/// the second before (`HolderStanding::OpenedAfter`); or the access record
/// dropped what it held about the file around that moment
/// (`HolderStanding::Forgotten`). `Some(false)` when the session saw it use
/// an object of its own in time, when it saw no operation of `pid` on the
/// file (a handle older than the session), and when the write table names
/// it; `None` while no session runs.
pub fn holder_is_a_guess(path: &str, pid: u32, event_ms: u64, held_ms: u64) -> Option<bool> {
    win::global().holder_is_a_guess(path, pid, event_ms, held_ms)
}

/// The process whose close of its last handle to a file came nearest
/// before an event, and whether the session vouches for it as the process
/// whose close raised the event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCloser {
    /// The process, the image the session knew it by and the kernel time of
    /// the close.
    pub actor: EtwActor,
    pub measured: bool,
}

/// The process that closed its last handle to the file at `path` nearest
/// before an event handled at `at_ms` (Unix milliseconds), within the
/// delivery window, with the kernel time of that close and the image the
/// session knew it by: an in-place write is notified when the handle that
/// made it closes. Measured when its close came after the record of
/// `after_ms` that answered the event, no other process closed the file
/// since, and nobody operated on it through a handle after it
/// (`etw_fileio_payload::PathAccesses::closer`); a guess otherwise. `None`
/// when the session saw none, cannot name the process, or does not run.
pub fn file_closer_before(path: &str, at_ms: u64, after_ms: Option<u64>) -> Option<FileCloser> {
    win::global().file_closer_before(path, at_ms, after_ms)
}

/// Whether the access record may lack what the session saw of the file at
/// `path` around an event handled at `at_ms` (Unix milliseconds): its bound
/// dropped the file's objects, or it is unsure about the file then (a
/// rename undecided or given up, operations whose file could not be told or
/// that its queue dropped). Nothing the session saw then vouches for any
/// process, nor for the absence of one (`etw_fileio_payload::forgot_at`).
/// `false` without a session.
pub fn file_access_forgot(path: &str, at_ms: u64) -> bool {
    win::global().file_access_forgot(path, at_ms)
}

/// Up to which kernel time (Unix milliseconds) the kernel session has
/// delivered every event (`etw_fileio_payload::DeliveryMark`). `None`
/// before its first event and without a session.
pub fn delivered_through_ms() -> Option<u64> {
    #[cfg(all(target_os = "windows", feature = "etw"))]
    {
        win::delivered_through_ms()
    }
    #[cfg(not(all(target_os = "windows", feature = "etw")))]
    {
        None
    }
}

pub fn file_attribution_count() -> usize {
    win::global().file_attribution_count()
}

/// The FileIo access record's size and what its bound dropped
/// (`etw_fileio_payload::FileAccessTable::stats`); zeros without a session.
pub fn file_access_stats() -> crate::etw_fileio_payload::FileAccessStats {
    win::global().file_access_stats()
}

/// The files whose objects the access record's bound dropped since the
/// session started: (sensitive, the others). Cheap; zeros without a session.
pub fn file_access_evictions() -> (u64, u64) {
    win::global().file_access_evictions()
}

/// Lost-event reports the kernel session delivered since the process
/// started. 0 without a session.
pub fn lost_event_reports() -> u64 {
    win::lost_event_reports()
}

/// The image path of the process that started at `started_ms` (Unix
/// milliseconds) under `pid`, as the kernel session's process and image
/// events give it by now. `None` without a session, or for a process whose
/// image was not read.
pub fn image_of_process(pid: u32, started_ms: u64) -> Option<String> {
    win::image_of_process(pid, started_ms)
}

/// Whether the kernel session may have lost operations around `at_ms`: it
/// reported a loss from a second before it on. What the tables do not hold
/// then was not measured. False without a session.
pub fn may_have_lost_events_at(at_ms: u64) -> bool {
    win::may_have_lost_events_at(at_ms)
}

/// Process opens the task-access stream left out since the process started
/// because they ask in generic rights only (`GENERIC_ALL`, `GENERIC_READ`,
/// `GENERIC_WRITE`, `MAXIMUM_ALLOWED`): not graded, so not measured. 0
/// without a session.
pub fn generic_opens_not_graded() -> u64 {
    win::generic_opens_not_graded()
}

/// Events whose counter reading converted implausibly far from the present
/// clock since the process started ([`implausible_counter_elapsed_ms`]): the
/// counter the session stamps with and the one read at delivery do not share
/// one timeline, and the event times may not match the file monitor's. The
/// first is logged. 0 without a session.
pub fn clock_conversion_anomalies() -> u64 {
    win::clock_conversion_anomalies()
}

/// The clock the kernel session reported when it was opened (1: the
/// performance counter, the one it asks for). `None` without a session.
pub fn kernel_session_clock() -> Option<u32> {
    win::kernel_session_clock()
}

pub fn file_event_stats() -> u64 {
    win::global().file_event_stats()
}

#[cfg(test)]
mod session_state_tests {
    use super::*;

    #[test]
    fn a_session_this_process_did_not_end_is_told_from_one_it_shut_down() {
        let session = SessionStateCell::new();
        assert_eq!(session.state(), EtwSessionState::NotOpen);
        session.opened();
        assert_eq!(session.state(), EtwSessionState::Running);
        assert!(session.ended(false), "nothing here ended it");
        assert_eq!(session.state(), EtwSessionState::EndedElsewhere);

        let shut_down = SessionStateCell::new();
        shut_down.opened();
        assert!(!shut_down.ended(true));
        assert_eq!(shut_down.state(), EtwSessionState::EndedHere);
    }

    #[test]
    fn a_session_that_ended_is_not_stopped_again() {
        // `shutdown` closed it, whatever the reading returned.
        for status in [TRACE_ENDED, TRACE_SESSION_NOT_FOUND, 1223, 5] {
            assert!(!session_left_to_close(status, true), "{status}");
        }
        // It ended without this process, or is no longer there.
        assert!(!session_left_to_close(TRACE_ENDED, false));
        assert!(!session_left_to_close(TRACE_SESSION_NOT_FOUND, false));
        // Reading it failed (ERROR_CANCELLED, ERROR_ACCESS_DENIED,
        // ERROR_NOACCESS): it may still be open, and nobody else closes it.
        for status in [1223, 5, 998] {
            assert!(session_left_to_close(status, false), "{status}");
        }
    }

    #[test]
    fn a_session_opened_again_reads_running() {
        let session = SessionStateCell::new();
        session.opened();
        session.ended(false);
        session.opened();
        assert_eq!(session.state(), EtwSessionState::Running);
    }

    #[test]
    fn every_state_reads_back_by_name_and_a_later_one_as_unknown() {
        for (state, name) in ETW_SESSION_STATE_NAMES {
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                serde_json::json!(name)
            );
            assert_eq!(
                serde_json::from_value::<EtwSessionState>(serde_json::json!(name)).unwrap(),
                *state
            );
        }
        let later =
            serde_json::json!({"kernel": "paused_by_a_later_rule", "process_opens": "running"});
        assert_eq!(
            serde_json::from_value::<EtwSessionStates>(later).unwrap(),
            EtwSessionStates {
                kernel: EtwSessionState::Unknown,
                process_opens: EtwSessionState::Running,
            }
        );
    }

    /// Reading the states opens no session: none was asked for by this test
    /// binary where the platform has none, and the test hook is per thread.
    /// The states of the hook are ones no session has: another test of this
    /// binary may have opened the real ones, in any state they can have.
    #[test]
    fn the_test_hook_answers_until_its_guard_drops() {
        let states = EtwSessionStates {
            kernel: EtwSessionState::Unknown,
            process_opens: EtwSessionState::Unknown,
        };
        let guard = session_states_for_tests(states);
        assert_eq!(session_states(), Some(states));
        drop(guard);
        assert_ne!(session_states(), Some(states));
        #[cfg(not(all(target_os = "windows", feature = "etw")))]
        assert_eq!(session_states(), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::Protocol;
    use std::net::IpAddr;
    use std::str::FromStr;

    const CREATE_THREAD: u32 = 0x0002;
    const VM_OPERATION: u32 = 0x0008;
    const VM_READ: u32 = 0x0010;
    const VM_WRITE: u32 = 0x0020;
    const DUP_HANDLE: u32 = 0x0040;
    const TERMINATE: u32 = 0x0001;
    const QUERY_INFORMATION: u32 = 0x0400;
    const QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const READ: Option<u32> = Some(1);
    const ATTACH: Option<u32> = Some(2);

    /// The PTRACE_MODE mapping is the measurement the memory-scrape check
    /// grades on. Runs on every host: the mapping is pure, and a regression
    /// here otherwise shows only on a Windows CI gate as a CRITICAL.
    #[test]
    fn all_access_is_one_blanket_ask_whatever_the_sdk_calls_it() {
        use super::task_access_mode_for_desired_access as grade;
        // Vista+ `PROCESS_ALL_ACCESS` (.NET Core, native code built with a
        // current SDK) and the legacy value .NET Framework still sends
        // (Chocolatey's `Process.Handle`). Both are READ, never ATTACH: the
        // legacy one graded ATTACH until 2026-09-29, so the detector's read
        // relief could never apply to choco.exe on the Windows CI gates.
        const ALL_ACCESS_VISTA: u32 = 0x001F_FFFF;
        const ALL_ACCESS_LEGACY: u32 = 0x001F_0FFF;
        assert_eq!(grade(ALL_ACCESS_VISTA), READ);
        assert_eq!(grade(ALL_ACCESS_LEGACY), READ);
        assert_eq!(grade(ALL_ACCESS_LEGACY | QUERY_LIMITED_INFORMATION), READ);
        // The generic and special spellings of the same ask are not
        // forwarded (conhost and Firefox's crashhelper send them; see the
        // grader's doc).
        const GENERIC_ALL: u32 = 0x1000_0000;
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        assert_eq!(grade(GENERIC_ALL), None);
        assert_eq!(grade(MAXIMUM_ALLOWED), None);
        assert_eq!(grade(MAXIMUM_ALLOWED | SYNCHRONIZE), None);
        // One right short of the blanket ask is a chosen set, and a chosen
        // set carrying VM_WRITE is an attach.
        assert_eq!(grade(ALL_ACCESS_LEGACY & !TERMINATE), ATTACH);
    }

    #[test]
    fn read_and_query_masks_grade_read_and_query_only_is_not_forwarded() {
        use super::task_access_mode_for_desired_access as grade;
        // VM_READ with or without query rights: the read-only task-port shape
        // (`Process.MainModule`, psapi `GetModuleFileNameEx`, psutil).
        assert_eq!(grade(VM_READ), READ);
        assert_eq!(grade(VM_READ | QUERY_INFORMATION), READ);
        assert_eq!(grade(VM_READ | QUERY_LIMITED_INFORMATION), READ);
        assert_eq!(grade(VM_READ | QUERY_INFORMATION | SYNCHRONIZE), READ);
        // Handle duplication with VM_READ is still a read.
        assert_eq!(grade(VM_READ | DUP_HANDLE), READ);
        // `GENERIC_READ` alone is not expanded.
        assert_eq!(grade(0x8000_0000), None);
        // Query-only opens (every process lister, Task Manager, sysinfo) and
        // handle duplication alone are never forwarded.
        assert_eq!(grade(QUERY_INFORMATION), None);
        assert_eq!(grade(QUERY_LIMITED_INFORMATION), None);
        assert_eq!(grade(QUERY_LIMITED_INFORMATION | SYNCHRONIZE), None);
        assert_eq!(
            grade(QUERY_LIMITED_INFORMATION | SYNCHRONIZE | TERMINATE),
            None
        );
        assert_eq!(grade(DUP_HANDLE), None);
        // `GENERIC_EXECUTE` maps onto SYNCHRONIZE-level rights only.
        assert_eq!(grade(0x2000_0000), None);
        assert_eq!(grade(0), None);
    }

    /// What is not forwarded for its spelling is told from what asks for no
    /// memory right.
    #[test]
    fn an_open_left_out_for_its_generic_spelling_is_counted() {
        for generic in [0x8000_0000, 0x4000_0000, 0x1000_0000, 0x0200_0000] {
            assert!(asks_in_generic_rights_only(generic), "{generic:#x}");
            assert!(
                asks_in_generic_rights_only(generic | QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
                "{generic:#x}"
            );
            // Forwarded for the specific right it also asks for.
            assert!(!asks_in_generic_rights_only(generic | VM_READ));
        }
        for nothing in [0, 0x2000_0000, QUERY_INFORMATION, DUP_HANDLE, VM_READ] {
            assert!(!asks_in_generic_rights_only(nothing), "{nothing:#x}");
        }
    }

    /// A loss is reported with or after the operations it took.
    #[test]
    fn a_reported_loss_covers_what_came_shortly_before_it() {
        assert!(!loss_can_cover(0, 0));
        assert!(!loss_can_cover(0, 50_000));
        assert!(loss_can_cover(50_000, 49_000));
        assert!(loss_can_cover(50_000, 50_900));
        assert!(!loss_can_cover(50_000, 51_100));
    }

    #[test]
    fn debugger_grade_rights_stay_attach() {
        use super::task_access_mode_for_desired_access as grade;
        assert_eq!(grade(VM_WRITE), ATTACH);
        assert_eq!(grade(VM_OPERATION), ATTACH);
        assert_eq!(grade(CREATE_THREAD), ATTACH);
        assert_eq!(grade(VM_READ | VM_WRITE), ATTACH);
        // The classic CreateRemoteThread injection mask.
        assert_eq!(
            grade(CREATE_THREAD | QUERY_INFORMATION | VM_OPERATION | VM_WRITE | VM_READ),
            ATTACH
        );
        // `GENERIC_WRITE` alone is not expanded.
        assert_eq!(grade(0x4000_0000), None);
    }

    /// A successor on a recycled pid must not lend its identity to its
    /// predecessor's file operation; an unknown time keeps the occupant.
    #[test]
    fn a_file_event_older_than_the_pid_occupant_is_not_the_occupants() {
        assert!(file_event_predates_process(Some(100), Some(101)));
        assert!(!file_event_predates_process(Some(101), Some(101)));
        assert!(!file_event_predates_process(Some(102), Some(101)));
        assert!(!file_event_predates_process(None, Some(101)));
        assert!(!file_event_predates_process(Some(100), None));
        assert!(!file_event_predates_process(None, None));
    }

    /// A process the parent's pid was handed to after the child started is
    /// not its parent; the grandparent is asked the same way.
    #[test]
    fn a_row_that_started_after_the_child_is_not_its_parent() {
        assert!(row_can_be_parent(Some(100), Some(101)));
        assert!(row_can_be_parent(Some(101), Some(101)));
        assert!(!row_can_be_parent(Some(102), Some(101)));
        assert!(row_can_be_parent(None, Some(101)));
        assert!(row_can_be_parent(Some(102), None));
    }

    #[test]
    fn a_filetime_converts_to_epoch_milliseconds() {
        // 1970-01-01T00:00:00Z and one millisecond later.
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), Some(0));
        assert_eq!(filetime_to_unix_ms(116_444_736_000_010_000), Some(1));
        // 2026-11-10T00:00:00Z.
        assert_eq!(
            filetime_to_unix_ms(116_444_736_000_000_000 + 1_794_268_800_000 * 10_000),
            Some(1_794_268_800_000)
        );
        // Before the Unix epoch, and the unset timestamp.
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(i64::MIN), None);
    }

    #[test]
    fn a_counter_reading_is_the_present_clock_less_the_time_since() {
        // A 10 MHz counter; the event 1.5 s before the present reading.
        let frequency = 10_000_000;
        let now = 134_000_000_000_000_000;
        assert_eq!(
            qpc_to_filetime_now(1_000_000_000, 1_015_000_000, now, frequency),
            Some(now - 15_000_000)
        );
        // Another frequency, the same elapsed time.
        assert_eq!(
            qpc_to_filetime_now(3_000_000, 7_500_000, now, 3_000_000),
            Some(now - 15_000_000)
        );
        // Unstamped, no frequency, no clock.
        assert_eq!(qpc_to_filetime_now(0, 1_015_000_000, now, frequency), None);
        assert_eq!(qpc_to_filetime_now(1, 2, now, 0), None);
        assert_eq!(qpc_to_filetime_now(1, 2, 0, frequency), None);
    }

    #[test]
    fn a_counter_reading_far_from_the_present_is_implausible() {
        // A 10 MHz counter, 5,000 s after boot.
        let frequency = 10_000_000;
        let now = 50_000_000_000;
        // Delivered 1.5 s and 9 minutes after the event: plausible.
        assert_eq!(
            implausible_counter_elapsed_ms(now - 15_000_000, now, frequency),
            None
        );
        assert_eq!(
            implausible_counter_elapsed_ms(now - 9 * 60 * frequency, now, frequency),
            None
        );
        // 4 ms after the present reading: the skew between the two reads.
        assert_eq!(
            implausible_counter_elapsed_ms(now + 40_000, now, frequency),
            None
        );
        // 6 ms after it, or 11 minutes before it: not one timeline.
        assert_eq!(
            implausible_counter_elapsed_ms(now + 60_000, now, frequency),
            Some(-6)
        );
        assert_eq!(
            implausible_counter_elapsed_ms(now - 11 * 60 * frequency, now, frequency),
            Some(660_000)
        );
        // A FILETIME read as a counter value: centuries ahead.
        assert!(
            implausible_counter_elapsed_ms(134_000_000_000_000_000, now, frequency)
                .is_some_and(|elapsed_ms| elapsed_ms < 0)
        );
        // Unstamped, no frequency: nothing converts, nothing to count.
        assert_eq!(implausible_counter_elapsed_ms(0, now, frequency), None);
        assert_eq!(implausible_counter_elapsed_ms(now, now, 0), None);
    }

    /// The system clock was set back 200 ms by time synchronization 30
    /// minutes into the session, and a notification is handled 5 ms after
    /// its operation. Converted from the session's start, the operation
    /// reads 195 ms after its notification and is refused as a later one;
    /// converted against the present clock it is the operation behind it.
    #[test]
    fn a_clock_adjusted_since_the_session_started_keeps_the_events_own_record() {
        use crate::etw_fileio_payload::record_explains_event;
        let frequency: i64 = 10_000_000;
        let (start_counter, start_clock) = (1_000_000_i64, 134_000_000_000_000_000_i64);
        let operation_counter = start_counter + 30 * 60 * frequency;
        let from_start = start_clock + (operation_counter - start_counter) * 10_000_000 / frequency;
        let operation_clock = from_start - 2_000_000;
        let notified_ms = filetime_to_unix_ms(operation_clock + 50_000).unwrap();
        assert!(!record_explains_event(
            filetime_to_unix_ms(from_start).unwrap(),
            notified_ms
        ));
        // Delivered 1.2 s after the operation.
        let delivered = qpc_to_filetime_now(
            operation_counter,
            operation_counter + 12 * frequency / 10,
            operation_clock + 12_000_000,
            frequency,
        )
        .unwrap();
        assert_eq!(delivered, operation_clock);
        assert!(record_explains_event(
            filetime_to_unix_ms(delivered).unwrap(),
            notified_ms
        ));
    }

    #[test]
    fn test_etw_returns_none_without_session() {
        let session = Session {
            protocol: Protocol::TCP,
            src_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            src_port: 12345,
            dst_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            dst_port: 80,
        };
        assert!(get_l7_for_session(&session).is_none());
    }

    #[test]
    fn test_etw_support_string() {
        let support = etw_support();
        assert!(!support.is_empty());
    }

    /// Elevated only: needs the kernel trace session, and skips without it
    /// (the CI's Windows leg runs elevated). The store-writer record as the
    /// FileIo session feeds it: a child process creates a store file and
    /// writes it, a second one appends, a third deletes it. Each has its
    /// row, and the first process's row holds its write.
    #[cfg(all(target_os = "windows", feature = "etw"))]
    #[test]
    #[serial_test::serial(store_writers)]
    fn etw_feeds_the_store_writer_record() {
        use crate::store_writers::{self, ops, StoreSpec};
        use std::path::PathBuf;
        use std::time::Duration;

        if !is_available() {
            eprintln!("the kernel trace session is not available (not elevated); the test cannot run here");
            return;
        }
        // The session runs on the clock it asked for, the counter its
        // events are converted from.
        assert_eq!(kernel_session_clock(), Some(1));
        let base: PathBuf =
            std::env::temp_dir().join(format!("flodbadd-etw-stores-{}", std::process::id()));
        let root = base.join("projects");
        std::fs::create_dir_all(root.join("p")).unwrap();
        let file = root.join("p").join("s.jsonl");
        let file_arg = file.to_string_lossy().to_string();
        crate::fim_attribution::set_roots_with_record_only(&[], &[root.clone()], true);
        store_writers::configure(&[StoreSpec {
            agent: "claude_code".to_string(),
            roots: vec![root.clone()],
            path_segment: String::new(),
            excluded_segments: Vec::new(),
            file_suffixes: vec![".jsonl".to_string()],
            pid_file_roots: Vec::new(),
            pid_file_suffixes: Vec::new(),
            creation_reorder_ms: 1_000,
        }]);
        let wanted = crate::fim_attribution::normalize(&file_arg);
        let rows_of_file = || {
            store_writers::rows_since("", 0, None).and_then(|rows| {
                rows.files
                    .into_iter()
                    .find(|rows| crate::fim_attribution::normalize(&rows.path) == wanted)
            })
        };
        // The session delivers its buffers with a delay: poll for a while.
        let wait_for = |pid: u32, operation: u32| {
            for _ in 0..150 {
                let found = rows_of_file().filter(|rows| {
                    rows.rows
                        .iter()
                        .any(|row| row.writer.pid == pid && row.ops & operation != 0)
                });
                if found.is_some() {
                    return found;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            None
        };
        let run = |script: String| {
            std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .spawn()
                .expect("spawn powershell")
        };

        // Created (the file must not exist) and written, by one process.
        let mut creator = run(format!(
            "$f = [IO.File]::Open('{file_arg}', 'CreateNew'); $b = [Text.Encoding]::ASCII.GetBytes(\"first`n\"); $f.Write($b, 0, $b.Length); $f.Close(); Start-Sleep -Seconds 3"
        ));
        let written = wait_for(creator.id(), ops::WRITE);
        // Appended by a second process.
        let mut second = run(format!(
            "Add-Content -Path '{file_arg}' -Value 'second'; Start-Sleep -Seconds 3"
        ));
        let appended = wait_for(second.id(), ops::WRITE);
        // Deleted by a third.
        let mut remover = run(format!(
            "Remove-Item -Path '{file_arg}'; Start-Sleep -Seconds 3"
        ));
        let removed = wait_for(remover.id(), ops::REMOVE);
        let (creator_pid, second_pid) = (creator.id(), second.id());
        for child in [&mut creator, &mut second, &mut remover] {
            let _ = child.kill();
            let _ = child.wait();
        }
        store_writers::clear();
        crate::fim_attribution::clear_roots();
        let _ = std::fs::remove_dir_all(&base);

        let written = written.expect("the first process has a row with its write");
        assert!(written.rows.iter().all(|row| row.ops & ops::CREATE == 0));
        assert_eq!(
            written.creation, None,
            "the first process's row holds its write"
        );
        let appended = appended.expect("the second process has a row");
        assert!(appended
            .rows
            .iter()
            .any(|row| row.writer.pid == creator_pid && row.ops & ops::WRITE != 0));
        assert!(appended.rows.iter().any(|row| row.writer.pid == second_pid));
        let removed = removed.expect("the removal has a row");
        assert!(removed.unlinked);
    }

    /// Elevated only, like the test above. The image path of a process event
    /// is the kernel's: a program started with a command line that names
    /// another file of the same name is recorded at the file Windows ran,
    /// while it runs, after it exited, as its child's parent and in the
    /// process table, also when its name has characters outside ASCII.
    #[cfg(all(target_os = "windows", feature = "etw"))]
    #[test]
    #[serial_test::serial(store_writers)]
    fn the_image_path_is_the_file_windows_ran() {
        use crate::process_events::{since, ProcessEvent, ProcessEventKind};
        use std::os::windows::ffi::OsStrExt;
        use std::path::{Path, PathBuf};
        use std::time::Duration;
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            CreateProcessW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
        };

        if !is_available() {
            eprintln!("the kernel trace session is not available (not elevated); the test cannot run here");
            return;
        }
        let base: PathBuf =
            std::env::temp_dir().join(format!("flodbadd-etw-image-{}", std::process::id()));
        let (ran, named) = (base.join("ran").join("tool.exe"), base.join("named"));
        std::fs::create_dir_all(ran.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&named).unwrap();
        let named = named.join("tool.exe");
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let shell = Path::new(&system).join("System32").join("cmd.exe");
        std::fs::copy(&shell, &ran).unwrap();
        // The event names the image in the system's ANSI code page.
        let accented = ran.with_file_name("d\u{e9}p\u{f4}t.exe");
        std::fs::copy(&shell, &accented).unwrap();

        // Start a program under a command line whose program is `named`; its
        // pid.
        let start = |program: &Path, arguments: &str| -> u32 {
            let application: Vec<u16> = program.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut line: Vec<u16> = format!("\"{}\" {arguments}", named.display())
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let startup = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut process = PROCESS_INFORMATION::default();
            // SAFETY: null-terminated strings and out parameters that outlive
            // the call; the handles are closed here.
            unsafe {
                CreateProcessW(
                    PCWSTR(application.as_ptr()),
                    Some(PWSTR(line.as_mut_ptr())),
                    None,
                    None,
                    false,
                    CREATE_NO_WINDOW,
                    None,
                    PCWSTR::null(),
                    &startup,
                    &mut process,
                )
                .expect("start the program");
                let _ = CloseHandle(process.hThread);
                let _ = CloseHandle(process.hProcess);
            }
            process.dwProcessId
        };
        let since_ms = crate::process_events::now_ms().saturating_sub(1_000);
        // The session delivers its buffers with a delay: poll for a while.
        let wait_for = |wanted: &dyn Fn(&ProcessEvent) -> bool| -> Option<ProcessEvent> {
            for _ in 0..150 {
                let found = since(since_ms, usize::MAX)
                    .and_then(|(events, _)| events.into_iter().find(|event| wanted(event)));
                if found.is_some() {
                    return found;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            None
        };
        let started =
            |pid: u32| wait_for(&|event| event.kind == ProcessEventKind::Exec && event.pid == pid);

        // One that runs on, with a child; one that exits at once, which the
        // session reads after it is gone.
        let running = start(&ran, "/c ping -n 8 127.0.0.1");
        let child = wait_for(&|event| {
            event.kind == ProcessEventKind::Exec
                && event.ppid == Some(running)
                && event.process_name.eq_ignore_ascii_case("ping.exe")
        });
        let mut owner = crate::sessions::SessionL7::default();
        enrich_session_l7(running, &mut owner);
        let running = started(running);
        let ended = started(start(&ran, "/c exit"));
        let accented = started(start(&accented, "/c exit"));
        // A hundred more that exit at once, one after the other.
        let brief: Vec<u32> = (0..100).map(|_| start(&ran, "/c exit")).collect();
        let last = started(brief[brief.len() - 1]);
        let brief: Vec<ProcessEvent> = since(since_ms, usize::MAX)
            .map(|(events, _)| events)
            .unwrap_or_default()
            .into_iter()
            .filter(|event| {
                event.kind == ProcessEventKind::Exec
                    && brief.contains(&event.pid)
                    && event.process_name.eq_ignore_ascii_case("tool.exe")
            })
            .collect();
        // The copy is in use until the first one's child ends.
        for _ in 0..150 {
            if std::fs::remove_dir_all(&base).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let is_ran = |path: &str| path.to_ascii_lowercase().ends_with(r"\ran\tool.exe");
        for (what, event) in [("running", running), ("ended", ended)] {
            let event = event.unwrap_or_else(|| panic!("no start of the {what} program"));
            assert!(
                is_ran(&event.process_path),
                "{what}: {}",
                event.process_path
            );
            assert_eq!(event.image_verified, Some(true), "{what}");
            assert_eq!(event.process_name.to_ascii_lowercase(), "tool.exe");
        }
        let accented = accented.expect("no start of the program named outside ASCII");
        assert!(
            accented
                .process_path
                .to_lowercase()
                .ends_with("\\ran\\d\u{e9}p\u{f4}t.exe"),
            "{} as {}",
            accented.process_path,
            accented.process_name
        );
        assert_eq!(accented.image_verified, Some(true));
        let parent = child.and_then(|child| child.parent_process_path);
        assert!(parent.as_deref().is_some_and(is_ran), "{parent:?}");
        assert!(is_ran(&owner.process_path), "{}", owner.process_path);

        // How many of the brief ones Windows gives a path for depends on the
        // host, so it is printed; a path given is the right one.
        assert!(last.is_some(), "no start of the last brief program");
        let (with_path, without): (Vec<_>, Vec<_>) = brief
            .iter()
            .partition(|event| event.image_verified == Some(true));
        eprintln!(
            "programs that exit at once: {} starts with a path from Windows, {} without",
            with_path.len(),
            without.len()
        );
        // A temp directory can carry an 8.3 short name (`RUNNER~1` on GitHub's
        // machines): shows which form Windows gives.
        if let Some(event) = with_path.first() {
            eprintln!(
                "started as {}, recorded as {}",
                ran.display(),
                event.process_path
            );
        }
        for event in with_path {
            assert!(is_ran(&event.process_path), "{}", event.process_path);
        }
        for event in without {
            assert_eq!(event.image_verified, Some(false));
        }
    }
}
