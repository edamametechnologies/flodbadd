# ETW Process, File and Task-Access Attribution

## Status

The `etw` feature is enabled in production. Both Windows daemons that link
flodbadd build it in:

| Consumer | Cargo entry | Features |
|---|---|---|
| `edamame_helper` | `flodbadd` dependency | `packetcapture`, `asyncpacketcapture`, `endpointsecurity`, `fim`, `etw` |
| `edamame_posture` | `flodbadd` under `[target.'cfg(target_os = "windows")'.dependencies]` | `packetcapture`, `asyncpacketcapture`, `etw` (enabled 2026-09-07, `edamame_posture` 54f53bc) |

The EDAMAME app itself does not link the ETW backend; on Windows the helper
service is the process that normally holds the kernel session.

ETW is not enabled because it wins the L7 resolution race. It does not.
It is enabled because it is the only source on Windows for three things
nothing else provides: kernel-time file-writer attribution for FIM,
cross-process task-access observation, and process lineage with image paths
for processes that have already exited. Those three products are described
below, with the two records the FileIo stream has fed since: the cold
credential opens and the store-writer record.

## The two sessions

`FlodbaddL7Etw::init` (`src/l7_etw.rs`) spawns two threads, each owning an
independent trace session. Neither depends on the other, and either can fail
without taking the other down.

| | Session A | Session B |
|---|---|---|
| Thread name | `etw-client` | `etw-audit-api-calls` |
| Session name | `NT Kernel Logger` | `EDAMAME-KernelAuditApiCalls` |
| Scope | System-wide, exclusive (one per machine) | Private real-time session |
| Providers | Kernel providers selected by `EnableFlags` | `Microsoft-Windows-Kernel-Audit-API-Calls` (manifest provider, GUID `e02a841c-75a3-4fa7-afc8-ae09cf9b7f23`) |
| Feeds | Connection table, process table, program-image table, file attribution and namespace tables, the credential-open and store-writer records, `Exec` / `Exit` / `Running` ring events | `TaskAccess` ring events |
| Sets `is_available()` | Yes | No |

Both call `ControlTraceW(..., EVENT_TRACE_CONTROL_STOP)` on their session name
before `StartTraceW`, so a session left behind by a previous daemon instance is
torn down rather than blocking the start. `l7_etw::shutdown()` stops the two
sessions this process started (see "2026-09-29 -- the sessions stop with their
process" below).

A manifest provider cannot ride the NT Kernel Logger, which is why
`Microsoft-Windows-Kernel-Audit-API-Calls` needs a session of its own.

### Session A: kernel flags

`props.EnableFlags` is exactly four flags:

| Flag | Delivers | Consumed as |
|---|---|---|
| `EVENT_TRACE_FLAG_NETWORK_TCPIP` | TcpIp Connect (12), Accept (15), Reconnect (16) | 4-tuple -> PID connection table |
| `EVENT_TRACE_FLAG_PROCESS` | Process Start (1), End (2), DCStart (3: the rundown of each process already running when the session starts) | Live process table, plus `Exec` / `Exit` / `Running` ring events |
| `EVENT_TRACE_FLAG_FILE_IO_INIT` | FileIo initiation events (TypeGroup2) in the caller's context: Create (64), Cleanup (65), Close (66), Write (68), SetInfo (69), Delete (70), Rename (71), DeletePath (79), RenamePath (80) | File attribution table (writes), namespace table (deletes, renames), credential-open record (opens of cold credential paths), store-writer record (all but Cleanup / Close; SetInfo feeds only this record) |
| `EVENT_TRACE_FLAG_IMAGE_LOAD` | Image Load (10); the DCStart rundown and Unload are ignored | The program image (`.exe`) of each new process, by pid: the full path of a process its Start event names by a bare image name (see 2026-10-07 below) |

On a kernel-logger session the `EnableFlags` bitmask is what selects the
providers. The module additionally calls `EnableTraceEx2` for the TCP/IP and
Process provider GUIDs and ignores both results.

The callback dispatches on the provider GUID. Besides the four above it reads
one class no flag selects: `RT_LostEvent`, which a real-time consumer receives
when the session lost events before delivering them. Each one is counted
(`l7_etw::lost_event_reports()`) and reported to the store-writer record (see
"5. The store-writer record" below).

Before the process table can attribute anything it is primed from a one-time
whole-system `sysinfo` enumeration on the trace thread, before `ProcessTrace`
blocks. Without that, any process that predates the session (an already-open
browser surviving a helper restart) resolves as `pid-XXXX`, and a consumer
cannot tell which program holds the pid. The kernel logger's own
rundown (Process/DCStart) arrives as the session starts: it fills only the pids
the primed table does not hold, and it is what puts those processes into the
ring (see 6ba627f below).

### Session B: PsOpenProcess

Event id 5 of the audit provider is `PsOpenProcess`. Its payload is
`TargetProcessId: u32, DesiredAccess: u32, ReturnCode: u32`; the requester is
the event header's `ProcessId`, not a payload field. The callback drops the
event unless the payload is at least 12 bytes, and filters out zero pids, self
opens (`requester == target`), and anything where either side is the sensor's
own pid.

The return code is deliberately not consulted. Like the Linux
`ptrace_may_access` kprobe, this stream records the attempt: a denied open of a
sensitive target is evidence in its own right.

## EVENT_TRACE_FLAG_FILE_IO is deliberately not enabled

The session used to enable `EVENT_TRACE_FLAG_FILE_IO` (TypeGroup1: read/write
completion and OpEnd) alongside `EVENT_TRACE_FLAG_FILE_IO_INIT`. The callback has never consumed
a TypeGroup1 opcode -- then it read only FileIo/Create, today it reads
Create / Cleanup / Close / Write / SetInfo / Delete / Rename / DeletePath /
RenamePath, all of which are TypeGroup2 initiation events -- so every
TypeGroup1 event was copied from kernel to user space and discarded at the
first opcode check.

Measured on a Windows 10 host running the helper (commit ee6f5f4, 2026-05-25):

| Metric | Value |
|---|---|
| Kernel-to-user event traffic | ~6-7 MB/s |
| Buffers consumed | 154,475 64 KB buffers over 24 minutes of helper uptime |
| `handle_fileio_event` share of helper kernel time | ~80% |
| Helper CPU | ~120% of one core |

The flag was dropped. Correctness is unchanged: `FILEIO_CREATE` is a TypeGroup2
opcode and continues to arrive through `EVENT_TRACE_FLAG_FILE_IO_INIT`.

The flag is still off at HEAD, and that has one consequence worth knowing. An
initiation event carries the request, not its outcome: the FileIo/Create the
session receives holds the requested create disposition, not what the open
did. `etw_fileio_payload::OpenResult` models the kernel's statement (the
information value of the open's completion: superseded, opened, created,
overwritten) and `store_ops_for_open` takes it as an `Option`, but the session
has no completion to read and always passes `None`. What follows from that is
in "5. The store-writer record" and in the 93a5fe2 entry below.

## What ETW produces

### 1. L7 enrichment, not L7 resolution

`GetExtendedTcpTable` (via `netstat2`) is a synchronous syscall that returns the
whole connection table with owning PIDs in one call, so it resolves even
instant-close (0 ms hold) sessions. ETW events arrive asynchronously through a
buffered callback thread.

The CI benchmark (`tests/l7_benchmark_test.rs`, driven by
`.github/workflows/l7_benchmark.yml` with and without the feature) measured no
resolution-rate or minimum-hold improvement from ETW on Windows, with every
session attributed as `ExactMatch`:

| Method | Resolution rate (0 ms hold) | Min detectable session | Source recorded |
|---|---|---|---|
| netstat2 only | 100% | 0 ms | `ExactMatch` |
| ETW + netstat2 | 100% | 0 ms | `ExactMatch` |

What the code actually does: `FlodbaddL7::try_kernel_resolve`, the eager path
of `add_connection_to_resolver_ex` and the resolver round all consult
`l7_etw::get_l7_for_session` before the netstat exact match, so ETW can resolve
a session and is recorded as `L7ResolutionSource::Etw` when its connection
table holds the tuple. `l7_etw::enrich_session_l7` -- image path, process
name, username, parent and grandparent lineage -- runs only on sessions ETW
itself resolved. A session resolved by netstat2 is not back-enriched from the
ETW process table.

### 2. FIM writer attribution

`FileIo` events run in the calling process's context, so the event header pid is
the actor. `record_file_attribution` writes `(pid, process_name, process_path,
recorded_at)` into the file attribution table keyed by the canonical path.
Deletes and renames go to a second table of the same shape, the namespace
table (`get_file_namespace_attribution`), so a delete never takes the file's
writer and a write looked up after its file is gone never takes the remover
(see "2026-10-06 -- deletes and renames carry their actor" below). The payloads
are decoded by `src/etw_fileio_payload.rs`, which is pure and unit-tested on
every host.

The image recorded with a pid comes from the process table, unless the process
holding the pid there started after the FileIo event (`started_at`, the
Process/Start timestamp or the kernel creation time): then the pid was still its
predecessor's, and only `pid-N` is recorded.

| Property | Value |
|---|---|
| Max entries | 50,000 |
| TTL | 30 s (enforced on prune and again on read) |
| Prune cadence | every 1,000 inserts |
| Reader | `fim::kernel_table_attribution_for`, Tier 1 of the Windows attribution ladder (writes: file attribution table; deletes and renames: namespace table) |

The Windows tiers in `fim.rs`:

| Tier | Source | Cost | Requires |
|---|---|---|---|
| 1 | ETW file attribution table (a write) or namespace table (a delete, a rename) | Map lookup | `etw` feature + a running session |
| 2 | In-memory attribution cache (positive or negative, path-keyed, no pid) | Map lookup | An earlier probe of the path |
| 3 | The file system's own list of the processes holding the path open (`NtQueryInformationFile`, `FileProcessIdsUsingFileInformation`, through an attributes-only handle that shares everything) + `sysinfo` | One open, one query | A sensitive event, or no running session |
| 3b | The same query on up to two parent directories, sensitive events only | Up to two more queries | Nothing more |

While the session runs, a delete or a rename is answered by the namespace
table or by nobody, and a temp (non-sensitive) write gets no probe at all:
ETW records the writer at write time, the kernel event is usually delivered
after the directory notification, and the watcher queues a deferred lookup of
the same table at 2 s and 8 s (`FIM_ATTRIBUTION_RETRY_DELAYS_MS`) that never
touches the file.

Tier 3 used the Restart Manager until 86b46e0 (2026-09-27). `RmGetList` first
tests whether a file is free by opening it for read/write with no sharing;
while that handle is open the file's producer cannot open it and a rename over
it is refused, which broke installs and builds running next to the monitor.
The Restart Manager is still used elsewhere in the crate, by `open_files.rs`,
for the holders of lock files that the handle enumeration leaves out (one read
per process per minute since a87e360, 2026-11-09). That is not a FIM tier and
does not involve ETW.

Tier 1 carries the pid of the process the kernel saw, which is what
`FimEvent.process_pid` exposes so a consumer can join a FIM event to the
writer's exec event by pid rather than by image path (7d4ada3). Tier 3 carries
the pid of the holder it found; when the path is a directory the holder is
only a guess at the writer, and the event says so (`FimEvent.writer_inferred`,
ef2f754, 2026-10-10). Tier 2 and Tier 3b carry no pid, and a Tier 3b result is
always marked inferred.

Recording is confined to the paths a reader can ask about.
`fim_attribution::is_attributable` is consulted before anything is allocated:
it answers `true` under a FIM watch root and under a store root published for
the sensors only (see "5. The store-writer record"), and `false` when no roots
are installed, which is the "FIM is not running, nothing will ever read this
table" case.

### 3. The process-events ring

Windows pushes four of the six `ProcessEventKind` variants into the bounded
ring in `src/process_events.rs` (`PROCESS_EVENT_RING_MAX` = 16,384 entries,
try-lock push on an undeadlock `CustomMutex`, counters per kind and for evicted
and lock-dropped events):

| Kind | Source | Payload specifics |
|---|---|---|
| `Exec` | Session A, Process/Start | `process_path`; `parent_process_path` from the kernel's current holder of the parent pid when it is no younger than the child, else from the table; `argv_sha256` over the command line (raw argv never enters the ring); `process_start_ms`; `creator_verified` |
| `Running` | Session A, Process/DCStart | A process already running when the session started: `process_path`, `argv_sha256`, `process_start_ms`; `ppid` and `parent_process_path` only for a verified parent |
| `Exit` | Session A, Process/End | Identity copied out of the process table entry being removed |
| `TaskAccess` | Session B, PsOpenProcess | `target_pid`, `target_process_path`, `task_access_mode`, `task_access_mask` (the raw `DesiredAccess`), `platform_path_marked` |

`Fork` and `NetConnect` have no Windows producer. `signing_id`, `team_id`,
`uid`, `argv_len`, `is_platform_binary` and `runtime_switches` (no environment
is read) stay `None` on every Windows event: unmeasured, never fabricated.

Two fields identify the process rather than the event (cd07651, 2026-11-11):

- `process_start_ms` is the process's creation time as the kernel records it
  (`GetProcessTimes`), in milliseconds since the Unix epoch. It does not depend
  on when the event was delivered, so two events naming the same pid and the
  same start describe the same process. On `Exec` it is read at callback time
  and kept only when it lies within a tolerance of the event's own timestamp
  (`process_events::start_matching_event`; one second until the host hands
  over another value with `set_start_event_tolerance_ms`): further away, the
  pid has been handed out again and the reading is another process's, so the
  field stays `None`. On `Running` it is the creation time read at the
  rundown. `Exit` and `TaskAccess` events carry none.
- `creator_verified` is set on `Exec` only. A Process/Start payload names a
  parent pid, which may differ from the process that created the child; the
  event header names the process that raised the event. The field is `true`
  when the two are the same process (`etw_process_payload::creator_is_parent`;
  a header pid of 0, the all-ones value or the child itself verifies nothing).

The ring is a window for the consumer's cadence, not a store: a full ring
evicts its oldest entry and counts it. `process_events::since(since_ms, limit)`
(8108961, 2026-10-23) serves the events delivered at or after a timestamp,
with the timestamp of the oldest event still held, to a consumer in another
process: where the helper service holds the sessions, the ring is in the
helper. Repeated task-access events are not coalesced on Windows: the
per-requester, per-target, per-mode coalescing added on 2026-11-04 lives in
the macOS Endpoint Security sensor, and every forwarded `PsOpenProcess` is
pushed as its own event.

### 4. Cold credential opens

The open-file poll sees a credential file only while it is held open; a read
that opens and closes within microseconds leaves it nothing. Since 980e253
(2026-10-06) every FileIo/Create -- a read-only open included, so this does
not depend on the create disposition -- whose path passes two tests is handed
to `credential_opens::record_open`: the path contains the published profile
marker (`credential_opens.windows_profile_marker`, a substring test that keeps
classification off the bulk of FileIo/Create traffic; an empty marker records
nothing), and `credential_opens::is_cold_credential_path` places it in the
cold credential set. That set is published data read through
`sensitive_paths`, not a list in this module. The record is not confined to
the FIM watch roots.

| Property | Value |
|---|---|
| Key | One slot per (pid, path), holding the time of the last open |
| Bounds | 32 paths per pid (`MAX_PATHS_PER_PID`), 4,096 pids (`MAX_PIDS`); the oldest goes first |
| TTL | `credential_open_ttl_ms()`, published |
| Process image | The process table's entry for the pid; a pid later seen with another image starts an empty slot |
| Excluded | The sensor's own pid and image |
| Locking | Try-lock like the ring: a contended record is dropped and counted (`credential_opens::counters()`) |

### 5. The store-writer record

A store is a set of directories in which an application keeps one file per
unit of work. `src/store_writers.rs` keeps, per store file, the processes that
operated on it, and it is fed by the kernel-time sensor of each platform; on
Windows that is the FileIo stream of Session A (3f348ac, 2026-11-10, and the
commits that followed through 2026-11-14). The file monitor publishes the
stores when it starts, replaces them in place while it runs
(`FimWatcher::replace_stores`) and withdraws its own publication when it stops; nothing
is recorded while none is published. The module opens no file.

A store root that no FIM watch root covers is published to the sensors as a
record-only root (`fim_attribution::set_roots_with_record_only`): a path under
it is attributable, so its file objects are remembered like those under a
watch root, and the file monitor keeps no event for it
(`fim_attribution::is_record_only`).

What each FileIo event contributes, as `store_writers::ops` bits:

| Event | Operation recorded |
|---|---|
| `FileIo/Create` requesting `FILE_SUPERSEDE`, `FILE_OVERWRITE` or `FILE_OVERWRITE_IF` | `TRUNCATE` |
| `FileIo/Create` with `FILE_DELETE_ON_CLOSE` | `REMOVE`, beside what its disposition gives |
| Any other `FileIo/Create` | Nothing |
| `FileIo/Write` on a remembered `FileObject` | `WRITE` |
| `FileIo/SetInfo`: end of file, allocation, valid data length | `TRUNCATE` |
| `FileIo/SetInfo`: basic information (times, attributes) | `ATTRIBUTES` |
| `FileIo/SetInfo`: link | `LINK` |
| `FileIo/SetInfo`: a rename or a disposition class, should the kernel log one under this event | `RENAME_FROM`, `REMOVE` |
| `FileIo/SetInfo`: the classes that set state of the handle, not of the file | Nothing |
| `FileIo/Delete`, `FileIo/DeletePath` | `REMOVE` |
| `FileIo/Rename`, and the old name of a `FileIo/RenamePath` | `RENAME_FROM` |
| `FileIo/RenamePath` (the new name) | `RENAME_TO` |

Each operation carries the pid, the event's own timestamp, and the process
table's image and start for that pid -- unless the process holding the pid
there started after the event, in which case only the pid is recorded, the
same rule as the attribution tables. The file's size and identity are not
filled on Windows.

No row ever carries `CREATE` from this session. An open is a creation when the
kernel states that a file was created, and the initiation event holds only the
request: the same open-or-create request creates one file and opens another
(93a5fe2, 2026-11-11). The record of a file created while the session runs
therefore opens with whatever is reported first, a truncating open or a write,
and holds no creation.

Beside the operations, the session tells the record what it can vouch for:

| Fact | How the session reports it |
|---|---|
| Delivery | Every event of Session A, while stores are published, moves `note_delivered_through` to the event's time less 2 s (`ETW_DELIVERY_SLACK_MS`, two of the session's one-second buffer flushes) |
| Lost events | An `RT_LostEvent` from the session calls `note_lost`: every record is complete from then only |
| Session end | When `ProcessTrace` returns (a `shutdown`, or another controller stopped the session) `note_lost` is called as well: this process records nothing from then on, since nothing restarts its session |
| A directory removed or renamed away | Every delete and rename also calls `note_tree_changed`: when the path is a store directory, or holds a store root, the records below it are complete from then only |
| A directory renamed into place | The new name of a rename is checked on disk (one `symlink_metadata`, and only for a path related to a published store): a directory moved in is a gap of its store up to then (`note_tree_moved_in`) |

`store_writers::sensor()` reports the sensor of the build: `etw`, active while
`l7_etw::is_available()`, with `lost_event_reports()` as its dropped-report
count. On Windows the directory watcher also marks a store file changed for
the record's reader when its notification arrives (`note_change`); the process
comes from the FileIo session.

The record is bounded (`MAX_FILES` = 1,024 files, `MAX_WRITERS_PER_FILE` = 4
rows each), and a report made while the record is held is queued
(`MAX_QUEUED_REPORTS` = 4,096) rather than waited for: the trace thread never
blocks on it. `l7_etw::tests::etw_feeds_the_store_writer_record` checks the
feed on an elevated Windows host (create and write, append by a second
process, delete by a third) and skips without the session.

## Changes in 2026

### e566ffd (2026-09-07) -- PsOpenProcess becomes the Windows task-access stream

Before this commit Windows had no task-access telemetry at all: only macOS and
Linux reported cross-process memory access. The commit adds Session B, decodes event id 5, and
pushes `TaskAccess` ring events whose requester comes from the event header's
`ProcessId` and whose target comes from the payload. Self-pid and self-opens are
filtered. Fail-open: if `StartTraceW`, `EnableTraceEx2` or `OpenTraceW` fails,
the thread logs at debug and returns, disabling only this stream. Session A and
everything downstream of it are untouched.

### 0a9576f (2026-09-07) -- bounded raw-event diagnostics

The `PsOpenProcess` layout was decoded from documentation, not from an SDK
header, and the first CI run with the session live opened the session cleanly
but produced no task-access edge for 80
`OpenProcess(PROCESS_VM_READ)` calls. The callback now logs the first 12 audit
events at info level with event id, version, opcode, level, keyword, header pid,
payload length and a 32-byte hex preview, so a daemon log answers "what does
this kernel actually deliver" without a debugger. The counter is a process-wide
`AtomicU64`, so the cost is bounded to those 12 lines.

### 157cd5e (2026-09-08) -- grade by access mask

Before: any mask carrying `PROCESS_VM_READ` was forwarded as ATTACH-grade, so
an updater's routine read-only opens of the processes around it carried the
same mode as a write into another process's memory.

Now the mask maps onto the same PTRACE_MODE vocabulary ES and the Linux kprobe
use:

| Desired access | Mode | Forwarded |
|---|---|---|
| `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION` or `PROCESS_CREATE_THREAD`, or the full `0x001F_FFFF` all-access mask | 2 (ATTACH) | Always |
| `PROCESS_VM_READ` alone | 1 (READ) | Only from a requester whose image is not OS-shipped by path |
| Query-only | -- | Never |

Verified on Windows Server 2022: a PowerShell `0x0410` open leaves no
event, and a `0x0438` open on the same target is recorded with mode 2.

The all-access part of the first row no longer holds: every spelling of the
blanket ask grades READ since 2026-09-29 (see below). The in-code doc comment
on `audit_record_callback` states the forwarding rule as the table does:
query-only masks never, READ-grade opens except from OS-shipped requesters,
ATTACH-grade opens whatever the requester's path.

### 59be337 (2026-09-08) -- layout-aware Kernel-Process start decoding

Before: the decoder scanned for a printable ANSI run immediately after
`ExitStatus`, which lands inside `DirectoryTableBase`, so every process started
after the sensor had an empty image path and name. Only the snapshot-primed
table carried paths. Measured on Windows Server 2022 with the
`process_events_monitor` example: `exec_with_path` = 0 of 5, so a task-access
event from a process started after the session named no requester image.

`src/etw_process_payload.rs` is a new pure module, host-testable on macOS and
Linux, that decodes MOF `Process_V3` / `Process_V4`: pointer size from
`EVENT_HEADER_FLAG_32_BIT_HEADER`, the `Flags` field only from V4, the variable
`object(SID)` field (pointer-sized `PSID`, or `TOKEN_USER` header plus a SID
whose length follows from `SubAuthorityCount`), then `ImageFileName` (ANSI) and
`CommandLine` (UTF-16LE).

`ImageFileName` is usually a bare `image.exe`, so the full path comes from the
command line's first token when that token's basename matches the image name
(`image_path_from_command_line`), or from `QueryFullProcessImageNameW` while the
process is still alive. The old printable-run heuristics remain as a fallback
for layouts not yet seen. After the fix the same host reports `exec_with_path` =
8 of 8 and task-access targets resolve.

### 8e5b85c and 7a644b0 (2026-09-08) -- one file, one identity

Two halves of the same problem: the same file reaching the attribution table
under two spellings.

`normalize_win_path` (`src/win_path_normalize.rs`) is the ETW half. It strips
`\\?\` and `\??\`, rewrites `\Device\HarddiskVolume<N>\` to a drive letter via a
cached `QueryDosDeviceW` table (refreshed on an unknown volume, left verbatim
when no drive maps), folds 8.3 short-name directories to their long form, then
lowercases and collapses separators. Only paths containing `~` pay the
filesystem call, and since 28bdcea (2026-09-27) only for the directory prefix:
the file's own name is never resolved, because resolving the whole path opened
a file its producer was still writing and made the producer's replace or
rename fail. Shallow directories (profile and program directories) are cached
per thread; deeper aliases name transient directories and are resolved each
time. ETW records the spelling the writer opened, and `%TEMP%` is often a
short name (`C:\Users\RUNNER~1\...` on a GitHub Actions host), so before the
fold the long-form lookup missed and a file written there lost its writer.
Verified on Windows Server 2022: a PowerShell write through the short-name
directory is found by the long-form lookup, before and after a second reader.

The complementary half is in `fim.rs`: `notify` reports the spelling the writer
used, and downstream identity (finding keys, dedup, the attribution table) is by
path string, so the same file reached consumers as two files, one of them
without a writer. Windows event paths have their
short-name directories folded to the long form with the same
`fold_short_names`; the file itself is not opened (the `canonicalize` call
this replaced on 2026-09-27 did), and an 8.3 alias of the file's own name
stays as it is.

### 306bb61 and 7d4ada3 (2026-09-08 / 2026-09-09) -- the OS-shipped mark is a pre-filter

`is_os_shipped_windows_image` matches three roots: `<drive>:\windows\`, `C:\Program
Files\Windows Defender\`, and `C:\ProgramData\Microsoft\Windows Defender\`. csrss,
lsass, svchost and Defender's MsMpEng open effectively every process with
`VM_READ`, and Windows delivers no in-message signing fact the way ES does, so
this path check exists to keep that constant background out of the ring.

Its only use is that pre-filter: a READ-grade open by an OS-shipped requester is
dropped, an ATTACH-grade open is forwarded whatever the requester's path. The
mark rides the wire on its own field, `ProcessEvent.platform_path_marked`, and
`is_platform_binary` stays `None`, because a path is not a kernel fact. A
consumer that needs the requester's publisher measures it (`WinVerifyTrust`
with a catalog lookup) rather than reading the mark as a signing fact.

Since 20c1e82 (2026-09-25) the first root has an exception: the subtrees of
the Windows directory that a standard user can write to without elevation
(`USER_WRITABLE_WINDOWS_SUBTREES`) are not OS-shipped. A binary dropped there
is under `%SystemRoot%` but its path vouches for nothing, so its opens always
reach the ring; before, a READ-grade open by such a binary was pre-filtered
like the system's own.

### 7b23842 (2026-09-08) -- the writer is not the last reader

Before: every `FileIo/Create`, read-only opens included, overwrote the
attribution entry, so the last reader of a file became its recorded writer: the
file monitor's own hash read of a freshly written file replaced the real writer
with the monitoring process.

Now:

| Event | Action |
|---|---|
| `FileIo/Create` with a creating or truncating disposition (`FILE_SUPERSEDE`, `FILE_CREATE`, `FILE_OVERWRITE`, `FILE_OVERWRITE_IF`, read from the top byte of `CreateOptions`) | Record the attribution immediately |
| `FileIo/Create` with any other disposition | Remember the path against the kernel `FileObject` pointer; record nothing |
| `FileIo/Write` on a remembered `FileObject` | Record the attribution now |
| `FileIo/Cleanup` or `FileIo/Close` | Evict the remembered `FileObject` |

The remembered-object map is thread-local to the trace thread (only that thread
touches it). At this commit it held every open on the machine, 16,384 entries
with a 120 s TTL applied when the bound was reached; b1d7b8c and 4ef574c below
describe the table as it is today (`etw_fileio_payload::FileObjectPaths`).

The requested disposition still decides for these two tables at HEAD: the
session receives the open's initiation, so a creating or truncating open is
recorded as a write without the open's outcome being known.

`examples/etw_file_writers.rs` was written to check this on a real host: it
starts the session, has one PowerShell child create and write a temp file
through the 8.3 short spelling of its directory, then a second PowerShell child
only read it via the long form, and exits 0 only if both lookups name the same
pid and `powershell.exe`.

```
cargo build --example etw_file_writers --features etw,examples
target\debug\examples\etw_file_writers.exe
```

The example predates the watch-root confinement (0f42307 below) and was not
updated for it: it publishes no roots, and with no roots installed
`record_file_actor` records nothing, so its lookups have nothing to find until
it calls `fim_attribution::set_roots` on its probe directory. It also ends with
`std::process::exit` without calling `l7_etw::shutdown()`, which leaves both
sessions running (see 2026-09-29 below). `examples/etw_file_deletes.rs` starts
a `FimWatcher`, which publishes the roots, and calls `shutdown()` before it
exits: use that one for an end-to-end check.

### 2026-10-06 -- deletes and renames carry their actor

Before: `handle_fileio_event` read Create, Write, Cleanup and Close and dropped
every other opcode, and `fim` never looked a non-sensitive delete up (the only
table it had named writers). Every Windows delete reached consumers with a
null process. For example, `git worktree add` into a `mktemp -d` directory and
`git worktree remove` 180 ms later: the creates carried `git.exe`, the deletes
of `tests\__init__.py`, `tests\test_app.py` and `.github\workflows\ci.yml`
carried nothing. macOS (Endpoint Security UNLINK / RENAME carry their actor)
attributed the same case.

What the kernel sends, measured on Windows Server 2022: a
delete (`DeleteFileW`, `RemoveDirectoryW`, git's `unlink` / `rmdir`,
PowerShell `Remove-Item`) is one `FileIo/Delete` (70, `FileIo_Info`, the
`FileObject` of the open that asked for it, `InfoClass` 64
`FileDispositionInformationEx`) plus one `FileIo/DeletePath` (79,
`FileIo_PathOperation`, the same request with the NT path). A rename is
`FileIo/Rename` (71, the object, i.e. the old name, `InfoClass` 10) plus
`FileIo/RenamePath` (80) whose `FileName` is the new name. An open with
`FILE_DELETE_ON_CLOSE` deletes with neither: the file goes when the opener's
last handle closes.

Now:

| Event | Action |
|---|---|
| `FileIo/Delete`, `FileIo/Rename` | Record the remembered `FileObject`'s path in the namespace table |
| `FileIo/DeletePath` | Record its path in the namespace table |
| `FileIo/RenamePath` | Record the old name (the object) and the new name; the object now names the new path |
| `FileIo/Create` with `FILE_DELETE_ON_CLOSE` | Record the path in the namespace table (and as a write when the disposition writes) |

`fim` asks the namespace table, and only it, for a delete or a rename while the
session runs: at event time, again through the deferred worker (2 s and 8 s,
sensitive events included), and in the drain-time backfills, which group a
path's writes and its deletes or renames apart. Never the writer table, the
attribution cache or the open-handle probes: those name whoever wrote or holds
the file. Without the session the previous behaviour stands (non-sensitive
deletes are not looked up).

`examples/etw_file_deletes.rs` checks it end to end with a `FimWatcher`: a
`git worktree add` / `git worktree remove --force` of a scratch repository in
`%TEMP%`, then PowerShell creating a tree, `Rename-Item`, `File.Replace`, a
`DeleteOnClose` file and `Remove-Item -Recurse`. It asserts every delete and
rename is attributed, to the pid of the process that ran the command (the
remover, not git's checkout child that wrote the files), and that no write is
given to the remover. Same scenario on that host:

| | Delete | Rename | Create | Modify |
|---|---|---|---|---|
| Before | 0/17 attributed | 5/6 (from the writer table, the new name unattributed) | 17/17 | 40/40 |
| After | 17/17, all to the remover's pid | 6/6 | 17/17 | 37/37 |

```
cargo build --example etw_file_deletes --features etw,fim,examples
target\debug\examples\etw_file_deletes.exe
```

### 0f42307 (2026-09-10) -- attribution confined to the FIM watch roots

The FileIo session sees every file event on the machine, and every one of them
used to become an attribution entry. The only reader of that table is
`fim::kernel_table_attribution`, which is only ever asked about paths under a
FIM watch root, so on a build machine the table filled with thousands of entries
a minute that expired unread after their 30 s TTL, each costing two string
allocations and a map insert.

`src/fim_attribution.rs` is the always-compiled module that holds the roots and
answers "will anyone ever ask about this path". It is deliberately not behind
the `fim` feature: the sensors that consult it are gated on `endpointsecurity`
and `etw`, which are independent features, and a predicate that vanishes under a
`#[cfg]` stops confining anything. The FIM watcher publishes the roots on start
and withdraws them on stop. Since 7e65749 (2026-11-11) a publication has a
generation: the watcher publishes with `set_roots_with_record_only`, keeps the
generation it returns, and `stop` calls `clear_roots_if` with it, so a watcher
that stops leaves in place the roots a watcher started after it published. The
readers are the sensor callback threads, which must never block: the roots
are a lock-free `ArcSwap` snapshot.

On Windows the predicate must canonicalize through `win_path_normalize` before
matching, because the watcher registers the Win32 form while ETW reports the NT
object path and `%TEMP%` is often a short name. Without that step the writes
of a package install under `%TEMP%` lost their attribution.

The commit message records that this is not a helper-CPU fix: on a release build
the FIM path already reported 0 ms per batch with the helper idling at 6-12%.
It removes work that was never read.

### 2026-09-29 -- every PROCESS_ALL_ACCESS spelling grades READ; the raw mask rides the event

On 2026-09-18 the blanket ask stopped grading ATTACH, but only for the exact
Vista value `0x001F_FFFF`. .NET asks for the legacy `0x001F_0FFF`
(`STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFF`), so a .NET `Process.Handle`
open (Chocolatey's, for one) was still forwarded as ATTACH. Masks
spelled only in generic or special rights graded query-only and were never
forwarded. The grading (`task_access_mode_for_desired_access`) is now a pure,
always-compiled function, unit-tested on every host, and `ProcessEvent` carries
the raw mask as `task_access_mask`.

Measured on Windows Server 2022 with `process_events_monitor` and a
.NET Framework probe opening a live `ping.exe` (the kernel reports the mask as
the caller passed it, before generic mapping):

| Open | Mask reported | Mode now |
|---|---|---|
| .NET Framework `Process.Handle` | `0x1f0fff` | 1 (READ; was 2) |
| pwsh 7 (.NET) `(Get-Process).Handle` | `0x1f0fff` | 1 (READ; was 2) |
| `Process.MainModule` | `0x410` | 1 |
| `OpenProcess(0x1FFFFF)` | `0x1fffff` | 1 |
| `OpenProcess(VM_WRITE \| VM_OPERATION)` | `0x28` | 2 |
| `MAXIMUM_ALLOWED` / `GENERIC_ALL` / `GENERIC_READ` | `0x2000000` / `0x10000000` / `0x80000000` | not forwarded (graded 1 by this commit, withdrawn the next day) |
| `GENERIC_WRITE` | `0x40000000` | not forwarded (graded 2 by this commit, withdrawn the next day) |
| `PROCESS_QUERY_LIMITED_INFORMATION` | -- | not forwarded |

255512d (2026-09-30) withdrew the expansion of the generic and special rights.
Forwarding masks spelled only in `GENERIC_*` rights or `MAXIMUM_ALLOWED` filled
the stream with benign helper processes on an idle Windows host, so
`task_access_mode_for_desired_access` grades the specific process rights only.
The alignment of the legacy
`0x001F_0FFF` with the Vista value stays.

`PROCESS_DUP_HANDLE` alone is not graded either. 20c1e82 graded it ATTACH on
2026-09-25 and 8d6e6c3 withdrew that the same day: the kernel's own System
process duplicates handles out of services all the time, which made an idle
host a constant source of ATTACH-grade events. With `PROCESS_VM_READ` the mask
is a READ like any other.

### 2026-09-29 -- the sessions stop with their process

ETW sessions are kernel objects: they outlive the process that started them.
The sessions lived in a static `OnceCell` with no stop path, so after the host
exited the NT Kernel Logger kept producing process, TCP/IP and FileIo events
for no consumer, and stayed taken, until the next EDAMAME start or a reboot.
A Windows Server 2022 host showed it on 2026-09-29: both `NT Kernel Logger` (keywords
`process,net,fileio`) and `EDAMAME-KernelAuditApiCalls` were running with no
EDAMAME process on the host.

`l7_etw::shutdown()` (a no-op off Windows / without `etw`) stops both
sessions, idempotently and for good in that process; `is_available()` reads
false afterwards. It stops by the handle this process's `StartTraceW` returned,
and only while that session is still ours: a session another EDAMAME process
has since started under the same name is left alone. A session that was
starting while `shutdown` ran stops itself. Kernel session end also clears
`is_available()`, whoever ended it.

`init` registers `shutdown` with the CRT exit hook (`atexit`). That covers a
host whose `main` returns (the helper service returns once the SCM stops it)
and a DLL being unloaded. `std::process::exit` calls `ExitProcess` directly and
skips the hook: such a host calls `shutdown()` on its way out.

Measured on that host with `process_events_monitor`: returning from `main`
left no EDAMAME session behind (`logman query -ets`); `--hard-exit`
(`std::process::exit`) left both running; `--shutdown --hard-exit` left none.

### 6ba627f (2026-10-05) -- the processes already running are reported

Before: the kernel session starts when its host first needs it, not at boot,
and a process started before it has no Process/Start in the stream. The
process table knew such a process from the `sysinfo` snapshot, but the ring
held no record of it, so the ancestry of everything it started afterwards
stopped one step short of it.

Now: the NT Kernel Logger runs down every running process as a session starts
(`Process/DCStart`, opcode 3, the Process/Start payload), and
`handle_process_rundown` pushes each one as `ProcessEventKind::Running`. It has
its own counter and is not an exec, so the exec counters still count the live
stream only.

A running process's parent pid is its creator's, recorded at creation and
never updated: the creator may have exited long ago and its pid gone to a
later process. The event names the parent, pid and image, only when the
process holding that pid now is no younger than the child, both creation times
read from the kernel (`running_parent_verified`). Otherwise, or when either
time cannot be read, it names none. The process table takes the rundown's
record only for a pid it does not hold yet.

Measured on Windows Server 2022 with `process_events_monitor` (commit
message): the rundown reported 162 running processes, 154 of them with a
verified parent, and the replayed ancestry of a process started under an
interpreter that predates the session went through that interpreter up to its
own ancestors, where it had stopped at the process's direct parent before.
The example gained `--chain` (an interpreter started right after a sibling
exits, so it often takes that sibling's pid) and `--dump` (the ring as JSON
lines).

### 980e253 (2026-10-06) -- cold credential opens are remembered

Before: a credential file read and closed between two open-file polls left no
trace on any platform. Now the FileIo/Create handler hands opens of cold
credential paths, reads included, to the bounded per-process table of
`credential_opens.rs`, ahead of the write-disposition logic of the attribution
tables. macOS and Linux feed the same table from their own sensors. See
"4. Cold credential opens" above for the filter and the bounds.

### 2026-10-07 -- a bare image name takes its program image path

`Process/Start` names an image by its bare `ImageFileName`. The full path came
from the command line's first token or from a live kernel query, so a process
started by bare name (`wmic ...`) and gone before its Start event was handled
kept `WMIC.exe`: its opens reached the ring under a bare name, with no path
to say which program it was.

Session A now takes `EVENT_TRACE_FLAG_IMAGE_LOAD`. The first program image
(`.exe`) mapped into a process is its own, logged as the process is created,
with the full NT path:

- `handle_image_load` keeps it per pid (`PROGRAM_IMAGES`, at most 8192
  entries, pruned past 120 s).
- A process-table entry of the same process that has only a bare name takes
  it, and so does Process/Start when its own name is bare.
- The audit thread resolves a bare-name requester the same way. While the
  record is not in yet (the two sessions deliver out of order), the open
  waits up to 2 s for it, then goes as it is. The waiting opens are a queue
  of at most 512, looked at on each audit event; beyond that the oldest goes
  as it is.
- "The same process" means the same pid and a creation within 1 s; an unknown
  time never matches, and a bare name of another image is never replaced
  (`etw_process_payload::{same_process_creation, kernel_image_path_upgrades}`).
- The audit path's parent is now verified like the Exec path's: only a
  process created before the requester names it.

The Kernel-Process manifest provider's ProcessStart would carry `ImageName`
and `CreateTime` directly, but Windows 11 build 26200 delivers none to a user
session (logman with every keyword: event ids 3-8, 10 and 21 only).

Measured on Windows Server 2022, against the commit before the fix (HEAD):

- A ~2 ms native opener launched 25 times by bare name: HEAD forwarded 3 opens
  as bare `tinyopen.exe`; the fix forwarded 2 with the full path and none bare.
- `tasklist /M` launched by bare name: HEAD forwarded 2 of 30 opens as bare,
  unmarked `tasklist.exe`; the fix forwarded none bare (the resolved ones are
  OS-shipped and dropped as background).
- The kernel session lost no buffers. It wrote 104 buffers in its first 8 s
  against 52, the extra mostly the image rundown at session start.

### b1d7b8c (2026-11-03) -- the file-object table keeps only watched paths

Before: every FileIo/Create on the machine took a slot in the table that
gives a later FileIo/Write, Delete or Rename its path, and a full table
refused the newest object, the one about to be written. On a busy host the
write or rename that followed found no path. Measured on a Windows host on
2026-11-03 (commit message): 2,168 of 2,186 writes to a browser's profile
store were attributed, the misses being its write-temp, rename-over, delete
sequence, and each miss reached consumers as a write with no writer.

| | Before | Now |
|---|---|---|
| Objects remembered | Every open | Only opens of a path `fim_attribution::is_attributable` accepts, the only paths a lookup ever asks about |
| Capacity | 16,384 | 65,536 (`FILE_OBJECT_MAX_ENTRIES`) |
| Full table | Entries older than 120 s go; if it is still full, the new object is refused | Entries older than 120 s go; if it is still full, the oldest tenth goes and the new object gets its entry |

### 2027134 (2026-11-04) -- the ring holds 16,384 events

`PROCESS_EVENT_RING_MAX` went from 8,192 to 16,384. The ring is a window for
the consumer's cadence, and under a flood of repeated task-access events it
turned over in about 27 s (commit message, a macOS host), faster than its
consumer drained it, so the exec records of short-lived processes were evicted
unread. The same commit coalesces repeated task-access events per requester,
target and mode per minute, in the macOS Endpoint Security sensor only. On
Windows the bound is all that changed: the audit session pushes every open it
forwards.

### 94327f6 (2026-11-09) -- the session reports whether it started

Before: `init` slept a fixed 500 ms, read the `available` flag once and froze
`init_status` from it. A session slow to reach `OpenTraceW` was reported
unavailable for the life of the process even though it came up shortly
afterwards, and a session that ended later was still reported enabled.

Now the session thread reports its outcome to `init` over a channel: `true`
once the trace is open and consuming, `false` when the thread gives up before
that, returns or unwinds without reporting, or could not be spawned. `init`
waits up to 3 s for it (`SESSION_START_WAIT`) and logs what it learnt; past
the wait it logs that the session is still starting. `init_status()`, and
`etw_support()` with it, compute their text from the live flag each time they
are read, so the status follows a session that opens late and one that ends.

### 2026-11-10 to 2026-11-14 -- the FileIo session feeds the store-writer record

Before: the FileIo stream fed the two attribution tables and the
credential-open record, each a lookup table whose entries expire. Nothing
kept, per file, which processes had operated on it. Now it also feeds
`store_writers.rs` for the files of the published stores (see "5. The
store-writer record" above). What each commit added on the Windows side:

| Commit | Date | Change |
|---|---|---|
| 3f348ac | 2026-11-10 | `store_record` from the FileIo handler: opens by their create disposition, writes, deletes, renames; `FileIo/SetInfo` (69) decoded by information class; the session's `RT_LostEvent` class counted and reported as lost events |
| 69b8379 | 2026-11-10 | A third class of watch roots, the stores: a store root no watch root covers is published to the sensors as record-only, and the directory watcher notes a store file's change for the record's reader |
| 93a5fe2 | 2026-11-11 | An open is a creation only when the kernel states that a file was created (`OpenResult`); see below |
| 9adb115 | 2026-11-12 | The removal and renaming of store directories (`note_tree_changed`); the end of a session recorded as lost events; the process's start through the conversion every reader shares |
| 082b601 | 2026-11-13 | The session's delivery time (`note_delivered_through`); a directory renamed into a store is a gap of that store (`note_tree_moved_in`) |
| 8f822cf | 2026-11-14 | Delivery is recorded, and the renamed-in path looked at on disk, only while stores are published |

93a5fe2 deserves its own before and after. Until then `store_ops_for_open`
read the requested disposition alone: `FILE_CREATE` was a creation, the
superseding and overwriting dispositions a truncation. But `FILE_CREATE`,
`FILE_OPEN_IF` and `FILE_OVERWRITE_IF` are requests, and the same request
creates one file and opens another. The function now takes the kernel's
statement of what the open did as `Option<OpenResult>` (the information value
of the open's completion):

| Statement | Operation |
|---|---|
| Created | `CREATE` |
| Superseded, overwritten | `TRUNCATE` |
| Opened as it was | Nothing |
| None | `TRUNCATE` for `FILE_SUPERSEDE`, `FILE_OVERWRITE` and `FILE_OVERWRITE_IF`; nothing otherwise, never a creation |

The commit added no kernel flag and no opcode. The session still takes
initiation events only, the event it receives for an open carries the request,
and `handle_fileio_event` calls `store_ops_for_open(options, None)`: the last
row is the only one the Windows sensor reaches today. The attribution tables
are unchanged by this commit and still record a creating or truncating
disposition as a write.

### cd07651, 722e8de and ee151c4 (2026-11-11 to 2026-11-13) -- an event carries its process's kernel start

Before: a ring event identified its process by pid and by `timestamp_ms`, the
time of delivery. Windows recycles pids quickly and a session delivers up to a
second late, so two events with one pid could be two processes and nothing on
the event told them apart.

| Commit | Date | Change |
|---|---|---|
| cd07651 | 2026-11-11 | `ProcessEvent.process_start_ms`: the process's creation time from `GetProcessTimes`, in milliseconds since the Unix epoch, through one conversion (`process_events::filetime_unix_ms`). `process_events::process_start_ms(pid)` is the same reading for any other component that names a process by pid and start. `creator_verified` on an `Exec`: whether the process that raised the Process/Start is the parent its payload names |
| 722e8de | 2026-11-12 | A second start field in Unix seconds, added for the macOS sensor the same day, is removed again: one start per event, in milliseconds, on every platform |
| ee151c4 | 2026-11-13 | The creation time is read at callback time, when the pid may already have been handed out again: it is kept only within a tolerance of the event's own timestamp (`start_matching_event`), and is unmeasured otherwise |

Which events carry what is in "3. The process-events ring" above.

### 4ef574c (2026-11-21) -- an open is the truth about its FileObject address

A FileObject address names one file object at a time, and the kernel reuses
it as soon as the object is freed. With b1d7b8c an open of a path outside the
roots left the table alone, so an entry whose close the session missed, or
whose close was delivered before the rename that recorded it again (real-time
ETW does not order events across processors), outlived its object. The next
process to get the address for a file of its own then had every write through
it credited to the old path, for hours, because the table evicts by age only
when it is full. It was seen as two unrelated services named as the writers of
a browser's profile files.

The table is now `etw_fileio_payload::FileObjectPaths`, pure and tested on
every host:

| Event | Effect on the address's entry |
|---|---|
| Open of an attributable path | Replaces it |
| Open of any other path | Removes it |
| `FileIo/RenamePath` | It takes the new name, or is removed when the new name is not attributable |
| `FileIo/Cleanup`, `FileIo/Close` | Removes it |
| Table full (65,536) | Entries older than 120 s go; if it is still full, the oldest tenth |

## Privilege, deployment and failure modes

Both sessions need Administrator or LocalSystem. `edamame_helper` runs as a
Windows Service under LocalSystem and is the production home of the kernel
session; `edamame_posture` also builds the feature and needs an elevated token
for it to start.

The NT Kernel Logger is system-wide and exclusive. It conflicts with PerfMon,
Xperf and Process Monitor, and with any other flodbadd-linked EDAMAME daemon on
the same host: `init` unconditionally stops any pre-existing session of that
name before starting its own, so the second daemon to start takes the session
away from the first. The private audit session is named
`EDAMAME-KernelAuditApiCalls` and behaves the same way against a stale session
of that name.

Every failure is soft. Nothing panics, nothing retries in a loop, and the rest
of the L7 and FIM paths continue on their own fallbacks.

| Failure | Effect | Status reported |
|---|---|---|
| Session A `StartTraceW` fails | `warn!("ETW StartTrace failed: ... (need Administrator privileges)")`, thread returns, `available` stays false | `Disabled: ETW kernel trace session is not running (needs Administrator)` |
| Session A `OpenTraceW` fails | `error!("ETW OpenTrace failed")`, session stopped, thread returns | Same as above |
| Session A healthy | `available` set true after `OpenTraceW`, the outcome reported to `init` | `Enabled: Windows ETW kernel trace with TCP/IP, Process, and FileIo providers` |
| Session A ends later (`shutdown`, or another controller stopped it) | `ProcessTrace` returns, `available` set false, `info!("ETW kernel trace session ended")`, the end reported to the store-writer record as lost events; nothing restarts the session in that process | The `Disabled:` string from then on |
| Session A loses events | Each `RT_LostEvent` is counted (`lost_event_reports()`) and reported to the store-writer record; the tables and the ring are not told | Unchanged |
| Session B `StartTraceW` / `EnableTraceEx2` / `OpenTraceW` fails | Debug log, session stopped, thread returns; task-access stream absent, everything else unaffected | Not reflected in `init_status` |
| Built on Windows without the feature | No-op stubs | `Not enabled: compiled without 'etw' feature flag` |
| Built on a non-Windows target | No-op stubs | `Not supported: ETW requires Windows` |

`init` no longer decides availability by a fixed sleep (94327f6, 2026-11-09).
The session thread reports whether the trace opened, `init` waits up to 3 s
for that report (`SESSION_START_WAIT`) and logs one line: the `Enabled:` text,
the `Disabled:` text, or "kernel trace session starting" when the thread had
not answered yet. The status text is not stored: `init_status()` computes it
from the live `available` flag on every read, so `etw_support()` follows a
session that opens after `init` returned and one that has ended. It still says
nothing about Session B.

The flag reported by `fim::attribution_cache_stats` on Windows is
`l7_etw::is_available()`, which is Session A only. The same flag is what the
FIM path reads to decide that deletes and renames are measured
(`removal_actor_measured`) and that a temp write waits for the table rather
than being probed, and what `store_writers::sensor()` reports as `active`.

On non-Windows targets, and on Windows without the feature, `l7_etw` compiles a
stub module: every lookup returns `None`, `is_available()` returns false, and the
counters return 0, so no call site needs its own `#[cfg]`.

The sensor cannot pollute its own stream. `query_image_path`, the audit
callback's fallback for a requester or target the process table does not know,
and `process_creation_filetime`, which reads a process's creation time for the
parent checks and for `process_start_ms`, open the process with
`PROCESS_QUERY_LIMITED_INFORMATION` only -- never an ATTACH-grade or VM_READ
right -- and the audit callback drops any event where the sensor's own pid is
either side. FileIo events from the sensor's own pid are dropped too, as are
Process/Start and Process/DCStart events for its own pid, and the
credential-open record ignores the sensor's own pid and image.

## What is not enabled

These are ETW capabilities the module does not use. They are listed so nobody
has to re-derive that from `EnableFlags`, not as a roadmap.

| Capability | Flag / provider | State |
|---|---|---|
| DLL load tracking | `EVENT_TRACE_FLAG_IMAGE_LOAD` | The flag is on (program images, 2026-10-07); library loads are dropped as they arrive. Injected-DLL detection would need them. |
| Registry access tracing | `EVENT_TRACE_FLAG_REGISTRY` | Not enabled. |
| Thread lifecycle and cross-process thread creation | `EVENT_TRACE_FLAG_THREAD` | Not enabled. `PROCESS_CREATE_THREAD` in a `PsOpenProcess` mask is the only thread-injection-adjacent signal collected, and it is graded as ATTACH intent, not as an observed injection. |
| File read/write completion | `EVENT_TRACE_FLAG_FILE_IO` | Removed on purpose, see the section above. The session takes initiation events only, so it never learns what an open did. |
| Disk I/O, page faults, context switches | Various kernel flags | Not enabled. |

## Known limitations

- **The TCP/IP decode branches on event version alone.** `handle_tcp_event`
  treats version <= 1 as the IPv4 payload and version >= 2 as the IPv6 payload,
  without consulting the opcode. Modern kernels emit version 2 for IPv4 TcpIp
  events and use distinct opcodes for the IPv6 variants, so IPv4 tuples can be
  decoded through the IPv6 arm and never match a session key. This is consistent
  with the benchmark result that ETW never supplies the resolution on Windows,
  but it has not been re-measured since the 2026-04 benchmark, so treat the
  connection table as unproven rather than as known-broken.
- **The connection table has no TTL.** Entries are removed when the owning
  process's Process/End event arrives. A missed End event leaks a row until the
  daemon restarts.
- **A short-lived requester can lose its identity.** The PsOpenProcess event
  arrives on Session B, the requester's Process/Start and Process/End on
  Session A, and each session flushes on its own timer. A requester that exits
  within about a second can leave the process table (its End handled first)
  before its open is handled, and the kernel query fails as well: the edge
  carries an empty image (measured 2026-09-29 on Windows Server 2022: every
  open by a .NET probe that exits at once, and a pwsh one-liner; 22 of 25
  opens by a ~2 ms native probe on 2026-10-07). A requester whose Start was handled after it exited
  used to keep a bare image name; it now takes its program image path (see
  2026-10-07 above).
- **The remembered `FileObject` table is thread-local.** That is correct today
  because one trace thread delivers all FileIo events, and it is not safe to
  assume if a second consumer thread is ever added.
- **A write through an object the table does not hold has no path.** The table
  keeps only objects opened on an attributable path while the session and the
  roots were in place: an object opened before the session started, or before
  the file monitor published its roots, is not in it, and neither is one the
  full table evicted. Its writes, deletes and renames by object are dropped;
  a `FileIo/DeletePath` and the new name of a `FileIo/RenamePath` name their
  file and do not depend on the table.
- **An open's outcome is not observed.** The session receives the initiation of
  an open, not its completion. The attribution tables record a creating or
  truncating disposition as a write whether or not the open succeeded, and the
  store-writer record never carries a creation from Windows (see 93a5fe2
  above).
- **Lost events reach the store-writer record only.** An `RT_LostEvent` is
  counted and tells that record its rows are complete from then only. The
  process table, the connection table, the attribution tables and the ring
  are not told: a lost Process/End leaves its rows in place, and a lost write
  is a Tier 1 miss.
- **Task-access events are not coalesced on Windows.** Every forwarded open is
  one ring event, so a requester that opens the same target repeatedly takes
  one slot per open. Only the pre-filter of READ-grade opens by OS-shipped
  requesters reduces that.
- **`file_event_stats()` is always 0 on Windows.** The counter it reads
  (`FileEventCounters::create_received`) is never incremented by this backend.
  `file_attribution_count()` is the number to watch.
- **The sessions stop at exit only on a normal exit or an explicit
  `shutdown()`.** A host that ends with `std::process::exit` without calling
  `shutdown()`, or that is killed, leaves both sessions running until the next
  EDAMAME start stops them (see 2026-09-29 above). `shutdown` is final: nothing
  restarts ETW in that process.

## Troubleshooting

### "ETW StartTrace failed"

The process is not elevated, or another tool holds the NT Kernel Logger. Check
for PerfMon, Xperf, Process Monitor, and for a second EDAMAME daemon with the
feature built in. `logman query -ets` lists live sessions.

### File attribution returns nothing

1. Confirm Session A is up: `etw_support()` should report the `Enabled:` string.
   The text is computed when read, so ask again a few seconds after start
   rather than trusting the first answer.
2. Confirm the FIM watcher has published roots. With no roots installed
   `fim_attribution::is_attributable` is false for every path and nothing is
   recorded at all: `fim_attribution::roots_generation()` is 0 and
   `file_attribution_count()` stays 0. (`file_event_stats()` is no help: it
   is always 0 on Windows.)
3. Confirm the path is under a watch root, after normalization. A path that
   normalizes outside the roots is dropped before any work is done.
4. Remember the 30 s TTL: a lookup for a file written a minute ago returns
   `None` by design.
5. Remember what records a write: a creating or truncating open, or a
   FileIo/Write on an object whose open the session saw after the roots were
   published. A handle opened before that writes without a record.
6. Check `l7_etw::lost_event_reports()`. A count that moves means the session
   dropped events before the consumer read them.
7. Reproduce in isolation with `examples/etw_file_deletes.rs`, which starts a
   `FimWatcher` on a probe directory. `examples/etw_file_writers.rs` prints
   both the write path and the lookup path but publishes no roots, so as
   written it finds nothing (see 7b23842 above).

### No task-access edges

1. Session B failures only log at debug level. Raise the log level and look for
   `ETW audit-api-calls session open` on success, or
   `ETW audit-api-calls session not started` / `provider not enabled` /
   `OpenTrace failed` on failure.
2. The first 12 audit events are logged at info with their id, opcode and a
   32-byte payload preview. If those lines appear but no edge does, the payload
   shape on that kernel is the thing to check.
3. Query-only opens are never forwarded, nor are masks spelled only in generic
   rights or `MAXIMUM_ALLOWED`, and READ-grade opens from requesters under
   `%SystemRoot%` (its user-writable subtrees excepted) or the Defender roots
   are dropped as background. Drive the check with an explicit `0x0438` open,
   not a `0x0410` one.
4. `examples/process_events_monitor.rs` prints ring counters and up to 32
   task-access edges with their mode and raw mask (`--show-requester a,b`
   keeps only requesters whose name or path contains one of the texts):
   `cargo run --example process_events_monitor --features etw,examples -- --seconds 20`

### Connection table empty

Expected. See the known limitation above; `netstat2` resolves those sessions and
records them as `ExactMatch`.

## Code structure

```
flodbadd/
  src/
    l7_etw.rs                 # Both sessions, their tables, both callbacks (Windows)
    etw_fileio_payload.rs     # Pure FileIo decoder, open and set-info mapping, FileObjectPaths
    etw_process_payload.rs    # Pure MOF Process_V3/V4 and Image/Load decoder, process identity predicates
    win_path_normalize.rs     # Canonical Windows path form shared by ETW and FIM
    fim_attribution.rs        # Watch-root and record-only-root confinement, shared with the macOS ES sensor
    fim.rs                    # FIM watcher, tiered attribution, Windows path folding
    process_events.rs         # Bounded cross-platform process-event ring, process start
    credential_opens.rs       # Cold credential opens per process (fed by FileIo/Create)
    store_writers.rs          # Per-file record of the processes that operate on store files
    l7.rs                     # L7 resolution dispatch (eBPF -> ETW -> ES -> netstat)
  examples/
    etw_file_writers.rs       # Writer-vs-reader attribution check (publishes no roots, see 7b23842)
    etw_file_deletes.rs       # Delete and rename attribution through a FimWatcher
    process_events_monitor.rs # Ring counters, event rates, task-access edges, --chain, --dump
```

The module uses the `windows` crate's raw Win32 ETW APIs directly (`StartTraceW`,
`ControlTraceW`, `EnableTraceEx2`, `OpenTraceW`, `ProcessTrace`, `CloseTrace`,
`EVENT_RECORD` callbacks). No external ETW helper crate.

## Related documentation

- [L7.md](L7.md) -- L7 resolution across all platforms, including where ETW sits
- [EBPF.md](EBPF.md) -- Linux counterpart
- [ENDPOINTSECURITY.md](ENDPOINTSECURITY.md) -- macOS counterpart, and the file
  attribution table this one mirrors
- [ETW event tracing portal](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)
- [NT Kernel Logger constants](https://learn.microsoft.com/en-us/windows/win32/etw/nt-kernel-logger-constants)
