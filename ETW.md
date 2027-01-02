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
| `EVENT_TRACE_FLAG_IMAGE_LOAD` | Image Load (10); the DCStart rundown and Unload are ignored | The program image (`.exe`) of each new process, by pid: the full path of a process its Start event names by a bare image name (see "The process behind an operation" below) |

On a kernel-logger session the `EnableFlags` bitmask is what selects the
providers. The module additionally calls `EnableTraceEx2` for the TCP/IP and
Process provider GUIDs and ignores both results.

Both sessions stamp events with the performance counter (`ClientContext`
1) and are opened with `PROCESS_TRACE_MODE_RAW_TIMESTAMP`: each callback
converts the counter reading against the system clock as it reads at delivery
(`qpc_to_filetime_now`, `at_system_time`), so every event time is on the
clock the file monitor stamps its notifications with (see "2026-12-03 --
event times on the present system clock" below).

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
the actor. `record_file_attribution` adds `(pid, process_name, process_path,
recorded_at)`, with the operation's kernel time, to the records the file
attribution table keeps for the canonical path (`PathActorRecords`, the
newest `ACTOR_RECORDS_PER_PATH` operations, sorted by kernel time). Deletes and
renames go to a second table of the same shape, the namespace table, so a
delete never takes the file's writer and a write looked up after its file is
gone never takes the remover (see "2026-10-06 -- deletes and renames carry
their actor" below). The payloads are decoded by `src/etw_fileio_payload.rs`,
which is pure and unit-tested on every host.

A lookup for a file event (`file_writer_at`, `file_namespace_actor_at`) takes
the operation nearest before the event's time, the moment its notification
reached the monitor (`fim::ReceiptQueue`), never one the
kernel saw after it (`record_explains_event`, with `EVENT_TIME_SLACK_MS` for the
two clocks). `get_file_attribution` and `get_file_namespace_attribution` still
answer with the latest operation.

**The creation of a file.** An open that asks for the file "or a new one"
(`FILE_OPEN_IF`) writes nothing to a file that is there, so it is not a write in
the table above. The runtime of Git for Windows creates every file with it, and
so does an append in the C runtime. Such a file can have its first write later:
seconds later for a log created empty, never for a marker, and tens of
milliseconds later when the shell opens the file and the program that fills it
has to start first. These opens go to a third table, the creation
table, read for the creation of a file that is not sensitive only
(`file_creator_at`, in the deferred lookup):

- the notification says that a file came to exist, and the first such open of
  the path in the second before it, after the path was last removed, found none:
  its process created the file (`creation_behind`);
- a write after that open and within the clock slack still answers, as before:
  the program that fills the file at once (`creation_or_write`). A write before
  the open is a write of the file that had the path before;
- when two processes opened the path that way in that second, or more opens came
  than are kept, no one is named: the session reads the request, and the first
  one can have been refused.

**The process behind an operation.** The kernel logger has one buffer per
processor, so a process's start, its image, its operations and its end are read
in any order, and a pid can be handed out again within a second. The session
therefore keeps, per pid, the starts, the ends and the program images it read,
each with its kernel time (`etw_pid_lives::PidLives`, at most 8,192 pids, four
processes each), and a lookup names the process that had started last under the
pid when the operation happened, with what is known of it when the lookup runs:

- its path is the one Windows gave for the running process, else the first
  program image mapped while that process held the pid, within a second of its
  start and under the file name the start gives. A program mapped later in the
  same process is not its image;
- without that image it has its bare file name, and no path;
- an operation after the last known process of the pid ended belongs to a later
  process whose start has not been read: `pid-N`, no path. A handle closed after
  the end is the ended process's, as the kernel closes what it left open;
- a process older than the session has what the process table had when the
  operation was read (`record_file_attribution`: the table's image, or `pid-N`
  when the process in the table started after the operation).

A path is never taken from another process: a lost or unread event leaves it out.
`Process/End` removes the process table's entry only when that process had
started by then. The module is pure; its tests read the events of two programs
under one pid in every order (`etw_pid_lives`).

| Property | Value |
|---|---|
| Max entries | 50,000 paths, `ACTOR_RECORDS_PER_PATH` (8) operations each |
| TTL | `ETW_FILE_TABLE_TTL_SECS` (30 s; enforced on prune and again on read) |
| Prune cadence | every 1,000 inserts |
| Reader | `fim::kernel_table_attribution_for`, Tier 1 of the Windows attribution ladder (writes: file attribution table; deletes and renames: namespace table) |

The Windows tiers in `fim.rs`:

| Tier | Source | Cost | Requires |
|---|---|---|---|
| 1 | ETW file attribution table (a write) or namespace table (a delete, a rename) | Map lookup | `etw` feature + a running session |
| 2 | In-memory attribution cache (positive or negative, path-keyed, no pid) | Map lookup | An earlier probe of the path |
| 3 | The file system's own list of the processes holding the path open (`NtQueryInformationFile`, `FileProcessIdsUsingFileInformation`, through an attributes-only handle that shares everything) + `sysinfo`, for those processes only (`fim::processes_named`) | One open, one query, one process snapshot | A sensitive event, or no running session |
| 3b | The same query on up to two parent directories, sensitive events only | Up to two more queries | Nothing more |

The watcher's own thread dates each notification as it arrives and hands it
to the thread that handles them, in order (`fim::ReceiptQueue`, 16,384
notifications; past that it waits for room). An event's time is therefore a
few milliseconds after the operation that raised it, however many
notifications of its burst were handled before it. The event's
`last_modified` is when it was handled, which is what an incremental reader
follows.

While the session runs, a delete or a rename is answered by the namespace
table or by nobody, and a temp (non-sensitive) write gets no probe at all:
ETW records the writer at write time, the kernel event is usually delivered
after the directory notification, and the watcher queues a deferred lookup of
the same table at 2 s and 8 s (`FIM_ATTRIBUTION_RETRY_DELAYS_MS`) after the
event that never touches the file. For an event that waited for its handling
the last one comes at least 3 s after it
(`FIM_ATTRIBUTION_AFTER_HANDLING_MS`): its holders were listed then. The deferred lookup (`fim::deferred_lookup_kind`) also runs:

- for a sensitive write whose writer is missing or only a guess: the record
  replaces a guess (`FimEventStore::attribute_measured_actor`), never a
  measured writer;
- for every event answered from a record when it was handled, whatever the
  record's age: the event's own operation may not have been delivered yet,
  and the record read then was the previous operation of the path (a write to
  a store 0.3 s after its owner saved it read as the owner's). A nearer
  record replaces the answer (`FimEventStore::supersede_actor`); an answer
  older than `RECORD_DELIVERY_WINDOW_MS` (`answer_is_provisional`) is looked
  for a second time at 8 s. For a sensitive write the answer is final only
  once the session has delivered past the event (below): on an idle runner a
  write's record was read 2.07 s after it, just after the first lookup, and
  a write 0.3 s after another process's kept that process's name;
- for an event answered from a record, that same record again: the session names
  the process behind it from events it may have read since, so the event takes
  its name and path as they read now. A record without a path at 2 s is looked at
  again at 8 s;
- for an event answered from the path cache (Tier 2): the cache holds the
  name an earlier probe gave the path, and a record of the event's own write
  replaces it. The cached name stays only when no record explains the event
  and no closer is measured.

The lookups wait in the attribution worker in two heaps ordered by when each
is due (`fim::DeferredQueue`), one for sensitive events and one for the rest,
fed by two channels of 2,048 from the notification worker. A due sensitive lookup is
taken before any other, a burst of temp lookups never fills the queue a
sensitive one needs, and what does not fit is dropped and counted
(`fim::deferred_attribution_drops`). Until 2.3.4 the worker scanned its whole
pending list for each lookup it took, which cost about a quarter of a core on
a build's temp churn, and a full channel dropped a sensitive lookup as readily
as a temp one, logged at debug only.

A sensitive write still gets the Tier 3 probe when the notification is handled.
Without a session, the first holder is the writer, as before. While the
session runs, the writer among the holders is chosen once the session has
delivered what happened around the event (`fim::choose_holder`, in the
deferred lookup); until then the first holder stands as a guess
(`writer_inferred`) and is not cached. The holders are judged at the moment
they were listed and against the moment the notification arrived, the closer
at the event's time.

"Delivered" is measured, not assumed. The session handler stamps a
high-water mark with the kernel time of every event it reads, whatever the
provider, less `SESSION_DELIVERY_SLACK_MS` (2 s, two of the one-second buffer
flushes: each processor has its own buffer, so an event is read after every
event more than a flush period older than it;
`etw_fileio_payload::DeliveryMark`, `l7_etw::delivered_through_ms`). A
sensitive write is settled at the first deferred lookup at which the mark is
past the event and its clock slack (`etw_fileio_payload::delivered_past`),
looked at again every second until then (`FIM_SETTLE_RECHECK_MS`), and at the
last attempt (8 s) with whatever the session has delivered. On an idle runner
an operation was read 1.4 s after it happened at the median and up to 2.6 s,
so a decision taken at a fixed 2 s missed the engine's operations through the
writer's object in 3 of 20 runs and named the engine as a measured writer. A
holder named the measured writer before the last attempt is read again then:
one the session now shows holding the file only through another process's
object is replaced (`fim::revise_settled_holder`,
`FimEventStore::revise_holder`) and dropped from the path cache. A user-mode
writer operates through a handle of its own and never reads that way later,
so this direction hides none.

- a holder is a guess only when every operation the session saw it make on
  the file went through a file object another process used first, after
  that object's last handle was closed
  (`etw_fileio_payload::HolderStanding::AnothersObject`,
  `l7_etw::holder_is_a_guess`);
- a holder is a guess too when it opened the file itself, but only after the
  notification had arrived (`HolderStanding::OpenedAfter`,
  `PathAccesses::standing_for_event`): what it did through those objects
  cannot have raised a notification that was already there. A program that
  scans or indexes a file its writer has just closed is one. It must have
  opened every object of the file it held then more than
  `EVENT_TIME_SLACK_MS` after the arrival; one that used the file within
  `RECORD_DELIVERY_WINDOW_MS` before the arrival, kept an older object of it,
  or holds one whose open the session did not see keeps its standing, and so
  does every holder while the record may lack operations on the file since,
  or while the bound on a file's objects dropped one that existed within that
  window (`PathAccesses::dropped_through_us`);
- any other holder that opened the file, was the first seen using one of its
  objects, or used one while a handle to it was open (a handle duplicated or
  inherited from another process) is named as a measured writer, and so is
  one the session never saw operate on the file (a handle older than the
  session, unused since), as before;
- the first holder that is not a guess is named, so the order in which the
  file system lists the holders does not decide. A holder named as a
  measured writer is kept in the path cache (Tier 2);
- when no holder is named that way and no record within the delivery window
  explains the write, the process whose close raised the notification is
  named (`l7_etw::file_closer_before`, `fim::name_closer`). Failing a
  closer, the first holder, as a guess.

The closer arbitrates. An in-place write is notified when the handle that
made it is closed (`FileIo/Cleanup`), and a close of a handle that only read
raises no modify notification. The process whose close came nearest before
the notification, within `RECORD_DELIVERY_WINDOW_MS`, is named as a measured
writer when all of these hold (`etw_fileio_payload::PathAccesses::closer`):

- its close came after the record that answered the event, if one did (a
  record older than the delivery window is often the previous write of the
  path: the event's own write, through a handle older than the session or a
  mapped view, left none);
- no other process closed the file since that record, within the window:
  with two closes, the session cannot tell which one raised it;
- nobody else operated on the file through a handle between its close and
  the notification: its close is the last operation the session saw on the
  file. Operations through an object after that object's last handle closed
  come from a kernel reference (the antivirus filter, the cache) and do not
  count; neither do the closer's own.

A measured closer replaces what the event had: a guess, a cached name, or
such an older record. Otherwise the closer is named as a guess: it replaces a
guess, and an older record of another process (that record no longer stands
for the event), but never a cached name. A closer that is the record's own
process leaves the record as it is. The rule was chosen over the three
alternatives on what the detector raises: naming the older record (released
code) credited a thief's close to the store's owner, which the detector
suppresses as self-access, and an owner's close to whichever process wrote
before; naming nobody turned every close by an owner whose handle predates the
session into an unknown writer of a credential store; naming the closer only
as a guess left `Local State` and `Preferences` silent where released code
alerted.

Why the object and not the operation: an antivirus engine scanning a file just
written takes the writer's own file object from its file system filter and
issues its controls and queries through it, with no open of its own, after
the writer's last handle closed (FileIo/Cleanup) and before the object is
released (FileIo/Close): 61 engine operations out of 61 in three traces on
Windows Server 2025. No handle reaches an object after its last one closed, so
such an operation comes from a kernel reference. A process that works through
a handle, whatever it does with it (a mapped view written and flushed, a
timestamp set, nothing the session reads as a write), operates while a handle
exists and stays measured. An earlier rule, "saw the holder touch the file and
never write it", failed both ways: a process writing through a mapped view
read as a reader, and the engine read as never seen whenever nothing had
named the file.

The record (`etw_fileio_payload::FileAccesses`, `PathAccesses`) keeps, per
file, the file objects the session saw used: who opened each, the first and
last operation of each process through it (`ObjectUser`), the close of its
last handle and its release, with kernel times in microseconds
(`ObjectRecord`). An object is
kept until its FileIo/Close, and at most 40 s after its last operation
(`FILE_ACCESS_TTL_SECS`: every reader asks about an event at most 30 s old,
the drain-time backfill's bound, and an event's operations are read a few
seconds after it); only objects that existed when the holders were listed
are read. The record keeps at most `FILE_ACCESS_MAX_PATHS` (4,096) files.
Past it, down to seven eighths of the bound, the files used least recently
go, every file that is not sensitive before any sensitive one: the readers
only ever ask about sensitive files, and `%TEMP%`, a default watch root,
can see thousands of new files a second. A sensitive file the bound reaches
is not removed: its objects are dropped and the file reads as forgotten for
the moments they covered (`HolderStanding::Forgotten`), so a holder of it is
named as a guess, never as a measured writer on what the record no longer
holds, and no closer is named. A sensitive file is never dropped within
`SENSITIVE_FILE_PIN` (10 s) of the session reading its last operation: its
writer is settled up to 8 s after the notification, and its operations are
read up to the 2 s delivery slack after they happen (asserted against the
file monitor's retry schedule). Under a flood of sensitive files the record
holds, past its bound, what the flood touched in the last 10 s. Paths the
file monitor excludes (a browser's caches inside its profile, build output:
`sensitive_paths::is_fim_excluded_path`) are not recorded at all
(`etw_fileio_payload::access_class`, `AccessClass`): no reader asks about
them, and a burst of files in a browser's disk cache, which raises no file
monitor event but sits inside the browser's sensitive profile, pushed a
store out during its settle until the pin and the exclusion. Their keys stay
named, so their operations are dropped instead of waiting in the unresolved
queue. When the record forgot a file around an event, an older record that
answered the event is kept as a guess (`fim::name_closer`,
`FimEventStore::doubt_actor`): the record that would have shown a later
close is gone. The named keys are bounded the same way (8,192; excluded
files' keys first), and the bound's drops are counted
(`l7_etw::file_access_evictions`, carried with the monitor's status as
`fim::FimAttributionCounters`). Before the bound, 150 s of a build-like
churn in a watched temp directory (about 2,700 file operations a second)
grew the record to about 180 MB, with a TTL of 120 s and no limit: some
500,000 file objects in 23,000 files. A churn reuses the kernel's file
control block addresses, which are the files' keys, and a new file at a
reused key took every object of the deleted file it replaced, up to 32. A
key that names another file now moves nothing: a key alone cannot tell a
rename from a new file that got a gone file's key. A file's objects move
with it only on a rename the session read (`FileAccesses::rename_asked`,
`FileAccesses::rename_resolved`, see 2026-12-15 below). Which operations
write and which use an object is
`etw_fileio_payload::read_operation`: FileIo/Read, QueryInfo and FSControl
are decoded for it (`FileIoAction::Access`). A paging write is an operation of
its issuer through the object, and a write of the file unless the System
process issued it (since 2.4.0, see 2026-12-22 below).

An open names its file by path. Every other event carries the file's key
(`FileKey`), which every object of the file shares and a rename keeps: a key
is named by any event on an object whose path is known, and by the monitor's
own opens of the files it watches (the holder probe, the content hash). The
session reads the monitor's own events for that only, so the file behind a
handle older than the session is named when the monitor probes it, before
its holders are settled. A key's name follows the kernel times of the
operations that name it: an operation read late names its own file and
does not rename the key. Operations on a key not named yet wait in a bounded
queue (`UNRESOLVED_ACCESSES_MAX`). An operation through an object the
session saw opened, under the roots in force, on a path that is not
recorded goes by its key only to a file shown to exist when the operation
is read, an object of it with that key open
(`ObjectName::Elsewhere`, `FileAccesses::observe_elsewhere`): the key may
be one a watched file had a moment before, or the one the next watched
file gets.

A rename carries the renamer's own write of the old name, the one nearest
before the request, to the new name (`etw_fileio_payload::carry_write_record`),
at the write's own kernel time: a file saved by writing a temp file and
renaming it over the original (`ReplaceFileW`, or a move that replaces it)
is written under the temp name only, and the modify reported on its own name
right after the rename names the process that wrote it. A later write to
that name is nearer to its own event than the carried write, so it answers
for that event once delivered. Another process's write is not carried, and
a carried write goes back once the rename is shown refused or is given up
(`withdraw_carried_write`). Until then it is a record like any other: the
nearest write before an event on the new name, for as long as the write
table keeps it (its TTL), not only within the delivery window. An event on
a file that is not sensitive takes it at once, as its measured writer, while
the rename may still be refused; an event on a sensitive file is settled
past the window, where the rename's unsure span leaves no closer measured
and a forgotten span makes the writer a guess.

The drain-time backfill (`fim::backfill_missing_process_attribution`, run when
a consumer reads the events) looks each event's operation up at the event's
own time and, while the session runs, attributes only events younger than
`FIM_BACKFILL_MAX_EVENT_AGE_SECS` (the tables' TTL). Without the bound, events
hours old took the process holding the file at the time of the pass, and their
`last_modified` moved, so an incremental reader graded them again. Without a
session the backfill keeps its released, unbounded selection.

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
the pid of the holder it names; when the path is a directory, or the holder is
a reader the session saw, it is only a guess at the writer, and the event says
so (`FimEvent.writer_inferred`, ef2f754, 2026-10-10). Tier 2 and Tier 3b carry
no pid, and a Tier 3b result is always marked inferred.

Recording is confined to the paths a reader can ask about.
`fim_attribution::is_attributable` is consulted before anything is allocated:
it answers `true` under a FIM watch root and under a store root published for
the sensors only (see "5. The store-writer record"), and `false` when no roots
are installed, which is the "FIM is not running, nothing will ever read this
table" case.

#### The probe files of the product's own checks

A Windows PowerShell host writes small probe files into its temp directory
for its own script policy test and deletes them at once: about ten file
events per shell on the host measured. A product that runs its posture checks
in PowerShell every few minutes fills the 10,000-event store with them, and
the store then holds a few hours. The file monitor keeps such files out of its
store when, and only when, the kernel session recorded their write by a
process the product launched for its own checks. The name decides nothing on
its own: any process can write a file with that name.

| Step | What is measured | Where |
|---|---|---|
| The launcher records each check it starts | The child's pid and the kernel's creation time of its process object, read through the launcher's own handle to the child (not reaped yet), duplicated with query and synchronize rights | `own_checks::record_launched` |
| A process of the product that runs the monitor but did not launch the check takes it over, on its own measurements | It opens the reported pid and keeps it only when all of these hold: the kernel gives the reported creation time (a pid given to another process since does not match); the image of that process object is the shell the product launches its checks with (the caller's: Windows PowerShell under System32); the kernel's process-start record of it, in this process's event stream, is the record of that image (not one an earlier holder of the pid left with the same start) and names a creator verified as the creating process (not a parent given at creation); that creator is this process, or a process the caller admits by its image (the product's installed image, named by the caller's data below the machine's Program Files directory, signed by the same signer as the judging process's own image) read through a handle to the process holding the creator's pid and created no later than the check. A start record not delivered yet leaves the report pending; anything else unmeasured refuses | `own_checks::adopt_reported_with`, `own_check_verdict`, `own_checks::creator_from_record`, `process_events::exec_record` |
| The recording process holds the child's process object | Until 30 s after it saw the child exit (`own_checks::PIN_AFTER_EXIT`); Windows does not give the pid of a process object to another process while a handle to it is open | `own_checks::maintain` |
| An event is judged once its writer settled, while its write record is there | From 10 s after it (`fim_events::OWN_CHECK_FILE_SETTLE_MS`: the last deferred lookup at 8 s and the session's 2 s delivery slack) to 30 s after it (`OWN_CHECK_FILE_HORIZON_MS`, the tables' TTL), both asserted in `fim.rs`, once a second by the attribution worker, and only while the ETW session runs | `FimEventStore::exclude_own_check_files` |
| What is removed | A file named with one of the prefixes the caller gives (`FimConfig::own_check_file_prefixes`), directly in one of the temp directories the caller resolved (`FimConfig::own_check_temp_dirs`: the user profile's, the system's, the process's own), not sensitive, whose writer is a measured pid; measured again from the session's tables, the record of its write (or delete, rename) nearest before it is by that pid, at a kernel time between the check's creation and the release of the handle that held it | `fim_events::OwnCheckFileShape`, `KernelWrite`, `own_checks::launched_at` |
| What a reader sees | The removals counted (`FimEventStore::own_check_files_excluded`) and the removed uids kept 10 min, stamped as they are removed, for an incremental reader that copied an event before it was judged (`FimEventStore::excluded_since`). A copy removes only the events of the same shape (`FimEventStore::remove_excluded_events`): a list naming any other event removes nothing | `fim_events.rs` |

Kept:
- an event whose writer is a guess or unmeasured;
- an event whose write the session did not record by that pid: no session,
  a writer read from a holder of the file, a record gone;
- the same name written by any other process;
- a write the kernel recorded before the check existed, or after the handle
  that held it was released (the pid may belong to another process by then);
- any other file the check writes, and a probe-named file in any directory
  other than a resolved temp directory;
- an event judged more than 30 s after it.

A judging process whose own image carries no verified signer admits no
creator but itself: every check another process launched is refused, and its
probe files stay in the store. The caller counts those refusals and says so
in its status (the helper's
`edamame_foundation::fim_support::OwnCheckAdoptionStatus`, and the file
monitor's coverage row in the core), and logs the first one. The helper's image must
therefore be signed in release builds, with the application's signer.

A child of a check is not a check: only the process the launcher started is
recorded. The prefixes come from the caller's data (the detector params'
runtime probe file names); they only narrow what a recorded process may keep
out of the store.

What stays trusted is what runs inside a recorded check or inside the
process that launched it: code a check's shell loads, or code placed in the
launcher, can write probe-named files directly in a temp directory and have
them kept out. Nothing else it writes is kept out. The easiest way in needs
no injection: the product's business-rules check runs, as a recorded check,
the command named by the `EDAMAME_BUSINESS_RULES_CMD` environment variable
the application reads at run time, so a process that can set the user's
environment gets its own script run as a recorded check. Every reader of the store
loses those events, not only the tampering check that ignores such names
anyway: a reader that would tie a probe-named temp file to a process's
session (a hand-off between two processes, a file with secret content) no
longer sees it.

macOS and Linux record nothing, so nothing is kept out there; the prefixes
are the same on every platform.

### 3. The process-events ring

Windows pushes four of the six `ProcessEventKind` variants into the bounded
ring in `src/process_events.rs` (`PROCESS_EVENT_RING_MAX` = 16,384 entries,
try-lock push on an undeadlock `CustomMutex`, counters per kind and for evicted
and lock-dropped events):

| Kind | Source | Payload specifics |
|---|---|---|
| `Exec` | Session A, Process/Start | `process_path`, the path Windows gives for the image, with `image_verified` (see "The image path" below); `parent_process_path` from the kernel's current holder of the parent pid when it is no younger than the child, else from the table; `argv_sha256` over the command line (raw argv never enters the ring); `process_start_ms`; `creator_verified` |
| `Running` | Session A, Process/DCStart | A process already running when the session started: `process_path` and `image_verified` as above, `argv_sha256`, `process_start_ms`; `ppid` and `parent_process_path` only for a verified parent |
| `Exit` | Session A, Process/End | Identity copied out of the process table entry being removed |
| `TaskAccess` | Session B, PsOpenProcess | `target_pid`, `target_process_path`, `task_access_mode`, `task_access_mask` (the raw `DesiredAccess`), `platform_path_marked` |

**The image path.** Process/Start and Process/DCStart name the image by its bare
file name. Its path comes from Windows only, in this order:

1. `QueryFullProcessImageNameW` on the process, when the process holding the pid
   was created as the event was logged (`live_process`: creation time and image
   through one handle), and for a start no later than it
   (`etw_pid_lives::runs_since_start`): the pid's next process is created later,
   however soon;
2. the Image/Load record of the image mapped as the process was created
   (`program_image_for`), when it is already in;
3. for a start, the Image/Load event still to come: the start waits for it in
   `etw_start_hold`, and the process events read after it wait behind it, so the
   ring keeps their order. An event waits until the session vouches for its time
   (`SESSION_DELIVERY_SLACK_MS`), at most 2 s from its own arrival, and at most
   4096 events wait; past a bound the event goes as it is.

A path is taken only when it is rooted and its file name is the one the event
gives. The event's name is in the system's ANSI code page, which has no byte, one
or two for a character outside ASCII: such a name is compared by its ASCII head
and tail (`names_started_image`). An event without a name takes the image of a
program (`.exe`), never a library's (`names_mapped_image`). An image record read
late still names the process it belongs to, one that has ended included, and the
writer of a file and the target of an open whose table entry has only a name are
named by the image mapped before the operation. A held event is stamped with the
time it is pushed, so that a consumer reading on from the last time it saw finds
it.

Without a path the event says so (`image_verified: Some(false)`): `process_path`
is then the path the command line names (`path_named_by_command_line`), else the
bare name, for a consumer that raises on a location. The process table never holds that path: it
has the bare name, so file writers, session owners, parents and requesters read
from the table carry a path only when Windows gave it.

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
- `creator_pid` and `creator_start_ms` are set on `Exec` only: the process
  the header names when it is a process other than the child
  (`etw_process_payload::event_creator`), whatever parent the payload names
  (an elevated process is created by the AppInfo service for the shell that
  asked; a process created with another parent attribute names that parent),
  and its start, read when the event is handled and kept only when the
  process holding the creator's pid then was created no later than the
  event itself (`EventHeader.TimeStamp`, the child's creation as the kernel
  logged it; `etw_process_payload::creator_start_if_older`).
- Every event the session reads moves the process-event delivery mark
  (`process_events::note_delivered_through`) to its time less
  `SESSION_DELIVERY_SLACK_MS`, as it moves the session's own mark.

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

FileIo/Create is the request to open, not its outcome, and a program that asks
whether a file exists makes one too. `credential_opens::record_asked_open`
therefore looks the file up when the event is read: where the file system
answers that there is no such file, nothing was read and nothing is recorded.
Found with the Pi agent, which looks for Google's default credential file at
its start on hosts that have none. The open is kept aside (64 at most, 30 s),
and recorded after all when a removal or a rename of that file, or of a
directory above it, follows in the stream: the file was there. An open that
itself deletes the file on close is recorded at once, and so is one on a path
without a drive letter, which is not looked up.

| Property | Value |
|---|---|
| Key | One slot per (pid, path), holding the time of the last open |
| Bounds | 32 paths per pid (`MAX_PATHS_PER_PID`), 4,096 pids (`MAX_PIDS`); the oldest goes first |
| TTL | `credential_open_ttl_ms()`, published |
| Process image | The image of the process that held the pid at the open's kernel time; its bare file name when no path is known yet, which matches the full path of the same name later. A pid later seen with another image starts an empty slot |
| Acted for | The program that started it (`recent_with_opener`), from the process table: only when the row's process had started by the open and the parent's row is no younger than it. A start nobody read names no parent. Windows has no notion of a program responsible for another |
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
| Delivery | Every event of Session A, while stores are published, moves `note_delivered_through` to the event's time less 2 s (`SESSION_DELIVERY_SLACK_MS`, two of the session's one-second buffer flushes); the same mark, kept whether or not stores are published, tells the file monitor when to settle a file's holders (`DeliveryMark`) |
| Lost events | An `RT_LostEvent` from the session calls `note_lost`: every record is complete from then only |
| Session end | When `ProcessTrace` returns (a `shutdown`, or another controller stopped the session) `note_lost` is called as well: this process records nothing from then on, since nothing restarts its session |
| A directory removed or renamed away | Every delete and rename also calls `note_tree_changed`: when the path is a store directory, or holds a store root, the records below it are complete from then only |
| A directory renamed into place | The new name of a rename is checked on disk (one `symlink_metadata`, and only for a path related to a published store): a directory moved in is a gap of its store up to then (`note_tree_moved_in`) |

A row written before its process's image path was known has none. It is asked
for again when the rows are read (`rows_since`), by the pid and its start.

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

## Changes in 2027

### 2027-01-01 -- a session that ended without this process is named

A session that ended reads `available` false and its counters keep their last
values, so a reader of the counts alone saw a sensor that had delivered and
looked quiet. `session_states()` gives the state of each session: not open,
running, ended by this process (`shutdown`), or ended without it. It reads two
atomics, opens nothing and answers `None` before something asked for the
sessions. The process that starts its sessions says in its log when one of the
same name was already open.

What stays as it was: the sessions are not opened again in that process, and
`process_events::sensor_active()` and the delivery marks keep the last thing
delivered. While the kernel session is gone the file monitor names writers from
the files' open handles, as on a host without the session.

### 2027-01-02 -- a session that has ended is left alone

A session handle names a session only while it is open. When `ProcessTrace`
returns, the thread closes its own session by handle only if it may still be
open (`session_left_to_close`): the status is neither `ERROR_SUCCESS` (the
session ended) nor `ERROR_WMI_INSTANCE_NOT_FOUND` (it is not there), and
`shutdown` had not closed it. Before, it did so after every return. A session
whose reading failed is closed as before, since nobody else would close it.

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

`ImageFileName` is usually a bare `image.exe`; "The image path" above says where
the full path comes from. The old printable-run heuristics remain as a fallback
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

`Process/Start` names an image by its bare `ImageFileName`. A process gone before
its Start event was handled could keep `WMIC.exe`: its opens reached the ring
under a bare name, with no path to say which program it was.

Session A now takes `EVENT_TRACE_FLAG_IMAGE_LOAD`. The first program image
(`.exe`) mapped into a process is its own, logged as the process is created,
with the full NT path:

- `handle_image_load` keeps it per pid (since 2026-12-30 with the starts and
  ends of the pid's processes, `PID_LIVES`: "The process behind an operation"
  above).
- A process-table entry of the same process that has only a bare name takes
  it, and so does Process/Start when its own name is bare.
- The audit thread resolves a bare-name requester the same way. While the
  record is not in yet (the two sessions deliver out of order), the open
  waits up to 2 s for it, then goes as it is. The waiting opens are a queue
  of at most 512, looked at on each audit event; beyond that the oldest goes
  as it is.
- "The same process" means the same pid and a creation within 1 s, and since
  2026-12-30 that no other process held the pid when the image was mapped; an
  unknown time never matches, and a bare name of another image is never replaced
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
| `FileIo/RenamePath` | It takes the new name, or is removed when the new name is not attributable (since 2026-12-15, only once the rename is shown done, below) |
| `FileIo/Cleanup`, `FileIo/Close` | Removes it |
| Table full (65,536) | Entries older than 120 s go; if it is still full, the oldest tenth |

### 2026-11-23 and 2026-11-24 -- a file's holder is not its writer; operations keep their kernel time

An antivirus engine was named as the writer of a browser's profile file, a
fraction of a second after the browser had saved it by replacing it, with the
same content the browser wrote. Measured with the kernel logger on Windows
Server 2025, for a writer saving as the browser does (temp file written through
the cache, flushed, closed, `ReplaceFileW` over the original):

- The engine never writes the file. It opens, queries and reads it, and issues
  file-system controls through the closed writer's object.
- The flush and the lazy writer's later write are paging writes (`IoFlags`
  `0x43` in the flusher's context, `0x3` in the system process) through a
  file object that no FileIo/Create names, so the session's table has no path
  for them and records nothing. A replay of the whole trace through the
  table's rules records no write by the engine or the system process.
- The file's own name had no write record at all: the content was written
  under the temp name, and the rename recorded only who renamed it.

The engine came from the file monitor's Tier 3 probe, which named the process
holding the file open when the event was handled; the 10 s cache spread it to
the next events of the path without a pid; and the drain-time backfill applied
the answer to every older event of the path still missing a writer, some three
hours old. Three changes:

| Change | Where |
|---|---|
| Each table operation keeps its kernel time; a lookup takes the operation nearest before the event, never a later one | `PathActorRecords`, `l7_etw::file_writer_at`, `l7_etw::file_namespace_actor_at` |
| Every answer read from a record, and every answer from the path cache, is read again at 2 s; a nearer record replaces it | `fim::deferred_lookup_kind`, `fim::deferred_outcome`, `FimEventStore::supersede_actor` |
| A sensitive write with no writer or a guessed one reads the write table again at 2 s and 8 s; the record replaces the guess | `FimEventStore::attribute_measured_actor` |
| While the session runs, a holder is a guess only when it operated on the file through another process's file object after that object's last handle closed; any other holder stays measured; the order of the holders does not decide | `fim::choose_holder`, `etw_fileio_payload::HolderStanding`, `l7_etw::holder_is_a_guess` |
| The session reads the monitor's own opens to name the files it probes | `etw_fileio_payload::FileAccesses::observe` |
| With no holder of its own and no record, the process that closed the file last is named as a guess | `l7_etw::file_closer_before`, `FimEventStore::infer_writer` |
| A rename carries the old name's write to the new name at its kernel time | `etw_fileio_payload::carry_write_record` |
| While the session runs, the Windows backfill attributes only events younger than the tables' TTL | `FIM_BACKFILL_MAX_EVENT_AGE_SECS` |

The first version of the change (2026-11-23) made every holder a guess while
the session ran: a writer whose handle predates the session, still holding the
file it appended to, lost its measured attribution. It also left the tables
without operation times, so the deferred lookup could take a write made after
the event, and a rename carry was withdrawn because a later writer's event,
handled before that writer's record arrived, took the saver. The kernel time
closes those. The second version chose the holder by whether the session had
seen it touch the file without writing it: a process that wrote a store
through a mapped view and set its timestamp read as a reader, and the engine
read as never seen for every write through a handle older than the session
(nothing had named the file by the time the holders were settled). The
holder is now chosen by whose file object it operated through, and the
monitor's own probe names the file.

A real write by another process is unchanged: its FileIo/Create or
FileIo/Write is recorded under the file's name and read by Tier 1 or by the
deferred lookup. Paging writes do not reach the write table in the sequences
measured on Windows Server 2025 (they go through an object no open names).
Until 2.4.0 they were read like any other write when an open did name their
object; since then the System process's are no one's write (2026-12-22
below).

### 2026-11-25 -- settled on delivered data; the closer arbitrates

Three changes after the third review of the holder rule:

| Change | Where |
|---|---|
| A sensitive write's holders and closer are settled once the session's high-water mark is past the event (looked at again every second), or at 8 s with what is there; a holder named measured earlier is read again at 8 s and becomes a guess if it now shows only another's object | `etw_fileio_payload::DeliveryMark`, `delivered_past`, `l7_etw::delivered_through_ms`, `fim::process_work_item_with`, `fim::revise_settled_holder`, `FimEventStore::revise_holder` |
| The process whose close raised the notification is named, measured when its close is the last operation through a handle on the file, the only close since the record that answered the event, and after it; otherwise a guess, which replaces another process's older record | `etw_fileio_payload::PathAccesses::closer`, `closer_at`, `l7_etw::file_closer_before`, `fim::name_closer`, `FimEventStore::name_closer` |
| The deferred lookups wait in two heaps by due time, sensitive first; two channels; drops counted | `fim::DeferredQueue`, `fim::deferred_attribution_drops` |
| A sensitive write answered from a record within the delivery window is final only once the session has delivered past the event | `fim::process_work_item_with` |
| The access record is pruned every `FILE_ACCESS_PRUNE_PERIOD` (5 s) instead of every thousand operations, and a path the file-object table vetted is not checked again per operation | `etw_fileio_payload::FileAccesses`, `l7_etw::note_access` |
| The access record is bounded (4,096 files, sensitive ones last and kept as a mark that reads as forgotten; 8,192 named keys; a 40 s TTL), its drops counted and carried to the core; a reused key address carries nothing of the gone file; the attribution tables and the record allocate for what they hold | `etw_fileio_payload::FILE_ACCESS_MAX_PATHS`, `FileAccessTable`, `HolderStanding::Forgotten`, `fim::FimAttributionCounters`, `PathActorRecords::push` |
| A sensitive file is never dropped within 10 s of its last operation; paths the file monitor excludes are not recorded; a file forgotten around an event leaves an older record that answered it a guess | `etw_fileio_payload::SENSITIVE_FILE_PIN`, `access_class`, `AccessClass`, `forgot_at`, `l7_etw::file_access_forgot`, `fim::name_closer`, `FimEventStore::doubt_actor` |

Measured on Windows Server 2025 for the last row, with a burst of about
2,500 files a second written into a browser's disk cache (excluded by the
file monitor, inside the browser's sensitive profile) while a process wrote
a store through a mapped view and set its time. Before: the record dropped
the store within its settle (about 120,000 sensitive files forgotten in
25 s), and the write read as a guess on `Local State`, as the antivirus
engine's guess on `Preferences` and for a writer whose handle predated the
session, and as the previous saver's, measured, when another process had
saved the store 6 s earlier. After: the writer, measured, in every case, on
both stores; the record held one to seven files through the burst and dropped
none. A temp churn under a watch root costs what it cost before the change
(150 s: 87 to 89 s of CPU and 70 to 73 MB, against 88 to 92 s and 70 to
76 MB). A flood of sensitive files the monitor does not exclude keeps what
10 s of it touched: about 55,000 files after 30 s at 2,700 files a second,
20 to 30 MB more than without the pin.

Measured on Windows Server 2025 before the change: the pre-session writer
scenario (a handle opened before the session, written in place and closed)
named the engine as a measured writer in 3 of 20 idle runs, because the
decision was taken at a fixed 2 s; a process appending through a handle older
than the session, 5.6 s after another process's write, was credited to that
process, measured, as on released code; and a temp churn of about 3,000
operations a second under a watch root cost the monitoring process about
0.28 of a core more than released code. Per-thread CPU put that cost in the
session's thread, not in the deferred queue (the file monitor's threads cost
the same on both builds): about 2.5 s of every 30 s went to the access
record's prune, which walked every file it held every thousand operations,
and the rest to recording each operation (decoding reads, queries and
controls, normalizing the path, the record's map). The prune now runs every
five seconds.

### 2026-12-03 -- event times on the present system clock

The sessions stamp events with the performance counter, and ProcessTrace
converted each reading to a system time from the session's start. The system
clock is adjusted after that start (time synchronization slews it and steps
it), the counter is not, so every converted time moved away from the system
clock by the sum of the adjustments since the session started, growing with
the session's age. The file monitor stamps a notification with the system
clock as it reads then, and since 2.3.4 takes an operation as the one behind
a notification only when its kernel time is at most `EVENT_TIME_SLACK_MS`
(50 ms) after it (`record_explains_event`). Once the converted times ran
more than 50 ms ahead of the system clock, the event's own record was
refused at the notification and at both deferred lookups, and the event kept
no writer: creates and deletes, notified a few milliseconds after their
operation, almost always; a modify notified later than the offset took an
earlier operation's record. The holder settling, the closer, the delivery
mark and the comparisons with kernel creation times (the program image of a
pid, the check that a task-access requester existed at its open) read the
same converted times. Before 2.3.4 a lookup took the latest record of a path
whatever its time, which no clock offset could refuse: the writer lookups of
released clients are unaffected. Their comparisons with kernel creation times
(`process_events::start_matching_event`,
`etw_process_payload::same_process_creation`, one second each) were exposed
to the same offset once it passed a second, falling to unmeasured (a start
not matched, an image not carried over), never to a wrong verdict; the
change repairs them too.

Measured on Windows Server 2025 with a harness on the file monitor and the
session (every 45 s: a git worktree added and removed under a watched temp
root, a burst of creates, modifies and deletes, a node writer): on a fresh
session the converted times were 0 to 1 ms from the system clock and every
event was named; after the system clock was set back 300 ms, as a time
synchronization step does, the converted times read 305 ms ahead and 3 of
514 events were named over the next five rounds (each unnamed event's own
record was in the table, 305 to 309 ms after its notification). The same
harness on 2.3.3 named 813 of 813 events across the same adjustment, and with
the change 833 of 833, the converted times staying within 1 ms of the clock;
598 of 598 with a parallel build and 4,000 file operations a second outside
the watch root. Without an adjustment, the load alone left 612 of 612 named.
The routine correction that time synchronization made after the adjustment
moved the converted times 350 ms the other way within a minute.

The offset also names wrong writers. Measured again on the 2.3.4 tree with a
browser-like store under a sensitive profile path (a save through a temp
file renamed over the store, a journal created, written and deleted) and
each writer checked against the process that did the write: after the same
adjustment, 73 of 573 events were named, and in two of three runs a store
event was credited, as its measured writer, to a process that never wrote
it (the git processes of the same round; an antivirus engine scanning the
file just written). For the engine no write record explained the event and
no closer was found: the holder check reads the objects that existed at the
notification (`PathAccesses::standing`), every operation through the
writer's object read as later than the notification, and a holder the
session never saw is named the measured writer. With the change, every event
of the same runs was named and named right (2,012 events, idle and under
load).

The sessions now deliver the raw counter (`PROCESS_TRACE_MODE_RAW_TIMESTAMP`)
and each callback converts it against the counter and the system clock read
together at delivery (`qpc_to_filetime_now`): the time elapsed since the
event, by the counter, before the clock's present reading. The error is what
the clock itself moves while the event waits for delivery: its adjustment
rate times the delay (microseconds a second, milliseconds a second while
time synchronization corrects its phase: about 50 ms over an 8 s backlog at
the 0.6 % rate measured above), a whole step for an event in flight when the
clock is stepped, and the skew between the counter read and the clock read
(normally a fraction of a microsecond), which reads the event later. Every
reader keeps reading the event header's time, now on the system clock: the
attribution and namespace tables, the access record, the delivery mark, the
process table, the program images, the task-access records, the store-writer
record and the ring.

A mismatch between the two counters would put every event off again, so it
is counted. A conversion whose counter reading lands more than
`QPC_AHEAD_TOLERANCE_MS` (5 ms) after the present clock, or more than
`QPC_BEHIND_TOLERANCE_MS` (ten minutes) before it, is still made, counted
(`clock_conversion_anomalies`, `implausible_counter_elapsed_ms`) and the
first one logged as a warning: an event is stamped before it is delivered,
and a delivery backlog is seconds. Each session's clock, as `OpenTraceW`
reports it (`LogfileHeader.ReservedFlags`), is checked when it opens and
logged once if it is not the performance counter both sessions ask for; the
kernel session's is kept (`kernel_session_clock`).

### 2026-12-04 -- a key goes only to a file it is shown to belong to

The access record files an operation by the file key it carries, and the
kernel reuses a key as soon as its file is gone. An operation through an
object opened on a path that is not recorded (`fim_attribution::is_attributable`)
names no file, so it went by its key alone: under the name the key last had
(a watched file gone a moment before), or into the unresolved queue, which
hands every operation waiting for a key to the first file that names it. A
service writing, closing and deleting small files of its own outside the
watch roots takes, within milliseconds, the keys a browser's profile files
had and the keys the browser's next temp file gets. Its close was then a
close of the browser's store in the record, and for a store write that no
record explained (a save by `ReplaceFileW` whose rename carried no write to
the store's name, the first save of a quiet period) the closer named the
service as the writer, measured or as a guess. It was seen on a Windows 10
host with the clocks agreeing, and in the measurement below no holder was
listed for any of these writes: the service held nothing of the browser's.

The file-object table now also keeps the objects opened, during the
session, on a path that is not recorded, by address only
(`FileObjectPaths::opened_elsewhere`, `freed`). Such an object is another
file's, or the recorded file's own opened under another of its names (the
same file, the same key). The access record tells them apart by the file's
existence: each object it holds keeps the key its operations carried
(`ObjectRecord::key`), and an operation through such an object that names
no recorded file (`etw_fileio_payload::ObjectName::Elsewhere` from
`FileObjectPaths::name_at`, in `l7_etw::note_access`) is filed under the file its key names only when an
object of that file, with that key, was open at the operation's time
(`FileAccesses::observe_elsewhere`, `PathAccesses::key_alive_at`). A key is
reused only once every object of its file is freed, so a reused key does not
pass when the session saw the old file's objects freed (`FileIo/Close`).
Where it did not, one can: an object whose close was lost reads as open until
the record drops it, 40 s after its last operation (`FILE_ACCESS_TTL_SECS`),
and a close delivered after an operation of the key's next file (the two in
different processors' buffers) lets that operation through. Liveness is
decided when the operation is read, not when a lookup asks: an operation
filed stays filed. A file held open by its owner passes while the record
holds the owner's object, that is within 40 s of its last operation; an
object opened under another of the file's names is marked and cannot by
itself show the file alive (once one of its operations is filed while the
file is alive, its record takes the key and keeps it alive like any other). An operation waiting for an unnamed key is taken
by the file that names it under the same condition. An object opened before
the session, or whose open the session missed, is filed by its key as
before.

A mark holds for the roots in force at the object's open
(`FileObjectPaths::follow_roots`, `fim_attribution::roots_version`): a change
of the roots (a watcher started or stopped, its store roots replaced) forgets
every mark. The session runs from the first capture start, or the file
monitor's first event, until the process ends; the roots exist only while a
watcher runs. With capture on and the monitor off, after protection was
turned off (the session keeps running) and between a capture start and the
watcher's, every open is of a path that is not recorded. A browser started
then holds its databases through objects marked before the watcher started:
their operations and closes stayed out of the record for as long as it held
them, and the close of a process that read a store in between was named the
closer of the browser's next write, measured
(`an_object_opened_before_the_roots_keeps_its_operations`). Forgotten, such
an object is one whose open the session missed: filed by its key.

| Event | Effect on the address's mark |
|---|---|
| Open of a path that is not recorded | Marked |
| Open of a recorded path | Unmarked |
| `FileIo/RenamePath` | Marked when the new name is not recorded, unmarked when it is (since 2026-12-15, only once the rename is shown done, below) |
| `FileIo/Cleanup` | None: the object still takes operations after its last handle closes |
| `FileIo/Close` | Unmarked |
| A change of the roots | Every mark forgotten |
| Marks full (65,536) | Marks older than 120 s go; if still full, the oldest tenth |

Measured on Windows Server 2025 with the harness of the clock entry, a
browser-like store saved by `ReplaceFileW` (a temp file written and flushed,
`MoveFileW` refused) six times a round, 300 ms apart, on a sync file and on a
network state file of a watched profile, and a second process standing in for
the service: its directory held open outside the roots, a 512-byte file
written and closed and an older one deleted every 2 ms. Six rounds, idle, the
clocks agreeing:

| Build | Store modifies with a writer | Credited to the service | Every event with a writer |
|---|---|---|---|
| Before | 266 of 272 | 7 (2 measured, 5 as guesses), each by the closer, no holder listed | 1,450 of 1,498 |
| Every such operation left out (a first version) | 264 of 269 | 0 | 1,438 of 1,495 |
| The change | 265 of 271 | 0 | 1,431 of 1,499 |

No other writer was wrong in any run. Renames are named from the namespace
record, which does not read the access record; they varied between runs
(222 to 242 of 284). The first version also left out a watched file's own
operations made under another of its names; the change keeps them while the
file is held open
(`a_store_written_under_another_of_its_names_keeps_its_writer`).

### 2026-12-15 -- a renamed file's objects follow it once the rename is shown done; a key alone moves nothing

A browser's profile on a Windows 10 host showed modifies with no writer on
files the browser had just renamed (a database log renamed from `LOG` to
`LOG.old` when the database opens again) or deleted (a table file of a
database compaction), while the rename or the delete itself carried the
browser. Reading the tables' rules against those shapes found three ways for
the access record to lose the close that raised such a notification, and one
for the namespace table to lose a remover:

- **The file-object table kept an object's name for life.** A rename re-named
  only the object it went through. Another object of the file opened before
  the rename (the log of the database's previous instance, still open when
  the next one renamed it) kept the old name: its writes were recorded under
  the name the file no longer had, which is the new file's at that name, and
  its close named the old path.
- **A reused key moved whatever the old path held.** A key naming another
  path read as a rename when any object at the old path was open, the
  objects of the file created there since included.
- **A delete's close read after the next file's first operation.** The
  kernel reuses a deleted file's key once its last object is freed, and a
  real-time session does not order events across processors: the next
  file's first operation can be read before the delete's close, and the
  delete's close renamed the key back.
- **A delete on close was recorded at the open only.** An open with
  `FILE_DELETE_ON_CLOSE` named its opener in the namespace table at the open,
  and the file goes at the close of the object's last handle: a file held
  longer than the table's TTL (30 s) was deleted with no remover.

`FileIo/Rename` and `FileIo/RenamePath` are logged when the request is
made, and the session does not read its outcome (the `FILE_IO` completion
events are not enabled): a rename the file system refuses, onto an existing
file without replacing it, is logged like one that took, and a browser's
own save asks one such rename before the replace that takes. A first
version (one build, not released) made every object of the file opened
before a rename take the new name at its next operation; an independent
review found that it could attribute operations to the wrong file when the
request did not take. So the tables follow a rename only once a measured
fact shows it done, and an operation whose file they cannot name is
attributed to no file.

A second version moved, at the request, the object the rename went through
and the requester's other objects of the file in the access record, and
held the operations made while the rename was undecided until it was
decided. A second review found that each of those could name a process that
never touched the file as the measured closer of a modify, and so as its
measured writer: an object the requester inherited, or one older than the
session, read as the requester's own; an operation held and then dropped
left the record looking whole; a reused key's object could show the rename
done. So nothing moves at the request, nothing is held, and every way the
tables give up on a file leaves the writer of its events unmeasured, never
measured with nobody named.

The same Windows 10 host, on the second version, still showed the
compaction shape: a browser deleting a table file of an extension's store,
the file system notifying a modification and the delete together (about
70 µs apart), the delete named after its remover and the modification
reported with no writer and not unmeasured. No write of the file was in
the tables (none is needed for that notification), and no closer was found:
handled within the delivery window, the delete's own close is the measured
closer and names the browser, so the notification was handled later than
that or the record did not hold the close (the first, measured since: see
"2026-12-28 -- an event is dated by its arrival" below). The second version still read a lookup that found nothing on a
record that looked whole as "measured, nobody".
The path keys are not the cause: the watch root's forward slash
(`AppData/Local`) and the kernel's spelling meet in every table
(`win_path_normalize::normalize_win_path`), and the delete in the same
batch was found by the same path. So the file monitor no longer reads a
missing writer as measured on Windows at all (below), and names the
delete's remover as a guess for such a modification, under the bounds
below. The rules:

| Event | Effect |
|---|---|
| `FileIo/RenamePath` through an object the table names, carrying the file's key | The rename is kept undecided by the key (`FileObjectPaths::renamed`, at most `RENAMES_PER_KEY` per key, a sixteenth of the table's bound in keys, the table's TTL). Nothing moves: the object it went through, like the file's other objects opened before it, names no file for its operations after it (`ObjectName::Uncertain`). In the access record both names are unsure from the request until the rename is decided or given up (`FileAccesses::rename_asked`) |
| `FileIo/RenamePath` the table cannot keep: through an object whose file it cannot tell, whose open the session did not see (a handle older than the session), opened out of the watched roots onto a watched name, or named without the file's key | Nothing is kept, and nothing moves: the object names no file from the request on (`FileObjectPaths::renamed_unkept`), the file being its old name if known, the new one if watched, or a file its key named; the access record is unsure of them around its operations. Until this change such an object named the new path from the request on, and a refused rename filed the renamer's later close under a file it never touched, as its measured closer. When the request carried the file's key, the rename is the file's, not the object's: the file's other objects named before it name no file for their operations after it either (`FileObjectPaths::name_at`, by a mark on the key, at most as many keys as the table holds objects; a mark pushed out leaves those objects unnamed for as long as they live: those that carried the key, and those that carried none yet opened on a name the request gave the file), and the access record gives the key up (`FileAccesses::rename_unkept`). Until 2026-12-15 those objects kept the old name, and a rename that took filed another process's write of the renamed file under the old name, where a new file may stand, as that file's measured writer and closer |
| `FileIo/RenamePath` between two spellings of one name, or out of the watched roots through an object opened out of them | The object names the new path from then on; nothing else moves |
| An operation carrying the key, through an object opened after the rename on its new name (a new name out of the watched roots: an object opened elsewhere on that path, compared as Windows compares names), while the access record holds an object of the file from before the rename still open | The rename is shown done (`FileObjectPaths::witness`, `holds_file_from_before`): the file's objects name the new path for their operations after it (out of the watched roots, they are kept as opened elsewhere), and their records go to it (`FileAccesses::rename_resolved`, `PathAccesses::take_file`). The monitor's own probe or hash of the renamed file is such an operation |
| The same, through an object opened after it on the old name | The rename is shown refused: it is dropped, and a write it carried goes |
| Either, with no object of the file from before the rename open in the access record | Nothing is shown: the kernel may have given the key to another file. The rename is given up |
| A rename given up: its age (the TTL), the table's bound in keys or per key, or no object left to show it | The objects that followed the file name no file from the rename on, for as long as they live (`FileObjectPaths::fold`); a write it carried goes. The access record drops it at the same moment, from the same outcome: the key's file cannot be told from the rename on (`max_keys` keys at most, the oldest mark out), and the records of the file's objects seen before the rename, under its names and those the key named, may lack operations from it on (`PathAccesses::lose_file`): a process holding one is never read as holding the file on its own after it, whatever name the file took. A key whose mark goes out loses its name with it: its operations wait for the key to be named again (`FileAccesses::give_up`). The named keys have their own bound, which keeps a sensitive file's key and a recently used one longest, so until 2026-12-15 a key could outlive its mark and its operations went to the old name again |
| An operation whose file cannot be told (a rename of it asked before it is undecided or was given up) | Not taken. Counted (`FileAccessTable::unsure_drops`); the record of its object may lack operations from then on (`PathAccesses::lose`); the names the file could have are unsure around it (`PathAccesses::mark_unsure`) |
| An operation of a key not named yet, pushed out of the waiting queue (`UNRESOLVED_ACCESSES_MAX`) | The file the key is first named for is unsure up to the latest operation dropped (`PathAccesses::mark_lost`). The marks waiting for their key's name are bounded by the same number, with no age limit: a mark goes before its key is named only when more than that many other keys lost operations in between, and the file is then read as whole |
| An operation read late (another processor's buffer) | Names the file its object named when it was made (`FileObjectPaths::name_at`), and does not rename the key in the access record. An operation older than the open the table holds for its address names nothing |
| A key naming another path | Moves nothing (`FileAccesses::learn`) |
| `FileIo/Close` read after a later open of its address | Ends nothing, a mark of an object opened elsewhere included (`FileObjectPaths::freed`) |
| `FileIo/Delete`, `FileIo/DeletePath` | The namespace table only: nothing is marked in the access record |
| `FileIo/Cleanup` of an object opened with `FILE_DELETE_ON_CLOSE` | The opener, as the session knew it at the open (pid, start time, image: `DeleteOnCloseOpener`), is recorded in the namespace table at the close's time, if the pid is still that process's (`DeleteOnCloseOpener::holds_pid`); otherwise nothing is recorded at the close and the open's own record stands. A pid is reused once its process exits, and the close can come long after |
| An open read after a later open or the close of its address | Changes nothing, a delete-on-close flag included (`FileObjectPaths::opened`, `deletes_on_close`) |

What the readers make of it. Over a span the access record is unsure of (a
rename of the file, or onto its name, from its request to its decision, and
the session's delivery slack after; an operation not taken; operations the
waiting queue dropped; the bound's drop), no closer is measured
(`PathAccesses::closer`) and a process that held no object of its own that
the record holds whole stands `HolderStanding::Forgotten`, a guess. A
rename shown done leaves its file's closer unmeasured for the session's
delivery slack: the operations it did not take may be those that raised the
notification. The file monitor inserts every event without a measured
writer as unmeasured, one it inserts with a guess included (the first
holder while the session settles which holder wrote, a cached guess, a
holder of the file's directory: `FimEvent::writer_unmeasured`,
`fim::unnamed_writer_unmeasured`), and only a measured writer named clears
it (a record, a holder, a closer, the backfill); a guess leaves it set, and
a measured writer the monitor later demotes to a guess sets it again: no
table can show that nobody wrote a file. A lookup that finds
no record, no holder and no closer shows what the session could file under
the path; a change the file system notifies by itself (a modification
notified with a delete of the file), a write through a mapped view or
through a handle whose file the tables cannot name, and every give-up above
leave the same nothing. Until this change such an event read as measured
with nobody named once its lookup ended on a record that looked whole, the
shape a detector grades as an unknown process writing the file.

One shape gets a guess instead (`fim::infer_remover_of_deleted_file`): a
modification the file system notified with a delete of the file. Its
remover is named as the modification's inferred writer (`writer_inferred`,
as the Linux sensor names a directory's creator), never as a measured one,
and the event stays unmeasured: only a measured writer clears the flag. All
of these hold, or nothing is named: the modification has no measured writer
once its lookup settled (none, or a guess such as a holder of the file's
directory, which the remover's guess replaces), and the file was already
gone when it was handled (no size); the next event on the file is its
delete (not a rename of it away), handled at most 2 ms after it
(`DELETE_NOTIFIED_MODIFY_MAX_GAP_US`), with nothing else on the file
between them or within that gap after the delete; the namespace record
nearest before each of the two was handled is the same delete of the file
(`l7_etw::file_deletion_at`: a delete through an object or by name, or the
close of an object opened to delete its file; never a rename request, which
the table records at both names, refused ones included), by a process the
session knew, and the delete event names no other measured remover; the
modification was handled at most 5 s after that delete's kernel time
(`DELETE_NOTIFIED_MODIFY_MAX_LAG_MS`); the access record gave up on nothing
of the file at the modification's handling or at the delete (`forgot_at`:
where it did, it may have dropped another process's operations); and at the
delete's kernel time the close that raised the notifications is the
remover's, vouched for as a measured closer (no other process closed the
file within the delivery window before it, nobody used it after). Both
notifications come from the delete, in one directory-change buffer, so the
2 ms gap is the monitor's own handling of the first (70 to 78 µs in the
three cases seen on that host); it says the two were handled together, not
when the file system raised them. The lag bound is the one on the kernel's
clock: from the delete's kernel time to the modification's handling. A
modification handled within the delivery window of its delete gets the
remover by the closer route, measured; the guess is for one handled later,
behind a burst of notifications. The remover did not write the file to
anyone's knowledge: a reader keeps the guess only where it explains the
event as the file's own application's access, and a reader that sets it
aside is left with an unmeasured writer. A creation is never inferred: a
delete does not raise one.

The fixtures replay each shape through the handler's rules on every host
(`a_renamed_files_objects_follow_it_and_a_reused_key_moves_nothing`,
`a_rename_not_shown_done_leaves_the_files_other_objects_unnamed`,
`a_rename_no_open_object_can_show_is_given_up`,
`a_refused_rename_moves_no_other_processs_object`,
`an_operation_made_before_a_rename_and_read_after_it_keeps_its_name`,
`an_operation_whose_file_cannot_be_told_is_counted_and_leaves_its_files_unknown`,
`a_delete_read_after_the_next_files_first_operation_moves_nothing`,
`a_delete_that_did_not_take_marks_nothing`,
`a_delete_leaves_nothing_on_the_next_file_at_its_name_and_key`,
`a_refused_rename_takes_back_the_write_it_carried`,
`a_deleted_files_key_given_to_a_new_file_keeps_the_delete_with_its_file`,
`a_delete_on_close_never_names_the_next_holder_of_the_openers_pid`), and
the second review's probes turned into regression tests
(`a_holder_s_close_after_an_undecided_rename_never_names_the_renamer`,
`a_rename_request_moves_no_object_of_another_process`,
`a_rename_request_moves_no_object_opened_before_the_session`,
`a_reused_key_never_witnesses_a_rename`,
`an_undecided_rename_given_up_leaves_the_holder_under_no_name`). In the
measured save by replace the saver stays the store's writer, by the write
its rename carried, and no holder of the store stands measured while the
replace is undecided
(`a_save_by_replace_names_the_saver_and_no_holder_stands_measured`). A
rename through an object the table does not name files nothing under the
new name (`a_rename_the_table_cannot_keep_files_nothing_under_the_new_name`).
A file its owner deletes names its remover and no writer, under the watch
root's spelling as under the kernel's
(`a_deleted_file_names_its_remover_and_no_writer`), and the modification
the file system notifies with the delete is named after the remover as a
guess (`fim::tests::a_modification_notified_with_a_delete_names_its_remover_as_a_guess`);
outside that shape, and over a writer measured, nothing is named
(`no_remover_is_named_outside_the_delete_shape`,
`a_measured_writer_is_never_replaced_by_the_remover`), the remover's guess
replaces a guess the event was inserted with
(`the_removers_guess_replaces_a_guess_the_event_was_inserted_with`), and a
lookup that
ends without a writer leaves the event unmeasured
(`a_lookup_that_ends_without_a_writer_leaves_the_event_unmeasured`). Not
measured on a host yet.

### 2026-12-22 -- the System process's paging writes are no one's write

A browser's own store files read "modified by System", as a measured writer.
On a Windows 10 host, over 2 h 40 min of the file monitor's events
(2026-12-22, 9,600 events), fourteen modifications of six files of a
browser's store were credited to System (pid 4), each 0.7 to 2.5 s after the
browser had created the file. The create is a record of the write table, kept
30 s, so a nearer record had to name System: the lazy writer, which runs in
System, writes the file out about a second later, and there its paging write
goes through the browser's own file object, which an open names. The host
kept no kernel trace; the reading rests on those times and on the table's
rules, not on a recorded sequence. On Windows Server 2025 the same write goes
through an object no open names (2026-11-23 above).

| Change | Where |
|---|---|
| A FileIo/Write carries whether it is a paging write (`IoFlags`, `IRP_PAGING_IO`) | `etw_fileio_payload::FileIoAction::Write` |
| The System process's paging write is not recorded in the write table; the write of the process that dirtied the pages stays the nearest | `etw_fileio_payload::read_operation` |
| System is not read as holding a file it only operated on through an object another process owns, whether or not a handle is still open | `etw_fileio_payload::PathAccesses::standing` |

Unchanged: a flush in its caller's own context is that process's write; a
write System makes itself (a kernel component, the SMB server for a remote
client) is not a paging write and is recorded; a file System opened itself is
its own. A paging write with no earlier write in the table names nobody, and
the event is settled on the file's holders and on the process that closed it
last, or stays unmeasured. The store-writer record
(`store_writers::record`) still reads System's paging writes as System's:
that record asks who may have changed a file.

A rename carries the requester's write only when it is the nearest before
the request, so a file the cache had written out before it was moved had no
writer under its new name; it now keeps it.

### 2026-12-28 -- an event is dated by its arrival; only the holders are read

The file monitor handled each notification on the watcher's own thread and
dated its event at the end, after the holders of the file had been probed.
For every event of a file somebody holds, that probe read the whole process
table, twice, to name one to three processes. Over 16 hours of a Windows 10
host's file events (58,592), 7,600 consecutive events are 250 to 320 ms apart
and 820 are 500 to 650 ms apart (a file and its directory both probed), about
an hour of handling. A burst (a browser compacting a store: a table file
written, the manifest, the replaced files deleted) was therefore dated later
and later, and the lookups compare that time with the kernel's: the closer is
looked for within one second before the event (`RECORD_DELIVERY_WINDOW_MS`).
Of the 14,458 sensitive writes, 19 had no writer: 18 of them were dated 1.0 to
4.0 s after the first event of their burst, the last 0.97 s after it. Nine
were notified with the delete of a table file; nine were dated about 0.6 s
after a browser's rename of the file: the modification the file system
notifies with the rename, dated after two reads of the process table.

| Change | Where |
|---|---|
| A notification is dated when it arrives, on the watcher's thread, and handled on another | `fim::ReceiptQueue`, `fim::spawn_fim_notification_worker` |
| Two notifications taken within one tick of the clock keep their order and stay two events | `ReceiptQueue::date` |
| Only the holders' names and images are read, in one pass; the same on macOS and Linux after `lsof` | `fim::processes_named` |
| The deferred lookups are counted from the event's time, the last at least 3 s after the handling | `fim::lookups_counted_from` |
| The holders are judged when they were listed, and settled once the session has delivered up to then | `FimAttributionWorkItem::held_ms` |
| A holder that opened the file only after the notification arrived is a guess at its writer | `PathAccesses::standing_for_event`, `HolderStanding::OpenedAfter` |
| How the lookups of the sensitive writes ended, and how long the notifications waited | `fim::writer_outcomes` |

`fim::writer_outcomes` counts, since the process started, the sensitive
writes that ended with a measured writer, with a guess and with none, the
last by what the session could say: the access record may lack operations on
the file, no close of the file seen in the second before the notification, or
a delete notified with the write that does not explain it. It also counts the
notifications handled more than a second after they arrived and keeps the
longest wait. Counts only: no path and no process.

The fixture `a_burst_dates_each_event_by_its_arrival` replays the recorded
burst with the recorded handling cost on every host, with two others of the
same burst: a write another process makes before the browser's own, and one
it makes through a mapped view before the browser deletes the file, each
answered by the process that made it. What only a Windows host shows is how
long after the operation the notification arrives, and the cost of handling
one now.

### 2026-12-30 -- an operation is its process's by the kernel's times

A process that lives a few milliseconds has often ended before its start is read,
and only its Image/Load record gives its path. Whose image, start, end and
operation go together is now decided by their kernel times (`etw_pid_lives`) when
a lookup asks, and an event answered from a record takes the name and path that
record has at the deferred lookups. "The process behind an operation" above has
the rules. `examples/etw_short_lived_writers.rs` measures it on a Windows host:
several hundred programs that write one file and exit, quiet, under load, and in
the orders above, each event judged once its writer is final.

Measured on hosted Windows Server 2022 and 2025 runners, two runs of each build
on each, about 6,400 events a system and build: 120 events had a bare file name
before and none has now; 6 had the path of another program and none has. All of
them were in rounds where a pid was handed out again within a second.

Measured again with the two builds in turn on one machine, three runs of each on
each system: 284 bare names and 12 paths of another program before, none after.
A file a shell creates empty once and another process writes seconds later named
its creator in none of 180 cases a system before, in all 180 after. The
processor time of the session's own process stays in the same range (2022: 11.8
to 12.2 s before, 12.1 to 12.6 s after; 2025: 12.7 to 14.7 s and 12.8 to 13.2 s).

The creation of a file had no actor when its program created it with
`FILE_OPEN_IF` and wrote to it more than 50 ms later, or not at all: the open is
no write, and it was recorded nowhere. On a Windows Server 2022 runner 13 of
4,468 events had no writer, each the creation of a file that a shell opens and a
`cat.exe` fills; Windows Server 2025 had none in 4,493. "The
creation of a file" above has the rules. With them, the runs above have no such
event left but 15, all of a script that removes and creates one file every 0.4
seconds: more opens than are kept before the deferred lookup runs.

### 2026-11-29 -- a reported check is taken over on its identity; each removal measured again

A third pass (2026-11-29) reads the creator only from the start record of
the shell's own image: a record an earlier holder of the pid left, carrying
the shell's start, names that holder's creator and is refused. The images the
helper admits as the product's come from their own params key
(`own_check_creator_images`: names, and prefixes below the machine's Program
Files directory, which the helper resolves from its known folder), no longer
from lists another reader relaxes on. A helper whose own image is unsigned
refuses every report, counts the refusals and says so in its status.

The first version took over any live process a client of the monitoring
process named by pid and creation time, and judged a removal on the
notification's time and on a writer that could come from a holder of the
file. Now a reported check is taken over only when the monitoring process
measures it as the product's shell created by a verified creator that is
itself or the installed product (`own_checks::adopt_reported_with`); every
removal is measured again from the session's tables, at the write's kernel
time, while the session runs; the file must lie directly in a resolved temp
directory; the exclusions are stamped as they are made; and a copy removes
only the events of the shape the monitor judges.

### 2026-11-28 -- the probe files of the product's own checks stay out of the store

A Windows host running the product's posture checks every five minutes kept
about two thirds of its 10,000-event store as PowerShell's policy-test probe
files (6,724 of 9,859 events, from about 600 shells, over 3.8 hours). The
launcher now records each check from its own handle (`own_checks`), the
process that runs the monitor takes over the checks another process of the
product launched only after reading the same creation time from the kernel,
and the store removes a probe file whose measured writer was a recorded check
at the event's time (`FimEventStore::exclude_own_check_files`), counted and
listed for incremental readers. The section "The probe files of the product's
own checks" above describes the rule.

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
| Session A ends later (`shutdown`, or another controller stopped it) | `ProcessTrace` returns, `available` set false, an `info!` line that says whether this process ended it, the end reported to the store-writer record as lost events; the session is closed by its handle only when the status `ProcessTrace` returned leaves it possibly open; nothing restarts the session in that process | The `Disabled:` string from then on; `session_states()` reads `ended_here` after `shutdown`, `ended_elsewhere` otherwise |
| Session A loses events | Each `RT_LostEvent` is counted (`lost_event_reports()`, `fim::sensor_loss_reports()`) and reported to the store-writer record; the file monitor counts the writes it may explain; the tables and the ring are not told | Unchanged |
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
- **A notification handled more than a second after the close that raised
  it has no closer.** The closer is looked for within
  `RECORD_DELIVERY_WINDOW_MS` before the moment the file monitor handled the
  notification, which is later than the operation by however long the
  monitor took over the events before it: a burst of sensitive events whose
  attribution probes the files' holders can hold it for seconds. Such an
  event keeps what its record or its holders said.
- **A rename is read when it is asked, not when it completes.** Until an
  operation through an object opened after it shows the outcome, while an
  object of the file from before it is still open, the operations made since
  through any object of the file, the one the rename went through included,
  are attributed to no file, and the access record is unsure of both names:
  a modify they raise has no measured closer, and its writer is unmeasured
  unless a write record names it. A rename the session never sees decided
  is given up (the file-object table's TTL or bound): the file's objects
  name no file for as long as they live. A rename the table cannot keep
  (through an object whose open the session did not see, or opened out of
  the watched roots onto a watched name) leaves that object naming no file
  for as long as it lives.
- **A write through an object the table does not hold has no path.** The table
  keeps only objects opened on an attributable path while the session and the
  roots were in place: an object opened before the session started, or before
  the file monitor published its roots, is not in it, and neither is one the
  full table evicted. Its writes, deletes and renames by object are dropped;
  a `FileIo/DeletePath` and the new name of a `FileIo/RenamePath` name their
  file and do not depend on the table.
- **A write through a mapped view is often not attributed.** Its pages reach
  the file as paging writes through the object the file's section was created
  with, which is the first opener's (or one the file system made without an
  open) and is no longer in the table once that opener closed it, and those
  the System process issues are no one's write in any case. Measured on
  Windows Server 2025: a process that mapped an existing store, wrote its view
  and flushed it (or left the flush to the system) produced no write record,
  and no file monitor event either.
- **An answer read when the notification is handled can be the previous
  operation, for up to 2 s.** The event's own record is usually delivered
  after the notification; until the deferred lookup reads the tables again
  (`answer_is_provisional`), an event can carry the previous actor of the
  path. An operation whose record is lost (`RT_LostEvent`) or older than the
  TTL leaves the older answer in place.
- **A holder is settled on what the session has delivered, or at 8 s.** A
  sensitive write waits until the session's high-water mark is past it; a
  session that delivers nothing for eight seconds (no event at all, an idle
  host) gets its holders decided with what is there. A holder named as a
  measured writer is read again at 8 s, in the one direction (measured to
  guess). The mark assumes every processor's buffer is flushed within two
  seconds; a buffer held longer can leave an operation unread at the
  decision. The tables keep the newest `ACTOR_RECORDS_PER_PATH` operations of
  a path, so more operations than that on one path between an event and its
  lookup leave the event's own out.
- **An event time is converted when the event is delivered (open item,
  2.3.5).** Each event's counter reading is converted against the clock read
  at its delivery (`at_system_time`), so the conversion carries what the
  clock moves during the delivery delay: its adjustment rate times the delay,
  milliseconds a second while time synchronization corrects its phase; a
  whole step for an event in flight when the clock is stepped (more than
  50 ms forward refuses its own record, which leaves it unnamed or answered
  by an older record, and moves its object past the notification for the
  holder check; backward, an older record within the step reads nearer); and
  the skew between the two reads. Two events delivered apart (separate
  per-processor buffers, up to about a second) can also come out of their
  counter order by the clock's movement over that gap, which matters to the
  holder check's comparison of an object's last cleanup with a later use
  below a millisecond. Planned: an offset kept per consumer thread and read
  again when the event's counter has moved 100 ms or more or the offset 1 ms
  or more, which restores the counter's exact order between events, takes
  both clock reads off the per-event path and lets each refresh bracket its
  pair of reads.
- **A holder that had the file open when the notification arrived stays
  measured.** An on-demand or scheduled antivirus scan, a backup or indexing
  agent, opens the files it reads: when one opened a store before its event,
  or within the clocks' slack of it, and no record explains the write, it is
  named as its writer, as before. The scan-on-close through the writer's
  object and an open made after the notification are told apart.
- **An object with no close of its last handle seen proves nothing.** A
  process seen using another's object before any FileIo/Cleanup of it stays
  measured: it may hold a handle to it. The cache's stream objects, which
  never have a handle, are in that case, so the system process seen through
  one stays measured when it is listed as a holder.
- **The closer is measured by elimination.** The process named when nobody
  holds the file through an object of its own is the one whose close came
  nearest before the notification, within `RECORD_DELIVERY_WINDOW_MS`; it is
  measured only when it is the only process that closed the file since the
  record and nobody operated on the file through a handle after its close.
  The session does not see which handle modified the file, but a reader
  whose close is the last is named measured only when the writer's own
  close is not in the record within that second: the notification handled
  more than a second after the writer's close, or the writer's
  `FileIo/Cleanup` lost. With both closes in the record, the reader is a
  guess. Each process's first
  and last operation through an object are kept, not every operation, so a
  process whose operations span the writer's close counts as operating
  after it (a guess, the safe side for the owner). A cache flush through a
  stream object, which never has a handle, counts as another process's
  operation: if one falls between the close and the notification, the
  closer is a guess.
- **The access record is bounded.** A file that is not sensitive can be
  dropped seconds after its last operation during a temp churn; only a
  rename onto a sensitive name within that time would have carried its
  objects to a file a reader asks about. A sensitive file is dropped only
  when the record holds nothing else and 10 s after its last operation was
  read, and then reads as forgotten: its holders are guesses, never
  measured writers, for the moments its objects covered, and an older record
  that answered an event is kept as a guess. The pin covers the deferred
  lookups (8 s after the notification) with 2 s for the session to deliver;
  a notification handled more than about 2 s after the session read the
  file's last operation, or the drain-time backfill (events up to 30 s old),
  can find a file a flood of other sensitive files pushed out, and its
  writer is then a guess. A file renamed from a path the monitor excludes
  carries no record of what was done to it under that name; the rename
  itself is recorded under the new name.
- **An open's outcome is not observed.** The session receives the initiation of
  an open, not its completion. The attribution tables record a creating or
  truncating disposition as a write whether or not the open succeeded, and the
  store-writer record never carries a creation from Windows (see 93a5fe2
  above).
- **Lost events reach the store-writer record and the writer counts only.** An
  `RT_LostEvent` is counted and tells that record its rows are complete from
  then only. It does not say which events were lost, so the file monitor
  reads its time (`l7_etw::may_have_lost_events_at`): a write that ends its
  lookups without a writer, made before the last report or up to a second after
  it, is counted as one whose record is incomplete (`FimWriterOutcomes`), not
  as one the session vouches for. The process table, the
  connection table, the attribution tables and the ring are not told: a lost
  Process/End leaves its rows in place, and a lost write is a Tier 1 miss.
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
   rights or `MAXIMUM_ALLOWED` (`l7_etw::generic_opens_not_graded()` counts
   those), and READ-grade opens from requesters under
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
    etw_pid_lives.rs          # Pure per-pid record: which process held a pid when, and its image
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
    etw_short_lived_writers.rs # How many events of programs that live milliseconds name their path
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
