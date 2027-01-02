# Endpoint Security (macOS)

## Overview

Flodbadd includes an optional macOS Endpoint Security (ES) subsystem (`src/l7_es.rs`)
that consumes kernel-delivered process and file notifications. It is not a single
feature: two ES clients feed five independent consumers. The main client serves the first
four; a second client, which receives only the file opens under a small set of path
prefixes, serves the fifth.

| Consumer | What ES provides | Where it is read |
|---|---|---|
| L7 network attribution | A live process table keyed by pid (image path, argv, uid, parent and grandparent chain, code signing), filled by FORK / EXEC and by a rundown of the processes already running when the client subscribes | `l7_es::get_l7_for_session`, `l7_es::l7_for_pid`, `l7_es::enrich_session_l7` |
| File Integrity Monitoring | The FIM **event source** on macOS (`src/fim_es.rs`), plus a bounded file attribution table read as Tier 1 of the FIM backfill | `fim::spawn_fim_es_consumer`, `fim::kernel_table_attribution` |
| Process-event monitoring stream | `Exec` / `Fork` / `Exit` / `TaskAccess` / `Running` events into the bounded ring in `src/process_events.rs` | `process_events::recent`, `process_events::since`, consumers in the embedding application |
| Store-writer record | For each file under the stores the FIM watcher publishes, the processes that created, wrote, truncated, renamed, linked, cloned, exchanged or removed it (`src/store_writers.rs`) | `store_writers::rows_since`, `store_writers::take_dirty`, `store_writers::store_coverage` |
| Credential-open record | Which process opened a file of the cold credential set, remembered after the descriptor is closed (`src/credential_opens.rs`) | `credential_opens::recent_for_pid` |

ES never maps sockets to pids. That is still libproc's job (`l7_macos.rs`); ES supplies
the metadata to attach to the pid libproc names. This module is the macOS counterpart of
the eBPF module on Linux (`l7_ebpf.rs`) and the ETW module on Windows (`l7_etw.rs`).

## What Endpoint Security delivers

Apple's Endpoint Security framework delivers real-time events from the kernel to
user-space security clients. Flodbadd uses it for:

- Process lifecycle: FORK, EXEC, EXIT, with the executable path, argv, audit token, the
  creator and parent pids, and the process's start time.
- Kernel-vouched publisher identity: signing id, team id and the platform-binary flag come
  out of the exec message itself, so they cannot be forged by the process being observed.
- Task-port access: GET_TASK and GET_TASK_READ, the macOS primitives for reading another
  process's memory.
- File events: CREATE, WRITE, CLOSE, RENAME, UNLINK, with the responsible process attached
  at event time; while stores are published, also TRUNCATE, LINK, CLONE and EXCHANGEDATA.
- File opens (OPEN), on the second client, under the cold credential prefixes only.
- Per message: the kernel's timestamp and a global sequence number. A skipped number is the
  kernel's report that it dropped messages for the client.

## Architecture

```
          +------------------------------------------------------------------+
          |                            User space                            |
          |                                                                  |
          |  l7.rs  <-------- process table ---------+                       |
          |  (eager + batch L7)                      |                       |
          |                                          |                       |
          |  fim.rs <-------- FimSourceEvent --------+  l7_es.rs             |
          |  (fim-es consumer thread)                |  - es-client thread   |
          |          ^                               |    (main client)      |
          |          |  file attribution             |  - process table      |
          |          +------- table (Tier 1) --------+  - file attribution   |
          |                                          |    table              |
          |  process_events.rs <------- ring --------+                       |
          |  (Exec/Fork/Exit/TaskAccess/Running)     |                       |
          |                                          |                       |
          |  store_writers.rs <------- record -------+                       |
          |  (per-file writer rows)                  |                       |
          |                                          |                       |
          |  credential_opens.rs <------ opens ------+  - es-credential-open |
          |  (cold credential opens)                 |    thread (second     |
          |                                          |    client)            |
          |                              +-----------+-----------+           |
          |                              | EndpointSecurity.fwk  |           |
          |                              +-----------+-----------+           |
          +------------------------------------------|-----------------------+
                                                     | mach messages
                                                     v
          +------------------------------------------------------------------+
          |                           macOS kernel                           |
          +------------------------------------------------------------------+
```

The main client is created on a dedicated thread named `es-client`. A refused creation is
retried on that thread, the wait doubling from 10 seconds up to 5 minutes, because what was
missing can be granted while the daemon runs. A refused subscription is retried the same way:
the client is deleted and a new one asked for (`retry_until_configured`). Once the client has subscribed, the thread
records the processes already running (the rundown, below) and parks. It wakes when the
stores are published or withdrawn, and every 5 seconds, to bring the extended subscription
in line with them.

The handler closure does not run on that thread: it runs on Apple's serial ES dispatch
queue. It must never block, because the queue is serial and a stall there stalls the whole
stream. The shared state it touches is of four kinds: `DashMap` tables and atomics; lock-free
`ArcSwap` snapshots (the FIM roots, the FIM sink, the published stores); a bounded channel
it only `try_send`s into; and undeadlock `CustomMutex`es taken with the non-blocking
`try_with` (the process-event ring, the task-access coalescing table, the store-writer
record).

The second client is created the same way, retries included, on a thread named
`es-credential-open`, which parks for good once it has subscribed.

## Events subscribed

All subscriptions are NOTIFY. Neither client subscribes to an AUTH event, so neither can
block or delay process execution or file I/O.

The main client subscribes to ten events when it starts:

| Event | Used for |
|---|---|
| `NOTIFY_FORK` | Insert the child into the process table: parent = the forker (the message's process), grandparent = the forker's own parent from its row; push a `Fork` process event |
| `NOTIFY_EXEC` | Overwrite the row with the exec target's identity (path, argv, uid and user name, code-signing flags, signing id, team id, platform binary) and its parent (see below); push an `Exec` process event with the argv digest |
| `NOTIFY_EXIT` | Remove the pid from the process table; push an `Exit` process event |
| `NOTIFY_GET_TASK` | Push a `TaskAccess` event with `task_access_mode = 2` (control port), unless it repeats one pushed in the last 60 seconds (see "Task-access coalescing") |
| `NOTIFY_GET_TASK_READ` | The same with `task_access_mode = 1` (read-only port) |
| `NOTIFY_CREATE` | Record file attribution for the destination; emit a FIM `Create`; report a `CREATE` to the store-writer record |
| `NOTIFY_WRITE` | Record file attribution at the first write; emit a FIM `Modify`; report a `WRITE` with the file's identity (device and inode) |
| `NOTIFY_CLOSE` | Only when `ev.modified()` is true: record attribution; emit a FIM `Modify`; report a `WRITE` with the size the file is left with and its identity |
| `NOTIFY_RENAME` | Record attribution for **both** the source and the destination; emit a FIM `Delete` for the source and a FIM `Rename` for the destination; report `RENAME_FROM` and `RENAME_TO`, and the move of a directory, to the store-writer record |
| `NOTIFY_UNLINK` | Record attribution for the target; emit a FIM `Delete`; report a `REMOVE`, and the removal of a directory, to the store-writer record |

Four more are held in a subscription of their own, and only while stores are published
(`store_writers::is_configured`). They are the operations that change a file's content or
names without a write, and they feed the store-writer record only: the attribution table
and the FIM stream do not see them.

| Event | Used for |
|---|---|
| `NOTIFY_TRUNCATE` | Report a `TRUNCATE` with the file's identity |
| `NOTIFY_LINK` | Report a `LINK` on the source, with its identity, and `LINK` + `RENAME_TO` on the new name |
| `NOTIFY_CLONE` | Report a `CLONE` on the new path |
| `NOTIFY_EXCHANGEDATA` | Report an `EXCHANGE` on both files |

The subscription is separate so that a refusal leaves the first ten delivering: the refusal
is logged once and tried again at the thread's next look. When the stores are withdrawn the
thread unsubscribes; should that fail, the events keep arriving and record nothing, since no
store is published. `l7_es::extended_file_events()` says whether the subscription is in
place.

The credential-open client subscribes to one:

| Event | Used for |
|---|---|
| `NOTIFY_OPEN` | With target-path muting inverted, so that only opens under the muted prefixes are delivered: record the open in `credential_opens` (see "Credential-open client") |

On every message the main handler also compares the message's global sequence number with
the previous one. Each message carries the previous number plus one, so a skipped number
means the kernel dropped messages for this client: it is counted
(`l7_es::dropped_message_gaps()`) and, while stores are published, reported to the
store-writer record.

### The parent of an exec

In an ES message, `msg.process()` is the process that instigated the event. For
`NOTIFY_FORK` that is the forker. For `NOTIFY_EXEC` it is the exec'ing process itself, in
its pre-exec image: the same pid as `exec.target()`. Until 2.0.5 the exec arm recorded it
as the parent, so every macOS exec named its own pid as its ppid and a consumer's lineage
walk stopped at the first step: no ancestry on macOS.

`es_lineage::exec_lineage` (pure, unit-tested without ES) picks the parent from the
kernel's facts on the exec'ing process: `original_ppid` (the creator, unchanged when the
process is re-parented) first; then the ppid the fork arm recorded for the pid; then
`parent_audit_token()` / `ppid` (the current parent, launchd once re-parented). A row for
the pid that names another parent than `original_ppid` belongs to an earlier occupant of
the pid and lends nothing. Nothing that names the pid itself is ever a parent. The parent
is named by its own row, else by the fork row when it names the same parent, else by its
live image (`proc_pidpath`); never by the pre-exec image, which after an exec in place is
the process's own previous image. The posture security gate's lineage check
(`tests/security/run_lineage_gate.py`) asserts this end to end on every platform.

`Cargo.toml` enables the `endpoint-sec` crate's `macos_13_0_0` feature on the optional
dependency. The credential-open client needs it for inverted target-path muting, and it
includes the crate's macOS 11.3 feature level, which `NOTIFY_GET_TASK_READ` requires.

`NOTIFY_WRITE` is the highest-volume event ES emits: every write syscall by every process
on the machine. Both hot arms (WRITE and modified CLOSE) answer
`fim_attribution::is_attributable` on the borrowed path before allocating anything.

### The rundown

A process that predates the client has no FORK or EXEC in the stream. Right after the main
client subscribes, `rundown_running_processes` lists the running processes through libproc
(`l7_macos::list_all_pids`, `process_bsd_info`, `process_identity`) and, for each pid the
handler has not already written a row for, inserts a row (image, argv, uid, user name,
start time) and pushes a `Running` process event, as the ETW `Process/DCStart` rundown does
on Windows. Without it such a process had no kernel record, and the ancestry of its
children stopped at it.

- A rundown row carries the signing facts of the code the process runs, as the kernel
  holds them for the process (`l7_macos::running_code_signature`: the status flags, the
  signing identifier and the team identifier `csops` answers for the pid). They are the
  facts an exec message would have given, not those of the file on disk, which can have
  changed since the process loaded it. They are read only while the pid is still the
  process the row describes (its start is read before and after), and code the kernel
  does not hold valid, or that a debugger is attached to, is reported with no identifier,
  no team and no platform mark. Where
  the read fails, the `Running` event leaves `signing_id`, `team_id` and
  `is_platform_binary` unmeasured, never "unsigned", and the exit arm reads them from the
  EXIT message instead.
- A rundown row says which runtime switches its environment holds (see "Process-event
  monitoring stream"), read with its arguments from one read of the process's argument and
  environment area (`process_args::macos_command_line_and_runtime_switches`); unmeasured
  where the area cannot be read.
- Rows are recorded oldest first by their start in milliseconds (`rundown_order`), so a
  parent's row and event precede its children's, a parent and a child started in the same
  second included.
- The parent is named only when the listed parent started no later than the child. A pid
  that was handed out again is not the parent.
- The row's image epoch is the rundown itself (`known_since` equals `image_since`), so no
  L7 cache entry is ever re-read from it (see "The fork-time image and the L7 caches").

The thread logs the count: `ES rundown: N process(es) already running recorded`.

The process-event delivery mark is withheld from the client's start until
the rundown has pushed its rows (`process_events::rundown_started`,
`rundown_finished`). Every message the main client receives moves the
process-event delivery mark
(`process_events::note_delivered_through`) to its time less
`ES_DELIVERY_SLACK_MS`: the client's messages come in the order their events
happened, so every process event up to then has been pushed.

## L7 network attribution

Three entry points, all of which answer nothing when ES is unavailable:

- `get_l7_for_session(session)` is the eager path. It asks
  `l7_macos::quick_lookup_session_pid` which pid owns the session's 4-tuple (forward or
  reversed), then builds the answer from that pid's row. The lookup is served from one
  libproc socket snapshot shared by every caller, reused for up to 1 second and re-swept on
  a miss only when it is at least 100 ms old. Until `bb6539e` (2026-09-19) each call probed
  the sockets of every ES-known pid in turn, which was the dominant cost of the helper
  daemon on macOS.
- `l7_for_pid(pid)` is the row as the table holds it now: image, argv, user, parent and
  grandparent, and `spawned_from_tmp` from their image paths and scripts
  (`SessionL7::note_ancestor_scripts`, the rule every source shares).
  The eager path ends in it, and the L7 caches re-read an entry through it after an exec.
- `enrich_session_l7(pid, &mut l7)` fills in only the fields the base resolution left empty
  or left as a placeholder (`/proc/`-prefixed paths, `pid-` names, `uid-` usernames). It
  never overwrites a populated field.

In `l7.rs` the eager order is eBPF, then ETW, then ES, then plain libproc. On the batch
path the resolution source is reported as `EndpointSecurity` when `l7_es::is_available()`
is true and `MacosLibproc` otherwise.

### The fork-time image and the L7 caches

A child's row carries the forker's image from `NOTIFY_FORK` until its `NOTIFY_EXEC` is
processed. A session resolved in between (its first packets seen before the exec arm ran)
is attributed to that image, and the L7 caches would serve it for the life of the flow:
the session map serves a resolved entry as is, and the port cache validates its entry by
pid and start time, both unchanged by an exec in place.

Every row therefore carries an epoch (`es_epoch::ImageEpoch`): `known_since`, the fork
that created the row, carried across its execs when the row the fork arm wrote names the
parent the exec names (a row naming another parent is an earlier occupant's, see
`es_lineage`); and `image_since`, when the image it carries was recorded. The caches stamp
each entry with the instant before its process was read and ask `l7_es::exec_newer_than`
on every hit: the entry is re-read (`l7_es::l7_for_pid`) when the row stood for the process
at the stamp and its image is newer. A fork row is never newer than anything, nor is a row
created after the stamp. The exec arm takes the stamp last, right before the insert, so a
reader stamped between the two is as narrow a window as the insert itself. Details and the
cost model in `L7.md` ("Re-resolution after an exec").

The batch resolver has the same problem from another side. It reads processes from the
`sysinfo` table, which fixes a process's image when it first lists the pid, so a process
that exec'd in place after that listing keeps its first image there. A resolution read from
that table is therefore stamped with the pid's first listing rather than with the round
that read it (`note_listed_processes` in `l7.rs`), and is re-read from the ES row when
`exec_newer_than` reports an exec after the listing (`2027134`).

## FIM

### ES as the event source

Until 2026-09-08 the macOS FIM ran on FSEvents (`notify`) and asked ES *who* wrote a path
only after the fact. Since `ed2916d`, ES is the event source.

`FimWatcher::start` (through `start_with_roots`) waits up to 3 seconds, polling every
100 ms, for `l7_es::is_available()`, because the ES client subscribes on its own thread and
the decision cannot be made before it has had a chance. If ES is up, the watcher does not
register the paths with the FSEvents watcher at all; it installs an ES sink instead:

1. `fim_attribution::set_roots_with_record_only(roots, store_only_roots, recursive)`
   publishes the roots and returns the generation of that publication. This happens
   **before** the event-source decision, so the FSEvents fallback is covered too: the
   fallback still reads the ES attribution table for the writer pid, and gating on the ES
   sink's own roots would have left it empty.
2. `store_writers::configure(stores)` publishes the stores for the store-writer record, with
   a generation of its own. A caller that was given no home to resolve the stores under
   publishes that fact instead (`configure_unresolved`).
3. `fim_es::install(roots, recursive, owner)` creates a bounded `sync_channel` of capacity
   4096 and returns the receiver. The roots are the watched roots plus the delivery probe's
   directory, and `owner` is the roots generation, which names the watcher. Both the raw and
   the canonical spelling of each root are kept, since ES reports `/private/var/...` where
   callers pass `/var/...`.
4. The ES handler filters by root **inside the callback** before anything crosses the channel,
   so build trees and browser caches never leave the dispatch queue. A full channel increments
   `dropped_full` rather than blocking the queue.
5. `spawn_fim_es_consumer` runs a thread named `fim-es` that drains the receiver with a 500 ms
   `recv_timeout`, passes each event through a 500 ms `Coalescer`, translates it into the
   `notify` event shape the existing FIM translation already understands, and inserts the
   result with the writer's pid, name and image path attached. The translation is the one
   every event source goes through, so the same keep rules apply (`should_keep_fim_event`).

The `Coalescer` exists because ES emits a WRITE per open plus a modified CLOSE on top, and a
writer that appends in bursts produces several of each. FSEvents coalesced this for free. Only
`Modify` is coalesced; `Create`, `Rename` and `Delete` always pass and reset the window for
that path.

The ES source requires both the `endpointsecurity` and the `fim` feature: the
`fim_source_push` call sites in the ES handler are gated on `fim`.

### A client that comes up after the watcher

Creating the client can take far longer than those 3 seconds: `es_new_client` runs the
system's Full Disk Access check, which can last minutes after an install. A watcher that
started without ES therefore starts on FSEvents and, when a client is expected on this host
(`l7_es::es_expected()`), spawns a thread named `fim-es-late` that polls `is_available()`
every 5 seconds. Once the client is up, the thread installs the sink, starts the consumer
and only then retires FSEvents (the `notify` callback drops its events from that point), so
the switch can duplicate an event but never lose one (`2412358`).

FSEvents events carry no writer. While the client is expected but not up, an event that the
attribution cascade found no measured writer for (none, or only a guess such as a process
holding the parent directory) is flagged `writer_unmeasured` on the `FimEvent`: the
measurement was missing, which is not the same as nobody having written the file.

### One sink, released on stop

One sink exists at a time, the running watcher's. `fim_es::install` returns `None` while a
sink is installed; the watcher that meets one logs it and falls back to FSEvents for its own
lifetime rather than losing the roots.

`FimWatcher::stop` withdraws what that watcher published and nothing else.
`fim_attribution::clear_roots_if(generation)`, `store_writers::clear_if(generation)` and
`fim_es::uninstall_if(owner)` each act only when the publication is still the stopping
watcher's, so a watcher started later keeps its roots, its stores and its sink. Nothing
reads the attribution table while no watcher is running, which is why the roots are
withdrawn at all.

Until `2027134` the sink was a `OnceCell` that nothing cleared. A second file monitor
started in the same process found the stopped watcher's sink and ran on FSEvents for the
rest of the process's life, its events carrying a writer only when the attribution table
happened to hold the path.

### Delivery probe

`FimWatcher::is_running` is a flag set at start and cleared by `stop`. An event source that
dies underneath it (a consumer thread gone, a stream the OS dropped) leaves the flag up
while nothing arrives. The delivery probe (`src/fim_delivery.rs`, `b83facf`) measures
delivery instead of assuming it.

When `FimConfig::delivery_probe_dir` names a directory, the watcher adds it to the ES sink's
roots (or, on FSEvents, to the watched paths, non-recursively). It is not a root the status
reports, nor one the attribution sensors record for. A thread named `fim-probe` creates a
file named `edamame-fim-probe-<uuid>` there every 30 seconds, the first one 2 seconds after
start, and removes it. On the ES source the creation has to come back through the handler,
the sink and the consumer like any other event. `fim_delivery::observe` recognises only the
exact paths this process created, counts them as seen and keeps them out of the event
store.

`FimWatcher::delivery_status()` returns the record (`FimDeliveryStatus`), and its
`verdict()` reads `Delivering`, `Pending` (nothing overdue yet), `NotDelivering` once a
probe has gone unseen for 45 seconds, or `NotProbed` with the reason (no probe directory, a
probe that could not be written or stopped writing).

### The file attribution table

Independently of the event source, the handler maintains a `DashMap<String, FimEsAttribution>`
mapping recently touched paths to `(pid, process_name, process_path)`.
`fim::kernel_table_attribution` reads it as Tier 1 of the FIM attribution cascade:

```
1. kernel table      -- l7_es::get_file_attribution(path) on macOS
                        (fim_fanotify on Linux, l7_etw on Windows)
2. lsof result cache -- FIM_ATTRIBUTION_CACHE, 5,000 entries, 10s TTL
                        (60s for a remembered miss)
3. live lsof+sysinfo -- lookup_pid_for_path() + lookup_process_details(),
                        budgeted to FIM_BACKFILL_TIER3_PROBE_LIMIT (4) probes
                        per backfill pass
```

An event that arrives through the ES source already names its writer and skips the cascade.
The cascade runs for the FSEvents fallback and for the backfill of events still missing a
writer.

Lookups try the raw path first, then the canonicalized form, because ES records canonical
paths while callers often pass the symlinked spelling.

`lsof` runs under a 2-second deadline. One that overruns it is killed and `lsof` is not run
again for 10 minutes: it stats every mount, and a dead network mount leaves it waiting for
good, which used to park each attribution caller with it (`2412358`).

Temp-staging events get a kernel-table-only backfill
(`backfill_temp_events_from_kernel_tables`): map lookups, never `lsof`, so `/tmp` churn
cannot starve the budgeted Tier 3 probes reserved for credential-store candidates.

Recording is confined to the published roots: the FIM watch roots, and the store roots that
no watch root covers (below). With no roots published, nothing is attributable. That is an
absent capability, not a permissive verdict: the effect is that less is recorded, never
that an unwatched path is treated as watched.

### The `fim_attribution` module

`src/fim_attribution.rs` carries the roots and the `normalize` / `path_under_root` /
`is_attributable` predicates. It is shared by the ES sink filter and the attribution
confinement so the two cannot drift apart, and it is **deliberately not behind the `fim`
feature**: the sensors that consult it are gated on `endpointsecurity` and `etw`, which are
independent features, and a predicate that vanishes under a `#[cfg]` stops confining
anything without a compile error (the no-permissive-fallback rule).

The roots are one snapshot, replaced whole and read without a lock (`ArcSwap`). The readers
are the sensor callbacks, one call per kernel write event: they must never block, and a
try-lock would drop an attribution whenever two sensor threads met on it. Each publication
has a generation, returned by `set_roots` / `set_roots_with_record_only` and checked by
`clear_roots_if`.

A snapshot also carries the record-only roots: the store roots of `store_writers` that no
watch root covers. A path under one is attributable, so the sensors report it, and
`is_record_only` tells the file monitor to keep no event for it. A path that a watch root
covers is never record-only, so an operator root inside a store root keeps every event.

Linux needs none of this. fanotify is mark-based, so the kernel already filters to the
marked roots.

## Process-event monitoring stream

The ES handler pushes into the cross-platform ring in `src/process_events.rs`:

| Kind | Source event | Notes |
|---|---|---|
| `Exec` | `NOTIFY_EXEC` | Carries `signing_id`, `team_id` (both only while the message's code signing flags hold the signature valid and no debugger is attached, `l7_macos::signature_vouches`), `is_platform_binary` from the kernel message, plus `argv_sha256` and `argv_len`, and `runtime_switches` from the environment the message carries |
| `Fork` | `NOTIFY_FORK` | No argv (the child has not exec'd). The child's `signing_id`, `team_id` and `is_platform_binary` from the message: it runs its parent's code until it execs |
| `Exit` | `NOTIFY_EXIT` | Name, path and parent from the removed process-table row, or from the message when the row is missing. Signing id and team id from the row when it holds them, else from the message; `is_platform_binary` from the message |
| `TaskAccess` | `NOTIFY_GET_TASK` / `NOTIFY_GET_TASK_READ` | `target_pid` and `target_process_path` name the victim; `task_access_mode` is 2 for the control port and 1 for the read-only port. Coalesced (below) |
| `Running` | none: the rundown | A process already running when the client subscribed: pid, image, argv digest, and its parent only when the parent started no later than it did. The running code's signing facts and `runtime_switches` where they could be read (see "The rundown") |

`Exec`, `Fork` and `Running` events carry `process_start_ms`, the process's start as the
kernel records it, in milliseconds since the Unix epoch: from the message (`start_time()` of
the exec target or of the forked child) or, for the rundown, from
`process_events::process_start_ms(pid)`, the one derivation every sensor shares (`proc_pidinfo`
on macOS). It does not depend on when the event was delivered and it stays the same across
an exec, so two events that name the same pid and the same start describe the same process.
`Exit` and `TaskAccess` events leave it unset.

`runtime_switches` says, for each environment variable name the sensor was told to look for
(`process_events::set_runtime_switch_names`), whether the process's environment defines it.
Only names are compared (`process_events::runtime_switches_in`): no value is read or kept,
since an environment holds secrets. An `Exec` reads the environment the kernel received
with the exec; a `Running` row reads the process's own area. It is `None` on a `Fork`,
where the area could not be read, and while no name was given: unmeasured.

Invariant I5: raw argv never enters the ring. Only a SHA-256 digest over the NUL-joined argv
and the argument count are stored. The `EsProcessInfo.args` vector in the process table is a
separate in-memory structure used for L7 enrichment and is not part of this stream.

`task_access_mode` uses the PTRACE_MODE vocabulary shared with the Linux kprobe backend, so
every platform speaks the same language: 1 is READ (macOS `GET_TASK_READ`, Linux
`PTRACE_MODE_READ`), 2 is ATTACH (macOS control port, Linux `/proc/<pid>/mem`,
`process_vm_readv`, ptrace attach). The distinction matters because read-only task ports are
what `ps`, `sysmond` and process monitors hold all day.

### Task-access coalescing

A process monitor reads the task port of every process every few seconds, and those repeats
used to fill the ring. `push_task_access` pushes one `TaskAccess` event per (requester pid,
target pid, mode) per 60 seconds (`TASK_ACCESS_COALESCE_MS`); a repeat inside the window is
counted and dropped before the image paths are even read. The consumer reads task access as
edges, which the first event of a window carries.

The table of recent keys holds 4,096 entries. When it is full it sheds the entries older
than the window, then everything: a repeat may then be pushed again, but a first event is
never lost. When the table's lock is contended the event is pushed, because the handler
never waits, and a repeat in the ring costs an entry where a lost first event would cost an
edge.

### The ring

The ring is bounded at `PROCESS_EVENT_RING_MAX` = 16,384 entries (8,192 until `2027134`)
and is taken through undeadlock's `CustomMutex` with a non-blocking `try_with`, so a sensor
thread never blocks on it. An event pushed while a reader holds the lock is dropped and
counted (`dropped_locked`); an event pushed into a full ring evicts the oldest (`evicted`).

The ring is a window sized for its consumer's cadence, not a store. A consumer in the same
process reads `process_events::recent(limit)`. One in another process asks
`process_events::since(since_ms, limit)`, which returns the events at or after a timestamp
together with the timestamp of the oldest event the ring still holds, so the consumer can
tell when the ring turned over past its watermark. It returns `None` when the lock was
contended, never an empty answer standing for "no events".

A consumer in another process that starts after the sensor would find the ring's last
minutes only. The process that serves the stream to another one keeps the live record
beside the ring (`process_events::keep_live_processes`): for each process whose exit the
stream has not delivered, the event that began its record and the three newest after it
(`LIVE_EVENTS_PER_PROCESS`, 4 events each), for at most `LIVE_PROCESSES_MAX` processes (a
process past the bound is not kept, and counted).
`process_events::since_with_live` returns the ring's events together with the live record's
events the ring no longer holds. See "The process-event stream" in
[ARCHITECTURE.md](ARCHITECTURE.md).

The stream is notify-only and fail-open: a backend that cannot start simply never pushes.

## Store-writer record

`src/store_writers.rs` keeps, for each file under the stores the FIM watcher publishes,
the processes that operated on it. A store is a set of directories an application keeps one
file per unit of work in; the watcher receives the stores as `FimWatchRoots::stores` (a
`StoreSpec` each: roots, file suffixes, an optional path segment, pid-file roots), and a
running watcher attaches, changes or detaches them in place (`FimWatcher::replace_stores`:
the record is published again, the watch roots keep delivering). The
module is cross-platform and always compiled (fanotify and the ETW FileIo session feed it
too); this section covers what the ES handler contributes.

The handler reports each file operation to `store_writers::record`, which keeps those that
name a store file, with:

- the operation, as `ops` bits: `CREATE`, `WRITE`, `TRUNCATE`, `RENAME_TO`, `RENAME_FROM`,
  `REMOVE`, `LINK`, `CLONE`, `EXCHANGE`;
- the message's process: pid, the start time the kernel gives for it, and its image;
- the message's kernel time;
- the file's size, where the event carries it (a modified CLOSE);
- the file's identity (device and inode), where the event carries one: a WRITE, a modified
  CLOSE, a TRUNCATE, the source of a LINK.

The record keeps one row per process per file: first and last operation time, the
operations as a bit mask, a count. It never opens a file and holds no file content. A store
root that no watch root covers is published as a record-only root, so its operations reach
the record while the file monitor keeps no event for them.

What the record can vouch for depends on what the sensor delivered, so the handler reports
that as well, while stores are published:

- **Delivery.** On every message, the message's kernel time less 250 ms is recorded as the
  point up to which the client has delivered every event
  (`store_writers::note_delivered_through`).
- **Loss.** A skipped global sequence number is reported with `store_writers::note_lost`:
  the rows of every file are complete from that moment only.
- **Directories.** A renamed or removed directory (`note_rename`, `note_removal`) ends the
  completeness of the records below it, and a directory moved into a store is a gap of
  that store up to then.
- **Completeness.** `store_writers::sensor()` reports the `endpoint_security` sensor as
  delivering everything only while the client is available **and** the extended
  subscription is in place. Until then `store_coverage` reports each store as a gap.

The handler tries the record once and never waits for it. A report made while the record is
held is queued for the record's next holder, up to 4,096 reports; a full queue drops the
report and records that as dropped events. The record itself is bounded at 1,024 files,
with 4 rows and 8 spans each. What leaves it is counted, and a file record that leaves is
handed to its reader once more, as a tombstone.

## Credential-open client

`src/credential_opens.rs` remembers which process opened a file of the cold credential set
after the descriptor is closed. A poll of open files sees a credential file only while it
is held open, and a read that opens and closes the file within microseconds is over before
the poll looks. The cold set is published data: the credential files a healthy host opens a
handful of times an hour. Files that are opened continuously stay on the open-file poll.

On macOS the opens come from a second ES client (`run_credential_open_client`), separate
from the main one because its target-path muting is **inverted**: only the opens whose
target lies under a muted prefix are delivered. Inverting the main client's muting would
starve its CREATE / WRITE / CLOSE stream.

Each attempt to configure a client (`credential_open_configure`):

1. `credential_opens::kernel_watch_prefixes(&user_homes())` resolves the cold set's
   home-relative locations under every home in `/Users`, plus `$HOME`. Each path component
   is matched case-insensitively against what is on disk, so a prefix compares equal to the
   path the kernel reports. At most 1,024 prefixes across 64 homes. The list is read again
   at every attempt, so a client that waited days for Full Disk Access selects the homes and
   the cold set of the attempt that succeeds. An attempt that reads no prefix keeps the last
   list; with none when the thread starts, the client is not asked for at all and its state
   reads `unknown`.
2. `invert_muting(ES_MUTE_INVERSION_TYPE_TARGET_PATH)`.
3. Each prefix is muted with `ES_MUTE_PATH_TYPE_TARGET_PREFIX`. If none could be set, the
   client does not subscribe. An inverted client with nothing muted would deliver nothing,
   never every open on the machine, so a failed mute fails closed.
4. `subscribe(NOTIFY_OPEN)`. The handler calls
   `credential_opens::record_open(pid, euid, opener, path)`. The opener is the image the
   message names (`OpenEvent`) and the programs it acted for, named by the process table
   (`ProcessRecord`): the one the message holds responsible (`responsible_audit_token`) and
   the one that started it (its row's parent, else the message's). A program without a row is
   left out, and so are launchd, which starts every application, and a responsible program
   whose row is younger than the opener's: the system keeps naming a process that has ended,
   and its pid may be another's by then.

A refusal at step 2, 3 or 4 is a refused configuration: the client is deleted and a new one
asked for, on the backoff of a refused creation (10 seconds doubling to 5 minutes).

`record_open` ignores the recording process itself and any process running the same image
(the observer opens these files too), checks the path against the cold set again, and takes
the table with one non-blocking try: a contended record is dropped and counted. The table
holds the time of the last open per (process, path), up to 32 paths per process and 4,096
processes, each entry expiring after the published `credential_opens.open_ttl_secs`. A pid
whose image changed loses what the previous image opened, so a reused pid inherits nothing.
Nothing is written to disk.

Readers call `credential_opens::recent_for_pid(pid, image)`, or `recent_with_opener` for the
same paths and the opener. Once the client is subscribed,
its prefixes stay as the successful attempt resolved them: a home created later is watched
after the next start of the process.

## Fixes landed in 2026

| Commit | Date | What it fixed |
|---|---|---|
| `c5e2a44` | 2026-09-05 | Landed the process-event stream. During bring-up: the fork and exec handlers held a DashMap read guard across the child insert, which self-deadlocks the serial ES dispatch queue on a shard collision and froze the whole stream after the first colliding exec. The guard is now dropped before the insert. |
| `18d1134` | 2026-09-07 | `task_access_mode` on the wire. ES passes 2 for `GET_TASK` and 1 for `GET_TASK_READ`, in the PTRACE_MODE vocabulary shared with the Linux kprobe, so a consumer can tell a read-only monitor apart from an attach. |
| `7b23842` | 2026-09-08 | The kernel-time writer must be the writer, not the last reader. Recording every CLOSE made the file monitor's own hash read of a freshly written file replace the real writer with the monitoring process. Fix: subscribe `NOTIFY_WRITE` and record at the first write, and record CLOSE only when the kernel says the file was modified. Same commit started attributing the macOS per-user temp root (`/var/folders`), whose events carried a null writer by construction. |
| `ea48a38` | 2026-09-08 | The notify event for a fresh drop can be handled before the kernel table has the writer (FSEvents fires on the write while the ES WRITE message is still in flight), and a single-write drop never gets a second event to retry on. Added `backfill_temp_events_from_kernel_tables`, kernel tables only and never `lsof`. Same commit records the ES rename **destination** as well as the source, since the destination is the path FIM reports for an atomic replace (`write tmp; rename tmp -> file`). |
| `ed2916d` | 2026-09-08 | ES becomes the FIM event source: bounded channel, in-callback root filter, coalescing consumer, 3-second wait for ES availability at watcher start, FSEvents retained as the fallback. |
| `7d4ada3` | 2026-09-09 | `FimEvent.process_pid` so a consumer joins a FIM event to the writer's exec event by pid rather than by image path. Same commit split `platform_path_marked` out of `is_platform_binary`, so a PATH-shaped mark can never be mistaken for a kernel-vouched platform fact. |
| `0f42307` | 2026-09-10 | Confined kernel-time attribution recording to the FIM watch roots via the new always-compiled `fim_attribution` module. Both the ES client and the Windows ETW FileIo session had been recording an entry for every file event on the machine into a table whose only reader is `fim::kernel_table_attribution`, which is only ever asked about paths under a watch root. |
| `bb6539e` | 2026-09-19 | The eager L7 path stopped sweeping the sockets of every ES-known pid for each new session. `get_l7_for_session` answers from one shared libproc socket snapshot (1 s TTL, re-swept at most every 100 ms on a miss). |
| `cc5c8c7` | 2026-10-05 | An exec's parent is its creator. The exec arm recorded `msg.process()`, the exec'ing process itself, as the parent, so every exec named its own pid as its ppid and the lineage walk stopped at the first step. `es_lineage` picks the parent from the kernel's creator and parent facts and from the fork row. |
| `980e253` | 2026-10-06 | The credential-open record. A second ES client with inverted target-path muting receives `NOTIFY_OPEN` under the cold credential prefixes only and remembers the open after the descriptor is closed, which a poll of open files cannot do for a read that lasts microseconds. The `endpoint-sec` feature moved from `macos_11_3_0` to `macos_13_0_0` for the inversion. |
| `2412358` | 2026-10-16 | The status follows the client. `es_new_client` can take minutes to return after an install, and the status was decided 200 ms after start: a client that came up later read as disabled for good and FIM stayed on FSEvents, its events without a writer. Now a refused creation is retried with backoff (both clients), the status is computed when asked (Pending, Enabled, Disabled with the error), a watcher that started on FSEvents hands over to ES once the client is up, an event left without a writer meanwhile is flagged `writer_unmeasured`, and `lsof` runs under a 2-second deadline. |
| `8108961` | 2026-10-23 | `process_events::since`: a consumer in another process reads the events delivered since a timestamp, with the timestamp of the oldest event the ring still holds. |
| `ae5be2b` | 2026-10-28 | Every process-table row carries an image epoch (`known_since`, `image_since`) and the L7 caches ask `l7_es::exec_newer_than` on each hit. A session resolved from a fork-time row is re-read once the exec is recorded instead of keeping the forker's image for the life of the flow. |
| `b83facf` | 2026-10-29 | The FIM delivery probe. The watcher creates a file every 30 seconds in a directory of its own, on the same event source as its roots, and reports whether the event came back (`FimWatcher::delivery_status`). A watcher whose event source died used to read as running. |
| `2027134` | 2026-11-04 | Four sensor fixes. The rundown: the processes already running when the client subscribes get a row and a `Running` event, where a process older than the client had no kernel record and its children's ancestry stopped at it. `TaskAccess` events are coalesced per requester, target and mode per minute and the ring grows from 8,192 to 16,384: the repeats of a process monitor's task-port reads turned the ring over faster than its consumer drained it, and the exec records of short-lived processes were evicted unread. The FIM sink is released when its watcher stops: it was a `OnceCell` nothing cleared, so a second watcher in the same process ran on FSEvents for life. The exit arm reads the signing facts from the EXIT message when the row holds none, and a resolution read from the `sysinfo` table is stamped with the pid's first listing, so that a later exec re-reads the ES row. |
| `3f348ac` | 2026-11-10 | The handler feeds the store-writer record: creations, writes, modified closes with the file's size, renames and unlinks, each with the process's pid and kernel start. TRUNCATE, LINK, CLONE and EXCHANGEDATA are subscribed on their own, so a refusal leaves the first set delivering. A skipped global sequence number is reported to the record as dropped events. `a54a0f5` (2026-11-11) adds the file's identity where the event carries one. |
| `7e65749` | 2026-11-11 | The extended subscription is held only while stores are published and dropped when they are withdrawn; the publication wakes the client thread. Publications of the watch roots and of the stores carry a generation, so a watcher that stops withdraws its own and leaves in place those of a watcher started after it. |
| `c50ba8a` | 2026-11-11 | The FIM sink records the watcher that installed it (`install(.., owner)`, `uninstall_if(owner)`): a watcher that stops after a later one started does not release the later one's sink. A path under an ordinary watch root is never record-only. |
| `75c9f23`, `722e8de` | 2026-11-12 | Process events carry `process_start_ms`, the kernel start time of the process, read by one function every sensor shares (`process_events::process_start_ms`). |
| `082b601`, `8f822cf` | 2026-11-13, 2026-11-14 | The handler reports to the store-writer record the directories renamed or removed and, on every message, up to when the client has delivered; both only while stores are published. |
| `a8fc898` | 2026-11-16 | The two macOS benchmark workflows take the test executable's path from cargo's JSON output. A cargo that writes test binaries outside `target/debug/deps` left the signing loop with nothing to sign, so the ES benchmark had not run, which `continue-on-error` hid at first. |

## Enabling Endpoint Security

### Cargo feature

```toml
[dependencies]
flodbadd = { version = "*", features = ["packetcapture", "endpointsecurity", "fim"] }
```

`endpointsecurity` pulls in `endpoint-sec` 0.5 with the `macos_13_0_0` feature. `fim` is
required for the FIM event source. `endpointsecurity` alone still gives the process table,
the process-event stream and the credential-open record. The file attribution table and the
store-writer record are compiled either way, but they fill only while a FIM watcher has
published roots and stores, which takes `fim`.

### Runtime requirements

| Requirement | Details |
|---|---|
| macOS version | 13.0+. `FlodbaddL7Es::init` reads `sw_vers -productVersion` and disables itself below 13: neither client thread is started. |
| Privileges | Root (LaunchDaemon, or `sudo` for tests). |
| Entitlement | `com.apple.developer.endpoint-security.client` |
| Full Disk Access | Creating a client runs the system's Full Disk Access check, and a refused creation is retried, so the access can be granted while the daemon runs. The check itself can take minutes after an install; the status reads `Pending` meanwhile. |
| Provisioning profile | Required at runtime. AMFI authorizes the restricted entitlement only against an embedded profile. |
| Distribution | Developer ID, notarized. Not Mac App Store. |

### Entitlement request

The `com.apple.developer.endpoint-security.client` entitlement must be requested from Apple:

1. Go to [developer.apple.com/contact/request/system-extension](https://developer.apple.com/contact/request/system-extension/)
2. Select "Endpoint Security" as the extension type
3. Describe the use case (network session process attribution for security monitoring)
4. Apple typically responds within 1-2 weeks

Development without the entitlement: disable System Integrity Protection on the development
machine (`csrutil disable` from Recovery, reboot). With SIP disabled, ES clients can be
created without the entitlement. Re-enable SIP before shipping.

### The provisioning profile is not optional

A restricted entitlement is authorized at runtime by an embedded provisioning profile inside
an app-like bundle, not by a loose system-wide profile. `edamame_helper/macos/make-pkg.sh`
takes `--provisioning-profile` and copies it to `Contents/embedded.provisionprofile` inside
the bundle before signing with the hardened runtime and the entitlements plist. A loose Mach-O
dropped into Application Support is still subject to AMFI policy and may be killed on exec.
`edamame_posture` packages the same way.

For local development, `make install_provisioning` in `edamame_helper` or `edamame_posture`
installs the profile.

## Where the ES client runs

### edamame_helper (production)

Both ES clients run inside the `edamame_helper` LaunchDaemon:

- Already runs as root.
- Already handles packet capture via flodbadd, so the process table is in-process and there is
  no IPC hop.
- No System Extension needed.

`macos/edamame_helper.entitlements` carries the entitlement; `macos/make-pkg.sh` applies it
during code signing and embeds the provisioning profile.

### edamame_posture (standalone)

`edamame_posture` runs as root on macOS, so it uses ES directly when built with the
`endpointsecurity` feature. No helper needed. Its `.pkg` embeds the provisioning profile the
same way.

### The EDAMAME app (Flutter)

The Flutter app is sandboxed and cannot use ES. It reads session data, FIM events and
ES-derived L7 metadata from the helper over gRPC.

## The client's own process

The main client sets no mute. Every muting call in `l7_es.rs` is on the credential-open
client, and there it selects what is delivered. The handler therefore also receives the file
operations of the process that hosts it, and the code accounts for that where it matters:

- A CLOSE is recorded only when the kernel reports the file modified. Recording every close
  made the hosting daemon's own read of a freshly written file (to hash it for FIM) that
  file's writer (`7b23842`).
- `credential_opens::record_open` drops the opens of the recording process itself and of any
  process running the same image.
- The FIM delivery probe relies on it: the watcher creates a file itself and waits for the
  event to come back through the handler, the sink and the consumer.

### Testing implications

Most of the logic is tested without a client. The parent rule (`es_lineage`), the image
epoch (`es_epoch`), the task-access coalescing, the sequence-gap check, the
extended-subscription step, the ownership of the FIM sink and the `Coalescer` are pure
functions with unit tests, and `l7_es::isolated_table_for_tests` gives a test a process table
of its own behind the same `exec_newer_than` / `l7_for_pid` readers the L7 caches use.

What needs a signed, entitled binary running as root is the client itself:

1. `l7_es::tests::test_es_entitlement_active` checks that the client initializes and that
   the process table fills. It skips when not root or when the client is unavailable.
2. `tests/fim_attribution_benchmark_test.rs` drives a writer in a child process through a
   FIM watcher and reports how many of its events were attributed, before and after the
   backfill, with the ES counters and a sample of the attribution table. Its only assertions
   are that the files were written and that FIM captured `Create` events for them.

## Graceful fallback

While ES is unavailable, `is_available()` returns false, the tables stay empty and every
lookup returns `None`. `get_l7_for_session` short-circuits on the availability flag before
touching the process table.

Unavailable is not always final. Below macOS 13 the client is never started. When its
creation is refused (no entitlement, not root, no Full Disk Access, SIP policy) it is
retried, and when `es_new_client` has not returned yet nothing has failed at all.
`l7_es::es_support()` says which: `Enabled`, `Disabled` with the error and the fact that it
is being retried, or `Pending`. `l7_es::es_expected()` is true on a supported macOS built
with the feature, whether or not the client is up, so a caller can tell a measurement that
is missing from one that is absent.

On non-macOS targets, and on macOS without the `endpointsecurity` feature, `l7_es` compiles a
stub module with the same public surface: `is_available()` and `es_expected()` are false, the
getters return `None` or empty collections, and `enrich_session_l7` does nothing. No caller
needs a `#[cfg]`.

| Subsystem | ES available | ES unavailable |
|---|---|---|
| L7 | ES eager path, then libproc, then netstat | libproc + sysinfo, then netstat |
| FIM events | ES source: kernel-time events, writer attached in the callback | FSEvents (`notify`) watcher, which hands over to ES if the client comes up later |
| FIM attribution | Tier 1 kernel table hits | Tier 2 lsof cache, Tier 3 live lsof + sysinfo. An event left without a measured writer (none, or a guess) while the client is expected is flagged `writer_unmeasured` |
| Process events | `Exec` / `Fork` / `Exit` / `TaskAccess` / `Running` in the ring | Nothing is pushed |
| Store-writer record | Operations recorded per store file | Nothing recorded. `store_writers::sensor()` reports `active: false` and `store_coverage` reports each store as a gap |
| Credential opens | Opens under the cold prefixes recorded | Nothing recorded; readers see no open |

## Platform support

| Platform | ES support | Notes |
|---|---|---|
| macOS 13+ | Full | Process, task-port, file and file-open events |
| macOS 10.15-12 | None as built | `init` disables itself below 13 |
| macOS < 10.15 | None | Framework not available |
| Linux | None | eBPF for L7 and process events, fanotify for FIM attribution, the store-writer record and credential opens (`EBPF.md`) |
| Windows | None | ETW for L7, process events, FIM attribution, the store-writer record and credential opens (`ETW.md`) |

## Performance

### L7 resolution

From the L7 benchmark (`tests/l7_benchmark_test.rs`, results tabulated in `L7.md`):

| Metric | macOS + ES | macOS libproc only |
|---|---|---|
| Resolution at 50 ms hold | 100% | 33% |
| Overall resolution | 71% | 62% |
| Minimum detectable session | 50 ms | 50 ms |

ES does not lower the 50 ms floor on macOS, because the socket lookup is still libproc's.
What it buys is reliability at the boundary: once libproc has named the pid, the eager path
reads image, argv and lineage from the pre-populated table, one map read with no system
call, where the path without ES refreshes the process and its two ancestors through
`sysinfo` at that moment (`extract_l7_from_pid_fresh`). The row stays in the table until the
EXIT event is processed.

The figures are those of the `L7.md` table, which dates from April 2026. The eager path
then probed the sockets of each ES-known pid in turn; since `bb6539e` it answers from the
shared libproc socket snapshot, and the figures have not been measured again since.

### FIM path

From `0f42307`, measured on a release build: the FIM path already reports `total: 0ms` per
batch and the helper idles at 6-12%. That commit is explicit that it is **not** a fix for
helper CPU. The periodic burst is the 12-14 MB session payload, which predates those changes.
Confining the attribution tables removes work that was never read, nothing more.

### Memory bounds

| Collection | Bound | TTL | Pruning |
|---|---|---|---|
| `process_table` (DashMap) | OS process count | none | EXIT events remove entries |
| `file_attribution_table` (DashMap) | 50,000 entries | 30s | Lazy, every 1,000th insert, plus a hard cap that evicts oldest first |
| `FIM_ATTRIBUTION_CACHE` (DashMap) | 5,000 entries | 10s (60s for a miss) | Lazy, every 500th insert, plus hard cap |
| `fim_es` channel (`sync_channel`) | 4,096 events | n/a | Full channel increments `dropped_full`; the handler never blocks |
| `Coalescer.last_modify` | 8,192 paths | 500ms window | Past 8,192 paths, the entries older than the window are dropped |
| `process_events::RING` | 16,384 events | n/a | Oldest evicted, counted |
| `TASK_ACCESS_RECENT` | 4,096 keys | 60s window | When full, the entries older than the window are dropped, then all of them |
| `credential_opens` table | 4,096 processes, 32 paths each | published `open_ttl_secs` | Expired entries pruned on read and when full; then the least recently active process, the oldest path |
| `store_writers` record | 1,024 files, 4 rows and 8 spans each; 4,096 queued reports; 1,024 tombstones | n/a | The least recently active file leaves first; what leaves is counted |

`prune_file_attribution_table` uses `Instant::now().checked_sub(TTL)` rather than plain
subtraction: the monotonic-from-boot clock underflows and panics within TTL seconds of boot,
and nothing can be older than the window at that point anyway.

## Counters and diagnostics

`l7_es::file_event_stats()` returns a nine-element tuple:

```
(create, create_dest_some, create_dest_none, write, close, close_modified, rename, unlink, other)
```

`create_dest_none` counts CREATE messages ES delivered without a resolvable destination, which
are dropped. `close` versus `close_modified` shows how much of the close volume the modified-only
rule suppresses. `other` counts messages for event types the handler does not match, which should
stay at zero for the subscribed set. The four extended events are matched but have no counter
of their own in this tuple.

`l7_es::dump_file_attribution_paths(max)` returns up to `max` `(path, pid, process_path)` triples
from the attribution table, for eyeballing what is actually being recorded.

`tests/fim_attribution_benchmark_test.rs` consumes both: it prints all nine counters, sums
`create + write + close + rename + unlink` as the system event total, and dumps a 15-entry table
sample tagged `MATCH` or `sys` so a run can show whether the benchmark's own files made it in.

Other accessors:

| Accessor | Returns |
|---|---|
| `l7_es::es_support()` | The client's state now, as a string: `Enabled: ...`, `Disabled: ...` with the error, `Pending: ...`, or why ES cannot run in this build or on this OS |
| `l7_es::es_expected()` | Whether a client is meant to run here, up or not |
| `l7_es::process_count()`, `l7_es::file_attribution_count()` | Table sizes |
| `l7_es::dropped_message_gaps()` | Times the main client's global sequence number skipped |
| `l7_es::extended_file_events()` | Whether the TRUNCATE / LINK / CLONE / EXCHANGEDATA subscription is in place |
| `fim_es::stats()` | `(delivered, dropped_because_full)` since the sink was installed |
| `fim_es::root_count()`, `fim_attribution::root_count()` | Root spellings installed in the sink, and published for attribution |
| `FimWatcher::delivery_status()` | The delivery probe's record |
| `process_events::counters()` | Events pushed per kind, with `evicted` and `dropped_locked` |
| `credential_opens::counters()` | `(recorded, dropped_locked)` |
| `store_writers::sensor()`, `store_writers::counters()` | The sensor's state (`kind`, `active`, `extended_events`, `dropped_reports`, `complete_since_ms`), and the record's counters |

The process-event ring also logs its counters every 5,000 events of a kind, so a hosting
daemon's log shows the stream is alive.

## Troubleshooting

### ES client creation fails

```
ES client creation failed (needs the entitlement, root and Full Disk Access): <error>; retrying every 10s up to 5 min
```

The warning is logged once per reason; later attempts with the same reason log at debug
level, and `l7_es::es_support()`
reads `Disabled: ES client failed ...` with the last error until an attempt succeeds. A
status of `Pending: ES client not subscribed yet ...` is not a failure: `es_new_client` has
not returned.

Causes: missing `com.apple.developer.endpoint-security.client` entitlement, not running as
root, no Full Disk Access, or SIP enabled with no Apple-approved entitlement and no embedded
provisioning profile.

Fixes:

1. Run as root (helper LaunchDaemon, or `sudo`).
2. For development, disable SIP (`csrutil disable` from Recovery) or install the provisioning
   profile locally (`make install_provisioning` in `edamame_helper` or `edamame_posture`).
3. For production, install via the notarized `.pkg`, which wraps the binary in an app-like
   bundle with `Contents/embedded.provisionprofile`.

### Process table empty

The rundown fills the table as soon as the client subscribes, so an available client with
an empty table points at the rundown or at the subscription. If ES reports available but
`process_count()` stays at zero:

1. Check the logs for subscription errors and for the line
   `ES rundown: N process(es) already running recorded`.
2. Verify the process is running as root.
3. Restart the daemon.

### FIM events stop, or the writer is null

- `FimWatcher::delivery_status()` reads `NotDelivering`: a probe file the watcher created has
  not come back for 45 seconds, so events are not reaching it, whatever `is_running` says.
- `fim_es::stats()` shows `dropped_because_full` climbing: the consumer thread is not keeping
  up with the ES callback, and events under the roots are being dropped at the channel.
- `fim_attribution::root_count()` is zero while FIM is supposed to be running: the roots were
  never published or were cleared, so nothing is attributable and every event loses its writer.
- Events carry `writer_unmeasured`: the watcher started before the client was up and runs on
  FSEvents. The log line "Endpoint Security came up N s after the file monitor; it is now
  the event source" marks the handover.
- The log line "ES sink already installed; falling back to FSEvents for this watcher" means
  another watcher that is still running in the same process holds the sink. A watcher that
  was stopped releases it.

### The store-writer record reports a gap

- `store_writers::sensor()` shows `extended_events: false` while stores are published: the
  TRUNCATE / LINK / CLONE / EXCHANGEDATA subscription was refused (the log has "ES subscribe
  to TRUNCATE/LINK/CLONE/EXCHANGEDATA failed") and is tried again every 5 seconds.
- `dropped_reports` climbs: the kernel dropped messages for the client (a skipped global
  sequence number).

### ES events not delivered

```
ES subscribe refused: process and file events stay off until a retry succeeds
```

The kernel refused the subscription, for instance because an event type in the array is
unavailable on this OS version. That is what the product asks of macOS, so the line is an
`error!` (once per reason; the error itself goes to debug level). The client is deleted and a
new one asked for on the backoff of a refused creation; meanwhile the status reads `Disabled`
with `subscribe:` in the error and `client_states()` reads `refused_configuration`. The
module requires macOS 13+ and builds against the `endpoint-sec` `macos_13_0_0` feature.

The credential-open client logs its own lines: "ES credential-open client creation failed"
(a warning), the refused configurations as errors ("ES credential-open client: muting
inversion refused", "ES credential-open client: no credential path could be selected", "ES
credential-open subscribe refused: credential opens stay unrecorded until a retry succeeds"),
"ES credential-open client: no credential path to watch; not subscribing" when the thread
starts with none, or "subscribed to NOTIFY_OPEN on N cold credential prefixes".

## Build and test

```bash
# Full macOS suite, codesigning the test binaries with the ES entitlement first
make macos_test

# L7 benchmark with and without ES
make macos_benchmark
make macos_benchmark_no_es

# FIM attribution benchmark with and without ES
make macos_fim_benchmark
make macos_fim_benchmark_no_es

# The ES initialization test alone, on a Developer ID signed binary
make macos_es_test

# The process-event stream against a known workload (signed, entitled binary)
cargo run --example process_events_monitor --features endpointsecurity,examples -- --seconds 20 --storm 200
```

`macos_codesign_es` builds the test binaries with
`--features packetcapture,asyncpacketcapture,endpointsecurity,fim --no-run`, writes a
throwaway entitlements plist, and codesigns every test binary under `target/debug/deps`.
Unless `CODESIGN_IDENTITY` names a certificate it signs ad hoc, which only works in CI or
with SIP disabled.

`macos_es_test` signs the library's unit-test binary with a Developer ID identity, the
hardened runtime and the entitlement, then runs `test_es_entitlement_active` as root. It
stops early when no ES provisioning profile is found.

`macos_codesign_es` and the two benchmark targets look for test binaries under
`target/debug/deps`. A cargo that writes them elsewhere leaves them with nothing to sign or
run, which is why the two benchmark workflows (`.github/workflows/l7_benchmark.yml`,
`fim_attribution_benchmark.yml`) take the executable's path from
`cargo test --no-run --message-format=json` instead (`a8fc898`).

## Code structure

```
flodbadd/
  src/
    l7.rs             # L7 dispatch: eager (eBPF, ETW, ES, libproc) and batch paths
    l7_es.rs          # Both ES clients, process table, file attribution table, rundown
                      # (macOS only; a stub with the same surface elsewhere)
    l7_ebpf.rs        # eBPF resolution (Linux)
    l7_etw.rs         # ETW resolution + FileIo attribution (Windows)
    l7_macos.rs       # libproc: socket-to-PID mapping and snapshot, pid listing,
                      # process identity and start time (macOS)
    fim.rs            # FIM watcher, event-source selection, tiered attribution, backfill
    fim_es.rs         # ES sink: bounded channel, root filter, owner, Coalescer (macOS)
    fim_attribution.rs# Always-compiled root predicates shared by ES and ETW
    fim_delivery.rs   # FIM delivery probe
    fim_events.rs     # FIM event store (10,000 events, 8h retention)
    fim_fanotify.rs   # fanotify attribution (Linux)
    process_events.rs # Cross-platform process-event ring + counters, process start time
    store_writers.rs  # Always-compiled per-file record of the processes on store files
    credential_opens.rs # Cold credential opens remembered per process
    capture.rs        # Calls l7_es::init_and_log_status() on capture start
  tests/
    l7_benchmark_test.rs              # L7 network attribution benchmark
    fim_attribution_benchmark_test.rs # FIM attribution benchmark (ES vs lsof)
  examples/
    process_events_monitor.rs         # Live harness for the process-event stream

edamame_helper/
  macos/
    edamame_helper.entitlements  # ES entitlement plist
    make-pkg.sh                  # Bundle + embedded.provisionprofile + signing
```

ES initialization is idempotent (a `OnceCell` behind `l7_es::global()`) and is triggered from
both `capture.rs` and `fim.rs`, so the client is up whenever either subsystem starts.

## Rust crate

`endpoint-sec` 0.5 provides the safe bindings to `EndpointSecurity.framework`:

- `Client::new()` creates a client with an event handler closure.
- `Client::subscribe()` and `Client::unsubscribe()` take the `es_event_type_t` array.
- `Client::invert_muting()` and `Client::mute_path()` set up the credential-open client.
- `Message` / `Event` / `Process` give the event accessors, among them the message's
  `time()` and `global_seq_num()` and the process's `start_time()`, `original_ppid()` and
  `parent_audit_token()`.
- `AuditToken` yields pid and euid.
- `version::set_runtime_version()` gates the version-dependent accessors; `init` sets it from
  `sw_vers` output, defaulting to 13.0 when parsing fails.

`FlodbaddL7Es` carries `unsafe impl Send + Sync`. The justification is in the source: the
struct holds only the shared tables, counters and status values, which are `Send + Sync`
themselves, while each `!Send` `Client` lives exclusively on its own thread (`es-client`,
`es-credential-open`) and is never reachable through the struct.

## Security considerations

### Privilege model

An ES client requires root. The helper LaunchDaemon satisfies this. The main client receives
system-wide process, task-port and file events, which is what makes comprehensive attribution
possible, and also means the helper has broad visibility into system activity. What it sees
goes into bounded in-memory structures only: the process and attribution tables, the
process-event ring, the FIM event store, the store-writer record and the credential-open
table. These modules write none of it to disk.

### No AUTH events

Observation only. Neither client blocks or delays a syscall.

### Event volume

FORK/EXEC/EXIT are high-frequency on busy systems, and NOTIFY_WRITE is higher still. The
mitigations are: a root predicate answered on the borrowed path before any allocation, a
bounded and TTL'd attribution table with lazy pruning, an in-callback root filter on the FIM
sink, a bounded channel that drops rather than blocks, a coalescer on the consumer side,
task-access events coalesced before they reach the ring, the extended file events subscribed
only while stores are published, and file opens delivered only under the cold credential
prefixes.

### argv never stored raw in the stream

Invariant I5. argv routinely carries secrets, so the process-event ring holds only a SHA-256
digest and the argument count.

## Related documentation

- [Apple Endpoint Security](https://developer.apple.com/documentation/endpointsecurity)
- [endpoint-sec crate](https://docs.rs/endpoint-sec/)
- [L7.md](L7.md) -- L7 resolution paths and benchmark results
- [EBPF.md](EBPF.md) -- Linux counterpart
- [ETW.md](ETW.md) -- Windows counterpart
