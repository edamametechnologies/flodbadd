# Flodbadd Architecture

Host visibility library powering the EDAMAME security platform: network
sessions, the processes behind them, and what those processes do to files and
to each other.

## Overview

Flodbadd has two halves that share one process table.

The network half transforms raw packets into enriched, security-aware sessions:

1. **Packet Capture** - pcap on Linux and macOS, Npcap on Windows
2. **Session Reconstruction** - Stateful TCP/UDP tracking with Zeek-style history
3. **Intelligence Enrichment** - ASN, DNS, TLS SNI, mDNS, process attribution
4. **Security Analysis** - Whitelists, blacklists, ML anomaly detection

The host half observes the kernel through one sensor per desktop platform
(eBPF and fanotify on Linux, Endpoint Security on macOS, Event Tracing for
Windows) and turns what it delivers into:

5. **Session-to-process attribution** - which process owns a session, with its lineage
6. **File Integrity Monitoring** - file events with the writing process attached (feature: `fim`)
7. **A process-event stream** - exec, fork, exit and cross-process memory access
8. **Credential-open and store-writer records** - which process opened a
   credential file, and which processes operated on an application's own files

Every sensor is observe-only and fail-open: nothing in flodbadd blocks or
delays a syscall, and a sensor that cannot start leaves its consumers on
their polling fallbacks.

## Module Structure

```
src/
│   Network capture and sessions
├── capture.rs            # Main orchestration (FlodbaddCapture); starts the sensors
├── capture_start.rs      # Why a capture did not start, logged once per change of cause
├── capture_end.rs        # How a capture task ended: asked, or by itself, and why
├── packets.rs            # Packet parsing and session processing
├── sessions.rs           # Session data structures, retention constants
├── session_cursor.rs     # What each incremental reader has already been given
├── packetstats.rs        # Capture counters
├── interface.rs          # Network interface enumeration
├── ip.rs                 # IP utilities, local-network detection
│
│   Session analysis
├── analyzer.rs           # Extended Isolation Forest anomaly detection (12 features)
├── whitelists.rs         # Rule-based whitelist engine
├── blacklists.rs         # IP-based blacklist with CIDR
│
│   Name and network intelligence
├── dns.rs                # Passive DNS processing
├── resolver.rs           # Active DNS with caching
├── sni.rs                # TLS ClientHello server-name extraction
├── dns_patterns.rs       # Hostname shape helpers (reverse-DNS patterns); always compiled
├── mdns.rs               # Multicast DNS discovery
├── asn.rs                # ASN lookups (asn_v4_db.rs, asn_v6_db.rs)
│
│   Session-to-process attribution (L7)
├── l7.rs                 # Resolution dispatch, retry queue, port and host caches
├── l7_endpoints.rs       # The endpoint-consistency rule every fallback shares
├── l7_macos.rs           # libproc socket-to-pid mapping (macOS)
├── l7_trait.rs           # Common backend surface (defined, not yet implemented)
├── open_files.rs         # A session process's open files, sensitive ones labelled
├── process_args.rs       # Exact command-line read on macOS (KERN_PROCARGS2)
│
│   Kernel sensors
├── l7_ebpf.rs            # Linux: eBPF loader, connection map, process events
├── dns_ebpf.rs           # Linux: DNS query-to-process tracking
├── l7_es.rs              # macOS: Endpoint Security client, process and file tables
├── l7_etw.rs             # Windows: both ETW sessions and their tables
├── etw_fileio_payload.rs # Pure decoder for ETW FileIo events (tested on every host)
├── etw_process_payload.rs# Pure decoder for ETW Process events (tested on every host)
├── win_path_normalize.rs # One canonical spelling for a Windows path
├── process_events.rs     # The cross-platform process-event ring
├── local_peer.rs         # Who holds the client end of a loopback connection; live parent chains
├── credential_opens.rs   # Which process opened a cold credential file
├── store_writers.rs      # Per file of a published store: the processes that operated on it
│
│   File integrity monitoring (feature: fim)
├── fim.rs                # Watcher, event-source selection, writer attribution, backfill
├── fim_events.rs         # FimEvent and the bounded event store
├── fim_es.rs             # macOS: Endpoint Security as the event source
├── fim_fanotify.rs       # Linux: kernel-time writer, creator and removal tables (needs ebpf too)
├── fim_attribution.rs    # Watch roots published to the sensors, the writer settle time; always compiled
├── fim_delivery.rs       # Delivery probe: do events still reach the watcher
├── sensitive_paths.rs    # The sensitive-path catalog (labels, watch roots, credential set)
├── temp_paths.rs         # Temp-directory predicate; always compiled
├── own_checks.rs         # Processes this product launched for its own checks (Windows); always compiled
│
│   LAN discovery
├── arp.rs                # MAC address resolution
├── broadcast.rs          # ICMP broadcast ping
├── neighbors.rs          # Neighbor table scanning
├── device_info.rs        # Device information aggregation
├── oui.rs                # MAC OUI vendor lookup
├── profiles.rs           # Device type identification
├── port_info.rs          # Open-port record of a scanned device
├── port_vulns.rs         # Port vulnerability database
├── vendor_vulns.rs       # Vendor vulnerability tracking
├── vulnerability_info.rs # Vulnerability record type
│
│   Support
├── cloud_model_fallback.rs # Encoding of the embedded model snapshots
├── windows_npcap.rs      # Npcap SDK and runtime setup (Windows)
├── task.rs               # Stoppable task handle
└── error.rs              # Error types
```

Seven data sets are published models with an embedded snapshot (`*_db.rs`):
whitelists, the shared-infrastructure owners the whitelist matcher reads,
blacklists, device profiles, port vulnerabilities, vendor vulnerabilities and
the sensitive-path catalog. The snapshot is what the
library runs on before the first download and whenever the published model
cannot be fetched. The ASN and OUI tables (`asn_v4_db.rs`, `asn_v6_db.rs`,
`oui_db.rs`) are compiled in and change only with a release. `update-oui.sh`
writes the OUI table from the IEEE Registration Authority's public listings;
`tools/build_oui_db.py` states the terms of use and how vendor names are
spelled (the vendor vulnerabilities are looked up by exact name).

### File Integrity Monitoring Path

`FimWatcher` (`fim.rs`) turns filesystem events into `FimEvent`s in a bounded
store (`FimEventStore`: 10,000 events, 8 hours). Where the events come from
depends on the platform:

| Platform | Event source | Writer attached by |
|---|---|---|
| macOS | Endpoint Security (`fim_es.rs`) when its client is up; FSEvents through `notify` otherwise, handing over to Endpoint Security if the client comes up later | The ES message itself |
| Linux | inotify through `notify` | The fanotify writer, creator and removal tables (`fim_fanotify.rs`) |
| Windows | `ReadDirectoryChangesW` through `notify` | The ETW FileIo tables (`l7_etw.rs`), with a deferred worker that asks again at 2 s and 8 s, and settles a sensitive write's holders and closer once the session has delivered past it |

The roots come in three classes (`FimWatchRoots`). Every event under an
**operator** root is kept. Events under a **default** root (the catalog's
watch roots, the temp roots) are kept only when the path is sensitive, under a
temp root or labelled by the sensitive-path catalog. A **store** root is
published to the kernel sensors for the store-writer record
(`store_writers.rs`) and adds no file event of its own. In a CI job
(`FimMode::CI`) the default roots are the job's workspace and temp directory
and the coding agents' configuration directories the catalog's `watch_roots_ci`
lists, those that exist in the home when the monitor starts. Build outputs and
browser caches named by the catalog's exclusion patterns are dropped whatever
the root, and a filesystem root or top-level system tree is never watched
recursively.

On Windows the store keeps out the probe files a shell writes into its temp
directory (`FimConfig::own_check_file_prefixes` and
`FimConfig::own_check_temp_dirs`, the caller's data) when the ETW session
recorded their write by a process this product launched for its own checks
(`own_checks.rs`): the launcher records each child from its own handle, with
the kernel's creation time, and holds the process object while its files are
judged, so the pid cannot name another process meanwhile; a process that did
not launch a check takes it over only on its measured image and the creator
its kernel start record verifies. A guessed or unmeasured writer, another
process writing the same name, or a write outside the check's window keeps
the event. The removals are counted (`FimEventStore::own_check_files_excluded`)
and listed for incremental readers (`FimEventStore::excluded_since`). ETW.md
describes the rule.

Each event carries:

- File size (always populated -- needed for dedup keys)
- BLAKE3 content hash (**only when `is_sensitive == true`**; see below)
- Sensitive-path labels from the catalog (`sensitive_paths.rs`)
- The process that wrote, deleted or renamed it, its pid (`process_pid`) so a
  consumer can join it to the process-event stream, and two flags that keep an
  unproven writer from reading as a measured one: `writer_inferred` (a guess,
  such as a process holding the parent directory open, a directory's creator
  on Linux, or on Windows the remover of a file whose delete the file system
  notified with a modification of it) and `writer_unmeasured` (no measured
  writer, and the measurement was missing: on macOS the kernel source was not
  running yet; on Windows every event without a measured writer, a guessed
  one included, until a measured one is named, since nothing there shows that
  nobody wrote the file)

Attribution is a ladder, tried in order:

1. The kernel table of the platform's sensor, answered at event time. On
   Linux, a file no fanotify mark caught can still take the creator of the
   new directory it landed in, as an inferred writer; so can the delete of one,
   in the pass before a read.
2. A path-keyed cache of earlier answers (5,000 entries, 10 s, 60 s for a
   negative answer).
3. A live probe of who holds the path open: `lsof` plus `sysinfo` on macOS and
   Linux (a 2 s deadline; one overrun suspends `lsof` for ten minutes; a
   program that only runs from the file is not its writer), the
   file system's own list of handle holders (`FileProcessIdsUsingFileInformation`)
   on Windows, which for a sensitive event may also walk up to two parent
   directories (an inferred writer). Only four such probes run per backfill pass.
   On Windows while the ETW session runs, the holder named is chosen by whose
   file object each holder operated through: one that used only another
   process's object after its last handle closed (an antivirus engine's
   filter scanning a file just written) is a guess (an inferred writer); one
   that opened the file, used a handle to it, or was never seen is measured.
   When nobody holds the file through an object of its own, the process that
   closed it last is named as a guess. The event reads the ETW tables again
   once the session has delivered everything up to it: a record replaces a
   guess, a cached name, or an answer read from an older operation. A
   sensitive modification still without a measured writer then (none, or a
   guess such as a holder of its directory), of a file gone when it was
   handled, whose delete the monitor handled within 2 ms after it with
   nothing else on the file between, takes the delete's remover from the
   namespace table as a guess (`infer_remover_of_deleted_file`), only when
   that delete is the record nearest before both notifications, at most 5 s
   of kernel time earlier, and its close is the file's measured closer. A
   guess never clears `writer_unmeasured`, at insertion or later: only a
   measured writer does. The monitor's own lookups are over
   `fim_attribution::WRITER_SETTLE_MS` (10 s) after the notification: a
   reader may hold a write without a measured writer that long before it
   takes the missing or guessed writer as final.

On Windows the ETW tables keep each operation's kernel time, and a lookup
takes the operation nearest before the event, never a later one. While the
session runs, the backfill that runs when a consumer reads the events
attributes only events younger than the tables' TTL
(`FIM_BACKFILL_MAX_EVENT_AGE_SECS`, 30 s); an older event keeps the writer it
had.

A delete or rename is attributed to its actor only where the kernel names
that actor: the Endpoint Security event itself on macOS, the ETW namespace
table on Windows, and on Linux a third fanotify group, which reports the deletes
and renames of files in every marked directory. That group has a queue of its
own, so a large tree removed at once can only cost names of removers, not
creations or store operations. A delete is never answered by the path's writer.
Attribution is limited to sensitive, temp-staging and labelled paths
so the watcher stays cheap on the common path. A path kept for its catalog label
alone is looked up in the kernel tables only, never with `lsof` or an
open-handle scan.

The watcher also proves that it still receives events
(`FimWatcher::delivery_status`, `fim_delivery.rs`): every 30 s it creates a file
in a directory of its own, watched through the same source as the roots, and
reports delivery as failed when a probe has not come back within 45 s.

**Sensitive-gated content hashing.** Content hashing is gated on
`is_sensitive == true` symmetrically across all platforms:

- macOS / Linux: `translate_notify_event` computes the hash synchronously
  only when `sensitive` is set; otherwise it returns `(Some(size), None)`.
- Windows: the watcher closure submits a `FimHashWorkItem` to the deferred
  hash worker only when `fim_event.is_sensitive` is true; otherwise the
  hash work is skipped entirely.

This prevents the FIM read-handle from racing with build-tool exclusive
opens on transient temp-staging files (Dart pub temp tarballs, MSBuild
`*.tlog`, in-flight `.vcxproj`, MSIX intermediate files, etc.) on Windows,
and eliminates wasted I/O on Linux/macOS. `FimEvent.hash` is therefore
`None` for a non-sensitive file: a consumer that tracks content changes does
so for sensitive files only.

**The layout hash scope (Windows).** One exception, given by the caller as
data (`FimConfig::layout_hash_scope`, a `FimLayoutHashScope`): an executable
an installer writes into an engine directory of its own staging layout,
`<temp root>\{GUID}\<engine directory>\...`, the temp root a Windows path
(a drive letter or a UNC prefix first). For such a write the hash
worker also hashes the writer's own image, so a consumer can tell the
installer copying itself from another program. Both files live a few
seconds, so the worker measures them itself: it looks at the write after a
short delay and then at the scope's interval, hashes the write once its size
has settled and the writer's image once the writer is attributed, and stops
at the scope's budget, which always outlasts the attribution retries. Every
read is streamed and bounded by the scope's `max_bytes`; a file larger, gone
or unreadable stays unmeasured.

A WiX Burn bundle copies only its engine into its clean room: the first part
of its own file, with the checksum and signature fields its headers kept put
back. Those headers give the copy's length and every rewritten value, so the
copy an image makes is known byte for byte (`burn_engine::EngineCopy`; the
headers are read as untrusted input, with fixed-size reads checked against
the file's length). When the write's content is not the writer's image, the
worker makes that copy in memory from the image, hashes it, and only when the
write's hash is the same reports how many of its bytes changed value
(`LayoutHashMeasurement::writer_image_prefix_patched_bytes`, at most the
scope's `max_patched_bytes`). The image is read again in that pass and must
hold the content already hashed, so a count is never of two other files; a
comparison without a count is not remembered. The write is not read a second
time: the writer is often named only once the copy is gone. An image already
removed when the writer is attributed is known by the worker's own read of
that path within the budget, and a write gone at an event's look by the
worker's read of it for another event, when that read came after this event
was handled. An older read is never used for it.

What was measured is of the image it names (`writer_image_path`). A later
lookup can name another writer: the store then drops the values of the first
one's image, and the worker, which keeps looking until its budget ends,
measures the new one; past the budget the write stays unmeasured. The event
says where the measurement stands (`FimEvent::layout_hash`: the image, its
hash, the count, and `pending_until` while the worker may still be measuring
or the writer is only a guess), so a reader can wait for it instead of
reading a missing hash too early. The scope is used on Windows only: on macOS
and Linux the monitor does not take it and hashes nothing for it.

`FimEvent`s cross a process boundary in a positional encoding when a
privileged helper runs the monitor for an application: both sides must be
the same build, and a field added to the event changes the layout for both.
The application's helper channel puts a version tag before the payload,
which a field added to the event changes too, so a mismatch is refused
rather than misread.

## Data Flow

```
Raw Packet → Parse → Normalize Direction → Update Session Stats
                                               │
              ┌────────────────────────────────┼────────────────────────────────┐
              ↓                                ↓                                ↓
         ASN Lookup              Names: DNS answers, TLS SNI,         L7 Resolution
                                 reverse lookups                (kernel sensor, then polling)
              │                                │                                │
              └────────────────────────────────┼────────────────────────────────┘
                                               ↓
                                    Whitelist/Blacklist Matching
                                               │
                                               ↓
                        Session (is_whitelisted, criticality "blacklist:...")

  Sessions handed to SessionAnalyzer by the embedding application
                                               ↓
                               Anomaly Scoring (Extended Isolation Forest)
                                               ↓
                        criticality "anomaly:normal|suspicious|abnormal"
```

Capture does the upper half on its own. The analyzer is a separate object the
application feeds with sessions; it adds the `anomaly:` tag next to any
`blacklist:` tag already there.

### What a running capture is

A capture runs one task for each device. `FlodbaddCapture::start` waits until
a device has opened, 10 s at most, and fails with its cause
(`CaptureStartCause`, `capture_start.rs`) when none did: a process without the
right to capture gets an error, not a capture without sessions.

`FlodbaddCapture::is_capturing` is true while at least one task reads its
device. A task can end without being asked: its interface goes away (looked at
every 10 s), reading it keeps failing, the task is killed.
`FlodbaddCapture::capture_run` says what the capture covers (`CaptureRun`,
`capture_end.rs`): the interfaces captured now, the tasks of the last start
that ended since, and how many tasks ended unasked since the capture was
created, the last 32 of them kept. That count never goes down, so a reader
that kept an earlier value knows of a gap also when the capture runs again.
An end (`CaptureEnd`) says its cause (`CaptureEndCause`), its time, whether
the interface had carried the host's default route while it was captured
(`interface::carries_default_route`, looked at when the device opens and every
10 s), and how many interfaces were left. The types are compiled everywhere:
the application reads them from its helper.

## Session Tracking

```rust
struct SessionInfo {
    session: Session,  // 5-tuple: protocol, src_ip, src_port, dst_ip, dst_port
    stats: SessionStats {
        start_time, end_time, last_activity,
        inbound_bytes, outbound_bytes,
        orig_pkts, resp_pkts,
        segment_count, segment_interarrival,
        history: String,  // Zeek-style: "ShADaFf" (capped at 1000 chars)
        conn_state: String,  // "SF", "S0", "REJ"
    },
    l7: Option<SessionL7> { pid, process_name, process_path, cmd, memory },
    src_asn, dst_asn,
    src_domain, dst_domain,
    src_domain_type, dst_domain_type,  // where each name came from
    dst_name_confirmation: NameConfirmation,  // not serialized
    is_whitelisted: WhitelistState,
    criticality: String,  // "anomaly:abnormal,blacklist:malware_c2"
}
```

### Session Times

A session's `start_time`, `end_time` and `last_activity` are the times the
capture stamped on its packets, and so is `last_modified` once a packet
updated the session. The crate compares them with the system clock: session
status and retention (`update_sessions_status`), the analyzer's current
sessions, staleness and re-analysis, the incremental blacklist and whitelist
passes, and the incremental fetches below. Every live capture is opened by
one function (`FlodbaddCapture::open_live_capture`), with the settings
`CaptureOpenSettings::for_platform` gives:

- Linux (packet sockets) and macOS (BPF) stamp packets with the system clock.
  No timestamp type is requested.
- Windows: Npcap's default stamps come from the performance counter,
  synchronized with the system clock once per capture, when the capture
  starts. They then drift from it, by more the longer the capture stays open
  (by several seconds over days), and
  miss its adjustments, until a capture opened again starts in step. The
  capture asks for `HostHighPrec` (the precise system time), else
  `HostLowPrec` (the system time), and logs at `info` the type the driver
  accepted, or why packets keep the driver's clock. It asks only Npcap 1.77
  or later (`NPCAP_RELIABLE_TIMESTAMP_TYPES`): Npcap sets a type per capture
  from 1.20, and its changelog lists wrong stamps after a type is set up to
  1.76. With an older Npcap, the 0.96 release `windows_npcap` installs
  included, packets keep the driver's clock. A capture that does not open
  with the type the driver accepted is opened again, once, on the driver's
  clock, with a warning, and an `info` line says it runs on that clock.
- iOS and Android do not capture packets.

Where a privileged helper runs the capture for an application, the
application's users get the Windows change once that helper is built with
this version.

`FlodbaddCapture::capture_run` says how far the packets' clock is behind the
system clock (`CaptureRun::clock`, `capture_clock`), for a reader that orders a
packet and another event of the system. Each capture task compares the packets
it reads with the system time, one every 10 ms of their stamps at most. The
difference is the lag and the time the packet waited, so the smallest of a
minute is an upper bound of the lag, and a clock that is set meanwhile (by
more than 50 ms) begins another minute. Told is the largest of the last half
hour's minutes, over all tasks and the capture's restarts, with the stamp it
goes back to; nothing when it is more than 10 seconds either way, which is no
drift.

The system clock can step backwards (time synchronization), so a packet's
time can be earlier than the previous one of its session. The segment
statistics skip a negative interarrival (with a warning) and a negative gap
ends no segment; `last_activity` takes the earlier time, and `end_time` can
then precede `start_time`. Status, retention and the analyzer's staleness
compare with the present: after a step back, a session stays active,
current and kept longer by the size of the step. The analyzer's duration
feature is clamped at zero.

The analyzer and the incremental blacklist and whitelist passes compare a
session's `last_modified` with the system time of their own previous run, as
the incremental fetches below do, so an update stamped no later than that run
(after a step back, with a packet clock behind the system clock, or for a
packet handled after a run that came later than its stamp) is taken late. The
analyzer scores a session again within `ANALYSIS_DELAY` of its previous
analysis only when `last_modified` is later than that analysis (or its
criticality, the model or the thresholds changed): such an update waits out
the delay. The incremental blacklist and whitelist passes evaluate the
sessions modified after their previous pass: such an update waits for the
session's next one or a full pass, while the whitelist pass evaluates a
session it has not classified yet, and its current exceptions, whatever their
time.

### Destination names

A destination's name comes from the session's TLS ClientHello (SNI), else a
DNS answer the capture saw for the address (`dns.rs`), else a reverse lookup
of the address (`resolver.rs`); `dst_domain_type` says which.

Who is asked for the reverse lookups is a setting (`NameLookup`,
`FlodbaddCapture::set_name_lookup`), followed within seconds while a capture
runs:

| Value | Who is asked |
|-------|--------------|
| `public` (default) | three public DNS services, in this order: Google, Cloudflare, Quad9 (`create_resolvers`), not the resolver configured on the device |
| `system` | the resolvers the device uses, read again every 30 s (`read_system_servers`): `/etc/resolv.conf` on Linux, the system's network configuration on macOS, the network adapters on Windows |
| `none` | nobody: names come from the ClientHello and the DNS answers the capture sees |

With `system`, when the device's resolvers cannot be read (none is set, or
the system does not answer within 5 s) nobody is asked and the addresses wait
until they can: the public services are never asked instead.
`resolver::name_lookup_status` returns the setting, the resolvers found and
why they could not be read. A change of the setting gives up the
lookups in flight and asks again for them; a name already found stays until
the cache drops it.

Destination names are measured only when the capture is asked to
(`FlodbaddCapture::set_destination_name_measurement(true)`, read when the
capture starts its resolver and DNS packet processor; off by default). Off,
the capture keeps no observed answers and makes no forward lookups, and
sessions are named as before. On, `dst_name_confirmation`
(`NameConfirmation`) records what the capture observed about the destination
name for the destination address when the name pass
(`populate_domain_names`) last looked at the session; the first value that
applies:

| Value | Meaning |
|-------|---------|
| `no_name` | the destination has no name (or only the resolver's placeholder) |
| `answered` | the capture observed a DNS answer giving the address for the name |
| `reverse_confirmed` | the reverse lookup of the address gave the name, and a forward lookup of the name returned the address |
| `refuted_no_such_name` | the reverse lookup of the address gave the name, and a forward lookup of the name answered that it does not exist |
| `refuted_no_records` | the reverse lookup of the address gave the name, and a forward lookup of the name answered with no address of the address's family |
| `refuted_other_addresses` | the reverse lookup of the address gave the name, and a forward lookup of the name answered with other addresses only |
| `unmeasured` | the forward lookup of the address's reverse name has not answered; also every session while names are not measured, before the name pass looked at it, or decoded from another process |
| `not_this_name` | the capture observed DNS answers for the name, giving other addresses only |
| `unobserved` | the capture observed no DNS answer for the name |

- The observed answers are kept per name and address, each with the server
  of its first answer and the time the capture saw that answer
  (`ObservedAnswers`, `AnswerSource`); a later answer for the pair never
  moves that time. An answer is kept only when it answers its query: on the
  query's transport, from the address and port the query went to, back to
  the address and port it came from, for the name the query asked. An
  answer counts for a session only when the capture saw it by the session's
  first packet. The record is bounded in pairs and in bytes
  (`OBSERVED_PAIRS_MAX`, `OBSERVED_BYTES_MAX`): the answer that goes past a
  bound drops the least recently answered pairs to 90 % of both bounds in
  one pass. The per-address name map that names sessions keeps the last
  name only, as before.
- A reverse name is cached as soon as its reverse lookup answers, as before,
  and its forward lookup runs apart: A records for an IPv4 address, AAAA for
  an IPv6 one, through the same public resolvers, at most 16 at once. These
  lookups show up among the sessions as the capturing process's own port-53
  sessions. The forward answer is read for the looked-up address only. They
  run with the `public` setting only: a resolver of the device asks on for
  the capturing process, and the capture would take the answer it receives
  for one a program asked for. With `system` a reverse name stays
  `unmeasured`.
- Names compare in one form: ASCII (the `xn--` form of an internationalized
  label), lowercase, without a trailing dot (`canonical_dns_name`).
- A name `answered` or `reverse_confirmed` stays so while the session keeps
  it; a new name is measured again.
- The measurement is recorded only: no whitelist, blacklist or anomaly
  decision reads it. It is not serialized (`#[serde(skip)]`), so the session
  encoding between processes is unchanged and a decoded session reads
  `unmeasured`. A change of it does not move `last_modified`: a full fetch
  carries it, an incremental fetch only with another change.

## Session Fetching API

Sessions can be retrieved with either full or incremental fetching:

```rust
// Full fetch - returns all sessions (useful on startup/restart)
let all_sessions = capture.get_sessions(false).await;

// Incremental fetch - returns only sessions modified since last fetch
let new_sessions = capture.get_sessions(true).await;
```

**API methods supporting incremental mode:**

| Method | Description |
|--------|-------------|
| `get_sessions(incremental)` | All historical sessions |
| `get_current_sessions(incremental)` | Active sessions (within `CONNECTION_CURRENT_TIMEOUT`) |
| `get_blacklisted_sessions(incremental)` | Sessions matching blacklist rules |
| `get_whitelist_exceptions(incremental)` | Sessions not matching whitelist |

**Incremental fetch behavior:**
- Each method keeps, for each session, the `last_modified` it gave out last
  (`SessionCursor`, 16 bytes a session), and `incremental=true` returns the
  sessions whose `last_modified` is another one now. No clock is compared.
- Every change of a session gives it a new `last_modified`
  (`SessionInfo::touch`): the time of the change, or one nanosecond after the
  previous value when that time is not later (two changes in one instant, a
  packet handled late, a clock set back). So no change is missed and a
  session is returned once per change
- The record is updated by **every** fetch, full or incremental
- A session the method's filter leaves out (the global/local filter, a method
  that returns the active sessions only) counts as not given: it is returned
  once the filter lets it through
- A failed or abandoned transfer to another process is not known here: the
  reader fetches in full to start again
- Use `incremental=false` on startup to establish baseline, then `true` for polling

**Typical usage pattern:**
```rust
// Initial full fetch to get current state
let sessions = capture.get_sessions(false).await;
analyzer.analyze_sessions(&mut sessions).await;

// Subsequent polls - only get new/modified sessions
loop {
    tokio::time::sleep(Duration::from_secs(5)).await;
    let new_sessions = capture.get_sessions(true).await;
    if !new_sessions.is_empty() {
        analyzer.analyze_sessions(&mut new_sessions).await;
    }
}
```

## Memory Management and Retention

### Session Retention

Sessions are managed with time-based retention policies defined in `sessions.rs`:

| Bound | Value | Purpose |
|---------|----------|---------|
| `CONNECTION_ACTIVITY_TIMEOUT` | 60 s | Session considered "active" if activity within this window |
| `CONNECTION_CURRENT_TIMEOUT` | 180 s | Session included in "current sessions" list |
| `CONNECTION_RETENTION_TIMEOUT` | 2 hours | Session pruned after no activity for this duration |
| `CONNECTION_VIOLATION_RETENTION_TIMEOUT` | 1 week | Same, for a session carrying an unresolved verdict (whitelist non-conforming, or a `blacklist:` tag) |
| `MAX_TRACKED_SESSIONS` | 100,000 | Hard cap on tracked sessions |

**Key behavior:**
- Active sessions (receiving packets) are never pruned by age
- A session is pruned 2 hours after its last activity; one carrying an
  unresolved verdict is kept for a week, so an end-of-run whitelist or
  blacklist check still sees it however long the run took
- Past the session cap, inactive sessions go first (benign before
  verdict-bearing, oldest first within each), then active ones in the same order
- `update_sessions_status()` in `capture.rs` handles pruning and the cap

### Bounded Data Structures

To prevent unbounded memory growth on high-activity devices:

| Structure | Location | Limit | Notes |
|-----------|----------|-------|-------|
| `history` string | `SessionStats` | 1000 chars | TCP flag sequence, capped to prevent growth on long-lived connections |
| `dns_resolutions` | `dns.rs` | 50,000 entries | LRU eviction (oldest 10%) when exceeded |
| `dns_resolutions_with_process` | `dns.rs` | 50,000 entries | LRU eviction (oldest 10%) when exceeded |
| `observed_answers` | `dns.rs` | 50,000 name-and-address pairs, about 16 MiB | eviction to 90 % of both bounds in one pass when exceeded |
| `reverse_dns` | `resolver.rs` | 50,000 entries | LRU eviction (oldest 10%) when exceeded |
| `resolver_queue` | `resolver.rs` | 10,000 entries | New entries dropped when full |
| `forward_check_queue` | `resolver.rs` | 10,000 entries | New entries dropped when full (the name reads `unmeasured`) |
| `per_flow_downsample` | `analyzer.rs` | 200,000 entries | Cleared when exceeded |
| `recent_data` buffer | `analyzer.rs` | 800 samples | Training data sliding window |
| port cache | `l7.rs` | 10,000 entries (`PORT_CACHE_MAX_ENTRIES`), 5 min TTL | L7 resolution cache |
| `FimEventStore` | `fim_events.rs` | 10,000 events (`FIM_MAX_EVENTS`), 8 hours | FIM event store |
| process-event ring | `process_events.rs` | 16,384 events (`PROCESS_EVENT_RING_MAX`) | Oldest evicted and counted |
| live record | `process_events.rs` | 8,192 processes (`LIVE_PROCESSES_MAX`), 4 events each (`LIVE_EVENTS_PER_PROCESS`) | A process past the bound is not kept, and counted |
| store-writer record | `store_writers.rs` | 1,024 files (`MAX_FILES`), 4 process rows each | What leaves is counted |
| credential opens | `credential_opens.rs` | 4,096 processes (`MAX_PIDS`), 32 paths each | Least recently active dropped |
| own checks | `own_checks.rs` | 1,024 processes (`own_checks::MAX_ENTRIES`), each forgotten 10 min after its handle is released | A child launched past the bound is not recorded; its files are kept |

The session map gives back the room a burst took: once fewer than a third of
the most sessions it held are left, and it held more than 8,192, an update of
the sessions resizes it (`release_burst_room`). The vendor
vulnerability list is held once, sorted by vendor, and lookups share its
records (`vendor_vulns.rs`). `tests/held_memory.rs` measures both with a
counting allocator, and `tests/packet_path.rs` the time a packet takes.

### Analyzer Caches

The anomaly detection system maintains several caches with TTL-based eviction:

| Cache | TTL | Purpose |
|-------|-----|---------|
| Score cache | 1 hour | Recent anomaly scores by session UID |
| Anomalous sessions | 24 hours | Sessions flagged as suspicious/abnormal |
| Blacklisted sessions | 24 hours | Sessions matching blacklist rules |

See [GAPS.md](GAPS.md) for known limitations and planned improvements.

## Anomaly Detection

12-dimensional Extended Isolation Forest (`SessionAnalyzer`), trained on the
host's own recent sessions. Every feature is standardised with a robust scaler
(median and MAD) fitted at each training.

| # | Feature | Encoding |
|---|---------|----------|
| 1 | ProcessPrevalence | How common the process is in the training window, `ln(count + 1)`; 0 without a process |
| 2 | Duration | Seconds, `ln(1 + x)` |
| 3 | Bytes | Inbound + outbound, `ln(1 + x)` |
| 4 | Packets | Both directions, `ln(1 + x)` |
| 5 | SegmentInterarrival | Seconds, `ln(1 + x)` |
| 6 | InOutRatio | Raw |
| 7 | AvgPacketSize | Bytes, raw |
| 8 | InterarrivalRegularity | 0..1 proximity to uniform interarrival |
| 9 | PacketRate | Packets per second, `ln(1 + x)` |
| 10 | MissedData | Missed bytes, `ln(1 + x)` |
| 11 | Segments | Count, `ln(1 + x)` |
| 12 | DstPort | How common the port is in the training window, `ln(count + 1)` |

**Model:** 100 trees (`FOREST_TREES`), sample size up to 256
(`FOREST_SAMPLE_SIZE`), a window of 800 samples, blacklisted sessions excluded
from training.

**Thresholds** (percentiles of the training scores, recomputed hourly with a retrain):
- Suspicious: 99.5th percentile (`DEFAULT_SUSPICIOUS_PERCENTILE`)
- Abnormal: 99.75th percentile (`DEFAULT_ABNORMAL_PERCENTILE`)

**Warm-up:** at least 60 s (`WARMUP_DELAY`), 180 s by default
(`WARMUP_DURATION_DEFAULT`), and 200 distinct samples
(`WARMUP_MIN_UNIQUE_SAMPLES`) before anything is classified.

See [ANALYZER.md](ANALYZER.md) for complete details.

## Kernel sensors

Each desktop platform has one privileged sensor that observes the kernel
directly. They started as L7 accelerators and now carry five kinds of
evidence: session-to-process attribution, kernel-time file-writer attribution,
a cross-platform process-event stream, credential-file opens, and the
store-writer record.

| Platform | Sensor | Feature | Doc |
|---|---|---|---|
| Linux | eBPF via Aya (kprobes, tracepoints, cgroup hooks), plus fanotify for file events | `ebpf` (fanotify also needs `fim`) | [EBPF.md](EBPF.md) |
| macOS | Endpoint Security | `endpointsecurity` | [ENDPOINTSECURITY.md](ENDPOINTSECURITY.md) |
| Windows | Event Tracing for Windows: the NT Kernel Logger and a private audit session | `etw` | [ETW.md](ETW.md) |

What each sensor feeds:

| Evidence | Linux | macOS | Windows |
|---|---|---|---|
| Session to process | `tcp_v4_connect` / `tcp_v6_connect` / `tcp_set_state` kprobes into the `l7_connections` map | libproc names the pid; the ES process table adds identity and lineage | TcpIp events (netstat2 resolves first in practice) |
| File writer | fanotify writer group, plus a creation group and a removal group in FID mode | The ES file events themselves | FileIo initiation events |
| Process events | `sched_process_exec` / `fork` / `exit` tracepoints, a `/proc` rundown of running processes at attach | `NOTIFY_EXEC` / `FORK` / `EXIT`, a rundown of running processes at subscribe time | Process Start / End (with the creating process), and the DCStart rundown |
| Cross-process memory access | `ptrace_may_access` kprobe (`lsm/ptrace_access_check` as fallback) | `NOTIFY_GET_TASK`, `NOTIFY_GET_TASK_READ` | `PsOpenProcess` from the Kernel-Audit-API-Calls provider |
| Egress intent | cgroup `connect4/6`, `sendmsg4/6` hooks | -- | -- |
| Credential opens | fanotify open marks on the credential directories | A second ES client with target-path muting | FileIo opens, filtered |
| Store writers | The fanotify writer and creation groups | ES file events | FileIo events, with the directory notification |

Every sensor is observe-only and fail-open. None takes an authorization or
permission event, and the hooks that could deny (the LSM fallback, the cgroup
hooks) always allow, so no sensor blocks or delays a syscall. When one cannot
start it attaches nothing, the subsystems that read it fall back to their
polling paths, and the failure reaches the operator as a status string rather
than as an error. `capture.rs` starts all of them when capture starts, and
`fim.rs` starts Endpoint Security when the file monitor starts.

### The process-event stream

`src/process_events.rs` is the convergence point. All three sensors push
`ProcessEvent`s into one bounded ring of 16,384 entries
(`PROCESS_EVENT_RING_MAX`) with atomic counters. The kinds are `Exec`, `Fork`,
`Exit`, `TaskAccess` (another process asked for this one's memory),
`NetConnect` (Linux egress intent) and `Running` (a process that was already
running when the sensor started, from the macOS rundown, the Windows DCStart
rundown or the Linux `/proc` rundown, so the ancestry of its children does not
stop one step short). The Linux rundown reads `/proc` right after the process
tracepoints attach, on a thread of its own (`process_events::push_retrying`
waits out a contended lock rather than dropping a row), and records each
process with its real start (start ticks and boot time), its image, uid and
argv digest, parent first (`process_events::parent_first_order`); a parent
is named only when it is listed and no younger than the child.
Properties that are load-bearing:

- **One vocabulary.** Task access is graded in PTRACE_MODE terms on every
  platform, where 1 is a read-only view and 2 is attach-grade control. A
  macOS read task port, a Windows `PROCESS_VM_READ` open and a Linux
  `PTRACE_MODE_READ` therefore grade identically. The raw request rides along
  as `task_access_mask` where the platform has one.
- **One process identity.** Each event carries the process's start as the
  kernel records it (`process_start_ms`, read by `process_events::process_start_ms`
  on every platform), so two events with the same pid and start are the same
  process across an exec, and a reused pid is told apart.
- **Unmeasured is `None`.** A field a platform cannot vouch for (signing
  identity outside macOS, for instance) stays `None`, never a guessed value.
- **The creator, apart from the parent (Windows).** A start event names its
  parent itself, and the process that wrote it can be another one: the
  service that elevates a process for the shell that asked, or a creator
  that named another parent. `creator_verified` says whether they are the
  same; `creator_pid` and `creator_start_ms` record the creator (its start
  only when the process holding its pid was created no later than the
  event).
- **A delivery mark.** `process_events::delivered_through_ms` is the time up
  to which the sensor has pushed every event: Endpoint Security delivers in
  order (the message time less a slack), the ETW session flushes per
  processor (the session's mark), the eBPF consumer drains its ring to
  empty (the start of the pass less a slack). A reader that needs the events
  of a moment waits for the mark to pass it. While a sensor's rundown has
  not pushed all its rows the mark is withheld (`process_events::rundown_started`,
  `rundown_finished`): a process older than the sensor is in the stream only
  once its row is. `process_events::sensor_active` says whether a sensor
  feeds the stream at all (it has delivered once), whether or not its
  rundown is in.
- **Runtime switches by name.** An event can say which of a given set of
  environment variable names the process's environment defines
  (`runtime_switches`; `process_events::set_runtime_switch_names` gives the
  names). Names only, never a value: an environment holds secrets. Read on
  macOS, from an exec and from the rundown; `None` on the other platforms and
  while no name is given.
- **Argv never enters the ring raw.** Only a SHA-256 digest and an argument
  count, because argv routinely carries secrets.
- **A window, not a store.** At the sensors' rate the ring holds minutes; a
  consumer drains it on a short cadence (`process_events::since`). Repeated
  task-port reads on macOS are coalesced at the sensor to one event per
  requester, target and mode per minute, so a process monitor polling every
  task port cannot turn the ring over.

Pushes come from kernel-callback threads, so the ring is taken through a
non-blocking try-lock and a contended push is dropped and counted rather than
blocking a sensor thread.

**The live record.** A consumer in another process that starts after the
sensor would find the ring's last minutes only, and no creation or image for
the processes that were already running. The process that serves the stream
to another one asks for the live record once, before any sensor runs
(`process_events::keep_live_processes`). Beside the ring and under its lock
(`EventStream`), it keeps for each process whose exit the stream has not
delivered the event that began its record (its fork, its rundown row, or an
exec whose fork was not seen) and the newest after it: at most
`LIVE_EVENTS_PER_PROCESS` events each, for at most `LIVE_PROCESSES_MAX`
processes (a process past the bound is not kept, and counted).
`process_events::since_with_live` returns the ring's events at or after a
timestamp together with the live record's events the ring evicted, whole
processes only, both read at one point of the stream. An exec or a rundown
row whose start differs from the record's by more than
`LIVE_START_TOLERANCE_MS` begins a new record: the pid was handed out again.
`process_events::forget_live_processes` drops the processes a listing showed
gone, for an exit the stream did not deliver. A process whose consumer reads
the ring in process does not keep the live record.

### Credential opens

`src/credential_opens.rs` remembers which process opened a credential file
after the descriptor is closed: a process that reads a key and closes it in
microseconds is never seen by an open-file poll. Only the cold part of the
sensitive-path catalog is watched (files a healthy host opens a few times an
hour), so the kernel delivers only those paths. The table keeps one slot per
(process, path), bounded (`MAX_PIDS`, `MAX_PATHS_PER_PID`) and expired after
the catalog's `open_ttl_secs`; nothing is written to disk. A sensor that has
only the program's file name at the open records it so: a caller that gives the
full path matches it by file name, and the first full path seen replaces it.
`recent_with_opener` returns with the paths the program that made the opens
(`Opener`), the programs it acted for (`ActedFor`: the responsible one on
macOS, the parent on all three systems) and where each name comes from
(`ImageSource`). A program often reads a credential for another, a shell's
`cat` or an application's helper, and the name alone does not say so. What
could not be told is absent, never guessed.

### The store-writer record

`src/store_writers.rs` keeps, per file under the roots of a published store
(a directory where an application keeps one file per unit of work), the
processes that operated on it: pid, kernel start, the operations as a bit mask
(`ops::CREATE`, `WRITE`, `TRUNCATE`, `RENAME_TO`, `REMOVE`, ...), first and
last time, and which process created it. The file monitor publishes the
stores (`FimWatchRoots::with_stores`), and a running monitor attaches, changes
or detaches them in place (`FimWatcher::replace_stores`: the record is
published again and the watch roots keep delivering); the three sensors
report into the record from their handlers. A reader takes what changed (`take_dirty`,
`rows_since`) and reads the files itself: the record holds no file content.
It says what it can vouch for: anything that leaves the bounded record, a
lost-event report from a sensor, or a store directory without a watch moves
the file's completeness forward (`complete_since_ms`) or records a gap
(`store_coverage`).

## Local peers

`src/local_peer.rs` answers, for a loopback TCP connection a local server
accepted, which processes hold its client end, and walks a process's live
parent chain. It observes only.

- `local_peer::resolve_loopback_peer` takes the accepted socket's local and
  remote addresses. Linux reads the client end's inode in `/proc/net/tcp*`
  and every process with a descriptor on it (a socket handed to a child
  lists both); macOS sweeps libproc's socket descriptors (as root it sees
  every process); Windows reads the TCP table's owner, the process that
  created the socket, from both address families' tables (an owner that
  exited is listed without a start: its pid stays the dead owner's while the
  connection lives; a connection the System process holds has no holder).
  The server's accepted socket has the endpoints reversed and is never a
  holder; a server that called itself is. On macOS a socket is made
  close-on-exec just after it is created, so a child started meanwhile can
  hold it too. The answer is `Found` (possibly no holder), `NotFound`, or
  `Unmeasured`: without `caller-lookup`, on another platform, off the
  loopback, or with an unreadable table.
- A read of the holders is a snapshot, and a client can stay out of every
  snapshot: right after `connect` it passes its socket to another process
  and closes its copy, takes it back to write, passes it on again. The
  kernel's own record of the client end still names it, and
  `local_peer::kernel_client_record` reads it (`KernelRecord`): on macOS the
  socket's last-I/O and effective processes (`so_last_pid`, `so_e_pid` in the
  `net.inet.tcp.pcblist_n` table, as `netstat -anv` reads them; `connect`
  sets the last owner; each socket block must name its protocol block and be
  a TCP socket of an Internet family; the layout is checked once per process
  against a connection of its own, and reads `Unmeasured("layout unknown")`
  for the process's life if it does not check; a table that serves the
  reader's own sockets alone while its header counts more reads
  `Unmeasured("table not served")`); on Linux the process that called `connect`, as the
  L7 eBPF program filed it with the time of the call (`l7_ebpf::tcp_connector`,
  read only from a program something else loaded; a connection established
  before the program attached, or filed without its connect call, has none;
  a process that started after the call reads as gone); on Windows the TCP
  table's owner.
  `local_peer::read_peer` reads both.
- Holders change during a connection's life: a client can write its call,
  hand its socket to another process and close its own copy.
  `local_peer::AcceptedPeer` reads the connection when the server accepts it
  (`read_at_accept`, before the client can complete the handshake that lets
  it send a call) and keeps every holder and every process the kernel named
  in any later read (`read_again`); none is dropped. It counts the reads
  that could not settle the caller (no holder: the end's descriptors in
  flight; no kernel record; a read that could not look), and
  `AcceptedPeer::unresolved` says why a connection stays unsettled: those
  reads, a process named that holds no pid now, or one that started after
  the accept (a freed pid taken by another process).
- `local_peer::walk_live_chain` climbs from a process through the parent
  each one names, checking every parent started no later than its child,
  and says why it stops (`ChainEnd`): the root, a parent gone (on macOS only
  when its pid is free: a parent of another user it may not read is
  `Unreadable`), a younger
  holder of the parent's pid, a start it cannot compare, its bound
  (`LIVE_CHAIN_MAX_DEPTH`). The start it is asked to find must match within
  a second on Linux (starts read to the second) and a millisecond elsewhere
  (`EXPECTED_START_TOLERANCE_MS`). On Windows it reads the parent each
  process names, never its creator.

## L7 Process Attribution

Process attribution resolves which local process owns a network session. The
primary mechanism varies by platform:

- **Linux**: eBPF kprobes (`l7_ebpf.rs`) when the `ebpf` feature is enabled.
  The 4-tuple to PID join happens in the kernel, so instant-close sessions
  resolve. Falls back to netstat polling via the `netstat2` crate.
- **macOS**: one shared `libproc` socket snapshot (`l7_macos.rs`, 1 s TTL)
  names the pid, and the Endpoint Security process table supplies its
  identity and lineage as the kernel recorded them. Without Endpoint
  Security, `libproc` plus `sysinfo`.
- **Windows**: netstat polling via `netstat2`, which calls
  `GetExtendedTcpTable` and is already fast enough to resolve instant-close
  sessions. ETW is tried first but is never observed to win the race, so the
  recorded source is always the netstat exact match.

See [L7.md](L7.md) for the measured comparison.

## Feature Flags

| Feature | Description |
|---------|-------------|
| `packetcapture` | Live packet capture (requires root/CAP_NET_RAW) |
| `caller-lookup` | The processes behind a local connection (`local_peer`). Needs no capture; `packetcapture` turns it on. Never with `appstore` |
| `asyncpacketcapture` | Async capture API over pcap; enables async channel-based packet delivery. Depends on `packetcapture` being enabled in the consuming crate. |
| `ebpf` | Linux eBPF sensor (x86_64/aarch64) and the fanotify credential-open sensor; with `fim`, also the fanotify writer tables |
| `etw` | Windows ETW kernel sessions: process lineage, file-writer attribution, task access |
| `endpointsecurity` | macOS Endpoint Security client (requires entitlement, provisioning profile and root) |
| `fim` | File integrity monitoring via notify + BLAKE3 hashing |
| `platform_certs` | Default. Trust the OS certificate store for model downloads and the Npcap installer download |
| `appstore` | App Store builds only: sysinfo without the private process-enumeration API (no process lineage) |
| `lock-diagnostics` | undeadlock hold-time and contention instrumentation in release builds |
| `examples` | Build the example binaries |

## Platform Support

| Platform | Capture | Kernel sensor | Privileges |
|----------|---------|---------------|------------|
| Linux | ✅ | eBPF + fanotify | CAP_NET_RAW or root; CAP_SYS_ADMIN for fanotify |
| macOS | ✅ | Endpoint Security | Root plus the ES entitlement and a provisioning profile |
| Windows | ✅ (Npcap) | ETW, two sessions | Administrator or LocalSystem |
| iOS/Android | Limited | none | App entitlements |

## Related Documentation

- [README.md](README.md) - Overview and usage examples
- [ANALYZER.md](ANALYZER.md) - ML anomaly detection deep dive
- [L7.md](L7.md) - Session-to-process attribution and its benchmarks
- [EBPF.md](EBPF.md) - eBPF and fanotify architecture and troubleshooting
- [ENDPOINTSECURITY.md](ENDPOINTSECURITY.md) - macOS Endpoint Security sensor
- [ETW.md](ETW.md) - Windows ETW sessions
- [WHITELISTS.md](WHITELISTS.md) - Whitelist system design
- [PROFILES.md](PROFILES.md) - Device profiling system
- [CDN.md](CDN.md) - Threat intelligence CDN
- [GAPS.md](GAPS.md) - Known limitations and planned improvements
- [CHANGELOG.md](CHANGELOG.md) - Version history

## Dependencies

- `edamame_backend` - Backend data structures
- `threatmodels_rs` - Download and refresh of the published data models, with embedded fallbacks
- `extended-isolation-forest` - ML anomaly detection
- `pcap` / `Npcap` - Packet capture
- `aya` - eBPF loader (Linux); `nix` for fanotify and inotify
- `endpoint-sec` - Endpoint Security bindings (macOS)
- `windows` - Win32 ETW, file-handle, Restart Manager (lock-file holders) and IP Helper APIs (Windows)
- `netstat2`, `sysinfo` - Socket tables and process information (polling fallbacks)
- `notify`, `blake3` - File watching and content hashing
- `tokio` - Async runtime
- `undeadlock` - Instrumented `CustomRwLock` / `CustomMutex` / `CustomDashMap`; `arc-swap` for lock-free snapshots
