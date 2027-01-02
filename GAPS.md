# Flodbadd Known Gaps and Planned Improvements

This document tracks known limitations, potential memory issues, and planned improvements for the flodbadd crate.

---

## L7 Process Attribution

### Strategy Overview

L7 resolution maps network sessions (5-tuples) to the local process responsible. The resolver uses a priority-ordered cascade of strategies per platform:

| Priority | Strategy | Platform | Mechanism |
|----------|----------|----------|-----------|
| 1 | eBPF kprobe | Linux | Kernel-level `tcp_set_state`, `tcp_v4_connect`, `tcp_v6_connect` kprobes via Aya; maps session 4-tuples to PID/UID in a BPF hashmap; the image, arguments and lineage are read from `/proc` in userspace |
| 2 | ETW connection table | Windows | TCP/IP Connect, Accept and Reconnect events key a 4-tuple to PID table; tried before netstat, but in the benchmarks it never answers first (see the Windows table) |
| 3 | macOS libproc | macOS | `PROC_PIDFDSOCKETINFO` via `proc_pidfdinfo()`; iterates all process FDs for direct socket-to-PID binding, one sweep shared by every lookup (`l7_macos::socket_snapshot`). The process comes from the Endpoint Security table when it holds the PID, from `sysinfo` otherwise |
| 4 | Exact match (netstat) | All | `netstat2::get_sockets_info()` + `sysinfo::System::processes()`; matches full 4-tuple for TCP or the session's local IP/port for UDP |
| 5 | Host service cache | All | Caches known local services (local endpoint, peer when connected); fallback for inbound connections |
| 6 | TCP listener | All | A listening socket in the netstat dump that owns one session end: an inbound connection whose accepted socket is gone |
| 7 | Port-process cache | All | Keyed by (local_port, protocol), answers only the conversation (local address, remote end) it was learned from; PID-reuse protection via process start time and grace period for terminated processes |

Strategies 1 to 3 also run inline when a session is first seen (the eager path); 4 to 7 run only in the resolver's rounds. `L7.md` describes both paths.

Every fallback (4 to 7, and the macOS libproc UDP scan) applies one rule, `l7_endpoints::evidence_end`: the evidence's local address and port must be one end of the session (a wildcard address only for an address the host owns), and its peer, when known, the other end. Until 2026-10 they matched on a port number alone, including the remote end's service port: on a Linux cloud VM, WALinuxAgent's and avahi-daemon's short-lived sessions to 168.63.129.16:80 and :53 were attributed to `edamame_posture`.

### Resolution Sources Tracked

Each resolution is tagged with its source: `Ebpf`, `Etw`, `EndpointSecurity`, `MacosLibproc`, `ExactMatch`, `CacheHitRunning`, `CacheHitTerminated`, `HostCacheHitRunning`, `HostCacheHitTerminated`, `FailedMaxRetries`, `Unknown`. A listener match is tagged `ExactMatch`; on macOS a libproc match is tagged `EndpointSecurity` while the ES client runs and `MacosLibproc` otherwise.

### Platform-Specific Gaps

#### Linux eBPF (`l7_ebpf.rs`)

| Gap | Severity | Details |
|-----|----------|---------|
| TCP-only kprobe coverage | Medium | eBPF hooks `tcp_set_state`, `tcp_v4_connect`, `tcp_v6_connect` -- no UDP process attribution at the kernel level. UDP falls through to netstat exact match or port cache. |
| BPF map size fixed at 65,536 | Low | `MAX_ENTRIES = 65536` in eBPF C program. Since 2026-09-29 `l7_connections` and `socket_to_process` hold live connections only (rows retired at `TCP_CLOSE`), so the cap bounds concurrent connections, not the process lifetime; closed rows go to the `l7_closed_connections` LRU (16,384). |
| Kernel 5.8+ requirement | Low | The ring buffer maps need 5.8. Older kernels fall back to netstat; the loader logs a warning and reports why: `Disabled: kernel M.m < 5.3`, or from 5.3 to 5.7 the map that could not be created. |
| `unprivileged_bpf_disabled` pre-flight only | Low | Checked once at init. If sysctl changes at runtime, eBPF stays in its initial state (either loaded or not). |
| Container/LinuxKit limitations | Medium | Docker Desktop (LinuxKit kernel) lacks kprobe support. eBPF silently disabled. Not clearly surfaced to the user beyond log messages. |
| ~~No eBPF map garbage collection~~ | Fixed 2026-09-29 | The `tcp_set_state` probe retires a connection at `TCP_CLOSE`: its `l7_connections` row moves to the `l7_closed_connections` LRU and its `socket_to_process` row is deleted. Before, nothing deleted either (the `__sk_free` program was never attached) and both filled at 65,536. |
| No image path from the kernel | Low | The kernel side writes the connecting thread's name (`comm`) into `process_name` and, as a placeholder, into the 128-byte `process_path`, with the process's start and its parent's pid and start. Userspace replaces both names with the image from `/proc/<pid>/exe` and reads arguments, working directory and lineage from `/proc` (`l7_of_connecting`), only while the pid is still held by the process with that start. A process that has ended is named by its own start record (`EBPF.md`, "Which process a pid names"), and so is its parent; without a record it keeps the thread name as name and path, and its parent its pid only. When the directory exists but `exe` cannot be read the path is left empty. The user is `root` or `uid-<n>`, never an account name. |
| eBPF object embedded at compile time | Low | If clang/llvm not available at build time, eBPF object is empty and all lookups return `None`. Build-time dependency not always obvious. |

#### macOS libproc (`l7_macos.rs`)

| Gap | Severity | Details |
|-----|----------|---------|
| Full process scan each sweep | Medium | `scan_all_process_sockets()` calls `proc_listallpids()` then `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` for every process. On systems with many processes, this is expensive (100+ ms). Since 2026-09-19 the sweep is shared (`l7_macos::socket_snapshot`): one per resolver round, rounds at least 250 ms apart, and the per-session eager lookups reuse it for up to 1 s and sweep again on a miss at most every 100 ms. Before, every new session swept on its own. |
| Race with process exit | Low | A process may exit between `proc_listallpids()` and `proc_pidfdinfo()`. Handled gracefully (returns empty), but the connection may be missed. |
| UDP fallback by local endpoint | Low | For UDP, falls back to the sockets in `all_entries` bound to the session's local end, since UDP sockets are often unconnected; a connected socket must have the session's other end as its peer. A port re-bound by another process between the packet and the scan is still attributed to the new owner. |
| No kernel-level connection tracing | Medium | Endpoint Security delivers process events but never socket events, so macOS has no kernel-side 4-tuple to PID join: the join is a libproc sweep, and a socket closed before a sweep runs is missed. ES supplies the process once libproc has named the PID. The 50 ms floor in `L7.md`, and the lift of its 50 ms bucket from 33% to 100% with ES, were measured on the earlier eager path, where ES narrowed the per-session libproc probe to kernel-known PIDs; the shared-snapshot path has not been measured. Apple's Network Extension framework could provide per-flow PID mapping and would need further entitlements. |
| Requires root or elevated entitlements | Low | `proc_pidfdinfo` for other processes requires root or appropriate entitlements. Without them, only the current process's sockets are visible. |

#### Windows

| Gap | Severity | Details |
|-----|----------|---------|
| No kernel-time socket-to-PID join | Low | Windows relies on `netstat2::get_sockets_info()` for the join. ETW is enabled, supplies a connection table and is tried first, but in the benchmarks it never resolves a session: its events arrive asynchronously, after `GetExtendedTcpTable` already sees the connection (the IPv4 decode row under Kernel Sensors gives another possible cause). Measured resolution is 100% at every hold duration including 0 ms, so this costs nothing in practice; it is listed because the mechanism differs from Linux. |
| Sensitive file scan interval | Low | `start_sensitive_scan_task` runs every 120 s on Windows (30 s elsewhere), set when every lookup read the system-wide handle table. A lookup now reads only its own process's table (`win_handles::read_process_table`); the system-wide snapshot remains for a process whose table cannot be read that way. The interval is unchanged. |
| A file whose owner waits on its I/O is not named | Low | A handle's name query waits for as long as a synchronous I/O is pending on the file (its owner blocked in `LockFileEx` on a locked range, for one). The query is waited for at most `NAME_QUERY_TIMEOUT` (1 s) and one process's read at most `NAME_QUERY_PROCESS_BUDGET` (1.5 s); the handles left are reported unanswered (`OpenFilesRead::unanswered`), and while the given-up query waits none of that process's handles is asked. Other processes are still named, until `MAX_NAME_QUERY_THREADS` (16) queries are in flight or waiting on the host: past that no handle is named and the reads report it (`OpenFilesRead::capped`, `name_queries_capped_total`). |
| Write-held handles are not enumerated | Low | A handle its owner holds with write, append, delete or ACL-change rights is left out of the open-files enumeration: resolving it would duplicate the handle and keep the file open against its writer. A file a process is writing therefore does not appear in its `open_files`. Lock files are recovered by path through the Restart Manager (one query per process per minute); other written files are the file monitor's to report. |
| Username resolution via NetUserGetInfo | Low | Uses `NetApiBufferFree`/`NetUserGetInfo` Win32 API for UID-to-username mapping. May fail for domain accounts without network connectivity to the domain controller. |
| No QUIC/UDP acceleration | Low | Same as Linux without eBPF -- UDP attribution relies on netstat exact match and port cache. |

#### iOS / Android

| Gap | Severity | Details |
|-----|----------|---------|
| No L7 resolution | High | Mobile platforms have no process enumeration capability available to apps. L7 data is always `None`. Sessions are captured but never attributed to a process. |

### Cross-Platform L7 Gaps

| Gap | Severity | Details |
|-----|----------|---------|
| Short-lived connection race | Medium | All poll-based strategies (netstat, libproc) can miss connections that open and close between scan cycles. eBPF mitigates this on Linux for TCP only. |
| PID reuse window | Low | Port-process cache checks `process_start_time` for PID reuse protection, but there is a small race window between process exit and the next sysinfo refresh where a recycled PID could be misattributed. Grace period mitigates this. |
| `l7_map` has no size cap | Low | `l7_map` is a `CustomDashMap<Session, L7Resolution>` cleaned up by TTL only: an entry is evicted 5 minutes after it was written (cleanup every 60 s), whether or not its session is still active, and a current session is resolved again on the next update pass. Its size follows the number of sessions seen within that time; a burst of new sessions is not capped the way the session table is (`MAX_TRACKED_SESSIONS`). |
| Kernel-table resolutions carry fewer fields | Low | `SessionL7.memory`, `run_time`, `cpu_usage`, `accumulated_cpu_time` and `disk_usage` are populated only via `sysinfo::Process`: a session resolved from the eBPF map, the Endpoint Security table or the ETW table carries zeros there, and a zero `start_time` too unless the ES row came from the rundown. eBPF resolutions read `cmd`, `cwd` and lineage from `/proc` while the process lives; ES resolutions carry `cmd` and lineage but no `cwd`; ETW resolutions carry no `cmd`. See "What a resolution carries" in `L7.md`. |
| Exec in place after the first `sysinfo` listing | Low | `sysinfo` is asked for a process's image only while it has none, so the process table keeps the image it first read for a PID. On macOS a newer exec in the Endpoint Security table supersedes it ("Re-resolution after an exec" in `L7.md`). The eBPF and ETW tables do not record the fact, so on Linux and Windows a process that exec'd in place after its first listing is reported with its earlier image on the paths that read `sysinfo`. |
| UDP attribution accuracy | Medium | Without kernel-level hooks, UDP process attribution is best-effort across all platforms. netstat2 reports no UDP peer, so a UDP row is matched by the session's local endpoint only: a local port re-bound by another process before the resolver round is attributed to the new owner. |
| QUIC sessions | Medium | QUIC traffic appears as UDP. Process attribution works through standard UDP resolution paths but has no QUIC-specific awareness (no connection ID tracking, no 0-RTT visibility). |

---

## DNS Resolution

### Strategy Overview

DNS resolution uses two complementary approaches that feed into a unified domain cache, an eBPF hook that attributes DNS queries to processes, and the server name of a session's own TLS ClientHello:

| Strategy | Module | Mechanism |
|----------|--------|-----------|
| Passive DNS (packet capture) | `dns.rs` | Intercepts DNS query/response packets from the wire; matches transaction IDs; stores IP-to-domain mappings |
| Active reverse DNS | `resolver.rs` | Background task performs PTR lookups via hickory-resolver against Google, Cloudflare, and Quad9 DNS with retry and failover, against the computer's own resolvers, or none at all (`NameLookup`) |
| eBPF DNS process attribution | `dns_ebpf.rs` | Linux-only; hooks `udp_sendmsg`, `udpv6_sendmsg`, `__sys_sendto`, `ip4_datagram_connect`, `ip6_datagram_connect` to attribute DNS queries to processes |
| TLS ClientHello (SNI) | `sni.rs`, `packets.rs` | The server name a session's own ClientHello asks for names its destination; a ClientHello split across TCP segments is reassembled. Not part of the domain cache: the name belongs to the session, not to the address |

Forward DNS (from packet capture) takes priority over reverse DNS when both are available.

A session records each name together with its source (`SessionInfo::record_resolved_names`, on both ends of the session): its own ClientHello, an observed DNS answer for the address, or a reverse lookup, ranked in that order by `DomainResolutionType::source_rank` (3, 2, 1). A different name from a source ranked the same or higher replaces the current one and brings its own source, so a reverse lookup that completes after the resolver evicted a DNS answer does not replace that answer's name; the same name from a better-ranked source raises the source. A destination named from the session's ClientHello keeps that name, because the resolver's names are per address and addresses are shared.

### DNS-Specific Gaps

| Gap | Severity | Details |
|-----|----------|---------|
| Encrypted DNS invisible | High | DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) traffic is encrypted. Passive DNS capture sees nothing; these sessions appear as regular HTTPS/TLS connections to well-known DNS providers (1.1.1.1, 8.8.8.8). No observed-DNS name for the sessions of a client that resolves over DoH/DoT: a TLS session is still named from its own ClientHello (SNI), any other falls back to the reverse lookup. |
| DNS-over-QUIC invisible | High | Same as DoH/DoT but using QUIC. Appears as UDP traffic to DNS providers with no domain extraction. |
| No eBPF process attribution for DNS-over-TCP | Medium | `dns_ebpf.rs` hooks `udp_sendmsg`/`udpv6_sendmsg`/`__sys_sendto` -- UDP only. DNS queries sent over TCP (e.g., large responses, zone transfers) bypass these hooks and have no kernel-level process attribution. Passive packet capture still sees the DNS content but cannot attribute it to a process. |
| No CNAME chain following | Low | Passive DNS captures A/AAAA records from responses but does not follow CNAME chains. If a domain resolves via CNAME, the final IP maps to the original query domain, not intermediate CNAMEs. This is usually the desired behavior but can miss alias relationships. |
| ~~Resolver drains entire queue at once~~ | Fixed 2026-10-14 | One pass of the resolver loop takes at most 256 addresses from the queue (`MAX_REVERSE_LOOKUPS_PER_PASS`) and runs at most 16 lookups at a time (`MAX_CONCURRENT_REVERSE_LOOKUPS`). Before, the whole queue, up to its 10,000 limit, was drained and looked up at once. |
| No negative caching TTL for reverse DNS | Low | Failed reverse DNS lookups are stored as `"Unknown"` indefinitely, as are the addresses a stopped resolver had not looked up yet. IPs that later become resolvable (e.g., after DNS propagation) will not be retried while the entry stays in the cache; an observed DNS answer for the address replaces it. |
| Forward DNS cache does not honor DNS TTL | Low | Passive DNS entries persist until LRU eviction (50,000 entries). A domain that changes IPs (e.g., CDN rotation) will retain stale mappings until evicted. |
| DNS eBPF map not pruned | Low | `dns_sockets` BPF hashmap is written by kernel kprobes but never garbage-collected from user space. Long-running systems accumulate stale source-port entries. |
| mDNS not integrated with resolver cache | Low | `mdns.rs` handles multicast DNS discovery separately. mDNS-resolved names are not injected into the reverse DNS cache used by sessions. |
| Resolver retry delay is fixed | Low | `RESOLUTION_RETRY_DELAY_MS = 500ms` between attempts per resolver, `MAX_RESOLUTION_ATTEMPTS = 3` per resolver. Not adaptive to network conditions. |

---

## Packet Capture Clock

Session times are the times the capture stamps on packets, compared with the system clock (ARCHITECTURE.md, "Session Times"). Linux and macOS captures stamp with the system clock; a Windows capture asks Npcap 1.77 or later for it.

| Gap | Severity | Details |
|-----|----------|---------|
| Npcap before 1.77 keeps the driver's clock | Medium | Npcap's default stamps come from the performance counter, synchronized with the system clock once per capture, when the capture starts, and drift from it by more the longer the capture stays open (by several seconds over days) until a capture opened again starts in step. The capture does not ask an older Npcap for the system clock (before 1.20 it cannot set one, and its changelog lists wrong stamps once one is set up to 1.76), so such a host keeps the drift, and the log says so. The 0.96 release `windows_npcap` installs silently is one of them, as is the Npcap flodbadd's Windows CI installs: the request itself is exercised there only through the unit tests' recorder, and the system clock as Npcap 1.77 or later stamps it is not measured. |

---

## Memory Management

### Completed Fixes

| Issue | Status | Details |
|-------|--------|---------|
| TCP history string unbounded | **Fixed** | Added `MAX_HISTORY_LENGTH = 1000` in `packets.rs`. Previously, long-lived high-traffic connections could accumulate millions of characters in the history string. |
| DNS resolution caches unbounded | **Fixed** | Added `DNS_CACHE_MAX_ENTRIES = 50,000` with LRU eviction in `dns.rs`. Both `dns_resolutions` and `dns_resolutions_with_process` now track insertion timestamps and evict oldest 10% when over capacity. |
| Reverse DNS cache unbounded | **Fixed** | Added `REVERSE_DNS_CACHE_MAX_ENTRIES = 50,000` with LRU eviction in `resolver.rs`. Cache tracks insertion timestamps and evicts oldest 10% when over capacity during resolver task cycle. |
| Resolver queue unbounded | **Fixed** | Added `RESOLVER_QUEUE_MAX_SIZE = 10,000` in `resolver.rs`. New IPs are dropped (with debug log) when queue is full. |
| Reverse lookups unbounded per pass | **Fixed** | Added `MAX_CONCURRENT_REVERSE_LOOKUPS = 16` and `MAX_REVERSE_LOOKUPS_PER_PASS = 256` in `resolver.rs`. Previously a full queue started every lookup at once, each holding a socket until it answered or timed out. |

### Cache Size Limits

| Cache | Location | Max Entries | Eviction Strategy |
|-------|----------|-------------|-------------------|
| `dns_resolutions` | `dns.rs` | 50,000 | LRU (oldest 10% evicted) |
| `dns_resolutions_with_process` | `dns.rs` | 50,000 | LRU (oldest 10% evicted) |
| `reverse_dns` | `resolver.rs` | 50,000 | LRU (oldest 10% evicted) |
| `resolver_queue` | `resolver.rs` | 10,000 | Drop new entries |
| `pending_dns_queries` | `dns.rs` | 65,535 | 30s TTL cleanup |
| `port_process_cache` | `l7.rs` | 10,000 | TTL-based: 5 min since last seen for ephemeral ports and ports below 1024; a port in between is kept past 5 min once it has 10 hits. Above the cap the oldest entries are trimmed |
| `l7_map` | `l7.rs` | Unbounded | TTL-based cleanup task (5 min after an entry was written, every 60 s) |
| `open_files_cache` | `open_files.rs` | 4,096 PIDs | 15 s TTL; full, expired entries are dropped, then the oldest half |
| `locks_held_cache` (Windows) | `open_files.rs` | 4,096 PIDs | 60 s TTL; full, expired entries are dropped, then the oldest half |
| process-event ring | `process_events.rs` | 16,384 events | Oldest evicted, evictions counted |
| `per_flow_downsample` | `analyzer.rs` | 200,000 | Cleared when exceeded |
| `recent_data` | `analyzer.rs` | 800 samples | Sliding window |

### Remaining Memory Items

#### 1. Pending DNS Queries Map (Low Priority - Already Mitigated)

**Location:** `dns.rs`

**Issue:** `pending_dns_queries: CustomDashMap<u16, PendingQuery>` could theoretically grow.

**Current mitigation:** 
- Keyed by transaction ID (u16), so max 65,535 entries
- Cleanup task removes entries older than 30 seconds
- Entries removed when matching response arrives

**Status:** Adequately bounded. No action needed.

#### 2. eBPF BPF Maps (Medium Priority)

**Location:** `l7_ebpf.rs`, `dns_ebpf.rs`

**Issue:** Both `l7_connections` and `dns_sockets` BPF hashmaps have `MAX_ENTRIES = 65536` but are never pruned from user space. Kernel kprobes insert entries; nothing removes stale entries for closed connections.

**Fixed for `l7_connections` (2026-09-29):** the kernel retires a connection at `TCP_CLOSE` (moved to the `l7_closed_connections` LRU for late lookups), and `socket_to_process` loses its row at the same point. `dns_sockets` is keyed by source port (and pid while a query is in flight), so its key space bounds it; it is unchanged.

---

## Kernel Sensors

The three privileged sensors (Linux eBPF plus fanotify, macOS Endpoint
Security, Windows ETW) are documented in `EBPF.md`, `ENDPOINTSECURITY.md` and
`ETW.md`. This section tracks only their gaps.

### Closed

Each row names the commit and, where one exists, the run or host that
confirmed it.

| Gap | Platforms | Closed by | Confirmed on |
|---|---|---|---|
| File attribution recorded the last reader, not the writer | macOS, Windows | `7b23842` | CI, 2026-09-08 |
| Writer lost to the `lsof` race when the writer closed first | Linux | `18b7b56` (fanotify) | CI (arm64), 2026-09-07 |
| Atomic replace left the final path unattributed | macOS | `ea48a38` (rename destination) | |
| No task-access telemetry at all | Windows | `e566ffd` | Windows Server 2022 |
| Any `PROCESS_VM_READ` open graded as attach | Windows | `157cd5e` | Windows Server 2022: 0x0410 no event, 0x0438 mode 2 |
| Processes started after the sensor had no image path | Windows | `59be337` | Windows Server 2022: `exec_with_path` 0 of 5 to 8 of 8 |
| Short-name and device-path spellings split one file's identity | Windows | `8e5b85c`, `7a644b0` | CI, Windows |
| `EVENT_TRACE_FLAG_FILE_IO` flooded 6-7 MB/s of discarded events | Windows | `ee6f5f4` | A Windows host running the helper |
| BPF map create failed under `RLIMIT_MEMLOCK` | Linux | `ab753b8` | Error reports from 1.4.1 to 1.8.3 |
| Fork and exit tracepoints never attached on kernel 6.17 | Linux | `c5e2a44` | A host on kernel 6.17 |
| Sensor's own procfs reads re-triggered its ptrace probe | Linux | `6caca3c` | Lima VM 6.8, measured 26,000 ev/s before the filter |
| CI watch-root fallback watched the filesystem root | all | `657ee49` | CI hosts, 17-24 GB RSS in 6-8 h |
| Attribution tables recorded every file event on the machine | macOS, Windows | `0f42307` | |
| A process older than the Endpoint Security client had no kernel row, and its children no ancestry past it | macOS | `2027134` (rundown of the running processes at subscribe) | |
| A process holding a file open (an antivirus engine scanning a file just replaced) named as its measured writer, and a later lookup's answer given to older events of the path | Windows | 2026-11-23 to 2026-11-25 (a holder that used only another process's file object after its last handle closed is a guess, decided once the session has delivered past the event; sensitive writes read the tables again; the backfill is bounded to 30 s while the session runs) | Windows Server 2025 |
| A close after another process's older write credited to that process, measured | Windows | 2026-11-25 (the process whose close raised the notification is named, measured when its close is the last operation on the file and the only close since the record) | Windows Server 2025 |
| The ETW access record grew without a bound under a temp churn (about 180 MB after 150 s of a build-like churn in `%TEMP%`) | Windows | 2026-11-25 (at most 4,096 files, those that are not sensitive dropped first, a sensitive one kept as a mark that reads as forgotten; a 40 s TTL; 8,192 named keys; a reused key address no longer takes the gone file's objects; records allocated for what they hold) | Windows Server 2025 |
| The bounded access record could forget a store before its writer was settled: a burst of files in a browser's disk cache (excluded by the file monitor, so no event, but inside the browser's sensitive profile) turned a mapped write with a timestamp change into a guess, or, after another process's save, into that process's write, measured | Windows | 2026-11-26 (a sensitive file is never dropped within 10 s of its last operation; paths the file monitor excludes are not recorded; a file forgotten around an event leaves an older record that answered it a guess) | Windows Server 2025 |
| The product's own checks filled the file-event store with their shells' policy-test probe files (about two thirds of 10,000 events, a horizon of under four hours) | Windows | 2026-11-28 and 2026-11-29 (a probe file directly in a resolved temp directory whose write the kernel session recorded by a check the product launched and holds is kept out of the store and counted; a check another process of the product launched is taken over only on its measured image and its verified creator) | Windows Server 2025 |
| The ETW tables named the previous actor of a path, or a later one | Windows | 2026-11-24 and 2026-11-25 (each operation keeps its kernel time; a lookup takes the nearest before the event, and every answer is read again; a sensitive write's answer is final once the session's high-water mark is past the event) | Windows Server 2025 |
| A modify notified with a rename or a delete lost the close that raised it: an object of a file opened before its rename kept the old name, a reused file key moved the objects of the file created at the old path since, a delete's close read after the next file's first operation moved the deleted file's record; a delete on close held past the tables' TTL had no remover | Windows | 2026-12-15 (objects follow their file's rename once it is shown done while an object of the file from before it is still open, and name no file until then, nor ever once it is given up; nothing moves at the request; an operation keeps the name its object had when it was made; a key alone moves nothing; a file the tables give up on leaves its events' writer unmeasured; the opener of a delete on close is recorded again at the close while its pid is still its own) | |
| An event dated when its handling ended, after a read of the whole process table for each event of a file somebody holds: in a burst, a modification dated more than a second after the close that raised it had no writer | Windows | 2026-12-28 (dated when the notification arrives, on a thread that does nothing else; only the holders of the file are read; the holders are judged when they were listed) | |
| A process that opened a file after its notification had arrived, to scan it, named as its measured writer because it held the file when the event was handled | Windows | 2026-12-29 (such a holder is a guess; the process whose close raised the notification, or another holder, is named first) | |

### Open

| Gap | Severity | Details |
|---|---|---|
| No per-sensor unmeasured marker | Medium | Where a sensor is absent it attaches nothing, so the evidence fields it would have set stay false. A consumer reading those fields cannot distinguish an absent sensor from a measured negative. This affects severity grading between a sandboxed host and a fully instrumented one. Closed for two cases: a file event with no writer carries `writer_unmeasured` while the Endpoint Security client is expected but not subscribed yet (macOS, since 2026-10-16), and always on Windows, until a measured writer is named, an event inserted with a guessed writer included (since 2026-12-15: no table there can show that nobody wrote a file). Linux still reads a file event with no writer as measured. The sensors also count what they lost (`l7_es::dropped_message_gaps`, `l7_etw::lost_event_reports`, the process-event ring's evictions). Session attribution and the other evidence fields still carry no marker. |
| No overhead measurement for the eBPF programs | Medium | There is a measured cost for the Windows FileIo flood and for the L7 re-arm cadence, but no CPU or latency number for the eBPF programs themselves. `EBPF.md` carries only a qualitative claim. |
| ~~ETW availability decided after a fixed 500 ms sleep~~ | Fixed 2026-11-09 | `FlodbaddL7Etw::init` waits up to 3 s for the session thread to report whether the trace opened, and the availability flag and the status text are read live afterwards: a session that opens later is reported available, one that ends is reported unavailable. |
| fanotify mark cap below the kernel default | Low | Directory marks are capped at 4096 against a kernel default `max_user_marks` of 8192 per user. The start-time walk takes at most 3584 of them; 512 stay reserved for directories created afterwards, down to two levels below a watch root. A watch set exceeding the walk's share logs a warning and leaves the deeper directories to `lsof` attribution. |
| Net-intent LRU may coalesce distinct events | Low | The cgroup egress-intent hook drops repeats of `(tgid, family, proto, port, addr)` inside a 1 s window, so a burst of genuinely distinct connections to the same destination inside that window is reported once. |
| Linux kernel-time file attribution is coupled to the `ebpf` feature | Low | `fim_fanotify` is gated on `fim` AND `ebpf`, the latter only because it supplies the `nix` dependency with its `fanotify` feature. A Linux build with `fim` but without `ebpf`, which is what 32-bit Linux gets, silently loses kernel-time writer attribution and falls back to the `lsof` race the fanotify work was written to close. |
| busybox's `lsof` is not read (Alpine) | Low | The last tier of the writer lookup runs `lsof -F`; busybox's own `lsof` takes no option and answers in another form, so that tier names nobody there unless the `lsof` package is installed. fanotify names the writer first where it runs (root, `fim` and `ebpf`); an event it did not see stays without a writer, never with a wrong one. |
| ES file attribution has no asserting test | Low | `tests/fim_attribution_benchmark_test.rs` drives a writer in a child process through a FIM watcher and reports how many of its events were attributed, but it asserts only that the files were written and that FIM captured `Create` events for them: it passes whatever the ES tier attributed, and it needs a signed, entitled binary running as root. This row used to say that Endpoint Security suppresses the events of its client's own process tree. The code does not bear that out: the main client sets no mute (the only muting calls are on the credential-open client), and its handler does receive the hosting process's own file operations, which is why a close is recorded only when the file was modified and why the FIM delivery probe can wait for a file it created itself. |
| ETW TCP/IP events of IPv4 connections are not decoded | Medium | `handle_tcp_event` selects the IPv4 or IPv6 payload by event version alone, never by opcode. Measured on Windows Server 2022 and 2025 (2027-01-02): an IPv4 connect is opcode 12, event version 2, 44 bytes of payload, with the destination port before the source port. Version 2 is read with the IPv6 layout, whose size is also 44 bytes, so no IPv4 session is keyed from these events, and the IPv4 layout used for older versions expects the source first. The sessions get their process from the socket table. To do: choose the layout by opcode (12, 15 and 16 for IPv4; 28, 31 and 32 for IPv6), destination first. |
| A write through a mapped view is often neither seen nor attributed on Windows | Medium | The view's pages reach the file as paging writes through the object the file's section was created with, which no live open names once its opener closed it, so the ETW write table records nothing. The writes the System process issues for the cache are recorded as no one's (since 2.4.0). Measured on Windows Server 2025: a process that mapped an existing file under a watch root, wrote its view and flushed it (or left the flush to the system) produced neither a write record nor a file monitor event. |
| An ETW answer can be the previous operation for up to 2 s | Low | The event's own record is usually delivered about a second after the notification. Until the deferred lookup reads the tables again, an event can carry the previous actor of the path; an operation whose record is lost, or older than the tables' TTL, leaves it in place. |
| A holder that had the file open when the notification arrived is named as its writer when no record explains the write | Low | On Windows a holder is told from a writer when it operated only through another process's file object after that object's last handle closed, which is how an antivirus engine's filter scans a file just written, and, since 2026-12-29, when it opened the file itself only after the notification had arrived (`HolderStanding::OpenedAfter`). An on-demand or scheduled scan, a backup or an indexing agent that opened a store before its event, or within 50 ms of it, with no write record, is named as a measured writer, as before 2.3.4. The other way round, a process that writes a store through a handle older than the session, with no record of it, and opens the file again after the notification reads as a guess: the event stays unmeasured, never another process's by measurement unless the session vouches for that one's close. A process that works through a handle duplicated or inherited from another process is not affected: its operations come while a handle to the object is open, and FileIo/Cleanup tells the two apart. |
| The process whose close raised a notification is told by elimination | Low | With no write record within the delivery window and no holder of its own, the Windows monitor names the process whose close of its last handle to the file came nearest before the notification, within one second: measured when no other process closed the file since the record that answered the event and nobody operated on the file through a handle after that close, inferred otherwise. The session does not see which handle modified the file; a reader whose close is the last is named instead, measured, only when the writer's own close is not in the record within that second (the notification received more than a second after it, or its FileIo/Cleanup lost). With both closes there, the reader is inferred. |
| A holder through an object of its own outweighs the process whose close raised the notification | Low-Medium | On Windows, when a process holds a sensitive file through a handle of its own (an owner that keeps its store open) and another process's write left no record (a handle older than the session, a mapped view with a timestamp change), the holder is named the measured writer even when the session vouches for the other process's close: shown 3 of 3 on Windows Server 2025, as on released code. The access record cannot tell a writer's close from a reader's (a write through an object is a use like a read); recording per user whether it wrote through the object would let such a closer win. |
| A detector tick can grade a sensitive write's provisional writer | Low | Until a sensitive write with no record is settled (3 to 5 s on an idle host, at most 8 s), it carries the notification's first holder as an inferred writer. A detector tick in that window grades it so (an inferred non-owner of a credential store: an unknown writer). |
| A guessed closer replaces an older record | Low | When the owner's close raised the notification after an older record (its own write through a handle older than the session left none) and a third process closed the file within the second before it, the event ends with that process as an inferred writer, where released code kept the record's process. Not seen on the runner. |
| A record within the delivery window is final | Low | A write that leaves no record (a handle older than the session) within a second of another process's recorded write is credited to that process, measured: the closer is asked only after a record older than the delivery window. |
| A delayed page write is named after the file's owner | Low | When the System process writes a changed file out from the cache, the event names the file's owner while the owner has the file open or shortly after its last write (since 2.4.0; before, it named System). That Windows 10 writes a browser's files out through the browser's own object is deduced from the file monitor's events of one host (System named 0.7 to 2.5 s after the browser's create, fourteen times on six files), not from a kernel trace; on Windows Server 2025 the object is one no open names. |
| A flood of file events rolls the event store over | Medium | The file monitor keeps 10,000 events (`FIM_MAX_EVENTS`). A process writing thousands of files a second under a watched sensitive directory the monitor does not exclude (about 9,500 events in 6 s measured on Windows Server 2025) evicts earlier events before a reader takes them, the same process's earlier writes to a credential store included. The flood itself is recorded, its writes measured to that process. Released code does the same. |
| A mapped write whose handle stays open after another process's save is credited to that process | Low-Medium | When a write record older than the delivery window answers a sensitive event at its notification (the previous save of the store), the holders are not probed, and only a closer can replace the record. A process that changes the store through a mapped view, sets its time and keeps that handle open past the settle leaves no close within the window, and the event goes to the previous saver, measured. Released code does the same. Reasoned, not run. |
| The bound's pin covers the deferred lookups only | Low | A sensitive file is kept whole for 10 s after the session read its last operation: the last deferred lookup comes 8 s after the notification, with 2 s for the session to deliver. A notification handled more than about 5 s after it arrived, or the drain-time backfill (events up to 30 s old), can find the file pushed out by a flood of other sensitive files the monitor does not exclude; its writer is then a guess, never a wrong process measured. Such a flood raises its own events, measured to the flooding process. |
| A rename whose outcome the session does not see leaves the file's events without a measured writer | Low-Medium | The Windows session reads a rename when it is asked, not whether it took. Until an operation through an object opened after it shows the outcome while an object of the file from before it is still open (the monitor's probe of the renamed file is one), the operations made since through any object of the file, the one the rename went through included, name no file, and the access record is unsure of both names: a modify they raise has no measured closer, and its writer is unmeasured unless a write record names it. A rename not shown within the file-object table's TTL (120 s), or pushed out by its bound, is given up: the file's objects name no file for as long as they live, and the access record cannot tell the key's file from the rename on. A rename the table cannot keep (through an object whose open the session did not see, or opened out of the watched roots onto a watched name) leaves that object naming no file for as long as it lives; when the request carried the file's key, the file's other objects named before it name no file for an operation after it either, and the access record gives the key up. A request that carried no key leaves the file's other objects naming the old name, and so does one whose mark the table's bound pushed out, for an object that carried no key yet and was opened on an old name the request did not name: if the rename took and a new file stands at the old name, another process's write of the renamed file is filed under it. While a rename is undecided, the renamer's write it carried to the new name answers an event of the new name for as long as the write table keeps it (30 s), not only within the delivery window: a modify of a file that is not sensitive takes it at once as its measured writer, even when the rename is later shown refused or given up and the write taken back; a sensitive one is settled past the window, where the rename leaves no closer measured. Not measured. |
| A notification that arrives more than a second after the close that raised it has no closer | Low | The Windows monitor looks for the closer within one second (`RECORD_DELIVERY_WINDOW_MS`) before the event's time. Since 2026-12-28 that is when the notification arrived (`fim::ReceiptQueue`), not when it was handled, so a burst no longer moves it. What is left: the watcher's thread not run for a second, or waiting for room in a queue of 16,384 notifications; the event then keeps what its record or its holders said, no writer included. `fim::writer_outcomes` counts the writes that end so and the notifications that waited. |
| A modification notified with a delete is named after its remover as a guess | Low | On Windows a modification without a measured writer (none, or a guess such as a holder of its directory), of a file gone when it was handled, whose delete reaches the monitor within 2 ms after it with nothing else on the file between, is named after the delete's remover as an inferred writer (`fim::infer_remover_of_deleted_file`), the event staying unmeasured. The remover's delete must be the namespace record nearest before both notifications, at most 5 s of kernel time before the modification arrived, its close the file's measured closer at the delete, and the access record must have given up on nothing of the file at either moment. What is left: another process's modification whose write the session filed nothing of under the path (a write through a mapped view, a lost event), closed more than a second before the delete, and arrived right before the delete's own notification, takes the remover as its guess. The guess is never a measured writer, and a reader keeps it only where it explains the event as the file's own application's access. Reasoned, not run. |
| The closer is read once | Low | A closer named measured is not read again at the last attempt: a writer's `FileIo/Cleanup` delivered after the session's high-water mark said otherwise leaves a reader's close measured. |
| The ETW clock and the monitor's clock | Low | The high-water mark and the record lookups compare the kernel's QPC-derived time with the monitor's wall clock: after a wall-clock step back of more than 2 s the mark reads every new event as delivered (the 2 s decision, with the 8 s re-read behind it); after a step forward the decision waits for 8 s. Not measured. |
| Lost kernel events do not reach the file monitor | Low | An `RT_LostEvent` is reported to the store-writer record only: an antivirus engine's operation that is lost leaves the engine never seen, a measured holder, whatever the high-water mark says. |
| A file's holders are decided on what the ETW session delivered, at the latest at 8 s | Low | The decision waits until the session's high-water mark (the latest event read, less two one-second buffer flushes) is past the event. A host whose session reads no event for eight seconds gets its holders decided with what is there, and a buffer held longer than two seconds can leave an operation unread at the decision. A holder named measured is read again at 8 s, in the measured-to-guess direction only. |
| What runs inside a recorded check is trusted for probe-named temp files | Low | On Windows the store keeps out a file named like a shell's policy-test probe, directly in a resolved temp directory, whose write the kernel session recorded by a process the product launched for its own checks (`own_checks`). Code running inside such a process (what its shell loads), or inside the process that launched it, can therefore keep files of that shape out of the store; anything else it writes is kept, and so is any file of that shape written by another process. The easiest way in needs no injection: the business-rules check runs the command the `EDAMAME_BUSINESS_RULES_CMD` environment variable names as a recorded check, so a process that can set the user's environment gets its script run as one. Every reader of the store loses these events, not only the tampering check that ignores such names: a reader that would tie such a file to another process's session no longer sees it. |
| The product's own probe files can still reach the store | Low | A check never taken over (a report the helper has not received while the check is held, an older helper that does not know the report, a helper whose own image carries no verified signer, which then refuses every check the application launched: counted in its status, `edamame_foundation::fim_support::OwnCheckAdoptionStatus`, and said in the core's file monitor coverage row; an application image outside the published Program Files prefixes, or signed by another signer, as in a development build; an application installed on another volume, as Windows allows for new apps (`<drive>:\WindowsApps\<package>\`, outside the machine's Program Files directory): its image never matches a prefix, so every check it launches is refused as not the product, and only a missing own signer is counted, so nothing says why; the planned fix identifies the application by its package family, read from the process, instead of by its path), a check whose start record never reaches the monitoring process or reaches it only as an earlier holder's record of its pid, no ETW session, a write record gone or never written, an event first judged more than 30 s after it, or a copy that reads the removals less often than every 10 minutes: such probe files are kept, as before. |
| Two ETW consumers on one host contend for the kernel session | Low | The session thread unconditionally stops any pre-existing NT Kernel Logger session, and both the helper and the posture daemon now build the `etw` feature. On a host running both, the second to start takes the kernel session from the first, whose availability flag then turns false. Since 2027-01-01 the first says so (`l7_etw::session_states`: a session that ended without this process is told from one it shut down), and its reader can show what is not measured any more; it still does not open the session again. What would end the contention: a session of its own for each product, under its own name (a system logger session, which Windows 8 and later allow beside the NT Kernel Logger). Not built. |
| ~~No garbage collection of the eBPF connection map~~ | Fixed 2026-09-29 | `l7_connections` rows are retired at `TCP_CLOSE` in the kernel (moved to the `l7_closed_connections` LRU); the unattached `__sk_free` program and its misleading userspace-TTL comment are gone. |
| Linux task-access probe is ATTACH-only | Low | The `ptrace_may_access` kprobe filters to `PTRACE_MODE_ATTACH`. Read-mode access is deliberately not reported because it is far too noisy, and is covered instead by the procfs open-file route. macOS reports both modes, so the platforms are not symmetric here. |
| Windows task access ignores masks spelled only in generic rights | Medium | `task_access_mode_for_desired_access` grades the specific process rights only. The kernel reports the mask as the caller passed it, before generic mapping, so an open that asks for `MAXIMUM_ALLOWED` or only `GENERIC_*` rights is not forwarded to the process-event ring, whatever rights it is granted. Forwarding those masks filled the stream with benign helper processes on an idle host (ETW.md, the e566ffd section and "No task-access edges"). The audit event carries the target pid, the requested mask and a return code, not the access granted. |

---

## Performance Optimizations

### Potential Improvements (Low Priority)

#### 1. Whitelist Lookup Performance

**Location:** `whitelists.rs`

**Issue:** Whitelist matching iterates through all endpoints linearly.

**Current behavior:** O(n) where n = number of whitelist endpoints.

**Impact:** Low for typical whitelists (< 1000 rules). Could be noticeable for very large whitelists.

**Potential fix:** Build a hash index for common lookups (by port, by domain suffix).

---

#### 2. DNS Resolution Batch Processing (done 2026-10-14)

**Location:** `resolver.rs`

**Issue:** The resolver drained the entire queue at once and started every lookup together.

**Status:** Done. A pass takes at most 256 addresses from the queue, oldest first:
```rust
let take = queue.len().min(MAX_REVERSE_LOOKUPS_PER_PASS);
queue.drain(..take).collect()
```
and resolves them at most 16 at a time (`MAX_CONCURRENT_REVERSE_LOOKUPS`). A stop request abandons the lookups in flight and leaves the rest of the queue unresolved, marked `"Unknown"`.

---

#### 3. macOS libproc Full Process Scan Cost

**Location:** `l7_macos.rs`

**Issue:** `scan_all_process_sockets(None)` enumerates every PID on the system and queries every socket FD for each. On systems with many processes (500+), this involves thousands of `proc_pidfdinfo` syscalls per sweep.

**Current mitigation:** One sweep is shared by every caller (`l7_macos::socket_snapshot`). The resolver round takes its sweep via `tokio::task::spawn_blocking` to avoid blocking the async runtime, at most once per 250 ms, and publishes it; the per-session eager lookup reads the published snapshot for up to 1 s and, on a miss, sweeps again inline at most every 100 ms.

**Potential fix:** Cache the PID list and only rescan processes whose socket FD count changed, or use a differential scan based on `proc_listallpids` delta.

---

#### 4. Windows Sensitive File Scan Interval

**Location:** `l7.rs`

**Issue:** `start_sensitive_scan_task` runs at 120s intervals on Windows, against 30 s on Linux and macOS. The interval was set when every lookup read the system-wide handle table (`NtQuerySystemInformation`), whose cost grows with the handles of every process: a process leaking handles by the million made each snapshot cost most of a second.

**Current state:** A lookup reads its own process's handle table (`NtQueryInformationProcess`, `ProcessHandleInformation`, in `win_handles::read_process_table`) and names only its file handles, so its cost is that of the handles the process holds. The system-wide snapshot remains for a process whose table cannot be read that way, taken at most once per 2 s and shared by the lookups in that window. Each PID's result is cached for 15 s, and a cycle scans at most 50 PIDs.

**Potential fix:** Measure the per-process read on busy Windows hosts and shorten the interval to match the other platforms.

---

## Testing Gaps

### Areas Needing More Test Coverage

1. **Long-running capture tests** - Verify memory doesn't grow unbounded over 24+ hours
2. **High packet rate tests** - Stress test with 100k+ packets/second
3. **Cache eviction tests** - Verify LRU/TTL eviction works correctly under load. Unit tests cover the session cap (`capture.rs`), the open-files cache and the lock-holder memo (`open_files.rs`) and the process-event ring (`process_events.rs`); the DNS, reverse DNS and port-process cache evictions have none, and nothing runs any of them under load
4. **eBPF map saturation** - `l7_ebpf` unit test `closed_connections_leave_the_live_map_and_stay_resolvable` checks that closed connections leave the live map; a 65,536-concurrent-connection saturation test is still missing
5. **DNS-over-HTTPS detection** - Verify sessions to known DoH providers are at least flagged as DNS-related even without domain extraction
6. **Cross-platform L7 accuracy** - Covered by `tests/l7_benchmark_test.rs` and `.github/workflows/l7_benchmark.yml`, which run six variants across the three platforms with and without the kernel feature. Results are in `L7.md`.
7. **Short-lived connection coverage** - Measure what percentage of sub-100ms connections are successfully attributed to processes on each platform. `tests/l7_benchmark_test.rs` measures it at 0, 10 and 50 ms with three connections per duration, and probes 0 to 500 ms with three attempts each; a sample large enough to give a percentage is still missing

---

## Version History

| Date | Change |
|------|--------|
| 2026-12-29 | Windows file monitor: a holder that opened the file after the notification is a guess; the row on holders says what is left |
| 2026-12-28 | Windows file monitor: an event is dated by its notification's arrival, and only the holders of a file are read from the process table; the row on a notification handled late now says what is left |
| 2026-12-15 | Windows file monitor: rows for a modify notified with a rename or a delete and for a rename whose outcome the session does not see; the unmeasured-marker row: a Windows file event with no writer is unmeasured until a writer is named; a modification notified with a delete is named after the remover as a guess, the event staying unmeasured; a rename the table cannot keep, asked with the file's key, leaves the file's other objects unnamed too |
| 2026-12-31 | Incremental fetches no longer compare packet times with the system clock: the row is closed |
| 2026-12-10 | Packet Capture Clock section: Windows captures ask Npcap 1.77 or later for the system clock; rows for older Npcap and for incremental fetches |
| 2026-11-25 | Windows file monitor: holders settled on delivered data; the closer arbitrates; two rows for what is left |
| 2026-11-23 | Caught up with the source: the L7 cascade lists ETW and the TCP listener step in the order the resolver runs them; the macOS rows describe the shared libproc snapshot; the eBPF path row describes the thread-name placeholder and its `/proc` replacement; the resolver queue and ETW availability gaps are marked fixed; the `l7_map`, fanotify mark cap, unmeasured-marker and Windows scan rows carry their current facts; the Endpoint Security test row no longer says the client's own events are suppressed; new rows for write-held handles on Windows, the fields a kernel-table resolution leaves empty, and an exec in place after the first `sysinfo` listing, and Windows task-access masks spelled only in generic rights; session name sources and their ranking added to the DNS overview |
| 2026-09-15 | Added the Kernel Sensors section with the closed and open registers; corrected the Windows and macOS L7 rows, which described a state that predates the ETW and Endpoint Security work |
| 2026-03-18 | Rewrote GAPS.md with comprehensive L7 and DNS strategy analysis; added platform-specific gap tables for eBPF, macOS libproc, Windows, mobile; added DNS resolution gaps (DoH/DoT, eBPF map pruning, TTL handling); added cross-platform L7 gaps |
| 2026-01-22 | Added `MAX_HISTORY_LENGTH` fix for TCP history string |
| 2026-01-22 | Created GAPS.md to track remaining items |
