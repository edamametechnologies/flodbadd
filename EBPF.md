# eBPF Kernel Sensors (Linux)

## Scope

The `ebpf` feature builds and embeds two BPF ELF objects and loads them with
aya at first use. What started as L7 process attribution for TCP sessions is
now four distinct sensors sharing one object:

| Sensor | Mechanism | Consumer |
|---|---|---|
| L7 session attribution | 4 kprobes + 2 hash maps | `l7.rs` session resolution |
| Process lifecycle stream | 3 `sched` tracepoints + ringbuf | `process_events.rs` ring |
| Cross-process task access | `ptrace_may_access` kprobe, BPF-LSM fallback | `process_events.rs` ring |
| Kernel-time egress intent | 4 cgroup `sock_addr` programs | `process_events.rs` ring |

Two more Linux kernel sensors ship with the same feature but are not BPF.
Both use fanotify, and both are documented here because they ride the `ebpf`
feature set (its `nix` dependency):

| Sensor | Mechanism | Consumer |
|---|---|---|
| FIM writer, creator and remover attribution | Three fanotify groups, `fim_fanotify.rs` (needs `fim` as well) | `fim.rs` tiered attribution, `store_writers.rs` record |
| Credential-open memory | fanotify `FAN_OPEN` marks plus an inotify creation watch, `credential_opens.rs` | `credential_opens::recent_for_pid` |

The first also joins the BPF exec stream, to name a writer that has already
exited.

Everything except the L7 attribution path is fail-open and non-critical: a
program that cannot load or attach logs at `debug!` and the stream is simply
absent. Only a failure of the `tcp_set_state` kprobe disables the L7 helper.

## L7 object hook inventory

`ebpf/l7_ebpf_program/src/l7_ebpf.c`, loaded by `src/l7_ebpf.rs`.

| Program | Attach point | Type | Role |
|---|---|---|---|
| `track_connect_v4` | `tcp_v4_connect` | kprobe | Stash process info keyed by `struct sock *` |
| `track_connect_v6` | `tcp_v6_connect` | kprobe | Same, IPv6 |
| `minimal_probe` | `tcp_set_state` | kprobe | On `TCP_ESTABLISHED`, join the 4-tuple to the stashed process info; on `TCP_CLOSE`, retire the connection (see below) |
| `trace_sched_fork` | `sched/sched_process_fork` | tracepoint | Fork event + child to parent row; the parent is the forking task's tgid (the tracepoint's `parent_pid` is the forking thread's id) |
| `trace_sched_exec` | `sched/sched_process_exec` | tracepoint | Exec event with the binary path |
| `trace_sched_exit` | `sched/sched_process_exit` | tracepoint | Exit event, group leaders only; a thread exit drops the `proc_parent` row its creation wrote |
| `trace_ptrace_may_access` | `ptrace_may_access` | kprobe | Task-access attempt (ring kind 4) |
| `lsm_ptrace_access_check` | `ptrace_access_check` | BPF-LSM | Fallback for the above, always returns 0 (allow) |
| `cg_connect4` / `cg_connect6` | cgroup v2 root | `cgroup/connect{4,6}` | Egress intent at `connect(2)` |
| `cg_sendmsg4` / `cg_sendmsg6` | cgroup v2 root | `cgroup/sendmsg{4,6}` | Egress intent at unconnected UDP send |

Four kprobes, three tracepoints, one BPF-LSM program, four cgroup programs.

The `tcp_v4_connect` / `tcp_v6_connect` pair exists for one reason: they run
in the caller's user context, so `bpf_get_current_pid_tgid()` names the
process that called `connect()`. `tcp_set_state` can fire from softirq
context, where the same helper returns the kernel thread (`swapper/0`). The
connect probes write `socket_to_process` keyed by the socket pointer;
`tcp_set_state` reads that row back and only falls through to the current
task when there is none.

The kernel side cannot resolve an image. `process_info` carries the pid, the
uid, a username formatted from the uid, the connecting thread's `comm`,
which also fills the path slot as a placeholder (and a worker thread's name
is not the process's), and which processes the pids name: the process's start
and its parent's pid and start, as they are at the connect ("Which process a
pid names" below). While `/proc/<pid>` is still that process, `l7.rs`
replaces name and path with the image from `/proc/<pid>/exe`
(`l7_of_connecting`). A process that is gone is named by the record of its
start, and the path is cleared when there is none, rather than keep a thread
name as a path.

Connection lifetime (since 2026-09-29): on `TCP_CLOSE` the same probe
deletes the `socket_to_process` row (also for a connect that never got
established) and moves the `l7_connections` row into the
`l7_closed_connections` LRU. The live map therefore holds the host's
established connections only, and a session resolved after its socket closed
-- a short-lived connection picked up on the capture's next pass -- is still
found in the closed map, which evicts its oldest entries instead of refusing
new ones. `src/l7_ebpf.rs` looks up the live map first, then the closed one.

`l7_ebpf::tcp_connector(local, remote)` reads the live map for one end of an
established connection (an IPv4 end also under its IPv4-mapped IPv6 form):
the process that called `connect` for it and when, where the connect probe
of its family attached (`Unmeasured` otherwise), `NotFound` for a connection
established before the program attached. The connect probes write the time
of the call (`bpf_ktime_get_ns`) into the row's `start_time`, which is 0 for
a row filed from any other context (the task that ran the handshake): such a
row names no connector (`NotFound`). The return probes of `tcp_v4_connect`
and `tcp_v6_connect` drop the pending entry of a connect call that failed
before the handshake, which no state change would retire. It never loads the program
(`l7_ebpf::is_loaded` says whether something did). `local_peer` reads it as
the kernel's record of a loopback client end.

Before that, nothing ever deleted from either map: the `__sk_free` cleanup
program was never attached by the loader, and the userspace TTL the C source
promised did not exist. A HASH map refuses new keys once full, so after 65,536
connections in the process lifetime L7 attribution silently stopped for every
new connection, and connect-time identities stopped being stashed (the probe
then fell back to the softirq context's task).

## L7 object maps

| Map | Type | Max entries | Key / value |
|---|---|---|---|
| `l7_connections` | HASH | 65536 | `session_key` (5-tuple + family) -> `process_info`, established to close |
| `l7_closed_connections` | LRU_HASH | 16384 | Same key / value, rows retired at `TCP_CLOSE` |
| `socket_to_process` | HASH | 65536 | `struct sock *` (u64) -> `process_info`, connect to close (or to a connect call that failed before the handshake) |
| `connect_in_progress` | LRU_HASH | 16384 | `pid_tgid` -> `struct sock *` of a connect call in progress, for its return probe |
| `proc_events` | RINGBUF | 262144 bytes (256 KiB) | `proc_event` records |
| `proc_parent` | HASH | 65536 | child pid -> the process that forked it, pid and start, and when |
| `proc_tp_cfg` | ARRAY | 1 | Live tracepoint field offsets from the loader |
| `task_access_cfg` | ARRAY | 1 | Sensor tgid + PTRACE_MODE mask + the resolving thread's tid (`view_tid`) + the process it looks up (`view_pid`, without BTF) |
| `process_of_task` | HASH | 32768, 1 with BTF | main thread's task address -> the process, used without BTF only ("Kernels without BTF") |
| `image_view` | LRU_HASH | 1024 | target tgid -> the image identity the resolving thread's last procfs lookup of it saw, and when (`bpf_ktime_get_ns`) |
| `net_intent_seen` | LRU_HASH | 8192 | `(tgid, family, proto, port, addr)` -> last-seen ns |

`proc_event` is a fixed 320-byte record (272 until 2.3.4, 296 until 2.4.3):
`kind`, `pid`, `ppid`, `uid`, a 256-byte text slot whose meaning depends on
`kind` (exec path, comm, or the packed network destination), then the image
identity: `image_ino` (u64), `image_dev`, `image_gen`, `image_valid` (u32
each). Exec and task-access records fill the identity; the others clear it
(`image_valid` 0). Then which processes the pids name: `start_ns` and
`ppid_start_ns` (u64), and, for a task access, whose `ppid` and `uid` slots
hold the target and the mode, the requester's `requester_uid` and
`requester_ppid` (u32). Kinds are 1 exec, 2 fork, 3 exit, 4 task access, 5
net connect. The 256 KiB ring holds about 800 records.

## Which process a pid names

An event names a process by its pid. What the kernel side does not carry (the
image path, the arguments, the open files) is read from `/proc/<pid>` when the
event is delivered or, for a session, when it is resolved. By then the
process may have ended, and its pid may be another program's. So the programs
record when each process started (`read_process_start`: `start_boottime` of
the main thread, in nanoseconds on the boot clock), and every read goes
through `linux_process::ProcessRef`, which takes an answer only when
`/proc/<pid>/stat` shows that start after the read. The kernel shows the same
value there in clock ticks, so the comparison is exact.

| Event | Checked against | When it does not hold |
|---|---|---|
| Session (connect) | The start of the process and of its parent at the connect | The program and its parent are named by the stream's record of their starts (an absolute path only); arguments, working directory, open files and the grandparent stay empty |
| Exec | The start of the process, and of the process that forked it (`proc_parent`), or of its parent at the exec when the fork was not seen | No argv digest; the parent's image from the record of its start, else none |
| Task access | The start of the requester and of the target | Each is named by the record of its start, the requester as not verified; the target else by its `comm`. The requester's parent and uid come from the record itself |
| Net connect | The time of the connect: the holder of the pid now is the process that connected when it had started by then. Only in the kernel's first pid and time namespaces | No path; the name is the thread's `comm` |
| A file operation (fanotify) | The time its batch of events was read, in the same way: fanotify gives neither a start nor a time | The record of a process of that pid that had started by then, else no name |

The moment a batch was read is taken from `CLOCK_BOOTTIME`, the clock of those
starts, and not from `/proc/uptime`, which a container may be shown with its
own uptime (lxcfs). In a time namespace with a boot offset `/proc` shows every
start moved by it, and that clock with them: file operations are checked as
elsewhere. The starts and the times the eBPF programs recorded are not moved:
there a start matches no process, and nothing is compared by the time of an
event (`linux_process::in_initial_namespaces`), so nothing is read from `/proc`
for them.

A kernel that shows no BTF gives the programs no start: there every event is
checked by time, as the table's net connect ("Kernels without BTF" below).

## DNS object

`ebpf/l7_ebpf_program/src/dns_ebpf.c`, loaded by `src/dns_ebpf.rs`. Five
kprobes, two maps.

| Program | Attach point | Role |
|---|---|---|
| `trace_udp_send` | `udp_sendmsg` | Source port for the pending query; connected-socket path |
| `trace_udpv6_send` | `udpv6_sendmsg` | Same, IPv6 |
| `trace_sendto` | `__sys_sendto` | Unconnected UDP, destination read from the `sendto` sockaddr |
| `trace_udp4_connect` | `ip4_datagram_connect` | UDP socket made "connected" to a resolver |
| `trace_udp6_connect` | `ip6_datagram_connect` | Same, IPv6 |

| Map | Type | Max entries | Key / value |
|---|---|---|---|
| `dns_sockets` | HASH | 65536 | source port (u16) -> `dns_socket_info` |
| `dns_events` | RINGBUF | 256 KiB | Reserved for debugging, no consumer today |

The `__sys_sendto` probe is there because the common DNS client does not
`connect()` its UDP socket: glibc's resolver sends with `sendto()` and the
destination lives in the syscall's sockaddr argument, not on the socket. At
`__sys_sendto` time only the fd is known, not the source port, so the probe
stores the record keyed by pid; the `udp_sendmsg` / `udpv6_sendmsg` probe
that follows reads the source port off the socket, rewrites the entry under
the source-port key and deletes the pid-keyed one.

Userspace correlates a captured DNS packet back to a process by looking up
the packet's source port in `dns_sockets`.

## CO-RE policy

The overview claim that eBPF gives "compile once, run everywhere" is only
half true here, on purpose.

**Sockets do not use CO-RE.** `vmlinux.h` in this repo is a hand-trimmed
154-line header; `struct sock` in it is an opaque forward declaration. Both
objects read `sock_common` at hard-coded byte offsets verified with `pahole`
on 6.8.0-88-generic (`skc_daddr` 0, `skc_rcv_saddr` 4, `skc_dport` 12,
`skc_num` 14, `skc_family` 16, `skc_v6_daddr` 56, `skc_v6_rcv_saddr` 72).
These offsets are stable across the kernels in scope, and the alternative
would be either vendoring a full generated `vmlinux.h` (megabytes, and a new
one per architecture) or depending on kernel BTF for the addresses of a
connection, which would lose attribution on every kernel built without BTF.
The tradeoff is deliberate: a connection is recorded without BTF, at the cost
of an assumption that must be rechecked if `sock_common` ever changes layout.

**`task_struct` does use CO-RE.** The task-access programs need `tgid` and
`comm`, and the trimmed `vmlinux.h` has no `task_struct` at all (again, only
a forward declaration). Rather than guess those offsets, the object declares
a CO-RE flavour:

```c
struct task_struct___local {
    int tgid;
    char comm[16];
} __attribute__((preserve_access_index));
```

The `___local` suffix is stripped when relocating against the running
kernel's BTF, so `bpf_core_read()` resolves both fields per kernel. The same
technique is used for `bpf_sock_addr___local` in the cgroup programs.

**The image identity uses CO-RE too (2.3.4).** The exec tracepoint and the
task-access programs read the identity of the current process's image (the
target's, for the resolving thread's own lookups) through
`task_struct___local.mm`, `mm_struct___local.exe_file`,
`file___local.f_inode`, `inode___local.{i_ino, i_generation, i_sb}` and
`super_block___local.s_dev`. Every read is a `bpf_core_read` whose failure
leaves the identity unread (`image_valid` 0), never a guess. A field the
running kernel's BTF does not have poisons the relocation, and the verifier
then refuses the programs that read it: the exec tracepoint and the
task-access programs. The other programs load on their own.

### Kernels without BTF

A kernel can be built without BTF (`CONFIG_DEBUG_INFO_BTF`; Ubuntu 20.04's
5.8 is one): `/sys/kernel/btf/vmlinux` is not there, and no CO-RE relocation
can be applied. The loader asks for that file before it loads the object
(`Btf::from_sys_fs`). When it cannot be read or parsed:

- The object is loaded without its relocations. aya refuses an object that
  has any when there is nothing to apply them against, so the loader gives it
  a copy in which the length of the relocation table is 0, at its place in the
  header of `.BTF.ext` (`without_relocations` in `src/l7_ebpf.rs`). Programs,
  maps and the object's own BTF are byte for byte the same.
- The program is told (`kernel_types`, a constant the loader sets before the
  load: 1 with BTF, 0 without). The compiled offsets are then no kernel's, and
  nothing is read through them: no start, no parent, no image identity, no
  `tgid` or `comm` of a task. What a record says comes from the helpers (pid,
  uid, `comm` and times of the current task) and from what the programs saw
  themselves.
- The sensor keeps one state, `KernelTypes` in `src/l7_ebpf.rs`, which says
  what the times of its records are: the start of each process, or the first
  moment the program knows at which the process held its pid (its fork, or the
  event for one forked before the programs attached). The process that holds
  the pid is then taken when it had started by that moment
  (`ProcessRef::holding_at`), only in the kernel's first pid and time
  namespaces.
- The log says which way was taken, at info, and the status line ends with
  `process starts and images not read from the kernel (no BTF at
  /sys/kernel/btf/vmlinux), processes compared by time`.

| | With BTF | Without |
|---|---|---|
| Sessions, program starts and ends, net connects | Yes | Yes |
| A process that still runs: image, arguments, parent, start | By its start | By time |
| A process that ended before it was read | Named by the record of its start | A session keeps the connecting thread's name, without a path; a start keeps the path the kernel gave, without the digest of its arguments |
| Parent | The one the kernel holds at the event, or the process that forked it | The process that forked it; of one forked before the programs attached, its parent when it is read |
| Target of a task access | Read from the task | Known by the address of its main thread: a process seen to exec or fork, and every process that ran when the sensor started (the rundown looks each one up, and the program notes its task). Another one is reported without its pid |
| Image that made a task access | Checked (`image_verified`) | Not checked: `image_verified` is false |
| Task access through the BPF LSM | When the kprobe cannot attach | No: an LSM program needs the kernel's BTF |

## Process-event stream

The three `sched` tracepoints, the task-access hook and the four cgroup
programs all write to `proc_events`. A dedicated `proc-events-ebpf` thread
drains the ringbuf and pushes into the cross-platform ring in
`src/process_events.rs` (macOS fills the same ring from Endpoint Security,
Windows from the NT Kernel Logger).

That ring is a bounded window, not a store. `PROCESS_EVENT_RING_MAX` is
16,384 events (8,192 until 2027134, 2026-11-04); a full ring evicts its
oldest entry, and a push never blocks: the ring lock is taken with a
try-lock and an event that loses it is dropped. Both are counted (`evicted`,
`dropped_locked` in `process_events::counters()`). Readers take
`recent(limit)`, `since(since_ms, limit)` (the events at or after a
timestamp, with the timestamp of the oldest event still held, for a consumer
in another process that keeps a watermark; 8108961), or look one process up
in place: `recorded_image(pid, start)` (the image of the process that started
then) and `image_started_by(pid, time)` (the holder of the pid at a time, which
the fanotify writer resolution uses). The per-minute coalescing of repeated task accesses belongs to the
macOS sensor; here the in-kernel filters below are what bound the volume.

Exec argv never crosses the kernel boundary. The consumer reads
`/proc/<pid>/cmdline` at delivery time and stores only a SHA-256 digest plus
the argument count (invariant I5). A process that is already gone, or whose
pid is another one's, yields `None`, which reads as unmeasured rather than
empty. An exec's `ppid` is the
`proc_parent` row when the fork was seen after attach, else the parent the
kernel holds at the exec (`real_parent`). No environment is read: `runtime_switches` stays `None`
on every Linux event.

The processes already running when the tracepoints attach are recorded by a
rundown (`rundown_running_processes`, on its own thread once the consumer
runs): a `Running` event per process with a readable image (kernel threads
are left out), with its pid, uid, image, argv digest and count, and its real
start. Each row reads `stat` once (parent and start,
`process_events::linux_parent_and_start`), then the image, then the start
again; a process whose start moved in between (it exited, its pid was handed
out again) gives no row (`process_events::rundown_row_holds`). The process
delivery mark is withheld from before the consumer's first pass until the
rundown has pushed its rows. The parent is named only when it
is listed and started no later than the child, and rows go parent first
(`process_events::parent_first_order`), so a consumer binds a process through
its parent's row. No signing facts (unmeasured). A process started during the
walk can appear both as a `Running` row and as a fork: the pid and the start
name it once. The thread logs the count: `eBPF process rundown: N running
process(es) recorded`.

The consumer moves the process-event delivery mark
(`process_events::note_delivered_through`) after each pass that drained the
ring to empty, to the pass's start less `EBPF_DELIVERY_SLACK_MS`: every record
committed before the pass began has been read.

Events carry `process_start_ms`, the process's start as the kernel records
it, in milliseconds since the Unix epoch (cd07651): an exec, an exit and a
task access the start the program read, a fork its own time (microseconds
after the child's start), a net connect the start of the process that passed
the check above. The value is the one `process_events::process_start_ms(pid)`
gives for the live process, the one function every other reader of a live
process shares: the start in ticks (`/proc/<pid>/stat` field 22, 100 a
second) added to `btime` of `/proc/stat`, which the reading process reads
once. Unlike the event's own timestamp the start does not depend on when
the event was delivered, and it stays the same across an exec, so a pid and a
start together name one process. The boot time is in whole seconds and the
kernel derives it from the current clock, so two processes reading the same
start can differ by a second: compare with a tolerance of at least one. Until
2.4.3 the start was read from `/proc` at delivery: a process that was already
gone had none, and exit, task-access and net-connect events left it unset.

### Tracepoint records are not layout-stable

`sched_process_exec` has a fixed layout (`__data_loc filename` at 8, `pid` at
12, `old_pid` at 16) and is read as a struct. `sched_process_fork` and
`sched_process_exit` are not. Kernel 6.17 moved the fork comm fields to
`__data_loc`, shrinking the record from 48 bytes to 24. A program that
touches the context past the real record size is rejected at ATTACH time
(`perf_event_set_bpf_prog` refuses `max_ctx_offset > record size`), so on a
6.17 kernel fork and exit never fired at all and the failure surfaced
only as a `bpf_link_create failed` debug line.

The fix (c5e2a44) is to stop hard-coding those offsets. The loader parses
`/sys/kernel/tracing/events/sched/<tp>/format` (falling back to
`/sys/kernel/debug/tracing`), extracts each field's offset and whether it is
`__data_loc`, and writes them into `proc_tp_cfg` before the programs attach.
The two programs then use `bpf_probe_read_kernel` exclusively with zero
direct context access, so there is no `max_ctx_offset` for the kernel to trip
on, and they return early while `cfg->valid` is 0. Unreadable tracefs means
no process stream at all (the exec tracepoint cannot attach either), not a
failed load: see "Containers and tracefs".

### Task access

`ptrace_may_access(task, mode)` is the choke point for every cross-process
memory primitive: `ptrace` attach, `process_vm_readv` / `writev`, and every
open of `/proc/<pid>/mem`, `maps`, `environ`, `auxv`, `stack`. A kprobe on it
fires on the attempt, before the kernel decides, which is the half an
observer wants: the attempt that Yama refuses is exactly the interesting one.

Only the requester's and the target's tgid and start, the requester's parent
and real uid (on the wire the `uid` slot carries the mode word), the mode
bits, the target comm and the identity of the requester's image at the access
leave the kernel. The consumer resolves both images from `/proc`, each of the
process its start names.

The requester's path is read at delivery, after the access: a requester that
exec'd another image in between would be named by that image. The consumer
thread registers its tid in `task_access_cfg.view_tid`; the probe, on that
thread's own `/proc/<pid>/exe` lookups, records the identity the target runs
at that check in `image_view`. The consumer reads the path twice and marks
the event checked (`image_verified` true) only when both reads agree and
both views, taken since each read began, equal the identity the access
recorded (`process_events::image_reads_name_access_image`). Otherwise the
event says it could not tell (`image_verified` false), and the core does not
grant reliefs keyed on that image. When the map or the registration is
missing, `image_verified` is absent.

Two in-kernel filters carry the design (6caca3c):

- **Self-tgid.** The loader writes its own pid into `task_access_cfg`. Without
  it the consumer's own `/proc/<pid>/exe` readlinks, done while resolving the
  previous event, go through `ptrace_may_access` and re-trigger the probe.
  That feedback loop was measured at 26,000 events per second.
- **ATTACH-only.** The mode mask defaults to `PTRACE_MODE_ATTACH` (0x02).
  READ mode (0x01) covers `ps`, `lsof` and every IDE reading `exe`, `maps`,
  `environ` or `cmdline`; it is ambient noise on any desktop and is already
  covered by the procfs open-file route.

The program also drops a target without a tgid and `target == requester`,
since reading one's own `/proc/self/*` is not cross-process access.

The wire field is `task_access_mode` (18d1134), not an overload of
`argv_len`. The vocabulary is shared by all three platform backends: 1 READ
(macOS `GET_TASK_READ`, Linux `PTRACE_MODE_READ`), 2 ATTACH (macOS `GET_TASK`
control port, Linux `PTRACE_MODE_ATTACH`). `task_access_mode` keeps those two
bits only (`mode & 0x3`); the raw PTRACE_MODE word, with its `_FSCREDS` /
`_REALCREDS` / `_NOAUDIT` flags, rides beside it in `task_access_mask`
(2216091).

### BPF-LSM is a fallback, never a second source

`lsm/ptrace_access_check` observes the same check at the security layer. It
is a stable attach point with no symbol dependence, and it is where a future
enforce mode would return `-EPERM`. In observe mode it always returns 0.

The loader attaches it **only** when the kprobe could not load or attach, and
never alongside it (70848fb). The reason is ordering: LSM hooks run in
`lsm=` boot-line order and stop at the first refusal, and `bpf` is last. An
access that Yama or AppArmor denies therefore never reaches the BPF hook,
while the kprobe still sees the attempt. Verified on a Lima VM booted with
`lsm=...,bpf`: the sibling `/proc/<pid>/mem` read Yama refuses is reported by
the kprobe only. Loading an LSM program requires kernel BTF
(`aya::Btf::from_sys_fs()`); without it there is no task-access stream.

### Kernel-time egress intent

`cgroup/connect{4,6}` fires at `connect(2)` for TCP and connected UDP;
`cgroup/sendmsg{4,6}` fires at every unconnected UDP send, DNS queries
included. That is the "who asked for which destination" record, and the
attach point a future cgroup deny would return 0 from. All four return 1
(allow).

They attach to `/sys/fs/cgroup` as plain BPF links in `CgroupAttachMode::Single`.
Links coexist with other links and with systemd's own cgroup programs; aya's
link API rejects the allow-multi flag, so Single is the mode that works.

Volume is bounded in the kernel by `net_intent_seen`, an LRU keyed on
`(tgid, family, proto, port, addr)` that drops repeats inside a 1 second
window. A chatty UDP flow therefore costs one event per second. The sensor's
own traffic is excluded via the same `task_access_cfg.self_tgid`.

The verifier will not let a v4 program touch `user_ip6` or vice versa, so
`is_v6` is a compile-time constant argument to the shared helper and the
branch folds away rather than being evaluated at run time.

The destination is packed into the event's 256-byte text slot: family at 0,
protocol at 1, port (network order) at 2, 16-byte address at 4, comm at 20.

## FIM writer attribution via fanotify

`src/fim_fanotify.rs`, added in 18b7b56.

Before it, Linux FIM used `notify` (inotify), which reports *what* changed
but never *who*. The writer was resolved after the fact by running `lsof`
against the path, which loses the race whenever the writer closes the file
before the poll. That is the shape of a short script that writes a file and
exits, and such writes reached consumers with no writer.

fanotify delivers `FAN_MODIFY` / `FAN_CLOSE_WRITE` with a pid and an open fd
on the file, at kernel time. The first names the process that wrote, the
second the one that dropped the last copy of a descriptor open for writing
(see "Who a close names" below). The module runs two notification
groups over the same directories: the writer group, and since 562ef62
(2026-11-05) a creation group in FID mode, described under "Creation group"
below.

| Property | Value |
|---|---|
| Init flags, writer group | `FAN_CLASS_NOTIF \| FAN_CLOEXEC`, notification class only, no permission events |
| Init flags, creation group | The same plus `FAN_REPORT_DFID_NAME` (Linux 5.9) |
| Mark mask, writer group | `FAN_MODIFY \| FAN_CLOSE_WRITE \| FAN_EVENT_ON_CHILD` |
| Mark mask, creation group | `FAN_CREATE \| FAN_ONDIR \| FAN_EVENT_ON_CHILD`; on a store directory also `FAN_DELETE \| FAN_MOVED_FROM \| FAN_MOVED_TO` |
| Marking | Each FIM root, each published store root no FIM root covers, and their subdirectories, breadth-first, no symlink following |
| Mark cap | 4096 directories, against a kernel default `max_user_marks` of 8192 per user; the start-time walk stops at 3584 and leaves 512 for directories created later |
| Writer table | Path to writer, 60 s TTL, pruned when it reaches 50,000 entries |
| Creator table | Created directory to its creator, 15 s TTL, same pruning bound; a removed directory's entry is kept 120 s for the events of before |
| Threads | `fim-fanotify` (writer group), `fim-fanotify-dir` (creation group) |
| Privilege | `CAP_SYS_ADMIN`; the creation group also needs `CAP_DAC_READ_SEARCH` |

Marks are per directory, so a directory created after startup is invisible
until a mark lands on it. Two things put one there. The notify watcher calls
`fim_fanotify::remark_directory()` on a directory-creation event, and
`forget_directory()` on a directory removal: the kernel drops a mark with its
inode, and the key left behind kept counting against the cap and stopped a
directory created again at the same path from being marked again. And the
creation group marks a new directory from the sensor thread itself, the
moment the kernel reports it.

The start-time walk does not spend the whole cap (eb69348). It is
breadth-first over whatever already exists under a broad root, and it used to
leave nothing for a directory created afterwards. `RUNTIME_MARK_RESERVE`
(512) now stays out of its budget: within the walk's share any new directory
is marked, and beyond it only a watch root or a directory at most two levels
below one (`RESERVE_MAX_DEPTH`) takes a reserved mark.

The table lives for the process, and `init()` is re-entrant: a FIM restart
with other paths (a host may start the watcher with its default roots and
restart it with custom roots afterwards) marks the roots the table does not
cover yet and logs `FIM fanotify writer attribution extended`. Until
2026-09-20 the second call returned at once, so every root added by a restart
resolved its writers by `lsof` only: a one-second open/write/close loop under
such a root produced no attributed event.

The reader thread resolves the event path by reading
`/proc/self/fd/<event fd>` and skips events whose pid is its own. Writer
image resolution is three steps, in order, each for a process that had
started when the batch of events was read (a later one took the pid since):

1. `/proc/<pid>/exe` -- the normal case, writer still alive.
2. `/proc/<pid>/comm` -- alive but exe unreadable.
3. The eBPF exec ring -- the writer has already exited. Not in a container
   with process ids of its own: fanotify gives its ids there, the ring the
   machine's.

Step 3 is the cross-sensor join that actually closes the race. A
`sh -c 'echo secret > file'` writer is gone before the reader thread wakes,
so procfs has nothing; the `sched_process_exec` event for that pid still
carries the image path. The lookup, `process_events::image_started_by()`,
searches the ring in place, newest first (e76fb5b): copying the ring out for
every such event held its lock long enough to drop the sensor's pushes.

**Who a close names.** A process started while another has a file open for
writing gets a copy of the descriptor, and keeps it, close-on-exec or not,
until it replaces its image. When the parent closed first, that is the last
copy: the kernel reports `FAN_CLOSE_WRITE` for the child, and by the time the
event is read `/proc/<pid>/exe` is the program the child became. `cargo`
writes its `fingerprint/` files on one thread while another starts a build
script or `rustc`, so either was named the writer of a file it never
touched, a few times per `cargo install`. A close without a write of its own
therefore replaces the recorded writer only when the file changed after that
writer's record was read (`close_names_the_writer()`, on the file's
status-change time, which no process can set). A write through a shared
mapping reports no `FAN_MODIFY` and still names the process that closes the
file. The store-writer record below takes the same answer: such a close adds
no row for the closer. Where no writer is on record (the mark landed between the write and the
close), the closer is taken as before.

`fim::kernel_table_attribution()` reads this table as Tier 1, the same slot
Endpoint Security occupies on macOS and ETW FileIo on Windows. Tier 1b, Linux
only, is the inferred creator described below:
`best_effort_process_attribution()` asks it when the event is translated, and
the later backfill asks the exact table only. Tier 2 is the in-memory `lsof`
cache, Tier 3 the live `lsof` probe. That probe is bounded (2412358): one
`lsof` gets 2 s, and after an overrun none is run for 600 s.

Unlike the macOS and Windows tables, the fanotify table needs no watch-root
confinement. ES and ETW sessions see every file event on the machine, so both
guard their insert with `fim_attribution::is_attributable()` to avoid filling
the table with rows that expire unread. fanotify is mark-based: the kernel
only delivers events for what was explicitly marked, which is by construction
the FIM roots and the published store roots.

### Creation group

A mark that arrives through inotify and the notify watcher lands after the
files a process writes in the millisecond it creates their directory. Those
first files reached FIM with no writer. The creation group closes that window
from the kernel side.

It is a second fanotify group in FID mode (`FAN_REPORT_DFID_NAME`), marked
for `FAN_CREATE | FAN_ONDIR` on every directory the writer group marks. Its
events carry no fd: each carries the parent directory's file handle and the
new name, which the module parses by hand from the `fanotify_event_info_fid`
record and resolves with `open_by_handle_at` against an open handle it keeps
per watch root. Then, for each creation:

- **A directory** is marked at once in every group, with up to 64
  subdirectories that already exist in it (`CREATED_SUBTREE_MARKS`: the ones
  made in the race before the mark), under the reserve rules above. Its
  creator goes into the creator table.
- **A file** names its creator exactly: the entry goes into the writer table,
  as a write would.

`get_inferred_creator_attribution(path)` covers the file no mark caught. It
walks up from the path, at most eight levels and never to a watch root, and
returns the creator of the nearest directory the group saw created, provided
that was within `CREATOR_TTL` (15 s). FIM consults it after the exact table
and sets `writer_inferred` on the event, so a consumer can tell an inferred
writer from a measured one. The TTL is short on purpose: past it a write in
that directory is somebody's, not the creator's by assumption. A directory that
is removed keeps its creator for what was written in it until then: a build
tool removes its tree before the pass that asks for its files.

The group fails open in three ways, and its counters say which:

| Condition | Effect | Evidence |
|---|---|---|
| The kernel refuses FID mode (before 5.9) | No creation group | `creation_group_active()` is false; `FIM fanotify directory-creation group unavailable` at info |
| The kernel refuses the FID marks (a filesystem without file handles) | Group inert on that root | `creation_marks_total()` stays 0; `creation_mark_failures()` counts, with the last errno |
| `open_by_handle_at` is refused (no `CAP_DAC_READ_SEARCH`, as under a Docker container's default capabilities) | Creations reported but not resolved | `creation_unresolved_total()` counts, with the last errno; one info line |

In every case the writer table works as it did before the group existed: new
directories are marked from the notify watcher only.

### Removal group

A third group, also in FID mode, reports who deletes and who renames a file
(`FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO`) on every directory the writer
group marks. `get_file_remover_attribution(path, event_ms)` answers from its
table, for the old name and the new name of a rename.

- **Its own queue and reader.** A large tree removed at once can overflow the
  queue. The same events in the creation group would then have dropped
  creations and store operations; here an overflow costs the names of some
  removers (`removed_total()` counts both).
- **Its marks** are bounded by ours (`MAX_DIRECTORY_MARKS`) and opened with
  `FAN_UNLIMITED_MARKS`, so they take nothing from the user's limit, which two
  groups can already fill on a kernel before 5.13.
- **A directory removed with its files** (`rm -r`) no longer opens by its
  handle when the records are read. Each marked directory's handle is kept with
  its path (`name_to_handle_at`), and the record is resolved from that. The same
  copy answers where `open_by_handle_at` is refused, and on an overlayfs (a
  container's root), which only gives handles that cannot be opened
  (`AT_HANDLE_FID`, Linux 6.5).
- **Which removal explains an event.** fanotify gives no time, so a record
  carries the time it was read. The nearest one before the event is taken, then
  the first one after it, both within `REMOVAL_LAG` (5 s); an older one only
  once the reader had that long to deliver a newer one. Up to four records are
  kept per path, for 120 s.

A delete is never answered by the path's writer, its cache or its holders. A
rename is only where no removal mark covers its directory
(`removals_watched`). In a directory made just before the event, whose first
changes no mark saw, the pass before a read names the directory's creator, as an
inferred actor. Without the group a delete is not looked up, as before 2.4.0.

### Store-writer record

The writer group and the creation group also feed `src/store_writers.rs` (3f348ac, 9adb115). A store is a
set of directories an application keeps one file per unit of work in; the
file monitor publishes the stores when it starts, replaces them in place while
it runs (`FimWatcher::replace_stores`) and withdraws them when it stops. While they are published the record keeps, per store file and within
fixed bounds, the processes that operated on it (pid, kernel start, the
operations as a bit mask, first and last time), the creation the sensor saw,
and what each store vouches for (its gaps, its directories without a watch,
lost events). It holds what the sensors reported and never opens a file.
Endpoint Security and the ETW FileIo session feed the same record on the
other platforms.

What fanotify contributes:

- The writer group reports a write with the file's size and its (device,
  inode), as the event's descriptor gives them.
- The creation group reports a file's creation and, on store directories, a
  removal and both ends of a move, each with the process that made it. A
  store root's parent is marked for removals and moves too, so the root
  itself renamed or removed is reported.
- Each store file is marked itself (an inode mark) in both groups:
  `FAN_MODIFY | FAN_CLOSE_WRITE` in the writer group, `FAN_ATTRIB` in the
  creation group. A write through another name of the file, and a change of
  its attributes or of its number of names, then reach the record under the
  store path. At most 2,048 files hold such a mark (`MAX_STORE_FILE_MARKS`);
  a file past the bound, a refused mark and a symbolic link are recorded as a
  file without a mark.
- A table entry never stands for a mark. The store-file mark is added again
  on every operation (`FAN_MARK_ADD` is idempotent), and an entry is used
  only while its path still names that inode.
- The directories already given the store mask are remembered, and a
  directory no published store holds any more, or one that was removed, is
  forgotten (`store_writers::store_masks_to_forget`): a store published
  again, or a directory created again, is marked again on the inode it has
  then.
- A store root that does not exist yet is awaited (`await_roots()`): the
  nearest existing directory above it is marked for creations only, then each
  directory created on the way, and the root, once created, is marked with
  what is already in it.
- A directory created in a store, or moved into one, is marked and walked;
  the window before its mark is recorded as a gap of the store. A directory
  removed or moved away marks the records below it.
- A queue overflow in either group (`FAN_Q_OVERFLOW`) is reported as lost
  events. While stores are published each group also records up to when it
  had read every queued event; it then waits with a 500 ms poll instead of
  blocking in the read.

`store_writers::sensor()` reports this sensor as `fanotify`: active when the
table runs, and delivering entry events (creations, removals and moves with
their process) only while the creation group runs and holds at least one FID
mark.

## Credential-open sensor via fanotify

`src/credential_opens.rs`, added in 980e253.

The open-file poll only sees a credential file while it is held open. A
process that reads a key and closes it within microseconds is never caught
holding it. The kernel sees the open, so this module remembers, per process,
which credential files it opened recently, after the descriptor is closed.
The table is cross-platform (macOS records from a dedicated Endpoint Security
client, Windows from the ETW FileIo session); the Linux backend is a fanotify
group of its own, compiled with the `ebpf` feature and started by
`credential_opens::start()` when a capture starts.

Only the cold set is covered: the catalog labels whose files are opened
rarely enough to take a notification per open, read from the published
sensitive-paths catalog (`sensitive-paths-db.json::credential_opens`:
`cold_labels`, the token files in `cold_files`, less the `hot_subpaths`).
Files that are opened continuously stay on the open-file poll.

| Property | Value |
|---|---|
| Init flags | `FAN_CLASS_NOTIF \| FAN_CLOEXEC`, notification class only |
| Mark mask | `FAN_OPEN \| FAN_EVENT_ON_CHILD` |
| Homes | The non-hidden entries of `/home`, plus `/root` and `$HOME`, at most 64 |
| Marking | Each cold location under each home and its subdirectories (breadth-first, 64 directories per root, no symlink following); one that does not exist yet contributes its parent, so it is seen when it appears |
| Mark cap | 512 directories, from at most 1,024 watch prefixes |
| Table | One slot per (pid, path) holding the time of the last open; 32 paths per pid, 4,096 pids; TTL `credential_opens.open_ttl_secs` (900 s in the embedded catalog) |
| Threads | `credential-open-fanotify` (reader), `credential-open-dirwatch` (inotify), `credential-open-remark` (periodic pass) |
| Privilege | As the FIM writer group (`CAP_SYS_ADMIN`) |

A mark lives on an inode, and the kernel drops it when the directory is
deleted. Two mechanisms put it back (2027134):

- **Every pass adds every mark again.** A pass runs every 60 s
  (`REMARK_INTERVAL`). `FAN_MARK_ADD` on a marked inode changes nothing, so
  the pass does not skip a directory whose (device, inode) is unchanged. It
  used to, and a filesystem can hand a freed inode number straight back to
  the next directory created under the same name (reproduced on ext4, kernel
  6.8): a credential directory deleted and created again kept its identity,
  the sensor believed it marked, the kernel held no mark, and the directory
  stayed unwatched for the life of the process. An inode identity is never
  proof that a mark is still there.
- **A directory creation re-marks at once.** An inotify instance watches the
  homes, each prefix's parent and every marked directory for
  `IN_CREATE | IN_MOVED_TO` on directories. A directory appearing in one of
  them triggers a pass 200 ms later (`CREATION_SETTLE`, so the
  subdirectories of a `mkdir -p` exist too). Without inotify the periodic
  pass runs alone.

`mark_action()` names what a pass does with a directory: `New` (never marked:
takes a mark while the budget of 512 lasts), `Renew` (another identity under
the same path: marked whatever the budget) and `Refresh` (the same identity:
marked again all the same).

A pass is planned before it marks. The watch prefixes are resolved with one
listing per directory (67ed301): each path component is matched
case-insensitively against what is on disk, and every pattern of a home reads
the same listing. Each directory is then planned once however many prefixes
reach it (94327f6); most missing prefixes of a home fall back to the home
itself, which used to be walked and marked again for each of them.

The reader resolves the opened path from `/proc/self/fd/<event fd>` and, for a
path of the cold set, the process: the image from `/proc/<pid>/exe`, the uid
from `/proc/<pid>/status` and the parent, all of a process that had started by
the time the batch was read (see "Which process a pid names"); one that has
ended is named, with its parent, by the record of its start. It then calls
`record_open()`, which drops the sensor's own pid and its own image.
`recent_for_pid(pid, process_path)` returns what a process opened within the
TTL, newest first; when the caller knows the image it must match the one that
did the opens, so a reused pid inherits nothing. `recent_with_opener()` adds
the program that made the opens, the one that started it, and where each name
comes from (`LiveProcess` or `ProcessRecord`). Linux has no notion of a
program responsible for another, so the parent is the only one named.
As with the process-event ring, a record that meets a contended table is
dropped and counted (`credential_opens::counters()`) rather than blocking the
sensor thread, and nothing is written to disk.

## FIM watch roots (657ee49)

Not an eBPF change, but the same subsystem and the most expensive failure in
this file's history.

In CI mode the FIM watch list fell back to `std::env::current_dir()` when
`GITHUB_WORKSPACE` was unset. A daemon started by systemd has cwd `/`, so it
watched the whole filesystem recursively. The inotify walk went through
`/proc` and `/sys` and never finished: 28,551 watches after five hours and
still adding, with bookkeeping growing roughly 40 MB per minute, reaching
17-24 GB RSS in 6-8 hours until the kernel's OOM killer ended it.

Two independent guards now exist:

- `ci_workspace_root()` prefers `GITHUB_WORKSPACE`, `CI_PROJECT_DIR` and
  `BUILD_SOURCESDIRECTORY` in that order, accepting each only if
  `is_acceptable_workspace_root()` passes, then the cwd under the same test,
  and otherwise watches no workspace at all.
- `is_acceptable_workspace_root()` requires an existing directory that is not
  a filesystem root, not one of the top-level system trees, and at least two
  normal path components deep.
- `FimWatcher::start()` independently refuses a recursive watch on a root or
  top-level system tree whatever the caller passed, and logs the refusal.

The forbidden-root list is published data, not code (d17783c): it is read
from the sensitive-paths catalog
(`sensitive-paths-db.json::fim_forbidden_watch_roots`, with the embedded
snapshot as fallback), which carries one list per platform family. Windows
reads `windows` (the drive roots: `C:\`, `C:\Windows`, `C:\Program Files`,
`C:\Program Files (x86)`, `C:\Users`); every other platform reads `unix`
(`/bin`, `/proc`, `/sys`, `/usr`, `/var` and the other top-level Unix trees,
plus the macOS `/Applications`, `/Library`, `/System`, `/Users`, `/Volumes`,
`/private`). The filesystem root is refused whatever the list says. `/tmp`
and `/var/tmp` are not in the list and stay watchable.

## RLIMIT_MEMLOCK before load (ab753b8)

`setrlimit(RLIMIT_MEMLOCK, RLIM_INFINITY)` runs immediately before
`Ebpf::load()`. On kernels below 5.11, and in locked-down containers, BPF map
memory is charged against `RLIMIT_MEMLOCK`, whose default makes
`BPF_MAP_CREATE` fail with `EPERM`. The visible symptom was
`failed to create map 'socket_to_process' with code -1` (1.4.1 through 1.8.3).

Failing to raise the limit is not itself fatal; the load below reports the
real outcome.

The same commit demoted the load failure from `error!` to `warn!`. An eBPF
load or kprobe failure is an environment limitation: capture degrades to the
non-eBPF L7 path and the `Disabled: ...` status is surfaced to the operator.
At `error!` it produced one error report per process start on every affected
host.

## Build

### Feature

```toml
[dependencies]
flodbadd = { version = "*", features = ["packetcapture", "ebpf"] }
```

`ebpf = [ "aya", "bytemuck", "nix", "l7_ebpf_program" ]`. `aya` 0.13,
`bytemuck` (map key/value `Pod` impls) and `nix` (with `user`, `resource`,
`fanotify` and `inotify`) are declared under
`cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))`.
aya does not support 32-bit, so those are the two supported architectures.

The feature alone compiles the two BPF loaders and the Linux backend of
`credential_opens` (which a capture starts, so in practice with
`packetcapture`). `fim_fanotify` needs `fim` as well
(`cfg(all(target_os = "linux", feature = "fim", feature = "ebpf"))`); without
`fim` there is no watcher for it to attribute for.

### Toolchain

```bash
# Ubuntu/Debian
sudo apt install clang llvm libbpf-dev linux-headers-$(uname -r)

# Alpine Linux
sudo apk add clang llvm libbpf-dev linux-headers

# Fedora/RHEL
sudo dnf install clang llvm libbpf-devel kernel-devel
```

### Compilation

`build.rs` compiles both objects on Linux when the feature is on, removing any
stale object first so clang always runs and diagnostics stay fresh:

```
clang -target bpf -D__BPF_TRACING__ -D__TARGET_ARCH_<arch> -Wall -O2 -g -c \
      -I<arch include> -I ebpf/l7_ebpf_program/src -o <out>.o <src>.c
```

Architecture mapping is `aarch64` to `arm64` and `x86_64` to `x86`, with the
include path `/usr/include/aarch64-linux-gnu` or
`/usr/include/x86_64-linux-gnu` respectively, falling back to `/usr/include`
when the arch-specific directory does not exist.

On success the build sets `L7_EBPF_OBJECT` / `DNS_EBPF_OBJECT` plus the cfg
flags `L7_EBPF_EMBEDDED` / `DNS_EBPF_EMBEDDED`, and the objects are embedded
with `include_bytes!`.

Two things about this step are deliberate:

- **The object is never stripped.** `llvm-strip -g` removes the `.BTF` and
  `.BTF.ext` sections, which aya needs. The debug info is the BTF.
- **Missing clang is not a build failure.** It emits a cargo warning, no
  object is produced, the cfg flag stays unset, `EBPF_OBJECT` is an empty
  slice, and the runtime status reads
  `Disabled: eBPF object not embedded (clang/llvm not available at build time)`.

At load time the embedded bytes are copied into a `Vec<u8>` first.
`include_bytes!` does not guarantee the 8-byte alignment aya's ELF parser
requires; without the copy, loading broke on aarch64.

`ebpf/l7_ebpf_program/build.rs` is a second, narrower build script for the
subcrate that compiles `l7_ebpf.c` only. The top-level `build.rs` is the one
that produces the objects the crate actually embeds.

## Runtime requirements

| Requirement | Details |
|---|---|
| Architecture | `x86_64`, `aarch64` |
| Kernel | 5.8 (`BPF_MAP_TYPE_RINGBUF`): the L7 object holds the `proc_events` ring buffer and the DNS object `dns_events`, and a kernel without that map type refuses the whole object |
| Kernel (cgroup links) | 5.7 |
| BPF-LSM | `CONFIG_BPF_LSM`, `bpf` present in the `lsm=` boot line, and kernel BTF at `/sys/kernel/btf/vmlinux` |
| fanotify (FIM writer group, credential opens) | `CAP_SYS_ADMIN` |
| fanotify (FIM creation group) | Kernel 5.9 (`FAN_REPORT_DFID_NAME`), a filesystem that gives file handles, `CAP_DAC_READ_SEARCH` for `open_by_handle_at` |
| Privileges | root, or `CAP_BPF` + `CAP_SYS_ADMIN`; while `unprivileged_bpf_disabled` is 1 or 2 the loader preflight accepts root only |
| Kernel BTF (`CONFIG_DEBUG_INFO_BTF`) | Not required; without it processes are told apart by time and images are not checked, see "Kernels without BTF" |
| Kernel config | `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y` |

### Loader preflight

Before touching the object, `Inner::new_with_status()` checks, in order:

1. `/proc/sys/kernel/unprivileged_bpf_disabled` -- a value of 1 or 2 while
   the effective uid is non-zero returns `Disabled: unprivileged_bpf_disabled=N
   and not running as root`.
2. Kernel version from `uname()` -- below 5.3 returns
   `Disabled: kernel M.m < 5.3`. From 5.3 to 5.7 the load is tried and
   refused (``failed to create map `proc_events` ``): measured on 5.4.
3. LinuxKit detection (`linuxkit` in the release string) and container
   detection (`/.dockerenv`, or `/docker/`, `/lxc/`, `/containerd/` in
   `/proc/1/cgroup`). Neither aborts the load; both sharpen the message the
   operator sees.

`perf_event_paranoid` and the debugfs mount are checked and logged at debug
level only.

### Checking availability by hand

```bash
uname -r

cat /proc/sys/kernel/unprivileged_bpf_disabled
# 0 = unprivileged BPF allowed
# 1 = unprivileged BPF disabled (need root)
# 2 = permanently disabled until reboot

ls -la /sys/kernel/btf/vmlinux        # absent: see "Kernels without BTF"
cat /sys/kernel/security/lsm          # is 'bpf' in the list, and last?
mount | grep -E 'cgroup2|tracefs|debugfs'
```

## Platform support

| Platform | eBPF | Notes |
|---|---|---|
| Linux (native) | Yes | All sensors |
| Linux (VM) | Yes | Lima and similar; the validation environment |
| Linux (container) | Limited | Needs privileged mode or explicit capabilities; the program starts need tracefs too, see "Containers and tracefs" |
| Docker Desktop | No | LinuxKit kernel lacks kprobe support |
| macOS | No | Endpoint Security instead, see ENDPOINTSECURITY.md |
| Windows | No | netstat2, with ETW for FIM, see ETW.md |

```yaml
# Docker Compose
services:
  app:
    cap_add:
      - SYS_ADMIN
      - SYS_PTRACE
      - BPF
      - NET_ADMIN
    security_opt:
      - seccomp:unconfined
```

### Containers and tracefs

Attaching a tracepoint reads its id under `/sys/kernel/tracing`. A container
has that directory empty, `--privileged` or not, unless tracefs is mounted:

```bash
docker run --volume /sys/kernel/tracing:/sys/kernel/tracing:ro ...
```

Without it the kprobes work and the three process tracepoints do not: no
program start, fork or exit is seen, the processes already running are not
recorded, the process stream is never marked delivered
(`process_events::sensor_active` is false), and the status says
`program starts not seen`. The sensors give the process ids of the machine,
so in a container with process ids of its own (the default) a session's
process is not found in `/proc`. With tracefs it is named by the record of
its start (name and image, no command line and no parent); without it, it
keeps the name of the thread that connected and has no path.

The fanotify creation group needs `DAC_READ_SEARCH` on top of that list
(Docker's default capabilities lack it too) and a filesystem that gives file
handles. Without them it is inert and everything else works; see "Creation
group".

## Failure behaviour

Failure is layered, and the layers are not equivalent.

**Hard failure (L7 helper disabled).** Any of: preflight rejection, empty
embedded object, `Ebpf::load()` error, `minimal_probe` failing to cast, load
or attach to `tcp_set_state`, or `l7_connections` missing from the object.
`Inner` is `None`, `is_available()` is false, and session resolution falls
back to the polling path: `netstat2` (`/proc/net/tcp` and friends on Linux).
This costs short-lived sessions, as the benchmark below shows, but nothing
breaks.

**Fail-open (stream absent).** Everything added in 2026. The connect probes,
the three tracepoints, `proc_tp_cfg` installation, the task-access kprobe and
its LSM fallback, the four cgroup programs, the ringbuf consumer thread, and
the fanotify sensors: each logs at `debug!` (fanotify at `info!`) and leaves
its stream absent. Consumers see that through the `process_events` counters,
through fanotify simply having no table and FIM reverting to `lsof`, through
the creation group's own counters (`creation_marks_total`,
`creation_mark_failures`, `creation_unresolved_total`), or through
`credential_opens::recent_for_pid` reading nothing.

### Status string

`ebpf_support()` returns the composed status. On success:

```
Enabled: kernel <release> with tcp_set_state kprobe attached[ (container)][; task access via kprobe|; task access via BPF LSM][; cgroup net-intent observe][; program starts not seen (no tracefs on /sys/kernel/tracing)][; process starts and images not read from the kernel (no BTF at /sys/kernel/btf/vmlinux), processes compared by time]
```

On failure it is one of the `Disabled: ...` strings above.

`is_fully_functional()` greps that status for the literal `"kprobe attached"`.
That is what the integration tests gate on (`tests/ebpf_l7_integration_test.rs`,
`tests/l7_short_lived_process_test.rs`), so a containerised CI run where the
kprobe cannot attach skips those tests rather than failing them. A test that
does nothing says so on the terminal (`SKIPPED`, with the status), and where
`FLODBADD_REQUIRE_EBPF` is set a test that finds the sensor off fails instead
(`tests/ebpf_sensor/mod.rs`): set it on a kernel the sensor is expected to run
on. The DNS
loader follows the same convention with its own status string
(`Enabled: kernel <release> with udp_sendmsg[ + sendto][ + IPv6] kprobe attached`).

## Measured numbers

Each figure below comes from a named source. Nothing here is estimated.

| Figure | What it measures | Source |
|---|---|---|
| 26,000 events/s | Feedback loop from the consumer's own `/proc/<pid>/exe` readlinks re-entering `ptrace_may_access`, without the self-tgid filter | 6caca3c bring-up |
| 28,551 watches, 17-24 GB RSS in 6-8 h | Recursive inotify walk from cwd `/` on CI hosts | 657ee49 |
| 10 reads -> 10 events, 0 evictions | Task-access probe fidelity, 10 sibling `/proc/<pid>/mem` reads | Lima VM, kernel 6.8, 6caca3c |
| 4 programs attached, NTP/DNS/HTTPS observed with pid and image | cgroup net-intent bring-up | Lima VM, 70848fb |
| 1 event/s per flow | Net-intent LRU ceiling per `(tgid, family, proto, port, addr)` | `NET_INTENT_WINDOW_NS`, by construction |
| 100% resolution at every hold duration including 0 ms | L7 attribution with eBPF | `tests/l7_benchmark_test.rs`, L7.md |
| 71% overall, 50 ms minimum session | L7 attribution without eBPF on Linux | Same benchmark |

There is no CPU or overhead measurement for the eBPF programs themselves. The
benchmark measures resolution rate and end-to-end latency, not the cost of the
kernel-side programs. Claims like "near-zero overhead" are architectural
reasoning, not data, and should not be quoted as a measurement.

For the full per-platform benchmark tables, see L7.md.

## Troubleshooting

### eBPF not loading

```
Failed to load eBPF program: ... no BTF parsed for object
```

BTF was stripped from the object. Check that nothing runs `llvm-strip -g` on
the `.o`; `build.rs` deliberately does not. The kernel's own BTF is not needed
("Kernels without BTF").

```
Failed to load eBPF program: map error: failed to create map `socket_to_process` with code -1
```

`RLIMIT_MEMLOCK`. This is what ab753b8 fixed; if it reappears, check whether
the process is prevented from raising its own limit (the loader logs
`could not raise RLIMIT_MEMLOCK` at warn when `setrlimit` itself fails).

### Kprobe attachment failed

```
Disabled: kprobe attachment failed - ... (kernel 6.8.0-88-generic)
```

Causes: running in a container without privileges, kernel built without the
target function, or SELinux/AppArmor blocking BPF. In order:

1. Run as root, or grant `CAP_BPF` + `CAP_SYS_ADMIN`.
2. `sudo sysctl -w kernel.perf_event_paranoid=-1`.
3. Mount debugfs: `sudo mount -t debugfs none /sys/kernel/debug`.
4. For containers, `--privileged` or the capability set above.
5. SELinux: `ausearch -m avc -ts recent`.

`make ebpf_setup` performs steps 2 and 3 plus the bpffs mount, and sets
`kernel.unprivileged_bpf_disabled=0` and `net.core.bpf_jit_enable=1`.

### Process info shows "swapper/0"

The connection was seen in kernel context rather than user context. The
`tcp_v4_connect` / `tcp_v6_connect` probes exist precisely to avoid this for
client connections; if it still happens, check whether those two probes
attached (they are non-critical and their failure only logs at debug).
Server-side connections arriving through the accept path have no user-context
`connect()` to hook, so they remain exposed to it.

### No fork or exit events, exec works

The `proc_tp_cfg` install failed, or tracefs is unreadable. Look for
`proc_tp_cfg: tracefs format unreadable` or `proc_tp_cfg set failed` at debug
level. Confirm `/sys/kernel/tracing/events/sched/sched_process_fork/format`
is readable as the running user.

### No task-access events

Check the status string suffix. Neither `; task access via kprobe` nor
`; task access via BPF LSM` means both the kprobe and the LSM fallback failed.
The LSM path additionally needs `/sys/kernel/btf/vmlinux` and `bpf` in the
`lsm=` boot line. Remember that only ATTACH-mode accesses are reported by
design; `ps` and `lsof` will never show up here.

### No net-intent events

No cgroup v2 mounted at `/sys/fs/cgroup`, kernel below 5.7, or the attach was
refused. All four programs are optional and log at debug.

### FIM writers are null

`FIM fanotify writer attribution unavailable: ...` at info level means no
`CAP_SYS_ADMIN` or no fanotify; attribution falls back to `lsof` with the
race it always had. `directory walk budget (3584 of 4096 marks) reached` at
warn level means the root it names and deeper directories under the watch
roots are `lsof`-attributed only; the other 512 marks stay reserved for
directories created later.

### Writers missing or inferred in new directories

`FIM fanotify directory-creation group unavailable: ...` (kernel before 5.9)
or `a directory-creation record could not be resolved (open_by_handle_at: ...)`
(no `CAP_DAC_READ_SEARCH`, typically a container), both at info level, mean
the creation group is off or inert. New directories are then marked from the
notify watcher only, and the first files of a directory created after start
can reach FIM without a writer. `creation_marks_total()` at 0 with
`creation_mark_failures()` counting is the third case: a filesystem that
refuses FID marks.

An event with `writer_inferred` set is not a fault of this sensor. Here it
means the file landed before its directory's mark and the directory's creator
was named instead; the `lsof` tier sets the same flag for the holder of a
directory.

### Closed credential reads are not remembered

`credential-open fanotify unavailable: ...` at info level means fanotify
could not be initialised; nothing is recorded and `recent_for_pid` reads
empty. `no inotify for directory creations` means a credential directory
created later is picked up by the 60 s pass only. The sensor starts with the
capture: a process that never starts one never starts it.

### Map lookups return None

1. Timing: the session key must match exactly. eBPF captures at
   `TCP_ESTABLISHED`.
2. IP byte order: `skc_rcv_saddr` / `skc_daddr` are network order, `skc_num`
   is host order and `skc_dport` is network order (the program converts it).
3. Protocol: `l7_connections` is populated for TCP only. UDP attribution for
   DNS goes through the separate DNS object.

## Testing

```bash
# Full Linux suite with eBPF and FIM (sets up debugfs, bpffs, sysctls first),
# then the ignored fanotify end-to-end tests, all as root
make linux_test

# Same without the feature, for comparison
make linux_test_no_ebpf

# L7 resolution benchmark
make linux_benchmark
make linux_benchmark_no_ebpf

# eBPF integration tests only
cargo test --features packetcapture,ebpf --test ebpf_l7_integration_test -- --nocapture
cargo test --features packetcapture,ebpf --test dns_ebpf_integration_test -- --nocapture
cargo test --features packetcapture,ebpf --test ipv6_ebpf_test -- --nocapture

# fanotify end-to-end, needs root, ignored by default; serial, because the
# table is one per process (this is the second command of make linux_test)
sudo -E cargo test --features packetcapture,asyncpacketcapture,ebpf,fim --lib -- --ignored fanotify --nocapture --test-threads=1

# credential-open re-mark, needs root, ignored by default, not run by make
sudo -E cargo test --features ebpf credential_directory -- --ignored
```

The Makefile recipes and `tests/ebpf_test.sh` do not rely on `sudo -E` alone
for the root cargo (77554c5, 20cf1bf): they pass `HOME`, `RUSTUP_HOME`,
`CARGO_HOME` and the caller's active `RUSTUP_TOOLCHAIN` through `env`
(`ROOT_CARGO_ENV` in the Makefile). On an image without a default toolchain,
rustup under root otherwise has no version of cargo to run.

The root tests run where their sensor can and skip, with a message, where it
cannot (3f1242b, 289948e, 0d53f37).
`a_file_written_into_a_directory_just_created_is_attributed_to_its_creator`
returns early when the creation group is unavailable, when every FID mark was
refused, when the creation records could not be resolved, or when `python3`
is not installed (its writer is a `python3` process).
`fanotify_feeds_the_store_writer_record` returns early without a running
creation group or without a FID mark; where the group runs but cannot resolve
its records, the writer half is still asserted and the creation half skipped.
A container with Docker's default capabilities takes the unresolved-record
skip.

### Diagnostics

```bash
cargo build --release --features packetcapture,ebpf --examples
./target/release/examples/check_ebpf          # L7 object status
./target/release/examples/check_dns_ebpf      # DNS object status
./target/release/examples/process_events_monitor   # live ring, per-second counters
BINARY_PATH=./target/release/examples/check_ebpf ./tests/ebpf_test.sh
```

### Lima VM (from macOS)

eBPF needs a Linux kernel, so development on macOS runs against a Lima VM.

```bash
make lima_create        # once; uses Lima.linux-test.yml
make lima_start
make lima_test          # build + diagnostics + full suite in the VM
make lima_test_ebpf     # eBPF tests only
make lima_test_dns_ebpf # DNS eBPF tests only
make lima_shell
make lima_status
```

`LIMA_VM_NAME` defaults to `ebpf-test`; to use a VM of another name, pass it
(`make lima_test LIMA_VM_NAME=<name>`). Alternative guest images:
`Lima.ubuntu2004-test.yml`, `Lima.ubuntu2204-test.yml`,
`Lima.alpine-test.yml`, `Lima.alpine315-test.yml`.

## Code structure

```
flodbadd/
├── ebpf/
│   └── l7_ebpf_program/
│       ├── src/
│       │   ├── l7_ebpf.c       # L7 + process events + task access + net intent
│       │   ├── dns_ebpf.c      # DNS source-port to process map
│       │   ├── vmlinux.h       # Trimmed kernel header (opaque sock, opaque task_struct)
│       │   └── lib.rs
│       ├── build.rs            # Subcrate build (l7_ebpf.c only)
│       └── Cargo.toml
├── src/
│   ├── l7.rs                   # L7 resolution interface and fallback ordering
│   ├── l7_ebpf.rs              # aya loader, attach sequence, ringbuf consumer
│   ├── dns_ebpf.rs             # aya loader for the DNS object
│   ├── process_events.rs       # Cross-platform process-event ring (I5 argv digest)
│   ├── fim_fanotify.rs         # Linux FIM writer and creator attribution, store-writer feed
│   ├── credential_opens.rs     # Credential-open table; Linux fanotify backend
│   ├── store_writers.rs        # Per-file process record for the published stores
│   ├── fim.rs                  # Watch roots, tiered attribution
│   └── capture.rs
├── examples/
│   ├── check_ebpf.rs
│   ├── check_dns_ebpf.rs
│   └── process_events_monitor.rs
└── build.rs                    # Compiles and embeds both objects
```

## Security considerations

### Privileges

- Root or `CAP_SYS_ADMIN` to load programs.
- `CAP_BPF` (5.8+) for the BPF syscall subset.
- `CAP_PERFMON` may be required for perf_event-based kprobes.
- `CAP_SYS_ADMIN` for fanotify.
- `CAP_DAC_READ_SEARCH` for the fanotify creation group (`open_by_handle_at`).

### Observe only

Every program in both objects is notify-only. The BPF-LSM hook returns 0
(allow) unconditionally and the four cgroup programs return 1 (allow). None of
them can deny anything today. The attach points were chosen so that a future
enforce mode has somewhere to live (`ptrace_access_check` returning `-EPERM`,
`cgroup/connect*` returning 0), but that is not what ships.

The fanotify groups are notification class (`FAN_CLASS_NOTIF`) with no
permission events: they never hold up an open, a write or a creation.

### Data leaving the kernel

The task-access hook exports only the requester tgid, the target tgid, the
PTRACE_MODE bits and the target's 16-byte comm. Image paths are resolved in
userspace from `/proc`. Raw argv never enters the process-event ring, only a
SHA-256 digest and the argument count.

The fanotify sensors keep what happened to a file, never what is in it:
paths, pids, process images, times, and for store files a size and a
(device, inode). All of it is in memory only.

### Kernel lockdown

On systems with Kernel Lockdown (Secure Boot), BPF may be restricted:

```bash
cat /sys/kernel/security/lockdown
# none / integrity / confidentiality
```

### Auditing

```bash
ausearch -m BPF
```

## Related documentation

- L7.md -- cross-platform L7 attribution, the benchmark tables quoted above
- ENDPOINTSECURITY.md -- the macOS counterpart (ES process and file events)
- ETW.md -- the Windows counterpart (kernel trace, FIM FileIo attribution)
- [Linux eBPF documentation](https://ebpf.io/what-is-ebpf/)
- [Aya, the Rust eBPF library](https://aya-rs.dev/)
- [BPF CO-RE reference](https://nakryiko.com/posts/bpf-core-reference-guide/)
