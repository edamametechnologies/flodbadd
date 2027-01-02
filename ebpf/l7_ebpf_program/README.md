# eBPF L7 Network Session Resolution

This directory contains the eBPF programs for Layer 7 network session resolution, which track network connections and associate them with the local processes that created them. The same object also carries the process-event, task-access and egress-intent hooks, and a second object attributes DNS queries.

This file is the short version. The full description (hook inventory, maps, loader, failure behaviour, and the fanotify sensors that ride the same `ebpf` feature) is in [EBPF.md](../../EBPF.md).

## Overview

The eBPF programs hook into kernel events to capture:
- TCP session keys (src/dst IP and port, protocol, address family) with the process that owns the connection (PID, UID, comm)
- Process lifecycle events (fork, exec, exit)
- Cross-process task-access attempts
- Egress intent at `connect(2)` and at unconnected UDP sends
- The process behind a DNS query, keyed by the query's UDP source port (second object)

Every program observes only. None of them blocks or denies anything.

The two C programs and this manifest are licensed under `MIT OR GPL-2.0-only`, which is what the objects' `license` section tells the kernel ("Dual MIT/GPL"): a program that calls a GPL-only helper loads only under a GPL-compatible licence.

## Files

- `src/l7_ebpf.c` - L7 session tracking, process events, task access, egress intent
- `src/dns_ebpf.c` - DNS source-port to process map
- `src/vmlinux.h` - Trimmed kernel header shared by both programs
- `src/lib.rs` - Rust library stub (build-time only)
- `build.rs` - Build script of this subcrate (compiles `l7_ebpf.c` only)
- `Cargo.toml` - Rust build configuration
- `Makefile` - Older standalone compile of `l7_ebpf.c` (see below)

## Building

### Prerequisites

On Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r)
```

### Via Cargo (Recommended)

The eBPF programs are automatically built when you build the main flodbadd crate with the `ebpf` feature on Linux (`x86_64` or `aarch64`):

```bash
cd flodbadd
cargo build --features ebpf
```

The top-level `build.rs` compiles `l7_ebpf.c` and `dns_ebpf.c` with clang and embeds both objects in the library. The objects are not stripped: the loader needs their BTF sections. If clang is missing, the build still succeeds with a cargo warning and eBPF is disabled at runtime.

### Via Makefile

The Makefile in this directory is not what produces the embedded objects, and it has not followed the sources:

```bash
cd flodbadd/ebpf/l7_ebpf_program
make
```

- It compiles `l7_ebpf.c` only, to `../../../target/ebpf/l7_ebpf.o`.
- It does not pass `-D__TARGET_ARCH_<arch>`, which both build scripts always pass. `src/vmlinux.h` stops with `#error` unless that define, or the compiler's own architecture macro, is set.
- It strips the object with `llvm-strip -g`, which removes the BTF sections the loader needs.

Use the Cargo build.

## Usage

The eBPF programs are loaded at first use by the main flodbadd crate (`src/l7_ebpf.rs`, `src/dns_ebpf.rs`) when:

1. Running on Linux
2. The `ebpf` feature is enabled
3. The program has sufficient privileges (see below)
4. The kernel supports the required eBPF features

When any of these fails, session resolution falls back to the non-eBPF path and the reason is reported by `flodbadd::l7_ebpf::ebpf_support()`.

## System Requirements

### Kernel Version
- Linux 5.8+, for the ring buffer maps: an older kernel refuses the whole object
  (below 5.3 the loader does not try)
- 5.7+ for the cgroup egress-intent programs
- Kernel BTF (`/sys/kernel/btf/vmlinux`) and `bpf` in the `lsm=` boot line for the BPF-LSM task-access fallback only

### Privileges
- Root access OR
- CAP_BPF + CAP_PERFMON capabilities, only where `unprivileged_bpf_disabled` is 0: while it is 1 or 2 the loader refuses a non-root process, whatever its capabilities

### System Configuration

1. **Unprivileged eBPF restriction** (only matters when not running as root):
   ```bash
   echo 0 | sudo tee /proc/sys/kernel/unprivileged_bpf_disabled
   ```

2. **Set perf_event_paranoid** (for kprobe attachment):
   ```bash
   echo -1 | sudo tee /proc/sys/kernel/perf_event_paranoid
   ```

3. **Mount debugfs** (for kprobe support):
   ```bash
   sudo mount -t debugfs none /sys/kernel/debug
   ```

`make ebpf_setup` in the repository root does all three.

## Docker Support

When running in Docker, use these additional flags:

```bash
docker run --privileged \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /sys/fs/bpf:/sys/fs/bpf \
  your-image
```

**Note**: Docker Desktop on macOS has limited eBPF support. For full functionality, use a native Linux environment.

## How It Works

1. **Hook Points**: The L7 object attaches to:
   - `tcp_v4_connect` / `tcp_v6_connect` (kprobes) - Record the connecting process, in its own context, keyed by the socket
   - `tcp_set_state` (kprobe) - On `TCP_ESTABLISHED`, joins the connection to that process; on `TCP_CLOSE`, retires it. This is the only probe the L7 helper cannot run without
   - `sched_process_fork` / `sched_process_exec` / `sched_process_exit` (tracepoints) - Process lifecycle events
   - `ptrace_may_access` (kprobe), with the BPF-LSM hook `ptrace_access_check` as fallback - Cross-process task access
   - `cgroup/connect4`, `connect6`, `sendmsg4`, `sendmsg6` on the cgroup v2 root - Egress intent

   The DNS object attaches kprobes to `udp_sendmsg`, `udpv6_sendmsg`, `__sys_sendto`, `ip4_datagram_connect` and `ip6_datagram_connect`.

2. **Data Collection**: For each established TCP connection, it captures:
   - Session key (IP addresses, ports, protocol, address family)
   - Process information (PID, UID, the 16-byte comm, a username formatted from the UID)

   The start time field is left at 0, and the path slot carries the comm (the connecting thread's name) as a placeholder: userspace replaces name and path with the image from `/proc/<pid>/exe` while the process is still there.

3. **Storage**: Data is stored in eBPF maps:
   - `l7_connections` - Established connections, session to process
   - `l7_closed_connections` - Connections retired at `TCP_CLOSE` (LRU), so a lookup after the close still resolves
   - `socket_to_process` - Connect-time process, from connect to close
   - `proc_events` - Ring buffer of process, task-access and egress-intent events
   - `proc_parent` - Child to parent pid
   - `proc_tp_cfg`, `task_access_cfg` - Configuration written by the loader
   - `net_intent_seen` - Rate limit for egress-intent events (LRU)
   - `dns_sockets` (DNS object) - UDP source port to process
   - `dns_events` (DNS object) - Ring buffer reserved for debugging, no consumer

4. **Userspace Access**: The Rust code looks a session up in `l7_connections`, then in `l7_closed_connections`, and a consumer thread drains `proc_events` into the process-event ring (`src/process_events.rs`).

## Debugging

### Check if eBPF is loaded:
```bash
sudo bpftool prog list
sudo bpftool map list
```

### View program logs:
```bash
sudo dmesg | grep -i bpf
```

### Check system compatibility:
```bash
# Check kernel version
uname -r

# Check the tracepoints the process-event programs use
ls /sys/kernel/tracing/events/sched/

# Check loaded programs
sudo bpftool prog show
```

### Ask the loader (from the repository root):
```bash
cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples
sudo ./target/release/examples/check_ebpf
sudo ./target/release/examples/check_dns_ebpf
```

## Troubleshooting

### Permission Denied
- Run with root privileges
- Check `unprivileged_bpf_disabled` setting
- Ensure proper capabilities are set

### Program Load Failed
- Check kernel version (need 5.8+)
- Check that clang was available at build time (the status reads `eBPF object not embedded` otherwise)
- Check for conflicting security policies

### Map Creation Errors
- `failed to create map` with code -1: map memory is charged against `RLIMIT_MEMLOCK` on kernels before 5.11 and in locked-down containers. The loader raises the limit before loading; check whether the process is prevented from doing so

### Kprobe Attachment Errors
- Verify debugfs is mounted
- Check `perf_event_paranoid` setting
- In a container, use `--privileged` or grant the capabilities

## Performance

The eBPF programs are designed to be lightweight:
- No program runs per packet: the probes fire at connect, at TCP state changes, at process fork/exec/exit, and at the task-access and cgroup hooks
- `l7_connections` holds TCP connections only, from established to close
- Closed connections move to an LRU map that evicts its oldest entries
- Egress-intent events are rate-limited in the kernel to one per process and destination per second

There is no measurement of the programs' own overhead.

## Limitations

- Process path extraction is simplified in eBPF context: the path slot carries the thread's comm, and userspace resolves the image from `/proc` only while the process is alive
- Username lookup uses UID formatting (not full /etc/passwd lookup)
- IPv4 and IPv6 socket fields are read at fixed `sock_common` offsets, which must be rechecked if the kernel layout changes
- A server-side connection has no `connect()` in user context, so its process is taken from the context `tcp_set_state` runs in, which can be a kernel thread
- Some complex network configurations may not be fully supported

## Development

To modify the eBPF program:

1. Edit `src/l7_ebpf.c` or `src/dns_ebpf.c`
2. Test compilation: build the main crate with `--features ebpf` on Linux (clang's diagnostics appear as cargo warnings)
3. Test loading: Build and run with `--features ebpf`
4. Check logs for any issues

The socket fields are read at fixed offsets and do not use CO-RE (Compile Once, Run Everywhere). CO-RE is used for `task_struct` (the task-access programs) and for the cgroup socket-address context, whose fields are resolved against the running kernel's BTF.
