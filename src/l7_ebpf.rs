// This module provides an optional eBPF-based helper for Layer-7 process
// resolution on Linux. When running on Linux and the Aya crate can load an
// appropriate eBPF object, this can provide near-real-time and highly
// accurate mapping of network 4-tuples to local processes.
//
// On non-Linux platforms (or if eBPF is not available / fails to initialise)
// all public functions gracefully fall back to no-op stubs so that the rest
// of the codebase does not need to care whether eBPF is available.
//
// NOTE: The eBPF program is embedded directly in the binary at compile time
// using include_bytes!(). This avoids runtime file lookup issues and makes
// the binary fully self-contained.

use crate::sessions::{Session, SessionL7};
use tracing::info;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux {
    use super::*;
    use aya::Pod as AyaPod;
    use aya::{
        maps::{HashMap as AyaHashMap, MapData},
        Ebpf, EbpfLoader,
    };
    use bytemuck::{Pod, Zeroable};
    use once_cell::sync::OnceCell;
    use std::process::Command;
    use std::sync::Arc;
    use tracing::{debug, error, info, warn};

    // Embed the eBPF object file directly into the binary at compile time.
    // The L7_EBPF_OBJECT environment variable is set by build.rs during compilation.
    // If not set (e.g., clang not available), we provide an empty slice and handle gracefully.
    #[cfg(L7_EBPF_EMBEDDED)]
    static EBPF_OBJECT: &[u8] = include_bytes!(env!("L7_EBPF_OBJECT"));

    #[cfg(not(L7_EBPF_EMBEDDED))]
    static EBPF_OBJECT: &[u8] = &[];

    // Compile-time marker for debugging - this gets embedded in the binary
    #[allow(dead_code)]
    #[cfg(L7_EBPF_EMBEDDED)]
    const EBPF_BUILD_STATUS: &str = "EMBEDDED";

    #[allow(dead_code)]
    #[cfg(not(L7_EBPF_EMBEDDED))]
    const EBPF_BUILD_STATUS: &str = "NOT_EMBEDDED";

    // Match the eBPF program structures
    #[repr(C)]
    #[derive(Clone, Copy, Zeroable, Pod)]
    struct SessionKey {
        src_ip: [u32; 4], // IPv4/IPv6 address (IPv4 uses first element)
        dst_ip: [u32; 4], // IPv4/IPv6 address (IPv4 uses first element)
        src_port: u16,
        dst_port: u16,
        protocol: u8, // TCP=6, UDP=17
        family: u8,   // AF_INET=2, AF_INET6=10
        padding: u16, // Ensure alignment
    }

    unsafe impl AyaPod for SessionKey {}

    #[repr(C)]
    #[derive(Clone, Copy, Zeroable, Pod)]
    struct ProcessInfo {
        pid: u32,
        uid: u32,
        start_time: u64,
        process_name: [u8; 16],
        process_path: [u8; 128],
        username: [u8; 32],
        process_start_ns: u64,
        parent_start_ns: u64,
        parent_pid: u32,
        pad: u32,
    }

    unsafe impl AyaPod for ProcessInfo {}

    // Convert Session into SessionKey
    // Note: eBPF reads IPs from sock_common using bpf_probe_read_kernel which gives
    // the raw bytes as a u32 in host byte order. We match that format.
    fn session_to_key(s: &Session) -> SessionKey {
        let mut key = SessionKey {
            src_ip: [0; 4],
            dst_ip: [0; 4],
            src_port: s.src_port,
            dst_port: s.dst_port,
            protocol: match s.protocol {
                crate::sessions::Protocol::TCP => 6,
                crate::sessions::Protocol::UDP => 17,
            },
            family: match s.src_ip {
                std::net::IpAddr::V4(_) => 2,  // AF_INET
                std::net::IpAddr::V6(_) => 10, // AF_INET6
            },
            padding: 0,
        };

        // Set IP addresses - use native byte order to match eBPF's bpf_probe_read_kernel
        match s.src_ip {
            std::net::IpAddr::V4(ipv4) => {
                // Read IP bytes as little-endian u32 (how eBPF reads from kernel)
                let octets = ipv4.octets();
                key.src_ip[0] = u32::from_le_bytes(octets);
            }
            std::net::IpAddr::V6(ipv6) => {
                let octets = ipv6.octets();
                key.src_ip[0] = u32::from_le_bytes([octets[0], octets[1], octets[2], octets[3]]);
                key.src_ip[1] = u32::from_le_bytes([octets[4], octets[5], octets[6], octets[7]]);
                key.src_ip[2] = u32::from_le_bytes([octets[8], octets[9], octets[10], octets[11]]);
                key.src_ip[3] =
                    u32::from_le_bytes([octets[12], octets[13], octets[14], octets[15]]);
            }
        }

        match s.dst_ip {
            std::net::IpAddr::V4(ipv4) => {
                // Read IP bytes as little-endian u32 (how eBPF reads from kernel)
                let octets = ipv4.octets();
                key.dst_ip[0] = u32::from_le_bytes(octets);
            }
            std::net::IpAddr::V6(ipv6) => {
                let octets = ipv6.octets();
                key.dst_ip[0] = u32::from_le_bytes([octets[0], octets[1], octets[2], octets[3]]);
                key.dst_ip[1] = u32::from_le_bytes([octets[4], octets[5], octets[6], octets[7]]);
                key.dst_ip[2] = u32::from_le_bytes([octets[8], octets[9], octets[10], octets[11]]);
                key.dst_ip[3] =
                    u32::from_le_bytes([octets[12], octets[13], octets[14], octets[15]]);
            }
        }

        key
    }

    /// Live layout of the `sched_process_fork` / `sched_process_exit`
    /// records, parsed from tracefs at load time. The kernel is not
    /// layout-stable here (6.17 turned the fork comm fields into
    /// `__data_loc`, shrinking the record from 48 to 24 bytes), and a
    /// program that loads a field past the real record size is rejected at
    /// ATTACH time (`perf_event_set_bpf_prog`: max_ctx_offset > record size
    /// -> EACCES), so the offsets are handed to the programs through the
    /// `proc_tp_cfg` map instead of being compiled in. Mirrors
    /// `struct proc_tp_cfg` in `l7_ebpf.c`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct ProcTpCfg {
        valid: u32,
        fork_parent_pid_off: u32,
        fork_child_pid_off: u32,
        fork_child_comm_off: u32,
        fork_child_comm_data_loc: u32,
        exit_pid_off: u32,
        exit_comm_off: u32,
        exit_comm_data_loc: u32,
    }
    unsafe impl AyaPod for ProcTpCfg {}

    /// `struct task_access_cfg` in `l7_ebpf.c`: the sensor's own tgid (its
    /// `/proc/<pid>/exe` lookups would otherwise re-trigger the probe), the
    /// PTRACE_MODE bits that count (ATTACH only by default) and the thread
    /// that resolves task-access images (`view_tid`, registered by that
    /// thread itself, [`ImageResolver::register`]), or without the kernel's
    /// types the thread that looks the running processes up and the one it
    /// looks up now (`view_pid`, [`RunningProcessLookup`]).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct TaskAccessCfg {
        self_tgid: u32,
        mode_mask: u32,
        view_tid: u32,
        view_pid: u32,
    }
    unsafe impl AyaPod for TaskAccessCfg {}

    /// `struct image_view` in `l7_ebpf.c`: the image a process ran when the
    /// resolving thread last looked it up through procfs, and when
    /// (`CLOCK_MONOTONIC` nanoseconds).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct ImageView {
        image_ino: u64,
        seen_ns: u64,
        image_dev: u32,
        image_gen: u32,
        image_valid: u32,
        image_pad: u32,
    }
    unsafe impl AyaPod for ImageView {}

    impl ImageView {
        /// The image the lookup saw, when it was taken at or after `since_ns`
        /// (a lookup this thread made since then) and its image was read.
        fn identity_since(&self, since_ns: u64) -> Option<crate::process_events::ImageIdentity> {
            (self.image_valid != 0 && self.seen_ns >= since_ns).then_some(
                crate::process_events::ImageIdentity {
                    inode: self.image_ino,
                    device: self.image_dev,
                    generation: self.image_gen,
                },
            )
        }
    }

    /// Size of `struct proc_event` up to the image identity, and with what
    /// follows it ([`EventProcesses`]).
    const PROC_EVENT_TEXT_END: usize = 16 + 256;
    const PROC_EVENT_LEN: usize = PROC_EVENT_TEXT_END + 48;

    /// What a process event carries of its processes besides their pids, in
    /// `struct proc_event` after the image identity (`requester_uid`,
    /// `start_ns`, `ppid_start_ns`, `requester_ppid`). 0: not read. What
    /// the two times say depends on [`KernelTypes`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct EventProcesses {
        requester_uid: u32,
        start_ns: u64,
        ppid_start_ns: u64,
        requester_ppid: u32,
    }

    impl EventProcesses {
        /// `None` for a record without them.
        fn of(bytes: &[u8]) -> Option<Self> {
            let tail = bytes.get(PROC_EVENT_TEXT_END + 20..PROC_EVENT_LEN)?;
            Some(Self {
                requester_uid: u32::from_ne_bytes(tail[0..4].try_into().ok()?),
                start_ns: u64::from_ne_bytes(tail[4..12].try_into().ok()?),
                ppid_start_ns: u64::from_ne_bytes(tail[12..20].try_into().ok()?),
                requester_ppid: u32::from_ne_bytes(tail[20..24].try_into().ok()?),
            })
        }
    }

    /// The image identity a process event carries (`image_ino`, `image_dev`,
    /// `image_gen`, `image_valid` after the text slot); `None` when the
    /// program did not read it.
    fn event_image_identity(bytes: &[u8]) -> Option<crate::process_events::ImageIdentity> {
        let tail = bytes.get(PROC_EVENT_TEXT_END..PROC_EVENT_LEN)?;
        let inode = u64::from_ne_bytes(tail[0..8].try_into().ok()?);
        let device = u32::from_ne_bytes(tail[8..12].try_into().ok()?);
        let generation = u32::from_ne_bytes(tail[12..16].try_into().ok()?);
        let valid = u32::from_ne_bytes(tail[16..20].try_into().ok()?);
        (valid != 0).then_some(crate::process_events::ImageIdentity {
            inode,
            device,
            generation,
        })
    }

    /// `CLOCK_MONOTONIC` now, in nanoseconds: the clock of the program's
    /// `bpf_ktime_get_ns`.
    fn monotonic_now_ns() -> Option<u64> {
        let mut now = nix::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid out pointer for the call's duration.
        if unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut now) } != 0 {
            return None;
        }
        (now.tv_sec as u64)
            .checked_mul(1_000_000_000)?
            .checked_add(now.tv_nsec as u64)
    }

    /// The consumer thread's handle on the image check of task accesses: the
    /// configuration map (to register the thread whose lookups the program
    /// records) and the program's `image_view` map.
    struct ImageResolver {
        cfg: aya::maps::Array<MapData, TaskAccessCfg>,
        view: AyaHashMap<MapData, u32, ImageView>,
        registered: bool,
    }

    impl ImageResolver {
        /// Register the calling thread as the one whose procfs lookups the
        /// program records. Until it succeeds, no task access is checked.
        fn register(&mut self) {
            let mut cfg = match self.cfg.get(&0, 0) {
                Ok(cfg) => cfg,
                Err(e) => {
                    warn!(
                        "task_access_cfg unreadable: {} (task-access images unchecked)",
                        e
                    );
                    return;
                }
            };
            cfg.view_tid = current_tid();
            match self.cfg.set(0, &cfg, 0) {
                Ok(()) => self.registered = true,
                Err(e) => warn!(
                    "task_access_cfg not updated: {} (task-access images unchecked)",
                    e
                ),
            }
        }

        /// The image `pid` ran at a lookup this thread made at or after
        /// `since_ns`: `None` when no such lookup was recorded or its image
        /// was not read.
        fn image_since(
            &self,
            pid: u32,
            since_ns: u64,
        ) -> Option<crate::process_events::ImageIdentity> {
            self.view.get(&pid, 0).ok()?.identity_since(since_ns)
        }

        /// The requester's image path, read twice, and whether it names the
        /// image that made the access (`process_events::image_reads_name_access_image`).
        fn requester_image(
            &self,
            pid: u32,
            at_access: Option<crate::process_events::ImageIdentity>,
        ) -> (Option<String>, bool) {
            let mut reads: [(Option<String>, Option<crate::process_events::ImageIdentity>); 2] =
                [(None, None), (None, None)];
            for read in reads.iter_mut() {
                let Some(since_ns) = monotonic_now_ns() else {
                    return (proc_exe(pid), false);
                };
                read.0 = proc_exe(pid);
                read.1 = self.image_since(pid, since_ns);
            }
            let verified = crate::process_events::image_reads_name_access_image(
                at_access,
                [
                    (reads[0].0.as_deref(), reads[0].1),
                    (reads[1].0.as_deref(), reads[1].1),
                ],
            );
            let [(first, _), (second, _)] = reads;
            (first.or(second), verified)
        }
    }

    /// Without the kernel's types the program knows the target of a task
    /// access by the address of its main thread only, and records which
    /// process that is when it sees it exec or fork. Of the processes that
    /// run before, this tells it: the thread of the rundown says which
    /// process it looks up, and the program sees the task the lookup is of.
    struct RunningProcessLookup {
        cfg: aya::maps::Array<MapData, TaskAccessCfg>,
    }

    impl RunningProcessLookup {
        /// The calling thread looks `pid` up in `/proc` next; 0: no more.
        fn next(&mut self, pid: u32) {
            let Ok(mut cfg) = self.cfg.get(&0, 0) else {
                return;
            };
            cfg.view_tid = if pid == 0 { 0 } else { current_tid() };
            cfg.view_pid = pid;
            if let Err(e) = self.cfg.set(0, &cfg, 0) {
                debug!("task_access_cfg not updated: {} (non-critical)", e);
            }
        }
    }

    fn current_tid() -> u32 {
        // SAFETY: gettid takes no argument and cannot fail.
        unsafe { nix::libc::syscall(nix::libc::SYS_gettid) as u32 }
    }

    /// What the status line says of a sensor that runs without the kernel's
    /// types.
    const NO_KERNEL_TYPES: &str = "; process starts and images not read from the kernel (no BTF \
         at /sys/kernel/btf/vmlinux), processes compared by time";

    /// Whether the program reads the kernel's structures: the sensor's state
    /// that says what the times of its records are.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum KernelTypes {
        /// The object was relocated against the kernel's BTF: a record gives
        /// the start of each process it names.
        Known,
        /// This kernel shows no BTF: the program reads none of its
        /// structures, and a record gives a moment at which each process it
        /// names held its pid (`kernel_types` in `l7_ebpf.c`).
        Unknown,
    }

    impl KernelTypes {
        /// The process a record names by its pid and the time beside it.
        fn process(self, pid: u32, time_ns: u64) -> Option<ProcessRef> {
            match self {
                Self::Known => ProcessRef::at_event(pid, time_ns),
                Self::Unknown => holder_at(pid, time_ns),
            }
        }
    }

    /// The process that held `pid` at a moment the program recorded
    /// (nanoseconds on the boot clock), when it still does: it started by
    /// then. In other namespaces than the kernel's first, `/proc` shows other
    /// pids or other times.
    fn holder_at(pid: u32, moment_ns: u64) -> Option<ProcessRef> {
        crate::linux_process::in_initial_namespaces()
            .then(|| ProcessRef::holding_at(pid, BootTicks::from_ns(moment_ns)?))
            .flatten()
    }

    /// The object without its CO-RE relocations, for a kernel that shows no
    /// BTF to apply them against: the loader refuses an object that has any.
    /// Their table is emptied where the header of `.BTF.ext` gives its
    /// length, and nothing else changes. The instructions keep the offsets
    /// they were compiled with, which are no kernel's: the program reads
    /// nothing through them then ([`KernelTypes::Unknown`]).
    fn without_relocations(object: &[u8]) -> Result<Vec<u8>, &'static str> {
        /// Where the header holds the length of the relocation table, and
        /// the length of a header that has one.
        const CORE_RELO_LEN: usize = 28;
        const HEADER_WITH_CORE_RELO: u32 = 32;
        const BTF_MAGIC: u16 = 0xeb9f;

        let section = elf_section(object, b".BTF.ext")?;
        let header = object
            .get(section.clone())
            .filter(|header| le_u16(header, 0) == Some(BTF_MAGIC))
            .ok_or("its .BTF.ext is not one")?;
        let mut copy = object.to_vec();
        if le_u32(header, 4).ok_or("its .BTF.ext is cut short")? >= HEADER_WITH_CORE_RELO {
            let length = section.start + CORE_RELO_LEN;
            copy.get_mut(length..length + 4)
                .filter(|_| length + 4 <= section.end)
                .ok_or("its .BTF.ext is cut short")?
                .fill(0);
        }
        Ok(copy)
    }

    /// Where the section `name` of a little-endian ELF64 file lies in it.
    fn elf_section(file: &[u8], name: &[u8]) -> Result<std::ops::Range<usize>, &'static str> {
        const CUT_SHORT: &str = "its ELF headers are cut short";
        // e_ident: the magic, ELFCLASS64, ELFDATA2LSB.
        if file.get(..6) != Some(b"\x7fELF\x02\x01".as_slice()) {
            return Err("it is not a little-endian ELF64 file");
        }
        let headers = le_usize(file, 0x28).ok_or(CUT_SHORT)?;
        let header_size = usize::from(le_u16(file, 0x3a).ok_or(CUT_SHORT)?);
        let count = usize::from(le_u16(file, 0x3c).ok_or(CUT_SHORT)?);
        let names_index = usize::from(le_u16(file, 0x3e).ok_or(CUT_SHORT)?);
        let header = |index: usize| {
            let start = headers.checked_add(index.checked_mul(header_size)?)?;
            file.get(start..start.checked_add(header_size)?)
        };
        // sh_offset and sh_size.
        let body = |header: &[u8]| {
            let start = le_usize(header, 0x18)?;
            let range = start..start.checked_add(le_usize(header, 0x20)?)?;
            file.get(range.clone()).map(|_| range)
        };
        let names = header(names_index).and_then(body).ok_or(CUT_SHORT)?;
        let names = &file[names];
        (0..count)
            .filter_map(header)
            .find(|header| {
                le_u32(header, 0)
                    .and_then(|at| names.get(at as usize..))
                    .and_then(|rest| rest.split(|byte| *byte == 0).next())
                    == Some(name)
            })
            .and_then(body)
            .ok_or("it has no such section")
    }

    fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
        ))
    }

    fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    }

    fn le_usize(bytes: &[u8], at: usize) -> Option<usize> {
        u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?)
            .try_into()
            .ok()
    }

    /// `PTRACE_MODE_ATTACH` (kernel `include/linux/ptrace.h`).
    const PTRACE_MODE_ATTACH_BIT: u32 = 0x02;

    fn read_tracepoint_format(name: &str) -> Option<String> {
        ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .iter()
            .find_map(|root| {
                std::fs::read_to_string(format!("{root}/events/sched/{name}/format")).ok()
            })
    }

    /// `(offset, is_data_loc)` of one field in a tracefs `format` file.
    /// Lines look like `field:__data_loc char[] child_comm;\toffset:16;...`
    /// or `field:char comm[16];\toffset:8;...`.
    fn tracepoint_field(format: &str, name: &str) -> Option<(u32, bool)> {
        for line in format.lines() {
            let Some(rest) = line.trim().strip_prefix("field:") else {
                continue;
            };
            let mut parts = rest.split(';');
            let decl = parts.next()?.trim();
            let last = decl.split_whitespace().last()?;
            let field_name = last.split('[').next().unwrap_or(last);
            if field_name != name {
                continue;
            }
            let offset = parts
                .find_map(|p| p.trim().strip_prefix("offset:"))
                .and_then(|v| v.trim().parse::<u32>().ok())?;
            return Some((offset, decl.starts_with("__data_loc")));
        }
        None
    }

    fn proc_tp_cfg_from_tracefs() -> Option<ProcTpCfg> {
        let fork = read_tracepoint_format("sched_process_fork")?;
        let exit = read_tracepoint_format("sched_process_exit")?;
        let (fork_parent_pid_off, _) = tracepoint_field(&fork, "parent_pid")?;
        let (fork_child_pid_off, _) = tracepoint_field(&fork, "child_pid")?;
        let (fork_child_comm_off, fork_child_comm_data_loc) =
            tracepoint_field(&fork, "child_comm")?;
        let (exit_pid_off, _) = tracepoint_field(&exit, "pid")?;
        let (exit_comm_off, exit_comm_data_loc) = tracepoint_field(&exit, "comm")?;
        Some(ProcTpCfg {
            valid: 1,
            fork_parent_pid_off,
            fork_child_pid_off,
            fork_child_comm_off,
            fork_child_comm_data_loc: u32::from(fork_child_comm_data_loc),
            exit_pid_off,
            exit_comm_off,
            exit_comm_data_loc: u32::from(exit_comm_data_loc),
        })
    }

    use crate::linux_process::{exe_path as proc_exe, BootTicks, ProcessRef};

    /// Consumer thread for the `proc_events` ringbuf (the process-event
    /// stream). Monitoring role only (fail-open: absence of the map or a
    /// spawn failure degrades to "no stream"). Exec argv is read from /proc
    /// at delivery time, of the process the event names only
    /// ([`ProcessRef::read`]), and immediately digested (argv carries
    /// secrets) -- raw argv is never stored. Without the tracepoint of the program
    /// starts (`starts_attached` false) the ring holds task accesses and
    /// connects only: the process stream is not marked delivered, so that no
    /// reader takes a start it does not find for one that did not happen.
    fn spawn_proc_event_thread(
        mut ring: aya::maps::RingBuf<aya::maps::MapData>,
        mut resolver: Option<ImageResolver>,
        starts_attached: bool,
        kernel_types: KernelTypes,
    ) {
        if let Err(e) = std::thread::Builder::new()
            .name("proc-events-ebpf".into())
            .spawn(move || {
                // The image check of task accesses reads what this thread's
                // own lookups recorded: register it before the first one.
                if let Some(resolver) = resolver.as_mut() {
                    resolver.register();
                }
                let resolver = resolver.filter(|resolver| resolver.registered);
                loop {
                    // Every event the kernel committed before the pass began
                    // is read once the pass has drained the ring to empty:
                    // the stream is delivered up to then, less the slack of a
                    // record reserved before and committed after.
                    let pass_started_ms = crate::process_events::now_ms();
                    let mut drained = false;
                    while let Some(item) = ring.next() {
                        drained = true;
                        handle_proc_event_bytes(&item, resolver.as_ref(), kernel_types);
                    }
                    if starts_attached {
                        crate::process_events::note_delivered_through(
                            pass_started_ms.saturating_sub(EBPF_DELIVERY_SLACK_MS),
                        );
                    }
                    if !drained {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            })
        {
            warn!("proc-events consumer thread spawn failed: {}", e);
        }
    }

    /// How far behind the start of a drain pass the stream is taken to be
    /// delivered: a program commits the record it reserved within its own
    /// run, microseconds.
    const EBPF_DELIVERY_SLACK_MS: u64 = 50;

    /// The processes already running when the process tracepoints attach,
    /// recorded as the Endpoint Security and ETW rundowns record them: a
    /// `Running` event per process, read from `/proc` after the attach (so
    /// no process falls between the two: one started meanwhile has its fork
    /// in the stream as well, and the consumer reads both by pid and start).
    /// Without it a process older than the sensor had no kernel record: a
    /// CI step's shell under the runner, a terminal opened before the
    /// capture, the desktop session after a daemon restart, and every
    /// ancestry stopped short of them. Each row carries the process's real
    /// start (its start ticks with the boot time, the reading every other
    /// reader takes), its image, its uid and its argv's digest and count
    /// (never the argv); no signing facts (unmeasured). The parent is named
    /// only when it is listed and started no later than the child (a pid
    /// handed out again names a younger process). Rows go parent first, so
    /// a consumer binds a running agent's existing children through it.
    /// A process whose image cannot be read (a kernel thread) is left out.
    fn rundown_running_processes(mut lookup: Option<RunningProcessLookup>) -> usize {
        use crate::process_events as pe;
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return 0;
        };
        let mut rows: Vec<(u32, Option<u32>, Option<u64>)> = Vec::new();
        let mut images: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            // One read of `stat` (parent and start), the image, then the
            // start again: a process that exited or whose pid was handed out
            // again in between gives no row.
            let Some((ppid, start)) = pe::linux_parent_and_start(pid) else {
                continue;
            };
            if let Some(lookup) = lookup.as_mut() {
                lookup.next(pid);
            }
            let Some(image) = proc_exe(pid).filter(|path| !path.is_empty()) else {
                continue;
            };
            if !pe::rundown_row_holds(start, pe::process_start_ms(pid)) {
                continue;
            }
            rows.push((pid, ppid, start));
            images.push(image);
        }
        if let Some(lookup) = lookup.as_mut() {
            lookup.next(0);
        }
        let starts: std::collections::HashMap<u32, Option<u64>> =
            rows.iter().map(|(pid, _, start)| (*pid, *start)).collect();
        let basename = |path: &str| {
            std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string())
        };
        let mut recorded = 0usize;
        for index in pe::parent_first_order(&rows) {
            let (pid, ppid, process_start_ms) = rows[index];
            let image = images[index].clone();
            // The same rule as the order: a listed parent no younger.
            let ppid = ppid.filter(|ppid| {
                *ppid != pid
                    && matches!(
                        (starts.get(ppid).copied().flatten(), process_start_ms),
                        (Some(parent), Some(child)) if parent <= child
                    )
            });
            let parent_index = ppid.and_then(|ppid| rows.iter().position(|row| row.0 == ppid));
            let argv: Option<Vec<String>> = std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|raw| {
                    raw.split(|b| *b == 0)
                        .filter(|part| !part.is_empty())
                        .map(|part| String::from_utf8_lossy(part).to_string())
                        .collect()
                })
                .filter(|argv: &Vec<String>| !argv.is_empty());
            pe::push_retrying(pe::ProcessEvent {
                timestamp_ms: pe::now_ms(),
                kind: pe::ProcessEventKind::Running,
                pid,
                ppid,
                uid: proc_uid(pid),
                process_name: basename(&image),
                process_path: image,
                parent_process_path: parent_index.map(|parent| images[parent].clone()),
                argv_sha256: argv.as_deref().and_then(pe::argv_digest),
                argv_len: argv.as_ref().map(|argv| argv.len() as u32),
                signing_id: None,
                team_id: None,
                is_platform_binary: None,
                platform_path_marked: false,
                target_pid: None,
                target_process_path: None,
                task_access_mode: None,
                task_access_mask: None,
                net_dst: None,
                process_start_ms,
                creator_verified: None,
                creator_pid: None,
                creator_start_ms: None,
                runtime_switches: None,
                image_identity: None,
                image_verified: None,
            });
            recorded += 1;
        }
        recorded
    }

    /// The rundown on a thread of its own, after the consumer started: the
    /// ring fills while `/proc` is read, and the consumer keeps draining it.
    /// The process delivery mark is withheld from before the consumer's
    /// first pass until the rundown has pushed its rows (the caller calls
    /// `process_events::rundown_started`).
    fn spawn_proc_rundown(lookup: Option<RunningProcessLookup>) {
        if let Err(e) = std::thread::Builder::new()
            .name("proc-rundown-ebpf".into())
            .spawn(move || {
                let recorded = rundown_running_processes(lookup);
                crate::process_events::rundown_finished();
                info!(
                    "eBPF process rundown: {} running process(es) recorded",
                    recorded
                );
            })
        {
            crate::process_events::rundown_finished();
            warn!("proc-events rundown thread spawn failed: {}", e);
        }
    }

    fn handle_proc_event_bytes(
        bytes: &[u8],
        resolver: Option<&ImageResolver>,
        kernel_types: KernelTypes,
    ) {
        use crate::process_events as pe;
        if bytes.len() < 16 {
            return;
        }
        let word = |i: usize| u32::from_ne_bytes(bytes[i..i + 4].try_into().unwrap());
        let raw_kind = word(0);
        let pid = word(4);
        let ppid = word(8);
        let uid = word(12);
        let text_bytes = &bytes[16..bytes.len().min(PROC_EVENT_TEXT_END)];
        let image_identity = event_image_identity(bytes);
        let processes = EventProcesses::of(bytes).unwrap_or_default();
        // The processes of the two pids, by the times beside them: what is
        // read from `/proc` below is theirs, or is not taken. A fork's own
        // time is its child's start, and a connect's only a moment at which
        // the process ran, whatever the program reads of the kernel.
        let process = match raw_kind {
            2 => ProcessRef::at_event(pid, processes.start_ns),
            5 => holder_at(pid, processes.start_ns),
            _ => kernel_types.process(pid, processes.start_ns),
        };
        let ppid_process = kernel_types.process(ppid, processes.ppid_start_ns);
        // Without the kernel's types the program knows the parent of a
        // process it saw forked only: of another one, it is the parent now.
        let parent_now = || match kernel_types {
            KernelTypes::Known => None,
            KernelTypes::Unknown => process.and_then(|process| process.parent()),
        };
        let image_of = |process: Option<ProcessRef>| {
            process.and_then(|process| process.image_path().or_else(|| process.recorded_image()))
        };
        let end = text_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(text_bytes.len());
        let text = String::from_utf8_lossy(&text_bytes[..end]).to_string();

        let basename = |path: &str| {
            std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string())
        };

        let event = match raw_kind {
            1 => {
                // Exec: `text` is the binary path from the tracepoint; the
                // parent is the process that forked it, or for one forked
                // before the programs attached its parent at the exec. The
                // arguments come from /proc at delivery time, and the
                // parent's image from there or from the stream's record of
                // its start: a process that is gone by then, or whose pid
                // another one holds, leaves them unmeasured.
                let argv = process.and_then(|process| process.arguments());
                let (ppid, ppid_process) = match (ppid > 0).then_some(ppid) {
                    Some(ppid) => (Some(ppid), ppid_process),
                    None => parent_now().map_or((None, None), |(pid, parent)| (Some(pid), parent)),
                };
                pe::ProcessEvent {
                    timestamp_ms: pe::now_ms(),
                    kind: pe::ProcessEventKind::Exec,
                    pid,
                    ppid,
                    uid: Some(uid),
                    process_name: basename(&text),
                    process_path: text,
                    parent_process_path: image_of(ppid_process),
                    argv_sha256: argv.as_deref().and_then(pe::argv_digest),
                    argv_len: argv.as_ref().map(|a| a.len() as u32),
                    signing_id: None,
                    team_id: None,
                    is_platform_binary: None,
                    platform_path_marked: false,
                    target_pid: None,
                    target_process_path: None,
                    task_access_mode: None,
                    task_access_mask: None,
                    net_dst: None,
                    process_start_ms: process.and_then(|process| process.start_ms()),
                    creator_verified: None,
                    creator_pid: None,
                    creator_start_ms: None,
                    runtime_switches: None,
                    image_identity,
                    image_verified: None,
                }
            }
            2 | 3 => pe::ProcessEvent {
                timestamp_ms: pe::now_ms(),
                kind: if raw_kind == 2 {
                    pe::ProcessEventKind::Fork
                } else {
                    pe::ProcessEventKind::Exit
                },
                pid,
                ppid: (ppid > 0).then_some(ppid),
                uid: Some(uid),
                // Fork/exit carry the 16-byte comm, not a path.
                process_name: text,
                process_path: String::new(),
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
                process_start_ms: process.and_then(|process| process.start_ms()),
                creator_verified: None,
                creator_pid: None,
                creator_start_ms: None,
                runtime_switches: None,
                image_identity: None,
                image_verified: None,
            },
            4 => {
                // ptrace_may_access(target, mode): ppid slot = target tgid,
                // uid slot = PTRACE_MODE bits, text = target comm, then the
                // requester's image identity at the access, its uid and
                // parent, and both starts. Resolve both images from /proc at
                // delivery, each of the process its start names; one that is
                // gone is named by the stream's record of its start, and a
                // target without one by its kernel comm. The requester's
                // path is read
                // after the access: it names the image that made the access
                // only if the requester ran that image when it was read (an
                // exec in place in between would name another), which the
                // program's record of this thread's lookups tells. Without
                // the kernel's types it cannot be told, and the target is
                // named when the program knows its task.
                let target_pid = (ppid > 0).then_some(ppid);
                let (requester_path, image_verified) = match resolver {
                    Some(resolver) => {
                        let read = process.and_then(|process| {
                            process.read(|pid| {
                                let (path, verified) =
                                    resolver.requester_image(pid, image_identity);
                                Some((path?, verified))
                            })
                        });
                        match read {
                            Some((path, verified)) => (Some(path), Some(verified)),
                            None => (
                                process.and_then(|process| process.recorded_image()),
                                Some(false),
                            ),
                        }
                    }
                    None => (
                        image_of(process),
                        (kernel_types == KernelTypes::Unknown).then_some(false),
                    ),
                };
                let requester_path = requester_path.unwrap_or_default();
                let target_path =
                    image_of(ppid_process).or_else(|| (!text.is_empty()).then(|| text.clone()));
                pe::ProcessEvent {
                    timestamp_ms: pe::now_ms(),
                    kind: pe::ProcessEventKind::TaskAccess,
                    pid,
                    ppid: (processes.requester_ppid > 0)
                        .then_some(processes.requester_ppid)
                        .or_else(|| parent_now().map(|(pid, _)| pid)),
                    // The PTRACE_MODE word rides in the `uid` slot on the
                    // wire only; the event's uid is the requester's real
                    // uid, which the record carries apart.
                    uid: (processes.start_ns != 0).then_some(processes.requester_uid),
                    process_name: basename(&requester_path),
                    process_path: requester_path,
                    parent_process_path: None,
                    argv_sha256: None,
                    argv_len: None,
                    signing_id: None,
                    team_id: None,
                    is_platform_binary: None,
                    platform_path_marked: false,
                    target_pid,
                    target_process_path: target_path,
                    // READ (0x01) / ATTACH (0x02) bits only; the _FSCREDS /
                    // _REALCREDS / _NOAUDIT flags are irrelevant to the
                    // grade, so they ride only in the raw mask.
                    task_access_mode: Some(uid & 0x3),
                    task_access_mask: Some(uid),
                    net_dst: None,
                    process_start_ms: process.and_then(|process| process.start_ms()),
                    creator_verified: None,
                    creator_pid: None,
                    creator_start_ms: None,
                    runtime_switches: None,
                    image_identity,
                    image_verified,
                }
            }
            5 => {
                // cgroup connect / sendmsg: packed destination in the text
                // slot (family, proto, port in network order, 16-byte
                // address, comm), pid = tgid, uid slot = uid.
                let raw = &bytes[16..bytes.len().min(16 + 36)];
                if raw.len() < 36 {
                    return;
                }
                let family = raw[0];
                let proto = raw[1];
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                let ip = if family == 2 {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]))
                } else {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&raw[4..20]);
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                };
                let comm_end = raw[20..36].iter().position(|&b| b == 0).unwrap_or(16);
                let comm = String::from_utf8_lossy(&raw[20..20 + comm_end]).to_string();
                let path = process
                    .and_then(|process| process.image_path())
                    .unwrap_or_default();
                pe::ProcessEvent {
                    timestamp_ms: pe::now_ms(),
                    kind: pe::ProcessEventKind::NetConnect,
                    pid,
                    ppid: None,
                    uid: Some(uid),
                    process_name: if path.is_empty() {
                        comm
                    } else {
                        basename(&path)
                    },
                    process_path: path,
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
                    net_dst: Some(pe::NetDestination {
                        ip: ip.to_string(),
                        port,
                        proto,
                    }),
                    process_start_ms: process.and_then(|process| process.start_ms()),
                    creator_verified: None,
                    creator_pid: None,
                    creator_start_ms: None,
                    runtime_switches: None,
                    image_identity: None,
                    image_verified: None,
                }
            }
            _ => return,
        };
        pe::push(event);
    }

    /// Real uid of a live process from `/proc/<pid>/status`.
    fn proc_uid(pid: u32) -> Option<u32> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|uid| uid.parse().ok())
    }

    // Internal singleton that owns the BPF instance and user-space map copy
    pub struct Inner {
        _bpf: Ebpf,
        /// Established connections (`l7_connections`); the kernel retires a
        /// row at TCP_CLOSE.
        map: AyaHashMap<MapData, SessionKey, ProcessInfo>,
        /// Retired rows (`l7_closed_connections`, LRU) so a session resolved
        /// after its socket closed still finds its process. `None` only if
        /// the embedded object lacks the map (fail-open: live lookups only).
        closed_map: Option<AyaHashMap<MapData, SessionKey, ProcessInfo>>,
        /// Whether the connect probes attached (IPv4, IPv6): without one, a
        /// connection of that family is filed under the process the kernel
        /// ran when it was established, which is not always its connector.
        connect_probes: [bool; 2],
        kernel_types: KernelTypes,
    }

    impl Inner {
        /// Initialize eBPF and return (Option<Inner>, status_message)
        fn new_with_status() -> (Option<Self>, String) {
            // Get kernel version first for status messages
            let kernel_version = nix::sys::utsname::uname()
                .map(|u| u.release().to_string_lossy().to_string())
                .unwrap_or_else(|_| "unknown".to_string());

            // -------------------------------------------------------------
            //  Quick pre-flight checks to give a clearer error message when
            //  the kernel/capabilities do not allow loading eBPF programs.
            // -------------------------------------------------------------

            // 1. Check unprivileged_bpf_disabled.
            //    - 0 = unprivileged allowed
            //    - 1 = unprivileged disabled (need root or CAP_BPF)
            //    - 2 = permanently disabled until reboot (even root may have issues)
            if let Ok(disabled) =
                std::fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
            {
                let value = disabled.trim();
                if value == "1" || value == "2" {
                    if nix::unistd::geteuid().as_raw() != 0 {
                        let msg = format!(
                            "Disabled: unprivileged_bpf_disabled={} and not running as root (kernel {})",
                            value, kernel_version
                        );
                        warn!("eBPF disabled: kernel has unprivileged_bpf_disabled={} (need root or CAP_BPF)", value);
                        return (None, msg);
                    }
                }
            }
            debug!("eBPF: unprivileged_bpf_disabled check passed");

            // 2. Basic kernel version heuristic – we need at least 5.3 for
            //    tracepoints with BTF; bail early on older kernels.
            let uts = match nix::sys::utsname::uname() {
                Ok(u) => u,
                Err(e) => {
                    let msg = format!("Disabled: uname() syscall failed: {}", e);
                    warn!("eBPF disabled: {}", msg);
                    return (None, msg);
                }
            };
            let release_str = uts.release().to_string_lossy();
            let mut parts = release_str.split('.');
            if let (Some(maj), Some(min)) = (parts.next(), parts.next()) {
                if let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>()) {
                    if maj < 5 || (maj == 5 && min < 3) {
                        let msg = format!(
                            "Disabled: kernel {}.{} < 5.3 (BTF/tracepoint support required)",
                            maj, min
                        );
                        warn!("eBPF disabled: {}", msg);
                        return (None, msg);
                    }
                }
            }
            debug!("eBPF: kernel version check passed");

            // Check for LinuxKit kernel (Docker Desktop, etc.)
            let is_linuxkit = release_str.contains("linuxkit");
            if is_linuxkit {
                warn!("eBPF: Running on LinuxKit kernel ({}). eBPF functionality may be limited in Docker Desktop", release_str);
            }

            // Check if perf_event_paranoid is set correctly
            if let Ok(paranoid) = std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid") {
                if let Ok(value) = paranoid.trim().parse::<i32>() {
                    if value > -1 {
                        debug!(
                            "eBPF: perf_event_paranoid = {} (should be -1 or lower for unprivileged access)",
                            value
                        );
                    }
                }
            }

            // Check debug fs mount
            let debug_mounted = Command::new("mount")
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).contains("debugfs"))
                .unwrap_or(false);

            if !debug_mounted {
                debug!("eBPF: debugfs not mounted - this may cause issues with kprobes");
            }

            // Decide which object file to load.  Priority:
            //   1. Runtime env-var `L7_EBPF_OBJECT` (allows overrides).
            //   2. Compile-time value injected by build.rs via `cargo:rustc-env`.
            //   3. Fallback to an object named `l7_ebpf.o` next to the executable.
            // This makes the helper work both when the caller sets the env-var
            // at runtime **and** when we rely on the path discovered at build
            // time (which is not automatically exported into the runtime
            // environment).

            // Check if eBPF object was embedded at compile time
            if EBPF_OBJECT.is_empty() {
                let msg = format!(
                    "Disabled: eBPF object not embedded (clang/llvm not available at build time) (kernel {})",
                    kernel_version
                );
                warn!("eBPF object not embedded - was clang available during build?");
                return (None, msg);
            }

            // Load from embedded bytes (compiled into binary at build time)
            // Note: We copy to a Vec to ensure proper 8-byte alignment, as include_bytes!
            // doesn't guarantee alignment and aya's ELF parser requires aligned data.
            info!(
                "eBPF: Loading embedded object ({} bytes)",
                EBPF_OBJECT.len()
            );
            // Its CO-RE relocations are applied against the kernel's BTF.
            // A kernel that shows none gets the object without them, and the
            // program is told so (`kernel_types`): it then reads nothing of
            // the kernel's structures.
            let kernel_btf = aya::Btf::from_sys_fs();
            let (kernel_types, object) = match &kernel_btf {
                Ok(_) => (KernelTypes::Known, Ok(EBPF_OBJECT.to_vec())),
                Err(_) => (KernelTypes::Unknown, without_relocations(EBPF_OBJECT)),
            };
            match &kernel_btf {
                Ok(_) => info!("eBPF: the kernel's types are known (/sys/kernel/btf/vmlinux)"),
                Err(e) => info!(
                    "eBPF: the kernel shows no types ({}): loading without relocations, \
                     processes are told apart by the time of their events",
                    e
                ),
            }
            let object = match object {
                Ok(object) => object,
                Err(e) => {
                    let msg = format!(
                        "Disabled: the eBPF object cannot be loaded without BTF: {} (kernel {})",
                        e, kernel_version
                    );
                    warn!("eBPF object not loadable without the kernel's BTF: {}", e);
                    return (None, msg);
                }
            };

            // On kernels < 5.11 (and in many containers) BPF map memory is
            // charged against RLIMIT_MEMLOCK, and the default limit makes
            // `bpf(BPF_MAP_CREATE)` fail with EPERM -- the single most
            // common shape of the "failed to create map `socket_to_process`
            // with code -1" load failure Sentry has recorded across
            // 1.4.1..1.8.3 production hosts. Lift the limit for this process
            // before loading, the way aya's own examples do; failing to lift
            // it is not fatal (the load below reports the real outcome).
            {
                use nix::sys::resource::{setrlimit, Resource, RLIM_INFINITY};
                if let Err(e) = setrlimit(Resource::RLIMIT_MEMLOCK, RLIM_INFINITY, RLIM_INFINITY) {
                    warn!(
                        "eBPF: could not raise RLIMIT_MEMLOCK ({}); map creation may fail on kernels < 5.11",
                        e
                    );
                }
            }

            let types_known = u32::from(kernel_types == KernelTypes::Known);
            let mut loader = EbpfLoader::new();
            loader.override_global("kernel_types", &types_known, true);
            if let Ok(btf) = &kernel_btf {
                loader.btf(btf);
                // Used without the kernel's types only.
                loader.map_max_entries("process_of_task", 1);
            }
            let mut bpf = match loader.load(&object) {
                Ok(bpf) => bpf,
                Err(e) => {
                    let msg = format!(
                        "Disabled: failed to load eBPF program: {} (kernel {})",
                        e, kernel_version
                    );
                    // Environment limitation (unprivileged process, locked-down
                    // container, old kernel), not a developer-actionable bug:
                    // capture degrades to the non-eBPF L7 path and the status
                    // string above is surfaced to the operator. error! here
                    // produced a Sentry issue with 23k events, once per process
                    // start on every affected host. Keep it at warn!.
                    warn!("Failed to load eBPF program: {}", e);
                    return (None, msg);
                }
            };

            // Attach kprobe to tcp_set_state (matching our simplified eBPF program function name)
            if let Some(prog_any) = bpf.program_mut("minimal_probe") {
                use aya::programs::KProbe;
                let kp: &mut KProbe = match prog_any.try_into() {
                    Ok(kp) => kp,
                    Err(e) => {
                        let msg = format!(
                            "Disabled: failed to cast eBPF program to KProbe: {} (kernel {})",
                            e, kernel_version
                        );
                        warn!("Failed to cast program into KProbe: {}", e);
                        return (None, msg);
                    }
                };
                if let Err(e) = kp.load() {
                    let msg = format!(
                        "Disabled: kernel rejected eBPF program load: {} (kernel {})",
                        e, kernel_version
                    );
                    warn!("Failed to load kprobe program: {}", e);
                    return (None, msg);
                }
                if let Err(e) = kp.attach("tcp_set_state", 0) {
                    // Check if we're in Docker for better error message
                    let in_docker = std::path::Path::new("/.dockerenv").exists()
                        || std::fs::read_to_string("/proc/1/cgroup")
                            .map(|s| s.contains("/docker/"))
                            .unwrap_or(false);

                    let context = if is_linuxkit {
                        "LinuxKit/Docker Desktop doesn't support kprobes"
                    } else if in_docker {
                        "container may lack SYS_ADMIN/BPF capabilities"
                    } else if e.to_string().contains("perf_event_open") {
                        "perf_event_open failed - need root or CAP_BPF"
                    } else {
                        "kprobe attachment failed"
                    };

                    let msg = format!("Disabled: {} - {} (kernel {})", context, e, kernel_version);
                    warn!(
                        "eBPF disabled: failed to attach kprobe to tcp_set_state: {}",
                        e
                    );

                    // Extra diagnostics for perf_event_open failure (to debug log)
                    if e.to_string().contains("perf_event_open") {
                        debug!("eBPF perf_event_open failure - common fixes: 1) sudo sysctl -w kernel.perf_event_paranoid=-1, 2) mount debugfs, 3) use --privileged in Docker");
                        if in_docker {
                            debug!("eBPF: Docker environment detected - Docker Desktop on macOS has limited eBPF support");
                        }
                    }

                    return (None, msg);
                }
            } else {
                let msg = format!(
                    "Disabled: eBPF object missing 'minimal_probe' kprobe program (kernel {})",
                    kernel_version
                );
                warn!("eBPF object missing expected kprobe; running without eBPF");
                return (None, msg);
            }

            // Attach kprobe for tcp_v4_connect (captures process info in user context for IPv4)
            let mut connect_probes = [false; 2];
            if let Some(prog_any) = bpf.program_mut("track_connect_v4") {
                use aya::programs::KProbe;
                if let Ok(kp) = TryInto::<&mut KProbe>::try_into(prog_any) {
                    if kp.load().is_ok() {
                        if let Err(e) = kp.attach("tcp_v4_connect", 0) {
                            debug!("Could not attach to tcp_v4_connect: {} (non-critical)", e);
                        } else {
                            connect_probes[0] = true;
                            debug!(
                                "Attached track_connect_v4 to tcp_v4_connect for IPv4 process info"
                            );
                        }
                    }
                }
            }

            // The connect probes' return probes: a connect that fails before
            // the handshake drops its pending connector entry (non-critical:
            // without them a failed connect leaves an entry until the map's
            // own bound).
            for (prog_name, function) in [
                ("track_connect_v4_ret", "tcp_v4_connect"),
                ("track_connect_v6_ret", "tcp_v6_connect"),
            ] {
                if let Some(prog_any) = bpf.program_mut(prog_name) {
                    use aya::programs::KProbe;
                    if let Ok(kp) = TryInto::<&mut KProbe>::try_into(prog_any) {
                        if kp.load().is_ok() {
                            if let Err(e) = kp.attach(function, 0) {
                                debug!(
                                    "Could not attach the return probe of {}: {} (non-critical)",
                                    function, e
                                );
                            }
                        }
                    }
                }
            }

            // Attach kprobe for tcp_v6_connect (captures process info in user context for IPv6)
            if let Some(prog_any) = bpf.program_mut("track_connect_v6") {
                use aya::programs::KProbe;
                if let Ok(kp) = TryInto::<&mut KProbe>::try_into(prog_any) {
                    if kp.load().is_ok() {
                        if let Err(e) = kp.attach("tcp_v6_connect", 0) {
                            debug!("Could not attach to tcp_v6_connect: {} (non-critical)", e);
                        } else {
                            connect_probes[1] = true;
                            debug!(
                                "Attached track_connect_v6 to tcp_v6_connect for IPv6 process info"
                            );
                        }
                    }
                }
            }

            // Process-event stream: hand the live fork/exit record layout to
            // the programs before they attach. Fail-open: unreadable tracefs
            // leaves `valid = 0` and the two programs stay silent.
            match proc_tp_cfg_from_tracefs() {
                Some(cfg) => match bpf.map_mut("proc_tp_cfg") {
                    Some(map) => match aya::maps::Array::<_, ProcTpCfg>::try_from(map) {
                        Ok(mut array) => match array.set(0, &cfg, 0) {
                            Ok(()) => debug!("proc_tp_cfg installed: {:?}", cfg),
                            Err(e) => debug!("proc_tp_cfg set failed: {} (non-critical)", e),
                        },
                        Err(e) => debug!("proc_tp_cfg map open failed: {} (non-critical)", e),
                    },
                    None => debug!("proc_tp_cfg map missing from object (non-critical)"),
                },
                None => debug!(
                    "proc_tp_cfg: tracefs format unreadable; fork/exit stream disabled (non-critical)"
                ),
            }

            // Process-event tracepoints (monitoring role; fail-open -- a
            // failed attach only means no stream). Attaching one reads its
            // id from tracefs, which a container does not have mounted,
            // `--privileged` or not (the kprobes need no tracefs).
            let mut starts_attached = false;
            let mut exits_attached = false;
            for (prog_name, category, tp_name) in [
                ("trace_sched_fork", "sched", "sched_process_fork"),
                ("trace_sched_exec", "sched", "sched_process_exec"),
                ("trace_sched_exit", "sched", "sched_process_exit"),
            ] {
                if let Some(prog_any) = bpf.program_mut(prog_name) {
                    use aya::programs::TracePoint;
                    if let Ok(tp) = TryInto::<&mut TracePoint>::try_into(prog_any) {
                        if tp.load().is_ok() {
                            if let Err(e) = tp.attach(category, tp_name) {
                                debug!("Could not attach {}: {} (non-critical)", prog_name, e);
                            } else {
                                starts_attached |= prog_name == "trace_sched_exec";
                                exits_attached |= prog_name == "trace_sched_exit";
                                debug!("Attached {} to {}/{}", prog_name, category, tp_name);
                            }
                        }
                    }
                }
            }

            // Ring-buffer consumer for the process-event stream.
            // Cross-process memory / task access watch (monitoring role,
            // fail-open): a kprobe on `ptrace_may_access`, which every ptrace
            // attach, process_vm_readv and /proc/<pid>/mem open goes
            // through (ATTACH mode). Symbol availability varies by kernel
            // build; absence only means "no task-access stream". The config
            // map excludes this process's own procfs lookups.
            match bpf.map_mut("task_access_cfg") {
                Some(map) => match aya::maps::Array::<_, TaskAccessCfg>::try_from(map) {
                    Ok(mut array) => {
                        let cfg = TaskAccessCfg {
                            self_tgid: std::process::id(),
                            mode_mask: PTRACE_MODE_ATTACH_BIT,
                            view_tid: 0,
                            view_pid: 0,
                        };
                        match array.set(0, &cfg, 0) {
                            Ok(()) => debug!("task_access_cfg installed: {:?}", cfg),
                            Err(e) => debug!("task_access_cfg set failed: {} (non-critical)", e),
                        }
                    }
                    Err(e) => debug!("task_access_cfg map open failed: {} (non-critical)", e),
                },
                None => debug!("task_access_cfg map missing from object (non-critical)"),
            }
            // Task access: the kprobe on `ptrace_may_access` is the
            // primary source and the BPF-LSM `ptrace_access_check` hook the
            // fallback (symbol missing / kprobe refused), never both. The
            // order matters: LSM hooks run in the boot-line order and stop
            // at the first refusal, and `bpf` is last -- an access Yama or
            // AppArmor denies never reaches the hook, while the kprobe sees
            // the attempt (which is the half an observer wants: the CI
            // trigger under Yama, a scraper without CAP_SYS_PTRACE).
            let mut task_access_source = "";
            if let Some(prog_any) = bpf.program_mut("trace_ptrace_may_access") {
                use aya::programs::KProbe;
                if let Ok(kp) = TryInto::<&mut KProbe>::try_into(prog_any) {
                    match kp.load() {
                        Ok(()) => match kp.attach("ptrace_may_access", 0) {
                            Ok(_) => {
                                debug!("Attached trace_ptrace_may_access to ptrace_may_access");
                                task_access_source = "kprobe";
                            }
                            Err(e) => debug!(
                                "Could not attach trace_ptrace_may_access: {} (trying the BPF LSM hook)",
                                e
                            ),
                        },
                        Err(e) => debug!(
                            "Could not load trace_ptrace_may_access: {} (trying the BPF LSM hook)",
                            e
                        ),
                    }
                }
            }
            if task_access_source.is_empty() {
                if let (Ok(btf), Some(prog_any)) =
                    (&kernel_btf, bpf.program_mut("lsm_ptrace_access_check"))
                {
                    use aya::programs::Lsm;
                    if let Ok(lsm) = TryInto::<&mut Lsm>::try_into(prog_any) {
                        match lsm.load("ptrace_access_check", btf) {
                            Ok(()) => match lsm.attach() {
                                Ok(_) => {
                                    debug!("Attached lsm_ptrace_access_check (BPF LSM)");
                                    task_access_source = "lsm";
                                }
                                Err(e) => debug!(
                                    "Could not attach lsm_ptrace_access_check: {} (no task-access stream)",
                                    e
                                ),
                            },
                            Err(e) => debug!(
                                "Could not load lsm_ptrace_access_check: {} (no task-access stream)",
                                e
                            ),
                        }
                    }
                }
            }

            // cgroup-BPF egress observe on the cgroup v2 root --
            // kernel-time egress intent per process (connect / unconnected
            // UDP send). Attached as a BPF link (kernel 5.7+), which coexists with
            // other links and with systemd's own cgroup programs; the link
            // API rejects the allow-multi flag, so the plain mode is the
            // right one. Fail-open: no cgroup2 mount or no attach means no
            // net-intent stream.
            let mut net_intent_attached = 0usize;
            if let Ok(cgroup_root) = std::fs::File::open("/sys/fs/cgroup") {
                use aya::programs::{CgroupAttachMode, CgroupSockAddr};
                for prog_name in ["cg_connect4", "cg_connect6", "cg_sendmsg4", "cg_sendmsg6"] {
                    let Some(prog_any) = bpf.program_mut(prog_name) else {
                        continue;
                    };
                    let Ok(prog) = TryInto::<&mut CgroupSockAddr>::try_into(prog_any) else {
                        continue;
                    };
                    match prog.load() {
                        Ok(()) => match prog.attach(&cgroup_root, CgroupAttachMode::Single) {
                            Ok(_) => net_intent_attached += 1,
                            Err(e) => {
                                debug!("Could not attach {}: {} (non-critical)", prog_name, e)
                            }
                        },
                        Err(e) => debug!("Could not load {}: {} (non-critical)", prog_name, e),
                    }
                }
            }
            if net_intent_attached > 0 {
                debug!(
                    "cgroup net-intent observe attached ({} program(s) on /sys/fs/cgroup)",
                    net_intent_attached
                );
            }

            // The image check of task accesses: the configuration map (the
            // consumer thread registers itself in it) and the program's
            // record of that thread's lookups. Fail-open to no check (the
            // events then say they were not checked). Without the kernel's
            // types no image can be checked: the configuration map serves the
            // rundown, which tells the program the processes already running.
            let task_access_cfg = bpf
                .take_map("task_access_cfg")
                .and_then(|map| aya::maps::Array::<_, TaskAccessCfg>::try_from(map).ok());
            let image_view = bpf
                .take_map("image_view")
                .and_then(|map| AyaHashMap::<_, u32, ImageView>::try_from(map).ok());
            let (resolver, lookup) = match (kernel_types, task_access_cfg, image_view) {
                (KernelTypes::Known, Some(cfg), Some(view)) => (
                    Some(ImageResolver {
                        cfg,
                        view,
                        registered: false,
                    }),
                    None,
                ),
                // The program forgets a process at its exit.
                (KernelTypes::Unknown, Some(cfg), _) if exits_attached => {
                    (None, Some(RunningProcessLookup { cfg }))
                }
                _ => {
                    debug!("image_view unavailable: task-access images unchecked (non-critical)");
                    (None, None)
                }
            };
            if let Some(map) = bpf.take_map("proc_events") {
                match aya::maps::RingBuf::try_from(map) {
                    // The processes already running are recorded with the
                    // starts that follow, never alone: a list of them that
                    // nothing updates read as a running sensor (a container,
                    // 2027-01-01: 4 events for the life of the daemon).
                    Ok(ring) if starts_attached => {
                        crate::process_events::rundown_started();
                        spawn_proc_event_thread(ring, resolver, true, kernel_types);
                        spawn_proc_rundown(lookup);
                    }
                    Ok(ring) => spawn_proc_event_thread(ring, resolver, false, kernel_types),
                    Err(e) => {
                        debug!("proc_events ringbuf unavailable: {} (non-critical)", e)
                    }
                }
            }

            // Obtain the `l7_connections` hash map from the object
            let map: AyaHashMap<_, SessionKey, ProcessInfo> = match bpf.take_map("l7_connections") {
                Some(m) => match AyaHashMap::try_from(m) {
                    Ok(h) => h,
                    Err(e) => {
                        let msg = format!(
                            "Disabled: failed to open eBPF map: {} (kernel {})",
                            e, kernel_version
                        );
                        error!("Failed to open HashMap from map: {}", e);
                        return (None, msg);
                    }
                },
                None => {
                    let msg = format!(
                        "Disabled: eBPF map 'l7_connections' not found in object (kernel {})",
                        kernel_version
                    );
                    error!("Failed to obtain eBPF hash map 'l7_connections'");
                    return (None, msg);
                }
            };

            // Check if we're in a container for the success message
            let in_container = std::path::Path::new("/.dockerenv").exists()
                || std::fs::read_to_string("/proc/1/cgroup")
                    .map(|s| {
                        s.contains("/docker/") || s.contains("/lxc/") || s.contains("/containerd/")
                    })
                    .unwrap_or(false);

            let env_info = if in_container { " (container)" } else { "" };

            let msg = format!(
                "Enabled: kernel {} with tcp_set_state kprobe attached{}{}{}{}{}",
                kernel_version,
                env_info,
                match task_access_source {
                    "lsm" => "; task access via BPF LSM",
                    "kprobe" => "; task access via kprobe",
                    _ => "",
                },
                if net_intent_attached > 0 {
                    "; cgroup net-intent observe"
                } else {
                    ""
                },
                if starts_attached {
                    ""
                } else {
                    "; program starts not seen (no tracefs on /sys/kernel/tracing)"
                },
                match kernel_types {
                    KernelTypes::Known => "",
                    KernelTypes::Unknown => NO_KERNEL_TYPES,
                }
            );

            // Closed-connection LRU, filled by the kernel at TCP_CLOSE.
            // Fail-open: without it only live connections resolve.
            let closed_map = match bpf.take_map("l7_closed_connections") {
                Some(m) => match AyaHashMap::try_from(m) {
                    Ok(h) => Some(h),
                    Err(e) => {
                        warn!(
                            "eBPF: closed-connection map unusable: {} (live lookups only)",
                            e
                        );
                        None
                    }
                },
                None => {
                    warn!("eBPF: l7_closed_connections missing from object (live lookups only)");
                    None
                }
            };

            info!("eBPF L7 helper initialised successfully: {}", msg);

            (
                Some(Inner {
                    _bpf: bpf,
                    map,
                    closed_map,
                    connect_probes,
                    kernel_types,
                }),
                msg,
            )
        }

        /// Live connection first, then one retired at TCP_CLOSE.
        fn lookup_session(&self, session: &Session) -> Option<super::ConnectingProcess> {
            let key = session_to_key(session);
            let info = match self.map.get(&key, 0) {
                Ok(info) => info,
                Err(live_err) => match self.closed_map.as_ref().map(|m| m.get(&key, 0)) {
                    Some(Ok(info)) => info,
                    _ => {
                        debug!("eBPF map lookup error: {}", live_err);
                        return None;
                    }
                },
            };
            Some(connecting_process_from_info(&info, self.kernel_types))
        }

        /// The connecting process of the established TCP connection whose
        /// local end is `local` and remote end `remote` (this host's view of
        /// one end), from the live map: the kernel files it at
        /// ESTABLISHED under the process the connect probe saw call
        /// `connect`. An IPv4 end is also looked up under its IPv4-mapped
        /// IPv6 form (a dual-stack socket's).
        fn tcp_connector(
            &self,
            local: std::net::SocketAddr,
            remote: std::net::SocketAddr,
        ) -> super::ConnectorLookup {
            use std::net::{IpAddr, SocketAddr};
            let mapped = |address: SocketAddr| match address.ip() {
                IpAddr::V4(v4) => Some(SocketAddr::new(
                    IpAddr::V6(v4.to_ipv6_mapped()),
                    address.port(),
                )),
                IpAddr::V6(_) => None,
            };
            let mut candidates = vec![(local, remote)];
            if let (Some(local6), Some(remote6)) = (mapped(local), mapped(remote)) {
                candidates.push((local6, remote6));
            }
            let mut probed = false;
            for (local, remote) in candidates {
                let family = usize::from(local.is_ipv6());
                if !self.connect_probes[family] {
                    continue;
                }
                probed = true;
                let key = session_to_key(&Session {
                    protocol: crate::sessions::Protocol::TCP,
                    src_ip: local.ip(),
                    src_port: local.port(),
                    dst_ip: remote.ip(),
                    dst_port: remote.port(),
                });
                if let Ok(info) = self.map.get(&key, 0) {
                    // A row the connect probe did not file (no connect time:
                    // the task that ran the handshake) names no connector.
                    if info.pid > 0 && info.start_time > 0 {
                        return super::ConnectorLookup::Found {
                            pid: info.pid,
                            connected_at_ms: monotonic_ns_to_unix_ms(info.start_time),
                        };
                    }
                }
            }
            if probed {
                super::ConnectorLookup::NotFound
            } else {
                super::ConnectorLookup::Unmeasured("connect probe not attached")
            }
        }

        #[cfg(test)]
        fn live_contains(&self, session: &Session) -> bool {
            self.map.get(&session_to_key(session), 0).is_ok()
        }

        #[cfg(test)]
        fn closed_contains(&self, session: &Session) -> bool {
            self.closed_map
                .as_ref()
                .is_some_and(|m| m.get(&session_to_key(session), 0).is_ok())
        }
    }

    /// The Unix time (milliseconds) of a `CLOCK_MONOTONIC` instant the
    /// program recorded (`bpf_ktime_get_ns`), from the two clocks now.
    fn monotonic_ns_to_unix_ms(instant_ns: u64) -> Option<u64> {
        let mut now = nix::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid out pointer for the call's duration.
        if unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut now) } != 0 {
            return None;
        }
        let now_ns = (now.tv_sec as u64)
            .checked_mul(1_000_000_000)?
            .checked_add(now.tv_nsec as u64)?;
        let ago_ms = now_ns.checked_sub(instant_ns)? / 1_000_000;
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_millis() as u64;
        unix_ms.checked_sub(ago_ms)
    }

    fn connecting_process_from_info(
        info: &ProcessInfo,
        kernel_types: KernelTypes,
    ) -> super::ConnectingProcess {
        // Convert C strings to Rust strings safely
        let process_name = String::from_utf8_lossy(
            &info.process_name[..info.process_name.iter().position(|&c| c == 0).unwrap_or(16)],
        )
        .to_string();

        let process_path = String::from_utf8_lossy(
            &info.process_path[..info
                .process_path
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.process_path.len())],
        )
        .to_string();

        let username = String::from_utf8_lossy(
            &info.username[..info.username.iter().position(|&c| c == 0).unwrap_or(32)],
        )
        .to_string();

        let process = kernel_types.process(info.pid, info.process_start_ns);
        let parent: (Option<u32>, Option<ProcessRef>) = if info.parent_pid > 0 {
            (
                Some(info.parent_pid),
                kernel_types.process(info.parent_pid, info.parent_start_ns),
            )
        } else if kernel_types == KernelTypes::Unknown {
            // Forked before the programs attached: its parent now.
            process
                .and_then(|process| process.parent())
                .map_or((None, None), |(pid, parent)| (Some(pid), parent))
        } else {
            (None, None)
        };
        let l7 = SessionL7 {
            pid: info.pid,
            start_time: process
                .and_then(|process| process.start_ms())
                .map_or(0, |start_ms| start_ms / 1_000),
            parent_pid: parent.0,
            process_name: if process_name.is_empty() {
                format!("pid-{}", info.pid)
            } else {
                process_name
            },
            process_path: if process_path.is_empty() {
                format!("/proc/{}", info.pid)
            } else {
                process_path
            },
            username: if username.is_empty() || username == "unknown" {
                format!("uid-{}", info.uid)
            } else {
                username
            },
            ..SessionL7::default()
        };
        super::ConnectingProcess {
            l7,
            #[cfg(feature = "packetcapture")]
            process,
            #[cfg(feature = "packetcapture")]
            parent: parent.1,
        }
    }

    // Singleton wrapper so that the rest of the code only ever initialises once.
    pub struct FlodbaddL7Ebpf {
        inner: Option<Arc<Inner>>, // None when eBPF not available
        init_status: String,       // Detailed initialization status message
    }

    impl FlodbaddL7Ebpf {
        fn init() -> Self {
            let (inner, status) = Inner::new_with_status();
            Self {
                inner: inner.map(Arc::new),
                init_status: status,
            }
        }

        pub fn connecting_process(&self, session: &Session) -> Option<super::ConnectingProcess> {
            self.inner.as_ref()?.lookup_session(session)
        }

        pub fn is_available(&self) -> bool {
            self.inner.is_some()
        }

        pub fn init_status(&self) -> &str {
            &self.init_status
        }

        pub fn tcp_connector(
            &self,
            local: std::net::SocketAddr,
            remote: std::net::SocketAddr,
        ) -> super::ConnectorLookup {
            match self.inner.as_ref() {
                Some(inner) => inner.tcp_connector(local, remote),
                None => super::ConnectorLookup::Unmeasured("eBPF not loaded"),
            }
        }
    }

    static INSTANCE: OnceCell<FlodbaddL7Ebpf> = OnceCell::new();

    // Global accessor – lazily initialises on first use
    pub fn global() -> &'static FlodbaddL7Ebpf {
        INSTANCE.get_or_init(|| FlodbaddL7Ebpf::init())
    }

    /// The instance, if something initialised it already; never loads the
    /// program.
    pub fn initialized() -> Option<&'static FlodbaddL7Ebpf> {
        INSTANCE.get()
    }

    /// Get the detailed initialization status message
    pub fn get_init_status() -> &'static str {
        global().init_status()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sessions::Protocol;
        use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        /// What loading `object` asks of the kernel's BTF, and how the load
        /// ends. aya asks for it exactly when the object has relocations.
        #[cfg(L7_EBPF_EMBEDDED)]
        fn load_without_btf(object: &[u8]) -> (bool, Result<Ebpf, aya::EbpfError>) {
            let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = Arc::clone(&asked);
            let types_known = 0u32;
            let loaded = EbpfLoader::new()
                .btf_source(move |_| {
                    seen.store(true, std::sync::atomic::Ordering::Relaxed);
                    Err(aya::EbpfError::NoBTF)
                })
                .override_global("kernel_types", &types_known, true)
                .load(object);
            (asked.load(std::sync::atomic::Ordering::Relaxed), loaded)
        }

        /// The object for a kernel without BTF is the object with the length
        /// of its relocation table at 0, so its programs and its maps are the
        /// same, and aya then loads it without asking for the kernel's BTF.
        #[cfg(L7_EBPF_EMBEDDED)]
        #[test]
        fn the_object_without_relocations_is_the_same_object() {
            let copy = without_relocations(EBPF_OBJECT).expect("the object is read");
            assert_eq!(copy.len(), EBPF_OBJECT.len());
            let section = elf_section(EBPF_OBJECT, b".BTF.ext").expect("it has relocations");
            let length = section.start + 28..section.start + 32;
            let differs: Vec<usize> = (0..copy.len())
                .filter(|at| copy[*at] != EBPF_OBJECT[*at])
                .collect();
            assert!(!differs.is_empty(), "the object had relocations");
            assert!(differs.iter().all(|at| length.contains(at)), "{differs:?}");
            assert_eq!(copy[length], [0; 4]);

            let (asked, loaded) = load_without_btf(EBPF_OBJECT);
            assert!(asked, "the object itself needs the kernel's types");
            assert!(matches!(loaded, Err(aya::EbpfError::NoBTF)));
            let (asked, loaded) = load_without_btf(&copy);
            assert!(!asked, "the copy does not");
            match loaded {
                Ok(bpf) => {
                    assert!(bpf.program("minimal_probe").is_some());
                    assert!(bpf.map("l7_connections").is_some());
                }
                // Not root: the object is read, and the kernel refuses it.
                Err(aya::EbpfError::MapError(_))
                | Err(aya::EbpfError::BtfError(aya::BtfError::LoadError { .. })) => {}
                Err(e) => panic!("the copy is not read: {e}"),
            }
        }

        /// Anything else than the object is refused, never cut or changed.
        #[test]
        fn what_is_not_an_object_has_no_relocations_to_take_out() {
            assert!(without_relocations(&[]).is_err());
            assert!(without_relocations(b"\x7fELF\x02\x01").is_err());
            assert!(without_relocations(&[0u8; 4096]).is_err());
            let mut headers_outside = vec![0u8; 256];
            headers_outside[..6].copy_from_slice(b"\x7fELF\x02\x01");
            headers_outside[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
            headers_outside[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
            headers_outside[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes());
            assert!(without_relocations(&headers_outside).is_err());
        }

        /// One record, read with the kernel's types and without: the time
        /// beside a pid is the process's start, or a moment at which it ran.
        #[test]
        fn a_time_is_a_start_or_a_moment_by_the_sensors_state() {
            let pid = std::process::id();
            let start_ms = crate::process_events::process_start_ms(pid);
            let mut now = nix::libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: a valid out pointer for the call's duration.
            unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_BOOTTIME, &mut now) };
            let later_ns = (now.tv_sec as u64 + 100) * 1_000_000_000 + now.tv_nsec as u64;
            let mut info: ProcessInfo = Zeroable::zeroed();
            info.pid = pid;
            info.process_start_ns = later_ns;

            let known = connecting_process_from_info(&info, KernelTypes::Known);
            assert_ne!(
                known.l7.start_time,
                start_ms.unwrap() / 1_000,
                "another process's start"
            );
            assert_eq!(known.l7.parent_pid, None, "the program read none");

            let unknown = connecting_process_from_info(&info, KernelTypes::Unknown);
            if crate::linux_process::in_initial_namespaces() {
                assert_eq!(Some(unknown.l7.start_time), start_ms.map(|ms| ms / 1_000));
                assert_eq!(
                    unknown.l7.parent_pid,
                    Some(std::os::unix::process::parent_id()),
                    "its parent now"
                );
            } else {
                assert_eq!(unknown.l7.start_time, 0, "/proc is not compared");
            }

            // A moment before the process started is another process's.
            info.process_start_ns = 1;
            let before = connecting_process_from_info(&info, KernelTypes::Unknown);
            assert_eq!(before.l7.start_time, 0);
            assert_eq!(before.l7.parent_pid, None);
        }

        /// A view counts only when the lookup that wrote it was taken at or
        /// after the read began and its image was read: a view an earlier
        /// lookup left in the map says nothing about this read.
        #[test]
        fn an_image_view_counts_only_from_a_lookup_since_the_read_began() {
            let view = ImageView {
                image_ino: 77,
                seen_ns: 1_000,
                image_dev: 2_049,
                image_gen: 9,
                image_valid: 1,
                image_pad: 0,
            };
            let seen = crate::process_events::ImageIdentity {
                inode: 77,
                device: 2_049,
                generation: 9,
            };
            assert_eq!(view.identity_since(1_000), Some(seen));
            assert_eq!(view.identity_since(999), Some(seen));
            assert_eq!(view.identity_since(1_001), None, "an older lookup");
            let unread = ImageView {
                image_valid: 0,
                ..view
            };
            assert_eq!(unread.identity_since(0), None, "an image not read");
        }

        /// The identity rides after the text slot: inode, device, generation,
        /// then whether it was read.
        #[test]
        fn a_process_event_carries_its_image_identity_after_the_text() {
            let mut bytes = vec![0u8; PROC_EVENT_LEN];
            bytes[PROC_EVENT_TEXT_END..PROC_EVENT_TEXT_END + 8]
                .copy_from_slice(&1_310_877u64.to_ne_bytes());
            bytes[PROC_EVENT_TEXT_END + 8..PROC_EVENT_TEXT_END + 12]
                .copy_from_slice(&2_049u32.to_ne_bytes());
            bytes[PROC_EVENT_TEXT_END + 12..PROC_EVENT_TEXT_END + 16]
                .copy_from_slice(&41u32.to_ne_bytes());
            assert_eq!(event_image_identity(&bytes), None, "not read");
            bytes[PROC_EVENT_TEXT_END + 16..PROC_EVENT_TEXT_END + 20]
                .copy_from_slice(&1u32.to_ne_bytes());
            assert_eq!(
                event_image_identity(&bytes),
                Some(crate::process_events::ImageIdentity {
                    inode: 1_310_877,
                    device: 2_049,
                    generation: 41,
                })
            );
            assert_eq!(event_image_identity(&bytes[..PROC_EVENT_LEN - 1]), None);
        }

        /// The starts, the requester's uid and its parent ride after the
        /// identity; a record without them says nothing of its processes.
        #[test]
        fn a_process_event_carries_the_starts_of_its_processes() {
            let mut bytes = vec![0u8; PROC_EVENT_LEN];
            let mut put = |at: usize, value: &[u8]| {
                bytes[PROC_EVENT_TEXT_END + at..PROC_EVENT_TEXT_END + at + value.len()]
                    .copy_from_slice(value)
            };
            put(20, &1_000u32.to_ne_bytes());
            put(24, &7_770_000_123u64.to_ne_bytes());
            put(32, &3_330_000_456u64.to_ne_bytes());
            put(40, &4_242u32.to_ne_bytes());
            assert_eq!(
                EventProcesses::of(&bytes),
                Some(EventProcesses {
                    requester_uid: 1_000,
                    start_ns: 7_770_000_123,
                    ppid_start_ns: 3_330_000_456,
                    requester_ppid: 4_242,
                })
            );
            assert_eq!(EventProcesses::of(&bytes[..PROC_EVENT_LEN - 1]), None);
        }

        /// Connections are retired at TCP_CLOSE: out of the live map (which
        /// used to keep every connection ever made and stop accepting new
        /// ones at 65,536), yet still resolvable from the closed-connection
        /// LRU for a lookup that comes after the close. Needs root and a
        /// kernel that attaches the kprobes (the Linux CI job, a Linux VM);
        /// skips elsewhere.
        #[test]
        fn closed_connections_leave_the_live_map_and_stay_resolvable() {
            let Some(inner) = global().inner.as_ref() else {
                println!("Skipping: eBPF not available ({})", global().init_status());
                return;
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            const CONNECTIONS: usize = 64;
            let acceptor = std::thread::spawn(move || {
                for _ in 0..CONNECTIONS {
                    let (stream, _) = listener.accept().unwrap();
                    drop(stream);
                }
            });

            // Hold every connection open first: established rows are live.
            let mut streams = Vec::new();
            let mut sessions = Vec::new();
            for _ in 0..CONNECTIONS {
                let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
                let local = stream.local_addr().unwrap();
                sessions.push(Session {
                    protocol: Protocol::TCP,
                    src_ip: local.ip(),
                    src_port: local.port(),
                    dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    dst_port: port,
                });
                streams.push(stream);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while sessions.iter().any(|s| !inner.live_contains(s)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            let live = sessions.iter().filter(|s| inner.live_contains(s)).count();
            assert_eq!(
                live, CONNECTIONS,
                "established connections are in the live map"
            );
            // The kprobes record the tgid in the kernel's initial PID
            // namespace. In a container (the CI container jobs) this process
            // has another pid there: the exact pid is checked only in the
            // initial namespace, and everywhere every connection must name
            // one and the same process.
            let own_pid = in_initial_namespaces().then(std::process::id);
            let mut attributed = std::collections::BTreeSet::new();
            for session in &sessions {
                let connecting = inner
                    .lookup_session(session)
                    .expect("live connection resolves");
                let l7 = &connecting.l7;
                match own_pid {
                    Some(own) => {
                        assert_eq!(l7.pid, own, "attributed to the connecting process");
                        // By its start as `/proc` shows it, and by its
                        // parent's.
                        #[cfg(feature = "packetcapture")]
                        {
                            let process = connecting.process.expect("the start is read");
                            assert!(process.is_live(), "this process's start: {process:?}");
                            let parent = connecting.parent.expect("the parent's start is read");
                            assert_eq!(parent.pid(), std::os::unix::process::parent_id());
                            assert!(parent.is_live(), "the parent's start: {parent:?}");
                        }
                        assert_eq!(
                            Some(l7.start_time),
                            crate::process_events::process_start_ms(own).map(|ms| ms / 1_000)
                        );
                    }
                    None => assert_ne!(l7.pid, 0, "attributed to a process"),
                }
                attributed.insert(l7.pid);
            }
            assert_eq!(
                attributed.len(),
                1,
                "every connection attributed to the connecting process: {attributed:?}"
            );

            // Close them: the acceptor closes its side, then ours go through
            // FIN / TIME_WAIT, which is where the kernel sets TCP_CLOSE.
            drop(streams);
            acceptor.join().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while sessions.iter().any(|s| inner.live_contains(s)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            let still_live = sessions.iter().filter(|s| inner.live_contains(s)).count();
            assert_eq!(still_live, 0, "closed connections left the live map");
            for session in &sessions {
                assert!(
                    inner.closed_contains(session),
                    "retired row kept: {session:?}"
                );
                let l7 = inner
                    .lookup_session(session)
                    .expect("closed connection still resolves");
                assert!(
                    attributed.contains(&l7.l7.pid),
                    "closed connection keeps its process"
                );
            }
        }

        use crate::linux_process::in_initial_namespaces;
    }
}

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
mod linux {
    #![allow(dead_code)] // These stubs exist for API completeness on non-Linux platforms
    use super::*;

    pub struct FlodbaddL7Ebpf;
    impl FlodbaddL7Ebpf {
        pub fn connecting_process(&self, _session: &Session) -> Option<super::ConnectingProcess> {
            None
        }

        pub fn is_available(&self) -> bool {
            false
        }

        pub fn init_status(&self) -> &str {
            "Not available: eBPF requires Linux with 'ebpf' feature"
        }
    }

    pub fn global() -> &'static FlodbaddL7Ebpf {
        static INSTANCE: FlodbaddL7Ebpf = FlodbaddL7Ebpf {};
        &INSTANCE
    }

    /// Stub for non-Linux platforms
    pub fn get_init_status() -> &'static str {
        global().init_status()
    }
}

/// What the eBPF program recorded of a TCP connection's connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorLookup {
    /// The process that called `connect` for this end, and when (Unix
    /// milliseconds; `None` when the clocks could not be read).
    Found {
        pid: u32,
        connected_at_ms: Option<u64>,
    },
    /// The program runs with its connect probe and holds no connector of
    /// this end: the connection was established before the program
    /// attached, it is not this host's, or its row was filed from another
    /// context than the connect call.
    NotFound,
    /// No record can be read: the program is not loaded (or not built), or
    /// the connect probe of this family did not attach.
    Unmeasured(&'static str),
}

/// The connector of the established TCP connection whose local end is
/// `local` and remote end `remote`, as the eBPF program recorded it. Reads
/// only a program something else loaded: it never loads one.
pub fn tcp_connector(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> ConnectorLookup {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        match linux::initialized() {
            Some(ebpf) => ebpf.tcp_connector(local, remote),
            None => ConnectorLookup::Unmeasured("eBPF not loaded"),
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        let _ = (local, remote);
        ConnectorLookup::Unmeasured("eBPF not built")
    }
}

/// Whether something loaded the program already (never loads it).
pub fn is_loaded() -> bool {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        linux::initialized().is_some_and(|ebpf| ebpf.is_available())
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        false
    }
}

/// The process that connected a session, as the eBPF program recorded it.
#[derive(Debug, Clone)]
pub(crate) struct ConnectingProcess {
    /// What the record holds: the pids, the uid and the name of the thread
    /// that connected (in place of the image, which the kernel side cannot
    /// name).
    pub(crate) l7: SessionL7,
    /// The process and its parent at the connect, by their starts: what is
    /// read from `/proc` for the session is theirs, or is not taken. `None`:
    /// the start was not read, and nothing can be.
    #[cfg(all(target_os = "linux", feature = "packetcapture"))]
    pub(crate) process: Option<crate::linux_process::ProcessRef>,
    #[cfg(all(target_os = "linux", feature = "packetcapture"))]
    pub(crate) parent: Option<crate::linux_process::ProcessRef>,
}

/// The process that connected `session`; `None` without the eBPF program or
/// without a record of the session.
pub(crate) fn connecting_process(session: &Session) -> Option<ConnectingProcess> {
    linux::global().connecting_process(session)
}

/// Public helper that the rest of the codebase can call to attempt an eBPF-based
/// resolution. It is **always** present on all platforms and simply returns
/// `None` if the functionality is not available.
pub fn get_l7_for_session(session: &Session) -> Option<SessionL7> {
    connecting_process(session).map(|connecting| connecting.l7)
}

/// Returns `true` if the eBPF helper was successfully initialised and is ready
/// for look-ups.  On non-Linux platforms or when the helper failed to load it
/// always returns `false`.
pub fn is_available() -> bool {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        linux::global().is_available()
    }

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        false
    }
}

/// Returns true if eBPF is not just available but actually has kprobes attached
/// and is fully functional. This is useful for tests that need to know if eBPF
/// will actually capture traffic, not just if the object was embedded.
pub fn is_fully_functional() -> bool {
    if !is_available() {
        return false;
    }
    // Check if the status indicates kprobes are attached
    let status = ebpf_support();
    status.contains("kprobe attached")
}

/// Initialize and log the eBPF status. Call this at capture start to get
/// early feedback about eBPF availability.
pub fn init_and_log_status() {
    let available = is_available();
    if available {
        info!(
            "eBPF L7 resolution helper is ENABLED - network sessions will be resolved via kernel"
        );
    } else {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            tracing::warn!(
                "eBPF L7 resolution helper is DISABLED - falling back to /proc-based resolution"
            );
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            info!(
                "eBPF L7 resolution not available on this platform (non-Linux or feature disabled)"
            );
        }
    }
}

/// Returns a detailed string describing eBPF support status.
/// This includes the actual result of attempting to load and use the eBPF module.
pub fn ebpf_support() -> String {
    #[cfg(not(target_os = "linux"))]
    {
        return "Not supported: eBPF requires Linux".to_string();
    }

    #[cfg(all(target_os = "linux", not(feature = "ebpf")))]
    {
        return "Not enabled: compiled without 'ebpf' feature flag".to_string();
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        // Trigger initialization if not already done and get the status
        // This will actually attempt to load the eBPF program
        linux::get_init_status().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::{Protocol, Session};
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn test_ebpf_lookup_returns_none_without_kernel_support() {
        let session = Session {
            protocol: Protocol::TCP,
            src_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            src_port: 12345,
            dst_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            dst_port: 80,
        };
        // On most CI hosts eBPF program will not be loaded – expect None.
        assert!(get_l7_for_session(&session).is_none());
    }
}
