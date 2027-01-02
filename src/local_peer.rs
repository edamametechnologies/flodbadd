// The processes behind a local TCP connection: which processes hold the
// client end of a loopback connection a local server accepted, and the live
// parent chain of a process.
//
// A server that answers local clients reads its callers from here. This
// module only observes: nothing in it blocks, authorises or calls out. Each
// answer says what could not be measured: a resolver that cannot look
// answers `Unmeasured`, never an empty "nobody", and a chain that stops
// before the system's first process says why.
//
// Holders, per platform:
// - Linux: every process with a descriptor on the client end's socket (its
//   inode in `/proc/net/tcp*`, the descriptors in `/proc/<pid>/fd`). A
//   socket a process handed to a child (an inherited descriptor) lists both.
// - macOS: every process with a descriptor on a socket whose endpoints are
//   the client end's (libproc's socket descriptors, the sweep the session
//   attribution uses). The sweep sees the processes this process may
//   inspect: all of them as root (the daemon, the helper).
// - Windows: the socket's owner in the TCP table, the process that created
//   the socket. A child it handed the socket to calls as the owner, and an
//   owner that exited is listed without a start (whether or not a handle
//   still keeps its process object readable).
//
// The server's end of the connection (the accepted socket) has the client
// end's endpoints reversed, so it is never a holder; a server that called
// itself holds the client end too, and is listed. On macOS a socket is made
// close-on-exec just after it is created, not with it: a process that starts
// a child while it connects can hand the connection to that child, which is
// then listed as well.
//
// Holders change during a connection's life (a socket can be handed to
// another process and the first holder's copy closed), so a server reads
// them when it accepts the connection, before the client can complete the
// handshake that lets it send a call, and keeps every holder it saw
// (`AcceptedPeer`).
//
// Holders change between reads, so the kernel's own record of the client
// end is read with them (`KernelRecord`):
// - macOS: the socket's last-I/O process and its effective process
//   (`so_last_pid`, `so_e_pid` in the `net.inet.tcp.pcblist_n` table, as
//   `netstat -anv` reads them). `connect` sets the last owner, and each
//   read or write by another process moves it. The layout is checked once
//   per process against a connection of its own; a layout that does not
//   check reads unmeasured. A reader without `netstat`'s entitlement is
//   served its own sockets alone on some releases when it is not root: the
//   record then reads unmeasured ("table not served").
// - Linux: the process that called `connect`, as the L7 eBPF program
//   records it at `tcp_v4_connect` / `tcp_v6_connect` (with the time of the
//   call) and files it under the connection's addresses
//   (`l7_ebpf::tcp_connector`). Read only from a program something else
//   loaded; a connection established before the program attached, or filed
//   without its connect call, has no record.
// - Windows: the socket's owner in the TCP table (its creator), the
//   process the holders name already.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// A process holding the client end of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHolder {
    pub pid: u32,
    /// Its start as [`crate::process_events::process_start_ms`] reads it.
    /// `None`: the process is gone or could not be read (unmeasured).
    pub start_ms: Option<u64>,
    /// Its image path; `None` when it could not be read.
    pub image: Option<String>,
}

/// What the resolver found of the client end of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PeerLookup {
    /// The client end, with the processes holding it. Empty: the end is in
    /// the socket table and no process this one can see holds it (every
    /// holder exited, or they run in another pid namespace).
    Found { holders: Vec<PeerHolder> },
    /// The client end is not in the socket table this process reads: it
    /// closed, or it lives in another network namespace (macOS: or its
    /// holders could not be inspected).
    NotFound,
    /// The resolver could not look: not built in, a platform without one, a
    /// peer that is not on the loopback, a socket table that could not be
    /// read.
    Unmeasured { reason: String },
}

impl PeerLookup {
    fn unmeasured(reason: &str) -> Self {
        PeerLookup::Unmeasured {
            reason: reason.to_string(),
        }
    }
}

/// An address as the socket tables compare it: an IPv4 address mapped
/// into IPv6 (a dual-stack socket's view of an IPv4 peer) read as IPv4.
fn normalized(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), address.port()),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

/// Whether a socket with endpoints (`local`, `remote`) is the client end of
/// the connection whose server end is `server_local` and whose peer is
/// `peer`.
#[cfg(any(
    test,
    target_os = "linux",
    target_os = "macos",
    all(feature = "caller-lookup", target_os = "windows")
))]
fn is_client_end(
    local: SocketAddr,
    remote: SocketAddr,
    server_local: SocketAddr,
    peer: SocketAddr,
) -> bool {
    normalized(local) == normalized(peer) && normalized(remote) == normalized(server_local)
}

/// The processes holding the client end of the loopback TCP connection a
/// server accepted on `server_local` from `peer` (the accepted socket's
/// local and remote addresses), as they are now.
pub fn resolve_loopback_peer(server_local: SocketAddr, peer: SocketAddr) -> PeerLookup {
    if !normalized(peer).ip().is_loopback() || !normalized(server_local).ip().is_loopback() {
        return PeerLookup::unmeasured("not a loopback connection");
    }
    resolve_platform(normalized(server_local), normalized(peer))
}

/// The role in which the kernel names a process for the client end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelRole {
    /// macOS: the process that last did I/O on the socket (`connect`
    /// included).
    LastIo,
    /// macOS: the socket's effective process (a socket delegated to
    /// another process), when it is not the last-I/O one.
    Effective,
    /// Linux: the process that called `connect`.
    Connector,
    /// Windows: the socket's owner in the TCP table (its creator).
    Owner,
}

/// A process the kernel names for the client end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelNamed {
    pub pid: u32,
    pub role: KernelRole,
    /// Its start as [`crate::process_events::process_start_ms`] reads it;
    /// `None` when no process holds the pid now (or it could not be read).
    pub start_ms: Option<u64>,
    pub image: Option<String>,
}

/// What the kernel records of the client end, besides its holders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum KernelRecord {
    /// The processes the kernel names (one at least).
    Named { processes: Vec<KernelNamed> },
    /// The record was read and holds nothing for this end: no such socket
    /// (macOS, Windows), or no connector filed for it (Linux: a connection
    /// established before the program attached).
    NotFound,
    /// The record could not be read: not built, a platform without one, the
    /// table refused, the program not loaded or its connect probe not
    /// attached, a peer off the loopback.
    Unmeasured { reason: String },
}

impl KernelRecord {
    fn unmeasured(reason: &str) -> Self {
        KernelRecord::Unmeasured {
            reason: reason.to_string(),
        }
    }
}

/// One read of a connection's client end: its holders and the kernel's
/// record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRead {
    pub holders: PeerLookup,
    pub kernel: KernelRecord,
}

/// Read the client end of the loopback connection a server accepted on
/// `server_local` from `peer`: the kernel's record first, then the holders.
pub fn read_peer(server_local: SocketAddr, peer: SocketAddr) -> PeerRead {
    PeerRead {
        kernel: kernel_client_record(server_local, peer),
        holders: resolve_loopback_peer(server_local, peer),
    }
}

/// The kernel's record of the client end of the loopback TCP connection a
/// server accepted on `server_local` from `peer`.
pub fn kernel_client_record(server_local: SocketAddr, peer: SocketAddr) -> KernelRecord {
    kernel_client_records(&[(server_local, peer)])
        .pop()
        .unwrap_or_else(|| KernelRecord::unmeasured("no record read"))
}

/// The kernel's records of the client ends of loopback TCP connections a
/// server accepted, one per (`server_local`, `peer`) pair, in order. The
/// socket table is read once for the whole batch (macOS, Windows) and each
/// process it names is read once, so a check of many connections costs one
/// table read, not one per connection.
pub fn kernel_client_records(pairs: &[(SocketAddr, SocketAddr)]) -> Vec<KernelRecord> {
    let mut batch = KernelBatch::new();
    pairs
        .iter()
        .map(|(server_local, peer)| {
            let (server_local, peer) = (normalized(*server_local), normalized(*peer));
            if !peer.ip().is_loopback() || !server_local.ip().is_loopback() {
                return KernelRecord::unmeasured("not a loopback connection");
            }
            batch.record(server_local, peer)
        })
        .collect()
}

/// Why the processes an accepted connection names cannot settle its caller:
/// whatever they are, the caller is not identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unresolved {
    /// A read found no holder: the end was not in the table, or every
    /// descriptor on it was in flight between processes.
    Holderless,
    /// A read of the holders could not look.
    HoldersUnmeasured,
    /// A read of the kernel's record found none or could not look.
    KernelRecordMissing,
    /// A process named started after the accept: it took a freed pid, and
    /// is not the process that connected.
    StartedAfterAccept,
    /// A process named holds no pid now, or its start could not be read.
    Gone,
}

impl Unresolved {
    pub fn as_str(self) -> &'static str {
        match self {
            Unresolved::Holderless => "holderless",
            Unresolved::HoldersUnmeasured => "holders_unmeasured",
            Unresolved::KernelRecordMissing => "kernel_record_missing",
            Unresolved::StartedAfterAccept => "started_after_accept",
            Unresolved::Gone => "gone",
        }
    }
}

/// One accepted connection over its life: the read taken when the server
/// accepted it, and every process any later read found, among the holders
/// and in the kernel's record. Nothing is dropped: a client that wrote its
/// call, handed its socket to another process and closed its own copy is
/// no holder when the call is read, but it was one at accept, or the
/// kernel's record names it, and the connection keeps it. A read that could
/// not settle the caller (no holder, no kernel record, a read that could
/// not look) is counted, and the counts never go down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedPeer {
    /// The accepted socket's local address.
    pub server_local: SocketAddr,
    /// The accepted socket's remote address (the client end).
    pub peer: SocketAddr,
    /// When the connection was accepted (milliseconds since the Unix epoch).
    pub accepted_at_ms: u64,
    /// The holders read at accept.
    pub at_accept: PeerLookup,
    /// The kernel's record read at accept.
    pub kernel_at_accept: KernelRecord,
    /// Every holder any read found, in the order first seen, each (pid,
    /// start) once.
    pub holders: Vec<PeerHolder>,
    /// Every process the kernel's record named in any read, in the order
    /// first seen, each (pid, start) once.
    pub kernel_named: Vec<KernelNamed>,
    /// The reads of the holders that could not look (`Unmeasured`), the one
    /// at accept included.
    pub unmeasured_reads: u32,
    /// The reads of the holders that found none (`NotFound`, or `Found`
    /// with no holder: the end's descriptors in flight between processes),
    /// the one at accept included.
    pub holderless_reads: u32,
    /// The reads of the kernel's record that found none or could not look.
    pub kernel_record_missing_reads: u32,
}

impl AcceptedPeer {
    /// Read a connection the server has just accepted. Called in the accept
    /// path, before the server answers the client's first handshake
    /// message: until then the client cannot send a call.
    pub fn read_at_accept(server_local: SocketAddr, peer: SocketAddr) -> Self {
        Self::from_read_at_accept(
            server_local,
            peer,
            crate::process_events::now_ms(),
            read_peer(server_local, peer),
        )
    }

    /// An accepted connection from a read taken at `accepted_at_ms`.
    pub fn from_read_at_accept(
        server_local: SocketAddr,
        peer: SocketAddr,
        accepted_at_ms: u64,
        at_accept: PeerRead,
    ) -> Self {
        let mut accepted = Self {
            server_local,
            peer,
            accepted_at_ms,
            at_accept: at_accept.holders.clone(),
            kernel_at_accept: at_accept.kernel.clone(),
            holders: Vec::new(),
            kernel_named: Vec::new(),
            unmeasured_reads: 0,
            holderless_reads: 0,
            kernel_record_missing_reads: 0,
        };
        accepted.note(&at_accept);
        accepted
    }

    /// Read the connection again (at a later call): what is found now joins
    /// what was kept, nothing leaves. Returns this read.
    pub fn read_again(&mut self) -> PeerRead {
        let read = read_peer(self.server_local, self.peer);
        self.note(&read);
        read
    }

    /// Fold one read in.
    pub fn note(&mut self, read: &PeerRead) {
        self.note_holders(&read.holders);
        self.note_kernel(&read.kernel);
    }

    /// Fold one read of the holders in.
    pub fn note_holders(&mut self, lookup: &PeerLookup) {
        match lookup {
            PeerLookup::Found { holders } => {
                if holders.is_empty() {
                    self.holderless_reads = self.holderless_reads.saturating_add(1);
                }
                for holder in holders {
                    let seen = self
                        .holders
                        .iter()
                        .any(|kept| kept.pid == holder.pid && kept.start_ms == holder.start_ms);
                    if !seen {
                        self.holders.push(holder.clone());
                    }
                }
            }
            PeerLookup::NotFound => {
                self.holderless_reads = self.holderless_reads.saturating_add(1);
            }
            PeerLookup::Unmeasured { .. } => {
                self.unmeasured_reads = self.unmeasured_reads.saturating_add(1);
            }
        }
    }

    /// Fold one read of the kernel's record in.
    pub fn note_kernel(&mut self, record: &KernelRecord) {
        match record {
            KernelRecord::Named { processes } => {
                if processes.is_empty() {
                    self.kernel_record_missing_reads =
                        self.kernel_record_missing_reads.saturating_add(1);
                }
                for named in processes {
                    let seen = self
                        .kernel_named
                        .iter()
                        .any(|kept| kept.pid == named.pid && kept.start_ms == named.start_ms);
                    if !seen {
                        self.kernel_named.push(named.clone());
                    }
                }
            }
            KernelRecord::NotFound | KernelRecord::Unmeasured { .. } => {
                self.kernel_record_missing_reads =
                    self.kernel_record_missing_reads.saturating_add(1);
            }
        }
    }

    /// Every process the connection named, the kernel's first, each (pid,
    /// start) once: what the caller's class is read from.
    pub fn processes(&self) -> Vec<(u32, Option<u64>, Option<String>)> {
        let mut processes: Vec<(u32, Option<u64>, Option<String>)> = Vec::new();
        let named = self
            .kernel_named
            .iter()
            .map(|named| (named.pid, named.start_ms, named.image.clone()));
        let held = self
            .holders
            .iter()
            .map(|holder| (holder.pid, holder.start_ms, holder.image.clone()));
        for (pid, start_ms, image) in named.chain(held) {
            if !processes
                .iter()
                .any(|(kept, kept_start, _)| *kept == pid && *kept_start == start_ms)
            {
                processes.push((pid, start_ms, image));
            }
        }
        processes
    }

    /// Why the processes named cannot settle the caller, if they cannot: a
    /// read that found no holder or no kernel record or could not look, a
    /// process that started after the accept, one that holds no pid now.
    /// `None`: every read found its holders and the kernel's record, and
    /// every process named was running before the accept.
    pub fn unresolved(&self) -> Option<Unresolved> {
        if self.holderless_reads > 0 {
            return Some(Unresolved::Holderless);
        }
        if self.unmeasured_reads > 0 {
            return Some(Unresolved::HoldersUnmeasured);
        }
        if self.kernel_record_missing_reads > 0 || self.kernel_named.is_empty() {
            return Some(Unresolved::KernelRecordMissing);
        }
        let processes = self.processes();
        if processes.iter().any(|(_, start_ms, _)| start_ms.is_none()) {
            return Some(Unresolved::Gone);
        }
        let started_after = |start_ms: &Option<u64>| {
            start_ms.is_some_and(|start| {
                start
                    > self
                        .accepted_at_ms
                        .saturating_add(EXPECTED_START_TOLERANCE_MS)
            })
        };
        if processes
            .iter()
            .any(|(_, start_ms, _)| started_after(start_ms))
        {
            return Some(Unresolved::StartedAfterAccept);
        }
        None
    }
}

#[cfg(all(feature = "caller-lookup", target_os = "linux"))]
fn resolve_platform(server_local: SocketAddr, peer: SocketAddr) -> PeerLookup {
    let mut readable = false;
    let mut inode = None;
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        readable = true;
        for line in text.lines().skip(1) {
            let Some(row) = parse_proc_net_tcp_line(line) else {
                continue;
            };
            if is_client_end(row.local, row.remote, server_local, peer) {
                inode = Some(row.inode);
                break;
            }
        }
        if inode.is_some() {
            break;
        }
    }
    if !readable {
        return PeerLookup::unmeasured("socket table unreadable");
    }
    let Some(inode) = inode else {
        return PeerLookup::NotFound;
    };
    // A socket no process holds any more (closing, in TIME_WAIT) carries
    // inode 0.
    if inode == 0 {
        return PeerLookup::Found {
            holders: Vec::new(),
        };
    }
    let target = format!("socket:[{inode}]");
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return PeerLookup::unmeasured("process table unreadable");
    };
    let mut holders = Vec::new();
    for process in processes.flatten() {
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(descriptors) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let holds = descriptors.flatten().any(|descriptor| {
            std::fs::read_link(descriptor.path())
                .map(|link| link.to_string_lossy() == target)
                .unwrap_or(false)
        });
        if holds {
            holders.push(holder(pid));
        }
    }
    holders.sort_by_key(|holder| holder.pid);
    PeerLookup::Found { holders }
}

#[cfg(all(feature = "caller-lookup", target_os = "macos"))]
fn resolve_platform(server_local: SocketAddr, peer: SocketAddr) -> PeerLookup {
    let mut holders = Vec::new();
    for pid in crate::l7_macos::list_all_pids() {
        let holds = crate::l7_macos::scan_process_sockets(pid)
            .iter()
            .any(|entry| {
                entry.protocol == crate::sessions::Protocol::TCP
                    && is_client_end(
                        SocketAddr::new(entry.local_ip, entry.local_port),
                        SocketAddr::new(entry.remote_ip, entry.remote_port),
                        server_local,
                        peer,
                    )
            });
        if holds {
            holders.push(holder(pid));
        }
    }
    if holders.is_empty() {
        return PeerLookup::NotFound;
    }
    holders.sort_by_key(|holder| holder.pid);
    PeerLookup::Found { holders }
}

#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn resolve_platform(server_local: SocketAddr, peer: SocketAddr) -> PeerLookup {
    let sockets = match windows_tcp_sockets() {
        Ok(sockets) => sockets,
        Err(_) => return PeerLookup::unmeasured("socket table unreadable"),
    };
    let Some(pids) = windows_client_end_owners(&sockets, server_local, peer) else {
        return PeerLookup::NotFound;
    };
    let mut holders: Vec<PeerHolder> = pids.into_iter().map(holder).collect();
    holders.sort_by_key(|holder| holder.pid);
    PeerLookup::Found { holders }
}

/// The TCP table, IPv4 and IPv6: a dual-mode IPv6 client socket connected to
/// an IPv4 server is in the IPv6 table, under the mapped address.
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn windows_tcp_sockets() -> Result<Vec<netstat2::SocketInfo>, netstat2::error::Error> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags};
    get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP,
    )
}

/// The owners of the client end of (`server_local`, `peer`) in the TCP
/// table, by pid, sorted and unique; `None` when the table has no such
/// socket. Pid 0 owns a connection in TIME_WAIT, and a connection the
/// kernel itself holds is the System process's (pid 4): no process of the
/// user's, so no owner.
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn windows_client_end_owners(
    sockets: &[netstat2::SocketInfo],
    server_local: SocketAddr,
    peer: SocketAddr,
) -> Option<Vec<u32>> {
    use netstat2::ProtocolSocketInfo;
    let socket = sockets
        .iter()
        .find(|socket| match &socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => is_client_end(
                SocketAddr::new(tcp.local_addr, tcp.local_port),
                SocketAddr::new(tcp.remote_addr, tcp.remote_port),
                server_local,
                peer,
            ),
            ProtocolSocketInfo::Udp(_) => false,
        })?;
    let mut pids: Vec<u32> = socket
        .associated_pids
        .iter()
        .copied()
        .filter(|pid| *pid != 0 && *pid != WINDOWS_SYSTEM_PID)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    Some(pids)
}

/// The pid of the Windows System process (the kernel's own threads and
/// handles): fixed by the OS.
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
const WINDOWS_SYSTEM_PID: u32 = 4;

/// One batch of kernel record reads: the socket table read at the first
/// pair that needs it, each process named read once.
#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "macos", target_os = "windows")
))]
#[derive(Default)]
struct KernelBatch {
    #[cfg(target_os = "macos")]
    table: Option<Result<pcblist::Table, &'static str>>,
    #[cfg(target_os = "windows")]
    sockets: Option<Result<Vec<netstat2::SocketInfo>, &'static str>>,
    holders: std::collections::HashMap<u32, PeerHolder>,
}

#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "macos", target_os = "windows")
))]
impl KernelBatch {
    fn new() -> Self {
        Self::default()
    }

    /// The process `pid`, read once per batch.
    fn holder(&mut self, pid: u32) -> PeerHolder {
        self.holders
            .entry(pid)
            .or_insert_with(|| holder(pid))
            .clone()
    }

    /// The process `pid` as the record names it in `role` (macOS: Windows
    /// names its owners through their holders).
    #[cfg(target_os = "macos")]
    fn named(&mut self, pid: u32, role: KernelRole) -> KernelNamed {
        let holder = self.holder(pid);
        KernelNamed {
            pid,
            role,
            start_ms: holder.start_ms,
            image: holder.image,
        }
    }
}

/// The kernel's record of the client end on macOS: the `pcblist_n` row of
/// the socket whose local end is `peer` and remote end `server_local`.
#[cfg(all(feature = "caller-lookup", target_os = "macos"))]
impl KernelBatch {
    fn record(&mut self, server_local: SocketAddr, peer: SocketAddr) -> KernelRecord {
        let table = self.table.get_or_insert_with(|| {
            pcblist::layout_checked()?;
            pcblist::read().ok_or("socket table unreadable")
        });
        let table = match table {
            Ok(table) => table,
            Err(why) => return KernelRecord::unmeasured(why),
        };
        let row = match pcblist::record_of(table, server_local, peer, std::process::id()) {
            pcblist::Lookup::Row(row) => row,
            pcblist::Lookup::NotServed => return KernelRecord::unmeasured("table not served"),
            pcblist::Lookup::NotFound => return KernelRecord::NotFound,
        };
        let mut processes = Vec::new();
        for (pid, role) in [
            (row.last_pid, KernelRole::LastIo),
            (row.effective_pid, KernelRole::Effective),
        ] {
            if pid <= 0 {
                continue;
            }
            let pid = pid as u32;
            if processes.iter().any(|named: &KernelNamed| named.pid == pid) {
                continue;
            }
            processes.push(self.named(pid, role));
        }
        if processes.is_empty() {
            return KernelRecord::NotFound;
        }
        KernelRecord::Named { processes }
    }
}

/// One batch of kernel record reads on Linux: a map lookup per pair.
#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "macos", target_os = "windows")
)))]
struct KernelBatch;

#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "macos", target_os = "windows")
)))]
impl KernelBatch {
    fn new() -> Self {
        KernelBatch
    }

    fn record(&mut self, server_local: SocketAddr, peer: SocketAddr) -> KernelRecord {
        kernel_record_platform(server_local, peer)
    }
}

/// The kernel's record of the client end on Linux: its connector, as the L7
/// eBPF program filed it (`l7_ebpf::tcp_connector`).
#[cfg(all(feature = "caller-lookup", target_os = "linux"))]
fn kernel_record_platform(server_local: SocketAddr, peer: SocketAddr) -> KernelRecord {
    match crate::l7_ebpf::tcp_connector(peer, server_local) {
        crate::l7_ebpf::ConnectorLookup::Found {
            pid,
            connected_at_ms,
        } => {
            let mut named = kernel_named(pid, KernelRole::Connector);
            // A process that started after the connect call holds a pid the
            // connector freed: it is not the connector, and reads as gone.
            if let (Some(start), Some(connected)) = (named.start_ms, connected_at_ms) {
                if start > connected.saturating_add(EXPECTED_START_TOLERANCE_MS) {
                    named.start_ms = None;
                }
            }
            KernelRecord::Named {
                processes: vec![named],
            }
        }
        crate::l7_ebpf::ConnectorLookup::NotFound => KernelRecord::NotFound,
        crate::l7_ebpf::ConnectorLookup::Unmeasured(reason) => KernelRecord::unmeasured(reason),
    }
}

/// The kernel's record of the client end on Windows: the socket's owner in
/// the TCP table, the creator of the socket (the holders' own read).
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
impl KernelBatch {
    fn record(&mut self, server_local: SocketAddr, peer: SocketAddr) -> KernelRecord {
        let owners = match self
            .sockets
            .get_or_insert_with(|| windows_tcp_sockets().map_err(|_| "socket table unreadable"))
        {
            Ok(sockets) => windows_client_end_owners(sockets, server_local, peer),
            Err(why) => return KernelRecord::unmeasured(why),
        };
        let Some(pids) = owners else {
            return KernelRecord::NotFound;
        };
        let holders: Vec<PeerHolder> = pids.into_iter().map(|pid| self.holder(pid)).collect();
        kernel_record_of_owners(PeerLookup::Found { holders })
    }
}

/// The kernel's record of a socket's owners on Windows.
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn kernel_record_of_owners(lookup: PeerLookup) -> KernelRecord {
    match lookup {
        PeerLookup::Found { holders } if !holders.is_empty() => KernelRecord::Named {
            processes: holders
                .into_iter()
                .map(|holder| KernelNamed {
                    pid: holder.pid,
                    role: KernelRole::Owner,
                    start_ms: holder.start_ms,
                    image: holder.image,
                })
                .collect(),
        },
        PeerLookup::Found { .. } | PeerLookup::NotFound => KernelRecord::NotFound,
        PeerLookup::Unmeasured { reason } => KernelRecord::Unmeasured { reason },
    }
}

/// No kernel record in this build or on this platform: unmeasured.
#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
fn kernel_record_platform(_server_local: SocketAddr, _peer: SocketAddr) -> KernelRecord {
    KernelRecord::unmeasured("kernel record not built")
}

#[cfg(all(feature = "caller-lookup", target_os = "linux"))]
fn kernel_named(pid: u32, role: KernelRole) -> KernelNamed {
    let holder = holder(pid);
    KernelNamed {
        pid,
        role,
        start_ms: holder.start_ms,
        image: holder.image,
    }
}

/// The TCP sockets as `netstat -anv` reads them on macOS: the
/// `net.inet.tcp.pcblist_n` table, a run of records, each a protocol block
/// (`xinpcb_n`, the endpoints) followed by its socket's (`xsocket_n`, the
/// last-I/O and effective pids) and buffers, every record padded to eight
/// bytes. The layouts are the kernel's (`bsd/netinet/in_pcb.h`,
/// `bsd/sys/socketvar.h`), packed on four bytes (both blocks are 104 bytes
/// long); only their leading fields are read.
#[cfg(target_os = "macos")]
mod pcblist {
    use std::ffi::{c_char, c_int, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    const XSO_SOCKET: u32 = 0x001;
    const XSO_INPCB: u32 = 0x010;
    const INP_IPV4: u8 = 0x1;
    const INP_IPV6: u8 = 0x2;
    /// `struct xinpgen`, at the head and the tail of the table.
    const XINPGEN_LEN: usize = 24;

    /// The leading fields of `struct xinpcb_n`. The address unions are an
    /// `in_addr_4in6` (three padding words, then the IPv4 address) or an
    /// `in6_addr`, both 16 bytes aligned on four. Every field is declared
    /// for the offsets of the ones read.
    #[allow(dead_code)]
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct XInpcbN {
        xi_len: u32,
        xi_kind: u32,
        xi_inpp: u64,
        inp_fport: u16,
        inp_lport: u16,
        inp_ppcb: u64,
        inp_gencnt: u64,
        inp_flags: i32,
        inp_flow: u32,
        inp_vflag: u8,
        inp_ip_ttl: u8,
        inp_ip_p: u8,
        inp_faddr: [u32; 4],
        inp_laddr: [u32; 4],
    }

    /// The leading fields of `struct xsocket_n`, declared for the offsets of
    /// the pids.
    #[allow(dead_code)]
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct XSocketN {
        xso_len: u32,
        xso_kind: u32,
        xso_so: u64,
        so_type: i16,
        so_options: u32,
        so_linger: i16,
        so_state: i16,
        so_pcb: u64,
        xso_protocol: i32,
        xso_family: i32,
        so_qlen: i16,
        so_incqlen: i16,
        so_qlimit: i16,
        so_timeo: i16,
        so_error: u16,
        so_pgid: i32,
        so_oobmark: u32,
        so_uid: u32,
        so_last_pid: i32,
        so_e_pid: i32,
    }

    /// One socket of the table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct PcbRow {
        pub local: SocketAddr,
        pub remote: SocketAddr,
        pub last_pid: i32,
        pub effective_pid: i32,
        /// The account whose credentials created the socket (`so_uid`); a
        /// process that takes the socket over does not change it.
        pub uid: u32,
    }

    /// A read of the table: the sockets served, and how many the header
    /// counts.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(super) struct Table {
        pub rows: Vec<PcbRow>,
        pub counted: u32,
        /// Pairs of blocks that did not check (another pcb, protocol or
        /// family than a TCP socket's): left out.
        pub invalid: u32,
    }

    /// What the table holds of one client end.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Lookup {
        Row(PcbRow),
        NotFound,
        /// The table served this process's own sockets alone (or none)
        /// while its header counts more: another process's end cannot be
        /// found here.
        NotServed,
    }

    /// The row of the client end whose local end is `peer` and remote end
    /// `server_local`.
    pub(super) fn record_of(
        table: &Table,
        server_local: SocketAddr,
        peer: SocketAddr,
        own_pid: u32,
    ) -> Lookup {
        if let Some(row) = table
            .rows
            .iter()
            .find(|row| super::is_client_end(row.local, row.remote, server_local, peer))
        {
            return Lookup::Row(*row);
        }
        let own = own_pid as i32;
        let own_only = table
            .rows
            .iter()
            .all(|row| row.last_pid == own || row.effective_pid == own);
        if table.counted as usize > table.rows.len() && own_only {
            Lookup::NotServed
        } else {
            Lookup::NotFound
        }
    }

    /// The layout checked once per process: a connection of this process's
    /// own, read back from the table, must name this process as its last
    /// I/O. A layout that does not check stays unmeasured for the process's
    /// life; a table that could not be read is checked again next time.
    pub(super) fn layout_checked() -> Result<(), &'static str> {
        static CHECKED: std::sync::OnceLock<Result<(), &'static str>> = std::sync::OnceLock::new();
        if let Some(checked) = CHECKED.get() {
            return *checked;
        }
        match self_check() {
            Some(checked) => *CHECKED.get_or_init(|| checked),
            None => Err("socket table unreadable"),
        }
    }

    /// The account field checked once per process, as [`layout_checked`]
    /// checks the pids: the socket this process creates must carry the
    /// account it acts as. Apart from it, so a system that fills that field
    /// another way leaves the processes readable.
    pub(super) fn account_checked() -> Result<(), &'static str> {
        static CHECKED: std::sync::OnceLock<Result<(), &'static str>> = std::sync::OnceLock::new();
        if let Some(checked) = CHECKED.get() {
            return *checked;
        }
        match own_row_checks(|row| row.uid == own_account()) {
            Some(checked) => *CHECKED.get_or_init(|| checked),
            None => Err("socket table unreadable"),
        }
    }

    /// The account this process acts as.
    pub(super) fn own_account() -> u32 {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { geteuid() }
    }

    /// `None`: the table (or a loopback pair) could not be had.
    fn self_check() -> Option<Result<(), &'static str>> {
        own_row_checks(|_| true)
    }

    /// Whether the row of a connection this process makes to itself names
    /// this process and `holds`; `None` when the table (or a loopback pair)
    /// could not be had.
    fn own_row_checks(holds: impl Fn(&PcbRow) -> bool) -> Option<Result<(), &'static str>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let server = listener.local_addr().ok()?;
        let client = std::net::TcpStream::connect(server).ok()?;
        let local = client.local_addr().ok()?;
        let (_accepted, _) = listener.accept().ok()?;
        let table = read()?;
        let own_pid = std::process::id();
        Some(
            check_own_row(&table, local, server, own_pid).and_then(|()| {
                match record_of(&table, server, local, own_pid) {
                    Lookup::Row(row) if holds(&row) => Ok(()),
                    _ => Err("layout unknown"),
                }
            }),
        )
    }

    /// The self-check's verdict on a table.
    pub(super) fn check_own_row(
        table: &Table,
        local: SocketAddr,
        server: SocketAddr,
        own_pid: u32,
    ) -> Result<(), &'static str> {
        match record_of(table, server, local, own_pid) {
            Lookup::Row(row) if row.last_pid == own_pid as i32 => Ok(()),
            _ => Err("layout unknown"),
        }
    }

    /// The table now; `None` when the system refused it.
    pub(super) fn read() -> Option<Table> {
        let name = c"net.inet.tcp.pcblist_n";
        for _ in 0..4 {
            let mut length: usize = 0;
            // SAFETY: a size query (null buffer), then a read into a buffer
            // of the size given; the name is a C string literal.
            let sized = unsafe {
                sysctlbyname(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if sized != 0 || length == 0 {
                return None;
            }
            // Room for the sockets opened between the two calls.
            let mut buffer = vec![0u8; length + length / 4 + 4096];
            let mut read = buffer.len();
            let status = unsafe {
                sysctlbyname(
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    &mut read,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if status == 0 {
                buffer.truncate(read);
                return Some(parse(&buffer));
            }
            // ENOMEM: the table grew past the buffer; size it again.
        }
        None
    }

    fn item<T: Copy>(buffer: &[u8], at: usize, length: usize) -> Option<T> {
        if length < std::mem::size_of::<T>() || at + std::mem::size_of::<T>() > buffer.len() {
            return None;
        }
        // SAFETY: the bytes are within the buffer (checked above) and every
        // field of `T` is a plain integer, valid for any bit pattern.
        Some(unsafe { std::ptr::read_unaligned(buffer[at..].as_ptr().cast::<T>()) })
    }

    fn address(vflag: u8, words: [u32; 4]) -> Option<IpAddr> {
        let mut bytes = [0u8; 16];
        for (index, word) in words.iter().enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        if vflag & INP_IPV4 != 0 {
            let mut v4 = [0u8; 4];
            v4.copy_from_slice(&bytes[12..16]);
            Some(IpAddr::V4(Ipv4Addr::from(v4)))
        } else if vflag & INP_IPV6 != 0 {
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    /// `IPPROTO_TCP`, `AF_INET`, `AF_INET6` (macOS).
    const TCP: i32 = 6;
    const FAMILIES: [i32; 2] = [2, 30];

    /// The sockets of a `pcblist_n` buffer. A protocol block starts a
    /// socket; the socket block after it gives its pids, and is kept only
    /// when it names the protocol block (`so_pcb`) and is a TCP socket of
    /// an Internet family.
    pub(super) fn parse(buffer: &[u8]) -> Table {
        let mut table = Table::default();
        let Some(head_length) = buffer
            .get(0..4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize)
        else {
            return table;
        };
        table.counted = buffer
            .get(4..8)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        let mut at = round_up(head_length.max(XINPGEN_LEN));
        let mut endpoints: Option<(SocketAddr, SocketAddr, u64)> = None;
        while at + 8 <= buffer.len() {
            let length =
                u32::from_ne_bytes([buffer[at], buffer[at + 1], buffer[at + 2], buffer[at + 3]])
                    as usize;
            if length <= XINPGEN_LEN {
                break;
            }
            let kind = u32::from_ne_bytes([
                buffer[at + 4],
                buffer[at + 5],
                buffer[at + 6],
                buffer[at + 7],
            ]);
            if kind == XSO_INPCB {
                endpoints = item::<XInpcbN>(buffer, at, length).and_then(|pcb| {
                    let local = address(pcb.inp_vflag, pcb.inp_laddr)?;
                    let remote = address(pcb.inp_vflag, pcb.inp_faddr)?;
                    Some((
                        SocketAddr::new(local, u16::from_be(pcb.inp_lport)),
                        SocketAddr::new(remote, u16::from_be(pcb.inp_fport)),
                        pcb.xi_inpp,
                    ))
                });
            } else if kind == XSO_SOCKET {
                if let (Some((local, remote, inpp)), Some(socket)) =
                    (endpoints.take(), item::<XSocketN>(buffer, at, length))
                {
                    let so_pcb = socket.so_pcb;
                    let protocol = socket.xso_protocol;
                    let family = socket.xso_family;
                    if so_pcb == inpp && protocol == TCP && FAMILIES.contains(&family) {
                        table.rows.push(PcbRow {
                            local,
                            remote,
                            last_pid: socket.so_last_pid,
                            effective_pid: socket.so_e_pid,
                            uid: socket.so_uid,
                        });
                    } else {
                        table.invalid += 1;
                    }
                }
            }
            at += round_up(length);
        }
        table
    }

    fn round_up(length: usize) -> usize {
        (length + 7) & !7
    }
    /// A record as this host's kernel wrote it (a loopback client end,
    /// 127.0.0.1:54244 to 127.0.0.1:54243, last I/O by pid 47331): the
    /// blocks' layout, packed on four bytes, read field by field.
    #[cfg(test)]
    #[test]
    fn a_record_as_the_kernel_writes_it_reads() {
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        };
        let mut buffer = vec![0u8; XINPGEN_LEN];
        buffer[0..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        buffer.extend(hex("68000000100000006957eced870cb025d3e3d3e4fa61b464e3ca6d14de597508000000004008800000000000014000000000000000000000000000007f0000010000000000000000000000007f00000100000000000000000000000000000000caccc1ba16000000"));
        buffer.extend(hex("6800000001000000a86246e29d62d9fb0100000000000000000002006957eced870cb02506000000020000000000000000000000000000000000000000000000f5010000e3b80000000000001c0b9c05000000008000000000090004020000000000000000000000"));
        let mut tail = vec![0u8; XINPGEN_LEN];
        tail[0..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        buffer.extend(tail);
        assert_eq!(std::mem::size_of::<XInpcbN>(), 80);
        assert_eq!(std::mem::size_of::<XSocketN>(), 76);
        let rows = parse(&buffer).rows;
        assert_eq!(
            rows,
            vec![PcbRow {
                local: "127.0.0.1:54244".parse().unwrap(),
                remote: "127.0.0.1:54243".parse().unwrap(),
                last_pid: 47331,
                effective_pid: 0,
                uid: 501,
            }]
        );
    }

    #[cfg(test)]
    const INPCB: &str = "68000000100000006957eced870cb025d3e3d3e4fa61b464e3ca6d14de597508000000004008800000000000014000000000000000000000000000007f0000010000000000000000000000007f00000100000000000000000000000000000000caccc1ba16000000";
    #[cfg(test)]
    const SOCKET: &str = "6800000001000000a86246e29d62d9fb0100000000000000000002006957eced870cb02506000000020000000000000000000000000000000000000000000000f5010000e3b80000000000001c0b9c05000000008000000000090004020000000000000000000000";

    /// A buffer of the blocks given, between a header that counts
    /// `counted` sockets and the trailing header.
    #[cfg(test)]
    fn buffer_of(counted: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut buffer = vec![0u8; XINPGEN_LEN];
        buffer[0..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        buffer[4..8].copy_from_slice(&counted.to_ne_bytes());
        for block in blocks {
            buffer.extend(block);
        }
        let mut tail = vec![0u8; XINPGEN_LEN];
        tail[0..4].copy_from_slice(&(XINPGEN_LEN as u32).to_ne_bytes());
        buffer.extend(tail);
        buffer
    }

    #[cfg(test)]
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Blocks that do not check are left out, never read at other offsets:
    /// a socket block naming another pcb, another protocol or family, one
    /// shorter than its layout, one without a protocol block before it, an
    /// unknown kind, a length past the buffer.
    #[test]
    fn blocks_that_do_not_check_are_left_out() {
        let good = || (hex(INPCB), hex(SOCKET));
        let (pcb, socket) = good();
        assert_eq!(
            parse(&buffer_of(1, &[pcb.clone(), socket.clone()]))
                .rows
                .len(),
            1
        );
        // so_pcb (offset 28) names another protocol block.
        let mut other_pcb = socket.clone();
        other_pcb[28] ^= 0xff;
        let table = parse(&buffer_of(1, &[pcb.clone(), other_pcb]));
        assert_eq!((table.rows.len(), table.invalid), (0, 1));
        // Another protocol (offset 36) and another family (offset 40).
        for offset in [36, 40] {
            let mut changed = socket.clone();
            changed[offset] = 17;
            let table = parse(&buffer_of(1, &[pcb.clone(), changed]));
            assert_eq!((table.rows.len(), table.invalid), (0, 1), "offset {offset}");
        }
        // A socket block shorter than its layout.
        let mut short = socket[..72].to_vec();
        short[0..4].copy_from_slice(&72u32.to_ne_bytes());
        assert!(parse(&buffer_of(1, &[pcb.clone(), short])).rows.is_empty());
        // A socket block with no protocol block before it.
        assert!(parse(&buffer_of(1, &[socket.clone()])).rows.is_empty());
        // An unknown kind where the protocol block was.
        let mut unknown = pcb.clone();
        unknown[4] = 0x40;
        assert!(parse(&buffer_of(1, &[unknown, socket.clone()]))
            .rows
            .is_empty());
        // A length past the end of the buffer.
        let mut long = pcb.clone();
        long[0..4].copy_from_slice(&4096u32.to_ne_bytes());
        assert!(parse(&buffer_of(1, &[long, socket.clone()]))
            .rows
            .is_empty());
        // A truncated buffer.
        let whole = buffer_of(1, &[pcb, socket]);
        assert!(parse(&whole[..60]).rows.is_empty());
    }

    /// A table that serves this process's own sockets alone while its
    /// header counts more is "not served" for another process's end; the
    /// self-check reads the own row's pid.
    #[test]
    fn a_table_of_own_sockets_alone_is_not_served() {
        let table = parse(&buffer_of(340, &[hex(INPCB), hex(SOCKET)]));
        let server: SocketAddr = "127.0.0.1:54243".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:54244".parse().unwrap();
        let elsewhere: SocketAddr = "127.0.0.1:60000".parse().unwrap();
        assert_eq!(
            record_of(&table, server, elsewhere, 47331),
            Lookup::NotServed
        );
        assert_eq!(record_of(&table, server, elsewhere, 1), Lookup::NotFound);
        assert!(matches!(
            record_of(&table, server, client, 47331),
            Lookup::Row(_)
        ));
        let whole = parse(&buffer_of(1, &[hex(INPCB), hex(SOCKET)]));
        assert_eq!(
            record_of(&whole, server, elsewhere, 47331),
            Lookup::NotFound
        );
        assert_eq!(check_own_row(&table, client, server, 47331), Ok(()));
        assert_eq!(
            check_own_row(&table, client, server, 1),
            Err("layout unknown")
        );
        assert_eq!(
            check_own_row(&table, elsewhere, server, 47331),
            Err("layout unknown")
        );
    }

    /// The layout checks on this host (a connection of this process's
    /// own).
    #[test]
    fn the_layout_checks_on_this_host() {
        assert_eq!(layout_checked(), Ok(()));
        assert_eq!(account_checked(), Ok(()));
    }
}

/// No resolver in this build (no `caller-lookup`) or on this platform:
/// unmeasured, never "nobody holds it".
#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
fn resolve_platform(_server_local: SocketAddr, _peer: SocketAddr) -> PeerLookup {
    PeerLookup::unmeasured("resolver not built")
}

#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn holder(pid: u32) -> PeerHolder {
    // A process that exited stays readable on Windows while another process
    // holds a handle to it (its parent, a monitor): its creation time still
    // reads. It holds nothing any more: listed without a start.
    #[cfg(target_os = "windows")]
    if windows_process_running(pid) != Some(true) {
        return PeerHolder {
            pid,
            start_ms: None,
            image: None,
        };
    }
    PeerHolder {
        pid,
        start_ms: crate::process_events::process_start_ms(pid),
        image: image_path(pid),
    }
}

/// Whether the process holding `pid` is still running: `Some(false)` for
/// one that exited (its object kept alive by a handle), `None` when it
/// cannot be opened (gone, or not this process's to query).
#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn windows_process_running(pid: u32) -> Option<bool> {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    // SAFETY: the handle is opened, waited on without blocking and closed
    // here.
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
        .ok()?;
        let waited = WaitForSingleObject(handle, 0);
        let _ = CloseHandle(handle);
        if waited == WAIT_TIMEOUT {
            Some(true)
        } else if waited == WAIT_OBJECT_0 {
            Some(false)
        } else {
            None
        }
    }
}

/// One row of `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcNetTcpRow {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The socket's owner: the account whose credentials created it, as the
    /// reader's user namespace sees it.
    pub uid: u32,
    pub inode: u64,
}

/// A row of `/proc/net/tcp` or `/proc/net/tcp6`: `sl local rem st tx:rx
/// tr:when retrnsmt uid timeout inode ...`, addresses as the kernel prints
/// them (the address's 32-bit words in hexadecimal, each in the host's byte
/// order, then the port). `None` for the header or a line that does not
/// parse.
pub fn parse_proc_net_tcp_line(line: &str) -> Option<ProcNetTcpRow> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 || !fields[0].ends_with(':') {
        return None;
    }
    Some(ProcNetTcpRow {
        local: parse_proc_net_address(fields[1])?,
        remote: parse_proc_net_address(fields[2])?,
        uid: fields[7].parse().ok()?,
        inode: fields[9].parse().ok()?,
    })
}

/// The accounts that own the client ends of loopback TCP connections a
/// server accepted, one per (`server_local`, `peer`) pair: the account
/// whose credentials created the socket (a socket handed to another process
/// keeps it), as the kernel records it. `None` for a pair whose end was not
/// found, off the loopback, or when nothing could be read, and for an end no
/// process holds: one its process closed (an orphan finishing its close, or
/// a `TIME_WAIT` record) has no inode, and the kernel reports it as uid 0,
/// which would read as root.
///
/// Each end is asked of the kernel by its four addresses (`sock_diag`, the
/// table `ss` reads: a hash lookup, whatever the number of sockets on the
/// host); where that socket family cannot be opened, the rows of
/// `/proc/net/tcp` and `/proc/net/tcp6` are read once for every pair. No
/// walk of the processes: an accept path can afford it (a server's places
/// kept for a known peer, `edamame_foundation::pre_handshake`).
#[cfg(target_os = "linux")]
pub fn client_end_uids(pairs: &[(SocketAddr, SocketAddr)]) -> Vec<Option<u32>> {
    let pairs: Vec<Option<(SocketAddr, SocketAddr)>> = pairs
        .iter()
        .map(|(server_local, peer)| {
            let (server_local, peer) = (normalized(*server_local), normalized(*peer));
            (server_local.ip().is_loopback() && peer.ip().is_loopback())
                .then_some((server_local, peer))
        })
        .collect();
    let mut owners: Vec<Option<u32>> = vec![None; pairs.len()];
    let mut unasked: Vec<usize> = Vec::new();
    let mut client = sock_diag::Client::open().ok();
    for (index, pair) in pairs.iter().enumerate() {
        let Some((server_local, peer)) = pair else {
            continue;
        };
        match client
            .as_mut()
            .map(|client| client.owner_of_client_end(*server_local, *peer))
        {
            Some(Ok(owner)) => owners[index] = owner,
            Some(Err(_)) | None => {
                client = None;
                unasked.push(index);
            }
        }
    }
    if !unasked.is_empty() {
        let rows = proc_net_tcp_rows();
        for index in unasked {
            if let Some((server_local, peer)) = pairs[index] {
                owners[index] = owner_in_rows(&rows, server_local, peer);
            }
        }
    }
    owners
}

/// The owner of the client end of (`server_local`, `peer`) among the rows
/// of `/proc/net/tcp`: `None` without a row, and for a row no process
/// holds (inode 0: a closed end, whose uid column reads 0).
#[cfg(target_os = "linux")]
fn owner_in_rows(
    rows: &[ProcNetTcpRow],
    server_local: SocketAddr,
    peer: SocketAddr,
) -> Option<u32> {
    rows.iter()
        .find(|row| is_client_end(row.local, row.remote, server_local, peer))
        .filter(|row| row.inode != 0)
        .map(|row| row.uid)
}

/// [`client_end_uids`] for one connection.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn client_end_uid(server_local: SocketAddr, peer: SocketAddr) -> Option<u32> {
    client_end_uids(&[(server_local, peer)])
        .into_iter()
        .next()
        .flatten()
}

/// The accounts that own the client ends of loopback TCP connections a
/// server accepted, one per (`server_local`, `peer`) pair: the account
/// whose credentials created the socket (`so_uid` in the kernel's socket
/// table; a socket handed to another process keeps it). `None` for a pair
/// whose end was not found, off the loopback, or when the table or that
/// field of it could not be read. A reader that is not root is served its
/// own account's sockets alone on some releases: another account's end then
/// reads `None`, never as the reader's.
///
/// One read of the whole table, whatever the number of pairs. It lists no
/// process, so it is built without `caller-lookup`, as on Linux.
#[cfg(target_os = "macos")]
pub fn client_end_uids(pairs: &[(SocketAddr, SocketAddr)]) -> Vec<Option<u32>> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let table = pcblist::layout_checked()
        .and_then(|()| pcblist::account_checked())
        .ok()
        .and_then(|()| pcblist::read());
    pairs
        .iter()
        .map(|(server_local, peer)| {
            let (server_local, peer) = (normalized(*server_local), normalized(*peer));
            if !server_local.ip().is_loopback() || !peer.ip().is_loopback() {
                return None;
            }
            match pcblist::record_of(table.as_ref()?, server_local, peer, std::process::id()) {
                pcblist::Lookup::Row(row) => Some(row.uid),
                pcblist::Lookup::NotFound | pcblist::Lookup::NotServed => None,
            }
        })
        .collect()
}

/// Every row of `/proc/net/tcp` and `/proc/net/tcp6` (none of a table that
/// cannot be read).
#[cfg(target_os = "linux")]
fn proc_net_tcp_rows() -> Vec<ProcNetTcpRow> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|table| std::fs::read_to_string(table).ok())
        .flat_map(|text| {
            text.lines()
                .skip(1)
                .filter_map(parse_proc_net_tcp_line)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// One socket's record asked of the kernel by its addresses: a
/// `SOCK_DIAG_BY_FAMILY` request for one TCP socket (`linux/inet_diag.h`),
/// answered from the kernel's connection hash, as `ss` asks it.
#[cfg(target_os = "linux")]
mod sock_diag {
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr};

    // Constants of the kernel's netlink interface (`linux/netlink.h`,
    // `linux/sock_diag.h`, `linux/inet_diag.h`): fixed by its ABI.
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 10;
    const AF_NETLINK: i32 = 16;
    const NETLINK_SOCK_DIAG: i32 = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_ERROR: u16 = 2;
    const NLM_F_REQUEST: u16 = 1;
    const IPPROTO_TCP: u8 = 6;
    const ENOENT: i32 = 2;
    /// `nlmsghdr` (16 bytes) and `inet_diag_req_v2` (8 bytes and a 48-byte
    /// `inet_diag_sockid`).
    const REQUEST_LENGTH: usize = 16 + 8 + 48;
    /// In an answer: the `nlmsghdr`, then `inet_diag_msg`'s family, state,
    /// timer and retransmits (4 bytes), its `inet_diag_sockid` (48), its
    /// expiry and queues (12), then the owner's uid and the socket's inode.
    const UID_OFFSET: usize = 16 + 4 + 48 + 12;
    const INODE_OFFSET: usize = UID_OFFSET + 4;
    /// The socket's TCP state, in `inet_diag_msg`.
    const STATE_OFFSET: usize = 16 + 1;
    /// `TCP_TIME_WAIT` (`include/net/tcp_states.h`).
    const TCP_TIME_WAIT: u8 = 6;
    /// The local port of the socket found, in its `inet_diag_sockid`.
    const SPORT_OFFSET: usize = 16 + 4;

    pub(super) struct Client {
        socket: socket2::Socket,
        sequence: u32,
    }

    impl Client {
        pub(super) fn open() -> std::io::Result<Self> {
            let socket = socket2::Socket::new(
                socket2::Domain::from(AF_NETLINK),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::from(NETLINK_SOCK_DIAG)),
            )?;
            socket.set_read_timeout(Some(std::time::Duration::from_millis(250)))?;
            Ok(Self {
                socket,
                sequence: 0,
            })
        }

        /// The owner of the socket whose local end is `peer` and remote end
        /// `server_local` (both normalized, on the loopback): `Ok(None)`
        /// when the kernel has no such socket.
        pub(super) fn owner_of_client_end(
            &mut self,
            server_local: SocketAddr,
            peer: SocketAddr,
        ) -> std::io::Result<Option<u32>> {
            self.sequence = self.sequence.wrapping_add(1);
            let message = request(self.sequence, server_local, peer)?;
            self.socket.write_all(&message)?;
            let mut answer = [0u8; 8192];
            loop {
                let length = self.socket.read(&mut answer)?;
                match read_answer(&answer[..length], self.sequence, peer.port()) {
                    Answer::Owner(uid) => return Ok(Some(uid)),
                    Answer::NoSuchSocket | Answer::Unheld => return Ok(None),
                    Answer::Error(code) => return Err(std::io::Error::from_raw_os_error(code)),
                    // An answer to an earlier request that timed out.
                    Answer::Other => continue,
                }
            }
        }
    }

    fn address_words(ip: IpAddr) -> [u8; 16] {
        let mut words = [0u8; 16];
        match ip {
            IpAddr::V4(v4) => words[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => words.copy_from_slice(&v6.octets()),
        }
        words
    }

    pub(super) fn request(
        sequence: u32,
        server_local: SocketAddr,
        peer: SocketAddr,
    ) -> std::io::Result<Vec<u8>> {
        let family = match (server_local.ip(), peer.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => AF_INET,
            (IpAddr::V6(_), IpAddr::V6(_)) => AF_INET6,
            _ => return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
        };
        let mut request = Vec::with_capacity(REQUEST_LENGTH);
        request.extend((REQUEST_LENGTH as u32).to_ne_bytes());
        request.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        request.extend(NLM_F_REQUEST.to_ne_bytes());
        request.extend(sequence.to_ne_bytes());
        request.extend(0u32.to_ne_bytes());
        request.extend([family, IPPROTO_TCP, 0, 0]);
        // Every state.
        request.extend(u32::MAX.to_ne_bytes());
        // The socket: its own end is the client's (the peer), its remote
        // end the server's; any interface; no cookie.
        request.extend(peer.port().to_be_bytes());
        request.extend(server_local.port().to_be_bytes());
        request.extend(address_words(peer.ip()));
        request.extend(address_words(server_local.ip()));
        request.extend(0u32.to_ne_bytes());
        request.extend(u32::MAX.to_ne_bytes());
        request.extend(u32::MAX.to_ne_bytes());
        Ok(request)
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Answer {
        Owner(u32),
        NoSuchSocket,
        /// The socket exists but no process holds it: its process closed it
        /// (no inode, or `TIME_WAIT`); the kernel reports uid 0 for it.
        Unheld,
        Error(i32),
        Other,
    }

    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    }

    /// The first message of an answer to request `sequence` for the socket
    /// whose local port is `port`.
    pub(super) fn read_answer(bytes: &[u8], sequence: u32, port: u16) -> Answer {
        let (Some(length), Some(kind), Some(answered)) =
            (u32_at(bytes, 0), u16_at(bytes, 4), u32_at(bytes, 8))
        else {
            return Answer::Other;
        };
        if answered != sequence || (length as usize) > bytes.len() {
            return Answer::Other;
        }
        match kind {
            NLMSG_ERROR => match u32_at(bytes, 16).map(|code| -(code as i32)) {
                Some(ENOENT) => Answer::NoSuchSocket,
                Some(code) if code > 0 => Answer::Error(code),
                _ => Answer::Other,
            },
            SOCK_DIAG_BY_FAMILY => {
                let sport = bytes
                    .get(SPORT_OFFSET..SPORT_OFFSET + 2)
                    .map(|port| u16::from_be_bytes([port[0], port[1]]));
                match (
                    sport,
                    bytes.get(STATE_OFFSET),
                    u32_at(bytes, UID_OFFSET),
                    u32_at(bytes, INODE_OFFSET),
                ) {
                    (Some(sport), Some(state), Some(uid), Some(inode)) if sport == port => {
                        if inode == 0 || *state == TCP_TIME_WAIT {
                            Answer::Unheld
                        } else {
                            Answer::Owner(uid)
                        }
                    }
                    _ => Answer::Other,
                }
            }
            _ => Answer::Other,
        }
    }
}

fn parse_proc_net_address(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word =
        |hex: &str| -> Option<[u8; 4]> { u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes) };
    let ip = match address.len() {
        8 => IpAddr::from(word(address)?),
        32 => {
            let mut octets = [0u8; 16];
            for (index, chunk) in octets.chunks_mut(4).enumerate() {
                chunk.copy_from_slice(&word(address.get(index * 8..index * 8 + 8)?)?);
            }
            IpAddr::from(octets)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// One process of a live parent chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    pub pid: u32,
    /// Its start ([`crate::process_events::process_start_ms`]).
    pub start_ms: Option<u64>,
    /// The parent pid it names; `None` when it names none.
    pub ppid: Option<u32>,
    pub image: Option<String>,
}

/// Why a live chain ends where it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainEnd {
    /// At the system's first process (pid 1 on Linux and macOS) or a
    /// process that names no parent: the chain is whole.
    Root,
    /// The parent the last link names is no longer running: it exited
    /// (Windows does not hand its children to another process).
    ParentGone,
    /// The process holding the parent's pid started after the child: a
    /// later holder of a pid the parent freed, not the parent.
    ParentYounger,
    /// A link could not be read: its start is unknown, so the order of a
    /// parent and its child cannot be checked, or the process asked about
    /// is not the one running under its pid now, or the parent pids loop.
    Unreadable,
    /// The walk stopped at [`LIVE_CHAIN_MAX_DEPTH`].
    DepthLimit,
    /// No reader in this build (no capture support) or on this platform.
    Unmeasured,
}

/// A process and its live ancestors, the process first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveChain {
    pub links: Vec<ChainLink>,
    pub end: ChainEnd,
}

impl LiveChain {
    /// The chain reaches the system's first process.
    pub fn is_rooted(&self) -> bool {
        self.end == ChainEnd::Root
    }
}

/// How far the start read at the walk may be from the start the caller
/// knows the process by: a second on Linux, whose starts derive from a boot
/// time in whole seconds read by each process
/// ([`crate::process_events::LIVE_START_TOLERANCE_MS`]); a millisecond
/// elsewhere, where both readings are the kernel's exact start.
const EXPECTED_START_TOLERANCE_MS: u64 = if cfg!(target_os = "linux") {
    crate::process_events::LIVE_START_TOLERANCE_MS
} else {
    1
};

/// The deepest chain walked: far above any real process tree, a bound for
/// the walk only.
pub const LIVE_CHAIN_MAX_DEPTH: usize = 64;

/// What a reader knows of a running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcess {
    pub ppid: Option<u32>,
    pub start_ms: Option<u64>,
    pub image: Option<String>,
}

/// A source of live process facts, behind a seam so the walk is tested on
/// any host: `None` for a pid no process holds (or one this process
/// cannot see).
pub trait LiveProcessReader {
    fn read(&self, pid: u32) -> Option<LiveProcess>;

    /// Whether a process holds `pid` when [`Self::read`] could not read it:
    /// `Some(false)` when the pid is free, `Some(true)` when a process holds
    /// it that this reader may not inspect, `None` when it cannot tell. The
    /// walk reads a parent it cannot read as gone only when the pid is free
    /// or the reader cannot tell.
    fn holds_pid(&self, _pid: u32) -> Option<bool> {
        None
    }
}

/// The live parent chain of `pid`, read from the running processes, each
/// parent checked to have started no later than its child: a parent that
/// exited and whose pid went to a later process is never read as the
/// parent. `expected_start_ms`: the start the caller knows the process by
/// (the resolver's); when the process holding `pid` now has another
/// start, the chain is empty and `Unreadable`.
pub fn walk_live_chain(pid: u32, expected_start_ms: Option<u64>) -> LiveChain {
    match host_reader() {
        Some(reader) => walk_live_chain_with(&reader, pid, expected_start_ms, LIVE_CHAIN_MAX_DEPTH),
        None => LiveChain {
            links: Vec::new(),
            end: ChainEnd::Unmeasured,
        },
    }
}

/// [`walk_live_chain`] over `reader`, at most `max_depth` links.
pub fn walk_live_chain_with(
    reader: &impl LiveProcessReader,
    pid: u32,
    expected_start_ms: Option<u64>,
    max_depth: usize,
) -> LiveChain {
    let ended = |links: Vec<ChainLink>, end: ChainEnd| LiveChain { links, end };
    let Some(first) = reader.read(pid) else {
        return ended(Vec::new(), ChainEnd::Unreadable);
    };
    if expected_start_ms.is_some()
        && (first.start_ms.is_none()
            || matches!(
                (first.start_ms, expected_start_ms),
                (Some(read), Some(expected)) if read.abs_diff(expected) > EXPECTED_START_TOLERANCE_MS
            ))
    {
        return ended(Vec::new(), ChainEnd::Unreadable);
    }
    let mut links = vec![ChainLink {
        pid,
        start_ms: first.start_ms,
        ppid: first.ppid,
        image: first.image,
    }];
    loop {
        let child = links.last().expect("a link");
        let Some(ppid) = child.ppid.filter(|ppid| *ppid != 0 && *ppid != child.pid) else {
            return ended(links, ChainEnd::Root);
        };
        // The system's first process names pid 0 as its parent on Linux
        // and macOS; it is the root whatever it names.
        if child.pid == 1 && cfg!(any(target_os = "linux", target_os = "macos")) {
            return ended(links, ChainEnd::Root);
        }
        if links.len() >= max_depth {
            return ended(links, ChainEnd::DepthLimit);
        }
        if links.iter().any(|link| link.pid == ppid) {
            return ended(links, ChainEnd::Unreadable);
        }
        // A child of the system's first process (Linux, macOS) is rooted:
        // that process lives as long as the system, so its pid is never
        // handed out again, and macOS does not let a process of another
        // user read it (its link then carries no facts).
        if ppid == 1 && cfg!(any(target_os = "linux", target_os = "macos")) {
            let first = reader.read(1);
            links.push(ChainLink {
                pid: 1,
                start_ms: first.as_ref().and_then(|first| first.start_ms),
                ppid: None,
                image: first.and_then(|first| first.image),
            });
            return ended(links, ChainEnd::Root);
        }
        let child_start = child.start_ms;
        let Some(parent) = reader.read(ppid) else {
            // A parent this reader may not inspect is there, not gone.
            return match reader.holds_pid(ppid) {
                Some(true) => ended(links, ChainEnd::Unreadable),
                Some(false) | None => ended(links, ChainEnd::ParentGone),
            };
        };
        match (parent.start_ms, child_start) {
            (Some(parent_start), Some(child_start)) if parent_start <= child_start => {}
            (Some(_), Some(_)) => return ended(links, ChainEnd::ParentYounger),
            _ => return ended(links, ChainEnd::Unreadable),
        }
        links.push(ChainLink {
            pid: ppid,
            start_ms: parent.start_ms,
            ppid: parent.ppid,
            image: parent.image,
        });
    }
}

/// This host's running processes.
#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
struct HostReader {
    /// Windows: the parent pid of each running process, from one listing
    /// taken when the walk starts.
    #[cfg(target_os = "windows")]
    parents: std::collections::HashMap<u32, Option<u32>>,
}

#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn host_reader() -> Option<HostReader> {
    #[cfg(target_os = "windows")]
    {
        let mut system = sysinfo::System::new().ok()?;
        system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        Some(HostReader {
            parents: system
                .processes()
                .iter()
                .map(|(pid, process)| (pid.as_u32(), process.parent().map(|p| p.as_u32())))
                .collect(),
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        Some(HostReader {})
    }
}

/// No reader in this build or on this platform: the chain is unmeasured.
#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
fn host_reader() -> Option<NoReader> {
    None
}

#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
struct NoReader;

#[cfg(not(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
impl LiveProcessReader for NoReader {
    fn read(&self, _pid: u32) -> Option<LiveProcess> {
        None
    }
}

#[cfg(all(
    feature = "caller-lookup",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
impl LiveProcessReader for HostReader {
    fn read(&self, pid: u32) -> Option<LiveProcess> {
        #[cfg(target_os = "linux")]
        let ppid = {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let rest = stat.rsplit_once(')')?.1;
            rest.split_whitespace()
                .nth(1)
                .and_then(|ppid| ppid.parse::<u32>().ok())
        };
        #[cfg(target_os = "macos")]
        let ppid = {
            let (ppid, _, _) = crate::l7_macos::process_bsd_info(pid)?;
            Some(ppid)
        };
        #[cfg(target_os = "windows")]
        let ppid = *self.parents.get(&pid)?;
        Some(LiveProcess {
            ppid,
            start_ms: crate::process_events::process_start_ms(pid),
            image: image_path(pid),
        })
    }

    /// macOS: a signal 0 to the pid; `ESRCH` is a free pid, `EPERM` a
    /// process of another user this one may not inspect.
    #[cfg(target_os = "macos")]
    fn holds_pid(&self, pid: u32) -> Option<bool> {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const ESRCH: i32 = 3;
        let pid = i32::try_from(pid).ok()?;
        // SAFETY: signal 0 delivers nothing; it checks the pid only.
        if unsafe { kill(pid, 0) } == 0 {
            return Some(true);
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(ESRCH) => Some(false),
            Some(_) => Some(true),
            None => None,
        }
    }
}

/// The image path of a running process; `None` when it cannot be read.
#[cfg(all(feature = "caller-lookup", target_os = "linux"))]
fn image_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().to_string())
        .filter(|path| !path.is_empty())
}

#[cfg(all(feature = "caller-lookup", target_os = "macos"))]
fn image_path(pid: u32) -> Option<String> {
    crate::l7_macos::process_identity(pid)
        .map(|(_, path)| path)
        .filter(|path| !path.is_empty())
}

#[cfg(all(feature = "caller-lookup", target_os = "windows"))]
fn image_path(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: the handle is opened, read and closed here; the buffer is
    // local and its length passed.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let read = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        (read && length > 0).then(|| String::from_utf16_lossy(&buffer[..length as usize]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct FakeReader(HashMap<u32, LiveProcess>);

    impl LiveProcessReader for FakeReader {
        fn read(&self, pid: u32) -> Option<LiveProcess> {
            self.0.get(&pid).cloned()
        }
    }

    fn process(ppid: Option<u32>, start_ms: Option<u64>) -> LiveProcess {
        LiveProcess {
            ppid,
            start_ms,
            image: Some(format!("/bin/p{}", start_ms.unwrap_or(0))),
        }
    }

    fn pids(chain: &LiveChain) -> Vec<u32> {
        chain.links.iter().map(|link| link.pid).collect()
    }

    /// The walk climbs while each parent is no younger than its child and
    /// says why it stops: the root, a parent gone, a younger holder of the
    /// parent's pid, a start it cannot compare, a loop, its bound.
    #[test]
    fn the_live_chain_checks_each_parent_by_its_start() {
        let reader = FakeReader(HashMap::from([
            (1, process(Some(0), Some(100))),
            (50, process(Some(1), Some(1_000))),
            (60, process(Some(50), Some(2_000))),
            (70, process(Some(60), Some(3_000))),
            // Its parent pid 80 is held by a younger process now.
            (75, process(Some(80), Some(3_000))),
            (80, process(Some(1), Some(9_000))),
            // Its parent exited.
            (90, process(Some(91), Some(3_000))),
            // Its own start is unknown.
            (95, process(Some(50), None)),
            // Parent pids that loop.
            (200, process(Some(201), Some(5_000))),
            (201, process(Some(200), Some(4_000))),
        ]));
        let chain = walk_live_chain_with(&reader, 70, Some(3_000), 64);
        assert_eq!(pids(&chain), vec![70, 60, 50, 1]);
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!(chain.end, ChainEnd::Root);
        }
        assert!(chain.links[0].image.is_some());

        let chain = walk_live_chain_with(&reader, 75, None, 64);
        assert_eq!(
            (pids(&chain), chain.end),
            (vec![75], ChainEnd::ParentYounger)
        );
        let chain = walk_live_chain_with(&reader, 90, None, 64);
        assert_eq!((pids(&chain), chain.end), (vec![90], ChainEnd::ParentGone));
        let chain = walk_live_chain_with(&reader, 95, None, 64);
        assert_eq!((pids(&chain), chain.end), (vec![95], ChainEnd::Unreadable));
        let chain = walk_live_chain_with(&reader, 200, None, 64);
        assert_eq!(chain.end, ChainEnd::Unreadable);
        let chain = walk_live_chain_with(&reader, 70, None, 2);
        assert_eq!(
            (pids(&chain), chain.end),
            (vec![70, 60], ChainEnd::DepthLimit)
        );
        // A pid no process holds, or held by another process than the one
        // asked about (another start): nothing is walked.
        let chain = walk_live_chain_with(&reader, 4_242, None, 64);
        assert_eq!((pids(&chain), chain.end), (vec![], ChainEnd::Unreadable));
        let chain = walk_live_chain_with(&reader, 70, Some(9_999), 64);
        assert_eq!((pids(&chain), chain.end), (vec![], ChainEnd::Unreadable));
        let chain = walk_live_chain_with(&reader, 95, Some(1_000), 64);
        assert_eq!((pids(&chain), chain.end), (vec![], ChainEnd::Unreadable));
        // A start 900 ms off the known one: the same process on Linux
        // (starts read to the second), another one elsewhere.
        let chain = walk_live_chain_with(&reader, 70, Some(3_900), 64);
        if cfg!(target_os = "linux") {
            assert_eq!(pids(&chain), vec![70, 60, 50, 1]);
        } else {
            assert_eq!((pids(&chain), chain.end), (vec![], ChainEnd::Unreadable));
        }
        let chain = walk_live_chain_with(&reader, 70, Some(3_001), 64);
        assert_eq!(pids(&chain), vec![70, 60, 50, 1]);
        // A child of the system's first process is rooted even where that
        // process cannot be read (macOS, another user's process).
        let reader = FakeReader(HashMap::from([(30, process(Some(1), Some(500)))]));
        let chain = walk_live_chain_with(&reader, 30, None, 64);
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!((pids(&chain), chain.end), (vec![30, 1], ChainEnd::Root));
            assert_eq!(chain.links[1].start_ms, None);
        } else {
            assert_eq!((pids(&chain), chain.end), (vec![30], ChainEnd::ParentGone));
        }
        // A process that names no parent is a root.
        let reader = FakeReader(HashMap::from([(4, process(None, Some(10)))]));
        let chain = walk_live_chain_with(&reader, 4, None, 64);
        assert_eq!((pids(&chain), chain.end), (vec![4], ChainEnd::Root));
        assert!(chain.is_rooted());
    }

    /// `/proc/net/tcp` and `tcp6` rows: the kernel's word order, the port,
    /// the inode; IPv4 mapped into IPv6 compares as IPv4.
    #[test]
    fn proc_net_tcp_rows_parse() {
        let v4 = "   1: 0100007F:C5D4 0100007F:13C3 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000000000000000 20 4 30 10 -1";
        let row = parse_proc_net_tcp_line(v4).expect("a v4 row");
        if cfg!(target_endian = "little") {
            assert_eq!(row.local, "127.0.0.1:50644".parse().unwrap());
            assert_eq!(row.remote, "127.0.0.1:5059".parse().unwrap());
        }
        assert_eq!((row.uid, row.inode), (1000, 424_242));
        let v6 = "   0: 0000000000000000FFFF00000100007F:C5D4 0000000000000000FFFF00000100007F:13C3 01 00000000:00000000 00:00000000 00000000  1000        0 77 1 0000000000000000 20 4 30 10 -1";
        let row = parse_proc_net_tcp_line(v6).expect("a v6 row");
        if cfg!(target_endian = "little") {
            assert!(is_client_end(
                row.local,
                row.remote,
                "127.0.0.1:5059".parse().unwrap(),
                "127.0.0.1:50644".parse().unwrap(),
            ));
            // The server's own end has the endpoints reversed.
            assert!(!is_client_end(
                row.local,
                row.remote,
                "127.0.0.1:50644".parse().unwrap(),
                "127.0.0.1:5059".parse().unwrap(),
            ));
        }
        let loopback6 = "   2: 00000000000000000000000001000000:C5D4 00000000000000000000000001000000:13C3 01 0:0 00:0 0 1000 0 9 1";
        let row = parse_proc_net_tcp_line(loopback6).expect("a ::1 row");
        if cfg!(target_endian = "little") {
            assert_eq!(row.local, "[::1]:50644".parse().unwrap());
        }
        assert!(parse_proc_net_tcp_line(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
        )
        .is_none());
        assert!(
            parse_proc_net_tcp_line("   3: 0100007F:ZZZZ 0100007F:13C3 01 0:0 00:0 0 0 0 1 1")
                .is_none()
        );
    }

    /// The owner of a loopback connection's client end is this process's
    /// account, from the kernel and from the socket tables alike; an end no
    /// socket has, and a peer off the loopback, name no one.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_client_ends_owner_is_read_from_the_kernel() {
        let uid = uzers::get_effective_uid();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(listener) = std::net::TcpListener::bind(bind) else {
                continue;
            };
            let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (accepted, peer) = listener.accept().unwrap();
            let server_local = accepted.local_addr().unwrap();
            let off_loopback: SocketAddr = "10.0.0.1:4000".parse().unwrap();
            let nobody = SocketAddr::new(peer.ip(), 1);
            assert_eq!(
                client_end_uids(&[
                    (server_local, peer),
                    (server_local, nobody),
                    (server_local, off_loopback)
                ]),
                vec![Some(uid), None, None],
                "{bind}"
            );
            let mut asked = sock_diag::Client::open().expect("sock_diag opens");
            assert_eq!(
                asked.owner_of_client_end(server_local, peer).unwrap(),
                Some(uid)
            );
            assert_eq!(
                asked.owner_of_client_end(server_local, nobody).unwrap(),
                None
            );
            let row = proc_net_tcp_rows()
                .into_iter()
                .find(|row| is_client_end(row.local, row.remote, server_local, peer))
                .expect("the client end's row");
            assert_eq!(row.uid, uid);
            assert_eq!(
                owner_in_rows(&proc_net_tcp_rows(), server_local, peer),
                Some(uid)
            );
            // The client closes its end: no process holds it, whatever the
            // kernel's uid column says (0), in both reads; the server's end
            // stays open, then closes too (TIME_WAIT on the client's side).
            drop(client);
            for _ in 0..2 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                assert_eq!(
                    client_end_uids(&[(server_local, peer)]),
                    vec![None],
                    "{bind}"
                );
                assert_eq!(
                    asked.owner_of_client_end(server_local, peer).unwrap(),
                    None,
                    "{bind}"
                );
                assert_eq!(
                    owner_in_rows(&proc_net_tcp_rows(), server_local, peer),
                    None,
                    "{bind}"
                );
            }
            drop(accepted);
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert_eq!(
                client_end_uids(&[(server_local, peer)]),
                vec![None],
                "{bind}"
            );
            assert_eq!(
                owner_in_rows(&proc_net_tcp_rows(), server_local, peer),
                None,
                "{bind}"
            );
        }
    }

    /// The owner of a loopback connection's client end is this process's
    /// account, as the kernel's socket table carries it; an end no socket
    /// has, and a peer off the loopback, name no one.
    #[cfg(all(feature = "caller-lookup", target_os = "macos"))]
    #[test]
    fn the_client_ends_owner_is_read_from_the_socket_table() {
        let uid = pcblist::own_account();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(listener) = std::net::TcpListener::bind(bind) else {
                continue;
            };
            let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (accepted, peer) = listener.accept().unwrap();
            let server_local = accepted.local_addr().unwrap();
            let off_loopback: SocketAddr = "10.0.0.1:4000".parse().unwrap();
            let nobody = SocketAddr::new(peer.ip(), 1);
            assert_eq!(
                client_end_uids(&[
                    (server_local, peer),
                    (server_local, nobody),
                    (server_local, off_loopback)
                ]),
                vec![Some(uid), None, None],
                "{bind}"
            );
            assert_eq!(client_end_uid(server_local, peer), Some(uid), "{bind}");
            assert!(client_end_uids(&[]).is_empty());
            drop(client);
        }
    }

    /// A row of `/proc/net/tcp` no process holds (inode 0, its uid column
    /// 0) names no owner.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_closed_end_in_the_table_names_no_owner() {
        let held = parse_proc_net_tcp_line("   1: 0100007F:C5D4 0100007F:13C3 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1").unwrap();
        let closed = parse_proc_net_tcp_line("   2: 0100007F:C5D5 0100007F:13C3 06 00000000:00000000 03:00000F9E 00000000     0        0 0 3").unwrap();
        if cfg!(target_endian = "little") {
            let server: SocketAddr = "127.0.0.1:5059".parse().unwrap();
            let rows = [held, closed];
            assert_eq!(
                owner_in_rows(&rows, server, "127.0.0.1:50644".parse().unwrap()),
                Some(1000)
            );
            assert_eq!(
                owner_in_rows(&rows, server, "127.0.0.1:50645".parse().unwrap()),
                None
            );
        }
    }

    /// An answer is read only for its own request and socket: another
    /// sequence or port is skipped, a missing socket is told apart from an
    /// error.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sock_diag_answer_is_read_for_its_own_request() {
        let server: SocketAddr = "127.0.0.1:5059".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:50644".parse().unwrap();
        let request = sock_diag::request(7, server, peer).unwrap();
        assert_eq!(request.len(), 72);
        assert_eq!(&request[24..26], &50644u16.to_be_bytes());
        assert_eq!(&request[26..28], &5059u16.to_be_bytes());
        assert_eq!(&request[28..32], &[127, 0, 0, 1]);
        assert_eq!(&request[44..48], &[127, 0, 0, 1]);
        assert!(sock_diag::request(7, server, "[::1]:1".parse().unwrap()).is_err());
        let mut found = vec![0u8; 88];
        found[0..4].copy_from_slice(&88u32.to_ne_bytes());
        found[4..6].copy_from_slice(&20u16.to_ne_bytes());
        found[8..12].copy_from_slice(&7u32.to_ne_bytes());
        found[17] = 1; // ESTABLISHED
        found[20..22].copy_from_slice(&50644u16.to_be_bytes());
        found[80..84].copy_from_slice(&1000u32.to_ne_bytes());
        found[84..88].copy_from_slice(&424_242u32.to_ne_bytes());
        assert_eq!(
            sock_diag::read_answer(&found, 7, 50644),
            sock_diag::Answer::Owner(1000)
        );
        // A closed end: no inode (an orphan), or TIME_WAIT; uid 0 either way.
        let mut closed = found.clone();
        closed[80..84].copy_from_slice(&0u32.to_ne_bytes());
        closed[84..88].copy_from_slice(&0u32.to_ne_bytes());
        closed[17] = 4; // FIN_WAIT1
        assert_eq!(
            sock_diag::read_answer(&closed, 7, 50644),
            sock_diag::Answer::Unheld
        );
        let mut time_wait = found.clone();
        time_wait[17] = 6;
        assert_eq!(
            sock_diag::read_answer(&time_wait, 7, 50644),
            sock_diag::Answer::Unheld
        );
        assert_eq!(
            sock_diag::read_answer(&found[..86], 7, 50644),
            sock_diag::Answer::Other
        );
        assert_eq!(
            sock_diag::read_answer(&found, 6, 50644),
            sock_diag::Answer::Other
        );
        assert_eq!(
            sock_diag::read_answer(&found, 7, 50645),
            sock_diag::Answer::Other
        );
        let mut error = vec![0u8; 36];
        error[0..4].copy_from_slice(&36u32.to_ne_bytes());
        error[4..6].copy_from_slice(&2u16.to_ne_bytes());
        error[8..12].copy_from_slice(&7u32.to_ne_bytes());
        error[16..20].copy_from_slice(&(-2i32).to_ne_bytes());
        assert_eq!(
            sock_diag::read_answer(&error, 7, 50644),
            sock_diag::Answer::NoSuchSocket
        );
        error[16..20].copy_from_slice(&(-13i32).to_ne_bytes());
        assert_eq!(
            sock_diag::read_answer(&error, 7, 50644),
            sock_diag::Answer::Error(13)
        );
        assert_eq!(
            sock_diag::read_answer(&error[..10], 7, 50644),
            sock_diag::Answer::Other
        );
    }

    /// A peer that is not on the loopback is not resolved: unmeasured.
    #[test]
    fn a_peer_off_the_loopback_is_unmeasured() {
        assert!(matches!(
            resolve_loopback_peer(
                "127.0.0.1:5059".parse().unwrap(),
                "192.0.2.10:40000".parse().unwrap()
            ),
            PeerLookup::Unmeasured { .. }
        ));
    }

    /// Without a resolver in the build, every lookup and every walk is
    /// unmeasured, never "nobody" or "root".
    #[cfg(not(all(
        feature = "caller-lookup",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    #[test]
    fn without_a_resolver_everything_is_unmeasured() {
        assert!(matches!(
            resolve_loopback_peer(
                "127.0.0.1:5059".parse().unwrap(),
                "127.0.0.1:40000".parse().unwrap()
            ),
            PeerLookup::Unmeasured { .. }
        ));
        assert_eq!(walk_live_chain(1, None).end, ChainEnd::Unmeasured);
    }

    fn held(pid: u32, start_ms: u64) -> PeerHolder {
        PeerHolder {
            pid,
            start_ms: Some(start_ms),
            image: Some(format!("/bin/p{pid}")),
        }
    }

    fn named(pid: u32, start_ms: Option<u64>) -> KernelNamed {
        KernelNamed {
            pid,
            role: KernelRole::LastIo,
            start_ms,
            image: Some(format!("/bin/p{pid}")),
        }
    }

    fn read(holders: PeerLookup, kernel: KernelRecord) -> PeerRead {
        PeerRead { holders, kernel }
    }

    fn found(holders: Vec<PeerHolder>) -> PeerLookup {
        PeerLookup::Found { holders }
    }

    fn kernel(processes: Vec<KernelNamed>) -> KernelRecord {
        KernelRecord::Named { processes }
    }

    const SERVER: &str = "127.0.0.1:5059";
    const PEER: &str = "127.0.0.1:40000";

    fn accepted_with(at_accept: PeerRead) -> AcceptedPeer {
        AcceptedPeer::from_read_at_accept(
            SERVER.parse().unwrap(),
            PEER.parse().unwrap(),
            10_000,
            at_accept,
        )
    }

    /// A parent the reader may not inspect (a process of another user) ends
    /// the walk as unreadable; one whose pid is free, or that the reader
    /// cannot tell, as gone.
    #[test]
    fn a_parent_this_reader_may_not_inspect_is_not_gone() {
        struct Guarded(FakeReader, Option<bool>);
        impl LiveProcessReader for Guarded {
            fn read(&self, pid: u32) -> Option<LiveProcess> {
                self.0.read(pid)
            }
            fn holds_pid(&self, _pid: u32) -> Option<bool> {
                self.1
            }
        }
        let reader = || FakeReader(HashMap::from([(70, process(Some(60), Some(3_000)))]));
        for (holds, end) in [
            (Some(true), ChainEnd::Unreadable),
            (Some(false), ChainEnd::ParentGone),
            (None, ChainEnd::ParentGone),
        ] {
            let chain = walk_live_chain_with(&Guarded(reader(), holds), 70, Some(3_000), 64);
            assert_eq!((pids(&chain), chain.end), (vec![70], end), "{holds:?}");
        }
    }

    /// A kernel record named at accept and missing at a later call leaves
    /// the connection unsettled, as one missing at accept does.
    #[test]
    fn a_kernel_record_missing_at_the_call_unsettles_the_connection() {
        for missing in [
            KernelRecord::NotFound,
            KernelRecord::unmeasured("table not served"),
        ] {
            let mut accepted = accepted_with(read(
                found(vec![held(10, 9_000)]),
                kernel(vec![named(10, Some(9_000))]),
            ));
            assert_eq!(accepted.unresolved(), None);
            accepted.note(&read(found(vec![held(10, 9_000)]), missing));
            assert_eq!(accepted.unresolved(), Some(Unresolved::KernelRecordMissing));
        }
    }

    /// An accepted connection keeps every holder and every process the
    /// kernel's record named: the one at accept stays when a later read no
    /// longer lists it, one found later joins, the same (pid, start) is kept
    /// once, and a read that found no holder, no kernel record or could not
    /// look is counted. The processes the caller is read from are the
    /// kernel's first, then the holders, each once.
    #[test]
    fn an_accepted_connection_keeps_every_process_it_saw() {
        let mut accepted = accepted_with(read(
            found(vec![held(10, 100)]),
            kernel(vec![named(10, Some(100))]),
        ));
        accepted.note(&read(
            found(vec![held(20, 200)]),
            kernel(vec![named(30, Some(300))]),
        ));
        accepted.note(&read(
            found(vec![held(20, 200), held(10, 100)]),
            kernel(vec![named(10, Some(100))]),
        ));
        // A later holder of pid 10 (another start) is another holder.
        accepted.note(&read(
            found(vec![held(10, 900)]),
            kernel(vec![named(10, Some(100))]),
        ));
        let kept: Vec<(u32, Option<u64>)> = accepted
            .holders
            .iter()
            .map(|h| (h.pid, h.start_ms))
            .collect();
        assert_eq!(
            kept,
            vec![(10, Some(100)), (20, Some(200)), (10, Some(900))]
        );
        let by_kernel: Vec<u32> = accepted.kernel_named.iter().map(|n| n.pid).collect();
        assert_eq!(by_kernel, vec![10, 30]);
        let processes: Vec<(u32, Option<u64>)> = accepted
            .processes()
            .into_iter()
            .map(|(pid, start, _)| (pid, start))
            .collect();
        assert_eq!(
            processes,
            vec![
                (10, Some(100)),
                (30, Some(300)),
                (20, Some(200)),
                (10, Some(900))
            ]
        );
        assert_eq!(accepted.accepted_at_ms, 10_000);
        assert!(matches!(accepted.at_accept, PeerLookup::Found { .. }));
        assert!(matches!(
            accepted.kernel_at_accept,
            KernelRecord::Named { .. }
        ));
        assert_eq!(
            (
                accepted.unmeasured_reads,
                accepted.holderless_reads,
                accepted.kernel_record_missing_reads
            ),
            (0, 0, 0)
        );
        assert_eq!(accepted.unresolved(), None);

        // Each read that cannot settle the caller is counted, and the
        // count stays.
        accepted.note(&read(
            PeerLookup::NotFound,
            kernel(vec![named(10, Some(100))]),
        ));
        accepted.note(&read(found(Vec::new()), KernelRecord::NotFound));
        accepted.note(&read(
            PeerLookup::unmeasured("socket table unreadable"),
            KernelRecord::unmeasured("eBPF not loaded"),
        ));
        accepted.note(&read(
            found(vec![held(10, 100)]),
            kernel(vec![named(10, Some(100))]),
        ));
        assert_eq!(
            (
                accepted.unmeasured_reads,
                accepted.holderless_reads,
                accepted.kernel_record_missing_reads
            ),
            (1, 2, 2)
        );
        assert_eq!(accepted.unresolved(), Some(Unresolved::Holderless));
    }

    /// What a read cannot settle, in its order: no holder at accept (the
    /// descriptor in flight, or the end not in the table) is sticky, then a
    /// read of the holders that could not look, a kernel record missing or
    /// unmeasured, a process that holds no pid now, one that started after
    /// the accept.
    #[test]
    fn a_connection_that_a_read_could_not_settle_stays_unresolved() {
        let writer = || kernel(vec![named(10, Some(9_000))]);
        // In flight at accept (`Found` with no holder), or not found: sticky
        // whatever later reads find.
        for at_accept in [found(Vec::new()), PeerLookup::NotFound] {
            let mut accepted = accepted_with(read(at_accept, writer()));
            assert_eq!(accepted.unresolved(), Some(Unresolved::Holderless));
            for _ in 0..3 {
                accepted.note(&read(found(vec![held(10, 9_000)]), writer()));
            }
            assert_eq!(accepted.unresolved(), Some(Unresolved::Holderless));
            assert_eq!(accepted.holderless_reads, 1);
        }
        let accepted = accepted_with(read(PeerLookup::unmeasured("x"), writer()));
        assert_eq!(accepted.unresolved(), Some(Unresolved::HoldersUnmeasured));
        for missing in [
            KernelRecord::NotFound,
            KernelRecord::unmeasured("eBPF not loaded"),
            kernel(Vec::new()),
        ] {
            let accepted = accepted_with(read(found(vec![held(10, 9_000)]), missing));
            assert_eq!(accepted.unresolved(), Some(Unresolved::KernelRecordMissing));
        }
        let accepted = accepted_with(read(
            found(vec![held(10, 9_000)]),
            kernel(vec![named(11, None)]),
        ));
        assert_eq!(accepted.unresolved(), Some(Unresolved::Gone));
        let accepted = accepted_with(read(
            found(vec![PeerHolder {
                pid: 12,
                start_ms: None,
                image: None,
            }]),
            writer(),
        ));
        assert_eq!(accepted.unresolved(), Some(Unresolved::Gone));
        let accepted = accepted_with(read(found(vec![held(10, 9_000)]), writer()));
        assert_eq!(accepted.unresolved(), None);
    }

    /// A pid reused after the accept: the process the kernel's record or a
    /// later read names under the connector's pid started after the
    /// connection was accepted, so it is not the process that connected,
    /// and the connection is not settled by it. A start within the
    /// tolerance of the accept is not read as later.
    #[test]
    fn a_pid_reused_after_the_accept_never_settles_the_caller() {
        let mut accepted = accepted_with(read(
            found(vec![held(10, 9_000)]),
            kernel(vec![named(10, Some(9_000))]),
        ));
        assert_eq!(accepted.unresolved(), None);
        // The connector exited and its pid went to a process started a
        // second after the accept.
        accepted.note(&read(
            found(vec![held(10, 9_000)]),
            kernel(vec![named(10, Some(11_500))]),
        ));
        assert_eq!(accepted.unresolved(), Some(Unresolved::StartedAfterAccept));
        // A holder that started after the accept, the same.
        let accepted = accepted_with(read(
            found(vec![held(10, 9_000), held(20, 12_000)]),
            kernel(vec![named(10, Some(9_000))]),
        ));
        assert_eq!(accepted.unresolved(), Some(Unresolved::StartedAfterAccept));
        let within = 10_000 + EXPECTED_START_TOLERANCE_MS;
        let accepted = accepted_with(read(
            found(vec![held(10, within)]),
            kernel(vec![named(10, Some(within))]),
        ));
        assert_eq!(accepted.unresolved(), None);
    }

    /// A batch answers one record per pair, in order, and reads no table for
    /// a pair off the loopback.
    #[test]
    fn a_batch_answers_each_pair_in_order() {
        assert!(kernel_client_records(&[]).is_empty());
        let loopback: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let elsewhere: SocketAddr = "10.0.0.1:4000".parse().unwrap();
        let records = kernel_client_records(&[(loopback, elsewhere), (elsewhere, loopback)]);
        assert_eq!(
            records,
            vec![
                KernelRecord::unmeasured("not a loopback connection"),
                KernelRecord::unmeasured("not a loopback connection"),
            ]
        );
    }

    #[cfg(all(
        feature = "caller-lookup",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    mod live {
        //! Against this host's socket table and processes, with this test
        //! binary started again in a role (`FLODBADD_LOCAL_PEER_ROLE`) as
        //! the client process: no privilege needed, every process is this
        //! user's.
        use super::super::*;
        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, TcpStream};
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;

        const ROLE: &str = "FLODBADD_LOCAL_PEER_ROLE";
        const ROLE_TEST: &str = "local_peer::tests::live::peer_role";

        /// The client roles. Without the variable this test does nothing.
        /// - `connect <addr>`: connects, prints `LOCAL <addr>`, waits for
        ///   its stdin to close.
        /// - `hold`: holds its stdin (the socket handed to it), prints
        ///   `READY`, sleeps until killed or a minute passed.
        /// - `handoff <addr>`: connects, starts a `hold` child with the
        ///   socket as its stdin, prints `LOCAL <addr> CHILD <pid> START
        ///   <its own start>`, exits.
        /// - `connect_exit <addr>`: connects, prints `LOCAL <addr>`, exits.
        #[test]
        fn peer_role() {
            let Ok(role) = std::env::var(ROLE) else {
                return;
            };
            let mut out = std::io::stdout();
            let parts: Vec<&str> = role.split_whitespace().collect();
            match parts.as_slice() {
                ["connect", address] => {
                    let stream = TcpStream::connect(address).expect("connect");
                    writeln!(out, "LOCAL {}", stream.local_addr().unwrap()).unwrap();
                    out.flush().unwrap();
                    let mut line = String::new();
                    let _ = std::io::stdin().read_line(&mut line);
                    drop(stream);
                }
                ["hold"] => {
                    writeln!(out, "READY").unwrap();
                    out.flush().unwrap();
                    std::thread::sleep(Duration::from_secs(60));
                }
                ["handoff", address] => {
                    let stream = TcpStream::connect(address).expect("connect");
                    let local = stream.local_addr().unwrap();
                    let child = role_command("hold")
                        .stdin(socket_as_stdio(stream))
                        .stdout(Stdio::piped())
                        .spawn()
                        .expect("spawn the holder");
                    let child_pid = child.id();
                    let mut lines = BufReader::new(child.stdout.expect("stdout")).lines();
                    assert!(lines.any(|line| line.map(|l| l.ends_with("READY")).unwrap_or(false)));
                    let start = crate::process_events::process_start_ms(std::process::id())
                        .unwrap_or_default();
                    writeln!(out, "LOCAL {local} CHILD {child_pid} START {start}").unwrap();
                    out.flush().unwrap();
                }
                ["connect_exit", address] => {
                    let stream = TcpStream::connect(address).expect("connect");
                    writeln!(out, "LOCAL {}", stream.local_addr().unwrap()).unwrap();
                    out.flush().unwrap();
                }
                _ => panic!("unknown role {role}"),
            }
        }

        fn role_command(role: &str) -> Command {
            let mut command = Command::new(std::env::current_exe().expect("test binary"));
            command
                .args([ROLE_TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(ROLE, role)
                .stderr(Stdio::null());
            command
        }

        #[cfg(unix)]
        fn socket_as_stdio(stream: TcpStream) -> Stdio {
            Stdio::from(std::os::fd::OwnedFd::from(stream))
        }

        #[cfg(windows)]
        fn socket_as_stdio(stream: TcpStream) -> Stdio {
            use std::os::windows::io::{FromRawHandle, IntoRawSocket, OwnedHandle};
            // SAFETY: a socket is a kernel handle; ownership moves from the
            // stream to the handle the child inherits as its stdin.
            let handle = unsafe { OwnedHandle::from_raw_handle(stream.into_raw_socket() as _) };
            Stdio::from(handle)
        }

        /// Starts a role and returns it with the line it printed.
        fn start(role: &str, prefix: &str) -> (Child, Vec<String>) {
            let mut child = role_command(role)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn the client");
            let stdout = child.stdout.take().expect("stdout");
            // The harness writes `test <name> ... ` before the role's own
            // output, on the same line: the marker is found anywhere in it.
            let line = BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .find_map(|line| line.find(prefix).map(|at| line[at..].to_string()))
                .unwrap_or_else(|| panic!("no {prefix} line from {role}"));
            let fields = line.split_whitespace().map(str::to_string).collect();
            (child, fields)
        }

        fn kill(pid: u32) {
            #[cfg(unix)]
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            #[cfg(windows)]
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        fn holder_pids(lookup: &PeerLookup) -> Vec<u32> {
            match lookup {
                PeerLookup::Found { holders } => holders.iter().map(|h| h.pid).collect(),
                other => panic!("not found: {other:?}"),
            }
        }

        /// The live holders: a process whose start can still be read.
        fn live_holder_pids(lookup: &PeerLookup) -> Vec<u32> {
            match lookup {
                PeerLookup::Found { holders } => holders
                    .iter()
                    .filter(|h| h.start_ms.is_some())
                    .map(|h| h.pid)
                    .collect(),
                PeerLookup::NotFound => Vec::new(),
                other => panic!("unmeasured: {other:?}"),
            }
        }

        fn listener() -> (TcpListener, SocketAddr) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().unwrap();
            (listener, address)
        }

        /// A server that calls itself holds the client end: the server's pid
        /// with its start; its accepted socket is not a holder.
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_self_call_resolves_to_the_server() {
            let (listener, server) = listener();
            let client = TcpStream::connect(server).expect("connect");
            let (accepted, peer) = listener.accept().expect("accept");
            assert_eq!(peer, client.local_addr().unwrap());
            let lookup = resolve_loopback_peer(accepted.local_addr().unwrap(), peer);
            let PeerLookup::Found { holders } = &lookup else {
                panic!("{lookup:?}");
            };
            assert_eq!(holder_pids(&lookup), vec![std::process::id()]);
            assert_eq!(
                holders[0].start_ms,
                crate::process_events::process_start_ms(std::process::id())
            );
            assert!(holders[0].image.is_some());
        }

        /// A child's connection resolves to the child, not to the server
        /// that holds the accepted socket; the child's chain climbs to the
        /// server.
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_child_connection_resolves_to_the_child_alone() {
            let (listener, server) = listener();
            let (mut child, fields) = start(&format!("connect {server}"), "LOCAL ");
            let peer: SocketAddr = fields[1].parse().unwrap();
            let (accepted, accepted_peer) = listener.accept().expect("accept");
            assert_eq!(accepted_peer, peer);
            let lookup = resolve_loopback_peer(accepted.local_addr().unwrap(), peer);
            assert_eq!(holder_pids(&lookup), vec![child.id()]);
            let PeerLookup::Found { holders } = &lookup else {
                unreachable!()
            };
            let chain = walk_live_chain(child.id(), holders[0].start_ms);
            assert_eq!(chain.links[0].pid, child.id());
            assert_eq!(chain.links[1].pid, std::process::id());
            if cfg!(any(target_os = "linux", target_os = "macos")) {
                // Rooted, or (an unprivileged reader under an ancestor of
                // another user, a remote session's) stopped at a parent it
                // may not read: never read as gone.
                assert!(
                    matches!(chain.end, ChainEnd::Root | ChainEnd::Unreadable),
                    "{chain:?}"
                );
                assert_ne!(chain.end, ChainEnd::ParentGone, "{chain:?}");
            }
            drop(child.stdin.take());
            let _ = child.wait();
        }

        /// A socket handed to a child: on Linux and macOS both holders are
        /// listed, then the child alone once the parent's copy is closed; on
        /// Windows the owner (the process that created the socket) is the
        /// holder.
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn an_inherited_socket_lists_its_holders() {
            let (listener, server) = listener();
            let client = TcpStream::connect(server).expect("connect");
            let peer = client.local_addr().unwrap();
            let (accepted, _) = listener.accept().expect("accept");
            let kept = client.try_clone().expect("clone");
            let mut child = role_command("hold")
                .stdin(socket_as_stdio(client))
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn the holder");
            let stdout = child.stdout.take().expect("stdout");
            assert!(BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .any(|line| line.ends_with("READY")));
            let server_local = accepted.local_addr().unwrap();
            let both = holder_pids(&resolve_loopback_peer(server_local, peer));
            drop(kept);
            let after = holder_pids(&resolve_loopback_peer(server_local, peer));
            let _ = child.kill();
            let _ = child.wait();
            if cfg!(windows) {
                assert_eq!(both, vec![std::process::id()]);
                assert_eq!(after, vec![std::process::id()]);
            } else {
                let mut expected = vec![std::process::id(), child.id()];
                expected.sort();
                assert_eq!(both, expected);
                assert_eq!(after, vec![child.id()]);
            }
        }

        /// A client that handed its socket on and exited: on Linux and macOS
        /// the process it handed it to holds it; on Windows the owner is
        /// listed without a start (it exited, it cannot be read). A client
        /// that exited without handing it on leaves no live holder.
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_dead_holder_is_never_a_live_one() {
            let (listener, server) = listener();
            let (mut client, fields) = start(&format!("handoff {server}"), "LOCAL ");
            let peer: SocketAddr = fields[1].parse().unwrap();
            let grandchild: u32 = fields[3].parse().unwrap();
            let client_start: u64 = fields[5].parse().unwrap();
            let client_pid = client.id();
            let _ = client.wait();
            let (accepted, _) = listener.accept().expect("accept");
            let lookup = resolve_loopback_peer(accepted.local_addr().unwrap(), peer);
            kill(grandchild);
            if cfg!(windows) {
                let PeerLookup::Found { holders } = &lookup else {
                    panic!("{lookup:?}");
                };
                assert_eq!(holders.len(), 1, "{holders:?}");
                assert_eq!(holders[0].pid, client_pid);
                // Exited (this test still holds its process handle, so its
                // object, and its creation time, are still there), or the
                // pid already went to another process (another start):
                // never the client's start.
                assert_ne!(holders[0].start_ms, Some(client_start), "{holders:?}");
            } else {
                assert_eq!(holder_pids(&lookup), vec![grandchild]);
            }

            let (mut client, fields) = start(&format!("connect_exit {server}"), "LOCAL ");
            let peer: SocketAddr = fields[1].parse().unwrap();
            let _ = client.wait();
            let (accepted, _) = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_millis(200));
            let lookup = resolve_loopback_peer(accepted.local_addr().unwrap(), peer);
            assert!(live_holder_pids(&lookup).is_empty(), "{lookup:?}");
        }

        /// The client's half of the hand-off (Python, whose standard
        /// library passes a descriptor over a Unix socket): connect, print
        /// `LOCAL <addr>`, wait for the server's first byte (its answer to
        /// the handshake), write the call, hand the socket over the Unix
        /// socket that is its stdin, close its own copy, print `HANDED`,
        /// stay alive.
        #[cfg(unix)]
        const HANDOFF_WRITER: &str = r#"
import socket, sys, time
host, port = sys.argv[1].rsplit(':', 1)
s = socket.create_connection((host, int(port)))
print('LOCAL %s:%d' % s.getsockname()[:2], flush=True)
s.recv(1)
s.sendall(b'call')
unix = socket.socket(fileno=0)
socket.send_fds(unix, [b'x'], [s.fileno()])
s.close()
print('HANDED', flush=True)
time.sleep(30)
"#;

        /// The receiver: takes the descriptor from its stdin, prints `HOLD`,
        /// keeps it.
        #[cfg(unix)]
        const HANDOFF_RECEIVER: &str = r#"
import socket, time
unix = socket.socket(fileno=0)
msg, fds, flags, addr = socket.recv_fds(unix, 1, 1)
print('HOLD', flush=True)
time.sleep(30)
"#;

        /// The hand-off a reader of the holders at the call misses: the
        /// client writes its call, passes the socket to another process
        /// over a Unix socket and closes its copy. Read again then, the
        /// connection's holders are the receiver alone; read at accept and
        /// kept, they still name the writer.
        #[cfg(unix)]
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn the_holders_read_at_accept_keep_a_writer_that_handed_its_socket_on() {
            use std::io::Read;
            use std::os::fd::OwnedFd;
            use std::os::unix::net::UnixStream;
            let python = [
                "/usr/bin/python3",
                "/usr/local/bin/python3",
                "/opt/homebrew/bin/python3",
            ]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists());
            let Some(python) = python else {
                println!("skipped: no python3");
                return;
            };
            let has_send_fds = Command::new(python)
                .args(["-I", "-c", "import socket; socket.send_fds"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if !has_send_fds {
                println!("skipped: python3 without socket.send_fds");
                return;
            }
            let (listener, server) = listener();
            let (writer_end, receiver_end) = UnixStream::pair().expect("socket pair");
            let mut receiver = Command::new(python)
                .args(["-I", "-c", HANDOFF_RECEIVER])
                .stdin(Stdio::from(OwnedFd::from(receiver_end)))
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the receiver");
            let mut writer = Command::new(python)
                .args(["-I", "-c", HANDOFF_WRITER, &server.to_string()])
                .stdin(Stdio::from(OwnedFd::from(writer_end)))
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the writer");
            let mut writer_lines = BufReader::new(writer.stdout.take().expect("stdout")).lines();
            let local = writer_lines
                .by_ref()
                .map_while(Result::ok)
                .find_map(|line| line.strip_prefix("LOCAL ").map(str::to_string))
                .expect("the writer's address");
            let peer: SocketAddr = local.parse().expect("an address");
            let (mut accepted, accepted_peer) = listener.accept().expect("accept");
            assert_eq!(accepted_peer, peer);
            // At accept, before the server answers: the writer holds it.
            let mut connection = AcceptedPeer::read_at_accept(accepted.local_addr().unwrap(), peer);
            let writer_start = crate::process_events::process_start_ms(writer.id());
            assert_eq!(holder_pids(&connection.at_accept), vec![writer.id()]);
            // The server answers; the writer writes, hands over, closes.
            accepted.write_all(b"h").expect("answer");
            let mut call = [0u8; 4];
            accepted.read_exact(&mut call).expect("the call");
            assert_eq!(&call, b"call");
            assert!(writer_lines
                .by_ref()
                .map_while(Result::ok)
                .any(|line| line.ends_with("HANDED")));
            assert!(BufReader::new(receiver.stdout.take().expect("stdout"))
                .lines()
                .map_while(Result::ok)
                .any(|line| line.ends_with("HOLD")));
            // Read again at the call: the receiver alone.
            let now = connection.read_again();
            let _ = writer.kill();
            let _ = receiver.kill();
            let _ = writer.wait();
            let _ = receiver.wait();
            assert_eq!(holder_pids(&now.holders), vec![receiver.id()]);
            // Kept: the writer, with its start, and the receiver.
            let kept: Vec<u32> = connection.holders.iter().map(|holder| holder.pid).collect();
            assert_eq!(kept, vec![writer.id(), receiver.id()]);
            assert_eq!(connection.holders[0].start_ms, writer_start);
            assert!(writer_start.is_some());
        }

        /// A python3 with `socket.send_fds`, or `None` (the test is then
        /// skipped, and says so).
        #[cfg(unix)]
        fn python_with_send_fds() -> Option<&'static str> {
            let python = [
                "/usr/bin/python3",
                "/usr/local/bin/python3",
                "/opt/homebrew/bin/python3",
            ]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists())?;
            Command::new(python)
                .args(["-I", "-c", "import socket; socket.send_fds"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
                .then_some(python)
        }

        /// Whether this test process can read the kernel's record of
        /// another process's socket, by a probe: a child's connection, read
        /// back. On Linux the L7 eBPF program is loaded first where the
        /// build and the host allow it (the `ebpf` feature, root); on macOS
        /// some releases serve an unprivileged reader its own sockets alone.
        fn load_the_connector_record() -> bool {
            #[cfg(target_os = "linux")]
            let _ = crate::l7_ebpf::is_available();
            let (listener, server) = listener();
            let (mut child, fields) = start(&format!("connect {server}"), "LOCAL ");
            let peer: SocketAddr = fields[1].parse().unwrap();
            let (accepted, _) = listener.accept().expect("accept");
            let record = kernel_client_record(accepted.local_addr().unwrap(), peer);
            let child_pid = child.id();
            drop(child.stdin.take());
            let _ = child.wait();
            matches!(&record, KernelRecord::Named { processes } if processes.iter().any(|named| named.pid == child_pid))
        }

        /// The kernel's record of a client end names the process that
        /// connected: this test process, connecting to itself (macOS: the
        /// last-I/O process; Linux: the connector, with the eBPF program
        /// loaded; Windows: the owner).
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn the_kernel_names_the_process_that_connected() {
            let loaded = load_the_connector_record();
            let (listener, server) = listener();
            let client = TcpStream::connect(server).expect("connect");
            let peer = client.local_addr().unwrap();
            let (accepted, _) = listener.accept().expect("accept");
            let record = kernel_client_record(accepted.local_addr().unwrap(), peer);
            println!("kernel record of a client end: {record:?}");
            // In a nested pid namespace (a container) the eBPF program names
            // the connector by its pid in the host's namespace: no process
            // of this namespace holds it, and the probe above could not match
            // its child either. The record cannot be checked here.
            if cfg!(target_os = "linux") && !loaded {
                if let KernelRecord::Named { processes } = &record {
                    let foreign = processes.iter().all(|named| {
                        named.pid != std::process::id()
                            && crate::process_events::process_start_ms(named.pid).is_none()
                    });
                    if foreign {
                        println!("skipped: the kernel names pids of another pid namespace");
                        return;
                    }
                }
            }
            if cfg!(target_os = "linux") && !loaded {
                assert!(
                    matches!(record, KernelRecord::Unmeasured { .. }),
                    "{record:?}"
                );
                println!(
                    "skipped: eBPF not loaded ({})",
                    crate::l7_ebpf::ebpf_support()
                );
                return;
            }
            let KernelRecord::Named { processes } = record else {
                panic!("no record of the client end");
            };
            assert_eq!(processes[0].pid, std::process::id());
            assert_eq!(
                processes[0].start_ms,
                crate::process_events::process_start_ms(std::process::id())
            );
            let role = processes[0].role;
            if cfg!(target_os = "macos") {
                assert_eq!(role, KernelRole::LastIo);
            } else if cfg!(target_os = "linux") {
                assert_eq!(role, KernelRole::Connector);
            } else {
                assert_eq!(role, KernelRole::Owner);
            }
            // The server's own end is no client end: its record is the
            // reversed one.
            let server_end = kernel_client_record(peer, accepted.local_addr().unwrap());
            if let KernelRecord::Named { processes } = &server_end {
                assert_eq!(processes[0].pid, std::process::id(), "{server_end:?}");
            }
            let accepted_peer = AcceptedPeer::read_at_accept(accepted.local_addr().unwrap(), peer);
            assert_eq!(accepted_peer.unresolved(), None, "{accepted_peer:?}");
        }

        /// One batch reads the records of several client ends, in order:
        /// the records one read each gives, and an end off the loopback
        /// unmeasured in its place (macOS and Windows: one read of the
        /// socket table for the batch).
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_batch_reads_each_client_end_in_order() {
            let (listener, server) = listener();
            let clients: Vec<TcpStream> = (0..3)
                .map(|_| TcpStream::connect(server).expect("connect"))
                .collect();
            let accepted: Vec<TcpStream> = (0..3)
                .map(|_| listener.accept().expect("accept").0)
                .collect();
            let server_local = accepted[0].local_addr().unwrap();
            let mut pairs: Vec<(SocketAddr, SocketAddr)> = clients
                .iter()
                .map(|client| (server_local, client.local_addr().unwrap()))
                .collect();
            pairs.insert(1, (server_local, "10.0.0.1:4000".parse().unwrap()));
            let records = kernel_client_records(&pairs);
            assert_eq!(records.len(), 4);
            assert!(
                matches!(records[1], KernelRecord::Unmeasured { .. }),
                "{:?}",
                records[1]
            );
            for (index, record) in records.iter().enumerate() {
                if index == 1 {
                    continue;
                }
                let KernelRecord::Named { processes } = record else {
                    panic!("{index}: {record:?}");
                };
                assert_eq!(processes[0].pid, std::process::id());
                assert_eq!(
                    *record,
                    kernel_client_record(pairs[index].0, pairs[index].1),
                    "{index}"
                );
            }
        }

        /// A connection established before the eBPF program attached has no
        /// connector record: the program files a connection when it is
        /// established. Linux only, and only where this test process loads
        /// the program itself (run it alone, as root, with the `ebpf`
        /// feature); elsewhere it says why it did not run.
        #[cfg(target_os = "linux")]
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_connection_older_than_the_program_has_no_connector_record() {
            if crate::l7_ebpf::is_loaded() {
                println!("skipped: the program was loaded before this test");
                return;
            }
            let (listener, server) = listener();
            let client = TcpStream::connect(server).expect("connect");
            let peer = client.local_addr().unwrap();
            let (accepted, _) = listener.accept().expect("accept");
            if !crate::l7_ebpf::is_available() {
                println!(
                    "skipped: eBPF not loaded ({})",
                    crate::l7_ebpf::ebpf_support()
                );
                return;
            }
            let older = kernel_client_record(accepted.local_addr().unwrap(), peer);
            println!("a connection older than the program: {older:?}");
            assert_eq!(older, KernelRecord::NotFound);
            let accepted_peer = AcceptedPeer::read_at_accept(accepted.local_addr().unwrap(), peer);
            assert_eq!(
                accepted_peer.unresolved(),
                Some(Unresolved::KernelRecordMissing)
            );
            // A connection made after it is filed.
            let newer = TcpStream::connect(server).expect("connect");
            let newer_peer = newer.local_addr().unwrap();
            let (newer_accepted, _) = listener.accept().expect("accept");
            let record = kernel_client_record(newer_accepted.local_addr().unwrap(), newer_peer);
            println!("a connection after the program attached: {record:?}");
            assert!(matches!(record, KernelRecord::Named { .. }), "{record:?}");
        }

        /// The park: a process that receives sockets over a Unix socket and
        /// keeps them. `PARK` keeps it, `BACK` hands the last one back.
        #[cfg(unix)]
        const PARK: &str = r#"
import socket, os, time
s = socket.socket(fileno=0)
held = []
while True:
    msg, fds, flags, addr = socket.recv_fds(s, 16, 4)
    if not msg:
        break
    if msg.startswith(b'PARK'):
        held.extend(fds)
        s.send(b'HELD')
    elif msg.startswith(b'BACK'):
        fd = held.pop()
        socket.send_fds(s, [b'FD'], [fd])
        s.recv(4)
        os.close(fd)
time.sleep(1)
"#;

        /// The parked writer: connects without blocking, parks the socket
        /// and closes its copy before the server can read the connection,
        /// takes it back for the handshake and its call, parks it again.
        /// Each side closes its copy once the other has the socket: one in
        /// flight is in no process's descriptors, and macOS can shut it
        /// down when its last copy is closed meanwhile.
        #[cfg(unix)]
        const PARKED_WRITER: &str = r#"
import socket, sys, subprocess, os
port = int(sys.argv[1]); park = sys.argv[2]
a, b = socket.socketpair()
p = subprocess.Popen([sys.executable, '-I', '-c', park], stdin=b.fileno())
b.close()
c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
c.setblocking(False)
c.connect_ex(('127.0.0.1', port))
local = c.getsockname()[1]
socket.send_fds(a, [b'PARK'], [c.fileno()])
a.recv(4)
c.close()
print('PARKED', local, os.getpid(), p.pid, flush=True)
sys.stdin.readline()
socket.send_fds(a, [b'BACK'], [])
msg, fds, _, _ = socket.recv_fds(a, 16, 1)
a.send(b'TOOK')
c = socket.socket(fileno=fds[0])
c.setblocking(True)
c.recv(1)
c.sendall(b'CALL')
socket.send_fds(a, [b'PARK'], [c.fileno()])
a.recv(4)
c.close()
print('WROTE', flush=True)
sys.stdin.readline()
a.close()
p.wait()
"#;

        /// A writer that parks its socket with another process right after
        /// `connect`, before the server reads the connection, and again
        /// right after its call: no read of the holders finds it. The
        /// kernel's record still names it, at accept and at the call, so
        /// the connection's processes include it; or, where the record
        /// cannot be read, the connection is unresolved. Never the park
        /// alone.
        #[cfg(unix)]
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn a_parked_writer_is_named_by_the_kernel() {
            let Some(python) = python_with_send_fds() else {
                println!("skipped: no python3 with socket.send_fds");
                return;
            };
            let loaded = load_the_connector_record();
            let (listener, server) = listener();
            let mut writer = Command::new(python)
                .args(["-I", "-c", PARKED_WRITER, &server.port().to_string(), PARK])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the writer");
            let mut out = BufReader::new(writer.stdout.take().expect("stdout"));
            let mut line = String::new();
            out.read_line(&mut line).expect("the writer's line");
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(fields.first(), Some(&"PARKED"), "{line}");
            let client_port: u16 = fields[1].parse().unwrap();
            let writer_pid: u32 = fields[2].parse().unwrap();
            let park_pid: u32 = fields[3].parse().unwrap();
            let (mut accepted, peer) = listener.accept().expect("accept");
            assert_eq!(peer.port(), client_port);
            let mut connection = AcceptedPeer::read_at_accept(accepted.local_addr().unwrap(), peer);
            accepted.write_all(b"S").expect("answer");
            let mut stdin = writer.stdin.take().expect("stdin");
            stdin.write_all(b"GO\n").expect("go");
            let mut call = [0u8; 4];
            std::io::Read::read_exact(&mut accepted, &mut call).expect("the call");
            assert_eq!(&call, b"CALL");
            line.clear();
            out.read_line(&mut line).expect("the writer's line");
            assert!(line.starts_with("WROTE"), "{line}");
            let at_call = connection.read_again();
            println!("parked writer {writer_pid}, park {park_pid}");
            println!(
                "at accept: {:?} / {:?}",
                connection.at_accept, connection.kernel_at_accept
            );
            println!("at the call: {at_call:?}");
            let _ = stdin.write_all(b"END\n");
            drop(stdin);
            let _ = writer.wait();
            // No read of the holders found the writer.
            assert!(connection
                .holders
                .iter()
                .all(|holder| holder.pid != writer_pid));
            assert!(connection
                .holders
                .iter()
                .any(|holder| holder.pid == park_pid));
            let processes: Vec<u32> = connection.processes().iter().map(|p| p.0).collect();
            if !loaded {
                // No kernel record of another process's socket to read
                // here: never settled by the park.
                assert!(connection.unresolved().is_some());
                // In a nested pid namespace (a container) the record is read
                // and names a pid of the host's namespace: no process here.
                let foreign = matches!(
                    &connection.kernel_at_accept,
                    KernelRecord::Named { processes } if processes.iter().all(|named| {
                        crate::process_events::process_start_ms(named.pid).is_none()
                    })
                );
                assert!(connection.kernel_record_missing_reads > 0 || foreign);
                println!("the kernel record of another process's socket is not readable here: unresolved");
                return;
            }
            // The kernel names the writer at accept and at the call.
            let named = |record: &KernelRecord| match record {
                KernelRecord::Named { processes } => processes.iter().map(|p| p.pid).collect(),
                _ => Vec::new(),
            };
            assert!(named(&connection.kernel_at_accept).contains(&writer_pid));
            assert!(named(&at_call.kernel).contains(&writer_pid));
            assert!(processes.contains(&writer_pid), "{processes:?}");
        }

        /// The race at accept, as a server runs it: the writer connects
        /// without blocking, hands each socket to the park and closes its
        /// copy at once; the server reads each connection the moment
        /// `accept` returns. Every connection names the writer or is
        /// unresolved; none is settled by the park alone. Prints the counts.
        #[cfg(unix)]
        #[test]
        #[serial_test::serial(local_peer_live)]
        fn the_accept_read_races_a_parked_writer() {
            const RACE_PARK: &str = r#"
import socket, time
s = socket.socket(fileno=0)
held = []
while True:
    msg, fds, flags, addr = socket.recv_fds(s, 16, 4)
    if not msg:
        break
    held.extend(fds)
time.sleep(1)
"#;
            const RACE_WRITER: &str = r#"
import socket, sys, subprocess, os
port = int(sys.argv[1]); park = sys.argv[2]; n = int(sys.argv[3])
a, b = socket.socketpair()
p = subprocess.Popen([sys.executable, '-I', '-c', park], stdin=b.fileno())
b.close()
print('READY', os.getpid(), p.pid, flush=True)
for i in range(n):
    sys.stdin.readline()
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.setblocking(False)
    c.connect_ex(('127.0.0.1', port))
    socket.send_fds(a, [b'PARK'], [c.fileno()])
    c.close()
a.close()
p.wait()
"#;
            const N: usize = 40;
            let Some(python) = python_with_send_fds() else {
                println!("skipped: no python3 with socket.send_fds");
                return;
            };
            let loaded = load_the_connector_record();
            let (listener, server) = listener();
            let mut writer = Command::new(python)
                .args([
                    "-I",
                    "-c",
                    RACE_WRITER,
                    &server.port().to_string(),
                    RACE_PARK,
                    &N.to_string(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the writer");
            let mut out = BufReader::new(writer.stdout.take().expect("stdout"));
            let mut line = String::new();
            out.read_line(&mut line).expect("the writer's line");
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(fields.first(), Some(&"READY"), "{line}");
            let writer_pid: u32 = fields[1].parse().unwrap();
            let park_pid: u32 = fields[2].parse().unwrap();
            let mut stdin = writer.stdin.take().expect("stdin");
            let (mut kernel_named_writer, mut holders_named_writer, mut unresolved, mut park_alone) =
                (0, 0, 0, 0);
            let mut kept = Vec::new();
            for _ in 0..N {
                stdin.write_all(b"\n").unwrap();
                stdin.flush().unwrap();
                let (accepted, peer) = listener.accept().expect("accept");
                let connection = AcceptedPeer::read_at_accept(accepted.local_addr().unwrap(), peer);
                let by_kernel = connection.kernel_named.iter().any(|n| n.pid == writer_pid);
                let by_holders = connection.holders.iter().any(|h| h.pid == writer_pid);
                kernel_named_writer += usize::from(by_kernel);
                holders_named_writer += usize::from(by_holders);
                let processes: Vec<u32> = connection.processes().iter().map(|p| p.0).collect();
                match connection.unresolved() {
                    Some(_) => unresolved += 1,
                    None => {
                        if !processes.contains(&writer_pid) {
                            park_alone += 1;
                        }
                    }
                }
                assert!(
                    processes.contains(&writer_pid) || connection.unresolved().is_some(),
                    "settled without the writer: {connection:?}"
                );
                if processes == vec![park_pid] {
                    assert!(
                        connection.unresolved().is_some(),
                        "the park alone: {connection:?}"
                    );
                }
                kept.push(accepted);
            }
            drop(stdin);
            let _ = writer.wait();
            println!(
                "RACE {N} reads at accept (kernel record of another process readable: {loaded}): kernel named the writer {kernel_named_writer}, holders named it {holders_named_writer}, unresolved {unresolved}, settled by the park alone {park_alone}"
            );
            assert_eq!(park_alone, 0);
            if loaded {
                assert_eq!(kernel_named_writer, N);
            } else {
                assert_eq!(unresolved, N);
            }
        }
    }
}
