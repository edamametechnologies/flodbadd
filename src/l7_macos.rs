// macOS-native socket-to-PID resolution via libproc's PROC_PIDFDSOCKETINFO.
//
// Builds a Session -> PID map by iterating every process's file descriptors
// and calling proc_pidfdinfo(PROC_PIDFDSOCKETINFO) on socket FDs. This is a
// direct replacement for the netstat2 code path on macOS, eliminating the
// external dependency for socket enumeration and giving us:
//   - Direct PID binding (no separate associated_pids lookup)
//   - TCP state visibility (via tcpsi_state)
//   - Better UDP accuracy (socket FDs carry the binding info)

#![cfg(target_os = "macos")]

use crate::l7_endpoints::{evidence_end, HostAddresses, SessionEnd, SocketEndpoints};
use crate::sessions::{is_in_shared_temp, Protocol, Session};
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::ffi::CStr;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::trace;

// --- Constants from <sys/proc_info.h> ---

const PROC_PIDLISTFDS: i32 = 1;
const PROC_PIDFDSOCKETINFO: i32 = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 30;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const SOCKINFO_TCP: i32 = 2;
const SOCKINFO_IN: i32 = 1;
const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

// --- FFI struct definitions ---
// Layouts validated against macOS arm64/x86_64 headers via offsetof/sizeof tests.

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct proc_fdinfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct proc_fileinfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct in4in6_addr {
    i46a_pad32: [u32; 3],
    i46a_addr4: [u8; 4],
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct in_sockinfo {
    insi_fport: i32, // foreign port (network byte order in the struct, but kernel fills host order)
    insi_lport: i32, // local port
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8, // INI_IPV4 = 1, INI_IPV6 = 2
    insi_ip_ttl: u8,
    _pad: [u8; 6],      // alignment to offset 32
    insi_faddr: InAddr, // foreign address (union)
    insi_laddr: InAddr, // local address (union)
    insi_v4: u8,
    insi_v6: u8,
    _pad2: [u8; 10], // pad to 80 bytes total
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
union InAddr {
    ina_46: in4in6_addr,
    ina_6: [u8; 16],
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct tcp_sockinfo {
    tcpsi_ini: in_sockinfo,
    tcpsi_state: i32,
    tcpsi_timer: [i32; 4],
    tcpsi_mss: i32,
    tcpsi_flags: u32,
    _pad: [u8; 4],
    tcpsi_tp: u64,
}

// vinfo_stat: 136 bytes (exact layout from offsetof checks)
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct vinfo_stat {
    _data: [u8; 136],
}

// sockbuf_info: 24 bytes
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct sockbuf_info {
    _data: [u8; 24],
}

// The soi_proto union is 528 bytes (largest member: un_sockinfo at 528).
// We only read tcp_sockinfo (120) or in_sockinfo (80) from it.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
union soi_proto_union {
    pri_tcp: tcp_sockinfo, // SOCKINFO_TCP
    pri_in: in_sockinfo,   // SOCKINFO_IN
    _pad: [u8; 528],
}

// socket_info: 768 bytes total
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct socket_info {
    soi_stat: vinfo_stat,       // off 0,   size 136
    soi_so: u64,                // off 136,  size 8
    soi_pcb: u64,               // off 144,  size 8
    soi_type: i32,              // off 152
    soi_protocol: i32,          // off 156
    soi_family: i32,            // off 160
    soi_options: i16,           // off 164
    soi_linger: i16,            // off 166
    soi_state: i16,             // off 168
    soi_qlen: i16,              // off 170
    soi_incqlen: i16,           // off 172
    soi_qlimit: i16,            // off 174
    soi_timeo: i16,             // off 176
    soi_error: u16,             // off 178
    soi_oobmark: u32,           // off 180
    soi_rcv: sockbuf_info,      // off 184, size 24
    soi_snd: sockbuf_info,      // off 208, size 24
    soi_kind: i32,              // off 232
    _pad_kind: [u8; 4],         // alignment pad to offset 240
    soi_proto: soi_proto_union, // off 240, size 528
}

// socket_fdinfo: 792 bytes total (24 + 768)
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone)]
struct socket_fdinfo {
    pfi: proc_fileinfo, // off 0,  size 24
    psi: socket_info,   // off 24, size 768
}

extern "C" {
    fn proc_pidinfo(
        pid: i32,
        flavor: i32,
        arg: u64,
        buffer: *mut std::ffi::c_void,
        buffersize: i32,
    ) -> i32;
    fn proc_pidfdinfo(
        pid: i32,
        fd: i32,
        flavor: i32,
        buffer: *mut std::ffi::c_void,
        buffersize: i32,
    ) -> i32;
    fn proc_listallpids(buffer: *mut i32, buffersize: i32) -> i32;
    fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, buffersize: u32) -> i32;
    fn proc_name(pid: i32, buffer: *mut std::ffi::c_void, buffersize: u32) -> i32;
}

/// Lightweight process identity from libproc. Unlike sysinfo's process
/// snapshot, this can resolve very short-lived child processes immediately
/// after socket-to-PID attribution.
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    let mut name_buf = vec![0u8; 1024];
    let name_len = unsafe {
        proc_name(
            pid as i32,
            name_buf.as_mut_ptr() as *mut std::ffi::c_void,
            name_buf.len() as u32,
        )
    };
    let process_name = if name_len > 0 {
        let len = (name_len as usize).min(name_buf.len());
        String::from_utf8_lossy(&name_buf[..len])
            .trim_end_matches('\0')
            .to_string()
    } else {
        String::new()
    };

    let mut path_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let path_len = unsafe {
        proc_pidpath(
            pid as i32,
            path_buf.as_mut_ptr() as *mut std::ffi::c_void,
            path_buf.len() as u32,
        )
    };
    let process_path = if path_len > 0 {
        unsafe { CStr::from_ptr(path_buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .to_string()
    } else {
        String::new()
    };

    if process_name.is_empty() && process_path.is_empty() {
        None
    } else {
        Some((process_name, process_path))
    }
}

/// The path of the program process `pid` runs, given the path it was started
/// by (`started_as`, what the kernel keeps of the start and the process list
/// shows) and its working directory.
///
/// A program started by a relative path (`./bin/tool`) is kept by that path,
/// which says neither where the file is nor which file it is: the kernel's
/// path of the running file is used. So it is for a file in a shared
/// temporary directory that was started through a link somewhere else. Any
/// other program keeps the path it was started by, a link included.
pub fn program_path(pid: u32, started_as: &str, cwd: Option<&Path>) -> String {
    choose_program_path(
        started_as,
        || process_identity(pid).map(|(_, path)| path),
        cwd,
    )
}

/// [`program_path`]'s choice, the kernel's path of the running file asked for
/// with `file`. It gives none for a file that was removed since the start.
fn choose_program_path(
    started_as: &str,
    file: impl FnOnce() -> Option<String>,
    cwd: Option<&Path>,
) -> String {
    let file = file().filter(|file| file.starts_with('/'));
    if started_as.starts_with('/') {
        return match file {
            Some(file) if is_in_shared_temp(&file) && !is_in_shared_temp(started_as) => file,
            _ => started_as.to_string(),
        };
    }
    if let Some(file) = file {
        return file;
    }
    if started_as.is_empty() {
        return String::new();
    }
    match cwd.filter(|cwd| cwd.is_absolute()) {
        Some(cwd) => cwd
            .join(started_as)
            .components()
            .collect::<PathBuf>()
            .to_string_lossy()
            .into_owned(),
        None => started_as.to_string(),
    }
}

fn decode_addr(addr: &InAddr, vflag: u8, family: i32) -> Option<IpAddr> {
    unsafe {
        if family == AF_INET || vflag == 1 {
            Some(IpAddr::V4(Ipv4Addr::from(addr.ina_46.i46a_addr4)))
        } else if family == AF_INET6 || vflag == 2 {
            Some(IpAddr::V6(Ipv6Addr::from(addr.ina_6)))
        } else {
            None
        }
    }
}

/// Information about a single socket owned by a process.
#[derive(Debug, Clone)]
pub struct MacosSocketEntry {
    pub pid: u32,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub tcp_state: Option<i32>,
}

/// Scan all socket FDs for a single process. Returns entries for AF_INET/AF_INET6
/// TCP and UDP sockets only. Silently skips FDs that cannot be queried (permission
/// denied, race with process exit, etc.).
pub fn scan_process_sockets(pid: u32) -> Vec<MacosSocketEntry> {
    let fd_size = mem::size_of::<proc_fdinfo>() as i32;

    let buf_size = unsafe { proc_pidinfo(pid as i32, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if buf_size <= 0 {
        return Vec::new();
    }

    let num_fds = buf_size / fd_size;
    let mut fd_buf: Vec<proc_fdinfo> = Vec::with_capacity(num_fds as usize);
    let ret = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDLISTFDS,
            0,
            fd_buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf_size,
        )
    };
    if ret <= 0 {
        return Vec::new();
    }
    unsafe { fd_buf.set_len((ret / fd_size) as usize) };

    let mut entries = Vec::new();
    let sfd_size = mem::size_of::<socket_fdinfo>() as i32;

    for fd_info in &fd_buf {
        if fd_info.proc_fdtype != PROX_FDTYPE_SOCKET {
            continue;
        }

        let mut sfd: socket_fdinfo = unsafe { mem::zeroed() };
        let ret = unsafe {
            proc_pidfdinfo(
                pid as i32,
                fd_info.proc_fd,
                PROC_PIDFDSOCKETINFO,
                &mut sfd as *mut _ as *mut std::ffi::c_void,
                sfd_size,
            )
        };
        if ret < sfd_size {
            continue;
        }

        let family = sfd.psi.soi_family;
        if family != AF_INET && family != AF_INET6 {
            continue;
        }

        let proto_raw = sfd.psi.soi_protocol;
        let kind = sfd.psi.soi_kind;

        let (protocol, ini, tcp_state) = if proto_raw == IPPROTO_TCP && kind == SOCKINFO_TCP {
            let tcp = unsafe { sfd.psi.soi_proto.pri_tcp };
            (Protocol::TCP, tcp.tcpsi_ini, Some(tcp.tcpsi_state))
        } else if proto_raw == IPPROTO_UDP && kind == SOCKINFO_IN {
            let udp = unsafe { sfd.psi.soi_proto.pri_in };
            (Protocol::UDP, udp, None)
        } else {
            continue;
        };

        let local_ip = match decode_addr(&ini.insi_laddr, ini.insi_vflag, family) {
            Some(ip) => ip,
            None => continue,
        };
        let remote_ip = match decode_addr(&ini.insi_faddr, ini.insi_vflag, family) {
            Some(ip) => ip,
            None => continue,
        };

        let local_port = (ini.insi_lport as u16).to_be();
        let remote_port = (ini.insi_fport as u16).to_be();

        entries.push(MacosSocketEntry {
            pid,
            protocol,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            tcp_state,
        });
    }

    entries
}

// proc_bsdinfo (PROC_PIDTBSDINFO): 136 bytes.
#[allow(non_camel_case_types, dead_code)]
#[repr(C)]
#[derive(Copy, Clone)]
struct proc_bsdinfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [c_char; 16],
    pbi_name: [c_char; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}
const PROC_PIDTBSDINFO: i32 = 3;

/// Parent pid, effective uid and start time (seconds since the epoch) of a
/// running process, from libproc's BSD info; `None` when the process is gone
/// or not visible. The Endpoint Security rundown reads it for the processes
/// that predate the client.
#[cfg_attr(not(feature = "endpointsecurity"), allow(dead_code))]
pub fn process_bsd_info(pid: u32) -> Option<(u32, u32, u64)> {
    let mut info: proc_bsdinfo = unsafe { mem::zeroed() };
    let size = mem::size_of::<proc_bsdinfo>() as i32;
    let written = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDTBSDINFO,
            0,
            &mut info as *mut proc_bsdinfo as *mut std::ffi::c_void,
            size,
        )
    };
    if written != size {
        return None;
    }
    Some((info.pbi_ppid, info.pbi_uid, info.pbi_start_tvsec))
}

/// The start of process `pid` as the kernel records it, in milliseconds
/// since the Unix epoch (`pbi_start_tvsec` and `pbi_start_tvusec`: the start
/// Endpoint Security reports as `start_time`). `None` for a process that is
/// gone or that this process may not inspect.
pub fn process_start_ms(pid: u32) -> Option<u64> {
    let mut info: proc_bsdinfo = unsafe { mem::zeroed() };
    let size = mem::size_of::<proc_bsdinfo>() as i32;
    let written = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDTBSDINFO,
            0,
            &mut info as *mut proc_bsdinfo as *mut std::ffi::c_void,
            size,
        )
    };
    if written != size {
        return None;
    }
    info.pbi_start_tvsec
        .checked_mul(1_000)?
        .checked_add(info.pbi_start_tvusec / 1_000)
        .filter(|ms| *ms > 0)
}

// --- The code signature of a running process (<sys/codesign.h>) ---

const CS_OPS_STATUS: u32 = 0;
const CS_OPS_IDENTITY: u32 = 11;
const CS_OPS_TEAMID: u32 = 14;
const CS_VALID: u32 = 0x0000_0001;
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
const CS_DEBUGGED: u32 = 0x1000_0000;
/// `ENOENT` (<sys/errno.h>): the kernel holds no such identity for the code.
const ERRNO_ENOENT: i32 = 2;
/// The blob `CS_OPS_IDENTITY` and `CS_OPS_TEAMID` write: an 8-byte header
/// (the second word, big-endian, is the blob's whole length) and the
/// identifier with its terminating NUL.
const CS_IDENTITY_HEADER: usize = 8;
const CS_IDENTITY_BUFFER: usize = 1_024;

extern "C" {
    fn csops(pid: i32, ops: u32, useraddr: *mut std::ffi::c_void, usersize: usize) -> i32;
}

/// The code signature of the code a process runs, as the kernel holds it for
/// the process (the facts Endpoint Security reports on an exec), not the
/// file on disk, which can have changed since the process loaded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningCodeSignature {
    /// The signing identifier, `None` when the signature has none or is not
    /// valid for the running code.
    pub signing_id: Option<String>,
    /// The team identifier, `None` for an ad hoc, unsigned or platform
    /// signature, or one not valid for the running code.
    pub team_id: Option<String>,
    pub is_platform_binary: bool,
}

/// What [`running_code_signature`] asks the kernel, behind a seam: the
/// process's start, and `csops`' status flags and identity blobs, each
/// answer or the error number. The tests give it the error, the changed
/// start and the flag cases no live process offers on demand.
trait RunningCodeReader {
    fn start_ms(&self, pid: u32) -> Option<u64>;
    /// `CS_OPS_STATUS`: the flags, or the error number.
    fn status(&self, pid: u32) -> Result<u32, i32>;
    /// `CS_OPS_IDENTITY` / `CS_OPS_TEAMID` into `buf`, or the error number.
    fn blob(&self, pid: u32, ops: u32, buf: &mut [u8]) -> Result<(), i32>;
}

/// The kernel itself.
struct KernelCodeReader;

impl RunningCodeReader for KernelCodeReader {
    fn start_ms(&self, pid: u32) -> Option<u64> {
        process_start_ms(pid)
    }

    fn status(&self, pid: u32) -> Result<u32, i32> {
        let mut flags: u32 = 0;
        let rc = unsafe {
            csops(
                pid as i32,
                CS_OPS_STATUS,
                &mut flags as *mut u32 as *mut std::ffi::c_void,
                mem::size_of::<u32>(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        Ok(flags)
    }

    fn blob(&self, pid: u32, ops: u32, buf: &mut [u8]) -> Result<(), i32> {
        let rc = unsafe {
            csops(
                pid as i32,
                ops,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        Ok(())
    }
}

/// The kernel's identity blob for `ops` (`CS_OPS_IDENTITY`, `CS_OPS_TEAMID`):
/// `Some(None)` when the code has none (`ENOENT`), `None` when it could not
/// be read (any other error, a malformed blob): unmeasured, never "no
/// identity".
fn csops_identity(reader: &impl RunningCodeReader, pid: u32, ops: u32) -> Option<Option<String>> {
    let mut buf = [0u8; CS_IDENTITY_BUFFER];
    if let Err(errno) = reader.blob(pid, ops, &mut buf) {
        return (errno == ERRNO_ENOENT).then_some(None);
    }
    let length = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if length <= CS_IDENTITY_HEADER || length > buf.len() {
        return None;
    }
    let text = &buf[CS_IDENTITY_HEADER..length];
    let text = text.split(|byte| *byte == 0).next().unwrap_or_default();
    let text = std::str::from_utf8(text).ok()?.trim();
    Some((!text.is_empty()).then(|| text.to_string()))
}

/// The code signature of the code process `pid` runs, when the process is
/// still the one that started at `start_ms` (milliseconds since the Unix
/// epoch, as [`process_start_ms`] reads it): the start is read before and
/// after the kernel is asked, and a start that differs or cannot be read on
/// either side answers `None`, as does any error. `None` is unmeasured, never
/// "unsigned": a code without a valid signature answers with no identifier
/// and no team. The read operations need no privilege for another process.
pub fn running_code_signature(pid: u32, start_ms: u64) -> Option<RunningCodeSignature> {
    running_code_signature_with(&KernelCodeReader, pid, start_ms)
}

/// Whether the signing identity of a process vouches for the code it runs,
/// from its code signing status flags. The kernel names an identity that does
/// only while it holds the code valid. A process a debugger attached to
/// (`CS_DEBUGGED`) may run pages its signature does not cover, whatever
/// identity it loaded with: it reads as code no identity vouches for.
pub(crate) fn signature_vouches(flags: u32) -> bool {
    flags & CS_VALID != 0 && flags & CS_DEBUGGED == 0
}

fn running_code_signature_with(
    reader: &impl RunningCodeReader,
    pid: u32,
    start_ms: u64,
) -> Option<RunningCodeSignature> {
    if pid == 0 || reader.start_ms(pid)? != start_ms {
        return None;
    }
    let flags = reader.status(pid).ok()?;
    let valid = signature_vouches(flags);
    let (signing_id, team_id) = if valid {
        (
            csops_identity(reader, pid, CS_OPS_IDENTITY)?,
            csops_identity(reader, pid, CS_OPS_TEAMID)?,
        )
    } else {
        (None, None)
    };
    if reader.start_ms(pid)? != start_ms {
        return None;
    }
    Some(RunningCodeSignature {
        signing_id,
        team_id,
        is_platform_binary: valid && flags & CS_PLATFORM_BINARY != 0,
    })
}

/// List all PIDs on the system.
pub fn list_all_pids() -> Vec<u32> {
    let estimated = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if estimated <= 0 {
        return Vec::new();
    }

    let capacity = (estimated as usize) * 2;
    let mut buf: Vec<i32> = vec![0i32; capacity];
    let ret =
        unsafe { proc_listallpids(buf.as_mut_ptr(), (capacity * mem::size_of::<i32>()) as i32) };
    if ret <= 0 {
        return Vec::new();
    }

    buf.truncate(ret as usize);
    buf.into_iter()
        .filter(|&p| p > 0)
        .map(|p| p as u32)
        .collect()
}

/// Build a complete Session -> PID map by scanning every process on the system.
/// For TCP sockets with a full 4-tuple, creates an exact Session key.
/// For UDP sockets (often unconnected), maps by (local_port, protocol) so the
/// caller can use port-based fallback matching.
///
/// `filter_pids` optionally restricts scanning to a subset of PIDs (useful for tests).
pub fn scan_all_process_sockets(
    filter_pids: Option<&[u32]>,
) -> (HashMap<Session, u32>, Vec<MacosSocketEntry>) {
    let pids = match filter_pids {
        Some(subset) => subset.to_vec(),
        None => list_all_pids(),
    };

    let mut session_map: HashMap<Session, u32> = HashMap::new();
    let mut all_entries: Vec<MacosSocketEntry> = Vec::new();

    for pid in pids {
        let entries = scan_process_sockets(pid);
        for entry in entries {
            let session = Session {
                protocol: entry.protocol.clone(),
                src_ip: entry.local_ip,
                src_port: entry.local_port,
                dst_ip: entry.remote_ip,
                dst_port: entry.remote_port,
            };
            session_map.insert(session, entry.pid);

            // Also insert reverse direction for TCP (our capture may see
            // packets in either direction)
            if entry.protocol == Protocol::TCP {
                let reverse = Session {
                    protocol: Protocol::TCP,
                    src_ip: entry.remote_ip,
                    src_port: entry.remote_port,
                    dst_ip: entry.local_ip,
                    dst_port: entry.local_port,
                };
                session_map.insert(reverse, entry.pid);
            }

            all_entries.push(entry);
        }
    }

    trace!(
        "macOS libproc socket scan: {} PIDs scanned, {} session map entries, {} raw socket entries",
        match filter_pids {
            Some(s) => s.len(),
            None => 0,
        },
        session_map.len(),
        all_entries.len(),
    );

    (session_map, all_entries)
}

impl MacosSocketEntry {
    /// The entry as attribution evidence. An unconnected UDP socket and a
    /// TCP listener carry `0.0.0.0:0` / `[::]:0` as their foreign address:
    /// no peer. A connected UDP socket carries its peer.
    pub fn endpoints(&self) -> SocketEndpoints {
        let remote = if self.remote_ip.is_unspecified() && self.remote_port == 0 {
            None
        } else {
            Some((self.remote_ip, self.remote_port))
        };
        SocketEndpoints {
            local_ip: self.local_ip,
            local_port: self.local_port,
            remote,
        }
    }
}

/// Try to find a PID for a session using the pre-built session map.
/// Falls back to the UDP sockets bound to the session's local end.
pub fn lookup_session_pid(
    session: &Session,
    session_map: &HashMap<Session, u32>,
    all_entries: &[MacosSocketEntry],
) -> Option<u32> {
    lookup_session_owner(session, session_map, all_entries, &HostAddresses::current())
        .map(|(pid, _)| pid)
}

/// The PID owning `session` and the session end its socket is bound to.
///
/// The map answers a connection by its 4-tuple, either way round. The UDP
/// fallback over `all_entries` exists because UDP sockets are often
/// unconnected; it accepts only a socket bound to the session's local end
/// whose peer, when the socket is connected, is the session's other end
/// (`l7_endpoints::evidence_end`). It used to accept any UDP socket whose
/// port equalled EITHER session port: a local responder on `*:53` answered
/// for this host's queries to a remote resolver, and a connected socket on a
/// reused port answered for a conversation with another peer.
pub fn lookup_session_owner(
    session: &Session,
    session_map: &HashMap<Session, u32>,
    all_entries: &[MacosSocketEntry],
    host: &HostAddresses,
) -> Option<(u32, SessionEnd)> {
    if let Some(pid) = lookup_exact_or_reverse(session, session_map) {
        // TCP rows are keyed both ways round, so the map does not say which
        // end is the socket's; the end this host owns is.
        return Some((pid, host.local_end_of(session)));
    }

    if session.protocol == Protocol::UDP {
        for entry in all_entries {
            if entry.protocol != Protocol::UDP {
                continue;
            }
            if let Some(end) = evidence_end(session, &entry.endpoints(), host) {
                return Some((entry.pid, end));
            }
        }
    }

    None
}

/// One libproc sweep of every process's socket fds, shared by every caller
/// that needs a session -> pid answer.
pub struct SocketSnapshot {
    pub taken_at: Instant,
    pub session_map: HashMap<Session, u32>,
    pub entries: Vec<MacosSocketEntry>,
}

static SOCKET_SNAPSHOT: ArcSwapOption<SocketSnapshot> = ArcSwapOption::const_empty();

/// A snapshot younger than this answers lookups without a new sweep.
pub const SOCKET_SNAPSHOT_TTL: Duration = Duration::from_millis(1000);
/// On a miss (the socket may be newer than the snapshot) a new sweep is
/// taken only if the snapshot is at least this old, which bounds the sweep
/// rate under a burst of new sessions to ~10/s instead of one per session.
pub const SOCKET_SNAPSHOT_MISS_REFRESH: Duration = Duration::from_millis(100);

/// Current socket snapshot, re-swept when older than `max_age`
/// (`Duration::ZERO` forces a sweep and publishes it for other callers).
pub fn socket_snapshot(max_age: Duration) -> Arc<SocketSnapshot> {
    if let Some(snap) = SOCKET_SNAPSHOT.load_full() {
        if snap.taken_at.elapsed() < max_age {
            return snap;
        }
    }
    let (session_map, entries) = scan_all_process_sockets(None);
    let fresh = Arc::new(SocketSnapshot {
        taken_at: Instant::now(),
        session_map,
        entries,
    });
    SOCKET_SNAPSHOT.store(Some(fresh.clone()));
    fresh
}

fn lookup_exact_or_reverse(session: &Session, session_map: &HashMap<Session, u32>) -> Option<u32> {
    if let Some(&pid) = session_map.get(session) {
        return Some(pid);
    }
    let reverse = Session {
        protocol: session.protocol.clone(),
        src_ip: session.dst_ip,
        src_port: session.dst_port,
        dst_ip: session.src_ip,
        dst_port: session.src_port,
    };
    session_map.get(&reverse).copied()
}

/// Single-session PID lookup (exact or reversed 4-tuple) served from the
/// shared [`socket_snapshot`].
///
/// This used to walk `proc_listallpids` and every pid's socket fds for each
/// call; the packet path called it for every new session and the populate
/// pass for every parked one, which made it the dominant helper cost on
/// macOS. A miss on a fresh-enough snapshot re-sweeps once (see
/// `SOCKET_SNAPSHOT_MISS_REFRESH`) so a socket created after the snapshot
/// is still found within ~100 ms.
pub fn quick_lookup_session_pid(session: &Session) -> Option<u32> {
    let snap = socket_snapshot(SOCKET_SNAPSHOT_TTL);
    if let Some(pid) = lookup_exact_or_reverse(session, &snap.session_map) {
        return Some(pid);
    }
    if snap.taken_at.elapsed() >= SOCKET_SNAPSHOT_MISS_REFRESH {
        let snap = socket_snapshot(Duration::ZERO);
        return lookup_exact_or_reverse(session, &snap.session_map);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_struct_sizes() {
        assert_eq!(mem::size_of::<proc_fdinfo>(), 8);
        assert_eq!(mem::size_of::<proc_fileinfo>(), 24);
        assert_eq!(mem::size_of::<in4in6_addr>(), 16);
        assert_eq!(mem::size_of::<in_sockinfo>(), 80);
        assert_eq!(mem::size_of::<tcp_sockinfo>(), 120);
        assert_eq!(mem::size_of::<sockbuf_info>(), 24);
        assert_eq!(mem::size_of::<socket_info>(), 768);
        assert_eq!(mem::size_of::<socket_fdinfo>(), 792);
    }

    /// A child running `/bin/sleep` runs Apple's platform signature; the
    /// test binary is linked with an ad hoc signature (no team); a start that
    /// is not the process's is unmeasured, never unsigned. (A process of
    /// another user, launchd included, has no start an unprivileged reader
    /// may take: the helper reads as root.)
    #[test]
    fn running_code_signature_reads_the_kernels_view() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("sleep starts");
        let pid = child.id();
        // The child execs `/bin/sleep` right after the fork.
        let deadline = Instant::now() + Duration::from_secs(3);
        let platform = loop {
            let start = process_start_ms(pid).expect("the child's start");
            if let Some(signature) = running_code_signature(pid, start) {
                if signature.is_platform_binary || Instant::now() > deadline {
                    break signature;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = child.kill();
        let _ = child.wait();
        assert!(platform.is_platform_binary, "{platform:?}");
        assert_eq!(platform.signing_id.as_deref(), Some("com.apple.sleep"));
        assert_eq!(platform.team_id, None);

        let own = std::process::id();
        let own_start = process_start_ms(own).expect("own start");
        let me = running_code_signature(own, own_start).expect("own code measured");
        assert!(!me.is_platform_binary, "{me:?}");
        assert_eq!(me.team_id, None, "a test binary carries no team: {me:?}");

        assert_eq!(running_code_signature(own, own_start + 1), None);
        assert_eq!(running_code_signature(0, 0), None);
    }

    /// What is kept of a start by a relative path, through a link, and of one
    /// whose file is gone.
    #[test]
    fn a_program_path_says_where_the_file_is() {
        let choose = |started_as: &str, file: Option<&str>, cwd: Option<&str>| {
            choose_program_path(started_as, || file.map(str::to_string), cwd.map(Path::new))
        };
        let work = Some("/private/tmp/work");
        let tool = "/private/tmp/work/bin/tool";
        assert_eq!(choose("./bin/tool", Some(tool), work), tool);
        assert_eq!(choose("bin/tool", Some(tool), None), tool);
        // The file was removed: the working directory says where it was.
        assert_eq!(choose("./bin/tool", None, work), tool);
        assert_eq!(choose("./bin/tool", Some(""), work), tool);
        assert_eq!(choose("./bin/tool", None, None), "./bin/tool");
        assert_eq!(choose("./bin/tool", None, Some("work")), "./bin/tool");
        // A link keeps its own path, as before, unless it leads to a file in
        // a shared temporary directory.
        let link = "/opt/homebrew/bin/tool";
        let cellar = "/opt/homebrew/Cellar/tool/1.2/bin/tool";
        assert_eq!(choose(link, Some(cellar), work), link);
        assert_eq!(choose(link, Some(tool), None), tool);
        assert_eq!(choose(link, None, work), link);
        // A link in the temporary directory to a file elsewhere stays there,
        // and so does the shorter spelling of the same directory.
        assert_eq!(choose(tool, Some(cellar), None), tool);
        assert_eq!(
            choose("/tmp/work/bin/tool", Some(tool), None),
            "/tmp/work/bin/tool"
        );
        assert_eq!(choose("", None, work), "");
        assert_eq!(choose("", Some(tool), None), tool);
    }

    /// A program started as `./bin/tool` is known by the file it runs.
    #[cfg(any(feature = "caller-lookup", feature = "etw", feature = "fim"))]
    #[test]
    fn a_program_started_by_a_relative_path_is_known_by_its_file() {
        let dir = tempfile::tempdir().expect("a directory");
        let work = dir.path();
        std::fs::create_dir(work.join("bin")).expect("bin");
        // A link: macOS does not let a copy of a system program run.
        std::os::unix::fs::symlink("/bin/sleep", work.join("bin/tool")).expect("a link");
        let mut child = std::process::Command::new("./bin/tool")
            .arg("20")
            .current_dir(work)
            .spawn()
            .expect("the program starts");
        let pid = child.id();
        let pid_in_list = sysinfo::Pid::from_u32(pid);
        // The child execs the program a moment after the fork.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut list = sysinfo::System::new().expect("a process list");
        let started_as = loop {
            list.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[pid_in_list]),
                true,
                sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
            );
            let started_as = list
                .process(pid_in_list)
                .and_then(|process| process.exe())
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default();
            if started_as.ends_with("bin/tool") || Instant::now() > deadline {
                break started_as;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let known_as = program_path(pid, &started_as, None);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(started_as, "./bin/tool");
        assert_eq!(known_as, "/bin/sleep");
    }

    /// A reader that answers what the test says: the starts in order (the
    /// last one repeated), the status flags, and per operation a blob or an
    /// error number.
    struct FakeReader {
        starts: std::cell::RefCell<Vec<Option<u64>>>,
        status: Result<u32, i32>,
        identity: Result<&'static str, i32>,
        team: Result<&'static str, i32>,
    }

    impl FakeReader {
        fn new(status: Result<u32, i32>) -> Self {
            Self {
                starts: std::cell::RefCell::new(vec![Some(1_000)]),
                status,
                identity: Ok("com.anthropic.claude-code"),
                team: Ok("Q6L2SF6YDW"),
            }
        }
    }

    impl RunningCodeReader for FakeReader {
        fn start_ms(&self, _pid: u32) -> Option<u64> {
            let mut starts = self.starts.borrow_mut();
            if starts.len() > 1 {
                starts.remove(0)
            } else {
                starts[0]
            }
        }

        fn status(&self, _pid: u32) -> Result<u32, i32> {
            self.status
        }

        fn blob(&self, _pid: u32, ops: u32, buf: &mut [u8]) -> Result<(), i32> {
            let text = match ops {
                CS_OPS_IDENTITY => self.identity?,
                CS_OPS_TEAMID => self.team?,
                _ => return Err(22),
            };
            let length = (CS_IDENTITY_HEADER + text.len() + 1) as u32;
            buf[4..8].copy_from_slice(&length.to_be_bytes());
            buf[CS_IDENTITY_HEADER..CS_IDENTITY_HEADER + text.len()]
                .copy_from_slice(text.as_bytes());
            buf[CS_IDENTITY_HEADER + text.len()] = 0;
            Ok(())
        }
    }

    /// The branches a live process does not offer on demand: an error other
    /// than "no such identity" is unmeasured, never "no identity"; a start
    /// that changes between the reads is another process (unmeasured); code
    /// the kernel does not hold valid, or that a debugger attached to, names
    /// no identity and no platform signature; `ENOENT` is "none".
    #[test]
    fn running_code_signature_reads_errors_and_flags_as_measured_or_not() {
        const EPERM: i32 = 1;
        let valid = Ok(CS_VALID);
        // The genuine answer.
        let genuine = running_code_signature_with(&FakeReader::new(valid), 7, 1_000).unwrap();
        assert_eq!(genuine.team_id.as_deref(), Some("Q6L2SF6YDW"));
        assert_eq!(
            genuine.signing_id.as_deref(),
            Some("com.anthropic.claude-code")
        );
        assert!(!genuine.is_platform_binary);
        // ENOENT for the team: measured, no team (ad hoc).
        let mut adhoc = FakeReader::new(valid);
        adhoc.team = Err(ERRNO_ENOENT);
        let adhoc = running_code_signature_with(&adhoc, 7, 1_000).unwrap();
        assert_eq!(adhoc.team_id, None);
        assert_eq!(
            adhoc.signing_id.as_deref(),
            Some("com.anthropic.claude-code")
        );
        // Any other error on either identity: unmeasured.
        let mut team_error = FakeReader::new(valid);
        team_error.team = Err(EPERM);
        assert_eq!(running_code_signature_with(&team_error, 7, 1_000), None);
        let mut identity_error = FakeReader::new(valid);
        identity_error.identity = Err(EPERM);
        assert_eq!(running_code_signature_with(&identity_error, 7, 1_000), None);
        assert_eq!(
            running_code_signature_with(&FakeReader::new(Err(EPERM)), 7, 1_000),
            None
        );
        // The start read after the kernel answered is another process's.
        let reused = FakeReader::new(valid);
        *reused.starts.borrow_mut() = vec![Some(1_000), Some(2_000)];
        assert_eq!(running_code_signature_with(&reused, 7, 1_000), None);
        let gone = FakeReader::new(valid);
        *gone.starts.borrow_mut() = vec![Some(1_000), None];
        assert_eq!(running_code_signature_with(&gone, 7, 1_000), None);
        // Not valid: no identity, no platform signature, whatever the
        // identity blobs would say.
        let invalid =
            running_code_signature_with(&FakeReader::new(Ok(CS_PLATFORM_BINARY)), 7, 1_000)
                .unwrap();
        assert_eq!(
            invalid,
            RunningCodeSignature {
                signing_id: None,
                team_id: None,
                is_platform_binary: false,
            }
        );
        // Debugged: the same, valid flag or not.
        for flags in [
            CS_VALID | CS_DEBUGGED,
            CS_DEBUGGED,
            CS_VALID | CS_DEBUGGED | CS_PLATFORM_BINARY,
        ] {
            let debugged =
                running_code_signature_with(&FakeReader::new(Ok(flags)), 7, 1_000).unwrap();
            assert_eq!(debugged.team_id, None, "{flags:#x}");
            assert_eq!(debugged.signing_id, None, "{flags:#x}");
            assert!(!debugged.is_platform_binary, "{flags:#x}");
        }
        // A platform binary held valid.
        let platform = running_code_signature_with(
            &FakeReader::new(Ok(CS_VALID | CS_PLATFORM_BINARY)),
            7,
            1_000,
        )
        .unwrap();
        assert!(platform.is_platform_binary);
    }

    #[test]
    fn test_list_all_pids_returns_nonempty() {
        let pids = list_all_pids();
        assert!(!pids.is_empty(), "should list at least one PID");
        assert!(pids.contains(&1), "PID 1 (launchd) should always exist");
    }

    #[test]
    fn test_scan_self_finds_nothing_or_sockets() {
        let pid = std::process::id();
        let entries = scan_process_sockets(pid);
        // The test runner process may or may not have sockets open.
        // Just verify it doesn't panic.
        eprintln!("self (pid {}) has {} socket entries", pid, entries.len());
    }

    #[test]
    fn test_scan_dead_pid_returns_empty() {
        let entries = scan_process_sockets(4_000_000);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_scan_all_finds_system_sockets() {
        let (session_map, all_entries) = scan_all_process_sockets(None);
        // A running macOS system always has network sockets
        assert!(
            !all_entries.is_empty(),
            "expected at least one socket on the system"
        );
        eprintln!(
            "system scan: {} session map entries, {} raw entries",
            session_map.len(),
            all_entries.len()
        );
    }

    fn udp_entry(pid: u32, local: (&str, u16), remote: (&str, u16)) -> MacosSocketEntry {
        MacosSocketEntry {
            pid,
            protocol: Protocol::UDP,
            local_ip: local.0.parse().unwrap(),
            local_port: local.1,
            remote_ip: remote.0.parse().unwrap(),
            remote_port: remote.1,
            tcp_state: None,
        }
    }

    fn dns_query(src_port: u16) -> Session {
        Session {
            protocol: Protocol::UDP,
            src_ip: "192.168.1.20".parse().unwrap(),
            src_port,
            dst_ip: "168.63.129.16".parse().unwrap(),
            dst_port: 53,
        }
    }

    fn host() -> HostAddresses {
        HostAddresses::new(["192.168.1.20".parse().unwrap()], [])
    }

    #[test]
    fn udp_fallback_ignores_a_local_responder_on_the_remote_port() {
        // mDNSResponder-style `*:53` responder: not the client of a remote :53.
        let entries = vec![udp_entry(77, ("0.0.0.0", 53), ("0.0.0.0", 0))];
        assert_eq!(
            lookup_session_owner(&dns_query(50000), &HashMap::new(), &entries, &host()),
            None
        );
    }

    #[test]
    fn udp_fallback_ignores_a_connected_socket_with_another_peer() {
        let entries = vec![udp_entry(77, ("192.168.1.20", 50000), ("1.1.1.1", 53))];
        assert_eq!(
            lookup_session_owner(&dns_query(50000), &HashMap::new(), &entries, &host()),
            None
        );
    }

    #[test]
    fn udp_fallback_keeps_the_socket_on_the_local_end() {
        let unconnected = vec![
            udp_entry(77, ("0.0.0.0", 53), ("0.0.0.0", 0)),
            udp_entry(88, ("0.0.0.0", 50000), ("0.0.0.0", 0)),
        ];
        assert_eq!(
            lookup_session_owner(&dns_query(50000), &HashMap::new(), &unconnected, &host()),
            Some((88, SessionEnd::Src))
        );
        let connected = vec![udp_entry(
            99,
            ("192.168.1.20", 50000),
            ("168.63.129.16", 53),
        )];
        assert_eq!(
            lookup_session_owner(&dns_query(50000), &HashMap::new(), &connected, &host()),
            Some((99, SessionEnd::Src))
        );
    }
}
