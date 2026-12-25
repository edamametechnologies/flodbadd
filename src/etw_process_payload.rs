//! Layout-aware decoding of the ETW kernel `Process` provider's
//! `Process_TypeGroup1` payload (MOF `Process_V3` / `Process_V4`), shared by
//! the Windows ETW backend and its host-side unit tests.
//!
//! Layout (native pointer size `P`, all little-endian):
//!
//! ```text
//! UniqueProcessKey    P
//! ProcessId           u32
//! ParentId            u32
//! SessionId           u32
//! ExitStatus          i32
//! DirectoryTableBase  P
//! Flags               u32          (V4 and later only)
//! UserSID             variable     (see `sid_len`)
//! ImageFileName       ANSI, NUL-terminated
//! CommandLine         UTF-16LE, NUL-terminated
//! PackageFullName     UTF-16LE     (V4, ignored)
//! ApplicationId       UTF-16LE     (V4, ignored)
//! ```
//!
//! `UserSID` is an ETW "object(SID)" property: a pointer-sized `PSID`; when
//! it is zero that is the whole field, otherwise a `TOKEN_USER`-shaped
//! header (`PSID` + pointer-sized `Attributes`) is followed by the SID
//! itself (`Revision`, `SubAuthorityCount`, 6-byte authority, then
//! `SubAuthorityCount` u32 sub-authorities).
//!
//! The previous decoder scanned the bytes right after `ExitStatus` for a
//! printable ANSI run and therefore never found the image name of a live
//! process start (the scan began inside `DirectoryTableBase`); only the
//! process table primed from a snapshot at startup carried paths, which is
//! why task-access requesters that started after the daemon resolved to
//! nothing on the security gate (2026-09-07).

/// Decoded `Process_TypeGroup1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessStartPayload {
    pub pid: u32,
    pub ppid: u32,
    pub session_id: u32,
    pub exit_status: i32,
    /// `ImageFileName` as delivered (a bare `image.exe` on most kernels,
    /// occasionally a device path); empty when absent.
    pub image_file_name: String,
    /// `CommandLine` (UTF-16LE), empty when absent.
    pub command_line: String,
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_ptr(data: &[u8], off: usize, ptr: usize) -> Option<u64> {
    let b = data.get(off..off + ptr)?;
    Some(if ptr == 8 {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
    })
}

/// Length in bytes of the `UserSID` field starting at `off`.
fn sid_len(data: &[u8], off: usize, ptr: usize) -> Option<usize> {
    let psid = read_ptr(data, off, ptr)?;
    if psid == 0 {
        return Some(ptr);
    }
    let sid_start = off + 2 * ptr;
    let sub_count = *data.get(sid_start + 1)? as usize;
    Some(2 * ptr + 8 + 4 * sub_count)
}

fn read_ansi_cstring(data: &[u8], off: usize) -> Option<(String, usize)> {
    let rest = data.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    Some((
        String::from_utf8_lossy(&rest[..end]).to_string(),
        off + end + 1,
    ))
}

fn read_wide_cstring(data: &[u8], off: usize) -> Option<(String, usize)> {
    let rest = data.get(off..)?;
    let mut wide = Vec::new();
    let mut i = 0usize;
    while i + 1 < rest.len() {
        let ch = u16::from_le_bytes([rest[i], rest[i + 1]]);
        i += 2;
        if ch == 0 {
            return Some((String::from_utf16_lossy(&wide), off + i));
        }
        wide.push(ch);
    }
    None
}

/// Decode a `Process_TypeGroup1` payload. `version` is the event
/// descriptor version (`Flags` is present from V4), `ptr` the header's
/// pointer size (4 or 8). Returns `None` when the fixed part does not fit;
/// the variable strings are best-effort (empty when truncated).
pub fn parse_process_start(data: &[u8], version: u8, ptr: usize) -> Option<ProcessStartPayload> {
    let ptr = if ptr == 4 { 4 } else { 8 };
    let mut off = ptr; // UniqueProcessKey
    let pid = read_u32(data, off)?;
    off += 4;
    let ppid = read_u32(data, off)?;
    off += 4;
    let session_id = read_u32(data, off)?;
    off += 4;
    let exit_status = read_u32(data, off)? as i32;
    off += 4;
    off += ptr; // DirectoryTableBase
    if version >= 4 {
        off += 4; // Flags
    }
    let mut out = ProcessStartPayload {
        pid,
        ppid,
        session_id,
        exit_status,
        ..Default::default()
    };
    let Some(sid) = sid_len(data, off, ptr) else {
        return Some(out);
    };
    off += sid;
    if let Some((image, next)) = read_ansi_cstring(data, off) {
        out.image_file_name = image;
        if let Some((cmd, _)) = read_wide_cstring(data, next) {
            out.command_line = cmd;
        }
    }
    Some(out)
}

/// The path a command line names its program by, when the image name is a
/// bare file name: the first token (quoted or up to the first space) when it
/// ends with the image name, so `python.exe` gives
/// `C:\hostedtoolcache\...\python.exe`. The process's creator wrote the
/// command line: this is the name it gave, not the image Windows ran. It
/// stands on an event only marked as such (`image_verified: Some(false)`),
/// and never in the process table.
///
/// The token is returned in its Win32 form: a namespace prefix in front of a
/// drive path (`\??\C:\...`, the way the console subsystem starts
/// `conhost.exe`, or the long-path `\\?\C:\...`) is dropped.
pub fn path_named_by_command_line(image_file_name: &str, command_line: &str) -> Option<String> {
    let cmd = command_line.trim();
    if cmd.is_empty() {
        return None;
    }
    let first = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        cmd.split(' ').next().unwrap_or("")
    };
    let first = strip_namespace_prefix(first.trim());
    if first.is_empty() || !(first.contains('\\') || first.contains('/')) {
        return None;
    }
    names_started_image(image_file_name, first).then(|| first.to_string())
}

/// `\??\C:\x`, `\\?\C:\x` and `\\.\C:\x` name the file `C:\x`. Only a
/// prefix followed by a drive path is dropped; `\\?\UNC\...` and device
/// paths stay as they are.
fn strip_namespace_prefix(path: &str) -> &str {
    for prefix in ["\\??\\", "\\\\?\\", "\\\\.\\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let b = rest.as_bytes();
            if b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'\\' | b'/')
            {
                return rest;
            }
        }
    }
    path
}

/// Decode an NT Kernel Logger `Image/Load` payload (MOF `Image_Load`, V2 and
/// V3: V3 only splits `Reserved0` into signature fields of the same size)
/// into the process the image was mapped into and the image's NT path.
/// `ptr` is the header's pointer size (4 or 8). `None` when the payload is
/// too short or `FileName` is not a rooted path.
///
/// ```text
/// ImageBase       P
/// ImageSize       P
/// ProcessId       u32
/// ImageCheckSum   u32
/// TimeDateStamp   u32
/// Reserved0       u32
/// DefaultBase     P
/// Reserved1..4    4 x u32
/// FileName        UTF-16LE, NUL-terminated
/// ```
pub fn parse_image_load(data: &[u8], ptr: usize) -> Option<(u32, String)> {
    let ptr = if ptr == 4 { 4 } else { 8 };
    let pid = read_u32(data, 2 * ptr)?;
    let file_name_at = 3 * ptr + 8 * 4;
    let rest = data.get(file_name_at..)?;
    let wide: Vec<u16> = rest
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&ch| ch != 0)
        .collect();
    let file_name = String::from_utf16_lossy(&wide);
    let rooted = file_name.starts_with('\\')
        || (file_name.len() >= 3
            && file_name.as_bytes()[0].is_ascii_alphabetic()
            && file_name.as_bytes()[1] == b':');
    (pid != 0 && rooted).then_some((pid, file_name))
}

/// Whether an image path names a program image (`.exe`) rather than a
/// library. Only those are kept from the image-load stream: the first one
/// mapped into a new process is its own image. A program started from a
/// file with another extension keeps the name its Start event gave it.
pub fn is_program_image(path: &str) -> bool {
    path.len() >= 4 && path[path.len() - 4..].eq_ignore_ascii_case(".exe")
}

/// How many characters of an image's file name the kernel keeps in a
/// process's `ImageFileName` (EPROCESS: 15 bytes with the terminator). A
/// name of this length may be the head of a longer one.
const KERNEL_IMAGE_FILE_NAME_CHARS: usize = 14;

/// The file name of an image path (the whole of a bare name).
pub fn image_name(path: &str) -> &str {
    path.trim().rsplit(['\\', '/']).next().unwrap_or("")
}

/// Whether an image name holds a path, not only a file name.
pub fn is_image_path(image: &str) -> bool {
    image.contains('\\') || image.contains('/')
}

/// Whether an image name is a whole path: below a drive, or an NT or share
/// path. A separator alone does not make one: the ANSI form of a file name
/// can hold the byte of a backslash (the second one of some characters of the
/// East Asian code pages).
pub fn is_rooted_path(image: &str) -> bool {
    let b = image.as_bytes();
    b.first() == Some(&b'\\')
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/'))
}

/// Whether `kernel_path`, an image path the kernel reported, has the file
/// name a process start gave its image (`image_file_name`, which may be the
/// head of a longer name, or not be there).
///
/// The start gives the name in the system's ANSI code page, the kernel's
/// path is Unicode. A character outside ASCII has another form in each (one
/// or two bytes, a look-alike, or `?` where the code page has none), so a
/// name that holds one is compared by what stands before the first and after
/// the last of them. An all-ASCII name is the same in both.
pub fn names_started_image(image_file_name: &str, kernel_path: &str) -> bool {
    if !is_image_path(kernel_path) {
        return false;
    }
    let started = image_file_name.trim().to_ascii_lowercase();
    let kernel_name = image_name(kernel_path).to_ascii_lowercase();
    let chars = started.chars().count();
    if started.is_empty()
        || kernel_name == started
        || (chars >= KERNEL_IMAGE_FILE_NAME_CHARS && kernel_name.starts_with(&started))
    {
        return true;
    }
    let outside = |c: char| !c.is_ascii();
    let Some(first) = kernel_name.find(outside) else {
        return false;
    };
    let head = &kernel_name[..first];
    let tail = kernel_name.rsplit(outside).next().unwrap_or("");
    // A name cut to the kernel's length has lost its end.
    let cut = chars == KERNEL_IMAGE_FILE_NAME_CHARS;
    started.strip_prefix(head).is_some_and(|rest| {
        !rest.is_empty() && (cut || (rest.len() > tail.len() && rest.ends_with(tail)))
    })
}

/// Whether an image mapped into a new process is the program its start names
/// (`names_started_image`). A start that gives no name is named by a program
/// image only: its libraries are mapped at the same time.
pub fn names_mapped_image(image_file_name: &str, mapped: &str) -> bool {
    names_started_image(image_file_name, mapped)
        && (!image_file_name.trim().is_empty() || is_program_image(mapped))
}

/// Whether the process holding a pid now, created at `created`, is the one a
/// rundown event logged at `logged` found running under it (`now`: this
/// reading; all FILETIMEs). One created between the two took the pid since.
/// One created after now was created before the clock was set back, and so
/// before the rundown. An unread time is no.
pub fn ran_at_rundown(created: Option<u64>, logged: Option<u64>, now: u64) -> bool {
    requester_existed_at_access(created, logged)
        || matches!((created, logged), (Some(created), Some(at)) if at > 0 && created > now)
}

/// Whether `kernel_path`, the full image path the kernel reported for a
/// process, should replace `current`, the image a process-table entry
/// carries for that process: only an entry without a path (nothing, or the
/// bare `image.exe` the NT Kernel Logger's `ImageFileName` delivers) naming
/// the same image. An entry that already has a path keeps it (every path in
/// the table is one the kernel gave), and a bare name of another image is
/// another process.
pub fn kernel_image_path_upgrades(current: &str, kernel_path: &str) -> bool {
    !is_rooted_path(current) && names_mapped_image(current, kernel_path)
}

/// Whether `mapped`, the last program image mapped into a pid (at
/// `mapped_ms`), names the process of that pid that made an operation at
/// `at_ms` (both Unix milliseconds), known by the bare name `current`: the
/// image was mapped no later, so its process held the pid then, and it has
/// that name.
pub fn names_operations_image(
    current: &str,
    at_ms: u64,
    mapped: &str,
    mapped_ms: Option<u64>,
) -> bool {
    !current.trim().is_empty()
        && mapped_ms.is_some_and(|mapped_ms| mapped_ms <= at_ms)
        && kernel_image_path_upgrades(current, mapped)
}

/// FILETIME units (100 ns) within which two creation stamps of one pid are
/// the same process: the NT Kernel Logger stamps its `Process/Start` as the
/// process is created, the Kernel-Process provider carries the creation
/// time itself. A pid reused by a later process is created well after.
const SAME_PROCESS_CREATION_TOLERANCE: u64 = 10_000_000;

/// Whether two records of a pid describe the same process, judged on their
/// creation times (FILETIME). An unknown time on either side is not the
/// same process: Windows recycles pids quickly, and an image is only ever
/// carried over from a record that is provably the same one.
pub fn same_process_creation(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) if a > 0 && b > 0 => a.abs_diff(b) <= SAME_PROCESS_CREATION_TOLERANCE,
        _ => false,
    }
}

/// Whether the process an open's requester image was read from is the one
/// that made the open: it was created no later than the open (both
/// FILETIMEs). A process created after the open took the pid of one that
/// exited in between; an unread creation or open time is no.
pub fn requester_existed_at_access(created: Option<u64>, at: Option<u64>) -> bool {
    matches!((created, at), (Some(created), Some(at)) if created > 0 && at > 0 && created <= at)
}

/// Whether a process start event's creator is the parent it names: the
/// event's own process id (the process that created the child) against the
/// parent id in its payload. A creator id that is not a process (0, the
/// all-ones value) or is the child itself cannot be compared, and is not a
/// verified creator.
pub fn creator_is_parent(header_process_id: u32, parent_id: u32, pid: u32) -> bool {
    header_process_id != 0
        && header_process_id != u32::MAX
        && header_process_id != pid
        && header_process_id == parent_id
}

/// The process that created a process, from its start event's own process
/// id: the creator when that id is a process (not 0, not the all-ones
/// value) other than the child. Recorded whether or not it is the parent
/// the payload names: an elevated process is created by the service that
/// elevates it, a process can be given another parent than its creator.
pub fn event_creator(header_process_id: u32, pid: u32) -> Option<u32> {
    (header_process_id != 0 && header_process_id != u32::MAX && header_process_id != pid)
        .then_some(header_process_id)
}

/// The creation time (FILETIME) of the process holding the creator's pid
/// when the event was handled, kept only when it is no later than the
/// child's creation as the start event logged it: a creator exits, and a
/// pid handed out again after names a younger process, whose start is not
/// the creator's. `None` when either time is unknown (unmeasured, never a
/// guess).
pub fn creator_start_if_older(
    creator_created: Option<u64>,
    child_created: Option<u64>,
) -> Option<u64> {
    match (creator_created, child_created) {
        (Some(creator), Some(child)) if creator > 0 && child > 0 && creator <= child => {
            Some(creator)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The image read for an open's requester is the requester's only when
    /// the process it was read from existed at the open: a process created
    /// after it holds a pid the requester gave back, and an unread time
    /// decides nothing.
    #[test]
    fn a_requester_image_is_its_own_only_from_a_process_older_than_the_open() {
        assert!(requester_existed_at_access(Some(100), Some(200)));
        assert!(requester_existed_at_access(Some(200), Some(200)));
        assert!(!requester_existed_at_access(Some(201), Some(200)));
        assert!(!requester_existed_at_access(None, Some(200)));
        assert!(!requester_existed_at_access(Some(100), None));
        assert!(!requester_existed_at_access(Some(0), Some(200)));
    }

    /// What the ANSI field of a start makes of a file name with characters
    /// outside ASCII, as the decoder reads it, still names the kernel's path:
    /// one byte (Western), two (East Asian, the second can be ASCII), a
    /// look-alike letter, or a question mark.
    #[test]
    fn a_name_outside_ascii_names_the_path_windows_gives() {
        let field = |bytes: &[u8]| {
            let field = [bytes, &[0]].concat();
            read_ansi_cstring(&field, 0).unwrap().0
        };
        for (bytes, path) in [
            (&b"D\xe9sinstaller.exe"[..], "C:\\t\\D\u{e9}sinstaller.exe"),
            (
                &b"\x83\x5c\x83t\x83g.exe"[..],
                "C:\\t\\\u{30bd}\u{30d5}\u{30c8}.exe",
            ),
            (&b"malpa.exe"[..], "C:\\t\\ma\u{142}pa.exe"),
            (&b"????.exe"[..], "C:\\t\\\u{43f}\u{443}\u{441}\u{43a}.exe"),
            // The head of a longer name.
            (
                &b"Mise \xe0 jour du"[..],
                "C:\\t\\Mise \u{e0} jour du poste.exe",
            ),
        ] {
            assert!(names_started_image(&field(bytes), path), "{path}");
            assert!(names_mapped_image(&field(bytes), path), "{path}");
        }
        assert_eq!(
            path_named_by_command_line(
                &field(b"D\xe9sinstaller.exe"),
                "\"C:\\t\\D\u{e9}sinstaller.exe\" /S"
            )
            .as_deref(),
            Some("C:\\t\\D\u{e9}sinstaller.exe")
        );
        // Another program: another head, another end, or nothing where the
        // kernel's name has its character.
        let path = "C:\\t\\D\u{e9}sinstaller.exe";
        for other in ["R\u{fffd}sinstaller.exe", "D\u{fffd}sinst.exe", "D"] {
            assert!(!names_started_image(other, path), "{other}");
        }
        assert!(!names_started_image("Dsinstaller.exe", path));
        // A name in ASCII is compared whole, whatever the start's holds.
        assert!(!names_started_image("t\u{fffd}ol.exe", r"C:\t\tool.exe"));
    }

    /// A start without a name takes the program image mapped into its
    /// process, never one of its libraries.
    #[test]
    fn a_start_without_a_name_is_named_by_a_program_only() {
        let (program, library) = (r"C:\t\tool.exe", r"C:\Windows\System32\ntdll.dll");
        assert!(names_mapped_image("", program) && !names_mapped_image("", library));
        assert!(kernel_image_path_upgrades("", program));
        assert!(!kernel_image_path_upgrades("", library));
        // A program need not be named .exe when the start names it.
        assert!(names_mapped_image("update.tmp", r"C:\t\update.tmp"));
    }

    /// An operation read before its process's image record is named by that
    /// record; one of an earlier or another process is not.
    #[test]
    fn an_operation_is_named_by_the_image_mapped_before_it() {
        let image = r"C:\t\tool.exe";
        assert!(names_operations_image("tool.exe", 200, image, Some(100)));
        assert!(names_operations_image("tool.exe", 200, image, Some(200)));
        assert!(!names_operations_image("tool.exe", 200, image, Some(201)));
        assert!(!names_operations_image("tool.exe", 200, image, None));
        assert!(!names_operations_image("other.exe", 200, image, Some(100)));
        assert!(!names_operations_image("", 200, image, Some(100)));
        assert!(!names_operations_image(
            r"C:\u\tool.exe",
            200,
            image,
            Some(100)
        ));
    }

    /// The byte of a backslash inside a file name does not make it a path.
    #[test]
    fn only_a_rooted_name_is_a_path() {
        for path in [
            r"C:\t\tool.exe",
            r"\Device\HarddiskVolume3\t\tool.exe",
            r"\\server\share\tool.exe",
        ] {
            assert!(is_rooted_path(path), "{path}");
        }
        for name in [
            "tool.exe",
            "",
            "\u{fffd}\\\u{fffd}t.exe",
            r"t\tool.exe",
            "C:tool.exe",
        ] {
            assert!(!is_rooted_path(name), "{name}");
        }
        // An entry with such a name still takes its path; one with a path
        // keeps it.
        let path = "C:\\t\\\u{30bd}\u{30d5}\u{30c8}.exe";
        assert!(kernel_image_path_upgrades("\u{fffd}\\\u{fffd}t.exe", path));
        assert!(!kernel_image_path_upgrades(
            r"D:\old\tool.exe",
            r"C:\t\tool.exe"
        ));
    }

    /// A process created since the rundown took the pid; one from before the
    /// clock was set back is older than it.
    #[test]
    fn a_running_process_is_the_one_the_rundown_found() {
        assert!(ran_at_rundown(Some(100), Some(200), 300));
        assert!(!ran_at_rundown(Some(250), Some(200), 300));
        assert!(ran_at_rundown(Some(900), Some(200), 300));
        assert!(!ran_at_rundown(None, Some(200), 300));
        assert!(!ran_at_rundown(Some(100), None, 300));
        assert!(!ran_at_rundown(Some(900), None, 300));
    }

    /// The creator is the event's writer when that is another process;
    /// its start is kept only from a holder no younger than the child.
    #[test]
    fn the_creator_and_its_start_are_kept_only_when_measured() {
        // An elevated process: written by the service, the shell named as
        // the parent.
        assert_eq!(event_creator(1_204, 9_000), Some(1_204));
        assert!(!creator_is_parent(1_204, 6_100, 9_000));
        assert_eq!(event_creator(0, 9_000), None);
        assert_eq!(event_creator(u32::MAX, 9_000), None);
        assert_eq!(event_creator(9_000, 9_000), None);
        assert_eq!(creator_start_if_older(Some(100), Some(200)), Some(100));
        assert_eq!(creator_start_if_older(Some(200), Some(200)), Some(200));
        // A later holder of the creator's pid.
        assert_eq!(creator_start_if_older(Some(201), Some(200)), None);
        assert_eq!(creator_start_if_older(None, Some(200)), None);
        assert_eq!(creator_start_if_older(Some(100), None), None);
        assert_eq!(creator_start_if_older(Some(0), Some(200)), None);
    }

    /// The creator of a process is verified only when the start event was
    /// written by the parent it names.
    #[test]
    fn a_start_event_verifies_its_creator_only_when_it_names_itself() {
        assert!(creator_is_parent(400, 400, 512));
        // Created by another process than the one it names.
        assert!(!creator_is_parent(900, 400, 512));
        // No creator to compare.
        assert!(!creator_is_parent(0, 400, 512));
        assert!(!creator_is_parent(u32::MAX, 400, 512));
        assert!(!creator_is_parent(512, 512, 512));
    }

    fn image_load_payload(ptr: usize, pid: u32, file_name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        let push_ptr = |v: &mut Vec<u8>, val: u64| {
            if ptr == 8 {
                v.extend_from_slice(&val.to_le_bytes());
            } else {
                v.extend_from_slice(&(val as u32).to_le_bytes());
            }
        };
        push_ptr(&mut v, 0x7ff6_1234_0000); // ImageBase
        push_ptr(&mut v, 0x5_6000); // ImageSize
        v.extend_from_slice(&pid.to_le_bytes());
        v.extend_from_slice(&0xabcdu32.to_le_bytes()); // ImageCheckSum
        v.extend_from_slice(&0x6500_0000u32.to_le_bytes()); // TimeDateStamp
        v.extend_from_slice(&[0x0c, 0x01, 0, 0]); // SignatureLevel / Type / reserved
        push_ptr(&mut v, 0x1_4000_0000); // DefaultBase
        v.extend_from_slice(&[0u8; 16]); // Reserved1..4
        for c in file_name.encode_utf16() {
            v.extend_from_slice(&c.to_le_bytes());
        }
        v.extend_from_slice(&[0, 0]);
        v
    }

    #[test]
    fn an_image_load_names_its_process_and_nt_path() {
        let path = r"\Device\HarddiskVolume3\Windows\System32\wbem\WMIC.exe";
        assert_eq!(
            parse_image_load(&image_load_payload(8, 628, path), 8),
            Some((628, path.to_string()))
        );
        assert_eq!(
            parse_image_load(&image_load_payload(4, 4242, path), 4),
            Some((4242, path.to_string()))
        );
        // Too short, a zero pid, or a name that is no rooted path: nothing.
        assert_eq!(
            parse_image_load(&image_load_payload(8, 628, path)[..40], 8),
            None
        );
        assert_eq!(parse_image_load(&image_load_payload(8, 0, path), 8), None);
        assert_eq!(
            parse_image_load(&image_load_payload(8, 628, "WMIC.exe"), 8),
            None
        );
    }

    #[test]
    fn only_program_images_are_kept() {
        assert!(is_program_image(
            r"\Device\HarddiskVolume3\Windows\System32\wbem\WMIC.exe"
        ));
        assert!(is_program_image(r"C:\x\SETUP.EXE"));
        assert!(!is_program_image(
            r"\Device\HarddiskVolume3\Windows\System32\ntdll.dll"
        ));
        assert!(!is_program_image(r"C:\x\payload.exe.dat"));
        assert!(!is_program_image("exe"));
    }

    /// The WMIC case: a process started by bare name exited before its
    /// NT Kernel Logger Start event was consumed, so the table only knew
    /// `WMIC.exe`; the Kernel-Process provider's path for the same image
    /// replaces it.
    #[test]
    fn a_bare_image_name_takes_the_kernel_path_of_the_same_image() {
        let kernel = r"C:\Windows\System32\wbem\WMIC.exe";
        assert!(kernel_image_path_upgrades("WMIC.exe", kernel));
        assert!(kernel_image_path_upgrades("wmic.EXE", kernel));
        assert!(kernel_image_path_upgrades("", kernel));
        // ImageFileName keeps 14 characters of a longer name.
        assert!(kernel_image_path_upgrades(
            "build-script-b",
            r"C:\w\target\release\build\core-0123456789abcdef\build-script-build.exe"
        ));
    }

    #[test]
    fn a_path_or_another_image_is_never_replaced() {
        let kernel = r"C:\Windows\System32\wbem\WMIC.exe";
        // Already a path: kept, even a different one.
        assert!(!kernel_image_path_upgrades(r"C:\Users\x\WMIC.exe", kernel));
        assert!(!kernel_image_path_upgrades(
            r"C:\Windows\System32\wbem\WMIC.exe",
            kernel
        ));
        // Another image under the same pid is another process.
        assert!(!kernel_image_path_upgrades("node.exe", kernel));
        // A short name is not a prefix match: `wmi.exe` is not `wmic.exe`.
        assert!(!kernel_image_path_upgrades("WMI", kernel));
        // The kernel side must be a path.
        assert!(!kernel_image_path_upgrades("WMIC.exe", "WMIC.exe"));
        assert!(!kernel_image_path_upgrades("WMIC.exe", ""));
    }

    #[test]
    fn only_provably_the_same_creation_is_the_same_process() {
        let t = 134_000_000_000_000_000u64;
        assert!(same_process_creation(Some(t), Some(t)));
        assert!(same_process_creation(Some(t), Some(t + 5_000_000)));
        assert!(same_process_creation(Some(t + 5_000_000), Some(t)));
        // A pid reused two seconds later is another process.
        assert!(!same_process_creation(Some(t), Some(t + 20_000_000)));
        // Unknown is not the same.
        assert!(!same_process_creation(None, Some(t)));
        assert!(!same_process_creation(Some(t), None));
        assert!(!same_process_creation(Some(0), Some(0)));
    }

    fn payload(version: u8, ptr: usize, with_sid: bool) -> Vec<u8> {
        let mut v = Vec::new();
        let push_ptr = |v: &mut Vec<u8>, val: u64| {
            if ptr == 8 {
                v.extend_from_slice(&val.to_le_bytes());
            } else {
                v.extend_from_slice(&(val as u32).to_le_bytes());
            }
        };
        push_ptr(&mut v, 0xffff_8000_1234_5678); // UniqueProcessKey
        v.extend_from_slice(&4242u32.to_le_bytes()); // pid
        v.extend_from_slice(&1000u32.to_le_bytes()); // ppid
        v.extend_from_slice(&1u32.to_le_bytes()); // session
        v.extend_from_slice(&0u32.to_le_bytes()); // exit status
        push_ptr(&mut v, 0x1a2b_3000); // DirectoryTableBase
        if version >= 4 {
            v.extend_from_slice(&0u32.to_le_bytes()); // Flags
        }
        if with_sid {
            push_ptr(&mut v, 0x7fff_0000_0000_0010); // PSID
            push_ptr(&mut v, 0); // Attributes
                                 // SID S-1-5-21-a-b-c-1001: revision 1, 5 sub-authorities
            v.extend_from_slice(&[1, 5, 0, 0, 0, 0, 0, 5]);
            for sub in [21u32, 11, 22, 33, 1001] {
                v.extend_from_slice(&sub.to_le_bytes());
            }
        } else {
            push_ptr(&mut v, 0);
        }
        v.extend_from_slice(b"python.exe\0");
        let cmd: Vec<u16> = "\"C:\\hostedtoolcache\\windows\\Python\\3.12.10\\x64\\python.exe\" trigger.py --duration 300\0"
            .encode_utf16()
            .collect();
        for ch in cmd {
            v.extend_from_slice(&ch.to_le_bytes());
        }
        v
    }

    #[test]
    fn decodes_v4_x64_with_sid() {
        let p = parse_process_start(&payload(4, 8, true), 4, 8).unwrap();
        assert_eq!(p.pid, 4242);
        assert_eq!(p.ppid, 1000);
        assert_eq!(p.session_id, 1);
        assert_eq!(p.image_file_name, "python.exe");
        assert!(p.command_line.starts_with("\"C:\\hostedtoolcache"));
        assert_eq!(
            path_named_by_command_line(&p.image_file_name, &p.command_line).as_deref(),
            Some("C:\\hostedtoolcache\\windows\\Python\\3.12.10\\x64\\python.exe")
        );
    }

    #[test]
    fn decodes_v3_x64_without_sid_and_x86() {
        let p = parse_process_start(&payload(3, 8, false), 3, 8).unwrap();
        assert_eq!(p.image_file_name, "python.exe");
        let p = parse_process_start(&payload(4, 4, true), 4, 4).unwrap();
        assert_eq!(p.pid, 4242);
        assert_eq!(p.image_file_name, "python.exe");
    }

    #[test]
    fn truncated_payload_keeps_fixed_fields() {
        let full = payload(4, 8, true);
        let p = parse_process_start(&full[..24], 4, 8).unwrap();
        assert_eq!(p.pid, 4242);
        assert!(p.image_file_name.is_empty());
        assert!(parse_process_start(&full[..10], 4, 8).is_none());
    }

    #[test]
    fn command_line_path_only_when_it_matches_the_image() {
        assert_eq!(
            path_named_by_command_line("cmd.exe", "C:\\Windows\\System32\\cmd.exe /c dir"),
            Some("C:\\Windows\\System32\\cmd.exe".to_string())
        );
        assert_eq!(path_named_by_command_line("cmd.exe", "cmd /c dir"), None);
        assert_eq!(
            path_named_by_command_line(
                "node.exe",
                "\"C:\\Program Files\\nodejs\\node.exe\" app.js"
            ),
            Some("C:\\Program Files\\nodejs\\node.exe".to_string())
        );
        assert_eq!(
            path_named_by_command_line("python.exe", "\"C:\\x\\other.exe\" a"),
            None
        );
    }

    #[test]
    fn namespace_prefixed_executable_tokens_read_as_win32_paths() {
        // How the console subsystem starts conhost.exe.
        assert_eq!(
            path_named_by_command_line(
                "conhost.exe",
                r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1"
            ),
            Some(r"C:\Windows\system32\conhost.exe".to_string())
        );
        assert_eq!(
            path_named_by_command_line("app.exe", r#""\\?\D:\Tools\app.exe" --flag"#),
            Some(r"D:\Tools\app.exe".to_string())
        );
        assert_eq!(
            path_named_by_command_line("app.exe", r"\\.\C:\Tools\app.exe"),
            Some(r"C:\Tools\app.exe".to_string())
        );
        // No drive path after the prefix: kept as it is.
        assert_eq!(
            path_named_by_command_line("app.exe", r"\\?\UNC\server\share\app.exe"),
            Some(r"\\?\UNC\server\share\app.exe".to_string())
        );
    }

    /// A kernel path names a started image when its file name is the one the
    /// start gives, which the kernel cuts at 14 characters or more; a bare
    /// name is no path.
    #[test]
    fn a_kernel_path_names_the_image_of_its_own_file_name() {
        let ran = r"C:\Users\me\AppData\Local\Temp\x\Tool.exe";
        assert!(names_started_image("tool.exe", ran));
        assert!(!names_started_image("other.exe", ran));
        assert!(!names_started_image("tool.exe", "tool.exe"));
        assert!(!names_started_image("tool.exe", ""));
        assert!(is_image_path(ran) && is_image_path("C:/x/tool.exe"));
        assert!(!is_image_path("System") && !is_image_path(""));
        assert_eq!(image_name(ran), "Tool.exe");
        assert_eq!(image_name("System"), "System");
    }
}
