//! Decoding of the ETW kernel `FileIo` initiation events the FIM attribution
//! tables read (`EVENT_TRACE_FLAG_FILE_IO_INIT`), shared by the Windows ETW
//! backend and its host-side unit tests.
//!
//! Every one of these events runs in the context of the process that asked
//! for the operation, so the event header's pid is the actor. Layouts (MOF,
//! native pointer size `P`, little-endian):
//!
//! ```text
//! FileIo_Create        (64)          IrpPtr P, FileObject P, TTID u32,
//!                                    CreateOptions u32, FileAttributes u32,
//!                                    ShareAccess u32, OpenPath UTF-16
//! FileIo_ReadWrite     (67, 68)      Offset u64, IrpPtr P, FileObject P,
//!                                    FileKey P, TTID u32, IoSize u32, IoFlags u32
//! FileIo_SimpleOp      (65, 66, ...) IrpPtr P, FileObject P, FileKey P, TTID u32
//! FileIo_Info          (69, 70, 71)  IrpPtr P, FileObject P, FileKey P,
//!                                    ExtraInfo P, TTID u32, InfoClass u32
//! FileIo_PathOperation (79, 80, 81)  IrpPtr P, FileObject P, FileKey P,
//!                                    ExtraInfo P, TTID u32, InfoClass u32,
//!                                    FileName UTF-16
//! ```
//!
//! A delete is `SetInformationFile(FileDisposition[Ex]Information)` on an
//! open file object: the kernel logs `FileIo/Delete` (70) with the object and
//! `FileIo/DeletePath` (79) with the object and the file's name. A rename is
//! `FileIo/Rename` (71) with the object (the old name) and `FileIo/RenamePath`
//! (80) whose `FileName` is the NEW name. Measured on Windows Server 2022
//! (2026-10-06): `git worktree remove --force` and PowerShell
//! `Remove-Item -Recurse` emit one 70 + 79 pair per file and directory, with
//! `InfoClass` 64 (`FileDispositionInformationEx`); `Rename-Item` emits 71 +
//! 80 with `InfoClass` 10 (`FileRenameInformation`). Until then the decoder
//! dropped all four at its opcode check, so no delete or rename ever had an
//! actor on Windows. An open with `FILE_DELETE_ON_CLOSE` deletes without
//! either event: the file goes when the opener's last handle closes.
//!
//! `FileIo/SetInfo` (69) is the same `SetInformationFile` request for the
//! other information classes, among them the ones that set a file's size
//! (`FileEndOfFileInformation`, `FileAllocationInformation`), its times and
//! attributes (`FileBasicInformation`) and a hard link to it
//! (`FileLinkInformation`). It is decoded for the store-writer record
//! ([`store_ops_for_set_info`]); the attribution tables do not read it.

/// FileIo/Create: a file open or create, with the path.
pub const FILEIO_CREATE: u8 = 64;
/// FileIo/Cleanup: the last handle to a file object closed.
pub const FILEIO_CLEANUP: u8 = 65;
/// FileIo/Close: the file object released.
pub const FILEIO_CLOSE: u8 = 66;
/// FileIo/Read: a read initiated on an open file object.
pub const FILEIO_READ: u8 = 67;
/// FileIo/Write: a write initiated on an open file object.
pub const FILEIO_WRITE: u8 = 68;
/// FileIo/QueryInfo: information read from an open file object.
pub const FILEIO_QUERY_INFO: u8 = 74;
/// FileIo/FSControl: a file system control sent to an open file object.
pub const FILEIO_FS_CONTROL: u8 = 75;
/// FileIo/SetInfo: information set on an open file object.
pub const FILEIO_SET_INFO: u8 = 69;
/// FileIo/Delete: the delete disposition set on an open file object.
pub const FILEIO_DELETE: u8 = 70;
/// FileIo/Rename: a rename requested on an open file object (its old name).
pub const FILEIO_RENAME: u8 = 71;
/// FileIo/DeletePath: the same request as FileIo/Delete, naming the file.
pub const FILEIO_DELETE_PATH: u8 = 79;
/// FileIo/RenamePath: the same request as FileIo/Rename, naming the file's
/// new name.
pub const FILEIO_RENAME_PATH: u8 = 80;

/// `CreateOptions` carries the NT create disposition in its top byte; these
/// dispositions create or truncate the file, so the open itself is a write
/// even when no FileIo/Write follows.
const FILE_SUPERSEDE: u32 = 0;
const FILE_CREATE: u32 = 2;
/// Opens the file, or creates it when there is none: a request that writes
/// nothing to a file that is there ([`creation_behind`]).
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;

/// `FILE_INFORMATION_CLASS` values a FileIo/SetInfo carries in `InfoClass`.
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_RENAME_INFORMATION: u32 = 10;
const FILE_LINK_INFORMATION: u32 = 11;
const FILE_DISPOSITION_INFORMATION: u32 = 13;
const FILE_ALLOCATION_INFORMATION: u32 = 19;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_VALID_DATA_LENGTH_INFORMATION: u32 = 39;
const FILE_DISPOSITION_INFORMATION_EX: u32 = 64;
const FILE_RENAME_INFORMATION_EX: u32 = 65;
const FILE_LINK_INFORMATION_EX: u32 = 72;
/// `CreateOptions` (low 24 bits) flag: the file is deleted when the last
/// handle to it closes.
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

/// `IoFlags` bit of a FileIo/Read or FileIo/Write: `IRP_PAGING_IO`, an
/// operation the memory manager asked for.
const IRP_PAGING_IO: u32 = 0x0000_0002;

/// The System process. The lazy writer and the mapped page writer run in it
/// and write out the pages every process dirties.
pub const SYSTEM_PID: u32 = 4;

/// What one FileIo initiation event did, as far as the attribution tables
/// care. Paths are as the kernel spelled them (NT object paths, usually
/// `\Device\HarddiskVolumeN\...`); callers canonicalize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileIoAction {
    /// An open of `path` through `file_object`.
    Open {
        file_object: Option<u64>,
        path: String,
        /// The disposition creates or truncates the file.
        writes: bool,
        /// `FILE_DELETE_ON_CLOSE`: the opener deletes the file.
        deletes_on_close: bool,
    },
    /// A write through an open file object.
    Write {
        file_object: u64,
        /// A paging write (`IRP_PAGING_IO`): the memory or cache manager
        /// writing pages out, which carries what somebody wrote earlier.
        paging: bool,
    },
    /// The file object's last handle closed, or the object was released.
    Release { file_object: u64 },
    /// The delete disposition set through an open file object.
    Delete { file_object: u64 },
    /// The delete, naming the file.
    DeletePath {
        file_object: Option<u64>,
        path: String,
    },
    /// A rename through an open file object, which still names the old path.
    Rename { file_object: u64 },
    /// The rename, naming the file's new name.
    RenamePath {
        file_object: Option<u64>,
        new_path: String,
    },
    /// Information of class `info_class` set through an open file object.
    SetInfo { file_object: u64, info_class: u32 },
    /// A read, an information query or a file system control through a
    /// file object: the process touched the file without writing it.
    Access { file_object: u64 },
}

/// Whether a FileIo/Create with this `CreateOptions` value creates or
/// truncates the target (a write in itself).
pub fn create_disposition_is_write(create_options: u32) -> bool {
    matches!(
        create_options >> 24,
        FILE_SUPERSEDE | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    )
}

/// Whether a FileIo/Create with this `CreateOptions` value creates the file
/// when there is none and leaves one that is there as it was.
pub fn create_disposition_opens_or_creates(create_options: u32) -> bool {
    create_options >> 24 == FILE_OPEN_IF
}

/// Whether a FileIo/Create with this `CreateOptions` value opens the file
/// for deletion on its last close.
pub fn create_options_delete_on_close(create_options: u32) -> bool {
    create_options & FILE_DELETE_ON_CLOSE != 0
}

/// `CreateOptions` of a FileIo/Create payload: the NT create options in the
/// low 24 bits, the create disposition in the top byte. `None` when the
/// payload is too short to hold it.
pub fn open_create_options(data: &[u8], ptr_size: usize) -> Option<u32> {
    let p = if ptr_size == 4 { 4 } else { 8 };
    read_u32(data, 2 * p + 4)
}

/// What the kernel states an open did: the information value of the open's
/// completion (`IoStatus.Information` of an `IRP_MJ_CREATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenResult {
    /// `FILE_SUPERSEDED`: an existing file was replaced by a new one.
    Superseded,
    /// `FILE_OPENED`: an existing file was opened as it was.
    Opened,
    /// `FILE_CREATED`: no file existed and one was created.
    Created,
    /// `FILE_OVERWRITTEN`: an existing file's content was replaced.
    Overwritten,
}

/// The [`OpenResult`] of a completion information value. `None` for the
/// values an open that produced a file object does not complete with.
pub fn open_result_from_information(information: u64) -> Option<OpenResult> {
    match information {
        0 => Some(OpenResult::Superseded),
        1 => Some(OpenResult::Opened),
        2 => Some(OpenResult::Created),
        3 => Some(OpenResult::Overwritten),
        _ => None,
    }
}

/// The store-writer operation (`crate::store_writers::ops`) an open is.
///
/// With the kernel's statement of what the open did (`result`): a creation
/// for a file that was created, a truncation for one that was superseded or
/// overwritten, nothing for one that was opened as it was. A creation is
/// recorded from that statement only: `FILE_CREATE`, `FILE_OPEN_IF` and
/// `FILE_OVERWRITE_IF` are requests, and the same request creates one file
/// and opens another.
///
/// With no statement (`None`), the requested disposition in `create_options`
/// gives the operation: a truncation for `FILE_SUPERSEDE`, `FILE_OVERWRITE`
/// and `FILE_OVERWRITE_IF`.
pub fn store_ops_for_open(create_options: u32, result: Option<OpenResult>) -> u32 {
    use crate::store_writers::ops;
    match result {
        Some(OpenResult::Created) => ops::CREATE,
        Some(OpenResult::Superseded | OpenResult::Overwritten) => ops::TRUNCATE,
        Some(OpenResult::Opened) => 0,
        None => match create_options >> 24 {
            FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF => ops::TRUNCATE,
            _ => 0,
        },
    }
}

/// The store-writer operation a FileIo/SetInfo of class `info_class` is: a
/// size set, times and attributes set, a hard link made; a rename or a
/// delete disposition should the kernel log one under this event type. 0 for
/// the classes that set state of the handle rather than of the file
/// (position, mode, completion).
pub fn store_ops_for_set_info(info_class: u32) -> u32 {
    use crate::store_writers::ops;
    match info_class {
        FILE_END_OF_FILE_INFORMATION
        | FILE_ALLOCATION_INFORMATION
        | FILE_VALID_DATA_LENGTH_INFORMATION => ops::TRUNCATE,
        FILE_BASIC_INFORMATION => ops::ATTRIBUTES,
        FILE_LINK_INFORMATION | FILE_LINK_INFORMATION_EX => ops::LINK,
        FILE_RENAME_INFORMATION | FILE_RENAME_INFORMATION_EX => ops::RENAME_FROM,
        FILE_DISPOSITION_INFORMATION | FILE_DISPOSITION_INFORMATION_EX => ops::REMOVE,
        _ => 0,
    }
}

/// Decode one FileIo initiation payload. `ptr_size` is 8 on a 64-bit
/// kernel (4 when the event header says `EVENT_HEADER_FLAG_32_BIT_HEADER`).
/// `None` for the opcodes the attribution tables do not read and for
/// payloads too short for their layout: an event is unmeasured, never
/// guessed.
pub fn decode(opcode: u8, data: &[u8], ptr_size: usize) -> Option<FileIoAction> {
    let p = if ptr_size == 4 { 4 } else { 8 };
    match opcode {
        FILEIO_CREATE => {
            // IrpPtr, FileObject, TTID, CreateOptions, FileAttributes,
            // ShareAccess, then OpenPath.
            let options_at = 2 * p + 4;
            let path = utf16_cstring(data.get(2 * p + 16..)?);
            if path.is_empty() {
                return None;
            }
            let create_options = read_u32(data, options_at);
            Some(FileIoAction::Open {
                file_object: read_ptr(data, p, p),
                path,
                writes: create_options.is_some_and(create_disposition_is_write),
                deletes_on_close: create_options.is_some_and(create_options_delete_on_close),
            })
        }
        FILEIO_WRITE => Some(FileIoAction::Write {
            // Offset (u64), IrpPtr, then FileObject.
            file_object: read_ptr(data, 8 + p, p)?,
            // FileKey, TTID, IoSize, then IoFlags. A payload that ends
            // before them is an ordinary write.
            paging: read_u32(data, 8 + 3 * p + 8).is_some_and(|flags| flags & IRP_PAGING_IO != 0),
        }),
        FILEIO_CLEANUP | FILEIO_CLOSE => Some(FileIoAction::Release {
            file_object: read_ptr(data, p, p)?,
        }),
        FILEIO_DELETE => Some(FileIoAction::Delete {
            file_object: info_file_object(data, p)?,
        }),
        FILEIO_SET_INFO => Some(FileIoAction::SetInfo {
            file_object: info_file_object(data, p)?,
            // IrpPtr, FileObject, FileKey, ExtraInfo, TTID, then InfoClass.
            info_class: read_u32(data, 4 * p + 4)?,
        }),
        FILEIO_RENAME => Some(FileIoAction::Rename {
            file_object: info_file_object(data, p)?,
        }),
        FILEIO_DELETE_PATH => {
            let path = path_operation_name(data, p)?;
            Some(FileIoAction::DeletePath {
                file_object: read_ptr(data, p, p),
                path,
            })
        }
        FILEIO_RENAME_PATH => {
            let new_path = path_operation_name(data, p)?;
            Some(FileIoAction::RenamePath {
                file_object: read_ptr(data, p, p),
                new_path,
            })
        }
        FILEIO_READ => Some(FileIoAction::Access {
            file_object: read_ptr(data, 8 + p, p)?,
        }),
        FILEIO_QUERY_INFO | FILEIO_FS_CONTROL => Some(FileIoAction::Access {
            file_object: info_file_object(data, p)?,
        }),
        _ => None,
    }
}

/// The `FileKey` of a FileIo payload: the kernel's identity of the file
/// itself (its stream control block), which every file object opened on the
/// file shares and which a rename keeps. `None` for an open (FileIo/Create
/// carries no key) and for a payload too short to hold it.
pub fn file_key(opcode: u8, data: &[u8], ptr_size: usize) -> Option<u64> {
    let p = if ptr_size == 4 { 4 } else { 8 };
    let at = match opcode {
        // Offset (u64), IrpPtr, FileObject, then FileKey.
        FILEIO_READ | FILEIO_WRITE => 8 + 2 * p,
        // IrpPtr, FileObject, then FileKey.
        FILEIO_CLEANUP | FILEIO_CLOSE | FILEIO_SET_INFO | FILEIO_DELETE | FILEIO_RENAME
        | FILEIO_QUERY_INFO | FILEIO_FS_CONTROL | FILEIO_DELETE_PATH | FILEIO_RENAME_PATH => 2 * p,
        _ => return None,
    };
    read_ptr(data, at, p).filter(|key| *key != 0)
}

/// `FileObject` of a FileIo_Info payload, once the payload is long enough to
/// be one (through `InfoClass`).
fn info_file_object(data: &[u8], p: usize) -> Option<u64> {
    if data.len() < 4 * p + 8 {
        return None;
    }
    read_ptr(data, p, p)
}

/// `FileName` of a FileIo_PathOperation payload, `None` when empty.
fn path_operation_name(data: &[u8], p: usize) -> Option<String> {
    let name = utf16_cstring(data.get(4 * p + 8..)?);
    (!name.is_empty()).then_some(name)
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

/// A NUL-terminated (or buffer-terminated) UTF-16LE string.
fn utf16_cstring(bytes: &[u8]) -> String {
    let wide: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&wide)
}

/// The kernel `FileObject`s of the files a lookup can ask about, by address:
/// an open records the object's path, so that a later FileIo event on the
/// object (a write, a delete, a rename) names its file.
///
/// An address names one file object at a time, and the kernel reuses it as
/// soon as the object is freed. An open is therefore the truth about its
/// address: it replaces the entry, and an open of a file no lookup asks
/// about removes it. Until 2.3.3 such an open left the entry alone, so an
/// entry whose close the session missed, or whose close was delivered
/// before the rename that recorded it again (real-time ETW does not order
/// events across processors), outlived its object, and the next process to
/// get the address for a file of its own had every write through it
/// credited to the old path: on a Windows 10 host (2026-11-21), a VPN
/// service and the antivirus engine were named as the writers of a
/// browser's `Local State` and `Preferences` for hours. Eviction by age only
/// runs when the table is full. An open read after a later open or a later
/// close of its address (another processor's buffer) replaces nothing.
///
/// The objects opened on a path no lookup asks about are kept apart, by
/// address, with the kernel time of the open, until they are freed
/// ([`Self::opened_elsewhere`]): the access record files an operation
/// through one of them by its key only under a file the key is shown to
/// still belong to ([`FileAccesses::observe_elsewhere`]).
///
/// A rename moves a file, not the objects other processes, or other threads
/// of the renamer, opened on it before. The session sees a rename when it is
/// asked (`FileIo/RenamePath` is logged when the request starts), not
/// whether it took: the table keeps each rename of the files it names, by
/// file key ([`Self::renamed`]), and reads it as done only once an object
/// opened on the new name after it carries the file's key, and as refused
/// once an object opened on the old name after it does, in either case only
/// while an object of the file from before the rename is still open
/// ([`Self::witness`]). An operation made after a rename through an object
/// of the file opened before it, the object the rename went through among
/// them, names the new name once the rename is shown done, and no file while
/// it is not ([`ObjectName::Uncertain`], [`Self::name_at`]); an operation
/// made before a rename names the name the object had then, whenever it is
/// read. A rename the table drops undecided (its age, its bound, or no
/// object of the file left to show it) leaves those objects naming no file
/// from the rename on, for as long as they live ([`Self::fold`]): the table
/// never falls back to the old name.
pub struct FileObjectPaths {
    objects: std::collections::HashMap<u64, RecordedObject>,
    /// The objects opened, during the session, on a file no lookup asks
    /// about.
    elsewhere: std::collections::HashMap<u64, ElsewhereObject>,
    /// The roots `elsewhere` was classed against
    /// (`fim_attribution::roots_version`).
    roots: u64,
    /// The renames of the files whose objects the table names, by file key,
    /// in kernel order: those not shown done or refused yet, and those shown
    /// done until they are folded into the objects that follow them
    /// ([`RENAMES_PER_KEY`] at most for a key, a sixteenth of the table's
    /// bound in keys; each kept the table's TTL after it was asked, or after
    /// it was shown done).
    renames: std::collections::HashMap<u64, Vec<FileRename>>,
    /// The renames the table could not keep, of the files whose key their
    /// request carried ([`Self::renamed_unkept`]): no object of the file
    /// named before such a rename names a file for an operation after it
    /// ([`Self::name_at`]). The table's bound in keys at most; an object
    /// that carries the key of a mark pushed out stays unsure from it
    /// ([`Self::fold_unkept`]).
    unkept: KeyMarks<UnkeptRename>,
    /// The addresses freed lately, with the kernel time of the close: an
    /// open older than its address's close was read late, and its object
    /// is gone. The table's bound at most, the oldest close first out.
    freed: std::collections::HashMap<u64, u64>,
    freed_order: std::collections::VecDeque<(u64, u64)>,
    /// The order in which opens and renames were read: of an open and a
    /// rename in the same microsecond, the one read later came after.
    read_order: u64,
    /// The latest kernel time the table read: the moment a rename it drops
    /// undecided is given up.
    latest_us: u64,
    /// When the renames were last checked against the TTL.
    expired_at: Option<std::time::Instant>,
    max_entries: usize,
    ttl: std::time::Duration,
}

/// What the file-object table knows of one object it names.
#[derive(Debug, Clone)]
struct RecordedObject {
    /// The path as the kernel spelled it: the open's, or the new name of
    /// the last rename it follows.
    path: String,
    /// The same, canonical, once a rename of the file asked for it.
    canonical: Option<String>,
    /// The canonical path of the open, once a rename of the file asked
    /// for it.
    opened_key: Option<String>,
    /// When the entry was made or last renamed (the table's age bound).
    seen: std::time::Instant,
    /// The kernel time (Unix microseconds) and read order of the open.
    opened_us: u64,
    opened_order: u64,
    /// The kernel time and read order from which `path` is the object's
    /// name: its open, or the last rename it follows.
    named_us: u64,
    named_order: u64,
    /// The names the object had before, each with the kernel time it took
    /// the name and the time it lost it, oldest first ([`RENAMES_PER_KEY`]
    /// at most).
    earlier: Vec<(String, u64, u64)>,
    /// An operation older than this kernel time names nothing: the names
    /// the object had then are no longer kept.
    earlier_kept_from_us: u64,
    /// The process that opened the object with `FILE_DELETE_ON_CLOSE`: the
    /// file goes when the last handle to the object closes.
    deletes_on_close: Option<DeleteOnCloseOpener>,
    /// The key of the file it is an object of, as the operations through it
    /// carried it.
    key: Option<u64>,
    /// From this kernel time on, an operation through the object names no
    /// file: a rename of its file was dropped undecided, or the object
    /// carried no key when a rename of a file of its name was dropped
    /// ([`FileObjectPaths::fold`]). With the names the file could have.
    unsure: Option<(u64, Vec<String>)>,
}

impl RecordedObject {
    /// The object follows a rename of its file to `to` (`to_key`
    /// canonical), asked at `at_us` (read order `order`).
    fn rename_to(&mut self, to: String, to_key: String, at_us: u64, order: u64) {
        if self.opened_key.is_none() && self.earlier.is_empty() {
            self.opened_key = Some(
                self.canonical
                    .clone()
                    .unwrap_or_else(|| crate::win_path_normalize::normalize_win_path(&self.path)),
            );
        }
        if self.earlier.len() >= RENAMES_PER_KEY {
            let (_, _, until_us) = self.earlier.remove(0);
            self.earlier_kept_from_us = until_us;
        }
        let old = std::mem::replace(&mut self.path, to);
        self.earlier.push((old, self.named_us, at_us));
        self.canonical = Some(to_key);
        self.named_us = at_us;
        self.named_order = order;
    }
}

/// An object opened, during the session, on a path no lookup asks about.
#[derive(Debug, Clone, Copy)]
struct ElsewhereObject {
    /// The kernel time of the open: a close older than it is another
    /// object's.
    opened_us: u64,
    /// [`path_fold_hash`] of the path it was opened on: an object opened on
    /// the new name of a rename out of the watched roots shows the rename
    /// done ([`FileObjectPaths::witness`]).
    path_hash: u64,
    seen: std::time::Instant,
}

/// A hash of a kernel path as Windows compares names: ASCII letters folded,
/// either separator. A rename out of the watched roots keeps it for its new
/// name, and an object opened elsewhere keeps it for its path, so that the
/// table does not keep every path opened outside the roots. A path spelled
/// another way does not match: the rename then stays undecided.
fn path_fold_hash(path: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in path.bytes() {
        let byte = match byte {
            b'/' => b'\\',
            byte => byte.to_ascii_lowercase(),
        };
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// The process that opened an object with `FILE_DELETE_ON_CLOSE`, as the
/// session knew it at the open: its pid, the start time of the process that
/// held the pid then (FILETIME, `None` when unknown), and its image. The
/// file goes at the close of the object's last handle, which another
/// process can make (an inherited or duplicated handle) long after the
/// opener exited; the remover named then is this process, never whichever
/// process holds the pid at the close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteOnCloseOpener {
    pub pid: u32,
    pub started_at: Option<i64>,
    pub process_name: String,
    pub process_path: String,
}

impl DeleteOnCloseOpener {
    /// Whether the process that holds the opener's pid now, started at
    /// `started_at`, is the opener itself: both start times are known and
    /// equal. A pid is reused once its process is gone; a process the
    /// session cannot tell from the opener is not taken for it.
    pub fn holds_pid(&self, started_at: Option<i64>) -> bool {
        self.started_at.is_some() && self.started_at == started_at
    }
}

/// The renames of one file the file-object table could not keep: the
/// kernel times of the first and the last request (Unix microseconds), and
/// the names (canonical) the requests gave the file.
#[derive(Debug, Clone)]
struct UnkeptRename {
    first_us: u64,
    last_us: u64,
    names: Vec<String>,
}

/// One rename of a file, as asked through one of its objects.
#[derive(Debug, Clone)]
struct FileRename {
    /// The old name, canonical (`win_path_normalize::normalize_win_path`).
    from: String,
    /// The new name as the kernel spelled it, canonical, and its
    /// [`path_fold_hash`].
    to: String,
    to_key: String,
    to_hash: u64,
    /// Whether a lookup can ask about the new name.
    to_attributable: bool,
    /// The kernel time of the request (Unix microseconds), and its read
    /// order.
    at_us: u64,
    order: u64,
    /// The process that asked it.
    requester: u32,
    /// The kernel time (Unix milliseconds) of the write the rename carried
    /// to the new name ([`carry_write_record`]), if it carried one.
    carried_ms: Option<u64>,
    /// Shown done: an object opened on the new name after the rename
    /// carried the file's key while an object of the file from before it
    /// was still open.
    done: bool,
    /// When it was asked, or shown done (its age).
    seen: std::time::Instant,
}

impl FileRename {
    /// The names the file could have after the rename, while it is not
    /// known whether it took: the old one, and the new one when a lookup
    /// can ask about it.
    fn names(&self) -> Vec<String> {
        let mut names = vec![self.from.clone()];
        if self.to_attributable {
            names.push(self.to_key.clone());
        }
        names
    }

    fn outcome(&self, key: u64, decision: RenameDecision, decided_us: u64) -> RenameOutcome {
        RenameOutcome {
            key,
            from: self.from.clone(),
            to: self.to_key.clone(),
            at_us: self.at_us,
            decided_us,
            requester: self.requester,
            carried_ms: self.carried_ms,
            decision,
        }
    }
}

/// How many renames of one file the file-object table keeps, and how many
/// earlier names of one object.
pub const RENAMES_PER_KEY: usize = 4;

/// How often the file-object table drops the renames older than its TTL.
const RENAME_EXPIRY_PERIOD: std::time::Duration = std::time::Duration::from_secs(5);

/// The name an operation through a file object gives its file
/// ([`FileObjectPaths::name_at`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectName {
    /// The table does not name the object: its open was not seen, or its
    /// object is gone, or the operation is older than the names it keeps.
    Unknown,
    /// The path, as the kernel spelled it.
    Known(String),
    /// The object's file was renamed after the object's open and before the
    /// operation, and the session has not seen whether the rename took, or
    /// dropped the rename undecided: the operation names no file. The names
    /// (canonical) the file could have, for the access record
    /// ([`FileAccesses::uncertain`]).
    Uncertain(Vec<String>),
    /// The object names a file no lookup asks about.
    Elsewhere,
}

impl ObjectName {
    /// The path, when the name is known.
    pub fn known(&self) -> Option<&str> {
        match self {
            ObjectName::Known(path) => Some(path),
            _ => None,
        }
    }
}

/// What the session made of a rename the file-object table kept
/// ([`RenameOutcome`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameDecision {
    /// Shown done.
    Done,
    /// Shown refused (or the file renamed back).
    Refused,
    /// Dropped undecided: its age, the table's bound, or no object of the
    /// file left open to show it. The objects that followed the file name
    /// no file from the rename on.
    Forgotten,
}

/// A rename the file-object table kept, decided or given up
/// ([`FileObjectPaths::witness`], [`FileObjectPaths::renamed`]): the file's
/// key, its old and new names (canonical), the kernel time of the request
/// and of the decision, the process that asked it, the write it carried to
/// the new name, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameOutcome {
    pub key: u64,
    pub from: String,
    pub to: String,
    pub at_us: u64,
    pub decided_us: u64,
    pub requester: u32,
    pub carried_ms: Option<u64>,
    pub decision: RenameDecision,
}

/// What one key's renames, dropped from the file-object table, say of an
/// object ([`FileObjectPaths::fold`]): the renames it follows, then the
/// moment from which its file cannot be told, if one does that.
struct Followed {
    renames: Vec<(String, String, u64, u64, bool)>,
    unsure: Option<(u64, Vec<String>)>,
}

/// [`Followed`] for `entry`, from its current name, by `renames` (one key's,
/// in kernel order). A rename it follows that is not shown done leaves its
/// file unknown from then on, and so does any rename when `keyed` is false:
/// an object that carried no key may be another file's.
fn follow(entry: &mut RecordedObject, renames: &[FileRename], keyed: bool) -> Followed {
    let mut name_key = entry
        .canonical
        .get_or_insert_with(|| crate::win_path_normalize::normalize_win_path(&entry.path))
        .clone();
    let mut since = (entry.named_us, entry.named_order);
    let mut followed = Followed {
        renames: Vec::new(),
        unsure: None,
    };
    for rename in renames {
        if (rename.at_us, rename.order) <= since || rename.from != name_key {
            continue;
        }
        if !rename.done || !keyed {
            followed.unsure = Some((rename.at_us, rename.names()));
            break;
        }
        followed.renames.push((
            rename.to.clone(),
            rename.to_key.clone(),
            rename.at_us,
            rename.order,
            rename.to_attributable,
        ));
        if !rename.to_attributable {
            break;
        }
        name_key = rename.to_key.clone();
        since = (rename.at_us, rename.order);
    }
    followed
}

impl FileObjectPaths {
    pub fn new(max_entries: usize, ttl: std::time::Duration) -> Self {
        Self {
            objects: std::collections::HashMap::new(),
            elsewhere: std::collections::HashMap::new(),
            roots: 0,
            renames: std::collections::HashMap::new(),
            unkept: KeyMarks::new(max_entries),
            freed: std::collections::HashMap::new(),
            freed_order: std::collections::VecDeque::new(),
            read_order: 0,
            latest_us: 0,
            expired_at: None,
            max_entries: max_entries.max(1),
            ttl,
        }
    }

    /// The roots now in force are `roots` (`fim_attribution::roots_version`).
    /// An object was marked against the roots of its open: once they change
    /// (a watcher started or stopped, its store roots replaced), no mark
    /// says any more that its file is one no lookup asks about. A browser
    /// that opened its databases while no watcher ran holds them when one
    /// starts; marked, its operations and closes would stay out of the
    /// record for as long as it holds them, and the close of another process
    /// that read the file would be named its closer. Unmarked, the object is
    /// one whose open the session did not see, as an object older than the
    /// session: its operations go to the file its key names.
    pub fn follow_roots(&mut self, roots: u64) {
        if roots != self.roots {
            self.elsewhere.clear();
            self.roots = roots;
        }
    }

    /// `file_object` was opened on `path` at kernel time `at_us` (Unix
    /// microseconds), read at `now`; `attributable` says whether any lookup
    /// can ask about the path. An open older than a later open or a close of
    /// its address that the table already read changes nothing: its object
    /// is not the one the address holds.
    pub fn opened(
        &mut self,
        file_object: u64,
        path: String,
        attributable: bool,
        at_us: u64,
        now: std::time::Instant,
    ) {
        self.read_order += 1;
        self.latest_us = self.latest_us.max(at_us);
        if self.read_late(file_object, at_us) {
            return;
        }
        self.name(file_object, path, attributable, at_us, now);
    }

    /// Whether an open of `file_object` at `at_us` is older than what the
    /// table read since of its address: a later open, or its close.
    fn read_late(&self, file_object: u64, at_us: u64) -> bool {
        self.objects
            .get(&file_object)
            .is_some_and(|entry| entry.opened_us > at_us)
            || self
                .elsewhere
                .get(&file_object)
                .is_some_and(|entry| entry.opened_us > at_us)
            || self
                .freed
                .get(&file_object)
                .is_some_and(|closed_us| *closed_us >= at_us)
    }

    /// `file_object` renamed its file to `path` at kernel time `at_us`, by a
    /// rename that changes nothing the table can be wrong about
    /// ([`Self::renamed_unkept`]: two spellings of one name, or a path no
    /// lookup asks about either way): the object names the new path from
    /// then on, and its old name before. An object the table does not name
    /// is recorded as opened on the new path at the rename.
    fn moved(
        &mut self,
        file_object: u64,
        path: String,
        attributable: bool,
        at_us: u64,
        now: std::time::Instant,
    ) {
        self.read_order += 1;
        self.latest_us = self.latest_us.max(at_us);
        let order = self.read_order;
        match self.objects.get_mut(&file_object) {
            Some(entry) if attributable => {
                if entry.opened_key.is_none() && entry.earlier.is_empty() {
                    entry.opened_key =
                        Some(crate::win_path_normalize::normalize_win_path(&entry.path));
                }
                if entry.earlier.len() >= RENAMES_PER_KEY {
                    let (_, _, until_us) = entry.earlier.remove(0);
                    entry.earlier_kept_from_us = until_us;
                }
                let old = std::mem::replace(&mut entry.path, path);
                entry.earlier.push((old, entry.named_us, at_us));
                entry.canonical = None;
                entry.named_us = at_us;
                entry.named_order = order;
                entry.seen = now;
            }
            _ => self.name(file_object, path, attributable, at_us, now),
        }
    }

    fn name(
        &mut self,
        file_object: u64,
        path: String,
        attributable: bool,
        at_us: u64,
        now: std::time::Instant,
    ) {
        if !attributable {
            // The address now names a file nobody asks about: whatever it
            // named before is gone.
            self.objects.remove(&file_object);
            self.mark_elsewhere(file_object, at_us, path_fold_hash(&path), now);
            return;
        }
        self.elsewhere.remove(&file_object);
        if self.objects.len() >= self.max_entries && !self.objects.contains_key(&file_object) {
            self.evict(now);
        }
        let order = self.read_order;
        self.objects.insert(
            file_object,
            RecordedObject {
                path,
                canonical: None,
                opened_key: None,
                seen: now,
                opened_us: at_us,
                opened_order: order,
                named_us: at_us,
                named_order: order,
                earlier: Vec::new(),
                earlier_kept_from_us: 0,
                deletes_on_close: None,
                key: None,
                unsure: None,
            },
        );
    }

    fn mark_elsewhere(
        &mut self,
        file_object: u64,
        opened_us: u64,
        path_hash: u64,
        now: std::time::Instant,
    ) {
        if self.elsewhere.len() >= self.max_entries && !self.elsewhere.contains_key(&file_object) {
            evict_oldest(
                &mut self.elsewhere,
                self.max_entries,
                self.ttl,
                now,
                |entry| entry.seen,
            );
        }
        self.elsewhere.insert(
            file_object,
            ElsewhereObject {
                opened_us,
                path_hash,
                seen: now,
            },
        );
    }

    /// `opener` opened `file_object` with `FILE_DELETE_ON_CLOSE` at kernel
    /// time `at_us`: the file goes when the object's last handle closes
    /// ([`Self::delete_on_close_owner`]). Nothing is marked when the table
    /// does not hold that open (read after a later open or the close of its
    /// address).
    pub fn deletes_on_close(&mut self, file_object: u64, opener: DeleteOnCloseOpener, at_us: u64) {
        if let Some(entry) = self
            .objects
            .get_mut(&file_object)
            .filter(|entry| entry.opened_us == at_us)
        {
            entry.deletes_on_close = Some(opener);
        }
    }

    /// The process whose open of `file_object` deletes its file when the
    /// object's last handle closes, for a close at kernel time `at_us`: only
    /// a close after that open is the object's.
    pub fn delete_on_close_owner(
        &self,
        file_object: u64,
        at_us: u64,
    ) -> Option<DeleteOnCloseOpener> {
        self.objects
            .get(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
            .and_then(|entry| entry.deletes_on_close.clone())
    }

    /// `requester` asked, at kernel time `at_us` (Unix microseconds),
    /// through `renaming_object`, that the file whose key is `file_key` be
    /// renamed from `from` to `to`; `to_attributable` says whether any
    /// lookup can ask about the new name, `carried_ms` the time of the
    /// write the request carried to it. Kept for the file's objects, the
    /// renaming one among them ([`Self::name_at`]), until the session sees
    /// whether it took ([`Self::witness`]), the table's TTL at most. `None`
    /// when both names are the same file name (nothing to keep); else the
    /// renames the table dropped to make room ([`Self::fold`]).
    #[allow(clippy::too_many_arguments)]
    pub fn renamed(
        &mut self,
        file_key: u64,
        from: &str,
        to: String,
        to_attributable: bool,
        at_us: u64,
        renaming_object: u64,
        requester: u32,
        carried_ms: Option<u64>,
        now: std::time::Instant,
    ) -> Option<Vec<RenameOutcome>> {
        let from = crate::win_path_normalize::normalize_win_path(from);
        let to_key = crate::win_path_normalize::normalize_win_path(&to);
        if from == to_key {
            return None;
        }
        self.read_order += 1;
        self.latest_us = self.latest_us.max(at_us);
        // The object the rename went through is an object of the file.
        if let Some(entry) = self
            .objects
            .get_mut(&renaming_object)
            .filter(|entry| at_us >= entry.opened_us)
        {
            entry.key.get_or_insert(file_key);
        }
        let rename = FileRename {
            from,
            to_hash: path_fold_hash(&to),
            to_key,
            to,
            to_attributable,
            at_us,
            order: self.read_order,
            requester,
            carried_ms,
            done: false,
            seen: now,
        };
        let mut outcomes = self.expire(now);
        let max_keys = (self.max_entries / 16).max(1);
        if self.renames.len() >= max_keys && !self.renames.contains_key(&file_key) {
            outcomes.extend(self.evict_renames(max_keys, now));
        }
        let renames = self.renames.entry(file_key).or_default();
        // Room for one more: a rename shown done goes before one that is
        // not.
        let dropped = (renames.len() >= RENAMES_PER_KEY).then(|| {
            let index = renames.iter().position(|rename| rename.done).unwrap_or(0);
            renames.remove(index)
        });
        renames.push(rename);
        renames.sort_by_key(|rename| (rename.at_us, rename.order));
        if let Some(dropped) = dropped {
            outcomes.extend(self.fold(vec![(file_key, vec![dropped])], now));
        }
        Some(outcomes)
    }

    /// A rename of its file to `path` was asked through `file_object` at
    /// kernel time `at_us`, and the table does not keep it
    /// ([`Self::renamed`] took none of it): `old`, the name the object gave
    /// its file then, is not known (an open the session did not see, an
    /// object opened out of the roots, a file it could not tell), or is
    /// known without the file's key, or is the same file name. The name the
    /// request gives the file, for the access record:
    /// - the same file name: the object takes the new spelling;
    /// - an object opened out of the roots, renamed to a path no lookup asks
    ///   about: out of the roots whichever way the rename went;
    /// - otherwise the session does not see whether the rename took, so from
    ///   then on an operation through the object names no file
    ///   ([`ObjectName::Uncertain`]): the file is its old name, if known, or
    ///   the new one, if any lookup asks about it, or one of the names it was
    ///   already unsure between, or (none of them) a file its key named
    ///   ([`FileAccesses::uncertain`]). Until 2026-12-15 the object named
    ///   the new path from the request on, and a refused rename filed the
    ///   renamer's later operations, its close among them, under a file it
    ///   never touched.
    ///
    /// In the last case the rename is a rename of the file, not of the
    /// object: when the request carried the file's key, every other object
    /// of the file named before it names no file either for an operation
    /// after it ([`Self::name_at`]), and the access record gives the key up
    /// ([`FileAccesses::rename_unkept`]). Until 2026-12-15 those objects
    /// kept the old name: a rename that took left another process's write
    /// of the renamed file filed under the old name, where a new file may
    /// stand, as that file's measured writer and closer.
    #[allow(clippy::too_many_arguments)]
    pub fn renamed_unkept(
        &mut self,
        file_object: u64,
        old: ObjectName,
        path: String,
        attributable: bool,
        file_key: Option<u64>,
        at_us: u64,
        now: std::time::Instant,
    ) -> ObjectName {
        let new_key = crate::win_path_normalize::normalize_win_path(&path);
        let mut names = match old {
            ObjectName::Known(old) => {
                let old_key = crate::win_path_normalize::normalize_win_path(&old);
                if old_key == new_key {
                    self.moved(file_object, path.clone(), attributable, at_us, now);
                    return if attributable {
                        ObjectName::Known(path)
                    } else {
                        ObjectName::Unknown
                    };
                }
                vec![old_key]
            }
            // Out of the roots, whichever way the rename went.
            ObjectName::Elsewhere if !attributable => {
                self.moved(file_object, path, false, at_us, now);
                return ObjectName::Unknown;
            }
            ObjectName::Uncertain(names) => names,
            // No old name the table knows: the new one, if a lookup asks
            // about it, and the files the object's key named.
            ObjectName::Unknown | ObjectName::Elsewhere => Vec::new(),
        };
        if attributable && !names.contains(&new_key) {
            names.push(new_key);
        }
        self.latest_us = self.latest_us.max(at_us);
        if let Some(key) = file_key {
            self.mark_unkept(key, at_us, &names);
        }
        // From the request on, the request's own moment included.
        let since_us = at_us.saturating_sub(1);
        let held = self
            .objects
            .get(&file_object)
            .is_some_and(|entry| at_us >= entry.opened_us);
        if !held && !self.read_late(file_object, at_us) {
            // An object the table did not name: recorded from the request,
            // with what it knew of the object's open before (out of the
            // roots) kept for the operations older than it.
            let elsewhere = self.elsewhere.get(&file_object).cloned();
            self.name(file_object, path, true, at_us, now);
            if let Some(elsewhere) = elsewhere {
                self.elsewhere.insert(file_object, elsewhere);
            }
        }
        if let Some(entry) = self
            .objects
            .get_mut(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
        {
            match &mut entry.unsure {
                Some((since, unsure_names)) => {
                    *since = (*since).min(since_us);
                    for name in &names {
                        if !unsure_names.contains(name) {
                            unsure_names.push(name.clone());
                        }
                    }
                }
                None => entry.unsure = Some((since_us, names.clone())),
            }
        }
        ObjectName::Uncertain(names)
    }

    /// A rename of the file whose key is `key`, giving it `names`, was asked
    /// at `at_us` and not kept ([`Self::renamed_unkept`]).
    fn mark_unkept(&mut self, key: u64, at_us: u64, names: &[String]) {
        let pushed_out = self.unkept.mark(
            key,
            || UnkeptRename {
                first_us: at_us,
                last_us: at_us,
                names: names.to_vec(),
            },
            |mark| {
                mark.first_us = mark.first_us.min(at_us);
                mark.last_us = mark.last_us.max(at_us);
                for name in names {
                    if !mark.names.contains(name) {
                        mark.names.push(name.clone());
                    }
                }
            },
        );
        for (key, mark) in pushed_out {
            self.fold_unkept(key, &mark);
        }
    }

    /// The bound pushed out the mark of `key`: the objects named before its
    /// last rename that carry the key, or carry none yet and were named
    /// for one of the names the file could have, name no file from its
    /// first on, for as long as they live.
    fn fold_unkept(&mut self, key: u64, mark: &UnkeptRename) {
        let since_us = mark.first_us.saturating_sub(1);
        for entry in self.objects.values_mut() {
            if entry.named_us > mark.last_us || entry.key.is_some_and(|own| own != key) {
                continue;
            }
            let own = entry
                .canonical
                .get_or_insert_with(|| crate::win_path_normalize::normalize_win_path(&entry.path))
                .clone();
            if entry.key.is_none() && !mark.names.contains(&own) {
                continue;
            }
            let (since, names) = entry.unsure.get_or_insert_with(|| (since_us, Vec::new()));
            *since = (*since).min(since_us);
            for name in std::iter::once(&own).chain(&mark.names) {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }
    }

    /// The names the file could have for an operation at `at_us`, carrying
    /// `key`, through an object whose name `name` was taken at `named_us`,
    /// when a rename the table could not keep was asked between the two (or
    /// may have been: a file renamed so more than once is read from its
    /// first such rename to its last).
    fn unkept_names(
        unkept: &KeyMarks<UnkeptRename>,
        key: Option<u64>,
        name: &str,
        named_us: u64,
        at_us: u64,
    ) -> Option<Vec<String>> {
        let mark = unkept.get(key?)?;
        if named_us > mark.last_us || at_us < mark.first_us {
            return None;
        }
        let mut names = vec![crate::win_path_normalize::normalize_win_path(name)];
        for other in &mark.names {
            if !names.contains(other) {
                names.push(other.clone());
            }
        }
        Some(names)
    }

    /// The renames older than the TTL go, at most every
    /// [`RENAME_EXPIRY_PERIOD`] ([`Self::fold`]).
    fn expire(&mut self, now: std::time::Instant) -> Vec<RenameOutcome> {
        let period = self.ttl.min(RENAME_EXPIRY_PERIOD);
        if self.renames.is_empty()
            || self
                .expired_at
                .is_some_and(|at| now.saturating_duration_since(at) < period)
        {
            return Vec::new();
        }
        self.expired_at = Some(now);
        let ttl = self.ttl;
        let old = |rename: &FileRename| now.saturating_duration_since(rename.seen) >= ttl;
        let mut evicted = Vec::new();
        self.renames.retain(|key, renames| {
            if renames.iter().any(old) {
                let (gone, kept): (Vec<FileRename>, Vec<FileRename>) =
                    std::mem::take(renames).into_iter().partition(old);
                evicted.push((*key, gone));
                *renames = kept;
            }
            !renames.is_empty()
        });
        self.fold(evicted, now)
    }

    /// The rename keys are full: the tenth whose last rename is oldest goes
    /// ([`Self::fold`]).
    fn evict_renames(&mut self, max_keys: usize, now: std::time::Instant) -> Vec<RenameOutcome> {
        let mut by_age: Vec<(std::time::Instant, u64)> = self
            .renames
            .iter()
            .map(|(key, renames)| {
                let seen = renames.iter().map(|rename| rename.seen).max();
                (seen.unwrap_or(now), *key)
            })
            .collect();
        by_age.sort_unstable();
        let evicted = by_age
            .into_iter()
            .take((max_keys / 10).max(1))
            .filter_map(|(_, key)| self.renames.remove(&key).map(|renames| (key, renames)))
            .collect();
        self.fold(evicted, now)
    }

    /// The table drops `evicted` (renames of each key, in kernel order):
    /// what they said goes into the objects that follow them. An object of
    /// the key takes the new name of each rename shown done that it follows
    /// (out of the watched roots, it is kept apart as opened elsewhere); one
    /// whose file it cannot tell (a rename not shown done, or an object that
    /// carried no key yet, which may be another file's) names no file from
    /// that rename on. The renames not shown done are given up: their
    /// outcomes say so, once each.
    fn fold(
        &mut self,
        evicted: Vec<(u64, Vec<FileRename>)>,
        now: std::time::Instant,
    ) -> Vec<RenameOutcome> {
        if evicted.is_empty() {
            return Vec::new();
        }
        let latest_us = self.latest_us;
        let outcomes: Vec<RenameOutcome> = evicted
            .iter()
            .flat_map(|(key, renames)| {
                renames
                    .iter()
                    .filter(|rename| !rename.done)
                    .map(move |rename| rename.outcome(*key, RenameDecision::Forgotten, latest_us))
            })
            .collect();
        let by_key: std::collections::HashMap<u64, &[FileRename]> = evicted
            .iter()
            .map(|(key, renames)| (*key, renames.as_slice()))
            .collect();
        let mut left = Vec::new();
        for (address, entry) in self.objects.iter_mut() {
            let followed = match entry.key {
                Some(key) => match by_key.get(&key) {
                    Some(renames) => follow(entry, renames, true),
                    None => continue,
                },
                None => {
                    let mut unsure = None;
                    for renames in by_key.values() {
                        unsure = follow(entry, renames, false).unsure;
                        if unsure.is_some() {
                            break;
                        }
                    }
                    Followed {
                        renames: Vec::new(),
                        unsure,
                    }
                }
            };
            let mut out_of_roots = false;
            for (to, to_key, at_us, order, attributable) in followed.renames {
                entry.rename_to(to, to_key, at_us, order);
                out_of_roots = !attributable;
            }
            if let Some((at_us, names)) = followed.unsure {
                if entry
                    .unsure
                    .as_ref()
                    .is_none_or(|(since_us, _)| at_us < *since_us)
                {
                    entry.unsure = Some((at_us, names));
                }
            }
            if out_of_roots {
                left.push(*address);
            }
        }
        for address in left {
            if let Some(entry) = self.objects.remove(&address) {
                self.mark_elsewhere(address, entry.opened_us, path_fold_hash(&entry.path), now);
            }
        }
        outcomes
    }

    /// An operation through `file_object` at kernel time `at_us` carried
    /// `file_key`: the object is an object of that file. Opened after a
    /// rename of the file asked through another object, on the rename's new
    /// name (for a new name no lookup asks about, an object opened elsewhere
    /// on the path as the rename spelled it), it shows the rename done; on
    /// its old name, refused (or the file renamed back). Either holds only
    /// while an object of the file from before the rename is still open:
    /// `alive(old name, key, the rename's time, this operation's time)`, the
    /// access record's view ([`holds_file_from_before`]). The kernel gives a
    /// file's key to the next file once the last object of the file is
    /// freed, and an object of that next file shows nothing; with no object
    /// of the file left, the rename is dropped undecided ([`Self::fold`]).
    /// The renames this decides, and those the table dropped for their age,
    /// once each.
    pub fn witness(
        &mut self,
        file_object: u64,
        file_key: u64,
        at_us: u64,
        now: std::time::Instant,
        alive: impl Fn(&str, u64, u64, u64) -> bool,
    ) -> Vec<RenameOutcome> {
        self.latest_us = self.latest_us.max(at_us);
        if let Some(entry) = self
            .objects
            .get_mut(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
        {
            entry.key.get_or_insert(file_key);
        }
        let mut outcomes = self.expire(now);
        if !self.renames.contains_key(&file_key) {
            return outcomes;
        }
        // How the object was opened: on a name the table keeps (its open's
        // name, kept at the first rename it follows), or elsewhere. An
        // object whose file the table cannot tell then shows nothing.
        enum Opened {
            Here(String, (u64, u64)),
            Elsewhere(u64, u64),
        }
        let opened = if let Some(entry) = self
            .objects
            .get_mut(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
        {
            if entry
                .unsure
                .as_ref()
                .is_some_and(|(since_us, _)| at_us > *since_us)
            {
                return outcomes;
            }
            let key = entry
                .opened_key
                .get_or_insert_with(|| crate::win_path_normalize::normalize_win_path(&entry.path))
                .clone();
            Opened::Here(key, (entry.opened_us, entry.opened_order))
        } else if let Some(entry) = self
            .elsewhere
            .get(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
        {
            Opened::Elsewhere(entry.path_hash, entry.opened_us)
        } else {
            return outcomes;
        };
        let Some(renames) = self.renames.get_mut(&file_key) else {
            return outcomes;
        };
        let mut forgotten = Vec::new();
        let mut index = 0;
        while index < renames.len() {
            let rename = &renames[index];
            let shows = if rename.done {
                None
            } else {
                match &opened {
                    Opened::Here(key, opened) if *opened > (rename.at_us, rename.order) => {
                        if *key == rename.to_key {
                            Some(RenameDecision::Done)
                        } else if *key == rename.from {
                            Some(RenameDecision::Refused)
                        } else {
                            None
                        }
                    }
                    Opened::Elsewhere(hash, opened_us)
                        if *opened_us > rename.at_us
                            && !rename.to_attributable
                            && *hash == rename.to_hash =>
                    {
                        Some(RenameDecision::Done)
                    }
                    _ => None,
                }
            };
            let Some(decision) = shows else {
                index += 1;
                continue;
            };
            if !alive(&rename.from, file_key, rename.at_us, at_us) {
                forgotten.push(renames.remove(index));
                continue;
            }
            outcomes.push(rename.outcome(file_key, decision, at_us));
            if decision == RenameDecision::Done {
                renames[index].done = true;
                renames[index].seen = now;
                index += 1;
            } else {
                renames.remove(index);
            }
        }
        if renames.is_empty() {
            self.renames.remove(&file_key);
        }
        if !forgotten.is_empty() {
            outcomes.extend(self.fold(vec![(file_key, forgotten)], now));
        }
        outcomes
    }

    /// The name an operation through `file_object` at kernel time `at_us`
    /// gives its file, which carried `file_key` (none for an open):
    /// - the name the object had at that moment: its open's, or the new
    ///   name of a rename it follows from before the operation;
    /// - after a rename of the file, asked after the object's name was
    ///   taken and before the operation, from that name: the new name once
    ///   the rename is shown done, no file while it is not
    ///   ([`ObjectName::Uncertain`]), the object the rename went through
    ///   included;
    /// - no file after a rename the table dropped undecided;
    /// - none for an operation older than the open the table holds for the
    ///   address: it went through an earlier object.
    ///
    /// An object opened during the session on a path no lookup asks about,
    /// and not freed since, is [`ObjectName::Elsewhere`]: the access record
    /// takes its operations through [`FileAccesses::observe_elsewhere`].
    pub fn name_at(&mut self, file_object: u64, file_key: Option<u64>, at_us: u64) -> ObjectName {
        let Some(entry) = self
            .objects
            .get_mut(&file_object)
            .filter(|entry| at_us >= entry.opened_us)
        else {
            return if self
                .elsewhere
                .get(&file_object)
                .is_some_and(|entry| at_us >= entry.opened_us)
            {
                ObjectName::Elsewhere
            } else {
                ObjectName::Unknown
            };
        };
        // The object's own name at that moment.
        let (mut name, since) = if at_us >= entry.named_us {
            (&entry.path, (entry.named_us, entry.named_order))
        } else if at_us < entry.earlier_kept_from_us {
            return ObjectName::Unknown;
        } else {
            match entry
                .earlier
                .iter()
                .find(|(_, _, until_us)| at_us < *until_us)
            {
                Some((path, since_us, _)) => (path, (*since_us, 0)),
                None => (&entry.path, (entry.named_us, entry.named_order)),
            }
        };
        if let Some((since_us, names)) = &entry.unsure {
            if at_us > *since_us {
                return ObjectName::Uncertain(names.clone());
            }
        }
        if let Some(names) =
            Self::unkept_names(&self.unkept, file_key.or(entry.key), name, since.0, at_us)
        {
            return ObjectName::Uncertain(names);
        }
        let renames = match file_key.and_then(|key| self.renames.get(&key)) {
            Some(renames) => renames,
            None => return ObjectName::Known(name.clone()),
        };
        let current = name == &entry.path;
        let mut name_key = if current {
            entry
                .canonical
                .get_or_insert_with(|| crate::win_path_normalize::normalize_win_path(&entry.path))
                .clone()
        } else {
            crate::win_path_normalize::normalize_win_path(name)
        };
        let mut attributable = true;
        let mut since = since;
        for rename in renames {
            if rename.at_us >= at_us {
                break;
            }
            if (rename.at_us, rename.order) <= since || rename.from != name_key {
                continue;
            }
            if !rename.done {
                return ObjectName::Uncertain(rename.names());
            }
            name = &rename.to;
            name_key = rename.to_key.clone();
            attributable = rename.to_attributable;
            since = (rename.at_us, rename.order);
        }
        if !attributable {
            return ObjectName::Elsewhere;
        }
        ObjectName::Known(name.clone())
    }

    /// `file_object`'s last handle was closed at kernel time `at_us`
    /// (FileIo/Cleanup), through an operation that carried `file_key`: the
    /// name the close gives its file ([`Self::name_at`]). The object's entry
    /// ends, unless the address holds a later open.
    pub fn released_at(
        &mut self,
        file_object: u64,
        file_key: Option<u64>,
        at_us: u64,
    ) -> ObjectName {
        let name = self.name_at(file_object, file_key, at_us);
        if self
            .objects
            .get(&file_object)
            .is_some_and(|entry| at_us >= entry.opened_us)
        {
            self.objects.remove(&file_object);
        }
        name
    }

    /// `file_object` was closed: its path, if it was recorded.
    pub fn released(&mut self, file_object: u64) -> Option<String> {
        self.objects.remove(&file_object).map(|entry| entry.path)
    }

    /// `file_object` was freed (FileIo/Close) at kernel time `at_us`: its
    /// address names nothing until the next open reuses it, and an open of
    /// it read later that is older than the close is not that open. A close
    /// older than the open the table holds for the address, in either
    /// table, is the previous object's, read late: it ends nothing.
    pub fn freed(&mut self, file_object: u64, at_us: u64) {
        self.latest_us = self.latest_us.max(at_us);
        if self
            .objects
            .get(&file_object)
            .is_some_and(|entry| at_us >= entry.opened_us)
        {
            self.objects.remove(&file_object);
        }
        if self
            .elsewhere
            .get(&file_object)
            .is_some_and(|entry| at_us >= entry.opened_us)
        {
            self.elsewhere.remove(&file_object);
        }
        let closed_us = self
            .freed
            .get(&file_object)
            .map_or(at_us, |closed_us| (*closed_us).max(at_us));
        self.freed.insert(file_object, closed_us);
        self.freed_order.push_back((file_object, closed_us));
        // The oldest close goes first; an entry of the queue whose address
        // was closed again since is spent.
        while self.freed_order.len() > self.max_entries {
            if let Some((address, closed_us)) = self.freed_order.pop_front() {
                if self.freed.get(&address) == Some(&closed_us) {
                    self.freed.remove(&address);
                }
            }
        }
    }

    /// Whether `file_object` was opened, during the session, on a path no
    /// lookup asks about, and has not been freed since. The kernel reuses a
    /// file's key as soon as the file is gone: an operation through such an
    /// object can carry the key a watched file had a moment before, or the
    /// key the next watched file gets; or the object is a watched file's own,
    /// opened under another of its names.
    pub fn opened_elsewhere(&self, file_object: u64) -> bool {
        self.elsewhere.contains_key(&file_object)
    }

    /// The path `file_object` names now (its open's, or the new name of
    /// the last rename it follows), if its open was recorded.
    pub fn path(&self, file_object: u64) -> Option<String> {
        self.objects
            .get(&file_object)
            .map(|entry| entry.path.clone())
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Room for one more: the entries older than the TTL go, and when the
    /// table is still full of live objects the oldest tenth. The newest
    /// object is the one whose write is about to arrive.
    fn evict(&mut self, now: std::time::Instant) {
        evict_oldest(
            &mut self.objects,
            self.max_entries,
            self.ttl,
            now,
            |entry| entry.seen,
        );
    }
}

/// Room for one more in a table of at most `max_entries` objects: the
/// entries older than `ttl` go, and when the table is still full the oldest
/// tenth.
fn evict_oldest<V>(
    table: &mut std::collections::HashMap<u64, V>,
    max_entries: usize,
    ttl: std::time::Duration,
    now: std::time::Instant,
    seen: impl Fn(&V) -> std::time::Instant,
) {
    table.retain(|_, value| now.saturating_duration_since(seen(value)) < ttl);
    if table.len() >= max_entries {
        let mut by_age: Vec<(u64, std::time::Instant)> = table
            .iter()
            .map(|(key, value)| (*key, seen(value)))
            .collect();
        by_age.sort_by_key(|(_, at)| *at);
        for (key, _) in by_age.iter().take((max_entries / 10).max(1)) {
            table.remove(key);
        }
    }
}

/// How far a record's kernel time may follow the time an event was handled
/// and still be read as the operation behind it. The notification follows
/// the operation, so the event's own record is always earlier; the slack
/// absorbs the difference between the kernel's clock conversion and the
/// file monitor's.
pub const EVENT_TIME_SLACK_MS: u64 = 50;

/// How many operations an attribution table keeps for one path.
pub const ACTOR_RECORDS_PER_PATH: usize = 8;

/// One operation an attribution table keeps: when the kernel saw it (Unix
/// milliseconds) and who did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorRecord<V> {
    pub at_ms: u64,
    pub actor: V,
}

/// The operations an attribution table keeps for one path, oldest first.
///
/// A lookup for a file event takes the operation nearest before the event,
/// never one the kernel saw after it ([`Self::explaining`]). Until 2.3.4 a
/// table kept the latest operation of a path and a lookup took it whatever
/// its time: a notification handled before its own operation's record was
/// delivered took the previous actor of the path, and a lookup repeated
/// seconds later took the next one.
#[derive(Debug, Clone)]
pub struct PathActorRecords<V> {
    records: Vec<ActorRecord<V>>,
}

impl<V> Default for PathActorRecords<V> {
    fn default() -> Self {
        Self {
            records: Vec::new(),
        }
    }
}

impl<V: Clone> PathActorRecords<V> {
    /// Keep the operation seen at `at_ms`. Events reach the consumer out of
    /// order across processors, so the records are kept sorted by time; the
    /// oldest goes beyond [`ACTOR_RECORDS_PER_PATH`].
    pub fn push(&mut self, at_ms: u64, actor: V) {
        let index = self.records.partition_point(|record| record.at_ms <= at_ms);
        // Most paths keep one record: a vector's first growth would allocate
        // four (a third of a kilobyte per path of a temp churn).
        if self.records.len() == self.records.capacity() {
            self.records.reserve_exact(1);
        }
        self.records.insert(index, ActorRecord { at_ms, actor });
        if self.records.len() > ACTOR_RECORDS_PER_PATH {
            self.records.remove(0);
        }
    }

    /// The operation nearest before an event handled at `event_ms` among the
    /// records `keep` accepts (the table's TTL), or `None` when every kept
    /// operation followed the event.
    pub fn explaining(&self, event_ms: u64, keep: impl Fn(&V) -> bool) -> Option<&ActorRecord<V>> {
        self.records
            .iter()
            .rev()
            .find(|record| record_explains_event(record.at_ms, event_ms) && keep(&record.actor))
    }

    /// The newest operation seen by `at_ms` that `keep` accepts.
    fn newest_by(&self, at_ms: u64, keep: impl Fn(&V) -> bool) -> Option<&ActorRecord<V>> {
        self.records
            .iter()
            .rev()
            .find(|record| record.at_ms <= at_ms && keep(&record.actor))
    }

    /// The newest operation `keep` accepts.
    pub fn latest(&self, keep: impl Fn(&V) -> bool) -> Option<&ActorRecord<V>> {
        self.records.iter().rev().find(|record| keep(&record.actor))
    }

    /// Whether `pid` (read by `pid_of`) is the actor of an operation `keep`
    /// accepts.
    pub fn has_actor(
        &self,
        pid: u32,
        pid_of: impl Fn(&V) -> u32,
        keep: impl Fn(&V) -> bool,
    ) -> bool {
        self.records
            .iter()
            .any(|record| pid_of(&record.actor) == pid && keep(&record.actor))
    }

    /// Drop the records `keep` refuses; `true` when none is left.
    pub fn retain(&mut self, keep: impl Fn(&V) -> bool) -> bool {
        self.records.retain(|record| keep(&record.actor));
        self.records.is_empty()
    }

    /// Drop one record of `at_ms` whose actor `is_it` accepts; `true` when
    /// one was there.
    pub fn withdraw(&mut self, at_ms: u64, is_it: impl Fn(&V) -> bool) -> bool {
        match self
            .records
            .iter()
            .position(|record| record.at_ms == at_ms && is_it(&record.actor))
        {
            Some(index) => {
                self.records.remove(index);
                true
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// What an operation does to the file object it goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectUse {
    /// FileIo/Create: the object is its opener's.
    Open,
    /// Any other operation through the object.
    Use,
    /// FileIo/Cleanup: the last handle to the object was closed, by the
    /// process the event names. From here on nothing holds a handle to it.
    Cleanup,
    /// FileIo/Close: the object is gone, and its address can be reused.
    Close,
}

/// How the session's tables read one decoded FileIo event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIoReading {
    /// The file object the operation went through and what it did to it,
    /// for the access record. `None` when the event names no object.
    pub object: Option<(u64, ObjectUse)>,
    /// Recorded as a write of the object's path in the write table: an open
    /// that creates or truncates the file, and every FileIo/Write through an
    /// object whose path is known, except the System process's paging
    /// writes ([`read_operation`]).
    pub table_write: bool,
}

/// Which operations write, and which use a file object (the session
/// handler's rules, kept here so they are tested on every host).
///
/// A paging write is the cache or the memory manager writing out pages a
/// process dirtied through the cache or a mapped view:
///
/// - in the context of the process that asked for the flush, it is that
///   process's write, as any other;
/// - in the System process ([`SYSTEM_PID`]: the lazy writer, the mapped page
///   writer), it says nothing of who wrote: the pages are another process's,
///   whose own write came before. It goes to no write table. It can go
///   through the application's own file object, which an open names: until
///   2.4.0 System was then the writer nearest before the event, and hid the
///   application that had written the file a second before (a browser's
///   store on a Windows 10 host: six files the browser created, "modified by
///   System" 0.7 to 2.5 s later). A write System makes itself (a kernel
///   component, the SMB server for a remote client) is not a paging write
///   and is recorded.
///
/// The access record does not ask who wrote: it asks through whose object a
/// process operated ([`HolderStanding`]), and there a paging write is an
/// operation of its issuer through the object like any other, which makes
/// the issuer the first user of a stream object nobody opened. System's own
/// operations through an object another process owns are never read as a
/// handle of its own ([`PathAccesses::standing`]).
pub fn read_operation(opcode: u8, action: &FileIoAction, pid: u32) -> FileIoReading {
    let used = |file_object: u64| Some((file_object, ObjectUse::Use));
    match action {
        FileIoAction::Open {
            file_object,
            writes,
            ..
        } => FileIoReading {
            object: file_object.map(|file_object| (file_object, ObjectUse::Open)),
            table_write: *writes,
        },
        FileIoAction::Write {
            file_object,
            paging,
        } => FileIoReading {
            object: used(*file_object),
            table_write: !(*paging && pid == SYSTEM_PID),
        },
        FileIoAction::Release { file_object } => FileIoReading {
            object: Some((
                *file_object,
                if opcode == FILEIO_CLOSE {
                    ObjectUse::Close
                } else {
                    ObjectUse::Cleanup
                },
            )),
            table_write: false,
        },
        FileIoAction::Delete { file_object }
        | FileIoAction::Rename { file_object }
        | FileIoAction::SetInfo { file_object, .. }
        | FileIoAction::Access { file_object } => FileIoReading {
            object: used(*file_object),
            table_write: false,
        },
        FileIoAction::DeletePath { file_object, .. }
        | FileIoAction::RenamePath { file_object, .. } => FileIoReading {
            object: file_object.and_then(used),
            table_write: false,
        },
    }
}

/// One operation the session saw a process make through a file object:
/// `at_us` is its kernel time (Unix microseconds), `recorded_at` when it was
/// read (the record's TTL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOperation {
    pub pid: u32,
    pub object: u64,
    pub kind: ObjectUse,
    pub at_us: u64,
    pub recorded_at: std::time::Instant,
}

/// How many processes the access record keeps for one file object.
pub const OBJECT_USERS_MAX: usize = 8;

/// How many file objects the access record keeps for one file.
pub const OBJECTS_PER_PATH: usize = 32;

/// A process seen operating through a file object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectUser {
    pub pid: u32,
    /// The kernel time of its first operation through the object.
    pub first_at_us: u64,
    /// The kernel time of its last operation through the object other than
    /// the object's close (`FileIo/Close` ends the object whoever drops its
    /// last reference; it is no operation of a handle). `None` when the
    /// close is all the session saw of it.
    pub last_at_us: Option<u64>,
}

/// One file object of a file, as the session saw it used, from its open (or
/// the first operation seen through it) to its close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRecord {
    pub object: u64,
    /// The process whose open of the object the session saw.
    pub opener: Option<u32>,
    /// Each process seen operating through the object.
    pub users: Vec<ObjectUser>,
    /// Who closed the last handle to the object, and when.
    pub cleanup: Option<(u32, u64)>,
    pub closed_at_us: Option<u64>,
    /// The kernel time of the first operation seen through it.
    pub first_at_us: u64,
    pub recorded_at: std::time::Instant,
    /// The file key its operations carried: the file it is an object of
    /// (an open carries none).
    pub key: Option<u64>,
    /// The record may lack operations through the object from this kernel
    /// time on: one was made while its file could not be told (a rename of
    /// it undecided or given up: [`PathAccesses::lose`]), or the object was
    /// first seen on a file the record was then unsure about. Never read as
    /// the object a holder held the file through on its own.
    pub unsure_since: Option<u64>,
}

impl ObjectRecord {
    fn started(op: &FileOperation) -> Self {
        Self {
            object: op.object,
            opener: (op.kind == ObjectUse::Open).then_some(op.pid),
            users: vec![ObjectUser {
                pid: op.pid,
                first_at_us: op.at_us,
                last_at_us: (op.kind != ObjectUse::Close).then_some(op.at_us),
            }],
            cleanup: (op.kind == ObjectUse::Cleanup).then_some((op.pid, op.at_us)),
            closed_at_us: (op.kind == ObjectUse::Close).then_some(op.at_us),
            first_at_us: op.at_us,
            recorded_at: op.recorded_at,
            key: None,
            unsure_since: None,
        }
    }

    /// The process the object belongs to: its opener, or the first process
    /// seen operating through it when it was opened before the session.
    pub fn owner(&self) -> Option<u32> {
        self.opener.or_else(|| {
            self.users
                .iter()
                .min_by_key(|user| user.first_at_us)
                .map(|user| user.pid)
        })
    }

    fn used(&mut self, op: &FileOperation) {
        self.first_at_us = self.first_at_us.min(op.at_us);
        self.recorded_at = self.recorded_at.max(op.recorded_at);
        let last_at_us = (op.kind != ObjectUse::Close).then_some(op.at_us);
        if let Some(user) = self.users.iter_mut().find(|user| user.pid == op.pid) {
            user.first_at_us = user.first_at_us.min(op.at_us);
            user.last_at_us = user.last_at_us.max(last_at_us);
        } else if self.users.len() < OBJECT_USERS_MAX {
            self.users.reserve_exact(1);
            self.users.push(ObjectUser {
                pid: op.pid,
                first_at_us: op.at_us,
                last_at_us,
            });
        }
        match op.kind {
            ObjectUse::Cleanup => {
                if self.cleanup.is_none_or(|(_, at_us)| op.at_us < at_us) {
                    self.cleanup = Some((op.pid, op.at_us));
                }
            }
            ObjectUse::Close => {
                self.closed_at_us = Some(self.closed_at_us.map_or(op.at_us, |c| c.max(op.at_us)));
            }
            ObjectUse::Open | ObjectUse::Use => {}
        }
    }

    /// Whether a process other than `pid` may have operated through the
    /// object while a handle to it was open, after `after_us` and up to
    /// `until_us`. Operations after the object's last handle closed come
    /// from a kernel reference (an antivirus filter, the cache), not from a
    /// handle, and do not count. Only each user's first and last operation
    /// are kept, so a user whose operations span the interval counts.
    fn used_by_another_between(&self, pid: u32, after_us: u64, until_us: u64) -> bool {
        let handles_until_us = self.cleanup.map_or(u64::MAX, |(_, at_us)| at_us);
        self.users.iter().any(|user| {
            let Some(last_at_us) = user.last_at_us else {
                return false;
            };
            user.pid != pid
                && user.first_at_us <= handles_until_us
                && user.first_at_us <= until_us
                && last_at_us.min(handles_until_us) > after_us
        })
    }
}

/// The process that closed its last handle to a file nearest before a
/// notification, and whether the session vouches for it as the process
/// whose close raised it ([`PathAccesses::closer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closer {
    pub pid: u32,
    /// The kernel time of its close.
    pub at_us: u64,
    pub measured: bool,
}

/// How a process stands to a file at a given moment, by the file objects of
/// the file that existed then and the operations the session saw through
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderStanding {
    /// The session saw no operation of the process through any of them: a
    /// handle older than the session, never used since.
    Unseen,
    /// The process opened one of them, was the first seen using one, or
    /// operated through one while a handle to it was still open (a handle of
    /// its own to another process's object: duplicated or inherited).
    OwnObject,
    /// Every operation of the process went through an object another
    /// process used first, after that object's last handle was closed. No
    /// handle reaches an object then: only a kernel reference does, as an
    /// antivirus engine's file system filter holds on the object of a file
    /// just written while it scans it. Such a process holds the file without
    /// having opened or written it. For the System process, any operation
    /// through an object another process owns: the cache writes a file out
    /// through its opener's object, whether or not a handle is still open.
    AnothersObject,
    /// The record dropped what it saw of the file around that moment (its
    /// bound, [`FILE_ACCESS_MAX_PATHS`]), or may lack operations on the file
    /// then (a rename of it, or onto its name, undecided or given up;
    /// operations whose file could not be told; operations its queue
    /// dropped before the file was named), and the process held no object of
    /// its own that the record holds whole: whatever the process did then is
    /// unknown. Never read as a measured writer.
    Forgotten,
    /// Asked about an event ([`PathAccesses::standing_for_event`]): the
    /// process holds the file through objects it opened after the event's
    /// notification had arrived, and the session saw no operation of it on
    /// the file within the delivery window before. What it did through them
    /// cannot have raised that notification: a security product that scans
    /// a file its writer has just closed opens it itself.
    OpenedAfter,
}

/// The file objects of one file, and who the session saw use each.
#[derive(Debug, Clone, Default)]
pub struct PathAccesses {
    objects: Vec<ObjectRecord>,
    /// A sensitive file: its record goes last when the record is full.
    sensitive: bool,
    /// When an operation was last noted.
    noted_at: Option<std::time::Instant>,
    /// The record dropped the file's objects, which held operations up to
    /// this kernel time (Unix microseconds), at this moment.
    forgotten: Option<(u64, std::time::Instant)>,
    /// The spans of kernel time over which the record may lack operations
    /// on the file ([`UnsureSpan`]).
    unsure: Vec<UnsureSpan>,
    /// Up to when the objects the bound on a file's objects dropped
    /// ([`OBJECTS_PER_PATH`]) existed: the latest close of one (Unix
    /// microseconds), `u64::MAX` for one not seen closed.
    dropped_through_us: Option<u64>,
}

/// A span of kernel time over which the access record may lack operations
/// on a file: a rename of the file, or onto its name, was asked and not yet
/// shown done or refused (open until it is, or until it is given up), or
/// operations that may have been the file's were dropped because their file
/// could not be told, or the record's queue dropped operations of the file
/// before it was named (from the start of the session).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnsureSpan {
    from_us: u64,
    /// `None` while the rename that opened it is undecided.
    through_us: Option<u64>,
    /// That rename's key, while it is undecided.
    key: Option<u64>,
    /// When it was last changed (its age for the prune).
    at: std::time::Instant,
}

/// How many closed [`UnsureSpan`]s a file keeps: past it, the two nearest
/// merge into one that covers both.
const UNSURE_SPANS_MAX: usize = 4;

/// How far past the last operation a dropped record held an event is still
/// read as forgotten: the event's own operations may have been read before
/// the drop (the session's delivery slack).
const FORGOTTEN_REACH_US: u64 = SESSION_DELIVERY_SLACK_MS * 1_000;

impl PathAccesses {
    /// The record of a file the caller classed as sensitive or not.
    pub fn for_file(sensitive: bool) -> Self {
        Self {
            sensitive,
            ..Self::default()
        }
    }

    pub fn is_sensitive(&self) -> bool {
        self.sensitive
    }

    /// Whether the bound keeps the file whole at `now`: a sensitive file
    /// whose last operation was noted less than [`SENSITIVE_FILE_PIN`] ago.
    fn pinned(&self, now: std::time::Instant) -> bool {
        self.sensitive
            && self
                .noted_at
                .is_some_and(|at| now.saturating_duration_since(at) < SENSITIVE_FILE_PIN)
    }

    /// Drop the file's objects, which held operations up to `through_us`
    /// (kernel time): what the session saw of the file up to then is no
    /// longer known, and [`Self::standing`] says so for the moments it
    /// covered.
    pub fn forget(&mut self, through_us: u64, now: std::time::Instant) {
        self.objects = Vec::new();
        let through_us = self
            .forgotten
            .map_or(through_us, |(before, _)| before.max(through_us));
        self.forgotten = Some((through_us, now));
    }

    /// Whether the record dropped what it held about `at_us`.
    fn forgot(&self, at_us: u64) -> bool {
        self.forgotten
            .is_some_and(|(through_us, _)| at_us <= through_us.saturating_add(FORGOTTEN_REACH_US))
    }

    /// A rename of the file, or onto its name, whose key is `key`, was asked
    /// at `from_us` and is undecided: from then on the record may lack the
    /// operations of the renamed file's objects, which name no file until
    /// it is decided.
    pub fn open_unsure(&mut self, key: u64, from_us: u64, now: std::time::Instant) {
        self.unsure.push(UnsureSpan {
            from_us,
            through_us: None,
            key: Some(key),
            at: now,
        });
    }

    /// That rename was decided, or given up, at `through_us`.
    pub fn close_unsure(
        &mut self,
        key: u64,
        from_us: u64,
        through_us: u64,
        now: std::time::Instant,
    ) {
        if let Some(span) = self.unsure.iter_mut().find(|span| {
            span.key == Some(key) && span.through_us.is_none() && span.from_us == from_us
        }) {
            span.through_us = Some(through_us.max(from_us));
            span.key = None;
            span.at = now;
        }
        self.compact_unsure();
    }

    /// An operation made at `at_us` that may have been this file's was not
    /// taken.
    pub fn mark_unsure(&mut self, at_us: u64, now: std::time::Instant) {
        if self
            .unsure
            .iter()
            .any(|span| span.through_us.is_none() && span.from_us <= at_us)
        {
            return;
        }
        let near = |span: &&mut UnsureSpan| {
            span.through_us.is_some_and(|through_us| {
                span.from_us <= at_us.saturating_add(FORGOTTEN_REACH_US)
                    && at_us <= through_us.saturating_add(FORGOTTEN_REACH_US)
            })
        };
        if let Some(span) = self.unsure.iter_mut().find(near) {
            span.from_us = span.from_us.min(at_us);
            span.through_us = span.through_us.map(|through_us| through_us.max(at_us));
            span.at = now;
            return;
        }
        self.unsure.push(UnsureSpan {
            from_us: at_us,
            through_us: Some(at_us),
            key: None,
            at: now,
        });
        self.compact_unsure();
    }

    /// The record's queue dropped operations of the file, the latest made
    /// at `through_us`, before the file was named: it may lack any of them.
    pub fn mark_lost(&mut self, through_us: u64, now: std::time::Instant) {
        self.unsure.push(UnsureSpan {
            from_us: 0,
            through_us: Some(through_us),
            key: None,
            at: now,
        });
        self.compact_unsure();
    }

    /// At most [`UNSURE_SPANS_MAX`] closed spans: the two nearest merge.
    fn compact_unsure(&mut self) {
        loop {
            let mut closed: Vec<(u64, u64, usize)> = self
                .unsure
                .iter()
                .enumerate()
                .filter_map(|(i, span)| span.through_us.map(|t| (span.from_us, t, i)))
                .collect();
            if closed.len() <= UNSURE_SPANS_MAX {
                return;
            }
            closed.sort_unstable();
            let Some((_, keep, gone)) = closed
                .windows(2)
                .map(|pair| (pair[1].0.saturating_sub(pair[0].1), pair[0].2, pair[1].2))
                .min()
            else {
                return;
            };
            let other = self.unsure[gone];
            let span = &mut self.unsure[keep];
            span.from_us = span.from_us.min(other.from_us);
            span.through_us = span.through_us.max(other.through_us);
            span.at = span.at.max(other.at);
            self.unsure.remove(gone);
        }
    }

    /// Whether the record may lack operations on the file made between
    /// `from_us` and `until_us`.
    fn unsure_between(&self, from_us: u64, until_us: u64) -> bool {
        self.unsure.iter().any(|span| {
            span.from_us <= until_us
                && span.through_us.is_none_or(|through_us| {
                    through_us.saturating_add(FORGOTTEN_REACH_US) >= from_us
                })
        })
    }

    /// `op`, an operation through one of the file's objects, was not taken:
    /// its file could not be told. The object's record says it may lack
    /// operations from then on, and a close (FileIo/Close) still ends it:
    /// the object is gone whatever its name. `false` when the record holds
    /// no such object.
    pub fn lose(&mut self, op: &FileOperation) -> bool {
        let Some(record) = self
            .objects
            .iter_mut()
            .filter(|o| {
                o.object == op.object && o.closed_at_us.is_none_or(|closed| op.at_us <= closed)
            })
            .min_by_key(|o| o.first_at_us)
        else {
            return false;
        };
        record.unsure_since = Some(record.unsure_since.map_or(op.at_us, |u| u.min(op.at_us)));
        if op.kind == ObjectUse::Close {
            record.closed_at_us = Some(record.closed_at_us.map_or(op.at_us, |c| c.max(op.at_us)));
        }
        true
    }

    /// The file of the objects whose operations carried `key` cannot be told
    /// from `since_us` (a rename of it given up): the records of those seen
    /// before then and not closed by then may lack operations from then on,
    /// as for an operation [`Self::lose`] did not take.
    pub fn lose_file(&mut self, key: u64, since_us: u64) {
        for record in self.objects.iter_mut().filter(|o| {
            o.key == Some(key)
                && o.first_at_us <= since_us
                && o.closed_at_us.is_none_or(|closed| since_us <= closed)
        }) {
            record.unsure_since = Some(record.unsure_since.map_or(since_us, |u| u.min(since_us)));
        }
    }

    /// Drop the objects last used more than `ttl` before `now`, and the
    /// marks of a drop or of a span closed longer ago than that (a span still
    /// open stays); `true` when nothing is left.
    pub fn prune(&mut self, now: std::time::Instant, ttl: std::time::Duration) -> bool {
        self.objects
            .retain(|object| now.saturating_duration_since(object.recorded_at) < ttl);
        if self
            .forgotten
            .is_some_and(|(_, at)| now.saturating_duration_since(at) >= ttl)
        {
            self.forgotten = None;
        }
        self.unsure.retain(|span| {
            span.through_us.is_none() || now.saturating_duration_since(span.at) < ttl
        });
        self.is_spent()
    }

    /// Note one operation. Operations are read close to, but not strictly
    /// in, kernel order (each processor has its buffer), so an object's
    /// facts are kept with their kernel times and decided when asked.
    pub fn note(&mut self, op: &FileOperation) {
        self.noted_at = Some(
            self.noted_at
                .map_or(op.recorded_at, |at| at.max(op.recorded_at)),
        );
        if op.kind == ObjectUse::Open {
            // An open is the truth about its address: what the address named
            // before is gone, whether or not its close was seen.
            if let Some(live) = self
                .objects
                .iter_mut()
                .rev()
                .find(|o| o.object == op.object && o.closed_at_us.is_none())
            {
                if live.opener.is_none() && live.first_at_us >= op.at_us {
                    // Its operations were read before its open.
                    live.opener = Some(op.pid);
                    live.used(op);
                    return;
                }
                live.closed_at_us = Some(op.at_us);
            }
            self.push(ObjectRecord::started(op));
            return;
        }
        // The object at this address that had not been closed by then: the
        // earliest one, since an address is reused only after a close.
        match self
            .objects
            .iter_mut()
            .filter(|o| {
                o.object == op.object && o.closed_at_us.is_none_or(|closed| op.at_us <= closed)
            })
            .min_by_key(|o| o.first_at_us)
        {
            Some(record) => record.used(op),
            None => {
                let mut record = ObjectRecord::started(op);
                // First seen through a later operation on a file the record
                // was unsure about: what came before may be missing.
                if self.unsure.iter().any(|span| span.from_us <= op.at_us) {
                    record.unsure_since = Some(op.at_us);
                }
                self.push(record);
            }
        }
    }

    /// Note one operation that carried the file key `key`: the object it
    /// went through is an object of that file.
    pub fn note_keyed(&mut self, op: &FileOperation, key: u64) {
        self.note(op);
        if let Some(record) = self
            .objects
            .iter_mut()
            .filter(|o| {
                o.object == op.object && o.closed_at_us.is_none_or(|closed| op.at_us <= closed)
            })
            .min_by_key(|o| o.first_at_us)
        {
            record.key.get_or_insert(key);
        }
    }

    /// Whether the file whose key is `key` is shown to exist at `at_us`: an
    /// object of it, as its operations carried the key, was open then (seen
    /// first at or before that moment, freed after it). A key names one file
    /// while any object of the file exists; the kernel reuses it only once
    /// every object is freed.
    pub fn key_alive_at(&self, key: u64, at_us: u64) -> bool {
        self.objects.iter().any(|o| {
            o.key == Some(key)
                && o.first_at_us <= at_us
                && o.closed_at_us.is_none_or(|closed| closed >= at_us)
        })
    }

    /// Whether an object of the file whose key is `key` was first seen at
    /// or before `before_us` and was still open at `at_us`: not closed
    /// before it. A close of the last such object not yet delivered when
    /// this is read leaves it open.
    pub fn holds_key_from_before(&self, key: u64, before_us: u64, at_us: u64) -> bool {
        self.objects.iter().any(|o| {
            o.key == Some(key)
                && o.first_at_us <= before_us
                && o.closed_at_us.is_none_or(|closed| closed >= at_us)
        })
    }

    fn push(&mut self, record: ObjectRecord) {
        if self.objects.len() >= OBJECTS_PER_PATH {
            // The object closed longest ago goes first, else the one used
            // least recently.
            let drop = self
                .objects
                .iter()
                .enumerate()
                .filter_map(|(i, o)| o.closed_at_us.map(|closed| (i, closed)))
                .min_by_key(|(_, closed)| *closed)
                .map(|(i, _)| i)
                .or_else(|| {
                    self.objects
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, o)| o.recorded_at)
                        .map(|(i, _)| i)
                });
            if let Some(index) = drop {
                let gone = self.objects.remove(index);
                self.dropped_through_us = self
                    .dropped_through_us
                    .max(Some(gone.closed_at_us.unwrap_or(u64::MAX)));
            }
        }
        if self.objects.len() == self.objects.capacity() {
            self.objects.reserve_exact(1);
        }
        self.objects.push(record);
    }

    /// The objects of the file whose key is `key`, as it was when a rename
    /// of it asked at kernel time `at_us` was shown done, taken out of the
    /// record to go with the file to its new name. The file is the one whose
    /// objects (those that carried the key) were open at the rename: they
    /// and the objects of the key closed since the earliest of them was
    /// first seen. An object of the key closed before that belongs to an
    /// earlier file that had the key at this path (the kernel reuses a
    /// deleted file's key). An object seen only opened, which carried no key
    /// yet, goes with the file only when it was first seen before the rename
    /// and the record holds no other file's object: an open after it is of
    /// the file created at the old name since. `None`, and nothing taken,
    /// when no such object is in the record.
    pub fn take_file(&mut self, key: u64, at_us: u64) -> Option<PathAccesses> {
        let of_key = |o: &ObjectRecord| o.key == Some(key);
        let start = self
            .objects
            .iter()
            .filter(|o| {
                of_key(o) && o.first_at_us <= at_us && o.closed_at_us.is_none_or(|c| c >= at_us)
            })
            .map(|o| o.first_at_us)
            .min()
            .unwrap_or(at_us);
        let only_this_file = self.objects.iter().all(|o| o.key.is_none_or(|k| k == key));
        let goes = |o: &ObjectRecord| {
            if of_key(o) {
                o.closed_at_us.is_none_or(|c| c >= start)
            } else {
                o.key.is_none() && only_this_file && o.first_at_us <= at_us
            }
        };
        if !self.objects.iter().any(|o| goes(o)) {
            return None;
        }
        let (taken, kept): (Vec<ObjectRecord>, Vec<ObjectRecord>) =
            std::mem::take(&mut self.objects)
                .into_iter()
                .partition(|o| goes(o));
        self.objects = kept;
        Some(self.split_off(taken))
    }

    fn split_off(&self, objects: Vec<ObjectRecord>) -> PathAccesses {
        PathAccesses {
            objects,
            sensitive: self.sensitive,
            noted_at: self.noted_at,
            // What the record forgot about the path, it forgot about both
            // files. Its spans stay with the path: the new name has its own.
            forgotten: self.forgotten,
            unsure: Vec::new(),
            dropped_through_us: self.dropped_through_us,
        }
    }

    /// Whether the record holds nothing: no object, no mark of a drop, no
    /// span.
    fn is_spent(&self) -> bool {
        self.objects.is_empty() && self.forgotten.is_none() && self.unsure.is_empty()
    }

    /// Whether the record has a span over which it may lack operations
    /// ([`UnsureSpan`]).
    fn has_unsure(&self) -> bool {
        !self.unsure.is_empty()
    }

    /// Take what `other` saw (the same file under its old name).
    pub fn merge(&mut self, other: PathAccesses) {
        self.noted_at = self.noted_at.max(other.noted_at);
        if let Some((through_us, at)) = other.forgotten {
            self.forget_merge(through_us, at);
        }
        self.unsure.extend(other.unsure);
        self.compact_unsure();
        self.dropped_through_us = self.dropped_through_us.max(other.dropped_through_us);
        for record in other.objects {
            self.push(record);
        }
    }

    fn forget_merge(&mut self, through_us: u64, at: std::time::Instant) {
        self.forgotten = Some(match self.forgotten {
            Some((before, before_at)) => (before.max(through_us), before_at.max(at)),
            None => (through_us, at),
        });
    }

    /// How `pid` stands to the file at `at_us` (kernel time, give or take
    /// `slack_us` for the asker's clock), among the objects `fresh` keeps
    /// (the record's TTL).
    pub fn standing(
        &self,
        pid: u32,
        at_us: u64,
        slack_us: u64,
        fresh: impl Fn(std::time::Instant) -> bool,
    ) -> HolderStanding {
        if self.forgot(at_us) {
            return HolderStanding::Forgotten;
        }
        let mut through_anothers = false;
        // What the record may lack around that moment, or about an object
        // that existed then, leaves any other answer unknown.
        let mut unsure = self.unsure_between(
            at_us.saturating_sub(slack_us),
            at_us.saturating_add(slack_us),
        );
        for object in &self.objects {
            // Only an object that existed at that moment can be what the
            // process held the file through.
            if !fresh(object.recorded_at)
                || object.first_at_us > at_us.saturating_add(slack_us)
                || object
                    .closed_at_us
                    .is_some_and(|closed| closed.saturating_add(slack_us) < at_us)
            {
                continue;
            }
            let object_unsure = object
                .unsure_since
                .is_some_and(|since_us| since_us <= at_us.saturating_add(slack_us));
            unsure |= object_unsure;
            let Some(first_use_us) = object
                .users
                .iter()
                .find(|user| user.pid == pid)
                .map(|user| user.first_at_us)
            else {
                continue;
            };
            match object.cleanup {
                // Its first operation came after the object's last handle
                // closed: it had no handle to it, and the object was
                // another process's (the opener's and the closer's
                // operations precede the close).
                Some((_, cleaned_at_us)) if first_use_us > cleaned_at_us => {
                    through_anothers = true;
                }
                // An object whose operations the record may lack: its close
                // may be among them.
                _ if object_unsure => {}
                // The cache writes a file out in the System process, through
                // the object of the process that opened it, while that
                // process still has it open: no handle of System's.
                _ if pid == SYSTEM_PID && object.owner() != Some(SYSTEM_PID) => {
                    through_anothers = true;
                }
                // While a handle was open, or no close of the last handle
                // was seen: through a handle, the object's own (its opener,
                // its first user) or one duplicated or inherited.
                _ => return HolderStanding::OwnObject,
            }
        }
        if unsure {
            HolderStanding::Forgotten
        } else if through_anothers {
            HolderStanding::AnothersObject
        } else {
            HolderStanding::Unseen
        }
    }

    /// How `pid`, listed among the file's holders at `held_us`, stands to an
    /// event of the file whose notification arrived at `event_us`: its
    /// standing at the listing, and [`HolderStanding::OpenedAfter`] when all
    /// it holds the file through then was opened, by itself, more than
    /// `slack_us` after the arrival, and it made no operation on the file
    /// from `window_us` before the arrival on, but through those objects. A
    /// process that used the file in that window may have raised the
    /// notification, and keeps its standing; so does one whose object the
    /// session did not see it open, and every one while the bound on the
    /// file's objects dropped one that existed in that window.
    pub fn standing_for_event(
        &self,
        pid: u32,
        event_us: u64,
        held_us: u64,
        slack_us: u64,
        window_us: u64,
        fresh: impl Fn(std::time::Instant) -> bool,
    ) -> HolderStanding {
        let standing = self.standing(pid, held_us, slack_us, &fresh);
        if standing != HolderStanding::OwnObject
            || self.forgot(event_us)
            || self.unsure_between(event_us.saturating_sub(window_us), held_us)
        {
            return standing;
        }
        let arrived_us = event_us.saturating_add(slack_us);
        let from_us = event_us.saturating_sub(window_us);
        if self.dropped_through_us.is_some_and(|us| us >= from_us) {
            return standing;
        }
        let opened_after = self
            .objects
            .iter()
            .filter(|object| {
                fresh(object.recorded_at) && object.users.iter().any(|user| user.pid == pid)
            })
            .all(|object| {
                (object.opener == Some(pid) && object.first_at_us > arrived_us)
                    || object.closed_at_us.is_some_and(|closed| closed < from_us)
            });
        if opened_after {
            HolderStanding::OpenedAfter
        } else {
            standing
        }
    }

    /// The process that closed the last handle to an object of the file
    /// nearest before `at_us`, no more than `window_us` before it, with the
    /// kernel time of that close, and whether the session vouches for it as
    /// the process whose close raised a modify notification handled at
    /// `at_us`.
    ///
    /// An in-place write is notified when the handle that made it is closed
    /// (`FileIo/Cleanup`); a close of a handle that only read raises no
    /// modify notification. The closer is measured when:
    /// - its close came after `after_us`, the operation recorded as the
    ///   event's write (a record older than the delivery window is often the
    ///   previous write of the path, the event's own having left none);
    /// - it is the only process that closed the file since then, within the
    ///   window: with two, the session cannot tell whose close raised it;
    /// - nobody else operated on the file through a handle between its close
    ///   and the notification: its close is the last operation the session
    ///   saw on the file.
    ///
    /// Never while the record may lack operations on the file within that
    /// window ([`UnsureSpan`]): a rename of it, or onto its name, undecided
    /// or given up then, or operations dropped because their file could not
    /// be told.
    ///
    /// Otherwise it is the likeliest modifier, a guess. What is left: a
    /// reader whose close is the last is named measured only when the
    /// writer's own close is not in the record within the window (the
    /// notification handled more than a second after it, or its
    /// `FileIo/Cleanup` lost); with both closes there, the reader is a
    /// guess.
    pub fn closer(
        &self,
        at_us: u64,
        slack_us: u64,
        window_us: u64,
        after_us: Option<u64>,
        fresh: impl Fn(std::time::Instant) -> bool,
    ) -> Option<Closer> {
        if self.forgot(at_us) {
            return None;
        }
        let until_us = at_us.saturating_add(slack_us);
        let from_us = at_us.saturating_sub(window_us);
        let objects: Vec<&ObjectRecord> = self
            .objects
            .iter()
            .filter(|object| fresh(object.recorded_at))
            .collect();
        let closes = || {
            objects
                .iter()
                .filter_map(|object| object.cleanup)
                .filter(|(_, cleaned_at_us)| {
                    *cleaned_at_us <= until_us && *cleaned_at_us >= from_us
                })
        };
        let (pid, cleaned_at_us) = closes().max_by_key(|(_, cleaned_at_us)| *cleaned_at_us)?;
        let after_record = after_us.is_none_or(|record_us| cleaned_at_us > record_us);
        let since_us = after_us.map_or(from_us, |record_us| record_us.max(from_us));
        let only_closer = closes().all(|(closer, at)| closer == pid || at <= since_us);
        let last = !objects
            .iter()
            .any(|object| object.used_by_another_between(pid, cleaned_at_us, until_us));
        let whole = !self.unsure_between(from_us, until_us);
        Some(Closer {
            pid,
            at_us: cleaned_at_us,
            measured: after_record && only_closer && last && whole,
        })
    }

    /// The record of the object at `object` that covers `at_us`, if any.
    pub fn object(&self, object: u64, at_us: u64) -> Option<&ObjectRecord> {
        self.objects
            .iter()
            .filter(|o| o.object == object && o.closed_at_us.is_none_or(|closed| at_us <= closed))
            .min_by_key(|o| o.first_at_us)
    }

    /// Keep the objects `keep` accepts; `true` when none is left.
    pub fn retain(&mut self, keep: impl Fn(&ObjectRecord) -> bool) -> bool {
        self.objects.retain(|o| keep(o));
        self.objects.is_empty()
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
}

/// Per canonical path, the file objects of the file and their users, shared
/// with the readers ([`holder_standing`], [`closer_at`]), and what the
/// record's bound dropped.
pub struct FileAccessTable {
    paths: undeadlock::CustomDashMap<String, PathAccesses>,
    evicted_sensitive: std::sync::atomic::AtomicU64,
    evicted_other: std::sync::atomic::AtomicU64,
    unsure_drops: std::sync::atomic::AtomicU64,
}

impl FileAccessTable {
    pub fn new(name: &str) -> Self {
        Self {
            paths: undeadlock::CustomDashMap::new(name),
            evicted_sensitive: std::sync::atomic::AtomicU64::new(0),
            evicted_other: std::sync::atomic::AtomicU64::new(0),
            unsure_drops: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The operations the record did not take since it was made because
    /// their file could not be told ([`FileAccesses::uncertain`]), each
    /// leaving the files it could have been unsure around it.
    pub fn unsure_drops(&self) -> u64 {
        self.unsure_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The files whose objects the bound dropped since the record was made:
    /// (sensitive, the others). Cheap: no walk of the record.
    pub fn evictions(&self) -> (u64, u64) {
        (
            self.evicted_sensitive
                .load(std::sync::atomic::Ordering::Relaxed),
            self.evicted_other
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// What the record holds and what its bound dropped since it was made
    /// (a walk of the record).
    pub fn stats(&self) -> FileAccessStats {
        let (paths, objects) = self
            .paths
            .iter()
            .fold((0u64, 0u64), |(paths, objects), entry| {
                (paths + 1, objects + entry.value().len() as u64)
            });
        FileAccessStats {
            paths,
            objects,
            evicted_sensitive: self
                .evicted_sensitive
                .load(std::sync::atomic::Ordering::Relaxed),
            evicted_other: self
                .evicted_other
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }
}

impl std::ops::Deref for FileAccessTable {
    type Target = undeadlock::CustomDashMap<String, PathAccesses>;

    fn deref(&self) -> &Self::Target {
        &self.paths
    }
}

/// The access record's size and what its bound dropped
/// ([`FileAccessTable::stats`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileAccessStats {
    /// Files and file objects held now.
    pub paths: u64,
    pub objects: u64,
    /// Files whose objects the bound dropped: sensitive ones (kept as a
    /// mark that reads as forgotten) and the others (removed).
    pub evicted_sensitive: u64,
    pub evicted_other: u64,
}

/// How many files the access record keeps. Past it, the files used least
/// recently go first, every file that is not sensitive before any sensitive
/// one: the readers only ever ask about sensitive files (the holders and
/// the closer of a sensitive write), and a temp churn under a watch root
/// (`%TEMP%` is one by default on Windows) touches thousands of files a
/// second. A file that is not sensitive matters only until a rename moves
/// its objects to a sensitive name, within milliseconds of its write.
pub const FILE_ACCESS_MAX_PATHS: usize = 4_096;

/// How long after its last operation was read a sensitive file is kept
/// whole by the bound, whatever else the record holds. A sensitive write's
/// writer is settled by the file monitor's deferred lookups, the last one
/// 8 s after its notification was handled (`fim`'s retry schedule, asserted
/// there); the file's operations around the event are read up to the
/// session's delivery slack ([`SESSION_DELIVERY_SLACK_MS`], 2 s) after they
/// happen, and the pin runs from the moment the last one was read. A
/// sensitive file dropped before its settle reads as forgotten: its holders
/// are guesses, which on a browser store raise nothing: before the pin, a
/// burst of files written into a browser's disk cache did it, silently.
/// Under a flood of sensitive files the record holds what the flood touched
/// in the last 10 s, past the bound.
pub const SENSITIVE_FILE_PIN: std::time::Duration = std::time::Duration::from_secs(10);

/// How the access record classes a file (its canonical, lowercased path):
/// the order is the order the bound drops them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessClass {
    /// Under a path the file monitor excludes (browser caches, build
    /// output: `sensitive_paths::is_fim_excluded_path`): no reader ever
    /// asks about it, and it is not recorded. Its key is kept named so its
    /// operations are dropped rather than queued as unresolved.
    Excluded,
    /// Recorded; the first to go when the record is full.
    Other,
    /// Recorded; kept while another file remains, and pinned
    /// ([`SENSITIVE_FILE_PIN`]).
    Sensitive,
}

/// The class of the access record's file at `path_key` (canonical,
/// lowercased): excluded as the file monitor excludes an event's path
/// (`sensitive_paths::is_fim_excluded_path`), else sensitive as it classes
/// one (`open_files::is_sensitive_path_any_case`). A browser profile is
/// sensitive as a whole, its caches excluded. The path is normalized once
/// for both (the session classes every new file and key of a churn); a
/// key the session has lowercased is not lowercased again, and the full
/// lowering of a path that needs it can only make it match more.
pub fn access_class(path_key: &str) -> AccessClass {
    let mut normalized = path_key.replace('\\', "/");
    if !normalized.is_ascii() || normalized.bytes().any(|b| b.is_ascii_uppercase()) {
        normalized = normalized.to_lowercase();
    }
    if crate::sensitive_paths::is_fim_excluded_normalized(&normalized) {
        AccessClass::Excluded
    } else if crate::open_files::is_sensitive_normalized(&normalized) {
        AccessClass::Sensitive
    } else {
        AccessClass::Other
    }
}

/// How many operations on not-yet-identified files the session keeps until
/// their file is named by another event (a few seconds of a busy host).
pub const UNRESOLVED_ACCESSES_MAX: usize = 8_192;

/// Through whose file object each process operated on which file, on the
/// session's thread.
///
/// A process holding a file is not always one that opened it: an antivirus
/// engine scanning a file just written takes the writer's own file object
/// from its file system filter and issues its queries and controls through
/// it, after the writer's last handle closed and before the object is
/// released, with no open of its own (measured on Windows Server 2025, 61
/// engine operations out of 61 in three traces). A process that works
/// through a handle (its own open, or a handle duplicated or inherited from
/// another process) operates while a handle to the object exists. That
/// difference is what [`HolderStanding`] reads.
///
/// An open names its file by path. Every other event carries the file's
/// key, which every object of the file shares and a rename keeps: a key is
/// named by any event on an object whose path is known, and by the
/// monitor's own opens of the files it watches (its holder probe and its
/// content hash), so the file behind a handle older than the session is
/// known as soon as the monitor looks at it. Operations on a key not named
/// yet wait in a bounded queue; a key whose operations the queue dropped
/// marks the file it is first named for as unsure up to the latest of them
/// ([`PathAccesses::mark_lost`]). Paths are canonical, and only the paths
/// the caller names (the attributable ones) are recorded.
///
/// An operation whose object names its file is filed under that name. The
/// name of a key follows the kernel times of the operations that name it: an
/// operation read late (another processor's buffer) names its own file and
/// does not rename the key. A key that turns up under another name moves
/// nothing: the kernel gives a gone file's key to the next file, and a key
/// alone cannot tell that from a rename. A file's objects move with it only
/// on a rename the session read and saw done: the file-object table decides
/// ([`FileObjectPaths::witness`]), and the record follows its outcomes
/// ([`Self::rename_asked`], [`Self::rename_resolved`]). An operation whose
/// file cannot be told (a rename of it undecided, or given up) is not
/// taken: it marks the files it could have been as unsure around it, and
/// no reader vouches for a holder or a closer of them over that moment
/// ([`Self::uncertain`]).
pub struct FileAccesses {
    /// Each named key's file.
    key_paths: std::collections::HashMap<u64, NamedKey>,
    /// Operations waiting for their key to be named, and whether each went
    /// through an object opened on a path the record does not keep.
    unresolved: std::collections::VecDeque<(u64, FileOperation, bool)>,
    /// The keys whose waiting operations the queue dropped before the key
    /// was named, with the kernel time of the latest dropped
    /// ([`UNRESOLVED_ACCESSES_MAX`] keys at most, the oldest mark out, with
    /// no age limit: a mark goes before its key is named only when more
    /// than that many other keys lost operations in between, and the file
    /// is then read as whole).
    lost: KeyMarks<u64>,
    /// The renames the file-object table holds undecided, by key, as the
    /// caller told them; each goes with its outcome.
    pending: std::collections::HashMap<u64, Vec<PendingRename>>,
    /// The keys whose file cannot be told from a moment on: a rename of it
    /// was given up undecided, or could not be kept (`max_keys` at most, the
    /// oldest mark out, its name in `key_paths` with it: [`Self::give_up`]).
    unknown: KeyMarks<UnknownKey>,
    max_keys: usize,
    ttl: std::time::Duration,
    /// When the record last dropped what is older than its TTL.
    pruned_at: Option<std::time::Instant>,
    /// The files kept ([`FILE_ACCESS_MAX_PATHS`]) and how each is classed.
    max_paths: usize,
    classify: fn(&str) -> AccessClass,
    /// The record's size at which the bound next runs: it runs in passes,
    /// down to seven eighths of the bound, so that one pass serves many new
    /// files.
    bound_at: usize,
}

/// The file a key names in the access record.
#[derive(Debug, Clone)]
struct NamedKey {
    path: String,
    /// When it was last named, and the kernel time (Unix microseconds) of
    /// the latest operation that named it.
    seen: std::time::Instant,
    named_us: u64,
    class: AccessClass,
    /// The other files operations carrying the key named lately, newest
    /// last ([`RENAMES_PER_KEY`] at most): where the record of an object
    /// of the key can be when its operation names no file (a close read
    /// after the key went to another file).
    earlier: Vec<String>,
}

impl NamedKey {
    /// `path` was named by an operation carrying the key, other than the
    /// one it names now.
    fn remember(&mut self, path: String) {
        if path == self.path || self.earlier.contains(&path) {
            return;
        }
        if self.earlier.len() >= RENAMES_PER_KEY {
            self.earlier.remove(0);
        }
        self.earlier.push(path);
    }
}

/// A rename the file-object table holds undecided: the old name and the new
/// one (canonical; `None` for a new name the record does not keep), and the
/// kernel time of the request.
#[derive(Debug, Clone)]
struct PendingRename {
    from: String,
    to: Option<String>,
    at_us: u64,
}

/// A key whose file cannot be told after `since_us`, and the names it could
/// have.
#[derive(Debug, Clone)]
struct UnknownKey {
    since_us: u64,
    names: Vec<String>,
}

/// Marks by file key, at most `max`: past it, the key marked first loses
/// its mark.
struct KeyMarks<V> {
    marks: std::collections::HashMap<u64, (V, u64)>,
    order: std::collections::VecDeque<(u64, u64)>,
    next: u64,
    max: usize,
}

impl<V> KeyMarks<V> {
    fn new(max: usize) -> Self {
        Self {
            marks: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            next: 0,
            max: max.max(1),
        }
    }

    fn get(&self, key: u64) -> Option<&V> {
        self.marks.get(&key).map(|(value, _)| value)
    }

    /// `update` the mark of `key`, or give it `make()`. The marks pushed
    /// out to make room, with their keys.
    fn mark(
        &mut self,
        key: u64,
        make: impl FnOnce() -> V,
        update: impl FnOnce(&mut V),
    ) -> Vec<(u64, V)> {
        if let Some((value, _)) = self.marks.get_mut(&key) {
            update(value);
            return Vec::new();
        }
        self.next += 1;
        self.marks.insert(key, (make(), self.next));
        self.order.push_back((key, self.next));
        let mut out = Vec::new();
        while self.marks.len() > self.max {
            let Some((key, seq)) = self.order.pop_front() else {
                break;
            };
            if self.marks.get(&key).is_some_and(|(_, at)| *at == seq) {
                if let Some((value, _)) = self.marks.remove(&key) {
                    out.push((key, value));
                }
            }
        }
        // The order keeps the keys whose mark was taken since: dropped once
        // they outnumber the marks.
        if self.order.len() > 2 * self.max + 16 {
            let marks = &self.marks;
            self.order
                .retain(|(key, seq)| marks.get(key).is_some_and(|(_, at)| at == seq));
        }
        out
    }

    fn remove(&mut self, key: u64) -> Option<V> {
        self.marks.remove(&key).map(|(value, _)| value)
    }
}

/// How often the access record drops what is older than its TTL. A read
/// keeps only fresh objects whatever is still in the record, so this bounds
/// its memory, not what it answers. The record was pruned every thousand
/// operations until 2.3.4: each pass walks every file the record holds, and
/// on a build's temp churn under a watch root (tens of thousands of files
/// within the TTL, about a hundred thousand operations a second) that took
/// about a twelfth of a core.
pub const FILE_ACCESS_PRUNE_PERIOD: std::time::Duration = std::time::Duration::from_secs(5);

impl FileAccesses {
    /// A record of at most `max_keys` named keys and [`FILE_ACCESS_MAX_PATHS`]
    /// files, kept for `ttl` after their last operation; every file is
    /// classed [`AccessClass::Other`] until [`Self::bounded`] says otherwise.
    pub fn new(max_keys: usize, ttl: std::time::Duration) -> Self {
        Self {
            key_paths: std::collections::HashMap::new(),
            unresolved: std::collections::VecDeque::new(),
            lost: KeyMarks::new(UNRESOLVED_ACCESSES_MAX),
            pending: std::collections::HashMap::new(),
            unknown: KeyMarks::new(max_keys),
            max_keys: max_keys.max(1),
            ttl,
            pruned_at: None,
            max_paths: FILE_ACCESS_MAX_PATHS,
            classify: |_| AccessClass::Other,
            bound_at: FILE_ACCESS_MAX_PATHS,
        }
    }

    /// The same, keeping at most `max_paths` files, each classed by
    /// `classify` (a canonical path; [`access_class`] in the session).
    pub fn bounded(mut self, max_paths: usize, classify: fn(&str) -> AccessClass) -> Self {
        self.max_paths = max_paths.max(1);
        self.bound_at = self.max_paths;
        self.classify = classify;
        self
    }

    /// One FileIo event, for the access record. `pid` is `None` for the
    /// monitor's own events, which name files and are not operations of a
    /// holder. `object` is the event's reading ([`read_operation`]),
    /// `file_key` the key it carries, `named` the canonical path of the file
    /// when the event or its object names one the caller records
    /// ([`FileObjectPaths::name_at`]), and `at_us` the event's kernel time.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        pid: Option<u32>,
        object: Option<(u64, ObjectUse)>,
        file_key: Option<u64>,
        named: Option<String>,
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        if let (Some(key), Some(path_key)) = (file_key, named.as_ref()) {
            self.learn(key, path_key.clone(), at_us, now, table);
        }
        let (Some(pid), Some((object, kind))) = (pid, object) else {
            return;
        };
        let op = FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        match (file_key, named) {
            // The object names its file: the operation is that file's,
            // whatever the key names now.
            (key, Some(path_key)) => self.note_at(path_key, &op, key, table),
            (Some(key), None) => self.record(key, op, table),
            (None, None) => {}
        }
    }

    /// One FileIo operation of `pid` through `object`, carrying `file_key`,
    /// whose file the file-object table cannot tell
    /// ([`ObjectName::Uncertain`]): the file could be any of `names`
    /// (canonical). Not taken ([`Self::drop_op`]). Nothing for the
    /// monitor's own events.
    #[allow(clippy::too_many_arguments)]
    pub fn uncertain(
        &mut self,
        pid: Option<u32>,
        object: Option<(u64, ObjectUse)>,
        file_key: Option<u64>,
        names: &[String],
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        let (Some(pid), Some((object, kind))) = (pid, object) else {
            return;
        };
        let op = FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        self.drop_op(file_key, &op, names.to_vec(), table);
    }

    /// `key` names the file now at `path_key`, by an operation of kernel
    /// time `at_us`. A key named for the first time takes the operations
    /// that waited for it. A name older than the key's latest is not taken
    /// (the operation was read late), and none is while a rename of the file
    /// asked before the operation is undecided. Nothing moves: a key that
    /// names another file now is either the same file renamed or a new file
    /// that got a gone file's key, which the key alone cannot tell.
    pub fn learn(
        &mut self,
        key: u64,
        path_key: String,
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        if self
            .pending
            .get(&key)
            .is_some_and(|renames| renames.iter().any(|rename| rename.at_us <= at_us))
        {
            return;
        }
        match self.key_paths.get_mut(&key) {
            Some(named) if named.path == path_key => {
                named.seen = now;
                named.named_us = named.named_us.max(at_us);
                return;
            }
            Some(named) if at_us < named.named_us => {
                named.remember(path_key);
                return;
            }
            Some(_) => {}
            None => {
                // Operations of the key the queue dropped: the file may
                // lack any of them.
                if let Some(through_us) = self.lost.remove(key) {
                    self.with_entry(table, path_key.clone(), through_us, now, |entry| {
                        entry.mark_lost(through_us, now)
                    });
                }
                let waiting: Vec<(FileOperation, bool)> = self
                    .unresolved
                    .iter()
                    .filter(|(waiting_key, _, _)| *waiting_key == key)
                    .map(|(_, op, elsewhere)| (op.clone(), *elsewhere))
                    .collect();
                if !waiting.is_empty() {
                    self.unresolved
                        .retain(|(waiting_key, _, _)| *waiting_key != key);
                }
                // Those made after a rename of the file was asked name no
                // file.
                let mut own = Vec::new();
                let mut elsewhere = Vec::new();
                for (op, opened_elsewhere) in waiting {
                    if let Some(names) = self.unsure_names(key, op.at_us) {
                        self.drop_op(Some(key), &op, names, table);
                    } else if opened_elsewhere {
                        elsewhere.push(op);
                    } else {
                        own.push(op);
                    }
                }
                if let Some(at_us) = own.iter().map(|op| op.at_us).max() {
                    self.with_entry(table, path_key.clone(), at_us, now, |entry| {
                        for op in &own {
                            entry.note_keyed(op, key);
                        }
                    });
                }
                // An operation through an object opened under another name
                // is this file's only where the file is shown to exist then
                // (`observe_elsewhere`).
                for op in &elsewhere {
                    let alive = table
                        .get(&path_key)
                        .is_some_and(|records| records.key_alive_at(key, op.at_us));
                    if alive {
                        self.note_at(path_key.clone(), op, Some(key), table);
                    }
                }
            }
        }
        self.name_key(key, path_key, at_us, now, table);
    }

    fn name_key(
        &mut self,
        key: u64,
        path_key: String,
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        if self.key_paths.len() >= self.max_keys && !self.key_paths.contains_key(&key) {
            self.bound_keys(now);
        }
        // A file the record holds was classed when its record was made.
        let class = match table.get(&path_key) {
            Some(records) if records.sensitive => AccessClass::Sensitive,
            Some(_) => AccessClass::Other,
            None => (self.classify)(&path_key),
        };
        let mut earlier = Vec::new();
        if let Some(mut before) = self.key_paths.remove(&key) {
            let old = std::mem::take(&mut before.path);
            before.remember(old);
            before.earlier.retain(|path| *path != path_key);
            earlier = before.earlier;
        }
        self.key_paths.insert(
            key,
            NamedKey {
                path: path_key,
                seen: now,
                named_us: at_us,
                class,
                earlier,
            },
        );
    }

    /// The named keys are full: drop those older than the TTL, then, down to
    /// seven eighths of the bound, those named least recently, the keys of
    /// excluded files first, then those of the files that are not
    /// sensitive, then the sensitive ones. A sensitive file's key is named
    /// again by the monitor's next probe of the file.
    fn bound_keys(&mut self, now: std::time::Instant) {
        let ttl = self.ttl;
        self.key_paths
            .retain(|_, named| now.saturating_duration_since(named.seen) < ttl);
        let target = self.max_keys - self.max_keys / 8;
        let excess = self
            .key_paths
            .len()
            .saturating_sub(target.saturating_sub(1));
        if excess == 0 || self.key_paths.len() < self.max_keys {
            return;
        }
        let mut order: Vec<(AccessClass, std::time::Instant, u64)> = self
            .key_paths
            .iter()
            .map(|(key, named)| (named.class, named.seen, *key))
            .collect();
        order.sort_unstable();
        for (_, _, key) in order.into_iter().take(excess) {
            self.key_paths.remove(&key);
        }
    }

    /// `op` went through an object of the file `key` names, an object whose
    /// name the caller does not know: not taken when the file cannot be
    /// told then (a rename of it asked before the operation is undecided or
    /// was given up: [`Self::drop_op`]); else filed with the object's
    /// record, under the file the key names or one it named lately; dropped
    /// for an excluded file; or kept until the key is named.
    pub fn record(&mut self, key: u64, op: FileOperation, table: &FileAccessTable) {
        if let Some(names) = self.unsure_names(key, op.at_us) {
            self.drop_op(Some(key), &op, names, table);
            return;
        }
        if let Some(path) = self.placed(key, op.object, op.at_us, table) {
            self.note_at(path, &op, Some(key), table);
            return;
        }
        if let Some(named) = self.key_paths.get(&key) {
            if named.class == AccessClass::Excluded {
                return;
            }
            let path = named.path.clone();
            self.note_at(path, &op, Some(key), table);
            return;
        }
        self.wait(key, op, false);
    }

    /// The names the file whose key is `key` could have at `at_us` when it
    /// cannot be told then: a rename of it asked before is undecided, or
    /// was given up before. `None` when nothing says so.
    fn unsure_names(&self, key: u64, at_us: u64) -> Option<Vec<String>> {
        let mut unsure = false;
        let mut names: Vec<String> = Vec::new();
        for rename in self
            .pending
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|rename| rename.at_us < at_us)
        {
            unsure = true;
            names.push(rename.from.clone());
            names.extend(rename.to.clone());
        }
        if let Some(unknown) = self
            .unknown
            .get(key)
            .filter(|unknown| unknown.since_us < at_us)
        {
            unsure = true;
            names.extend(unknown.names.iter().cloned());
        }
        names.sort_unstable();
        names.dedup();
        unsure.then_some(names)
    }

    /// `op`, whose file could be any of `names`, is not taken. The record
    /// of its object, where the record holds one (under `names`, or where
    /// the key's operations went), may lack operations from then on
    /// ([`PathAccesses::lose`]; a close still ends it), and every file it
    /// could have been is unsure around it ([`PathAccesses::mark_unsure`]):
    /// no reader vouches for a holder or a closer of them over that moment.
    /// Counted ([`FileAccessTable::unsure_drops`]).
    fn drop_op(
        &mut self,
        key: Option<u64>,
        op: &FileOperation,
        names: Vec<String>,
        table: &FileAccessTable,
    ) {
        table
            .unsure_drops
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = op.recorded_at;
        let mut places = names.clone();
        if let Some(named) = key.and_then(|key| self.key_paths.get(&key)) {
            places.push(named.path.clone());
            places.extend(named.earlier.iter().cloned());
        }
        places.sort_unstable();
        places.dedup();
        for path in &places {
            if let Some(mut records) = table.get_mut(path) {
                if records.lose(op) || names.contains(path) {
                    records.mark_unsure(op.at_us, now);
                }
            }
        }
        for name in names {
            let unrecorded = table.get(&name).is_none();
            if unrecorded {
                self.with_entry(table, name, op.at_us, now, |entry| {
                    entry.mark_unsure(op.at_us, now)
                });
            }
        }
        self.maybe_prune(now, table);
    }

    /// The file whose record holds `object` at `at_us`, among the file
    /// `key` names and the files it named lately.
    fn placed(&self, key: u64, object: u64, at_us: u64, table: &FileAccessTable) -> Option<String> {
        let named = self.key_paths.get(&key)?;
        std::iter::once(named.path.as_str())
            .chain(named.earlier.iter().rev().map(String::as_str))
            .find(|path| {
                table
                    .get(*path)
                    .is_some_and(|records| records.object(object, at_us).is_some())
            })
            .map(str::to_string)
    }

    /// A rename of the file whose key is `key`, from `from` to `to`
    /// (canonical; `None` for a name the record does not keep), was asked
    /// at kernel time `at_us`, and the file-object table holds it undecided
    /// ([`FileObjectPaths::renamed`]). The file system can refuse it, and
    /// the session reads the request, not its outcome: nothing moves, both
    /// names are unsure from the request until the rename is decided or
    /// given up ([`Self::rename_resolved`]), the operations through the
    /// file's objects made after it are not taken ([`Self::record`],
    /// [`Self::uncertain`]), and the key keeps its name.
    pub fn rename_asked(
        &mut self,
        key: u64,
        from: String,
        to: Option<String>,
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        if to.as_deref() == Some(from.as_str()) {
            return;
        }
        for name in std::iter::once(&from).chain(to.as_ref()) {
            self.with_entry(table, name.clone(), at_us, now, |entry| {
                entry.open_unsure(key, at_us, now)
            });
        }
        self.pending
            .entry(key)
            .or_default()
            .push(PendingRename { from, to, at_us });
    }

    /// What the file-object table made of a rename the record holds
    /// undecided ([`RenameOutcome`]). Both names are unsure from the
    /// request to the decision. Done: the file's objects from its time go
    /// to the new name, and the key names it. Refused: nothing moved.
    /// Given up: the file whose key it is cannot be told from the request
    /// on, and the operations carrying the key made after it are not taken
    /// for as long as the mark lasts.
    pub fn rename_resolved(
        &mut self,
        outcome: &RenameOutcome,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        let key = outcome.key;
        let Some(renames) = self.pending.get_mut(&key) else {
            return;
        };
        let Some(index) = renames
            .iter()
            .position(|rename| rename.at_us == outcome.at_us && rename.from == outcome.from)
        else {
            return;
        };
        let rename = renames.remove(index);
        if renames.is_empty() {
            self.pending.remove(&key);
        }
        for name in std::iter::once(&rename.from).chain(rename.to.as_ref()) {
            if let Some(mut records) = table.get_mut(name) {
                records.close_unsure(key, rename.at_us, outcome.decided_us, now);
            }
        }
        match outcome.decision {
            RenameDecision::Done => {
                let taken = self.take_file(table, &rename.from, key, rename.at_us);
                match &rename.to {
                    Some(to) => {
                        if let Some(records) = taken {
                            self.with_entry(table, to.clone(), rename.at_us, now, |entry| {
                                entry.merge(records)
                            });
                        }
                        if self
                            .key_paths
                            .get(&key)
                            .is_none_or(|named| named.named_us <= rename.at_us)
                        {
                            self.name_key(key, to.clone(), rename.at_us, now, table);
                        }
                    }
                    // The file left the names the record keeps.
                    None => {
                        self.key_paths.remove(&key);
                    }
                }
            }
            RenameDecision::Refused => {}
            RenameDecision::Forgotten => {
                let names: Vec<String> = std::iter::once(rename.from.clone())
                    .chain(rename.to.clone())
                    .collect();
                self.give_up(key, names, rename.at_us, table);
            }
        }
    }

    /// A rename of the file whose key is `key` was asked at kernel time
    /// `at_us` through an object the file-object table could not keep it
    /// for ([`FileObjectPaths::renamed_unkept`]): nothing will show whether
    /// it took, so it is given up at once. The file the key names cannot be
    /// told from the request on, as for a rename given up undecided
    /// ([`Self::rename_resolved`]): an operation carrying the key is not
    /// taken while the mark lasts, and `names` (canonical), with the files
    /// the key named, are unsure around it.
    pub fn rename_unkept(
        &mut self,
        key: u64,
        names: Vec<String>,
        at_us: u64,
        table: &FileAccessTable,
    ) {
        self.give_up(key, names, at_us, table);
    }

    /// The file whose key is `key` cannot be told from `since_us`: it could
    /// be any of `names`. The records of its objects seen before then, under
    /// those names and the files the key named, may lack operations from
    /// then on ([`PathAccesses::lose_file`]): an object of the file held
    /// from before is never read as held on its own after it, whatever name
    /// the file took. A key whose mark the bound pushes out loses its name
    /// as well, so that its operations wait for the key to be named again
    /// instead of going to the file it named before.
    fn give_up(&mut self, key: u64, names: Vec<String>, since_us: u64, table: &FileAccessTable) {
        let mut places = names.clone();
        if let Some(named) = self.key_paths.get(&key) {
            places.push(named.path.clone());
            places.extend(named.earlier.iter().cloned());
        }
        places.sort_unstable();
        places.dedup();
        for path in &places {
            if let Some(mut records) = table.get_mut(path) {
                records.lose_file(key, since_us);
            }
        }
        let pushed_out = self.unknown.mark(
            key,
            || UnknownKey {
                since_us,
                names: names.clone(),
            },
            |unknown| {
                unknown.since_us = unknown.since_us.min(since_us);
                for name in &names {
                    if !unknown.names.contains(name) {
                        unknown.names.push(name.clone());
                    }
                }
            },
        );
        for (key, _) in pushed_out {
            self.key_paths.remove(&key);
        }
    }

    /// [`PathAccesses::take_file`] on the record of `path_key`, which goes
    /// when nothing is left of it.
    fn take_file(
        &mut self,
        table: &FileAccessTable,
        path_key: &str,
        key: u64,
        at_us: u64,
    ) -> Option<PathAccesses> {
        let (taken, spent) = match table.get_mut(path_key) {
            Some(mut records) => {
                let taken = records.take_file(key, at_us);
                (taken, records.is_spent())
            }
            None => (None, false),
        };
        if taken.is_some() && spent {
            table.remove(path_key);
        }
        taken
    }

    /// One FileIo operation of `pid` through `object`, an object the session
    /// saw opened on a path the record does not keep
    /// ([`FileObjectPaths::opened_elsewhere`]), naming no file the record
    /// keeps. The kernel reuses a file's key as soon as the file is gone, so
    /// the key may be one a recorded file had a moment before, or the one
    /// the next recorded file gets; or the object is the recorded file's
    /// itself, opened under another of its names. The operation is filed
    /// under the file its key names only when that file is shown to exist
    /// at the operation's time (an object of it open then:
    /// [`PathAccesses::key_alive_at`]), which a reused key never is; it
    /// waits for an unnamed key under the same condition. It is not taken
    /// when the key's file cannot be told then ([`Self::record`]).
    pub fn observe_elsewhere(
        &mut self,
        pid: u32,
        object: (u64, ObjectUse),
        file_key: Option<u64>,
        at_us: u64,
        now: std::time::Instant,
        table: &FileAccessTable,
    ) {
        let Some(key) = file_key else {
            return;
        };
        let op = FileOperation {
            pid,
            object: object.0,
            kind: object.1,
            at_us,
            recorded_at: now,
        };
        if let Some(names) = self.unsure_names(key, at_us) {
            self.drop_op(Some(key), &op, names, table);
            return;
        }
        let Some(named) = self.key_paths.get(&key) else {
            self.wait(key, op, true);
            return;
        };
        if named.class == AccessClass::Excluded {
            return;
        }
        let path = named.path.clone();
        if table
            .get(&path)
            .is_some_and(|records| records.key_alive_at(key, at_us))
        {
            self.note_at(path, &op, Some(key), table);
        }
    }

    /// `op` waits for `key` to be named. Past the queue's bound the oldest
    /// waiting operation goes, and its key is marked: the file it is first
    /// named for may lack it.
    fn wait(&mut self, key: u64, op: FileOperation, elsewhere: bool) {
        if self.unresolved.len() >= UNRESOLVED_ACCESSES_MAX {
            if let Some((lost_key, lost, _)) = self.unresolved.pop_front() {
                let at_us = lost.at_us;
                self.lost.mark(
                    lost_key,
                    || at_us,
                    |through_us| *through_us = (*through_us).max(at_us),
                );
            }
        }
        self.unresolved.push_back((key, op, elsewhere));
    }

    fn note_at(
        &mut self,
        path_key: String,
        op: &FileOperation,
        key: Option<u64>,
        table: &FileAccessTable,
    ) {
        let now = op.recorded_at;
        self.with_entry(table, path_key, op.at_us, now, |entry| match key {
            Some(key) => entry.note_keyed(op, key),
            None => entry.note(op),
        });
        self.maybe_prune(now, table);
    }

    /// Drop what is older than the TTL, at most every
    /// [`FILE_ACCESS_PRUNE_PERIOD`].
    fn maybe_prune(&mut self, now: std::time::Instant, table: &FileAccessTable) {
        let Some(pruned_at) = self.pruned_at else {
            self.pruned_at = Some(now);
            return;
        };
        if now.saturating_duration_since(pruned_at) >= FILE_ACCESS_PRUNE_PERIOD {
            self.pruned_at = Some(now);
            let ttl = self.ttl;
            table.retain(|_, records| !records.prune(now, ttl));
        }
    }

    /// Apply `f` to the record of the file at `path_key`, made (and classed)
    /// if it is new; a new file can take the record past its bound
    /// ([`Self::bound_paths`]). An excluded file gets no record. `at_us` is
    /// the kernel time of what is noted.
    fn with_entry(
        &mut self,
        table: &FileAccessTable,
        path_key: String,
        at_us: u64,
        now: std::time::Instant,
        f: impl FnOnce(&mut PathAccesses),
    ) {
        if let Some(mut entry) = table.get_mut(&path_key) {
            f(&mut entry);
            return;
        }
        let class = (self.classify)(&path_key);
        if class == AccessClass::Excluded {
            return;
        }
        let mut entry = PathAccesses::for_file(class == AccessClass::Sensitive);
        f(&mut entry);
        table.insert(path_key, entry);
        if table.len() > self.bound_at {
            self.bound_paths(table, at_us, now);
        }
    }

    /// The record holds more files than its bound: down to seven eighths of
    /// it, the files used least recently go, every file that is not
    /// sensitive before any sensitive one, and never a sensitive file used
    /// within [`SENSITIVE_FILE_PIN`] (its writer may not be settled yet). A
    /// sensitive file is not removed, nor one the record is unsure about
    /// ([`UnsureSpan`]): its objects are dropped and it reads as forgotten
    /// for the moments they covered (`HolderStanding::Forgotten`), so a
    /// holder of it is never named a measured writer on what is no longer
    /// known.
    fn bound_paths(&mut self, table: &FileAccessTable, at_us: u64, now: std::time::Instant) {
        let target = self.max_paths - self.max_paths / 8;
        let excess = table.len().saturating_sub(target);
        let mut order: Vec<(bool, std::time::Instant, String)> = table
            .iter()
            .filter(|entry| !entry.value().objects.is_empty() && !entry.value().pinned(now))
            .map(|entry| {
                let records = entry.value();
                (
                    records.sensitive,
                    records.noted_at.unwrap_or(now),
                    entry.key().clone(),
                )
            })
            .collect();
        order.sort_unstable();
        for (sensitive, _, path_key) in order.into_iter().take(excess) {
            let unsure = table
                .get(&path_key)
                .is_some_and(|records| records.has_unsure());
            if sensitive || unsure {
                if let Some(mut records) = table.get_mut(&path_key) {
                    let through_us = records
                        .objects
                        .iter()
                        .flat_map(|o| {
                            o.users
                                .iter()
                                .filter_map(|u| u.last_at_us)
                                .chain(o.cleanup.map(|(_, at)| at))
                                .chain(o.closed_at_us)
                                .chain(std::iter::once(o.first_at_us))
                        })
                        .max()
                        .unwrap_or(at_us)
                        .max(at_us);
                    records.forget(through_us, now);
                }
                self.evicted(table, sensitive);
            } else {
                table.remove(&path_key);
                self.evicted(table, false);
            }
        }
        // Marks of forgotten sensitive files, and pinned ones, can keep the
        // record past its bound: the next pass waits for an eighth more.
        self.bound_at = table.len().max(self.max_paths)
            + self.max_paths / 8 * usize::from(table.len() > target);
    }

    fn evicted(&self, table: &FileAccessTable, sensitive: bool) {
        let counter = if sensitive {
            &table.evicted_sensitive
        } else {
            &table.evicted_other
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The path `key` names, if known.
    pub fn path_of(&self, key: u64) -> Option<&str> {
        self.key_paths.get(&key).map(|named| named.path.as_str())
    }
}

/// Whether the file whose key is `key` had, in the record of `path_key`, an
/// object first seen at or before `before_us` (a rename's request) that was
/// still open at `at_us` ([`PathAccesses::holds_key_from_before`]): the
/// file existed from the rename to that moment, so the key was still its
/// own then ([`FileObjectPaths::witness`]).
pub fn holds_file_from_before(
    table: &FileAccessTable,
    path_key: &str,
    key: u64,
    before_us: u64,
    at_us: u64,
) -> bool {
    table
        .get(path_key)
        .is_some_and(|records| records.holds_key_from_before(key, before_us, at_us))
}

/// Whether a holder whose standing is `standing` is only a guess at the
/// file's writer: it held the file through another process's object, or
/// through one it opened after the event, or the record forgot the file
/// around that moment. A process the write table names (`wrote`) is never a
/// guess.
pub fn holder_is_a_guess(standing: HolderStanding, wrote: bool) -> bool {
    matches!(
        standing,
        HolderStanding::AnothersObject | HolderStanding::Forgotten | HolderStanding::OpenedAfter
    ) && !wrote
}

/// How `pid`, listed among the holders of the file at `path_key` at
/// `held_ms`, stands to an event of the file received at `event_ms` (Unix
/// milliseconds, the asker's clock), by the objects of the file the record
/// holds ([`PathAccesses::standing_for_event`]). `fresh` is the record's
/// TTL.
pub fn holder_standing(
    table: &FileAccessTable,
    path_key: &str,
    pid: u32,
    event_ms: u64,
    held_ms: u64,
    fresh: impl Fn(std::time::Instant) -> bool,
) -> HolderStanding {
    table
        .get(path_key)
        .map_or(HolderStanding::Unseen, |records| {
            records.standing_for_event(
                pid,
                event_ms.saturating_mul(1_000),
                held_ms.saturating_mul(1_000),
                EVENT_TIME_SLACK_MS * 1_000,
                RECORD_DELIVERY_WINDOW_MS * 1_000,
                fresh,
            )
        })
}

/// The process whose close of its last handle to the file at `path_key`
/// came nearest before an event handled at `at_ms` (Unix milliseconds),
/// within [`RECORD_DELIVERY_WINDOW_MS`], and whether the session vouches for
/// it as the process whose close raised the event ([`PathAccesses::closer`]).
/// `after_ms` is the kernel time of the record that answered the event, if
/// one did: the closer is measured only after it.
pub fn closer_at(
    table: &FileAccessTable,
    path_key: &str,
    at_ms: u64,
    after_ms: Option<u64>,
    fresh: impl Fn(std::time::Instant) -> bool,
) -> Option<Closer> {
    table.get(path_key).and_then(|records| {
        records.closer(
            at_ms.saturating_mul(1_000),
            EVENT_TIME_SLACK_MS * 1_000,
            RECORD_DELIVERY_WINDOW_MS * 1_000,
            // A record keeps milliseconds: a close in the same millisecond
            // is not after it.
            after_ms.map(|record_ms| record_ms.saturating_mul(1_000).saturating_add(999)),
            fresh,
        )
    })
}

/// Whether the access record may lack what the session saw of the file at
/// `path_key` around an event handled at `at_ms` (Unix milliseconds): its
/// bound forgot the file's objects, or it is unsure about the file within
/// the event's delivery window ([`UnsureSpan`]: a rename of it, or onto its
/// name, undecided or given up; operations whose file could not be told;
/// operations its queue dropped before the file was named). Nothing the
/// session saw then vouches for any process, nor for the absence of one.
pub fn forgot_at(table: &FileAccessTable, path_key: &str, at_ms: u64) -> bool {
    let at_us = at_ms.saturating_mul(1_000);
    table.get(path_key).is_some_and(|records| {
        records.forgot(at_us)
            || records.unsure_between(
                at_us.saturating_sub(RECORD_DELIVERY_WINDOW_MS * 1_000),
                at_us.saturating_add(EVENT_TIME_SLACK_MS * 1_000),
            )
    })
}

/// A rename moves a file's content: what is now under `new_key` was written
/// under `old_key`. The write nearest before the rename (asked at `at_ms`)
/// comes along when `renamer` accepts its actor, the process that asked the
/// rename: the session reads the request, not its outcome, and a refused
/// rename must not make another process the writer of the new name. The
/// write keeps its kernel time, so it explains events on the new name until
/// a later write does, and never an event before it. `keep` is the table's
/// TTL. The kernel time of the write carried, if one was.
pub fn carry_write_record<V: Clone>(
    writes: &dashmap::DashMap<String, PathActorRecords<V>>,
    old_key: &str,
    new_key: &str,
    at_ms: u64,
    keep: impl Fn(&V) -> bool,
    renamer: impl Fn(&V) -> bool,
) -> Option<u64> {
    if old_key == new_key {
        return None;
    }
    let record = writes
        .get(old_key)
        .and_then(|records| records.explaining(at_ms, &keep).cloned())
        .filter(|record| renamer(&record.actor))?;
    writes
        .entry(new_key.to_string())
        .or_default()
        .push(record.at_ms, record.actor);
    Some(record.at_ms)
}

/// A rename that carried its renamer's write of `carried_ms` to `new_key`
/// ([`carry_write_record`]) was refused: the write goes from the new name.
/// `true` when it was still there.
pub fn withdraw_carried_write<V: Clone>(
    writes: &dashmap::DashMap<String, PathActorRecords<V>>,
    new_key: &str,
    carried_ms: u64,
    renamer: impl Fn(&V) -> bool,
) -> bool {
    let (withdrawn, empty) = match writes.get_mut(new_key) {
        Some(mut records) => {
            let withdrawn = records.withdraw(carried_ms, renamer);
            (withdrawn, records.is_empty())
        }
        None => (false, false),
    };
    if empty {
        writes.remove(new_key);
    }
    withdrawn
}

/// Whether an operation the kernel saw at `record_ms` can be the one behind
/// an event handled at `event_ms`: not after it, beyond the clock slack.
pub fn record_explains_event(record_ms: u64, event_ms: u64) -> bool {
    record_ms <= event_ms.saturating_add(EVENT_TIME_SLACK_MS)
}

/// How long before an event its own operation's record may still be on its
/// way: the session flushes each processor's buffer about once a second. A
/// record older than that, read when the event is handled, may be the
/// previous operation of the path, the event's own still undelivered.
pub const RECORD_DELIVERY_WINDOW_MS: u64 = 1_000;

/// Whether an answer read when the event was handled, from an operation
/// seen at `record_ms`, has to be read again once the session has delivered
/// everything up to the event.
pub fn answer_is_provisional(record_ms: u64, event_ms: u64) -> bool {
    event_ms.saturating_sub(record_ms) > RECORD_DELIVERY_WINDOW_MS
}

/// The open that created the file whose creation was notified at `event_ms`,
/// among the opens of its path that create the file when there is none
/// (`asked`, [`create_disposition_opens_or_creates`]). `removals` are the
/// deletes and renames of the path.
///
/// The session reads the request, not its outcome: on a file that is there
/// the same request creates nothing, so it is no write and no other event's
/// answer. The notification is the outcome. The file came to exist a moment
/// before it, and the first such open since the path was last removed is the
/// one that found no file. `None` where that cannot be told: several
/// processes asked within that moment (the first can have been refused), or
/// more opens than are kept.
pub fn creation_behind<'a, V: Clone>(
    asked: &'a PathActorRecords<V>,
    removals: Option<&PathActorRecords<V>>,
    event_ms: u64,
    pid_of: impl Fn(&V) -> u32,
    keep: impl Fn(&V) -> bool,
) -> Option<&'a ActorRecord<V>> {
    let removed_ms = removals
        .and_then(|removals| removals.newest_by(event_ms, &keep))
        .map(|removal| removal.at_ms);
    let own = |record: &&ActorRecord<V>| {
        record_explains_event(record.at_ms, event_ms)
            && !answer_is_provisional(record.at_ms, event_ms)
            && removed_ms.is_none_or(|removed_ms| record.at_ms >= removed_ms)
            && keep(&record.actor)
    };
    let mut opens = asked.records.iter().filter(own);
    let first = opens.next()?;
    let one_process = opens.all(|other| pid_of(&other.actor) == pid_of(&first.actor));
    let forgotten = asked.records.len() >= ACTOR_RECORDS_PER_PATH
        && asked.records.first().is_some_and(|oldest| own(&oldest));
    (one_process && !forgotten).then_some(first)
}

/// Who is behind the creation of a file: whoever wrote it nearest before the
/// notification (`written`), as for any other event, unless that write came
/// before the open that created the file (`created`). It is then a write of
/// the file that had the path before.
pub fn creation_or_write<T>(
    created: Option<T>,
    written: Option<T>,
    at_ms: impl Fn(&T) -> u64,
) -> Option<T> {
    match (created, written) {
        (Some(created), Some(written)) if at_ms(&written) < at_ms(&created) => Some(created),
        (created, written) => written.or(created),
    }
}

/// How far behind the latest event it has read the session is taken to
/// have delivered every earlier one: two of its one-second buffer flushes.
/// Each processor has its own buffer, flushed when it fills and at least
/// once a second, so an event is read after every event more than a flush
/// period older than it.
pub const SESSION_DELIVERY_SLACK_MS: u64 = 2_000;

/// The session's high-water mark: the kernel time (Unix milliseconds) up to
/// which it has delivered every event, [`SESSION_DELIVERY_SLACK_MS`] behind
/// the latest event read. Stamped by the session's handler for every event
/// it reads, whatever the provider.
#[derive(Debug, Default)]
pub struct DeliveryMark {
    through_ms: std::sync::atomic::AtomicU64,
}

impl DeliveryMark {
    pub const fn new() -> Self {
        Self {
            through_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// An event of kernel time `at_ms` was read. The mark moves forward,
    /// and back only when the clock stepped back
    /// ([`crate::store_writers::advance_delivery`]).
    pub fn note(&self, at_ms: u64) {
        crate::store_writers::advance_delivery(
            &self.through_ms,
            at_ms.saturating_sub(SESSION_DELIVERY_SLACK_MS),
        );
    }

    /// Up to when every event was delivered; `None` before the first.
    pub fn through_ms(&self) -> Option<u64> {
        Some(self.through_ms.load(std::sync::atomic::Ordering::Acquire)).filter(|ms| *ms > 0)
    }
}

/// Whether the session has delivered every operation up to an event handled
/// at `event_ms`, the clock slack included, by its high-water mark
/// `delivered_through_ms` ([`DeliveryMark`]): what the access record then
/// says about the file around the event is all the session will say. On an
/// idle host the session's buffers go out once a second, and an operation
/// can be read more than two seconds after it happened.
pub fn delivered_past(delivered_through_ms: Option<u64>, event_ms: u64) -> bool {
    delivered_through_ms
        .is_some_and(|through_ms| through_ms >= event_ms.saturating_add(EVENT_TIME_SLACK_MS))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address whose close was not seen is reused by another
    /// process for a file outside the watch roots; a write through it is
    /// no longer credited to the old path.
    #[test]
    fn an_open_elsewhere_ends_what_the_address_named() {
        let now = std::time::Instant::now();
        let mut objects = FileObjectPaths::new(16, std::time::Duration::from_secs(120));
        let local_state = "\\Device\\HarddiskVolume3\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Local State".to_string();
        // The browser renames its temp file to `Local State` through the
        // object; its close was delivered first, so nothing releases it.
        objects.opened(FO, local_state.clone(), true, 0, now);
        assert_eq!(objects.path(FO), Some(local_state));
        // Another process gets the address for a file of its own.
        objects.opened(
            FO,
            "\\Device\\HarddiskVolume3\\ProgramData\\Vpn\\peers.d\\x.peer".to_string(),
            false,
            0,
            now,
        );
        assert_eq!(
            objects.path(FO),
            None,
            "a write through the reused object names nothing"
        );
        assert!(objects.is_empty());
    }

    // Payload builders for the recorded shapes (64-bit pointers).
    fn rec_open(fo: u64, options: u32, path: &str) -> Vec<u8> {
        let mut v = Vec::new();
        ptr(&mut v, IRP, 8);
        ptr(&mut v, fo, 8);
        v.extend_from_slice(&0x0610u32.to_le_bytes()); // TTID
        v.extend_from_slice(&options.to_le_bytes());
        v.extend_from_slice(&0x80u32.to_le_bytes());
        v.extend_from_slice(&7u32.to_le_bytes());
        wide(&mut v, path);
        v
    }
    fn rec_rw(fo: u64, key: u64, io_flags: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0u64.to_le_bytes()); // Offset
        ptr(&mut v, IRP, 8);
        ptr(&mut v, fo, 8);
        ptr(&mut v, key, 8);
        v.extend_from_slice(&0x0610u32.to_le_bytes()); // TTID
        v.extend_from_slice(&24_576u32.to_le_bytes()); // IoSize
        v.extend_from_slice(&io_flags.to_le_bytes());
        v
    }
    fn rec_simple(fo: u64, key: u64) -> Vec<u8> {
        let mut v = Vec::new();
        ptr(&mut v, IRP, 8);
        ptr(&mut v, fo, 8);
        ptr(&mut v, key, 8);
        v.extend_from_slice(&0x0610u32.to_le_bytes());
        v
    }
    fn rec_info(fo: u64, key: u64, info_class: u32) -> Vec<u8> {
        let mut v = Vec::new();
        ptr(&mut v, IRP, 8);
        ptr(&mut v, fo, 8);
        ptr(&mut v, key, 8);
        ptr(&mut v, 0, 8);
        v.extend_from_slice(&0x0610u32.to_le_bytes());
        v.extend_from_slice(&info_class.to_le_bytes());
        v
    }
    fn rec_path_op(fo: u64, key: u64, info_class: u32, name: &str) -> Vec<u8> {
        let mut v = rec_info(fo, key, info_class);
        wide(&mut v, name);
        v
    }

    /// The handler's table rules (`l7_etw::handle_fileio_event`), applied to
    /// decoded events: the object table (renames, witnessed, followed by the
    /// file's other objects once done), the write and namespace records
    /// (kernel time), the rename carry, and the access record through the
    /// same `read_operation` and `FileAccesses` calls the handler makes.
    struct Replay {
        objects: FileObjectPaths,
        writes: dashmap::DashMap<String, PathActorRecords<u32>>,
        /// Who deleted or renamed each path (the namespace table).
        removals: dashmap::DashMap<String, PathActorRecords<u32>>,
        accesses: FileAccesses,
        access_table: FileAccessTable,
        /// The paths no lookup asks about: those under this directory.
        unrecorded: Option<&'static str>,
        /// Whether a watcher has published its roots: before, no lookup
        /// asks about any path.
        published: bool,
        /// Which set of roots is in force (`fim_attribution::roots_version`).
        roots: u64,
        /// The start time of the process holding each pid (the process
        /// table's `started_at`); a pid absent here has an unknown start.
        started: std::collections::HashMap<u32, i64>,
        /// How far the replay's clock runs ahead of the host's: the tables'
        /// ages without sleeping.
        skew: std::time::Duration,
    }

    /// The monitor's own process in the replays.
    const MONITOR: u32 = 4444;

    /// Which attribution table a replayed operation goes to.
    #[derive(Clone, Copy)]
    enum Table {
        Writes,
        Removals,
    }

    impl Replay {
        fn new() -> Self {
            Self {
                objects: FileObjectPaths::new(64, std::time::Duration::from_secs(120)),
                writes: dashmap::DashMap::new(),
                removals: dashmap::DashMap::new(),
                accesses: FileAccesses::new(64, std::time::Duration::from_secs(120)),
                access_table: FileAccessTable::new("replay_accesses"),
                unrecorded: None,
                published: true,
                roots: 1,
                started: std::collections::HashMap::new(),
                skew: std::time::Duration::ZERO,
            }
        }

        fn now(&self) -> std::time::Instant {
            std::time::Instant::now() + self.skew
        }

        /// A watcher starts (`true`) or stops: the roots change.
        fn publish(&mut self, published: bool) {
            self.published = published;
            self.roots += 1;
        }

        fn key(path: &str) -> String {
            crate::win_path_normalize::normalize_win_path(path)
        }

        /// Whether a lookup can ask about `path` (`is_attributable`).
        fn attributable(&self, path: &str) -> bool {
            self.published && self.unrecorded.is_none_or(|dir| !path.starts_with(dir))
        }

        /// The handler's `note_access`: the operation goes to the access
        /// record under the name its object gives it.
        fn note(
            &mut self,
            pid: Option<u32>,
            object: Option<(u64, ObjectUse)>,
            file_key: Option<u64>,
            name: &ObjectName,
            at_us: u64,
        ) {
            let now = self.now();
            match name {
                ObjectName::Elsewhere => {
                    if let (Some(pid), Some(object)) = (pid, object) {
                        self.accesses.observe_elsewhere(
                            pid,
                            object,
                            file_key,
                            at_us,
                            now,
                            &self.access_table,
                        );
                    }
                }
                ObjectName::Uncertain(names) => self.accesses.uncertain(
                    pid,
                    object,
                    file_key,
                    names,
                    at_us,
                    now,
                    &self.access_table,
                ),
                name => self.accesses.observe(
                    pid,
                    object,
                    file_key,
                    name.known().map(Self::key),
                    at_us,
                    now,
                    &self.access_table,
                ),
            }
        }

        /// The handler's `resolve_renames`: the access record follows the
        /// outcome, and the write a rename not shown done carried goes.
        fn resolved(&mut self, outcome: RenameOutcome) {
            let now = self.now();
            self.accesses
                .rename_resolved(&outcome, now, &self.access_table);
            let done = outcome.decision == RenameDecision::Done;
            if let (false, Some(carried_ms)) = (done, outcome.carried_ms) {
                withdraw_carried_write(&self.writes, &outcome.to, carried_ms, |actor| {
                    *actor == outcome.requester
                });
            }
        }

        /// One event of `pid` at kernel time `at_us` (Unix microseconds),
        /// through the handler's rules (`l7_etw::handle_fileio_event`).
        fn apply(&mut self, pid: u32, at_us: u64, opcode: u8, payload: &[u8]) {
            let now = self.now();
            self.objects.follow_roots(self.roots);
            let at_ms = at_us / 1_000;
            let file_key = file_key(opcode, payload, 8);
            let Some(action) = decode(opcode, payload, 8) else {
                return;
            };
            let reading = read_operation(opcode, &action, pid);
            if let (Some((fo, _)), Some(key)) = (reading.object, file_key) {
                let table = &self.access_table;
                let outcomes =
                    self.objects
                        .witness(fo, key, at_us, now, |from, key, before_us, at_us| {
                            holds_file_from_before(table, from, key, before_us, at_us)
                        });
                for outcome in outcomes {
                    self.resolved(outcome);
                }
            }
            if pid == MONITOR {
                // The monitor's own events only name files.
                match action {
                    FileIoAction::Open {
                        file_object: Some(fo),
                        path,
                        ..
                    } => {
                        let attributable = self.attributable(&path);
                        self.objects.opened(fo, path, attributable, at_us, now)
                    }
                    FileIoAction::Release { file_object } => {
                        let name = self.objects.released_at(file_object, file_key, at_us);
                        self.note(None, None, file_key, &name, at_us);
                        if opcode == FILEIO_CLOSE {
                            self.objects.freed(file_object, at_us);
                        }
                    }
                    FileIoAction::Access { file_object }
                    | FileIoAction::Write { file_object, .. }
                    | FileIoAction::SetInfo { file_object, .. } => {
                        let name = self.objects.name_at(file_object, file_key, at_us);
                        self.note(None, None, file_key, &name, at_us);
                    }
                    _ => {}
                }
                return;
            }
            match action {
                FileIoAction::Open {
                    file_object,
                    path,
                    deletes_on_close,
                    ..
                } => {
                    if let Some(fo) = file_object {
                        let attributable = self.attributable(&path);
                        self.objects
                            .opened(fo, path.clone(), attributable, at_us, now);
                        if deletes_on_close {
                            let opener = DeleteOnCloseOpener {
                                pid,
                                started_at: self.started.get(&pid).copied(),
                                process_name: format!("image-{pid}"),
                                process_path: String::new(),
                            };
                            self.objects.deletes_on_close(fo, opener, at_us);
                        }
                        let name = self.objects.name_at(fo, None, at_us);
                        self.note(Some(pid), reading.object, file_key, &name, at_us);
                    }
                    if deletes_on_close && self.attributable(&path) {
                        self.record(Table::Removals, &path, at_ms, pid);
                    }
                    if reading.table_write && self.attributable(&path) {
                        self.record(Table::Writes, &path, at_ms, pid);
                    }
                }
                FileIoAction::Write { file_object, .. } => {
                    let name = self.objects.name_at(file_object, file_key, at_us);
                    self.note(Some(pid), reading.object, file_key, &name, at_us);
                    if let (Some(path), true) = (name.known(), reading.table_write) {
                        self.record(Table::Writes, path, at_ms, pid);
                    }
                }
                FileIoAction::Release { file_object } => {
                    let remover = (opcode == FILEIO_CLEANUP)
                        .then(|| self.objects.delete_on_close_owner(file_object, at_us))
                        .flatten();
                    let name = self.objects.released_at(file_object, file_key, at_us);
                    self.note(Some(pid), reading.object, file_key, &name, at_us);
                    // The opener is the remover only while the pid is still
                    // its own.
                    if let (Some(remover), Some(path)) = (remover, name.known()) {
                        if remover.holds_pid(self.started.get(&remover.pid).copied()) {
                            self.record(Table::Removals, path, at_ms, remover.pid);
                        }
                    }
                    if opcode == FILEIO_CLOSE {
                        self.objects.freed(file_object, at_us);
                    }
                }
                FileIoAction::Access { file_object }
                | FileIoAction::SetInfo { file_object, .. } => {
                    let name = self.objects.name_at(file_object, file_key, at_us);
                    self.note(Some(pid), reading.object, file_key, &name, at_us);
                }
                FileIoAction::Delete { file_object } | FileIoAction::Rename { file_object } => {
                    let name = self.objects.name_at(file_object, file_key, at_us);
                    self.note(Some(pid), reading.object, file_key, &name, at_us);
                    if let Some(path) = name.known() {
                        self.record(Table::Removals, path, at_ms, pid);
                    }
                }
                FileIoAction::DeletePath { path, .. } => {
                    if self.attributable(&path) {
                        self.record(Table::Removals, &path, at_ms, pid);
                    }
                }
                FileIoAction::RenamePath {
                    file_object,
                    new_path,
                } => {
                    let attributable = self.attributable(&new_path);
                    let mut request = if attributable {
                        ObjectName::Known(new_path.clone())
                    } else {
                        ObjectName::Unknown
                    };
                    if let Some(fo) = file_object {
                        let old = self.objects.name_at(fo, file_key, at_us);
                        let mut kept = false;
                        if let (Some(key), Some(old)) = (file_key, old.known()) {
                            let carried = attributable
                                .then(|| {
                                    carry_write_record(
                                        &self.writes,
                                        &Self::key(old),
                                        &Self::key(&new_path),
                                        at_ms,
                                        |_| true,
                                        |actor| *actor == pid,
                                    )
                                })
                                .flatten();
                            let given_up = self.objects.renamed(
                                key,
                                old,
                                new_path.clone(),
                                attributable,
                                at_us,
                                fo,
                                pid,
                                carried,
                                now,
                            );
                            if let Some(given_up) = given_up {
                                kept = true;
                                self.accesses.rename_asked(
                                    key,
                                    Self::key(old),
                                    attributable.then(|| Self::key(&new_path)),
                                    at_us,
                                    now,
                                    &self.access_table,
                                );
                                for outcome in given_up {
                                    self.resolved(outcome);
                                }
                            }
                        }
                        if let Some(old) = old.known() {
                            self.record(Table::Removals, old, at_ms, pid);
                        }
                        request = if kept {
                            old
                        } else {
                            let request = self.objects.renamed_unkept(
                                fo,
                                old,
                                new_path.clone(),
                                attributable,
                                file_key,
                                at_us,
                                now,
                            );
                            if let (Some(key), ObjectName::Uncertain(names)) = (file_key, &request)
                            {
                                self.accesses.rename_unkept(
                                    key,
                                    names.clone(),
                                    at_us,
                                    &self.access_table,
                                );
                            }
                            request
                        };
                    }
                    self.note(Some(pid), reading.object, file_key, &request, at_us);
                    if attributable {
                        self.record(Table::Removals, &new_path, at_ms, pid);
                    }
                }
            }
        }

        /// An operation of `pid` at `at_ms` recorded under `path` in one of
        /// the attribution tables.
        fn record(&self, table: Table, path: &str, at_ms: u64, pid: u32) {
            let table = match table {
                Table::Writes => &self.writes,
                Table::Removals => &self.removals,
            };
            table.entry(Self::key(path)).or_default().push(at_ms, pid);
        }

        /// The process that wrote `path` by the operation nearest before
        /// `at_ms`, as the write table answers.
        fn writer(&self, path: &str, at_ms: u64) -> Option<u32> {
            self.writes
                .get(&Self::key(path))
                .and_then(|records| records.explaining(at_ms, |_| true).map(|r| r.actor))
        }

        /// The process that deleted or renamed `path` by the operation
        /// nearest before `at_ms`, as the namespace table answers.
        fn remover(&self, path: &str, at_ms: u64) -> Option<u32> {
            self.removals
                .get(&Self::key(path))
                .and_then(|records| records.explaining(at_ms, |_| true).map(|r| r.actor))
        }

        fn standing(&self, path: &str, pid: u32, at_ms: u64) -> HolderStanding {
            self.standing_for(path, pid, at_ms, at_ms)
        }

        /// How `pid`, listed as a holder at `held_ms`, stands to an event
        /// received at `event_ms`.
        fn standing_for(
            &self,
            path: &str,
            pid: u32,
            event_ms: u64,
            held_ms: u64,
        ) -> HolderStanding {
            let key = Self::key(path);
            holder_standing(&self.access_table, &key, pid, event_ms, held_ms, |_| true)
        }

        fn closer(&self, path: &str, at_ms: u64) -> Option<u32> {
            closer_at(&self.access_table, &Self::key(path), at_ms, None, |_| true)
                .map(|closer| closer.pid)
        }

        /// Whether an event of `path` at `at_ms` left without a writer is
        /// unmeasured: the record may lack what it saw of the file then
        /// (`forgot_at`, the file monitor's `writer_unmeasured`).
        fn unmeasured(&self, path: &str, at_ms: u64) -> bool {
            forgot_at(&self.access_table, &Self::key(path), at_ms)
        }

        /// The closer of an event handled at `at_ms` and answered by a
        /// record of `after_ms`, and whether it is measured.
        fn arbitrated(&self, path: &str, at_ms: u64, after_ms: Option<u64>) -> Option<(u32, bool)> {
            closer_at(
                &self.access_table,
                &Self::key(path),
                at_ms,
                after_ms,
                |_| true,
            )
            .map(|closer| (closer.pid, closer.measured))
        }
    }

    /// The cache writes a file out in the System process, through the object
    /// the application opened, while the application still holds it: on a
    /// Windows 10 host a browser's store files, created by the browser, read
    /// "modified by System" about a second later. The sequence is built from
    /// those events (the host kept no trace): the create, the browser's
    /// writes, the lazy writer's paging write, the notification it raises.
    /// System is not the writer nearest before it, and does not hold the
    /// file; the browser is, and does.
    #[test]
    fn a_lazy_write_does_not_hide_the_process_that_wrote() {
        const BROWSER: u32 = 12652;
        const OTHER: u32 = 7100;
        const W: u64 = 0xffff_880d_b4f9_8e70;
        const X: u64 = 0xffff_880d_b4f9_9190;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let log = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\ext\013763.log";
        let s = 1_798_365_000_000_000u64;
        let at = |ms: u64| s + ms * 1_000;
        let at_ms = |ms: u64| at(ms) / 1_000;
        let mut replay = Replay::new();
        replay.apply(
            BROWSER,
            at(0),
            FILEIO_CREATE,
            &rec_open(W, 0x0500_0060, log),
        );
        replay.apply(BROWSER, at(1), FILEIO_WRITE, &rec_rw(W, K, 0x0006_0a00));
        replay.apply(
            SYSTEM_PID,
            at(1_300),
            FILEIO_WRITE,
            &rec_rw(W, K, 0x0006_0003),
        );
        assert_eq!(replay.writer(log, at_ms(1_304)), Some(BROWSER));
        assert_eq!(
            replay.standing(log, SYSTEM_PID, at_ms(1_304)),
            HolderStanding::AnothersObject
        );
        assert_eq!(
            replay.standing(log, BROWSER, at_ms(1_304)),
            HolderStanding::OwnObject
        );
        // Another process writes the browser's file, and the cache writes
        // that out: the other process is named, not the browser, not System.
        replay.apply(
            OTHER,
            at(2_000),
            FILEIO_CREATE,
            &rec_open(X, 0x0100_0060, log),
        );
        replay.apply(OTHER, at(2_001), FILEIO_WRITE, &rec_rw(X, K, 0x0006_0a00));
        replay.apply(
            SYSTEM_PID,
            at(2_900),
            FILEIO_WRITE,
            &rec_rw(W, K, 0x0006_0003),
        );
        assert_eq!(replay.writer(log, at_ms(2_904)), Some(OTHER));
        // A process that flushes its own pages is the writer.
        replay.apply(BROWSER, at(3_500), FILEIO_WRITE, &rec_rw(W, K, 0x0006_0043));
        assert_eq!(replay.writer(log, at_ms(3_504)), Some(BROWSER));
        // A write System makes itself (a kernel component, a remote client
        // through the SMB server) stays its own.
        replay.apply(
            SYSTEM_PID,
            at(4_000),
            FILEIO_WRITE,
            &rec_rw(X, K, 0x0006_0a00),
        );
        assert_eq!(replay.writer(log, at_ms(4_004)), Some(SYSTEM_PID));
    }

    /// A file written elsewhere, written out by the cache there, then moved
    /// into the browser's profile: the rename carries the browser's write,
    /// so the creation notified at the new name is the browser's. A rename
    /// carries only its requester's write, and only the nearest before it:
    /// until 2.4.0 the lazy writer's was nearer, so nothing was carried and
    /// the new name had no writer.
    #[test]
    fn a_moved_file_carries_its_writer_past_a_lazy_write() {
        const BROWSER: u32 = 12652;
        const W: u64 = 0xffff_880d_b4f9_8e70;
        const MOVE: u64 = 0xffff_880d_b4f9_9190;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let from = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Temp\chrome_unpack\model.crx3";
        let to = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Component\1\model.crx3";
        let s = 1_798_365_000_000_000u64;
        let at = |ms: u64| s + ms * 1_000;
        let mut replay = Replay::new();
        replay.apply(
            BROWSER,
            at(0),
            FILEIO_CREATE,
            &rec_open(W, 0x0200_0060, from),
        );
        replay.apply(BROWSER, at(1), FILEIO_WRITE, &rec_rw(W, K, 0x0006_0a00));
        replay.apply(
            SYSTEM_PID,
            at(900),
            FILEIO_WRITE,
            &rec_rw(W, K, 0x0006_0003),
        );
        replay.apply(BROWSER, at(950), FILEIO_CLEANUP, &rec_simple(W, K));
        replay.apply(
            BROWSER,
            at(1_000),
            FILEIO_CREATE,
            &rec_open(MOVE, 0x0120_4020, from),
        );
        replay.apply(
            BROWSER,
            at(1_001),
            FILEIO_RENAME_PATH,
            &rec_path_op(MOVE, K, 10, to),
        );
        assert_eq!(replay.writer(to, at(1_010) / 1_000), Some(BROWSER));
    }

    /// What System holds: a file it opened itself (the SMB server for a
    /// remote client) is its own, and its writes there are recorded. Pages
    /// written out for a file nobody was seen writing name no writer.
    #[test]
    fn the_system_process_is_named_for_its_own_operations_only() {
        const BROWSER: u32 = 12652;
        const W: u64 = 0xffff_880d_b4f9_8e70;
        const REMOTE: u64 = 0xffff_880d_b4f9_9190;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let store =
            r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let s = 1_798_365_000_000_000u64;
        let at = |ms: u64| s + ms * 1_000;
        let mut replay = Replay::new();
        // Opened as it was, never written through the object: a view.
        replay.apply(
            BROWSER,
            at(0),
            FILEIO_CREATE,
            &rec_open(W, 0x0100_0060, store),
        );
        replay.apply(
            SYSTEM_PID,
            at(500),
            FILEIO_WRITE,
            &rec_rw(W, K, 0x0006_0003),
        );
        assert_eq!(replay.writer(store, at(510) / 1_000), None);
        replay.apply(
            SYSTEM_PID,
            at(1_000),
            FILEIO_CREATE,
            &rec_open(REMOTE, 0x0100_0060, store),
        );
        assert_eq!(
            replay.standing(store, SYSTEM_PID, at(1_010) / 1_000),
            HolderStanding::OwnObject
        );
        assert!(!holder_is_a_guess(
            replay.standing(store, SYSTEM_PID, at(1_010) / 1_000),
            false
        ));
        replay.apply(
            SYSTEM_PID,
            at(1_020),
            FILEIO_WRITE,
            &rec_rw(REMOTE, K, 0x0006_0a00),
        );
        assert_eq!(replay.writer(store, at(1_030) / 1_000), Some(SYSTEM_PID));
    }

    /// The FileIo events of one save by replace, as the kernel logger
    /// recorded them on Windows Server 2025 (2026-11-23) for a writer doing
    /// what a browser does with its `Local State`: create a temp file next to
    /// the store, write it through the cache, flush, close, `MoveFileW`
    /// (refused, the store exists), then `ReplaceFileW`. Object addresses,
    /// create options, information classes, I/O flags and the order of the
    /// antivirus engine's operations are the recorded ones; the times are in
    /// milliseconds from the first event. Replayed through the decoder and
    /// the handler's rules:
    /// - nothing but the saver is ever recorded as a writer: the flush and
    ///   the lazy writer go through an object no open names, and the engine
    ///   and the system process only query, control and close the writer's
    ///   object;
    /// - the rename carries the temp file's write to the store, at its time,
    ///   so a modify of the store just after the save is the saver's;
    /// - the engine operated on the file through the writer's object, after
    ///   the writer's handle closed and after the refused move was asked:
    ///   until the session sees whether a rename took, those operations
    ///   name no file, and no holder of the store stands measured.
    #[test]
    fn a_save_by_replace_names_the_saver_and_no_holder_stands_measured() {
        const SAVER: u32 = 3544;
        const ENGINE: u32 = 3264;
        const SYSTEM: u32 = 4;
        // The writer's object, the object the flush and the lazy writer use
        // (no open names it), the refused move's, ReplaceFileW's on the store
        // and on the temp file, and the backup's; the keys of the temp file
        // (the store after the rename), the old store and the backup.
        const W: u64 = 0xffff_880d_b4f9_8e70;
        const STREAM: u64 = 0xffff_880d_b4f9_8ce0;
        const MOVE: u64 = 0xffff_880d_b4f9_9190;
        const TARGET: u64 = 0xffff_880d_b4fa_0b70;
        const REPLACEMENT: u64 = 0xffff_880d_b4f9_eaa0;
        const BACKUP: u64 = 0xffff_880d_b4fa_17f0;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        const K_OLD: u64 = 0xffff_cf07_a2de_9a10;
        const K_BACKUP: u64 = 0xffff_cf07_a28b_9b10;
        let dir = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data";
        let store = format!(r"{dir}\Local State");
        let temp = format!(r"{dir}\Local States1.tmp");
        let backup = format!(r"{dir}\Local State~RF5744d.TMP");
        let t0 = 1_795_450_918_664u64;

        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            (SAVER, 0, FILEIO_CREATE, rec_open(W, 0x0200_0060, &temp)),
            (SAVER, 1, FILEIO_WRITE, rec_rw(W, K, 0x0006_0a00)),
            // FlushFileBuffers: a synchronous paging write, in the saver's
            // context, through an object no open names.
            (SAVER, 1, FILEIO_WRITE, rec_rw(STREAM, K, 0x0006_0043)),
            (SAVER, 5, FILEIO_CLEANUP, rec_simple(W, K)),
            // The engine scans the closed file through the writer's object.
            (ENGINE, 6, FILEIO_FS_CONTROL, rec_info(W, K, 590_448)),
            (ENGINE, 6, FILEIO_QUERY_INFO, rec_info(W, K, 5)),
            // MoveFileW: the rename is logged, then refused.
            (SAVER, 5, FILEIO_CREATE, rec_open(MOVE, 0x0120_4020, &temp)),
            (
                SAVER,
                5,
                FILEIO_RENAME_PATH,
                rec_path_op(MOVE, K, 10, &store),
            ),
            (SAVER, 5, FILEIO_CLEANUP, rec_simple(MOVE, K)),
            (SAVER, 5, FILEIO_CLOSE, rec_simple(MOVE, K)),
            // ReplaceFileW.
            (
                SAVER,
                5,
                FILEIO_CREATE,
                rec_open(TARGET, 0x0120_0060, &store),
            ),
            (
                SAVER,
                5,
                FILEIO_CREATE,
                rec_open(REPLACEMENT, 0x0100_0060, &temp),
            ),
            (SYSTEM, 12, FILEIO_CLOSE, rec_simple(W, K)),
            (SAVER, 12, FILEIO_SET_INFO, rec_info(REPLACEMENT, K, 4)),
            (
                SAVER,
                14,
                FILEIO_CREATE,
                rec_open(BACKUP, 0x0200_0060, &backup),
            ),
            (SAVER, 16, FILEIO_CLEANUP, rec_simple(BACKUP, K_BACKUP)),
            (SAVER, 16, FILEIO_CLOSE, rec_simple(BACKUP, K_BACKUP)),
            (
                SAVER,
                16,
                FILEIO_RENAME_PATH,
                rec_path_op(TARGET, K_OLD, 65, &backup),
            ),
            (
                SAVER,
                16,
                FILEIO_RENAME_PATH,
                rec_path_op(REPLACEMENT, K, 65, &store),
            ),
            (SAVER, 17, FILEIO_CLEANUP, rec_simple(TARGET, K_OLD)),
            (SAVER, 17, FILEIO_CLOSE, rec_simple(TARGET, K_OLD)),
            (SAVER, 17, FILEIO_CLEANUP, rec_simple(REPLACEMENT, K)),
            (SAVER, 17, FILEIO_CLOSE, rec_simple(REPLACEMENT, K)),
            // The lazy writer, a second later, on the flush's object.
            (SYSTEM, 1_058, FILEIO_SET_INFO, rec_info(STREAM, K, 20)),
            (SYSTEM, 1_058, FILEIO_CLOSE, rec_simple(STREAM, K)),
        ];
        let mut replay = Replay::new();
        for (pid, at, opcode, payload) in &events {
            replay.apply(*pid, (t0 + at) * 1_000, *opcode, payload);
        }

        let key = Replay::key;
        let writer_at = |path: &str, event_ms: u64| {
            replay
                .writes
                .get(&key(path))
                .and_then(|records| records.explaining(event_ms, |_| true).cloned())
        };
        // The trailing modify of the store, 1 ms after the rename.
        let trailing = writer_at(&store, t0 + 18).expect("the store has a writer");
        assert_eq!(trailing.actor, SAVER);
        assert_eq!(
            trailing.at_ms,
            t0 + 1,
            "the temp file's write, carried at its time"
        );
        assert!(
            writer_at(&store, t0 - EVENT_TIME_SLACK_MS).is_none(),
            "nothing explains an event before the write"
        );
        assert!(
            replay.writes.iter().all(|records| records
                .value()
                .latest(|_| true)
                .is_some_and(|r| r.actor == SAVER)),
            "neither the engine nor the system process wrote anything"
        );
        // Both renames of the temp file were asked and none shown done:
        // the refused move is shown refused by `ReplaceFileW`'s object on
        // the temp file, the replace is undecided. The engine's operations
        // through the saver's object came after the move was asked: they
        // name no file and are not taken. So the store's record may lack
        // operations around the trailing modify: no holder of it stands
        // measured, no closer is measured, and an event of it left without
        // a writer is unmeasured. The write record still names the saver.
        for pid in [ENGINE, SAVER, SYSTEM, 4321] {
            assert_eq!(
                replay.standing(&store, pid, t0 + 18),
                HolderStanding::Forgotten
            );
        }
        assert_eq!(replay.arbitrated(&store, t0 + 18, Some(t0 + 1)), None);
        assert!(replay.unmeasured(&store, t0 + 18));
        // On the temp file, the saver's own move object is its own.
        assert_eq!(
            replay.standing(&temp, SAVER, t0 + 7),
            HolderStanding::OwnObject
        );
        assert!(replay.access_table.unsure_drops() > 0);
        assert!(replay.objects.is_empty(), "every object was closed");
    }

    /// The call log of a shell script (`: > calls`, then `>> calls` in other
    /// shells) and the file its cat.exe fills, as the kernel logs them for a
    /// runtime that creates every file with `FILE_OPEN_IF`: the open that
    /// creates the file is no write, and the first write can come seconds
    /// later or, for a program that has to start first, past the clock slack.
    /// Who created the file is told from that open, in every order the events
    /// are read in, and who wrote the path before it was removed is not asked.
    #[test]
    fn a_file_created_by_an_open_that_may_open_one_has_a_creator() {
        const PATH: &str = r"\Device\HarddiskVolume3\Users\me\AppData\Local\Temp\t\calls";
        const EARLIER: u32 = 700;
        const REMOVER: u32 = 800;
        const SHELL: u32 = 3992;
        const LATER: u32 = 5100;
        let t0 = 1_798_594_270_000u64;
        // What the handler does with an open (`handle_fileio_event`).
        let open = |disposition: u32| {
            let payload = create(8, disposition << 24 | 0x60, PATH);
            let action = decode(FILEIO_CREATE, &payload, 8).expect("an open");
            let options = open_create_options(&payload, 8).expect("its options");
            (
                read_operation(FILEIO_CREATE, &action, SHELL).table_write,
                create_disposition_opens_or_creates(options),
            )
        };
        assert_eq!(open(FILE_OPEN_IF), (false, true));
        for written in [FILE_SUPERSEDE, FILE_CREATE, FILE_OVERWRITE_IF] {
            assert_eq!(open(written), (true, false), "{written}");
        }
        assert_eq!(open(1), (false, false), "FILE_OPEN");

        // The path's opens, writes and removals, each table's in two orders.
        let opens = [
            (t0 - 9_000, EARLIER),
            (t0 - 400, EARLIER),
            (t0, SHELL),
            (t0 + 6_000, LATER),
        ];
        let table = |records: &[(u64, u32)], reversed: bool| {
            let mut table = PathActorRecords::default();
            let mut records = records.to_vec();
            if reversed {
                records.reverse();
            }
            for (at, pid) in records {
                table.push(at, pid);
            }
            table
        };
        for reversed in [false, true] {
            let asked = table(&opens, reversed);
            let removals = table(&[(t0 - 20, REMOVER), (t0 + 9_000, REMOVER)], reversed);
            let behind = |event_ms: u64, writes: &[(u64, u32)]| {
                let writes = table(writes, reversed);
                creation_or_write(
                    creation_behind(&asked, Some(&removals), event_ms, |pid| *pid, |_| true),
                    writes.explaining(event_ms, |_| true),
                    |record| record.at_ms,
                )
                .map(|record| record.actor)
            };
            let before = (t0 - 399, EARLIER);
            // Notified 2 ms after the open, or handled late.
            for event_ms in [t0 + 2, t0 + 900] {
                assert_eq!(behind(event_ms, &[]), Some(SHELL));
                assert_eq!(behind(event_ms, &[before]), Some(SHELL), "stale write");
                assert_eq!(
                    behind(event_ms, &[before, (t0 + 6_001, LATER)]),
                    Some(SHELL)
                );
            }
            // A program that writes the new file at once stays its writer.
            assert_eq!(behind(t0 + 2, &[before, (t0 + 9, LATER)]), Some(LATER));
            assert_eq!(behind(t0 + 2, &[(t0 + 120, LATER)]), Some(SHELL));
            // Without the open, as before: a write that explains it or none.
            let nothing = PathActorRecords::<u32>::default();
            assert!(
                creation_behind(&nothing, Some(&removals), t0 + 2, |pid| *pid, |_| true).is_none()
            );
        }
    }

    /// No process is named where the opens do not tell which one found no
    /// file.
    #[test]
    fn a_creation_that_cannot_be_told_has_no_creator() {
        let t0 = 1_798_594_270_000u64;
        let creator = |opens: &[(u64, u32)], removed: &[u64], event_ms: u64| {
            let (mut asked, mut removals) =
                (PathActorRecords::default(), PathActorRecords::default());
            opens.iter().for_each(|(at, pid)| asked.push(*at, *pid));
            removed.iter().for_each(|at| removals.push(*at, 1));
            creation_behind(&asked, Some(&removals), event_ms, |pid| *pid, |_| true)
                .map(|record| (record.at_ms, record.actor))
        };
        assert_eq!(creator(&[(t0, 7)], &[], t0 + 3), Some((t0, 7)));
        // The same process twice: the first open is the one.
        assert_eq!(creator(&[(t0, 7), (t0 + 2, 7)], &[], t0 + 3), Some((t0, 7)));
        // Two processes: the first can have been refused.
        assert_eq!(creator(&[(t0, 7), (t0 + 2, 8)], &[], t0 + 3), None);
        // Before the removal, long before the event, after the event.
        assert_eq!(creator(&[(t0, 7)], &[t0 + 1], t0 + 3), None);
        let old = t0 + RECORD_DELIVERY_WINDOW_MS + 1;
        assert_eq!(creator(&[(t0, 7)], &[], old), None);
        let late = t0 + 3 + EVENT_TIME_SLACK_MS + 1;
        assert_eq!(creator(&[(late, 7)], &[], t0 + 3), None);
        // A removal after the event is another file's end.
        assert_eq!(creator(&[(t0, 7)], &[t0 + 20], t0 + 3), Some((t0, 7)));
        // More opens than are kept: one of another process can be gone.
        let many: Vec<(u64, u32)> = (0..=ACTOR_RECORDS_PER_PATH as u64)
            .map(|n| (t0 + n, 7))
            .collect();
        assert_eq!(creator(&many, &[], t0 + 20), None);
        // The table's age limit.
        let mut asked = PathActorRecords::default();
        asked.push(t0, 7u32);
        assert!(creation_behind(&asked, None, t0 + 3, |pid| *pid, |_| false).is_none());
    }

    /// A record the kernel saw after the event never explains it, and the
    /// operation nearest before the event wins over the latest one (measured
    /// on Windows Server 2025: the event at 00:10:18.366, its own write 23 ms
    /// before, another process's write 356 ms after).
    #[test]
    fn a_record_written_after_the_event_does_not_explain_it() {
        let event_ms = 1_795_479_018_366u64;
        assert!(!record_explains_event(event_ms + 356, event_ms));
        assert!(record_explains_event(event_ms - 23, event_ms));
        assert!(record_explains_event(
            event_ms + EVENT_TIME_SLACK_MS,
            event_ms
        ));
        assert!(!record_explains_event(
            event_ms + EVENT_TIME_SLACK_MS + 1,
            event_ms
        ));

        let mut records: PathActorRecords<u32> = PathActorRecords::default();
        // Delivered out of order: the later write first.
        records.push(event_ms + 356, 6896);
        records.push(event_ms - 23, 1848);
        records.push(event_ms - 6_000, 777);
        assert_eq!(
            records.explaining(event_ms, |_| true).map(|r| r.actor),
            Some(1848)
        );
        assert_eq!(records.latest(|_| true).map(|r| r.actor), Some(6896));
        // Within the clock slack the event's own write still explains it;
        // just beyond it, the older one does.
        assert_eq!(
            records
                .explaining(event_ms - 23 - EVENT_TIME_SLACK_MS - 1, |_| true)
                .map(|r| r.actor),
            Some(777)
        );
        assert!(records
            .explaining(event_ms - 6_000 - EVENT_TIME_SLACK_MS - 1, |_| true)
            .is_none());
        // The TTL decides which records exist at all.
        assert_eq!(
            records
                .explaining(event_ms, |pid| *pid != 1848)
                .map(|r| r.actor),
            Some(777)
        );
        assert!(records.has_actor(777, |pid| *pid, |_| true));
        assert!(!records.has_actor(5, |pid| *pid, |_| true));
        // Bounded: the oldest goes.
        for i in 0..(ACTOR_RECORDS_PER_PATH as u64 + 2) {
            records.push(event_ms + 1_000 + i, 1);
        }
        assert_eq!(records.len(), ACTOR_RECORDS_PER_PATH);
        assert!(records.explaining(event_ms, |_| true).is_none());
        assert!(records.retain(|_| false));
        assert!(records.is_empty());
    }

    /// An answer read when the event was handled is provisional when its
    /// record is older than the delivery window: the event's own operation
    /// may still be on its way.
    #[test]
    fn an_answer_older_than_the_delivery_window_is_provisional() {
        let event_ms = 1_000_000u64;
        assert!(!answer_is_provisional(event_ms - 10, event_ms));
        assert!(!answer_is_provisional(
            event_ms - RECORD_DELIVERY_WINDOW_MS,
            event_ms
        ));
        assert!(answer_is_provisional(
            event_ms - RECORD_DELIVERY_WINDOW_MS - 1,
            event_ms
        ));
        assert!(answer_is_provisional(event_ms - 6_000, event_ms));
    }

    /// The six-second case measured on Windows Server 2025, with the carry: a save leaves the
    /// saver's write on the store; another process rewrites the store in
    /// place six seconds later. When that modify is handled, only the
    /// carried write is delivered: the answer is the saver, provisional. Once
    /// the writer's own record is delivered it is the nearest before the
    /// event, and it is the answer.
    #[test]
    fn a_carried_write_never_answers_for_a_later_writer_once_delivered() {
        let writes: dashmap::DashMap<String, PathActorRecords<u32>> = dashmap::DashMap::new();
        let save = 1_795_453_011_000u64;
        writes
            .entry("c:/s/local state.tmp".to_string())
            .or_default()
            .push(save - 400, 3336);
        // Only the renamer's own write is carried.
        assert_eq!(
            carry_write_record(
                &writes,
                "c:/s/local state.tmp",
                "c:/s/local state",
                save,
                |_| true,
                |&actor| actor == 4242
            ),
            None
        );
        assert_eq!(
            carry_write_record(
                &writes,
                "c:/s/local state.tmp",
                "c:/s/local state",
                save,
                |_| true,
                |&actor| actor == 3336
            ),
            Some(save - 400)
        );
        assert_eq!(
            carry_write_record(
                &writes,
                "c:/s/local state",
                "c:/s/local state",
                save,
                |_| true,
                |_| true
            ),
            None
        );
        assert_eq!(
            carry_write_record(
                &writes,
                "c:/s/none",
                "c:/s/local state",
                save,
                |_| true,
                |_| true
            ),
            None
        );
        let lookup = |event_ms: u64| {
            writes
                .get("c:/s/local state")
                .and_then(|records| records.explaining(event_ms, |_| true).cloned())
        };
        // The trailing modify of the save is the saver's.
        assert_eq!(lookup(save + 1).map(|r| r.actor), Some(3336));
        // The in-place write six seconds later, handled before its record.
        let event_ms = save + 6_100;
        let answered = lookup(event_ms).expect("the carried write");
        assert_eq!(answered.actor, 3336);
        assert!(answer_is_provisional(answered.at_ms, event_ms));
        // Its record arrives.
        writes
            .entry("c:/s/local state".to_string())
            .or_default()
            .push(save + 6_080, 2868);
        let settled = lookup(event_ms).expect("the writer");
        assert_eq!(settled.actor, 2868);
        assert!(settled.at_ms > answered.at_ms);
        // The carried write still explains the save's own modify.
        assert_eq!(lookup(save + 1).map(|r| r.actor), Some(3336));
    }

    /// The file key and the paging bit, on the recorded shapes: a FileIo/
    /// FSControl and a FileIo/QueryInfo name their file object and key, a
    /// cached write is not paging, a flush is.
    #[test]
    fn reads_controls_and_queries_name_their_object_and_file_key() {
        const K: u64 = 0xffff_cf07_a2be_1b90;
        for opcode in [FILEIO_QUERY_INFO, FILEIO_FS_CONTROL] {
            let payload = rec_info(FO, K, 590_448);
            assert_eq!(
                decode(opcode, &payload, 8),
                Some(FileIoAction::Access { file_object: FO })
            );
            assert_eq!(file_key(opcode, &payload, 8), Some(K));
        }
        let read = rec_rw(FO, K, 0x0006_0900);
        assert_eq!(
            decode(FILEIO_READ, &read, 8),
            Some(FileIoAction::Access { file_object: FO })
        );
        assert_eq!(file_key(FILEIO_READ, &read, 8), Some(K));
        assert_eq!(file_key(FILEIO_CLEANUP, &rec_simple(FO, K), 8), Some(K));
        assert_eq!(
            file_key(FILEIO_RENAME_PATH, &rec_path_op(FO, K, 65, "x"), 8),
            Some(K)
        );
        // An open carries no key; a zero key is no key.
        assert_eq!(
            file_key(FILEIO_CREATE, &rec_open(FO, 0x0100_0000, "x"), 8),
            None
        );
        assert_eq!(file_key(FILEIO_CLEANUP, &rec_simple(FO, 0), 8), None);
    }

    /// Which operations write and which use a file object
    /// (`read_operation`). A paging write (`IoFlags` 0x43: a flush in its
    /// issuer's context; 0x03: the lazy writer) is an operation of its
    /// issuer through the object, and a table write when its object names a
    /// path, unless the System process issued it.
    #[test]
    fn the_reading_of_each_operation() {
        const WRITER: u32 = 3544;
        let read_as = |pid: u32, opcode: u8, payload: &[u8]| {
            read_operation(opcode, &decode(opcode, payload, 8).expect("decoded"), pid)
        };
        let read = |opcode: u8, payload: &[u8]| read_as(WRITER, opcode, payload);
        const K: u64 = 0xffff_cf07_a2be_1b90;
        // A creating open is a write of its path and makes the object the
        // opener's; a plain open only the latter.
        assert_eq!(
            read(FILEIO_CREATE, &rec_open(FO, 0x0200_0060, "x")),
            FileIoReading {
                object: Some((FO, ObjectUse::Open)),
                table_write: true
            }
        );
        assert_eq!(
            read(FILEIO_CREATE, &rec_open(FO, 0x0100_0060, "x")),
            FileIoReading {
                object: Some((FO, ObjectUse::Open)),
                table_write: false
            }
        );
        for io_flags in [0x0006_0a00u32, 0x0006_0043, 0x0006_0003, 0] {
            assert_eq!(
                read(FILEIO_WRITE, &rec_rw(FO, K, io_flags)),
                FileIoReading {
                    object: Some((FO, ObjectUse::Use)),
                    table_write: true
                },
                "IoFlags {io_flags:#x}"
            );
            // The System process's paging write is an operation of the
            // object and no one's write; its own write is recorded.
            assert_eq!(
                read_as(SYSTEM_PID, FILEIO_WRITE, &rec_rw(FO, K, io_flags)),
                FileIoReading {
                    object: Some((FO, ObjectUse::Use)),
                    table_write: io_flags & 2 == 0
                },
                "System, IoFlags {io_flags:#x}"
            );
        }
        assert_eq!(
            read(FILEIO_CLEANUP, &rec_simple(FO, K)).object,
            Some((FO, ObjectUse::Cleanup))
        );
        assert_eq!(
            read(FILEIO_CLOSE, &rec_simple(FO, K)).object,
            Some((FO, ObjectUse::Close))
        );
        for (opcode, payload) in [
            (FILEIO_READ, rec_rw(FO, K, 0x0006_0900)),
            (FILEIO_QUERY_INFO, rec_info(FO, K, 5)),
            (FILEIO_FS_CONTROL, rec_info(FO, K, 590_448)),
            (FILEIO_SET_INFO, rec_info(FO, K, 4)),
            (FILEIO_SET_INFO, rec_info(FO, K, 20)),
            (FILEIO_DELETE, rec_info(FO, K, 13)),
            (FILEIO_RENAME, rec_info(FO, K, 10)),
            (FILEIO_RENAME_PATH, rec_path_op(FO, K, 65, "y")),
            (FILEIO_DELETE_PATH, rec_path_op(FO, K, 64, "y")),
        ] {
            assert_eq!(
                read(opcode, &payload),
                FileIoReading {
                    object: Some((FO, ObjectUse::Use)),
                    table_write: false
                },
                "opcode {opcode}"
            );
        }
    }

    /// Measured on Windows Server 2025: a process writes a store through a
    /// mapped view and flushes it, sets the file's last-write time through
    /// its handle, closes that handle and keeps a second one. The antivirus
    /// engine then issues its control and queries through the closed
    /// handle's object, and both hold the file when the timestamp change is
    /// notified. The process opened the file and operated through its own
    /// object: it is no guess, whatever it wrote and however. The engine
    /// used only that process's object, after its last handle closed: it
    /// is. Addresses, classes, flags and the order are the recorded ones;
    /// times are microseconds from the first open.
    #[test]
    fn a_holder_that_used_the_file_through_its_own_object_is_not_a_guess() {
        const ACTOR: u32 = 6388;
        const ENGINE: u32 = 3368;
        const SYSTEM: u32 = 4;
        const HELD: u64 = 0xffff_880d_b452_8940;
        const FIRST: u64 = 0xffff_880d_b452_dc10;
        const STREAM: u64 = 0xffff_880d_b4b3_73a0;
        const K: u64 = 0xffff_cf07_a2e3_2710;
        let store =
            r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let t0_us = 1_795_507_136_725_011u64;
        let mut replay = Replay::new();
        // The lazy writer used the file's stream object six seconds before,
        // when nothing had named the file's key yet.
        replay.apply(
            SYSTEM,
            t0_us - 6_054_790,
            FILEIO_WRITE,
            &rec_rw(STREAM, K, 0x0006_0003),
        );
        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            (ACTOR, 0, FILEIO_CREATE, rec_open(HELD, 0x0100_0060, store)),
            (
                ACTOR,
                43,
                FILEIO_CREATE,
                rec_open(FIRST, 0x0100_0060, store),
            ),
            (ACTOR, 66, FILEIO_QUERY_INFO, rec_info(FIRST, K, 5)),
            (ACTOR, 83, FILEIO_QUERY_INFO, rec_info(FIRST, K, 5)),
            // FlushViewOfFile: a paging write in the actor's context,
            // through the stream object.
            (ACTOR, 112, FILEIO_WRITE, rec_rw(STREAM, K, 0x0006_0043)),
            // SetFileTime, then the first handle is closed.
            (ACTOR, 2_229, FILEIO_SET_INFO, rec_info(FIRST, K, 4)),
            (ACTOR, 2_275, FILEIO_QUERY_INFO, rec_info(FIRST, K, 34)),
            (ACTOR, 2_289, FILEIO_CLEANUP, rec_simple(FIRST, K)),
            // The engine, 0.58 ms after the close, through that object.
            (
                ENGINE,
                2_865,
                FILEIO_FS_CONTROL,
                rec_info(FIRST, K, 590_448),
            ),
            (ENGINE, 2_872, FILEIO_QUERY_INFO, rec_info(FIRST, K, 5)),
            (ENGINE, 3_869, FILEIO_QUERY_INFO, rec_info(FIRST, K, 22)),
            (
                SYSTEM,
                8_437,
                FILEIO_FS_CONTROL,
                rec_info(FIRST, K, 590_448),
            ),
            (SYSTEM, 8_442, FILEIO_CLOSE, rec_simple(FIRST, K)),
        ];
        for (pid, at, opcode, payload) in &events {
            replay.apply(*pid, t0_us + at, *opcode, payload);
        }
        // The timestamp change is notified while both hold the file.
        let probe_ms = (t0_us + 3_000) / 1_000;
        assert_eq!(
            replay.standing(store, ACTOR, probe_ms),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.standing(store, ENGINE, probe_ms),
            HolderStanding::AnothersObject
        );
        assert_eq!(
            replay.standing(store, 4321, probe_ms),
            HolderStanding::Unseen
        );
        // The flush reached no table: its object names no path.
        assert!(replay.writes.is_empty());
        // The handle whose close set the notification off was the actor's.
        assert_eq!(replay.closer(store, probe_ms), Some(ACTOR));
        // Four seconds later the actor closes the handle it kept: it still
        // held the file through its own object until then.
        replay.apply(
            ACTOR,
            t0_us + 4_002_524,
            FILEIO_CLEANUP,
            &rec_simple(HELD, K),
        );
        replay.apply(ACTOR, t0_us + 4_002_547, FILEIO_CLOSE, &rec_simple(HELD, K));
        assert_eq!(
            replay.standing(store, ACTOR, probe_ms),
            HolderStanding::OwnObject
        );
    }

    /// A handle older than the session: the session never saw it opened, so
    /// its object names no path, and the operations through it wait for the
    /// file's key to be named. The monitor's own probe of the file names it
    /// (its open gives the path, its query and close carry the key), and
    /// the engine that scanned the file through the writer's object is then
    /// known to hold it through another's object. Until the key is named
    /// nothing is known, and the engine reads as never seen.
    #[test]
    fn the_monitors_probe_names_the_file_behind_a_handle_older_than_the_session() {
        const WRITER: u32 = 7040;
        const ATTACKER: u32 = 5512;
        const ENGINE: u32 = 3408;
        const SYSTEM: u32 = 4;
        const OLD: u64 = 0xffff_880d_b4f9_1110;
        const OLD_TOO: u64 = 0xffff_880d_b4f9_2220;
        const PROBE: u64 = 0xffff_880d_b4f9_3330;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let store =
            r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let t0_us = 1_795_491_181_000_000u64;
        let probe_ms = (t0_us + 1_500) / 1_000;
        let mut replay = Replay::new();
        let before: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            // The writer writes through its old handle and closes it.
            (WRITER, 0, FILEIO_WRITE, rec_rw(OLD, K, 0x0006_0a00)),
            (WRITER, 120, FILEIO_CLEANUP, rec_simple(OLD, K)),
            // The engine scans through the closed handle's object.
            (ENGINE, 700, FILEIO_FS_CONTROL, rec_info(OLD, K, 590_448)),
            (ENGINE, 707, FILEIO_QUERY_INFO, rec_info(OLD, K, 5)),
            // Another process works through an old handle of its own.
            (ATTACKER, 900, FILEIO_SET_INFO, rec_info(OLD_TOO, K, 4)),
        ];
        for (pid, at, opcode, payload) in &before {
            replay.apply(*pid, t0_us + at, *opcode, payload);
        }
        assert!(replay.writes.is_empty(), "the old object names no path");
        assert_eq!(
            replay.standing(store, ENGINE, probe_ms),
            HolderStanding::Unseen
        );
        // The monitor probes the file: open, query, close.
        let probe: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            (
                MONITOR,
                1_500,
                FILEIO_CREATE,
                rec_open(PROBE, 0x0120_0000, store),
            ),
            (MONITOR, 1_520, FILEIO_QUERY_INFO, rec_info(PROBE, K, 47)),
            (MONITOR, 1_560, FILEIO_CLEANUP, rec_simple(PROBE, K)),
            (MONITOR, 1_570, FILEIO_CLOSE, rec_simple(PROBE, K)),
            (ENGINE, 1_700, FILEIO_QUERY_INFO, rec_info(OLD, K, 22)),
            (SYSTEM, 5_400, FILEIO_CLOSE, rec_simple(OLD, K)),
        ];
        for (pid, at, opcode, payload) in &probe {
            replay.apply(*pid, t0_us + at, *opcode, payload);
        }
        assert_eq!(
            replay.standing(store, ENGINE, probe_ms),
            HolderStanding::AnothersObject
        );
        // The pair that must hold together: a process working through an
        // old handle of its own is the first user of its object, not a
        // guess, once the probe has named the file.
        assert_eq!(
            replay.standing(store, ATTACKER, probe_ms),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.standing(store, WRITER, probe_ms),
            HolderStanding::OwnObject
        );
        // The monitor is nobody's holder, and its object is not recorded.
        assert_eq!(
            replay.standing(store, MONITOR, probe_ms),
            HolderStanding::Unseen
        );
        let record = replay.access_table.get(&Replay::key(store)).expect("named");
        assert!(record.object(PROBE, t0_us + 1_520).is_none());
        assert_eq!(record.len(), 2);
        drop(record);
        // The handle whose close preceded the notification was the writer's.
        assert_eq!(replay.closer(store, probe_ms), Some(WRITER));
    }

    /// A process that operates through another process's object while a
    /// handle to it is open has a handle of its own to it, duplicated or
    /// inherited: it is not a guess. Only operations after the object's
    /// last handle closed come from a kernel reference.
    #[test]
    fn a_handle_to_anothers_object_is_a_handle_of_ones_own() {
        const OWNER: u32 = 2001;
        const OTHER: u32 = 2002;
        const ENGINE: u32 = 3264;
        const K: u64 = 0xffff_cf07_a2e5_9990;
        let store =
            r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let t0_us = 1_795_491_500_000_000u64;
        let mut replay = Replay::new();
        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            (OWNER, 0, FILEIO_CREATE, rec_open(FO, 0x0100_0060, store)),
            // The other process, through a handle to the same object.
            (OTHER, 900, FILEIO_SET_INFO, rec_info(FO, K, 4)),
            // The owner closes its handle; the other one closes the last.
            (OTHER, 5_000, FILEIO_CLEANUP, rec_simple(FO, K)),
            (ENGINE, 5_600, FILEIO_FS_CONTROL, rec_info(FO, K, 590_448)),
            (ENGINE, 5_610, FILEIO_QUERY_INFO, rec_info(FO, K, 5)),
            // Pages it dirtied go out in its context after the close: its
            // first operation, through a handle, is what counts.
            (OTHER, 5_700, FILEIO_WRITE, rec_rw(FO, K, 0x0006_0043)),
        ];
        for (pid, at, opcode, payload) in &events {
            replay.apply(*pid, t0_us + at, *opcode, payload);
        }
        let probe_ms = (t0_us + 6_000) / 1_000;
        assert_eq!(
            replay.standing(store, OWNER, probe_ms),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.standing(store, OTHER, probe_ms),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.standing(store, ENGINE, probe_ms),
            HolderStanding::AnothersObject
        );
        assert_eq!(replay.closer(store, probe_ms), Some(OTHER));
        // A process whose only operation is closing the last handle held one.
        let mut replay = Replay::new();
        replay.apply(
            OWNER,
            t0_us,
            FILEIO_CREATE,
            &rec_open(FO, 0x0100_0060, store),
        );
        replay.apply(OTHER, t0_us + 5_000, FILEIO_CLEANUP, &rec_simple(FO, K));
        assert_eq!(
            replay.standing(store, OTHER, probe_ms),
            HolderStanding::OwnObject
        );
        // Without a close of the last handle nothing shows a kernel
        // reference: a second user stays measured.
        let mut replay = Replay::new();
        replay.apply(
            OWNER,
            t0_us,
            FILEIO_CREATE,
            &rec_open(FO, 0x0100_0060, store),
        );
        replay.apply(ENGINE, t0_us + 900, FILEIO_QUERY_INFO, &rec_info(FO, K, 5));
        assert_eq!(
            replay.standing(store, ENGINE, probe_ms),
            HolderStanding::OwnObject
        );
    }

    /// A process that opened the file after a notification had arrived did
    /// not raise it, as the session reads its operations; asked about an
    /// event of its own time, the same process holds the file through an
    /// object of its own. While the record may lack operations on the file
    /// since the second before the event, it keeps its standing.
    #[test]
    fn a_process_that_opened_the_file_since_did_not_raise_the_event() {
        const BROWSER: u32 = 16_844;
        const SCANNER: u32 = 3_584;
        const K: u64 = 0xffff_cf07_a2e5_4410;
        const SCANNED: u64 = 0xffff_880d_b4f9_4440;
        let store =
            r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let t0_us = 1_795_491_700_000_000u64;
        let mut replay = Replay::new();
        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            (BROWSER, 0, FILEIO_CREATE, rec_open(FO, 0x0100_0060, store)),
            (BROWSER, 900, FILEIO_CLEANUP, rec_simple(FO, K)),
            (BROWSER, 950, FILEIO_CLOSE, rec_simple(FO, K)),
            // 0.35 s later, through an open of its own.
            (
                SCANNER,
                350_000,
                FILEIO_CREATE,
                rec_open(SCANNED, 0x0100_0060, store),
            ),
            (SCANNER, 350_040, FILEIO_QUERY_INFO, rec_info(SCANNED, K, 5)),
        ];
        for (pid, at, opcode, payload) in &events {
            replay.apply(*pid, t0_us + at, *opcode, payload);
        }
        let ms = |at_us: u64| (t0_us + at_us) / 1_000;
        let (event, listed) = (ms(2_000), ms(514_000));
        let standing = |event_ms: u64| replay.standing_for(store, SCANNER, event_ms, listed);
        assert_eq!(standing(event), HolderStanding::OpenedAfter);
        assert!(holder_is_a_guess(standing(event), false));
        // The write table names it: it wrote the file.
        assert!(!holder_is_a_guess(standing(event), true));
        assert_eq!(standing(ms(360_000)), HolderStanding::OwnObject);
        assert_eq!(standing(ms(301_000)), HolderStanding::OwnObject, "slack");
        assert_eq!(replay.arbitrated(store, event, None), Some((BROWSER, true)));

        let now = std::time::Instant::now();
        let op = |pid: u32, object: u64, kind: ObjectUse, at_us: u64| FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        let s = 1_000_000u64;
        let mut file = PathAccesses::default();
        file.note(&op(SCANNER, SCANNED, ObjectUse::Open, 12 * s));
        let at = |file: &PathAccesses| {
            file.standing_for_event(SCANNER, 10 * s, 13 * s, 50_000, s, |_| true)
        };
        assert_eq!(at(&file), HolderStanding::OpenedAfter);
        // An object it used long before, its handle closed but a view of it
        // possibly alive: the kernel still holds the object.
        file.note(&op(SCANNER, FO, ObjectUse::Open, 2 * s));
        file.note(&op(SCANNER, FO, ObjectUse::Cleanup, 3 * s));
        assert_eq!(at(&file), HolderStanding::OwnObject);
        file.note(&op(SCANNER, FO, ObjectUse::Close, 3 * s + 10));
        assert_eq!(at(&file), HolderStanding::OpenedAfter);
        file.mark_unsure(9 * s + 500_000, now);
        assert_eq!(at(&file), HolderStanding::OwnObject);

        // Opened, written, closed and opened again: its object was freed in
        // the second before the event, or before that.
        for (closed_us, expected) in [
            (10 * s - 2_000, HolderStanding::OwnObject),
            (9 * s, HolderStanding::OwnObject),
            (9 * s - 1, HolderStanding::OpenedAfter),
        ] {
            let mut file = PathAccesses::default();
            file.note(&op(SCANNER, FO, ObjectUse::Open, 7 * s));
            file.note(&op(SCANNER, FO, ObjectUse::Cleanup, closed_us - 10));
            file.note(&op(SCANNER, FO, ObjectUse::Close, closed_us));
            file.note(&op(SCANNER, SCANNED, ObjectUse::Open, 12 * s));
            assert_eq!(at(&file), expected, "{closed_us}");
        }

        // The record dropped what it held about the event, and holds the file
        // again when the holders are listed.
        let mut file = PathAccesses::default();
        file.forget(9 * s, now);
        file.note(&op(SCANNER, SCANNED, ObjectUse::Open, 12 * s));
        assert_eq!(at(&file), HolderStanding::OwnObject);

        // It used the file just before the event, and the bound on the
        // file's objects dropped that object: it keeps its standing. One
        // dropped that was gone before the window says nothing.
        for (closed_us, expected) in [
            (10 * s - 2_000, HolderStanding::OwnObject),
            (8 * s, HolderStanding::OpenedAfter),
        ] {
            let mut file = PathAccesses::default();
            file.note(&op(SCANNER, FO, ObjectUse::Open, 7 * s));
            file.note(&op(SCANNER, FO, ObjectUse::Close, closed_us));
            for i in 0..OBJECTS_PER_PATH as u64 {
                file.note(&op(SCANNER, 0x100 + i, ObjectUse::Open, 12 * s + i));
            }
            assert!(file.object(FO, 7 * s).is_none());
            assert_eq!(at(&file), expected, "{closed_us}");
        }
    }

    /// The object record: only an object that existed at the moment asked
    /// about counts, an open ends what its address named, operations read
    /// before their object's open join it, and the objects and their users
    /// are bounded.
    #[test]
    fn an_objects_users_are_read_over_its_lifetime() {
        let now = std::time::Instant::now();
        let op = |pid: u32, object: u64, kind: ObjectUse, at_us: u64| FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        const A: u32 = 11;
        const B: u32 = 12;
        const E: u32 = 13;
        let s = 1_000_000u64; // one second
        let fresh = |_| true;
        let mut file = PathAccesses::default();
        // A's object, used by the engine after its close, gone at 2 s.
        file.note(&op(A, FO, ObjectUse::Open, s));
        file.note(&op(A, FO, ObjectUse::Cleanup, s + 500));
        file.note(&op(E, FO, ObjectUse::Use, s + 900));
        file.note(&op(4, FO, ObjectUse::Close, 2 * s));
        assert_eq!(
            file.standing(E, s + 1_000, 0, fresh),
            HolderStanding::AnothersObject
        );
        assert_eq!(
            file.standing(A, s + 1_000, 0, fresh),
            HolderStanding::OwnObject
        );
        // Before the object existed, and after it was gone: not through it.
        assert_eq!(file.standing(A, s - 1, 0, fresh), HolderStanding::Unseen);
        assert_eq!(
            file.standing(E, 2 * s + 1, 0, fresh),
            HolderStanding::Unseen
        );
        // The asker's clock may be off by the slack.
        assert_eq!(
            file.standing(E, 2 * s + 1, 50_000, fresh),
            HolderStanding::AnothersObject
        );
        // Past the TTL the object says nothing.
        assert_eq!(
            file.standing(E, s + 1_000, 0, |_| false),
            HolderStanding::Unseen
        );
        // The closer: nearest before the moment, within the window.
        let closer = |at_us: u64| {
            file.closer(at_us, 0, s, None, fresh)
                .map(|closer| (closer.pid, closer.at_us))
        };
        assert_eq!(closer(s + 1_000), Some((A, s + 500)));
        assert_eq!(closer(s + 400), None, "not closed yet");
        assert_eq!(closer(3 * s), None, "too long before");

        // The address is reused: B opens a new object at it at 3 s, and an
        // operation of B was read before that open.
        file.note(&op(B, FO, ObjectUse::Use, 3 * s + 10));
        file.note(&op(B, FO, ObjectUse::Open, 3 * s));
        assert_eq!(file.len(), 2);
        let reused = file.object(FO, 3 * s + 10).expect("the new object");
        assert_eq!(reused.opener, Some(B));
        assert_eq!(reused.owner(), Some(B));
        assert_eq!(
            file.standing(B, 3 * s + 20, 0, fresh),
            HolderStanding::OwnObject
        );
        // An operation of the first object read late still joins it.
        file.note(&op(E, FO, ObjectUse::Use, s + 950));
        assert_eq!(file.object(FO, s + 950).expect("the first").users.len(), 3);
        // An open at a live address ends what was there (its close missed).
        file.note(&op(A, FO, ObjectUse::Open, 4 * s));
        assert_eq!(file.len(), 3);
        assert_eq!(
            file.object(FO, 3 * s + 500).expect("B's").closed_at_us,
            Some(4 * s)
        );
        assert_eq!(
            file.standing(B, 4 * s + 10, 0, fresh),
            HolderStanding::Unseen
        );

        // An object nobody opened belongs to the first seen using it, by
        // kernel time, in whatever order the operations were read.
        let mut old = PathAccesses::default();
        old.note(&op(E, 0x77, ObjectUse::Use, s + 700));
        old.note(&op(A, 0x77, ObjectUse::Cleanup, s + 120));
        old.note(&op(A, 0x77, ObjectUse::Use, s));
        assert_eq!(old.object(0x77, s).expect("one object").owner(), Some(A));
        assert_eq!(
            old.standing(E, s + 800, 0, fresh),
            HolderStanding::AnothersObject
        );

        // Bounded: the users of one object, and the objects of one file (a
        // closed object goes before an open one).
        let mut crowded = PathAccesses::default();
        crowded.note(&op(A, FO, ObjectUse::Open, s));
        for pid in 0..(OBJECT_USERS_MAX as u32 + 4) {
            crowded.note(&op(100 + pid, FO, ObjectUse::Use, s + 1));
        }
        assert_eq!(crowded.object(FO, s).unwrap().users.len(), OBJECT_USERS_MAX);
        let mut many = PathAccesses::default();
        many.note(&op(A, 1, ObjectUse::Open, s));
        many.note(&op(B, 2, ObjectUse::Open, s));
        many.note(&op(B, 2, ObjectUse::Close, s + 5));
        for i in 0..(OBJECTS_PER_PATH as u64) {
            many.note(&op(E, 100 + i, ObjectUse::Open, 2 * s + i));
        }
        assert_eq!(many.len(), OBJECTS_PER_PATH);
        assert!(many.object(2, s).is_none(), "the closed one went first");
        assert!(
            many.object(1, s).is_none(),
            "then the one used least recently"
        );
        assert!(many.retain(|o| o.object == 0));
    }

    /// The closer of a modify notification, and when the session vouches
    /// for it. The shape is the one the cache scenario left on the runner: a
    /// process wrote the store and closed it (the record, 5.6 s before the
    /// event); a process holding a handle older than the session appended
    /// through it, which left no record, and closed it 0.3 ms before the
    /// notification; the engine queried the file through the closed object.
    #[test]
    fn the_closer_is_measured_only_when_its_close_is_the_last_after_the_record() {
        let now = std::time::Instant::now();
        let op = |pid: u32, object: u64, kind: ObjectUse, at_us: u64| FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        const RECORDED: u32 = 3456;
        const CLOSER: u32 = 1820;
        const ENGINE: u32 = 3324;
        const READER: u32 = 5100;
        const HOLDER: u32 = 6200;
        const SYSTEM: u32 = 4;
        let fresh = |_| true;
        let event_us = 1_795_596_284_758_000u64;
        let record_us = event_us - 5_600_000;
        let window_us = RECORD_DELIVERY_WINDOW_MS * 1_000;
        let slack_us = EVENT_TIME_SLACK_MS * 1_000;
        let base = || {
            let mut file = PathAccesses::default();
            // The recorded write and its close.
            file.note(&op(RECORDED, 0x10, ObjectUse::Open, record_us - 400));
            file.note(&op(RECORDED, 0x10, ObjectUse::Use, record_us));
            file.note(&op(RECORDED, 0x10, ObjectUse::Cleanup, record_us + 300));
            file.note(&op(ENGINE, 0x10, ObjectUse::Use, record_us + 900));
            file.note(&op(SYSTEM, 0x10, ObjectUse::Close, record_us + 4_000));
            // The handle older than the session: its append, its close.
            file.note(&op(CLOSER, 0x20, ObjectUse::Use, event_us - 9_000_000));
            file.note(&op(SYSTEM, 0x20, ObjectUse::Use, event_us - 8_000_000));
            file.note(&op(CLOSER, 0x20, ObjectUse::Cleanup, event_us - 300));
            // The engine's filter, through the closed object.
            file.note(&op(ENGINE, 0x20, ObjectUse::Use, event_us - 250));
            file.note(&op(ENGINE, 0x20, ObjectUse::Use, event_us - 200));
            file.note(&op(ENGINE, 0x20, ObjectUse::Close, event_us + 4_000));
            file
        };
        let closer = |file: &PathAccesses, after_us: Option<u64>| {
            file.closer(event_us, slack_us, window_us, after_us, fresh)
                .map(|closer| (closer.pid, closer.measured))
        };
        let after_record = Some(record_us);
        assert_eq!(closer(&base(), after_record), Some((CLOSER, true)));
        assert_eq!(closer(&base(), None), Some((CLOSER, true)), "no record");

        // A second process's read-only close after it: the session cannot
        // tell whose close raised the notification.
        let mut file = base();
        file.note(&op(READER, 0x30, ObjectUse::Open, event_us - 280));
        file.note(&op(READER, 0x30, ObjectUse::Use, event_us - 270));
        file.note(&op(READER, 0x30, ObjectUse::Cleanup, event_us - 100));
        assert_eq!(closer(&file, after_record), Some((READER, false)));
        // Before it, after the record: two closers, a guess.
        let mut file = base();
        file.note(&op(READER, 0x30, ObjectUse::Open, event_us - 600_000));
        file.note(&op(READER, 0x30, ObjectUse::Cleanup, event_us - 500_000));
        assert_eq!(closer(&file, after_record), Some((CLOSER, false)));
        assert_eq!(closer(&file, None), Some((CLOSER, false)));
        // A close before the record, or before the window, does not count.
        let mut file = base();
        file.note(&op(READER, 0x30, ObjectUse::Open, event_us - 2_100_000));
        file.note(&op(READER, 0x30, ObjectUse::Cleanup, event_us - 2_000_000));
        assert_eq!(closer(&file, after_record), Some((CLOSER, true)));
        assert_eq!(closer(&file, None), Some((CLOSER, true)));
        let mut file = base();
        file.note(&op(READER, 0x30, ObjectUse::Open, event_us - 700_000));
        file.note(&op(READER, 0x30, ObjectUse::Cleanup, event_us - 600_000));
        assert_eq!(
            closer(&file, Some(event_us - 550_000)),
            Some((CLOSER, true)),
            "the reader closed before the record"
        );
        // Another process operating through a handle after the close, even
        // without closing it: the close is not the last operation.
        let mut file = base();
        file.note(&op(HOLDER, 0x40, ObjectUse::Open, event_us - 9_500_000));
        file.note(&op(HOLDER, 0x40, ObjectUse::Use, event_us - 100));
        assert_eq!(closer(&file, after_record), Some((CLOSER, false)));
        // The same process holding since before, with nothing after the
        // close: it does not count.
        let mut file = base();
        file.note(&op(HOLDER, 0x40, ObjectUse::Open, event_us - 9_500_000));
        file.note(&op(HOLDER, 0x40, ObjectUse::Use, event_us - 7_000_000));
        assert_eq!(closer(&file, after_record), Some((CLOSER, true)));
        // A process whose handle predates the session, seen only after the
        // close: the object has no close yet, so it is a handle's operation.
        let mut file = base();
        file.note(&op(HOLDER, 0x40, ObjectUse::Use, event_us - 150));
        assert_eq!(closer(&file, after_record), Some((CLOSER, false)));
        // The closer's own operations after its close do not count.
        let mut file = base();
        file.note(&op(CLOSER, 0x50, ObjectUse::Open, event_us - 120));
        file.note(&op(CLOSER, 0x50, ObjectUse::Use, event_us - 110));
        assert_eq!(closer(&file, after_record), Some((CLOSER, true)));
        // A close before the record that answered the event: a guess.
        assert_eq!(closer(&base(), Some(event_us - 200)), Some((CLOSER, false)));
        // Nobody closed the file within the window.
        assert_eq!(
            base().closer(event_us + 2 * window_us, slack_us, window_us, None, fresh),
            None
        );
        // The millisecond rule of the table-level reader: a close in the
        // record's own millisecond is not after it.
        let table = FileAccessTable::new("test_closer_ms");
        table.insert("c:/s/store".to_string(), base());
        let event_ms = event_us / 1_000;
        let closer_ms = (event_us - 300) / 1_000;
        let at = |after_ms: Option<u64>| {
            closer_at(&table, "c:/s/store", event_ms, after_ms, |_| true)
                .map(|closer| (closer.pid, closer.measured))
        };
        assert_eq!(at(Some(closer_ms - 1)), Some((CLOSER, true)));
        assert_eq!(at(Some(closer_ms)), Some((CLOSER, false)));
    }

    /// The session's high-water mark: an event of time `t` read means every
    /// event older than `t` less the slack was read, whatever the order the
    /// processors' buffers came in; an event is settled once the mark is
    /// past it.
    #[test]
    fn the_session_has_delivered_past_an_event_once_its_mark_is_past_it() {
        let mark = DeliveryMark::new();
        let event_ms = 1_795_596_284_758u64;
        assert_eq!(mark.through_ms(), None);
        assert!(!delivered_past(mark.through_ms(), event_ms));
        // An event read one flush period (a second) after it says nothing
        // about another processor's buffer: not delivered yet.
        mark.note(event_ms + 1_000);
        assert!(!delivered_past(mark.through_ms(), event_ms));
        mark.note(event_ms + 1_900);
        assert!(!delivered_past(mark.through_ms(), event_ms));
        mark.note(event_ms + SESSION_DELIVERY_SLACK_MS);
        assert!(
            !delivered_past(mark.through_ms(), event_ms),
            "the clock slack too"
        );
        mark.note(event_ms + SESSION_DELIVERY_SLACK_MS + EVENT_TIME_SLACK_MS);
        assert!(delivered_past(mark.through_ms(), event_ms));
        // An older event read later (another processor's buffer) does not
        // move it back.
        mark.note(event_ms - 1_500);
        assert_eq!(
            mark.through_ms(),
            Some(event_ms + EVENT_TIME_SLACK_MS),
            "kept"
        );
        // The clock stepped back: the mark follows.
        mark.note(event_ms - 60_000);
        assert_eq!(
            mark.through_ms(),
            Some(event_ms - 60_000 - SESSION_DELIVERY_SLACK_MS)
        );
        assert!(!delivered_past(mark.through_ms(), event_ms));
        assert!(!delivered_past(None, 0));
    }

    /// The access record's files: an operation on a key named later waits
    /// for it, an open is recorded under its path, a rename shown done moves
    /// the record with the file (both names unsure from the request to the
    /// decision), and the queue of unnamed operations is bounded: a key whose
    /// operations it dropped reads as unknown, not unseen.
    #[test]
    fn the_access_record_follows_the_file_and_waits_for_its_name() {
        let table = FileAccessTable::new("test_accesses");
        let mut accesses = FileAccesses::new(16, std::time::Duration::from_secs(120));
        let now = std::time::Instant::now();
        let s = 1_000_000u64;
        let at_ms = |at_us: u64| at_us / 1_000;
        let standing = |path: &str, pid: u32, at_us: u64| {
            holder_standing(&table, path, pid, at_ms(at_us), at_ms(at_us), |_| true)
        };
        let observe = |accesses: &mut FileAccesses,
                       pid: Option<u32>,
                       object: Option<(u64, ObjectUse)>,
                       key: Option<u64>,
                       named: Option<&str>,
                       at_us: u64| {
            accesses.observe(
                pid,
                object,
                key,
                named.map(str::to_string),
                at_us,
                now,
                &table,
            );
        };
        // The engine's control is read before anything names the file.
        observe(
            &mut accesses,
            Some(1840),
            Some((FO, ObjectUse::Cleanup)),
            Some(7),
            None,
            s,
        );
        observe(
            &mut accesses,
            Some(3264),
            Some((FO, ObjectUse::Use)),
            Some(7),
            None,
            s + 600,
        );
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 1_000),
            HolderStanding::Unseen
        );
        assert_eq!(accesses.path_of(7), None);
        // The monitor's own event names it, and is no operation itself.
        observe(
            &mut accesses,
            None,
            Some((0x99, ObjectUse::Cleanup)),
            Some(7),
            Some("c:/s/a.tmp"),
            0,
        );
        assert_eq!(accesses.path_of(7), Some("c:/s/a.tmp"));
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 1_000),
            HolderStanding::AnothersObject
        );
        assert_eq!(
            standing("c:/s/a.tmp", 1840, s + 1_000),
            HolderStanding::OwnObject
        );
        assert_eq!(table.get("c:/s/a.tmp").expect("named").len(), 1);
        // An open carries no key and is recorded under its path.
        observe(
            &mut accesses,
            Some(2222),
            Some((0x55, ObjectUse::Open)),
            None,
            Some("c:/s/a.tmp"),
            s + 700,
        );
        assert_eq!(
            standing("c:/s/a.tmp", 2222, s + 1_000),
            HolderStanding::OwnObject
        );
        // Neither a key nor a path: nothing to record.
        observe(
            &mut accesses,
            Some(2223),
            Some((0x56, ObjectUse::Open)),
            None,
            None,
            s + 700,
        );
        // A key that turns up under another name moves nothing: a gone
        // file's key goes to the next file.
        observe(
            &mut accesses,
            Some(2222),
            Some((0x57, ObjectUse::Use)),
            Some(7),
            Some("c:/s/other"),
            s + 750,
        );
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 1_000),
            HolderStanding::AnothersObject
        );
        assert_eq!(accesses.path_of(7), Some("c:/s/other"));
        // A rename asked 200 ms later moves nothing until it is shown done:
        // both names are unsure meanwhile, and the key keeps its name.
        accesses.rename_asked(
            7,
            "c:/s/a.tmp".to_string(),
            Some("c:/s/store".to_string()),
            s + 200_000,
            now,
            &table,
        );
        assert_eq!(
            standing("c:/s/store", 3264, s + 250_000),
            HolderStanding::Forgotten
        );
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 600),
            HolderStanding::AnothersObject
        );
        assert_eq!(accesses.path_of(7), Some("c:/s/other"));
        accesses.rename_resolved(
            &RenameOutcome {
                key: 7,
                from: "c:/s/a.tmp".to_string(),
                to: "c:/s/store".to_string(),
                at_us: s + 200_000,
                decided_us: s + 300_000,
                requester: 1840,
                carried_ms: None,
                decision: RenameDecision::Done,
            },
            now,
            &table,
        );
        assert_eq!(accesses.path_of(7), Some("c:/s/store"));
        assert_eq!(
            standing("c:/s/store", 3264, s + 600),
            HolderStanding::AnothersObject
        );
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 600),
            HolderStanding::Unseen,
            "the record moved with the file"
        );
        // Around the rename, both names stay unsure.
        assert_eq!(
            standing("c:/s/store", 3264, s + 250_000),
            HolderStanding::Forgotten
        );
        assert_eq!(
            standing("c:/s/a.tmp", 3264, s + 250_000),
            HolderStanding::Forgotten
        );
        let closer = closer_at(&table, "c:/s/store", at_ms(s + 250_000), None, |_| true)
            .expect("the close is in the window");
        assert_eq!((closer.pid, closer.at_us), (1840, s));
        assert!(!closer.measured, "the record may lack operations then");
        assert!(forgot_at(&table, "c:/s/store", at_ms(s + 250_000)));
        // A process the session never saw is unseen.
        assert_eq!(
            standing("c:/s/store", 4242, s + 600),
            HolderStanding::Unseen
        );
        // The queue of unnamed operations is bounded.
        for i in 0..(UNRESOLVED_ACCESSES_MAX as u64 + 5) {
            observe(
                &mut accesses,
                Some(1),
                Some((FO, ObjectUse::Use)),
                Some(1_000 + i),
                None,
                s,
            );
        }
        observe(&mut accesses, None, None, Some(1_000), Some("c:/s/b"), 0);
        assert_eq!(
            standing("c:/s/b", 1, s),
            HolderStanding::Forgotten,
            "evicted: unknown, not unseen"
        );
        assert!(forgot_at(&table, "c:/s/b", at_ms(s)));
        observe(&mut accesses, None, None, Some(1_010), Some("c:/s/c"), 0);
        assert_eq!(standing("c:/s/c", 1, s), HolderStanding::OwnObject, "kept");
    }

    /// The access record drops what is older than its TTL every
    /// `FILE_ACCESS_PRUNE_PERIOD`, not on every operation.
    #[test]
    fn the_access_record_is_pruned_by_time() {
        let table = FileAccessTable::new("test_prune");
        let mut accesses = FileAccesses::new(16, std::time::Duration::from_secs(1));
        let t0 = std::time::Instant::now();
        let open =
            |accesses: &mut FileAccesses, object: u64, path: &str, at: std::time::Instant| {
                accesses.observe(
                    Some(7),
                    Some((object, ObjectUse::Open)),
                    None,
                    Some(path.to_string()),
                    1,
                    at,
                    &table,
                );
            };
        open(&mut accesses, 1, "c:/s/a", t0);
        // Past the TTL, within the period: kept.
        open(
            &mut accesses,
            2,
            "c:/s/b",
            t0 + std::time::Duration::from_secs(2),
        );
        assert!(table.get("c:/s/a").is_some());
        // Past the period: what is older than the TTL goes.
        open(
            &mut accesses,
            3,
            "c:/s/c",
            t0 + FILE_ACCESS_PRUNE_PERIOD + std::time::Duration::from_secs(1),
        );
        assert!(table.get("c:/s/a").is_none());
        assert!(table.get("c:/s/b").is_none());
        assert!(table.get("c:/s/c").is_some());
    }

    fn bounded_op(
        object: u64,
        kind: ObjectUse,
        pid: u32,
        at_us: u64,
    ) -> (u64, ObjectUse, u32, u64) {
        (object, kind, pid, at_us)
    }

    fn store_is_sensitive(path: &str) -> AccessClass {
        if path.contains("/store") {
            AccessClass::Sensitive
        } else {
            AccessClass::Other
        }
    }

    /// A sensitive file is kept whole for [`SENSITIVE_FILE_PIN`] after its
    /// last operation, whatever newer sensitive files come: the record then
    /// holds more than its bound. Once the pin has ended, it is the first
    /// sensitive file to go.
    #[test]
    fn a_sensitive_file_is_kept_whole_until_its_pin_ends() {
        const WRITER: u32 = 1820;
        let table = FileAccessTable::new("test_pin");
        let mut accesses = FileAccesses::new(64, std::time::Duration::from_secs(40))
            .bounded(4, |_| AccessClass::Sensitive);
        let t0 = std::time::Instant::now();
        let s = 1_000_000_000u64;
        let open = |accesses: &mut FileAccesses, path: &str, object: u64, at_us: u64, at| {
            accesses.observe(
                Some(WRITER),
                Some((object, ObjectUse::Open)),
                None,
                Some(path.to_string()),
                at_us,
                at,
                &table,
            );
        };
        open(&mut accesses, "c:/u/store", 1, s, t0);
        // Twelve newer sensitive files within the pin: the store stays.
        for i in 1..=12u64 {
            let at = t0 + SENSITIVE_FILE_PIN - std::time::Duration::from_millis(100 - i);
            open(&mut accesses, &format!("c:/u/s{i}"), 10 + i, s + i, at);
        }
        assert_eq!(table.len(), 13, "pinned past the bound");
        assert_eq!(table.evictions(), (0, 0));
        assert_eq!(
            holder_standing(&table, "c:/u/store", WRITER, s / 1_000, s / 1_000, |_| true),
            HolderStanding::OwnObject
        );
        // One more as the store's pin ends: the store goes first, the files
        // still pinned stay.
        let at = t0 + SENSITIVE_FILE_PIN;
        open(&mut accesses, "c:/u/s13", 30, s + 13, at);
        assert_eq!(
            holder_standing(&table, "c:/u/store", WRITER, s / 1_000, s / 1_000, |_| true),
            HolderStanding::Forgotten
        );
        assert_eq!(table.evictions(), (1, 0));
        assert!(table.get("c:/u/s1").is_some_and(|r| r.len() == 1));
    }

    /// What the file monitor excludes (a browser's caches inside its
    /// sensitive profile) is never recorded: its opens make no record, its
    /// key is kept named so its operations are dropped rather than queued,
    /// and a burst of it cannot push a store out.
    #[test]
    fn the_access_record_skips_what_the_file_monitor_excludes() {
        let profile = "c:/users/u/appdata/local/google/chrome/user data";
        let cache = format!("{profile}/default/cache/cache_data");
        assert_eq!(
            access_class(&format!("{cache}/f_000001")),
            AccessClass::Excluded
        );
        // Excluded before sensitive.
        assert_eq!(
            access_class(&format!("{cache}/login data")),
            AccessClass::Excluded
        );
        assert_eq!(
            access_class(&format!("{profile}/default/login data")),
            AccessClass::Sensitive
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            access_class(&format!("{profile}/local state")),
            AccessClass::Sensitive
        );
        assert_eq!(
            access_class("c:/users/u/appdata/local/temp/x.tmp"),
            AccessClass::Other
        );
        // Any separator, any case.
        assert_eq!(
            access_class(
                r"C:\Users\U\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\F_1"
            ),
            AccessClass::Excluded
        );
        assert_eq!(
            access_class(r"c:\users\u\appdata\local\google\chrome\user data\default\login data"),
            AccessClass::Sensitive
        );

        const WRITER: u32 = 1820;
        const FLOOD: u32 = 6000;
        let table = FileAccessTable::new("test_excluded");
        let mut accesses =
            FileAccesses::new(64, std::time::Duration::from_secs(40)).bounded(8, access_class);
        let t0 = std::time::Instant::now();
        let s = 1_000_000_000u64;
        let store = format!("{profile}/default/login data");
        accesses.observe(
            Some(WRITER),
            Some((1, ObjectUse::Open)),
            None,
            Some(store.clone()),
            s,
            t0,
            &table,
        );
        // Past the store's pin, a burst in the cache: opens by path, then
        // operations by key.
        let later = t0 + SENSITIVE_FILE_PIN + std::time::Duration::from_secs(1);
        for i in 1..=40u64 {
            let path = format!("{cache}/f_{i:06}");
            accesses.observe(
                Some(FLOOD),
                Some((100 + i, ObjectUse::Open)),
                None,
                Some(path.clone()),
                s + 1_000 + i,
                later,
                &table,
            );
            accesses.observe(
                None,
                None,
                Some(1_000 + i),
                Some(path),
                s + 1_000 + i,
                later,
                &table,
            );
            accesses.observe(
                Some(FLOOD),
                Some((100 + i, ObjectUse::Use)),
                Some(1_000 + i),
                None,
                s + 2_000 + i,
                later,
                &table,
            );
        }
        assert_eq!(table.len(), 1, "only the store");
        assert!(accesses.unresolved.is_empty(), "nothing queued");
        assert_eq!(table.evictions(), (0, 0));
        assert_eq!(
            holder_standing(&table, &store, WRITER, s / 1_000, s / 1_000, |_| true),
            HolderStanding::OwnObject
        );
    }

    /// The record keeps at most its bound of files: past it, the files used
    /// least recently go, every file that is not sensitive before any
    /// sensitive one, and the passes run down to seven eighths of the bound.
    #[test]
    fn the_access_record_keeps_sensitive_files_while_others_remain() {
        let table = FileAccessTable::new("test_bound");
        let mut accesses = FileAccesses::new(64, std::time::Duration::from_secs(40))
            .bounded(8, store_is_sensitive);
        let t0 = std::time::Instant::now();
        let s = 1_000_000u64;
        let mut open = |path: &str, object: u64, i: u64| {
            let (object, kind, pid, at_us) = bounded_op(object, ObjectUse::Open, 7, s + i);
            accesses.observe(
                Some(pid),
                Some((object, kind)),
                None,
                Some(path.to_string()),
                at_us,
                t0 + std::time::Duration::from_millis(i),
                &table,
            );
        };
        // The store first, then a churn of temp files.
        open("c:/u/store", 1, 0);
        for i in 1..=40u64 {
            open(&format!("c:/u/temp/f{i}.o"), 100 + i, i);
            assert!(table.len() <= 8, "bounded: {}", table.len());
        }
        assert!(
            table.get("c:/u/store").is_some_and(|r| r.len() == 1),
            "kept"
        );
        assert!(table.get("c:/u/temp/f40.o").is_some(), "the newest kept");
        assert!(table.get("c:/u/temp/f1.o").is_none(), "the oldest gone");
        let stats = table.stats();
        assert_eq!(stats.evicted_sensitive, 0);
        assert_eq!(stats.evicted_other, 40 + 1 - stats.paths);
        assert_eq!(table.evictions(), (0, stats.evicted_other));
        // A pass runs down to seven eighths of the bound, not file by file.
        assert!(stats.evicted_other % 2 == 0, "{stats:?}");
    }

    /// Only sensitive files left: the oldest are dropped all the same, but a
    /// mark stays and reads as forgotten for the moments their objects
    /// covered. An engine that scanned the dropped file through the writer's
    /// object reads as forgotten, never as a holder never seen (a measured
    /// writer), and no closer is named; operations after the drop are read
    /// as before; the mark goes with the TTL.
    #[test]
    fn a_sensitive_file_the_bound_dropped_reads_as_forgotten() {
        const WRITER: u32 = 1820;
        const ENGINE: u32 = 3264;
        let table = FileAccessTable::new("test_forgotten");
        let ttl = std::time::Duration::from_secs(40);
        let mut accesses = FileAccesses::new(64, ttl).bounded(4, |_| AccessClass::Sensitive);
        let t0 = std::time::Instant::now();
        let s = 1_000_000_000u64;
        let note = |accesses: &mut FileAccesses,
                    pid: u32,
                    object: u64,
                    kind: ObjectUse,
                    path: &str,
                    at_us: u64,
                    at: std::time::Instant| {
            accesses.observe(
                Some(pid),
                Some((object, kind)),
                None,
                Some(path.to_string()),
                at_us,
                at,
                &table,
            );
        };
        // The store: the writer's open and close, the engine's scan through
        // the writer's object after it.
        note(
            &mut accesses,
            WRITER,
            1,
            ObjectUse::Open,
            "c:/u/store",
            s,
            t0,
        );
        note(
            &mut accesses,
            WRITER,
            1,
            ObjectUse::Cleanup,
            "c:/u/store",
            s + 300,
            t0,
        );
        note(
            &mut accesses,
            ENGINE,
            1,
            ObjectUse::Use,
            "c:/u/store",
            s + 900,
            t0,
        );
        let event_ms = (s + 1_000) / 1_000;
        let fresh = |_| true;
        assert_eq!(
            holder_standing(&table, "c:/u/store", ENGINE, event_ms, event_ms, fresh),
            HolderStanding::AnothersObject
        );
        assert!(closer_at(&table, "c:/u/store", event_ms, None, fresh).is_some());
        // Four more sensitive files push it out, once it is no longer
        // pinned.
        for i in 1..=4u64 {
            let at = t0 + SENSITIVE_FILE_PIN + std::time::Duration::from_millis(10 * i);
            note(
                &mut accesses,
                9,
                10 + i,
                ObjectUse::Open,
                &format!("c:/u/other{i}"),
                s + 2_000 + i,
                at,
            );
        }
        let stats = table.stats();
        assert!(stats.evicted_sensitive >= 1, "{stats:?}");
        assert_eq!(stats.evicted_other, 0);
        let standing = holder_standing(&table, "c:/u/store", ENGINE, event_ms, event_ms, fresh);
        assert_eq!(standing, HolderStanding::Forgotten);
        assert!(
            holder_is_a_guess(standing, false),
            "never a measured writer"
        );
        assert!(!holder_is_a_guess(standing, true), "a recorded write stays");
        assert_eq!(
            holder_standing(&table, "c:/u/store", WRITER, event_ms, event_ms, fresh),
            HolderStanding::Forgotten
        );
        assert_eq!(closer_at(&table, "c:/u/store", event_ms, None, fresh), None);
        // Operations after the drop: a later write, closed, scanned, read
        // as before once past the drop's reach.
        let later = s + 15_000_000;
        let at = t0 + SENSITIVE_FILE_PIN + std::time::Duration::from_secs(5);
        note(
            &mut accesses,
            WRITER,
            2,
            ObjectUse::Open,
            "c:/u/store",
            later,
            at,
        );
        note(
            &mut accesses,
            WRITER,
            2,
            ObjectUse::Cleanup,
            "c:/u/store",
            later + 300,
            at,
        );
        note(
            &mut accesses,
            ENGINE,
            2,
            ObjectUse::Use,
            "c:/u/store",
            later + 900,
            at,
        );
        let later_ms = (later + 1_000) / 1_000;
        assert_eq!(
            holder_standing(&table, "c:/u/store", ENGINE, later_ms, later_ms, fresh),
            HolderStanding::AnothersObject
        );
        // The mark goes with the TTL.
        let mut records = table.get("c:/u/store").expect("kept").clone();
        assert!(!records.prune(at + ttl, ttl) || records.forgotten.is_none());
        assert!(records.forgotten.is_none());
    }

    /// The named keys are bounded the same way: past the bound, the keys
    /// named least recently go, every key of a file that is not sensitive
    /// before any sensitive one.
    #[test]
    fn the_named_keys_keep_sensitive_files_while_others_remain() {
        let table = FileAccessTable::new("test_keys");
        let mut accesses = FileAccesses::new(8, std::time::Duration::from_secs(40))
            .bounded(1_000, store_is_sensitive);
        let t0 = std::time::Instant::now();
        accesses.learn(1, "c:/u/store".to_string(), 1, t0, &table);
        for i in 2..=40u64 {
            let at = t0 + std::time::Duration::from_millis(i);
            accesses.learn(i, format!("c:/u/temp/f{i}.o"), i, at, &table);
            assert!(accesses.key_paths.len() <= 8);
        }
        assert_eq!(accesses.path_of(1), Some("c:/u/store"));
        assert_eq!(accesses.path_of(40), Some("c:/u/temp/f40.o"));
        assert_eq!(accesses.path_of(2), None);
    }

    /// The kernel can reuse a gone file's key for a new file, which takes
    /// none of the old file's objects; a rename of the new file, once shown
    /// done, moves its own objects only, never the gone file's.
    #[test]
    fn a_reused_key_does_not_carry_a_gone_files_objects() {
        let table = FileAccessTable::new("test_reuse");
        let mut accesses = FileAccesses::new(64, std::time::Duration::from_secs(40));
        let now = std::time::Instant::now();
        let s = 1_000_000u64;
        let observe = |accesses: &mut FileAccesses,
                       pid: u32,
                       object: u64,
                       kind: ObjectUse,
                       named: &str,
                       at_us: u64| {
            accesses.observe(
                Some(pid),
                Some((object, kind)),
                Some(9),
                Some(named.to_string()),
                at_us,
                now,
                &table,
            );
        };
        // A temp file written, closed and deleted: every object closed.
        observe(&mut accesses, 5, 0x1, ObjectUse::Use, "c:/t/old.o", s);
        observe(
            &mut accesses,
            5,
            0x1,
            ObjectUse::Cleanup,
            "c:/t/old.o",
            s + 10,
        );
        observe(
            &mut accesses,
            5,
            0x1,
            ObjectUse::Close,
            "c:/t/old.o",
            s + 20,
        );
        // A new file at the reused address.
        observe(
            &mut accesses,
            6,
            0x2,
            ObjectUse::Use,
            "c:/t/new.o",
            s + 1_000,
        );
        assert_eq!(table.get("c:/t/new.o").map(|r| r.len()), Some(1));
        assert!(table.get("c:/t/old.o").is_some(), "left to its TTL");
        // The key under another name moves nothing by itself.
        observe(
            &mut accesses,
            6,
            0x3,
            ObjectUse::Use,
            "c:/t/other",
            s + 1_500,
        );
        assert_eq!(table.get("c:/t/new.o").map(|r| r.len()), Some(1));
        // A rename of the new file through its object, shown done: that
        // object goes to the new name; the gone file's stays where it was.
        accesses.rename_asked(
            9,
            "c:/t/new.o".to_string(),
            Some("c:/t/new.rlib".to_string()),
            s + 2_000,
            now,
            &table,
        );
        accesses.rename_resolved(
            &RenameOutcome {
                key: 9,
                from: "c:/t/new.o".to_string(),
                to: "c:/t/new.rlib".to_string(),
                at_us: s + 2_000,
                decided_us: s + 2_005,
                requester: 6,
                carried_ms: None,
                decision: RenameDecision::Done,
            },
            now,
            &table,
        );
        observe(
            &mut accesses,
            6,
            0x2,
            ObjectUse::Use,
            "c:/t/new.rlib",
            s + 2_010,
        );
        assert_eq!(table.get("c:/t/new.o").map(|r| r.len()), Some(0), "moved");
        assert_eq!(table.get("c:/t/new.rlib").map(|r| r.len()), Some(1));
        assert_eq!(table.get("c:/t/old.o").map(|r| r.len()), Some(1));
    }

    /// A service churning small files of its own outside the watched trees
    /// gets, from the kernel, the key a watched store's file had a moment
    /// before (the store's file gone), or the key the browser's next temp
    /// file gets (its own file gone). Its operations go through objects the
    /// session saw it open on its own files: they stay out of the store's
    /// record either way. Before 2.3.4 was released they were filed under
    /// the store by the key, and the service's close was named the store's
    /// writer for a save no record explained (the closer).
    #[test]
    fn a_service_s_own_files_at_a_reused_key_are_not_a_watched_store_s() {
        const SAVER: u32 = 3544;
        const SERVICE: u32 = 2092;
        // The saver's objects on the store and on its next temp file; the
        // service's objects on two of its own files.
        const A: u64 = 0xffff_880d_b4f9_8e70;
        const D: u64 = 0xffff_880d_b4f9_eaa0;
        const B: u64 = 0xffff_880d_b4fa_0b70;
        const C: u64 = 0xffff_880d_b4fa_17f0;
        // The store's key, reused by the service's first file; the service's
        // second file's key, reused by the saver's temp file.
        const K_STORE: u64 = 0xffff_cf07_a2e5_1710;
        const K_NEXT: u64 = 0xffff_cf07_a2de_9a10;
        let dir = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Profile 1\Sync Data";
        let store = format!(r"{dir}\Nigori.bin");
        let temp = format!(r"{dir}\C7E0.tmp");
        let own = r"\Device\HarddiskVolume3\ProgramData\Svc";
        let state1 = format!(r"{own}\state1.json");
        let state2 = format!(r"{own}\state2.json");
        let t0 = 1_796_402_858_000u64;

        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            // The store written in place and closed; its file is then gone
            // from memory and the kernel reuses its key.
            (SAVER, 0, FILEIO_CREATE, rec_open(A, 0x0100_0060, &store)),
            (SAVER, 1, FILEIO_WRITE, rec_rw(A, K_STORE, 0x0006_0a00)),
            (SAVER, 2, FILEIO_CLEANUP, rec_simple(A, K_STORE)),
            (SAVER, 3, FILEIO_CLOSE, rec_simple(A, K_STORE)),
            // The service's own file at the reused key.
            (
                SERVICE,
                200,
                FILEIO_CREATE,
                rec_open(B, 0x0500_0060, &state1),
            ),
            (SERVICE, 201, FILEIO_WRITE, rec_rw(B, K_STORE, 0x0006_0a00)),
            (SERVICE, 202, FILEIO_CLEANUP, rec_simple(B, K_STORE)),
            (SERVICE, 203, FILEIO_CLOSE, rec_simple(B, K_STORE)),
            // Another of its files, gone at once; the saver's temp file gets
            // its key.
            (
                SERVICE,
                500,
                FILEIO_CREATE,
                rec_open(C, 0x0500_0060, &state2),
            ),
            (SERVICE, 501, FILEIO_WRITE, rec_rw(C, K_NEXT, 0x0006_0a00)),
            (SERVICE, 502, FILEIO_CLEANUP, rec_simple(C, K_NEXT)),
            (SERVICE, 503, FILEIO_CLOSE, rec_simple(C, K_NEXT)),
            (SAVER, 600, FILEIO_CREATE, rec_open(D, 0x0500_0060, &temp)),
            (SAVER, 601, FILEIO_WRITE, rec_rw(D, K_NEXT, 0x0006_0a00)),
            (
                SAVER,
                602,
                FILEIO_RENAME_PATH,
                rec_path_op(D, K_NEXT, 10, &store),
            ),
            (SAVER, 603, FILEIO_CLEANUP, rec_simple(D, K_NEXT)),
            (SAVER, 604, FILEIO_CLOSE, rec_simple(D, K_NEXT)),
        ];
        let mut replay = Replay::new();
        replay.unrecorded = Some(r"\Device\HarddiskVolume3\ProgramData\");
        let apply_through = |replay: &mut Replay, until_ms: u64| {
            for (pid, at, opcode, payload) in events.iter().filter(|e| e.1 <= until_ms) {
                replay.apply(*pid, (t0 + at) * 1_000, *opcode, payload);
            }
        };
        apply_through(&mut replay, 203);
        // A modify of the store that no record explains: the last close of
        // the store within the window is the saver's own, measured.
        assert_eq!(
            replay.arbitrated(&store, t0 + 400, None),
            Some((SAVER, true)),
            "the service's close of its own file is not the store's"
        );
        assert_eq!(
            replay.standing(&store, SERVICE, t0 + 400),
            HolderStanding::Unseen
        );

        let mut replay = Replay::new();
        replay.unrecorded = Some(r"\Device\HarddiskVolume3\ProgramData\");
        apply_through(&mut replay, 604);
        // The temp file, now the store, holds the saver's objects only:
        // neither the service's object at the store's old key nor the one
        // whose operations waited for the key the temp file got.
        {
            let records = replay
                .access_table
                .get(&Replay::key(&store))
                .expect("the store's record");
            assert!(
                !records.objects.iter().any(|object| object.object == B),
                "filed under the key's last name"
            );
            assert!(
                !records.objects.iter().any(|object| object.object == C),
                "handed to the next file to name the key"
            );
            assert!(records
                .objects
                .iter()
                .all(|object| object.users.iter().all(|user| user.pid != SERVICE)));
        }
        // The rename onto the store is undecided: its record may lack the
        // temp file's operations since, so no holder stands measured and
        // the closer (the saver's earlier close of the store) is not
        // vouched for.
        assert_eq!(
            replay.standing(&store, SAVER, t0 + 620),
            HolderStanding::Forgotten
        );
        assert_eq!(
            replay.standing(&store, SERVICE, t0 + 620),
            HolderStanding::Forgotten
        );
        assert_eq!(
            replay.arbitrated(&store, t0 + 620, None),
            Some((SAVER, false))
        );
        assert!(replay.access_table.get(&Replay::key(&state1)).is_none());
        assert!(replay.access_table.get(&Replay::key(&state2)).is_none());
    }

    /// The other side of the rule above: a process that opens a watched
    /// store under another of its names (a hard link outside the watched
    /// trees) operates on the store itself, at the store's live key. While
    /// the store is shown to exist (its owner holds it open, as a browser
    /// holds its databases), the operations are the store's, and the
    /// process that wrote and closed it is its closer, measured: whether
    /// the store's key was already named, or named only later by the
    /// monitor's own probe (the owner's handle older than the session).
    #[test]
    fn a_store_written_under_another_of_its_names_keeps_its_writer() {
        const OWNER: u32 = 7160;
        const WRITER: u32 = 5312;
        // The owner's object on the store, the writer's object opened
        // through the link, the monitor's probe.
        const H: u64 = 0xffff_880d_b4f9_8e70;
        const L: u64 = 0xffff_880d_b4fa_0b70;
        const M: u64 = 0xffff_880d_b4fa_17f0;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let store = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies";
        let link = r"\Device\HarddiskVolume3\ProgramData\Cache\c.db";
        let t0 = 1_796_402_858_000u64;
        let through_the_link = |replay: &mut Replay| {
            for (pid, at, opcode, payload) in [
                (WRITER, 100, FILEIO_CREATE, rec_open(L, 0x0100_0060, link)),
                (WRITER, 101, FILEIO_WRITE, rec_rw(L, K, 0x0006_0a00)),
                (WRITER, 102, FILEIO_CLEANUP, rec_simple(L, K)),
                (WRITER, 103, FILEIO_CLOSE, rec_simple(L, K)),
            ] {
                replay.apply(pid, (t0 + at) * 1_000, opcode, &payload);
            }
        };

        // The owner opened the store during the session and holds it.
        let mut replay = Replay::new();
        replay.unrecorded = Some(r"\Device\HarddiskVolume3\ProgramData\");
        replay.apply(
            OWNER,
            t0 * 1_000,
            FILEIO_CREATE,
            &rec_open(H, 0x0100_0060, store),
        );
        replay.apply(
            OWNER,
            (t0 + 1) * 1_000,
            FILEIO_READ,
            &rec_rw(H, K, 0x0006_0a00),
        );
        through_the_link(&mut replay);
        assert_eq!(
            replay.arbitrated(store, t0 + 300, None),
            Some((WRITER, true))
        );
        assert_eq!(
            replay.standing(store, WRITER, t0 + 101),
            HolderStanding::OwnObject
        );

        // The owner's handle is older than the session: the key is named
        // by the monitor's probe after the write.
        let mut replay = Replay::new();
        replay.unrecorded = Some(r"\Device\HarddiskVolume3\ProgramData\");
        replay.apply(
            OWNER,
            (t0 + 1) * 1_000,
            FILEIO_READ,
            &rec_rw(H, K, 0x0006_0a00),
        );
        through_the_link(&mut replay);
        replay.apply(
            MONITOR,
            (t0 + 300) * 1_000,
            FILEIO_CREATE,
            &rec_open(M, 0x0100_0000, store),
        );
        replay.apply(
            MONITOR,
            (t0 + 301) * 1_000,
            FILEIO_QUERY_INFO,
            &rec_info(M, K, 5),
        );
        assert_eq!(
            replay.arbitrated(store, t0 + 400, None),
            Some((WRITER, true))
        );
    }

    /// An object a process opened while no watcher ran is not taken for one
    /// opened elsewhere once a watcher starts: a browser opens its databases
    /// when it starts and holds them, and a watcher starts when protection
    /// is turned on, or again after it was turned off. The object's
    /// operations and its close are the store's by its key, as those of an
    /// object older than the session. Taken for one opened elsewhere, they
    /// stayed out of the record for as long as the browser held the store:
    /// the browser's close was not there to be named, and the close of a
    /// process that had only read the store was named the closer of the
    /// browser's next write, measured.
    #[test]
    fn an_object_opened_before_the_roots_keeps_its_operations() {
        const OWNER: u32 = 7160;
        const READER: u32 = 5312;
        // The owner's object on the store, the reader's, the monitor's
        // probe.
        const H: u64 = 0xffff_880d_b4f9_8e70;
        const R: u64 = 0xffff_880d_b4fa_0b70;
        const M: u64 = 0xffff_880d_b4fa_17f0;
        const K: u64 = 0xffff_cf07_a2e5_1710;
        let store = r"\Device\HarddiskVolume3\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        let t0 = 1_796_402_858_000u64;
        // No watcher runs when the owner opens the store; one starts, and
        // its probe names the store's key.
        let opened_before_the_roots = |replay: &mut Replay| {
            replay.publish(false);
            replay.apply(
                OWNER,
                t0 * 1_000,
                FILEIO_CREATE,
                &rec_open(H, 0x0100_0060, store),
            );
            replay.apply(
                OWNER,
                (t0 + 1) * 1_000,
                FILEIO_READ,
                &rec_rw(H, K, 0x0006_0a00),
            );
            replay.publish(true);
            replay.apply(
                MONITOR,
                (t0 + 100) * 1_000,
                FILEIO_CREATE,
                &rec_open(M, 0x0100_0000, store),
            );
            replay.apply(
                MONITOR,
                (t0 + 101) * 1_000,
                FILEIO_QUERY_INFO,
                &rec_info(M, K, 5),
            );
        };

        // The owner writes the store and closes its handle: its close is
        // the store's, measured.
        let mut replay = Replay::new();
        opened_before_the_roots(&mut replay);
        for (at, opcode, payload) in [
            (200, FILEIO_WRITE, rec_rw(H, K, 0x0006_0a00)),
            (202, FILEIO_CLEANUP, rec_simple(H, K)),
            (203, FILEIO_CLOSE, rec_simple(H, K)),
        ] {
            replay.apply(OWNER, (t0 + at) * 1_000, opcode, &payload);
        }
        assert_eq!(
            replay.arbitrated(store, t0 + 300, None),
            Some((OWNER, true))
        );

        // The owner holds it; a process opens it on its path, reads it and
        // closes it, and the owner writes after that close. The reader's
        // close is not the write's: at most a guess.
        let mut replay = Replay::new();
        opened_before_the_roots(&mut replay);
        for (pid, at, opcode, payload) in [
            (READER, 150, FILEIO_CREATE, rec_open(R, 0x0100_0060, store)),
            (READER, 151, FILEIO_READ, rec_rw(R, K, 0x0006_0a00)),
            (READER, 152, FILEIO_CLEANUP, rec_simple(R, K)),
            (READER, 153, FILEIO_CLOSE, rec_simple(R, K)),
            (OWNER, 200, FILEIO_WRITE, rec_rw(H, K, 0x0006_0a00)),
        ] {
            replay.apply(pid, (t0 + at) * 1_000, opcode, &payload);
        }
        assert_eq!(
            replay.standing(store, OWNER, t0 + 200),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.arbitrated(store, t0 + 300, None),
            Some((READER, false)),
            "the reader's close named the writer of the owner's write"
        );
    }

    /// An object opened on a file no lookup asks about is known as such
    /// until it is freed (FileIo/Close), not at the close of its last handle
    /// (the object still takes operations then); an open at its address, of
    /// any file, says what the address is now, and a close of the address's
    /// previous object read after that open ends nothing.
    #[test]
    fn an_object_opened_elsewhere_is_known_until_freed_or_reopened() {
        let now = std::time::Instant::now();
        let mut objects = FileObjectPaths::new(16, std::time::Duration::from_secs(120));
        objects.opened(FO, "C:/w/a".to_string(), true, 1, now);
        objects.opened(FO, "C:/elsewhere/b".to_string(), false, 2, now);
        assert!(objects.opened_elsewhere(FO));
        assert_eq!(objects.path(FO), None);
        assert_eq!(objects.released_at(FO, Some(KEY), 3), ObjectName::Elsewhere);
        assert!(
            objects.opened_elsewhere(FO),
            "after the last handle's close"
        );
        assert_eq!(objects.name_at(FO, Some(KEY), 4), ObjectName::Elsewhere);
        objects.freed(FO, 5);
        assert!(!objects.opened_elsewhere(FO));
        assert_eq!(objects.name_at(FO, Some(KEY), 6), ObjectName::Unknown);
        objects.opened(FO, "C:/elsewhere/c".to_string(), false, 7, now);
        objects.opened(FO, "C:/w/d".to_string(), true, 8, now);
        assert!(!objects.opened_elsewhere(FO));
        assert_eq!(objects.path(FO), Some("C:/w/d".to_string()));
        // An open older than the close of its address, read after it, is
        // not the object the address holds.
        objects.freed(FO, 10);
        objects.opened(FO, "C:/w/late".to_string(), true, 9, now);
        assert_eq!(objects.path(FO), None);
        assert_eq!(objects.name_at(FO, Some(KEY), 9), ObjectName::Unknown);
        // A mark holds for the roots it was made against.
        objects.follow_roots(1);
        objects.opened(FO, "C:/elsewhere/e".to_string(), false, 11, now);
        objects.follow_roots(1);
        assert!(objects.opened_elsewhere(FO), "the same roots");
        objects.follow_roots(2);
        assert!(!objects.opened_elsewhere(FO), "marked against other roots");
        // The previous object's close, read after an open elsewhere at its
        // address, is not that object's.
        objects.opened(FO, "C:/elsewhere/f".to_string(), false, 20, now);
        objects.freed(FO, 19);
        assert!(objects.opened_elsewhere(FO), "the previous object's close");
        assert_eq!(objects.name_at(FO, Some(KEY), 21), ObjectName::Elsewhere);
        assert_eq!(objects.name_at(FO, Some(KEY), 19), ObjectName::Unknown);
        objects.freed(FO, 22);
        assert!(!objects.opened_elsewhere(FO), "its own close");
        // Bounded like the recorded objects.
        let mut objects = FileObjectPaths::new(10, std::time::Duration::from_secs(120));
        for i in 0..25u64 {
            objects.opened(i, format!("C:/elsewhere/{i}"), false, 0, now);
        }
        assert!(objects.elsewhere.len() <= 10);
        assert!(objects.opened_elsewhere(24), "the newest object kept");
        // So are the closes it keeps to tell a late open: the oldest close
        // goes first, without a pass over the whole table.
        for i in 0..25u64 {
            objects.freed(i, 1);
        }
        assert!(objects.freed.len() <= 10);
        assert!(objects.freed_order.len() <= 10);
        assert!(objects.freed.contains_key(&24), "the newest close kept");
        assert!(!objects.freed.contains_key(&0), "the oldest gone");
    }

    /// A file's records are allocated for what they hold: most hold one.
    #[test]
    fn a_files_records_hold_no_spare_room() {
        let mut records: PathActorRecords<u32> = PathActorRecords::default();
        records.push(5, 1);
        assert_eq!(records.records.capacity(), 1);
        records.push(6, 2);
        assert_eq!(records.records.capacity(), 2);
        let now = std::time::Instant::now();
        let mut file = PathAccesses::default();
        file.note(&FileOperation {
            pid: 1,
            object: 1,
            kind: ObjectUse::Open,
            at_us: 1,
            recorded_at: now,
        });
        file.note(&FileOperation {
            pid: 2,
            object: 1,
            kind: ObjectUse::Use,
            at_us: 2,
            recorded_at: now,
        });
        assert_eq!(file.objects.capacity(), 1);
        assert_eq!(file.objects[0].users.capacity(), 2);
    }

    /// An open under a root replaces what the address named; a close ends it.
    #[test]
    fn an_open_replaces_and_a_close_ends_an_entry() {
        let now = std::time::Instant::now();
        let mut objects = FileObjectPaths::new(16, std::time::Duration::from_secs(120));
        objects.opened(FO, "C:/w/a".to_string(), true, 0, now);
        objects.opened(FO, "C:/w/b".to_string(), true, 0, now);
        assert_eq!(objects.path(FO), Some("C:/w/b".to_string()));
        assert_eq!(objects.released(FO), Some("C:/w/b".to_string()));
        assert_eq!(objects.path(FO), None);
        assert_eq!(objects.released(FO), None);
    }

    /// A full table drops what is older than the TTL first, then the oldest
    /// tenth; the new object always gets its entry.
    #[test]
    fn a_full_table_makes_room_for_the_new_object() {
        let start = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(120);
        let mut objects = FileObjectPaths::new(10, ttl);
        for i in 0..10u64 {
            objects.opened(
                i,
                format!("C:/w/{i}"),
                true,
                0,
                start + std::time::Duration::from_secs(i),
            );
        }
        assert_eq!(objects.len(), 10);
        // All live: the oldest tenth (one) goes.
        let later = start + std::time::Duration::from_secs(20);
        objects.opened(100, "C:/w/new".to_string(), true, 0, later);
        assert_eq!(objects.path(0), None);
        assert_eq!(objects.path(100), Some("C:/w/new".to_string()));
        assert_eq!(objects.len(), 10);
        // Past the TTL: every expired entry goes at once.
        let much_later = start + ttl + std::time::Duration::from_secs(30);
        objects.opened(101, "C:/w/newer".to_string(), true, 0, much_later);
        assert_eq!(objects.len(), 1);
        assert_eq!(objects.path(101), Some("C:/w/newer".to_string()));
    }

    const FO: u64 = 0xffff_c283_a766_1150;
    const IRP: u64 = 0xffff_c283_ac0d_8b88;
    const KEY: u64 = 0xffff_8d03_37a1_73b0;

    fn ptr(v: &mut Vec<u8>, val: u64, p: usize) {
        if p == 8 {
            v.extend_from_slice(&val.to_le_bytes());
        } else {
            v.extend_from_slice(&(val as u32).to_le_bytes());
        }
    }

    fn wide(v: &mut Vec<u8>, s: &str) {
        for ch in s.encode_utf16().chain(std::iter::once(0)) {
            v.extend_from_slice(&ch.to_le_bytes());
        }
    }

    fn info(p: usize, extra: u64, info_class: u32) -> Vec<u8> {
        let mut v = Vec::new();
        ptr(&mut v, IRP, p);
        ptr(&mut v, FO, p);
        ptr(&mut v, KEY, p);
        ptr(&mut v, extra, p);
        v.extend_from_slice(&0x33f4u32.to_le_bytes()); // TTID
        v.extend_from_slice(&info_class.to_le_bytes());
        v
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The FileIo/Delete and FileIo/DeletePath that `git worktree remove
    /// --force` emitted for a worktree's `.git` file on Windows Server 2022
    /// (2026-10-06), byte for byte: the delete names the file through the
    /// file object, the path operation names it outright.
    #[test]
    fn a_delete_measured_on_windows_decodes_to_its_file_object_and_path() {
        let delete =
            hex("181a8da383c2ffffa047229e83c2ffff80613330038dffff0100000000000000f433000040000000");
        assert_eq!(
            decode(FILEIO_DELETE, &delete, 8),
            Some(FileIoAction::Delete {
                file_object: 0xffff_c283_9e22_47a0
            })
        );
        let name = r"\Device\HarddiskVolume4\Users\edamame\AppData\Local\Temp\probe\wt\.git";
        let mut delete_path =
            hex("181a8da383c2ffffa047229e83c2ffff80613330038dffff0000000000000000f433000040000000");
        wide(&mut delete_path, name);
        assert_eq!(
            decode(FILEIO_DELETE_PATH, &delete_path, 8),
            Some(FileIoAction::DeletePath {
                file_object: Some(0xffff_c283_9e22_47a0),
                path: name.to_string(),
            })
        );
    }

    /// FileIo/RenamePath carries the name the file is GIVEN; the old name is
    /// the file object's (PowerShell `Rename-Item a.txt b.txt`, measured).
    #[test]
    fn a_rename_path_names_the_new_name() {
        let mut v = info(8, 0, 10);
        wide(&mut v, r"\Device\HarddiskVolume4\probe\ps\b.txt");
        assert_eq!(
            decode(FILEIO_RENAME_PATH, &v, 8),
            Some(FileIoAction::RenamePath {
                file_object: Some(FO),
                new_path: r"\Device\HarddiskVolume4\probe\ps\b.txt".to_string(),
            })
        );
        assert_eq!(
            decode(FILEIO_RENAME, &info(8, 0, 10), 8),
            Some(FileIoAction::Rename { file_object: FO })
        );
    }

    #[test]
    fn the_32_bit_layouts_are_read_with_4_byte_pointers() {
        assert_eq!(
            decode(FILEIO_DELETE, &info(4, 1, 13), 4),
            Some(FileIoAction::Delete {
                file_object: FO as u32 as u64
            })
        );
        let mut v = info(4, 0, 13);
        wide(&mut v, r"\Device\HarddiskVolume1\x.txt");
        assert_eq!(
            decode(FILEIO_DELETE_PATH, &v, 4),
            Some(FileIoAction::DeletePath {
                file_object: Some(FO as u32 as u64),
                path: r"\Device\HarddiskVolume1\x.txt".to_string(),
            })
        );
    }

    fn create(p: usize, options: u32, path: &str) -> Vec<u8> {
        let mut v = Vec::new();
        ptr(&mut v, IRP, p);
        ptr(&mut v, FO, p);
        v.extend_from_slice(&0x1234u32.to_le_bytes()); // TTID
        v.extend_from_slice(&options.to_le_bytes());
        v.extend_from_slice(&0x80u32.to_le_bytes()); // FileAttributes
        v.extend_from_slice(&7u32.to_le_bytes()); // ShareAccess
        wide(&mut v, path);
        v
    }

    /// The create dispositions and `FILE_DELETE_ON_CLOSE`, as the runner's
    /// git and PowerShell sent them: `0x01204000` opens a directory to
    /// delete it (the delete is the later FileIo/Delete, not the open),
    /// `0x02204021` creates one.
    #[test]
    fn an_open_says_whether_it_writes_or_deletes_on_close() {
        let path = r"\Device\HarddiskVolume4\probe\wt\tests";
        assert_eq!(
            decode(FILEIO_CREATE, &create(8, 0x0120_4000, path), 8),
            Some(FileIoAction::Open {
                file_object: Some(FO),
                path: path.to_string(),
                writes: false,
                deletes_on_close: false,
            })
        );
        assert_eq!(
            decode(FILEIO_CREATE, &create(8, 0x0220_4021, path), 8),
            Some(FileIoAction::Open {
                file_object: Some(FO),
                path: path.to_string(),
                writes: true,
                deletes_on_close: false,
            })
        );
        // FILE_OVERWRITE_IF | FILE_DELETE_ON_CLOSE: a temp file the opener
        // writes and deletes when it lets go.
        assert_eq!(
            decode(FILEIO_CREATE, &create(8, 0x0500_1020, path), 8),
            Some(FileIoAction::Open {
                file_object: Some(FO),
                path: path.to_string(),
                writes: true,
                deletes_on_close: true,
            })
        );
        assert_eq!(
            decode(FILEIO_CREATE, &create(4, 0x0100_1000, path), 4),
            Some(FileIoAction::Open {
                file_object: Some(FO as u32 as u64),
                path: path.to_string(),
                writes: false,
                deletes_on_close: true,
            })
        );
    }

    #[test]
    fn writes_and_releases_name_their_file_object() {
        let mut rw = Vec::new();
        rw.extend_from_slice(&0u64.to_le_bytes()); // Offset
        ptr(&mut rw, IRP, 8);
        ptr(&mut rw, FO, 8);
        ptr(&mut rw, KEY, 8);
        assert_eq!(
            decode(FILEIO_WRITE, &rw, 8),
            Some(FileIoAction::Write {
                file_object: FO,
                paging: false,
            })
        );
        // `IoFlags` follows the key, the thread and the size, with 8- and
        // 4-byte pointers; a payload that ends before it is an ordinary
        // write.
        for (io_flags, paging) in [
            (0x0006_0a00u32, false),
            (0x0006_0043, true),
            (0x0006_0003, true),
            (0, false),
        ] {
            for ptr_size in [8usize, 4] {
                let mut full = Vec::new();
                full.extend_from_slice(&0u64.to_le_bytes());
                ptr(&mut full, IRP, ptr_size);
                ptr(&mut full, FO, ptr_size);
                ptr(&mut full, KEY, ptr_size);
                full.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // TTID
                full.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // IoSize
                let cut = decode(FILEIO_WRITE, &full, ptr_size);
                full.extend_from_slice(&io_flags.to_le_bytes());
                let file_object = if ptr_size == 8 { FO } else { FO as u32 as u64 };
                assert_eq!(
                    decode(FILEIO_WRITE, &full, ptr_size),
                    Some(FileIoAction::Write {
                        file_object,
                        paging
                    }),
                    "{io_flags:#x}, {ptr_size}"
                );
                assert_eq!(
                    cut,
                    Some(FileIoAction::Write {
                        file_object,
                        paging: false
                    })
                );
            }
        }
        let mut simple = Vec::new();
        ptr(&mut simple, IRP, 8);
        ptr(&mut simple, FO, 8);
        for opcode in [FILEIO_CLEANUP, FILEIO_CLOSE] {
            assert_eq!(
                decode(opcode, &simple, 8),
                Some(FileIoAction::Release { file_object: FO })
            );
        }
    }

    /// A FileIo/SetInfo names its file object and its information class,
    /// with 8- and 4-byte pointers, and maps to the operation the class is.
    #[test]
    fn a_set_info_names_its_file_object_and_class() {
        use crate::store_writers::ops;
        assert_eq!(
            decode(FILEIO_SET_INFO, &info(8, 4096, 20), 8),
            Some(FileIoAction::SetInfo {
                file_object: FO,
                info_class: 20,
            })
        );
        assert_eq!(
            decode(FILEIO_SET_INFO, &info(4, 0, 4), 4),
            Some(FileIoAction::SetInfo {
                file_object: FO as u32 as u64,
                info_class: 4,
            })
        );
        // Too short to hold the class.
        assert_eq!(decode(FILEIO_SET_INFO, &info(8, 0, 20)[..39], 8), None);
        // Size, attributes, link; the handle's own state is no operation.
        assert_eq!(store_ops_for_set_info(20), ops::TRUNCATE);
        assert_eq!(store_ops_for_set_info(19), ops::TRUNCATE);
        assert_eq!(store_ops_for_set_info(39), ops::TRUNCATE);
        assert_eq!(store_ops_for_set_info(4), ops::ATTRIBUTES);
        assert_eq!(store_ops_for_set_info(11), ops::LINK);
        assert_eq!(store_ops_for_set_info(72), ops::LINK);
        assert_eq!(store_ops_for_set_info(10), ops::RENAME_FROM);
        assert_eq!(store_ops_for_set_info(64), ops::REMOVE);
        for handle_state in [14u32, 16, 30] {
            assert_eq!(store_ops_for_set_info(handle_state), 0, "{handle_state}");
        }
    }

    /// An open is a creation exactly when the kernel states that a file was
    /// created, whatever was requested; a superseded or overwritten file is
    /// a replacement of its content. Without the completion's value, the
    /// superseding and overwriting dispositions give a replacement.
    #[test]
    fn an_open_is_a_creation_when_the_kernel_states_one() {
        use crate::store_writers::ops;
        let path = r"\Device\HarddiskVolume4\Users\u\.claude\projects\p\s.jsonl";
        let options_of =
            |disposition: u32| open_create_options(&create(8, disposition << 24 | 0x60, path), 8);
        assert_eq!(options_of(2), Some(0x0200_0060));
        assert_eq!(
            open_create_options(&create(4, 0x0500_0060, path), 4),
            Some(0x0500_0060)
        );
        assert_eq!(open_create_options(&[0u8; 8], 8), None);

        // The completion's information value.
        assert_eq!(
            open_result_from_information(0),
            Some(OpenResult::Superseded)
        );
        assert_eq!(open_result_from_information(1), Some(OpenResult::Opened));
        assert_eq!(open_result_from_information(2), Some(OpenResult::Created));
        assert_eq!(
            open_result_from_information(3),
            Some(OpenResult::Overwritten)
        );
        // FILE_EXISTS, FILE_DOES_NOT_EXIST and anything else.
        assert_eq!(open_result_from_information(4), None);
        assert_eq!(open_result_from_information(5), None);
        assert_eq!(open_result_from_information(u64::MAX), None);

        // FILE_SUPERSEDE 0, FILE_OPEN 1, FILE_CREATE 2, FILE_OPEN_IF 3,
        // FILE_OVERWRITE 4, FILE_OVERWRITE_IF 5.
        for disposition in 0u32..=5 {
            let options = disposition << 24 | 0x60;
            // The kernel's statement decides, whatever was requested: the
            // same open-or-create request creates one file and opens
            // another.
            assert_eq!(
                store_ops_for_open(options, Some(OpenResult::Created)),
                ops::CREATE,
                "{disposition}"
            );
            assert_eq!(
                store_ops_for_open(options, Some(OpenResult::Opened)),
                0,
                "{disposition}"
            );
            assert_eq!(
                store_ops_for_open(options, Some(OpenResult::Overwritten)),
                ops::TRUNCATE,
                "{disposition}"
            );
            assert_eq!(
                store_ops_for_open(options, Some(OpenResult::Superseded)),
                ops::TRUNCATE,
                "{disposition}"
            );
            // Without the completion's value: the disposition alone.
            assert_eq!(
                store_ops_for_open(options, None) & ops::CREATE,
                0,
                "{disposition}"
            );
        }
        for replacing in [0u32, 4, 5] {
            assert_eq!(
                store_ops_for_open(replacing << 24 | 0x60, None),
                ops::TRUNCATE,
                "{replacing}"
            );
        }
        for keeping in [1u32, 2, 3] {
            assert_eq!(
                store_ops_for_open(keeping << 24 | 0x60, None),
                0,
                "{keeping}"
            );
        }
    }

    /// Truncated payloads and empty names are unmeasured, and the opcodes
    /// the tables do not read (DirEnum 72, Flush 73, OpEnd 76, ...) decode to
    /// nothing. Read 67, QueryInfo 74 and FSControl 75 are read since 2.3.4
    /// (`FileIoAction::Access`).
    #[test]
    fn short_payloads_empty_names_and_other_opcodes_decode_to_nothing() {
        assert_eq!(decode(FILEIO_DELETE, &info(8, 1, 64)[..39], 8), None);
        assert_eq!(decode(FILEIO_DELETE_PATH, &info(8, 0, 64), 8), None);
        let mut empty_name = info(8, 0, 64);
        wide(&mut empty_name, "");
        assert_eq!(decode(FILEIO_DELETE_PATH, &empty_name, 8), None);
        assert_eq!(decode(FILEIO_CREATE, &create(8, 0, "")[..32], 8), None);
        assert_eq!(decode(FILEIO_WRITE, &[0u8; 20], 8), None);
        for opcode in [72u8, 73, 76, 77, 81] {
            assert_eq!(decode(opcode, &info(8, 0, 4), 8), None, "opcode {opcode}");
        }
    }
    /// Two instances of a database, one after the other: the first still
    /// holds its log (`LOG`, opened during the session) when the second
    /// renames it to `LOG.old`, over the previous `LOG.old`, and creates a
    /// new `LOG`, which the kernel gives the replaced file's key. The
    /// monitor then looks at `LOG.old` (its probe of the notified file),
    /// which shows the rename done. The first instance then writes and
    /// closes its log, which is `LOG.old` by then.
    ///
    /// - Its object follows the rename once it is shown done: the write and
    ///   the close are `LOG.old`'s, and a modify of `LOG.old` names that
    ///   close, measured.
    /// - The new `LOG` keeps its own writer: the old instance's write is not
    ///   recorded under the name the file no longer has, and its close is
    ///   not a close of the new file.
    /// - The reused key moves nothing: the renamed file's objects stay with
    ///   it.
    ///
    /// Until 2.3.5 the old object kept `LOG` for life, and the new file's
    /// first write moved every object recorded under `LOG.old` to `LOG` (an
    /// object of the renamed file was open): `LOG.old`'s modify found no
    /// close, and `LOG`'s writer was the other instance.
    #[test]
    fn a_renamed_files_objects_follow_it_and_a_reused_key_moves_nothing() {
        let (log, log_old, t0, events) = two_instances_of_a_log();
        let mut replay = Replay::new();
        for (pid, at, opcode, payload) in &events {
            if *at == 2_200 {
                // The monitor's probe of `LOG.old`, after the rename.
                for (at, opcode, payload) in [
                    (1_500, FILEIO_CREATE, rec_open(PROBE, 0x0100_0060, &log_old)),
                    (1_501, FILEIO_QUERY_INFO, rec_info(PROBE, K_LOG, 5)),
                    (1_502, FILEIO_CLEANUP, rec_simple(PROBE, K_LOG)),
                    (1_503, FILEIO_CLOSE, rec_simple(PROBE, K_LOG)),
                ] {
                    replay.apply(MONITOR, (t0 + at) * 1_000, opcode, &payload);
                }
            }
            replay.apply(*pid, (t0 + at) * 1_000, *opcode, payload);
        }
        let event_ms = t0 + 2_480;
        assert_eq!(replay.writer(&log_old, event_ms), Some(OLD_INSTANCE));
        assert_eq!(
            replay.writer(&log, event_ms),
            Some(NEW_INSTANCE),
            "the old instance wrote LOG.old, not the new LOG"
        );
        // The renamed file's close is under its new name; not measured
        // within the session's delivery slack of the rename's undecided
        // span, whose operations were not taken (the renaming object's
        // close among them). The write record names the writer.
        assert_eq!(
            replay.arbitrated(&log_old, event_ms, None),
            Some((OLD_INSTANCE, false)),
            "the renamed file's close is under its new name"
        );
        assert_eq!(
            replay.closer(&log, event_ms),
            None,
            "the new LOG was not closed"
        );
        assert_eq!(replay.remover(&log_old, event_ms), Some(NEW_INSTANCE));
        let records = replay
            .access_table
            .get(&Replay::key(&log))
            .expect("the new LOG's record");
        assert!(records
            .objects
            .iter()
            .all(|object| object.object == NEW_LOG));
        drop(records);
        assert_eq!(
            replay.standing(&log, OLD_INSTANCE, event_ms),
            HolderStanding::Forgotten
        );
    }

    /// The same, without anything that shows the rename done: the other
    /// instance's request is all the session saw, and the file system can
    /// refuse it. The old instance's write and close through the object it
    /// opened before the request name no file: neither `LOG.old` nor the
    /// new `LOG` gets them, and neither modify names a process.
    #[test]
    fn a_rename_not_shown_done_leaves_the_files_other_objects_unnamed() {
        let (log, log_old, t0, events) = two_instances_of_a_log();
        let mut replay = Replay::new();
        for (pid, at, opcode, payload) in &events {
            replay.apply(*pid, (t0 + at) * 1_000, *opcode, payload);
        }
        let event_ms = t0 + 2_480;
        assert_eq!(
            replay.writer(&log_old, event_ms),
            None,
            "the request carried no other process's write"
        );
        assert_eq!(replay.arbitrated(&log_old, event_ms, None), None);
        assert_eq!(replay.writer(&log, event_ms), Some(NEW_INSTANCE));
        let writes_after_the_request = |path: &str| {
            replay.writes.get(&Replay::key(path)).map_or(0, |records| {
                records
                    .records
                    .iter()
                    .filter(|r| r.actor == OLD_INSTANCE && r.at_ms > t0 + 1_002)
                    .count()
            })
        };
        assert_eq!(
            writes_after_the_request(&log),
            0,
            "the old instance's write after the request is not the new LOG's"
        );
        assert_eq!(writes_after_the_request(&log_old), 0);
        assert_eq!(replay.arbitrated(&log, event_ms, None), None);
        // The old instance's object keeps under `LOG` what it did there
        // before the request, and nothing since: its close is no close of
        // the new `LOG`.
        let request_us = (t0 + 1_002) * 1_000;
        let records = replay
            .access_table
            .get(&Replay::key(&log))
            .expect("LOG's record");
        assert!(records
            .objects
            .iter()
            .filter(|object| object.users.iter().any(|user| user.pid == OLD_INSTANCE))
            .all(|object| object.cleanup.is_none()
                && object
                    .users
                    .iter()
                    .all(|user| user.last_at_us.is_none_or(|last| last < request_us))));
        drop(records);
        assert_eq!(replay.closer(&log, event_ms), None);
    }

    const OLD_INSTANCE: u32 = 5120;
    const NEW_INSTANCE: u32 = 5121;
    const NEW_LOG: u64 = 0xffff_9a01_0000_4040;
    const PROBE: u64 = 0xffff_9a01_0000_5151;
    const K_LOG: u64 = 0xffff_cf07_a2e5_2820;

    /// The events of [`a_renamed_files_objects_follow_it_and_a_reused_key_moves_nothing`]
    /// without the monitor's probe: `LOG`, `LOG.old`, the base time and
    /// (pid, ms from it, opcode, payload).
    #[allow(clippy::type_complexity)]
    fn two_instances_of_a_log() -> (String, String, u64, Vec<(u32, u64, u8, Vec<u8>)>) {
        // The previous `LOG.old` read once; the old instance's log; the
        // rename's object (the new log: `NEW_LOG`).
        const PEEK: u64 = 0xffff_9a01_0000_1010;
        const OLD_LOG: u64 = 0xffff_9a01_0000_2020;
        const RENAME: u64 = 0xffff_9a01_0000_3030;
        // The previous `LOG.old`'s key, which the new `LOG` gets (the key of
        // the log renamed to `LOG.old`: `K_LOG`).
        const K_PREVIOUS: u64 = 0xffff_cf07_a2e5_1710;
        const OPEN: u32 = 0x0100_0060;
        const OVERWRITE_IF: u32 = 0x0500_0060;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Profile 1\VideoDecodeStats";
        let log = format!(r"{dir}\LOG");
        let log_old = format!(r"{dir}\LOG.old");
        let t0 = 1_797_337_355_000u64;
        let events: Vec<(u32, u64, u8, Vec<u8>)> = vec![
            // The previous `LOG.old`, named in the session.
            (
                NEW_INSTANCE,
                0,
                FILEIO_CREATE,
                rec_open(PEEK, OPEN, &log_old),
            ),
            (
                NEW_INSTANCE,
                1,
                FILEIO_QUERY_INFO,
                rec_info(PEEK, K_PREVIOUS, 5),
            ),
            (
                NEW_INSTANCE,
                2,
                FILEIO_CLEANUP,
                rec_simple(PEEK, K_PREVIOUS),
            ),
            (NEW_INSTANCE, 3, FILEIO_CLOSE, rec_simple(PEEK, K_PREVIOUS)),
            // The old instance's log, written.
            (
                OLD_INSTANCE,
                100,
                FILEIO_CREATE,
                rec_open(OLD_LOG, OVERWRITE_IF, &log),
            ),
            (
                OLD_INSTANCE,
                101,
                FILEIO_WRITE,
                rec_rw(OLD_LOG, K_LOG, 0x0006_0a00),
            ),
            // The new instance renames `LOG` over `LOG.old`.
            (
                NEW_INSTANCE,
                1_000,
                FILEIO_CREATE,
                rec_open(RENAME, OPEN, &log),
            ),
            (
                NEW_INSTANCE,
                1_001,
                FILEIO_RENAME,
                rec_info(RENAME, K_LOG, 10),
            ),
            (
                NEW_INSTANCE,
                1_002,
                FILEIO_RENAME_PATH,
                rec_path_op(RENAME, K_LOG, 10, &log_old),
            ),
            (
                NEW_INSTANCE,
                1_003,
                FILEIO_CLEANUP,
                rec_simple(RENAME, K_LOG),
            ),
            (NEW_INSTANCE, 1_004, FILEIO_CLOSE, rec_simple(RENAME, K_LOG)),
            // Its new log, at the replaced file's key.
            (
                NEW_INSTANCE,
                1_010,
                FILEIO_CREATE,
                rec_open(NEW_LOG, OVERWRITE_IF, &log),
            ),
            (
                NEW_INSTANCE,
                1_011,
                FILEIO_WRITE,
                rec_rw(NEW_LOG, K_PREVIOUS, 0x0006_0a00),
            ),
            // The old instance writes and closes the log it holds.
            (
                OLD_INSTANCE,
                2_200,
                FILEIO_WRITE,
                rec_rw(OLD_LOG, K_LOG, 0x0006_0a00),
            ),
            (
                OLD_INSTANCE,
                2_300,
                FILEIO_CLEANUP,
                rec_simple(OLD_LOG, K_LOG),
            ),
            (
                OLD_INSTANCE,
                2_301,
                FILEIO_CLOSE,
                rec_simple(OLD_LOG, K_LOG),
            ),
        ];
        (log, log_old, t0, events)
    }

    /// A file deleted (`DeleteFileW`: an open, the delete disposition, the
    /// close of the handle) and, in the millisecond after, a new file of
    /// another process at the deleted file's key, whose first operations
    /// are read before the delete's close (a real-time session does not
    /// order events across processors). The modify notified with the delete
    /// names the deleting close, measured; the new file's record holds none
    /// of the deleted file's operations, and the delete's late close, named
    /// or not, is the deleted file's. Until 2.3.5 the delete's object, still
    /// open in the record, read as a rename: the deleted file's record moved
    /// to the new file and back with each late operation, the modify had no
    /// closer, and the new file held the deleting process's objects.
    #[test]
    fn a_deleted_files_key_given_to_a_new_file_keeps_the_delete_with_its_file() {
        const BROWSER: u32 = 6120;
        const OTHER: u32 = 2092;
        const DEL: u64 = 0xffff_9a01_0000_5050;
        const NEXT: u64 = 0xffff_9a01_0000_6060;
        const K: u64 = 0xffff_cf07_a2e5_3930;
        const OPEN: u32 = 0x0100_0060;
        const OVERWRITE_IF: u32 = 0x0500_0060;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop";
        let table = format!(r"{dir}\011907.ldb");
        let next = format!(r"{dir}\011923.ldb");
        let t0 = 1_797_337_355_000u64;
        let mut replay = Replay::new();
        for (pid, at_us, opcode, payload) in [
            (BROWSER, 0, FILEIO_CREATE, rec_open(DEL, OPEN, &table)),
            (BROWSER, 100, FILEIO_DELETE, rec_info(DEL, K, 64)),
            (
                BROWSER,
                110,
                FILEIO_DELETE_PATH,
                rec_path_op(DEL, K, 64, &table),
            ),
            // The new file's first operations, read before the delete's
            // close.
            (
                OTHER,
                900,
                FILEIO_CREATE,
                rec_open(NEXT, OVERWRITE_IF, &next),
            ),
            (OTHER, 950, FILEIO_WRITE, rec_rw(NEXT, K, 0x0006_0a00)),
            (BROWSER, 200, FILEIO_CLEANUP, rec_simple(DEL, K)),
            (BROWSER, 300, FILEIO_CLOSE, rec_simple(DEL, K)),
            (OTHER, 1_200, FILEIO_CLEANUP, rec_simple(NEXT, K)),
        ] {
            replay.apply(pid, t0 * 1_000 + at_us, opcode, &payload);
        }
        let event_ms = t0 + 480;
        assert_eq!(replay.remover(&table, event_ms), Some(BROWSER));
        assert_eq!(
            replay.arbitrated(&table, event_ms, None),
            Some((BROWSER, true)),
            "the deleting close stays with the deleted file"
        );
        assert_eq!(replay.writer(&table, event_ms), None);
        let records = replay
            .access_table
            .get(&Replay::key(&next))
            .expect("the new file's record");
        assert!(
            records
                .objects
                .iter()
                .all(|object| object.users.iter().all(|user| user.pid != BROWSER)),
            "no operation of the deleting handle is the new file's"
        );
        drop(records);
        assert_eq!(
            replay.standing(&next, BROWSER, t0 + 1),
            HolderStanding::Unseen
        );
        // The new file's own close, 1.2 ms after `t0`, raised its modify.
        assert_eq!(replay.arbitrated(&next, t0 + 2, None), Some((OTHER, true)));
        assert_eq!(replay.writer(&next, t0 + 2), Some(OTHER));
    }

    /// The guards of the delete: another process that wrote the file and
    /// closed it just before the browser deleted it keeps its write (the
    /// write table answers with it), and its standing with the file is its
    /// own object's; the delete names only the browser as the remover, and
    /// a reuse of the key after the delete moves neither process's objects.
    #[test]
    fn a_write_just_before_a_delete_keeps_its_writer() {
        const BROWSER: u32 = 6120;
        const WRITER: u32 = 7344;
        const NEWCOMER: u32 = 2092;
        const W: u64 = 0xffff_9a01_0000_7070;
        const DEL: u64 = 0xffff_9a01_0000_8080;
        const NEXT: u64 = 0xffff_9a01_0000_9090;
        const K: u64 = 0xffff_cf07_a2e5_4a40;
        const OPEN: u32 = 0x0100_0060;
        const OVERWRITE_IF: u32 = 0x0500_0060;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop";
        let table = format!(r"{dir}\000412.ldb");
        let next = format!(r"{dir}\000413.log");
        let t0 = 1_797_337_355_000u64;
        let mut replay = Replay::new();
        for (pid, at_ms, opcode, payload) in [
            (WRITER, 0, FILEIO_CREATE, rec_open(W, OPEN, &table)),
            (WRITER, 1, FILEIO_WRITE, rec_rw(W, K, 0x0006_0a00)),
            (WRITER, 2, FILEIO_CLEANUP, rec_simple(W, K)),
            (WRITER, 3, FILEIO_CLOSE, rec_simple(W, K)),
            (BROWSER, 10, FILEIO_CREATE, rec_open(DEL, OPEN, &table)),
            (BROWSER, 11, FILEIO_DELETE, rec_info(DEL, K, 64)),
            (
                BROWSER,
                11,
                FILEIO_DELETE_PATH,
                rec_path_op(DEL, K, 64, &table),
            ),
            (BROWSER, 12, FILEIO_CLEANUP, rec_simple(DEL, K)),
            (
                NEWCOMER,
                20,
                FILEIO_CREATE,
                rec_open(NEXT, OVERWRITE_IF, &next),
            ),
            (NEWCOMER, 21, FILEIO_WRITE, rec_rw(NEXT, K, 0x0006_0a00)),
            (BROWSER, 13, FILEIO_CLOSE, rec_simple(DEL, K)),
        ] {
            replay.apply(pid, (t0 + at_ms) * 1_000, opcode, &payload);
        }
        let event_ms = t0 + 300;
        assert_eq!(
            replay.writer(&table, event_ms),
            Some(WRITER),
            "the record of the write answers the modify"
        );
        assert_eq!(replay.remover(&table, event_ms), Some(BROWSER));
        assert_eq!(
            replay.standing(&table, WRITER, t0 + 2),
            HolderStanding::OwnObject,
            "the writer's object stays with the file it wrote"
        );
        assert_eq!(replay.writer(&next, event_ms), Some(NEWCOMER));
        assert_eq!(
            replay.standing(&next, WRITER, t0 + 2),
            HolderStanding::Unseen
        );
        assert_eq!(
            replay.standing(&next, BROWSER, t0 + 12),
            HolderStanding::Unseen
        );
    }

    /// The other side of following a rename: an object opened after the
    /// rename is not an object of the renamed file, even when it is opened
    /// under the name the file had and carries the key the file had (the
    /// renamed file gone, its key given to the new file at the old name).
    /// Its writes stay under the name it was opened on.
    #[test]
    fn an_object_opened_after_a_rename_keeps_its_name() {
        const SAVER: u32 = 3544;
        const OTHER: u32 = 2092;
        const A: u64 = 0xffff_9a01_0000_a0a0;
        const B: u64 = 0xffff_9a01_0000_b0b0;
        const C: u64 = 0xffff_9a01_0000_c0c0;
        const K: u64 = 0xffff_cf07_a2e5_5b50;
        const OPEN: u32 = 0x0100_0060;
        const OVERWRITE_IF: u32 = 0x0500_0060;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Temp\work";
        let temp = format!(r"{dir}\out.tmp");
        let done = format!(r"{dir}\out.bin");
        let t0 = 1_797_337_355_000u64;
        let mut replay = Replay::new();
        for (pid, at_ms, opcode, payload) in [
            // `out.tmp` written and renamed to `out.bin`, which is deleted.
            (SAVER, 0, FILEIO_CREATE, rec_open(A, OVERWRITE_IF, &temp)),
            (SAVER, 1, FILEIO_WRITE, rec_rw(A, K, 0x0006_0a00)),
            (SAVER, 2, FILEIO_RENAME_PATH, rec_path_op(A, K, 10, &done)),
            (SAVER, 3, FILEIO_CLEANUP, rec_simple(A, K)),
            (SAVER, 4, FILEIO_CLOSE, rec_simple(A, K)),
            (SAVER, 5, FILEIO_CREATE, rec_open(B, OPEN, &done)),
            (SAVER, 6, FILEIO_DELETE, rec_info(B, K, 64)),
            (SAVER, 7, FILEIO_CLEANUP, rec_simple(B, K)),
            (SAVER, 8, FILEIO_CLOSE, rec_simple(B, K)),
            // Another process creates `out.tmp` again and gets the key.
            (OTHER, 10, FILEIO_CREATE, rec_open(C, OVERWRITE_IF, &temp)),
            (OTHER, 11, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (OTHER, 12, FILEIO_CLEANUP, rec_simple(C, K)),
        ] {
            replay.apply(pid, (t0 + at_ms) * 1_000, opcode, &payload);
        }
        let event_ms = t0 + 300;
        assert_eq!(replay.writer(&temp, event_ms), Some(OTHER));
        // The rename's span is within the session's slack: the close is
        // there, not vouched for.
        assert_eq!(
            replay.arbitrated(&temp, event_ms, None),
            Some((OTHER, false))
        );
        // The open of `out.bin` came after the renamed file's last object
        // was freed: it cannot show the rename done (the key may be another
        // file's by then). The rename is given up and its carried write
        // goes; the close of that object is `out.bin`'s all the same.
        assert_eq!(replay.writer(&done, event_ms), None);
        assert!(replay.unmeasured(&done, event_ms));
        assert_eq!(replay.closer(&done, event_ms), Some(SAVER));
    }

    /// An open with `FILE_DELETE_ON_CLOSE` deletes its file at the close of
    /// the object's last handle, which can come long after the open (a
    /// temp file held for minutes, past the attribution tables' TTL): the
    /// opener is recorded as the remover again at that close, at its time,
    /// even when another process's handle to the object (duplicated or
    /// inherited) is the one closed last. A close of an object opened
    /// without the flag records no remover.
    #[test]
    fn a_delete_on_close_names_its_opener_at_the_close() {
        const OPENER: u32 = 6120;
        const CHILD: u32 = 6200;
        const READER: u32 = 2092;
        const D: u64 = 0xffff_9a01_0000_d0d0;
        const R: u64 = 0xffff_9a01_0000_e0e0;
        const K: u64 = 0xffff_cf07_a2e5_6c60;
        const K_READ: u64 = 0xffff_cf07_a2e5_7d70;
        // FILE_OVERWRITE_IF with FILE_DELETE_ON_CLOSE.
        const DELETE_ON_CLOSE: u32 = 0x0500_1060;
        const OPEN: u32 = 0x0100_0060;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Temp";
        let held = format!(r"{dir}\scoped_dir1234\held.tmp");
        let read = format!(r"{dir}\scoped_dir1234\read.tmp");
        let t0 = 1_797_337_355_000u64;
        let mut replay = Replay::new();
        replay.started.insert(OPENER, 1_000);
        for (pid, at_ms, opcode, payload) in [
            (
                OPENER,
                0,
                FILEIO_CREATE,
                rec_open(D, DELETE_ON_CLOSE, &held),
            ),
            (OPENER, 1, FILEIO_WRITE, rec_rw(D, K, 0x0006_0a00)),
            (READER, 10, FILEIO_CREATE, rec_open(R, OPEN, &read)),
            (READER, 11, FILEIO_QUERY_INFO, rec_info(R, K_READ, 5)),
            (READER, 12, FILEIO_CLEANUP, rec_simple(R, K_READ)),
            // Five minutes later, the last handle (inherited) closes.
            (CHILD, 300_000, FILEIO_CLEANUP, rec_simple(D, K)),
            (CHILD, 300_001, FILEIO_CLOSE, rec_simple(D, K)),
        ] {
            replay.apply(pid, (t0 + at_ms) * 1_000, opcode, &payload);
        }
        let latest = replay
            .removals
            .get(&Replay::key(&held))
            .and_then(|records| records.latest(|_| true).cloned())
            .expect("a remover");
        assert_eq!((latest.at_ms, latest.actor), (t0 + 300_000, OPENER));
        assert_eq!(replay.remover(&held, t0 + 300_002), Some(OPENER));
        assert!(
            replay.removals.get(&Replay::key(&read)).is_none(),
            "a plain open's close removes nothing"
        );
    }

    /// The remover named at a delete-on-close close is the opener as the
    /// session knew it at the open, and only while its pid is still its
    /// own: once the opener exited and another process got its pid, or when
    /// the opener's start was not known at the open, the close records no
    /// remover (the open's own record, made with the opener's identity,
    /// stays the latest). Before, the close was recorded under whichever
    /// process held the pid then, and the remove notification named it.
    #[test]
    fn a_delete_on_close_never_names_the_next_holder_of_the_openers_pid() {
        const OPENER: u32 = 6120;
        const CHILD: u32 = 6200;
        const D: u64 = 0xffff_9a01_0000_d1d1;
        const K: u64 = 0xffff_cf07_a2e5_6d61;
        const DELETE_ON_CLOSE: u32 = 0x0500_1060;
        let held = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Temp\scoped_dir99\held.tmp";
        let t0 = 1_797_337_355_000u64;
        for (opener_start, start_at_close) in [(Some(1_000), Some(2_000)), (None, None)] {
            let mut replay = Replay::new();
            if let Some(start) = opener_start {
                replay.started.insert(OPENER, start);
            }
            replay.apply(
                OPENER,
                t0 * 1_000,
                FILEIO_CREATE,
                &rec_open(D, DELETE_ON_CLOSE, held),
            );
            // The opener exits; the pid is another process's by the close.
            match start_at_close {
                Some(start) => replay.started.insert(OPENER, start),
                None => replay.started.remove(&OPENER),
            };
            replay.apply(
                CHILD,
                (t0 + 300_000) * 1_000,
                FILEIO_CLEANUP,
                &rec_simple(D, K),
            );
            let latest = replay
                .removals
                .get(&Replay::key(held))
                .and_then(|records| records.latest(|_| true).cloned())
                .expect("the open's record");
            assert_eq!(
                (latest.at_ms, latest.actor),
                (t0, OPENER),
                "the close recorded no remover ({opener_start:?})"
            );
        }
        let opener = DeleteOnCloseOpener {
            pid: OPENER,
            started_at: Some(1_000),
            process_name: "a.exe".to_string(),
            process_path: String::new(),
        };
        assert!(opener.holds_pid(Some(1_000)));
        assert!(!opener.holds_pid(Some(1_001)));
        assert!(!opener.holds_pid(None));
        let unknown = DeleteOnCloseOpener {
            started_at: None,
            ..opener
        };
        assert!(!unknown.holds_pid(None));
    }

    /// A delete-on-close open read after the close of its own object (or
    /// after a later open of its address) marks nothing: the address holds
    /// another object by then, whose close deletes nothing. A close older
    /// than the open the table holds names no delete.
    #[test]
    fn a_delete_on_close_open_read_late_marks_nothing() {
        let now = std::time::Instant::now();
        let mut objects = FileObjectPaths::new(16, std::time::Duration::from_secs(120));
        let opener = |pid| DeleteOnCloseOpener {
            pid,
            started_at: Some(1),
            process_name: String::new(),
            process_path: String::new(),
        };
        // The address's next object is read first.
        objects.opened(FO, "C:/w/next".to_string(), true, 200, now);
        objects.opened(FO, "C:/w/doc".to_string(), true, 100, now);
        objects.deletes_on_close(FO, opener(7), 100);
        assert_eq!(objects.path(FO), Some("C:/w/next".to_string()));
        assert_eq!(objects.delete_on_close_owner(FO, 300), None);
        // An open read after its own close.
        let mut objects = FileObjectPaths::new(16, std::time::Duration::from_secs(120));
        objects.freed(FO, 150);
        objects.opened(FO, "C:/w/doc".to_string(), true, 100, now);
        objects.deletes_on_close(FO, opener(7), 100);
        assert_eq!(objects.delete_on_close_owner(FO, 300), None);
        // In order: the open's own close names its opener; a close older
        // than the open does not.
        objects.opened(FO, "C:/w/doc2".to_string(), true, 400, now);
        objects.deletes_on_close(FO, opener(8), 400);
        assert_eq!(objects.delete_on_close_owner(FO, 390), None);
        assert_eq!(
            objects.delete_on_close_owner(FO, 500).map(|o| o.pid),
            Some(8)
        );
    }

    /// The file-object table's rename rules alone. An object opened before
    /// a rename of its file, on the old name, the renaming object among
    /// them:
    /// - an operation it made before the rename names the old name, read
    ///   when it may;
    /// - one made after it names no file while the rename is undecided, the
    ///   new name once an object opened on it after the rename carries the
    ///   file's key, and the old name again once one opened on the old name
    ///   does (the rename was refused), either only while an object of the
    ///   file from before the rename is still open (`alive`);
    /// - an object on another name of the file (a hard link), or opened
    ///   after the rename, keeps its name;
    /// - a rename out of the watched trees is shown done by an object
    ///   opened elsewhere on its new name, as Windows compares names.
    #[test]
    fn the_file_object_table_follows_a_rename_once_it_is_shown_done() {
        const K: u64 = 0x9001;
        let now = std::time::Instant::now();
        let known = |path: &str| ObjectName::Known(path.to_string());
        let key = |path: &str| crate::win_path_normalize::normalize_win_path(path);
        let alive = |_: &str, _: u64, _: u64, _: u64| true;
        let mut objects = FileObjectPaths::new(64, std::time::Duration::from_secs(120));
        objects.opened(1, r"C:\w\LOG".to_string(), true, 100, now);
        objects.opened(2, r"C:\w\link".to_string(), true, 100, now);
        objects.opened(3, r"C:\w\Log".to_string(), true, 100, now);
        objects.opened(9, r"C:\w\LOG".to_string(), true, 150, now);
        for object in [1, 3, 9] {
            assert!(objects.witness(object, K, 160, now, alive).is_empty());
        }
        let given_up = objects.renamed(
            K,
            r"C:\w\LOG",
            r"C:\w\LOG.old".to_string(),
            true,
            200,
            9,
            77,
            None,
            now,
        );
        assert_eq!(given_up, Some(Vec::new()));
        let undecided = ObjectName::Uncertain(vec![key(r"C:\w\LOG"), key(r"C:\w\LOG.old")]);
        assert_eq!(
            objects.name_at(9, Some(K), 201),
            undecided,
            "the renaming object too"
        );
        assert_eq!(objects.name_at(9, Some(K), 199), known(r"C:\w\LOG"));
        assert_eq!(objects.name_at(1, Some(K), 150), known(r"C:\w\LOG"));
        assert_eq!(objects.name_at(1, Some(K), 250), undecided);
        assert_eq!(objects.name_at(3, Some(K), 250), undecided, "another case");
        assert_eq!(objects.name_at(2, Some(K), 250), known(r"C:\w\link"));
        // Another key's renames change nothing.
        assert_eq!(objects.name_at(1, Some(0x9002), 250), known(r"C:\w\LOG"));
        // An object opened on the old name after the rename names it, and
        // carrying another key shows nothing.
        objects.opened(4, r"C:\w\LOG".to_string(), true, 300, now);
        assert!(objects.witness(4, 0x9002, 301, now, alive).is_empty());
        assert_eq!(objects.name_at(4, Some(0x9002), 301), known(r"C:\w\LOG"));
        // The renaming object's own operations show nothing.
        assert!(objects.witness(9, K, 302, now, alive).is_empty());
        // An object opened on the new name after the rename, carrying the
        // key, while an object of the file from before it is open: the
        // rename took.
        objects.opened(5, r"C:\w\LOG.old".to_string(), true, 310, now);
        let outcomes = objects.witness(5, K, 311, now, alive);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, RenameDecision::Done);
        assert_eq!((outcomes[0].at_us, outcomes[0].decided_us), (200, 311));
        assert_eq!(outcomes[0].requester, 77);
        assert!(objects.witness(5, K, 312, now, alive).is_empty(), "once");
        assert_eq!(objects.name_at(1, Some(K), 250), known(r"C:\w\LOG.old"));
        assert_eq!(objects.name_at(9, Some(K), 250), known(r"C:\w\LOG.old"));
        assert_eq!(objects.name_at(1, Some(K), 150), known(r"C:\w\LOG"));
        // A second rename, asked and refused: once an object opened on the
        // old name after it carries the key, the first rename's name holds.
        objects.opened(10, r"C:\w\LOG.old".to_string(), true, 390, now);
        objects.renamed(
            K,
            r"C:\w\LOG.old",
            r"C:\w\LOG.older".to_string(),
            true,
            400,
            10,
            78,
            Some(5),
            now,
        );
        assert!(matches!(
            objects.name_at(1, Some(K), 450),
            ObjectName::Uncertain(_)
        ));
        objects.opened(6, r"C:\w\LOG.old".to_string(), true, 500, now);
        let outcomes = objects.witness(6, K, 501, now, alive);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, RenameDecision::Refused);
        assert_eq!(outcomes[0].carried_ms, Some(5));
        assert_eq!(objects.name_at(1, Some(K), 450), known(r"C:\w\LOG.old"));
        assert_eq!(
            objects.name_at(10, Some(K), 450),
            known(r"C:\w\LOG.old"),
            "the renaming object stays"
        );
        // A rename out of the watched trees: the glue keeps an object
        // opened there apart (`attributable` false); one opened on the new
        // name, spelled as Windows compares names, shows the rename done.
        objects.opened(11, r"C:\w\LOG.old".to_string(), true, 590, now);
        objects.renamed(
            K,
            r"C:\w\LOG.old",
            r"C:\elsewhere\x".to_string(),
            false,
            600,
            11,
            79,
            None,
            now,
        );
        assert_eq!(
            objects.name_at(1, Some(K), 650),
            ObjectName::Uncertain(vec![key(r"C:\w\LOG.old")])
        );
        objects.opened(7, r"c:/ELSEWHERE/X".to_string(), false, 700, now);
        let outcomes = objects.witness(7, K, 701, now, alive);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, RenameDecision::Done);
        assert_eq!(objects.name_at(1, Some(K), 650), ObjectName::Elsewhere);
        // The renames of one file are bounded: those shown done go first,
        // then the oldest undecided, given up.
        let mut given_up = Vec::new();
        for i in 0..10u64 {
            given_up.extend(
                objects
                    .renamed(
                        K,
                        r"C:\w\a",
                        format!(r"C:\w\b{i}"),
                        true,
                        1_000 + i,
                        12,
                        80,
                        None,
                        now,
                    )
                    .expect("kept"),
            );
        }
        assert!(objects
            .renames
            .get(&K)
            .is_some_and(|renames| renames.len() <= RENAMES_PER_KEY));
        assert_eq!(given_up.len(), 6);
        assert!(given_up
            .iter()
            .all(|outcome| outcome.decision == RenameDecision::Forgotten));
        // Both names the same file name: nothing to keep.
        assert_eq!(
            objects.renamed(
                K,
                r"C:\w\c",
                r"C:\W\C".to_string(),
                true,
                2_000,
                12,
                80,
                None,
                now
            ),
            None
        );
    }

    /// A witness counts only while an object of the file from before the
    /// rename is still open: the kernel gives a gone file's key to the next
    /// file. Without one the rename is given up, and the file's objects from
    /// before it name no file from the rename on, for as long as they live;
    /// so they do once the rename is older than the table's TTL.
    #[test]
    fn a_rename_no_open_object_can_show_is_given_up() {
        const K: u64 = 0x9101;
        let now = std::time::Instant::now();
        let key = |path: &str| crate::win_path_normalize::normalize_win_path(path);
        let unsure = ObjectName::Uncertain(vec![key(r"C:\w\LOG"), key(r"C:\w\LOG.old")]);
        let mut objects = FileObjectPaths::new(64, std::time::Duration::from_secs(120));
        objects.opened(1, r"C:\w\LOG".to_string(), true, 100, now);
        assert!(objects
            .witness(1, K, 110, now, |_, _, _, _| true)
            .is_empty());
        objects.renamed(
            K,
            r"C:\w\LOG",
            r"C:\w\LOG.old".to_string(),
            true,
            200,
            2,
            77,
            Some(9),
            now,
        );
        objects.opened(5, r"C:\w\LOG.old".to_string(), true, 300, now);
        let outcomes = objects.witness(5, K, 301, now, |from, key, before_us, at_us| {
            assert_eq!((from, key, before_us, at_us), (r"c:\w\log", K, 200, 301));
            false
        });
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, RenameDecision::Forgotten);
        assert_eq!(outcomes[0].carried_ms, Some(9));
        assert!(objects.renames.get(&K).is_none());
        assert_eq!(objects.name_at(1, Some(K), 250), unsure);
        assert_eq!(objects.name_at(1, Some(K), 5_000), unsure, "for good");
        assert_eq!(
            objects.name_at(1, Some(K), 150),
            ObjectName::Known(r"C:\w\LOG".to_string())
        );
        assert_eq!(
            objects.name_at(5, Some(K), 302),
            ObjectName::Known(r"C:\w\LOG.old".to_string()),
            "opened after the rename"
        );
        // Its age: the table's TTL, as the access record's.
        let mut objects = FileObjectPaths::new(64, std::time::Duration::from_secs(120));
        objects.opened(1, r"C:\w\LOG".to_string(), true, 100, now);
        assert!(objects
            .witness(1, K, 110, now, |_, _, _, _| true)
            .is_empty());
        objects.renamed(
            K,
            r"C:\w\LOG",
            r"C:\w\LOG.old".to_string(),
            true,
            200,
            2,
            77,
            None,
            now,
        );
        assert!(objects
            .witness(
                1,
                K,
                300,
                now + std::time::Duration::from_secs(60),
                |_, _, _, _| true
            )
            .is_empty());
        let outcomes = objects.witness(
            1,
            K,
            400,
            now + std::time::Duration::from_secs(121),
            |_, _, _, _| true,
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, RenameDecision::Forgotten);
        assert_eq!(outcomes[0].decided_us, 400);
        assert_eq!(objects.name_at(1, Some(K), 250), unsure);
        // An object whose operations carried no key yet may be another
        // file's: a rename of a file of its name given up leaves it naming
        // no file either.
        let mut objects = FileObjectPaths::new(64, std::time::Duration::from_secs(1));
        objects.opened(1, r"C:\w\LOG".to_string(), true, 100, now);
        objects.renamed(
            K,
            r"C:\w\LOG",
            r"C:\w\LOG.old".to_string(),
            true,
            200,
            2,
            77,
            None,
            now,
        );
        objects.opened(3, r"C:\w\other".to_string(), true, 300, now);
        assert_eq!(
            objects
                .witness(
                    3,
                    0x77,
                    301,
                    now + std::time::Duration::from_secs(2),
                    |_, _, _, _| true
                )
                .len(),
            1
        );
        assert_eq!(objects.name_at(1, None, 250), unsure);
    }

    /// What a rename shown done takes out of the old name's record: the
    /// renamed file's objects open when it was asked (not those of an
    /// earlier file at the key, closed before them), and an object that
    /// carried no key only when its open came before the request and every
    /// object of the name is of that file (a new file's open at the old
    /// name, read before the rename, stays).
    #[test]
    fn a_rename_takes_the_files_objects_of_its_time_only() {
        const K: u64 = 0x77;
        const REQUESTER: u32 = 4;
        let now = std::time::Instant::now();
        let op = |pid: u32, object: u64, kind: ObjectUse, at_us: u64| FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        let mut records = PathAccesses::default();
        // An earlier file at the key, gone before the renamed file's
        // objects were opened.
        records.note(&op(1, 0x10, ObjectUse::Open, 10));
        records.note_keyed(&op(1, 0x10, ObjectUse::Use, 11), K);
        records.note_keyed(&op(1, 0x10, ObjectUse::Cleanup, 12), K);
        records.note_keyed(&op(1, 0x10, ObjectUse::Close, 13), K);
        // The renamed file's objects: two processes', and the requester's.
        for (pid, object, at_us) in [(2, 0x20, 100), (3, 0x30, 110), (REQUESTER, 0x60, 150)] {
            records.note(&op(pid, object, ObjectUse::Open, at_us));
            records.note_keyed(&op(pid, object, ObjectUse::Use, at_us + 1), K);
        }
        // Opens that carried no key: one before the request, one after it.
        records.note(&op(2, 0x40, ObjectUse::Open, 120));
        records.note(&op(2, 0x50, ObjectUse::Open, 300));
        let objects = |records: &PathAccesses| {
            let mut objects: Vec<u64> = records.objects.iter().map(|o| o.object).collect();
            objects.sort_unstable();
            objects
        };
        let done = records.take_file(K, 200).expect("the file's objects");
        assert_eq!(objects(&done), vec![0x20, 0x30, 0x40, 0x60]);
        assert_eq!(objects(&records), vec![0x10, 0x50]);
        // Another file's object at the name: an object without a key is no
        // longer known to be the renamed file's.
        let mut records = PathAccesses::default();
        records.note(&op(2, 0x20, ObjectUse::Open, 100));
        records.note_keyed(&op(2, 0x20, ObjectUse::Use, 101), K);
        records.note(&op(5, 0x80, ObjectUse::Open, 105));
        records.note_keyed(&op(5, 0x80, ObjectUse::Use, 106), K + 1);
        records.note(&op(2, 0x40, ObjectUse::Open, 120));
        let done = records.take_file(K, 200).expect("the keyed object");
        assert_eq!(objects(&done), vec![0x20]);
        assert_eq!(objects(&records), vec![0x40, 0x80]);
    }

    const RV_OPEN: u32 = 0x0100_0060;
    const RV_OVERWRITE_IF: u32 = 0x0500_0060;
    const RV_T0: u64 = 1_797_337_355_000;

    /// (pid, ms from [`RV_T0`], opcode, payload), applied in that order.
    fn rv_run(replay: &mut Replay, events: &[(u32, u64, u8, Vec<u8>)]) {
        for (pid, at_ms, opcode, payload) in events {
            replay.apply(*pid, (RV_T0 + at_ms) * 1_000, *opcode, payload);
        }
    }

    /// A rename asked by one process and refused (onto an existing file,
    /// without replace) moves no other process's object: the owner's later
    /// write and close of its own file are not the target's, and the write
    /// and close of the process that wrote the target name it. While nothing
    /// shows whether the rename took, the owner's operations after it name
    /// no file. In an earlier 2.3.5 development build the owner's object took the target's
    /// name at its next operation, and the owner was named the target's
    /// writer.
    #[test]
    fn a_refused_rename_moves_no_other_processs_object() {
        const OWNER: u32 = 6120;
        const OTHER: u32 = 7777;
        const C: u64 = 0xffff_9a01_0001_0010;
        const RN: u64 = 0xffff_9a01_0001_0020;
        const A: u64 = 0xffff_9a01_0001_0030;
        const S0: u64 = 0xffff_9a01_0001_0040;
        const KJ: u64 = 0xffff_cf07_a2e5_a010;
        const KS: u64 = 0xffff_cf07_a2e5_a020;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let j = format!(r"{dir}\Local Storage\leveldb\LOG");
        let s = format!(r"{dir}\Login Data");
        let events = vec![
            // The owner's log, held open and written.
            (OWNER, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &j)),
            (OWNER, 1, FILEIO_WRITE, rec_rw(C, KJ, 0x0006_0a00)),
            // The target exists (written by its owner earlier).
            (OWNER, 2, FILEIO_CREATE, rec_open(S0, RV_OPEN, &s)),
            (OWNER, 3, FILEIO_WRITE, rec_rw(S0, KS, 0x0006_0a00)),
            (OWNER, 4, FILEIO_CLEANUP, rec_simple(S0, KS)),
            (OWNER, 5, FILEIO_CLOSE, rec_simple(S0, KS)),
            // OTHER asks the log renamed onto the target without replacing
            // it: refused by the file system, logged when asked.
            (OTHER, 5_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &j)),
            (OTHER, 5_001, FILEIO_RENAME, rec_info(RN, KJ, 10)),
            (
                OTHER,
                5_001,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, KJ, 10, &s),
            ),
            (OTHER, 5_002, FILEIO_CLEANUP, rec_simple(RN, KJ)),
            (OTHER, 5_003, FILEIO_CLOSE, rec_simple(RN, KJ)),
            // OTHER writes the target through its own object.
            (OTHER, 6_000, FILEIO_CREATE, rec_open(A, RV_OPEN, &s)),
            (OTHER, 6_001, FILEIO_WRITE, rec_rw(A, KS, 0x0006_0a00)),
            // The owner writes its own log, still at its name.
            (OWNER, 6_100, FILEIO_WRITE, rec_rw(C, KJ, 0x0006_0a00)),
            // OTHER closes: the target's modify is notified.
            (OTHER, 6_120, FILEIO_CLEANUP, rec_simple(A, KS)),
            // The owner closes its log.
            (OWNER, 6_130, FILEIO_CLEANUP, rec_simple(C, KJ)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 6_140;
        assert_eq!(replay.writer(&s, event_ms), Some(OTHER));
        let owner_after_request = |replay: &Replay, path: &str| {
            replay.writes.get(&Replay::key(path)).map_or(0, |records| {
                records
                    .records
                    .iter()
                    .filter(|r| r.actor == OWNER && r.at_ms > RV_T0 + 5_001)
                    .count()
            })
        };
        assert_eq!(
            owner_after_request(&replay, &s),
            0,
            "the owner never wrote the target"
        );
        // While the rename onto it is undecided, the target's record may
        // lack the operations of the renamed file's objects: its closer is
        // not measured, and its writer is the write record's.
        assert_eq!(
            replay.arbitrated(&s, event_ms, Some(RV_T0 + 6_001)),
            Some((OTHER, false))
        );
        assert_eq!(
            replay.standing(&s, OWNER, event_ms),
            HolderStanding::Forgotten
        );
        // The owner's write and close after the request name no file, and
        // the log's events then are unmeasured.
        assert_eq!(owner_after_request(&replay, &j), 0);
        assert_eq!(replay.arbitrated(&j, event_ms, None), None);
        assert!(replay.unmeasured(&j, event_ms));

        // The monitor's probe of the log, after the request, carries its
        // key: the rename was refused. What the owner did through its
        // object meanwhile is not taken back; what it does after is the
        // log's.
        for (at_ms, opcode, payload) in [
            (
                6_200,
                FILEIO_CREATE,
                rec_open(0xffff_9a01_0001_0050, RV_OPEN, &j),
            ),
            (
                6_201,
                FILEIO_QUERY_INFO,
                rec_info(0xffff_9a01_0001_0050, KJ, 5),
            ),
            (10_000, FILEIO_WRITE, rec_rw(C, KJ, 0x0006_0a00)),
            (10_030, FILEIO_CLEANUP, rec_simple(C, KJ)),
        ] {
            let pid = if opcode == FILEIO_CREATE || opcode == FILEIO_QUERY_INFO {
                MONITOR
            } else {
                OWNER
            };
            replay.apply(pid, (RV_T0 + at_ms) * 1_000, opcode, &payload);
        }
        assert_eq!(replay.arbitrated(&j, event_ms, None), None);
        assert_eq!(
            replay.arbitrated(&j, RV_T0 + 10_040, None),
            Some((OWNER, true)),
            "the owner's close after the refusal"
        );
        assert_eq!(replay.writer(&j, RV_T0 + 10_040), Some(OWNER));
        assert_eq!(owner_after_request(&replay, &s), 0);
        assert_eq!(replay.writer(&s, event_ms), Some(OTHER));

        // A rename asked out of the watched trees and refused: the owner's
        // object keeps its file.
        let mut replay = Replay::new();
        replay.unrecorded = Some(r"\Device\HarddiskVolume3\elsewhere");
        let away = r"\Device\HarddiskVolume3\elsewhere\LOG";
        rv_run(
            &mut replay,
            &[
                (OWNER, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &j)),
                (OWNER, 1, FILEIO_WRITE, rec_rw(C, KJ, 0x0006_0a00)),
                (OTHER, 5_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &j)),
                (
                    OTHER,
                    5_001,
                    FILEIO_RENAME_PATH,
                    rec_path_op(RN, KJ, 10, away),
                ),
                (OTHER, 5_002, FILEIO_CLEANUP, rec_simple(RN, KJ)),
                (OTHER, 5_003, FILEIO_CLOSE, rec_simple(RN, KJ)),
                (
                    MONITOR,
                    5_100,
                    FILEIO_CREATE,
                    rec_open(0xffff_9a01_0001_0060, RV_OPEN, &j),
                ),
                (
                    MONITOR,
                    5_101,
                    FILEIO_QUERY_INFO,
                    rec_info(0xffff_9a01_0001_0060, KJ, 5),
                ),
                (OWNER, 8_100, FILEIO_WRITE, rec_rw(C, KJ, 0x0006_0a00)),
                (OWNER, 8_130, FILEIO_CLEANUP, rec_simple(C, KJ)),
            ],
        );
        assert_eq!(
            replay
                .writes
                .get(&Replay::key(&j))
                .and_then(|records| records.latest(|_| true).cloned())
                .map(|r| (r.at_ms, r.actor)),
            Some((RV_T0 + 8_100, OWNER))
        );
        assert_eq!(
            replay.arbitrated(&j, RV_T0 + 8_140, None),
            Some((OWNER, true))
        );
    }

    /// An operation made before a rename and read after it (another
    /// processor's buffer) names the name its file had when it was made:
    /// the owner's write of `LOG` at 500 ms explains a modify of `LOG` at
    /// 520 ms, though the rename of 1 s was read first. In an earlier 2.3.5 development
    /// build it followed the rename, and the modify took a third process's
    /// earlier write.
    #[test]
    fn an_operation_made_before_a_rename_and_read_after_it_keeps_its_name() {
        const OWNER: u32 = 5120;
        const THIRD: u32 = 3333;
        const NEW: u32 = 5121;
        const C: u64 = 0xffff_9a01_0002_0010;
        const Z: u64 = 0xffff_9a01_0002_0020;
        const RN: u64 = 0xffff_9a01_0002_0030;
        const KL: u64 = 0xffff_cf07_a2e5_b010;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\VideoDecodeStats";
        let log = format!(r"{dir}\LOG");
        let log_old = format!(r"{dir}\LOG.old");
        let events = vec![
            (OWNER, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &log)),
            (OWNER, 1, FILEIO_WRITE, rec_rw(C, KL, 0x0006_0a00)),
            (THIRD, 2, FILEIO_CREATE, rec_open(Z, RV_OPEN, &log)),
            (THIRD, 3, FILEIO_WRITE, rec_rw(Z, KL, 0x0006_0a00)),
            (THIRD, 4, FILEIO_CLEANUP, rec_simple(Z, KL)),
            (THIRD, 5, FILEIO_CLOSE, rec_simple(Z, KL)),
            // The rename, 1 s later, read first.
            (NEW, 999, FILEIO_CREATE, rec_open(RN, RV_OPEN, &log)),
            (
                NEW,
                1_000,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, KL, 10, &log_old),
            ),
            (NEW, 1_001, FILEIO_CLEANUP, rec_simple(RN, KL)),
            (NEW, 1_002, FILEIO_CLOSE, rec_simple(RN, KL)),
            // The owner's write at 500 ms (before the rename), read after it.
            (OWNER, 500, FILEIO_WRITE, rec_rw(C, KL, 0x0006_0a00)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        assert_eq!(replay.writer(&log, RV_T0 + 520), Some(OWNER));
        assert_eq!(
            replay.writer(&log_old, RV_T0 + 1_100),
            None,
            "the rename carried no other process's write"
        );
        // Shown done, the rename still leaves the earlier write where it
        // was made.
        for (at_ms, opcode, payload) in [
            (
                1_200,
                FILEIO_CREATE,
                rec_open(0xffff_9a01_0002_0040, RV_OPEN, &log_old),
            ),
            (
                1_201,
                FILEIO_QUERY_INFO,
                rec_info(0xffff_9a01_0002_0040, KL, 5),
            ),
        ] {
            replay.apply(MONITOR, (RV_T0 + at_ms) * 1_000, opcode, &payload);
        }
        replay.apply(
            OWNER,
            (RV_T0 + 501) * 1_000,
            FILEIO_WRITE,
            &rec_rw(C, KL, 0x0006_0a00),
        );
        replay.apply(
            OWNER,
            (RV_T0 + 1_300) * 1_000,
            FILEIO_WRITE,
            &rec_rw(C, KL, 0x0006_0a00),
        );
        assert_eq!(replay.writer(&log, RV_T0 + 520), Some(OWNER));
        assert_eq!(replay.writer(&log_old, RV_T0 + 1_320), Some(OWNER));
        assert!(replay
            .writes
            .get(&Replay::key(&log))
            .is_some_and(|records| records.records.iter().all(|r| r.at_ms < RV_T0 + 1_000)));
    }

    /// The deleting thread's whole sequence (open, delete, close) read after
    /// the first operations of the next file at the deleted file's key: the
    /// new file's object stays with the new file, and its own close names
    /// it. In an earlier 2.3.5 development build the late delete named the key's file
    /// again, the new file's object moved to the deleted path with it, and
    /// its later operations stayed there.
    #[test]
    fn a_delete_read_after_the_next_files_first_operation_moves_nothing() {
        const BROWSER: u32 = 6120;
        const OTHER: u32 = 2092;
        const DEL: u64 = 0xffff_9a01_0003_0010;
        const NEXT: u64 = 0xffff_9a01_0003_0020;
        const K: u64 = 0xffff_cf07_a2e5_c010;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop";
        let table = format!(r"{dir}\011907.ldb");
        let next = format!(r"{dir}\011923.ldb");
        let events = vec![
            // The new file's operations, read first.
            (
                OTHER,
                200,
                FILEIO_CREATE,
                rec_open(NEXT, RV_OVERWRITE_IF, &next),
            ),
            (OTHER, 201, FILEIO_WRITE, rec_rw(NEXT, K, 0x0006_0a00)),
            // The deleting thread's buffer, read after.
            (BROWSER, 100, FILEIO_CREATE, rec_open(DEL, RV_OPEN, &table)),
            (BROWSER, 101, FILEIO_DELETE, rec_info(DEL, K, 64)),
            (
                BROWSER,
                101,
                FILEIO_DELETE_PATH,
                rec_path_op(DEL, K, 64, &table),
            ),
            (BROWSER, 102, FILEIO_CLEANUP, rec_simple(DEL, K)),
            (BROWSER, 103, FILEIO_CLOSE, rec_simple(DEL, K)),
            // The new file's close.
            (OTHER, 300, FILEIO_CLEANUP, rec_simple(NEXT, K)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        assert_eq!(
            replay.standing(&table, OTHER, RV_T0 + 250),
            HolderStanding::Unseen
        );
        assert_eq!(
            replay.standing(&next, OTHER, RV_T0 + 250),
            HolderStanding::OwnObject
        );
        assert_eq!(
            replay.arbitrated(&next, RV_T0 + 320, None),
            Some((OTHER, true))
        );
        assert_eq!(replay.writer(&next, RV_T0 + 320), Some(OTHER));
        assert_eq!(
            replay.arbitrated(&table, RV_T0 + 150, None),
            Some((BROWSER, true))
        );
        assert_eq!(
            replay.standing(&next, BROWSER, RV_T0 + 250),
            HolderStanding::Unseen
        );
    }

    /// A delete disposition asked and not taken marks nothing: the owner's
    /// later rename of its log to `LOG.old`, then a new `LOG` held by
    /// another process, then the owner's close of the renamed log. The
    /// close is not the new `LOG`'s (no measured closer of `LOG`); it is
    /// `LOG.old`'s, the monitor's probe having shown the rename done. In an
    /// earlier 2.3.5 development
    /// build the delete marked the file, its key stopped moving, and the
    /// owner was the measured closer of the new `LOG`.
    #[test]
    fn a_delete_that_did_not_take_marks_nothing() {
        const OWNER: u32 = 6120;
        const PROBE_PID: u32 = 7777;
        const NEWCOMER: u32 = 2092;
        const C: u64 = 0xffff_9a01_0004_0010;
        const D: u64 = 0xffff_9a01_0004_0020;
        const RN: u64 = 0xffff_9a01_0004_0030;
        const N: u64 = 0xffff_9a01_0004_0040;
        const P: u64 = 0xffff_9a01_0004_0050;
        const K: u64 = 0xffff_cf07_a2e5_d010;
        const K2: u64 = 0xffff_cf07_a2e5_d020;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\VideoDecodeStats";
        let log = format!(r"{dir}\LOG");
        let log_old = format!(r"{dir}\LOG.old");
        let events = vec![
            (OWNER, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &log)),
            (OWNER, 1, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            // A delete disposition asked on the log, not taken.
            (PROBE_PID, 10, FILEIO_CREATE, rec_open(D, RV_OPEN, &log)),
            (PROBE_PID, 11, FILEIO_DELETE, rec_info(D, K, 13)),
            (
                PROBE_PID,
                11,
                FILEIO_DELETE_PATH,
                rec_path_op(D, K, 13, &log),
            ),
            (PROBE_PID, 12, FILEIO_CLEANUP, rec_simple(D, K)),
            (PROBE_PID, 13, FILEIO_CLOSE, rec_simple(D, K)),
            // The owner's next instance renames the log away.
            (OWNER, 1_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &log)),
            (
                OWNER,
                1_001,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, K, 10, &log_old),
            ),
            (OWNER, 1_002, FILEIO_CLEANUP, rec_simple(RN, K)),
            (OWNER, 1_003, FILEIO_CLOSE, rec_simple(RN, K)),
            // The monitor's probe of `LOG.old` shows the rename done.
            (
                MONITOR,
                1_500,
                FILEIO_CREATE,
                rec_open(P, RV_OPEN, &log_old),
            ),
            (MONITOR, 1_501, FILEIO_QUERY_INFO, rec_info(P, K, 5)),
            (MONITOR, 1_502, FILEIO_CLEANUP, rec_simple(P, K)),
            (MONITOR, 1_503, FILEIO_CLOSE, rec_simple(P, K)),
            // A new file at the old name, opened and kept open by another
            // process (a mapped write: no FileIo/Write through its object).
            (
                NEWCOMER,
                2_000,
                FILEIO_CREATE,
                rec_open(N, RV_OVERWRITE_IF, &log),
            ),
            (NEWCOMER, 2_001, FILEIO_QUERY_INFO, rec_info(N, K2, 5)),
            // The owner closes the renamed log, past the session's slack
            // of the rename's undecided span.
            (OWNER, 5_500, FILEIO_CLEANUP, rec_simple(C, K)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        assert_eq!(replay.arbitrated(&log, RV_T0 + 5_520, None), None);
        assert_eq!(
            replay.arbitrated(&log_old, RV_T0 + 5_520, None),
            Some((OWNER, true))
        );
        assert_eq!(
            replay.standing(&log, NEWCOMER, RV_T0 + 5_520),
            HolderStanding::OwnObject
        );
    }

    /// A file deleted, and seconds later a new file at the same name that
    /// gets the same key and is renamed over the store: nothing of the
    /// delete outlives its file, and the store's close names the saver.
    /// In an earlier 2.3.5 development build the delete's mark kept the new file's
    /// objects, and its close, under the temp name.
    #[test]
    fn a_delete_leaves_nothing_on_the_next_file_at_its_name_and_key() {
        const SAVER: u32 = 3544;
        const O1: u64 = 0xffff_9a01_0005_0010;
        const O2: u64 = 0xffff_9a01_0005_0020;
        const P: u64 = 0xffff_9a01_0005_0030;
        const K: u64 = 0xffff_cf07_a2e5_e010;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data";
        let temp = format!(r"{dir}\Local State.tmp");
        let store = format!(r"{dir}\Local State");
        let events = vec![
            (
                SAVER,
                0,
                FILEIO_CREATE,
                rec_open(O1, RV_OVERWRITE_IF, &temp),
            ),
            (SAVER, 1, FILEIO_WRITE, rec_rw(O1, K, 0x0006_0a00)),
            (SAVER, 2, FILEIO_DELETE, rec_info(O1, K, 13)),
            (SAVER, 3, FILEIO_CLEANUP, rec_simple(O1, K)),
            (SAVER, 4, FILEIO_CLOSE, rec_simple(O1, K)),
            // Seconds later the same name again, at the same key.
            (
                SAVER,
                5_000,
                FILEIO_CREATE,
                rec_open(O2, RV_OVERWRITE_IF, &temp),
            ),
            (SAVER, 5_001, FILEIO_WRITE, rec_rw(O2, K, 0x0006_0a00)),
            (
                SAVER,
                5_002,
                FILEIO_RENAME_PATH,
                rec_path_op(O2, K, 10, &store),
            ),
            // The monitor's probe of the store shows the rename done.
            (MONITOR, 5_003, FILEIO_CREATE, rec_open(P, RV_OPEN, &store)),
            (MONITOR, 5_003, FILEIO_QUERY_INFO, rec_info(P, K, 5)),
            // The saver writes and closes the store, past the session's
            // slack of the rename's undecided span.
            (SAVER, 9_000, FILEIO_WRITE, rec_rw(O2, K, 0x0006_0a00)),
            (SAVER, 9_001, FILEIO_CLEANUP, rec_simple(O2, K)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        assert_eq!(
            replay.arbitrated(&store, RV_T0 + 9_010, Some(RV_T0 + 9_000)),
            Some((SAVER, true))
        );
        assert_eq!(replay.arbitrated(&temp, RV_T0 + 9_010, None), None);
        assert_eq!(replay.writer(&store, RV_T0 + 9_010), Some(SAVER));
        // The first file's objects stay with its name.
        let records = replay
            .access_table
            .get(&Replay::key(&store))
            .expect("the store's record");
        assert!(records.objects.iter().all(|object| object.object == O2));
    }

    /// A file its owner deletes (an open for delete, the disposition, the
    /// close), as a browser deletes a table file of its profile it
    /// compacted. The file system notifies a modification with the delete,
    /// and nothing the session saw wrote the file: the delete names its
    /// remover, the writes table no one, and the close that raised the
    /// notification is the remover's only while the notification is handled
    /// within the delivery window. The file monitor reports the watch root
    /// as it was configured, here with a forward slash (`AppData/Local`):
    /// every table is keyed by the canonical path, so the spellings meet.
    /// What the tables cannot show is that nobody wrote the file, so the
    /// monitor leaves such an event's writer unmeasured
    /// (`fim::unnamed_writer_unmeasured`).
    #[test]
    fn a_deleted_file_names_its_remover_and_no_writer() {
        const OWNER: u32 = 12_652;
        const D: u64 = 0xffff_9a01_0005_0110;
        const K: u64 = 0xffff_cf07_a2e5_e110;
        let dir = r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop";
        let file = format!(r"{dir}\000123.ldb");
        let notified = file.replacen(r"AppData\Local", "AppData/Local", 1);
        assert_ne!(file, notified);
        let events = vec![
            (OWNER, 0, FILEIO_CREATE, rec_open(D, RV_OPEN, &file)),
            (OWNER, 0, FILEIO_DELETE, rec_info(D, K, 13)),
            (OWNER, 0, FILEIO_CLEANUP, rec_simple(D, K)),
            (OWNER, 0, FILEIO_CLOSE, rec_simple(D, K)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 1;
        assert_eq!(replay.remover(&notified, event_ms), Some(OWNER));
        assert_eq!(replay.writer(&notified, event_ms), None);
        // Handled right after it, the remover's close is the last operation
        // on the file and the only close: the close that raised the
        // notification, measured.
        assert_eq!(
            replay.arbitrated(&notified, event_ms, None),
            Some((OWNER, true))
        );
        // Handled more than the delivery window after it (a burst of
        // notifications ahead of this one): no closer, and nothing in the
        // tables names a writer, on a record that looks whole. That is not
        // "nobody wrote it".
        let late_ms = RV_T0 + RECORD_DELIVERY_WINDOW_MS + 500;
        assert_eq!(replay.remover(&notified, late_ms), Some(OWNER));
        assert_eq!(replay.writer(&notified, late_ms), None);
        assert_eq!(replay.arbitrated(&notified, late_ms, None), None);
        assert!(!replay.unmeasured(&notified, late_ms));
    }

    /// A rename through an object whose open the session did not see (a
    /// handle older than the session), or that was opened out of the
    /// roots, onto a watched name. The session reads the request, not its
    /// outcome; refused here (the target exists). The renamer's later write
    /// and close of its own object are not the target's: they name no file,
    /// and the target's record is unsure around them. Until 2026-12-15 the
    /// object named the target from the request on, and the renamer was the
    /// target's measured writer and closer.
    #[test]
    fn a_rename_the_table_cannot_keep_files_nothing_under_the_new_name() {
        const OWNER: u32 = 6120;
        const RENAMER: u32 = 7777;
        const R: u64 = 0xffff_9a01_0005_0210;
        const S0: u64 = 0xffff_9a01_0005_0220;
        const KR: u64 = 0xffff_cf07_a2e5_e210;
        const KS: u64 = 0xffff_cf07_a2e5_e220;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let s = format!(r"{dir}\Login Data");
        let outside = r"\Device\HarddiskVolume3\ProgramData\Vendor\cache.db";
        for opened_outside in [false, true] {
            let mut events = vec![
                (OWNER, 0, FILEIO_CREATE, rec_open(S0, RV_OPEN, &s)),
                (OWNER, 1, FILEIO_WRITE, rec_rw(S0, KS, 0x0006_0a00)),
                (OWNER, 2, FILEIO_CLEANUP, rec_simple(S0, KS)),
                (OWNER, 3, FILEIO_CLOSE, rec_simple(S0, KS)),
            ];
            if opened_outside {
                events.push((RENAMER, 4, FILEIO_CREATE, rec_open(R, RV_OPEN, outside)));
            }
            events.extend([
                (RENAMER, 5_000, FILEIO_RENAME, rec_info(R, KR, 10)),
                (
                    RENAMER,
                    5_000,
                    FILEIO_RENAME_PATH,
                    rec_path_op(R, KR, 10, &s),
                ),
                (RENAMER, 6_000, FILEIO_WRITE, rec_rw(R, KR, 0x0006_0a00)),
                (RENAMER, 6_010, FILEIO_CLEANUP, rec_simple(R, KR)),
            ]);
            let mut replay = Replay::new();
            replay.unrecorded = Some(r"\Device\HarddiskVolume3\ProgramData\");
            rv_run(&mut replay, &events);
            let event_ms = RV_T0 + 6_020;
            let label = if opened_outside {
                "opened out of the roots"
            } else {
                "opened before the session"
            };
            assert_eq!(replay.writer(&s, event_ms), Some(OWNER), "{label}");
            assert_eq!(replay.arbitrated(&s, event_ms, None), None, "{label}");
            assert!(replay.unmeasured(&s, event_ms), "{label}");
            assert_ne!(
                replay.standing(&s, RENAMER, event_ms),
                HolderStanding::OwnObject,
                "{label}"
            );
        }
    }

    /// A rename the file-object table cannot keep (the renaming object's
    /// open was not seen, or was read after the rename) is a rename of the
    /// file, not of that object: another process's object of the file,
    /// opened during the session before the rename, names no file for an
    /// operation after it either, and the access record gives the file's
    /// key up. Here the rename took and a new file stands at the old name:
    /// the other process's write and close of the renamed file are not the
    /// new file's. Until 2026-12-15 they were filed under the old name, as
    /// the new file's measured writer (and, when the other object carried
    /// no key before the rename, its measured closer).
    #[test]
    fn a_rename_the_table_cannot_keep_leaves_the_files_other_objects_unnamed() {
        const H: u32 = 4100;
        const R: u32 = 4200;
        const NEW: u32 = 4300;
        const C: u64 = 0xffff_9a01_0307_0010;
        const RN: u64 = 0xffff_9a01_0307_0020;
        const N: u64 = 0xffff_9a01_0307_0030;
        const K: u64 = 0xffff_cf07_a2f7_a010;
        const K2: u64 = 0xffff_cf07_a2f7_a020;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let log = format!(r"{dir}\Login Data");
        let log_old = format!(r"{dir}\Login Data.old");
        // The other object named the key before the rename, or carried none
        // (its open only); the renaming object's open was never read, or
        // was read after the rename.
        for (keyed, open_read_late) in [(true, false), (true, true), (false, false)] {
            let mut events = vec![(H, 0, FILEIO_CREATE, rec_open(C, RV_OPEN, &log))];
            if keyed {
                events.push((H, 1, FILEIO_QUERY_INFO, rec_info(C, K, 5)));
            }
            events.extend([
                (R, 1_000, FILEIO_RENAME, rec_info(RN, K, 10)),
                (
                    R,
                    1_000,
                    FILEIO_RENAME_PATH,
                    rec_path_op(RN, K, 10, &log_old),
                ),
            ]);
            if open_read_late {
                events.push((R, 999, FILEIO_CREATE, rec_open(RN, RV_OPEN, &log)));
            }
            events.extend([
                (R, 1_001, FILEIO_CLEANUP, rec_simple(RN, K)),
                (R, 1_002, FILEIO_CLOSE, rec_simple(RN, K)),
                // A new file at the old name; its writer keeps its handle (a
                // mapped view) when the other object carried no key.
                (
                    NEW,
                    1_010,
                    FILEIO_CREATE,
                    rec_open(N, RV_OVERWRITE_IF, &log),
                ),
                (NEW, 1_011, FILEIO_WRITE, rec_rw(N, K2, 0x0006_0a00)),
            ]);
            if keyed {
                events.extend([
                    (NEW, 1_020, FILEIO_CLEANUP, rec_simple(N, K2)),
                    (NEW, 1_021, FILEIO_CLOSE, rec_simple(N, K2)),
                ]);
            }
            events.extend([
                // H writes the renamed file through its object, and closes.
                (H, 1_200, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
                (H, 1_210, FILEIO_CLEANUP, rec_simple(C, K)),
            ]);
            let mut replay = Replay::new();
            rv_run(&mut replay, &events);
            let case = format!("keyed {keyed}, open read late {open_read_late}");
            // A modify of the new file notified at 1_250: H's write went to
            // no file.
            let event_ms = RV_T0 + 1_250;
            assert_eq!(replay.writer(&log, event_ms), Some(NEW), "{case}");
            assert_eq!(replay.writer(&log_old, event_ms), None, "{case}");
            for after_ms in [None, Some(RV_T0 + 1_011)] {
                assert!(
                    !matches!(replay.arbitrated(&log, event_ms, after_ms), Some((H, _))),
                    "{case}"
                );
            }
            assert!(replay.unmeasured(&log, event_ms), "{case}");
            assert_ne!(
                replay.standing(&log, H, RV_T0 + 1_205),
                HolderStanding::OwnObject,
                "{case}"
            );
        }
    }

    /// The same rename while the other object is older than the session:
    /// its operations go by key only, and the key, given up at the rename,
    /// files none of them under the old name.
    #[test]
    fn a_rename_the_table_cannot_keep_gives_its_key_up() {
        const H: u32 = 4100;
        const R: u32 = 4200;
        const NEW: u32 = 4300;
        const C: u64 = 0xffff_9a01_0309_0010;
        const RN: u64 = 0xffff_9a01_0309_0020;
        const N: u64 = 0xffff_9a01_0309_0030;
        const M: u64 = 0xffff_9a01_0309_0040;
        const K: u64 = 0xffff_cf07_a2f7_d010;
        const K2: u64 = 0xffff_cf07_a2f7_d020;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let log = format!(r"{dir}\Login Data");
        let log_old = format!(r"{dir}\Login Data.old");
        let events = vec![
            (MONITOR, 0, FILEIO_CREATE, rec_open(M, RV_OPEN, &log)),
            (MONITOR, 1, FILEIO_QUERY_INFO, rec_info(M, K, 5)),
            (MONITOR, 2, FILEIO_CLEANUP, rec_simple(M, K)),
            (MONITOR, 3, FILEIO_CLOSE, rec_simple(M, K)),
            (R, 1_000, FILEIO_RENAME, rec_info(RN, K, 10)),
            (
                R,
                1_000,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, K, 10, &log_old),
            ),
            (R, 1_001, FILEIO_CLEANUP, rec_simple(RN, K)),
            (R, 1_002, FILEIO_CLOSE, rec_simple(RN, K)),
            (
                NEW,
                1_010,
                FILEIO_CREATE,
                rec_open(N, RV_OVERWRITE_IF, &log),
            ),
            (NEW, 1_011, FILEIO_WRITE, rec_rw(N, K2, 0x0006_0a00)),
            (H, 1_200, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (H, 1_210, FILEIO_CLEANUP, rec_simple(C, K)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 1_250;
        assert_eq!(replay.writer(&log, event_ms), Some(NEW));
        assert!(!matches!(
            replay.arbitrated(&log, event_ms, None),
            Some((H, true))
        ));
        assert!(replay.unmeasured(&log, event_ms));
        assert_eq!(
            replay.standing(&log, H, RV_T0 + 1_205),
            HolderStanding::Forgotten
        );
    }

    /// A rename the table cannot keep, asked with the file's key, marks the
    /// key; when the table's bound pushes the mark out, the file's objects
    /// named before the rename keep naming no file for an operation after
    /// it: those that carried the key, and those that carried none yet,
    /// opened on a name the file could have. An object opened after the
    /// rename, or on another name, is not touched.
    #[test]
    fn a_pushed_out_unkept_rename_leaves_the_files_objects_unnamed() {
        const K: u64 = 0xC1;
        const C: u64 = 0x10;
        const D: u64 = 0x20;
        const E: u64 = 0x30;
        const RN: u64 = 0x40;
        let now = std::time::Instant::now();
        let mut objects = FileObjectPaths::new(4, std::time::Duration::from_secs(120));
        let log = r"C:\Users\alice\AppData\Local\App\LOG".to_string();
        let other = r"C:\Users\alice\AppData\Local\App\OTHER".to_string();
        let t0 = RV_T0 * 1_000;
        // C carries no key yet; D is another file.
        objects.opened(C, log.clone(), true, t0, now);
        objects.opened(D, other.clone(), true, t0 + 1, now);
        // LOG renamed to LOG.old through an object the table cannot keep
        // the rename for, then four more such renames of other keys push
        // its mark out.
        let renamed = objects.renamed_unkept(
            RN,
            ObjectName::Known(log.clone()),
            format!("{log}.old"),
            true,
            Some(K),
            t0 + 1_000,
            now,
        );
        assert!(matches!(renamed, ObjectName::Uncertain(_)));
        for i in 0..4u64 {
            objects.renamed_unkept(
                RN,
                ObjectName::Unknown,
                format!(r"C:\Users\alice\AppData\Local\App\x{i}"),
                true,
                Some(0xD0 + i),
                t0 + 2_000 + i,
                now,
            );
        }
        // E opened on LOG after the rename: a new file may stand there.
        objects.opened(E, log.clone(), true, t0 + 3_000, now);
        let at = t0 + 4_000;
        assert!(matches!(
            objects.name_at(C, Some(K), at),
            ObjectName::Uncertain(_)
        ));
        assert_eq!(objects.name_at(D, Some(0xE1), at), ObjectName::Known(other));
        assert_eq!(objects.name_at(E, Some(0xE2), at), ObjectName::Known(log));
    }

    /// A key given up loses its name when its mark is pushed out of the
    /// record's bound: an operation carrying it then waits for the key to
    /// be named again instead of going to the file it named before the
    /// rename, where a new file may stand. Until 2026-12-15 it went there,
    /// and a process holding the renamed file through a handle older than
    /// the session was the new file's measured closer.
    #[test]
    fn a_key_given_up_and_pushed_out_files_nothing_under_its_old_name() {
        const H: u32 = 4100;
        const NEW: u32 = 4300;
        const K: u64 = 0xA1;
        const K2: u64 = 0xA2;
        let table = FileAccessTable::new("given_up_pushed_out");
        let mut accesses = FileAccesses::new(2, std::time::Duration::from_secs(120));
        let now = std::time::Instant::now();
        let log = r"c:\users\alice\appdata\local\app\log".to_string();
        let log_old = r"c:\users\alice\appdata\local\app\log.old".to_string();
        let t0 = RV_T0 * 1_000;
        // The monitor names the key at LOG; H operates through a handle
        // older than the session (by key).
        accesses.observe(None, None, Some(K), Some(log.clone()), t0, now, &table);
        accesses.observe(
            Some(H),
            Some((0x10, ObjectUse::Use)),
            Some(K),
            None,
            t0 + 10,
            now,
            &table,
        );
        // LOG to LOG.old, given up at once (a rename the file-object table
        // could not keep), then two other keys given up push the mark out.
        accesses.rename_unkept(
            K,
            vec![log.clone(), log_old.clone()],
            t0 + 1_000_000,
            &table,
        );
        for (i, key) in [0xB1u64, 0xB2].into_iter().enumerate() {
            let name = format!(r"c:\users\alice\appdata\local\app\x{i}");
            accesses.rename_unkept(key, vec![name], t0 + 4_000_000 + i as u64, &table);
        }
        assert_eq!(accesses.path_of(K), None);
        // 100 s later: a new file at LOG, written once, closed; then H
        // writes and closes its handle to the renamed file.
        let later = t0 + 100_000_000;
        accesses.observe(
            Some(NEW),
            Some((0x20, ObjectUse::Open)),
            None,
            Some(log.clone()),
            later,
            now,
            &table,
        );
        accesses.observe(
            Some(NEW),
            Some((0x20, ObjectUse::Use)),
            Some(K2),
            Some(log.clone()),
            later + 1_000,
            now,
            &table,
        );
        accesses.observe(
            Some(NEW),
            Some((0x20, ObjectUse::Cleanup)),
            Some(K2),
            Some(log.clone()),
            later + 2_000,
            now,
            &table,
        );
        accesses.observe(
            Some(H),
            Some((0x10, ObjectUse::Use)),
            Some(K),
            None,
            later + 1_400_000,
            now,
            &table,
        );
        accesses.observe(
            Some(H),
            Some((0x10, ObjectUse::Cleanup)),
            Some(K),
            None,
            later + 1_500_000,
            now,
            &table,
        );
        let event_ms = (later + 1_600_000) / 1_000;
        let closer = closer_at(&table, &log, event_ms, Some(later / 1_000 + 1), |_| true);
        assert!(!closer.is_some_and(|closer| closer.pid == H));
        assert_ne!(
            holder_standing(&table, &log, H, event_ms - 50, event_ms - 50, |_| true),
            HolderStanding::OwnObject
        );
    }

    /// A rename carries the renamer's write to the new name when asked, and
    /// takes it back unless the rename is shown done: shown refused (an
    /// object opened on the old name after it carries the file's key while
    /// an object of the file from before it is open), or given up (no such
    /// object left). The target's modify then names its own writer again.
    /// A rename never carries another process's write.
    #[test]
    fn a_refused_rename_takes_back_the_write_it_carried() {
        const SAVER: u32 = 3544;
        const OTHER: u32 = 2092;
        const S: u64 = 0xffff_9a01_0006_0010;
        const W: u64 = 0xffff_9a01_0006_0020;
        const MOVE: u64 = 0xffff_9a01_0006_0030;
        const R: u64 = 0xffff_9a01_0006_0040;
        const KS: u64 = 0xffff_cf07_a2e5_f010;
        const K: u64 = 0xffff_cf07_a2e5_f020;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data";
        let temp = format!(r"{dir}\Local State~1.tmp");
        let store = format!(r"{dir}\Local State");
        // The saver's own object of the temp file stays open (refused), or
        // is freed before the probe (given up).
        for writer_object_open in [true, false] {
            let mut events = vec![
                (
                    OTHER,
                    0,
                    FILEIO_CREATE,
                    rec_open(S, RV_OVERWRITE_IF, &store),
                ),
                (OTHER, 1, FILEIO_WRITE, rec_rw(S, KS, 0x0006_0a00)),
                (OTHER, 2, FILEIO_CLEANUP, rec_simple(S, KS)),
                (OTHER, 3, FILEIO_CLOSE, rec_simple(S, KS)),
                (
                    SAVER,
                    10,
                    FILEIO_CREATE,
                    rec_open(W, RV_OVERWRITE_IF, &temp),
                ),
                (SAVER, 11, FILEIO_WRITE, rec_rw(W, K, 0x0006_0a00)),
                (SAVER, 12, FILEIO_CLEANUP, rec_simple(W, K)),
            ];
            if !writer_object_open {
                events.push((SAVER, 13, FILEIO_CLOSE, rec_simple(W, K)));
            }
            events.extend([
                // MoveFileW over the existing store: refused.
                (SAVER, 20, FILEIO_CREATE, rec_open(MOVE, RV_OPEN, &temp)),
                (
                    SAVER,
                    21,
                    FILEIO_RENAME_PATH,
                    rec_path_op(MOVE, K, 10, &store),
                ),
                (SAVER, 22, FILEIO_CLEANUP, rec_simple(MOVE, K)),
                (SAVER, 23, FILEIO_CLOSE, rec_simple(MOVE, K)),
            ]);
            let mut replay = Replay::new();
            rv_run(&mut replay, &events);
            assert_eq!(
                replay.writer(&store, RV_T0 + 25),
                Some(SAVER),
                "carried when asked"
            );
            // The temp file is opened again under its name.
            rv_run(
                &mut replay,
                &[
                    (SAVER, 30, FILEIO_CREATE, rec_open(R, RV_OPEN, &temp)),
                    (SAVER, 31, FILEIO_QUERY_INFO, rec_info(R, K, 5)),
                ],
            );
            assert_eq!(replay.writer(&store, RV_T0 + 40), Some(OTHER));
            // Within the session's slack of the rename's span, the store's
            // closer is not vouched for.
            assert_eq!(
                replay.arbitrated(&store, RV_T0 + 40, None),
                Some((OTHER, false))
            );
            assert_eq!(replay.closer(&temp, RV_T0 + 40), Some(SAVER));
            // Refused, the temp file is told again; given up, its key
            // names no file from the rename on.
            assert_eq!(
                replay
                    .accesses
                    .unsure_names(K, (RV_T0 + 40) * 1_000)
                    .is_some(),
                !writer_object_open
            );
        }

        // Another process's write is never carried.
        let mut replay = Replay::new();
        rv_run(
            &mut replay,
            &[
                (
                    OTHER,
                    10,
                    FILEIO_CREATE,
                    rec_open(W, RV_OVERWRITE_IF, &temp),
                ),
                (OTHER, 11, FILEIO_WRITE, rec_rw(W, K, 0x0006_0a00)),
                (SAVER, 20, FILEIO_CREATE, rec_open(MOVE, RV_OPEN, &temp)),
                (
                    SAVER,
                    21,
                    FILEIO_RENAME_PATH,
                    rec_path_op(MOVE, K, 10, &store),
                ),
            ],
        );
        assert_eq!(replay.writer(&store, RV_T0 + 25), None);
    }

    /// An operation through an object of a file whose rename is undecided
    /// is not taken: it is counted, the object's record says it may lack
    /// operations from then on, and both names read as unknown around it,
    /// so that no holder of them is named measured over the gap. Once the
    /// rename is refused the key's operations are filed again; once a
    /// rename is given up, they are not taken for as long as its mark lasts.
    #[test]
    fn an_operation_whose_file_cannot_be_told_is_counted_and_leaves_its_files_unknown() {
        let table = FileAccessTable::new("test_unsure_drops");
        let mut accesses = FileAccesses::new(64, std::time::Duration::from_secs(120));
        let now = std::time::Instant::now();
        let s = 1_000_000_000u64;
        let at_ms = |at_us: u64| at_us / 1_000;
        let standing = |path: &str, pid: u32, at_us: u64| {
            holder_standing(&table, path, pid, at_ms(at_us), at_ms(at_us), |_| true)
        };
        let op = |accesses: &mut FileAccesses, kind: ObjectUse, named: Option<&str>, at_us: u64| {
            accesses.observe(
                Some(5),
                Some((0x10, kind)),
                (kind != ObjectUse::Open).then_some(9),
                named.map(str::to_string),
                at_us,
                now,
                &table,
            )
        };
        op(&mut accesses, ObjectUse::Open, Some("c:/w/a"), s);
        op(&mut accesses, ObjectUse::Use, Some("c:/w/a"), s + 100_000);
        accesses.rename_asked(
            9,
            "c:/w/a".to_string(),
            Some("c:/w/b".to_string()),
            s + 500_000,
            now,
            &table,
        );
        for i in 0..10u64 {
            op(
                &mut accesses,
                ObjectUse::Use,
                None,
                s + 1_000_000 + i * 1_000,
            );
        }
        assert_eq!(table.unsure_drops(), 10);
        assert_eq!(
            standing("c:/w/a", 5, s + 100_000),
            HolderStanding::OwnObject
        );
        assert_eq!(
            standing("c:/w/a", 5, s + 1_000_000),
            HolderStanding::Forgotten
        );
        assert_eq!(
            standing("c:/w/b", 5, s + 1_000_000),
            HolderStanding::Forgotten
        );
        assert!(forgot_at(&table, "c:/w/a", at_ms(s + 1_000_000)));
        assert!(forgot_at(&table, "c:/w/b", at_ms(s + 1_000_000)));
        let outcome = |at_us: u64, decided_us: u64, decision| RenameOutcome {
            key: 9,
            from: "c:/w/a".to_string(),
            to: "c:/w/b".to_string(),
            at_us,
            decided_us,
            requester: 6,
            carried_ms: None,
            decision,
        };
        accesses.rename_resolved(
            &outcome(s + 500_000, s + 1_500_000, RenameDecision::Refused),
            now,
            &table,
        );
        // Long after: the names are whole again, but the object whose
        // operations were lost is never read as the holder's own.
        assert!(!forgot_at(&table, "c:/w/a", at_ms(s + 5_000_000)));
        assert_eq!(
            standing("c:/w/a", 5, s + 5_000_000),
            HolderStanding::Forgotten
        );
        assert_eq!(standing("c:/w/b", 5, s + 5_000_000), HolderStanding::Unseen);
        // Refused: the key's operations are filed again.
        op(&mut accesses, ObjectUse::Use, None, s + 6_000_000);
        assert_eq!(table.unsure_drops(), 10);
        // A rename given up: its key's operations made after it are not
        // taken.
        accesses.rename_asked(
            9,
            "c:/w/a".to_string(),
            Some("c:/w/b".to_string()),
            s + 7_000_000,
            now,
            &table,
        );
        accesses.rename_resolved(
            &outcome(s + 7_000_000, s + 7_500_000, RenameDecision::Forgotten),
            now,
            &table,
        );
        op(&mut accesses, ObjectUse::Use, None, s + 20_000_000);
        assert_eq!(table.unsure_drops(), 11);
        assert!(forgot_at(&table, "c:/w/a", at_ms(s + 20_000_000)));
        assert!(forgot_at(&table, "c:/w/b", at_ms(s + 20_000_000)));
        // One read late, made before the rename, is filed.
        op(&mut accesses, ObjectUse::Use, None, s + 6_500_000);
        assert_eq!(table.unsure_drops(), 11);
    }

    /// The holder of a file renamed under it, while the rename is
    /// undecided: its write and its close name no file, and the access
    /// record reads the new name as unknown around them, so the renamer's
    /// close is never the measured closer of the holder's modify. Shown
    /// done later, the rename moves the holder's object, whose operations
    /// stay lost: still no measured closer. A flood of operations whose
    /// file cannot be told changes nothing: each is counted and marks its
    /// own files.
    #[test]
    fn a_holder_s_close_after_an_undecided_rename_never_names_the_renamer() {
        const PREV: u32 = 5120;
        const NEXT: u32 = 5121;
        const H3: u32 = 9393;
        const R3P: u32 = 9394;
        const C: u64 = 0xffff_9a01_0102_0010;
        const RN: u64 = 0xffff_9a01_0102_0020;
        const N: u64 = 0xffff_9a01_0102_0030;
        const M: u64 = 0xffff_9a01_0102_0040;
        const O3: u64 = 0xffff_9a01_0102_0050;
        const R3: u64 = 0xffff_9a01_0102_0060;
        const K: u64 = 0xffff_cf07_a2e6_b010;
        const K2: u64 = 0xffff_cf07_a2e6_b020;
        const K3: u64 = 0xffff_cf07_a2e6_b030;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\VideoDecodeStats";
        let log = format!(r"{dir}\LOG");
        let log_old = format!(r"{dir}\LOG.old");
        let other = format!(r"{dir}\other.log");
        let other_old = format!(r"{dir}\other.log.old");
        let base = vec![
            (PREV, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &log)),
            (PREV, 1, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (NEXT, 999, FILEIO_CREATE, rec_open(RN, RV_OPEN, &log)),
            (NEXT, 1_000, FILEIO_RENAME, rec_info(RN, K, 10)),
            (
                NEXT,
                1_000,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, K, 10, &log_old),
            ),
            (NEXT, 1_001, FILEIO_CLEANUP, rec_simple(RN, K)),
            (NEXT, 1_002, FILEIO_CLOSE, rec_simple(RN, K)),
            (
                NEXT,
                1_010,
                FILEIO_CREATE,
                rec_open(N, RV_OVERWRITE_IF, &log),
            ),
            (NEXT, 1_011, FILEIO_WRITE, rec_rw(N, K2, 0x0006_0a00)),
            // The previous instance writes its log (renamed) and closes it.
            (PREV, 1_200, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (PREV, 1_210, FILEIO_CLEANUP, rec_simple(C, K)),
        ];
        let event_ms = RV_T0 + 1_250;
        let witness = vec![
            (
                MONITOR,
                3_000,
                FILEIO_CREATE,
                rec_open(M, RV_OPEN, &log_old),
            ),
            (MONITOR, 3_001, FILEIO_QUERY_INFO, rec_info(M, K, 5)),
            (MONITOR, 3_002, FILEIO_CLEANUP, rec_simple(M, K)),
            (MONITOR, 3_003, FILEIO_CLOSE, rec_simple(M, K)),
        ];

        // Undecided.
        let mut replay = Replay::new();
        rv_run(&mut replay, &base);
        assert_eq!(replay.writer(&log_old, event_ms), None);
        assert_eq!(replay.arbitrated(&log_old, event_ms, None), None);
        assert_eq!(
            replay.standing(&log_old, PREV, RV_T0 + 1_205),
            HolderStanding::Forgotten
        );
        assert_eq!(
            replay.standing(&log_old, NEXT, RV_T0 + 1_205),
            HolderStanding::Forgotten
        );
        assert!(forgot_at(
            &replay.access_table,
            &Replay::key(&log_old),
            event_ms
        ));
        assert!(forgot_at(
            &replay.access_table,
            &Replay::key(&log),
            event_ms
        ));

        // Shown done by the monitor's probe.
        rv_run(&mut replay, &witness);
        assert_eq!(replay.arbitrated(&log_old, event_ms, None), None);
        assert_eq!(
            replay.standing(&log_old, PREV, RV_T0 + 1_205),
            HolderStanding::Forgotten
        );
        assert!(forgot_at(
            &replay.access_table,
            &Replay::key(&log_old),
            event_ms
        ));

        // The same with another file's undecided rename flooding the record
        // before the witness.
        let mut flooded = Replay::new();
        rv_run(&mut flooded, &base);
        let flood = vec![
            (
                H3,
                1_300,
                FILEIO_CREATE,
                rec_open(O3, RV_OVERWRITE_IF, &other),
            ),
            (H3, 1_301, FILEIO_WRITE, rec_rw(O3, K3, 0x0006_0a00)),
            (R3P, 1_400, FILEIO_CREATE, rec_open(R3, RV_OPEN, &other)),
            (R3P, 1_401, FILEIO_RENAME, rec_info(R3, K3, 10)),
            (
                R3P,
                1_401,
                FILEIO_RENAME_PATH,
                rec_path_op(R3, K3, 10, &other_old),
            ),
            (R3P, 1_402, FILEIO_CLEANUP, rec_simple(R3, K3)),
            (R3P, 1_403, FILEIO_CLOSE, rec_simple(R3, K3)),
        ];
        rv_run(&mut flooded, &flood);
        let drops = flooded.access_table.unsure_drops();
        for i in 0..5_000u64 {
            flooded.apply(
                H3,
                (RV_T0 + 1_500) * 1_000 + i,
                FILEIO_QUERY_INFO,
                &rec_info(O3, K3, 5),
            );
        }
        assert_eq!(flooded.access_table.unsure_drops(), drops + 5_000);
        rv_run(&mut flooded, &witness);
        assert_eq!(flooded.arbitrated(&log_old, event_ms, None), None);
        assert_eq!(
            flooded.standing(&log_old, PREV, RV_T0 + 1_205),
            HolderStanding::Forgotten
        );
        assert_eq!(
            flooded.standing(&other_old, H3, RV_T0 + 1_502),
            HolderStanding::Forgotten
        );
    }

    /// A process operating through the requester's object (an inherited
    /// handle) is never filed under the target of a rename the requester
    /// asked, refused or not shown: nothing moves at the request. The
    /// target reads as unknown while the rename is undecided.
    #[test]
    fn a_rename_request_moves_no_object_of_another_process() {
        const REQ: u32 = 7777;
        const CHILD: u32 = 8888;
        const W: u32 = 3000;
        const O: u64 = 0xffff_9a01_0103_0010;
        const RN: u64 = 0xffff_9a01_0103_0020;
        const M: u64 = 0xffff_9a01_0103_0030;
        const W0: u64 = 0xffff_9a01_0103_0040;
        const KJ: u64 = 0xffff_cf07_a2e6_c010;
        const KS: u64 = 0xffff_cf07_a2e6_c020;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let j = format!(r"{dir}\Local Storage\leveldb\LOG");
        let s = format!(r"{dir}\Login Data");
        let events = vec![
            (MONITOR, 50, FILEIO_CREATE, rec_open(M, RV_OPEN, &s)),
            (MONITOR, 51, FILEIO_QUERY_INFO, rec_info(M, KS, 5)),
            (MONITOR, 52, FILEIO_CLEANUP, rec_simple(M, KS)),
            (MONITOR, 53, FILEIO_CLOSE, rec_simple(M, KS)),
            (REQ, 100, FILEIO_CREATE, rec_open(O, RV_OPEN, &j)),
            (REQ, 101, FILEIO_WRITE, rec_rw(O, KJ, 0x0006_0a00)),
            (CHILD, 200, FILEIO_WRITE, rec_rw(O, KJ, 0x0006_0a00)),
            (REQ, 5_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &j)),
            (REQ, 5_001, FILEIO_RENAME, rec_info(RN, KJ, 10)),
            (REQ, 5_001, FILEIO_RENAME_PATH, rec_path_op(RN, KJ, 10, &s)),
            (REQ, 5_002, FILEIO_CLEANUP, rec_simple(RN, KJ)),
            (REQ, 5_003, FILEIO_CLOSE, rec_simple(RN, KJ)),
            (CHILD, 6_050, FILEIO_WRITE, rec_rw(O, KJ, 0x0006_0a00)),
            (W, 6_100, FILEIO_WRITE, rec_rw(W0, KS, 0x0006_0a00)),
            (CHILD, 6_130, FILEIO_CLEANUP, rec_simple(O, KJ)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 6_140;
        assert_eq!(
            replay.standing(&s, CHILD, RV_T0 + 6_120),
            HolderStanding::Forgotten
        );
        assert_eq!(replay.arbitrated(&s, event_ms, None), None);
        assert_eq!(replay.writer(&s, event_ms), None);
        assert!(forgot_at(&replay.access_table, &Replay::key(&s), event_ms));
        // Before the request, the child held the requester's file through
        // a handle of its own.
        assert_eq!(
            replay.standing(&j, CHILD, RV_T0 + 200),
            HolderStanding::OwnObject
        );
    }

    /// An object opened before the session belongs to the first process
    /// seen using it; that being the requester changes nothing: the
    /// object's later operations through the real owner are filed under no
    /// name the rename could have given it while the rename is undecided.
    #[test]
    fn a_rename_request_moves_no_object_opened_before_the_session() {
        const REQ: u32 = 7777;
        const OWNER: u32 = 6120;
        const O2: u64 = 0xffff_9a01_0104_0010;
        const RN: u64 = 0xffff_9a01_0104_0020;
        const M: u64 = 0xffff_9a01_0104_0030;
        const M2: u64 = 0xffff_9a01_0104_0040;
        const KJ: u64 = 0xffff_cf07_a2e6_d010;
        const KS: u64 = 0xffff_cf07_a2e6_d020;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let j = format!(r"{dir}\Local Storage\leveldb\LOG");
        let s = format!(r"{dir}\Login Data");
        let events = vec![
            (MONITOR, 4, FILEIO_CREATE, rec_open(M2, RV_OPEN, &j)),
            (MONITOR, 5, FILEIO_QUERY_INFO, rec_info(M2, KJ, 5)),
            (MONITOR, 6, FILEIO_CLEANUP, rec_simple(M2, KJ)),
            (MONITOR, 7, FILEIO_CLOSE, rec_simple(M2, KJ)),
            (MONITOR, 50, FILEIO_CREATE, rec_open(M, RV_OPEN, &s)),
            (MONITOR, 51, FILEIO_QUERY_INFO, rec_info(M, KS, 5)),
            (MONITOR, 52, FILEIO_CLEANUP, rec_simple(M, KS)),
            (MONITOR, 53, FILEIO_CLOSE, rec_simple(M, KS)),
            (REQ, 10, FILEIO_QUERY_INFO, rec_info(O2, KJ, 5)),
            (OWNER, 20, FILEIO_WRITE, rec_rw(O2, KJ, 0x0006_0a00)),
            (REQ, 5_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &j)),
            (REQ, 5_001, FILEIO_RENAME, rec_info(RN, KJ, 10)),
            (REQ, 5_001, FILEIO_RENAME_PATH, rec_path_op(RN, KJ, 10, &s)),
            (REQ, 5_002, FILEIO_CLEANUP, rec_simple(RN, KJ)),
            (REQ, 5_003, FILEIO_CLOSE, rec_simple(RN, KJ)),
            (OWNER, 6_050, FILEIO_WRITE, rec_rw(O2, KJ, 0x0006_0a00)),
            (OWNER, 6_130, FILEIO_CLEANUP, rec_simple(O2, KJ)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 6_140;
        assert_eq!(
            replay.standing(&s, OWNER, RV_T0 + 6_120),
            HolderStanding::Forgotten
        );
        assert_eq!(replay.arbitrated(&s, event_ms, None), None);
        assert_eq!(
            replay.standing(&j, OWNER, RV_T0 + 6_120),
            HolderStanding::Forgotten,
            "its operations after the request were not taken"
        );
        assert_eq!(replay.arbitrated(&j, event_ms, None), None);
    }

    /// A refused rename whose file's last object closes before anything
    /// shows it: the kernel gives the freed key to the next file opened at
    /// the target, whose operation shows nothing. The rename is given up,
    /// and the old file's holder is filed under neither name.
    #[test]
    fn a_reused_key_never_witnesses_a_rename() {
        const OWNER: u32 = 6120;
        const REQ: u32 = 7777;
        const NEWCOMER: u32 = 2092;
        const C: u64 = 0xffff_9a01_0105_0010;
        const RN: u64 = 0xffff_9a01_0105_0020;
        const N: u64 = 0xffff_9a01_0105_0030;
        const K: u64 = 0xffff_cf07_a2e6_e010;
        let dir =
            r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default";
        let j = format!(r"{dir}\Local Storage\leveldb\LOG");
        let s = format!(r"{dir}\Login Data");
        let events = vec![
            (OWNER, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &j)),
            (OWNER, 1, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (REQ, 5_000, FILEIO_CREATE, rec_open(RN, RV_OPEN, &j)),
            (REQ, 5_001, FILEIO_RENAME, rec_info(RN, K, 10)),
            (REQ, 5_001, FILEIO_RENAME_PATH, rec_path_op(RN, K, 10, &s)),
            (REQ, 5_002, FILEIO_CLEANUP, rec_simple(RN, K)),
            (REQ, 5_003, FILEIO_CLOSE, rec_simple(RN, K)),
            (OWNER, 6_100, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (OWNER, 6_130, FILEIO_CLEANUP, rec_simple(C, K)),
            (OWNER, 6_131, FILEIO_CLOSE, rec_simple(C, K)),
            (NEWCOMER, 7_000, FILEIO_CREATE, rec_open(N, RV_OPEN, &s)),
            (NEWCOMER, 7_001, FILEIO_QUERY_INFO, rec_info(N, K, 5)),
        ];
        let mut replay = Replay::new();
        rv_run(&mut replay, &events);
        let event_ms = RV_T0 + 6_140;
        assert!(replay.objects.renames.get(&K).is_none(), "given up");
        assert_eq!(
            replay.standing(&s, OWNER, RV_T0 + 6_120),
            HolderStanding::Forgotten
        );
        assert_eq!(replay.arbitrated(&s, event_ms, None), None);
        assert_eq!(
            replay.standing(&j, OWNER, RV_T0 + 6_120),
            HolderStanding::Forgotten
        );
        assert_eq!(replay.writer(&s, event_ms), None);
        assert!(forgot_at(&replay.access_table, &Replay::key(&s), event_ms));
        // The newcomer's own object names the store.
        assert_eq!(
            replay.standing(&s, NEWCOMER, RV_T0 + 7_001),
            HolderStanding::OwnObject
        );
    }

    /// The two tables give up an undecided rename at the same moment: the
    /// file-object table at its TTL, the access record by its outcome. The
    /// holder's later operations through its object from before the rename
    /// name no file, never the old name, where the next file now is: the
    /// holder is never the measured closer of that file's modify.
    #[test]
    fn an_undecided_rename_given_up_leaves_the_holder_under_no_name() {
        const PREV: u32 = 5120;
        const NEXT: u32 = 5121;
        const C: u64 = 0xffff_9a01_0106_0010;
        const RN: u64 = 0xffff_9a01_0106_0020;
        const N: u64 = 0xffff_9a01_0106_0030;
        const K: u64 = 0xffff_cf07_a2e6_f010;
        const K2: u64 = 0xffff_cf07_a2e6_f020;
        let dir = r"\Device\HarddiskVolume3\Users\alice\AppData\Local\Google\Chrome\User Data\Default\VideoDecodeStats";
        let log = format!(r"{dir}\LOG");
        let log_old = format!(r"{dir}\LOG.old");
        let mut replay = Replay::new();
        let before = vec![
            (PREV, 0, FILEIO_CREATE, rec_open(C, RV_OVERWRITE_IF, &log)),
            (PREV, 1, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
            (NEXT, 999, FILEIO_CREATE, rec_open(RN, RV_OPEN, &log)),
            (NEXT, 1_000, FILEIO_RENAME, rec_info(RN, K, 10)),
            (
                NEXT,
                1_000,
                FILEIO_RENAME_PATH,
                rec_path_op(RN, K, 10, &log_old),
            ),
            (NEXT, 1_001, FILEIO_CLEANUP, rec_simple(RN, K)),
            (NEXT, 1_002, FILEIO_CLOSE, rec_simple(RN, K)),
            (
                NEXT,
                1_010,
                FILEIO_CREATE,
                rec_open(N, RV_OVERWRITE_IF, &log),
            ),
            (NEXT, 1_011, FILEIO_WRITE, rec_rw(N, K2, 0x0006_0a00)),
        ];
        rv_run(&mut replay, &before);
        let early = replay.objects.name_at(C, Some(K), (RV_T0 + 1_100) * 1_000);
        assert!(matches!(early, ObjectName::Uncertain(_)));
        // Past the file-object table's TTL (120 s in the replay).
        replay.skew = std::time::Duration::from_secs(200);
        let after = vec![
            (NEXT, 43_000, FILEIO_WRITE, rec_rw(N, K2, 0x0006_0a00)),
            (PREV, 45_100, FILEIO_WRITE, rec_rw(C, K, 0x0006_0a00)),
        ];
        rv_run(&mut replay, &after);
        assert!(replay.objects.renames.get(&K).is_none(), "given up");
        assert!(matches!(
            replay.objects.name_at(C, Some(K), (RV_T0 + 45_100) * 1_000),
            ObjectName::Uncertain(_)
        ));
        rv_run(
            &mut replay,
            &[(PREV, 45_110, FILEIO_CLEANUP, rec_simple(C, K))],
        );
        let event_ms = RV_T0 + 45_150;
        assert_eq!(
            replay.standing(&log, PREV, RV_T0 + 45_105),
            HolderStanding::Forgotten
        );
        assert_eq!(
            replay.arbitrated(&log, event_ms, Some(RV_T0 + 43_000)),
            None
        );
        assert_eq!(replay.writer(&log, event_ms), Some(NEXT));
        assert_eq!(
            replay.standing(&log_old, PREV, RV_T0 + 45_105),
            HolderStanding::Forgotten
        );
        assert!(forgot_at(
            &replay.access_table,
            &Replay::key(&log),
            event_ms
        ));
    }
}
