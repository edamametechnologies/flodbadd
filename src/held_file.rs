//! Whether a descriptor of a process holds, for reading, the file its path
//! names here (Linux).
//!
//! The content scan reads with the rights of the process that measures. So
//! an open file is read for its holder only when the holder was shown to hold
//! it for reading, in one of two ways, each on readings made while the path's
//! file is kept open here:
//!
//! - **By the descriptor's own record**, on a file system that is one inode
//!   space per mount ([`Filesystem::OneInodeSpace`]): one fdinfo record gives
//!   the open mode, the mount and the inode, and they are the path's.
//! - **By its file and the holder's right**, everywhere else and for a holder
//!   that sees other mounts: the descriptor was opened to read, its file and
//!   the path's are one ([`FileIdentity`]), and the holder may read that file
//!   itself ([`right_to_read`]). The holder's credentials are read before and
//!   after, and must not have changed.
//!
//! The holder is only observed, through `/proc`: nothing of it is opened,
//! duplicated or closed. What neither way shows is undecided, and counted.

use crate::open_files::{opened_to_read, FdInfo, Holding};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Which file it is, as `statx` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    device: (u32, u32),
    inode: u64,
    /// The subvolume, where the file system reports it.
    subvolume: Option<u64>,
    /// The birth time, where the file system keeps one.
    born: Option<(i64, u32)>,
}

/// A file as `statx` describes it: which one, and who may read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileFacts {
    identity: FileIdentity,
    regular: bool,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// What the kind of a mount's file system says of its inode numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Filesystem {
    /// One inode space per mount, on the mount's own device: mount and inode
    /// name one file.
    OneInodeSpace,
    /// [`FileIdentity`] names one file.
    Identified,
    /// bcachefs: [`FileIdentity`] names one file with its subvolume.
    Bcachefs,
    /// FUSE and virtiofs: another program answers for the files.
    Served,
    /// Any other, network file systems among them: two files may carry one
    /// identity.
    Other,
}

impl Filesystem {
    /// The kind of a file system by the name `mountinfo` gives it.
    fn named(name: &str) -> Self {
        match name {
            "ext2" | "ext3" | "ext4" | "xfs" => Self::OneInodeSpace,
            "btrfs" | "overlay" | "tmpfs" | "zfs" | "f2fs" | "squashfs" | "erofs" | "sysfs"
            | "cgroup" | "cgroup2" => Self::Identified,
            "bcachefs" => Self::Bcachefs,
            "fuse" | "fuseblk" | "virtiofs" => Self::Served,
            _ if name.starts_with("fuse.") || name.starts_with("fuseblk.") => Self::Served,
            _ => Self::Other,
        }
    }
}

/// The mounts of this process's namespace, by mount id: the mount's device
/// and its file system.
type Mounts = HashMap<u64, ((u32, u32), Filesystem)>;

/// Reads a `/proc/self/mountinfo` table: `<id> <parent> <major>:<minor>
/// <root> <mount point> <options> [<tag>...] - <file system> <source>
/// <options>`. A line that does not read is left out.
fn parse_mounts(table: &str) -> Mounts {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let id = fields.next()?.parse().ok()?;
            let (major, minor) = fields.nth(1)?.split_once(':')?;
            let device = (major.parse().ok()?, minor.parse().ok()?);
            // Past the root, the mount point and the options, which are
            // never a lone dash.
            let name = fields.skip(3).skip_while(|field| *field != "-").nth(1)?;
            Some((id, (device, Filesystem::named(name))))
        })
        .collect()
}

/// The file system of `mount`, for a file `statx` puts on `device`. One that
/// is not on the mount's own device is not in the mount's one inode space,
/// whatever the table says of the mount.
fn filesystem_of(mounts: &Mounts, mount: u64, device: (u32, u32)) -> Filesystem {
    match mounts.get(&mount) {
        Some((own, Filesystem::OneInodeSpace)) if *own != device => Filesystem::Other,
        Some((_, filesystem)) => *filesystem,
        None => Filesystem::Other,
    }
}

/// Who a process is to the kernel when it opens a file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Credentials {
    /// Real, effective, saved and file-system ids, in this order.
    uids: [u32; 4],
    gids: [u32; 4],
    groups: Vec<u32>,
    /// The effective capabilities.
    capabilities: u64,
    user_namespace: PathBuf,
}

/// The effective capabilities that read any file: `CAP_DAC_OVERRIDE` (1) and
/// `CAP_DAC_READ_SEARCH` (2).
const READS_ANY_FILE: u64 = (1 << 1) | (1 << 2);

/// The credentials a `/proc/<pid>/status` record gives, `None` when a line
/// of them is missing or does not read.
fn parse_credentials(status: &str, user_namespace: PathBuf) -> Option<Credentials> {
    let values = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
            .map(str::split_whitespace)
    };
    let ids = |key: &str| {
        let ids: Option<Vec<u32>> = values(key)?.map(|id| id.parse().ok()).collect();
        ids
    };
    Some(Credentials {
        uids: ids("Uid")?.try_into().ok()?,
        gids: ids("Gid")?.try_into().ok()?,
        groups: ids("Groups")?,
        capabilities: u64::from_str_radix(values("CapEff")?.next()?, 16).ok()?,
        user_namespace,
    })
}

/// What gives a process the right to read a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Right {
    /// It owns the file, and the owner may read it.
    Owner,
    /// It may read any file.
    AnyFile,
    /// The file's group or everyone may read it.
    Shared,
}

/// Whether a process with the credentials `holder` may read `file` itself,
/// as the kernel decides it from the file's owner, group and mode: the
/// owner's bit for its owner, else the group's for a member of its group,
/// else the others'. A process that may read any file must be in this
/// process's user namespace (`own_namespace`). `None` also where the answer
/// is not known from these: the process runs under two ids at once, or the
/// file's group or others' bit is read and an access list goes with it
/// (`access_list`).
fn right_to_read(
    holder: &Credentials,
    file: &FileFacts,
    own_namespace: &Path,
    access_list: impl FnOnce() -> bool,
) -> Option<Right> {
    let one = |ids: &[u32; 4]| ids.iter().all(|id| *id == ids[0]).then_some(ids[0]);
    let (uid, gid) = (one(&holder.uids)?, one(&holder.gids)?);
    if holder.capabilities & READS_ANY_FILE != 0 && holder.user_namespace == own_namespace {
        return Some(Right::AnyFile);
    }
    if uid == file.uid {
        return (file.mode & 0o400 != 0).then_some(Right::Owner);
    }
    let member = gid == file.gid || holder.groups.contains(&file.gid);
    let bit = if member { 0o040 } else { 0o004 };
    (file.mode & bit != 0 && !access_list()).then_some(Right::Shared)
}

/// The regular file a path names here, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Named {
    file: FileFacts,
    /// Its inode as a descriptor's fdinfo record gives it.
    inode: u64,
    mount: u64,
    filesystem: Filesystem,
}

/// What was read of a descriptor between two readings of its holder's
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reading {
    before: Credentials,
    after: Credentials,
    /// One fdinfo record of it.
    record: FdInfo,
    /// The file it holds.
    held: FileIdentity,
    /// The holder sees other mounts than this process does.
    other_mounts: bool,
}

/// What one `record` of a descriptor says where a mount and an inode name one
/// file; `None` when it is on another inode or mount.
fn by_record(record: &FdInfo, named: &Named) -> Option<Holding> {
    let same = record.ino == Some(named.inode) && record.mnt_id == Some(named.mount);
    match (opened_to_read(record.flags), same) {
        (false, _) => Some(Holding::NotRead),
        (true, true) => Some(Holding::Read),
        (true, false) => None,
    }
}

/// What `reading` says of a descriptor whose path names `named` here: `None`
/// when it holds another file.
fn by_right(
    reading: &Reading,
    named: &Named,
    own_namespace: &Path,
    access_list: impl FnOnce() -> bool,
) -> Option<Holding> {
    if reading.before != reading.after {
        return Some(Holding::Undecided);
    }
    if !opened_to_read(reading.record.flags) {
        return Some(Holding::NotRead);
    }
    if reading.record.ino != Some(named.inode) || reading.held != named.file.identity {
        return None;
    }
    // A holder that sees this process's mounts holds the path's file on the
    // path's own mount.
    if !reading.other_mounts && reading.record.mnt_id != Some(named.mount) {
        return Some(Holding::Undecided);
    }
    let right = right_to_read(&reading.before, &named.file, own_namespace, access_list);
    let shown = match (named.filesystem, right) {
        (Filesystem::Served, _) | (_, None) => false,
        (Filesystem::OneInodeSpace | Filesystem::Identified, Some(_)) => true,
        (Filesystem::Bcachefs, Some(_)) => named.file.identity.subvolume.is_some(),
        // The file may be another with the same identity: the right must
        // then hold for every file it could be on this mount.
        (Filesystem::Other, Some(Right::Shared)) => false,
        (Filesystem::Other, Some(Right::Owner | Right::AnyFile)) => {
            reading.record.mnt_id == Some(named.mount)
        }
    };
    Some(if shown {
        Holding::Read
    } else {
        Holding::Undecided
    })
}

#[cfg(target_os = "linux")]
pub(crate) use system::{holding_of, Descriptor, MountTable};

#[cfg(target_os = "linux")]
mod system {
    use super::{by_record, by_right, filesystem_of, parse_credentials, parse_mounts};
    use super::{Credentials, FileFacts, FileIdentity, Filesystem, Mounts, Named, Reading};
    use crate::open_files::{descriptor_record, open_path, own_record, Holding};
    use std::ffi::{c_char, c_int, c_long, c_short, c_ulong, c_void, CString};
    use std::fs::File;
    use std::io::{Error, ErrorKind, Read, Result};
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    // flodbadd has no libc dependency of its own; std links it.
    extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
        fn poll(asked: *mut PollFd, count: c_ulong, timeout: c_int) -> c_int;
        fn getxattr(
            path: *const c_char,
            name: *const c_char,
            value: *mut c_void,
            size: usize,
        ) -> isize;
    }

    #[cfg(target_arch = "x86_64")]
    const SYS_STATX: c_long = 332;
    #[cfg(target_arch = "x86")]
    const SYS_STATX: c_long = 383;
    #[cfg(target_arch = "arm")]
    const SYS_STATX: c_long = 397;
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    const SYS_STATX: c_long = 291;
    /// No system call: it answers `ENOSYS`, and no descriptor is decided.
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    const SYS_STATX: c_long = -1;

    const ENOENT: i32 = 2;
    const ESRCH: i32 = 3;
    const ENODATA: i32 = 61;
    const EOPNOTSUPP: i32 = 95;

    const POLLPRI: c_short = 0x2;
    const AT_FDCWD: c_int = -100;
    const AT_NO_AUTOMOUNT: c_int = 0x800;
    const AT_EMPTY_PATH: c_int = 0x1000;
    /// Answer from what the kernel has: a network or FUSE file system is not
    /// asked, so the call does not wait on a server.
    const AT_STATX_DONT_SYNC: c_int = 0x4000;
    const STATX_TYPE: u32 = 0x1;
    const STATX_MODE: u32 = 0x2;
    const STATX_UID: u32 = 0x8;
    const STATX_GID: u32 = 0x10;
    const STATX_INO: u32 = 0x100;
    const STATX_BTIME: u32 = 0x800;
    const STATX_SUBVOL: u32 = 0x8000;
    /// What every answer must give.
    const NEEDED: u32 = STATX_TYPE | STATX_MODE | STATX_UID | STATX_GID | STATX_INO;
    const S_IFMT: u16 = 0o170000;
    const S_IFREG: u16 = 0o100000;

    /// The C library's `struct pollfd`.
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        _answered: c_short,
    }

    /// The kernel's `struct statx_timestamp`.
    #[repr(C)]
    #[derive(Default)]
    struct StatxTimestamp {
        seconds: i64,
        nanoseconds: u32,
        _reserved: i32,
    }

    /// The kernel's `struct statx`, the same on every architecture.
    #[repr(C)]
    #[derive(Default)]
    struct Statx {
        mask: u32,
        _block_size: u32,
        _attributes: u64,
        _links: u32,
        uid: u32,
        gid: u32,
        mode: u16,
        _spare: u16,
        inode: u64,
        _size: u64,
        _blocks: u64,
        _attributes_mask: u64,
        _accessed: StatxTimestamp,
        born: StatxTimestamp,
        _changed: StatxTimestamp,
        _modified: StatxTimestamp,
        _special_device: [u32; 2],
        device_major: u32,
        device_minor: u32,
        _mount: u64,
        _direct_io: [u32; 2],
        subvolume: u64,
        _later: [u64; 11],
    }
    const _: () = assert!(std::mem::size_of::<Statx>() == 0x100);
    const _: () = assert!(std::mem::offset_of!(Statx, uid) == 0x14);
    const _: () = assert!(std::mem::offset_of!(Statx, device_major) == 0x88);
    const _: () = assert!(std::mem::offset_of!(Statx, subvolume) == 0xa0);

    /// `statx` of `path` below `directory`. It reads nothing of the file and
    /// needs no right on it.
    fn statx(directory: c_int, path: &std::ffi::CStr, flags: c_int) -> Result<FileFacts> {
        let mut found = Statx::default();
        // SAFETY: `path` is a C string, and `found` is a writable `struct
        // statx` of the kernel's size and layout (asserted above); both
        // outlive the call.
        let answer = unsafe {
            syscall(
                SYS_STATX,
                directory as c_long,
                path.as_ptr(),
                (flags | AT_STATX_DONT_SYNC) as c_long,
                (NEEDED | STATX_BTIME | STATX_SUBVOL) as c_long,
                &mut found as *mut Statx,
            )
        };
        if answer < 0 {
            return Err(Error::last_os_error());
        }
        if found.mask & NEEDED != NEEDED {
            return Err(Error::other("an incomplete answer from statx"));
        }
        let given = |bit: u32| found.mask & bit != 0;
        Ok(FileFacts {
            identity: FileIdentity {
                device: (found.device_major, found.device_minor),
                inode: found.inode,
                subvolume: given(STATX_SUBVOL).then_some(found.subvolume),
                born: given(STATX_BTIME).then_some((found.born.seconds, found.born.nanoseconds)),
            },
            regular: found.mode & S_IFMT == S_IFREG,
            mode: u32::from(found.mode & !S_IFMT),
            uid: found.uid,
            gid: found.gid,
        })
    }

    /// The file `opened` holds (`O_PATH` is enough).
    pub(super) fn facts_of(opened: &File) -> Result<FileFacts> {
        statx(opened.as_raw_fd(), c"", AT_EMPTY_PATH)
    }

    /// The file a process's descriptor holds, read through its `/proc` link.
    fn facts_of_held(descriptor: Descriptor) -> Result<FileFacts> {
        let link = format!("/proc/{}/fd/{}", descriptor.owner, descriptor.fd);
        statx(AT_FDCWD, &CString::new(link)?, AT_NO_AUTOMOUNT)
    }

    /// Whether an access list goes with the mode of the file `opened` holds.
    /// One that cannot be read counts as one.
    pub(super) fn has_access_list(opened: &File) -> bool {
        let Ok(link) = CString::new(format!("/proc/self/fd/{}", opened.as_raw_fd())) else {
            return true;
        };
        // SAFETY: two C strings that outlive the call; a null buffer of size
        // 0 asks for the attribute's size only.
        let size = unsafe {
            getxattr(
                link.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        size >= 0
            || !matches!(
                Error::last_os_error().raw_os_error(),
                Some(ENODATA | EOPNOTSUPP)
            )
    }

    /// The mounts of this process's namespace, read again when the kernel
    /// says they changed.
    ///
    /// It is asked about a file already open here, which keeps its mount and
    /// so the mount's id: a table that did not change since then is right
    /// about it.
    #[derive(Default)]
    pub(crate) struct MountTable(pub(super) Option<(File, Mounts)>);

    impl MountTable {
        /// The file system of an open file on `mount`, whose device `statx`
        /// says is `device`.
        pub(super) fn filesystem(&mut self, mount: u64, device: (u32, u32)) -> Result<Filesystem> {
            if let Some((_, mounts)) = self.0.as_ref().filter(|(table, _)| unchanged(table)) {
                return Ok(filesystem_of(mounts, mount, device));
            }
            self.0 = None;
            // A change after this open shows at the next use.
            let mut table = File::open("/proc/self/mountinfo")?;
            // A mount point may be named in any bytes.
            let mut text = Vec::new();
            table.read_to_end(&mut text)?;
            let mounts = parse_mounts(&String::from_utf8_lossy(&text));
            let found = filesystem_of(&mounts, mount, device);
            self.0 = Some((table, mounts));
            Ok(found)
        }
    }

    /// Whether no mount was made or removed since `table` was opened: the
    /// kernel flags a mountinfo file (`POLLPRI`) once one was.
    fn unchanged(table: &File) -> bool {
        let mut asked = PollFd {
            fd: table.as_raw_fd(),
            events: POLLPRI,
            _answered: 0,
        };
        // SAFETY: `asked` is one writable `struct pollfd` that outlives the
        // call, on a descriptor `table` keeps open, and a zero timeout does
        // not wait.
        unsafe { poll(&mut asked, 1, 0) == 0 }
    }

    /// One descriptor of a process, and the path its `/proc` link named.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Descriptor<'a> {
        pub(crate) owner: u32,
        pub(crate) fd: c_int,
        pub(crate) path: &'a str,
        /// The process sees other mounts than this one does.
        pub(crate) other_mounts: bool,
    }

    /// The user namespace of a process; empty on a kernel without them.
    fn user_namespace(process: &str) -> Result<PathBuf> {
        match std::fs::read_link(format!("/proc/{process}/ns/user")) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(PathBuf::new()),
            namespace => namespace,
        }
    }

    /// The user namespace of this process.
    fn own_user_namespace() -> Result<&'static PathBuf> {
        static OWN: OnceLock<PathBuf> = OnceLock::new();
        match OWN.get() {
            Some(own) => Ok(own),
            None => {
                let own = user_namespace("self")?;
                Ok(OWN.get_or_init(|| own))
            }
        }
    }

    pub(super) fn credentials(pid: u32) -> Result<Credentials> {
        // One read takes a record of the usual size whole. A process may be
        // named in any bytes.
        let mut status = Vec::with_capacity(4096);
        File::open(format!("/proc/{pid}/status"))?.read_to_end(&mut status)?;
        let status = String::from_utf8_lossy(&status);
        parse_credentials(&status, user_namespace(&pid.to_string())?)
            .ok_or_else(|| Error::other("no credentials in the status record"))
    }

    /// Reads `descriptor` between two readings of its holder's credentials.
    /// `between` runs after the first of them: the seam of the tests.
    fn read(descriptor: Descriptor, between: impl FnOnce()) -> Result<Reading> {
        let before = credentials(descriptor.owner)?;
        between();
        let record = descriptor_record(descriptor.owner, descriptor.fd)?;
        let held = facts_of_held(descriptor)?;
        Ok(Reading {
            after: credentials(descriptor.owner)?,
            before,
            record,
            held: held.identity,
            other_mounts: descriptor.other_mounts,
        })
    }

    /// What `descriptor` holds. `Err` when it could not be read.
    pub(crate) fn holding_of(descriptor: Descriptor, mounts: &mut MountTable) -> Result<Holding> {
        holding_with(descriptor, mounts, || {})
    }

    pub(super) fn holding_with(
        descriptor: Descriptor,
        mounts: &mut MountTable,
        between: impl FnOnce(),
    ) -> Result<Holding> {
        let held = match open_path(descriptor.path)? {
            Some(named) => against(descriptor, &named, mounts, between)?,
            None => None,
        };
        if let Some(holding) = held {
            return Ok(holding);
        }
        // Another file than the path names here, or the path names none: not
        // that file. To a process that sees other mounts the path names its
        // own file, which is then not measured.
        let named_elsewhere = descriptor.other_mounts
            && !descriptor.path.ends_with(" (deleted)")
            && facts_of_held(descriptor).is_ok_and(|held| held.regular);
        Ok(if named_elsewhere {
            Holding::Undecided
        } else {
            Holding::NotRead
        })
    }

    /// What `descriptor` holds, `opened` being what its path names here,
    /// opened `O_PATH`: it stays open until the end, so no other file takes
    /// its inode number meanwhile. `None` when they are two files.
    fn against(
        descriptor: Descriptor,
        opened: &File,
        mounts: &mut MountTable,
        between: impl FnOnce(),
    ) -> Result<Option<Holding>> {
        let file = facts_of(opened)?;
        if !file.regular {
            return Ok(None);
        }
        let own = own_record(opened)?;
        let (Some(inode), Some(mount)) = (own.ino, own.mnt_id) else {
            return Ok(Some(Holding::Undecided));
        };
        let named = Named {
            file,
            inode,
            mount,
            filesystem: mounts.filesystem(mount, file.identity.device)?,
        };
        let own_namespace = own_user_namespace()?;
        let by_record = match named.filesystem {
            Filesystem::Served => return Ok(Some(Holding::Undecided)),
            Filesystem::OneInodeSpace => descriptor_record(descriptor.owner, descriptor.fd)
                .map(|record| by_record(&record, &named)),
            _ => Ok(None),
        };
        let decided = by_record.and_then(|holding| match holding {
            Some(holding) => Ok(Some(holding)),
            None => {
                let reading = read(descriptor, between)?;
                Ok(by_right(&reading, &named, own_namespace, || {
                    has_access_list(opened)
                }))
            }
        });
        match decided {
            // The process or its descriptor is gone.
            Err(error) if matches!(error.raw_os_error(), Some(ENOENT | ESRCH)) => {
                Ok(Some(Holding::NotRead))
            }
            decided => decided,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const O_RDWR: u32 = 0o2;
    const O_WRONLY: u32 = 0o1;
    const O_PATH: u32 = 0o10000000;
    /// `CAP_DAC_READ_SEARCH`, `CAP_DAC_OVERRIDE`, and one that reads nothing
    /// (`CAP_NET_ADMIN`).
    const READ_SEARCH: u64 = 1 << 2;
    const OVERRIDE: u64 = 1 << 1;
    const NET_ADMIN: u64 = 1 << 12;

    const OWNER: u32 = 1000;
    const GROUP: u32 = 1100;

    fn file(mode: u32) -> FileFacts {
        FileFacts {
            identity: FileIdentity {
                device: (0, 52),
                inode: 259,
                subvolume: Some(5),
                born: Some((1_700_000_000, 7)),
            },
            regular: true,
            mode,
            uid: OWNER,
            gid: GROUP,
        }
    }

    fn account(uid: u32, gid: u32, groups: &[u32]) -> Credentials {
        Credentials {
            uids: [uid; 4],
            gids: [gid; 4],
            groups: groups.to_vec(),
            capabilities: 0,
            user_namespace: PathBuf::from("user:[1]"),
        }
    }

    fn may_read(holder: &Credentials, file: &FileFacts) -> Option<Right> {
        right_to_read(holder, file, Path::new("user:[1]"), || false)
    }

    /// The right is the kernel's: one class of the mode decides, the owner's
    /// before the group's before the others'.
    #[test]
    fn the_mode_gives_the_right_by_one_class() {
        let owner = account(OWNER, 1, &[GROUP]);
        assert_eq!(may_read(&owner, &file(0o400)), Some(Right::Owner));
        assert_eq!(may_read(&owner, &file(0o044)), None);

        let by_groups = account(1001, 1, &[7, GROUP, 9]);
        for member in [account(1001, GROUP, &[]), by_groups] {
            assert_eq!(may_read(&member, &file(0o640)), Some(Right::Shared));
            assert_eq!(may_read(&member, &file(0o604)), None);
        }

        let other = account(1001, 1, &[7]);
        assert_eq!(may_read(&other, &file(0o604)), Some(Right::Shared));
        assert_eq!(may_read(&other, &file(0o660)), None);
        // Root without the capabilities is an account like another.
        assert_eq!(may_read(&account(0, 0, &[]), &file(0o600)), None);
    }

    /// Either capability reads any file, in this process's user namespace
    /// only.
    #[test]
    fn a_capability_reads_any_file_of_this_user_namespace() {
        for (capabilities, expected) in [
            (READ_SEARCH, Some(Right::AnyFile)),
            (OVERRIDE, Some(Right::AnyFile)),
            (NET_ADMIN, None),
        ] {
            let holder = Credentials {
                capabilities,
                ..account(0, 0, &[])
            };
            assert_eq!(may_read(&holder, &file(0)), expected, "{capabilities:x}");
            let apart = Credentials {
                user_namespace: PathBuf::from("user:[2]"),
                ..holder
            };
            assert_eq!(may_read(&apart, &file(0)), None, "{capabilities:x}");
        }
    }

    /// A process under two ids at once has no right that these readings can
    /// tell, whatever its capabilities.
    #[test]
    fn a_process_under_two_ids_has_no_known_right() {
        let privileged = Credentials {
            capabilities: READ_SEARCH,
            ..account(OWNER, GROUP, &[])
        };
        assert_eq!(may_read(&privileged, &file(0o644)), Some(Right::AnyFile));
        for at in 0..4 {
            let mut two_users = privileged.clone();
            two_users.uids[at] = 0;
            assert_eq!(may_read(&two_users, &file(0o644)), None, "{at}");
            let mut two_groups = privileged.clone();
            two_groups.gids[at] = 0;
            assert_eq!(may_read(&two_groups, &file(0o644)), None, "{at}");
        }
    }

    /// An access list may take what the group's and the others' bits give,
    /// never what the owner's does.
    #[test]
    fn an_access_list_leaves_only_the_owner_a_known_right() {
        let with_list = |holder: &Credentials| {
            right_to_read(holder, &file(0o644), Path::new("user:[1]"), || true)
        };
        assert_eq!(with_list(&account(OWNER, 1, &[])), Some(Right::Owner));
        assert_eq!(with_list(&account(1001, GROUP, &[])), None);
        assert_eq!(with_list(&account(1001, 1, &[])), None);
    }

    const MOUNT: u64 = 31;

    fn named(file: FileFacts, filesystem: Filesystem) -> Named {
        Named {
            file,
            inode: 259,
            mount: MOUNT,
            filesystem,
        }
    }

    /// The holder's descriptor opened to read on the file `named`, on its
    /// mount.
    fn reading(holder: &Credentials) -> Reading {
        Reading {
            before: holder.clone(),
            after: holder.clone(),
            record: FdInfo {
                flags: 0,
                mnt_id: Some(MOUNT),
                ino: Some(259),
            },
            held: file(0).identity,
            other_mounts: false,
        }
    }

    fn decide(reading: &Reading, named: &Named) -> Option<Holding> {
        by_right(reading, named, Path::new("user:[1]"), || false)
    }

    /// A file its holder may read is held when it was opened to read and is
    /// the path's: the same inode number on another device, in another
    /// subvolume or born at another time is another file.
    #[test]
    fn a_file_is_held_by_its_own_identity_and_opened_to_read() {
        let owner = account(OWNER, GROUP, &[]);
        for filesystem in [
            Filesystem::OneInodeSpace,
            Filesystem::Identified,
            Filesystem::Bcachefs,
            Filesystem::Other,
        ] {
            let named = named(file(0o600), filesystem);
            let held = reading(&owner);
            let with_flags = |flags: u32| Reading {
                record: FdInfo {
                    flags,
                    ..held.record
                },
                ..held.clone()
            };
            assert_eq!(decide(&held, &named), Some(Holding::Read));
            assert_eq!(decide(&with_flags(O_RDWR), &named), Some(Holding::Read));
            for flags in [O_WRONLY, O_PATH, O_PATH | O_RDWR] {
                assert_eq!(decide(&with_flags(flags), &named), Some(Holding::NotRead));
            }
            let same = held.held;
            for other in [
                FileIdentity {
                    device: (0, 50),
                    ..same
                },
                FileIdentity {
                    device: (1, 52),
                    ..same
                },
                FileIdentity { inode: 260, ..same },
                FileIdentity {
                    subvolume: Some(256),
                    ..same
                },
                FileIdentity {
                    subvolume: None,
                    ..same
                },
                FileIdentity {
                    born: Some((1_700_000_001, 7)),
                    ..same
                },
                FileIdentity {
                    born: Some((1_700_000_000, 8)),
                    ..same
                },
            ] {
                let held = Reading {
                    held: other,
                    ..held.clone()
                };
                assert_eq!(decide(&held, &named), None, "{other:?}");
            }
            // The two readings of the descriptor were of two files.
            let mut two = held.clone();
            two.record.ino = Some(260);
            assert_eq!(decide(&two, &named), None);
        }
    }

    /// One record decides by its open mode, its mount and its inode, each by
    /// itself: the same inode number on another mount is another file.
    #[test]
    fn a_record_decides_by_its_mode_its_mount_and_its_inode() {
        let named = named(file(0o600), Filesystem::OneInodeSpace);
        let record = |flags, mnt_id, ino| by_record(&FdInfo { flags, mnt_id, ino }, &named);
        assert_eq!(record(0, Some(MOUNT), Some(259)), Some(Holding::Read));
        assert_eq!(record(O_RDWR, Some(MOUNT), Some(259)), Some(Holding::Read));
        for flags in [O_WRONLY, O_PATH] {
            let decided = record(flags, Some(MOUNT), Some(259));
            assert_eq!(decided, Some(Holding::NotRead));
        }
        assert_eq!(record(0, Some(MOUNT + 1), Some(259)), None);
        assert_eq!(record(0, None, Some(259)), None);
        assert_eq!(record(0, Some(MOUNT), Some(260)), None);
        assert_eq!(record(0, Some(MOUNT), None), None);
    }

    /// Without the right to read the path's file, the descriptor is
    /// undecided, whatever its record says.
    #[test]
    fn a_file_its_holder_has_no_known_right_to_read_is_undecided() {
        for filesystem in [
            Filesystem::OneInodeSpace,
            Filesystem::Identified,
            Filesystem::Bcachefs,
            Filesystem::Other,
        ] {
            let held = reading(&account(1001, 1, &[]));
            let named = named(file(0o600), filesystem);
            assert_eq!(decide(&held, &named), Some(Holding::Undecided));
        }
    }

    /// A holder whose credentials changed between the readings is undecided,
    /// each of them.
    #[test]
    fn a_holder_that_changed_between_the_readings_is_undecided() {
        let holder = account(OWNER, GROUP, &[4, 24]);
        let named = named(file(0o444), Filesystem::Identified);
        assert_eq!(decide(&reading(&holder), &named), Some(Holding::Read));
        let changes: [fn(&mut Credentials); 5] = [
            |c| c.uids = [1001; 4],
            |c| c.gids = [1; 4],
            |c| c.groups = vec![4],
            |c| c.capabilities = NET_ADMIN,
            |c| c.user_namespace = PathBuf::from("user:[2]"),
        ];
        for change in changes {
            let mut changed = holder.clone();
            change(&mut changed);
            let after = Reading {
                after: changed.clone(),
                ..reading(&holder)
            };
            let before = Reading {
                before: changed,
                ..reading(&holder)
            };
            assert_eq!(decide(&after, &named), Some(Holding::Undecided));
            assert_eq!(decide(&before, &named), Some(Holding::Undecided));
        }
    }

    fn on_another_mount(held: &Reading, other_mounts: bool) -> Reading {
        let mut elsewhere = held.clone();
        elsewhere.record.mnt_id = Some(MOUNT + 1);
        elsewhere.other_mounts = other_mounts;
        elsewhere
    }

    /// The path's file on another mount than the path's is decided only for a
    /// holder that sees other mounts, whatever its right and the file system.
    #[test]
    fn a_holder_that_sees_the_same_mounts_holds_the_file_on_the_paths_mount() {
        let any = Credentials {
            capabilities: READ_SEARCH,
            ..account(0, 0, &[])
        };
        for filesystem in [
            Filesystem::OneInodeSpace,
            Filesystem::Identified,
            Filesystem::Bcachefs,
        ] {
            let named = named(file(0o644), filesystem);
            for holder in [&account(OWNER, GROUP, &[]), &any, &account(1001, 1, &[])] {
                let held = reading(holder);
                assert_eq!(decide(&held, &named), Some(Holding::Read));
                for (other_mounts, expected) in [(false, Holding::Undecided), (true, Holding::Read)]
                {
                    let elsewhere = on_another_mount(&held, other_mounts);
                    assert_eq!(decide(&elsewhere, &named), Some(expected), "{holder:?}");
                }
            }
        }
    }

    /// Where two files may carry one identity, the holder must own the file,
    /// or read any, on the path's own mount.
    #[test]
    fn a_file_system_without_an_identity_asks_for_more() {
        let owner = account(OWNER, GROUP, &[]);
        let any = Credentials {
            capabilities: READ_SEARCH,
            ..account(0, 0, &[])
        };
        let shared = account(1001, 1, &[]);
        let other = named(file(0o644), Filesystem::Other);
        let identified = named(file(0o644), Filesystem::Identified);
        for (holder, expected) in [
            (&owner, Holding::Read),
            (&any, Holding::Read),
            (&shared, Holding::Undecided),
        ] {
            let held = reading(holder);
            assert_eq!(decide(&held, &other), Some(expected), "{holder:?}");
            assert_eq!(decide(&held, &identified), Some(Holding::Read));
            let elsewhere = on_another_mount(&held, true);
            assert_eq!(decide(&elsewhere, &other), Some(Holding::Undecided));
        }
        // bcachefs without its subvolume (Linux before 6.10), and FUSE.
        let mut unnumbered = named(file(0o644), Filesystem::Bcachefs);
        unnumbered.file.identity.subvolume = None;
        let mut held = reading(&owner);
        held.held.subvolume = None;
        assert_eq!(decide(&held, &unnumbered), Some(Holding::Undecided));
        let served = named(file(0o644), Filesystem::Served);
        assert_eq!(decide(&reading(&owner), &served), Some(Holding::Undecided));
    }

    /// The credentials of a status record; one without a line of them, or
    /// with an id that does not read, gives none.
    #[test]
    fn a_status_record_gives_the_credentials() {
        let status = "Name:\tcat\nUid:\t1000\t1001\t1002\t1003\nGid:\t4\t5\t6\t7\n\
                      FDSize:\t64\nGroups:\t4 24 1100 \nCapInh:\t0000000000000000\n\
                      CapEff:\t0000000000000006\nCapBnd:\t000001ffffffffff\n";
        let namespace = PathBuf::from("user:[1]");
        assert_eq!(
            parse_credentials(status, namespace.clone()),
            Some(Credentials {
                uids: [1000, 1001, 1002, 1003],
                gids: [4, 5, 6, 7],
                groups: vec![4, 24, 1100],
                capabilities: 6,
                user_namespace: namespace.clone(),
            })
        );
        let no_groups = status.replace("4 24 1100 ", "");
        let read = parse_credentials(&no_groups, namespace.clone()).unwrap();
        assert!(read.groups.is_empty());
        for line in ["Uid:", "Gid:", "Groups:", "CapEff:"] {
            let without = status.replace(line, "Other:");
            assert_eq!(parse_credentials(&without, namespace.clone()), None);
        }
        for (from, to) in [("\t1003", ""), ("\t1003", "\tx"), ("0006", "000g")] {
            let broken = status.replace(from, to);
            assert_eq!(parse_credentials(&broken, namespace.clone()), None);
        }
    }

    /// The kinds of file system the rules tell apart, from a mount table as
    /// the kernel writes it: with no tag, one or several, and a mount point
    /// that holds a dash.
    #[test]
    fn a_mount_table_gives_each_mount_its_device_and_kind() {
        let table = "\
22 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw,discard\n\
31 22 0:27 / /mnt/a\\040- - rw shared:4 master:2 - tmpfs tmpfs rw,inode64\n\
40 22 8:17 / /data rw - xfs /dev/sdb1 rw\n\
41 22 0:50 /@home /home rw shared:9 - btrfs /dev/sdc rw,subvol=/@home\n\
42 22 0:51 / /merged rw - overlay overlay rw,lowerdir=/l\n\
43 22 0:52 / /remote rw shared:3 - fuse.sshfs host: rw,user_id=0\n\
44 22 8:33 / /media/disk rw - fuseblk /dev/sdc1 rw\n\
45 22 0:53 / /share rw - virtiofs share rw\n\
46 22 0:54 / /cow rw - bcachefs /dev/sdd rw\n\
47 22 0:55 / /home/nfs rw - nfs4 server:/ rw\n\
not a mount\n\
48 22 nodevice / /x rw - ext4 /dev/sde rw\n";
        let mounts = parse_mounts(table);
        let kind = |mount, device| filesystem_of(&mounts, mount, device);
        assert_eq!(mounts.len(), 10, "{mounts:?}");
        assert_eq!(kind(22, (259, 1)), Filesystem::OneInodeSpace);
        assert_eq!(kind(40, (8, 17)), Filesystem::OneInodeSpace);
        for identified in [(31, 27), (41, 60), (42, 51)] {
            let device = (0, identified.1);
            assert_eq!(kind(identified.0, device), Filesystem::Identified);
        }
        assert_eq!(kind(43, (0, 52)), Filesystem::Served);
        assert_eq!(kind(44, (8, 33)), Filesystem::Served);
        assert_eq!(kind(45, (0, 53)), Filesystem::Served);
        assert_eq!(kind(46, (0, 54)), Filesystem::Bcachefs);
        // A network file system, a file on another device than its mount's,
        // and a mount the table does not have, are of no known kind.
        assert_eq!(kind(47, (0, 55)), Filesystem::Other);
        assert_eq!(kind(22, (0, 60)), Filesystem::Other);
        assert_eq!(kind(48, (259, 1)), Filesystem::Other);
        assert_eq!(kind(99, (259, 1)), Filesystem::Other);
    }

    #[cfg(target_os = "linux")]
    mod live {
        use super::super::system::{credentials, facts_of, has_access_list, holding_with};
        use super::super::*;
        use crate::open_files::{open_path, own_record};
        use std::io::{BufRead, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::process::{Child, Command, Stdio};

        fn path_only(path: &Path) -> std::fs::File {
            open_path(path.to_str().unwrap())
                .unwrap()
                .expect("the path names a file")
        }

        /// The output of a command, `None` when it does not run or fails.
        fn output(program: &str, args: &[&str]) -> Option<String> {
            let output = Command::new(program).args(args).output().ok()?;
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            output.status.success().then_some(text)
        }

        /// What `statx` says of a file is what the standard library, `df` and
        /// `btrfs` say of it, each field by itself.
        #[test]
        fn the_facts_of_a_file_are_the_kernels() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("file");
            std::fs::write(&path, b"held").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o641)).unwrap();
            if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
                std::os::unix::fs::chown(&path, Some(2003), Some(2004)).unwrap();
            }
            let known = path.metadata().unwrap();
            let facts = facts_of(&path_only(&path)).unwrap();
            let (major, minor) = facts.identity.device;
            // glibc's makedev, for the numbers a host uses.
            let device = u64::from(minor & 0xff)
                | (u64::from(major & 0xfff) << 8)
                | (u64::from(minor & !0xff) << 12);
            assert_eq!(device, known.dev());
            assert_eq!(facts.identity.inode, known.ino());
            assert!(facts.regular);
            assert_eq!(
                (facts.mode, facts.uid, facts.gid),
                (0o641, known.uid(), known.gid())
            );
            let born = known.created().ok().map(|born| {
                let since = born.duration_since(std::time::UNIX_EPOCH).unwrap();
                (since.as_secs() as i64, since.subsec_nanos())
            });
            if cfg!(target_env = "gnu") {
                assert_eq!(facts.identity.born, born);
            } else if let Some((seconds, _)) = facts.identity.born {
                // The standard library reads no creation time with another C
                // library: the file was made just before it was last written.
                let written = known.mtime();
                assert!((written - 60..=written).contains(&seconds), "{seconds}");
            }
            let text = path.to_string_lossy().to_string();
            let kind = output("df", &["--output=fstype", &text]).unwrap_or_default();
            let subvolume = facts.identity.subvolume;
            if kind.ends_with("btrfs") {
                let id = output("btrfs", &["inspect-internal", "rootid", &text]);
                if let (Some(id), Some(_)) = (&id, subvolume) {
                    assert_eq!(subvolume.map(|n| n.to_string()).as_ref(), Some(id));
                }
                eprintln!("btrfs: subvolume {subvolume:?}, by its own tool {id:?}");
            } else {
                assert_eq!(subvolume, None, "{kind}");
            }
            assert!(!facts_of(&path_only(dir.path())).unwrap().regular);
        }

        /// An access list on a file is seen through the path's descriptor.
        #[test]
        fn an_access_list_is_seen() {
            let dir = tempfile::tempdir().unwrap();
            let [plain, listed] = ["plain", "listed"].map(|name| dir.path().join(name));
            for path in [&plain, &listed] {
                std::fs::write(path, b"held").unwrap();
            }
            // Version 2; the owner rw, user 2003 nothing, the group r, the
            // mask r, the others r.
            let set = "import os, struct, sys\n\
                       e = [(1, 6, -1), (2, 0, 2003), (4, 4, -1), (16, 4, -1), (32, 4, -1)]\n\
                       v = struct.pack('<I', 2) + b''.join(struct.pack('<HHi', *x) for x in e)\n\
                       os.setxattr(sys.argv[1], 'system.posix_acl_access', v)\n";
            let text = listed.to_string_lossy().to_string();
            let set = output("python3", &["-I", "-c", set, &text]).is_some();
            let (plain, listed) = (path_only(&plain), path_only(&listed));
            // In this order: the error of the first answer is not taken for
            // one of the second.
            assert!(!has_access_list(&plain));
            if set {
                assert!(has_access_list(&listed));
            } else {
                eprintln!("not run: no python3, or no access list on this file system");
            }
        }

        /// The file system of the mount `opened` is on, by `mounts`.
        fn filesystem_by(mounts: &mut MountTable, opened: &std::fs::File) -> Filesystem {
            let mount = own_record(opened).unwrap().mnt_id.unwrap();
            let device = facts_of(opened).unwrap().identity.device;
            mounts.filesystem(mount, device).unwrap()
        }

        /// A mount table that changed since it was read is read again. A pipe
        /// closed at its other end stands for the changed table: both answer
        /// a poll at once.
        #[test]
        fn a_mount_table_that_changed_is_read_again() {
            let file = tempfile::tempfile().unwrap();
            let expected = filesystem_by(&mut MountTable::default(), &file);
            if expected == Filesystem::Other {
                eprintln!("not run: the files of this test are on an unknown file system");
                return;
            }
            let (changed, other_end) = std::io::pipe().unwrap();
            drop(other_end);
            let changed = std::fs::File::from(std::os::fd::OwnedFd::from(changed));
            let mut mounts = MountTable(Some((changed, Mounts::new())));
            assert_eq!(filesystem_by(&mut mounts, &file), expected);
        }

        /// A mount a test made, taken away when it ends, failed or not.
        struct Mounted(String);

        impl Mounted {
            /// `None` when this process may make no mount, or has no `mount`.
            fn at(place: &Path, how: &[&str]) -> Option<Self> {
                let place = place.to_string_lossy().to_string();
                output("mount", &[how, &[&place]].concat())?;
                Some(Self(place))
            }
        }

        impl Drop for Mounted {
            fn drop(&mut self) {
                let unmounted = output("umount", &[&self.0]).is_some();
                assert!(unmounted || std::thread::panicking(), "left: {}", self.0);
            }
        }

        /// The same with a mount made after the table was read, which the
        /// kernel must say. Needs root and `mount`.
        #[test]
        fn a_mount_made_after_the_table_was_read_is_known() {
            let dir = tempfile::tempdir().unwrap();
            let mut mounts = MountTable::default();
            let before = std::fs::File::create(dir.path().join("before")).unwrap();
            filesystem_by(&mut mounts, &before);
            let Some(_mounted) = Mounted::at(dir.path(), &["-t", "tmpfs", "tmpfs"]) else {
                eprintln!("not run: no mount could be made");
                return;
            };
            let after = std::fs::File::create(dir.path().join("after")).unwrap();
            assert_eq!(filesystem_by(&mut mounts, &after), Filesystem::Identified);
        }

        /// One file on two mounts: read for a holder that sees other mounts,
        /// undecided for one that sees these. Needs root and `mount`.
        #[test]
        fn a_file_held_on_another_mount_than_its_path_needs_a_holder_with_other_mounts() {
            let dir = tempfile::tempdir().unwrap();
            let [one, two] = ["one", "two"].map(|name| dir.path().join(name));
            for place in [&one, &two] {
                std::fs::create_dir(place).unwrap();
            }
            let source = one.to_string_lossy().to_string();
            let Some(_first) = Mounted::at(&one, &["-t", "tmpfs", "tmpfs"]) else {
                eprintln!("not run: no mount could be made");
                return;
            };
            let _second = Mounted::at(&two, &["--bind", &source]).unwrap();
            std::fs::write(one.join("file"), b"held").unwrap();
            let held = std::fs::File::open(one.join("file")).unwrap();
            let decided = |place: &Path, other_mounts: bool| {
                let path = place.join("file");
                let descriptor = Descriptor {
                    owner: std::process::id(),
                    fd: held.as_raw_fd(),
                    path: &path.to_string_lossy(),
                    other_mounts,
                };
                holding_with(descriptor, &mut MountTable::default(), || {}).unwrap()
            };
            assert_eq!(decided(&one, false), Holding::Read);
            assert_eq!(decided(&two, true), Holding::Read);
            assert_eq!(decided(&two, false), Holding::Undecided);
        }

        fn decide(owner: u32, fd: i32, path: &Path, between: impl FnOnce()) -> Holding {
            let descriptor = Descriptor {
                owner,
                fd,
                path: &path.to_string_lossy(),
                other_mounts: false,
            };
            holding_with(descriptor, &mut MountTable::default(), between).unwrap()
        }

        /// Of this process's own descriptors, those opened to read hold their
        /// path's file, and no other.
        #[test]
        fn a_descriptor_and_its_path_are_one_file() {
            let dir = tempfile::tempdir().unwrap();
            let write = |name: &str| {
                let path = dir.path().join(name);
                std::fs::write(&path, b"held").unwrap();
                path
            };
            let (own, other) = (write("own"), write("other"));
            let me = std::process::id();
            let opened = std::fs::File::open(&own).unwrap();
            let decide = |fd: i32, path: &Path| decide(me, fd, path, || {});
            assert_eq!(decide(opened.as_raw_fd(), &own), Holding::Read);
            assert_eq!(decide(opened.as_raw_fd(), &other), Holding::NotRead);
            assert_eq!(
                decide(opened.as_raw_fd(), &dir.path().join("none")),
                Holding::NotRead
            );
            // A descriptor that reads nothing, and one that is not there.
            let reads_nothing = path_only(&own);
            assert_eq!(decide(reads_nothing.as_raw_fd(), &own), Holding::NotRead);
            assert_eq!(decide(1_000_000, &own), Holding::NotRead);
            // A directory is not read whoever holds it.
            let directory = std::fs::File::open(dir.path()).unwrap();
            assert_eq!(decide(directory.as_raw_fd(), dir.path()), Holding::NotRead);
        }

        /// The credentials of a process are read whatever it is called: the
        /// kernel cuts a long name anywhere, also within a character.
        #[test]
        fn a_process_may_be_named_in_any_bytes() {
            let script = "import sys\n\
                          open('/proc/self/comm', 'wb', 0).write(b'caf\\xc3')\n\
                          print('named', flush=True)\n\
                          sys.stdin.read()\n";
            let started = Command::new("python3")
                .args(["-I", "-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn();
            let mut named: Child = match started {
                Ok(named) => named,
                Err(e) => {
                    eprintln!("not run: no python3 ({e})");
                    return;
                }
            };
            let mut line = String::new();
            let mut said = std::io::BufReader::new(named.stdout.take().unwrap());
            said.read_line(&mut line).unwrap();
            let name = std::fs::read(format!("/proc/{}/comm", named.id())).unwrap();
            let read = credentials(named.id());
            let _ = named.kill();
            let _ = named.wait();
            assert_eq!((line.trim(), name.as_slice()), ("named", &b"caf\xc3\n"[..]));
            assert_eq!(read.unwrap(), credentials(std::process::id()).unwrap());
        }

        /// A process that takes another account's ids once it was first read
        /// is undecided, and held again once it keeps them. On `/run/lock`, a
        /// tmpfs; needs root and `python3`.
        #[test]
        fn a_process_that_changes_account_during_the_readings_is_undecided() {
            let place = "/run/lock";
            let kind = output("df", &["--output=fstype", place]).unwrap_or_default();
            let is_root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
            if !is_root || !kind.ends_with("tmpfs") {
                eprintln!("not run: not root, or {place} is no tmpfs ({kind:?})");
                return;
            }
            let dir = tempfile::tempdir_in(place).unwrap();
            let path = dir.path().canonicalize().unwrap().join("held");
            std::fs::write(&path, b"held").unwrap();
            let script = "import os, sys\n\
                          kept = os.open(sys.argv[1], os.O_RDONLY)\n\
                          print(kept, flush=True)\n\
                          sys.stdin.readline()\n\
                          os.setresgid(2004, 2004, 2004); os.setresuid(2004, 2004, 2004)\n\
                          print('changed', flush=True)\n\
                          sys.stdin.read()\n";
            let started = Command::new("python3")
                .args(["-I", "-c", script])
                .arg(&path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn();
            let mut holder: Child = match started {
                Ok(holder) => holder,
                Err(e) => {
                    eprintln!("not run: no python3 ({e})");
                    return;
                }
            };
            let mut said = std::io::BufReader::new(holder.stdout.take().unwrap());
            let mut line = String::new();
            said.read_line(&mut line).unwrap();
            let fd: i32 = line.trim().parse().unwrap();
            let owner = holder.id();
            let before = decide(owner, fd, &path, || {});
            let during = decide(owner, fd, &path, || {
                holder.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
                line.clear();
                said.read_line(&mut line).unwrap();
            });
            let after = decide(owner, fd, &path, || {});
            let _ = holder.kill();
            let _ = holder.wait();
            assert_eq!(line.trim(), "changed");
            assert_eq!(
                (before, during, after),
                (Holding::Read, Holding::Undecided, Holding::Read)
            );
        }
    }
}
