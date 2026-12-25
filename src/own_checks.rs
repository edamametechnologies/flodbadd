//! The processes this product launched to run its own checks, recorded so
//! that the file monitor can tell their writes by a measured fact.
//!
//! The posture checks run in a shell (Windows PowerShell), and every shell
//! that starts writes small probe files into its temp directory for its own
//! script policy test. A product that runs its checks every few minutes fills
//! the file monitor's store with them, and the store's horizon shrinks to a
//! few hours. The file monitor keeps such a probe file out of its store when,
//! and only when, its measured writer is a process recorded here
//! (`fim_events::FimEventStore::exclude_own_check_files`). The name alone
//! never suffices: any process can write a file with that name.
//!
//! An entry is a measurement:
//! - The process that launched the child records it from its own handle to
//!   the child ([`record_launched`]), with the kernel's creation time of that
//!   process object.
//! - A process of the product that runs the file monitor but did not launch
//!   the child (the helper, for the checks the application runs) takes over
//!   a child the launcher reports ([`adopt_reported_with`]) only on what it
//!   measures itself: it opens the pid and reads the same creation time from
//!   the kernel, the image of that process object is the shell the product
//!   launches its checks with, and the kernel's record of the process's
//!   creation names a verified creator that is this process or a process the
//!   caller admits (the installed product, by its image and its signer). A
//!   process the kernel has not recorded yet is left pending; anything else
//!   unmeasured is refused.
//! - The recording process holds a handle to the child while the entry is
//!   live, and for [`PIN_AFTER_EXIT`] after the child exits. Windows does not
//!   give the pid of a process object to another process while a handle to
//!   that object is open, so every operation the kernel attributes to that pid
//!   between the child's creation and the handle's release is the child's
//!   ([`launched_at`]). After the release the pid may be reused, and a later
//!   operation of that pid is not the child's.
//!
//! Windows only. Elsewhere nothing is recorded or adopted.

use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use std::time::Duration;
use tracing::debug;
use undeadlock::CustomDashMap;

/// How long the recording process keeps the child's process object after
/// the child exits: the file monitor's notifications of the child's last
/// writes arrive within it, and a launcher's report reaches the process that
/// adopts it within it.
pub const PIN_AFTER_EXIT: Duration = Duration::from_secs(30);

/// How long an entry is kept after its handle was released: the file
/// monitor judges events up to `fim_events::OWN_CHECK_FILE_HORIZON_MS` old,
/// and an entry released since still answers for the time it was held.
pub const RETENTION_AFTER_RELEASE: Duration = Duration::from_secs(600);

/// The most entries kept. A score cycle launches a few dozen checks every
/// few minutes; a child launched while the table is full is not recorded
/// (logged), and its files are kept.
pub const MAX_ENTRIES: usize = 1_024;

/// A child process as its launcher reports it: its pid and the kernel's
/// creation time of its process object (a FILETIME, 100 ns intervals since
/// 1601-01-01). The pair names one process object: a pid given to another
/// process later comes with another creation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OwnCheckProcess {
    pub pid: u32,
    pub created: u64,
}

/// What [`adopt_reported_with`] did with a report: the children recorded (or
/// recorded already), those refused, and those left pending because the
/// kernel's record of their creation has not reached this process yet (the
/// launcher reports them again while it holds them).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnCheckAdoption {
    pub adopted: usize,
    pub refused: usize,
    pub pending: Vec<OwnCheckProcess>,
}

/// Who created a reported process, as this process measured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnCheckCreator {
    /// The kernel's record of the process's creation is not in this
    /// process's event stream (not delivered yet, or no kernel session).
    NotRecorded,
    /// The record names a parent that is not the process that created it
    /// (a parent given at creation), or names none, or is the record of
    /// another image (an earlier holder of the pid, whose record read the
    /// reported process's start when it was written).
    Unverified,
    /// This process created it.
    ThisProcess,
    /// Another process created it: its image, read through a handle to the
    /// process holding the creator's pid, created no later than the child
    /// (an earlier process cannot be a later holder of the pid). `None` when
    /// that could not be measured: the creator gone, a later holder, an
    /// unreadable image.
    Other { pid: u32, image: Option<String> },
}

/// What this process measured of a reported process: the image of the
/// process object it opened (`None`: unreadable), and its creator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnCheckFacts {
    pub image: Option<String>,
    pub creator: OwnCheckCreator,
}

/// What a report becomes ([`own_check_verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnCheckVerdict {
    Adopt,
    Refuse,
    Pending,
}

/// The decision on a reported process from what was measured of it: its
/// image is `expected_image` (the shell the product launches its checks
/// with, compared as Windows compares paths), and its verified creator is
/// this process or another whose measured image `creator_admitted` accepts.
/// Pending only while the creation record has not arrived; every other
/// unmeasured fact refuses. Pure, so it is tested on every host.
pub fn own_check_verdict(
    facts: &OwnCheckFacts,
    expected_image: &str,
    creator_admitted: impl Fn(&str) -> bool,
) -> OwnCheckVerdict {
    let image_is_the_shell = facts.image.as_deref().is_some_and(|image| {
        !expected_image.trim().is_empty() && same_image(image, expected_image)
    });
    if !image_is_the_shell {
        return OwnCheckVerdict::Refuse;
    }
    match &facts.creator {
        OwnCheckCreator::NotRecorded => OwnCheckVerdict::Pending,
        OwnCheckCreator::Unverified => OwnCheckVerdict::Refuse,
        OwnCheckCreator::ThisProcess => OwnCheckVerdict::Adopt,
        OwnCheckCreator::Other {
            image: Some(image), ..
        } if creator_admitted(image) => OwnCheckVerdict::Adopt,
        OwnCheckCreator::Other { .. } => OwnCheckVerdict::Refuse,
    }
}

/// Two image paths name the same file, compared as Windows does: separators,
/// case and the long-path or NT prefixes folded.
fn same_image(a: &str, b: &str) -> bool {
    crate::win_path_normalize::normalize_win_path(a)
        == crate::win_path_normalize::normalize_win_path(b)
}

/// A process as this process measured it through a handle opened to its pid
/// now: the kernel's creation time and image of that process object (`None`
/// where unread).
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MeasuredProcess {
    pub(crate) created: Option<u64>,
    pub(crate) image: Option<String>,
}

/// Who created `process` (whose image this process read as `process_image`),
/// from `record`, the kernel's record of a creation with its pid and start
/// (`process_events::exec_record`):
/// - no record: not recorded yet;
/// - a record of another image than the one opened (an earlier holder of
///   the pid), no parent, or a parent the record does not vouch for as the
///   creating process: unverified;
/// - the parent is this process (`this_pid`, created at `this_created`), no
///   younger than the child: this process; younger, the pid is a later
///   holder's: unverified;
/// - another parent, measured now by `measure`: its image when the process
///   holding its pid is no younger than the child, else unmeasured (a later
///   holder of the pid).
///
/// Pure over what was measured, so every guard is tested on every host.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn creator_from_record(
    process: OwnCheckProcess,
    process_image: Option<&str>,
    record: Option<&crate::process_events::ProcessEvent>,
    this_pid: u32,
    this_created: Option<u64>,
    measure: impl FnOnce(u32) -> Option<MeasuredProcess>,
) -> OwnCheckCreator {
    let Some(record) = record else {
        return OwnCheckCreator::NotRecorded;
    };
    if !process_image.is_some_and(|image| same_image(&record.process_path, image)) {
        return OwnCheckCreator::Unverified;
    }
    let (Some(true), Some(ppid)) = (record.creator_verified, record.ppid) else {
        return OwnCheckCreator::Unverified;
    };
    if ppid == this_pid {
        return match this_created {
            Some(own_created) if own_created <= process.created => OwnCheckCreator::ThisProcess,
            _ => OwnCheckCreator::Unverified,
        };
    }
    let image = measure(ppid).and_then(|parent| match parent.created {
        Some(parent_created) if parent_created <= process.created => parent.image,
        _ => None,
    });
    OwnCheckCreator::Other { pid: ppid, image }
}

/// A handle that keeps the child's process object, and so its pid, from
/// being reused. Dropping it releases the object.
pub(crate) trait ProcessPin: Send + Sync {
    /// Whether the process has exited (its object is signalled).
    fn exited(&self) -> bool;
}

struct Entry {
    /// The child's creation, epoch milliseconds.
    started_ms: i64,
    pin: Option<Box<dyn ProcessPin>>,
    /// When this process first saw the child exited.
    exit_seen_ms: Option<i64>,
    /// When the handle was released: the end of the time the pid was the
    /// child's for certain.
    released_ms: Option<i64>,
    /// Launched by this process (not adopted).
    launched_here: bool,
    /// Launched here and not yet reported to the process that runs the file
    /// monitor.
    unreported: bool,
}

/// The table behind the module's functions, with the clock passed in.
pub(crate) struct OwnChecks {
    entries: CustomDashMap<OwnCheckProcess, Entry>,
    max_entries: usize,
}

impl OwnChecks {
    pub(crate) fn new(name: &str, max_entries: usize) -> Self {
        Self {
            entries: CustomDashMap::new(name),
            max_entries,
        }
    }

    /// Record `process`, held by `pin`. `launched_here`: launched by this
    /// process, to be reported ([`Self::pending_reports`]). A process
    /// recorded already keeps its entry (and its pin; `pin` is dropped).
    /// `false` when the table is full or the creation time is not a time.
    /// Only Windows records (and the tests).
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub(crate) fn insert(
        &self,
        process: OwnCheckProcess,
        pin: Box<dyn ProcessPin>,
        launched_here: bool,
        now_ms: i64,
    ) -> bool {
        self.maintain(now_ms);
        let Some(started_ms) = filetime_to_unix_ms(process.created) else {
            return false;
        };
        if self.entries.get(&process).is_some() {
            return true;
        }
        if self.entries.len() >= self.max_entries {
            debug!(
                "Own check process {} not recorded: {} recorded already",
                process.pid, self.max_entries
            );
            return false;
        }
        self.entries.insert(
            process,
            Entry {
                started_ms,
                pin: Some(pin),
                exit_seen_ms: None,
                released_ms: None,
                launched_here,
                unreported: launched_here,
            },
        );
        true
    }

    /// Whether the process holding `pid` at `at_ms` (epoch milliseconds, the
    /// kernel's time of the operation) was a recorded child: `at_ms` lies
    /// between the child's creation and the release of the handle that kept
    /// its pid (still held: up to now).
    pub(crate) fn launched_at(&self, pid: u32, at_ms: i64) -> bool {
        self.entries.iter().any(|entry| {
            entry.key().pid == pid
                && entry.value().started_ms <= at_ms
                && entry
                    .value()
                    .released_ms
                    .is_none_or(|released| at_ms <= released)
        })
    }

    /// Release the handle of a child seen exited [`PIN_AFTER_EXIT`] ago, and
    /// drop the entries released more than [`RETENTION_AFTER_RELEASE`] ago.
    pub(crate) fn maintain(&self, now_ms: i64) {
        let pin_after_exit = PIN_AFTER_EXIT.as_millis() as i64;
        for mut entry in self.entries.iter_mut() {
            let entry = entry.value_mut();
            let Some(pin) = entry.pin.as_ref() else {
                continue;
            };
            if entry.exit_seen_ms.is_none() && pin.exited() {
                entry.exit_seen_ms = Some(now_ms);
            }
            if entry
                .exit_seen_ms
                .is_some_and(|seen| now_ms.saturating_sub(seen) >= pin_after_exit)
            {
                entry.pin = None;
                entry.released_ms = Some(now_ms);
            }
        }
        let retention = RETENTION_AFTER_RELEASE.as_millis() as i64;
        self.entries.retain(|_, entry| {
            entry
                .released_ms
                .is_none_or(|released| now_ms.saturating_sub(released) < retention)
        });
    }

    /// The children this process launched and has not reported yet, still
    /// held: a released one could no longer be verified by the process it
    /// would be reported to.
    pub(crate) fn pending_reports(&self, now_ms: i64) -> Vec<OwnCheckProcess> {
        self.maintain(now_ms);
        self.entries
            .iter()
            .filter(|entry| entry.value().unreported && entry.value().pin.is_some())
            .map(|entry| *entry.key())
            .collect()
    }

    pub(crate) fn mark_reported(&self, processes: &[OwnCheckProcess]) {
        for process in processes {
            if let Some(mut entry) = self.entries.get_mut(process) {
                entry.unreported = false;
            }
        }
    }

    /// Report again every child launched here that is still held: the
    /// process they were reported to restarted and lost what it adopted.
    pub(crate) fn mark_held_unreported(&self) -> usize {
        let mut marked = 0;
        for mut entry in self.entries.iter_mut() {
            let entry = entry.value_mut();
            if entry.launched_here && entry.pin.is_some() && !entry.unreported {
                entry.unreported = true;
                marked += 1;
            }
        }
        marked
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// A FILETIME as epoch milliseconds; `None` before the epoch.
fn filetime_to_unix_ms(filetime: u64) -> Option<i64> {
    let filetime = i64::try_from(filetime).ok()?;
    crate::l7_etw::filetime_to_unix_ms(filetime).and_then(|ms| i64::try_from(ms).ok())
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

static OWN_CHECKS: LazyLock<OwnChecks> =
    LazyLock::new(|| OwnChecks::new("own_check_processes", MAX_ENTRIES));

/// Whether the process the kernel measured as `pid` for an operation at
/// `at_ms` (epoch milliseconds, the operation's kernel time) was a child
/// this process recorded ([`record_launched`], [`adopt_reported_with`]).
pub fn launched_at(pid: u32, at_ms: i64) -> bool {
    OWN_CHECKS.launched_at(pid, at_ms)
}

/// Release the handles of children exited long enough ago, and forget the
/// entries released long ago. The recording and reading paths call it; a
/// process that records nothing holds nothing.
pub fn maintain() {
    OWN_CHECKS.maintain(now_ms());
}

/// The children this process launched and has not reported yet
/// ([`mark_reported`] once the process that runs the file monitor settled
/// them). Empty where nothing is recorded.
pub fn pending_reports() -> Vec<OwnCheckProcess> {
    OWN_CHECKS.pending_reports(now_ms())
}

pub fn mark_reported(processes: &[OwnCheckProcess]) {
    OWN_CHECKS.mark_reported(processes);
}

/// Report again the children launched here and still held (the process
/// that adopted them restarted). Returns how many.
pub fn mark_held_unreported() -> usize {
    OWN_CHECKS.mark_held_unreported()
}

/// Record a child this process just launched, from its own handle to it
/// (`handle`, still open: the child is not reaped yet). The child's object is
/// held through a duplicate of that handle until [`PIN_AFTER_EXIT`] after it
/// exits. `None` when the handle could not be read or the table is full.
#[cfg(target_os = "windows")]
pub fn record_launched(handle: std::os::windows::io::RawHandle) -> Option<OwnCheckProcess> {
    let (pin, process) = windows_pin::duplicate(handle)?;
    OWN_CHECKS
        .insert(process, Box::new(pin), true, now_ms())
        .then_some(process)
}

/// Take over the children another process of the product launched and
/// reported, on what this process measures of each ([`own_check_verdict`]):
/// the pid opened here with the reported creation time, the image of that
/// process object `expected_image`, and the creator the kernel recorded,
/// verified, this process or one `creator_admitted` accepts by its measured
/// image. A child whose creation record has not arrived is pending; every
/// other child that does not pass is refused. Refused everywhere but on
/// Windows.
pub fn adopt_reported_with(
    processes: &[OwnCheckProcess],
    expected_image: &str,
    creator_admitted: impl Fn(&str) -> bool,
) -> OwnCheckAdoption {
    let mut adoption = OwnCheckAdoption::default();
    for process in processes {
        match adopt_one(*process, expected_image, &creator_admitted) {
            OwnCheckVerdict::Adopt => adoption.adopted += 1,
            OwnCheckVerdict::Refuse => adoption.refused += 1,
            OwnCheckVerdict::Pending => adoption.pending.push(*process),
        }
    }
    adoption
}

#[cfg(target_os = "windows")]
fn adopt_one(
    process: OwnCheckProcess,
    expected_image: &str,
    creator_admitted: &impl Fn(&str) -> bool,
) -> OwnCheckVerdict {
    let Some(pin) = windows_pin::open(process) else {
        return OwnCheckVerdict::Refuse;
    };
    let image = pin.image();
    let creator = windows_pin::creator_of(process, image.as_deref());
    let facts = OwnCheckFacts { image, creator };
    let verdict = own_check_verdict(&facts, expected_image, creator_admitted);
    if verdict == OwnCheckVerdict::Adopt
        && !OWN_CHECKS.insert(process, Box::new(pin), false, now_ms())
    {
        return OwnCheckVerdict::Refuse;
    }
    if verdict == OwnCheckVerdict::Refuse {
        debug!(
            "Own check process {} refused: image {:?}, creator {:?}",
            process.pid, facts.image, facts.creator
        );
    }
    verdict
}

/// The kernel's creation time of the process holding `pid` now (the file
/// monitor's ETW tests, the only callers).
#[cfg(all(test, target_os = "windows", feature = "fim", feature = "etw"))]
pub(crate) fn created_of_pid(pid: u32) -> Option<u64> {
    windows_pin::created_of_pid(pid)
}

#[cfg(not(target_os = "windows"))]
fn adopt_one(
    _process: OwnCheckProcess,
    _expected_image: &str,
    _creator_admitted: &impl Fn(&str) -> bool,
) -> OwnCheckVerdict {
    OwnCheckVerdict::Refuse
}

#[cfg(target_os = "windows")]
mod windows_pin {
    use super::{OwnCheckCreator, OwnCheckProcess, ProcessPin};
    use windows::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_HANDLE_OPTIONS, FILETIME, HANDLE, WAIT_OBJECT_0,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };

    /// A process handle this process owns, with query-limited and
    /// synchronize rights only. Stored as an address so the pin is `Send`.
    pub(super) struct HandlePin(usize);

    fn image_of(handle: HANDLE) -> Option<String> {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .ok()?;
        }
        (len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn created_of(handle: HANDLE) -> Option<u64> {
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        unsafe {
            GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user).ok()?;
        }
        let filetime = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (filetime > 0).then_some(filetime)
    }

    impl HandlePin {
        fn handle(&self) -> HANDLE {
            HANDLE(self.0 as *mut std::ffi::c_void)
        }

        /// The image of the process object this handle names, from the
        /// kernel.
        pub(super) fn image(&self) -> Option<String> {
            image_of(self.handle())
        }

        /// The kernel's creation time of the process object.
        fn created(&self) -> Option<u64> {
            created_of(self.handle())
        }
    }

    impl ProcessPin for HandlePin {
        fn exited(&self) -> bool {
            unsafe { WaitForSingleObject(self.handle(), 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for HandlePin {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle());
            }
        }
    }

    /// A pin of the child behind the launcher's own handle, and what it is.
    pub(super) fn duplicate(
        handle: std::os::windows::io::RawHandle,
    ) -> Option<(HandlePin, OwnCheckProcess)> {
        let mut duplicate = HANDLE::default();
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                HANDLE(handle),
                GetCurrentProcess(),
                &mut duplicate,
                (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).0,
                false,
                DUPLICATE_HANDLE_OPTIONS(0),
            )
            .ok()?;
        }
        let pin = HandlePin(duplicate.0 as usize);
        let pid = unsafe { GetProcessId(pin.handle()) };
        if pid == 0 {
            return None;
        }
        let created = pin.created()?;
        Some((pin, OwnCheckProcess { pid, created }))
    }

    fn open_pid(pid: u32) -> Option<HandlePin> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
            .ok()?
        };
        Some(HandlePin(handle.0 as usize))
    }

    /// The kernel's creation time of the process holding `pid` now.
    #[cfg(all(test, feature = "fim", feature = "etw"))]
    pub(super) fn created_of_pid(pid: u32) -> Option<u64> {
        open_pid(pid)?.created()
    }

    /// A pin of the process holding `process.pid` now, when the kernel gives
    /// it `process.created` as its creation time.
    pub(super) fn open(process: OwnCheckProcess) -> Option<HandlePin> {
        let pin = open_pid(process.pid)?;
        (pin.created()? == process.created).then_some(pin)
    }

    /// Who created `process`, whose image was read as `process_image`
    /// ([`super::creator_from_record`]): the kernel's record of its creation
    /// in this process's event stream, this process's own creation time, and
    /// the record's parent as it is now.
    pub(super) fn creator_of(
        process: OwnCheckProcess,
        process_image: Option<&str>,
    ) -> OwnCheckCreator {
        let record = crate::process_events::filetime_unix_ms(process.created)
            .and_then(|start_ms| crate::process_events::exec_record(process.pid, start_ms));
        // The pseudo handle of the current process needs no close.
        let this_created = created_of(unsafe { GetCurrentProcess() });
        super::creator_from_record(
            process,
            process_image,
            record.as_ref(),
            std::process::id(),
            this_created,
            |ppid| {
                open_pid(ppid).map(|parent| super::MeasuredProcess {
                    created: parent.created(),
                    image: parent.image(),
                })
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// A pin whose exit the test decides, and that tells when it is dropped.
    struct TestPin {
        exited: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl ProcessPin for TestPin {
        fn exited(&self) -> bool {
            self.exited.load(Ordering::SeqCst)
        }
    }

    impl Drop for TestPin {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    fn pin() -> (Box<dyn ProcessPin>, Arc<AtomicBool>, Arc<AtomicBool>) {
        let exited = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        (
            Box::new(TestPin {
                exited: exited.clone(),
                dropped: dropped.clone(),
            }),
            exited,
            dropped,
        )
    }

    /// A FILETIME for epoch milliseconds `ms`.
    fn filetime(ms: i64) -> u64 {
        (116_444_736_000_000_000 + ms * 10_000) as u64
    }

    const T0: i64 = 1_800_000_000_000;

    #[test]
    fn a_recorded_child_answers_from_its_creation_until_its_handle_is_released() {
        let table = OwnChecks::new("test_own_checks_window", 8);
        let child = OwnCheckProcess {
            pid: 4242,
            created: filetime(T0),
        };
        let (pin, exited, dropped) = pin();
        assert!(table.insert(child, pin, false, T0));

        // Before its creation the pid was another process's.
        assert!(!table.launched_at(4242, T0 - 1));
        assert!(table.launched_at(4242, T0));
        assert!(table.launched_at(4242, T0 + 5_000));
        // Another pid is not the child.
        assert!(!table.launched_at(4243, T0 + 5_000));

        // Exited at +10 s: still held until PIN_AFTER_EXIT after that.
        exited.store(true, Ordering::SeqCst);
        table.maintain(T0 + 10_000);
        let pin_ms = PIN_AFTER_EXIT.as_millis() as i64;
        table.maintain(T0 + 10_000 + pin_ms - 1);
        assert!(!dropped.load(Ordering::SeqCst), "held through the pin");
        assert!(table.launched_at(4242, T0 + 10_000 + pin_ms - 1));

        // Released: what the pid does afterwards is another process's (a
        // reused pid), what it did before stays the child's.
        let released = T0 + 10_000 + pin_ms;
        table.maintain(released);
        assert!(dropped.load(Ordering::SeqCst), "the handle is released");
        assert!(table.launched_at(4242, released));
        assert!(!table.launched_at(4242, released + 1));
        assert!(table.launched_at(4242, T0 + 5_000));

        // Forgotten after the retention.
        let retention = RETENTION_AFTER_RELEASE.as_millis() as i64;
        table.maintain(released + retention);
        assert_eq!(table.len(), 0);
        assert!(!table.launched_at(4242, T0 + 5_000));
    }

    #[test]
    fn a_pid_reused_by_a_second_child_answers_for_each_window_only() {
        let table = OwnChecks::new("test_own_checks_reuse", 8);
        let first = OwnCheckProcess {
            pid: 77,
            created: filetime(T0),
        };
        let (first_pin, first_exited, _) = pin();
        assert!(table.insert(first, first_pin, false, T0));
        first_exited.store(true, Ordering::SeqCst);
        table.maintain(T0 + 1_000);
        let released = T0 + 1_000 + PIN_AFTER_EXIT.as_millis() as i64;
        table.maintain(released);

        // Another process took the pid after the release: not recorded.
        assert!(!table.launched_at(77, released + 2_000));

        // A later check that got the same pid has its own window.
        let second = OwnCheckProcess {
            pid: 77,
            created: filetime(released + 5_000),
        };
        let (second_pin, _, _) = pin();
        assert!(table.insert(second, second_pin, false, released + 5_000));
        assert!(!table.launched_at(77, released + 2_000));
        assert!(table.launched_at(77, released + 6_000));
        assert!(table.launched_at(77, T0 + 500));
    }

    #[test]
    fn only_held_children_of_this_process_are_reported_and_once() {
        let table = OwnChecks::new("test_own_checks_reports", 8);
        let launched = OwnCheckProcess {
            pid: 10,
            created: filetime(T0),
        };
        let adopted = OwnCheckProcess {
            pid: 11,
            created: filetime(T0),
        };
        let released = OwnCheckProcess {
            pid: 12,
            created: filetime(T0),
        };
        let (pin_launched, _, _) = pin();
        let (pin_adopted, _, _) = pin();
        let (pin_released, released_exited, _) = pin();
        assert!(table.insert(launched, pin_launched, true, T0));
        assert!(table.insert(adopted, pin_adopted, false, T0));
        assert!(table.insert(released, pin_released, true, T0));
        released_exited.store(true, Ordering::SeqCst);
        table.maintain(T0);

        let later = T0 + PIN_AFTER_EXIT.as_millis() as i64;
        let mut pending = table.pending_reports(later);
        pending.sort_by_key(|process| process.pid);
        assert_eq!(pending, vec![launched], "neither adopted nor released");
        table.mark_reported(&pending);
        assert!(table.pending_reports(later).is_empty());

        // The process they were reported to restarted: the held child
        // launched here is reported again, the adopted and the released
        // ones are not.
        assert_eq!(table.mark_held_unreported(), 1);
        assert_eq!(table.pending_reports(later), vec![launched]);
        assert_eq!(table.mark_held_unreported(), 0, "pending already");
    }

    #[test]
    fn a_full_table_refuses_a_new_child() {
        let table = OwnChecks::new("test_own_checks_full", 2);
        for pid in 1..=2 {
            let (pin, _, _) = pin();
            assert!(table.insert(
                OwnCheckProcess {
                    pid,
                    created: filetime(T0)
                },
                pin,
                false,
                T0
            ));
        }
        let (pin_again, _, dropped_again) = pin();
        assert!(
            table.insert(
                OwnCheckProcess {
                    pid: 1,
                    created: filetime(T0)
                },
                pin_again,
                false,
                T0
            ),
            "a child recorded already keeps its entry"
        );
        assert!(
            dropped_again.load(Ordering::SeqCst),
            "and the second pin is not kept"
        );
        let (pin_third, _, _) = pin();
        assert!(!table.insert(
            OwnCheckProcess {
                pid: 3,
                created: filetime(T0)
            },
            pin_third,
            false,
            T0
        ));
        assert_eq!(table.len(), 2);
        assert!(!table.launched_at(3, T0 + 1));
    }

    const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    const PRODUCT: &str = r"C:\Program Files\EDAMAME\edamame.exe";

    fn facts(image: Option<&str>, creator: OwnCheckCreator) -> OwnCheckFacts {
        OwnCheckFacts {
            image: image.map(str::to_string),
            creator,
        }
    }

    /// A report is adopted only on measured identity: the shell's own image,
    /// and a verified creator that is this process or one admitted by its
    /// measured image. Anything unmeasured refuses, except the creation
    /// record still on its way, which waits.
    #[test]
    fn a_report_is_adopted_on_the_shell_image_and_a_verified_admitted_creator() {
        use OwnCheckVerdict::*;
        let admitted = |image: &str| same_image(image, PRODUCT);
        let product = || OwnCheckCreator::Other {
            pid: 900,
            image: Some(PRODUCT.to_string()),
        };
        let verdict = |image: Option<&str>, creator: OwnCheckCreator, expected: &str| {
            own_check_verdict(&facts(image, creator), expected, admitted)
        };
        // The shell, launched by the product or by this process.
        assert_eq!(verdict(Some(SHELL), product(), SHELL), Adopt);
        assert_eq!(
            verdict(Some(SHELL), OwnCheckCreator::ThisProcess, SHELL),
            Adopt
        );
        // Spelled another way: the same file.
        let respelled = r"\\?\c:\windows\system32\WINDOWSPOWERSHELL\v1.0\powershell.exe";
        assert_eq!(verdict(Some(respelled), product(), SHELL), Adopt);
        // Another image: a command shell, the reporter itself, any program.
        for image in [
            r"C:\Windows\System32\cmd.exe",
            PRODUCT,
            r"C:\Users\u\x\powershell.exe",
        ] {
            assert_eq!(
                verdict(Some(image), OwnCheckCreator::ThisProcess, SHELL),
                Refuse,
                "{image}"
            );
        }
        // An image not read, no expected image.
        assert_eq!(verdict(None, product(), SHELL), Refuse);
        assert_eq!(verdict(Some(SHELL), product(), ""), Refuse);
        // The creation record not in yet: waits.
        assert_eq!(
            verdict(Some(SHELL), OwnCheckCreator::NotRecorded, SHELL),
            Pending
        );
        // A parent given at creation, a creator not admitted, a creator not
        // measured.
        assert_eq!(
            verdict(Some(SHELL), OwnCheckCreator::Unverified, SHELL),
            Refuse
        );
        let cmd = OwnCheckCreator::Other {
            pid: 901,
            image: Some(r"C:\Windows\System32\cmd.exe".to_string()),
        };
        assert_eq!(verdict(Some(SHELL), cmd, SHELL), Refuse);
        let unmeasured = OwnCheckCreator::Other {
            pid: 902,
            image: None,
        };
        assert_eq!(verdict(Some(SHELL), unmeasured, SHELL), Refuse);
    }

    /// The kernel's record of the creation of the process with `pid`,
    /// started at `start_ms`, of `image`, naming `ppid` as its parent,
    /// `creator_verified` as given.
    fn exec_record(
        pid: u32,
        start_ms: u64,
        image: &str,
        ppid: Option<u32>,
        creator_verified: Option<bool>,
    ) -> crate::process_events::ProcessEvent {
        crate::process_events::ProcessEvent {
            timestamp_ms: start_ms,
            kind: crate::process_events::ProcessEventKind::Exec,
            pid,
            ppid,
            uid: None,
            process_name: image.rsplit('\\').next().unwrap_or_default().to_string(),
            process_path: image.to_string(),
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
            process_start_ms: Some(start_ms),
            creator_verified,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: None,
        }
    }

    /// Who created a reported shell, from the kernel's record and what is
    /// measured now: the record must be the shell's own (its image), vouch
    /// for its parent as the creating process, and the creator (this process
    /// or another) must be no younger than the shell, or its pid belongs to
    /// a later holder.
    #[test]
    fn the_creator_is_read_from_the_shells_own_verified_record_and_no_younger_creator() {
        const THIS: u32 = 40;
        const PARENT: u32 = 900;
        let shell = OwnCheckProcess {
            pid: 7,
            created: filetime(T0),
        };
        let start = T0 as u64;
        let older = Some(filetime(T0 - 5_000));
        let younger = Some(filetime(T0 + 5_000));
        let parent_measured = |created: Option<u64>| {
            move |pid: u32| {
                assert_eq!(pid, PARENT, "the record's parent is measured");
                Some(MeasuredProcess {
                    created,
                    image: Some(PRODUCT.to_string()),
                })
            }
        };
        let never_measured =
            |_: u32| -> Option<MeasuredProcess> { panic!("no parent is measured") };
        let creator = |record: Option<&crate::process_events::ProcessEvent>,
                       this_created: Option<u64>,
                       parent_created: Option<u64>| {
            creator_from_record(
                shell,
                Some(SHELL),
                record,
                THIS,
                this_created,
                parent_measured(parent_created),
            )
        };

        // No record yet.
        assert_eq!(
            creator_from_record(shell, Some(SHELL), None, THIS, older, never_measured),
            OwnCheckCreator::NotRecorded
        );

        // The shell's own record, its parent vouched for: this process, or
        // the product, each no younger than the shell.
        let by_this = exec_record(7, start, SHELL, Some(THIS), Some(true));
        assert_eq!(
            creator(Some(&by_this), older, None),
            OwnCheckCreator::ThisProcess
        );
        let by_product = exec_record(7, start, SHELL, Some(PARENT), Some(true));
        assert_eq!(
            creator(Some(&by_product), older, older),
            OwnCheckCreator::Other {
                pid: PARENT,
                image: Some(PRODUCT.to_string())
            }
        );
        // Spelled another way by the kernel: the same image.
        let respelled = exec_record(
            7,
            start,
            r"\\?\c:\windows\system32\WINDOWSPOWERSHELL\v1.0\powershell.exe",
            Some(THIS),
            Some(true),
        );
        assert_eq!(
            creator(Some(&respelled), older, None),
            OwnCheckCreator::ThisProcess
        );

        // A parent given at creation, or not said, or no parent: unverified,
        // whoever it names.
        for verified in [Some(false), None] {
            for parent in [THIS, PARENT] {
                let spoofed = exec_record(7, start, SHELL, Some(parent), verified);
                assert_eq!(
                    creator_from_record(
                        shell,
                        Some(SHELL),
                        Some(&spoofed),
                        THIS,
                        older,
                        never_measured
                    ),
                    OwnCheckCreator::Unverified,
                    "{parent} {verified:?}"
                );
            }
        }
        let orphan = exec_record(7, start, SHELL, None, Some(true));
        assert_eq!(
            creator_from_record(
                shell,
                Some(SHELL),
                Some(&orphan),
                THIS,
                older,
                never_measured
            ),
            OwnCheckCreator::Unverified
        );

        // The record of an earlier holder of the pid, which read the shell's
        // start when it was written: another image, unverified, whoever
        // created it. The shell's image not read: no record is its own.
        for parent in [THIS, PARENT] {
            let earlier = exec_record(
                7,
                start,
                r"C:\Windows\System32\ARP.EXE",
                Some(parent),
                Some(true),
            );
            assert_eq!(
                creator_from_record(
                    shell,
                    Some(SHELL),
                    Some(&earlier),
                    THIS,
                    older,
                    never_measured
                ),
                OwnCheckCreator::Unverified,
                "{parent}"
            );
            let own = exec_record(7, start, SHELL, Some(parent), Some(true));
            assert_eq!(
                creator_from_record(shell, None, Some(&own), THIS, older, never_measured),
                OwnCheckCreator::Unverified,
                "{parent}"
            );
        }

        // This process younger than the shell, or its creation unread: the
        // pid the record names was another process's.
        for this_created in [younger, None] {
            assert_eq!(
                creator(Some(&by_this), this_created, None),
                OwnCheckCreator::Unverified,
                "{this_created:?}"
            );
        }
        // The process holding the parent's pid now younger than the shell,
        // or its creation unread, or gone: its image is not the creator's.
        for parent_created in [younger, None] {
            assert_eq!(
                creator(Some(&by_product), older, parent_created),
                OwnCheckCreator::Other {
                    pid: PARENT,
                    image: None
                },
                "{parent_created:?}"
            );
        }
        assert_eq!(
            creator_from_record(shell, Some(SHELL), Some(&by_product), THIS, older, |_| None),
            OwnCheckCreator::Other {
                pid: PARENT,
                image: None
            }
        );
        // And so the report is refused under the product's admission.
        let admitted = |image: &str| same_image(image, PRODUCT);
        let later_holder = creator(Some(&by_product), older, younger);
        assert_eq!(
            own_check_verdict(&facts(Some(SHELL), later_holder), SHELL, admitted),
            OwnCheckVerdict::Refuse
        );
        let earlier = exec_record(
            7,
            start,
            r"C:\Windows\System32\ARP.EXE",
            Some(PARENT),
            Some(true),
        );
        let earlier_holder = creator_from_record(
            shell,
            Some(SHELL),
            Some(&earlier),
            THIS,
            older,
            parent_measured(older),
        );
        assert_eq!(
            own_check_verdict(&facts(Some(SHELL), earlier_holder), SHELL, admitted),
            OwnCheckVerdict::Refuse
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn nothing_is_adopted_where_nothing_is_measured() {
        let adoption = adopt_reported_with(
            &[OwnCheckProcess {
                pid: std::process::id(),
                created: filetime(T0),
            }],
            SHELL,
            |_| true,
        );
        assert_eq!(
            adoption,
            OwnCheckAdoption {
                adopted: 0,
                refused: 1,
                pending: vec![]
            }
        );
        assert!(!launched_at(std::process::id(), now_ms()));
    }

    /// Against the kernel: a child recorded from the launcher's handle
    /// answers for the time it runs; a report of it is opened by its
    /// creation time and judged on its image: a command shell is refused
    /// whatever its creator, and so is a wrong creation time.
    #[cfg(target_os = "windows")]
    #[test]
    fn a_launched_child_is_recorded_and_a_report_is_judged_on_its_identity() {
        use std::os::windows::io::AsRawHandle;
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "2", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn a child");
        let recorded = record_launched(child.as_raw_handle()).expect("recorded");
        assert_eq!(recorded.pid, child.id());
        assert!(launched_at(child.id(), now_ms()));
        assert!(pending_reports().contains(&recorded));
        let refused = adopt_reported_with(&[recorded], SHELL, |_| true);
        assert_eq!(
            (refused.adopted, refused.refused),
            (0, 1),
            "cmd.exe is not the shell"
        );
        let wrong = OwnCheckProcess {
            pid: recorded.pid,
            created: recorded.created + 1,
        };
        let refused = adopt_reported_with(&[wrong], r"C:\Windows\System32\cmd.exe", |_| true);
        assert_eq!(
            (refused.adopted, refused.refused),
            (0, 1),
            "another creation time is another process"
        );
        mark_reported(&[recorded]);
        assert!(!pending_reports().contains(&recorded));
        let _ = child.wait();
    }
}
