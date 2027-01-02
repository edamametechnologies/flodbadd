// Remember which process opened a cold credential file, after the
// descriptor is closed.
//
// The open-file poll only sees a credential file while it is held open. An
// in-process stealer (the @solana/web3.js 1.95.6 shape) reads the key and
// closes it in microseconds, so the poll never sees the read. The kernel
// does: the backends call `record_open` from their open notifications and
// this module keeps one slot per (process, path) with the time of the last
// open, refreshed in place, bounded, and expired after
// `credential_open_ttl_ms()`. Nothing is written to disk.
//
// Cold set only. The full sensitive catalog includes browser cookie stores
// and `.env`, which are opened continuously; those stay on the open-file
// poll. Here: wallet keys, SSH, cloud credentials, GPG -- files a healthy
// host opens a handful of times an hour. The kernel delivers only those
// paths (macOS ES inverted target-prefix muting, Linux fanotify marks on
// those directories); Windows ETW already delivers every FileIo/Create, so
// that backend filters with `is_cold_credential_path` before recording.
//
// Monitoring role only: notify class, never blocks the opener, fail-open
// (a backend that cannot start never records and readers see nothing).

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use undeadlock::{CustomMutex, CustomMutexExt};

// The cold set itself is published data
// (`sensitive-paths-db.json::credential_opens`, read through
// `crate::sensitive_paths::credential_opens_params`): the catalog labels
// whose files are opened rarely enough to take an open notification each;
// the sub-paths inside them that are hot (MetaMask / Phantom extension
// stores the browser touches all day, a full node's chain database), which
// stay on the open-file poll; how long a closed open stays attached to its
// process; where the labels' prefixes live under a home.

/// How long a closed credential open stays attached to its process
/// (`credential_opens.open_ttl_secs`).
pub fn credential_open_ttl_ms() -> u64 {
    crate::sensitive_paths::credential_opens_params()
        .open_ttl_secs
        .saturating_mul(1000)
}
/// Distinct credential paths remembered per process (oldest dropped).
pub const MAX_PATHS_PER_PID: usize = 32;
/// Processes with remembered opens (least recently active dropped).
pub const MAX_PIDS: usize = 4_096;
/// Opens of a file that was not there ([`record_asked_open`]) kept for a
/// removal that shows it was (oldest dropped), and for how long.
const MAX_ABSENT_OPENS: usize = 64;
const ABSENT_OPEN_TTL_MS: u64 = 30_000;
/// Kernel watch prefixes per host, across all homes.
const MAX_WATCH_PREFIXES: usize = 1_024;
const MAX_HOMES: usize = 64;
/// How long a reader retries a contended table before it reads nothing.
/// Readers are detector ticks, not kernel callbacks: a holder preempted
/// inside its few-microsecond critical section must not cost a tick a read
/// that is in the table.
const READ_RETRY_BUDGET: Duration = Duration::from_millis(25);
/// The test helpers wait for the table instead of dropping their record:
/// a dropped record made a unit test see no read at all (alpine x86_64 CI,
/// 2026-10-09).
const TEST_RETRY_BUDGET: Duration = Duration::from_secs(5);

/// Where the path of a program comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageSource {
    /// The notification of the open names the program that made it (macOS
    /// Endpoint Security).
    OpenEvent,
    /// The sensor's record of the process, made at its start or, for one
    /// older than the sensor, when the sensor started.
    ProcessRecord,
    /// Read from the process after the open; it had started by the time the
    /// open was read (Linux).
    LiveProcess,
}

/// What makes a program the one another acts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActedForReason {
    /// The system holds it responsible for the process (macOS: an
    /// application for the services and the programs that run for it).
    Responsible,
    /// It started the process.
    Parent,
}

/// A program a credential file was opened for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActedFor {
    pub pid: u32,
    pub process_path: String,
    pub reason: ActedForReason,
    pub image_source: ImageSource,
}

/// The program that opened a credential file. What is not known is left
/// out, never guessed: no source where no path was found, and no program it
/// acted for where none could be named.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opener {
    pub process_path: String,
    pub image_source: Option<ImageSource>,
    /// At most one for each reason, the responsible one first.
    pub acted_for: Vec<ActedFor>,
}

impl Opener {
    /// The program at `process_path`, its path from `source`.
    pub fn new(process_path: impl Into<String>, source: ImageSource) -> Self {
        let process_path = process_path.into();
        Self {
            image_source: (!process_path.is_empty()).then_some(source),
            process_path,
            acted_for: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PidOpens {
    uid: Option<u32>,
    opener: Opener,
    last_open_ms_by_path: HashMap<String, u64>,
}

impl PidOpens {
    fn newest_ms(&self) -> u64 {
        self.last_open_ms_by_path
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }
}

/// An open asked for on a file that was not there when the request was read.
#[derive(Debug, Clone)]
struct AbsentOpen {
    pid: u32,
    uid: Option<u32>,
    opener: Opener,
    file_path: String,
    asked_ms: u64,
}

#[derive(Debug, Default)]
struct OpenTable {
    by_pid: HashMap<u32, PidOpens>,
    absent: VecDeque<AbsentOpen>,
}

impl OpenTable {
    fn note_absent(&mut self, open: AbsentOpen) {
        self.drop_old_absent(open.asked_ms);
        if self.absent.len() >= MAX_ABSENT_OPENS {
            self.absent.pop_front();
        }
        self.absent.push_back(open);
    }

    fn drop_old_absent(&mut self, now_ms: u64) {
        self.absent
            .retain(|open| now_ms.saturating_sub(open.asked_ms) <= ABSENT_OPEN_TTL_MS);
    }

    /// The file, or the directory with its files, was there: the opens kept
    /// as absent did open it. Returns how many.
    fn was_there(&mut self, path: &str, now_ms: u64) -> usize {
        self.drop_old_absent(now_ms);
        let removed = normalize(path);
        let (opened, absent): (Vec<_>, Vec<_>) = std::mem::take(&mut self.absent)
            .into_iter()
            .partition(|open| {
                normalize(&open.file_path)
                    .strip_prefix(removed.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            });
        self.absent = absent.into();
        let count = opened.len();
        for open in opened {
            self.record_opener(
                open.pid,
                open.uid,
                open.opener,
                &open.file_path,
                open.asked_ms,
            );
        }
        count
    }

    fn record_opener(
        &mut self,
        pid: u32,
        uid: Option<u32>,
        opener: Opener,
        file_path: &str,
        now_ms: u64,
    ) {
        let entry = self.by_pid.entry(pid).or_default();
        if !same_image(&entry.opener.process_path, &opener.process_path) {
            // Pid reused by another image (or the process exec'd): what the
            // old image read is not evidence about this one.
            *entry = PidOpens::default();
        }
        if entry.opener.process_path.is_empty()
            || (is_bare_name(&entry.opener.process_path) && !is_bare_name(&opener.process_path))
        {
            entry.opener.process_path = opener.process_path;
            entry.opener.image_source = opener.image_source;
        }
        if !opener.acted_for.is_empty() {
            entry.opener.acted_for = opener.acted_for;
        }
        if uid.is_some() {
            entry.uid = uid;
        }
        let slot = entry
            .last_open_ms_by_path
            .entry(file_path.to_string())
            .or_insert(now_ms);
        *slot = (*slot).max(now_ms);
        if entry.last_open_ms_by_path.len() > MAX_PATHS_PER_PID {
            if let Some(oldest) = entry
                .last_open_ms_by_path
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(path, _)| path.clone())
            {
                entry.last_open_ms_by_path.remove(&oldest);
            }
        }
        if self.by_pid.len() > MAX_PIDS {
            self.prune(now_ms);
        }
        if self.by_pid.len() > MAX_PIDS {
            if let Some(oldest) = self
                .by_pid
                .iter()
                .min_by_key(|(_, opens)| opens.newest_ms())
                .map(|(pid, _)| *pid)
            {
                self.by_pid.remove(&oldest);
            }
        }
    }

    fn prune(&mut self, now_ms: u64) {
        let ttl_ms = credential_open_ttl_ms();
        self.by_pid.retain(|_, opens| {
            opens
                .last_open_ms_by_path
                .retain(|_, ts| now_ms.saturating_sub(*ts) <= ttl_ms);
            !opens.last_open_ms_by_path.is_empty()
        });
    }

    fn recent_with_opener(
        &self,
        pid: u32,
        process_path: Option<&str>,
        now_ms: u64,
    ) -> Option<(Vec<String>, Opener)> {
        let opens = self.by_pid.get(&pid)?;
        if let Some(wanted) = process_path.filter(|p| !p.trim().is_empty()) {
            if !same_image(&opens.opener.process_path, wanted) {
                return None;
            }
        }
        let ttl_ms = credential_open_ttl_ms();
        let mut fresh: Vec<(&String, u64)> = opens
            .last_open_ms_by_path
            .iter()
            .filter(|(_, ts)| now_ms.saturating_sub(**ts) <= ttl_ms)
            .map(|(path, ts)| (path, *ts))
            .collect();
        if fresh.is_empty() {
            return None;
        }
        fresh.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let paths = fresh.into_iter().map(|(path, _)| path.clone()).collect();
        Some((paths, opens.opener.clone()))
    }
}

/// Unknown on either side is not a mismatch: a backend that could not
/// resolve the image must not erase what it recorded. A side known by its
/// file name only (a Windows process whose image record had not been read)
/// is compared by that name: read as another image, its opens were lost.
fn same_image(a: &str, b: &str) -> bool {
    let a = normalize(a);
    let b = normalize(b);
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    let file_name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
    (is_bare_name(&a) || is_bare_name(&b)) && file_name(&a) == file_name(&b)
}

/// An image known by its file name, without a directory.
fn is_bare_name(image: &str) -> bool {
    !image.is_empty() && !image.contains(['/', '\\'])
}

fn normalize(path: &str) -> String {
    path.trim().to_ascii_lowercase().replace('\\', "/")
}

// Same locking shape as `process_events::RING`: the backends call in from
// kernel-callback threads that must never block, so a contended record is
// dropped and counted.
static TABLE: Lazy<CustomMutex<OpenTable>> = Lazy::new(|| CustomMutex::new(OpenTable::default()));
/// How many opens the table keeps as absent ([`OpenTable::absent`]).
static ABSENT: AtomicUsize = AtomicUsize::new(0);
static RECORDED: AtomicU64 = AtomicU64::new(0);
static DROPPED_LOCKED: AtomicU64 = AtomicU64::new(0);

/// The observer's own image. The secret-content scan opens these same
/// files, and a posture subcommand is another process running this binary.
static OWN_IMAGE: Lazy<String> = Lazy::new(|| {
    std::env::current_exe()
        .map(|p| normalize(&p.to_string_lossy()))
        .unwrap_or_default()
});

fn now_ms() -> u64 {
    crate::process_events::now_ms()
}

// A test's own table (`isolated_table_for_tests`), read before the
// process-wide one: tests run in parallel in one process, and a read that
// meets another test's hold past its budget reads empty. Compiled in every
// build like the other test hooks: edamame_core's tests install it.
thread_local! {
    static TEST_TABLE: std::cell::RefCell<Option<OpenTable>> =
        const { std::cell::RefCell::new(None) };
}

/// Test hook: until the guard drops, this thread's reads and
/// `record_open_for_tests` / `clear_for_tests` use a table of its own.
pub fn isolated_table_for_tests() -> IsolatedTableGuard {
    TEST_TABLE.with(|table| *table.borrow_mut() = Some(OpenTable::default()));
    IsolatedTableGuard
}

/// Drops this thread's own table (`isolated_table_for_tests`).
pub struct IsolatedTableGuard;

impl Drop for IsolatedTableGuard {
    fn drop(&mut self) {
        TEST_TABLE.with(|table| *table.borrow_mut() = None);
    }
}

/// Run `f` under the table lock, retrying while it is contended until
/// `budget` runs out. For readers and the test helpers only: `record_open`
/// keeps its single attempt, because the backends call it from
/// kernel-callback threads that never wait.
fn with_table_retrying<R>(budget: Duration, mut f: impl FnMut(&mut OpenTable) -> R) -> Option<R> {
    if TEST_TABLE.with(|table| table.borrow().is_some()) {
        return TEST_TABLE.with(|table| table.borrow_mut().as_mut().map(&mut f));
    }
    let deadline = Instant::now() + budget;
    loop {
        if let Some(result) = TABLE.try_with(&mut f) {
            return Some(result);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::yield_now();
    }
}

/// True when `path` is in the cold credential set this module records.
pub fn is_cold_credential_path(path: &str) -> bool {
    let params = crate::sensitive_paths::credential_opens_params();
    let normalized = normalize(path);
    if normalized.is_empty() {
        return false;
    }
    // Exact token files first: cheap, and the Linux backend's home-directory
    // mark (a token file directly in the home) sends every dotfile open here.
    if is_cold_file(&params.cold_files, &normalized) {
        return true;
    }
    if is_hot(&params.hot_subpaths, &normalized) {
        return false;
    }
    crate::sensitive_paths::classify_sensitive_path_labels_sync(&[normalized])
        .iter()
        .any(|label| params.cold_labels.iter().any(|cold| cold == label))
}

/// True when `path` is one of the published token files
/// (`credential_opens.cold_files`): recorded like the cold set, but a read of
/// one counts toward breadth only, never as egress material by itself.
pub fn is_cold_token_file(path: &str) -> bool {
    let normalized = normalize(path);
    !normalized.is_empty()
        && is_cold_file(
            &crate::sensitive_paths::credential_opens_params().cold_files,
            &normalized,
        )
}

/// A (lowercase) path that is one of the published token files.
fn is_cold_file(cold_files: &[String], lowercase_path: &str) -> bool {
    cold_files
        .iter()
        .any(|file| !file.is_empty() && lowercase_path.ends_with(file.as_str()))
}

/// A (lowercase) path inside one of the hot sub-paths.
fn is_hot(hot_subpaths: &[String], lowercase_path: &str) -> bool {
    hot_subpaths
        .iter()
        .any(|hot| !hot.is_empty() && lowercase_path.contains(hot.as_str()))
}

/// Record one open (called from the kernel-event backends; cheap, never
/// blocks). Paths outside the cold set and the observer's own opens are
/// ignored, so a backend that cannot filter in the kernel stays correct.
pub fn record_open(pid: u32, uid: Option<u32>, opener: Opener, file_path: &str) {
    let Some(opener) = recorded_opener(pid, opener, file_path) else {
        return;
    };
    let now = now_ms();
    if TABLE
        .try_with(|table| table.record_opener(pid, uid, opener, file_path, now))
        .is_some()
    {
        RECORDED.fetch_add(1, Ordering::Relaxed);
    } else {
        DROPPED_LOCKED.fetch_add(1, Ordering::Relaxed);
    }
}

/// The opener as the table keeps it, or `None` for an open it does not
/// record: of a path outside the cold set, or the observer's own.
fn recorded_opener(pid: u32, mut opener: Opener, file_path: &str) -> Option<Opener> {
    if pid == 0
        || pid == std::process::id()
        || (!OWN_IMAGE.is_empty() && normalize(&opener.process_path) == *OWN_IMAGE)
        || !is_cold_credential_path(file_path)
    {
        return None;
    }
    opener
        .acted_for
        .retain(|program| program.pid != pid && !program.process_path.is_empty());
    Some(opener)
}

/// [`record_open`] for a backend that is told of the request and not of its
/// outcome (the Windows FileIo/Create event). A program that looks for a
/// credential file that does not exist reads no credential: Node's
/// `existsSync` of Google's default file, an AWS SDK trying a file its user
/// never made. The file is looked up once, when the event is read, about a
/// second after the request; an open of a file that is not there is kept
/// aside, and recorded if a removal of that file follows ([`note_removed`]).
pub fn record_asked_open(pid: u32, uid: Option<u32>, opener: Opener, file_path: &str) {
    let Some(opener) = recorded_opener(pid, opener, file_path) else {
        return;
    };
    if !is_absent(file_path) {
        return record_open(pid, uid, opener, file_path);
    }
    let open = AbsentOpen {
        pid,
        uid,
        opener,
        file_path: file_path.to_string(),
        asked_ms: now_ms(),
    };
    if TABLE
        .try_with(|table| {
            table.note_absent(open);
            ABSENT.store(table.absent.len(), Ordering::Relaxed);
        })
        .is_none()
    {
        DROPPED_LOCKED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether [`note_removed`] has an open to record: one atomic read, for a
/// backend that sees every removal of the host.
pub fn awaits_a_removal() -> bool {
    ABSENT.load(Ordering::Relaxed) > 0
}

/// A file or a directory was removed or renamed away: it was there, so an
/// open of it (of a file in it) that [`record_asked_open`] kept aside is
/// recorded.
pub fn note_removed(path: &str) {
    if !awaits_a_removal() {
        return;
    }
    let now = now_ms();
    match TABLE.try_with(|table| {
        let opened = table.was_there(path, now);
        ABSENT.store(table.absent.len(), Ordering::Relaxed);
        opened
    }) {
        Some(opened) => {
            RECORDED.fetch_add(opened as u64, Ordering::Relaxed);
        }
        None => {
            DROPPED_LOCKED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Whether the file system says that there is no such file. Any other answer
/// (no right to look, a volume without a drive letter) is not that.
fn is_absent(file_path: &str) -> bool {
    /// ERROR_FILE_NOT_FOUND and ENOENT; ERROR_PATH_NOT_FOUND.
    const NOT_THERE: [i32; 2] = [2, 3];
    let path = Path::new(file_path);
    path.is_absolute()
        && std::fs::symlink_metadata(path)
            .err()
            .and_then(|error| error.raw_os_error())
            .is_some_and(|code| NOT_THERE.contains(&code))
}

/// Cold credential files `pid` opened within `credential_open_ttl_ms()`,
/// newest first. `process_path`, when known, must match the image that did
/// the opens, so a reused pid never inherits them. A contended table is
/// retried for `READ_RETRY_BUDGET`, then reads empty (fail-open, same as the
/// process-event ring).
pub fn recent_for_pid(pid: u32, process_path: Option<&str>) -> Vec<String> {
    recent_with_opener(pid, process_path)
        .map(|(paths, _)| paths)
        .unwrap_or_default()
}

/// What [`recent_for_pid`] returns, with the program that made those opens as
/// the sensor named it. `None` without a recent open.
pub fn recent_with_opener(pid: u32, process_path: Option<&str>) -> Option<(Vec<String>, Opener)> {
    let now = now_ms();
    with_table_retrying(READ_RETRY_BUDGET, |table| {
        table.prune(now);
        table.recent_with_opener(pid, process_path, now)
    })
    .flatten()
}

/// `(recorded, dropped_locked)` since start.
pub fn counters() -> (u64, u64) {
    (
        RECORDED.load(Ordering::Relaxed),
        DROPPED_LOCKED.load(Ordering::Relaxed),
    )
}

/// Test-only: forget every recorded open.
pub fn clear_for_tests() {
    with_table_retrying(TEST_RETRY_BUDGET, |table| {
        table.by_pid.clear();
        table.absent.clear();
    })
    .expect("credential-open table held past the test budget");
}

/// Test-only: record without the own-process filter, so a unit test can
/// stand in for another process. Waits for a contended table: a record a
/// test made must be there.
pub fn record_open_for_tests(pid: u32, process_path: &str, file_path: &str) {
    let opener = Opener::new(process_path, ImageSource::OpenEvent);
    record_opener_for_tests(pid, opener, file_path);
}

/// Test-only: [`record_open_for_tests`] with what the sensor knows of the
/// program.
pub fn record_opener_for_tests(pid: u32, opener: Opener, file_path: &str) {
    if is_cold_credential_path(file_path) {
        let now = now_ms();
        with_table_retrying(TEST_RETRY_BUDGET, |table| {
            table.record_opener(pid, None, opener.clone(), file_path, now)
        })
        .expect("credential-open table held past the test budget");
    }
}

// ---------------------------------------------------------------------------
// Kernel watch prefixes
// ---------------------------------------------------------------------------

/// Interactive user homes on this host, plus `$HOME`. The sensor runs as
/// root, so its own home is not the user's.
pub fn user_homes() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if homes.len() < MAX_HOMES && path.is_dir() && !homes.contains(&path) {
            homes.push(path);
        }
    };
    let roots: &[&str] = if cfg!(target_os = "macos") {
        &["/Users"]
    } else if cfg!(target_os = "linux") {
        &["/home"]
    } else {
        &[]
    };
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || name == "Shared" {
                continue;
            }
            push(entry.path());
        }
    }
    if cfg!(target_os = "linux") {
        push(PathBuf::from("/root"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        push(PathBuf::from(home));
    }
    homes
}

/// Home-relative locations of the cold set: the cold label patterns that
/// name a dot directory or an Application Support folder (`/id_rsa`-style
/// basename patterns are covered by the `~/.ssh/` prefix), with the
/// case-preserving catalog patterns that classify as cold.
pub fn home_relative_cold_patterns() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |rel: String| {
        if !out.iter().any(|p| p.eq_ignore_ascii_case(&rel)) {
            out.push(rel);
        }
    };
    for pattern in crate::open_files::sensitive_patterns() {
        if is_home_relative(&pattern) && is_cold_credential_path(&pattern) {
            push(pattern);
        }
    }
    let params = crate::sensitive_paths::credential_opens_params();
    for file in &params.cold_files {
        push(file.clone());
    }
    let home_roots = crate::sensitive_paths::credential_opens_label_home_roots();
    let cold_labels: Vec<&str> = params.cold_labels.iter().map(String::as_str).collect();
    for pattern in crate::sensitive_paths::label_patterns_sync(&cold_labels) {
        if is_hot(&params.hot_subpaths, &pattern) {
            continue;
        }
        if let Some((root, rest)) = home_roots.iter().find_map(|root| {
            pattern
                .strip_prefix(root.label_prefix.as_str())
                .map(|rest| (root, rest))
        }) {
            push(format!("{}{rest}", root.home_prefix));
        } else if pattern.starts_with("/.") {
            push(pattern);
        }
    }
    out
}

/// A dot directory under the home, or a path under one of the platform's
/// published home roots (the first component of each `home_prefix`:
/// `/Library/` on macOS).
fn is_home_relative(pattern: &str) -> bool {
    pattern.starts_with("/.")
        || crate::sensitive_paths::credential_opens_label_home_roots()
            .iter()
            .filter_map(|root| home_root_component(&root.home_prefix))
            .any(|component| pattern.starts_with(component))
}

/// `/Library/` of `/Library/Application Support/`.
fn home_root_component(home_prefix: &str) -> Option<&str> {
    let rest = home_prefix.strip_prefix('/')?;
    let end = rest.find('/')?;
    Some(&home_prefix[..end + 2])
}

/// Absolute kernel watch prefixes: every cold pattern under every home,
/// with each path component matched case-insensitively against what is on
/// disk (catalog labels are lowercase; `~/Library/Application Support/Bitcoin`
/// is not), so a prefix compares equal to the path the kernel reports.
pub fn kernel_watch_prefixes(homes: &[PathBuf]) -> Vec<String> {
    let patterns = home_relative_cold_patterns();
    let mut out: Vec<String> = Vec::new();
    // Each directory is listed once per call: every pattern of a home
    // resolves its first component against the same listing, and the Linux
    // re-mark pass calls this every minute and after directory creations.
    let mut listings = DirectoryListings::default();
    for home in homes {
        for rel in &patterns {
            if out.len() >= MAX_WATCH_PREFIXES {
                return out;
            }
            let trailing_slash = rel.ends_with('/');
            let resolved = resolve_case(home, rel.trim_matches('/'), &mut listings);
            let mut prefix = resolved.to_string_lossy().to_string();
            if trailing_slash && !prefix.ends_with('/') {
                prefix.push('/');
            }
            if !out.contains(&prefix) {
                out.push(prefix);
            }
        }
    }
    out
}

/// Entry names of the directories [`resolve_case`] read, in listing order
/// (`None`: not a readable directory).
#[derive(Default)]
struct DirectoryListings(HashMap<PathBuf, Option<Vec<String>>>);

impl DirectoryListings {
    fn names(&mut self, dir: &Path) -> Option<&[String]> {
        self.0
            .entry(dir.to_path_buf())
            .or_insert_with(|| {
                std::fs::read_dir(dir).ok().map(|entries| {
                    entries
                        .flatten()
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .collect()
                })
            })
            .as_deref()
    }
}

/// `base` joined with `rel`, each component replaced by the on-disk entry
/// that matches it case-insensitively when one exists.
fn resolve_case(base: &Path, rel: &str, listings: &mut DirectoryListings) -> PathBuf {
    let mut cur = base.to_path_buf();
    for component in rel.split('/').filter(|c| !c.is_empty()) {
        let on_disk = listings.names(&cur).and_then(|names| {
            names
                .iter()
                .find(|name| name.eq_ignore_ascii_case(component))
                .cloned()
        });
        cur.push(on_disk.as_deref().unwrap_or(component));
    }
    cur
}

/// What the Linux backend does with a credential directory on a re-mark
/// pass, given the (device, inode) it recorded when it last marked that path
/// (`known`), the directory's identity now (`current`) and how many
/// directories it holds marks for (`held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkAction {
    /// Never marked: takes a mark while the budget lasts.
    New,
    /// Marked before under another identity: deleted and created again, a
    /// new inode to mark (it takes over its own entry, whatever the budget).
    Renew,
    /// Marked before under the same identity: the mark is added again all
    /// the same. On a marked inode `FAN_MARK_ADD` changes nothing; on an
    /// inode number ext4 gave back to a directory created again under the
    /// same path (the gate's `~/.ssh`, deleted by one scenario's cleanup and
    /// created by the next), it restores the mark the kernel dropped with the
    /// old directory, which the identity could not tell apart (reproduced on
    /// 6.8 / ext4, 2026-11-04).
    Refresh,
}

pub fn mark_action(
    known: Option<(u64, u64)>,
    current: (u64, u64),
    held: usize,
) -> Option<MarkAction> {
    match known {
        Some(previous) if previous != current => Some(MarkAction::Renew),
        Some(_) => Some(MarkAction::Refresh),
        None if held < LINUX_MAX_CREDENTIAL_MARKS => Some(MarkAction::New),
        None => None,
    }
}

/// Directory marks for the cold set on Linux (well under the kernel's default
/// `max_user_marks`, which `fim_fanotify` also draws from).
const LINUX_MAX_CREDENTIAL_MARKS: usize = 512;

/// Directories a re-mark pass marks for `prefixes`, each listed once.
///
/// A prefix that is a directory contributes itself and its subdirectories
/// (breadth first, [`MAX_MARK_WALK`] per root); one not there yet
/// (`~/.aws/` before `aws configure`) contributes its parent instead, so the
/// directory is seen when it appears. Most missing prefixes of a home fall
/// back to the home itself: until 2.3.2 each walked and marked the home's
/// tree again, every 60 s. The walk runs once per root and a directory
/// reached from several roots is planned once; the marks themselves are
/// still added again on every pass (`MarkAction::Refresh`: a mark lives on
/// an inode, and ext4 reuses inode numbers).
#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
pub(crate) fn plan_mark_dirs(prefixes: &[String]) -> Vec<PathBuf> {
    let mut walked: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut planned: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for prefix in prefixes {
        let path = PathBuf::from(prefix.trim_end_matches('/'));
        let root = if path.is_dir() {
            path
        } else {
            match path.parent() {
                Some(parent) if parent.is_dir() => parent.to_path_buf(),
                _ => continue,
            }
        };
        if !walked.insert(root.clone()) {
            continue;
        }
        for dir in directories_below(root) {
            if planned.insert(dir.clone()) {
                out.push(dir);
            }
        }
    }
    out
}

/// Directories one root contributes to a pass (`plan_mark_dirs`).
#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
const MAX_MARK_WALK: usize = 64;

/// `root` and its subdirectories, breadth first, symlinks not followed,
/// at most [`MAX_MARK_WALK`] of them.
#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
fn directories_below(root: PathBuf) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut queue = std::collections::VecDeque::from([root]);
    while let Some(dir) = queue.pop_front() {
        if out.len() >= MAX_MARK_WALK {
            break;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                {
                    queue.push_back(entry.path());
                }
            }
        }
        out.push(dir);
    }
    out
}

// ---------------------------------------------------------------------------
// Linux backend: fanotify FAN_OPEN on the cold directories only
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux {
    use super::*;
    use crate::linux_process::{BootTicks, ProcessRef};
    use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
    use nix::sys::inotify::{AddWatchFlags, InitFlags as InotifyInitFlags, Inotify};
    use once_cell::sync::OnceCell;
    use std::collections::{HashMap, HashSet};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    use std::time::Duration;
    use tracing::{debug, info, warn};

    /// Safety net under the creation watch (`creation_loop`): a credential
    /// directory the inotify watch did not see appear (a watch the kernel
    /// refused, a home that came up later) is marked within this interval.
    /// Every pass adds every mark again: `FAN_MARK_ADD` on a marked inode
    /// changes nothing, and the kernel drops a mark with its inode when the
    /// directory is deleted. A pass never skips a directory whose (device,
    /// inode) has not changed: ext4 hands a freed inode number straight back
    /// to the next `mkdir` of the same name, so a `~/.ssh` deleted and
    /// created again keeps its identity while the kernel holds no mark on it
    /// (Linux 6.8, ext4). The interval bounds how long such a directory can
    /// go unmarked when the creation watch missed it (a 300 s pass took up
    /// to about 7 minutes on Linux CI).
    const REMARK_INTERVAL: Duration = Duration::from_secs(60);
    /// A `mkdir -p` creates a tree in steps; the re-mark a creation triggers
    /// waits this long so the subdirectories exist too.
    const CREATION_SETTLE: Duration = Duration::from_millis(200);

    struct Watcher {
        fan: Fanotify,
        /// Each marked directory with the (device, inode) it had when marked.
        marked: CustomMutex<HashMap<PathBuf, (u64, u64)>>,
        /// Directory creations in the homes, the credential directories'
        /// parents and the marked directories re-mark at once; `None` when
        /// inotify could not be set up (the periodic pass alone then).
        creations: Option<Inotify>,
    }

    static WATCHER: OnceCell<Arc<Watcher>> = OnceCell::new();

    pub fn start() {
        if WATCHER.get().is_some() {
            return;
        }
        let fan = match Fanotify::init(
            InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC,
            EventFFlags::O_RDONLY | EventFFlags::O_CLOEXEC | EventFFlags::O_LARGEFILE,
        ) {
            Ok(fan) => fan,
            Err(e) => {
                info!("credential-open fanotify unavailable: {} (closed credential reads not remembered)", e);
                return;
            }
        };
        let creations = match Inotify::init(InotifyInitFlags::IN_CLOEXEC) {
            Ok(inotify) => Some(inotify),
            Err(e) => {
                info!(
                    "credential-open fanotify: no inotify for directory creations ({}); periodic re-mark only",
                    e
                );
                None
            }
        };
        let watcher = Arc::new(Watcher {
            fan,
            marked: CustomMutex::new(HashMap::new()),
            creations,
        });
        if WATCHER.set(Arc::clone(&watcher)).is_err() {
            return;
        }
        let (marked, _) = remark(&watcher);
        let reader = Arc::clone(&watcher);
        if let Err(e) = std::thread::Builder::new()
            .name("credential-open-fanotify".into())
            .spawn(move || reader_loop(reader))
        {
            warn!("credential-open fanotify reader spawn failed: {}", e);
            return;
        }
        if watcher.creations.is_some() {
            let creation_watcher = Arc::clone(&watcher);
            let _ = std::thread::Builder::new()
                .name("credential-open-dirwatch".into())
                .spawn(move || creation_loop(creation_watcher));
        }
        let remarker = Arc::clone(&watcher);
        let _ = std::thread::Builder::new()
            .name("credential-open-remark".into())
            .spawn(move || loop {
                std::thread::sleep(REMARK_INTERVAL);
                remark(&remarker);
            });
        info!(
            "credential-open fanotify active: {} directories marked",
            marked
        );
    }

    /// Mark every credential directory that exists now and watch the places
    /// where one appears. `(newly marked, marks refreshed)`.
    fn remark(watcher: &Watcher) -> (usize, usize) {
        let homes = user_homes();
        let prefixes = kernel_watch_prefixes(&homes);
        remark_prefixes(watcher, &prefixes, homes)
    }

    /// `remark` over explicit prefixes and homes (the live test passes a
    /// scratch tree). The creation sites: the homes themselves, each
    /// prefix's parent (`~/.config` for `~/.config/gcloud/`) and every marked
    /// directory, for the subdirectories created under it. The directories
    /// come from [`plan_mark_dirs`]: each marked once per pass.
    fn remark_prefixes(
        watcher: &Watcher,
        prefixes: &[String],
        homes: Vec<PathBuf>,
    ) -> (usize, usize) {
        let mut creation_sites: Vec<PathBuf> = homes;
        let mut added = 0usize;
        let mut refreshed = 0usize;
        for prefix in prefixes {
            let prefix_path = PathBuf::from(prefix.trim_end_matches('/'));
            if let Some(parent) = prefix_path.parent().filter(|parent| parent.is_dir()) {
                creation_sites.push(parent.to_path_buf());
            }
        }
        for dir in plan_mark_dirs(prefixes) {
            let Ok(metadata) = std::fs::metadata(&dir) else {
                continue;
            };
            let identity = (metadata.dev(), metadata.ino());
            let action = watcher
                .marked
                .try_with(|marked| mark_action(marked.get(&dir).copied(), identity, marked.len()))
                .flatten();
            let Some(action) = action else {
                continue;
            };
            let Ok(handle) = crate::plain_open::open_directory(&dir) else {
                continue;
            };
            match watcher.fan.mark::<_, Path>(
                MarkFlags::FAN_MARK_ADD,
                MaskFlags::FAN_OPEN | MaskFlags::FAN_EVENT_ON_CHILD,
                &handle,
                None,
            ) {
                Ok(()) => {
                    watcher
                        .marked
                        .try_with(|marked| marked.insert(dir.clone(), identity));
                    match action {
                        MarkAction::Refresh => refreshed += 1,
                        MarkAction::New | MarkAction::Renew => added += 1,
                    }
                    creation_sites.push(dir);
                }
                Err(e) => debug!(
                    "credential-open fanotify: mark {} failed: {}",
                    dir.display(),
                    e
                ),
            }
        }
        watch_creations(watcher, &creation_sites);
        (added, refreshed)
    }

    /// Watch `sites` for a directory being created or moved in. Adding a
    /// watch on a path already watched changes nothing; a site deleted and
    /// created again gets a fresh watch, the kernel having dropped the old
    /// one with its inode.
    fn watch_creations(watcher: &Watcher, sites: &[PathBuf]) {
        let Some(inotify) = watcher.creations.as_ref() else {
            return;
        };
        let mut seen: HashSet<&Path> = HashSet::new();
        for site in sites {
            if !seen.insert(site.as_path()) {
                continue;
            }
            if let Err(e) = inotify.add_watch(
                site.as_path(),
                AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO | AddWatchFlags::IN_ONLYDIR,
            ) {
                debug!(
                    "credential-open fanotify: no creation watch on {}: {}",
                    site.display(),
                    e
                );
            }
        }
    }

    /// Re-mark when a directory appears in a watched site: a credential
    /// directory itself (`~/.aws` after `aws configure`, a `~/.ssh` created
    /// again) or a subdirectory of one.
    fn creation_loop(watcher: Arc<Watcher>) {
        let Some(inotify) = watcher.creations.as_ref() else {
            return;
        };
        loop {
            let events = match inotify.read_events() {
                Ok(events) => events,
                Err(nix::errno::Errno::EINTR) | Err(nix::errno::Errno::EAGAIN) => continue,
                Err(e) => {
                    warn!("credential-open fanotify: creation watch stopped: {}", e);
                    return;
                }
            };
            let directory_created = events.iter().any(|event| {
                event.mask.contains(AddWatchFlags::IN_ISDIR)
                    && event
                        .mask
                        .intersects(AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO)
            });
            if !directory_created {
                continue;
            }
            std::thread::sleep(CREATION_SETTLE);
            let (added, _) = remark(&watcher);
            if added > 0 {
                debug!(
                    "credential-open fanotify: {} directory(ies) marked after a creation",
                    added
                );
            }
        }
    }

    fn proc_uid(pid: u32) -> Option<u32> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|uid| uid.parse().ok())
    }

    /// The user and the program of the process behind an open, as far as
    /// they could be told: the process that holds `pid` when it had started
    /// by `read_at`, when the open's batch had been read, else the sensor's
    /// record of one that had and has ended. A process that started later
    /// made no open of the batch.
    fn opening_process(pid: u32, read_at: Option<BootTicks>) -> (Option<u32>, Opener) {
        let Some(read_at) = read_at else {
            return Default::default();
        };
        ProcessRef::holding_at(pid, read_at)
            .and_then(|process| {
                process.read(|pid| {
                    let path = crate::linux_process::exe_path(pid).unwrap_or_default();
                    let mut opener = Opener::new(path, ImageSource::LiveProcess);
                    opener.acted_for = parent_of(process).into_iter().collect();
                    Some((proc_uid(pid), opener))
                })
            })
            .or_else(|| ended_process(pid, read_at))
            .unwrap_or_default()
    }

    /// The parent of a live process: its image now, else the one on record.
    fn parent_of(process: ProcessRef) -> Option<ActedFor> {
        let (pid, parent) = process.parent()?;
        let parent = parent?;
        let (process_path, image_source) = match parent.image_path() {
            Some(path) => (path, ImageSource::LiveProcess),
            None => (parent.recorded_image()?, ImageSource::ProcessRecord),
        };
        Some(ActedFor {
            pid,
            process_path,
            reason: ActedForReason::Parent,
            image_source,
        })
    }

    /// A process that has ended, from the record of its start, which names
    /// its parent too. The records hold the machine's pids and times: in a
    /// namespace of its own this process is given others.
    fn ended_process(pid: u32, read_at: BootTicks) -> Option<(Option<u32>, Opener)> {
        if !crate::linux_process::in_initial_namespaces() {
            return None;
        }
        let record = crate::process_events::record_started_by(pid, read_at.unix_ms()?)?;
        let mut opener = Opener::new(record.process_path, ImageSource::ProcessRecord);
        opener.acted_for = record
            .ppid
            .zip(record.parent_process_path)
            .map(|(pid, process_path)| ActedFor {
                pid,
                process_path,
                reason: ActedForReason::Parent,
                image_source: ImageSource::ProcessRecord,
            })
            .into_iter()
            .collect();
        Some((record.uid, opener))
    }

    fn reader_loop(watcher: Arc<Watcher>) {
        loop {
            let events = match watcher.fan.read_events() {
                Ok(events) => events,
                Err(nix::errno::Errno::EINTR) | Err(nix::errno::Errno::EAGAIN) => continue,
                Err(e) => {
                    warn!("credential-open fanotify reader stopped: {}", e);
                    return;
                }
            };
            // Every open of this batch was made by now.
            let read_at = BootTicks::now();
            for event in events {
                let Some(fd) = event.fd() else {
                    continue;
                };
                let pid = event.pid();
                if pid <= 0 || pid as u32 == std::process::id() {
                    continue;
                }
                let pid = pid as u32;
                let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                else {
                    continue;
                };
                // A mark on the home reports every dotfile of it.
                let path = path.to_string_lossy();
                if is_cold_credential_path(&path) {
                    let (uid, opener) = opening_process(pid, read_at);
                    record_open(pid, uid, opener, &path);
                }
            }
        }
    }

    #[cfg(test)]
    mod live_tests {
        use super::*;
        use std::time::Instant;

        /// A process that had started by the read of the batch is the opener,
        /// with the program that started it; one that started later is not,
        /// and nothing is said of it.
        #[test]
        fn the_opener_had_started_by_the_read_of_its_batch() {
            let before = BootTicks::now();
            std::thread::sleep(Duration::from_millis(30));
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("sleep starts");
            let pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(5);
            while crate::linux_process::arguments_of(pid)
                .first()
                .map(String::as_str)
                != Some("sleep")
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            let image = crate::linux_process::exe_path(pid);
            let (uid, opener) = opening_process(pid, BootTicks::now());
            let later = opening_process(pid, before);
            let unread = opening_process(pid, None);
            child.kill().unwrap();
            child.wait().unwrap();
            assert_eq!(uid, Some(nix::unistd::getuid().as_raw()));
            assert_eq!(Some(opener.process_path), image);
            assert_eq!(opener.image_source, Some(ImageSource::LiveProcess));
            assert_eq!(
                opener.acted_for,
                [ActedFor {
                    pid: std::process::id(),
                    process_path: std::env::current_exe()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                    reason: ActedForReason::Parent,
                    image_source: ImageSource::LiveProcess,
                }]
            );
            assert_eq!(later, Default::default());
            assert_eq!(unread, Default::default());
        }

        /// The paths of the opens `watcher` reports within `timeout`
        /// (non-blocking descriptor: the test polls).
        fn opens_within(watcher: &Watcher, timeout: Duration) -> Vec<PathBuf> {
            let deadline = Instant::now() + timeout;
            let mut paths = Vec::new();
            while Instant::now() < deadline {
                match watcher.fan.read_events() {
                    Ok(events) => {
                        for event in events {
                            if let Some(fd) = event.fd() {
                                if let Ok(path) =
                                    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                                {
                                    paths.push(path);
                                }
                            }
                        }
                        if !paths.is_empty() {
                            return paths;
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN) => std::thread::sleep(Duration::from_millis(50)),
                    Err(e) => panic!("read_events: {e}"),
                }
            }
            paths
        }

        fn drain(watcher: &Watcher) {
            while watcher
                .fan
                .read_events()
                .is_ok_and(|events| !events.is_empty())
            {}
        }

        /// The gate's sequence: a credential directory marked, deleted by a
        /// cleanup, created again (ext4 gives its inode number back) and read
        /// again. Root and a fanotify-capable kernel:
        /// `sudo -E cargo test --features ebpf credential_directory -- --ignored`.
        #[test]
        #[ignore]
        fn a_credential_directory_created_again_is_watched_again() {
            let scratch =
                std::env::temp_dir().join(format!("flodbadd-credopens-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            let dir = scratch.join(".probe_cred");
            std::fs::create_dir_all(&dir).unwrap();
            let watcher = Watcher {
                fan: Fanotify::init(
                    InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK,
                    EventFFlags::O_RDONLY | EventFFlags::O_CLOEXEC | EventFFlags::O_LARGEFILE,
                )
                .expect("fanotify needs root"),
                marked: CustomMutex::new(HashMap::new()),
                creations: None,
            };
            let prefix = format!("{}/", dir.display());
            assert_eq!(
                remark_prefixes(&watcher, &[prefix.clone()], vec![scratch.clone()]),
                (1, 0)
            );
            let key = dir.join("key");
            let read_with_child = |key: &Path| {
                std::fs::write(key, "probe").unwrap();
                assert!(std::process::Command::new("cat")
                    .arg(key)
                    .stdout(std::process::Stdio::null())
                    .status()
                    .unwrap()
                    .success());
            };
            read_with_child(&key);
            assert!(
                opens_within(&watcher, Duration::from_secs(3))
                    .iter()
                    .any(|p| p == &key),
                "the marked directory reports the open"
            );
            drain(&watcher);
            // The cleanup, then the next scenario.
            std::fs::remove_file(&key).unwrap();
            std::fs::remove_dir(&dir).unwrap();
            std::fs::create_dir(&dir).unwrap();
            let (added, refreshed) = remark_prefixes(&watcher, &[prefix], vec![scratch.clone()]);
            assert_eq!(
                added + refreshed,
                1,
                "marked again whatever its inode number"
            );
            read_with_child(&key);
            assert!(
                opens_within(&watcher, Duration::from_secs(3))
                    .iter()
                    .any(|p| p == &key),
                "the directory created again reports the open"
            );
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }
}

/// Start the backend that is not hosted by an existing sensor thread
/// (Linux fanotify). macOS records from a dedicated Endpoint Security
/// client in `l7_es`, Windows from the ETW FileIo session in `l7_etw`.
pub fn start() {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    linux::start();
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_recreated_credential_directory_is_marked_again() {
        // Deleted and created again under the same path: a new inode, marked
        // again even with the budget spent (it takes over its own entry).
        assert_eq!(
            mark_action(Some((1, 100)), (1, 200), LINUX_MAX_CREDENTIAL_MARKS),
            Some(MarkAction::Renew)
        );
        assert_eq!(
            mark_action(Some((1, 100)), (2, 100), 0),
            Some(MarkAction::Renew)
        );
        // The same identity: marked again all the same. ext4 gives a deleted
        // directory's inode number to the one created in its place, and the
        // kernel dropped the mark with the old inode; the identity cannot
        // tell the two apart, so every pass adds the (idempotent) mark.
        assert_eq!(
            mark_action(Some((1, 100)), (1, 100), 0),
            Some(MarkAction::Refresh)
        );
        // A new directory: marked while the budget lasts.
        assert_eq!(
            mark_action(None, (1, 300), LINUX_MAX_CREDENTIAL_MARKS - 1),
            Some(MarkAction::New)
        );
        assert_eq!(
            mark_action(None, (1, 300), LINUX_MAX_CREDENTIAL_MARKS),
            None
        );
    }

    use super::*;

    impl OpenTable {
        fn record(&mut self, pid: u32, uid: Option<u32>, image: &str, file: &str, now_ms: u64) {
            let opener = Opener::new(image, ImageSource::OpenEvent);
            self.record_opener(pid, uid, opener, file, now_ms);
        }

        fn recent(&self, pid: u32, image: Option<&str>, now_ms: u64) -> Vec<String> {
            self.recent_with_opener(pid, image, now_ms)
                .map(|(paths, _)| paths)
                .unwrap_or_default()
        }
    }

    fn by(image: &str) -> Opener {
        Opener::new(image, ImageSource::OpenEvent)
    }

    const NODE: &str = "/opt/homebrew/bin/node";
    const KEY: &str = "/Users/u/.config/solana/id.json";

    #[test]
    fn the_cold_set_is_wallets_ssh_cloud_and_gpg_only() {
        for cold in [
            KEY,
            "/Users/u/.ssh/id_ed25519",
            "/home/u/.aws/credentials",
            "/home/u/.config/gcloud/application_default_credentials.json",
            "/Users/u/.azure/msal_token_cache.json",
            "/Users/u/.gnupg/private-keys-v1.d/abc.key",
            "/Users/u/Library/Application Support/Exodus/exodus.wallet/seed.seco",
            r"C:\Users\u\.ssh\id_rsa",
        ] {
            assert!(is_cold_credential_path(cold), "{cold} should be cold");
        }
        for hot in [
            "/Users/u/Library/Application Support/Google/Chrome/Default/Cookies",
            "/Users/u/project/.env",
            "/Users/u/Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
            "/Users/u/Library/Application Support/Bitcoin/blocks/blk00001.dat",
            "/Users/u/.kube/cache/discovery/servergroups.json",
            "/Users/u/.claude/projects/x/session.jsonl",
            "/Users/u/.npmrc.bak",
            "/usr/lib/libssl.dylib",
        ] {
            assert!(!is_cold_credential_path(hot), "{hot} should not be cold");
        }
    }

    /// The published token files are recorded, file-exact, wherever the
    /// platform keeps the home (`~/.kube/config`, `%USERPROFILE%\.npmrc`), and
    /// each is a kernel watch prefix of its own, never its whole directory.
    #[test]
    fn the_published_token_files_are_cold_and_watched_file_exact() {
        let params = crate::sensitive_paths::credential_opens_params();
        assert!(!params.cold_files.is_empty(), "{params:?}");
        for file in &params.cold_files {
            assert!(
                is_cold_credential_path(&format!("/Users/u{file}")),
                "{file}"
            );
            assert!(is_cold_credential_path(&format!("/home/u{file}")), "{file}");
            let windows = format!(r"C:\Users\u{}", file.replace('/', "\\"));
            assert!(is_cold_credential_path(&windows), "{windows}");
        }
        assert!(is_cold_credential_path("/Users/u/.kube/config"));
        assert!(is_cold_credential_path("/Users/u/.npmrc"));
        assert!(is_cold_token_file("/Users/u/.kube/config"));
        assert!(
            !is_cold_token_file("/Users/u/.ssh/id_ed25519"),
            "a cold label, not a token file"
        );
        let patterns = home_relative_cold_patterns();
        for file in &params.cold_files {
            assert!(
                patterns.iter().any(|p| p == file),
                "{file} not watched: {patterns:?}"
            );
        }
        assert!(
            !patterns.iter().any(|p| p == "/.kube/" || p == "/.claude/"),
            "{patterns:?}"
        );
    }

    /// The cold set is the published `credential_opens`, read through the
    /// accessors production uses: every published hot sub-path takes a
    /// cold-labelled path off the set, the TTL is the published one, and
    /// each label home root maps its label prefix under the home.
    #[test]
    fn the_cold_set_is_the_published_params() {
        let params = crate::sensitive_paths::credential_opens_params();
        assert!(!params.cold_labels.is_empty(), "{params:?}");
        assert_eq!(credential_open_ttl_ms(), params.open_ttl_secs * 1000);
        assert!(params.open_ttl_secs > 0);
        let cold_labels: Vec<&str> = params.cold_labels.iter().map(String::as_str).collect();
        let cold_patterns = crate::sensitive_paths::label_patterns_sync(&cold_labels);
        assert!(!cold_patterns.is_empty());
        for hot in &params.hot_subpaths {
            // A cold-labelled path that runs through the hot sub-path.
            let path = format!("/Users/u/.ssh{hot}x");
            assert!(!is_cold_credential_path(&path), "{path}");
        }
        for root in crate::sensitive_paths::credential_opens_label_home_roots() {
            assert!(
                root.home_prefix
                    .to_ascii_lowercase()
                    .ends_with(&root.label_prefix),
                "{root:?}"
            );
            let component = home_root_component(&root.home_prefix).expect("a root directory");
            assert!(is_home_relative(&format!("{component}x")), "{root:?}");
            if cold_patterns.iter().any(|p| {
                p.starts_with(root.label_prefix.as_str()) && !is_hot(&params.hot_subpaths, p)
            }) {
                assert!(
                    home_relative_cold_patterns()
                        .iter()
                        .any(|p| p.starts_with(root.home_prefix.as_str())),
                    "{root:?}"
                );
            }
        }
    }

    #[test]
    fn home_root_component_is_the_first_directory() {
        assert_eq!(
            home_root_component("/Library/Application Support/"),
            Some("/Library/")
        );
        assert_eq!(home_root_component("/Library/"), Some("/Library/"));
        assert_eq!(home_root_component("Library/"), None);
        assert_eq!(home_root_component("/x"), None);
    }

    #[test]
    fn one_slot_per_path_refreshed_in_place_and_expired_after_the_ttl() {
        let mut table = OpenTable::default();
        for i in 0..1_000 {
            table.record(700, None, NODE, KEY, 1_000 + i);
        }
        assert_eq!(table.by_pid[&700].last_open_ms_by_path.len(), 1);
        assert_eq!(table.recent(700, Some(NODE), 2_000), vec![KEY]);

        let expiry = 1_999 + credential_open_ttl_ms();
        assert_eq!(table.recent(700, Some(NODE), expiry), vec![KEY]);
        assert!(table.recent(700, Some(NODE), expiry + 1).is_empty());
        table.prune(expiry + 1);
        assert!(table.by_pid.is_empty());
    }

    #[test]
    fn a_reused_pid_on_another_image_does_not_inherit_opens() {
        let mut table = OpenTable::default();
        table.record(700, None, NODE, KEY, 1);
        assert!(table.recent(700, Some("/usr/bin/curl"), 2).is_empty());
        assert_eq!(table.recent(700, None, 2), vec![KEY]);

        table.record(700, None, "/usr/bin/curl", "/Users/u/.aws/credentials", 3);
        assert_eq!(
            table.recent(700, Some("/usr/bin/curl"), 4),
            vec!["/Users/u/.aws/credentials"]
        );
    }

    #[test]
    fn paths_per_pid_and_pids_are_capped() {
        let mut table = OpenTable::default();
        for i in 0..(MAX_PATHS_PER_PID as u64 + 5) {
            table.record(700, None, NODE, &format!("/Users/u/.ssh/key{i}"), i + 1);
        }
        let kept = table.recent(700, None, 100);
        assert_eq!(kept.len(), MAX_PATHS_PER_PID);
        assert!(!kept.contains(&"/Users/u/.ssh/key0".to_string()));

        let mut table = OpenTable::default();
        for pid in 0..(MAX_PIDS as u32 + 10) {
            table.record(pid + 1, None, NODE, KEY, u64::from(pid) + 1);
        }
        assert_eq!(table.by_pid.len(), MAX_PIDS);
        assert!(
            !table.by_pid.contains_key(&1),
            "least recently active dropped"
        );
    }

    /// An image first known by its file name is the same program once its
    /// path is known, and another one's file name is not.
    #[test]
    fn an_open_recorded_under_a_bare_name_is_found_under_the_path() {
        let mut table = OpenTable::default();
        let path = r"C:\Program Files\Tool\cat.exe";
        table.record(7, None, "cat.exe", KEY, 1_000);
        assert_eq!(table.recent(7, Some(path), 1_001), vec![KEY]);
        assert!(table.recent(7, Some(r"C:\Tool\dog.exe"), 1_001).is_empty());
        // The path replaces the name, and the opens stay.
        table.record(7, None, path, "/Users/u/.ssh/id_ed25519", 1_002);
        assert_eq!(table.by_pid[&7].opener.process_path, path);
        assert_eq!(table.recent(7, Some(path), 1_003).len(), 2);
        assert!(table
            .recent(7, Some(r"C:\Users\u\cat.exe"), 1_003)
            .is_empty());
        // A later open under the name alone does not take the path away.
        table.record(7, None, "cat.exe", KEY, 1_004);
        assert_eq!(table.by_pid[&7].opener.process_path, path);
    }

    /// The opens of a process come with the program that made them, what it
    /// acted for, and where each name is from; a later open by another image
    /// of the pid takes none of it over.
    #[test]
    fn an_open_says_who_made_it_for_whom_and_how_each_is_known() {
        const CAT: &str = "/bin/cat";
        let acted_for = |pid, path: &str, reason| ActedFor {
            pid,
            process_path: path.to_string(),
            reason,
            image_source: ImageSource::ProcessRecord,
        };
        let shell = acted_for(690, "/bin/zsh", ActedForReason::Parent);
        let terminal = acted_for(
            400,
            "/Applications/Terminal.app/Contents/MacOS/Terminal",
            ActedForReason::Responsible,
        );
        let mut table = OpenTable::default();
        let mut opener = by(CAT);
        opener.acted_for = vec![terminal.clone(), shell.clone()];
        table.record_opener(700, Some(501), opener.clone(), KEY, 1);
        assert_eq!(
            table.recent_with_opener(700, Some(CAT), 2),
            Some((vec![KEY.to_string()], opener.clone()))
        );
        // An open the sensor could not name takes no name away.
        table.record_opener(700, None, Opener::default(), KEY, 3);
        assert_eq!(table.recent_with_opener(700, None, 4).unwrap().1, opener);
        // The pid on another image: what was known of the first is gone.
        table.record(700, None, "/usr/bin/curl", KEY, 5);
        let (_, curl) = table.recent_with_opener(700, None, 6).unwrap();
        assert_eq!(curl, by("/usr/bin/curl"));
        // No path, no source.
        assert_eq!(Opener::new("", ImageSource::LiveProcess), Opener::default());
    }

    /// A holder that keeps the table (as a preempted holder does on a loaded
    /// host) delays the test recorder and the retrying readers; neither
    /// loses the read. `record_open`, called from kernel callbacks, still
    /// takes a single attempt.
    #[test]
    #[serial_test::serial(credential_opens_table)]
    fn a_contended_table_delays_readers_and_test_records_instead_of_dropping_them() {
        let pid = 4_242_101;
        let hold = |duration: Duration| {
            let (held_tx, held_rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                with_table_retrying(TEST_RETRY_BUDGET, |_| {
                    held_tx.send(()).unwrap();
                    std::thread::sleep(duration);
                })
                .unwrap();
            });
            held_rx.recv().unwrap();
            holder
        };

        let holder = hold(Duration::from_millis(50));
        record_open_for_tests(pid, NODE, KEY);
        holder.join().unwrap();

        let holder = hold(Duration::from_millis(50));
        let read = with_table_retrying(TEST_RETRY_BUDGET, |table| {
            table.recent(pid, Some(NODE), now_ms())
        });
        holder.join().unwrap();
        assert_eq!(read, Some(vec![KEY.to_string()]));

        let holder = hold(Duration::from_millis(50));
        let dropped_before = counters().1;
        record_open(pid, None, by(NODE), "/Users/u/.ssh/id_ed25519");
        holder.join().unwrap();
        assert!(counters().1 > dropped_before, "kernel records never wait");
        assert_eq!(recent_for_pid(pid, Some(NODE)), vec![KEY]);
    }

    #[test]
    #[serial_test::serial(credential_opens_table)]
    fn the_observer_never_records_its_own_opens() {
        clear_for_tests();
        record_open(std::process::id(), None, by(NODE), KEY);
        let own = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        record_open(4_242_001, None, by(&own), KEY);
        assert!(recent_for_pid(std::process::id(), None).is_empty());
        assert!(recent_for_pid(4_242_001, None).is_empty());
    }

    /// Pi on Windows (fleet monitoring, 2026-12-31): at its start it asks
    /// whether Google's default credential file exists, and the alert said
    /// that it had read it. There was no file.
    #[test]
    #[serial_test::serial(credential_opens_table)]
    fn asking_for_a_credential_file_that_is_not_there_reads_none() {
        clear_for_tests();
        let pid = 4_242_201;
        let home = tempfile::tempdir().unwrap();
        let file = home
            .path()
            .join(".config")
            .join("gcloud")
            .join("application_default_credentials.json");
        let name = file.to_string_lossy().to_string();
        assert!(is_cold_credential_path(&name));

        record_asked_open(pid, None, by(NODE), &name);
        assert!(recent_for_pid(pid, Some(NODE)).is_empty());

        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"{}").unwrap();
        record_asked_open(pid, None, by(NODE), &name);
        assert_eq!(recent_for_pid(pid, Some(NODE)), vec![name]);
    }

    /// Read and removed before the event was: the removal says that the file
    /// was there, whoever removed it, and of no other file.
    #[test]
    #[serial_test::serial(credential_opens_table)]
    fn a_credential_file_removed_after_the_open_was_read() {
        clear_for_tests();
        let (reader, other) = (4_242_202, 4_242_203);
        let home = tempfile::tempdir().unwrap();
        let key = |name: &str| {
            let path = home.path().join(".ssh").join(name);
            path.to_string_lossy().to_string()
        };
        record_asked_open(reader, None, by(NODE), &key("id_ed25519"));
        record_asked_open(other, None, by(NODE), &key("id_rsa"));

        note_removed(&key("id_ecdsa"));
        note_removed(&key("id_ed"));
        assert!(recent_for_pid(reader, Some(NODE)).is_empty());

        note_removed(&key("id_ed25519").to_ascii_uppercase());
        assert_eq!(recent_for_pid(reader, Some(NODE)), vec![key("id_ed25519")]);
        assert!(recent_for_pid(other, Some(NODE)).is_empty());

        // Its directory went, with the file in it.
        note_removed(&home.path().join(".ssh").to_string_lossy());
        assert_eq!(recent_for_pid(other, Some(NODE)), vec![key("id_rsa")]);
        assert!(!awaits_a_removal());
    }

    #[test]
    fn the_opens_kept_as_absent_are_bounded_and_expire() {
        let mut table = OpenTable::default();
        let open = |n: usize, asked_ms: u64| AbsentOpen {
            pid: 5_000 + n as u32,
            uid: None,
            opener: by(NODE),
            file_path: format!("/Users/u/.ssh/id_{n}"),
            asked_ms,
        };
        for n in 0..MAX_ABSENT_OPENS + 1 {
            table.note_absent(open(n, 1_000));
        }
        assert_eq!(table.absent.len(), MAX_ABSENT_OPENS);
        assert_eq!(table.was_there("/Users/u/.ssh/id_0", 1_000), 0);
        assert_eq!(table.was_there("/Users/u/.ssh/id_1", 1_000), 1);
        let late = 1_001 + ABSENT_OPEN_TTL_MS;
        assert_eq!(table.was_there("/Users/u/.ssh/id_2", late), 0);
        assert!(table.absent.is_empty());
    }

    /// A path the file system cannot be asked about was not shown absent.
    #[test]
    fn a_path_without_a_drive_is_not_absent() {
        assert!(!is_absent(r"\Device\HarddiskVolume9\Users\u\.ssh\id_rsa"));
        assert!(!is_absent(".ssh/id_rsa"));
    }

    // Kernel watch prefixes feed Endpoint Security and fanotify only; Windows
    // records cold opens through ETW and never builds them.
    #[cfg(unix)]
    #[test]
    fn watch_prefixes_cover_the_cold_directories_under_each_home() {
        let homes = vec![PathBuf::from("/nonexistent-home-a")];
        let prefixes = kernel_watch_prefixes(&homes);
        for expected in [
            "/nonexistent-home-a/.ssh/",
            "/nonexistent-home-a/.aws/",
            "/nonexistent-home-a/.gnupg/",
            "/nonexistent-home-a/.config/solana/",
            "/nonexistent-home-a/.config/gcloud/",
        ] {
            assert!(
                prefixes.iter().any(|p| p == expected),
                "missing {expected} in {prefixes:?}"
            );
        }
        for prefix in &prefixes {
            let lower = prefix.to_ascii_lowercase();
            assert!(
                !lower.contains("cookies") && !lower.contains("/.env"),
                "{prefix}"
            );
            assert!(!lower.contains("local extension settings"), "{prefix}");
        }
    }

    #[test]
    fn watch_prefixes_take_the_case_that_is_on_disk() {
        let base = std::env::temp_dir().join(format!("flodbadd-credopen-{}", std::process::id()));
        let dir = base.join("Library/Application Support/Exodus");
        std::fs::create_dir_all(&dir).unwrap();
        let resolved = resolve_case(
            &base,
            "library/application support/exodus",
            &mut DirectoryListings::default(),
        );
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(resolved, dir);
    }

    /// The re-mark plan over a scratch home: a present prefix contributes its
    /// tree, a missing one its parent, and every directory is planned once
    /// however many prefixes reach it.
    #[test]
    fn mark_plan_lists_each_directory_once() {
        let home = std::env::temp_dir().join(format!("flodbadd-markplan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".ssh").join("keys")).unwrap();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        let prefixes: Vec<String> = [
            ".ssh/",            // present: itself and its subdirectory
            ".aws/credentials", // missing: its parent, the home
            ".gnupg/",          // missing: the home again
            ".config/gcloud/",  // missing: `.config`
            ".docker/config.json",
        ]
        .iter()
        .map(|rel| format!("{}/{}", home.display(), rel))
        .collect();

        let planned = plan_mark_dirs(&prefixes);
        let unique: std::collections::HashSet<&PathBuf> = planned.iter().collect();
        assert_eq!(planned.len(), unique.len(), "{planned:?}");
        for dir in [
            home.clone(),
            home.join(".ssh"),
            home.join(".ssh").join("keys"),
            home.join(".config"),
            home.join("Documents"),
        ] {
            assert_eq!(
                planned.iter().filter(|p| **p == dir).count(),
                1,
                "{} planned once in {planned:?}",
                dir.display()
            );
        }
        assert_eq!(planned.len(), 5, "{planned:?}");
        // The present prefix comes first, walked as its own root; the home,
        // reached by three missing prefixes, is walked once.
        assert_eq!(planned[0], home.join(".ssh"));
        // A prefix with no existing parent contributes nothing.
        let outside = format!("{}/.nowhere/.aws/", home.display());
        assert!(plan_mark_dirs(&[outside]).is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }
}
