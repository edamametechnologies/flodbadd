use crate::sensitive_paths::SENSITIVE_PATHS;
use crate::sessions::SessionL7;
use arc_swap::ArcSwap;
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use undeadlock::CustomDashMap;

pub const MAX_OPEN_FILES: usize = 100;

/// One reading of a process's open files, from the OS now
/// ([`read_open_files_fresh`]) or from the per-pid cache ([`get_open_files`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenFilesRead {
    /// The disk-backed paths read.
    pub paths: Vec<String>,
    /// Handles whose name was not read (Windows, where naming a file object
    /// waits behind a synchronous I/O pending on it): their query did not
    /// answer within [`NAME_QUERY_TIMEOUT`], the process already had a query
    /// waiting ([`MAX_WAITING_NAME_QUERIES_PER_PROCESS`]), its read had spent
    /// [`NAME_QUERY_PROCESS_BUDGET`], or the host-wide ceiling was reached
    /// (`capped`). Their files are missing from `paths`, which is then
    /// partial, not complete. On Linux: 1 when the process's descriptor
    /// table could not be listed because the reading process ran out of
    /// descriptors or memory (`EMFILE`, `ENFILE`, `ENOMEM`), nothing of it
    /// measured; otherwise the descriptors whose holding was not decided
    /// (`held_file`), whose paths are in `paths` and `without_read`, plus 1
    /// when the read stopped before the end of the table
    /// ([`MAX_DESCRIPTORS_PER_PROCESS`], its deadline). Always 0 on macOS.
    pub unanswered: usize,
    /// Of `unanswered`, the handles not asked (on Linux, the paths not
    /// walked) because [`MAX_NAME_QUERY_THREADS`] were already in flight or
    /// waiting on the host: no process could be named meanwhile.
    pub capped: usize,
    /// Of `paths`, those not shown to be held through a descriptor opened to
    /// read them, each once, sorted. The detector reads every path; the
    /// content scan leaves these out.
    pub without_read: Vec<String>,
}

impl From<Vec<String>> for OpenFilesRead {
    /// A complete reading of `paths`, each held for reading.
    fn from(paths: Vec<String>) -> Self {
        Self {
            paths,
            unanswered: 0,
            capped: 0,
            without_read: Vec::new(),
        }
    }
}

#[cfg(any(not(target_os = "windows"), test))]
impl OpenFilesRead {
    /// A complete reading of the descriptors in `opened`: the path each
    /// names, and whether it holds that path's file for reading.
    fn of_descriptors(opened: Vec<(String, bool)>) -> Self {
        let without_read = paths_without_read(&opened);
        Self {
            paths: opened.into_iter().map(|(path, _)| path).collect(),
            unanswered: 0,
            capped: 0,
            without_read,
        }
    }

    /// A descriptor table that could not be listed for lack of descriptors
    /// or memory in the reading process: no path, and one unanswered entry,
    /// so that the reading counts as partial (nothing measured), not as a
    /// process holding no file.
    #[cfg(any(target_os = "linux", test))]
    fn unlisted() -> Self {
        Self {
            paths: Vec::new(),
            unanswered: 1,
            capped: 0,
            without_read: Vec::new(),
        }
    }
}

/// The paths of `opened` (a path, and whether that descriptor was opened to
/// read the file's content) that no descriptor holds for reading: each
/// once, sorted. A path held both ways is held for reading.
fn paths_without_read(opened: &[(String, bool)]) -> Vec<String> {
    let mut reads: HashMap<&str, bool> = HashMap::new();
    for (path, readable) in opened {
        *reads.entry(path.as_str()).or_insert(false) |= *readable;
    }
    let mut without: Vec<String> = reads
        .into_iter()
        .filter(|(_, readable)| !readable)
        .map(|(path, _)| path.to_string())
        .collect();
    without.sort();
    without
}

/// How long the name query of one open handle may take on Windows. Naming
/// a file object waits for as long as a synchronous I/O is pending on it
/// (its owner blocked in `LockFileEx` on it, for one): past this, the
/// handle is reported unanswered ([`OpenFilesRead::unanswered`]) and its
/// query is left to finish on its own thread. On Linux, the same bound on
/// the walk of one descriptor's path.
pub const NAME_QUERY_TIMEOUT: Duration = Duration::from_secs(1);

/// How long the name queries of one process's read may take in all
/// (Windows). Past it, its remaining disk handles are reported unanswered: a
/// process whose file answers each query just inside [`NAME_QUERY_TIMEOUT`]
/// (it releases and takes a lock again) costs one budget per read, not one
/// timeout per handle.
pub const NAME_QUERY_PROCESS_BUDGET: Duration = Duration::from_millis(1500);

/// Name queries of one process that may wait at once (Windows). While one
/// of its queries waits, its other disk handles read as unanswered without
/// being asked: a process whose file blocks naming hides only its own files,
/// never another process's. On Linux, the walks of a path that may wait at
/// once for one process or one mount.
pub const MAX_WAITING_NAME_QUERIES_PER_PROCESS: usize = 1;

/// Name queries in flight or waiting at once on the host, at most (Windows;
/// on Linux the walks of a path): one thread each. The slot is taken before a query is sent and given back
/// when it answers, or when its given-up thread returns. While all are taken
/// no handle of any process is named ([`OpenFilesRead::capped`]): the last
/// resort against many processes each blocking a query, reported in the
/// count [`name_queries_capped_total`].
pub const MAX_NAME_QUERY_THREADS: usize = 16;

/// Name queries this process has given up on, since it started.
pub fn name_queries_abandoned_total() -> u64 {
    #[cfg(target_os = "windows")]
    {
        win_handles::naming::abandoned_total()
    }
    #[cfg(target_os = "linux")]
    {
        path_resolution::abandoned_total()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        0
    }
}

/// Name queries given up on that still wait (each holds a thread).
pub fn name_queries_waiting() -> usize {
    #[cfg(target_os = "windows")]
    {
        win_handles::naming::waiting()
    }
    #[cfg(target_os = "linux")]
    {
        path_resolution::waiting()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        0
    }
}

/// Handles left unnamed because the host-wide ceiling
/// ([`MAX_NAME_QUERY_THREADS`]) was reached, since this process started.
pub fn name_queries_capped_total() -> u64 {
    #[cfg(target_os = "windows")]
    {
        win_handles::naming::capped_total()
    }
    #[cfg(target_os = "linux")]
    {
        path_resolution::capped_total()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        0
    }
}

/// Compiled-in fallback patterns used before the cloud model snapshot is populated.
const FALLBACK_COMMON: &[&str] = &[
    "/.ssh/",
    "/.gnupg/",
    "/.aws/credentials",
    "/.aws/config",
    "/.kube/config",
    "/.docker/config.json",
    "/.npmrc",
    "/.env",
    "/.netrc",
    "/.pgpass",
    "/.pypirc",
    "/credentials.json",
    "/id_rsa",
    "/id_ed25519",
    "/id_ecdsa",
    "/id_dsa",
    "/Login Data",
    "/Cookies$",
    "/Cookies-journal$",
    "/Network/Cookies",
    "/cookies.sqlite",
    "/Cookies.binarycookies",
    "/Web Data",
    "/.git-credentials",
    "/.vault-token",
    "/.config/gcloud/application_default_credentials.json",
    "/.azure/",
    "/.my.cnf",
    "/.bitcoin/",
    "/.ethereum/keystore/",
    "/.config/solana/id.json",
    "/.bitmonero/",
    "/.litecoin/",
    "/.dogecoin/",
    "/CLAUDE.md",
    "/AGENTS.md",
    "/.cursorrules",
    "/mcp.json",
    "/.cursor/rules/",
];

#[cfg(target_os = "macos")]
const FALLBACK_PLATFORM: &[&str] = &[
    "/Library/Keychains/",
    "/MobileSyncBackup/",
    "/Library/Application Support/Bitcoin/",
    "/Library/Application Support/Ethereum/keystore/",
    "/Library/Application Support/Litecoin/",
    "/Library/Application Support/Dogecoin/",
    "/Library/Application Support/Monero/",
];

#[cfg(target_os = "linux")]
const FALLBACK_PLATFORM: &[&str] = &["/etc/shadow", "/etc/gshadow", "/etc/security/opasswd"];

#[cfg(target_os = "windows")]
const FALLBACK_PLATFORM: &[&str] = &[
    "/AppData/Roaming/Microsoft/Credentials/",
    "/AppData/Roaming/Microsoft/Protect/",
    "/Windows/System32/config/SAM",
    "/Windows/System32/config/SECURITY",
    "/Windows/NTDS/ntds.dit",
    "/AppData/Local/Google/Chrome/User Data/",
    "/AppData/Roaming/Mozilla/Firefox/Profiles/",
    "/AppData/Local/Bitcoin/",
    "/AppData/Local/Ethereum/keystore/",
    "/AppData/Roaming/Litecoin/",
    "/AppData/Roaming/Dogecoin/",
    "/AppData/Local/bitmonero/",
];

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
const FALLBACK_PLATFORM: &[&str] = &[];

fn build_fallback_patterns() -> Vec<String> {
    let mut patterns: Vec<String> = FALLBACK_COMMON.iter().map(|s| s.to_string()).collect();
    patterns.extend(FALLBACK_PLATFORM.iter().map(|s| s.to_string()));
    patterns
}

lazy_static::lazy_static! {
    static ref PATTERNS_SNAPSHOT: ArcSwap<Vec<String>> =
        ArcSwap::from_pointee(build_fallback_patterns());
    /// The same patterns, lowercased ([`is_sensitive_path_any_case`]).
    static ref PATTERNS_LOWER_SNAPSHOT: ArcSwap<Vec<String>> =
        ArcSwap::from_pointee(lowercased(&build_fallback_patterns()));
}

fn lowercased(patterns: &[String]) -> Vec<String> {
    patterns.iter().map(|p| p.to_ascii_lowercase()).collect()
}

fn store_patterns(patterns: Vec<String>) {
    PATTERNS_LOWER_SNAPSHOT.store(Arc::new(lowercased(&patterns)));
    PATTERNS_SNAPSHOT.store(Arc::new(patterns));
}

/// [`is_sensitive_path`] whatever the path's case: for a path a caller has
/// lowercased (the Windows ETW tables key files by canonical, lowercased
/// paths). It can only match more than the cased predicate, never less.
pub fn is_sensitive_path_any_case(path: &str) -> bool {
    is_sensitive_normalized(&path.replace('\\', "/").to_ascii_lowercase())
}

/// [`is_sensitive_path_any_case`] for a path the caller has normalized
/// already (forward slashes, lowercased): no allocation.
pub fn is_sensitive_normalized(normalized: &str) -> bool {
    PATTERNS_LOWER_SNAPSHOT
        .load()
        .iter()
        .any(|pat| crate::sensitive_paths::catalog_pattern_matches(normalized, pat))
}

/// Refresh the sync-accessible pattern snapshot from the cloud model.
/// Called through `sensitive_paths::refresh_catalog_snapshots`: after every
/// `sensitive_paths::update()` attempt whatever its outcome, and by a process
/// before its first grading -- see the comment in `update` for why refreshing
/// on `Updated` only was wrong.
pub async fn refresh_patterns_snapshot() {
    let db = SENSITIVE_PATHS.data.read().await;
    let patterns: Vec<String> = db
        .get_patterns_for_platform()
        .into_iter()
        .map(str::to_string)
        .collect();
    store_patterns(patterns);
}

/// Install `patterns` as the snapshot (tests: the compile-time fallback a
/// process starts with, [`compile_time_fallback_patterns`]).
#[cfg(test)]
pub(crate) fn set_patterns_snapshot_for_tests(patterns: Vec<String>) {
    store_patterns(patterns);
}

/// The patterns the snapshot holds before any refresh (tests).
#[cfg(test)]
pub(crate) fn compile_time_fallback_patterns() -> Vec<String> {
    build_fallback_patterns()
}

/// Returns true if `path` matches a known credential / secret pattern.
/// Uses a lock-free snapshot refreshed from the cloud model.
pub fn is_sensitive_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let patterns = PATTERNS_SNAPSHOT.load();
    patterns
        .iter()
        .any(|pat| crate::sensitive_paths::catalog_pattern_matches(&normalized, pat))
}

/// Returns the combined list of sensitive patterns (common + platform).
pub fn sensitive_patterns() -> Vec<String> {
    PATTERNS_SNAPSHOT.load().as_ref().clone()
}

lazy_static::lazy_static! {
    /// The file names that mark a store as the process's own (the detector
    /// params' `ownership_lock_file_names`: LevelDB `LOCK`, Firefox
    /// `parent.lock`, ...), lowercase. Empty until the params are handed over
    /// ([`set_ownership_lock_file_names`]): the capture then records no lock.
    static ref OWNERSHIP_LOCK_NAMES: ArcSwap<Vec<String>> = ArcSwap::from_pointee(Vec::new());
}

/// Install the lock-file names the capture records for the detector's
/// OWNS-by-lock relation. Foundation hands them over from the detector params
/// in whichever process runs the capture (the helper on the app path, the
/// daemon standalone), at capture start and after each params update.
pub fn set_ownership_lock_file_names(names: &[String]) {
    let names: Vec<String> = names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    OWNERSHIP_LOCK_NAMES.store(Arc::new(names));
}

/// `path`'s file name is one of the ownership lock-file names. Compared in
/// place (the names are stored lowercase): this runs on every open-file
/// path a resolution keeps.
pub fn is_ownership_lock_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("").trim();
    !name.is_empty()
        && OWNERSHIP_LOCK_NAMES
            .load()
            .iter()
            .any(|lock| lock.eq_ignore_ascii_case(name))
}

/// A path a session's record keeps by name and carries across
/// re-resolutions: sensitive material, or a lock file marking the store its
/// process owns.
fn is_retained_open_file_path(path: &str) -> bool {
    is_sensitive_path(path) || is_ownership_lock_path(path)
}

fn should_keep_open_file_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }

    let normalized = trimmed.replace('\\', "/");
    normalized != "/"
}

fn directory_glob_entry(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        "/*".to_string()
    } else {
        format!("{}/*", trimmed)
    }
}

/// Aggregate file paths when the list exceeds MAX_OPEN_FILES.
/// Sensitive paths (credentials, keys, etc.) and ownership lock files are
/// always preserved individually; only the other paths are subject to
/// directory-level aggregation.
pub fn aggregate_open_files(mut paths: Vec<String>) -> Vec<String> {
    paths.retain(|path| should_keep_open_file_path(path));
    paths.sort();
    paths.dedup();

    if paths.len() <= MAX_OPEN_FILES {
        return paths;
    }

    // Partition: retained paths survive aggregation unconditionally
    let (sensitive, regular): (Vec<_>, Vec<_>) = paths
        .into_iter()
        .partition(|p| is_retained_open_file_path(p));

    let budget = MAX_OPEN_FILES.saturating_sub(sensitive.len());
    let mut result = sensitive;
    result.extend(aggregate_regular(regular, budget));
    result.sort();
    result.dedup();
    result.truncate(MAX_OPEN_FILES);
    result
}

/// Directory-level aggregation for non-sensitive paths, capped to `budget`.
fn aggregate_regular(paths: Vec<String>, budget: usize) -> Vec<String> {
    if paths.len() <= budget {
        return paths;
    }

    let mut dir_counts: HashMap<String, Vec<String>> = HashMap::new();
    for p in &paths {
        let parent = Path::new(p)
            .parent()
            .map(|d| d.to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string());
        dir_counts.entry(parent).or_default().push(p.clone());
    }

    let mut ranked: Vec<(String, Vec<String>)> = dir_counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()));

    let mut result: Vec<String> = Vec::new();
    let mut remaining = budget;

    for (dir, files) in &ranked {
        if remaining == 0 {
            break;
        }
        if files.len() > 1 && result.len() + files.len() > budget {
            let entry = directory_glob_entry(dir);
            if !result.contains(&entry) {
                result.push(entry);
                remaining = remaining.saturating_sub(1);
            }
        } else {
            for f in files {
                if remaining == 0 {
                    let entry = directory_glob_entry(dir);
                    if !result.contains(&entry) {
                        result.push(entry);
                    }
                    break;
                }
                result.push(f.clone());
                remaining = remaining.saturating_sub(1);
            }
        }
    }

    result
}

/// Merge sensitive paths from a previous snapshot into the current one.
/// Sensitive files and ownership lock files that were observed in
/// `previous` but are absent from `current` are carried forward (sticky), so
/// a file that was open during one L7 refresh cycle remains visible even if
/// the process closed it before the next cycle. Other paths are NOT carried
/// forward, and they are the ones the cap drops first.
pub fn merge_sensitive_open_files(mut current: Vec<String>, previous: &[String]) -> Vec<String> {
    for p in previous {
        if is_retained_open_file_path(p) && !current.contains(p) {
            current.push(p.clone());
        }
    }
    current.sort();
    current.dedup();
    if current.len() > MAX_OPEN_FILES {
        let (retained, other): (Vec<_>, Vec<_>) = current
            .into_iter()
            .partition(|p| is_retained_open_file_path(p));
        current = retained;
        let room = MAX_OPEN_FILES.saturating_sub(current.len());
        current.extend(other.into_iter().take(room));
        current.sort();
        current.truncate(MAX_OPEN_FILES);
    }
    current
}

/// The lock files a session's process and its parent of the same image hold,
/// appended to `l7.open_files`, so a consumer can relate a session's process
/// to the stores its application owns. Chromium's network service, the
/// session's process, holds the profile's `Cookies`; the browser process of
/// the same image holds the profile's LevelDB `LOCK` files. The capture calls
/// it each time it attaches a resolution to its session: the first time it
/// sees the process there it reads them, afterwards it carries forward what
/// `previous` (the session's record) holds for the same process, so a browser
/// that exited before the detector's tick keeps the fact. The resolver reads
/// the parent's locks already, while the process runs
/// ([`add_same_image_parent_lock_files`]): the update pass that attaches a
/// resolution can come after a short-lived browser exited, and a read at that
/// point finds no parent. A record that holds no lock file yet asks the
/// same-image parent again at each attach ([`READS_PARENT_LOCKS`]). Only lock
/// files are added: a parent's other open files would attribute material to a
/// child that never opened it.
pub fn retain_ownership_lock_files(l7: &mut SessionL7, previous: Option<&SessionL7>) {
    if OWNERSHIP_LOCK_NAMES.load().is_empty() {
        return;
    }
    let material = lock_material(l7);
    retain_ownership_lock_files_with(l7, previous, READS_PARENT_LOCKS, &mut |pid| {
        locks_held_by(pid, &material)
    });
}

/// Whether a parent's lock files are read beyond a session's first attach
/// (when the resolver resolves a connection, and again while the record
/// holds none). Everywhere since 2.3.2: on Windows the handle enumeration
/// leaves out the handles a process holds for writing (`win_handles`), a
/// lock file among them, so the holders are asked by path instead
/// ([`lock_file_holders`]).
const READS_PARENT_LOCKS: bool = true;

/// Appends to `l7.open_files` the lock files its parent of the same image
/// holds now (the browser process of a Chromium network service). The
/// resolver calls it on every resolution, while the process runs: the
/// capture attaches a resolution to its session on its update pass, which a
/// short-lived browser can outlive (2026-11-08: a headless browser that ran
/// 45 s between two passes left all its sessions without the locks, read at
/// attach time after it exited).
pub fn add_same_image_parent_lock_files(l7: &mut SessionL7) {
    if !READS_PARENT_LOCKS || OWNERSHIP_LOCK_NAMES.load().is_empty() {
        return;
    }
    let Some(parent_pid) = same_image_parent(l7) else {
        return;
    };
    for lock in locks_held_by(parent_pid, &lock_material(l7)) {
        if !l7.open_files.contains(&lock) {
            l7.open_files.push(lock);
        }
    }
}

/// The paths whose store's lock files [`locks_held_by`] looks for on
/// Windows: the record's open files. Elsewhere the holder is enumerated
/// directly and nothing is copied.
fn lock_material(l7: &SessionL7) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        l7.open_files.clone()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = l7;
        Vec::new()
    }
}

/// The lock files `pid` holds now, read from its open files where the
/// enumeration sees them. On Windows a handle held for writing is left out
/// of the enumeration (`win_handles`), so the lock files that may mark the
/// stores `material` lies in are listed on disk ([`lock_file_candidates`])
/// and their holders asked for by path ([`lock_file_holders`]).
fn locks_held_by(pid: u32, material: &[String]) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        cached_locks_held_with(
            &LOCKS_HELD_CACHE,
            pid,
            lock_material_key(material),
            Instant::now(),
            LOCKS_HELD_CACHE_TTL,
            || {
                let mut locks: Vec<String> = lock_file_holders(&lock_file_candidates(material))
                    .into_iter()
                    .filter(|(_, pids)| pids.contains(&pid))
                    .map(|(path, _)| path)
                    .collect();
                locks.sort();
                locks
            },
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = material;
        get_open_file_paths(pid)
            .into_iter()
            .filter(|path| is_ownership_lock_path(path))
            .collect()
    }
}

/// Directory roots listed per call of [`lock_file_candidates`], and the
/// directories read below each root (two levels, breadth first).
const LOCK_CANDIDATE_ROOTS: usize = 32;
const LOCK_CANDIDATE_DIRS_PER_ROOT: usize = 64;
const LOCK_CANDIDATE_DEPTH: usize = 2;
/// Lock files reported per call.
const LOCK_CANDIDATES: usize = 128;

/// The lock files on disk that may mark the stores `material` (paths a
/// process holds open) lies in: files named like an ownership lock
/// (compared without case) in each path's directory, its parent, and the
/// subdirectories of both, two levels down and bounded. A profile's locks
/// sit beside its databases (`parent.lock`), a level above them
/// (`lockfile`) or in a store's own subdirectory (`Local Storage/leveldb/LOCK`
/// beside `Cookies`). The paths are what [`lock_file_holders`] is asked
/// about; the listing runs where the files are readable (the helper, a
/// standalone daemon), like the enumeration itself.
pub fn lock_file_candidates(material: &[String]) -> Vec<String> {
    let names = OWNERSHIP_LOCK_NAMES.load();
    if names.is_empty() || material.is_empty() {
        return Vec::new();
    }
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for path in material {
        let path = Path::new(path.trim());
        for root in [path.parent(), path.parent().and_then(Path::parent)]
            .into_iter()
            .flatten()
        {
            if roots.len() >= LOCK_CANDIDATE_ROOTS {
                break;
            }
            if !root.as_os_str().is_empty() && !roots.iter().any(|known| known == root) {
                roots.push(root.to_path_buf());
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut listed: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();
    for root in roots {
        let mut queue = std::collections::VecDeque::from([(root, 0usize)]);
        let mut read = 0usize;
        while let Some((dir, depth)) = queue.pop_front() {
            if read >= LOCK_CANDIDATE_DIRS_PER_ROOT || out.len() >= LOCK_CANDIDATES {
                break;
            }
            if !listed.insert(dir.clone()) {
                continue;
            }
            read += 1;
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_dir() && !file_type.is_symlink() {
                    if depth < LOCK_CANDIDATE_DEPTH {
                        queue.push_back((entry.path(), depth + 1));
                    }
                } else if file_type.is_file() {
                    let name = entry.file_name();
                    let is_lock = name.to_str().is_some_and(|name| {
                        names.iter().any(|lock| lock.eq_ignore_ascii_case(name))
                    });
                    if is_lock {
                        let candidate = entry.path().to_string_lossy().to_string();
                        if !out.contains(&candidate) {
                            out.push(candidate);
                            if out.len() >= LOCK_CANDIDATES {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// The processes holding each of `paths` open, by path. On Windows the
/// Restart Manager answers for the files the handle enumeration leaves out
/// (those held for writing, a lock file among them), without duplicating any
/// handle; elsewhere the enumeration sees them and this reads empty.
pub fn lock_file_holders(paths: &[String]) -> HashMap<String, Vec<u32>> {
    #[cfg(target_os = "windows")]
    {
        restart_manager::holders(paths)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = paths;
        HashMap::new()
    }
}

#[cfg(target_os = "windows")]
mod restart_manager {
    //! Which processes hold a file open, asked of the Restart Manager: it
    //! answers by path, for handles of every access mode, and duplicates
    //! nothing into this process (see `win_handles::resolvable` for why a
    //! writer's handle must never be duplicated).

    use std::collections::HashMap;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    /// Paths asked about per call; a session costs a scan of the running
    /// processes, so one shared session first, then one per path only when
    /// something holds one of them.
    const MAX_QUERIED_PATHS: usize = 64;

    pub(super) fn holders(paths: &[String]) -> HashMap<String, Vec<u32>> {
        let mut out = HashMap::new();
        let paths: Vec<&String> = paths.iter().take(MAX_QUERIED_PATHS).collect();
        if paths.is_empty() {
            return out;
        }
        let any = holders_of(&paths);
        if any.is_empty() {
            return out;
        }
        if paths.len() == 1 {
            out.insert(paths[0].clone(), any);
            return out;
        }
        for path in paths {
            let pids = holders_of(&[path]);
            if !pids.is_empty() {
                out.insert(path.clone(), pids);
            }
        }
        out
    }

    /// The pids holding any of `paths`, sorted, each once.
    fn holders_of(paths: &[&String]) -> Vec<u32> {
        let wide: Vec<Vec<u16>> = paths
            .iter()
            .map(|path| path.encode_utf16().chain(std::iter::once(0)).collect())
            .collect();
        let names: Vec<PCWSTR> = wide.iter().map(|w| PCWSTR(w.as_ptr())).collect();
        let mut session: u32 = 0;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        let mut pids: Vec<u32> = Vec::new();
        // SAFETY: plain Win32 calls over buffers that outlive them; the
        // session is ended on every path once started.
        unsafe {
            if RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) != ERROR_SUCCESS {
                return pids;
            }
            if RmRegisterResources(session, Some(&names), None, None) == ERROR_SUCCESS {
                let mut needed: u32 = 0;
                let mut count: u32 = 0;
                let mut reasons: u32 = 0;
                let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
                // The first call sizes the list (ERROR_MORE_DATA), the
                // second fills it; one more round covers a process that
                // opened the file in between.
                for _ in 0..3 {
                    let status = RmGetList(
                        session,
                        &mut needed,
                        &mut count,
                        if infos.is_empty() {
                            None
                        } else {
                            Some(infos.as_mut_ptr())
                        },
                        &mut reasons,
                    );
                    if status == ERROR_SUCCESS {
                        let filled = (count as usize).min(infos.len());
                        pids = infos[..filled]
                            .iter()
                            .map(|info| info.Process.dwProcessId)
                            .collect();
                        break;
                    }
                    if status != ERROR_MORE_DATA {
                        break;
                    }
                    infos = vec![RM_PROCESS_INFO::default(); needed as usize];
                    count = needed;
                }
            }
            let _ = RmEndSession(session);
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }
}

/// The pure half of [`retain_ownership_lock_files`]: `locks_of` reports the
/// lock files a pid holds now. The same process is the same pid with the
/// same start time (a recycled pid is a new process, its predecessor's locks
/// are not its own). A pid of zero, or a parent of another image, is not
/// asked. With `asks_parent_again`, a record of the same process that holds
/// no lock file asks the same-image parent its current lineage names.
fn retain_ownership_lock_files_with(
    l7: &mut SessionL7,
    previous: Option<&SessionL7>,
    asks_parent_again: bool,
    locks_of: &mut dyn FnMut(u32) -> Vec<String>,
) {
    fn append(l7: &mut SessionL7, path: String) {
        if !l7.open_files.contains(&path) {
            l7.open_files.push(path);
        }
    }
    if let Some(previous) =
        previous.filter(|prev| prev.pid == l7.pid && prev.start_time == l7.start_time)
    {
        for path in previous
            .open_files
            .iter()
            .filter(|path| is_ownership_lock_path(path))
        {
            append(l7, path.clone());
        }
        let holds_a_lock = l7
            .open_files
            .iter()
            .any(|path| is_ownership_lock_path(path));
        if asks_parent_again && !holds_a_lock {
            if let Some(parent_pid) = same_image_parent(l7) {
                for lock in locks_of(parent_pid) {
                    append(l7, lock);
                }
            }
        }
        return;
    }
    let mut pids: Vec<u32> = Vec::new();
    if l7.pid > 0 {
        pids.push(l7.pid);
    }
    pids.extend(same_image_parent(l7));
    for pid in pids {
        for lock in locks_of(pid) {
            append(l7, lock);
        }
    }
}

/// The parent `l7` names when it runs the process's own image.
fn same_image_parent(l7: &SessionL7) -> Option<u32> {
    let same_image =
        !l7.process_path.trim().is_empty() && l7.process_path == l7.parent_process_path;
    match (l7.parent_pid, same_image) {
        (Some(parent_pid), true) if parent_pid > 0 && parent_pid != l7.pid => Some(parent_pid),
        _ => None,
    }
}

/// How long the lock files a process holds, once read, are reused for the
/// other sessions of the same process. On Windows the read is a Restart
/// Manager query (`restart_manager::holders`, a scan of the running
/// processes per session it starts) over the lock files listed around the
/// process's open files (`lock_file_candidates`, directory listings), and
/// the capture asked for it on every session it attached a resolution to:
/// a scanner's own sessions, ~16,000 a minute from one pid in a Windows CI
/// performance scenario, cost 40 % of a core on average against 7 % before
/// the lock reads (2026-11-09). The locks a process holds change with the
/// stores it opens, not with its connections: one read per process per
/// minute, re-read when the material it is asked about changes.
#[cfg(target_os = "windows")]
const LOCKS_HELD_CACHE_TTL: Duration = Duration::from_secs(60);

#[cfg(any(target_os = "windows", test))]
struct CachedLocksHeld {
    locks: Arc<Vec<String>>,
    refreshed_at: Instant,
    /// [`lock_material_key`] of the material the read was asked about: a
    /// process that opened another store since is asked again.
    material: u64,
}

/// Per-pid memo of [`locks_held_by`]'s answers (Windows). A pid recycled
/// within the TTL can briefly be served its predecessor's locks, the same
/// window [`OPEN_FILES_CACHE`] accepts; a process exit invalidates both
/// ([`invalidate_open_files_cache`]).
#[cfg(target_os = "windows")]
static LOCKS_HELD_CACHE: Lazy<CustomDashMap<u32, CachedLocksHeld>> =
    Lazy::new(|| CustomDashMap::new("locks_held_cache"));

/// Order-independent key of the material a lock read is asked about.
#[cfg(any(target_os = "windows", test))]
fn lock_material_key(material: &[String]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut sorted: Vec<&str> = material.iter().map(|path| path.trim()).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    sorted.hash(&mut hasher);
    hasher.finish()
}

/// Cache-or-compute behind [`locks_held_by`], with an injectable clock and
/// reader so the policy is unit-testable without the OS. Bounded like the
/// open-files cache: full, it drops the expired entries, then the oldest
/// half.
#[cfg(any(target_os = "windows", test))]
fn cached_locks_held_with(
    cache: &CustomDashMap<u32, CachedLocksHeld>,
    pid: u32,
    material: u64,
    now: Instant,
    ttl: Duration,
    read: impl FnOnce() -> Vec<String>,
) -> Vec<String> {
    if let Some(hit) = cache.get(&pid) {
        if now.saturating_duration_since(hit.refreshed_at) < ttl && hit.material == material {
            return hit.locks.as_ref().clone();
        }
    }
    let locks = read();
    if cache.len() >= OPEN_FILES_CACHE_MAX_ENTRIES {
        cache.retain(|_, v| now.saturating_duration_since(v.refreshed_at) < ttl);
        if cache.len() >= OPEN_FILES_CACHE_MAX_ENTRIES {
            let mut ages: Vec<(u32, Instant)> = cache
                .iter()
                .map(|e| (*e.key(), e.value().refreshed_at))
                .collect();
            ages.sort_by_key(|(_, at)| *at);
            for (old_pid, _) in ages.into_iter().take(OPEN_FILES_CACHE_MAX_ENTRIES / 2) {
                cache.remove(&old_pid);
            }
        }
    }
    cache.insert(
        pid,
        CachedLocksHeld {
            locks: Arc::new(locks.clone()),
            refreshed_at: now,
            material,
        },
    );
    locks
}

/// Lightweight scan: only returns open file paths that match sensitive
/// patterns.  Same procfs / libproc I/O as `get_open_file_paths` but skips
/// aggregation, making it cheap enough to run every 30 s.
pub fn get_sensitive_open_file_paths(pid: u32) -> Vec<String> {
    get_open_file_paths(pid)
        .into_iter()
        .filter(|p| is_sensitive_path(p))
        .collect()
}

/// The paths the L7 sensitive scan adds to a populated session: sensitive
/// material and ownership lock files (a store the process opened after its
/// session was first resolved). Same I/O as [`get_sensitive_open_file_paths`].
pub fn get_retained_open_file_paths(pid: u32) -> Vec<String> {
    get_open_file_paths(pid)
        .into_iter()
        .filter(|p| is_retained_open_file_path(p))
        .collect()
}

/// Whether `pid` is the process taking the measurement: the one that
/// enumerates open files and resolves sessions (a standalone daemon, or the
/// helper that does it for an application).
///
/// Its descriptor table holds what the observation itself opened: the file
/// monitor's handles on the directories it watches, the files it hashes or
/// scans, and on Windows the handles it duplicates to name other processes'
/// files. Attributed to its own sessions, those read as material the process
/// holds: every credential store it watches, on every flow it opens. The
/// credential-open sensor and the file monitor leave this process out for
/// the same reason (`credential_opens`, `fim`).
pub fn is_measuring_process(pid: u32) -> bool {
    pid != 0 && pid == std::process::id()
}

/// The open files a session's process is credited with: those of
/// [`get_open_file_paths`], except for the process taking the measurement,
/// which is credited with none (see [`is_measuring_process`]).
pub fn session_open_file_paths(pid: u32) -> Vec<String> {
    session_open_file_paths_with(pid, std::process::id(), get_open_file_paths)
}

/// The sensitive and ownership-lock subset a session's process is credited
/// with on a populated record ([`get_retained_open_file_paths`]), under the
/// rule of [`session_open_file_paths`].
pub fn session_retained_open_file_paths(pid: u32) -> Vec<String> {
    session_open_file_paths_with(pid, std::process::id(), get_retained_open_file_paths)
}

fn session_open_file_paths_with(
    pid: u32,
    measuring_pid: u32,
    read: impl FnOnce(u32) -> Vec<String>,
) -> Vec<String> {
    if pid != 0 && pid == measuring_pid {
        return Vec::new();
    }
    read(pid)
}

/// How long a per-pid open-file enumeration is reused before the OS is
/// asked again.
///
/// Every caller of [`get_open_file_paths`] tolerates staleness of this
/// order already: the resolver populates `open_files` once per resolution
/// and the sensitive scan re-reads them every 30 s (120 s on Windows), the
/// attack pattern detector reads them once per 60 s tick. What they do NOT
/// tolerate is the cost of the raw enumeration -- a `/proc/<pid>/fd`
/// readlink walk on Linux, a libproc fd walk on macOS and, on Windows, a
/// read of the process's handle table and a duplicate of each of its file
/// handles -- repeated for the same pid by every socket that pid owns in
/// the same resolver round. Live profiles on Linux and Windows hosts
/// (2026-09-19) put that repetition at the top of the daemon's CPU.
pub const OPEN_FILES_CACHE_TTL: Duration = Duration::from_secs(15);

/// Upper bound on cached pids; beyond it expired entries are dropped and,
/// if still over, the oldest are evicted so pid churn cannot grow the map.
const OPEN_FILES_CACHE_MAX_ENTRIES: usize = 4096;

struct CachedOpenFiles {
    /// The reading, partial ones included: their `unanswered` count stays
    /// with them, so a cached lookup ([`get_open_files`]) still says the
    /// list is partial, and a process whose names do not answer is not read
    /// again (one [`NAME_QUERY_PROCESS_BUDGET`] each time) on every lookup
    /// within the TTL.
    read: Arc<OpenFilesRead>,
    refreshed_at: Instant,
    /// `live_fd_fingerprint(pid)` at enumeration time. A lookup re-probes it
    /// and treats a change as a miss, so a handle the process opened after
    /// the cached enumeration is visible on the very next lookup (the attack
    /// pattern detector's live open-file scan depends on that), while a
    /// process whose fd table did not move keeps the cached answer.
    fingerprint: Option<u64>,
}

/// Cheap fingerprint of the process's descriptor table: one or two
/// syscalls and no per-descriptor path lookups (the expensive part of the
/// enumeration). `None` when the process cannot be inspected.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fnv1a64(bytes: impl IntoIterator<Item = u8>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Linux: hash of the `/proc/<pid>/fd` entry names (one getdents walk; a
/// new descriptor takes the lowest free number and changes the set).
#[cfg(target_os = "linux")]
fn live_fd_fingerprint(pid: u32) -> Option<u64> {
    let entries = std::fs::read_dir(format!("/proc/{}/fd", pid)).ok()?;
    let mut names: Vec<Vec<u8>> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned().into_bytes())
        .collect();
    names.sort();
    Some(fnv1a64(
        names
            .into_iter()
            .flat_map(|n| n.into_iter().chain(std::iter::once(0))),
    ))
}

/// macOS: hash of the raw `PROC_PIDLISTFDS` list (fd number + type per
/// entry). The size-only probe is NOT usable here: with a null buffer
/// libproc reports the fd table's capacity, which grows in chunks and does
/// not move when one more file is opened.
#[cfg(target_os = "macos")]
fn live_fd_fingerprint(pid: u32) -> Option<u64> {
    const PROC_PIDLISTFDS: i32 = 1;
    extern "C" {
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut std::ffi::c_void,
            buffersize: i32,
        ) -> i32;
    }
    let size = unsafe { proc_pidinfo(pid as i32, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if size <= 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let got = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDLISTFDS,
            0,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            size,
        )
    };
    if got <= 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(fnv1a64(buf))
}

#[cfg(target_os = "windows")]
fn live_fd_fingerprint(pid: u32) -> Option<u64> {
    win_handles::handle_count(pid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn live_fd_fingerprint(_pid: u32) -> Option<u64> {
    None
}

/// Per-pid result cache. A `CustomDashMap` (undeadlock) so debug builds
/// get the usual hold-time diagnostics; it is only ever used from sync
/// blocking-pool code.
static OPEN_FILES_CACHE: Lazy<CustomDashMap<u32, CachedOpenFiles>> =
    Lazy::new(|| CustomDashMap::new("open_files_cache"));

/// Cache-or-compute with an injectable clock and enumerator so the policy
/// is unit-testable without touching the OS.
fn cached_open_files_read_with(
    cache: &CustomDashMap<u32, CachedOpenFiles>,
    pid: u32,
    now: Instant,
    ttl: Duration,
    fingerprint: Option<u64>,
    enumerate: impl FnOnce(Option<u64>) -> OpenFilesRead,
) -> OpenFilesRead {
    if let Some(hit) = cache.get(&pid) {
        let fresh_enough = now.saturating_duration_since(hit.refreshed_at) < ttl;
        if fresh_enough && hit.fingerprint == fingerprint {
            return hit.read.as_ref().clone();
        }
    }

    let read = enumerate(fingerprint);

    if cache.len() >= OPEN_FILES_CACHE_MAX_ENTRIES {
        cache.retain(|_, v| now.saturating_duration_since(v.refreshed_at) < ttl);
        if cache.len() >= OPEN_FILES_CACHE_MAX_ENTRIES {
            // Still full of live entries: drop the oldest half rather than
            // let the map grow without bound.
            let mut ages: Vec<(u32, Instant)> = cache
                .iter()
                .map(|e| (*e.key(), e.value().refreshed_at))
                .collect();
            ages.sort_by_key(|(_, at)| *at);
            for (old_pid, _) in ages.into_iter().take(OPEN_FILES_CACHE_MAX_ENTRIES / 2) {
                cache.remove(&old_pid);
            }
        }
    }

    cache.insert(
        pid,
        CachedOpenFiles {
            read: Arc::new(read.clone()),
            refreshed_at: now,
            fingerprint,
        },
    );
    read
}

/// Open disk-backed file paths of `pid`, served from a per-pid cache for
/// [`OPEN_FILES_CACHE_TTL`] and enumerated from the OS on a miss.
///
/// A pid recycled within the TTL can briefly be served the previous
/// owner's list; the L7 layer keys its own process cache by
/// `(pid, start_time)` and the sensitive scan already tolerated 30 s of
/// staleness, so that window is acceptable. A partial reading is served as
/// it was read ([`get_open_files`] says it is partial).
pub fn get_open_file_paths(pid: u32) -> Vec<String> {
    get_open_files(pid).paths
}

/// [`get_open_file_paths`], with the count of the handles that reading
/// left unnamed ([`OpenFilesRead::unanswered`]): the marker of a partial
/// reading, cached with it.
pub fn get_open_files(pid: u32) -> OpenFilesRead {
    cached_open_files_read_with(
        &OPEN_FILES_CACHE,
        pid,
        Instant::now(),
        OPEN_FILES_CACHE_TTL,
        live_fd_fingerprint(pid),
        |fingerprint| enumerate_open_files(pid, fingerprint),
    )
}

/// The cache policy over complete readings of paths (the cache tests).
#[cfg(test)]
fn cached_open_files_with(
    cache: &CustomDashMap<u32, CachedOpenFiles>,
    pid: u32,
    now: Instant,
    ttl: Duration,
    fingerprint: Option<u64>,
    enumerate: impl FnOnce(Option<u64>) -> Vec<String>,
) -> Vec<String> {
    cached_open_files_read_with(cache, pid, now, ttl, fingerprint, |fingerprint| {
        OpenFilesRead::from(enumerate(fingerprint))
    })
    .paths
}

/// Drop the cached entry for `pid` (a process exit, for instance) so the
/// next lookup asks the OS. On Windows this also drops the shared handle
/// snapshot: an explicit invalidation means "now", not "within the
/// snapshot window".
pub fn invalidate_open_files_cache(pid: u32) {
    OPEN_FILES_CACHE.remove(&pid);
    #[cfg(target_os = "windows")]
    {
        LOCKS_HELD_CACHE.remove(&pid);
        win_handles::invalidate_snapshot();
    }
}

/// Number of pids currently cached (diagnostics).
pub fn open_files_cache_len() -> usize {
    OPEN_FILES_CACHE.len()
}

/// Start a "fresh" scan pass (the attack pattern detector's live open-file
/// scan). Every platform reads each process's live table at its lookup. On
/// Windows this also drops the shared system-wide snapshot, the route left
/// for a process whose own table cannot be read, so that such a read in this
/// pass takes a snapshot no older than the pass; elsewhere it is a no-op.
pub fn begin_fresh_open_files_scan() {
    #[cfg(target_os = "windows")]
    {
        win_handles::invalidate_snapshot();
    }
}

/// Open disk-backed file paths of `pid`, read from the OS now, bypassing
/// and refreshing the per-pid cache.
///
/// For callers that need the current state rather than a cheap answer:
/// the detector's live scan hydrates `open_files` for recent sessions once
/// per tick and must see a secret opened moments ago. The cached lookup is
/// keyed by a descriptor-table fingerprint, but fd numbers are recycled
/// (close one file, open another at the same number) so a fingerprint hit
/// can still be stale; the L7 resolver tolerates that, the detector does
/// not. On Windows the process's own handle table is read now; where it
/// cannot be, a system-wide snapshot younger than
/// [`win_handles::FRESH_SCAN_SNAPSHOT_MAX_AGE`] is accepted, so the
/// processes of a pass that called [`begin_fresh_open_files_scan`] share one.
pub fn get_open_file_paths_fresh(pid: u32) -> Vec<String> {
    read_open_files_fresh(pid).paths
}

/// [`get_open_file_paths_fresh`], and how many handles went unnamed
/// ([`OpenFilesRead::unanswered`]). The reading refreshes the per-pid cache,
/// a partial one with its count of unnamed handles. On Linux it takes at
/// most [`PROCESS_READ_BUDGET`].
pub fn read_open_files_fresh(pid: u32) -> OpenFilesRead {
    read_open_files_fresh_by(pid, Instant::now() + PROCESS_READ_BUDGET)
}

/// [`read_open_files_fresh`], with the moment the read must end:
/// on Linux, the descriptors not read by then leave the reading partial.
/// A batch gives each process a share of what is left of its budget
/// (edamame_foundation's `process_open_files`), so that no process can
/// spend the whole of it. Elsewhere the read is bounded otherwise: on
/// Windows the name queries of one process by [`NAME_QUERY_PROCESS_BUDGET`]
/// (the walk of the handle table, a few microseconds a handle, is not),
/// on macOS by the size of the table ([`read_descriptors`]).
pub fn read_open_files_fresh_by(pid: u32, deadline: Instant) -> OpenFilesRead {
    let fingerprint = live_fd_fingerprint(pid);
    #[cfg(target_os = "windows")]
    let read = {
        let _ = deadline;
        enumerate_open_files_with_max_age(
            pid,
            fingerprint,
            win_handles::FRESH_SCAN_SNAPSHOT_MAX_AGE,
        )
    };
    #[cfg(not(target_os = "windows"))]
    let read = read_descriptors(pid, fingerprint, deadline);
    OPEN_FILES_CACHE.insert(
        pid,
        CachedOpenFiles {
            read: Arc::new(read.clone()),
            refreshed_at: Instant::now(),
            fingerprint,
        },
    );
    read
}

/// The open files of `pid` read from the OS, as [`get_open_files`] caches
/// them: the reading of every platform in one shape.
fn enumerate_open_files(pid: u32, fingerprint: Option<u64>) -> OpenFilesRead {
    #[cfg(target_os = "windows")]
    {
        enumerate_open_files_with_max_age(pid, fingerprint, win_handles::SNAPSHOT_TTL)
    }
    #[cfg(not(target_os = "windows"))]
    {
        read_descriptors(pid, fingerprint, Instant::now() + PROCESS_READ_BUDGET)
    }
}

/// The open files of `pid` from its descriptors (every platform but
/// Windows). On Linux, a descriptor table this process could not list for
/// lack of descriptors or memory is a reading with nothing measured
/// ([`OpenFilesRead::unlisted`]), never an empty one: an empty list reads as
/// "holds no file". The Linux read stops at `deadline`
/// ([`enumerate_open_file_paths`]); the macOS one lists the table in one
/// call and names each descriptor without walking a path or waiting on a
/// file, bounded by the descriptors a process may hold
/// (`kern.maxfilesperproc`).
#[cfg(not(target_os = "windows"))]
fn read_descriptors(pid: u32, fingerprint: Option<u64>, deadline: Instant) -> OpenFilesRead {
    #[cfg(target_os = "linux")]
    {
        reading_of_listing(enumerate_open_file_paths(pid, fingerprint, deadline))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = deadline;
        OpenFilesRead::of_descriptors(enumerate_open_file_paths(pid, fingerprint))
    }
}

/// Sensitive subset of [`get_open_file_paths_fresh`].
pub fn get_sensitive_open_file_paths_fresh(pid: u32) -> Vec<String> {
    get_open_file_paths_fresh(pid)
        .into_iter()
        .filter(|p| is_sensitive_path(p))
        .collect()
}

/// The disk-backed files `pid` holds open, one entry per descriptor: the
/// path, and whether the descriptor holds that path's file for reading
/// ([`descriptor_holding`]); with the descriptors left undecided
/// ([`DescriptorListing::undecided`]). `Err` when the descriptor table could
/// not be listed at all: the process is gone or may not be read, or this
/// process ran out of descriptors or memory ([`listing_exhausted`]).
///
/// The read is bounded: it lists at most [`MAX_DESCRIPTORS_PER_PROCESS`]
/// descriptors and stops at `deadline`, and the walk of a path is waited for
/// at most [`NAME_QUERY_TIMEOUT`] (`path_resolution`). Past a bound the
/// reading is partial.
#[cfg(target_os = "linux")]
fn enumerate_open_file_paths(
    pid: u32,
    _fingerprint: Option<u64>,
    deadline: Instant,
) -> std::io::Result<DescriptorListing> {
    let fd_dir = format!("/proc/{}/fd", pid);
    let entries = std::fs::read_dir(&fd_dir)?;

    let mut listing = DescriptorListing::default();
    let mut resolution = path_resolution::ProcessResolution::new(pid, deadline);
    for (index, entry) in entries.enumerate() {
        if index >= MAX_DESCRIPTORS_PER_PROCESS || Instant::now() >= deadline {
            // The rest of the table is not read (how many it holds is not
            // known): the reading is partial.
            listing.undecided += 1;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if listing_exhausted(&error) => {
                listing.undecided += 1;
                break;
            }
            Err(_) => continue,
        };
        let target = match std::fs::read_link(entry.path()) {
            Ok(target) => target,
            Err(error) if listing_exhausted(&error) => {
                listing.undecided += 1;
                continue;
            }
            // Closed meanwhile.
            Err(_) => continue,
        };
        let s = target.to_string_lossy().to_string();
        if s.starts_with('/')
            && !s.starts_with("/dev/")
            && !s.starts_with("/proc/")
            && should_keep_open_file_path(&s)
        {
            match descriptor_holding(pid, &entry.file_name(), &s, &mut resolution) {
                Holding::Read => listing.opened.push((s, true)),
                Holding::NotRead => listing.opened.push((s, false)),
                Holding::Undecided => {
                    listing.opened.push((s, false));
                    listing.undecided += 1;
                }
                Holding::Capped => {
                    listing.opened.push((s, false));
                    listing.undecided += 1;
                    listing.capped += 1;
                }
            }
        }
    }
    Ok(listing)
}

/// Descriptors one Linux read of a process lists, at most. Past the cap the
/// reading is partial ([`OpenFilesRead::unanswered`]): the process's
/// sessions carry their open files as unmeasured. It also bounds the memory
/// of one reading.
pub const MAX_DESCRIPTORS_PER_PROCESS: usize = 16_384;

/// How long one process's read may take when its caller sets no deadline
/// ([`get_open_files`], [`read_open_files_fresh`]; Linux): past it the
/// reading is partial.
pub const PROCESS_READ_BUDGET: Duration = Duration::from_millis(1500);

/// One Linux listing of a process's descriptor table.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct DescriptorListing {
    /// One entry per descriptor that names a disk-backed file: its path,
    /// and whether the descriptor holds that path's file for reading.
    opened: Vec<(String, bool)>,
    /// Descriptors whose file, or whether they hold it for reading, was not
    /// decided. Their paths, where read, are
    /// among `opened` as not held for reading (the content scan reads none
    /// of them); counted here, they make the reading partial, never a
    /// measured "nothing to scan". One more when the listing stopped before
    /// the end of the table (the cap, the deadline, an exhaustion).
    undecided: usize,
    /// Of `undecided`, the descriptors whose path was not walked because
    /// [`MAX_NAME_QUERY_THREADS`] walks were in flight or waiting on the
    /// host ([`OpenFilesRead::capped`]).
    capped: usize,
}

/// What one descriptor holds, as far as the listing could tell.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holding {
    /// The file its path names here, opened to read it.
    Read,
    /// Not that file for reading.
    NotRead,
    /// Not decided.
    Undecided,
    /// Not decided: the path was not walked, every walk slot of the host
    /// being taken.
    #[cfg(target_os = "linux")]
    Capped,
}

/// The reading a Linux descriptor-table listing gives: its descriptors,
/// partial by those it left undecided ([`DescriptorListing::undecided`]);
/// unmeasured ([`OpenFilesRead::unlisted`]) when the table could not be
/// listed because this process ran out of descriptors or memory (`EMFILE`,
/// `ENFILE`, `ENOMEM`), which says nothing of the process listed; and
/// nothing for any other failure (the process is gone, or may not be read).
#[cfg(any(target_os = "linux", test))]
fn reading_of_listing(listing: std::io::Result<DescriptorListing>) -> OpenFilesRead {
    match listing {
        Ok(listing) => {
            let mut read = OpenFilesRead::of_descriptors(listing.opened);
            read.unanswered = listing.undecided;
            read.capped = listing.capped;
            read
        }
        Err(error) if listing_exhausted(&error) => OpenFilesRead::unlisted(),
        Err(_) => OpenFilesRead::default(),
    }
}

/// Whether a listing failed because this process ran out of descriptors or
/// memory: `ENOMEM` (12), `ENFILE` (23), `EMFILE` (24), the same numbers
/// on every Linux architecture.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn listing_exhausted(error: &std::io::Error) -> bool {
    const ENOMEM: i32 = 12;
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    matches!(error.raw_os_error(), Some(ENOMEM | ENFILE | EMFILE))
}

/// One reading of `/proc/<pid>/fdinfo/<n>`: the descriptor's open flags,
/// the mount it was opened through and its file's inode. The kernel prints
/// the three from one `struct file` in one go, so they describe the same
/// descriptor even if `n` is replaced meanwhile; a separate `lstat` of the
/// fd link and `readlink` of it can each see another.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FdInfo {
    pub(crate) flags: u32,
    pub(crate) mnt_id: Option<u64>,
    pub(crate) ino: Option<u64>,
}

/// The `flags:` (octal), `mnt_id:` and `ino:` lines of an fdinfo record.
/// `None` without a readable `flags:` line. `ino:` is printed since Linux
/// 5.14, `mnt_id:` since 3.15; a record without them cannot tie the
/// descriptor to a path, which then reads as not held for reading.
#[cfg(any(target_os = "linux", test))]
fn parse_fdinfo(record: &str) -> Option<FdInfo> {
    let mut flags = None;
    let mut mnt_id = None;
    let mut ino = None;
    for line in record.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "flags" => flags = u32::from_str_radix(value, 8).ok(),
            "mnt_id" => mnt_id = value.parse().ok(),
            "ino" => ino = value.parse().ok(),
            _ => {}
        }
    }
    Some(FdInfo {
        flags: flags?,
        mnt_id,
        ino,
    })
}

/// Linux open-flag bits ([`FdInfo::flags`]): the access mode and `O_PATH`.
/// `O_PATH` differs on alpha, parisc and sparc; these are the values of
/// x86, arm, arm64, powerpc and mips, which cover every architecture EDAMAME
/// ships for.
#[cfg(any(target_os = "linux", test))]
const LINUX_O_ACCMODE: u32 = 0o3;
#[cfg(any(target_os = "linux", test))]
const LINUX_O_RDONLY: u32 = 0o0;
#[cfg(any(target_os = "linux", test))]
const LINUX_O_RDWR: u32 = 0o2;
#[cfg(any(target_os = "linux", test))]
const LINUX_O_PATH: u32 = 0o10000000;

/// Whether open flags (an fdinfo record's, or `F_GETFL`'s) let the file's
/// content be read: `O_RDONLY` or `O_RDWR`, and not `O_PATH` (whose access
/// bits grant nothing).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn opened_to_read(flags: u32) -> bool {
    let access = flags & LINUX_O_ACCMODE;
    (access == LINUX_O_RDONLY || access == LINUX_O_RDWR) && flags & LINUX_O_PATH == 0
}

/// `path` opened `O_PATH` in this process's own mount namespace, which reads
/// nothing and needs no right on the file: `Ok(None)` when it names nothing.
/// A final symbolic link is followed; the content scan opens no path through
/// a link. The walk can wait on the file system: it runs only through
/// `path_resolution`, which bounds it.
///
/// The C library's `open` is called itself: musl counts `O_PATH` among the
/// access mode bits, which `OpenOptions::custom_flags` leaves out, so there
/// it would open the file to read.
#[cfg(target_os = "linux")]
pub(crate) fn open_path(path: &str) -> std::io::Result<Option<std::fs::File>> {
    use std::ffi::{c_char, c_int, CString};
    use std::io::{Error, ErrorKind};
    use std::os::fd::FromRawFd;
    extern "C" {
        fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    }
    const LINUX_O_CLOEXEC: u32 = 0o2000000;
    let path = CString::new(path)?;
    let flags = (LINUX_O_PATH | LINUX_O_CLOEXEC) as c_int;
    let opened = loop {
        // SAFETY: `path` ends with a nul byte and outlives the call.
        let fd = unsafe { open(path.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: a descriptor just opened, which nothing else owns.
            break Ok(unsafe { std::fs::File::from_raw_fd(fd) });
        }
        let error = Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            break Err(error);
        }
    };
    match opened {
        Ok(opened) => Ok(Some(opened)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The fdinfo record at `path`.
#[cfg(target_os = "linux")]
fn record_at(path: &str) -> std::io::Result<FdInfo> {
    parse_fdinfo(&std::fs::read_to_string(path)?)
        .ok_or_else(|| std::io::Error::other("no open flags in the fdinfo record"))
}

/// The fdinfo record of descriptor `fd` of `pid`.
#[cfg(target_os = "linux")]
pub(crate) fn descriptor_record(pid: u32, fd: i32) -> std::io::Result<FdInfo> {
    record_at(&format!("/proc/{pid}/fdinfo/{fd}"))
}

/// This process's own fdinfo record of `opened`, the same fields as another
/// process's descriptor gives ([`FdInfo`]).
#[cfg(target_os = "linux")]
pub(crate) fn own_record(opened: &std::fs::File) -> std::io::Result<FdInfo> {
    use std::os::fd::AsRawFd;
    record_at(&format!("/proc/self/fdinfo/{}", opened.as_raw_fd()))
}

/// Whether the kernel this process runs on prints no inode, or no mount, in
/// a descriptor's fdinfo record. The measuring side names it
/// (`ProcessOpenFilesBatch::read_mode_hidden_by_kernel`). Probed once on this
/// process's own descriptor; `false` where the probe could not run and on
/// every other platform.
pub fn kernel_hides_descriptor_inodes() -> bool {
    #[cfg(target_os = "linux")]
    {
        static PRINTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if let Some(printed) = PRINTED.get() {
            return !printed;
        }
        match open_path("/").and_then(|root| root.map(|root| own_record(&root)).transpose()) {
            Ok(Some(record)) => {
                let printed = record.ino.is_some() && record.mnt_id.is_some();
                let _ = PRINTED.set(printed);
                !printed
            }
            _ => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// What descriptor `fd` of `pid`, whose link named `path`, holds. The link
/// names a path, not the file the descriptor holds. So the file is compared,
/// not the name (`held_file`), for a descriptor whose record says it was
/// opened to read.
///
/// - **Undecided** ([`Holding::Undecided`]) is what could not be shown either
///   way, a reading or a walk that did not succeed among them
///   (`path_resolution`): the reading counts it, and is partial.
/// - A descriptor closed meanwhile is [`Holding::NotRead`].
#[cfg(target_os = "linux")]
fn descriptor_holding(
    pid: u32,
    fd: &std::ffi::OsStr,
    path: &str,
    resolution: &mut path_resolution::ProcessResolution,
) -> Holding {
    let Some(number) = fd.to_str().and_then(|fd| fd.parse::<i32>().ok()) else {
        return Holding::NotRead;
    };
    match descriptor_record(pid, number) {
        // The path is walked only for a descriptor opened to read, with an
        // inode and a mount to compare.
        Ok(FdInfo {
            flags,
            mnt_id: Some(mount),
            ino: Some(_),
        }) if opened_to_read(flags) => resolution.holding_of(path, number, mount),
        Err(error) if listing_exhausted(&error) => Holding::Undecided,
        _ => Holding::NotRead,
    }
}

#[cfg(target_os = "linux")]
mod path_resolution {
    //! The walk of one descriptor's path, and what is read of the file it
    //! reaches and of the descriptor, bounded.
    //!
    //! The walk of a path can wait on the file system. So it runs on a
    //! resolver thread and its caller waits at most `NAME_QUERY_TIMEOUT`, less
    //! when the process's read is nearly out of time: the same bounds as the
    //! Windows name query of a handle, and the same counters
    //! (`name_queries_*`).
    //!
    //! - A walk not answered in time is given up on: its thread is left to
    //!   finish on its own, and the caller's next walk gets a new thread. The
    //!   descriptor is undecided, and the rest of that process's read walks
    //!   nothing more (the reading is partial).
    //! - While a given-up walk waits, no descriptor of the same owner, and
    //!   none held on the same mount, is walked
    //!   (`MAX_WAITING_NAME_QUERIES_PER_PROCESS`).
    //! - Every walk takes one of `MAX_NAME_QUERY_THREADS` slots before it is
    //!   sent, in one atomic step, and gives it back when it answers or,
    //!   given up, when its thread returns. With no slot free a descriptor is
    //!   not walked, and is counted as capped.
    //!
    //! Each calling thread keeps one resolver thread, which exits with it.

    use super::Holding;
    use crate::held_file::{self, Descriptor, MountTable};
    use crate::open_files::{MAX_NAME_QUERY_THREADS, MAX_WAITING_NAME_QUERIES_PER_PROCESS};
    use once_cell::sync::Lazy;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use undeadlock::CustomDashMap;

    /// A walk is not sent with less time than this to wait for it.
    const MIN_WALK_WAIT: Duration = Duration::from_millis(20);

    const IN_FLIGHT: u8 = 0;
    const ANSWERED: u8 = 1;
    const ABANDONED: u8 = 2;

    /// Slots taken: walks in flight, and given-up walks still waiting.
    static SLOTS: AtomicUsize = AtomicUsize::new(0);
    /// Given-up walks still waiting.
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    /// Walks given up on, over the process's life.
    static ABANDONED_TOTAL: AtomicU64 = AtomicU64::new(0);
    /// Descriptors not walked for want of a slot, over the process's life.
    static CAPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static NEXT_WALK: AtomicU64 = AtomicU64::new(0);
    /// The given-up walks still waiting (walk id, (owner pid, the holder's
    /// mount id)). At most `MAX_NAME_QUERY_THREADS` entries.
    static WAITED_ON: Lazy<CustomDashMap<u64, (u32, u64)>> =
        Lazy::new(|| CustomDashMap::new("open_files_path_walks_waiting"));

    /// A path the walk waits on in tests, as on a FUSE mount whose server
    /// does not answer: this long, for a path that contains it.
    #[cfg(test)]
    pub(in crate::open_files) const SLOW_WALK_MARKER_FOR_TESTS: &str = "edamame-slow-walk-test";
    #[cfg(test)]
    pub(in crate::open_files) const SLOW_WALK_FOR_TESTS: Duration = Duration::from_millis(2500);

    pub(crate) fn waiting() -> usize {
        WAITING.load(Ordering::SeqCst)
    }

    pub(crate) fn abandoned_total() -> u64 {
        ABANDONED_TOTAL.load(Ordering::SeqCst)
    }

    pub(crate) fn capped_total() -> u64 {
        CAPPED_TOTAL.load(Ordering::SeqCst)
    }

    fn take_slot() -> bool {
        let mut taken = SLOTS.load(Ordering::SeqCst);
        loop {
            if taken >= MAX_NAME_QUERY_THREADS {
                return false;
            }
            match SLOTS.compare_exchange_weak(taken, taken + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(actual) => taken = actual,
            }
        }
    }

    fn give_slot() {
        SLOTS.fetch_sub(1, Ordering::SeqCst);
    }

    /// Whether a given-up walk of `owner`, or of a descriptor held on
    /// `mount`, still waits.
    fn waiting_for(owner: u32, mount: u64) -> bool {
        WAITED_ON
            .iter()
            .filter(|entry| entry.value().0 == owner || entry.value().1 == mount)
            .count()
            >= MAX_WAITING_NAME_QUERIES_PER_PROCESS
    }

    type Answer = std::io::Result<Holding>;

    struct Request {
        path: String,
        owner: u32,
        fd: i32,
        other_mounts: bool,
        id: u64,
        state: Arc<AtomicU8>,
    }

    struct Resolver {
        requests: mpsc::Sender<Request>,
        answers: mpsc::Receiver<Answer>,
    }

    thread_local! {
        static RESOLVER: RefCell<Option<Resolver>> = const { RefCell::new(None) };
    }

    fn spawn_resolver() -> Option<Resolver> {
        let (requests, incoming) = mpsc::channel::<Request>();
        let (answer, answers) = mpsc::channel::<Answer>();
        std::thread::Builder::new()
            .name("open-files-path-walk".to_string())
            .spawn(move || {
                let mut mounts = MountTable::default();
                for request in incoming {
                    #[cfg(test)]
                    if request.path.contains(SLOW_WALK_MARKER_FOR_TESTS) {
                        std::thread::sleep(SLOW_WALK_FOR_TESTS);
                    }
                    let descriptor = Descriptor {
                        owner: request.owner,
                        fd: request.fd,
                        path: &request.path,
                        other_mounts: request.other_mounts,
                    };
                    let holding = held_file::holding_of(descriptor, &mut mounts);
                    let answered = request
                        .state
                        .compare_exchange(IN_FLIGHT, ANSWERED, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok();
                    if !answered {
                        // Its caller gave up on it: this thread is replaced
                        // already, and gives back what the walk held.
                        WAITED_ON.remove(&request.id);
                        WAITING.fetch_sub(1, Ordering::SeqCst);
                        give_slot();
                        return;
                    }
                    if answer.send(holding).is_err() {
                        return;
                    }
                }
            })
            .ok()?;
        Some(Resolver { requests, answers })
    }

    /// The walks of one process's read: they share its deadline, and the
    /// first one given up on ends them.
    pub(in crate::open_files) struct ProcessResolution {
        owner: u32,
        deadline: Instant,
        given_up: bool,
        /// Whether the owner sees other mounts than this process, once asked.
        other_mounts: Option<bool>,
    }

    /// Whether `owner` is in another mount namespace than this process. One
    /// that cannot be read counts as another; a process that is gone has none.
    fn sees_other_mounts(owner: u32) -> bool {
        let namespace = |of: &str| std::fs::read_link(format!("/proc/{of}/ns/mnt"));
        match (namespace(&owner.to_string()), namespace("self")) {
            (Ok(theirs), Ok(ours)) => theirs != ours,
            (Err(error), _) => error.kind() != std::io::ErrorKind::NotFound,
            _ => true,
        }
    }

    impl ProcessResolution {
        pub(in crate::open_files) fn new(owner: u32, deadline: Instant) -> Self {
            Self {
                owner,
                deadline,
                given_up: false,
                other_mounts: None,
            }
        }

        /// What descriptor `fd` of the owner, opened to read on its mount
        /// `holder_mount` and whose link named `path`, holds.
        pub(in crate::open_files) fn holding_of(
            &mut self,
            path: &str,
            fd: i32,
            holder_mount: u64,
        ) -> Holding {
            if self.given_up {
                return Holding::Undecided;
            }
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left < MIN_WALK_WAIT || waiting_for(self.owner, holder_mount) {
                self.given_up = true;
                return Holding::Undecided;
            }
            let other_mounts = *self
                .other_mounts
                .get_or_insert_with(|| sees_other_mounts(self.owner));
            if !take_slot() {
                CAPPED_TOTAL.fetch_add(1, Ordering::SeqCst);
                return Holding::Capped;
            }
            let wait = left.min(crate::open_files::NAME_QUERY_TIMEOUT);
            let answer = RESOLVER.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = spawn_resolver();
                }
                let Some(resolver) = slot.as_ref() else {
                    give_slot();
                    return None;
                };
                let id = NEXT_WALK.fetch_add(1, Ordering::SeqCst);
                let state = Arc::new(AtomicU8::new(IN_FLIGHT));
                let request = Request {
                    path: path.to_string(),
                    owner: self.owner,
                    fd,
                    other_mounts,
                    id,
                    state: state.clone(),
                };
                if resolver.requests.send(request).is_err() {
                    *slot = None;
                    give_slot();
                    return None;
                }
                match resolver.answers.recv_timeout(wait) {
                    Ok(answer) => {
                        give_slot();
                        answer.ok()
                    }
                    Err(_) => {
                        // Recorded before the state changes, so that the
                        // thread, when it returns, finds it to remove.
                        WAITED_ON.insert(id, (self.owner, holder_mount));
                        WAITING.fetch_add(1, Ordering::SeqCst);
                        if state
                            .compare_exchange(
                                IN_FLIGHT,
                                ABANDONED,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_ok()
                        {
                            // Given up: the thread keeps the slot until it
                            // returns; the next walk gets a new thread.
                            ABANDONED_TOTAL.fetch_add(1, Ordering::SeqCst);
                            *slot = None;
                            self.given_up = true;
                            None
                        } else {
                            // It answered just now.
                            WAITED_ON.remove(&id);
                            WAITING.fetch_sub(1, Ordering::SeqCst);
                            give_slot();
                            resolver.answers.recv().ok().and_then(Result::ok)
                        }
                    }
                }
            });
            // No answer in time, no thread to ask, or a reading that failed.
            answer.unwrap_or(Holding::Undecided)
        }
    }
}

/// The disk-backed files `pid` holds open, one entry per descriptor: the
/// path, and whether the descriptor was opened to read the file's content
/// (`FREAD` in its open flags: not for `O_WRONLY` or `O_EXEC`).
#[cfg(target_os = "macos")]
fn enumerate_open_file_paths(pid: u32, _fingerprint: Option<u64>) -> Vec<(String, bool)> {
    use std::mem;

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct proc_fdinfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct vnode_fdinfowithpath {
        pfi: proc_fileinfo,
        pvip: vnode_info_path,
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct proc_fileinfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: i64,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct vnode_info_path {
        vip_vi: vnode_info,
        vip_path: [u8; 1024],
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct vnode_info {
        vi_stat: vinfo_stat,
        vi_type: i32,
        vi_pad: i32,
        vi_fsid: fsid_t,
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct vinfo_stat {
        vst_dev: u32,
        vst_mode: u16,
        vst_nlink: u16,
        vst_ino: u64,
        vst_uid: u32,
        vst_gid: u32,
        vst_atime: i64,
        vst_atimensec: i64,
        vst_mtime: i64,
        vst_mtimensec: i64,
        vst_ctime: i64,
        vst_ctimensec: i64,
        vst_birthtime: i64,
        vst_birthtimensec: i64,
        vst_size: i64,
        vst_blocks: i64,
        vst_blksize: i32,
        vst_flags: u32,
        vst_gen: u32,
        vst_rdev: u32,
        vst_qspare: [i64; 2],
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    struct fsid_t {
        val: [i32; 2],
    }

    const PROC_PIDLISTFDS: i32 = 1;
    const PROC_PIDFDVNODEPATHINFO: i32 = 2;
    const PROX_FDTYPE_VNODE: u32 = 1;
    /// `<sys/fcntl.h>`: the descriptor may read (`fi_openflags` holds the
    /// file's `fg_flag`, `FFLAGS` of the open flags).
    const FREAD: u32 = 0x0000_0001;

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
    }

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

    let mut paths = Vec::new();
    let vpath_size = mem::size_of::<vnode_fdinfowithpath>() as i32;

    for fd_info in &fd_buf {
        if fd_info.proc_fdtype != PROX_FDTYPE_VNODE {
            continue;
        }
        let mut vpath: vnode_fdinfowithpath = unsafe { mem::zeroed() };
        let ret = unsafe {
            proc_pidfdinfo(
                pid as i32,
                fd_info.proc_fd,
                PROC_PIDFDVNODEPATHINFO,
                &mut vpath as *mut _ as *mut std::ffi::c_void,
                vpath_size,
            )
        };
        if ret <= 0 {
            continue;
        }
        let path_bytes = &vpath.pvip.vip_path;
        let nul_pos = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        let s = String::from_utf8_lossy(&path_bytes[..nul_pos]).to_string();
        if s.starts_with('/') && !s.starts_with("/dev/") && should_keep_open_file_path(&s) {
            paths.push((s, vpath.pfi.fi_openflags & FREAD != 0));
        }
    }
    paths
}

/// The handle tables Windows returns, as this crate reads them: one
/// process's (`NtQueryInformationProcess`, `ProcessHandleInformation`) and
/// the system-wide one (`NtQuerySystemInformation`,
/// `SystemExtendedHandleInformation`), and the choice of the handles whose
/// path is resolved. Pure: compiled on Windows, where `win_handles` reads the
/// tables, and in the tests of every platform.
#[cfg(any(target_os = "windows", test))]
mod handle_table {
    use std::collections::HashMap;

    /// Access rights of a handle whose file or directory is being written,
    /// replaced or secured: FILE_WRITE_DATA, FILE_APPEND_DATA, DELETE,
    /// WRITE_DAC, WRITE_OWNER.
    pub(super) const WRITER_ACCESS: u32 =
        0x0000_0002 | 0x0000_0004 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;

    /// Whether a handle granted `access` is held with a writer's rights. Its
    /// path is never resolved: resolving duplicates the handle, and the
    /// duplicate would keep the file open against its writer (see
    /// [`resolvable`]).
    pub(super) fn grants_writer_access(access: u32) -> bool {
        access & WRITER_ACCESS != 0
    }

    /// FILE_READ_DATA (FILE_LIST_DIRECTORY on a directory): the right to
    /// read the file's content through the handle. FILE_GENERIC_READ and
    /// GENERIC_READ (mapped in the table) carry it.
    pub(super) const READ_DATA_ACCESS: u32 = 0x0000_0001;

    /// Whether a handle granted `access` may read its file's content. One
    /// holding only FILE_READ_ATTRIBUTES, FILE_READ_EA, FILE_EXECUTE,
    /// READ_CONTROL or SYNCHRONIZE may not
    /// ([`super::OpenFilesRead::without_read`]).
    pub(super) fn grants_read_data(access: u32) -> bool {
        access & READ_DATA_ACCESS != 0
    }

    /// What to do with the duplicate of a handle about to be named, from the
    /// access granted to the duplicate itself (`DUPLICATE_SAME_ACCESS`: the
    /// source handle's, now). Not from the table snapshot the handle was
    /// chosen from: that is up to `FRESH_SCAN_SNAPSHOT_MAX_AGE` (5 s) old,
    /// and a handle value freed meanwhile is handed out again.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum DuplicateUse {
        /// Held with a writer's rights now ([`grants_writer_access`]):
        /// closed at once, never named, as the snapshot would have left it.
        Close,
        /// Named; `reads_data`: whether it may read the file's content
        /// ([`grants_read_data`]). An access that could not be read is no.
        Name { reads_data: bool },
    }

    pub(super) fn duplicate_use(granted_access: Option<u32>) -> DuplicateUse {
        match granted_access {
            Some(access) if grants_writer_access(access) => DuplicateUse::Close,
            Some(access) => DuplicateUse::Name {
                reads_data: grants_read_data(access),
            },
            None => DuplicateUse::Name { reads_data: false },
        }
    }

    /// PROCESS_HANDLE_TABLE_ENTRY_INFO (stable NT ABI). Unlike the
    /// system-wide table's entries, the handle value is full width.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct ProcessHandleEntry {
        pub handle_value: usize,
        pub handle_count: usize,
        pub pointer_count: usize,
        pub granted_access: u32,
        pub object_type_index: u32,
        pub handle_attributes: u32,
        pub reserved: u32,
    }

    /// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX (stable NT ABI): one handle of the
    /// system-wide table, its owner's pid and its value full width (the
    /// older `SystemHandleInformation` entries keep 16 bits of each).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct SystemHandleEntry {
        pub object: usize,
        pub unique_process_id: usize,
        pub handle_value: usize,
        pub granted_access: u32,
        pub creator_back_trace_index: u16,
        pub object_type_index: u16,
        pub handle_attributes: u32,
        pub reserved: u32,
    }

    /// The two entry types: `repr(C)`, integers only, so every bit pattern
    /// is a valid entry.
    ///
    /// # Safety
    /// Implement only for such types.
    unsafe trait TableEntry: Copy {}
    unsafe impl TableEntry for ProcessHandleEntry {}
    unsafe impl TableEntry for SystemHandleEntry {}

    /// The header both tables start with before their entries
    /// (PROCESS_HANDLE_SNAPSHOT_INFORMATION, SYSTEM_HANDLE_INFORMATION_EX):
    /// NumberOfHandles and Reserved, a ULONG_PTR each.
    pub(super) const HEADER_BYTES: usize = 2 * std::mem::size_of::<usize>();
    const ENTRY_BYTES: usize = std::mem::size_of::<ProcessHandleEntry>();
    const WORD_BYTES: usize = std::mem::size_of::<u64>();
    /// Entries a first read makes room for, whatever the hint.
    const MIN_ENTRIES: u64 = 256;

    /// The entries of a table read into `buf`, in place: `None` when the
    /// header names more entries than the buffer holds. The buffer is made
    /// of `u64` words so that the entries are aligned.
    fn table_entries<T: TableEntry>(buf: &[u64]) -> Option<&[T]> {
        let bytes = buf.len().checked_mul(WORD_BYTES)?;
        if bytes < HEADER_BYTES {
            return None;
        }
        // SAFETY: `buf` holds at least the header, and a `u64` word is
        // aligned for a `usize`.
        let count = unsafe { std::ptr::read(buf.as_ptr() as *const usize) };
        let needed = count
            .checked_mul(std::mem::size_of::<T>())?
            .checked_add(HEADER_BYTES)?;
        if needed > bytes {
            return None;
        }
        debug_assert_eq!(HEADER_BYTES % std::mem::align_of::<T>(), 0);
        // SAFETY: the `count` entries lie inside `buf` (checked above), start
        // at an offset aligned for the entry type, and every bit pattern is a
        // valid entry (`TableEntry`).
        Some(unsafe {
            std::slice::from_raw_parts(
                (buf.as_ptr() as *const u8).add(HEADER_BYTES) as *const T,
                count,
            )
        })
    }

    /// One process's table read into `buf` (see [`table_entries`]).
    pub(super) fn entries(buf: &[u64]) -> Option<&[ProcessHandleEntry]> {
        table_entries(buf)
    }

    /// The system-wide table read into `buf` (see [`table_entries`]).
    pub(super) fn system_entries(buf: &[u64]) -> Option<&[SystemHandleEntry]> {
        table_entries(buf)
    }

    /// Words for a first read of a table of about `handles` entries (the
    /// owner's live handle count): an eighth more, for the handles it opens
    /// meanwhile, and at least `MIN_ENTRIES`.
    pub(super) fn buffer_words(handles: u64) -> usize {
        let entries = handles.saturating_add(handles / 8).max(MIN_ENTRIES);
        let bytes = usize::try_from(entries)
            .unwrap_or(usize::MAX)
            .saturating_mul(ENTRY_BYTES)
            .saturating_add(HEADER_BYTES);
        bytes.div_ceil(WORD_BYTES)
    }

    /// Words for the next read after one that did not fit: what the kernel
    /// said it needs, with the same margin, and never fewer than twice the
    /// last buffer.
    pub(super) fn grown_buffer_words(last_words: usize, needed_bytes: u32) -> usize {
        let needed = (needed_bytes as usize).div_ceil(WORD_BYTES);
        needed
            .saturating_add(needed / 8)
            .max(last_words.saturating_mul(2))
    }

    /// The handles whose path is resolved: those held without a writer's
    /// rights and, when the File object type is known, of that type only.
    /// Another object type (an event, a key, a thread, a section) is never
    /// a disk file: `GetFileType` answers `FILE_TYPE_UNKNOWN` for it, so
    /// leaving it out changes no result and duplicates nothing.
    pub(super) fn file_handles_to_resolve(
        entries: &[ProcessHandleEntry],
        file_type: Option<u32>,
    ) -> Vec<usize> {
        entries
            .iter()
            .filter(|entry| !grants_writer_access(entry.granted_access))
            .filter(|entry| file_type.is_none_or(|file| entry.object_type_index == file))
            .map(|entry| entry.handle_value)
            .collect()
    }

    /// Whether this handle's path may be resolved without getting in its
    /// owner's way. Resolving duplicates the handle into this process, and
    /// the duplicate keeps the file object open until it is closed: a writer
    /// that patches or replaces the file it has just written is refused with
    /// "Access is denied" meanwhile. uv failed exactly so while EDAMAME ran
    /// on windows-latest ("Failed to update Windows PE resources:
    /// ...\uv-trampoline-NNNN.exe"; in an end-to-end test Hermes' uv
    /// installs failed 3/3 with EDAMAME, succeeded 3/3 without).
    /// Read handles, what the sensitive-file detections need, are still
    /// resolved; writes to sensitive paths are the file monitor's to see.
    pub(super) fn resolvable(entry: &SystemHandleEntry) -> bool {
        !grants_writer_access(entry.granted_access)
    }

    /// The system-wide table bucketed by owning pid.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub(super) struct HandleBuckets {
        /// The handles of each owner that may be resolved ([`resolvable`]).
        pub by_pid: HashMap<u32, Vec<usize>>,
        /// Every handle of each owner, resolvable or not: what the owner's
        /// live handle count is compared with.
        pub handle_counts: HashMap<u32, u64>,
    }

    impl HandleBuckets {
        /// Whether these buckets still hold `pid`'s table as it is now: its
        /// live handle count, when known, equals the number of its entries
        /// here, every handle counted. Compared with the resolvable bucket
        /// instead, every owner holding one handle with a writer's rights
        /// (nearly every process: an event or a key opened with full access
        /// is one) read as changed, and each lookup took a new snapshot.
        pub(super) fn is_current_for(&self, pid: u32, live_handle_count: Option<u64>) -> bool {
            live_handle_count
                .is_none_or(|live| self.handle_counts.get(&pid).copied().unwrap_or(0) == live)
        }
    }

    /// Bucket the system-wide table by owning pid: the handles that are
    /// [`resolvable`], and the count of every handle. An entry whose pid does
    /// not fit 32 bits (none: a Windows pid is a DWORD) is left out.
    pub(super) fn bucket_by_pid(entries: &[SystemHandleEntry]) -> HandleBuckets {
        let mut buckets = HandleBuckets::default();
        for entry in entries {
            let Ok(pid) = u32::try_from(entry.unique_process_id) else {
                continue;
            };
            *buckets.handle_counts.entry(pid).or_default() += 1;
            if resolvable(entry) {
                buckets
                    .by_pid
                    .entry(pid)
                    .or_default()
                    .push(entry.handle_value);
            }
        }
        buckets
    }
}

#[cfg(target_os = "windows")]
mod win_handles {
    //! The handles a process holds, named.
    //!
    //! Each process's own handle table is read when its files are asked for
    //! (`NtQueryInformationProcess(ProcessHandleInformation)`, Windows 8 and
    //! later, [`read_process_table`]): a lookup costs what its process
    //! holds, not what every process holds. Only its file handles are named
    //! (`DuplicateHandle`, `GetFileType`, `GetFinalPathNameByHandleW`); the
    //! File object type is learnt once, from a handle of this process
    //! ([`file_object_type_index`]).
    //!
    //! A system-wide snapshot (`NtQuerySystemInformation(
    //! SystemExtendedHandleInformation)`, full-width pids and handle values)
    //! remains for a process whose table cannot be read that way: this
    //! process may duplicate its handles but not query it, or the query
    //! fails. A process that has exited is not one of them: its table is
    //! gone, the snapshot has nothing for it either ([`TableRead::Exited`]).
    //! The snapshot copies the handle table of EVERY process: a symbolized
    //! xperf profile of the released 1.9.0 posture daemon on a Windows host
    //! (2026-09-19) attributed ~75% of the daemon's CPU to
    //! `ObpCaptureHandleInformation` / `ExpSnapShotHandleTables` /
    //! `ExLockHandleTableEntry` / `KeZeroPages`, and where another process
    //! leaks handles by the million one snapshot costs most of a second. It
    //! is taken at most once per `SNAPSHOT_TTL`, bucketed by owning pid, and
    //! shared by the lookups in that window.
    //!
    //! Handles their owner holds with write, append, delete or ACL-change
    //! rights are never duplicated (see `handle_table::resolvable`).
    //!
    //! A file handle's name is asked on a naming thread and waited for at
    //! most `NAME_QUERY_TIMEOUT` ([`naming`]): the query waits behind any
    //! synchronous I/O pending on the file object, without bound.

    use super::handle_table::{self, DuplicateUse, HandleBuckets, ProcessHandleEntry};
    use super::OpenFilesRead;
    use arc_swap::ArcSwapOption;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    pub(super) type HANDLE = *mut c_void;
    type NTSTATUS = i32;

    const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004_u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC0000023_u32 as i32;
    /// The table query of a process that has exited while something still
    /// holds a handle to it: its handle table is gone.
    const STATUS_PROCESS_IS_TERMINATING: NTSTATUS = 0xC000010A_u32 as i32;
    const STATUS_SUCCESS: NTSTATUS = 0;
    /// `SystemExtendedHandleInformation`: every process's handles, with
    /// full-width pids and handle values.
    const SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS: u32 = 64;
    /// `ProcessHandleInformation`: one process's handle table.
    const PROCESS_HANDLE_INFORMATION_CLASS: u32 = 51;
    /// Reads of one process's table: it can grow between a read that did
    /// not fit and the next.
    const PROCESS_TABLE_READS: usize = 4;
    pub(super) const PROCESS_DUP_HANDLE: u32 = 0x0040;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    pub(super) const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
    pub(super) const FILE_TYPE_DISK: u32 = 0x0001;

    /// How long one system-wide handle snapshot is reused. Long enough to
    /// cover a whole resolver round / sensitive-scan cycle (they iterate
    /// their pids back to back), short enough that a handle opened by a
    /// process is visible within a few seconds.
    pub(super) const SNAPSHOT_TTL: Duration = Duration::from_secs(2);
    /// Snapshot age accepted by the fresh-scan entry points: long enough to
    /// span one detector pass after `begin_fresh_open_files_scan`.
    pub(super) const FRESH_SCAN_SNAPSHOT_MAX_AGE: Duration = Duration::from_secs(5);
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INITIAL_BUF_SIZE: u32 = 1 << 20;
    const MAX_BUF_SIZE: u32 = 512 << 20;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> NTSTATUS;
        fn NtQueryInformationProcess(
            process: HANDLE,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> NTSTATUS;
        fn NtQueryObject(
            handle: HANDLE,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> NTSTATUS;
    }

    /// `ObjectBasicInformation`.
    const OBJECT_BASIC_INFORMATION_CLASS: u32 = 0;

    /// PUBLIC_OBJECT_BASIC_INFORMATION (stable NT ABI, 56 bytes).
    #[repr(C)]
    #[derive(Default)]
    struct ObjectBasicInformation {
        attributes: u32,
        granted_access: u32,
        handle_count: u32,
        pointer_count: u32,
        reserved: [u32; 10],
    }

    /// The access granted to `handle`, a handle of this process, as the
    /// object manager holds it now; `None` when the query fails.
    fn granted_access_of(handle: HANDLE) -> Option<u32> {
        let mut info = ObjectBasicInformation::default();
        let mut returned: u32 = 0;
        let status = unsafe {
            NtQueryObject(
                handle,
                OBJECT_BASIC_INFORMATION_CLASS,
                (&mut info as *mut ObjectBasicInformation).cast(),
                std::mem::size_of::<ObjectBasicInformation>() as u32,
                &mut returned,
            )
        };
        (status == STATUS_SUCCESS).then_some(info.granted_access)
    }

    extern "system" {
        pub(super) fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
        pub(super) fn DuplicateHandle(
            src_proc: HANDLE,
            src: HANDLE,
            dst_proc: HANDLE,
            dst: *mut HANDLE,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
        pub(super) fn GetCurrentProcess() -> HANDLE;
        pub(super) fn CloseHandle(h: HANDLE) -> i32;
        pub(super) fn GetFileType(h: HANDLE) -> u32;
        pub(super) fn GetFinalPathNameByHandleW(
            h: HANDLE,
            buf: *mut u16,
            buf_len: u32,
            flags: u32,
        ) -> u32;
        fn GetProcessHandleCount(h: HANDLE, count: *mut u32) -> i32;
    }

    /// Live handle count of `pid` (one OpenProcess + GetProcessHandleCount).
    pub(super) fn handle_count(pid: u32) -> Option<u64> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut count: u32 = 0;
        let ok = unsafe { GetProcessHandleCount(h, &mut count) };
        unsafe { CloseHandle(h) };
        if ok == 0 {
            None
        } else {
            Some(count as u64)
        }
    }

    /// What reading one process's own handle table gave.
    pub(super) enum TableRead {
        /// The table was read: the paths of its file handles.
        Read(OpenFilesRead),
        /// This process may not duplicate the process's handles (a
        /// protected process, a pid that names no process): nothing can be
        /// named, by any route.
        NoAccess,
        /// It may duplicate them but its table could not be read: the
        /// system-wide snapshot is the route left.
        Unavailable,
        /// The process has exited while something still holds a handle to
        /// it (its parent, this process's own process table): its handle
        /// table is gone, and the snapshot has nothing for it either.
        Exited,
    }

    /// The paths of the file handles `pid` holds, from its own handle table.
    /// `live_handle_count` (its live count, when known) sizes the first read.
    pub(super) fn read_process_table(pid: u32, live_handle_count: Option<u64>) -> TableRead {
        // SAFETY: plain Win32 calls; the handle is closed on every path.
        let process =
            unsafe { OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, 0, pid) };
        if process.is_null() {
            let duplicate_only = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
            if duplicate_only.is_null() {
                return TableRead::NoAccess;
            }
            unsafe { CloseHandle(duplicate_only) };
            return TableRead::Unavailable;
        }
        let read = match query_process_table(process, live_handle_count) {
            Ok(table) => match handle_table::entries(&table) {
                Some(entries) => {
                    let wanted =
                        handle_table::file_handles_to_resolve(entries, file_object_type_index());
                    TableRead::Read(resolve_with(pid, process, wanted))
                }
                None => TableRead::Unavailable,
            },
            Err(STATUS_PROCESS_IS_TERMINATING) => TableRead::Exited,
            Err(_) => TableRead::Unavailable,
        };
        unsafe { CloseHandle(process) };
        read
    }

    /// `process`'s handle table, as `u64` words (see
    /// `handle_table::entries`); the query's status when it fails, and
    /// `STATUS_INFO_LENGTH_MISMATCH` when the table keeps outgrowing the
    /// buffer.
    fn query_process_table(
        process: HANDLE,
        live_handle_count: Option<u64>,
    ) -> Result<Vec<u64>, NTSTATUS> {
        let mut words = handle_table::buffer_words(live_handle_count.unwrap_or(0));
        for _ in 0..PROCESS_TABLE_READS {
            let bytes = words
                .checked_mul(8)
                .and_then(|bytes| u32::try_from(bytes).ok())
                .filter(|bytes| *bytes <= MAX_BUF_SIZE)
                .ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
            let mut table = vec![0u64; words];
            let mut needed: u32 = 0;
            // SAFETY: the buffer is `bytes` long and outlives the call.
            let status = unsafe {
                NtQueryInformationProcess(
                    process,
                    PROCESS_HANDLE_INFORMATION_CLASS,
                    table.as_mut_ptr() as *mut c_void,
                    bytes,
                    &mut needed,
                )
            };
            match status {
                STATUS_SUCCESS => return Ok(table),
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL => {
                    words = handle_table::grown_buffer_words(words, needed);
                }
                failed => return Err(failed),
            }
        }
        Err(STATUS_INFO_LENGTH_MISMATCH)
    }

    /// The object type index of a File object, learnt once from a file
    /// handle of this process found in its own table. `None` when it could
    /// not be learnt: every handle held without a writer's rights is then
    /// named, as before the type was known.
    pub(super) fn file_object_type_index() -> Option<u32> {
        static FILE_TYPE: OnceLock<Option<u32>> = OnceLock::new();
        *FILE_TYPE.get_or_init(|| {
            use std::os::windows::io::AsRawHandle;
            let file = std::env::current_exe()
                .ok()
                .and_then(|exe| std::fs::File::open(exe).ok())
                .or_else(|| std::fs::File::open("NUL").ok())?;
            let own = file.as_raw_handle() as usize;
            // SAFETY: the pseudo-handle of this process needs no closing.
            let table = query_process_table(unsafe { GetCurrentProcess() }, None).ok()?;
            let index = handle_table::entries(&table)?
                .iter()
                .find(|entry| entry.handle_value == own)
                .map(|entry: &ProcessHandleEntry| entry.object_type_index);
            drop(file);
            index
        })
    }

    /// One system-wide snapshot, bucketed by owning pid.
    pub(super) struct HandleSnapshot {
        pub taken_at: Instant,
        pub handles: HandleBuckets,
    }

    static SNAPSHOT: ArcSwapOption<HandleSnapshot> = ArcSwapOption::const_empty();
    /// Size that satisfied the last query; the next query starts from it
    /// instead of re-growing from 1 MiB through several
    /// STATUS_INFO_LENGTH_MISMATCH round trips.
    static LAST_BUF_SIZE: AtomicU32 = AtomicU32::new(INITIAL_BUF_SIZE);
    /// System-wide snapshots taken by this process: a lookup that reads its
    /// own process's table takes none.
    static SNAPSHOTS_TAKEN: AtomicU64 = AtomicU64::new(0);

    #[cfg(test)]
    pub(super) fn snapshots_taken() -> u64 {
        SNAPSHOTS_TAKEN.load(Ordering::SeqCst)
    }

    fn query_handle_table() -> Option<HandleSnapshot> {
        let mut bytes: u32 = LAST_BUF_SIZE.load(Ordering::Relaxed).max(INITIAL_BUF_SIZE);
        let table = loop {
            let mut table = vec![0u64; (bytes as usize).div_ceil(8)];
            let mut needed: u32 = 0;
            // SAFETY: the buffer is at least `bytes` long and outlives the call.
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS,
                    table.as_mut_ptr() as *mut c_void,
                    bytes,
                    &mut needed,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let words = handle_table::grown_buffer_words(table.len(), needed);
                bytes = match words.checked_mul(8).and_then(|b| u32::try_from(b).ok()) {
                    Some(grown) if grown <= MAX_BUF_SIZE => grown,
                    _ => return None,
                };
                continue;
            }
            if status != STATUS_SUCCESS {
                return None;
            }
            break table;
        };
        LAST_BUF_SIZE.store(bytes, Ordering::Relaxed);
        SNAPSHOTS_TAKEN.fetch_add(1, Ordering::SeqCst);
        let entries = handle_table::system_entries(&table)?;
        Some(HandleSnapshot {
            taken_at: Instant::now(),
            handles: handle_table::bucket_by_pid(entries),
        })
    }

    /// Forget the current snapshot so the next lookup queries the kernel.
    pub(super) fn invalidate_snapshot() {
        SNAPSHOT.store(None);
    }

    /// Two callers racing past an expired snapshot may both query; the
    /// second store simply wins. A failed query keeps serving the stale
    /// snapshot (if any) rather than returning nothing.
    /// The current snapshot, refreshed when older than `max_age`
    /// (callers pass `SNAPSHOT_TTL`, or `Duration::ZERO` to force a query).
    pub(super) fn current_snapshot_max_age(max_age: Duration) -> Option<Arc<HandleSnapshot>> {
        if let Some(snap) = SNAPSHOT.load_full() {
            if snap.taken_at.elapsed() < max_age {
                return Some(snap);
            }
        }
        match query_handle_table() {
            Some(fresh) => {
                let fresh = Arc::new(fresh);
                SNAPSHOT.store(Some(fresh.clone()));
                Some(fresh)
            }
            None => SNAPSHOT.load_full(),
        }
    }

    /// Resolve the disk-backed file paths behind `handles` owned by `pid`
    /// (the handles of the system-wide snapshot).
    pub(super) fn resolve_paths(pid: u32, handles: &[usize]) -> OpenFilesRead {
        let proc_handle = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
        if proc_handle.is_null() {
            return OpenFilesRead::default();
        }
        let read = resolve_with(pid, proc_handle, handles.iter().copied());
        unsafe { CloseHandle(proc_handle) };
        read
    }

    /// The disk-backed file paths behind `handles`, held by `owner`, which
    /// `proc_handle` was opened on (with `PROCESS_DUP_HANDLE`), and those of
    /// them no handle may read (`OpenFilesRead::without_read`).
    fn resolve_with(
        owner: u32,
        proc_handle: HANDLE,
        handles: impl IntoIterator<Item = usize>,
    ) -> OpenFilesRead {
        let current = unsafe { GetCurrentProcess() };
        let mut read = OpenFilesRead::default();
        let mut opened: Vec<(String, bool)> = Vec::new();
        // One budget for the name queries of this read: a process whose file
        // answers each query just inside the timeout costs this, not one
        // timeout per handle.
        let deadline = Instant::now() + crate::open_files::NAME_QUERY_PROCESS_BUDGET;

        for handle_value in handles {
            let mut dup: HANDLE = ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    proc_handle,
                    handle_value as HANDLE,
                    current,
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 || dup.is_null() {
                continue;
            }

            // What the duplicate may do, from the duplicate: the handle value
            // may name another object than the snapshot's. The
            // basic information query does not wait on the file.
            let reads_data = match handle_table::duplicate_use(granted_access_of(dup)) {
                DuplicateUse::Close => {
                    unsafe { CloseHandle(dup) };
                    continue;
                }
                DuplicateUse::Name { reads_data } => reads_data,
            };

            // Only disk-backed files are named: GetFileType answers without
            // waiting on the file object, the name query does not (`naming`).
            if unsafe { GetFileType(dup) } != FILE_TYPE_DISK {
                unsafe { CloseHandle(dup) };
                continue;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining < naming::MIN_NAME_QUERY_WAIT {
                // The read's budget is spent: counted, not asked.
                unsafe { CloseHandle(dup) };
                read.unanswered += 1;
                continue;
            }
            let wait = remaining.min(crate::open_files::NAME_QUERY_TIMEOUT);
            match naming::name_of(owner, dup, wait) {
                naming::Name::Answered(Some(path)) => opened.push((path, reads_data)),
                naming::Name::Answered(None) => {}
                naming::Name::Unanswered => read.unanswered += 1,
                naming::Name::Capped => {
                    read.unanswered += 1;
                    read.capped += 1;
                }
            }
        }
        read.without_read = super::paths_without_read(&opened);
        read.paths = opened.into_iter().map(|(path, _)| path).collect();
        read
    }

    /// The path `duplicate` names, without the `\\?\` prefix; `None` for a
    /// name that is not a drive path (a device, a network redirector's own
    /// form) or that could not be read.
    fn final_path(duplicate: HANDLE) -> Option<String> {
        let mut name_buf = [0u16; 1024];
        let len = unsafe { GetFinalPathNameByHandleW(duplicate, name_buf.as_mut_ptr(), 1024, 0) };
        if len == 0 || len as usize >= name_buf.len() {
            return None;
        }
        let raw = String::from_utf16_lossy(&name_buf[..len as usize]);
        let s = raw.strip_prefix("\\\\?\\").unwrap_or(&raw);
        (!s.starts_with('\\')).then(|| s.to_string())
    }

    pub(super) mod naming {
        //! The name query of one file handle, bounded.
        //!
        //! `GetFinalPathNameByHandleW` (as `NtQueryObject` and every other
        //! name query) waits for the file object's lock when the object is
        //! synchronous, and the lock is held for as long as a synchronous
        //! I/O is pending on it: the owner blocked in `LockFileEx` on a
        //! range another handle holds, for one. No query names such an
        //! object without waiting, so the query runs on a naming thread and
        //! its caller waits at most the time it passes (`NAME_QUERY_TIMEOUT`,
        //! less when the read's `NAME_QUERY_PROCESS_BUDGET` is nearly spent).
        //!
        //! - A query not answered in time is given up on: its thread is left
        //!   to finish on its own (it returns when the I/O completes, or when
        //!   the owner exits and the I/O is cancelled), and the caller's next
        //!   query gets a new thread.
        //! - While a given-up query of an owner waits, that owner's other
        //!   disk handles are not asked (`MAX_WAITING_NAME_QUERIES_PER_PROCESS`):
        //!   a process whose file blocks naming hides only its own files.
        //!   Two callers reading the same owner at once can each leave one,
        //!   so an owner holds at most as many waiting threads as there are
        //!   callers.
        //! - Every query takes one of `MAX_NAME_QUERY_THREADS` slots before
        //!   it is sent, in one atomic step, and gives it back when it
        //!   answers or, given up, when its thread returns. With no slot free
        //!   a handle is not asked (`Name::Capped`), whatever its owner.
        //!
        //! Each calling thread keeps one naming thread, which exits with it.

        use super::{CloseHandle, HANDLE};
        use crate::open_files::{MAX_NAME_QUERY_THREADS, MAX_WAITING_NAME_QUERIES_PER_PROCESS};
        use once_cell::sync::Lazy;
        use std::cell::RefCell;
        use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::time::Duration;
        use undeadlock::CustomDashMap;

        /// A query is not sent with less time than this to wait for it.
        pub(in crate::open_files) const MIN_NAME_QUERY_WAIT: Duration = Duration::from_millis(50);

        const IN_FLIGHT: u8 = 0;
        const ANSWERED: u8 = 1;
        const ABANDONED: u8 = 2;

        /// Slots taken: queries in flight, and given-up queries still waiting.
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        /// Given-up queries still waiting.
        static WAITING: AtomicUsize = AtomicUsize::new(0);
        /// Queries given up on, over the process's life.
        static ABANDONED_TOTAL: AtomicU64 = AtomicU64::new(0);
        /// Handles not asked for want of a slot, over the process's life.
        static CAPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
        static NEXT_QUERY: AtomicU64 = AtomicU64::new(0);
        /// The given-up queries still waiting (query id, owner pid). At most
        /// `MAX_NAME_QUERY_THREADS` entries.
        static WAITED_ON: Lazy<CustomDashMap<u64, u32>> =
            Lazy::new(|| CustomDashMap::new("open_files_name_queries_waiting"));

        /// The slot ceiling in force; tests lower it to reach it with a few
        /// processes.
        #[cfg(test)]
        pub(in crate::open_files) static CEILING_FOR_TESTS: AtomicUsize = AtomicUsize::new(0);

        fn ceiling() -> usize {
            #[cfg(test)]
            {
                let lowered = CEILING_FOR_TESTS.load(Ordering::SeqCst);
                if lowered > 0 {
                    return lowered;
                }
            }
            MAX_NAME_QUERY_THREADS
        }

        pub(crate) fn waiting() -> usize {
            WAITING.load(Ordering::SeqCst)
        }

        pub(crate) fn abandoned_total() -> u64 {
            ABANDONED_TOTAL.load(Ordering::SeqCst)
        }

        pub(crate) fn capped_total() -> u64 {
            CAPPED_TOTAL.load(Ordering::SeqCst)
        }

        /// Take a slot if one is free: the check and the count are one step.
        pub(super) fn take_slot() -> bool {
            // An explicit compare-and-swap loop: `fetch_update` is deprecated
            // in newer toolchains, and this form builds the same on every one.
            let mut taken = SLOTS.load(Ordering::SeqCst);
            loop {
                if taken >= ceiling() {
                    return false;
                }
                match SLOTS.compare_exchange_weak(
                    taken,
                    taken + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return true,
                    Err(actual) => taken = actual,
                }
            }
        }

        pub(super) fn give_slot() {
            SLOTS.fetch_sub(1, Ordering::SeqCst);
        }

        /// Slots taken now.
        #[cfg(test)]
        pub(super) fn slots_taken() -> usize {
            SLOTS.load(Ordering::SeqCst)
        }

        /// The given-up queries of `owner` still waiting.
        fn waiting_for(owner: u32) -> usize {
            WAITED_ON
                .iter()
                .filter(|entry| *entry.value() == owner)
                .count()
        }

        /// What one name query gave.
        pub(in crate::open_files) enum Name {
            /// The query answered: the path, or `None` for no drive path.
            Answered(Option<String>),
            /// It did not answer in time, or was not asked because a query of
            /// its owner waits.
            Unanswered,
            /// Not asked: every slot was taken.
            Capped,
        }

        struct Request {
            duplicate: usize,
            id: u64,
            state: Arc<AtomicU8>,
        }

        struct Namer {
            requests: mpsc::Sender<Request>,
            answers: mpsc::Receiver<Option<String>>,
        }

        thread_local! {
            static NAMER: RefCell<Option<Namer>> = const { RefCell::new(None) };
        }

        fn spawn_namer() -> Option<Namer> {
            let (requests, incoming) = mpsc::channel::<Request>();
            let (answer, answers) = mpsc::channel::<Option<String>>();
            std::thread::Builder::new()
                .name("open-files-naming".to_string())
                .spawn(move || {
                    for request in incoming {
                        let name = super::final_path(request.duplicate as HANDLE);
                        // SAFETY: the duplicate is this thread's to close.
                        unsafe { CloseHandle(request.duplicate as HANDLE) };
                        let answered = request
                            .state
                            .compare_exchange(
                                IN_FLIGHT,
                                ANSWERED,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_ok();
                        if !answered {
                            // Its caller gave up on it: this thread is
                            // replaced already, and gives back what the query
                            // held.
                            WAITED_ON.remove(&request.id);
                            WAITING.fetch_sub(1, Ordering::SeqCst);
                            give_slot();
                            return;
                        }
                        if answer.send(name).is_err() {
                            return;
                        }
                    }
                })
                .ok()?;
            Some(Namer { requests, answers })
        }

        /// The name of `duplicate`, a duplicate of one of `owner`'s handles,
        /// waited for at most `wait`; the duplicate is closed in every case.
        pub(in crate::open_files) fn name_of(
            owner: u32,
            duplicate: HANDLE,
            wait: Duration,
        ) -> Name {
            if waiting_for(owner) >= MAX_WAITING_NAME_QUERIES_PER_PROCESS {
                // SAFETY: the duplicate is ours and is not used again.
                unsafe { CloseHandle(duplicate) };
                return Name::Unanswered;
            }
            if !take_slot() {
                unsafe { CloseHandle(duplicate) };
                CAPPED_TOTAL.fetch_add(1, Ordering::SeqCst);
                return Name::Capped;
            }
            NAMER.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = spawn_namer();
                }
                let Some(namer) = slot.as_ref() else {
                    give_slot();
                    unsafe { CloseHandle(duplicate) };
                    return Name::Unanswered;
                };
                let state = Arc::new(AtomicU8::new(IN_FLIGHT));
                let id = NEXT_QUERY.fetch_add(1, Ordering::SeqCst);
                let request = Request {
                    duplicate: duplicate as usize,
                    id,
                    state: state.clone(),
                };
                if let Err(mpsc::SendError(request)) = namer.requests.send(request) {
                    // The naming thread is gone: the next query starts one.
                    *slot = None;
                    give_slot();
                    unsafe { CloseHandle(request.duplicate as HANDLE) };
                    return Name::Unanswered;
                }
                match namer.answers.recv_timeout(wait) {
                    Ok(name) => {
                        give_slot();
                        Name::Answered(name)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        // Counted and recorded before the thread can see it
                        // given up on, so that its release follows.
                        WAITING.fetch_add(1, Ordering::SeqCst);
                        WAITED_ON.insert(id, owner);
                        let given_up = state
                            .compare_exchange(
                                IN_FLIGHT,
                                ABANDONED,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_ok();
                        if given_up {
                            // The slot stays taken until the thread returns.
                            ABANDONED_TOTAL.fetch_add(1, Ordering::SeqCst);
                            *slot = None;
                            Name::Unanswered
                        } else {
                            // It answered in the meantime.
                            WAITED_ON.remove(&id);
                            WAITING.fetch_sub(1, Ordering::SeqCst);
                            give_slot();
                            match namer.answers.recv() {
                                Ok(name) => Name::Answered(name),
                                Err(_) => {
                                    *slot = None;
                                    Name::Unanswered
                                }
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        // The thread is gone without answering: its slot with it.
                        *slot = None;
                        give_slot();
                        Name::Unanswered
                    }
                }
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn held_sentinel(name: &str) -> (std::path::PathBuf, std::fs::File) {
            let dir = std::env::temp_dir().join(format!(
                "flodbadd-process-table-{}-{name}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("sentinel.txt");
            std::fs::write(&path, b"held").unwrap();
            let file = std::fs::File::open(&path).unwrap();
            (path, file)
        }

        /// A copy of `file`'s handle whose value satisfies `wanted`, the
        /// copies tried on the way closed. Handle values come from the
        /// process's free list, which other tests' handles fill and drain.
        fn copy_with_value(file: &std::fs::File, wanted: impl Fn(usize) -> bool) -> Option<HANDLE> {
            use std::os::windows::io::AsRawHandle;
            let current = unsafe { GetCurrentProcess() };
            let mut tried: Vec<HANDLE> = Vec::new();
            let mut found = None;
            for _ in 0..40_000 {
                let mut copy: HANDLE = ptr::null_mut();
                let ok = unsafe {
                    DuplicateHandle(
                        current,
                        file.as_raw_handle() as HANDLE,
                        current,
                        &mut copy,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    )
                };
                if ok == 0 || copy.is_null() {
                    break;
                }
                if wanted(copy as usize) {
                    found = Some(copy);
                    break;
                }
                tried.push(copy);
            }
            for copy in tried {
                unsafe { CloseHandle(copy) };
            }
            found
        }

        fn names(paths: &[String], path: &std::path::Path) -> bool {
            let canonical = path.canonicalize().unwrap();
            let canonical = canonical.to_string_lossy();
            let canonical = canonical.trim_start_matches("\\\\?\\");
            paths.iter().any(|p| p == canonical)
        }

        /// This process's own table is readable, a file it holds for reading
        /// is named, one it holds for writing is not (it is never
        /// duplicated), and the File object type is known.
        #[test]
        fn the_process_table_names_what_the_process_holds_for_reading() {
            assert!(file_object_type_index().is_some());
            let (read_path, read_handle) = held_sentinel("read");
            let write_path = read_path.with_file_name("written.txt");
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&write_path)
                .unwrap();
            let me = std::process::id();
            let TableRead::Read(OpenFilesRead { paths, .. }) =
                read_process_table(me, handle_count(me))
            else {
                panic!("this process's table is readable");
            };
            assert!(names(&paths, &read_path), "{paths:?}");
            assert!(!names(&paths, &write_path), "{paths:?}");
            drop((read_handle, written));
            let _ = std::fs::remove_dir_all(read_path.parent().unwrap());
        }

        /// A file this process holds through a handle opened
        /// with FILE_READ_ATTRIBUTES only is named, and listed as held
        /// without read (`OpenFilesRead::without_read`); a file it holds for
        /// reading is not listed there, nor one held both ways. Written for
        /// Windows; not run on Windows at the time of writing.
        #[test]
        fn a_handle_without_read_data_names_its_file_as_held_without_read() {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_READ_ATTRIBUTES: u32 = 0x0080;
            let (read_path, read_handle) = held_sentinel("read-data");
            let attributes_path = read_path.with_file_name("attributes.txt");
            std::fs::write(&attributes_path, b"attributes").unwrap();
            let attributes_only = std::fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .open(&attributes_path)
                .unwrap();
            // The read sentinel is also held through an attributes-only
            // handle: a path held for reading through any handle is read.
            let second = std::fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .open(&read_path)
                .unwrap();
            let me = std::process::id();
            let TableRead::Read(OpenFilesRead {
                paths,
                without_read,
                ..
            }) = read_process_table(me, handle_count(me))
            else {
                panic!("this process's table is readable");
            };
            drop((read_handle, attributes_only, second));
            let seen = (
                names(&paths, &attributes_path),
                names(&without_read, &attributes_path),
                names(&paths, &read_path),
                names(&without_read, &read_path),
            );
            let _ = std::fs::remove_dir_all(read_path.parent().unwrap());
            assert_eq!(
                seen,
                (true, true, true, false),
                "{paths:?} {without_read:?}"
            );
        }

        /// A handle value above 0xFFFF is read in full from the process's
        /// table: the system-wide table keeps only its low 16 bits, which
        /// name another handle of the process, or none. Serial with the
        /// test below, whose snapshot route needs 16-bit handle values.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_handle_value_above_sixteen_bits_is_named() {
            extern "system" {
                fn CreateEventW(
                    attributes: *mut c_void,
                    manual_reset: i32,
                    initial_state: i32,
                    name: *const u16,
                ) -> HANDLE;
            }
            // 20,000 handles push the next ones past 0xFFFF (handle values
            // are multiples of four). The file is then held only through a
            // copy whose value is above it: another test closing a handle
            // meanwhile can give a new handle a low value.
            let events: Vec<HANDLE> = (0..20_000)
                .map(|_| unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) })
                .filter(|handle| !handle.is_null())
                .collect();
            let (path, held) = held_sentinel("wide");
            let wide = copy_with_value(&held, |value| value > 0xFFFF);
            drop(held);
            let wide = wide.expect("a handle value above 0xFFFF");
            let me = std::process::id();
            let read = read_process_table(me, handle_count(me));
            unsafe { CloseHandle(wide) };
            for event in &events {
                unsafe { CloseHandle(*event) };
            }
            let TableRead::Read(OpenFilesRead { paths, .. }) = read else {
                panic!("this process's table is readable");
            };
            let named = names(&paths, &path);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(named, "{paths:?}");
        }

        /// The two routes name the same files: a file held for reading is
        /// named by this process's table and by the system-wide snapshot,
        /// whatever this process's pid and the handle's value (the snapshot
        /// keeps both full width).
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn the_process_table_and_the_snapshot_name_the_same_held_file() {
            let (path, held) = held_sentinel("routes");
            let me = std::process::id();
            let TableRead::Read(OpenFilesRead {
                paths: from_table, ..
            }) = read_process_table(me, handle_count(me))
            else {
                panic!("this process's table is readable");
            };
            let snapshot = current_snapshot_max_age(Duration::ZERO).expect("handle snapshot");
            let from_snapshot = snapshot
                .handles
                .by_pid
                .get(&me)
                .map(|handles| resolve_paths(me, handles).paths)
                .unwrap_or_default();
            drop(held);
            assert!(names(&from_table, &path), "{from_table:?}");
            assert!(names(&from_snapshot, &path), "{from_snapshot:?}");
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }

        /// A pid that names no process has no table and no handle to name.
        #[test]
        fn a_pid_without_a_process_is_not_readable() {
            assert!(matches!(
                read_process_table(4_000_000, None),
                TableRead::NoAccess
            ));
        }

        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn snapshot_is_shared_within_ttl() {
            // Two consecutive lookups must observe the same snapshot instance
            // (the whole point: one NtQuerySystemInformation per TTL window).
            let a = current_snapshot_max_age(SNAPSHOT_TTL).expect("handle snapshot");
            let b = current_snapshot_max_age(SNAPSHOT_TTL).expect("handle snapshot");
            assert!(Arc::ptr_eq(&a, &b));
            // Our own process is in the table, under its full pid.
            assert!(a.handles.by_pid.contains_key(&std::process::id()));
        }

        /// A process this one can read is named from its own table: the
        /// public fresh lookup takes no system-wide snapshot for it.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_readable_process_is_named_without_a_system_wide_snapshot() {
            let (path, held) = held_sentinel("no-snapshot");
            let before = snapshots_taken();
            let paths = super::super::get_open_file_paths_fresh(std::process::id());
            let after = snapshots_taken();
            drop(held);
            let named = names(&paths, &path);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(named, "{paths:?}");
            assert_eq!(before, after, "a system-wide snapshot was taken");
        }

        /// A process that has exited while this one still holds a handle to
        /// it (the `Child` below) opens, but its handle table is gone: it is
        /// read as exited, without a system-wide snapshot.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn an_exited_process_is_not_sent_to_the_snapshot() {
            let mut child = std::process::Command::new("cmd")
                .args(["/c", "exit"])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            let pid = child.id();
            assert!(matches!(
                read_process_table(pid, handle_count(pid)),
                TableRead::Exited
            ));
            let before = snapshots_taken();
            let paths = super::super::get_open_file_paths_fresh(pid);
            let after = snapshots_taken();
            drop(child);
            assert!(paths.is_empty(), "{paths:?}");
            assert_eq!(before, after, "a system-wide snapshot was taken");
        }

        /// The public fresh lookup (the one the helper's batch calls) names a
        /// file held only through a handle value above 0xFFFF.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn the_fresh_lookup_names_a_wide_handle() {
            extern "system" {
                fn CreateEventW(a: *mut c_void, m: i32, i: i32, n: *const u16) -> HANDLE;
            }
            let events: Vec<HANDLE> = (0..20_000)
                .map(|_| unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) })
                .filter(|h| !h.is_null())
                .collect();
            let (path, held) = held_sentinel("fresh-wide");
            let wide = copy_with_value(&held, |value| value > 0xFFFF);
            drop(held);
            let wide = wide.expect("a handle value above 0xFFFF");
            let paths = super::super::get_open_file_paths_fresh(std::process::id());
            unsafe { CloseHandle(wide) };
            for event in &events {
                unsafe { CloseHandle(*event) };
            }
            let named = names(&paths, &path);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(named, "{paths:?}");
        }

        /// A lookup of this process while one of its handles waits in a
        /// synchronous `LockFileEx` returns.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_pending_synchronous_lock_does_not_block_the_lookup() {
            use std::os::windows::io::AsRawHandle;
            extern "system" {
                fn LockFileEx(
                    h: HANDLE,
                    f: u32,
                    r: u32,
                    lo: u32,
                    hi: u32,
                    ov: *mut [usize; 4],
                ) -> i32;
            }
            let (path, h1) = held_sentinel("pending-lock");
            let h2 = std::fs::File::open(&path).unwrap(); // synchronous, read
            let mut ov = [0usize; 4];
            assert_ne!(
                unsafe { LockFileEx(h1.as_raw_handle() as HANDLE, 2, 0, !0, !0, &mut ov) },
                0
            );
            let raw = h2.as_raw_handle() as usize;
            std::thread::spawn(move || {
                let mut ov = [0usize; 4];
                unsafe { LockFileEx(raw as HANDLE, 2, 0, !0, !0, &mut ov) }; // blocks
            });
            std::thread::sleep(Duration::from_millis(300));
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                tx.send(super::super::get_open_file_paths_fresh(std::process::id()))
            });
            assert!(
                rx.recv_timeout(Duration::from_secs(5)).is_ok(),
                "the lookup blocked"
            );
            drop((h1, h2));
            // The given-up query returns once the lock is released: the next
            // test starts with no query waiting.
            let returned = (0..100).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                crate::open_files::name_queries_waiting() == 0
            });
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(returned, "the given-up query did not return");
        }

        /// Child mode of the test below: with `FLODBADD_LOCK_WAIT_CHILD` set
        /// to a file, hold it locked through one handle, wait in a
        /// synchronous `LockFileEx` on it through another, keep
        /// `FLODBADD_LOCK_WAIT_OTHER` open for reading, print a ready token,
        /// and return when stdin closes. Without the variable it does
        /// nothing.
        #[test]
        #[ignore]
        fn lock_wait_child() {
            use std::io::{BufRead, Write};
            use std::os::windows::io::AsRawHandle;
            extern "system" {
                fn LockFileEx(
                    handle: HANDLE,
                    flags: u32,
                    reserved: u32,
                    low: u32,
                    high: u32,
                    overlapped: *mut [usize; 4],
                ) -> i32;
            }
            const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
            let Ok(path) = std::env::var("FLODBADD_LOCK_WAIT_CHILD") else {
                return;
            };
            // The other file's handle has to come before the waiting one, to
            // be named before the read gives up on this process. Windows
            // gives a freed handle value again, so the order of the opens
            // does not order the values.
            let other = std::env::var("FLODBADD_LOCK_WAIT_OTHER").unwrap();
            let other = std::fs::File::open(other).unwrap();
            let holder = std::fs::File::open(&path).unwrap();
            let mut below = Vec::new();
            let waiter = loop {
                let opened = std::fs::File::open(&path).unwrap(); // synchronous, read
                if opened.as_raw_handle() as usize > other.as_raw_handle() as usize {
                    break opened;
                }
                below.push(opened);
            };
            let mut overlapped = [0usize; 4];
            let holder_handle = holder.as_raw_handle() as HANDLE;
            assert_ne!(
                unsafe {
                    LockFileEx(
                        holder_handle,
                        LOCKFILE_EXCLUSIVE_LOCK,
                        0,
                        !0,
                        !0,
                        &mut overlapped,
                    )
                },
                0
            );
            let raw = waiter.as_raw_handle() as usize;
            std::thread::spawn(move || {
                let mut overlapped = [0usize; 4];
                unsafe {
                    LockFileEx(
                        raw as HANDLE,
                        LOCKFILE_EXCLUSIVE_LOCK,
                        0,
                        !0,
                        !0,
                        &mut overlapped,
                    )
                };
            });
            std::thread::sleep(Duration::from_millis(300));
            // libtest prints "test <name> ... " before the test runs: the
            // token ends that line rather than starting one.
            println!("flodbadd-lock-wait-ready");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            drop((holder, waiter, other, below));
        }

        /// A process waiting in a synchronous `LockFileEx` on a file it holds
        /// (the range is locked through its other handle): its lookup gives
        /// up on the waiting handle after `NAME_QUERY_TIMEOUT`, counts it
        /// unanswered and names what came before it; the next lookup asks
        /// none of its handles while that query waits; once the process
        /// exits (its I/O cancelled) the given-up query returns and its
        /// thread leaves.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_handle_waiting_on_a_lock_is_reported_unanswered_once_timed_out() {
            use crate::open_files::{
                name_queries_abandoned_total, name_queries_waiting, NAME_QUERY_TIMEOUT,
            };
            use std::io::BufRead;
            let (path, held) = held_sentinel("lock-wait");
            let (other_path, other) = held_sentinel("lock-wait-other");
            drop((held, other));
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "open_files::win_handles::tests::lock_wait_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("FLODBADD_LOCK_WAIT_CHILD", &path)
                .env("FLODBADD_LOCK_WAIT_OTHER", &other_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("child");
            let stdout = child.stdout.take().unwrap();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut lines = std::io::BufReader::new(stdout)
                    .lines()
                    .map_while(Result::ok);
                let ready = lines
                    .by_ref()
                    .any(|line| line.contains("flodbadd-lock-wait-ready"));
                let _ = ready_tx.send(ready);
                // Read to the end: a closed pipe would fail the child's
                // last lines.
                lines.for_each(drop);
            });
            let ready = ready_rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or(false);
            let pid = child.id();
            let waiting_before = name_queries_waiting();
            let abandoned_before = name_queries_abandoned_total();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let started = Instant::now();
                let first = super::super::read_open_files_fresh(pid);
                let first_took = started.elapsed();
                let waiting_between = name_queries_waiting();
                let started = Instant::now();
                let second = super::super::read_open_files_fresh(pid);
                let _ = tx.send((
                    first,
                    first_took,
                    waiting_between,
                    second,
                    started.elapsed(),
                ));
            });
            let answer = rx.recv_timeout(Duration::from_secs(10));
            let other_named = answer
                .as_ref()
                .is_ok_and(|(first, ..)| names(&first.paths, &other_path));
            // The child exits when its stdin closes; its pending LockFileEx is
            // cancelled with it, and the given-up name query returns.
            drop(child.stdin.take());
            let _ = child.wait();
            let released = (0..100).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                name_queries_waiting() <= waiting_before
            });
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            let _ = std::fs::remove_dir_all(other_path.parent().unwrap());

            assert!(ready, "the child did not start waiting");
            let (first, first_took, waiting_between, second, second_took) =
                answer.expect("the lookup blocked");
            assert!(first.unanswered >= 1, "{first:?}");
            assert!(first_took >= NAME_QUERY_TIMEOUT, "{first_took:?}");
            assert!(first_took < NAME_QUERY_TIMEOUT * 3, "{first_took:?}");
            assert!(other_named, "the rest is named: {first:?}");
            assert_eq!(waiting_between, waiting_before + 1);
            assert_eq!(name_queries_abandoned_total(), abandoned_before + 1);
            assert!(second.unanswered >= 1, "{second:?}");
            assert!(
                second_took < NAME_QUERY_TIMEOUT / 2,
                "the waited-on handle was asked again: {second_took:?}"
            );
            assert!(released, "the given-up query returned and its thread left");
        }

        /// Child of the probes below. `REVIEW2_MODE`:
        /// - `plain`: hold `REVIEW2_FILE` for reading;
        /// - `lockdups`: hold `REVIEW2_FILE` locked through one handle, wait in a
        ///   synchronous `LockFileEx` on it through another, and keep
        ///   `REVIEW2_DUPS` duplicates of the waiting handle;
        /// - `slow`: as `lockdups`, but the waiting handle's lock is granted and
        ///   released every `REVIEW2_PERIOD_MS` (the holder releases and takes
        ///   the range again), so a name query on it waits up to the period.
        ///   Between two waits nothing holds the file object and queries
        ///   answer at once: both threads run at the highest priority, so
        ///   that a busy machine does not make that gap long enough for a
        ///   read to go through every handle in it.
        ///
        /// Prints a ready token, returns when stdin closes.
        #[test]
        #[ignore]
        fn naming_child() {
            use std::io::{BufRead, Write};
            use std::os::windows::io::AsRawHandle;
            extern "system" {
                fn LockFileEx(
                    h: HANDLE,
                    f: u32,
                    r: u32,
                    lo: u32,
                    hi: u32,
                    ov: *mut [usize; 4],
                ) -> i32;
                fn UnlockFileEx(h: HANDLE, r: u32, lo: u32, hi: u32, ov: *mut [usize; 4]) -> i32;
                fn GetCurrentThread() -> HANDLE;
                fn SetThreadPriority(thread: HANDLE, priority: i32) -> i32;
            }
            // THREAD_PRIORITY_TIME_CRITICAL.
            let at_once = || assert_ne!(unsafe { SetThreadPriority(GetCurrentThread(), 15) }, 0);
            let Ok(mode) = std::env::var("REVIEW2_MODE") else {
                return;
            };
            let path = std::env::var("REVIEW2_FILE").unwrap();
            let dups: usize = std::env::var("REVIEW2_DUPS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let period: u64 = std::env::var("REVIEW2_PERIOD_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900);
            let mut keep: Vec<std::fs::File> = Vec::new();
            let mut copies: Vec<HANDLE> = Vec::new();
            let holder = std::fs::File::open(&path).unwrap();
            let waiter = std::fs::File::open(&path).unwrap();
            if mode == "plain" {
                keep.push(holder);
            } else {
                let h = holder.as_raw_handle() as usize;
                let w = waiter.as_raw_handle() as usize;
                let current = unsafe { GetCurrentProcess() };
                for _ in 0..dups {
                    let mut copy: HANDLE = ptr::null_mut();
                    unsafe {
                        DuplicateHandle(
                            current,
                            w as HANDLE,
                            current,
                            &mut copy,
                            0,
                            0,
                            DUPLICATE_SAME_ACCESS,
                        )
                    };
                    copies.push(copy);
                }
                if mode == "lockdups" {
                    let mut ov = [0usize; 4];
                    assert_ne!(unsafe { LockFileEx(h as HANDLE, 2, 0, !0, !0, &mut ov) }, 0);
                    std::thread::spawn(move || {
                        let mut ov = [0usize; 4];
                        unsafe { LockFileEx(w as HANDLE, 2, 0, !0, !0, &mut ov) };
                    });
                } else {
                    std::thread::spawn(move || {
                        at_once();
                        loop {
                            let mut ov = [0usize; 4];
                            unsafe { LockFileEx(h as HANDLE, 2, 0, !0, !0, &mut ov) };
                            std::thread::sleep(Duration::from_millis(period));
                            let mut ov = [0usize; 4];
                            unsafe { UnlockFileEx(h as HANDLE, 0, !0, !0, &mut ov) };
                        }
                    });
                    std::thread::sleep(Duration::from_millis(50));
                    std::thread::spawn(move || {
                        at_once();
                        loop {
                            let mut ov = [0usize; 4];
                            unsafe { LockFileEx(w as HANDLE, 2, 0, !0, !0, &mut ov) };
                            let mut ov = [0usize; 4];
                            unsafe { UnlockFileEx(w as HANDLE, 0, !0, !0, &mut ov) };
                        }
                    });
                }
                keep.push(holder);
                keep.push(waiter);
            }
            std::thread::sleep(Duration::from_millis(300));
            println!("naming-child-ready");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            for c in copies {
                unsafe { CloseHandle(c) };
            }
            drop(keep);
            std::process::exit(0);
        }

        fn naming_spawn(
            mode: &str,
            path: &std::path::Path,
            dups: usize,
        ) -> Option<std::process::Child> {
            naming_spawn_with_period(mode, path, dups, 900)
        }

        fn naming_spawn_with_period(
            mode: &str,
            path: &std::path::Path,
            dups: usize,
            period_ms: u64,
        ) -> Option<std::process::Child> {
            use std::io::BufRead;
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "open_files::win_handles::tests::naming_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("REVIEW2_MODE", mode)
                .env("REVIEW2_FILE", path)
                .env("REVIEW2_DUPS", dups.to_string())
                .env("REVIEW2_PERIOD_MS", period_ms.to_string())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .ok()?;
            let stdout = child.stdout.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut lines = std::io::BufReader::new(stdout)
                    .lines()
                    .map_while(Result::ok);
                let ready = lines
                    .by_ref()
                    .any(|line| line.contains("naming-child-ready"));
                let _ = tx.send(ready);
                // Read to the end: a closed pipe would fail the child's
                // last lines.
                lines.for_each(drop);
            });
            if rx.recv_timeout(Duration::from_secs(30)).unwrap_or(false) {
                Some(child)
            } else {
                let _ = child.kill();
                None
            }
        }

        fn naming_stop(mut child: std::process::Child) {
            drop(child.stdin.take());
            let _ = child.wait();
        }

        fn naming_read_bounded(pid: u32) -> Option<(crate::open_files::OpenFilesRead, Duration)> {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let started = Instant::now();
                let read = super::super::read_open_files_fresh(pid);
                let _ = tx.send((read, started.elapsed()));
            });
            rx.recv_timeout(Duration::from_secs(60)).ok()
        }

        fn naming_wait_released(waiting_before: usize) -> bool {
            (0..200).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                crate::open_files::name_queries_waiting() <= waiting_before
            })
        }

        /// One process whose waiting file object is reachable through six
        /// handles: one query waits (`MAX_WAITING_NAME_QUERIES_PER_PROCESS`),
        /// the process's other handles are not asked, and the read takes one
        /// timeout.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn naming_the_cap_bounds_the_waiting_queries() {
            use crate::open_files::{
                name_queries_waiting, MAX_WAITING_NAME_QUERIES_PER_PROCESS, NAME_QUERY_TIMEOUT,
            };
            let (path, held) = held_sentinel("naming-cap");
            drop(held);
            let before = name_queries_waiting();
            let child = naming_spawn("lockdups", &path, 5).expect("child");
            let read = naming_read_bounded(child.id());
            let waiting = name_queries_waiting();
            naming_stop(child);
            let released = naming_wait_released(before);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            let (read, took) = read.expect("the lookup blocked");
            assert!(read.unanswered >= 6, "{read:?}");
            assert_eq!(
                waiting,
                before + MAX_WAITING_NAME_QUERIES_PER_PROCESS,
                "waiting"
            );
            assert!(
                took < NAME_QUERY_TIMEOUT * (MAX_WAITING_NAME_QUERIES_PER_PROCESS as u32 + 1),
                "{took:?}"
            );
            assert!(released, "the given-up queries returned");
        }

        /// While one process's query waits, another process's file is still
        /// named.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn naming_a_waiting_process_does_not_blind_another() {
            use crate::open_files::name_queries_waiting;
            let (locked, held) = held_sentinel("naming-blind-locked");
            drop(held);
            let (plain, held) = held_sentinel("naming-blind-plain");
            drop(held);
            let before = name_queries_waiting();
            let attacker = naming_spawn("lockdups", &locked, 5).expect("attacker");
            let bystander = naming_spawn("plain", &plain, 0).expect("bystander");
            let _ = naming_read_bounded(attacker.id());
            let read = naming_read_bounded(bystander.id());
            let named = read
                .as_ref()
                .is_some_and(|(read, _)| names(&read.paths, &plain));
            naming_stop(attacker);
            naming_stop(bystander);
            let released = naming_wait_released(before);
            let _ = std::fs::remove_dir_all(locked.parent().unwrap());
            let _ = std::fs::remove_dir_all(plain.parent().unwrap());
            let (read, _) = read.expect("the lookup blocked");
            assert!(released, "the given-up queries returned");
            assert!(named, "the bystander's file went unnamed: {read:?}");
        }

        /// A file object whose pending lock is granted every 0.9 s, through
        /// nine handles: every query answers just inside its timeout, and the
        /// read of that one process stays within its budget.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn naming_a_slow_answering_process_is_read_within_a_bound() {
            use crate::open_files::{name_queries_waiting, NAME_QUERY_TIMEOUT};
            let (path, held) = held_sentinel("naming-slow");
            drop(held);
            let before = name_queries_waiting();
            let child = naming_spawn("slow", &path, 8).expect("child");
            let read = naming_read_bounded(child.id());
            naming_stop(child);
            let released = naming_wait_released(before);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            let (read, took) = read.expect("the lookup blocked");
            assert!(released);
            assert!(
                took < NAME_QUERY_TIMEOUT * 3,
                "one process took {took:?}: {read:?}"
            );
        }

        /// Lowers the slot ceiling for a test, and restores it when dropped
        /// (a failing assertion included).
        struct LoweredCeiling;

        impl LoweredCeiling {
            fn to(slots: usize) -> Self {
                naming::CEILING_FOR_TESTS.store(slots, std::sync::atomic::Ordering::SeqCst);
                LoweredCeiling
            }
        }

        impl Drop for LoweredCeiling {
            fn drop(&mut self) {
                naming::CEILING_FOR_TESTS.store(0, std::sync::atomic::Ordering::SeqCst);
            }
        }

        /// With every slot taken by a waiting query, another process's handles
        /// are not asked: its read says so (`capped`) and the count moves;
        /// once the query returns, that process is named again.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn the_host_ceiling_stops_naming_and_is_counted() {
            use crate::open_files::{name_queries_capped_total, name_queries_waiting};
            let (locked, held) = held_sentinel("ceiling-locked");
            drop(held);
            let (plain, held) = held_sentinel("ceiling-plain");
            drop(held);
            let before = name_queries_waiting();
            let attacker = naming_spawn("lockdups", &locked, 0).expect("attacker");
            let bystander = naming_spawn("plain", &plain, 0).expect("bystander");
            let (blocked, capped_before, capped_after) = {
                let _ceiling = LoweredCeiling::to(before + 1);
                let _ = naming_read_bounded(attacker.id());
                let capped_before = name_queries_capped_total();
                let blocked = naming_read_bounded(bystander.id());
                (blocked, capped_before, name_queries_capped_total())
            };
            naming_stop(attacker);
            let released = naming_wait_released(before);
            let named_after = naming_read_bounded(bystander.id())
                .is_some_and(|(read, _)| names(&read.paths, &plain));
            naming_stop(bystander);
            let _ = std::fs::remove_dir_all(locked.parent().unwrap());
            let _ = std::fs::remove_dir_all(plain.parent().unwrap());
            let (blocked, _) = blocked.expect("the lookup blocked");
            assert!(blocked.paths.is_empty(), "{blocked:?}");
            assert!(
                blocked.capped >= 1 && blocked.unanswered >= blocked.capped,
                "{blocked:?}"
            );
            assert!(
                capped_after > capped_before,
                "{capped_before} {capped_after}"
            );
            assert!(released, "the given-up query returned");
            assert!(named_after, "named again once a slot is free");
        }

        /// Callers that read at once never hold more slots than the ceiling:
        /// the check and the count are one step. Four waiting processes read
        /// together under a ceiling of two leave two queries waiting.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn concurrent_callers_never_exceed_the_ceiling() {
            use crate::open_files::name_queries_waiting;
            let before = name_queries_waiting();
            let mut dirs = Vec::new();
            let mut children = Vec::new();
            for i in 0..4 {
                let (path, held) = held_sentinel(&format!("ceiling-race-{i}"));
                drop(held);
                children.push(naming_spawn("lockdups", &path, 0).expect("child"));
                dirs.push(path);
            }
            let reads: Vec<Option<(crate::open_files::OpenFilesRead, Duration)>> = {
                let _ceiling = LoweredCeiling::to(before + 2);
                let start = Arc::new(std::sync::Barrier::new(children.len()));
                let readers: Vec<_> = children
                    .iter()
                    .map(|child| {
                        let (pid, start) = (child.id(), start.clone());
                        std::thread::spawn(move || {
                            start.wait();
                            let started = Instant::now();
                            let read = super::super::read_open_files_fresh(pid);
                            (read, started.elapsed())
                        })
                    })
                    .collect();
                readers.into_iter().map(|r| r.join().ok()).collect()
            };
            let waiting = name_queries_waiting();
            for child in children {
                naming_stop(child);
            }
            let released = naming_wait_released(before);
            for path in &dirs {
                let _ = std::fs::remove_dir_all(path.parent().unwrap());
            }
            assert!(reads.iter().all(Option::is_some), "{reads:?}");
            assert!(
                waiting <= before + 2,
                "waiting {waiting}, before {before}: {reads:?}"
            );
            assert!(released, "the given-up queries returned");
        }

        /// Taking a slot checks the ceiling and counts the slot in one step:
        /// eight callers released together under a ceiling two above what is
        /// taken get exactly two slots.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn the_slot_check_and_count_are_one_step() {
            let before = naming::slots_taken();
            let granted = {
                let _ceiling = LoweredCeiling::to(before + 2);
                let start = Arc::new(std::sync::Barrier::new(8));
                let callers: Vec<_> = (0..8)
                    .map(|_| {
                        let start = start.clone();
                        std::thread::spawn(move || {
                            start.wait();
                            naming::take_slot()
                        })
                    })
                    .collect();
                let granted: Vec<bool> = callers
                    .into_iter()
                    .map(|caller| caller.join().unwrap_or(false))
                    .collect();
                granted
            };
            let peak = naming::slots_taken();
            let taken = granted.iter().filter(|granted| **granted).count();
            for _ in 0..taken {
                naming::give_slot();
            }
            assert_eq!(taken, 2, "{granted:?}");
            assert_eq!(peak, before + 2);
            assert_eq!(naming::slots_taken(), before);
        }

        /// A file object whose pending lock is granted every 0.4 s: every
        /// query answers inside its timeout, none is given up on, and the read
        /// still stops at the process's budget, the handles left counted
        /// unanswered. Its 64 handles would take 25 s without the budget:
        /// twice the budget leaves a busy machine its time.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_process_answering_inside_the_timeout_stops_at_its_budget() {
            use crate::open_files::{name_queries_waiting, NAME_QUERY_PROCESS_BUDGET};
            let (path, held) = held_sentinel("budget-cut");
            drop(held);
            let before = name_queries_waiting();
            let child = naming_spawn_with_period("slow", &path, 64, 400).expect("child");
            let read = naming_read_bounded(child.id());
            naming_stop(child);
            let released = naming_wait_released(before);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            let (read, took) = read.expect("the lookup blocked");
            assert!(released);
            assert!(read.unanswered >= 1, "{read:?}");
            assert!(
                took < NAME_QUERY_PROCESS_BUDGET * 2,
                "one process took {took:?}: {read:?}"
            );
        }

        /// A partial reading is cached with its count of unnamed handles: a
        /// cached lookup within the TTL says the list is partial, without
        /// reading the process again, whether the reading was fresh or the
        /// cached lookup's own.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_partial_read_is_cached_with_its_marker() {
            use crate::open_files::name_queries_waiting;
            let (path, held) = held_sentinel("cached-partial");
            drop(held);
            let before = name_queries_waiting();
            let child = naming_spawn("lockdups", &path, 0).expect("child");
            let pid = child.id();
            let fresh = naming_read_bounded(pid);
            let started = Instant::now();
            let cached = super::super::get_open_files(pid);
            let cached_took = started.elapsed();
            super::super::invalidate_open_files_cache(pid);
            let enumerated = super::super::get_open_files(pid);
            let again = super::super::get_open_files(pid);
            naming_stop(child);
            super::super::invalidate_open_files_cache(pid);
            let released = naming_wait_released(before);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            let (fresh, _) = fresh.expect("the lookup blocked");
            assert!(fresh.unanswered >= 1, "{fresh:?}");
            assert_eq!(cached.unanswered, fresh.unanswered, "{cached:?}");
            assert!(cached_took < Duration::from_millis(200), "{cached_took:?}");
            assert!(enumerated.unanswered >= 1, "{enumerated:?}");
            assert_eq!(again, enumerated);
            assert!(released);
        }

        /// A child process this one may duplicate handles from but not query
        /// (its DACL grants PROCESS_DUP_HANDLE without
        /// PROCESS_QUERY_INFORMATION, and this process's SeDebugPrivilege is
        /// off while it is read): the route its lookup takes is the
        /// system-wide snapshot. Dropping it restores the privilege and
        /// kills the child.
        struct DuplicateOnlyChild {
            child: std::process::Child,
            debug_privilege_was: Option<bool>,
        }

        mod privileges {
            use super::*;

            #[repr(C)]
            #[derive(Clone, Copy)]
            struct Luid {
                low: u32,
                high: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct TokenPrivileges1 {
                count: u32,
                luid: Luid,
                attributes: u32,
            }
            #[link(name = "advapi32")]
            extern "system" {
                fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> i32;
                fn LookupPrivilegeValueW(
                    system: *const u16,
                    name: *const u16,
                    luid: *mut Luid,
                ) -> i32;
                fn AdjustTokenPrivileges(
                    token: HANDLE,
                    disable_all: i32,
                    new: *const TokenPrivileges1,
                    length: u32,
                    previous: *mut TokenPrivileges1,
                    returned: *mut u32,
                ) -> i32;
            }
            extern "system" {
                fn GetLastError() -> u32;
            }
            const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
            const TOKEN_QUERY: u32 = 0x8;
            const SE_PRIVILEGE_ENABLED: u32 = 0x2;
            const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

            /// Sets SeDebugPrivilege in this process's token; the previous
            /// state, or `None` when the token does not hold it.
            pub(super) fn set_debug_privilege(enabled: bool) -> Option<bool> {
                let name: Vec<u16> = "SeDebugPrivilege"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                // SAFETY: plain Win32 calls over local buffers; the token is
                // closed on every path.
                unsafe {
                    let mut token: HANDLE = ptr::null_mut();
                    if OpenProcessToken(
                        GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                        &mut token,
                    ) == 0
                    {
                        return None;
                    }
                    let mut luid = Luid { low: 0, high: 0 };
                    let mut previous = None;
                    if LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) != 0 {
                        let new = TokenPrivileges1 {
                            count: 1,
                            luid,
                            attributes: if enabled { SE_PRIVILEGE_ENABLED } else { 0 },
                        };
                        let mut old = TokenPrivileges1 {
                            count: 0,
                            luid,
                            attributes: 0,
                        };
                        let mut returned = 0u32;
                        let ok = AdjustTokenPrivileges(
                            token,
                            0,
                            &new,
                            std::mem::size_of::<TokenPrivileges1>() as u32,
                            &mut old,
                            &mut returned,
                        );
                        if ok != 0 && GetLastError() != ERROR_NOT_ALL_ASSIGNED {
                            // An unchanged privilege is not listed in the
                            // previous state: it already had the new value.
                            previous = Some(if old.count == 0 {
                                enabled
                            } else {
                                old.attributes & SE_PRIVILEGE_ENABLED != 0
                            });
                        }
                    }
                    CloseHandle(token);
                    previous
                }
            }
        }

        impl DuplicateOnlyChild {
            /// A child holding `file` for reading through one handle, placed
            /// after `filler` copies of an event in its table (enough of them
            /// put the file's handle value above 0xFFFF); then its DACL is
            /// narrowed and this process's SeDebugPrivilege turned off.
            fn holding(file: &std::fs::File, filler: usize) -> (Self, usize) {
                use std::os::windows::io::AsRawHandle;
                #[link(name = "advapi32")]
                extern "system" {
                    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl: *const u16,
                        revision: u32,
                        descriptor: *mut *mut c_void,
                        length: *mut u32,
                    ) -> i32;
                    fn GetSecurityDescriptorDacl(
                        descriptor: *mut c_void,
                        present: *mut i32,
                        dacl: *mut *mut c_void,
                        defaulted: *mut i32,
                    ) -> i32;
                    fn SetSecurityInfo(
                        handle: HANDLE,
                        object_type: u32,
                        information: u32,
                        owner: *mut c_void,
                        group: *mut c_void,
                        dacl: *mut c_void,
                        sacl: *mut c_void,
                    ) -> u32;
                }
                extern "system" {
                    fn LocalFree(memory: *mut c_void) -> *mut c_void;
                    fn CreateEventW(a: *mut c_void, m: i32, i: i32, n: *const u16) -> HANDLE;
                }
                const SE_KERNEL_OBJECT: u32 = 6;
                const DACL_SECURITY_INFORMATION: u32 = 4;
                let child = std::process::Command::new("ping")
                    .args(["-n", "120", "127.0.0.1"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .expect("child");
                let target = child.as_raw_handle() as HANDLE;
                let current = unsafe { GetCurrentProcess() };
                let place = |source: HANDLE| -> usize {
                    let mut remote: HANDLE = ptr::null_mut();
                    let ok = unsafe {
                        DuplicateHandle(
                            current,
                            source,
                            target,
                            &mut remote,
                            0,
                            0,
                            DUPLICATE_SAME_ACCESS,
                        )
                    };
                    assert_ne!(ok, 0, "a handle placed in the child");
                    remote as usize
                };
                if filler > 0 {
                    let event = unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) };
                    assert!(!event.is_null());
                    for _ in 0..filler {
                        place(event);
                    }
                    unsafe { CloseHandle(event) };
                }
                let value = place(file.as_raw_handle() as HANDLE);
                // Everyone: PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
                // SYNCHRONIZE, PROCESS_TERMINATE; no PROCESS_QUERY_INFORMATION.
                let sddl: Vec<u16> = "D:(A;;0x101041;;;WD)"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                // SAFETY: plain Win32 calls; the descriptor is freed below.
                unsafe {
                    let mut descriptor: *mut c_void = ptr::null_mut();
                    assert_ne!(
                        ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            sddl.as_ptr(),
                            1,
                            &mut descriptor,
                            ptr::null_mut(),
                        ),
                        0
                    );
                    let (mut present, mut defaulted) = (0, 0);
                    let mut dacl: *mut c_void = ptr::null_mut();
                    GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
                    let set = SetSecurityInfo(
                        target,
                        SE_KERNEL_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    );
                    LocalFree(descriptor);
                    assert_eq!(set, 0, "the child's DACL narrowed");
                }
                let debug_privilege_was = privileges::set_debug_privilege(false);
                (
                    Self {
                        child,
                        debug_privilege_was,
                    },
                    value,
                )
            }

            /// The route this process's lookups take for the child: the
            /// child must be duplicable and not queryable.
            fn assert_fallback_route(&self) {
                let pid = self.child.id();
                let full =
                    unsafe { OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, 0, pid) };
                let duplicate_only = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
                for handle in [full, duplicate_only] {
                    if !handle.is_null() {
                        unsafe { CloseHandle(handle) };
                    }
                }
                assert!(full.is_null(), "the child must not be queryable");
                assert!(!duplicate_only.is_null(), "the child must be duplicable");
                assert!(matches!(
                    read_process_table(pid, handle_count(pid)),
                    TableRead::Unavailable
                ));
            }
        }

        impl Drop for DuplicateOnlyChild {
            fn drop(&mut self) {
                if let Some(enabled) = self.debug_privilege_was {
                    privileges::set_debug_privilege(enabled);
                }
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        /// A process this one may duplicate from but not query is still
        /// named, through the system-wide snapshot.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_duplicate_only_process_is_named_through_the_snapshot() {
            let (path, file) = held_sentinel("dup-only");
            let (child, _) = DuplicateOnlyChild::holding(&file, 0);
            drop(file);
            child.assert_fallback_route();
            let before = snapshots_taken();
            let paths = super::super::get_open_file_paths_fresh(child.child.id());
            let after = snapshots_taken();
            drop(child);
            let named = names(&paths, &path);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(named, "{paths:?}");
            assert!(after > before, "the snapshot route was not taken");
        }

        /// The same, with the child's handle to the file above 0xFFFF: the
        /// snapshot reads handle values in full (`SystemExtendedHandleInformation`).
        /// Its low 16 bits name one of the child's event handles.
        #[test]
        #[serial_test::serial(open_files_os_state)]
        fn a_duplicate_only_process_s_wide_handle_is_named_through_the_snapshot() {
            let (path, file) = held_sentinel("dup-only-wide");
            let (child, value) = DuplicateOnlyChild::holding(&file, 17_000);
            drop(file);
            assert!(value > 0xFFFF, "handle value {value:#x}");
            child.assert_fallback_route();
            let paths = super::super::get_open_file_paths_fresh(child.child.id());
            drop(child);
            let named = names(&paths, &path);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(named, "{paths:?}");
        }
    }
}

/// `pid`'s open files, read from its own handle table now; from the shared
/// system-wide snapshot (no older than `max_age`) only when that table
/// cannot be read.
#[cfg(target_os = "windows")]
fn enumerate_open_files_with_max_age(
    pid: u32,
    live_handle_count: Option<u64>,
    max_age: Duration,
) -> OpenFilesRead {
    match win_handles::read_process_table(pid, live_handle_count) {
        win_handles::TableRead::Read(read) => read,
        win_handles::TableRead::NoAccess | win_handles::TableRead::Exited => {
            OpenFilesRead::default()
        }
        win_handles::TableRead::Unavailable => {
            enumerate_from_shared_snapshot(pid, live_handle_count, max_age)
        }
    }
}

#[cfg(target_os = "windows")]
fn enumerate_from_shared_snapshot(
    pid: u32,
    live_handle_count: Option<u64>,
    max_age: Duration,
) -> OpenFilesRead {
    // The shared snapshot may predate a handle this process just opened.
    // The live handle count says exactly whether it does: if the pid's
    // handle count in the snapshot differs, re-snapshot. A fresh snapshot
    // then compares equal for every other pid, so a burst of callers costs
    // one query rather than one per caller, and a process whose table did
    // not move never forces one.
    let mut snapshot = match win_handles::current_snapshot_max_age(max_age) {
        Some(s) => s,
        None => return OpenFilesRead::default(),
    };
    if !snapshot.handles.is_current_for(pid, live_handle_count) {
        if let Some(fresh) = win_handles::current_snapshot_max_age(Duration::ZERO) {
            snapshot = fresh;
        }
    }
    match snapshot.handles.by_pid.get(&pid) {
        Some(handles) => win_handles::resolve_paths(pid, handles),
        None => OpenFilesRead::default(),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn enumerate_open_file_paths(_pid: u32, _fingerprint: Option<u64>) -> Vec<(String, bool)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- aggregate_open_files tests ---

    // --- open_files cache tests ---

    use std::cell::Cell;

    fn fresh_cache() -> CustomDashMap<u32, CachedOpenFiles> {
        CustomDashMap::new("open_files_cache_test")
    }

    /// A path is held without read only when no descriptor
    /// holds it for reading; each such path once, sorted.
    #[test]
    fn a_path_is_held_without_read_only_when_no_descriptor_reads_it() {
        let opened: Vec<(String, bool)> = [
            ("/b", false),
            ("/a", false),
            ("/c", true),
            ("/b", false),
            ("/d", false),
            ("/d", true),
        ]
        .iter()
        .map(|(path, reads)| (path.to_string(), *reads))
        .collect();
        assert_eq!(paths_without_read(&opened), vec!["/a", "/b"]);
        assert!(paths_without_read(&[]).is_empty());
        // A reading built from paths alone holds each for reading.
        assert!(OpenFilesRead::from(vec!["/a".to_string()])
            .without_read
            .is_empty());
    }

    /// A path opened only by name reads nothing of it, whatever the C
    /// library: its record carries the flag, a read is refused, a pipe
    /// nobody writes to does not hold the open, and the descriptor is not
    /// handed to a child.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_opened_by_name_reads_nothing() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"held").unwrap();
        let mut opened = open_path(path.to_str().unwrap()).unwrap().unwrap();
        let flags = own_record(&opened).unwrap().flags;
        assert_eq!(flags & LINUX_O_PATH, LINUX_O_PATH, "{flags:o}");
        assert_eq!(flags & 0o2000000, 0o2000000, "{flags:o}");
        assert!(!opened_to_read(flags), "{flags:o}");
        assert!(opened.read(&mut [0u8; 4]).is_err());

        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("mkfifo runs").success());
        let (done, answer) = std::sync::mpsc::channel();
        let name = pipe.to_str().unwrap().to_string();
        std::thread::spawn(move || done.send(open_path(&name).unwrap().is_some()));
        assert_eq!(
            answer.recv_timeout(std::time::Duration::from_secs(20)),
            Ok(true),
            "the open waits for a writer"
        );

        let none = dir.path().join("none");
        assert!(open_path(none.to_str().unwrap()).unwrap().is_none());
        assert!(open_path("/a\0b").is_err());
    }

    /// This process's own descriptors, read as the live scan
    /// reads another process's. Every file is named; those held only
    /// through a descriptor opened `O_PATH` (Linux), write-only or
    /// `O_EXEC` (macOS, where the open is allowed) are held without read;
    /// those opened for reading, alone or beside an `O_PATH` descriptor,
    /// are not. Linux reads the flags of the descriptor's fdinfo record,
    /// macOS its `FREAD` flag.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn descriptors_not_opened_for_reading_are_held_without_read() {
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, b"held").unwrap();
            path.canonicalize().unwrap()
        };
        let read_only = file("read_only");
        let read_write = file("read_write");
        let write_only = file("write_only");
        let mut held = vec![
            std::fs::File::open(&read_only).unwrap(),
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&read_write)
                .unwrap(),
            OpenOptions::new().write(true).open(&write_only).unwrap(),
        ];
        let mut unread = vec![write_only];
        #[cfg(target_os = "linux")]
        {
            let path_only = file("path_only");
            let by_path = |path: &std::path::Path| {
                open_path(path.to_str().unwrap())
                    .unwrap()
                    .expect("the file")
            };
            held.push(by_path(&path_only));
            held.push(by_path(&read_only));
            unread.push(path_only);
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            const O_EXEC: i32 = 0x4000_0000;
            let exec_only = file("exec_only");
            std::fs::set_permissions(&exec_only, std::fs::Permissions::from_mode(0o700)).unwrap();
            match OpenOptions::new()
                .read(true)
                .custom_flags(O_EXEC)
                .open(&exec_only)
            {
                Ok(opened) => {
                    held.push(opened);
                    unread.push(exec_only);
                }
                Err(e) => eprintln!("O_EXEC case not run: {e}"),
            }
        }
        let reading = read_open_files_fresh(std::process::id());
        drop(held);
        let text = |path: &std::path::Path| path.to_string_lossy().to_string();
        for path in [&read_only, &read_write].into_iter().chain(unread.iter()) {
            assert!(reading.paths.contains(&text(path)), "{path:?} {reading:?}");
        }
        for path in &unread {
            assert!(
                reading.without_read.contains(&text(path)),
                "{path:?} {reading:?}"
            );
        }
        for path in [&read_only, &read_write] {
            assert!(
                !reading.without_read.contains(&text(path)),
                "{path:?} {reading:?}"
            );
        }
    }

    /// An fdinfo record gives the flags, the mount and the inode of one
    /// descriptor; an older kernel's gives fewer. Pure: runs on every
    /// platform.
    #[test]
    fn an_fdinfo_record_gives_a_descriptors_flags_inode_and_mount() {
        let record = "pos:\t0\nflags:\t0100000\nmnt_id:\t31\nino:\t8952102\n";
        assert_eq!(
            parse_fdinfo(record),
            Some(FdInfo {
                flags: 0o100000,
                mnt_id: Some(31),
                ino: Some(8952102)
            })
        );
        let old = parse_fdinfo("pos:\t0\nflags:\t0100000\nmnt_id:\t31\n").unwrap();
        assert_eq!((old.mnt_id, old.ino), (Some(31), None));
        assert!(parse_fdinfo("pos:\t0\nmnt_id:\t31\n").is_none());
        // O_RDONLY and O_RDWR read; O_WRONLY and O_PATH (whatever its access
        // bits) do not.
        assert!(opened_to_read(0o100000) && opened_to_read(0o2));
        for flags in [0o1, 0o3, 0o10000000, 0o10000002] {
            assert!(!opened_to_read(flags), "{flags:o}");
        }
    }

    /// A descriptor table this process could not list for lack of
    /// descriptors or memory reads as unmeasured (a partial reading), never
    /// as a process holding no file. Pure: runs on every platform.
    #[test]
    fn an_exhausted_listing_is_unmeasured_not_empty() {
        for errno in [12, 23, 24] {
            let reading = reading_of_listing(Err(std::io::Error::from_raw_os_error(errno)));
            assert!(reading.paths.is_empty(), "{errno}");
            assert_eq!(reading.unanswered, 1, "{errno}");
        }
        // The process gone (ENOENT, ESRCH) or not readable (EACCES): none.
        for errno in [2, 3, 13] {
            assert_eq!(
                reading_of_listing(Err(std::io::Error::from_raw_os_error(errno))),
                OpenFilesRead::default(),
                "{errno}"
            );
        }
        let listed = reading_of_listing(Ok(DescriptorListing {
            opened: vec![("/a".to_string(), false)],
            ..DescriptorListing::default()
        }));
        assert_eq!(listed.unanswered, 0);
        assert_eq!(listed.without_read, vec!["/a".to_string()]);
        // Descriptors left undecided mid-listing make the reading partial:
        // their paths are listed, not held for reading, and counted.
        let undecided = reading_of_listing(Ok(DescriptorListing {
            opened: vec![("/a".to_string(), true), ("/b".to_string(), false)],
            undecided: 2,
            capped: 1,
        }));
        assert_eq!(undecided.unanswered, 2);
        assert_eq!(undecided.capped, 1);
        assert_eq!(undecided.paths.len(), 2);
        assert_eq!(undecided.without_read, vec!["/b".to_string()]);
    }

    /// A read that is out of time before its first descriptor
    /// lists nothing and reads partial, never complete and empty.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_out_of_time_is_partial() {
        let reading = read_open_files_fresh_by(std::process::id(), Instant::now());
        assert!(reading.paths.is_empty(), "{reading:?}");
        assert_eq!(reading.unanswered, 1);
    }

    /// The probe agrees with the release of the kernel the tests run on, and
    /// says it again from its cache.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_probe_reads_this_kernels_fdinfo() {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let mut numbers = release
            .trim()
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|part| part.parse::<u32>().ok());
        let (major, minor) = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
        let expected = (major, minor) < (5, 14);
        assert_eq!(kernel_hides_descriptor_inodes(), expected, "{release}");
        assert_eq!(kernel_hides_descriptor_inodes(), expected, "{release}");
    }

    /// A process holding more descriptors than
    /// [`MAX_DESCRIPTORS_PER_PROCESS`] reads partial: the first ones are
    /// listed, the rest are not, and the read stays well inside its budget.
    /// Needs `python3` and a hard descriptor limit above the cap.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn a_process_past_the_descriptor_cap_reads_partial() {
        use std::io::BufRead;
        let dir = tempfile::tempdir().unwrap();
        let held = dir.path().join("held");
        std::fs::write(&held, b"held").unwrap();
        let count = MAX_DESCRIPTORS_PER_PROCESS + 600;
        let script = format!(
            "import os, resource, sys\n\
             soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n\
             want = {count} + 64\n\
             if hard != resource.RLIM_INFINITY and hard < want:\n    print('low', flush=True); sys.exit(0)\n\
             resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))\n\
             fd = os.open(sys.argv[1], os.O_RDONLY)\n\
             kept = [os.dup(fd) for _ in range({count})]\n\
             print('ready', flush=True)\n\
             sys.stdin.read()\n"
        );
        let mut holder = match std::process::Command::new("python3")
            .args(["-c", &script])
            .arg(&held)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                eprintln!("descriptor cap case not run: no python3 ({e})");
                return;
            }
        };
        let mut ready = String::new();
        std::io::BufReader::new(holder.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        if ready.trim() != "ready" {
            let _ = holder.kill();
            let _ = holder.wait();
            eprintln!("descriptor cap case not run: hard limit below the cap ({ready:?})");
            return;
        }
        let started = Instant::now();
        let reading =
            read_open_files_fresh_by(holder.id(), Instant::now() + Duration::from_secs(30));
        let took = started.elapsed();
        let _ = holder.kill();
        let _ = holder.wait();
        assert!(
            reading.paths.len() <= MAX_DESCRIPTORS_PER_PROCESS,
            "{}",
            reading.paths.len()
        );
        assert!(
            reading.paths.len() > MAX_DESCRIPTORS_PER_PROCESS / 2,
            "{}",
            reading.paths.len()
        );
        assert_eq!(reading.unanswered, 1, "the rest of the table, once");
        eprintln!(
            "descriptor cap: {} paths listed of {} descriptors in {took:?}",
            reading.paths.len(),
            count + 4
        );
    }

    /// A walk of a path that does not answer (stood in for by a path the test
    /// resolver sleeps on) costs one [`NAME_QUERY_TIMEOUT`]: the descriptor is
    /// undecided and listed without read, the read is partial, the next read
    /// of the same process walks nothing while the walk waits, and the
    /// thread gives its slot back when the walk returns.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn a_walk_that_does_not_answer_costs_one_timeout() {
        use std::io::BufRead;
        let dir = tempfile::tempdir().unwrap();
        let slow = dir.path().join(path_resolution::SLOW_WALK_MARKER_FOR_TESTS);
        std::fs::write(&slow, b"held").unwrap();
        let slow = slow.canonicalize().unwrap();
        let other = dir.path().join("other");
        std::fs::write(&other, b"held").unwrap();
        let other = other.canonicalize().unwrap();
        let script = "import os, sys\n\
                      a = os.open(sys.argv[1], os.O_RDONLY)\n\
                      b = os.open(sys.argv[2], os.O_RDONLY)\n\
                      print('ready', flush=True)\n\
                      sys.stdin.read()\n";
        let mut holder = match std::process::Command::new("python3")
            .args(["-c", script])
            .arg(&slow)
            .arg(&other)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                eprintln!("slow walk case not run: no python3 ({e})");
                return;
            }
        };
        let mut ready = String::new();
        std::io::BufReader::new(holder.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let slow_text = slow.to_string_lossy().to_string();
        let abandoned_before = name_queries_abandoned_total();
        let started = Instant::now();
        let first = read_open_files_fresh(holder.id());
        let first_took = started.elapsed();
        let started = Instant::now();
        let second = read_open_files_fresh(holder.id());
        let second_took = started.elapsed();
        let waiting_meanwhile = name_queries_waiting();
        std::thread::sleep(path_resolution::SLOW_WALK_FOR_TESTS + Duration::from_millis(500));
        let waiting_after = name_queries_waiting();
        let _ = holder.kill();
        let _ = holder.wait();
        assert!(first.paths.contains(&slow_text), "{first:?}");
        assert!(first.without_read.contains(&slow_text), "{first:?}");
        assert!(first.unanswered >= 1, "{first:?}");
        assert!(first_took >= NAME_QUERY_TIMEOUT, "{first_took:?}");
        assert!(first_took < NAME_QUERY_TIMEOUT * 2, "{first_took:?}");
        assert_eq!(name_queries_abandoned_total(), abandoned_before + 1);
        assert!(second.unanswered >= 1, "{second:?}");
        assert!(second_took < NAME_QUERY_TIMEOUT / 2, "{second_took:?}");
        assert!(waiting_meanwhile >= 1);
        assert_eq!(waiting_after, 0);
    }

    /// The mode and the file come from one record, whatever the process does
    /// with the descriptor meanwhile. Needs `python3`.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn a_descriptor_that_changes_during_a_reading_is_read_as_one_file() {
        use std::io::BufRead;
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, b"held").unwrap();
            path.canonicalize().unwrap()
        };
        let target = file("target");
        let own = file("own");
        let script = "import os, sys\n\
                      p = os.open(sys.argv[1], os.O_PATH)\n\
                      r = os.open(sys.argv[2], os.O_RDONLY)\n\
                      slot = os.dup(p)\n\
                      print('ready', flush=True)\n\
                      while True:\n    os.dup2(p, slot)\n    os.dup2(r, slot)\n";
        let mut swapper = match std::process::Command::new("python3")
            .args(["-c", script])
            .arg(&target)
            .arg(&own)
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                eprintln!("swap case not run: no python3 ({e})");
                return;
            }
        };
        let mut ready = String::new();
        std::io::BufReader::new(swapper.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let target_text = target.to_string_lossy().to_string();
        let own_text = own.to_string_lossy().to_string();
        let (mut named, mut read_target, mut read_own) = (0, 0, 0);
        for _ in 0..3000 {
            let reading = read_open_files_fresh(swapper.id());
            if reading.paths.contains(&target_text) {
                named += 1;
                if !reading.without_read.contains(&target_text) {
                    read_target += 1;
                }
            }
            if reading.paths.contains(&own_text) && !reading.without_read.contains(&own_text) {
                read_own += 1;
            }
        }
        let _ = swapper.kill();
        let _ = swapper.wait();
        assert_eq!(read_target, 0, "of {named} readings naming the target");
        assert!(named > 0);
        // The holder's own file, which it does read, still reads.
        assert!(read_own > 0);
    }

    /// A path that names another file for its holder than it does here is not
    /// held for reading, and is counted.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn a_path_that_names_another_file_for_its_holder_is_held_without_read() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.canonicalize().unwrap()
        };
        let target = file("target", b"the host's file");
        let own = file("own", b"the holder's file");
        let script = format!(
            "mount --bind '{}' '{}' && exec sleep 30 < '{}'",
            own.display(),
            target.display(),
            target.display()
        );
        let root = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("Uid:"))
                    .map(|line| line.split_whitespace().nth(2) == Some("0"))
            })
            .unwrap_or(false);
        let mut command = std::process::Command::new("unshare");
        if !root {
            command.args(["--user", "--map-root-user"]);
        }
        let mut holder = match command
            .args(["--mount", "--propagation", "private", "--", "sh", "-c"])
            .arg(&script)
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                eprintln!("bind-mount case not run: no unshare ({e})");
                return;
            }
        };
        let target_text = target.to_string_lossy().to_string();
        let deadline = Instant::now() + Duration::from_secs(10);
        let reading = loop {
            if let Ok(Some(status)) = holder.try_wait() {
                let mut why = String::new();
                let _ = holder.stderr.take().unwrap().read_to_string(&mut why);
                eprintln!(
                    "bind-mount case not run: the namespace was refused ({status}: {})",
                    why.trim()
                );
                return;
            }
            let reading = read_open_files_fresh(holder.id());
            if reading.paths.contains(&target_text) {
                break reading;
            }
            assert!(
                Instant::now() < deadline,
                "the holder never opened the path"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = holder.kill();
        let _ = holder.wait();
        assert!(
            reading.without_read.contains(&target_text),
            "{target_text} held for reading: {reading:?}"
        );
        assert_eq!(reading.unanswered, 1, "{reading:?}");
    }

    // --- locks-held memo (the Restart Manager read behind locks_held_by) ---

    /// One read per process within the TTL, whatever the number of sessions
    /// asking; another process, other material or an expired entry read
    /// again.
    #[test]
    fn locks_held_memo_reads_once_per_process_within_the_ttl() {
        let cache: CustomDashMap<u32, CachedLocksHeld> = CustomDashMap::new("locks_held_test");
        let ttl = Duration::from_secs(60);
        let now = Instant::now();
        let reads = Cell::new(0usize);
        let key = lock_material_key(&["C:\\p\\Cookies".to_string()]);
        let counter = &reads;
        let read = |answer: Vec<String>| {
            move || {
                counter.set(counter.get() + 1);
                answer
            }
        };

        let first = cached_locks_held_with(
            &cache,
            7,
            key,
            now,
            ttl,
            read(vec!["C:\\p\\LOCK".to_string()]),
        );
        assert_eq!(first, vec!["C:\\p\\LOCK".to_string()]);
        assert_eq!(reads.get(), 1);

        // Every further session of pid 7 in the minute: the memo, not a read.
        for i in 1..1000u64 {
            let again = cached_locks_held_with(
                &cache,
                7,
                key,
                now + Duration::from_millis(i * 59),
                ttl,
                read(Vec::new()),
            );
            assert_eq!(again, first);
        }
        assert_eq!(reads.get(), 1);

        // Another process reads for itself.
        let other = cached_locks_held_with(&cache, 8, key, now, ttl, read(Vec::new()));
        assert!(other.is_empty());
        assert_eq!(reads.get(), 2);

        // The same process asked about other material (a store opened since).
        let key2 = lock_material_key(&["C:\\q\\Login Data".to_string()]);
        let _ = cached_locks_held_with(&cache, 7, key2, now, ttl, read(Vec::new()));
        assert_eq!(reads.get(), 3);

        // Expired: read again.
        let _ = cached_locks_held_with(&cache, 7, key2, now + ttl, ttl, read(Vec::new()));
        assert_eq!(reads.get(), 4);
    }

    #[test]
    fn lock_material_key_ignores_order_duplicates_and_surrounding_blanks() {
        let a = lock_material_key(&["C:\\p\\Cookies".to_string(), "C:\\p\\Web Data".to_string()]);
        let b = lock_material_key(&[
            " C:\\p\\Web Data ".to_string(),
            "C:\\p\\Cookies".to_string(),
            "C:\\p\\Cookies".to_string(),
        ]);
        assert_eq!(a, b);
        assert_ne!(a, lock_material_key(&["C:\\p\\Cookies".to_string()]));
        assert_ne!(a, lock_material_key(&[]));
    }

    #[test]
    fn locks_held_memo_stays_bounded_under_pid_churn() {
        let cache: CustomDashMap<u32, CachedLocksHeld> = CustomDashMap::new("locks_held_bound");
        let now = Instant::now();
        for pid in 0..(OPEN_FILES_CACHE_MAX_ENTRIES as u32 * 2) {
            let _ = cached_locks_held_with(&cache, pid, 0, now, Duration::from_secs(60), Vec::new);
            assert!(cache.len() <= OPEN_FILES_CACHE_MAX_ENTRIES);
        }
    }

    #[test]
    fn cache_serves_second_lookup_within_ttl_without_enumerating() {
        let cache = fresh_cache();
        let calls = Cell::new(0);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let enumerate = |_: Option<u64>| {
            calls.set(calls.get() + 1);
            vec!["/etc/hosts".to_string()]
        };
        let a = cached_open_files_with(&cache, 42, t0, ttl, None, enumerate);
        let b = cached_open_files_with(
            &cache,
            42,
            t0 + Duration::from_secs(14),
            ttl,
            None,
            enumerate,
        );
        assert_eq!(a, b);
        assert_eq!(
            calls.get(),
            1,
            "second lookup inside the TTL must hit the cache"
        );
    }

    /// A partial reading is cached as it was read: a hit within the TTL
    /// returns its count of unnamed handles with its paths, without reading
    /// again, and is never served as complete.
    #[test]
    fn a_partial_reading_is_cached_with_its_unnamed_count() {
        let cache = fresh_cache();
        let calls = Cell::new(0);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let enumerate = |_: Option<u64>| {
            calls.set(calls.get() + 1);
            OpenFilesRead {
                paths: vec!["C:\\Users\\u\\a.txt".to_string()],
                unanswered: 2,
                capped: 1,
                without_read: Vec::new(),
            }
        };
        let first = cached_open_files_read_with(&cache, 3, t0, ttl, Some(8), enumerate);
        let hit = cached_open_files_read_with(
            &cache,
            3,
            t0 + Duration::from_secs(5),
            ttl,
            Some(8),
            enumerate,
        );
        assert_eq!(calls.get(), 1, "the hit did not read again");
        assert_eq!(hit, first);
        assert_eq!((hit.unanswered, hit.capped), (2, 1));
    }

    #[test]
    fn cache_re_enumerates_after_ttl() {
        let cache = fresh_cache();
        let calls = Cell::new(0);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let enumerate = |_: Option<u64>| {
            calls.set(calls.get() + 1);
            vec![format!("/tmp/gen{}", calls.get())]
        };
        let a = cached_open_files_with(&cache, 7, t0, ttl, None, enumerate);
        let b = cached_open_files_with(&cache, 7, t0 + ttl, ttl, None, enumerate);
        assert_eq!(calls.get(), 2);
        assert_ne!(a, b, "an expired entry must be refreshed from the OS");
    }

    #[test]
    fn cache_caches_negative_results_too() {
        // A process with no disk files open still costs a full enumeration;
        // the empty answer must be cached like any other.
        let cache = fresh_cache();
        let calls = Cell::new(0);
        let t0 = Instant::now();
        let enumerate = |_: Option<u64>| {
            calls.set(calls.get() + 1);
            Vec::new()
        };
        let _ = cached_open_files_with(&cache, 9, t0, Duration::from_secs(15), None, enumerate);
        let _ = cached_open_files_with(
            &cache,
            9,
            t0 + Duration::from_secs(1),
            Duration::from_secs(15),
            None,
            enumerate,
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn cache_misses_when_fd_fingerprint_changes() {
        // The detector's live open-file scan must see a handle opened after
        // the cached enumeration: a changed fd count is a miss even inside
        // the TTL, and the enumerator receives the live fingerprint.
        let cache = fresh_cache();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let moved_flags = std::cell::RefCell::new(Vec::new());
        let enumerate = |fp: Option<u64>| {
            moved_flags.borrow_mut().push(fp);
            vec![format!("/f{}", moved_flags.borrow().len())]
        };
        let a = cached_open_files_with(&cache, 5, t0, ttl, Some(10), enumerate);
        let b = cached_open_files_with(
            &cache,
            5,
            t0 + Duration::from_secs(1),
            ttl,
            Some(11),
            enumerate,
        );
        assert_ne!(a, b, "a new descriptor must force a fresh enumeration");
        assert_eq!(*moved_flags.borrow(), vec![Some(10), Some(11)]);
        // Same fingerprint again: served from the cache.
        let c = cached_open_files_with(
            &cache,
            5,
            t0 + Duration::from_secs(2),
            ttl,
            Some(11),
            enumerate,
        );
        assert_eq!(b, c);
        assert_eq!(moved_flags.borrow().len(), 2);
    }

    #[test]
    fn cache_ttl_expiry_re_enumerates_with_the_same_fingerprint() {
        let cache = fresh_cache();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let moved_flags = std::cell::RefCell::new(Vec::new());
        let enumerate = |fp: Option<u64>| {
            moved_flags.borrow_mut().push(fp);
            Vec::new()
        };
        let _ = cached_open_files_with(&cache, 6, t0, ttl, Some(3), enumerate);
        let _ = cached_open_files_with(&cache, 6, t0 + ttl, ttl, Some(3), enumerate);
        assert_eq!(*moved_flags.borrow(), vec![Some(3), Some(3)]);
    }

    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn fresh_lookup_sees_a_handle_opened_after_the_cached_enumeration() {
        // End-to-end on the real OS: populate the cache for self, open a new
        // file, then ask for a fresh read. Unlike the cached lookup this is
        // deterministic even with other tests opening and closing files in
        // the same process (fd numbers are recycled, so a fingerprint can
        // collide); the detector's live scan relies on it.
        let me = std::process::id();
        invalidate_open_files_cache(me);
        let before = get_open_file_paths(me);
        let dir = std::env::temp_dir().join(format!("edamame_openfiles_fresh_{}", me));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("late_sentinel.txt");
        std::fs::File::create(&path).expect("create late sentinel");
        // Held for reading: handles held for writing are never resolved on
        // Windows (their producer may be about to replace the file).
        let handle = std::fs::File::open(&path).expect("open late sentinel");
        begin_fresh_open_files_scan();
        let after = get_open_file_paths_fresh(me);
        let canon = path
            .canonicalize()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let plain = path.to_string_lossy().to_string();
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
        if before.is_empty() && after.is_empty() {
            // No /proc permissions (some CI containers): nothing to assert.
            return;
        }
        assert!(
            after.iter().any(|p| {
                p == &plain || p == &canon || p == canon.trim_start_matches("\\\\?\\")
            }),
            "late sentinel {} not seen by the fresh lookup: {:?}",
            plain,
            after
        );
        // The fresh read refreshed the cache: a cached lookup now agrees.
        assert!(OPEN_FILES_CACHE.get(&me).is_some());
        invalidate_open_files_cache(me);
    }

    #[test]
    fn cache_is_per_pid() {
        let cache = fresh_cache();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        let a = cached_open_files_with(&cache, 1, t0, ttl, None, |_| vec!["/a".to_string()]);
        let b = cached_open_files_with(&cache, 2, t0, ttl, None, |_| vec!["/b".to_string()]);
        assert_eq!(a, vec!["/a".to_string()]);
        assert_eq!(b, vec!["/b".to_string()]);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn cache_is_bounded_under_pid_churn() {
        let cache = fresh_cache();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(15);
        for pid in 0..(OPEN_FILES_CACHE_MAX_ENTRIES as u32 * 2) {
            let _ = cached_open_files_with(&cache, pid, t0, ttl, None, |_| Vec::new());
        }
        assert!(
            cache.len() <= OPEN_FILES_CACHE_MAX_ENTRIES,
            "cache grew to {} entries",
            cache.len()
        );
    }

    #[test]
    fn cache_evicts_expired_entries_before_live_ones() {
        let cache = fresh_cache();
        let ttl = Duration::from_secs(15);
        let t0 = Instant::now();
        // Fill to the cap with entries that will be expired by t1.
        for pid in 0..(OPEN_FILES_CACHE_MAX_ENTRIES as u32) {
            let _ = cached_open_files_with(&cache, pid, t0, ttl, None, |_| Vec::new());
        }
        let t1 = t0 + ttl + Duration::from_secs(1);
        let _ =
            cached_open_files_with(
                &cache,
                999_999,
                t1,
                ttl,
                None,
                |_| vec!["/live".to_string()],
            );
        assert_eq!(cache.len(), 1, "expired entries must be dropped first");
        assert!(cache.get(&999_999).is_some());
    }

    /// Manual timing probe, run with `--ignored --nocapture`: enumerates the
    /// open files of up to 50 live pids twice in a row. Before the per-pid
    /// cache (and, on Windows, the shared handle snapshot) the second pass
    /// cost the same as the first; now it is served from memory.
    #[test]
    #[ignore]
    #[serial_test::serial(open_files_os_state)]
    #[cfg(any(feature = "packetcapture", feature = "etw", feature = "fim"))]
    fn timing_probe_open_files_50_pids_twice() {
        let mut sys = sysinfo::System::new().expect("a process table");
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let pids: Vec<u32> = sys
            .processes()
            .keys()
            .map(|p| p.as_u32())
            .take(50)
            .collect();
        for pid in &pids {
            invalidate_open_files_cache(*pid);
        }
        #[cfg(target_os = "windows")]
        {
            // Cost of one system-wide handle snapshot on its own: before the
            // shared snapshot every pid paid this once.
            let ts = Instant::now();
            let snap = win_handles::current_snapshot_max_age(win_handles::SNAPSHOT_TTL)
                .expect("handle snapshot");
            eprintln!(
                "open_files timing probe: one SystemHandleInformation snapshot = {:?} ({} pids, {} handles)",
                ts.elapsed(),
                snap.handles.by_pid.len(),
                snap.handles.handle_counts.values().sum::<u64>()
            );
        }
        let t0 = Instant::now();
        let first: usize = pids.iter().map(|p| get_open_file_paths(*p).len()).sum();
        let t1 = Instant::now();
        let second: usize = pids.iter().map(|p| get_open_file_paths(*p).len()).sum();
        let t2 = Instant::now();
        eprintln!(
            "open_files timing probe: {} pids, {} paths; first pass {:?}, second pass {:?}",
            pids.len(),
            first,
            t1 - t0,
            t2 - t1
        );
        let _ = (first, second);
    }

    /// The process taking the measurement holds a file open and is credited
    /// with none of its open files, its lock files included (they come
    /// through the same read; a parent's locks are only asked of a parent of
    /// the session's own image, which the measuring process's sessions do
    /// not have).
    #[test]
    fn the_measuring_process_is_credited_with_no_open_file() {
        let dir =
            std::env::temp_dir().join(format!("flodbadd_measuring_process_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("Cookies");
        std::fs::write(&file_path, b"held").expect("write");
        let held = std::fs::File::open(&file_path).expect("open");

        let me = std::process::id();
        assert!(is_measuring_process(me));
        assert!(!is_measuring_process(0));
        assert!(session_open_file_paths(me).is_empty());
        assert!(session_retained_open_file_paths(me).is_empty());

        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Any other process is credited with what the reader returns for it.
    #[test]
    fn another_process_is_credited_with_its_open_files() {
        let read = |pid: u32| vec![format!("/stores/{pid}/Cookies")];
        assert_eq!(
            session_open_file_paths_with(4242, 7, read),
            vec!["/stores/4242/Cookies".to_string()]
        );
        assert!(session_open_file_paths_with(7, 7, read).is_empty());
        // Pid 0 names no process: it is passed to the reader, which reports
        // nothing for it, rather than taken for the measuring process.
        assert_eq!(
            session_open_file_paths_with(0, 0, read),
            vec!["/stores/0/Cookies".to_string()]
        );
    }

    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn public_wrapper_populates_cache_for_own_pid() {
        // Other tests in this binary open and close files concurrently, so
        // two consecutive own-pid lookups may legitimately differ (the fd
        // fingerprint moved); only the cache population is asserted here.
        // Hit/miss semantics are covered by the injected-enumerator tests.
        let me = std::process::id();
        invalidate_open_files_cache(me);
        let _ = get_open_file_paths(me);
        assert!(OPEN_FILES_CACHE.get(&me).is_some());
        assert!(open_files_cache_len() >= 1);
        invalidate_open_files_cache(me);
    }

    #[test]
    fn test_aggregate_under_cap() {
        let paths: Vec<String> = (0..50).map(|i| format!("/tmp/file_{}.txt", i)).collect();
        let result = aggregate_open_files(paths.clone());
        assert!(result.len() <= MAX_OPEN_FILES);
        assert_eq!(result.len(), 50);
    }

    #[test]
    fn test_aggregate_over_cap() {
        let mut paths = Vec::new();
        for i in 0..80 {
            paths.push(format!("/usr/lib/libfoo_{}.so", i));
        }
        for i in 0..80 {
            paths.push(format!("/usr/share/data_{}.dat", i));
        }
        for i in 0..20 {
            paths.push(format!("/home/user/file_{}.txt", i));
        }
        let result = aggregate_open_files(paths);
        assert!(result.len() <= MAX_OPEN_FILES);
        assert!(result.iter().any(|e| e.ends_with('*')));
    }

    #[test]
    fn test_aggregate_preserves_unique_paths() {
        let mut paths: Vec<String> = (0..110).map(|i| format!("/usr/lib/lib_{}.so", i)).collect();
        paths.push("/home/user/.ssh/id_rsa".to_string());
        paths.push("/home/user/.aws/credentials".to_string());
        paths.push("/etc/passwd".to_string());
        let result = aggregate_open_files(paths);
        assert!(result.len() <= MAX_OPEN_FILES);
        assert!(result.iter().any(|e| e == "/usr/lib/*"));
    }

    #[test]
    fn test_aggregate_star_suffix() {
        let mut paths = Vec::new();
        for i in 0..150 {
            paths.push(format!("/opt/myapp/lib/dep_{}.jar", i));
        }
        let result = aggregate_open_files(paths);
        assert!(result.iter().any(|e| e == "/opt/myapp/lib/*"));
        assert!(result.len() <= MAX_OPEN_FILES);
    }

    #[test]
    fn test_aggregate_empty() {
        let result = aggregate_open_files(Vec::new());
        assert!(result.is_empty());
    }

    #[test]
    fn test_aggregate_dedup() {
        let paths = vec!["/tmp/a.txt".to_string(); 50];
        let result = aggregate_open_files(paths);
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn test_aggregate_filters_root_noise() {
        let result =
            aggregate_open_files(vec!["/".to_string(), "/home/user/.ssh/id_rsa".to_string()]);
        assert_eq!(result, vec!["/home/user/.ssh/id_rsa".to_string()]);
    }

    #[test]
    fn test_aggregate_root_directory_glob_is_canonical() {
        let paths: Vec<String> = (0..150).map(|i| format!("/root_file_{}", i)).collect();
        let result = aggregate_open_files(paths);
        assert!(result.iter().any(|entry| entry == "/*"));
        assert!(!result.iter().any(|entry| entry == "//*"));
    }

    // --- get_open_file_paths tests ---

    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn test_get_open_file_paths_self() {
        let pid = std::process::id();
        let paths = get_open_file_paths(pid);
        eprintln!("open file paths for self (pid {}): {:?}", pid, paths);
        for p in &paths {
            assert!(!p.starts_with("/dev/"), "should filter /dev/ paths: {}", p);
            #[cfg(target_os = "linux")]
            assert!(
                !p.starts_with("/proc/"),
                "should filter /proc/ paths: {}",
                p
            );
            #[cfg(target_os = "windows")]
            assert!(!p.starts_with('\\'), "should filter device paths: {}", p);
        }
    }

    #[test]
    fn test_get_open_file_paths_dead_pid() {
        // PID 4_000_000 is far above typical OS ranges; should fail gracefully.
        let paths = get_open_file_paths(4_000_000);
        assert!(
            paths.is_empty(),
            "dead PID should return empty, got: {:?}",
            paths
        );
    }

    #[test]
    fn test_get_open_file_paths_pid_zero() {
        // PID 0 is the kernel idle process (Windows) or swapper (Linux).
        // Either way, we should not panic.
        let paths = get_open_file_paths(0);
        eprintln!("open file paths for PID 0: {:?}", paths);
    }

    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn test_get_open_file_paths_with_known_fd() {
        use std::fs::File;
        use std::io::Write;

        let dir = std::env::temp_dir().join("flodbadd_open_files_test");
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("sentinel.txt");
        File::create(&file_path)
            .and_then(|mut f| f.write_all(b"test"))
            .expect("write sentinel");
        // Held for reading: handles held for writing are never resolved on
        // Windows (their producer may be about to replace the file).
        let f = File::open(&file_path).expect("open sentinel");

        // Keep the file handle open while we query. Another test in this
        // process may have cached our pid's list before the sentinel was
        // opened; the cache is the subject of its own tests, this one wants
        // the live enumeration.
        let pid = std::process::id();
        invalidate_open_files_cache(pid);
        let paths = get_open_file_paths(pid);
        eprintln!("paths with sentinel open (pid {}): {:?}", pid, paths);

        // On Linux and macOS the sentinel should appear (we hold a File handle).
        // On Windows this also works via the NtQuerySystemInformation path.
        // CI environments running as non-root may lack /proc permissions on Linux,
        // so only assert when we got results at all.
        if !paths.is_empty() {
            let canonical = file_path.canonicalize().unwrap_or(file_path.clone());
            let canon_str = canonical.to_string_lossy().to_string();
            // On Windows, canonicalize() returns \\?\… but get_open_file_paths strips that prefix
            let canon_stripped = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
            let plain_str = file_path.to_string_lossy();
            assert!(
                paths.iter().any(|p| p == canon_stripped
                    || p == canon_str.as_str()
                    || p == plain_str.as_ref()),
                "sentinel {} not found in open files: {:?}",
                canon_stripped,
                paths,
            );
        }

        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn test_get_open_file_paths_no_device_paths() {
        let pid = std::process::id();
        let paths = get_open_file_paths(pid);
        for p in &paths {
            assert!(
                !p.contains("/dev/") && !p.starts_with("\\Device\\"),
                "device path leaked through filter: {}",
                p,
            );
        }
    }

    #[test]
    fn test_short_lived_process_race() {
        use std::process::Command;

        // Spawn a process that exits immediately
        let child = Command::new(if cfg!(windows) { "cmd" } else { "true" })
            .args(if cfg!(windows) {
                vec!["/C", "exit"]
            } else {
                vec![]
            })
            .spawn()
            .expect("spawn short-lived process");

        let child_pid = child.id();

        // Wait for it to finish
        let _ = child.wait_with_output();

        // Now try to get open files for the dead PID -- must not panic, must return empty
        let paths = get_open_file_paths(child_pid);
        assert!(
            paths.is_empty(),
            "exited process should return empty open files, got: {:?}",
            paths,
        );
    }

    #[test]
    fn test_aggregate_pipeline_with_real_data() {
        use std::fs::File;
        use std::io::Write;

        let dir = std::env::temp_dir().join("flodbadd_pipeline_test");
        let _ = std::fs::create_dir_all(&dir);

        // Hold several file handles open to simulate a realistic process
        let mut handles = Vec::new();
        for i in 0..5 {
            let p = dir.join(format!("file_{}.dat", i));
            let mut f = File::create(&p).expect("create test file");
            f.write_all(b"data").expect("write test file");
            handles.push(f);
        }

        let pid = std::process::id();
        let raw = get_open_file_paths(pid);
        let aggregated = aggregate_open_files(raw.clone());

        eprintln!(
            "raw count: {}, aggregated count: {}",
            raw.len(),
            aggregated.len()
        );
        assert!(aggregated.len() <= MAX_OPEN_FILES);
        // Aggregated output must be sorted and deduplicated
        for w in aggregated.windows(2) {
            assert!(w[0] <= w[1], "output not sorted: {:?} > {:?}", w[0], w[1]);
        }

        drop(handles);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- ownership lock files ---

    /// `set_ownership_lock_file_names` installs a process-wide snapshot:
    /// every test that needs it installs this same list.
    fn install_test_lock_names() {
        set_ownership_lock_file_names(&[
            "LOCK".to_string(),
            "parent.lock".to_string(),
            "lockfile".to_string(),
        ]);
    }

    const HEADLESS: &str =
        "/Users/u/Library/Caches/ms-playwright/chromium_headless_shell-1234/chrome-headless-shell";
    const PROFILE_LOCKS: [&str; 2] = [
        "/w/browser-test-profile/Default/Local Storage/leveldb/LOCK",
        "/w/browser-test-profile/Default/Session Storage/LOCK",
    ];

    fn network_service_l7(pid: u32, parent_pid: Option<u32>, parent_image: &str) -> SessionL7 {
        SessionL7 {
            pid,
            parent_pid,
            start_time: 1_000,
            process_path: HEADLESS.to_string(),
            parent_process_path: parent_image.to_string(),
            open_files: vec!["/w/browser-test-profile/Default/Cookies".to_string()],
            ..Default::default()
        }
    }

    fn locks_by_pid(pid: u32) -> Vec<String> {
        match pid {
            // The browser process holds the profile's LevelDB locks.
            200 => PROFILE_LOCKS.iter().map(|p| p.to_string()).collect(),
            // The network service holds no lock of its own.
            _ => Vec::new(),
        }
    }

    #[test]
    fn the_first_attach_records_the_same_image_parent_s_locks() {
        install_test_lock_names();
        let mut l7 = network_service_l7(300, Some(200), HEADLESS);
        let mut asked = Vec::new();
        retain_ownership_lock_files_with(&mut l7, None, true, &mut |pid| {
            asked.push(pid);
            locks_by_pid(pid)
        });
        assert_eq!(asked, vec![300, 200]);
        assert_eq!(
            l7.open_files,
            vec![
                "/w/browser-test-profile/Default/Cookies".to_string(),
                PROFILE_LOCKS[0].to_string(),
                PROFILE_LOCKS[1].to_string(),
            ]
        );
    }

    #[test]
    fn a_parent_of_another_image_or_a_pid_zero_is_not_asked() {
        install_test_lock_names();
        let mut l7 = network_service_l7(300, Some(200), "/usr/bin/python3");
        let mut asked = Vec::new();
        retain_ownership_lock_files_with(&mut l7, None, true, &mut |pid| {
            asked.push(pid);
            locks_by_pid(pid)
        });
        assert_eq!(asked, vec![300]);
        assert_eq!(l7.open_files.len(), 1);

        let mut orphan = network_service_l7(0, Some(0), HEADLESS);
        retain_ownership_lock_files_with(&mut orphan, None, true, &mut |pid| {
            panic!("pid {pid} must not be asked")
        });
        assert_eq!(orphan.open_files.len(), 1);
    }

    /// The browser exited: the resolver's next answer carries no lock, the
    /// session's record keeps those of the same process without asking.
    #[test]
    fn the_same_process_keeps_its_locks_after_it_exits() {
        install_test_lock_names();
        let mut recorded = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut recorded, None, true, &mut locks_by_pid);
        let mut fresh = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut fresh, Some(&recorded), true, &mut |pid| {
            panic!("pid {pid} must not be asked again")
        });
        assert_eq!(fresh.open_files, recorded.open_files);
    }

    /// A recycled pid is another process: its predecessor's locks are not its
    /// own, so the record reads the new process's locks instead.
    #[test]
    fn a_recycled_pid_does_not_inherit_its_predecessor_s_locks() {
        install_test_lock_names();
        let mut recorded = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut recorded, None, true, &mut locks_by_pid);
        let mut reused = network_service_l7(300, None, "");
        reused.start_time = 2_000;
        reused.process_path = "/tmp/x/agent".to_string();
        retain_ownership_lock_files_with(&mut reused, Some(&recorded), true, &mut |_| Vec::new());
        assert!(!reused.open_files.iter().any(|p| is_ownership_lock_path(p)));
    }

    /// A first attach that could not ask the browser (its lineage named
    /// another image), then a resolution that names it: the record asks the
    /// same-image parent then, and carries its locks from there on.
    #[test]
    fn a_record_without_a_lock_asks_the_same_image_parent_again() {
        install_test_lock_names();
        let mut first = network_service_l7(300, Some(200), "/usr/bin/python3");
        let mut asked = Vec::new();
        retain_ownership_lock_files_with(&mut first, None, true, &mut |pid| {
            asked.push(pid);
            locks_by_pid(pid)
        });
        assert_eq!(asked, vec![300]);
        assert!(!first.open_files.iter().any(|p| is_ownership_lock_path(p)));

        let mut corrected = network_service_l7(300, Some(200), HEADLESS);
        asked.clear();
        retain_ownership_lock_files_with(&mut corrected, Some(&first), true, &mut |pid| {
            asked.push(pid);
            locks_by_pid(pid)
        });
        assert_eq!(asked, vec![200]);
        for lock in PROFILE_LOCKS {
            assert!(corrected.open_files.contains(&lock.to_string()));
        }

        // Found once: the record carries them without asking, after the
        // browser exited too.
        let mut later = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut later, Some(&corrected), true, &mut |pid| {
            panic!("pid {pid} must not be asked again")
        });
        for lock in PROFILE_LOCKS {
            assert!(later.open_files.contains(&lock.to_string()));
        }
    }

    /// A first read of the parent that came back without its locks is not
    /// final either.
    #[test]
    fn a_parent_whose_first_read_missed_is_asked_again() {
        install_test_lock_names();
        let mut first = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut first, None, true, &mut |_| Vec::new());
        assert!(!first.open_files.iter().any(|p| is_ownership_lock_path(p)));
        let mut next = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut next, Some(&first), true, &mut locks_by_pid);
        for lock in PROFILE_LOCKS {
            assert!(next.open_files.contains(&lock.to_string()));
        }
    }

    /// Where a lock never shows (Windows), and for a parent of another image,
    /// a record without a lock does not ask again.
    #[test]
    fn a_record_without_a_lock_asks_no_one_else() {
        install_test_lock_names();
        let mut first = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut first, None, false, &mut |_| Vec::new());
        let mut next = network_service_l7(300, Some(200), HEADLESS);
        retain_ownership_lock_files_with(&mut next, Some(&first), false, &mut |pid| {
            panic!("pid {pid} must not be asked without asks_parent_again")
        });
        assert!(!next.open_files.iter().any(|p| is_ownership_lock_path(p)));

        let mut other_image = network_service_l7(300, Some(200), "/usr/bin/python3");
        retain_ownership_lock_files_with(&mut other_image, Some(&first), true, &mut |pid| {
            panic!("pid {pid} runs another image and must not be asked")
        });
        assert!(!other_image
            .open_files
            .iter()
            .any(|p| is_ownership_lock_path(p)));
    }

    /// The resolver's read, against the OS: the test process stands in for
    /// the browser and holds a `LOCK` file; a child record of the same image
    /// gets it (not on Windows, where a lock file never shows).
    #[test]
    #[serial_test::serial(open_files_os_state)]
    fn a_resolution_records_the_same_image_parent_s_locks() {
        install_test_lock_names();
        let dir = std::env::temp_dir().join(format!("flodbadd-parent-lock-{}", std::process::id()));
        let store = dir.join("Default").join("Local Storage").join("leveldb");
        std::fs::create_dir_all(&store).unwrap();
        let lock = store.join("LOCK");
        let held = std::fs::File::create(&lock).unwrap();
        invalidate_open_files_cache(std::process::id());

        let image = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        // The child's own material names the store (Windows asks the lock
        // holders by path, under the material's directory and its parent).
        let cookies = dir.join("Default").join("Cookies");
        let mut child = SessionL7 {
            pid: u32::MAX - 1,
            parent_pid: Some(std::process::id()),
            process_path: image.clone(),
            parent_process_path: image,
            open_files: vec![cookies.to_string_lossy().to_string()],
            ..Default::default()
        };
        add_same_image_parent_lock_files(&mut child);
        let recorded = child.open_files.iter().any(|path| {
            path.replace('\\', "/")
                .ends_with("Local Storage/leveldb/LOCK")
        });
        assert_eq!(recorded, READS_PARENT_LOCKS, "{:?}", child.open_files);

        let mut stranger = SessionL7 {
            pid: u32::MAX - 1,
            parent_pid: Some(std::process::id()),
            process_path: "/usr/bin/other".to_string(),
            parent_process_path: std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        };
        add_same_image_parent_lock_files(&mut stranger);
        assert!(stranger.open_files.is_empty());

        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_files_survive_aggregation_and_re_resolution() {
        install_test_lock_names();
        let mut paths: Vec<String> = (0..(MAX_OPEN_FILES + 20))
            .map(|i| format!("/w/browser-test-profile/Default/Cache/data_{i:03}"))
            .collect();
        paths.push(PROFILE_LOCKS[0].to_string());
        let aggregated = aggregate_open_files(paths);
        assert!(aggregated.len() <= MAX_OPEN_FILES);
        assert!(aggregated.contains(&PROFILE_LOCKS[0].to_string()));

        let previous = vec![PROFILE_LOCKS[1].to_string(), "/w/other.dat".to_string()];
        let merged = merge_sensitive_open_files(vec!["/w/now.dat".to_string()], &previous);
        assert!(merged.contains(&PROFILE_LOCKS[1].to_string()));
        assert!(!merged.contains(&"/w/other.dat".to_string()));

        // At the cap, the other paths go before a carried lock file.
        let full: Vec<String> = (0..MAX_OPEN_FILES).map(|i| format!("/a/{i:03}")).collect();
        let merged = merge_sensitive_open_files(full, &[PROFILE_LOCKS[1].to_string()]);
        assert_eq!(merged.len(), MAX_OPEN_FILES);
        assert!(merged.contains(&PROFILE_LOCKS[1].to_string()));
    }

    #[test]
    fn lock_names_match_the_file_name_only_case_insensitively() {
        install_test_lock_names();
        assert!(is_ownership_lock_path("/p/Default/shared_proto_db/LOCK"));
        assert!(is_ownership_lock_path("C:\\Users\\x\\profile\\lockfile"));
        assert!(is_ownership_lock_path("/p/Parent.Lock"));
        assert!(!is_ownership_lock_path("/p/LOCK/Cookies"));
        assert!(!is_ownership_lock_path("/p/Default/Cookies"));
        // Backslash separators, mixed case and trailing whitespace, as the
        // Windows handle enumeration and a padded record hand them over.
        assert!(is_ownership_lock_path(
            "C:\\Users\\x\\Profile\\Default\\LOCK"
        ));
        assert!(is_ownership_lock_path("C:\\Users\\x\\Profile\\LockFile"));
        assert!(is_ownership_lock_path(
            "C:\\Users\\x\\Profile\\PARENT.LOCK  "
        ));
        assert!(is_ownership_lock_path("/p/Default/lock \t"));
        assert!(is_ownership_lock_path("/p/mixed\\separators/Lock"));
        assert!(!is_ownership_lock_path(
            "C:\\Users\\x\\Profile\\LOCK\\Cookies"
        ));
        assert!(!is_ownership_lock_path("C:\\Users\\x\\Profile\\LOCKS"));
        assert!(!is_ownership_lock_path(""));
        assert!(!is_ownership_lock_path("   "));
        assert!(!is_ownership_lock_path("/p/Default/"));
    }

    /// The lock files listed for a store: beside the material, a level
    /// above it, and in the store's own subdirectories, by name without
    /// case; nothing deeper, nothing that is not a lock name.
    #[test]
    fn lock_candidates_are_the_lock_files_around_the_material() {
        install_test_lock_names();
        let dir = std::env::temp_dir().join(format!("flodbadd-lock-cand-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let profile = dir.join("User Data");
        let default = profile.join("Default");
        let leveldb = default.join("Local Storage").join("leveldb");
        let deep = leveldb.join("too").join("deep");
        std::fs::create_dir_all(&deep).unwrap();
        for file in [
            profile.join("lockfile"),
            default.join("Cookies"),
            default.join("LOCK"),
            leveldb.join("LOCK"),
            leveldb.join("CURRENT"),
            deep.join("LOCK"),
        ] {
            std::fs::write(&file, "x").unwrap();
        }
        let material = vec![default.join("Cookies").to_string_lossy().to_string()];
        let mut found = lock_file_candidates(&material);
        found.sort();
        let mut expected: Vec<String> = [
            profile.join("lockfile"),
            default.join("LOCK"),
            leveldb.join("LOCK"),
        ]
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
        expected.sort();
        assert_eq!(found, expected);
        assert!(lock_file_candidates(&[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Off Windows the holders are read from the enumeration, never by path.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn lock_file_holders_read_empty_where_the_enumeration_sees_writers() {
        assert!(lock_file_holders(&["/p/LOCK".to_string()]).is_empty());
    }

    /// The Restart Manager names this process for a file it holds open for
    /// writing, which the handle enumeration leaves out.
    #[cfg(target_os = "windows")]
    #[test]
    fn a_file_held_for_writing_names_this_process() {
        let dir = std::env::temp_dir().join(format!("flodbadd-lock-hold-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("LOCK");
        let held = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&lock)
            .unwrap();
        let path = lock.to_string_lossy().to_string();
        let holders = lock_file_holders(&[path.clone()]);
        assert!(
            holders
                .get(&path)
                .is_some_and(|pids| pids.contains(&std::process::id())),
            "{holders:?}"
        );
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- one process's handle table (Windows; the parsing is pure) ---

    use handle_table::{ProcessHandleEntry, SystemHandleEntry, HEADER_BYTES};

    fn handle_entry(
        handle_value: usize,
        granted_access: u32,
        object_type_index: u32,
    ) -> ProcessHandleEntry {
        ProcessHandleEntry {
            handle_value,
            handle_count: 1,
            pointer_count: 1,
            granted_access,
            object_type_index,
            handle_attributes: 0,
            reserved: 0,
        }
    }

    /// A table as `NtQueryInformationProcess(ProcessHandleInformation)` and
    /// `NtQuerySystemInformation(SystemExtendedHandleInformation)` write it:
    /// the entry count, a reserved word, the entries.
    fn table_words<T: Copy>(entries: &[T]) -> Vec<u64> {
        let entry_bytes = std::mem::size_of_val(entries);
        let mut words = vec![0u64; (HEADER_BYTES + entry_bytes).div_ceil(8)];
        // SAFETY: the buffer holds the header and the entries.
        unsafe {
            let base = words.as_mut_ptr() as *mut u8;
            std::ptr::write(base as *mut usize, entries.len());
            std::ptr::copy_nonoverlapping(
                entries.as_ptr() as *const u8,
                base.add(HEADER_BYTES),
                entry_bytes,
            );
        }
        words
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_process_handle_entry_has_the_layout_windows_writes() {
        assert_eq!(std::mem::size_of::<ProcessHandleEntry>(), 40);
        assert_eq!(HEADER_BYTES, 16);
        assert_eq!(std::mem::offset_of!(ProcessHandleEntry, granted_access), 24);
        assert_eq!(
            std::mem::offset_of!(ProcessHandleEntry, object_type_index),
            28
        );
    }

    #[test]
    fn a_process_handle_table_is_read_in_place() {
        let entries = [
            handle_entry(0x4, 0x0012_0089, 42),
            handle_entry(0x1_0004, 0x0012_0089, 42),
            handle_entry(0x8, 0x001F_0003, 16),
        ];
        assert_eq!(
            handle_table::entries(&table_words(&entries)),
            Some(&entries[..])
        );
        assert_eq!(
            handle_table::entries(&table_words::<ProcessHandleEntry>(&[])),
            Some(&[][..])
        );
    }

    /// A header naming more entries than the buffer holds is refused, never
    /// read past the buffer.
    #[test]
    fn a_table_longer_than_its_buffer_is_refused() {
        let entries = [handle_entry(0x4, 0, 42), handle_entry(0x8, 0, 42)];
        let mut cut = table_words(&entries);
        cut.truncate(cut.len() - 1);
        assert_eq!(handle_table::entries(&cut), None);
        let mut huge = table_words::<ProcessHandleEntry>(&[]);
        // SAFETY: the buffer holds the header.
        unsafe { std::ptr::write(huge.as_mut_ptr() as *mut usize, usize::MAX) };
        assert_eq!(handle_table::entries(&huge), None);
        assert_eq!(handle_table::entries(&[]), None);
    }

    /// Named: a file handle held without a writer's rights, its value kept
    /// whole above 16 bits. Not named: a handle held for writing, appending,
    /// deleting or changing its ACL, and a handle of another object type.
    /// With the File type unknown, every handle without a writer's rights is
    /// named, as before the type was known.
    #[test]
    fn only_file_handles_held_without_a_writer_s_rights_are_named() {
        const FILE: u32 = 42;
        const EVENT: u32 = 16;
        const KEY: u32 = 44;
        let entries = [
            handle_entry(0x10, 0x0012_0089, FILE),     // FILE_GENERIC_READ
            handle_entry(0x14, 0x0012_019f, FILE),     // read and write
            handle_entry(0x18, 0x0001_0080, FILE),     // DELETE
            handle_entry(0x1c, 0x001F_0003, EVENT),    // EVENT_ALL_ACCESS
            handle_entry(0x20, 0x0002_0019, KEY),      // KEY_READ
            handle_entry(0x4_0010, 0x0012_0089, FILE), // above 16 bits
        ];
        assert_eq!(
            handle_table::file_handles_to_resolve(&entries, Some(FILE)),
            vec![0x10, 0x4_0010]
        );
        assert_eq!(
            handle_table::file_handles_to_resolve(&entries, None),
            vec![0x10, 0x20, 0x4_0010]
        );
    }

    /// A handle is named whatever its read rights, but only
    /// one carrying FILE_READ_DATA reads its file's content. One holding
    /// FILE_READ_ATTRIBUTES alone, FILE_READ_EA, FILE_EXECUTE, READ_CONTROL
    /// or SYNCHRONIZE does not: its path goes to
    /// `OpenFilesRead::without_read`.
    /// The right is the duplicate's, read when it is named, not the
    /// table snapshot's: a handle value can name another object by then. A
    /// duplicate held with a writer's rights now is closed unnamed, and an
    /// access that could not be read reads nothing. Pure: runs on every
    /// platform (the Windows read itself was not run here).
    #[test]
    fn only_a_handle_carrying_read_data_reads_its_file() {
        use handle_table::DuplicateUse;
        const FILE: u32 = 42;
        const FILE_READ_DATA: u32 = 0x0001;
        const FILE_WRITE_DATA: u32 = 0x0002;
        const FILE_READ_EA: u32 = 0x0008;
        const FILE_EXECUTE: u32 = 0x0020;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const READ_CONTROL: u32 = 0x0002_0000;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        let cases = [
            (FILE_GENERIC_READ, true),
            (FILE_READ_DATA | SYNCHRONIZE, true),
            (FILE_READ_ATTRIBUTES | SYNCHRONIZE, false),
            (FILE_READ_ATTRIBUTES, false),
            (FILE_READ_EA | READ_CONTROL, false),
            (FILE_EXECUTE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, false),
            (READ_CONTROL | SYNCHRONIZE, false),
            (0, false),
        ];
        for (access, reads) in cases {
            assert_eq!(handle_table::grants_read_data(access), reads, "{access:#x}");
            assert_eq!(
                handle_table::duplicate_use(Some(access)),
                DuplicateUse::Name { reads_data: reads },
                "{access:#x}"
            );
        }
        assert_eq!(
            handle_table::duplicate_use(None),
            DuplicateUse::Name { reads_data: false }
        );
        assert_eq!(
            handle_table::duplicate_use(Some(FILE_GENERIC_READ | FILE_WRITE_DATA)),
            DuplicateUse::Close
        );
        // The snapshot still chooses which handles are duplicated: every
        // handle without a writer's rights, whatever its read right then.
        let entries = [
            handle_entry(0x10, FILE_GENERIC_READ, FILE),
            handle_entry(0x18, FILE_READ_ATTRIBUTES, FILE),
            handle_entry(0x30, FILE_GENERIC_READ | FILE_WRITE_DATA, FILE),
        ];
        assert_eq!(
            handle_table::file_handles_to_resolve(&entries, Some(FILE)),
            vec![0x10, 0x18]
        );
    }

    #[test]
    fn the_writer_rights_are_write_append_delete_and_acl_change() {
        assert!(!handle_table::grants_writer_access(0x0012_0089)); // FILE_GENERIC_READ
        assert!(!handle_table::grants_writer_access(0x0010_0000)); // SYNCHRONIZE
        assert!(!handle_table::grants_writer_access(0x0002_0019)); // KEY_READ
        for access in [0x2, 0x4, 0x1_0000, 0x4_0000, 0x8_0000, 0x0012_019f] {
            assert!(handle_table::grants_writer_access(access), "{access:#x}");
        }
    }

    /// A first read has room for the owner's live count and an eighth more;
    /// a read that did not fit is followed by one at least as large as the
    /// kernel asked and twice the last.
    #[test]
    fn a_table_read_is_sized_from_the_live_count_then_from_what_the_kernel_asks() {
        let entry = std::mem::size_of::<ProcessHandleEntry>();
        let fits = |words: usize, entries: usize| words * 8 >= HEADER_BYTES + entries * entry;
        assert!(fits(
            handle_table::buffer_words(13_730),
            13_730 + 13_730 / 8
        ));
        assert!(fits(handle_table::buffer_words(0), 256));
        // A count no buffer could hold saturates; the read refuses it.
        assert!(handle_table::buffer_words(u64::MAX) >= usize::MAX / 8);
        let needed = (HEADER_BYTES + 1_100_140 * entry) as u32;
        let grown = handle_table::grown_buffer_words(1_000, needed);
        assert!(grown * 8 >= needed as usize);
        assert!(handle_table::grown_buffer_words(1_000, 8) >= 2_000);
        assert!(handle_table::grown_buffer_words(usize::MAX, u32::MAX) > 0);
    }

    fn system_entry(pid: usize, handle_value: usize, granted_access: u32) -> SystemHandleEntry {
        SystemHandleEntry {
            object: 0xffff_8000_0000_1000,
            unique_process_id: pid,
            handle_value,
            granted_access,
            creator_back_trace_index: 0,
            object_type_index: 42,
            handle_attributes: 0,
            reserved: 0,
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_system_handle_entry_has_the_layout_windows_writes() {
        assert_eq!(std::mem::size_of::<SystemHandleEntry>(), 40);
        assert_eq!(
            std::mem::offset_of!(SystemHandleEntry, unique_process_id),
            8
        );
        assert_eq!(std::mem::offset_of!(SystemHandleEntry, handle_value), 16);
        assert_eq!(std::mem::offset_of!(SystemHandleEntry, granted_access), 24);
        assert_eq!(
            std::mem::offset_of!(SystemHandleEntry, object_type_index),
            30
        );
    }

    #[test]
    fn the_system_table_is_read_in_place() {
        let entries = [
            system_entry(4, 0x10, 0x0012_0089),
            system_entry(101_952, 0x1_3bd0, 0x0012_0089),
        ];
        assert_eq!(
            handle_table::system_entries(&table_words(&entries)),
            Some(&entries[..])
        );
        let mut cut = table_words(&entries);
        cut.truncate(cut.len() - 1);
        assert_eq!(handle_table::system_entries(&cut), None);
    }

    #[test]
    fn bucket_by_pid_groups_handles_per_owner() {
        let entries = [
            system_entry(4, 0x10, 0),
            system_entry(1652, 0x20, 0),
            system_entry(4, 0x30, 0),
            system_entry(7, 0x40, 0),
        ];
        let buckets = handle_table::bucket_by_pid(&entries);
        assert_eq!(buckets.by_pid.len(), 3);
        assert_eq!(buckets.by_pid[&4], vec![0x10, 0x30]);
        assert_eq!(buckets.by_pid[&1652], vec![0x20]);
        assert_eq!(buckets.by_pid[&7], vec![0x40]);
        assert_eq!(
            buckets.handle_counts,
            HashMap::from([(4, 2), (1652, 1), (7, 1)])
        );
    }

    #[test]
    fn bucket_by_pid_empty_table() {
        assert_eq!(
            handle_table::bucket_by_pid(&[]),
            handle_table::HandleBuckets::default()
        );
    }

    #[test]
    fn handles_held_for_writing_or_replacing_are_never_resolved() {
        const FILE_READ_DATA: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const READ_CONTROL: u32 = 0x0002_0000;
        let entries = [
            system_entry(42, 0x10, FILE_READ_DATA | SYNCHRONIZE | READ_CONTROL),
            system_entry(42, 0x14, 0x0012_019f), // FILE_GENERIC_READ | FILE_GENERIC_WRITE
            system_entry(42, 0x18, 0x0000_0004 | SYNCHRONIZE), // append
            system_entry(42, 0x1c, 0x0001_0000 | FILE_READ_DATA), // delete (rename / replace)
            system_entry(42, 0x20, 0x0004_0000 | READ_CONTROL), // WRITE_DAC (securing a new directory)
            system_entry(42, 0x24, 0x0008_0000),                // WRITE_OWNER
            system_entry(42, 0x28, 0),
        ];
        let buckets = handle_table::bucket_by_pid(&entries);
        assert_eq!(buckets.by_pid[&42], vec![0x10, 0x28]);
        assert_eq!(buckets.handle_counts[&42], entries.len() as u64);
    }

    /// Pids and handle values above 16 bits stay whole: the owner 0x1_0004
    /// is not the owner 4, and a handle at 0x1_3bd0 is not the one at 0x3bd0
    /// (the system-wide table of `SystemHandleInformation` truncated both).
    #[test]
    fn pids_and_handle_values_above_sixteen_bits_stay_whole() {
        let entries = [
            system_entry(4, 0x3bd0, 0x0012_0089),
            system_entry(0x1_0004, 0x1_3bd0, 0x0012_0089),
            system_entry(0x1_0004, 0x3bd0, 0x0012_019f), // a writer at the alias
        ];
        let buckets = handle_table::bucket_by_pid(&entries);
        assert_eq!(buckets.by_pid[&4], vec![0x3bd0]);
        assert_eq!(buckets.by_pid[&0x1_0004], vec![0x1_3bd0]);
        assert_eq!(buckets.handle_counts[&0x1_0004], 2);
    }

    /// The shared snapshot is current for an owner whose live handle count
    /// equals the count of its entries, every handle counted: a process
    /// holding handles with a writer's rights forces no new snapshot.
    #[test]
    fn a_snapshot_is_current_while_the_owner_s_count_has_not_moved() {
        const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
        let buckets = handle_table::bucket_by_pid(&[
            system_entry(42, 0x10, 0x0012_0089), // FILE_GENERIC_READ
            system_entry(42, 0x14, EVENT_ALL_ACCESS),
            system_entry(42, 0x18, 0x0012_019f), // read and write
        ]);
        assert_eq!(buckets.by_pid[&42], vec![0x10]);
        assert!(buckets.is_current_for(42, Some(3)));
        assert!(
            !buckets.is_current_for(42, Some(1)),
            "the resolvable bucket is not the count"
        );
        assert!(!buckets.is_current_for(42, Some(4)));
        assert!(buckets.is_current_for(42, None));
        assert!(buckets.is_current_for(7, Some(0)));
        assert!(!buckets.is_current_for(7, Some(1)));
    }
}
