use crate::fim_events::{
    is_temp_directory_path, process_attribution_missing, FimEvent, FimEventStore, FimEventType,
    FIM_HASH_SIZE_THRESHOLD,
};
use crate::open_files::is_sensitive_path;
use crate::sensitive_paths::{classify_sensitive_path_labels_sync, is_fim_excluded_path};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use dashmap::DashMap;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use once_cell::sync::Lazy;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::time::Instant;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tracing::{debug, error, info, warn};
use undeadlock::CustomRwLock;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const FIM_ATTRIBUTION_CACHE_TTL_SECS: u64 = 10;
/// Negative (miss) entries live longer: Keychain atomic-rename staging leaves
/// no open FD, so re-probing every 1 Hz drain just burns `lsof` / probe budget.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const FIM_ATTRIBUTION_NEGATIVE_CACHE_TTL_SECS: u64 = 60;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const FIM_ATTRIBUTION_CACHE_MAX_ENTRIES: usize = 5_000;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const FIM_ATTRIBUTION_CACHE_PRUNE_INTERVAL: u64 = 500;
/// Hard cap on live OS probes (`lsof` / open-handle queries) per drain-time
/// backfill pass. Candidate selection can still examine up to
/// [`FIM_PROCESS_ATTRIBUTION_BACKFILL_LIMIT`] events, but Tier-3 work is
/// bounded so a Keychain rename storm cannot stall `get_file_events` for
/// seconds on every 1 Hz sync.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub const FIM_BACKFILL_TIER3_PROBE_LIMIT: usize = 4;
#[cfg(target_os = "windows")]
const FIM_HASH_WORK_QUEUE_CAPACITY: usize = 2_048;
#[cfg(any(target_os = "windows", test))]
const FIM_HASH_QUIET_DELAY_MS: u64 = 250;
/// The capacity of each channel of deferred lookups (sensitive events, the
/// rest) between the notification worker and the attribution worker.
#[cfg(target_os = "windows")]
const FIM_ATTRIBUTION_WORK_QUEUE_CAPACITY: usize = 2_048;
/// How many notifications may wait for their handling (`ReceiptQueue`). Past
/// it the watcher's thread waits for room, as it did when it handled them
/// itself.
#[cfg(target_os = "windows")]
const FIM_NOTIFICATION_QUEUE_CAPACITY: usize = 16_384;
/// When an event re-reads the ETW tables, in milliseconds after the event:
/// the kernel event of a fresh write is usually delivered after the file
/// monitor's notification, and a table entry lives
/// `l7_etw::ETW_FILE_TABLE_TTL_SECS` (30 s).
#[cfg(any(target_os = "windows", test))]
const FIM_ATTRIBUTION_RETRY_DELAYS_MS: [u64; 2] = [2_000, 8_000];
/// How long after the handling of an event its last lookup comes, at least:
/// the processes holding the file were listed then, and the session takes up
/// to `etw_fileio_payload::SESSION_DELIVERY_SLACK_MS` to deliver what they
/// did. The lookups are due a fixed time after the event, so an event that
/// waited for its handling catches up, down to this.
#[cfg(any(target_os = "windows", test))]
const FIM_ATTRIBUTION_AFTER_HANDLING_MS: u64 = 3_000;
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    FIM_ATTRIBUTION_AFTER_HANDLING_MS > crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS
        && FIM_ATTRIBUTION_AFTER_HANDLING_MS
            < FIM_ATTRIBUTION_RETRY_DELAYS_MS[FIM_ATTRIBUTION_RETRY_DELAYS_MS.len() - 1]
);
// The access record keeps a sensitive file whole until its writer is
// settled: the last attempt after the notification, plus the time the
// session takes to deliver the file's operations
// (`etw_fileio_payload::SENSITIVE_FILE_PIN`).
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    crate::etw_fileio_payload::SENSITIVE_FILE_PIN.as_millis() as u64
        >= FIM_ATTRIBUTION_RETRY_DELAYS_MS[FIM_ATTRIBUTION_RETRY_DELAYS_MS.len() - 1]
            + crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS
);
/// How old an event the drain-time backfill still attributes on Windows
/// while the ETW session runs: the time the ETW tables keep an operation
/// (`l7_etw::ETW_FILE_TABLE_TTL_SECS`). An older event is explained neither
/// by those tables nor by a probe of who holds the file now. The backfill
/// used to apply such an answer to every event of the path still missing a
/// writer, hours old included, and to move their `last_modified`, so an
/// incremental reader graded them again with a writer they never had. The
/// watcher's own deferred lookups (`FIM_ATTRIBUTION_RETRY_DELAYS_MS`) end
/// well within it.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const FIM_BACKFILL_MAX_EVENT_AGE_SECS: i64 = crate::l7_etw::ETW_FILE_TABLE_TTL_SECS as i64;

// The bound is the ETW tables' TTL, and the deferred lookups end inside it.
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    FIM_BACKFILL_MAX_EVENT_AGE_SECS as u64 == crate::l7_etw::ETW_FILE_TABLE_TTL_SECS
        && FIM_ATTRIBUTION_RETRY_DELAYS_MS[1] < FIM_BACKFILL_MAX_EVENT_AGE_SECS as u64 * 1_000
);

/// The age bound of the drain-time backfill, `None` for none: on Windows
/// while the ETW session runs, [`FIM_BACKFILL_MAX_EVENT_AGE_SECS`]. Without
/// the session the backfill is the only later attribution there is, and it
/// keeps its released behaviour. macOS and Linux keep it unbounded: their
/// kernel sources attach the writer to most events when they happen, and a
/// daemon that drains once per detector tick would otherwise lose the
/// kernel-table rescue its temp-staging events rely on.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn backfill_max_event_age(etw_running: bool) -> Option<chrono::Duration> {
    etw_running.then(|| chrono::Duration::seconds(FIM_BACKFILL_MAX_EVENT_AGE_SECS))
}

/// Whether the drain-time backfill still attributes an event stamped
/// `event_ts`, at `now`, under the bound `max_age`.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn backfill_admits(
    event_ts: DateTime<Utc>,
    now: DateTime<Utc>,
    max_age: Option<chrono::Duration>,
) -> bool {
    max_age.is_none_or(|max_age| now.signed_duration_since(event_ts) <= max_age)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct CachedAttribution {
    process_name: Option<String>,
    process_path: Option<String>,
    /// The writer was inferred (a holder of a directory), not measured.
    inferred: bool,
    recorded_at: Instant,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl CachedAttribution {
    fn is_negative(&self) -> bool {
        self.process_name.is_none() && self.process_path.is_none()
    }

    fn ttl_secs(&self) -> u64 {
        if self.is_negative() {
            FIM_ATTRIBUTION_NEGATIVE_CACHE_TTL_SECS
        } else {
            FIM_ATTRIBUTION_CACHE_TTL_SECS
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
static FIM_ATTRIBUTION_CACHE: Lazy<DashMap<String, CachedAttribution>> = Lazy::new(DashMap::new);

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
static FIM_CACHE_INSERT_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn prune_attribution_cache() {
    // `Instant::now() - TTL` panics within TTL seconds of boot (monotonic-from-
    // boot clock underflow). When uptime < TTL nothing can be older than the
    // window, so keep the entry.
    FIM_ATTRIBUTION_CACHE.retain(|_, v| {
        Instant::now()
            .checked_sub(std::time::Duration::from_secs(v.ttl_secs()))
            .map(|cutoff| v.recorded_at > cutoff)
            .unwrap_or(true)
    });

    if FIM_ATTRIBUTION_CACHE.len() > FIM_ATTRIBUTION_CACHE_MAX_ENTRIES {
        let mut entries: Vec<_> = FIM_ATTRIBUTION_CACHE
            .iter()
            .map(|e| (e.key().clone(), e.value().recorded_at))
            .collect();
        entries.sort_by_key(|(_, ts)| *ts);
        let to_remove = entries.len() - FIM_ATTRIBUTION_CACHE_MAX_ENTRIES;
        for (key, _) in entries.into_iter().take(to_remove) {
            FIM_ATTRIBUTION_CACHE.remove(&key);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn cache_attribution(
    path: &str,
    process_name: &Option<String>,
    process_path: &Option<String>,
    inferred: bool,
) {
    FIM_ATTRIBUTION_CACHE.insert(
        path.to_string(),
        CachedAttribution {
            process_name: process_name.clone(),
            process_path: process_path.clone(),
            inferred,
            recorded_at: Instant::now(),
        },
    );

    let count = FIM_CACHE_INSERT_COUNTER.fetch_add(1, Ordering::Relaxed);
    if count % FIM_ATTRIBUTION_CACHE_PRUNE_INTERVAL == 0 && count > 0 {
        prune_attribution_cache();
    }
}

/// Record that a live OS probe found no holder for `path`, so the next
/// drain(s) skip Tier-3 for this path until the negative TTL expires.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn cache_attribution_miss(path: &str) {
    cache_attribution(path, &None, &None, false);
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn lookup_cache(path: &str) -> Option<(Option<String>, Option<String>, bool)> {
    let entry = FIM_ATTRIBUTION_CACHE.get(path)?;
    if entry.recorded_at.elapsed().as_secs() > entry.ttl_secs() {
        return None;
    }
    Some((
        entry.process_name.clone(),
        entry.process_path.clone(),
        entry.inferred,
    ))
}

/// Whether a process holding `path` open is only a guess at its writer:
/// holding a directory open (an enumeration, a change watcher, a current
/// directory) writes nothing, so the holders of a directory event's own
/// path are no more measured than those of its parents. The
/// metadata query opens nothing exclusively. On Windows a file's holders
/// are chosen with what the ETW session saw of each (`choose_holder`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn holder_is_inferred(path: &Path) -> bool {
    path.is_dir()
}

/// Group backfill candidates by path, preserving first-seen (most recent)
/// path order. Many Keychain rename UIDs share one artifact path; probing
/// once and applying the result to every UID is the whole point of dedupe.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn group_backfill_candidates_by_path(
    candidates: &[FimEvent],
) -> (Vec<String>, std::collections::HashMap<String, Vec<String>>) {
    let mut path_order: Vec<String> = Vec::new();
    let mut uids_by_path: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for event in candidates {
        let entry = uids_by_path.entry(event.path.clone()).or_default();
        if entry.is_empty() {
            path_order.push(event.path.clone());
        }
        entry.push(event.uid.clone());
    }
    (path_order, uids_by_path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FimMode {
    CI,
    Desktop,
}

#[derive(Debug, Clone)]
pub struct FimConfig {
    pub hash_size_threshold: u64,
    /// Writes outside the sensitive set whose content is hashed anyway, with
    /// their writer's image ([`FimLayoutHashScope`]). Used on Windows only:
    /// the layout it describes exists there alone, and elsewhere the monitor
    /// hashes nothing for it. `None`: none.
    pub layout_hash_scope: Option<FimLayoutHashScope>,
    pub recursive: bool,
    /// A directory of the process's own, watched next to the roots, where
    /// the delivery probe creates its files ([`crate::fim_delivery`]). Not a
    /// temp, sensitive or operator root, so another file monitor on the host
    /// drops its events. `None`: delivery is not probed.
    pub delivery_probe_dir: Option<PathBuf>,
    /// File name prefixes of the probe files a shell writes into its temp
    /// directory for its own use (the caller's data: the detector params'
    /// runtime probe file names). Such a file directly in one of
    /// [`Self::own_check_temp_dirs`], whose write the kernel session
    /// recorded by a process this product launched for its own checks
    /// ([`crate::own_checks`]), is kept out of the store
    /// ([`FimEventStore::exclude_own_check_files`]). Used on Windows only,
    /// where those processes are recorded. Empty: nothing is kept out.
    pub own_check_file_prefixes: Vec<String>,
    /// The resolved temp directories those probe files are judged in (the
    /// caller's: the user profile's, the system's, the process's own).
    /// Empty: nothing is kept out.
    pub own_check_temp_dirs: Vec<PathBuf>,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            hash_size_threshold: FIM_HASH_SIZE_THRESHOLD,
            layout_hash_scope: None,
            recursive: true,
            delivery_probe_dir: None,
            own_check_file_prefixes: Vec::new(),
            own_check_temp_dirs: Vec::new(),
        }
    }
}

/// Writes outside the sensitive set whose content the monitor hashes
/// anyway: an executable an installer writes into an engine directory of its
/// own staging layout,
/// `<temp root>/<folder_prefix><GUID><folder_suffix>/<engine directory>/.../<name><executable extension>`,
/// the folder directly in a temp root named by `temp_root_markers`.
/// The shape is the caller's data (the WiX Burn layout of the detector
/// params, lowercased, with the Windows temp roots). For such a write the
/// monitor also hashes the writer's own image, and reports both on the event
/// ([`crate::fim_events::LayoutHashMeasurement`]): a reader takes an
/// executable whose content equals its writer's image as the installer
/// copying itself, which brings no new payload. When the two differ, the
/// monitor also compares the write with the engine copy that image makes of
/// itself (a WiX Burn bundle copies only its engine, the first part of its
/// file, into its clean room, with a few signature fields put back), which
/// the image's own headers describe byte for byte, and reports how many
/// bytes that copy has rewritten, up to `max_patched_bytes`.
///
/// Both files are short-lived (a Burn bundle removes its layout when it
/// exits, about 20 s after it started, or within a second when it has little
/// to do), so the monitor measures them itself: it looks at the write after a
/// short delay, again after that delay while the write's size changes, then
/// every `look_interval_ms`, for as long as `looks` of them take, until the
/// size has settled and the writer is known ([`layout_hash_budget`]). A read
/// is bounded by `max_bytes`; a file larger than that, gone, or unreadable
/// stays unmeasured (`None`), never a hash of part of it.
///
/// Windows only: the layout exists there alone. On another platform the
/// monitor does not take the scope and hashes nothing for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FimLayoutHashScope {
    pub folder_prefix: String,
    pub folder_suffix: String,
    pub engine_directories: Vec<String>,
    pub executable_extensions: Vec<String>,
    /// The temp roots a layout folder lies directly in, as path fragments
    /// (lowercase, `/`): `/appdata/local/temp/`, `/windows/temp/`.
    pub temp_root_markers: Vec<String>,
    pub max_bytes: u64,
    pub looks: u32,
    pub look_interval_ms: u64,
    /// The most bytes a write may hold rewritten and still be reported as
    /// the engine copy its writer's image makes of itself
    /// ([`crate::fim_events::LayoutHashMeasurement::writer_image_prefix_patched_bytes`]):
    /// a bound on top of the exact rule ([`engine_copy_rewritten_bytes`]). 0:
    /// only a copy with nothing rewritten.
    pub max_patched_bytes: u64,
}

impl FimLayoutHashScope {
    /// Whether `path` is an executable in an engine directory of a layout
    /// folder that lies directly in one of the temp roots. Case-insensitive,
    /// either separator. An incomplete scope (an empty list or wrapping, a
    /// zero bound or budget) matches nothing.
    pub fn matches(&self, path: &str) -> bool {
        if self.max_bytes == 0
            || self.looks == 0
            || self.look_interval_ms == 0
            || self.folder_prefix.is_empty()
            || self.folder_suffix.is_empty()
            || self.engine_directories.is_empty()
            || self.executable_extensions.is_empty()
            || self.temp_root_markers.is_empty()
        {
            return false;
        }
        let normalized = path.replace('\\', "/").to_ascii_lowercase();
        let segments: Vec<&str> = normalized.split('/').collect();
        let Some(file) = segments.last() else {
            return false;
        };
        let executable = self.executable_extensions.iter().any(|extension| {
            !extension.is_empty()
                && file.len() > extension.len()
                && file.ends_with(extension.as_str())
        });
        if !executable {
            return false;
        }
        // folder, engine directory, then at least the file below it.
        (0..segments.len().saturating_sub(2)).any(|index| {
            self.is_folder_name(segments[index])
                && self
                    .engine_directories
                    .iter()
                    .any(|directory| directory == segments[index + 1])
                && self.is_temp_root(&segments[..index].join("/"))
        })
    }

    fn is_folder_name(&self, segment: &str) -> bool {
        segment
            .strip_prefix(self.folder_prefix.as_str())
            .and_then(|rest| rest.strip_suffix(self.folder_suffix.as_str()))
            .is_some_and(is_guid_text)
    }

    /// `directory` (lowercase, `/`, no trailing separator) is one of the
    /// temp roots itself, not a directory below one. The markers are
    /// Windows path fragments, so the directory must have a Windows root: a
    /// drive letter (`c:/`) or a UNC or device prefix (`//server/`,
    /// `//?/c:/`). A POSIX path can end with the same fragments
    /// (`/tmp/x/appdata/local/temp`) and is no Windows temp root.
    fn is_temp_root(&self, directory: &str) -> bool {
        has_windows_path_root(directory)
            && self.temp_root_markers.iter().any(|marker| {
                let root = marker.trim_end_matches('/');
                !root.is_empty() && directory.ends_with(root)
            })
    }
}

/// `path` (lowercase, `/` separators) starts with a drive letter and its
/// separator (`c:/`) or with a UNC or device prefix (`//server/`,
/// `//?/c:/`, `//./`). In this crate's tests, a directory the layout hash
/// tests created on disk and declared a Windows root counts too, so the hash
/// worker can be exercised on real files off Windows.
fn has_windows_path_root(path: &str) -> bool {
    #[cfg(test)]
    if layout_hash_tests::is_declared_windows_root(path) {
        return true;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return true;
    }
    path.strip_prefix("//")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|server| !server.is_empty())
}

/// A GUID in its registry text form: 8-4-4-4-12 hex digits (RFC 4122).
fn is_guid_text(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    let widths = [8usize, 4, 4, 4, 12];
    groups.len() == widths.len()
        && groups.iter().zip(widths.iter()).all(|(group, width)| {
            group.len() == *width && group.chars().all(|c| c.is_ascii_hexdigit())
        })
}

/// How long the monitor measures a write in the layout hash scope, from the
/// moment it handled the event: the scope's own looks, and never less than
/// two look intervals past the last attribution retry, so a writer that
/// only that retry names is still there for a look to hash its image.
#[cfg(any(target_os = "windows", test))]
fn layout_hash_budget(scope: &FimLayoutHashScope) -> std::time::Duration {
    let interval = scope.look_interval_ms;
    let own = FIM_HASH_QUIET_DELAY_MS + u64::from(scope.looks) * interval;
    let last_attribution_retry = FIM_ATTRIBUTION_RETRY_DELAYS_MS
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    std::time::Duration::from_millis(own.max(last_attribution_retry + 2 * interval))
}

/// The scope of the running watcher, replaced whole when a watcher starts
/// (Windows only: see [`FimLayoutHashScope`]).
#[cfg(any(target_os = "windows", test))]
static LAYOUT_HASH_SCOPE: arc_swap::ArcSwapOption<FimLayoutHashScope> =
    arc_swap::ArcSwapOption::const_empty();

/// The probe files the running watcher keeps out of its store
/// ([`FimConfig::own_check_file_prefixes`], [`FimConfig::own_check_temp_dirs`]),
/// replaced whole when a watcher starts (Windows only).
#[cfg(target_os = "windows")]
static OWN_CHECK_FILE_SHAPE: arc_swap::ArcSwapOption<crate::fim_events::OwnCheckFileShape> =
    arc_swap::ArcSwapOption::const_empty();

/// How often the attribution worker keeps the recorded checks' probe files
/// out of the store ([`exclude_own_check_files`]).
#[cfg(target_os = "windows")]
const OWN_CHECK_FILE_PASS_PERIOD: std::time::Duration = std::time::Duration::from_secs(1);

// A writer has settled after the last deferred lookup and the time the
// session takes to deliver an operation; an event is judged once its writer
// has settled.
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    crate::fim_attribution::WRITER_SETTLE_MS
        >= FIM_ATTRIBUTION_RETRY_DELAYS_MS[FIM_ATTRIBUTION_RETRY_DELAYS_MS.len() - 1]
            + crate::etw_fileio_payload::SESSION_DELIVERY_SLACK_MS
        && crate::fim_events::OWN_CHECK_FILE_SETTLE_MS as u64
            == crate::fim_attribution::WRITER_SETTLE_MS
);

// A recorded check answers for every event still judged: it is kept after
// its release longer than the oldest event judged.
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    crate::own_checks::RETENTION_AFTER_RELEASE.as_millis()
        > crate::fim_events::OWN_CHECK_FILE_HORIZON_MS as u128
);

// An event is judged only while the kernel tables still hold its record.
#[cfg(any(target_os = "windows", test))]
const _: () = assert!(
    crate::fim_events::OWN_CHECK_FILE_HORIZON_MS as u64
        <= crate::l7_etw::ETW_FILE_TABLE_TTL_SECS * 1_000
);

/// Keep the probe files of the checks this product launched out of `store`
/// (Windows): one pass of [`FimEventStore::exclude_own_check_files`] with
/// the running watcher's shape and the recorded checks, each event measured
/// again from the kernel session's tables (its write, or its delete or
/// rename, nearest before it). Nothing is judged while the session does not
/// run: a writer read from a holder of the file is never enough.
#[cfg(target_os = "windows")]
fn exclude_own_check_files(store: &FimEventStore) {
    crate::own_checks::maintain();
    if !crate::l7_etw::is_available() {
        return;
    }
    let Some(shape) = OWN_CHECK_FILE_SHAPE.load_full() else {
        return;
    };
    let kernel_write = |event: &FimEvent| {
        etw_table_actor(
            &event.path,
            AttributionKind::of(event.event_type),
            event_time_ms(event.timestamp),
        )
        .and_then(|actor| {
            Some(crate::fim_events::KernelWrite {
                pid: actor.pid,
                at_ms: i64::try_from(actor.at_ms).ok()?,
            })
        })
    };
    let removed = store.exclude_own_check_files(
        Utc::now(),
        &shape,
        kernel_write,
        crate::own_checks::launched_at,
    );
    if removed > 0 {
        debug!(
            "FIM: kept {removed} probe file event(s) of this product's own checks out of the store"
        );
    }
}

/// blake3 of `path` (the digest of the sensitive-file hash), read in chunks
/// and bounded by `max_bytes`: `None` when the file is missing, unreadable,
/// larger than the bound, or changed size while it was read.
#[cfg(any(target_os = "windows", test))]
fn hash_file_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;

    let size = get_file_size_metadata(path)?;
    if size > max_bytes {
        return None;
    }
    let file = open_file_for_layout_hash(path).ok()?;
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut read: u64 = 0;
    loop {
        let n = reader.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        read += n as u64;
        hasher.update(&buffer[..n]);
    }
    (read == size && read <= max_bytes).then(|| hasher.finalize().to_hex().to_string())
}

#[cfg(target_os = "windows")]
fn open_file_for_layout_hash(path: &Path) -> std::io::Result<std::fs::File> {
    open_file_for_fim_hash(path)
}

#[cfg(all(test, not(target_os = "windows")))]
fn open_file_for_layout_hash(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// A file the layout scope's work hashed: a writer's image, or a
/// write in the scope, whose content is the image of the engine a bundle
/// then starts from it.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone)]
struct MeasuredFile {
    size: u64,
    modified: Option<std::time::SystemTime>,
    hash: String,
    /// When the monitor read it (the worker's clock).
    at: Instant,
}

/// The files hashed for the layout scope, by
/// [`crate::fim_events::windows_path_key`] (a writer's image path, from the
/// kernel session, and the path of the write that made the file, from the
/// directory notification, differ in case and separators), so an
/// image is read once while it is unchanged, and a file gone
/// since is still known by what the monitor read of it shortly before
/// ([`writer_image_hash`]).
#[cfg(any(target_os = "windows", test))]
static WRITER_IMAGE_HASHES: once_cell::sync::Lazy<undeadlock::CustomDashMap<String, MeasuredFile>> =
    once_cell::sync::Lazy::new(|| undeadlock::CustomDashMap::new("fim_writer_image_hashes"));
#[cfg(any(target_os = "windows", test))]
const WRITER_IMAGE_HASHES_MAX: usize = 256;

/// The writes found to be their writer's engine copy
/// ([`engine_copy_rewritten_bytes`]), by (image key, the image's content
/// hash, the write's content hash): the count, and when it was taken. A
/// write's events share its content, so its later events reuse the
/// comparison, also once the image is gone.
#[cfg(any(target_os = "windows", test))]
static ENGINE_COPY_COMPARISONS: once_cell::sync::Lazy<
    undeadlock::CustomDashMap<(String, String, String), (u64, Instant)>,
> = once_cell::sync::Lazy::new(|| undeadlock::CustomDashMap::new("fim_engine_copy_comparisons"));

/// Keep what the monitor read of `path` ([`WRITER_IMAGE_HASHES`]).
#[cfg(any(target_os = "windows", test))]
fn remember_measured_file(
    path: &str,
    size: u64,
    modified: Option<std::time::SystemTime>,
    hash: &str,
    at: Instant,
) {
    if WRITER_IMAGE_HASHES.len() >= WRITER_IMAGE_HASHES_MAX {
        WRITER_IMAGE_HASHES.clear();
    }
    WRITER_IMAGE_HASHES.insert(
        crate::fim_events::windows_path_key(path),
        MeasuredFile {
            size,
            modified,
            hash: hash.to_string(),
            at,
        },
    );
}

/// The hash of a writer's image, bounded like the write's own hash; `None`
/// when it cannot be measured. The image is read at its path: a file put
/// there after the process started is what gets hashed.
///
/// An image that cannot be read any more (gone, or being
/// removed) is known by the monitor's own read of that path taken at most
/// `recent` before `now`, as a writer image or as a write in the scope (the
/// engine a bundle copied into its clean room and started from there). A
/// bundle's engine copies are short-lived: the kernel session names a
/// write's writer up to seconds after the write, when the engine that wrote
/// it may have exited and its copy been removed. Never a read older than
/// `recent`, and never in place of a file still there: a file that changed
/// is read again, and one that cannot be read again is unmeasured.
#[cfg(any(target_os = "windows", test))]
fn writer_image_hash(
    image: &str,
    max_bytes: u64,
    now: Instant,
    recent: std::time::Duration,
) -> Option<String> {
    let path = Path::new(image);
    let key = crate::fim_events::windows_path_key(image);
    let Ok(metadata) = std::fs::metadata(path) else {
        return WRITER_IMAGE_HASHES
            .get(&key)
            .filter(|known| {
                known.size <= max_bytes && now.saturating_duration_since(known.at) <= recent
            })
            .map(|known| known.hash.clone());
    };
    let (size, modified) = (metadata.len(), metadata.modified().ok());
    if size > max_bytes {
        return None;
    }
    if let Some(known) = WRITER_IMAGE_HASHES.get(&key) {
        if known.size == size && known.modified == modified {
            return Some(known.hash.clone());
        }
    }
    let hash = hash_file_bounded(path, max_bytes)?;
    remember_measured_file(image, size, modified, &hash, now);
    Some(hash)
}

/// The hash of the write at `path`, gone by this look, when the monitor read
/// the file since `handled_at`, the moment it handled the write's event: a
/// look at that path then would have read the same. The events of one write
/// are looked at one after the other, and a file removed between two of these
/// looks was read for one event and not for the next.
///
/// Never an older read: it says nothing of what this event wrote.
#[cfg(any(target_os = "windows", test))]
fn content_read_since(
    path: &Path,
    max_bytes: u64,
    handled_at: std::time::Instant,
) -> Option<String> {
    WRITER_IMAGE_HASHES
        .get(&crate::fim_events::windows_path_key(
            &path.to_string_lossy(),
        ))
        .filter(|known| known.at >= handled_at && known.size <= max_bytes)
        .map(|known| known.hash.clone())
}

/// How many bytes the engine copy the WiX Burn bundle `image` makes of itself
/// ([`crate::burn_engine::EngineCopy`]) holds rewritten, when `copy_hash` is
/// the hash of that copy: as long as the bundle's headers say, with the
/// values those headers give where Burn rewrites them, and equal to the image
/// everywhere else. The count is of the rewritten bytes whose value changed,
/// and at most `limit`.
///
/// `None` for anything else: the hash of another content, an image that is
/// no bundle, more changed bytes than `limit`, an image over `max_bytes`,
/// gone or unreadable. The image is read whole in one pass and its content
/// must be `image_hash`, and the copy is made of the bytes that pass read, so
/// a count is always about the two contents the event reports.
///
/// The copy itself is not read: its hash was taken from the file, and the
/// bundle may have removed it since (the kernel session can name a write's
/// writer seconds after the write, a bundle with little to do is done in one).
#[cfg(any(target_os = "windows", test))]
fn engine_copy_rewritten_bytes(
    copy_hash: &str,
    image: &Path,
    image_hash: &str,
    max_bytes: u64,
    limit: u64,
) -> Option<u64> {
    use std::io::{Read, Seek};

    const CHUNK: usize = 64 * 1024;
    let image_len = get_file_size_metadata(image)?;
    if image_len > max_bytes {
        return None;
    }
    let mut image_file = open_file_for_layout_hash(image).ok()?;
    let engine = crate::burn_engine::EngineCopy::of_image(&mut image_file, image_len).ok()??;
    image_file.rewind().ok()?;
    let mut image_reader = image_file.take(image_len.saturating_add(1));
    let (mut copy_hasher, mut image_hasher) = (blake3::Hasher::new(), blake3::Hasher::new());
    let mut image_buffer = vec![0u8; CHUNK];
    let mut copy_buffer = vec![0u8; CHUNK];
    let (mut made, mut rewritten) = (0u64, 0u64);
    while made < engine.length() {
        let n = usize::try_from(engine.length() - made).map_or(CHUNK, |left| left.min(CHUNK));
        let (original, copied) = (&mut image_buffer[..n], &mut copy_buffer[..n]);
        image_reader.read_exact(original).ok()?;
        image_hasher.update(original);
        // The headers were read before this pass: they are this image's.
        if !engine.is_derived_from(made, original) {
            return None;
        }
        copied.copy_from_slice(original);
        engine.rewrite(made, copied);
        rewritten += copied
            .iter()
            .zip(original.iter())
            .filter(|(copy_byte, image_byte)| copy_byte != image_byte)
            .count() as u64;
        if rewritten > limit {
            return None;
        }
        copy_hasher.update(copied);
        made += n as u64;
    }
    if copy_hasher.finalize().to_hex().as_str() != copy_hash {
        return None;
    }
    // The rest of the image, for its hash.
    let mut image_read = made;
    loop {
        let n = image_reader.read(&mut image_buffer).ok()?;
        if n == 0 {
            break;
        }
        image_hasher.update(&image_buffer[..n]);
        image_read += n as u64;
    }
    (image_read == image_len && image_hasher.finalize().to_hex().as_str() == image_hash)
        .then_some(rewritten)
}

/// [`engine_copy_rewritten_bytes`] of a write of content `copy_hash` and its
/// writer's image `image` (content `image_hash`): from
/// [`ENGINE_COPY_COMPARISONS`] when another event of the same contents took
/// it at most `recent` before `now`, else read now, and kept when there is a
/// count. No count is not kept: an image one event could not read says
/// nothing of the two contents, and another event of the same write may still
/// read it.
#[cfg(any(target_os = "windows", test))]
fn engine_copy_comparison(
    copy_hash: &str,
    image: &str,
    image_hash: &str,
    max_bytes: u64,
    limit: u64,
    now: Instant,
    recent: std::time::Duration,
) -> Option<u64> {
    let key = (
        crate::fim_events::windows_path_key(image),
        image_hash.to_string(),
        copy_hash.to_string(),
    );
    if let Some(known) = ENGINE_COPY_COMPARISONS.get(&key) {
        if now.saturating_duration_since(known.1) <= recent {
            return Some(known.0).filter(|count| *count <= limit);
        }
    }
    let count =
        engine_copy_rewritten_bytes(copy_hash, Path::new(image), image_hash, max_bytes, limit)?;
    if ENGINE_COPY_COMPARISONS.len() >= WRITER_IMAGE_HASHES_MAX {
        ENGINE_COPY_COMPARISONS.clear();
    }
    ENGINE_COPY_COMPARISONS.insert(key, (count, now));
    Some(count)
}

/// The roots a [`FimWatcher`] watches, by who chose them.
///
/// Every event under an `operator` root is kept (the build-output
/// exclusions aside): an operator who names a directory (the
/// `start_file_monitor` paths, posture's `--paths`, the action's
/// `file_monitoring_paths`) wants all of it. The `defaults` are the roots
/// the software picked (the catalog's watch roots, the temp roots, the CI
/// defaults): their events get the same early drop as any path outside an
/// operator root, kept only when sensitive, temp or catalog-labelled
/// ([`should_keep_fim_event`]). AppData\Roaming, AppData\Local, ~/.config
/// and ~/.local/share are defaults watched for the credential stores inside
/// them, not for the churn around those.
///
/// The `stores` are a third class ([`crate::store_writers`]): their roots are
/// given to the kernel-time sensors whatever the other two classes hold, so
/// the processes that operate on a store file are recorded. A store root
/// that no operator or default root covers adds no file event: it is watched
/// for the record only ([`FimWatchRoots::store_only_roots`]). A caller that
/// was given no home to resolve the stores under says so
/// ([`FimWatchRoots::with_unresolved_stores`]) instead of passing none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FimWatchRoots {
    pub operator: Vec<PathBuf>,
    pub defaults: Vec<PathBuf>,
    pub stores: Vec<crate::store_writers::StoreSpec>,
    /// The stores were not resolved, and why (no home was given for them, or
    /// the one given was refused). `stores` is then empty, and the watcher
    /// publishes that state ([`crate::store_writers::configure_unresolved`]).
    pub stores_unresolved: Option<String>,
}

impl FimWatchRoots {
    /// Roots an operator chose.
    pub fn operator(paths: Vec<PathBuf>) -> Self {
        Self {
            operator: paths,
            defaults: Vec::new(),
            stores: Vec::new(),
            stores_unresolved: None,
        }
    }

    /// Roots the software chose.
    pub fn defaults(paths: Vec<PathBuf>) -> Self {
        Self {
            operator: Vec::new(),
            defaults: paths,
            stores: Vec::new(),
            stores_unresolved: None,
        }
    }

    /// The same roots, with the stores to record.
    pub fn with_stores(mut self, stores: Vec<crate::store_writers::StoreSpec>) -> Self {
        self.stores = stores;
        self.stores_unresolved = None;
        self
    }

    /// The same roots, with no store and the statement that the stores were
    /// not resolved: the caller was given no home for them.
    pub fn with_unresolved_stores(mut self, reason: &str) -> Self {
        self.stores = Vec::new();
        self.stores_unresolved = Some(reason.to_string());
        self
    }

    /// The directories of the stores (their roots and their pid-file roots)
    /// that no operator or default root covers, each once: what is watched
    /// for the record only. A store root at or below a watched root is
    /// already delivered with it.
    pub fn store_only_roots(&self) -> Vec<PathBuf> {
        let watched: Vec<String> = self
            .all()
            .iter()
            .map(|root| crate::fim_attribution::normalize(&root.to_string_lossy()))
            .map(|root| root.trim_end_matches('/').to_string())
            .filter(|root| !root.is_empty())
            .collect();
        let mut only: Vec<PathBuf> = Vec::new();
        for store in &self.stores {
            for root in store.roots.iter().chain(store.pid_file_roots.iter()) {
                let normalized = crate::fim_attribution::normalize(&root.to_string_lossy());
                let normalized = normalized.trim_end_matches('/');
                if normalized.is_empty() {
                    continue;
                }
                let covered = watched.iter().any(|watched| {
                    normalized == watched
                        || crate::fim_attribution::path_under_root(normalized, watched, true)
                });
                if !covered && !only.contains(root) {
                    only.push(root.clone());
                }
            }
        }
        only
    }

    /// Every root to watch, operator roots first, each once.
    pub fn all(&self) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = Vec::with_capacity(self.operator.len() + self.defaults.len());
        for path in self.operator.iter().chain(self.defaults.iter()) {
            if !all.contains(path) {
                all.push(path.clone());
            }
        }
        all
    }
}

/// The spellings an event path is matched against to tell it is under one of
/// the `operator` roots: each root as given and canonicalized, `\` folded to
/// `/`. macOS FSEvents reports events under the realpath
/// (`/private/var/folders/...`) while `tempfile` and most callers pass the
/// symlink-relative form (`/var/folders/...`); on Linux /tmp may also be a
/// symlink in some distros. Storing both shapes makes the prefix match work
/// under either reporting convention.
fn operator_keep_roots(operator: &[PathBuf]) -> Vec<String> {
    let mut spellings: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for p in operator {
        let raw = p.to_string_lossy().replace('\\', "/");
        if !raw.is_empty() {
            spellings.insert(raw);
        }
        if let Ok(canon) = std::fs::canonicalize(p) {
            let canon_str = canon.to_string_lossy().replace('\\', "/");
            if !canon_str.is_empty() {
                spellings.insert(canon_str);
            }
        }
    }
    spellings.into_iter().collect()
}

pub struct FimWatcher {
    _watcher: RecommendedWatcher,
    store: Arc<FimEventStore>,
    watch_paths: Vec<PathBuf>,
    running: Arc<AtomicBool>,
    /// The delivery probe, or why there is none.
    delivery: std::result::Result<Arc<crate::fim_delivery::DeliveryProbe>, String>,
    /// Wall-clock time of the last `get_events(incremental=true)` call.
    /// Mirrors `FlodbaddCapture::last_get_sessions_fetch_timestamp`. The next
    /// incremental call returns only events whose `last_modified` is strictly
    /// newer than this timestamp, so backfilled attribution / content-hash
    /// updates on existing events are picked up alongside fresh inserts.
    last_get_file_events_fetch_timestamp: Arc<CustomRwLock<DateTime<Utc>>>,
    /// The publications this watcher made when it started: its roots for
    /// the attribution sensors and its stores. [`FimWatcher::stop`]
    /// withdraws these, never what a watcher started later published. The
    /// stores' publication is replaced by [`FimWatcher::replace_stores`].
    roots_generation: u64,
    stores_generation: u64,
    /// The roots this watcher was started with, its stores as last replaced.
    roots: FimWatchRoots,
    recursive: bool,
    /// The store-only roots the directory watcher carries: each that
    /// existed when it was added, while the directory watcher is the event
    /// source (not while Endpoint Security is).
    notify_store_roots: Vec<PathBuf>,
    store_roots_on_notify: bool,
    #[cfg(target_os = "windows")]
    _hash_worker: Option<std::thread::JoinHandle<()>>,
    #[cfg(target_os = "windows")]
    _attribution_worker: Option<std::thread::JoinHandle<()>>,
}

pub const FIM_PROCESS_ATTRIBUTION_BACKFILL_LIMIT: usize = 128;

/// What [`FimWatcher::replace_stores`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreReplacement {
    /// The stores asked for are the ones published.
    Unchanged,
    /// Published again: `before` stores, now `after`.
    Replaced { before: usize, after: usize },
    /// A watcher started after this one replaced the publication: nothing
    /// was changed.
    NotPublished,
}

impl FimWatcher {
    /// Watch `paths`, every one of them an operator's choice: every event
    /// under them is kept (see [`FimWatchRoots`]). A caller that watches the
    /// default roots passes them as such through [`FimWatcher::start_with_roots`].
    pub fn start(paths: Vec<PathBuf>, config: FimConfig) -> Result<Self> {
        Self::start_with_roots(FimWatchRoots::operator(paths), config)
    }

    /// Watch `roots`: every event under an operator root is kept, the default
    /// roots' events get the early drop of [`should_keep_fim_event`].
    pub fn start_with_roots(roots: FimWatchRoots, config: FimConfig) -> Result<Self> {
        crate::l7_es::init_and_log_status();
        // The layout hash scope describes a Windows layout: taken there only.
        #[cfg(target_os = "windows")]
        LAYOUT_HASH_SCOPE.store(config.layout_hash_scope.clone().map(Arc::new));
        #[cfg(target_os = "windows")]
        OWN_CHECK_FILE_SHAPE.store({
            let temp_dirs: Vec<String> = config
                .own_check_temp_dirs
                .iter()
                .map(|dir| dir.to_string_lossy().to_string())
                .collect();
            let shape = crate::fim_events::OwnCheckFileShape::new(
                &config.own_check_file_prefixes,
                &temp_dirs,
            );
            (!shape.is_empty()).then(|| Arc::new(shape))
        });

        let paths = roots.all();
        // The store roots no watch root covers: given to the sensors and to
        // the directory watcher for the store-writer record, never a source
        // of file events (`fim_attribution::is_record_only`).
        let store_only_roots: Vec<PathBuf> = roots
            .store_only_roots()
            .into_iter()
            .filter(|root| !(config.recursive && is_forbidden_recursive_root(root)))
            .collect();
        let store = Arc::new(FimEventStore::new());
        let running = Arc::new(AtomicBool::new(true));
        let mut notify_store_roots: Vec<PathBuf> = Vec::new();

        #[cfg(target_os = "windows")]
        let (hash_tx, hash_rx) = std::sync::mpsc::sync_channel(FIM_HASH_WORK_QUEUE_CAPACITY);
        #[cfg(target_os = "windows")]
        let hash_worker = Some(
            spawn_fim_hash_worker(store.clone(), running.clone(), hash_rx)
                .context("Failed to spawn FIM hash worker")?,
        );
        #[cfg(target_os = "windows")]
        let (sensitive_attribution_tx, sensitive_attribution_rx) =
            std::sync::mpsc::sync_channel(FIM_ATTRIBUTION_WORK_QUEUE_CAPACITY);
        #[cfg(target_os = "windows")]
        let (other_attribution_tx, other_attribution_rx) =
            std::sync::mpsc::sync_channel(FIM_ATTRIBUTION_WORK_QUEUE_CAPACITY);
        #[cfg(target_os = "windows")]
        let attribution_tx = AttributionSender {
            sensitive: sensitive_attribution_tx,
            other: other_attribution_tx,
        };
        #[cfg(target_os = "windows")]
        let attribution_worker = Some(
            spawn_fim_attribution_worker(
                store.clone(),
                running.clone(),
                sensitive_attribution_rx,
                other_attribution_rx,
            )
            .context("Failed to spawn FIM attribution worker")?,
        );

        #[cfg(target_os = "linux")]
        check_inotify_limits(paths.len());

        // The watcher closure needs a forward-slash-normalized snapshot of
        // the operator's roots so the early-drop gate
        // (`should_keep_fim_event`) can accept any event under an operator-
        // requested path even when that path is non-sensitive AND non-temp
        // (e.g. a custom audit directory). The default roots are not in it:
        // their events take the early drop. Built once at start time so the
        // closure does not need to re-walk the roots on every event.
        let explicit_watch_roots: Arc<Vec<String>> = Arc::new(operator_keep_roots(&roots.operator));

        let store_clone = store.clone();
        let hash_threshold = config.hash_size_threshold;
        let explicit_clone = explicit_watch_roots.clone();
        // Set once Endpoint Security took over as the event source after
        // this watcher started (macOS): FSEvents events are dropped then.
        let fsevents_retired = Arc::new(AtomicBool::new(false));
        let fsevents_retired_clone = fsevents_retired.clone();
        #[cfg(target_os = "windows")]
        let hash_tx_clone = hash_tx.clone();
        #[cfg(target_os = "windows")]
        let attribution_tx_clone = attribution_tx.clone();
        // What the monitor does with one notification. `received_at` dates its
        // events with the moment it reached the monitor (Windows,
        // `ReceiptQueue`); `None` dates them when they are handled.
        let handle_notification = move |event: Event, received_at: Option<DateTime<Utc>>| {
            // Keep the fanotify writer table covering directories
            // created after start (its marks are per directory).
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            if matches!(
                event.kind,
                EventKind::Create(notify::event::CreateKind::Folder)
                    | EventKind::Create(notify::event::CreateKind::Any)
            ) {
                for p in &event.paths {
                    if p.is_dir() {
                        crate::fim_fanotify::remark_directory(p);
                    }
                }
            }
            // A deleted directory's marks went with its inodes: free
            // them, so the cap counts live marks and a directory
            // re-created at the same path is marked again.
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            if matches!(
                event.kind,
                EventKind::Remove(notify::event::RemoveKind::Folder)
            ) {
                for p in &event.paths {
                    crate::fim_fanotify::forget_directory(p);
                }
            }
            if let Some(fim_events) =
                translate_notify_event(&event, hash_threshold, explicit_clone.as_ref(), received_at)
            {
                for fim_event in fim_events {
                    #[cfg(target_os = "windows")]
                    let mut fim_event = fim_event;
                    // Only queue deferred content hashing for
                    // sensitive paths. Non-sensitive events (temp-staging
                    // and explicit-watch-root churn) bypass the hash
                    // worker entirely, preventing the Win32 sharing
                    // asymmetry where our FIM read-handle conflicts with
                    // build-tool exclusive opens on transient artifacts
                    // (Dart pub temp, MSBuild tlog, .vcxproj, target/,
                    // MSIX intermediate files, ...).
                    // An executable in an installer's own staging
                    // layout is hashed too, with its writer's image
                    // (FimLayoutHashScope), scoped by the caller's data:
                    // the event says the measurement is under way.
                    #[cfg(target_os = "windows")]
                    let hash_work = if fim_event.is_sensitive {
                        fim_hash_work_item_for_event(&fim_event, hash_threshold)
                    } else {
                        LAYOUT_HASH_SCOPE.load_full().and_then(|scope| {
                            fim_layout_hash_work_item_for_event(
                                &mut fim_event,
                                &scope,
                                std::time::Instant::now(),
                            )
                        })
                    };
                    #[cfg(target_os = "windows")]
                    let measured_uid = fim_event
                        .layout_hash
                        .is_some()
                        .then(|| fim_event.uid.clone());
                    #[cfg(target_os = "windows")]
                    let attribution_work = fim_attribution_work_item_for_event(
                        &fim_event,
                        crate::l7_etw::is_available(),
                    );
                    store_clone.insert(fim_event);
                    #[cfg(target_os = "windows")]
                    if let Some(hash_work) = hash_work {
                        let queued = queue_fim_hash_work(&hash_tx_clone, hash_work);
                        // A measurement the worker will not take is
                        // over: its reader does not wait for it.
                        if let (false, Some(uid)) = (queued, measured_uid.as_deref()) {
                            store_clone.finish_layout_hash(uid);
                        }
                    }
                    #[cfg(target_os = "windows")]
                    if let Some(attribution_work) = attribution_work {
                        queue_fim_attribution_work(&attribution_tx_clone, attribution_work);
                    }
                }
            }
        };
        // Windows: the watcher's own thread only dates each notification and
        // hands it on, and the handling runs on a thread of its own.
        #[cfg(target_os = "windows")]
        let mut on_notification = {
            let (receipts, notified) = ReceiptQueue::new(FIM_NOTIFICATION_QUEUE_CAPACITY);
            spawn_fim_notification_worker(running.clone(), notified, move |event, received_at| {
                handle_notification(event, Some(received_at))
            })
            .context("Failed to spawn FIM notification worker")?;
            let mut receipts = receipts;
            move |event: Event| {
                // The directory notification marks a store file changed for
                // its reader; the FileIo session records the process.
                if crate::store_writers::is_configured()
                    && !matches!(event.kind, EventKind::Access(_))
                {
                    let now = crate::store_writers::now_ms();
                    for p in &event.paths {
                        crate::store_writers::note_change(&p.to_string_lossy(), now);
                    }
                }
                receipts.take(event);
            }
        };
        #[cfg(not(target_os = "windows"))]
        let on_notification = move |event: Event| handle_notification(event, None);
        let mut watcher = RecommendedWatcher::new(
            move |result: std::result::Result<Event, notify::Error>| match result {
                Ok(_) if fsevents_retired_clone.load(Ordering::Acquire) => {}
                Ok(event) => on_notification(event),
                Err(e) => {
                    error!("FIM watcher error: {:?}", e);
                }
            },
            Config::default(),
        )
        .context("Failed to create FIM watcher")?;

        let mode = if config.recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };

        // macOS: Endpoint Security is the event source when its client is
        // up (kernel-time events with the writer attached). The ES client
        // subscribes on its own thread; give it a moment before deciding.
        #[cfg(target_os = "macos")]
        let es_source = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while !crate::l7_es::is_available() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            crate::l7_es::is_available()
        };
        #[cfg(not(target_os = "macos"))]
        let es_source = false;

        let mut delivery = match config.delivery_probe_dir.as_deref() {
            Some(dir) => crate::fim_delivery::DeliveryProbe::prepare(dir),
            None => Err("no probe directory configured".to_string()),
        };

        let mut actual_paths = Vec::new();
        {
            // Every root in one batch. On macOS each `watch` restarts the
            // FSEvents stream, one fseventsd registration per root (eleven
            // for the default roots), and a registration can block for many
            // seconds on a loaded host; the batch starts the stream once, at
            // `commit`. The other backends add each root as `watch` does.
            let mut batch = watcher.paths_mut();
            for path in &paths {
                if config.recursive && is_forbidden_recursive_root(path) {
                    // A configured path the guard refuses (operator
                    // configuration, or a CI workspace fallback): warn.
                    warn!(
                        "FIM: refusing to watch {} recursively (filesystem root or system tree)",
                        path.display()
                    );
                    continue;
                }
                if !path.exists() {
                    debug!("FIM: skipping non-existent path {}", path.display());
                    continue;
                }
                if es_source {
                    actual_paths.push(path.clone());
                    continue;
                }
                if let Err(e) = batch.add(path, mode) {
                    warn!("FIM: failed to watch {}: {}", path.display(), e);
                } else {
                    info!("FIM: watching {}", path.display());
                    actual_paths.push(path.clone());
                }
            }
            // The probe directory rides the same stream as the roots.
            if !es_source && !actual_paths.is_empty() {
                if let Ok(probe) = &delivery {
                    if let Err(e) = batch.add(probe.dir(), RecursiveMode::NonRecursive) {
                        delivery = Err(format!("{}: {}", probe.dir().display(), e));
                    }
                }
            }
            // The store-only roots ride it too, whole (a store keeps its
            // files below per-project directories). They are not roots the
            // status reports.
            if !es_source {
                for root in &store_only_roots {
                    if !root.exists() {
                        debug!("FIM: store root {} does not exist yet", root.display());
                        continue;
                    }
                    if let Err(e) = batch.add(root, RecursiveMode::Recursive) {
                        warn!("FIM: failed to watch store root {}: {}", root.display(), e);
                    } else {
                        notify_store_roots.push(root.clone());
                    }
                }
            }
            if let Err(e) = batch.commit() {
                // Nothing is watched: report no root, as a root whose own
                // `watch` failed was dropped before the batch.
                warn!("FIM: failed to start watching the roots: {}", e);
                actual_paths.clear();
                notify_store_roots.clear();
            }
        }

        if actual_paths.is_empty() {
            warn!("FIM: no valid watch paths, watcher started but inactive");
            delivery = Err("no root is watched".to_string());
        }

        // The roots the Endpoint Security sink filters on: the watched roots
        // and the probe directory (not a root the status reports, nor one
        // the attribution sensors confine to).
        #[cfg(target_os = "macos")]
        let es_roots: Vec<PathBuf> = {
            let mut roots = actual_paths.clone();
            if let Ok(probe) = &delivery {
                roots.push(probe.dir().to_path_buf());
            }
            roots
        };

        // Publish the roots for the kernel-time attribution sensors BEFORE the
        // event-source decision below, so the Endpoint Security source and the
        // FSEvents fallback are both covered. Without this the FSEvents
        // configuration -- which still reads the ES attribution table for the
        // writer pid -- would find it empty.
        let roots_generation = crate::fim_attribution::set_roots_with_record_only(
            &actual_paths,
            &store_only_roots,
            config.recursive,
        );
        // Whether the directory watcher carries the store-only roots: when
        // it is the event source (macOS also when an earlier watcher's
        // Endpoint Security sink sends this one back to FSEvents, below).
        #[cfg(target_os = "macos")]
        let mut store_roots_on_notify = !es_source;
        #[cfg(not(target_os = "macos"))]
        let store_roots_on_notify = !es_source;

        // The stores themselves, for the store-writer record the sensors
        // feed. Published with every start, also with none: a start is a new
        // instance of the record. A caller that had no home to resolve them
        // under publishes that instead.
        let stores_generation = if let Some(reason) = &roots.stores_unresolved {
            crate::store_writers::configure_unresolved(reason)
        } else {
            crate::store_writers::configure(&roots.stores)
        };

        #[cfg(target_os = "macos")]
        if es_source && !actual_paths.is_empty() {
            match crate::fim_es::install(&es_roots, config.recursive, roots_generation) {
                Some(rx) => {
                    info!(
                        "FIM: Endpoint Security is the event source for {} root(s) ({} spellings); FSEvents watcher idle",
                        actual_paths.len(),
                        crate::fim_es::root_count()
                    );
                    spawn_fim_es_consumer(
                        rx,
                        store.clone(),
                        running.clone(),
                        hash_threshold,
                        explicit_watch_roots.clone(),
                    );
                }
                None => {
                    // A previous watcher installed the sink (restart): fall
                    // back to FSEvents for this instance rather than lose
                    // the roots.
                    warn!(
                        "FIM: ES sink already installed; falling back to FSEvents for this watcher"
                    );
                    let mut batch = watcher.paths_mut();
                    for path in &actual_paths {
                        if let Err(e) = batch.add(path, mode) {
                            warn!("FIM: failed to watch {}: {}", path.display(), e);
                        }
                    }
                    store_roots_on_notify = true;
                    for root in store_only_roots.iter().filter(|root| root.exists()) {
                        if let Err(e) = batch.add(root, RecursiveMode::Recursive) {
                            warn!("FIM: failed to watch store root {}: {}", root.display(), e);
                        } else {
                            notify_store_roots.push(root.clone());
                        }
                    }
                    if let Ok(probe) = &delivery {
                        if let Err(e) = batch.add(probe.dir(), RecursiveMode::NonRecursive) {
                            delivery = Err(format!("{}: {}", probe.dir().display(), e));
                        }
                    }
                    if let Err(e) = batch.commit() {
                        warn!("FIM: failed to start watching the roots: {}", e);
                    }
                }
            }
        }

        // macOS: the Endpoint Security client was not subscribed within the
        // 3 s above (its Full Disk Access check can take minutes after an
        // install: 35 min on a macOS host, 2026-10-16). FSEvents carries the roots
        // meanwhile, with no writer on its events; once the client is up it
        // becomes the event source, as if it had been there at start.
        #[cfg(target_os = "macos")]
        if !es_source && !actual_paths.is_empty() && crate::l7_es::es_expected() {
            spawn_fim_es_late_takeover(
                es_roots.clone(),
                config.recursive,
                roots_generation,
                store.clone(),
                running.clone(),
                hash_threshold,
                explicit_watch_roots.clone(),
                fsevents_retired.clone(),
            );
        }
        #[cfg(not(target_os = "macos"))]
        let _ = &fsevents_retired;

        // Linux: kernel-time writer attribution for the same roots. On a
        // restart (paths changed) this extends the running table's marks
        // to the roots it does not cover yet.
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let mut marked_roots = actual_paths.clone();
            for root in store_only_roots.iter().filter(|root| root.exists()) {
                if !marked_roots.contains(root) {
                    marked_roots.push(root.clone());
                }
            }
            crate::fim_fanotify::init(&marked_roots);
            // A store root that does not exist yet is marked when it is
            // created.
            let awaited: Vec<PathBuf> = store_only_roots
                .iter()
                .filter(|root| !root.exists())
                .cloned()
                .collect();
            crate::fim_fanotify::await_roots(&awaited);
        }

        match &delivery {
            Ok(probe) => {
                probe.spawn_writer(running.clone());
                info!("FIM: delivery probe in {}", probe.dir().display());
            }
            Err(reason) => debug!("FIM: delivery not probed: {}", reason),
        }

        Ok(Self {
            _watcher: watcher,
            store,
            watch_paths: actual_paths,
            running,
            delivery,
            last_get_file_events_fetch_timestamp: Arc::new(CustomRwLock::new(Utc::now())),
            roots_generation,
            stores_generation,
            roots,
            recursive: config.recursive,
            notify_store_roots,
            store_roots_on_notify,
            #[cfg(target_os = "windows")]
            _hash_worker: hash_worker,
            #[cfg(target_os = "windows")]
            _attribution_worker: attribution_worker,
        })
    }

    pub fn stop(self) {
        self.running.store(false, Ordering::SeqCst);
        // Nothing reads the kernel-time attribution table while no watcher is
        // running, so stop paying for it. A restart re-publishes the roots.
        // Only this watcher's own publication is withdrawn: a watcher
        // started after it replaced the roots and the stores with its own,
        // and those stay, with the instance of the store-writer record.
        crate::fim_attribution::clear_roots_if(self.roots_generation);
        crate::store_writers::clear_if(self.stores_generation);
        // The Endpoint Security sink was this watcher's; the next watcher
        // installs its own instead of falling back to FSEvents.
        #[cfg(target_os = "macos")]
        crate::fim_es::uninstall_if(self.roots_generation);
        info!("FIM: watcher stopped");
    }

    /// The stores this watcher publishes for the record.
    pub fn stores(&self) -> &[crate::store_writers::StoreSpec] {
        &self.roots.stores
    }

    /// Why this watcher publishes no store, when its caller had no home for
    /// them.
    pub fn stores_unresolved(&self) -> Option<&str> {
        self.roots.stores_unresolved.as_deref()
    }

    /// The publication of this watcher's roots: which watcher a caller
    /// holds, across restarts.
    pub fn roots_generation(&self) -> u64 {
        self.roots_generation
    }

    /// Attach, change or detach this running watcher's stores, the watch
    /// roots untouched: the store-writer record is published again for
    /// `stores` (or as not resolved, with `unresolved`), the store-only roots
    /// follow in the attribution roots, the directory watcher and (Linux)
    /// the fanotify marks, and the events of every other root keep arriving
    /// into the same event store. Nothing happens when the stores are the
    /// ones published, or when a watcher started after this one replaced
    /// the publication (this one is stale and stops soon).
    ///
    /// Detaching publishes no store: nothing is recorded or read for one
    /// from then on. A fanotify mark already placed on a detached store
    /// directory stays until the directory goes (marks are not removed
    /// here); nothing records from it, since no store is published.
    pub fn replace_stores(
        &mut self,
        stores: Vec<crate::store_writers::StoreSpec>,
        unresolved: Option<String>,
    ) -> StoreReplacement {
        let unresolved = if stores.is_empty() { unresolved } else { None };
        if stores == self.roots.stores && unresolved == self.roots.stores_unresolved {
            return StoreReplacement::Unchanged;
        }
        let published = match &unresolved {
            Some(reason) => {
                crate::store_writers::configure_unresolved_if(self.stores_generation, reason)
            }
            None => crate::store_writers::configure_if(self.stores_generation, &stores),
        };
        let Some(stores_generation) = published else {
            return StoreReplacement::NotPublished;
        };
        self.stores_generation = stores_generation;
        let before = self.roots.stores.len();
        let after = stores.len();
        let old_only = self.store_only_roots();
        self.roots.stores = stores;
        self.roots.stores_unresolved = unresolved;
        let new_only = self.store_only_roots();
        crate::fim_attribution::replace_record_only_if(self.roots_generation, &new_only);

        if self.store_roots_on_notify {
            let removed: Vec<PathBuf> = self
                .notify_store_roots
                .iter()
                .filter(|root| !new_only.contains(root))
                .cloned()
                .collect();
            let added: Vec<PathBuf> = new_only
                .iter()
                .filter(|root| root.exists() && !self.notify_store_roots.contains(root))
                .cloned()
                .collect();
            if !removed.is_empty() || !added.is_empty() {
                let mut batch = self._watcher.paths_mut();
                for root in &removed {
                    if let Err(e) = batch.remove(root) {
                        debug!("FIM: store root {} not unwatched: {}", root.display(), e);
                    }
                }
                let mut watched = Vec::new();
                for root in &added {
                    match batch.add(root, RecursiveMode::Recursive) {
                        Ok(()) => watched.push(root.clone()),
                        Err(e) => {
                            warn!("FIM: failed to watch store root {}: {}", root.display(), e)
                        }
                    }
                }
                match batch.commit() {
                    Ok(()) => {
                        self.notify_store_roots
                            .retain(|root| !removed.contains(root));
                        self.notify_store_roots.extend(watched);
                    }
                    Err(e) => warn!("FIM: failed to change the watched store roots: {}", e),
                }
            }
        }

        // Linux: the fanotify marks of the store roots added (a root that
        // does not exist yet is awaited), and the store directories' masks
        // for the stores now published.
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let added: Vec<PathBuf> = new_only
                .iter()
                .filter(|root| !old_only.contains(root))
                .cloned()
                .collect();
            let existing: Vec<PathBuf> =
                added.iter().filter(|root| root.exists()).cloned().collect();
            let awaited: Vec<PathBuf> = added
                .iter()
                .filter(|root| !root.exists())
                .cloned()
                .collect();
            // A detached store's directories are masked again when a store
            // holds them again, whatever inode they have by then.
            crate::fim_fanotify::forget_unpublished_store_masks();
            crate::fim_fanotify::init(&existing);
            crate::fim_fanotify::await_roots(&awaited);
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        let _ = &old_only;

        info!(
            "FIM: stores replaced on the running watcher ({} -> {} store(s))",
            before, after
        );
        StoreReplacement::Replaced { before, after }
    }

    /// The store-only roots of the stores in place: the stores' roots no
    /// watch root covers, without those the recursive guard refuses.
    fn store_only_roots(&self) -> Vec<PathBuf> {
        self.roots
            .store_only_roots()
            .into_iter()
            .filter(|root| !(self.recursive && is_forbidden_recursive_root(root)))
            .collect()
    }

    pub fn store(&self) -> &FimEventStore {
        &self.store
    }

    /// Return a clonable handle to the event store so callers can drop any
    /// outer guard (e.g. a `FIM_WATCHER` `RwLock` read guard) before doing
    /// slow work like live process attribution probing or JSON serialization.
    /// `FimEventStore` is internally lock-free (DashMap), so concurrent
    /// readers are safe and writers (e.g. `start_file_monitor`) won't be
    /// starved.
    pub fn store_arc(&self) -> Arc<FimEventStore> {
        self.store.clone()
    }

    pub fn watch_paths(&self) -> &[PathBuf] {
        &self.watch_paths
    }

    /// The watcher was started and not stopped. Says nothing about whether
    /// events still arrive: [`FimWatcher::delivery_status`] does.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Whether file events reach this watcher, measured by its delivery
    /// probe ([`crate::fim_delivery`]).
    pub fn delivery_status(&self) -> crate::fim_delivery::FimDeliveryStatus {
        match &self.delivery {
            Ok(probe) => probe.status(),
            Err(reason) => crate::fim_delivery::FimDeliveryStatus::not_probed(reason.clone()),
        }
    }

    /// Clone the cursor handle (`Arc<CustomRwLock<DateTime<Utc>>>`) so callers can
    /// drive the incremental fetch loop without holding any outer
    /// `FIM_WATCHER` read guard while waiting on the cursor lock. The cursor
    /// is shared with `get_events` and is advanced unconditionally on each
    /// call to it.
    pub fn fetch_cursor(&self) -> Arc<CustomRwLock<DateTime<Utc>>> {
        self.last_get_file_events_fetch_timestamp.clone()
    }

    /// Return FIM events, optionally incrementally based on `last_modified`.
    /// Mirrors `FlodbaddCapture::get_sessions(incremental: bool)`:
    /// - read the cursor lock, capture `now = Utc::now()`
    /// - call `store.get_events_modified_since(last_ts)` when `incremental`,
    ///   else `store.get_all_events()`
    /// - write `now` back into the cursor lock unconditionally so the next
    ///   caller resumes from there
    ///
    /// Incremental callers must tolerate occasional duplicates around the
    /// instant the cursor is advanced; the merge layer (helper-side or core-
    /// side cache) keys by `uid` so re-emitting an event is idempotent.
    pub async fn get_events(&self, incremental: bool) -> Vec<FimEvent> {
        let now = Utc::now();
        let last_fetch_ts = {
            let reader = self.last_get_file_events_fetch_timestamp.read().await;
            *reader
        };

        let events = if incremental {
            self.store.get_events_modified_since(last_fetch_ts)
        } else {
            self.store.get_all_events()
        };

        let mut writer = self.last_get_file_events_fetch_timestamp.write().await;
        *writer = now;

        events
    }
}

/// Wait for the Endpoint Security client, then make it the event source of a
/// watcher that started on FSEvents. The sink is installed before FSEvents is
/// retired, so the switch can duplicate an event, never lose one.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn spawn_fim_es_late_takeover(
    paths: Vec<PathBuf>,
    recursive: bool,
    owner: u64,
    store: Arc<FimEventStore>,
    running: Arc<AtomicBool>,
    hash_threshold: u64,
    explicit_watch_roots: Arc<Vec<String>>,
    fsevents_retired: Arc<AtomicBool>,
) {
    let spawned = std::thread::Builder::new()
        .name("fim-es-late".into())
        .spawn(move || {
            let started = std::time::Instant::now();
            while running.load(Ordering::SeqCst) && !crate::l7_es::is_available() {
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            if !running.load(Ordering::SeqCst) {
                return;
            }
            match crate::fim_es::install(&paths, recursive, owner) {
                Some(rx) => {
                    spawn_fim_es_consumer(rx, store, running, hash_threshold, explicit_watch_roots);
                    fsevents_retired.store(true, Ordering::Release);
                    info!(
                        "FIM: Endpoint Security came up {} s after the file monitor; it is now the event source for {} root(s) ({} spellings); FSEvents watcher idle",
                        started.elapsed().as_secs(),
                        paths.len(),
                        crate::fim_es::root_count()
                    );
                }
                None => warn!(
                    "FIM: Endpoint Security came up, but its sink is already installed; FSEvents stays the event source"
                ),
            }
        });
    if let Err(e) = spawned {
        warn!("FIM: could not start the Endpoint Security takeover: {}", e);
    }
}

/// Consumer for the Endpoint Security FIM source: shapes each kernel event
/// as the `notify` event the translation already understands, with the
/// writer attached, coalesces write bursts, and inserts into the store.
#[cfg(target_os = "macos")]
fn spawn_fim_es_consumer(
    rx: std::sync::mpsc::Receiver<crate::fim_es::FimSourceEvent>,
    store: Arc<FimEventStore>,
    running: Arc<AtomicBool>,
    hash_threshold: u64,
    explicit_watch_roots: Arc<Vec<String>>,
) {
    use crate::fim_es::{Coalescer, FimSourceKind};
    use notify::event::{CreateKind, DataChange, ModifyKind, RemoveKind, RenameMode};
    let spawned = std::thread::Builder::new()
        .name("fim-es".into())
        .spawn(move || {
            let mut coalescer = Coalescer::new(std::time::Duration::from_millis(500));
            while running.load(Ordering::SeqCst) {
                let source = match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                    Ok(ev) => ev,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                };
                if !coalescer.admit(&source, std::time::Instant::now()) {
                    continue;
                }
                let kind = match source.kind {
                    FimSourceKind::Create => EventKind::Create(CreateKind::Any),
                    FimSourceKind::Modify => EventKind::Modify(ModifyKind::Data(DataChange::Any)),
                    FimSourceKind::Rename => EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
                    FimSourceKind::Delete => EventKind::Remove(RemoveKind::Any),
                };
                let event = Event::new(kind).add_path(PathBuf::from(&source.path));
                let Some(fim_events) = translate_notify_event_with_attribution(
                    &event,
                    hash_threshold,
                    explicit_watch_roots.as_ref(),
                    Some((source.pid, &source.process_name, &source.process_path)),
                    None,
                ) else {
                    continue;
                };
                for fim_event in fim_events {
                    store.insert(fim_event);
                }
            }
        });
    if let Err(e) = spawned {
        error!("FIM: could not spawn the ES consumer thread: {}", e);
    }
}

/// Decide whether a raw notify event for `path_str` is worth promoting to a
/// `FimEvent`. The detector pipeline only consumes sensitive findings and
/// suspicious temp staging, so churn from build trees, browser caches, and
/// other dev-machine noise is dropped here BEFORE we hash the file or run
/// process attribution -- both of which dominate FIM CPU on busy hosts
/// (FP-FIM-CPU-1).
///
/// Accept rules (any one is enough):
/// 1. The path matches a sensitive credential pattern shipped via the
///    CloudModel (`is_sensitive_path`), OR
/// 2. The path is in a temp-staging directory recognized by
///    `is_temp_directory_path` (canonical malware drop sites), OR
/// 3. The path is under one of the operator-requested explicit watch
///    roots (`explicit_watch_roots`). Operators that hand a custom
///    audit dir to `FimWatcher::start` deliberately want everything
///    under it tracked. The default roots are not explicit
///    ([`FimWatchRoots`]), OR
/// 4. The sensitive-paths catalog labels the path
///    (`classify_sensitive_path_labels_sync`). The detector reads labelled
///    paths as sensitive material (`/.kube/`, `/.docker/` beyond the files
///    `is_sensitive_path` names, lower-case spellings of Windows patterns)
///    or as agent surfaces (`/.claude/`), and the label table is in force
///    from start while the pattern snapshot is the smaller compiled-in set
///    until the process puts the catalog in force
///    (`sensitive_paths::refresh_catalog_snapshots`).
///
/// Reject rule (overrides ALL accept rules):
/// - The path matches one of the build-output / browser-cache patterns
///   shipped via `sensitive-paths-db.json::fim_excluded_path_patterns`
///   (`is_fim_excluded_path`). These are structurally noisy --
///   `target/release/`, `node_modules/`, browser `Code Cache`, ... --
///   and have no security-relevant signal even if they happen to live
///   under a sensitive watch root.
fn should_keep_fim_event(path_str: &str, explicit_watch_roots: &[String]) -> (bool, bool) {
    if is_fim_excluded_path(path_str) {
        return (false, false);
    }
    // Under a store root that no watch root covers: watched for the
    // store-writer record, never a file event.
    if crate::fim_attribution::is_record_only(path_str) {
        return (false, false);
    }

    let sensitive = is_sensitive_path(path_str);
    if sensitive {
        return (true, true);
    }

    let normalized = path_str.replace('\\', "/");
    if is_temp_directory_path(&normalized) {
        return (true, false);
    }

    let lower_normalized = normalized.to_lowercase();
    let under_explicit = explicit_watch_roots.iter().any(|root| {
        if root.is_empty() {
            return false;
        }
        let root_lower = root.to_lowercase();
        lower_normalized == root_lower || lower_normalized.starts_with(&format!("{}/", root_lower))
    });

    if under_explicit {
        return (true, false);
    }

    if !classify_sensitive_path_labels_sync(&[path_str.to_string()]).is_empty() {
        return (true, false);
    }

    (false, false)
}

fn translate_notify_event(
    event: &Event,
    hash_threshold: u64,
    explicit_watch_roots: &[String],
    received_at: Option<DateTime<Utc>>,
) -> Option<Vec<FimEvent>> {
    translate_notify_event_with_attribution(
        event,
        hash_threshold,
        explicit_watch_roots,
        None,
        received_at,
    )
}

/// `attribution` = the writer already known at event time (kernel source:
/// ES on macOS); `None` runs the tiered lookup. `received_at` = when the
/// notification reached the monitor: its events are dated then, and their
/// writer looked up at that time. `None` dates them once they are handled.
fn translate_notify_event_with_attribution(
    event: &Event,
    hash_threshold: u64,
    explicit_watch_roots: &[String],
    attribution: Option<(u32, &str, &str)>,
    received_at: Option<DateTime<Utc>>,
) -> Option<Vec<FimEvent>> {
    #[cfg(target_os = "windows")]
    let _ = hash_threshold;
    // Events were lost: what a name stands for since is not known.
    #[cfg(target_os = "windows")]
    if event.need_rescan() {
        SEEN_DIRECTORIES.clear();
    }

    // The delivery probe's own files: counted as delivered, never stored
    // (whatever the kind: a create may come back as an access or a metadata
    // change on some backends).
    if !event.paths.is_empty() && event.paths.iter().all(|p| crate::fim_delivery::observe(p)) {
        return None;
    }

    let event_type = match &event.kind {
        EventKind::Create(_) => FimEventType::Create,
        EventKind::Modify(modify_kind) => match modify_kind {
            notify::event::ModifyKind::Name(_) => FimEventType::Rename,
            _ => FimEventType::Modify,
        },
        EventKind::Remove(_) => FimEventType::Delete,
        _ => return None,
    };

    let mut fim_events = Vec::new();
    for path in &event.paths {
        // Windows: `notify` hands back the spelling the writer used, so the
        // same file shows up as `C:\Users\RUNNER~1\...` (8.3 short name,
        // `%TEMP%` on the CI runners) and `C:\Users\runneradmin\...`
        // under different events. Downstream identity (finding keys, the
        // attribution table, dedup) is by path string, so the security
        // gate served two temp_modify findings for one staged file, one of
        // them with a null writer (2026-09-08). Fold the short-name
        // directories to their long form. The file itself is not opened
        // (the canonicalize this replaces did): its producer is usually
        // still at work on it (`fold_short_names`).
        #[cfg(target_os = "windows")]
        let folded = PathBuf::from(crate::win_path_normalize::fold_short_names(
            &path.to_string_lossy(),
        ));
        #[cfg(target_os = "windows")]
        let path: &Path = folded.as_path();
        let path_str = path.to_string_lossy().to_string();
        if crate::fim_delivery::observe(path) {
            continue;
        }

        // Early-drop: skip hashing, attribution, and store insertion for
        // events that fall outside the sensitive / temp / explicit-watch
        // accept set, OR that match the build-output exclusion list.
        let (keep, sensitive) = should_keep_fim_event(&path_str, explicit_watch_roots);
        if !keep {
            continue;
        }

        // A directory's own modify event is its last-write time moving
        // because an entry inside it changed: not a write, and no writer to
        // name. The child's own event carries the change and its writer.
        // Windows raises most of them, the last one as the directory is
        // removed, and the entry is read once, for this and for the size.
        #[cfg(target_os = "windows")]
        let entry = if event_type == FimEventType::Delete {
            NamedEntry::Unread
        } else {
            entry_without_opening(path)
        };
        #[cfg(target_os = "windows")]
        let own_modify = is_a_directory_s_own_modify(event_type, &path_str, entry);
        #[cfg(not(target_os = "windows"))]
        let own_modify = event_type == FimEventType::Modify && path_is_directory(path);
        if own_modify {
            continue;
        }

        // Gate content hashing on `sensitive`. Non-sensitive events
        // (temp-staging files, files under operator-specified explicit
        // watch roots) get `hash = None`: a consumer tracks content
        // changes for sensitive files only. Hashing them anyway opens a
        // file handle that races with build-tool exclusive opens (Win32
        // sharing asymmetry), causing MSBuild MSB8066 "process cannot
        // access the file" failures on Windows CI runners, and is wasted
        // I/O everywhere else.
        // For the same reason the Windows size comes from the directory
        // entry, not from `is_file` / `metadata`, which open the file.
        #[cfg(target_os = "windows")]
        let (size, hash) = match entry {
            NamedEntry::File(size) => (Some(size), None),
            NamedEntry::Directory | NamedEntry::Unread => (None, None),
        };
        #[cfg(not(target_os = "windows"))]
        let (size, hash) = if event_type != FimEventType::Delete && path.is_file() {
            if sensitive {
                get_file_metadata(path, hash_threshold)
            } else {
                (get_file_size_metadata(path), None)
            }
        } else {
            (None, None)
        };

        let labels = classify_sensitive_path_labels_sync(&[path_str.clone()]);
        // Attribution is expensive and platform-dependent, so only attempt it for
        // sensitive or temp-ish paths that are likely to matter for vuln correlation;
        // a path only the catalog labels gets the kernel tables, never a probe.
        let (process_name, process_path, process_pid, writer_inferred) = match attribution {
            Some((pid, name, proc_path)) if !name.is_empty() || !proc_path.is_empty() => (
                Some(name.to_string()).filter(|n| !n.is_empty()),
                Some(proc_path.to_string()).filter(|p| !p.is_empty()),
                Some(pid).filter(|pid| *pid > 0),
                false,
            ),
            _ => best_effort_process_attribution(
                path,
                sensitive,
                !labels.is_empty(),
                event_type,
                received_at,
            ),
        };
        let writer_unmeasured = unmeasured_at_insertion(
            process_name.is_some() || process_path.is_some(),
            writer_inferred,
            unnamed_writer_unmeasured(),
        );

        // The store learns of the event now, whenever it is dated: a reader
        // that follows `last_modified` misses none handled late.
        let handled_at = Utc::now();
        let ts = received_at.unwrap_or(handled_at);
        let uid = FimEvent::compute_uid(&path_str, &event_type, &ts);

        fim_events.push(FimEvent {
            path: path_str,
            event_type,
            timestamp: ts,
            size,
            hash,
            process_name,
            process_path,
            process_pid: process_pid,
            writer_inferred,
            writer_unmeasured,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: sensitive,
            labels,
            uid,
            layout_hash: None,
            last_modified: handled_at,
        });
    }

    if fim_events.is_empty() {
        None
    } else {
        Some(fim_events)
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct FimHashWorkItem {
    uid: String,
    path: PathBuf,
    size: u64,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    hash_threshold: u64,
    ready_at: std::time::Instant,
    /// A write in the layout hash scope ([`FimLayoutHashScope`]): hashed once
    /// its size settles, with its writer's image. `None`: a sensitive file.
    layout: Option<LayoutHashStage>,
}

/// Where a layout write's measurement stands (see
/// [`process_fim_layout_hash_work_item`]).
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone)]
struct LayoutHashStage {
    max_bytes: u64,
    max_patched_bytes: u64,
    look_interval: std::time::Duration,
    /// When the monitor handled the event: a read of the file since then
    /// stands for a look of this one ([`content_read_since`]).
    handled_at: std::time::Instant,
    /// How old a read of a file gone since may be, to stand for it (the
    /// measurement's own budget, [`layout_hash_budget`]).
    recent: std::time::Duration,
    /// No look is scheduled past this ([`layout_hash_budget`]).
    deadline: std::time::Instant,
    /// The write's own content hash, once taken.
    content_hash: Option<String>,
    /// The writer's image as the event names it, once it does. Another one
    /// named later starts over.
    image: Option<LayoutWriterImage>,
}

/// What the looks at a layout write have of its writer's image.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone)]
struct LayoutWriterImage {
    /// [`crate::fim_events::windows_path_key`] of its path.
    key: String,
    hash: Option<String>,
    /// The write is compared with it: the count, if it is its engine copy.
    compared: Option<Option<u64>>,
}

/// How often a layout write whose content is hashed is looked at while its
/// writer is not named yet, or is only a guess whose image is measured: the
/// kernel session names a writer up to seconds after its write, and a
/// bundle's engine copy is removed about two seconds after the engine wrote,
/// so its image is hashed within this of the naming. A look then only reads
/// the event's writer from the store.
#[cfg(any(target_os = "windows", test))]
const LAYOUT_WRITER_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// The layout hash work for a write in `scope`, whatever its size at event
/// time (the copy is often empty when its create is reported). The event is
/// marked as being measured, until the budget's end at the latest
/// ([`crate::fim_events::LayoutHashMeasurement::pending_until`]).
#[cfg(any(target_os = "windows", test))]
fn fim_layout_hash_work_item_for_event(
    event: &mut FimEvent,
    scope: &FimLayoutHashScope,
    now: std::time::Instant,
) -> Option<FimHashWorkItem> {
    if event.is_sensitive || event.event_type == FimEventType::Delete || !scope.matches(&event.path)
    {
        return None;
    }
    let budget = layout_hash_budget(scope);
    // From the handling, as the worker's own deadline (`now + budget`).
    let until = event.last_modified + chrono::Duration::from_std(budget).unwrap_or_default();
    event.layout_hash = Some(crate::fim_events::LayoutHashMeasurement {
        pending_until: Some(until),
        measurable_until: Some(until),
        ..Default::default()
    });
    Some(FimHashWorkItem {
        uid: event.uid.clone(),
        path: PathBuf::from(&event.path),
        size: event.size.unwrap_or(0),
        hash_threshold: scope.max_bytes,
        ready_at: now + std::time::Duration::from_millis(FIM_HASH_QUIET_DELAY_MS),
        layout: Some(LayoutHashStage {
            max_bytes: scope.max_bytes,
            max_patched_bytes: scope.max_patched_bytes,
            look_interval: std::time::Duration::from_millis(scope.look_interval_ms),
            handled_at: now,
            recent: budget,
            deadline: now + budget,
            content_hash: None,
            image: None,
        }),
    })
}

/// One look at a layout write, at `now`: hash it once two looks see the
/// same size, and hash its writer's image once the writer is known (the
/// attribution may name it seconds after the write). When the two hashes
/// differ, the write is also compared with the engine copy the image makes
/// of itself ([`engine_copy_comparison`]). Returns the item to look at
/// again; `None` when the write is gone or over the bound, or when the
/// budget is spent.
///
/// A size seen for the first time is looked at again after the delay the
/// first look had: a copy's first events carry the size it had while it was
/// written, and the copy may be gone a second later. A write gone before it
/// was hashed takes the content read for another event of it since this one
/// was handled ([`content_read_since`]).
///
/// The event is marked as measured once both are done for a writer the
/// monitor measured: a guess (a process that held the file when the write
/// was handled) may still be replaced by the writer. The looks go on until
/// the budget is spent all the same: a later lookup can replace a measured
/// writer too, the store then drops what was measured of the other image
/// (`FimEvent::set_writer`), and the next look measures the new one. What
/// was not hashed by the end stays unmeasured.
///
/// The content hash of the write is kept as a read of that file: a bundle's
/// engine starts from its copy, and the copy may be gone by the time the
/// kernel session names the engine as a writer ([`writer_image_hash`]).
#[cfg(any(target_os = "windows", test))]
fn process_fim_layout_hash_work_item(
    store: &FimEventStore,
    mut work: FimHashWorkItem,
    now: std::time::Instant,
) -> Option<FimHashWorkItem> {
    let mut stage = work.layout.take()?;
    let mut settling = false;
    if stage.content_hash.is_none() {
        match get_file_size_metadata(&work.path) {
            Some(current) if current <= stage.max_bytes => {
                if current == work.size && current > 0 {
                    let modified = std::fs::metadata(&work.path)
                        .ok()
                        .and_then(|metadata| metadata.modified().ok());
                    if let Some(hash) = hash_file_bounded(&work.path, stage.max_bytes) {
                        store.update_content_hash(&work.uid, Some(hash.clone()));
                        remember_measured_file(
                            &work.path.to_string_lossy(),
                            current,
                            modified,
                            &hash,
                            now,
                        );
                        stage.content_hash = Some(hash);
                    }
                } else {
                    work.size = current;
                    settling = true;
                }
            }
            // Gone, or over the bound: nothing to compare an image with,
            // unless the file was read for another event of this write.
            gone_or_over => {
                let read = gone_or_over
                    .is_none()
                    .then(|| content_read_since(&work.path, stage.max_bytes, stage.handled_at))
                    .flatten();
                let Some(hash) = read else {
                    store.finish_layout_hash(&work.uid);
                    return None;
                };
                store.update_content_hash(&work.uid, Some(hash.clone()));
                stage.content_hash = Some(hash);
            }
        }
    }
    let writer = store.writer_image(&work.uid);
    let key = writer
        .as_ref()
        .map(|(path, _)| crate::fim_events::windows_path_key(path));
    if stage.image.as_ref().map(|image| &image.key) != key.as_ref() {
        stage.image = key.map(|key| LayoutWriterImage {
            key,
            hash: None,
            compared: None,
        });
    }
    let mut measured = false;
    if let (Some((path, _)), Some(image)) = (writer.as_ref(), stage.image.as_mut()) {
        if image.hash.is_none() {
            image.hash = writer_image_hash(path, stage.max_bytes, now, stage.recent);
        }
        if let (None, Some(content), Some(image_hash)) = (
            image.compared,
            stage.content_hash.as_deref(),
            image.hash.as_deref(),
        ) {
            // One comparison per image: both files were hashed, so an image
            // that cannot be compared now is gone or rewritten, and the write
            // stays without a count.
            image.compared = Some(if content == image_hash {
                Some(0)
            } else {
                engine_copy_comparison(
                    content,
                    path,
                    image_hash,
                    stage.max_bytes,
                    stage.max_patched_bytes,
                    now,
                    stage.recent,
                )
            });
        }
        // Recorded at every look: the store keeps the first record of one
        // image, refuses one of a writer replaced meanwhile, and lost its own
        // when the writer was replaced and named again between two looks.
        if let Some(hash) = image.hash.as_ref() {
            store.record_writer_image_hash(&work.uid, path, hash.clone());
        }
        if let Some(compared) = image.compared {
            if let Some(count) = compared {
                store.record_writer_image_prefix(&work.uid, path, count);
            }
            store.settle_layout_hash(&work.uid, path);
            measured = true;
        }
    }
    let guessed = writer.as_ref().is_some_and(|(_, inferred)| *inferred);
    let waits_for_a_name =
        stage.content_hash.is_some() && (writer.is_none() || (measured && guessed));
    let interval = if waits_for_a_name {
        LAYOUT_WRITER_POLL.min(stage.look_interval)
    } else if settling {
        std::time::Duration::from_millis(FIM_HASH_QUIET_DELAY_MS).min(stage.look_interval)
    } else {
        stage.look_interval
    };
    if now + interval > stage.deadline {
        store.finish_layout_hash(&work.uid);
        return None;
    }
    work.ready_at = now + interval;
    work.layout = Some(stage);
    Some(work)
}

#[cfg(target_os = "windows")]
fn fim_hash_work_item_for_event(event: &FimEvent, hash_threshold: u64) -> Option<FimHashWorkItem> {
    if event.event_type == FimEventType::Delete {
        return None;
    }

    let size = event.size?;
    if size > hash_threshold {
        return None;
    }

    Some(FimHashWorkItem {
        uid: event.uid.clone(),
        path: PathBuf::from(&event.path),
        size,
        hash_threshold,
        ready_at: std::time::Instant::now()
            + std::time::Duration::from_millis(FIM_HASH_QUIET_DELAY_MS),
        layout: None,
    })
}

#[cfg(target_os = "windows")]
fn queue_fim_hash_work(
    hash_tx: &std::sync::mpsc::SyncSender<FimHashWorkItem>,
    hash_work: FimHashWorkItem,
) -> bool {
    match hash_tx.try_send(hash_work) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            debug!("FIM: dropping content-hash work item because queue is full");
            false
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            debug!("FIM: dropping content-hash work item because worker stopped");
            false
        }
    }
}

#[cfg(target_os = "windows")]
fn spawn_fim_hash_worker(
    store: Arc<FimEventStore>,
    running: Arc<AtomicBool>,
    hash_rx: std::sync::mpsc::Receiver<FimHashWorkItem>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("fim-hash-worker".into())
        .spawn(move || {
            let mut pending = std::collections::VecDeque::new();
            while running.load(Ordering::SeqCst) {
                while let Ok(hash_work) = hash_rx.try_recv() {
                    pending.push_back(hash_work);
                }

                // The item that is ready first: a layout write looked at
                // again later does not hold back the items queued after it.
                let next = pending
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, work)| work.ready_at)
                    .map(|(index, _)| index);
                if let Some(hash_work) = next.and_then(|index| pending.remove(index)) {
                    let now = std::time::Instant::now();
                    if hash_work.ready_at > now {
                        let wait = hash_work
                            .ready_at
                            .duration_since(now)
                            .min(std::time::Duration::from_millis(100));
                        pending.push_front(hash_work);
                        match hash_rx.recv_timeout(wait) {
                            Ok(new_work) => pending.push_back(new_work),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    } else if hash_work.layout.is_some() {
                        if let Some(again) =
                            process_fim_layout_hash_work_item(&store, hash_work, now)
                        {
                            pending.push_back(again);
                        }
                    } else {
                        process_fim_hash_work_item(&store, hash_work);
                    }
                } else {
                    match hash_rx.recv_timeout(std::time::Duration::from_millis(100)) {
                        Ok(hash_work) => pending.push_back(hash_work),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }
        })
}

#[cfg(target_os = "windows")]
fn process_fim_hash_work_item(store: &FimEventStore, hash_work: FimHashWorkItem) -> bool {
    let Some(hash) = compute_hash_for_work_item(&hash_work) else {
        return false;
    };

    store.update_content_hash(&hash_work.uid, Some(hash));
    true
}

/// A notification and when it reached the monitor.
#[cfg(any(target_os = "windows", test))]
struct Notified {
    event: Event,
    received_at: DateTime<Utc>,
}

/// The watcher thread's side of the notifications on Windows: each is dated
/// the moment it arrives and handed to the thread that handles them, in
/// order.
///
/// Who wrote, closed or deleted a file is read from the kernel's record of
/// the operations at the event's own time (`file_writer_at`,
/// `file_closer_before`), so the event is dated by its arrival, a few
/// milliseconds after the operation that raised it, never by its handling.
/// Handling one can wait behind the others of its burst (names folded,
/// holders probed, images read), and a time taken then is the monitor's own
/// backlog: on a Windows 10 host the modifications a browser's store
/// compaction raises were dated 1.05 s and 2.8 s after it, past the second
/// in which a close explains one. It also leaves the directory watch free to
/// read its next buffer while a burst is handled.
#[cfg(any(target_os = "windows", test))]
struct ReceiptQueue {
    handler: std::sync::mpsc::SyncSender<Notified>,
    last: DateTime<Utc>,
}

#[cfg(any(target_os = "windows", test))]
impl ReceiptQueue {
    fn new(capacity: usize) -> (Self, std::sync::mpsc::Receiver<Notified>) {
        let (handler, notified) = std::sync::mpsc::sync_channel(capacity);
        let queue = Self {
            handler,
            last: DateTime::<Utc>::MIN_UTC,
        };
        (queue, notified)
    }

    /// Dates `event` and hands it on; waits for room when the queue is full.
    fn take(&mut self, event: Event) {
        let received_at = self.date(Utc::now());
        if self.handler.send(Notified { event, received_at }).is_err() {
            debug!("FIM: dropping a notification because its worker stopped");
        }
    }

    /// `now`, or right after the notification before when the clock has not
    /// moved past it: the notifications of one buffer are taken faster than
    /// it ticks, and an event is known by its path, its kind and its time.
    /// Never further ahead of the clock than the lookups allow for
    /// (`etw_fileio_payload::EVENT_TIME_SLACK_MS`): a date later than that
    /// would take in the operations made after the notification.
    fn date(&mut self, now: DateTime<Utc>) -> DateTime<Utc> {
        let next = self
            .last
            .checked_add_signed(chrono::Duration::microseconds(1))
            .unwrap_or(now);
        let slack =
            chrono::Duration::milliseconds(crate::etw_fileio_payload::EVENT_TIME_SLACK_MS as i64);
        // A clock set back is followed.
        self.last = if next > now && next - now < slack {
            next
        } else {
            now
        };
        self.last
    }
}

/// Handles the notifications a [`ReceiptQueue`] took, in their order.
#[cfg(any(target_os = "windows", test))]
fn spawn_fim_notification_worker(
    running: Arc<AtomicBool>,
    notified: std::sync::mpsc::Receiver<Notified>,
    mut handle: impl FnMut(Event, DateTime<Utc>) + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("fim-notification-worker".into())
        .spawn(move || {
            while running.load(Ordering::SeqCst) {
                match notified.recv_timeout(std::time::Duration::from_millis(500)) {
                    Ok(Notified { event, received_at }) => {
                        note_notification_wait(Utc::now() - received_at);
                        handle(event, received_at);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
}

/// Where an event's actor came from when its notification was handled.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Answered {
    /// No actor, or a guess: a holder still to be settled, the holder of a
    /// parent directory.
    #[default]
    Nothing,
    /// The path cache (Tier 2): the name an earlier probe gave the path,
    /// with no record of this event's operation behind it.
    Cache,
    /// An ETW record (Tier 1), with the kernel time of its operation
    /// (Unix milliseconds).
    Record(u64),
}

/// A process, with the image it ran when it was looked at: one that held
/// the file when it was probed, or one that closed it.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Holder {
    pid: u32,
    name: Option<String>,
    path: Option<String>,
}

/// What the file monitor knew when it handled an event on Windows, for the
/// deferred lookup: where its answer came from, and the processes holding
/// the file when it probed it, the writer still to be chosen among them.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct NotifyAnswer {
    answered: Answered,
    holders: Vec<Holder>,
    /// When the holders were listed (Unix milliseconds).
    held_ms: u64,
}

#[cfg(target_os = "windows")]
thread_local! {
    /// The notification worker's answers, by path, between the attribution of
    /// an event (`best_effort_process_attribution`) and the queuing of its
    /// deferred lookup (`fim_attribution_work_item_for_event`), both on that
    /// worker's thread.
    static NOTIFY_ANSWERS: std::cell::RefCell<std::collections::HashMap<String, NotifyAnswer>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

#[cfg(target_os = "windows")]
fn stash_notify_answer(path: &str, answer: NotifyAnswer) {
    NOTIFY_ANSWERS.with(|answers| {
        let mut answers = answers.borrow_mut();
        // Bounded: an answer is taken right after it is stashed.
        if answers.len() >= 1_024 {
            answers.clear();
        }
        answers.insert(path.to_string(), answer);
    });
}

#[cfg(target_os = "windows")]
fn take_notify_answer(path: &str) -> NotifyAnswer {
    NOTIFY_ANSWERS.with(|answers| answers.borrow_mut().remove(path).unwrap_or_default())
}

/// Forget what an earlier event of `path` left: an answer is for the event
/// being attributed now, and an event dropped before its lookup was queued
/// never took its own.
#[cfg(target_os = "windows")]
fn clear_notify_answer(path: &str) {
    NOTIFY_ANSWERS.with(|answers| {
        answers.borrow_mut().remove(path);
    });
}

/// An event to look up again in the ETW tables once the session has
/// delivered everything up to it. Map lookups only: the file is never opened
/// (see `best_effort_process_attribution`, tier 3).
#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct FimAttributionWorkItem {
    uid: String,
    path: String,
    /// Which table answers: the writers, or who deleted or renamed it.
    kind: AttributionKind,
    attempt: usize,
    /// The event's time on the monotonic clock: each attempt is due a fixed
    /// time after it (`FIM_ATTRIBUTION_RETRY_DELAYS_MS`). Later for an event
    /// handled long after it (`FIM_ATTRIBUTION_AFTER_HANDLING_MS`).
    queued_at: std::time::Instant,
    ready_at: std::time::Instant,
    /// The event's time (Unix milliseconds), its notification's arrival: the
    /// operation behind it is the record nearest before it, never one after
    /// it.
    event_ms: u64,
    /// When its holders were listed, never before `event_ms`: how each held
    /// the file is read at that moment.
    held_ms: u64,
    /// Where the event's actor came from when it was handled: a record is
    /// read again (the event's own may have been on its way), a cached name
    /// gives way to a record.
    answered: Answered,
    /// The processes that held the file when it was probed, the writer to
    /// choose among them once the session has delivered their operations.
    holders: Vec<Holder>,
    /// A sensitive write: its holders, or failing them the process that
    /// closed the file last, are settled once the session has delivered
    /// past the event, or at the last attempt.
    sensitive: bool,
    /// A file that came to exist, not a sensitive one (those are settled
    /// from their holders and closers): the process whose open created it
    /// answers where no write does (`l7_etw::file_creator_at`).
    created: bool,
    /// Settled already.
    settled: bool,
    /// The holder named its measured writer before the last attempt, read
    /// again then.
    settled_measured: Option<u32>,
    /// What the settling found where it named nobody.
    unnamed: Option<Unnamed>,
}

/// Which ETW table an event asks once the session has delivered everything
/// up to it: `None` when no session runs or when no table records its kind.
///
/// - A write under a temp root, to a sensitive file or to a labelled one
///   whose writer is missing or only guessed (`writer_inferred`: a holder of the file or of
///   a parent) asks the writers. The notification is usually handled before
///   the write's record arrives, and the record replaces the guess
///   (`FimEventStore::attribute_measured_actor`). Until 2.3.4 a sensitive
///   write kept whatever the holder probe found when the notification was
///   handled, and the process holding a store just replaced is often an
///   antivirus engine scanning it.
/// - An event answered from a record asks again, whatever the record's age:
///   the event's own operation may not have been delivered yet, and the
///   record read then was the previous operation of the path (another
///   process writing a store a fraction of a second after its owner saved it
///   read as the owner). A nearer record replaces the answer
///   (`FimEventStore::supersede_actor`).
/// - An event answered from the path cache asks too: the cache holds the
///   name an earlier probe gave the path, and a record of this event's own
///   write replaces it.
/// - A delete or a rename, sensitive or not, asks the namespace table: its
///   actor is there or nowhere, no probe can stand in for it.
#[cfg(any(target_os = "windows", test))]
fn deferred_lookup_kind(
    event: &FimEvent,
    etw_available: bool,
    answer: &NotifyAnswer,
) -> Option<AttributionKind> {
    if !etw_available {
        return None;
    }
    let measured = !process_attribution_missing(event) && !event.writer_inferred;
    if measured && answer.answered == Answered::Nothing {
        return None;
    }
    let path = Path::new(&event.path);
    let labelled = !event.labels.is_empty();
    let kind = AttributionKind::of(event.event_type);
    let queue = match kind {
        AttributionKind::Remover => kernel_lookup_eligible(
            path,
            event.is_sensitive,
            labelled,
            event.event_type,
            etw_available,
        ),
        AttributionKind::Writer => {
            should_attempt_process_attribution(path, event.is_sensitive, labelled, event.event_type)
        }
    };
    queue.then_some(kind)
}

/// From when the deferred lookups of `event`, handled now, are counted: its
/// own time, so that they end when a reader takes its writer as final
/// (`fim_attribution::WRITER_SETTLE_MS`) however long it waited, but never so
/// early that the last one comes less than
/// `FIM_ATTRIBUTION_AFTER_HANDLING_MS` from now.
#[cfg(any(target_os = "windows", test))]
fn lookups_counted_from(event: &FimEvent) -> std::time::Instant {
    let last = FIM_ATTRIBUTION_RETRY_DELAYS_MS[FIM_ATTRIBUTION_RETRY_DELAYS_MS.len() - 1];
    let most = std::time::Duration::from_millis(last - FIM_ATTRIBUTION_AFTER_HANDLING_MS);
    let waited = (event.last_modified - event.timestamp)
        .to_std()
        .unwrap_or_default()
        .min(most);
    let now = std::time::Instant::now();
    now.checked_sub(waited).unwrap_or(now)
}

#[cfg(any(target_os = "windows", test))]
fn fim_attribution_work_item(
    event: &FimEvent,
    etw_available: bool,
    answer: NotifyAnswer,
) -> Option<FimAttributionWorkItem> {
    let kind = deferred_lookup_kind(event, etw_available, &answer)?;
    let queued_at = lookups_counted_from(event);
    let event_ms = event_time_ms(event.timestamp);
    Some(FimAttributionWorkItem {
        uid: event.uid.clone(),
        path: event.path.clone(),
        kind,
        attempt: 0,
        queued_at,
        ready_at: queued_at + std::time::Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0]),
        event_ms,
        held_ms: answer.held_ms.max(event_ms),
        answered: answer.answered,
        holders: answer.holders,
        sensitive: event.is_sensitive,
        created: event.event_type == FimEventType::Create && !event.is_sensitive,
        settled: false,
        settled_measured: None,
        unnamed: None,
    })
}

#[cfg(target_os = "windows")]
fn fim_attribution_work_item_for_event(
    event: &FimEvent,
    etw_available: bool,
) -> Option<FimAttributionWorkItem> {
    fim_attribution_work_item(event, etw_available, take_notify_answer(&event.path))
}

/// The notification worker's side of the deferred lookups: a channel for
/// sensitive events and one for the rest, so a burst of temp events never
/// fills the one a sensitive event needs.
#[cfg(target_os = "windows")]
#[derive(Clone)]
struct AttributionSender {
    sensitive: std::sync::mpsc::SyncSender<FimAttributionWorkItem>,
    other: std::sync::mpsc::SyncSender<FimAttributionWorkItem>,
}

#[cfg(target_os = "windows")]
fn queue_fim_attribution_work(tx: &AttributionSender, work: FimAttributionWorkItem) {
    let sensitive = work.sensitive;
    let channel = if sensitive { &tx.sensitive } else { &tx.other };
    match channel.try_send(work) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            note_deferred_lookup_dropped(sensitive);
            debug!("FIM: dropping deferred attribution work item because queue is full");
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            debug!("FIM: dropping deferred attribution work item because worker stopped");
        }
    }
}

/// Deferred lookups dropped because their queue was full, since the process
/// started: sensitive events and the rest (temp events, deletes, renames).
/// A dropped event keeps the actor it had when its notification was
/// handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct DeferredAttributionDrops {
    pub sensitive: u64,
    pub other: u64,
}

#[cfg(any(target_os = "windows", test))]
static DEFERRED_DROPPED_SENSITIVE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(any(target_os = "windows", test))]
static DEFERRED_DROPPED_OTHER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(any(target_os = "windows", test))]
fn note_deferred_lookup_dropped(sensitive: bool) {
    let counter = if sensitive {
        &DEFERRED_DROPPED_SENSITIVE
    } else {
        &DEFERRED_DROPPED_OTHER
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// What the Windows file monitor's attribution dropped since the process
/// started: deferred lookups past their queue ([`DeferredAttributionDrops`]),
/// and files whose objects the ETW access record's bound dropped
/// (`l7_etw::file_access_evictions`). A dropped sensitive lookup leaves the
/// event with the answer it had when its notification was handled; a
/// dropped sensitive file's holders read as guesses for the moments it
/// covered. Zeros elsewhere. Carried to the core with the monitor's status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FimAttributionCounters {
    pub deferred_dropped_sensitive: u64,
    pub deferred_dropped_other: u64,
    pub access_evicted_sensitive: u64,
    pub access_evicted_other: u64,
}

/// [`FimAttributionCounters`] now.
pub fn attribution_counters() -> FimAttributionCounters {
    let drops = deferred_attribution_drops();
    let (access_evicted_sensitive, access_evicted_other) = crate::l7_etw::file_access_evictions();
    FimAttributionCounters {
        deferred_dropped_sensitive: drops.sensitive,
        deferred_dropped_other: drops.other,
        access_evicted_sensitive,
        access_evicted_other,
    }
}

/// Times the kernel sensor that names the writers of the file events reported
/// events it could not deliver, since the process started: the ETW session's
/// lost events (Windows), the Endpoint Security client's skipped messages
/// (macOS), the fanotify queue's overflows (Linux). A write of such a moment
/// can be without its writer, or without its record. 0 without a sensor.
/// Carried to the core with the monitor's status.
pub fn sensor_loss_reports() -> u64 {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        crate::fim_fanotify::queue_overflows()
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        crate::l7_etw::lost_event_reports() + crate::l7_es::dropped_message_gaps()
    }
}

/// How the lookups of the sensitive writes ended on Windows since the
/// process started, one count per write, and how long the notifications
/// waited for their handling. A write without a writer is counted by what
/// the kernel session could say of it. Counts only: no path, no process.
/// Zeros elsewhere. Carried to the core with the monitor's status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FimWriterOutcomes {
    /// A measured writer.
    pub measured: u64,
    /// A guess: a closer or a holder the session does not vouch for, or the
    /// remover of a file deleted at once.
    pub guessed: u64,
    /// No writer: the access record may lack operations on the file around
    /// the write (its bound, a rename undecided, an operation whose file
    /// could not be told, events the session reported lost).
    pub record_incomplete: u64,
    /// No writer: the session saw no process close the file in the second
    /// before the write's notification, and no delete of it followed.
    pub no_close_seen: u64,
    /// No writer: the file's delete was notified with the write, and the
    /// delete does not explain it ([`infer_remover_of_deleted_file`]).
    pub delete_not_explained: u64,
    /// Notifications of any file handled more than a second after they
    /// arrived, and the longest wait.
    pub handled_late: u64,
    pub longest_wait_ms: u64,
}

/// [`FimWriterOutcomes`] as they are counted.
#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct WriterOutcomeCounters {
    measured: std::sync::atomic::AtomicU64,
    guessed: std::sync::atomic::AtomicU64,
    record_incomplete: std::sync::atomic::AtomicU64,
    no_close_seen: std::sync::atomic::AtomicU64,
    delete_not_explained: std::sync::atomic::AtomicU64,
    handled_late: std::sync::atomic::AtomicU64,
    longest_wait_ms: std::sync::atomic::AtomicU64,
}

#[cfg(any(target_os = "windows", test))]
static WRITER_OUTCOMES: Lazy<WriterOutcomeCounters> = Lazy::new(WriterOutcomeCounters::default);

#[cfg(any(target_os = "windows", test))]
impl WriterOutcomeCounters {
    /// Counts how the lookups of `event`, a sensitive write, ended.
    /// `unnamed`: what they found where they named nobody.
    fn note(&self, event: &FimEvent, unnamed: Option<Unnamed>) {
        let counter = if !process_attribution_missing(event) {
            if event.writer_inferred {
                &self.guessed
            } else {
                &self.measured
            }
        } else {
            match unnamed {
                Some(Unnamed::DeleteNotExplained) => &self.delete_not_explained,
                Some(Unnamed::NoClose) => &self.no_close_seen,
                Some(Unnamed::RecordIncomplete) | None => &self.record_incomplete,
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn note_wait(&self, waited: chrono::Duration) {
        let waited_ms = u64::try_from(waited.num_milliseconds()).unwrap_or(0);
        if waited_ms > crate::etw_fileio_payload::RECORD_DELIVERY_WINDOW_MS {
            self.handled_late.fetch_add(1, Ordering::Relaxed);
        }
        self.longest_wait_ms.fetch_max(waited_ms, Ordering::Relaxed);
    }

    fn read(&self) -> FimWriterOutcomes {
        FimWriterOutcomes {
            measured: self.measured.load(Ordering::Relaxed),
            guessed: self.guessed.load(Ordering::Relaxed),
            record_incomplete: self.record_incomplete.load(Ordering::Relaxed),
            no_close_seen: self.no_close_seen.load(Ordering::Relaxed),
            delete_not_explained: self.delete_not_explained.load(Ordering::Relaxed),
            handled_late: self.handled_late.load(Ordering::Relaxed),
            longest_wait_ms: self.longest_wait_ms.load(Ordering::Relaxed),
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn note_notification_wait(waited: chrono::Duration) {
    WRITER_OUTCOMES.note_wait(waited);
}

/// [`FimWriterOutcomes`] now.
pub fn writer_outcomes() -> FimWriterOutcomes {
    #[cfg(any(target_os = "windows", test))]
    {
        WRITER_OUTCOMES.read()
    }
    #[cfg(not(any(target_os = "windows", test)))]
    {
        FimWriterOutcomes::default()
    }
}

/// What the lookups of a sensitive write found where they named nobody
/// ([`FimWriterOutcomes`]).
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unnamed {
    RecordIncomplete,
    NoClose,
    DeleteNotExplained,
}

/// The deferred lookups the Windows file monitor dropped since the process
/// started ([`DeferredAttributionDrops`]); zero elsewhere.
pub fn deferred_attribution_drops() -> DeferredAttributionDrops {
    #[cfg(any(target_os = "windows", test))]
    {
        DeferredAttributionDrops {
            sensitive: DEFERRED_DROPPED_SENSITIVE.load(Ordering::Relaxed),
            other: DEFERRED_DROPPED_OTHER.load(Ordering::Relaxed),
        }
    }
    #[cfg(not(any(target_os = "windows", test)))]
    {
        DeferredAttributionDrops::default()
    }
}

/// What a deferred lookup does with the record it found.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredOutcome {
    /// The event has no actor or a guessed one: the record is its measured
    /// actor.
    Attribute,
    /// The event was answered from an older record, or from the path cache:
    /// this record is nearer to the event, delivered since.
    Supersede,
    /// Nothing nearer than the event's answer.
    Keep,
    /// No record yet.
    Retry,
}

/// The outcome of a deferred lookup that found a record of `found_at_ms`
/// for an event answered as `answered`. The lookup itself refuses every
/// record after the event.
#[cfg(any(target_os = "windows", test))]
fn deferred_outcome(found_at_ms: Option<u64>, answered: Answered) -> DeferredOutcome {
    match (found_at_ms, answered) {
        (None, _) => DeferredOutcome::Retry,
        (Some(_), Answered::Nothing) => DeferredOutcome::Attribute,
        (Some(_), Answered::Cache) => DeferredOutcome::Supersede,
        (Some(found), Answered::Record(answered)) if found > answered => DeferredOutcome::Supersede,
        (Some(_), Answered::Record(_)) => DeferredOutcome::Keep,
    }
}

/// The process the file monitor names among those holding a file, and
/// whether as a guess. `only_a_guess(pid)` is the ETW session's view
/// (`l7_etw::holder_is_a_guess`): `Some(true)` when every operation it saw
/// the process make on the file went through a file object another process
/// used first, after that object's last handle closed, or when the process
/// opened the file only after the event; `Some(false)` when the process
/// opened or first used an object of the file, used one through a handle, or
/// was never seen operating on the file (a handle older than the session);
/// `None` when no session runs.
///
/// The first holder that is not such a guess is named, as a measured
/// writer: released code measured it, and so does this. Only when every
/// holder is one (an antivirus engine's filter scanning the file through the
/// writer's object, a security product that opened it to scan it) is the
/// first one named, as a guess. The order in which the file system lists the
/// holders does not decide: an engine listed before the owner no longer
/// hides it. A directory's holders are always guesses.
#[cfg(any(target_os = "windows", test))]
fn choose_holder(
    holders: &[u32],
    is_dir: bool,
    only_a_guess: impl Fn(u32) -> Option<bool>,
) -> Option<(u32, bool)> {
    let first = *holders.first()?;
    if is_dir {
        return Some((first, true));
    }
    if let Some(&measured) = holders.iter().find(|pid| only_a_guess(**pid) != Some(true)) {
        return Some((measured, false));
    }
    Some((first, true))
}

/// What Tier 3 reports when the notification is handled.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NotifiedHolder {
    pid: u32,
    inferred: bool,
    /// The holder is settled by the deferred lookup (`choose_holder`), once
    /// the session has delivered what each holder did; not cached.
    settle_later: bool,
}

/// Tier 3's answer for a file whose holders are `holders`: while the ETW
/// session runs, the first holder stands as a guess until the deferred
/// lookup settles it; without a session, or for a directory, it is decided
/// here as before (`choose_holder` with nothing seen).
#[cfg(any(target_os = "windows", test))]
fn holder_at_notification(
    holders: &[u32],
    is_dir: bool,
    etw_running: bool,
) -> Option<NotifiedHolder> {
    if etw_running && !is_dir {
        return holders.first().map(|pid| NotifiedHolder {
            pid: *pid,
            inferred: true,
            settle_later: true,
        });
    }
    choose_holder(holders, is_dir, |_| None).map(|(pid, inferred)| NotifiedHolder {
        pid,
        inferred,
        settle_later: false,
    })
}

/// The lookups a deferred attribution reads (injected for the tests).
#[cfg(any(target_os = "windows", test))]
struct DeferredLookups<'a> {
    /// The ETW record behind an event of this kind on this path at this
    /// time.
    record: &'a dyn Fn(&str, AttributionKind, u64) -> Option<crate::l7_etw::EtwActor>,
    /// Who is behind the creation of the file at this path, notified at this
    /// time (`l7_etw::file_creator_at`).
    creator: &'a dyn Fn(&str, u64) -> Option<crate::l7_etw::EtwActor>,
    /// The delete or rename of the path nearest before this time, when it
    /// deleted the file (`l7_etw::file_deletion_at`).
    deletion: &'a dyn Fn(&str, u64) -> Option<crate::l7_etw::EtwActor>,
    /// Whether a holder of the path is only a guess at the writer of an
    /// event received at the first time, its holders listed at the second
    /// (`choose_holder`).
    holder_is_a_guess: &'a dyn Fn(&str, u32, u64, u64) -> Option<bool>,
    /// The process that closed its last handle to the path nearest before
    /// this time, with the image it ran then, and whether the session
    /// vouches for its close as the one that raised the event, after the
    /// record of the third argument (`l7_etw::file_closer_before`).
    closer: &'a dyn Fn(&str, u64, Option<u64>) -> Option<(Holder, bool)>,
    /// Whether the session's access record may lack what it saw of the
    /// path around this time: its bound dropped the file's objects, or it
    /// is unsure about the file then (`l7_etw::file_access_forgot`).
    forgot: &'a dyn Fn(&str, u64) -> bool,
    /// Whether the session may have lost operations around this time
    /// (`l7_etw::may_have_lost_events_at`).
    lost_events: &'a dyn Fn(u64) -> bool,
    /// Up to when the session has delivered every operation
    /// (`l7_etw::delivered_through_ms`).
    delivered_through: &'a dyn Fn() -> Option<u64>,
    /// A process's name and path.
    process: &'a dyn Fn(u32) -> (Option<String>, Option<String>),
    /// Keeps a holder named as a measured writer in the path cache (Tier 2),
    /// as Tier 3 did when it decided at once.
    remember: &'a dyn Fn(&str, &Option<String>, &Option<String>),
    /// Drops what the path cache holds for the path.
    forget: &'a dyn Fn(&str),
}

/// How often a sensitive write whose writer is still to be settled is
/// looked at again, between the first attempt and the last, while the
/// session has not delivered past it.
#[cfg(any(target_os = "windows", test))]
const FIM_SETTLE_RECHECK_MS: u64 = 1_000;

/// How long after a modification the delete that the file system notified
/// with it reaches the monitor, at most ([`infer_remover_of_deleted_file`]).
/// Both come from the delete of the file, in one directory-change buffer,
/// whose entries the monitor takes and dates one after the other
/// ([`ReceiptQueue`]): a few microseconds apart (70 to 250 µs on a Windows
/// 10 host when the first was handled before the second was dated). Eight
/// times that, and well below a scheduler tick (about 15.6 ms), so a gap
/// that holds a wait or a preemption of the monitor's thread is never taken.
/// It is the monitor's clock: it says the two notifications arrived
/// together, not when the file system raised them.
#[cfg(any(target_os = "windows", test))]
const DELETE_NOTIFIED_MODIFY_MAX_GAP_US: i64 = 2_000;

/// How long after the kernel time of a delete the modification notified with
/// it reaches the monitor, at most ([`infer_remover_of_deleted_file`]): the
/// kernel's clock against the monitor's. Received within the delivery window
/// (`etw_fileio_payload::RECORD_DELIVERY_WINDOW_MS`), as a notification dated
/// by its arrival is, the closer route answers it: the delete's close names
/// the writer, measured when no other process closed the file by then and a
/// guess otherwise. The inference is for one received later than that (the
/// watcher's thread not run, its queue full). Five seconds: the delete's
/// record and its close are then at most 13 s old at the deferred lookup's
/// last attempt, well within the tables' TTL (30 s). A notification received
/// later stays unmeasured.
#[cfg(any(target_os = "windows", test))]
const DELETE_NOTIFIED_MODIFY_MAX_LAG_MS: u64 = 5_000;

/// Looks the item up: `None` when it is done, the item to try again later
/// otherwise. A record is a measurement: it fills a missing actor, replaces
/// a guessed one and a cached name, and replaces an answer read from a
/// record only when it is nearer to the event. The record that answered is
/// read again all the same: the session names the process behind it from
/// events it may have read since (its start, its image), and the event takes
/// that name and path. A record without a path is looked at once more at the
/// last attempt.
///
/// A sensitive write is settled once the session has delivered past the
/// event, so that what it says about the file around the event is complete
/// (on an idle host its buffers go out once a second, and an operation can
/// be read more than two seconds after it happened), or at the last attempt
/// with what is there ([`settle_writer`]). A holder named the measured
/// writer before the last attempt is read again then
/// ([`revise_settled_holder`]).
///
/// An event the lookup leaves without a measured writer keeps the
/// `writer_unmeasured` it was inserted with (always, on Windows, an event
/// inserted with a guess included: `unmeasured_at_insertion`): finding no
/// record, no holder and no closer shows what the session could file under
/// the path, not that nobody wrote the file. Only a measured writer the
/// lookup names clears it: a guess it names (a holder or a closer the
/// session does not vouch for, the remover of a deleted file) leaves it
/// set, and a measured writer it demotes to a guess sets it again.
#[cfg(any(target_os = "windows", test))]
fn process_work_item_with(
    store: &FimEventStore,
    mut work: FimAttributionWorkItem,
    lookups: &DeferredLookups<'_>,
) -> Option<FimAttributionWorkItem> {
    if let Some((attempt, ready_at)) = look_up_work_item(store, &mut work, lookups) {
        work.attempt = attempt;
        work.ready_at = ready_at;
        return Some(work);
    }
    if work.sensitive && work.kind == AttributionKind::Writer {
        if let [event] = store
            .events_by_uids(std::slice::from_ref(&work.uid))
            .as_slice()
        {
            WRITER_OUTCOMES.note(event, work.unnamed);
        }
    }
    None
}

/// One look of [`process_work_item_with`]: the attempt to make next and when,
/// `None` when the item is done.
#[cfg(any(target_os = "windows", test))]
fn look_up_work_item(
    store: &FimEventStore,
    work: &mut FimAttributionWorkItem,
    lookups: &DeferredLookups<'_>,
) -> Option<(usize, std::time::Instant)> {
    let last = work.attempt + 1 >= FIM_ATTRIBUTION_RETRY_DELAYS_MS.len();
    let settles = work.sensitive && work.kind == AttributionKind::Writer;
    // The session has delivered every operation up to the event, and up to
    // the listing of its holders: no nearer record can arrive, and what the
    // access record says is complete.
    let delivered =
        crate::etw_fileio_payload::delivered_past((lookups.delivered_through)(), work.held_ms);
    let found = if work.created {
        (lookups.creator)(&work.path, work.event_ms)
    } else {
        (lookups.record)(&work.path, work.kind, work.event_ms)
    };
    let outcome = deferred_outcome(found.as_ref().map(|actor| actor.at_ms), work.answered);
    let record_pid = found.as_ref().map(|actor| actor.pid);
    // The image record of a program that lived a few milliseconds can be
    // read after its operation: until then its record has no path.
    let has_path = found
        .as_ref()
        .is_some_and(|actor| crate::etw_process_payload::is_rooted_path(&actor.process_path));
    match (outcome, found) {
        (DeferredOutcome::Attribute | DeferredOutcome::Supersede, Some(actor)) => {
            let at_ms = actor.at_ms;
            if outcome == DeferredOutcome::Attribute {
                store.attribute_measured_actor(
                    &work.uid,
                    actor.process_name,
                    actor.process_path,
                    actor.pid,
                );
            } else {
                store.supersede_actor(&work.uid, actor.process_name, actor.process_path, actor.pid);
            }
            // A record from within the delivery window is the event's own
            // write once the session has delivered past the event (a
            // sensitive write's own record can be read more than two
            // seconds after it, and a nearer one replaces this one). An
            // older one may be the previous write of the path, the event's
            // own having left none: the process whose close raised the
            // notification may answer instead (`settle_writer`).
            let provisional =
                crate::etw_fileio_payload::answer_is_provisional(at_ms, work.event_ms);
            let answers = !settles || work.settled || (!provisional && (delivered || last));
            work.answered = Answered::Record(at_ms);
            if answers {
                return if has_path { None } else { next_look(work) };
            }
        }
        (DeferredOutcome::Keep, found) => {
            // The same record, read again: what the session has read since of
            // the process behind it (its start, its image) names it now.
            if let Some(actor) = found.filter(|actor| {
                has_path && !work.settled && work.answered == Answered::Record(actor.at_ms)
            }) {
                store.supersede_actor(&work.uid, actor.process_name, actor.process_path, actor.pid);
            }
            // The record that answered is still the nearest before the
            // event. One from within the delivery window is the event's
            // own, or all the session will give, once the session has
            // delivered past the event (for a temp write, at the first
            // attempt); an older one is looked for once more, and the
            // closer may answer instead.
            if let Answered::Record(at_ms) = work.answered {
                if !crate::etw_fileio_payload::answer_is_provisional(at_ms, work.event_ms)
                    && (!settles || delivered || last)
                {
                    return if has_path { None } else { next_look(work) };
                }
            }
        }
        _ => {}
    }
    if settles {
        if !work.settled && (delivered || last) {
            work.settled = true;
            settle_writer(store, work, record_pid, lookups);
        } else if last {
            revise_settled_holder(store, work, lookups);
        }
        if !work.settled && !last {
            // Not delivered yet: again in a second, until the last attempt.
            let last_at = work.queued_at
                + std::time::Duration::from_millis(
                    FIM_ATTRIBUTION_RETRY_DELAYS_MS[FIM_ATTRIBUTION_RETRY_DELAYS_MS.len() - 1],
                );
            let recheck =
                std::time::Instant::now() + std::time::Duration::from_millis(FIM_SETTLE_RECHECK_MS);
            if recheck < last_at {
                return Some((work.attempt, recheck));
            }
        }
    }
    next_look(work)
}

/// The next attempt of [`look_up_work_item`] and when it is due; `None`
/// after the last.
#[cfg(any(target_os = "windows", test))]
fn next_look(work: &FimAttributionWorkItem) -> Option<(usize, std::time::Instant)> {
    let (attempt, after_ms) = next_attribution_attempt(work.attempt)?;
    Some((
        attempt,
        work.queued_at + std::time::Duration::from_millis(after_ms),
    ))
}

/// The image a holder ran when the file was probed, else what the process
/// table says now: a process that has exited since is still named.
#[cfg(any(target_os = "windows", test))]
fn holder_image(holders: &[Holder], pid: u32, lookups: &DeferredLookups<'_>) -> Holder {
    match holders.iter().find(|holder| holder.pid == pid) {
        Some(holder) if holder.name.is_some() || holder.path.is_some() => holder.clone(),
        _ => {
            let (name, path) = (lookups.process)(pid);
            Holder { pid, name, path }
        }
    }
}

/// Settles the writer of a sensitive write that no record within the
/// delivery window explains:
///
/// - the holder that holds the file through an object of its own, or that
///   the session never saw, is its measured writer (`choose_holder`);
/// - otherwise the process whose close raised the notification
///   ([`name_closer`]);
/// - failing that, the first holder, as a guess.
#[cfg(any(target_os = "windows", test))]
fn settle_writer(
    store: &FimEventStore,
    work: &mut FimAttributionWorkItem,
    record_pid: Option<u32>,
    lookups: &DeferredLookups<'_>,
) {
    let (path, event_ms, held_ms) = (work.path.clone(), work.event_ms, work.held_ms);
    let pids: Vec<u32> = work.holders.iter().map(|holder| holder.pid).collect();
    let chosen = choose_holder(&pids, false, |pid| {
        (lookups.holder_is_a_guess)(&path, pid, event_ms, held_ms)
    });
    match chosen {
        Some((pid, false)) => {
            let holder = holder_image(&work.holders, pid, lookups);
            if holder.name.is_some() || holder.path.is_some() {
                (lookups.remember)(&work.path, &holder.name, &holder.path);
            }
            if store.settle_holder(&work.uid, holder.name, holder.path, pid, false) {
                work.settled_measured = Some(pid);
            }
        }
        guess => {
            let first = guess.map(|(pid, _)| holder_image(&work.holders, pid, lookups));
            name_closer(store, work, record_pid, first, lookups);
        }
    }
}

/// No holder holds the file through an object of its own. An in-place
/// write is notified when the handle that made it closes, so the process
/// whose close came nearest before the notification is named
/// (`l7_etw::file_closer_before`):
///
/// - measured, when the session vouches for its close as the one that
///   raised the notification: it came after the record that answered the
///   event, no other process closed the file since, and nobody operated on
///   the file through a handle after it. It replaces what the event had: a
///   guess, a cached name, or a record older than the delivery window (the
///   previous write of the path: the event's own, through a handle older
///   than the session or a mapped view, left none).
/// - as a guess otherwise. It replaces a guess, and such a record when it
///   is another process's: the record no longer stands for the event, and
///   nothing the session saw vouches for either. A cached name stays.
///
/// Without a closer, a record stays and a guess becomes `first`, the first
/// holder, as a guess. A record stays measured only while the session's
/// access record holds the file around the event: one that forgot it (its
/// bound) shows no closer whoever closed it, and the record is then kept
/// as a guess: a burst of files that pushed the store out during the
/// settle turned a mapped write after another process's save into that
/// process's, measured.
#[cfg(any(target_os = "windows", test))]
fn name_closer(
    store: &FimEventStore,
    work: &mut FimAttributionWorkItem,
    record_pid: Option<u32>,
    first: Option<Holder>,
    lookups: &DeferredLookups<'_>,
) {
    let after_ms = match work.answered {
        Answered::Record(at_ms) => Some(at_ms),
        Answered::Nothing | Answered::Cache => None,
    };
    match (
        (lookups.closer)(&work.path, work.event_ms, after_ms),
        work.answered,
    ) {
        // The record's own process closed it: the record stands.
        (Some((closer, _)), Answered::Record(_)) if record_pid == Some(closer.pid) => {}
        (Some((closer, true)), _) => {
            store.name_closer(&work.uid, closer.name, closer.path, closer.pid, true);
        }
        (Some((closer, false)), Answered::Record(_)) => {
            store.name_closer(&work.uid, closer.name, closer.path, closer.pid, false);
        }
        (Some((closer, false)), _) => {
            store.infer_writer(&work.uid, closer.name, closer.path, closer.pid);
        }
        (None, Answered::Record(_)) if (lookups.forgot)(&work.path, work.event_ms) => {
            store.doubt_actor(&work.uid);
        }
        (None, _) => match first {
            Some(holder) => {
                store.infer_writer(&work.uid, holder.name, holder.path, holder.pid);
            }
            None => work.unnamed = infer_remover_of_deleted_file(store, work, lookups),
        },
    }
}

/// A modification the file system notified with a delete of the file, that
/// nothing names a writer of: its remover is named as a guess
/// (`writer_inferred`, as the Linux sensor names a directory's creator),
/// never as a measured writer, and the event stays unmeasured. Deleting a
/// file can raise a modification of it right before its removal, with no
/// write: a browser deleting a table file of a store it compacted does.
/// All of these hold, or nothing is named:
///
/// - the event is a modification without a measured writer, unmeasured, of
///   a file already gone when it was handled (no size). A guess it carries
///   (a process holding the file's directory, a cached guess) is not read
///   from any operation on the file, and the remover's guess replaces it. A
///   creation is never raised by a delete, so it is not taken;
/// - the next event on the file is its delete (not a rename of it away),
///   received at most [`DELETE_NOTIFIED_MODIFY_MAX_GAP_US`] after it, and
///   nothing else on the file comes before it or within that gap after it
///   (a name taken again at once, as by a replace);
/// - the namespace operation nearest before each of the two was received is
///   the same delete of the file (`l7_etw::file_deletion_at`): a delete
///   through an object or by name, or the close of an object opened to
///   delete its file. A rename request (at either name, refused ones
///   included) or an open to delete on close is not one. Its process was
///   known to the session (an image, as the session read it at the
///   operation), and the delete event names no other measured remover;
/// - the modification was received at most
///   [`DELETE_NOTIFIED_MODIFY_MAX_LAG_MS`] after the delete's kernel time;
/// - the session's access record holds the file around the modification's
///   handling and around the delete: it gave up on nothing of it then
///   (`forgot`). Where it did, it may have dropped another process's
///   operations on purpose, and a guess would cover them;
/// - at the delete's kernel time, the close that raised the notifications
///   is the remover's, vouched for (`closer`, measured): no other process
///   closed the file within the delivery window before it, and nobody
///   operated on the file through a handle after it.
///
/// The remover did not write the file to anyone's knowledge: a reader takes
/// the guess only where it explains the event as the file's own
/// application's access.
///
/// `None` when it named the remover, else what it found ([`Unnamed`]).
#[cfg(any(target_os = "windows", test))]
fn infer_remover_of_deleted_file(
    store: &FimEventStore,
    work: &FimAttributionWorkItem,
    lookups: &DeferredLookups<'_>,
) -> Option<Unnamed> {
    // What the refusals before the delete is known say of the event.
    let undeleted =
        if (lookups.forgot)(&work.path, work.event_ms) || (lookups.lost_events)(work.event_ms) {
            Some(Unnamed::RecordIncomplete)
        } else {
            Some(Unnamed::NoClose)
        };
    let unexplained = Some(Unnamed::DeleteNotExplained);
    if work.kind != AttributionKind::Writer {
        return undeleted;
    }
    let gap = chrono::Duration::microseconds(DELETE_NOTIFIED_MODIFY_MAX_GAP_US);
    let Some((event, later)) = store.events_on_path_after(&work.uid, gap + gap, |path| {
        crate::win_path_normalize::normalize_win_path(path)
    }) else {
        return undeleted;
    };
    // Unmeasured: no writer, or a guess (a process holding the file's
    // directory, a cached guess), which the remover's guess replaces. A
    // measured writer clears the flag, and `infer_writer` never replaces
    // one.
    if event.event_type != FimEventType::Modify || !event.writer_unmeasured || event.size.is_some()
    {
        return undeleted;
    }
    let [delete] = later.as_slice() else {
        return undeleted;
    };
    if delete.event_type != FimEventType::Delete || delete.timestamp - event.timestamp > gap {
        return undeleted;
    }
    let Some(deletion) = (lookups.deletion)(&work.path, work.event_ms) else {
        return unexplained;
    };
    let delete_ms = event_time_ms(delete.timestamp);
    let same = (lookups.deletion)(&work.path, delete_ms).is_some_and(|at_delete| {
        at_delete.pid == deletion.pid && at_delete.at_ms == deletion.at_ms
    });
    if !same || deletion.pid == 0 || deletion.process_path.is_empty() {
        return unexplained;
    }
    if work.event_ms.saturating_sub(deletion.at_ms) > DELETE_NOTIFIED_MODIFY_MAX_LAG_MS {
        return unexplained;
    }
    if (lookups.forgot)(&work.path, work.event_ms) || (lookups.forgot)(&work.path, deletion.at_ms) {
        return Some(Unnamed::RecordIncomplete);
    }
    if !matches!(
        (lookups.closer)(&work.path, deletion.at_ms, None),
        Some((closer, true)) if closer.pid == deletion.pid
    ) {
        return unexplained;
    }
    if !process_attribution_missing(delete)
        && !delete.writer_inferred
        && delete.process_pid != Some(deletion.pid)
    {
        return unexplained;
    }
    store.infer_writer(
        &work.uid,
        Some(deletion.process_name),
        Some(deletion.process_path),
        deletion.pid,
    );
    None
}

/// At the last attempt, the holder named the measured writer at an earlier
/// one is read again. One the session now shows holding the file only
/// through another process's object (its operations were read after the
/// first reading), or through one it opened after the event, is not the
/// writer: the writer is settled again without it. A user-mode writer never
/// reads as the first later (it operates through a handle of its own); it
/// reads as the second only when it held the file through a handle older
/// than the session and opened it again since.
#[cfg(any(target_os = "windows", test))]
fn revise_settled_holder(
    store: &FimEventStore,
    work: &mut FimAttributionWorkItem,
    lookups: &DeferredLookups<'_>,
) {
    let Some(named) = work.settled_measured else {
        return;
    };
    let (path, at_ms, held_ms) = (work.path.clone(), work.event_ms, work.held_ms);
    if (lookups.holder_is_a_guess)(&path, named, at_ms, held_ms) != Some(true) {
        return;
    }
    work.settled_measured = None;
    (lookups.forget)(&work.path);
    let pids: Vec<u32> = work.holders.iter().map(|holder| holder.pid).collect();
    let chosen = choose_holder(&pids, false, |pid| {
        (lookups.holder_is_a_guess)(&path, pid, at_ms, held_ms)
    });
    let (holder, inferred) = match chosen {
        Some((pid, false)) => {
            let holder = holder_image(&work.holders, pid, lookups);
            if holder.name.is_some() || holder.path.is_some() {
                (lookups.remember)(&work.path, &holder.name, &holder.path);
            }
            (holder, false)
        }
        guess => match (lookups.closer)(&path, at_ms, None) {
            Some((closer, measured)) => (closer, !measured),
            None => match guess {
                Some((pid, _)) => (holder_image(&work.holders, pid, lookups), true),
                None => return,
            },
        },
    };
    store.revise_holder(
        &work.uid,
        named,
        holder.name,
        holder.path,
        holder.pid,
        inferred,
    );
}

#[cfg(target_os = "windows")]
fn process_fim_attribution_work_item(
    store: &FimEventStore,
    work: FimAttributionWorkItem,
) -> Option<FimAttributionWorkItem> {
    let record =
        |path: &str, kind: AttributionKind, event_ms: u64| etw_table_actor(path, kind, event_ms);
    let holder_is_a_guess = |path: &str, pid: u32, event_ms: u64, held_ms: u64| {
        crate::l7_etw::holder_is_a_guess(path, pid, event_ms, held_ms)
    };
    let closer = |path: &str, at_ms: u64, after_ms: Option<u64>| {
        crate::l7_etw::file_closer_before(path, at_ms, after_ms).map(|closer| {
            (
                Holder {
                    pid: closer.actor.pid,
                    name: Some(closer.actor.process_name).filter(|name| !name.is_empty()),
                    path: Some(closer.actor.process_path).filter(|path| !path.is_empty()),
                },
                closer.measured,
            )
        })
    };
    let forgot = crate::l7_etw::file_access_forgot;
    let delivered_through = crate::l7_etw::delivered_through_ms;
    let process = |pid: u32| lookup_process_details(pid, None);
    let remember = |path: &str, name: &Option<String>, process_path: &Option<String>| {
        cache_attribution(path, name, process_path, false)
    };
    let forget = |path: &str| {
        FIM_ATTRIBUTION_CACHE.remove(path);
    };
    process_work_item_with(
        store,
        work,
        &DeferredLookups {
            record: &record,
            creator: &crate::l7_etw::file_creator_at,
            deletion: &crate::l7_etw::file_deletion_at,
            holder_is_a_guess: &holder_is_a_guess,
            closer: &closer,
            forgot: &forgot,
            lost_events: &crate::l7_etw::may_have_lost_events_at,
            delivered_through: &delivered_through,
            process: &process,
            remember: &remember,
            forget: &forget,
        },
    )
}

/// The attempt after `attempt` and when it is due, in milliseconds after
/// the item was queued; `None` when the schedule is exhausted.
#[cfg(any(target_os = "windows", test))]
fn next_attribution_attempt(attempt: usize) -> Option<(usize, u64)> {
    let next = attempt + 1;
    FIM_ATTRIBUTION_RETRY_DELAYS_MS
        .get(next)
        .map(|after_ms| (next, *after_ms))
}

/// How many deferred lookups of one kind (sensitive, the rest) the worker
/// keeps: about eight seconds of a build's temp churn.
#[cfg(any(target_os = "windows", test))]
const FIM_ATTRIBUTION_PENDING_MAX: usize = 16_384;

/// A deferred lookup waiting for its time.
#[cfg(any(target_os = "windows", test))]
struct Deferred {
    seq: u64,
    work: FimAttributionWorkItem,
}

#[cfg(any(target_os = "windows", test))]
impl PartialEq for Deferred {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

#[cfg(any(target_os = "windows", test))]
impl Eq for Deferred {}

#[cfg(any(target_os = "windows", test))]
impl PartialOrd for Deferred {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Reversed, for a min-heap: the earliest due first, then the first queued.
#[cfg(any(target_os = "windows", test))]
impl Ord for Deferred {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (other.work.ready_at, other.seq).cmp(&(self.work.ready_at, self.seq))
    }
}

/// The worker's deferred lookups, by when each is due: a heap per kind, so
/// taking the next one costs a logarithm of the queue, not a scan of it (a
/// build's temp churn queues thousands a second). A sensitive lookup that is
/// due goes before any other, and a full queue of temp lookups never takes a
/// sensitive one's place. What does not fit is dropped and counted.
#[cfg(any(target_os = "windows", test))]
struct DeferredQueue {
    sensitive: std::collections::BinaryHeap<Deferred>,
    other: std::collections::BinaryHeap<Deferred>,
    capacity: usize,
    seq: u64,
}

#[cfg(any(target_os = "windows", test))]
impl DeferredQueue {
    fn new(capacity: usize) -> Self {
        Self {
            sensitive: std::collections::BinaryHeap::new(),
            other: std::collections::BinaryHeap::new(),
            capacity,
            seq: 0,
        }
    }

    /// Queue `work`; `false` (counted) when its kind's queue is full.
    fn push(&mut self, work: FimAttributionWorkItem) -> bool {
        let sensitive = work.sensitive;
        let heap = if sensitive {
            &mut self.sensitive
        } else {
            &mut self.other
        };
        if heap.len() >= self.capacity {
            note_deferred_lookup_dropped(sensitive);
            return false;
        }
        self.seq += 1;
        heap.push(Deferred {
            seq: self.seq,
            work,
        });
        true
    }

    /// The next lookup due by `now`: a sensitive one first.
    fn pop_due(&mut self, now: std::time::Instant) -> Option<FimAttributionWorkItem> {
        for heap in [&mut self.sensitive, &mut self.other] {
            if heap.peek().is_some_and(|next| next.work.ready_at <= now) {
                return heap.pop().map(|deferred| deferred.work);
            }
        }
        None
    }

    /// When the next lookup is due.
    fn next_due(&self) -> Option<std::time::Instant> {
        [&self.sensitive, &self.other]
            .into_iter()
            .filter_map(|heap| heap.peek().map(|next| next.work.ready_at))
            .min()
    }

    fn len(&self) -> usize {
        self.sensitive.len() + self.other.len()
    }
}

#[cfg(target_os = "windows")]
fn spawn_fim_attribution_worker(
    store: Arc<FimEventStore>,
    running: Arc<AtomicBool>,
    sensitive_rx: std::sync::mpsc::Receiver<FimAttributionWorkItem>,
    other_rx: std::sync::mpsc::Receiver<FimAttributionWorkItem>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("fim-attribution-worker".into())
        .spawn(move || {
            let mut pending = DeferredQueue::new(FIM_ATTRIBUTION_PENDING_MAX);
            let mut last_own_check_pass = std::time::Instant::now();
            while running.load(Ordering::SeqCst) {
                // The recorded checks' probe files, once a second, ahead of
                // the lookups so a busy queue does not hold the pass back.
                if last_own_check_pass.elapsed() >= OWN_CHECK_FILE_PASS_PERIOD {
                    last_own_check_pass = std::time::Instant::now();
                    exclude_own_check_files(&store);
                }
                // What the notification worker queued, the sensitive channel
                // first.
                while let Ok(work) = sensitive_rx.try_recv() {
                    pending.push(work);
                }
                while let Ok(work) = other_rx.try_recv() {
                    pending.push(work);
                }
                let now = std::time::Instant::now();
                if let Some(work) = pending.pop_due(now) {
                    if let Some(retry) = process_fim_attribution_work_item(&store, work) {
                        pending.push(retry);
                    }
                    continue;
                }
                let wait =
                    pending
                        .next_due()
                        .map_or(std::time::Duration::from_millis(100), |due| {
                            due.saturating_duration_since(now)
                                .min(std::time::Duration::from_millis(100))
                        });
                match sensitive_rx.recv_timeout(wait) {
                    Ok(work) => {
                        pending.push(work);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            debug!(
                "FIM: deferred attribution worker stopped with {} lookups pending",
                pending.len()
            );
        })
}

#[cfg(target_os = "windows")]
fn compute_hash_for_work_item(hash_work: &FimHashWorkItem) -> Option<String> {
    if hash_work.size > hash_work.hash_threshold {
        return None;
    }

    let current_size = get_file_size_metadata(&hash_work.path)?;
    if current_size != hash_work.size || current_size > hash_work.hash_threshold {
        return None;
    }

    match read_file_for_fim_hash(&hash_work.path) {
        Ok(data) => Some(blake3::hash(&data).to_hex().to_string()),
        Err(e) => {
            if matches!(e.raw_os_error(), Some(32 | 33)) {
                debug!(
                    "FIM: skipped deferred content hash for {} due to sharing/lock violation",
                    hash_work.path.display()
                );
            } else {
                debug!(
                    "FIM: skipped deferred content hash for {}: {}",
                    hash_work.path.display(),
                    e
                );
            }
            None
        }
    }
}

fn get_file_size_metadata(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|meta| meta.len())
}

/// What a name stands for.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedEntry {
    Directory,
    /// A file, with its size.
    File(u64),
    /// Gone, or its directory entry could not be read.
    Unread,
}

/// What `path` stands for, queried by name. `std::fs::metadata` (and
/// `is_file`) open the file on Windows, and the file monitor sees a file right
/// as its producer writes it; any open handle makes the producer's replace or
/// its directory's rename fail.
#[cfg(target_os = "windows")]
fn entry_without_opening(path: &Path) -> NamedEntry {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesExW, GetFileExInfoStandard, FILE_ATTRIBUTE_DIRECTORY,
        WIN32_FILE_ATTRIBUTE_DATA,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    let found = unsafe {
        GetFileAttributesExW(
            PCWSTR(wide.as_ptr()),
            GetFileExInfoStandard,
            &mut data as *mut WIN32_FILE_ATTRIBUTE_DATA as *mut core::ffi::c_void,
        )
    }
    .is_ok();
    if !found {
        NamedEntry::Unread
    } else if data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        NamedEntry::Directory
    } else {
        NamedEntry::File((u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow))
    }
}

#[cfg(all(test, not(target_os = "windows")))]
fn entry_without_opening(path: &Path) -> NamedEntry {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => NamedEntry::Directory,
        Ok(found) => NamedEntry::File(found.len()),
        Err(_) => NamedEntry::Unread,
    }
}

/// The names that stood for a directory at their last event, by
/// [`crate::fim_events::windows_path_key`] ([`is_a_directory_s_own_modify`]).
#[cfg(any(target_os = "windows", test))]
static SEEN_DIRECTORIES: once_cell::sync::Lazy<undeadlock::CustomDashMap<String, ()>> =
    once_cell::sync::Lazy::new(|| undeadlock::CustomDashMap::new("fim_seen_directories"));
#[cfg(any(target_os = "windows", test))]
const SEEN_DIRECTORIES_MAX: usize = 4_096;

/// Whether this is a directory's own modify event: its last-write time moving
/// because an entry inside it changed (Windows reports one for every child
/// write), or its attributes set right before it is removed. Not a write, and
/// no writer to name. The child's own event carries the change and its writer.
///
/// `entry` is what the name stands for as the event is handled. A directory
/// gone by then is known by what the name stood for at its last event, and a
/// removal, a rename away or a creation in between is an event too: the modify
/// of a file is never taken for a directory's, whatever its name stood for
/// before.
#[cfg(any(target_os = "windows", test))]
fn is_a_directory_s_own_modify(event_type: FimEventType, path: &str, entry: NamedEntry) -> bool {
    let modify = event_type == FimEventType::Modify;
    let key = crate::fim_events::windows_path_key(path);
    match entry {
        NamedEntry::Directory => {
            if SEEN_DIRECTORIES.len() >= SEEN_DIRECTORIES_MAX {
                SEEN_DIRECTORIES.clear();
            }
            SEEN_DIRECTORIES.insert(key, ());
            modify
        }
        NamedEntry::Unread if modify => SEEN_DIRECTORIES.contains_key(&key),
        NamedEntry::Unread | NamedEntry::File(_) => {
            SEEN_DIRECTORIES.remove(&key);
            false
        }
    }
}

/// Whether `path` is a directory (not following a symlink).
#[cfg(not(target_os = "windows"))]
fn path_is_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

#[cfg(not(target_os = "windows"))]
fn get_file_metadata(path: &Path, hash_threshold: u64) -> (Option<u64>, Option<String>) {
    match get_file_size_metadata(path) {
        Some(size) => {
            let hash = if size <= hash_threshold {
                match crate::plain_open::read_regular_file(path, hash_threshold) {
                    Ok(data) => Some(blake3::hash(&data).to_hex().to_string()),
                    Err(_) => None,
                }
            } else {
                None
            };
            (Some(size), hash)
        }
        None => (None, None),
    }
}

#[cfg(target_os = "windows")]
fn read_file_for_fim_hash(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    let mut file = open_file_for_fim_hash(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(data)
}

/// Open a file to hash it: only a file on a disk, its writer free to replace,
/// rename or remove it meanwhile.
#[cfg(target_os = "windows")]
fn open_file_for_fim_hash(path: &Path) -> std::io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK, SECURITY_ANONYMOUS};

    const FILE_SHARE_READ: u32 = 0x00000001;
    const FILE_SHARE_WRITE: u32 = 0x00000002;
    const FILE_SHARE_DELETE: u32 = 0x00000004;

    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .security_qos_flags(SECURITY_ANONYMOUS.0)
        .open(path)?;
    // SAFETY: the handle of `file`, open for the call.
    if unsafe { GetFileType(HANDLE(file.as_raw_handle())) } != FILE_TYPE_DISK {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// Whether an event the monitor holds without a measured writer (none, or a
/// guess: `writer_inferred`) is unmeasured rather than unattributed
/// (`FimEvent::writer_unmeasured`).
///
/// - macOS: while the kernel source that names writers is expected but not
///   running yet. The Endpoint Security client can take minutes to subscribe
///   after an install (its Full Disk Access check, a macOS host,
///   2026-10-16), and FSEvents events in that span carry no measured writer.
/// - Windows: always. Nothing there shows that nobody wrote a file: the
///   directory notification names no process, and the kernel session's
///   tables hold only the operations they could file under the path. A
///   write through a mapped view or through a handle whose file they cannot
///   name, a change the file system notifies by itself (a modification
///   notified with a delete or a rename of the file), an operation they
///   dropped or a lookup that was never queued (no session, a path the
///   monitor does not attribute) leave none, and a process holding the file
///   or its directory is only a guess. An event without a measured writer
///   stays so until a measured writer is named (the deferred lookup, the
///   backfill).
/// - Linux: never, as before: fanotify starts with the monitor, and an
///   event there with no writer, or a directory's creator as a guess, stays
///   graded as it was.
fn unnamed_writer_unmeasured() -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::l7_es::es_expected() && !crate::l7_es::is_available()
    }
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// The `writer_unmeasured` an event is inserted with: where the platform
/// cannot show that nobody wrote a file (`unmeasured_here`,
/// [`unnamed_writer_unmeasured`]), set unless the writer named at insertion
/// is measured. A guess (`writer_inferred`: the first holder of the file
/// while the kernel session settles which holder wrote it, a cached guess,
/// a process holding the file's directory) leaves it set, as every later
/// step does: only a measured writer clears it.
fn unmeasured_at_insertion(
    writer_named: bool,
    writer_inferred: bool,
    unmeasured_here: bool,
) -> bool {
    unmeasured_here && (!writer_named || writer_inferred)
}

fn should_attempt_process_attribution(
    path: &Path,
    is_sensitive: bool,
    labelled: bool,
    event_type: FimEventType,
) -> bool {
    if is_sensitive {
        return true;
    }

    if event_type == FimEventType::Delete {
        return false;
    }

    labelled || is_temp_attribution_path(path)
}

/// Whether the actor of an event on `path` may be probed for (who holds the
/// file open now: `lsof`, the open handles) where no kernel table names it.
/// Not for an event kept for its catalog label alone ([`should_keep_fim_event`],
/// rule 4: `~/.claude/`, `~/.kube/`, `key4.db`): the consumers read such a
/// file as sensitive, so its writer matters, but an agent writes under its
/// own directory all day, and a probe per write costs more than the write.
/// The kernel tables answer for it, at arrival and at drain time.
fn may_probe_for_actor(path: &Path, is_sensitive: bool) -> bool {
    is_sensitive || is_temp_attribution_path(path)
}

/// The temp staging roots whose non-sensitive events are attributed.
fn is_temp_attribution_path(path: &Path) -> bool {
    let path_str = path.to_string_lossy();
    path_str.contains("/tmp/")
        || path_str.contains("/var/tmp/")
        || path_str.contains("/private/tmp/")
        // macOS per-user temp root (`$TMPDIR`): the detector grades writes
        // there as temp staging, so the writer must be looked up too --
        // before 2026-09-08 these events carried a null writer by
        // construction and the grading never saw the interpreter.
        || path_str.contains("/var/folders/")
        || path_str.contains("\\Temp\\")
        || path_str.contains("\\AppData\\Local\\Temp\\")
}

fn should_backfill_process_attribution(event: &FimEvent) -> bool {
    if event.event_type == FimEventType::Delete {
        return false;
    }

    // Backfill runs whenever callers ask for FIM snapshots. Keep it for
    // sensitive files, where attribution materially changes the security
    // decision, but do not repeatedly probe old temp/explicit-watch churn.
    // Temp events still get the immediate best-effort attribution attempt
    // when the notify event arrives.
    event.is_sensitive
}

/// Which actor an event's attribution asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttributionKind {
    /// Who created or wrote the path (create, modify).
    Writer,
    /// Who deleted or renamed it (delete; rename, for the old name and the
    /// new one).
    Remover,
}

impl AttributionKind {
    fn of(event_type: FimEventType) -> Self {
        match event_type {
            FimEventType::Create | FimEventType::Modify => AttributionKind::Writer,
            FimEventType::Delete | FimEventType::Rename => AttributionKind::Remover,
        }
    }
}

/// Whether the kernel measures who deleted or renamed a path, apart from who
/// wrote it: on Windows while the ETW session runs (its namespace table,
/// `l7_etw::get_file_namespace_attribution`), on Linux while the fanotify
/// removal group runs (`fim_fanotify::get_file_remover_attribution`).
/// Otherwise a delete is not looked up at all (on macOS Endpoint Security's
/// events carry their actor) and a rename is answered by the platform's file
/// table.
fn removal_actor_measured() -> bool {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    return crate::fim_fanotify::removal_group_active();
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    crate::l7_etw::is_available()
}

/// How long the pass before a read asks for the actor of a delete where it
/// has no bound of its own (`backfill_max_event_age`): as long as the Linux
/// removal table keeps a record (`fim_fanotify::REMOVAL_KEPT`). A temp tree
/// removed from directories no mark covers would otherwise be asked for at
/// every read.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const DELETE_BACKFILL_MAX_AGE_SECS: i64 = 120;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
const _: () =
    assert!(DELETE_BACKFILL_MAX_AGE_SECS as u64 == crate::fim_fanotify::REMOVAL_KEPT.as_secs());

/// Whether the kernel tables are asked for the actor of `event_type` on
/// `path`. With the remover measured, a delete or rename is attributed on
/// the same paths as a write (sensitive, labelled, or a temp staging root);
/// otherwise
/// [`should_attempt_process_attribution`] decides, as before.
fn kernel_lookup_eligible(
    path: &Path,
    is_sensitive: bool,
    labelled: bool,
    event_type: FimEventType,
    removal_measured: bool,
) -> bool {
    if removal_measured && AttributionKind::of(event_type) == AttributionKind::Remover {
        return is_sensitive || labelled || is_temp_attribution_path(path);
    }
    should_attempt_process_attribution(path, is_sensitive, labelled, event_type)
}

/// The kernel-time actor of an event of `event_type` on `path`. On Windows a
/// delete or a rename is answered by the ETW namespace table and never by
/// the writers: the writer table would name whoever wrote the file, a
/// different process whenever one tool lays a tree down and another removes
/// it (`git worktree add` / `git worktree remove`),
/// and a write looked up after its file was removed would name the remover.
/// The same on Linux with the fanotify removal group, except that a rename
/// in a directory no mark covers still gets the path's writer, as before
/// 2.4.0; a delete never does. On macOS one table answers
/// both: Endpoint Security records unlinks and both names of a rename with
/// their actor.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn kernel_table_attribution_for(
    path: &str,
    event_type: FimEventType,
    event_ms: u64,
) -> Option<(u32, String, String)> {
    #[cfg(target_os = "windows")]
    {
        etw_table_actor(path, AttributionKind::of(event_type), event_ms)
            .map(|actor| (actor.pid, actor.process_name, actor.process_path))
    }
    #[cfg(not(target_os = "windows"))]
    {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if AttributionKind::of(event_type) == AttributionKind::Remover {
            let remover = crate::fim_fanotify::get_file_remover_attribution(path, event_ms);
            if remover.is_some() || !rename_takes_the_writer(path, event_type) {
                return remover;
            }
        }
        let _ = event_type;
        kernel_table_attribution(path, event_ms)
    }
}

/// Whether a delete or a rename the removal table does not answer is still
/// asked of the path's writers and holders (Linux): a rename in a directory
/// the removal group does not watch. In one it watches, the record is on its
/// way, and the writer is another process.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn rename_takes_the_writer(path: &str, event_type: FimEventType) -> bool {
    event_type == FimEventType::Rename && !crate::fim_fanotify::removals_watched(path)
}

/// The ETW operation behind an event of `kind` on `path` handled at
/// `event_ms`: the nearest write (or delete, rename) before it, never one
/// after it (`l7_etw::file_writer_at`).
#[cfg(target_os = "windows")]
fn etw_table_actor(
    path: &str,
    kind: AttributionKind,
    event_ms: u64,
) -> Option<crate::l7_etw::EtwActor> {
    match kind {
        AttributionKind::Writer => crate::l7_etw::file_writer_at(path, event_ms),
        AttributionKind::Remover => crate::l7_etw::file_namespace_actor_at(path, event_ms),
    }
}

/// An event's time as the ETW tables compare it (Unix milliseconds).
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn event_time_ms(timestamp: DateTime<Utc>) -> u64 {
    u64::try_from(timestamp.timestamp_millis()).unwrap_or(0)
}

/// Writer of `path` from the kernel-time attribution table of macOS (ES) or
/// Linux (fanotify): `(pid, name, path)`. Those tables keep the latest
/// writer, so `event_ms` is not consulted; Windows reads its ETW tables at
/// the event's time (`etw_table_actor`). Cheap map lookups only -- no
/// `lsof`, no open-handle query.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn kernel_table_attribution(path: &str, event_ms: u64) -> Option<(u32, String, String)> {
    let _ = event_ms;
    #[cfg(target_os = "macos")]
    if let Some((pid, name, proc_path)) = crate::l7_es::get_file_attribution(path) {
        return Some((pid, name, proc_path));
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some((pid, name, proc_path)) = crate::fim_fanotify::get_file_attribution(path) {
        return Some((pid, name, proc_path));
    }
    #[cfg(all(target_os = "linux", not(feature = "ebpf")))]
    let _ = path;
    None
}

/// The creator of the directory `path` was made in, when that directory was
/// itself just made at the event's time, as a guess at the writer (Linux,
/// tier 1b of [`best_effort_process_attribution`]; no other sensor records
/// it). Asked again at drain time: the notification of the first file of a
/// new store is often handled before the sensor thread has recorded the
/// directory's creation.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn inferred_creator(path: &str, event_ms: u64) -> Option<(u32, String, String)> {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    return crate::fim_fanotify::get_inferred_creator_attribution(path, event_ms);
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        let _ = (path, event_ms);
        None
    }
}

/// Kernel-table-only backfill for temp-staging and labelled events still
/// missing a writer. The notify event for a fresh drop can be handled before the
/// kernel table has the entry (FSEvents fired on the write; the ES WRITE
/// message is still in flight), and a single-write drop never gets a second
/// event to retry on -- so the security gate's macOS `temp_modify` finding
/// carried a null writer while `file_events` in the same directory was
/// attributed (2026-09-08). Sensitive events keep the full tiered backfill;
/// temp events get the map lookups only (never `lsof`), so `/tmp` churn
/// cannot starve the credential-store candidates.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn backfill_temp_events_from_kernel_tables(store: &FimEventStore, max_events: usize) -> usize {
    let removal_measured = removal_actor_measured();
    let now = Utc::now();
    let max_age = backfill_max_event_age(crate::l7_etw::is_available());
    // The selection runs in the store's predicate: only the events this
    // backfill will look up are gathered and cloned.
    let candidates: Vec<FimEvent> = store.recent_matching(max_events, |event| {
        temp_backfill_candidate(event, now, max_age, removal_measured)
    });
    if candidates.is_empty() {
        return 0;
    }
    let mut updated = 0;
    for event in &candidates {
        // Each event asks for the operation behind it, at its own time.
        let event_ms = event_time_ms(event.timestamp);
        let measured = kernel_table_attribution_for(&event.path, event.event_type, event_ms);
        let inferred = measured.is_none();
        // Linux: nothing in a directory just made is recorded before its
        // mark, neither the first files' writes nor their deletes (a
        // database's journal).
        let actor = measured.or_else(|| inferred_creator(&event.path, event_ms));
        if let Some((pid, name, proc_path)) = actor {
            store.update_process_attribution(
                &event.uid,
                Some(name),
                Some(proc_path),
                Some(pid),
                inferred,
            );
            updated += 1;
        }
    }
    updated
}

/// Whether the kernel-table backfill looks `event` up at `now`: a temp or
/// labelled event still missing its actor, young enough for the bound
/// (`backfill_max_event_age`), on a path the tables record. Of the sensitive
/// events, a delete or a rename while the kernel measures who made it: the
/// sensitive events' own pass asks for writers.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn temp_backfill_candidate(
    event: &FimEvent,
    now: DateTime<Utc>,
    max_age: Option<chrono::Duration>,
    removal_measured: bool,
) -> bool {
    let removal = AttributionKind::of(event.event_type) == AttributionKind::Remover;
    let max_age = if event.event_type == FimEventType::Delete {
        max_age.or(Some(chrono::Duration::seconds(
            DELETE_BACKFILL_MAX_AGE_SECS,
        )))
    } else {
        max_age
    };
    process_attribution_missing(event)
        && (!event.is_sensitive || (removal && removal_measured))
        && backfill_admits(event.timestamp, now, max_age)
        && kernel_lookup_eligible(
            Path::new(&event.path),
            event.is_sensitive,
            !event.labels.is_empty(),
            event.event_type,
            removal_measured,
        )
}

/// Candidates split by the actor their lookup asks for. One path can carry
/// both a write and a delete or rename, and on Windows those are different
/// facts in different tables, so they are grouped and looked up apart.
#[cfg(any(target_os = "windows", test))]
fn split_by_attribution_kind(candidates: &[FimEvent]) -> Vec<(AttributionKind, Vec<FimEvent>)> {
    [AttributionKind::Writer, AttributionKind::Remover]
        .into_iter()
        .map(|kind| {
            let class: Vec<FimEvent> = candidates
                .iter()
                .filter(|event| AttributionKind::of(event.event_type) == kind)
                .cloned()
                .collect();
            (kind, class)
        })
        .filter(|(_, class)| !class.is_empty())
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn best_effort_process_attribution(
    path: &Path,
    is_sensitive: bool,
    labelled: bool,
    event_type: FimEventType,
    received_at: Option<DateTime<Utc>>,
) -> (Option<String>, Option<String>, Option<u32>, bool) {
    let path_str = path.to_string_lossy();
    let event_ms = event_time_ms(received_at.unwrap_or_else(Utc::now));
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = event_ms;

    // A delete or a rename on Linux, while the removal group runs: the
    // process the kernel saw do it. The record can still be on its way; the
    // pass before a read asks again. A delete never falls through to the
    // writers, the cache or the path's holders, nor does a rename the group
    // watches.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if AttributionKind::of(event_type) == AttributionKind::Remover && removal_actor_measured() {
        let remover = kernel_lookup_eligible(path, is_sensitive, labelled, event_type, true)
            .then(|| crate::fim_fanotify::get_file_remover_attribution(&path_str, event_ms))
            .flatten();
        match remover {
            Some((pid, name, proc_path)) => {
                return (Some(name), Some(proc_path), Some(pid), false);
            }
            None if !rename_takes_the_writer(&path_str, event_type) => {
                return (None, None, None, false);
            }
            None => {}
        }
    }

    if !should_attempt_process_attribution(path, is_sensitive, labelled, event_type) {
        return (None, None, None, false);
    }

    // Tier 1: ES file attribution table (macOS only, zero-cost on other platforms)
    if let Some((pid, name, proc_path)) = crate::l7_es::get_file_attribution(&path_str) {
        return (Some(name), Some(proc_path), Some(pid), false);
    }

    // Tier 1 (Linux): kernel-time writer from the fanotify table -- no race
    // with the writer closing the file, unlike the lsof poll of tier 3.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some((pid, name, proc_path)) = crate::fim_fanotify::get_file_attribution(&path_str) {
        return (Some(name), Some(proc_path), Some(pid), false);
    }
    // Tier 1b (Linux, 2.3.2): the creator of the directory the file was just
    // made in, when the file landed before the mark its directory's creation
    // triggered (NSS writing `key4.db` and its journal into the `pki/nssdb/`
    // it made a millisecond earlier, seen on Ubuntu 26.04 CI). An inferred
    // writer, reported as such, so a consumer can tell it from a measured
    // one.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some((pid, name, proc_path)) =
        crate::fim_fanotify::get_inferred_creator_attribution(&path_str, event_ms)
    {
        return (Some(name), Some(proc_path), Some(pid), true);
    }

    if !may_probe_for_actor(path, is_sensitive) {
        return (None, None, None, false);
    }

    // Tier 2: in-memory lsof result cache (positive or negative). The cache
    // keys on path and remembers the binary, not the instance: no pid.
    if let Some((name, proc_path, inferred)) = lookup_cache(&path_str) {
        return (name, proc_path, None, inferred);
    }

    // Tier 3: live lsof + sysinfo
    let (pid, fallback_name) = match lookup_pid_for_path(path) {
        Some(details) => details,
        None => {
            cache_attribution_miss(&path_str);
            return (None, None, None, false);
        }
    };

    let inferred = holder_is_inferred(path);
    let result = lookup_process_details(pid, fallback_name);
    if result.0.is_some() || result.1.is_some() {
        cache_attribution(&path_str, &result.0, &result.1, inferred);
    } else {
        cache_attribution_miss(&path_str);
    }
    (result.0, result.1, Some(pid), inferred)
}

#[cfg(target_os = "windows")]
fn best_effort_process_attribution(
    path: &Path,
    is_sensitive: bool,
    labelled: bool,
    event_type: FimEventType,
    received_at: Option<DateTime<Utc>>,
) -> (Option<String>, Option<String>, Option<u32>, bool) {
    let path_str = path.to_string_lossy();
    clear_notify_answer(&path_str);

    // A delete or a rename, while the ETW session runs: the process the
    // kernel saw do it, or nobody. The namespace event is often delivered
    // after this notification; the watcher then queues a deferred lookup of
    // the same table (`FimAttributionWorkItem`). Never the writers, the
    // cache or the path's holders: they name whoever wrote or holds the
    // file, not whoever removed or renamed it.
    // The operation behind the event is the record nearest before its
    // notification arrived, never a later one; an answer from a record older
    // than the delivery window is read again once the session has caught up
    // (`NotifyAnswer`).
    let event_ms = event_time_ms(received_at.unwrap_or_else(Utc::now));
    if AttributionKind::of(event_type) == AttributionKind::Remover && removal_actor_measured() {
        if !kernel_lookup_eligible(path, is_sensitive, labelled, event_type, true) {
            return (None, None, None, false);
        }
        return match crate::l7_etw::file_namespace_actor_at(&path_str, event_ms) {
            Some(actor) => {
                stash_notify_answer(
                    &path_str,
                    NotifyAnswer {
                        answered: Answered::Record(actor.at_ms),
                        ..NotifyAnswer::default()
                    },
                );
                (
                    Some(actor.process_name),
                    Some(actor.process_path),
                    Some(actor.pid),
                    false,
                )
            }
            None => (None, None, None, false),
        };
    }

    if !should_attempt_process_attribution(path, is_sensitive, labelled, event_type) {
        return (None, None, None, false);
    }

    // Tier 1: ETW file attribution table (when etw feature is enabled and running).
    // The lookup canonicalizes the path so it matches whichever shape ETW
    // recorded (NT object manager `\Device\HarddiskVolumeN\...` or
    // long-path-prefixed Win32).
    if let Some(actor) = crate::l7_etw::file_writer_at(&path_str, event_ms) {
        stash_notify_answer(
            &path_str,
            NotifyAnswer {
                answered: Answered::Record(actor.at_ms),
                ..NotifyAnswer::default()
            },
        );
        return (
            Some(actor.process_name),
            Some(actor.process_path),
            Some(actor.pid),
            false,
        );
    }

    // A labelled event: the table, now and once more when the session has
    // caught up (the deferred lookup), and no probe (`may_probe_for_actor`).
    if !may_probe_for_actor(path, is_sensitive) {
        return (None, None, None, false);
    }

    // Tier 2: in-memory cache (positive or negative). Path-keyed: it
    // remembers the binary, not the instance, so no pid. The name is what an
    // earlier probe gave the path, not a record of this event's write: while
    // the session runs the event asks the write table again, and a record
    // replaces it (`Answered::Cache`). Otherwise the process that held a
    // store ten seconds ago would be the measured writer of whatever
    // another process writes to it next.
    if let Some((name, proc_path, inferred)) = lookup_cache(&path_str) {
        if !inferred && (name.is_some() || proc_path.is_some()) {
            stash_notify_answer(
                &path_str,
                NotifyAnswer {
                    answered: Answered::Cache,
                    ..NotifyAnswer::default()
                },
            );
        }
        return (name, proc_path, None, inferred);
    }

    // A temp event (not sensitive) while the ETW session runs gets no probe:
    // its producer is usually still at work on the file, and ETW records the
    // writer at write time. The kernel event often arrives after this
    // notification, so the watcher queues a deferred table lookup
    // (`FimAttributionWorkItem`) instead; it never touches the file.
    if !is_sensitive && crate::l7_etw::is_available() {
        return (None, None, None, false);
    }

    // Tier 3: open-handle holders + sysinfo, on the artifact path itself.
    // Only fires when a process is currently holding an open handle to the
    // file. This works for persistently-open files (e.g. Edge `Cookies`)
    // but misses atomic-rename writers (e.g. Chrome's `LevelDB`/`User Data`
    // pattern, where Chrome writes to `<file>.tmp`, then renames over the
    // real file and immediately closes the handle).
    //
    // While the ETW session runs, which holder is the writer is decided
    // once the session has delivered what each did (`choose_holder`, in the
    // deferred lookup): the process holding a store just written is often
    // an antivirus engine scanning it through the writer's own file object,
    // whose operations arrive after this notification. Until then the first
    // holder stands as a guess; it is not cached. Without a session the
    // holder is decided here, as before.
    let holders = lookup_pids_for_path(path);
    let decided = holder_at_notification(&holders, path.is_dir(), crate::l7_etw::is_available());
    if let Some(NotifiedHolder {
        pid,
        inferred,
        settle_later,
    }) = decided
    {
        if settle_later {
            // Every holder's image is read now, in one pass: the one chosen
            // two seconds from here may have exited by then.
            let processes = processes_named(&holders);
            let held: Vec<Holder> = holders
                .iter()
                .map(|holder| {
                    let (name, path) = process_details_in(processes.as_ref(), *holder, None);
                    Holder {
                        pid: *holder,
                        name,
                        path,
                    }
                })
                .collect();
            let first = held
                .iter()
                .find(|holder| holder.pid == pid)
                .cloned()
                .unwrap_or_default();
            stash_notify_answer(
                &path_str,
                NotifyAnswer {
                    answered: Answered::Nothing,
                    holders: held,
                    held_ms: event_time_ms(Utc::now()),
                },
            );
            if first.name.is_some() || first.path.is_some() {
                return (first.name, first.path, Some(pid), inferred);
            }
        } else {
            let result = lookup_process_details(pid, None);
            if result.0.is_some() || result.1.is_some() {
                cache_attribution(&path_str, &result.0, &result.1, inferred);
                return (result.0, result.1, Some(pid), inferred);
            }
        }
    }

    // Tier 3b: parent-directory open-handle probe for sensitive events.
    //
    // For sensitive FIM events the cost of an extra probe is worth
    // it. Atomic-rename writers (Chrome / Edge / Vivaldi browser
    // profiles, Outlook `.ost`, sqlite WAL, etc.) typically keep the
    // *parent directory* open even after the artifact handle is gone --
    // they need it to enumerate siblings and stage tmp files for the
    // next write cycle. Walking up at most two parents catches both
    // common shapes:
    //
    //   `...\User Data\Default\Network\Cookies`
    //                                  ^ artifact (handle gone)
    //                          ^ parent (Network/, often held)
    //                  ^ grandparent (Default/, profile root, always held)
    //
    // We treat any process holding an ancestor handle as the most
    // plausible writer of the artifact. This is deliberately
    // best-effort: we accept some false positives (e.g. attributing a
    // FIM event to a process that just happened to be browsing the
    // directory) in exchange for closing the systemic 0% attribution
    // gap of sensitive-file events on Windows. The result is marked
    // inferred (below), so a consumer can tell it from a measured writer.
    if is_sensitive {
        let mut current = path.parent();
        let mut hops = 0u32;
        while let Some(parent) = current {
            // Skip the drive root (`C:\`) -- a probe on a volume root would
            // attribute every process holding the drive as the writer.
            if parent.parent().is_none() {
                break;
            }
            if let Some((pid, fallback_name)) = lookup_pid_for_path(parent) {
                let result = lookup_process_details(pid, fallback_name);
                if result.0.is_some() || result.1.is_some() {
                    // Parent-directory probe: a plausible writer, not a
                    // measured one -- the pid is deliberately not attached,
                    // and the event says so.
                    cache_attribution(&path_str, &result.0, &result.1, true);
                    return (result.0, result.1, None, true);
                }
            }
            hops += 1;
            if hops >= 2 {
                break;
            }
            current = parent.parent();
        }
    }

    cache_attribution_miss(&path_str);
    (None, None, None, false)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn best_effort_process_attribution(
    _path: &Path,
    _is_sensitive: bool,
    _labelled: bool,
    _event_type: FimEventType,
    _received_at: Option<DateTime<Utc>>,
) -> (Option<String>, Option<String>, Option<u32>, bool) {
    (None, None, None, false)
}

/// Until when (UNIX seconds) `lsof` is not run, after one overran its
/// deadline.
#[cfg(any(target_os = "macos", target_os = "linux"))]
static LSOF_SUSPENDED_UNTIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How long one `lsof` may run, and how long it is not run again after one
/// overran.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const LSOF_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(any(target_os = "macos", target_os = "linux"))]
const LSOF_SUSPEND_SECS: u64 = 600;

/// Tier 3: who holds `path` open, by `lsof`, bounded. A process that only runs
/// from the file is passed over ([`writer_among`]).
///
/// `lsof` stats every mount: a dead network mount (a macOS host, 2026-10-16:
/// a stale SMB Time Machine volume) leaves it in uninterruptible wait for
/// good. Waited on with `output()`, each one parked the attribution caller
/// forever (five in one test session, plus a port check). Now the child
/// gets a deadline; past it the caller gives up (no writer, which the event
/// reports as such) and `lsof` is suspended for ten minutes.
///
/// The child that overran is killed AND waited for (`child_reap`): one stuck
/// in the kernel is reaped by the reaper thread whenever it ends. The
/// suspension is stored the moment the deadline passes, before the kill and
/// its grace, so a concurrent caller does not start another `lsof` meanwhile.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lookup_pid_for_path(path: &Path) -> Option<(u32, Option<String>)> {
    let now = Utc::now().timestamp().max(0) as u64;
    if now < LSOF_SUSPENDED_UNTIL.load(Ordering::Relaxed) {
        return None;
    }
    let suspend = || {
        let at = Utc::now().timestamp().max(0) as u64;
        LSOF_SUSPENDED_UNTIL.store(at + LSOF_SUSPEND_SECS, Ordering::Relaxed);
    };
    match writer_by_lsof(path, LSOF_DEADLINE, suspend) {
        Ok(writer) => writer,
        Err(LsofOverran { .. }) => {
            warn!(
                "FIM: lsof did not answer within {:?} (a dead network mount?); not run for {} s",
                LSOF_DEADLINE, LSOF_SUSPEND_SECS
            );
            None
        }
    }
}

/// The holder of `path` that may have written it ([`writer_among`]), by one
/// `lsof` run of at most `deadline`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn writer_by_lsof(
    path: &Path,
    deadline: std::time::Duration,
    overran: impl FnOnce(),
) -> Result<Option<(u32, Option<String>)>, LsofOverran> {
    let mut lsof = Command::new("lsof");
    lsof.arg("-n").arg("-w").arg("-Fpcf").arg("--").arg(path);
    let holders = lsof_holders(&mut lsof, deadline, overran)?;
    Ok(writer_among(holders, |pid| {
        let image = lookup_process_details(pid, None).1?;
        Some(std::fs::canonicalize(image).ok()? == std::fs::canonicalize(path).ok()?)
    }))
}

/// An `lsof` run that was still going at its deadline (killed and reaped).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
struct LsofOverran {
    /// The pid it had.
    pid: u32,
}

/// A process `lsof` lists on a file.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
struct LsofHolder {
    pid: u32,
    command: Option<String>,
    /// It holds the file as the text of a program (`txt`) and through no
    /// descriptor.
    only_as_text: bool,
}

/// The holder that may have written the file: the first that is not merely
/// running from it. Starting a program maps its file and writes nothing, and
/// the writer of a program started at once has often closed it by the time
/// `lsof` looks, which left the program named as the writer of its own file:
/// an agent that builds a tool in a temporary folder and runs it read as a
/// tool that had put itself there (agents lab, macos-15, 2027-01-01).
/// `runs_from_the_file`: whether the image of a pid is the file; `None` when
/// that could not be read, which keeps the holder, as before.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn writer_among(
    holders: Vec<LsofHolder>,
    runs_from_the_file: impl Fn(u32) -> Option<bool>,
) -> Option<(u32, Option<String>)> {
    holders
        .into_iter()
        .find(|holder| !(holder.only_as_text && runs_from_the_file(holder.pid) == Some(true)))
        .map(|holder| (holder.pid, holder.command))
}

/// Run `lsof` (the command, its arguments set) for at most `deadline` and
/// read the holders from its `-Fpcf` output. None: it could not start, failed,
/// or named no holder. `overran` runs the moment the deadline passes, before
/// the kill and the reap grace.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lsof_holders(
    lsof: &mut Command,
    deadline: std::time::Duration,
    overran: impl FnOnce(),
) -> Result<Vec<LsofHolder>, LsofOverran> {
    use std::io::Read;
    let outcome = crate::child_reap::run_bounded_noting_overrun(
        lsof.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null()),
        deadline,
        |_| overran(),
    );
    let (mut child, status) = match outcome {
        Ok(crate::child_reap::Bounded::Exited(child, status)) => (child, status),
        Ok(crate::child_reap::Bounded::Overran { pid }) => return Err(LsofOverran { pid }),
        Err(_) => return Ok(Vec::new()),
    };
    if !status.success() {
        return Ok(Vec::new());
    }
    let mut stdout = String::new();
    let Some(mut pipe) = child.stdout.take() else {
        return Ok(Vec::new());
    };
    if pipe.read_to_string(&mut stdout).is_err() {
        return Ok(Vec::new());
    }
    Ok(parse_lsof_holders(&stdout))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn parse_lsof_holders(output: &str) -> Vec<LsofHolder> {
    let mut holders: Vec<LsofHolder> = Vec::new();
    let mut descriptors = 0_usize;
    for line in output.lines() {
        if let Some(pid) = line.strip_prefix('p') {
            descriptors = 0;
            if let Ok(pid) = pid.parse::<u32>() {
                holders.push(LsofHolder {
                    pid,
                    command: None,
                    only_as_text: false,
                });
            }
            continue;
        }
        let Some(holder) = holders.last_mut() else {
            continue;
        };
        if let Some(command) = line.strip_prefix('c') {
            if holder.command.is_none() && !command.is_empty() {
                holder.command = Some(command.to_string());
            }
        } else if let Some(descriptor) = line.strip_prefix('f') {
            let text = descriptor == "txt";
            holder.only_as_text = text && (descriptors == 0 || holder.only_as_text);
            descriptors += 1;
        }
    }
    holders
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn lookup_process_details(
    pid: u32,
    fallback_name: Option<String>,
) -> (Option<String>, Option<String>) {
    process_details_in(processes_named(&[pid]).as_ref(), pid, fallback_name)
}

/// The names and images of the processes `pids`, read now, and of no other
/// process. Reading them all opens every process of the host, for each event
/// on a file somebody holds: 0.27 s and more on a Windows 10 host. `None`
/// where sysinfo has no process table.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn processes_named(pids: &[u32]) -> Option<System> {
    let pids: Vec<Pid> = pids.iter().map(|pid| Pid::from_u32(*pid)).collect();
    let mut system = System::new().ok()?;
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            // The program's name on Linux is told with its arguments.
            .with_cmd(if cfg!(target_os = "linux") {
                UpdateKind::Always
            } else {
                UpdateKind::Never
            })
            .without_tasks(),
    );
    Some(system)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn process_details_in(
    system: Option<&System>,
    pid: u32,
    fallback_name: Option<String>,
) -> (Option<String>, Option<String>) {
    let process = system.and_then(|system| system.process(Pid::from_u32(pid)));
    let process_path = process
        .and_then(|process| process.exe())
        .map(|path| path.to_string_lossy().to_string());
    #[cfg(target_os = "macos")]
    let process_path = process_path.map(|path| crate::l7_macos::program_path(pid, &path, None));
    let process_name = process
        .map(|process| {
            let name = process.name().to_string_lossy().to_string();
            #[cfg(target_os = "linux")]
            let name = {
                let args: Vec<String> = process
                    .cmd()
                    .iter()
                    .map(|arg| arg.to_string_lossy().to_string())
                    .collect();
                crate::process_args::linux_program_name(
                    &name,
                    process_path.as_deref().unwrap_or_default(),
                    &args,
                )
            };
            name
        })
        .or(fallback_name)
        .or_else(|| {
            process_path.as_ref().and_then(|path| {
                Path::new(path)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
            })
        });

    (process_name, process_path)
}

/// A process (not this one) holding `path` open, from the file system's own
/// list of handle holders (`FileProcessIdsUsingFileInformation`), queried
/// through an attributes-only handle that shares everything.
///
/// This replaces Restart Manager, whose `RmGetList` first tests whether a
/// file is free by opening it for read/write with no sharing. While that
/// exclusive handle is open, the file's producer cannot open it, and a
/// rename over it is refused: with EDAMAME protection on, uv's launcher
/// resource update ("Failed to update Windows PE resources ... Access is
/// denied") and a Node build ("EBUSY: resource busy or locked") failed that
/// way on windows-latest. A Process Monitor trace
/// showed every exclusive open by edamame_posture.exe coming from
/// rstrtmgr.dll.
#[cfg(target_os = "windows")]
fn lookup_pid_for_path(path: &Path) -> Option<(u32, Option<String>)> {
    lookup_pids_for_path(path).first().map(|pid| (*pid, None))
}

/// Every process the file system lists as holding `path` open, this one
/// excepted, in the file system's order. Empty when the file cannot be
/// queried.
#[cfg(target_os = "windows")]
fn lookup_pids_for_path(path: &Path) -> Vec<u32> {
    use std::ffi::c_void;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
    // Also opens directories (the tier-3b parent probes).
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_PROCESS_IDS_USING_FILE_INFORMATION: u32 = 47;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const MAX_PIDS: usize = 4_096;

    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationFile(
            handle: *mut c_void,
            io_status: *mut IoStatusBlock,
            info: *mut c_void,
            len: u32,
            class: u32,
        ) -> i32;
    }

    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ_WRITE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    else {
        return Vec::new();
    };

    // FILE_PROCESS_IDS_USING_FILE_INFORMATION: a ULONG count, then a
    // ULONG_PTR array, which starts at the second pointer-sized slot.
    let mut buffer: Vec<usize> = vec![0; 64];
    loop {
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            NtQueryInformationFile(
                file.as_raw_handle() as *mut c_void,
                &mut io_status,
                buffer.as_mut_ptr() as *mut c_void,
                (buffer.len() * std::mem::size_of::<usize>()) as u32,
                FILE_PROCESS_IDS_USING_FILE_INFORMATION,
            )
        };
        if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_OVERFLOW)
            && buffer.len() <= MAX_PIDS
        {
            buffer.resize(buffer.len() * 4, 0);
            continue;
        }
        if status < 0 {
            return Vec::new();
        }
        break;
    }
    drop(file);

    let count = buffer[0] as u32 as usize;
    // The query handle is ours, so this process is always on the list.
    let own_pid = std::process::id() as usize;
    buffer
        .iter()
        .skip(1)
        .take(count)
        .copied()
        .filter(|pid| *pid != 0 && *pid != own_pid)
        .filter_map(|pid| u32::try_from(pid).ok())
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn backfill_missing_process_attribution(store: &FimEventStore, max_events: usize) -> usize {
    let updated_temp = backfill_temp_events_from_kernel_tables(store, max_events);
    // Store selector already prefers sensitive/non-delete events so `/tmp`
    // churn cannot starve the window; re-apply `should_backfill_*` here as the
    // single policy gate shared with unit tests.
    let candidates: Vec<FimEvent> = store
        .get_recent_sensitive_events_missing_process_attribution(max_events)
        .into_iter()
        .filter(should_backfill_process_attribution)
        // Linux: a rename the removal group watches was asked for above, and
        // everything below names a writer or a holder.
        .filter(|event| {
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            return AttributionKind::of(event.event_type) == AttributionKind::Writer
                || rename_takes_the_writer(&event.path, event.event_type);
            #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
            {
                let _ = event;
                true
            }
        })
        .collect();
    if candidates.is_empty() {
        return updated_temp;
    }

    let (path_order, mut uids_by_path) = group_backfill_candidates_by_path(&candidates);
    let event_ms: std::collections::HashMap<&str, u64> = candidates
        .iter()
        .map(|event| (event.uid.as_str(), event_time_ms(event.timestamp)))
        .collect();
    let mut updated = 0;
    let mut tier3_probes = 0usize;

    for path in path_order {
        let Some(mut uids) = uids_by_path.remove(&path) else {
            continue;
        };

        // Tier 1: kernel-time table (ES on macOS, fanotify on Linux; they
        // keep the latest writer, the time is not consulted)
        if let Some((pid, name, proc_path)) = kernel_table_attribution(&path, u64::MAX) {
            let name = Some(name);
            let proc_path = Some(proc_path);
            cache_attribution(&path, &name, &proc_path, false);
            for uid in &uids {
                store.update_process_attribution(
                    uid,
                    name.clone(),
                    proc_path.clone(),
                    Some(pid),
                    false,
                );
                updated += 1;
            }
            continue;
        }

        // Tier 1b (Linux): the creator of the directory just made, each
        // event at its own time.
        uids.retain(|uid| {
            let at = event_ms.get(uid.as_str()).copied().unwrap_or(0);
            let Some((pid, name, proc_path)) = inferred_creator(&path, at) else {
                return true;
            };
            store.update_process_attribution(uid, Some(name), Some(proc_path), Some(pid), true);
            updated += 1;
            false
        });
        if uids.is_empty() {
            continue;
        }

        // Tier 2: in-memory cache (positive or negative)
        if let Some((name, proc_path, inferred)) = lookup_cache(&path) {
            if name.is_some() || proc_path.is_some() {
                for uid in &uids {
                    store.update_process_attribution(
                        uid,
                        name.clone(),
                        proc_path.clone(),
                        None,
                        inferred,
                    );
                    updated += 1;
                }
            }
            continue;
        }

        // Tier 3: budgeted live lsof + sysinfo (one probe per unique path)
        if tier3_probes >= FIM_BACKFILL_TIER3_PROBE_LIMIT {
            continue;
        }
        tier3_probes += 1;

        let fs_path = Path::new(&path);
        let (pid, fallback_name) = match lookup_pid_for_path(fs_path) {
            Some(details) => details,
            None => {
                cache_attribution_miss(&path);
                continue;
            }
        };

        let (process_name, process_path) = lookup_process_details(pid, fallback_name);
        if process_name.is_none() && process_path.is_none() {
            cache_attribution_miss(&path);
            continue;
        }

        let inferred = holder_is_inferred(fs_path);
        cache_attribution(&path, &process_name, &process_path, inferred);
        for uid in &uids {
            store.update_process_attribution(
                uid,
                process_name.clone(),
                process_path.clone(),
                None,
                inferred,
            );
            updated += 1;
        }
    }

    updated
}

/// The sensitive events the Windows drain-time backfill looks up at `now`:
/// still missing an actor, not deletes, and young enough for the bound while
/// the ETW session runs (`backfill_max_event_age`).
#[cfg(any(target_os = "windows", test))]
fn sensitive_backfill_candidates(
    store: &FimEventStore,
    max_events: usize,
    now: DateTime<Utc>,
    etw_running: bool,
) -> Vec<FimEvent> {
    let max_age = backfill_max_event_age(etw_running);
    store
        .get_recent_sensitive_events_missing_process_attribution(max_events)
        .into_iter()
        .filter(should_backfill_process_attribution)
        .filter(|event| backfill_admits(event.timestamp, now, max_age))
        .collect()
}

#[cfg(target_os = "windows")]
pub fn backfill_missing_process_attribution(store: &FimEventStore, max_events: usize) -> usize {
    let updated_temp = backfill_temp_events_from_kernel_tables(store, max_events);
    let etw_running = crate::l7_etw::is_available();
    let now = Utc::now();
    let candidates = sensitive_backfill_candidates(store, max_events, now, etw_running);
    if candidates.is_empty() {
        return updated_temp;
    }

    let removal_measured = removal_actor_measured();
    let mut updated = 0;
    let mut tier3_probes = 0usize;

    for (kind, class) in split_by_attribution_kind(&candidates) {
        // Tier 1: the ETW operation behind each event, at the event's own
        // time (the writers for a write, the namespace table for a rename).
        let mut unanswered: Vec<FimEvent> = Vec::new();
        for event in class {
            match etw_table_actor(&event.path, kind, event_time_ms(event.timestamp)) {
                Some(actor) => {
                    store.update_process_attribution(
                        &event.uid,
                        Some(actor.process_name),
                        Some(actor.process_path),
                        Some(actor.pid),
                        false,
                    );
                    updated += 1;
                }
                None => unanswered.push(event),
            }
        }

        // A rename while the session runs has a measured actor or none: the
        // cache and the open-handle probes below name a writer or a holder.
        if kind == AttributionKind::Remover && removal_measured {
            continue;
        }

        let (path_order, mut uids_by_path) = group_backfill_candidates_by_path(&unanswered);
        for path in path_order {
            let Some(uids) = uids_by_path.remove(&path) else {
                continue;
            };

            // Tier 2: in-memory cache (positive or negative)
            if let Some((name, proc_path, inferred)) = lookup_cache(&path) {
                if name.is_some() || proc_path.is_some() {
                    for uid in &uids {
                        store.update_process_attribution(
                            uid,
                            name.clone(),
                            proc_path.clone(),
                            None,
                            inferred,
                        );
                        updated += 1;
                    }
                }
                continue;
            }

            // Tier 3 (+ optional 3b parent walk): one budgeted probe per unique path.
            if tier3_probes >= FIM_BACKFILL_TIER3_PROBE_LIMIT {
                continue;
            }
            tier3_probes += 1;

            // The holders, chosen with what the session saw of each
            // (`choose_holder`); a holder answer is cached only without a
            // session, which has nothing better to offer the next event.
            let fs_path = Path::new(&path);
            let now_ms = event_time_ms(now);
            // One probe for all the path's events: a process that opened the
            // file after the latest of them raised none.
            let latest_ms = unanswered
                .iter()
                .filter(|event| event.path == path)
                .map(|event| event_time_ms(event.timestamp))
                .max()
                .unwrap_or(now_ms);
            let holders = lookup_pids_for_path(fs_path);
            if let Some((pid, inferred)) = choose_holder(&holders, fs_path.is_dir(), |pid| {
                crate::l7_etw::holder_is_a_guess(&path, pid, latest_ms, now_ms)
            }) {
                let (process_name, process_path) = lookup_process_details(pid, None);
                if process_name.is_some() || process_path.is_some() {
                    if !etw_running {
                        cache_attribution(&path, &process_name, &process_path, inferred);
                    }
                    for uid in &uids {
                        store.update_process_attribution(
                            uid,
                            process_name.clone(),
                            process_path.clone(),
                            Some(pid),
                            inferred,
                        );
                        updated += 1;
                    }
                    continue;
                }
            }

            // Tier 3b: parent-directory open-handle probe for sensitive
            // atomic-rename writers (Chrome `User Data`, etc.).
            let mut current = fs_path.parent();
            let mut hops = 0u32;
            let mut found = false;
            while let Some(parent) = current {
                if parent.parent().is_none() {
                    break;
                }
                if let Some((pid, fallback_name)) = lookup_pid_for_path(parent) {
                    let (process_name, process_path) = lookup_process_details(pid, fallback_name);
                    if process_name.is_some() || process_path.is_some() {
                        cache_attribution(&path, &process_name, &process_path, true);
                        for uid in &uids {
                            // Parent-directory probe: plausible writer, not a
                            // measured instance -- no pid, inferred.
                            store.update_process_attribution(
                                uid,
                                process_name.clone(),
                                process_path.clone(),
                                None,
                                true,
                            );
                            updated += 1;
                        }
                        found = true;
                        break;
                    }
                }
                hops += 1;
                if hops >= 2 {
                    break;
                }
                current = parent.parent();
            }
            if !found {
                cache_attribution_miss(&path);
            }
        }
    }

    updated
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn backfill_missing_process_attribution(_store: &FimEventStore, _max_events: usize) -> usize {
    0
}

/// Returns `(cache_size, kernel_attribution_available)` for diagnostic purposes.
/// On macOS the kernel source is ES; on Windows it is ETW.
pub fn attribution_cache_stats() -> (usize, bool) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        (FIM_ATTRIBUTION_CACHE.len(), crate::l7_es::is_available())
    }
    #[cfg(target_os = "windows")]
    {
        (FIM_ATTRIBUTION_CACHE.len(), crate::l7_etw::is_available())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        (0, false)
    }
}

pub fn clear_attribution_cache() {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        FIM_ATTRIBUTION_CACHE.clear();
        FIM_CACHE_INSERT_COUNTER.store(0, Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
fn check_inotify_limits(watch_count: usize) {
    if let Ok(content) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches") {
        if let Ok(max_watches) = content.trim().parse::<usize>() {
            if max_watches < watch_count * 100 {
                warn!(
                    "FIM: inotify max_user_watches ({}) may be insufficient for {} watch paths. \
                     Consider increasing: sudo sysctl fs.inotify.max_user_watches=524288",
                    max_watches, watch_count
                );
            }
        }
    }
}

pub fn default_watch_paths(mode: FimMode) -> Vec<PathBuf> {
    match mode {
        FimMode::CI => ci_watch_paths(),
        FimMode::Desktop => desktop_watch_paths(),
    }
}

/// Platform-specific temp directory roots to watch for staged-payload detection.
///
/// These correspond to `fim_temp_executable_patterns` in `vuln_detector_params`
/// (the detector's `is_temp_directory_path` recognizes events from these roots
/// as temp-staging candidates). This is the shared source of truth used by both
/// standalone and helper-daemon FIM startup paths.
pub fn default_temp_watch_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // /tmp and /var/tmp are the canonical staging directories attackers use for
        // dropped payloads, temp scripts, and intermediate artifacts. On macOS /tmp
        // is a symlink to /private/tmp; the notify framework resolves it transparently.
        for p in ["/tmp", "/var/tmp"] {
            let path = PathBuf::from(p);
            if path.exists() {
                paths.push(path);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Windows per-user and system temp directories.
        for key in ["TEMP", "TMP"] {
            if let Ok(val) = std::env::var(key) {
                let path = PathBuf::from(val);
                if path.exists() && !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
    }

    paths
}

/// Sensitive per-home watch directories (credentials, agent configs, platform
/// key stores). Shared by standalone and helper-daemon startup paths so both
/// paths monitor exactly the same default set.
///
/// The directory list comes from `sensitive-paths-db.json::watch_roots`
/// (CloudModel-tunable, embedded fallback in
/// `flodbadd::sensitive_paths_db`) -- there is intentionally NO hardcoded
/// path list in this function. See
/// `crate::sensitive_paths::default_sensitive_watch_paths_for_home`.
pub fn default_sensitive_watch_paths_for_home(home: &Path) -> Vec<PathBuf> {
    crate::sensitive_paths::default_sensitive_watch_paths_for_home(home)
}

/// Whether `path` must never become a recursive FIM watch root: the
/// filesystem root, or one of the catalog's forbidden watch roots
/// (`sensitive-paths-db.json::fim_forbidden_watch_roots`, see
/// [`crate::sensitive_paths::fim_forbidden_watch_roots`]). Watching one of
/// these means walking (and `inotify_add_watch`-ing) the whole filesystem
/// tree beneath it: on Linux that walk goes through `/proc` and `/sys`,
/// never finishes, and its bookkeeping grows the daemon by hundreds of
/// kilobytes per second (seen 2026-09-03 on Linux CI runners: the
/// runner-protection daemon reached 17-24 GB RSS in 6-8 h and OOM-killed the
/// GitHub runner service).
fn is_forbidden_root_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    // `/` (or `//`) trims to nothing: the filesystem root itself.
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    crate::sensitive_paths::fim_forbidden_watch_roots()
        .iter()
        .any(|root| {
            let r = root
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            // The `/` entry trims to an empty string and is covered above; it
            // must not match every path.
            !r.is_empty() && lower == r
        })
}

/// True for paths that [`FimWatcher::start`] must never watch recursively,
/// whatever caller asked for them: a filesystem root or a top-level system
/// tree (see [`is_forbidden_root_path`]). `/tmp` and `/var/tmp` are not in
/// the catalog's list and stay watchable.
fn is_forbidden_recursive_root(path: &Path) -> bool {
    is_forbidden_root_path(path)
}

/// A CI workspace root is acceptable only when it is an existing directory
/// that is neither a filesystem root nor one of the catalog's top-level
/// system trees ([`is_forbidden_root_path`]), and sits at least two
/// components below the root. The systemd-started runner-protection daemon
/// has no `GITHUB_WORKSPACE` and a cwd of `/`, which is exactly the case this
/// must reject.
pub fn is_acceptable_workspace_root(path: &Path) -> bool {
    if !path.is_dir() || is_forbidden_recursive_root(path) {
        return false;
    }
    let depth = path
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    depth >= 2
}

/// The CI workspace to watch: an explicit CI environment variable when it
/// names an acceptable directory, else the current directory when *it* is
/// acceptable, else nothing. Never falls back to a filesystem root.
fn ci_workspace_root() -> Option<PathBuf> {
    for key in [
        "GITHUB_WORKSPACE",
        "CI_PROJECT_DIR",
        "BUILD_SOURCESDIRECTORY",
    ] {
        if let Ok(value) = std::env::var(key) {
            let p = PathBuf::from(value);
            if is_acceptable_workspace_root(&p) {
                return Some(p);
            }
            warn!(
                "FIM: ignoring {}={} as a watch root (not an acceptable workspace directory)",
                key,
                p.display()
            );
        }
    }
    match std::env::current_dir() {
        Ok(cwd) if is_acceptable_workspace_root(&cwd) => Some(cwd),
        Ok(cwd) => {
            info!(
                "FIM: not watching the current directory {} (filesystem root or system tree)",
                cwd.display()
            );
            None
        }
        Err(_) => None,
    }
}

fn ci_watch_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(workspace) = ci_workspace_root() {
        paths.push(workspace);
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(tmpdir) = std::env::var("TMPDIR") {
            let p = PathBuf::from(tmpdir);
            if p.exists() && !paths.contains(&p) {
                paths.push(p);
            }
        }
    }

    for p in default_temp_watch_paths() {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }

    if let Some(home) = home_dir() {
        let home = PathBuf::from(home);
        for dir in &[".npm", ".cargo", ".local"] {
            let p = home.join(dir);
            if p.exists() {
                paths.push(p);
            }
        }
        add_agent_roots(&mut paths, &home);
    }

    paths
}

/// The agents' own configuration under `home`
/// (`sensitive-paths-db.json::watch_roots_ci`), beside a CI job's workspace:
/// what an agent's hooks, servers and permissions are changed in lies there,
/// not in the checkout. A directory made after the monitor started is watched
/// from its next start, as a desktop's roots are.
fn add_agent_roots(paths: &mut Vec<PathBuf>, home: &Path) {
    for root in crate::sensitive_paths::ci_agent_watch_paths_for_home(home) {
        if !paths.contains(&root) {
            paths.push(root);
        }
    }
}

/// The default roots for `home`, by who chose what they keep
/// ([`FimWatchRoots`]): the generic application-data roots of
/// `sensitive-paths-db.json::watch_roots_early_drop` are defaults, whose
/// events take the early drop of [`should_keep_fim_event`]; every other
/// sensitive root and the temp roots keep every event, like an operator's.
pub fn default_watch_roots_for_home(home: &Path) -> FimWatchRoots {
    let (mut operator, defaults) =
        crate::sensitive_paths::default_sensitive_watch_roots_for_home(home);
    for p in default_temp_watch_paths() {
        if !operator.contains(&p) && !defaults.contains(&p) {
            operator.push(p);
        }
    }
    FimWatchRoots {
        operator,
        defaults,
        stores: Vec::new(),
        stores_unresolved: None,
    }
}

/// [`default_watch_paths`] by who chose what they keep: CI roots keep every
/// event; the desktop roots are split as in [`default_watch_roots_for_home`].
pub fn default_watch_roots(mode: FimMode) -> FimWatchRoots {
    match mode {
        FimMode::CI => FimWatchRoots::operator(ci_watch_paths()),
        FimMode::Desktop => match home_dir() {
            Some(home) => default_watch_roots_for_home(Path::new(&home)),
            None => FimWatchRoots::operator(default_temp_watch_paths()),
        },
    }
}

fn desktop_watch_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(home) = home_dir() {
        paths.extend(default_sensitive_watch_paths_for_home(&PathBuf::from(home)));
    }

    for p in default_temp_watch_paths() {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }

    paths
}

fn home_dir() -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        std::env::var("HOME").ok()
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("USERPROFILE").ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Root only (`make` runs `--ignored fanotify`). A process makes a
    /// directory and fills it at once, as NSS does with `pki/nssdb`: a key
    /// database and a journal written and removed twice within
    /// milliseconds. Every create, write and delete the watcher reported
    /// carries its process once the drain-time pass ran: the measured one,
    /// or the directory's creator, as a guess. Skips where the creation
    /// group cannot run (`fim_fanotify`).
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[test]
    #[ignore = "needs CAP_SYS_ADMIN (root)"]
    fn fanotify_files_of_a_new_directory_keep_a_writer() {
        use crate::fim_fanotify as fan;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
                fan::forget_directory(&self.0);
            }
        }
        const ROUNDS: usize = 120;
        // Not a temp directory, and a default root: the directories are
        // dropped early and only the key store's files are events, as for
        // `~/.local/share`.
        let base = PathBuf::from(format!("/var/lib/flodbadd-fanotify-{}", std::process::id()));
        let _cleanup = Cleanup(base.clone());
        std::fs::create_dir_all(&base).unwrap();
        let roots = FimWatchRoots::defaults(vec![base.clone()]);
        let watcher = FimWatcher::start_with_roots(roots, FimConfig::default()).unwrap();
        assert!(fan::is_active(), "fanotify init failed (are we root?)");
        if !fan::creation_group_active() || fan::creation_marks_total() == 0 {
            eprintln!("the creation group cannot run here; nothing to measure");
            return;
        }
        let script = r#"
import os, sys, time
base, rounds = sys.argv[1], int(sys.argv[2])
for i in range(rounds):
    store = f"{base}/r{i}/share/pki/nssdb"
    os.makedirs(store)
    time.sleep((i % 12) * 0.0005)
    db = open(store + "/key4.db", "wb", buffering=0)
    for _ in range(2):
        journal = open(store + "/key4.db-journal", "wb", buffering=0)
        journal.write(b"j" * 512)
        os.fsync(journal.fileno())
        db.write(b"k" * 4096)
        journal.close()
        os.unlink(store + "/key4.db-journal")
    db.close()
    time.sleep(0.03)
print("done", flush=True)
time.sleep(60)
"#;
        let spawned = std::process::Command::new("python3")
            .args(["-c", script])
            .arg(&base)
            .arg(ROUNDS.to_string())
            .stdout(std::process::Stdio::piped())
            .spawn();
        let Ok(mut child) = spawned else {
            eprintln!("python3 is not installed here (Alpine's container legs)");
            return;
        };
        let child_pid = child.id();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        assert_eq!(line.trim(), "done");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let written = |event: &FimEvent| event.path.contains("/pki/nssdb/key4.db");
        let missing = |store: &FimEventStore| {
            store
                .recent_matching(usize::MAX, |event| {
                    written(event) && process_attribution_missing(event)
                })
                .len()
        };
        let at_arrival = missing(watcher.store());
        for _ in 0..16 {
            backfill_missing_process_attribution(watcher.store(), usize::MAX);
        }
        let _ = child.kill();
        let _ = child.wait();
        let events = watcher.store().recent_matching(usize::MAX, written);
        let (unresolved, errno) = fan::creation_unresolved_total();
        if fan::created_total() == 0 && unresolved > 0 {
            eprintln!("no creation record could be resolved (errno {errno}: a container)");
            return;
        }
        let left: Vec<&FimEvent> = events
            .iter()
            .filter(|event| process_attribution_missing(event))
            .collect();
        eprintln!(
            "{} events, {} of them deletes, {at_arrival} without a process at arrival, {} after the drain-time pass, {} inferred (removals {:?}, writes {}, creations {}, marks {}, refused {:?}, unresolved {:?})",
            events.len(),
            events
                .iter()
                .filter(|event| event.event_type == FimEventType::Delete)
                .count(),
            left.len(),
            events.iter().filter(|event| event.writer_inferred).count(),
            fan::removed_total(),
            fan::events_total(),
            fan::created_total(),
            fan::creation_marks_total(),
            fan::creation_mark_failures(),
            fan::creation_unresolved_total(),
        );
        assert!(!events.is_empty(), "the watcher reported the writes");
        assert!(
            left.is_empty(),
            "an event in a new directory kept no process: {:?}",
            left.iter()
                .take(3)
                .map(|event| (&event.path, event.event_type))
                .collect::<Vec<_>>()
        );
        for event in &events {
            assert_eq!(
                event.process_pid.unwrap_or(child_pid),
                child_pid,
                "{} by {:?}",
                event.path,
                event.process_path
            );
        }
        watcher.stop();
    }

    /// Root only (`make` runs `--ignored fanotify`). Who deletes and who
    /// renames a credential file is the process that did it, never the one
    /// that wrote it: a file deleted on its own, one renamed, and a whole
    /// directory removed with its files, whose handle no longer opens when
    /// the records are read. Measured, not a guess: the files and their
    /// directories are there, marked, before the processes run.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[test]
    #[ignore = "needs CAP_SYS_ADMIN (root)"]
    fn fanotify_names_who_deletes_and_who_renames() {
        use crate::fim_fanotify as fan;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
                fan::forget_directory(&self.0);
            }
        }
        const FILES: usize = 12;
        let base = PathBuf::from(format!("/var/lib/flodbadd-removal-{}", std::process::id()));
        let _cleanup = Cleanup(base.clone());
        let (single, tree) = (base.join("single/.ssh"), base.join("tree/.ssh"));
        for dir in [&single, &tree] {
            std::fs::create_dir_all(dir).unwrap();
            for i in 0..FILES {
                std::fs::write(dir.join(format!("id_rsa_{i}")), b"k").unwrap();
            }
        }
        let roots = FimWatchRoots::defaults(vec![base.clone()]);
        let watcher = FimWatcher::start_with_roots(roots, FimConfig::default()).unwrap();
        assert!(fan::is_active(), "fanotify init failed (are we root?)");
        let watched = |dir: &Path| fan::removals_watched(&dir.join("f").to_string_lossy());
        if !fan::removal_group_active() || !watched(&single) || !watched(&tree) {
            eprintln!("the removal group cannot run here; nothing to measure");
            return;
        }
        // Every process stays alive until the events are read: the exec ring
        // that names one already gone is fed by the process sensor, which
        // does not run here.
        let mut children = Vec::new();
        let mut python = |script: &str, args: &[&Path]| -> Option<u32> {
            let mut child = std::process::Command::new("python3")
                .arg("-c")
                .arg(format!(
                    "import os, shutil, sys, time\na = sys.argv[1:]\n{script}\nprint('done', flush=True)\ntime.sleep(60)"
                ))
                .args(args)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .ok()?;
            let mut line = String::new();
            let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
            std::io::BufRead::read_line(&mut out, &mut line).unwrap();
            assert_eq!(line.trim(), "done", "{script}");
            let pid = child.id();
            children.push(child);
            Some(pid)
        };
        // One process writes every file first: the writer table then names a
        // process that is not the one that removes them.
        let written = python(
            "for d in a:\n  for f in os.listdir(d):\n    open(os.path.join(d, f), 'w').write('w')",
            &[&single, &tree],
        );
        if written.is_none() {
            eprintln!("python3 is not installed here (Alpine's container legs)");
            return;
        }
        let text = |path: &Path| path.to_string_lossy().to_string();
        let mut expected: Vec<(String, FimEventType, u32)> = Vec::new();
        for i in 0..FILES {
            let old = single.join(format!("id_rsa_{i}"));
            if i % 2 == 0 {
                let pid = python("os.unlink(a[0])", &[&old]).unwrap();
                expected.push((text(&old), FimEventType::Delete, pid));
            } else {
                let new = single.join(format!("id_rsa_moved_{i}"));
                let pid = python("os.rename(a[0], a[1])", &[&old, &new]).unwrap();
                expected.push((text(&old), FimEventType::Rename, pid));
                expected.push((text(&new), FimEventType::Rename, pid));
            }
        }
        let tree_pid = python("shutil.rmtree(a[0])", &[&base.join("tree")]).unwrap();
        for i in 0..FILES {
            let path = tree.join(format!("id_rsa_{i}"));
            expected.push((text(&path), FimEventType::Delete, tree_pid));
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        for _ in 0..4 {
            backfill_missing_process_attribution(watcher.store(), usize::MAX);
        }
        for mut child in children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let mut wrong = Vec::new();
        let mut seen = 0usize;
        for (path, event_type, pid) in &expected {
            let events = watcher.store().recent_matching(usize::MAX, |event| {
                &event.path == path && event.event_type == *event_type
            });
            seen += usize::from(!events.is_empty());
            for event in events {
                if event.process_pid != Some(*pid) || event.writer_inferred {
                    wrong.push((
                        event.path.clone(),
                        event.event_type,
                        event.process_name.clone(),
                        event.process_pid,
                        *pid,
                    ));
                }
            }
        }
        eprintln!(
            "{} events expected, {seen} seen, {} not named to their process (removals {:?})",
            expected.len(),
            wrong.len(),
            fan::removed_total()
        );
        assert_eq!(seen, expected.len(), "the watcher reported every change");
        assert!(wrong.is_empty(), "{:?}", &wrong[..wrong.len().min(5)]);
        watcher.stop();
    }

    #[test]
    fn test_default_ci_paths_not_empty() {
        let paths = default_watch_paths(FimMode::CI);
        assert!(!paths.is_empty(), "CI watch paths should not be empty");
    }

    /// A CI monitor covers the agents' configuration in the home, each
    /// directory once and only when it is there.
    #[test]
    fn test_ci_paths_cover_the_agents_configuration() {
        let home = tempfile::tempdir().unwrap();
        let mut paths = vec![PathBuf::from("/builds/project")];
        add_agent_roots(&mut paths, home.path());
        assert_eq!(paths.len(), 1, "nothing to watch in an empty home");
        let claude = home.path().join(".claude");
        std::fs::create_dir(&claude).unwrap();
        std::fs::create_dir(home.path().join(".aws")).unwrap();
        add_agent_roots(&mut paths, home.path());
        add_agent_roots(&mut paths, home.path());
        assert_eq!(paths, [PathBuf::from("/builds/project"), claude]);
    }

    #[test]
    fn test_ci_paths_never_include_a_filesystem_root() {
        // The systemd-started daemon has cwd `/` and no GITHUB_WORKSPACE;
        // whatever the environment, no CI watch path may be a root or a
        // top-level system tree.
        for p in default_watch_paths(FimMode::CI) {
            assert!(
                !is_forbidden_recursive_root(&p),
                "CI watch paths must never contain a filesystem root: {:?}",
                p
            );
        }
    }

    #[test]
    fn test_acceptable_workspace_root_rejects_roots_and_system_trees() {
        #[cfg(not(target_os = "windows"))]
        {
            for bad in ["/", "//", "/usr", "/usr/", "/proc", "/home", "/var", "/etc"] {
                assert!(
                    !is_acceptable_workspace_root(Path::new(bad)),
                    "{bad} must not be an acceptable workspace root"
                );
            }
            // A single component below the root is a system tree, not a
            // workspace, even when it exists.
            assert!(!is_acceptable_workspace_root(Path::new("/tmp")));
            let temp = std::env::temp_dir().join(format!("fim_ws_{}", std::process::id()));
            fs::create_dir_all(temp.join("repo")).unwrap();
            assert!(is_acceptable_workspace_root(&temp.join("repo")));
            assert!(!is_acceptable_workspace_root(&temp.join("missing")));
            let _ = fs::remove_dir_all(&temp);
            assert!(is_forbidden_recursive_root(Path::new("/")));
            assert!(is_forbidden_recursive_root(Path::new("/usr")));
            assert!(!is_forbidden_recursive_root(Path::new("/tmp")));
            assert!(!is_forbidden_recursive_root(Path::new("/var/tmp")));
        }
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_start_refuses_recursive_root_watch() {
        let config = FimConfig {
            recursive: true,
            ..FimConfig::default()
        };
        let root = if cfg!(target_os = "windows") {
            "C:\\"
        } else {
            "/"
        };
        let watcher = FimWatcher::start(vec![PathBuf::from(root)], config).expect("start");
        assert!(
            watcher.watch_paths().is_empty(),
            "a recursive watch on the filesystem root must be refused, got {:?}",
            watcher.watch_paths()
        );
        watcher.stop();
    }

    #[test]
    fn test_default_desktop_paths() {
        let paths = default_watch_paths(FimMode::Desktop);
        // Desktop paths depend on home dir; just verify no panic
        let _ = paths;
    }

    fn poll_for_events(store: &FimEventStore, min_count: usize, timeout_ms: u64) -> Vec<FimEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
            let events = store.get_all_events();
            if events.len() >= min_count || std::time::Instant::now() >= deadline {
                return events;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    fn poll_for_sensitive_events(store: &FimEventStore, timeout_ms: u64) -> Vec<FimEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
            let sensitive = store.get_sensitive_events();
            if !sensitive.is_empty() || std::time::Instant::now() >= deadline {
                return sensitive;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_fim_watcher_lifecycle() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let config = FimConfig {
            recursive: true,
            ..Default::default()
        };

        let watcher =
            FimWatcher::start(vec![temp.path().to_path_buf()], config).expect("start watcher");
        assert!(watcher.is_running());
        assert_eq!(watcher.watch_paths().len(), 1);

        let test_file = temp.path().join("test.txt");
        fs::write(&test_file, "hello fim").expect("write test file");

        let events = poll_for_events(watcher.store(), 1, 5000);
        assert!(
            !events.is_empty(),
            "FIM watcher should detect file creation within 5s"
        );

        let matching = events.iter().any(|e| e.path.contains("test.txt"));
        assert!(
            matching,
            "Should have an event for test.txt, got: {:?}",
            events.iter().map(|e| &e.path).collect::<Vec<_>>()
        );

        watcher.stop();
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_delivery_probe_events_come_back_and_stay_out_of_the_store() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let probe_dir = tempfile::tempdir().expect("create probe dir");
        let config = FimConfig {
            recursive: true,
            delivery_probe_dir: Some(probe_dir.path().to_path_buf()),
            ..Default::default()
        };
        let watcher =
            FimWatcher::start(vec![temp.path().to_path_buf()], config).expect("start watcher");
        // The probe directory is not a root the status reports.
        assert_eq!(watcher.watch_paths().len(), 1);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut status = watcher.delivery_status();
        // The event can come back before the write is counted.
        while (status.probes_seen == 0 || status.probes_written == 0)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(200));
            status = watcher.delivery_status();
        }
        assert!(status.probes_written >= 1, "no probe written: {status:?}");
        assert!(
            status.probes_seen >= 1,
            "the probe's event never came back: {status:?}"
        );
        assert!(matches!(
            status.verdict(Utc::now()),
            crate::fim_delivery::FimDeliveryVerdict::Delivering { .. }
        ));
        assert!(
            watcher
                .store()
                .get_all_events()
                .iter()
                .all(|e| !e.path.contains("edamame-fim-probe-")),
            "probe events must not reach the store"
        );

        // Without a probe directory, delivery is not measured.
        let unprobed = FimWatcher::start(vec![temp.path().to_path_buf()], FimConfig::default())
            .expect("start watcher");
        assert!(matches!(
            unprobed.delivery_status().verdict(Utc::now()),
            crate::fim_delivery::FimDeliveryVerdict::NotProbed(_)
        ));
        unprobed.stop();
        watcher.stop();
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_fim_watcher_nonexistent_path() {
        let config = FimConfig::default();
        let watcher = FimWatcher::start(
            vec![PathBuf::from("/nonexistent/path/that/does/not/exist")],
            config,
        )
        .expect("start watcher with nonexistent path");
        assert!(watcher.watch_paths().is_empty());
        watcher.stop();
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_fim_sensitive_event_detection() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let ssh_dir = temp.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).expect("create .ssh dir");

        let config = FimConfig {
            recursive: true,
            ..Default::default()
        };
        let watcher =
            FimWatcher::start(vec![temp.path().to_path_buf()], config).expect("start watcher");

        let key_file = ssh_dir.join("id_rsa");
        fs::write(&key_file, "fake-key-content").expect("write key file");

        let events = poll_for_events(watcher.store(), 1, 5000);
        assert!(
            !events.is_empty(),
            "FIM watcher should detect .ssh/id_rsa creation within 5s"
        );

        let sensitive = poll_for_sensitive_events(watcher.store(), 5000);
        assert!(
            !sensitive.is_empty(),
            "Creating .ssh/id_rsa should produce a sensitive event. All events: {:?}",
            events
                .iter()
                .map(|e| (&e.path, e.is_sensitive))
                .collect::<Vec<_>>()
        );

        watcher.stop();
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_fim_hash_computation() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("hashme.txt");
        let content = b"test content for hashing";
        fs::write(&test_file, content).expect("write");

        let (size, hash) = get_file_metadata(&test_file, FIM_HASH_SIZE_THRESHOLD);
        assert_eq!(size, Some(content.len() as u64));
        assert!(hash.is_some());

        let expected = blake3::hash(content).to_hex().to_string();
        assert_eq!(hash.unwrap(), expected);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_fim_hash_reads_only_a_regular_file() {
        use crate::plain_open::tests::{a_pipe_in, answers};
        let temp = tempfile::tempdir().expect("create temp dir");
        let pipe = a_pipe_in(temp.path());
        let (_, hash) = answers(move || get_file_metadata(&pipe, FIM_HASH_SIZE_THRESHOLD));
        assert_eq!(hash, None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_fim_hash_handle_allows_rename_while_open() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("hashme.txt");
        let renamed_file = temp.path().join("hashme-renamed.txt");
        fs::write(&test_file, b"test content for hashing").expect("write");

        let handle = open_file_for_fim_hash(&test_file).expect("open file for FIM hash");
        fs::rename(&test_file, &renamed_file)
            .expect("FIM hash handle should not block Windows rename/delete sharing");
        drop(handle);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_fim_hash_opens_only_a_file_on_a_disk() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("hashme.txt");
        fs::write(&test_file, b"x").expect("write");
        assert!(open_file_for_fim_hash(&test_file).is_ok());
        assert!(open_file_for_fim_hash(Path::new(r"\\.\NUL")).is_err());
        assert!(open_file_for_fim_hash(temp.path()).is_err());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_fim_hash_skips_large_files() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("large.bin");
        fs::write(&test_file, vec![0u8; 100]).expect("write");

        // Use a very small threshold
        let (size, hash) = get_file_metadata(&test_file, 10);
        assert_eq!(size, Some(100));
        assert!(hash.is_none(), "Should skip hashing files above threshold");
    }

    #[test]
    #[serial_test::serial(store_writers)]
    fn test_fim_watcher_create_modify_delete() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let config = FimConfig {
            recursive: true,
            ..Default::default()
        };
        let watcher =
            FimWatcher::start(vec![temp.path().to_path_buf()], config).expect("start watcher");

        let test_file = temp.path().join("lifecycle.txt");

        fs::write(&test_file, "initial").expect("create file");
        let events = poll_for_events(watcher.store(), 1, 5000);
        assert!(!events.is_empty(), "Should detect file creation");

        let before_modify = watcher.store().event_count();
        fs::write(&test_file, "modified content").expect("modify file");
        let events = poll_for_events(watcher.store(), before_modify + 1, 5000);
        assert!(
            events.len() > before_modify,
            "Should detect file modification (had {}, now {})",
            before_modify,
            events.len()
        );

        let before_delete = watcher.store().event_count();
        fs::remove_file(&test_file).expect("delete file");
        let events = poll_for_events(watcher.store(), before_delete + 1, 5000);
        assert!(
            events.len() > before_delete,
            "Should detect file deletion (had {}, now {})",
            before_delete,
            events.len()
        );

        watcher.stop();
    }

    #[test]
    fn test_translate_notify_event_create_with_explicit_watch() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("new.txt");
        fs::write(&test_file, "new content").expect("write");

        let explicit_roots = vec![temp.path().to_string_lossy().replace('\\', "/")];

        let event = Event {
            kind: EventKind::Create(notify::event::CreateKind::File),
            paths: vec![test_file.clone()],
            attrs: Default::default(),
        };
        let results =
            translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &explicit_roots, None);
        assert!(
            results.is_some(),
            "Event under explicit watch root must be kept"
        );
        let events = results.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, FimEventType::Create);
        // A non-sensitive file kept only because it lives under an
        // explicit watch root (operator-supplied audit dir) MUST NOT be
        // hashed. A consumer tracks content changes for sensitive files
        // only; hashing non-sensitive churn races with
        // build-tool exclusive opens on Windows and is wasted I/O on
        // other platforms. We still record the event (size + path +
        // attribution) so the operator can audit it via the FIM event
        // stream -- we just leave `hash == None`.
        assert!(
            !events[0].is_sensitive,
            "tempdir-created random filename is not a sensitive path",
        );
        assert!(
            events[0].hash.is_none(),
            "Non-sensitive explicit-watch-root events must skip content hashing",
        );
        assert!(
            events[0].size.is_some(),
            "Size must still be populated for non-sensitive events (used for dedup)",
        );
    }

    /// A directory's own modify event (its last-write time moving because a
    /// child changed) is not recorded; the child's events and the
    /// directory's creation are.
    #[test]
    fn test_translate_notify_event_skips_a_directory_s_own_modify() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let dir = temp.path().join("Profile 1");
        fs::create_dir(&dir).expect("mkdir");
        let file = dir.join("Preferences");
        fs::write(&file, "{}").expect("write");
        let explicit_roots = vec![temp.path().to_string_lossy().replace('\\', "/")];
        let translate = |kind: EventKind, path: &Path| {
            let event = Event {
                kind,
                paths: vec![path.to_path_buf()],
                attrs: Default::default(),
            };
            translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &explicit_roots, None)
                .unwrap_or_default()
        };
        let modify = || EventKind::Modify(notify::event::ModifyKind::Any);
        assert!(
            translate(modify(), &dir).is_empty(),
            "the directory's modify"
        );
        assert_eq!(translate(modify(), &file).len(), 1, "the child's modify");
        assert_eq!(
            translate(EventKind::Create(notify::event::CreateKind::Folder), &dir).len(),
            1,
            "the directory's creation"
        );
    }

    /// The modify event a directory's removal raises is handled when the
    /// directory is gone: it is the directory's own all the same. A file
    /// rewritten and then removed is still reported, also under a name that
    /// stood for a directory before, and so is a name never seen.
    #[test]
    fn a_directory_s_last_modify_is_its_own_and_a_removed_file_s_is_not() {
        use FimEventType::{Create, Delete, Modify, Rename};

        let temp = tempfile::tempdir().expect("create temp dir");
        let own = |event_type: FimEventType, path: &Path| {
            is_a_directory_s_own_modify(
                event_type,
                &path.to_string_lossy(),
                entry_without_opening(path),
            )
        };

        // Created, its entries changed, removed.
        let staging = temp.path().join("staging");
        fs::create_dir(&staging).expect("mkdir");
        assert!(!own(Create, &staging), "the creation is reported");
        assert!(own(Modify, &staging), "an entry inside changed");
        fs::remove_dir(&staging).expect("rmdir");
        assert!(own(Modify, &staging), "raised by the removal");
        assert!(!own(Delete, &staging), "the removal is reported");

        // A file under that name afterwards, handled when it is gone too.
        assert!(!own(Create, &staging));
        assert!(!own(Modify, &staging), "a file's write");

        // The creation handled when the directory is gone, or never seen.
        let unseen = temp.path().join("unseen");
        assert!(!own(Modify, &unseen), "nothing says it was a directory");

        // A file rewritten, then removed.
        let file = temp.path().join("file.exe");
        fs::write(&file, "first").expect("write");
        assert!(!own(Create, &file));
        fs::write(&file, "second").expect("rewrite");
        assert!(!own(Modify, &file), "a file's write");
        fs::remove_file(&file).expect("remove");
        assert!(!own(Modify, &file), "a write of a file gone since");

        // A directory of before the watch is known from its first modify, and
        // a file put in its place is a file.
        let replaced = temp.path().join("replaced");
        fs::create_dir(&replaced).expect("mkdir");
        assert!(own(Modify, &replaced));
        fs::remove_dir(&replaced).expect("rmdir");
        fs::write(&replaced, "a file").expect("write");
        assert!(!own(Modify, &replaced), "a file's write");
        fs::remove_file(&replaced).expect("remove");
        assert!(!own(Modify, &replaced), "a write of a file gone since");

        // Renamed away: the name stands for nothing.
        let renamed = temp.path().join("renamed");
        fs::create_dir(&renamed).expect("mkdir");
        assert!(!own(Create, &renamed));
        fs::rename(&renamed, temp.path().join("elsewhere")).expect("rename");
        assert!(!own(Rename, &renamed), "the rename is reported");
        assert!(!own(Modify, &renamed));
    }

    /// The same through the translation: what the monitor stores of a file
    /// rewritten and then removed, and of a directory removed.
    #[cfg(target_os = "windows")]
    #[test]
    fn test_translate_notify_event_of_a_directory_and_a_file_gone_since() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let explicit_roots = vec![temp.path().to_string_lossy().replace('\\', "/")];
        let stored = |kind: EventKind, path: &Path| {
            let event = Event {
                kind,
                paths: vec![path.to_path_buf()],
                attrs: Default::default(),
            };
            translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &explicit_roots, None)
                .unwrap_or_default()
                .len()
        };
        let create = || EventKind::Create(notify::event::CreateKind::Any);
        let modify = || EventKind::Modify(notify::event::ModifyKind::Any);
        let dir = temp.path().join("staging");
        fs::create_dir(&dir).expect("mkdir");
        assert_eq!(stored(create(), &dir), 1);
        fs::remove_dir(&dir).expect("rmdir");
        assert_eq!(stored(modify(), &dir), 0, "the directory's own");
        let file = temp.path().join("file.exe");
        fs::write(&file, "first").expect("write");
        assert_eq!(stored(create(), &file), 1);
        fs::remove_file(&file).expect("remove");
        assert_eq!(stored(modify(), &file), 1, "the file's write");
    }

    #[test]
    fn test_translate_notify_event_non_sensitive_temp_skips_hash() {
        // Regression guard for the Windows sharing conflict (MSB8066).
        // Reproduces the canonical Windows build
        // shape: a build tool (Dart pub, MSBuild, cargo, ...) writes a
        // transient file under the OS temp dir, the notify watcher emits a
        // Create event for it, the path is matched only by
        // `is_temp_directory_path` (NOT by `is_sensitive_path`), and the
        // detector pipeline does not need a content hash for it. The
        // assertions below pin three properties that, if violated, would
        // re-introduce the file-locking race on Windows runners:
        //
        //   1. `is_sensitive == false`        -- so the watcher's hash-work
        //                                        queue gate (Windows side)
        //                                        does NOT submit work for it.
        //   2. `hash == None`                 -- so the synchronous
        //                                        non-Windows hash gate
        //                                        (Linux/macOS) does NOT
        //                                        open and read it.
        //   3. `size.is_some()`               -- size is still recorded so
        //                                        the dedup key works.
        //
        // We construct the path ourselves under a real OS temp directory
        // recognized by `is_temp_directory_path` (`/tmp/` on Unix,
        // `%TEMP%\AppData\Local\Temp\` on Windows) -- `tempfile::tempdir()`
        // resolves to `/var/folders/...` on macOS which is NOT matched.
        #[cfg(not(target_os = "windows"))]
        let test_file = {
            let name = format!(
                "edamame_fim_fp_ci_2_{}_{}.tmp",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or_default(),
            );
            PathBuf::from("/tmp").join(name)
        };
        #[cfg(target_os = "windows")]
        let test_file = {
            // tempfile::env::temp_dir() returns %TEMP% which is under
            // AppData\Local\Temp on standard Windows installs.
            let name = format!(
                "edamame_fim_fp_ci_2_{}_{}.tmp",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or_default(),
            );
            std::env::temp_dir().join(name)
        };

        fs::write(&test_file, b"non-sensitive churn").expect("write");
        struct Cleanup<'a>(&'a Path);
        impl<'a> Drop for Cleanup<'a> {
            fn drop(&mut self) {
                let _ = fs::remove_file(self.0);
            }
        }
        let _cleanup = Cleanup(&test_file);

        // No explicit watch roots -- this event survives only because the
        // path falls under an OS temp dir recognized by
        // `is_temp_directory_path`.
        let explicit_roots: Vec<String> = Vec::new();

        let event = Event {
            kind: EventKind::Create(notify::event::CreateKind::File),
            paths: vec![test_file.clone()],
            attrs: Default::default(),
        };

        let results =
            translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &explicit_roots, None);
        let events = results.expect("temp-staging event must be kept");
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert!(
            !event.is_sensitive,
            "transient build artifact is NOT a sensitive path; the temp-staging accept rule must mark it non-sensitive",
        );
        assert!(
            event.hash.is_none(),
            "Non-sensitive temp-staging events must skip content hashing",
        );
        assert!(
            event.size.is_some(),
            "Size must still be populated for non-sensitive events",
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_deferred_hash_worker_updates_stable_file() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("stable.txt");
        let content = b"stable content for deferred hashing";
        fs::write(&test_file, content).expect("write");

        let store = Arc::new(FimEventStore::new());
        let ts = Utc::now();
        let uid = FimEvent::compute_uid(&test_file.to_string_lossy(), &FimEventType::Create, &ts);
        store.insert(FimEvent {
            path: test_file.to_string_lossy().to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(content.len() as u64),
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: uid.clone(),
            layout_hash: None,
            last_modified: ts,
        });

        let running = Arc::new(AtomicBool::new(true));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker =
            spawn_fim_hash_worker(store.clone(), running.clone(), rx).expect("spawn worker");

        tx.send(FimHashWorkItem {
            uid: uid.clone(),
            path: test_file.clone(),
            size: content.len() as u64,
            hash_threshold: FIM_HASH_SIZE_THRESHOLD,
            ready_at: std::time::Instant::now(),
            layout: None,
        })
        .expect("send hash work");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let expected = blake3::hash(content).to_hex().to_string();
        loop {
            let events = store.get_all_events();
            if events
                .iter()
                .any(|event| event.uid == uid && event.hash.as_deref() == Some(expected.as_str()))
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "deferred hash worker did not update the event"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        running.store(false, Ordering::SeqCst);
        drop(tx);
        worker.join().expect("join worker");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_deferred_hash_sharing_violation_leaves_hash_empty() {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;

        let temp = tempfile::tempdir().expect("create temp dir");
        let test_file = temp.path().join("locked.txt");
        let content = b"locked content";
        fs::write(&test_file, content).expect("write");

        let store = FimEventStore::new();
        let ts = Utc::now();
        let uid = FimEvent::compute_uid(&test_file.to_string_lossy(), &FimEventType::Create, &ts);
        store.insert(FimEvent {
            path: test_file.to_string_lossy().to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(content.len() as u64),
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: uid.clone(),
            layout_hash: None,
            last_modified: ts,
        });

        let _exclusive_handle = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&test_file)
            .expect("open exclusive handle");

        let updated = process_fim_hash_work_item(
            &store,
            FimHashWorkItem {
                uid: uid.clone(),
                path: test_file.clone(),
                size: content.len() as u64,
                hash_threshold: FIM_HASH_SIZE_THRESHOLD,
                ready_at: std::time::Instant::now(),
                layout: None,
            },
        );

        assert!(!updated, "sharing violation must be a non-fatal skip");
        let events = store.get_all_events();
        assert_eq!(events.len(), 1);
        assert!(events[0].hash.is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    fn attribution_test_event(path: &str, sensitive: bool, event_type: FimEventType) -> FimEvent {
        let ts = Utc::now();
        FimEvent {
            path: path.to_string(),
            event_type,
            timestamp: ts,
            size: Some(1),
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: sensitive,
            labels: Vec::new(),
            uid: FimEvent::compute_uid(path, &event_type, &ts),
            layout_hash: None,
            last_modified: ts,
        }
    }

    /// Which events the watcher asks the ETW tables about again once the
    /// kernel event has been delivered (`deferred_lookup_kind`).
    #[test]
    fn test_deferred_lookup_for_unmeasured_temp_and_sensitive_writes_under_etw() {
        let none = NotifyAnswer::default();
        let temp = r"C:\Users\runneradmin\AppData\Local\Temp\.tmpAb\uv-trampoline-1.exe";
        let event = attribution_test_event(temp, false, FimEventType::Create);
        assert_eq!(
            deferred_lookup_kind(&event, true, &none),
            Some(AttributionKind::Writer)
        );
        // No ETW table to read: nothing to defer.
        assert_eq!(deferred_lookup_kind(&event, false, &none), None);
        // A sensitive write asks the writers again too, whether it has no
        // writer yet or only a guessed one; a measured writer needs nothing.
        let store = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let sensitive = attribution_test_event(store, true, FimEventType::Modify);
        assert_eq!(
            deferred_lookup_kind(&sensitive, true, &none),
            Some(AttributionKind::Writer)
        );
        assert_eq!(deferred_lookup_kind(&sensitive, false, &none), None);
        let mut guessed = sensitive.clone();
        guessed.process_name = Some("MsMpEng.exe".to_string());
        guessed.process_pid = Some(3584);
        guessed.writer_inferred = true;
        assert_eq!(
            deferred_lookup_kind(&guessed, true, &none),
            Some(AttributionKind::Writer)
        );
        let mut measured = guessed.clone();
        measured.writer_inferred = false;
        assert_eq!(deferred_lookup_kind(&measured, true, &none), None);
        // An answer read from a record is read again whatever its age: the
        // event's own record may still have been on its way (a write 0.3 s
        // after the owner's save read as the owner's). So is a cached name.
        let event_ms = event_time_ms(measured.timestamp);
        let from_record = |age_ms: u64| NotifyAnswer {
            answered: Answered::Record(event_ms - age_ms),
            ..NotifyAnswer::default()
        };
        let stale = from_record(6_000);
        for age_ms in [20, 300, 6_000] {
            assert_eq!(
                deferred_lookup_kind(&measured, true, &from_record(age_ms)),
                Some(AttributionKind::Writer),
                "{age_ms} ms"
            );
            assert_eq!(
                deferred_lookup_kind(&measured, false, &from_record(age_ms)),
                None
            );
        }
        let cached = NotifyAnswer {
            answered: Answered::Cache,
            ..NotifyAnswer::default()
        };
        let mut from_cache = measured.clone();
        from_cache.process_pid = None;
        assert_eq!(
            deferred_lookup_kind(&from_cache, true, &cached),
            Some(AttributionKind::Writer)
        );
        // A delete or a rename asks the namespace table again, sensitive or
        // not: no probe can stand in for its actor.
        for event_type in [FimEventType::Delete, FimEventType::Rename] {
            for sensitive in [false, true] {
                let removed = attribution_test_event(temp, sensitive, event_type);
                assert_eq!(
                    deferred_lookup_kind(&removed, true, &none),
                    Some(AttributionKind::Remover)
                );
                assert_eq!(deferred_lookup_kind(&removed, false, &none), None);
            }
        }
        let mut attributed = attribution_test_event(temp, false, FimEventType::Modify);
        attributed.process_name = Some("uv.exe".to_string());
        assert_eq!(deferred_lookup_kind(&attributed, true, &none), None);
        // Outside the temp roots no attribution is attempted at all.
        let other = attribution_test_event(
            r"C:\Users\runneradmin\Documents\notes.txt",
            false,
            FimEventType::Modify,
        );
        assert_eq!(deferred_lookup_kind(&other, true, &none), None);
        let other_delete = attribution_test_event(
            r"C:\Users\runneradmin\Documents\notes.txt",
            false,
            FimEventType::Delete,
        );
        assert_eq!(deferred_lookup_kind(&other_delete, true, &none), None);
        // The work item carries the event's time and the answer.
        let work = fim_attribution_work_item(&measured, true, stale.clone()).expect("queued");
        assert_eq!(work.attempt, 0);
        assert!(
            work.ready_at > std::time::Instant::now(),
            "the first lookup waits for the session to deliver"
        );
        assert_eq!(work.event_ms, event_ms);
        assert_eq!(work.answered, stale.answered);
        assert!(work.sensitive && !work.settled);
        assert!(work.holders.is_empty());
        let held = fim_attribution_work_item(
            &guessed,
            true,
            NotifyAnswer {
                answered: Answered::Nothing,
                holders: vec![holder(3584), holder(16844)],
                ..NotifyAnswer::default()
            },
        )
        .expect("queued");
        assert_eq!(held.holders, vec![holder(3584), holder(16844)]);
        assert!(
            !fim_attribution_work_item(&event, true, none.clone())
                .expect("temp event queued")
                .sensitive
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_deferred_attribution_item_starts_at_the_first_attempt() {
        let temp = r"C:\Users\runneradmin\AppData\Local\Temp\.tmpAb\uv-trampoline-1.exe";
        let event = attribution_test_event(temp, false, FimEventType::Create);
        let work = fim_attribution_work_item_for_event(&event, true).expect("temp event queued");
        assert_eq!(work.uid, event.uid);
        assert_eq!(work.attempt, 0);
        assert_eq!(work.kind, AttributionKind::Writer);
        assert!(fim_attribution_work_item_for_event(&event, false).is_none());
    }

    /// A writer whose handle predates the session holds the file it appends
    /// to, and the session never saw it operate on the file. It stays the
    /// measured writer, as on released code. A holder the session saw
    /// operate only through another process's object is a guess, and such a
    /// holder listed before another no longer hides it.
    #[test]
    fn a_holder_whose_open_the_session_never_saw_stays_measured() {
        const ENGINE: u32 = 3264;
        const PRE_SESSION: u32 = 3452;
        const OWNER: u32 = 16844;
        let seen_reading = |pid: u32| Some(pid == ENGINE);
        // (`Some(true)`: only through another's object, after its last
        // handle closed.)
        assert_eq!(
            choose_holder(&[PRE_SESSION], false, seen_reading),
            Some((PRE_SESSION, false))
        );
        assert_eq!(
            choose_holder(&[ENGINE], false, seen_reading),
            Some((ENGINE, true))
        );
        // The engine listed first, the owner behind it.
        assert_eq!(
            choose_holder(&[ENGINE, OWNER], false, seen_reading),
            Some((OWNER, false))
        );
        // Every holder a reader: the first, as a guess.
        assert_eq!(
            choose_holder(&[ENGINE, OWNER], false, |_| Some(true)),
            Some((ENGINE, true))
        );
        // No session: the first holder, measured, as on released code.
        assert_eq!(
            choose_holder(&[ENGINE, OWNER], false, |_| None),
            Some((ENGINE, false))
        );
        // A directory's holder is always a guess.
        assert_eq!(
            choose_holder(&[OWNER], true, |_| Some(false)),
            Some((OWNER, true))
        );
        assert_eq!(choose_holder(&[], false, |_| None), None);
    }

    /// Tier 3 when the notification is handled: under ETW the first holder
    /// is a guess, settled later; without a session it is the measured
    /// writer, as on released code; a directory's holder is a guess either
    /// way.
    #[test]
    fn the_holder_at_notification_waits_for_the_session_only_while_it_runs() {
        let holders = [3264u32, 16844];
        assert_eq!(
            holder_at_notification(&holders, false, true),
            Some(NotifiedHolder {
                pid: 3264,
                inferred: true,
                settle_later: true
            })
        );
        assert_eq!(
            holder_at_notification(&holders, false, false),
            Some(NotifiedHolder {
                pid: 3264,
                inferred: false,
                settle_later: false
            })
        );
        for etw in [false, true] {
            assert_eq!(
                holder_at_notification(&holders, true, etw),
                Some(NotifiedHolder {
                    pid: 3264,
                    inferred: true,
                    settle_later: false
                })
            );
            assert_eq!(holder_at_notification(&[], false, etw), None);
        }
    }

    #[test]
    fn a_deferred_lookup_takes_a_record_by_what_the_event_already_has() {
        use Answered::{Cache, Nothing, Record};
        for answered in [Nothing, Cache, Record(5)] {
            assert_eq!(deferred_outcome(None, answered), DeferredOutcome::Retry);
        }
        assert_eq!(
            deferred_outcome(Some(5), Nothing),
            DeferredOutcome::Attribute
        );
        // A record replaces a cached name whatever its time.
        assert_eq!(deferred_outcome(Some(5), Cache), DeferredOutcome::Supersede);
        assert_eq!(
            deferred_outcome(Some(9), Record(5)),
            DeferredOutcome::Supersede
        );
        assert_eq!(deferred_outcome(Some(5), Record(5)), DeferredOutcome::Keep);
        assert_eq!(deferred_outcome(Some(4), Record(5)), DeferredOutcome::Keep);
    }

    fn actor(pid: u32, name: &str, at_ms: u64) -> crate::l7_etw::EtwActor {
        crate::l7_etw::EtwActor {
            pid,
            process_name: name.to_string(),
            process_path: format!(r"C:\Tools\{name}"),
            at_ms,
        }
    }

    /// A holder whose image was read when the file was probed.
    fn holder(pid: u32) -> Holder {
        Holder {
            pid,
            name: Some(format!("h{pid}.exe")),
            path: Some(format!(r"C:\h{pid}.exe")),
        }
    }

    fn work_for(event: &FimEvent, answer: NotifyAnswer) -> FimAttributionWorkItem {
        fim_attribution_work_item(event, true, answer).expect("queued")
    }

    /// The lookups `process_work_item_with` reads, injected: the records
    /// come from a `PathActorRecords`, as the session keeps them, so a
    /// record after the event is refused there.
    struct Injected {
        records: std::cell::RefCell<
            crate::etw_fileio_payload::PathActorRecords<crate::l7_etw::EtwActor>,
        >,
        /// Who deleted or renamed the path (the namespace table).
        removals: std::cell::RefCell<
            crate::etw_fileio_payload::PathActorRecords<crate::l7_etw::EtwActor>,
        >,
        /// The opens that create the file when there is none.
        asked: std::cell::RefCell<
            crate::etw_fileio_payload::PathActorRecords<crate::l7_etw::EtwActor>,
        >,
        /// The kernel times of the records in `removals` that are renames,
        /// not deletes.
        renamed_at: std::cell::RefCell<Vec<u64>>,
        /// The holders the session saw operate only through another's object.
        through_anothers: std::cell::RefCell<Vec<u32>>,
        /// The closer, and whether the session vouches for it.
        closer: Option<(u32, bool)>,
        /// The file's access record, read by the session's own arbitration
        /// (`etw_fileio_payload::closer_at`) in place of `closer` when set.
        accesses: Option<crate::etw_fileio_payload::FileAccessTable>,
        /// Up to when the session has delivered: past every event unless a
        /// test says otherwise.
        delivered: std::cell::Cell<Option<u64>>,
        asked_at: std::cell::RefCell<Vec<u64>>,
        remembered: std::cell::RefCell<Vec<Option<String>>>,
        forgotten: std::cell::Cell<usize>,
        /// The session reported a loss around the event.
        lost_events: std::cell::Cell<bool>,
    }

    /// The key the injected access record keeps the store under.
    const ACCESS_KEY: &str = "store";

    impl Injected {
        fn new() -> Self {
            Self {
                records: std::cell::RefCell::new(Default::default()),
                removals: std::cell::RefCell::new(Default::default()),
                asked: std::cell::RefCell::new(Default::default()),
                renamed_at: std::cell::RefCell::new(Vec::new()),
                through_anothers: std::cell::RefCell::new(vec![3264]),
                closer: None,
                accesses: None,
                delivered: std::cell::Cell::new(Some(u64::MAX)),
                asked_at: std::cell::RefCell::new(Vec::new()),
                remembered: std::cell::RefCell::new(Vec::new()),
                forgotten: std::cell::Cell::new(0),
                lost_events: std::cell::Cell::new(false),
            }
        }

        /// With the file's access record read by the session's arbitration.
        fn with_accesses(file: crate::etw_fileio_payload::PathAccesses) -> Self {
            let table = crate::etw_fileio_payload::FileAccessTable::new("injected_accesses");
            table.insert(ACCESS_KEY.to_string(), file);
            Self {
                accesses: Some(table),
                ..Self::new()
            }
        }

        fn record(&self, at_ms: u64, pid: u32, name: &str) {
            self.records
                .borrow_mut()
                .push(at_ms, actor(pid, name, at_ms));
        }

        fn run(
            &self,
            store: &FimEventStore,
            work: FimAttributionWorkItem,
        ) -> Option<FimAttributionWorkItem> {
            let record = |_: &str, kind: AttributionKind, event_ms: u64| {
                let table = match kind {
                    AttributionKind::Writer => &self.records,
                    AttributionKind::Remover => &self.removals,
                };
                table
                    .borrow()
                    .explaining(event_ms, |_| true)
                    .map(|r| r.actor.clone())
            };
            let creator = |_: &str, event_ms: u64| {
                let (asked, removals) = (self.asked.borrow(), self.removals.borrow());
                let created = crate::etw_fileio_payload::creation_behind(
                    &asked,
                    Some(&removals),
                    event_ms,
                    |actor| actor.pid,
                    |_| true,
                )
                .map(|r| r.actor.clone());
                crate::etw_fileio_payload::creation_or_write(
                    created,
                    record("", AttributionKind::Writer, event_ms),
                    |actor| actor.at_ms,
                )
            };
            let deletion = |_: &str, event_ms: u64| {
                let removals = self.removals.borrow();
                let nearest = removals.explaining(event_ms, |_| true)?;
                (!self.renamed_at.borrow().contains(&nearest.at_ms)).then(|| nearest.actor.clone())
            };
            let holder_is_a_guess = |_: &str, pid: u32, event_ms: u64, held_ms: u64| {
                self.asked_at.borrow_mut().push(held_ms);
                let through_anothers = self.through_anothers.borrow().contains(&pid);
                Some(
                    through_anothers
                        || self.accesses.as_ref().is_some_and(|table| {
                            crate::etw_fileio_payload::holder_is_a_guess(
                                crate::etw_fileio_payload::holder_standing(
                                    table,
                                    ACCESS_KEY,
                                    pid,
                                    event_ms,
                                    held_ms,
                                    |_| true,
                                ),
                                false,
                            )
                        }),
                )
            };
            let closer = |_: &str, at_ms: u64, after_ms: Option<u64>| {
                self.asked_at.borrow_mut().push(at_ms);
                let closer = match &self.accesses {
                    Some(table) => crate::etw_fileio_payload::closer_at(
                        table,
                        ACCESS_KEY,
                        at_ms,
                        after_ms,
                        |_| true,
                    )
                    .map(|closer| (closer.pid, closer.measured)),
                    None => self.closer,
                };
                closer.map(|(pid, measured)| {
                    (
                        Holder {
                            pid,
                            name: Some(format!("c{pid}.exe")),
                            path: None,
                        },
                        measured,
                    )
                })
            };
            let forgot = |_: &str, at_ms: u64| {
                self.accesses.as_ref().is_some_and(|table| {
                    crate::etw_fileio_payload::forgot_at(table, ACCESS_KEY, at_ms)
                })
            };
            let delivered_through = || self.delivered.get();
            let process = |pid: u32| (Some(format!("p{pid}.exe")), Some(format!(r"C:\p{pid}.exe")));
            let remember = |_: &str, name: &Option<String>, _: &Option<String>| {
                self.remembered.borrow_mut().push(name.clone());
            };
            let forget = |_: &str| self.forgotten.set(self.forgotten.get() + 1);
            process_work_item_with(
                store,
                work,
                &DeferredLookups {
                    record: &record,
                    creator: &creator,
                    deletion: &deletion,
                    holder_is_a_guess: &holder_is_a_guess,
                    closer: &closer,
                    forgot: &forgot,
                    lost_events: &|_| self.lost_events.get(),
                    delivered_through: &delivered_through,
                    process: &process,
                    remember: &remember,
                    forget: &forget,
                },
            )
        }
    }

    const STORE_PATH: &str = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Local State";

    fn stored(store: &FimEventStore, writer: Option<(&str, Option<u32>, bool)>) -> FimEvent {
        let mut event = attribution_test_event(STORE_PATH, true, FimEventType::Modify);
        if let Some((name, pid, inferred)) = writer {
            event.process_name = Some(name.to_string());
            event.process_pid = pid;
            event.writer_inferred = inferred;
        }
        store.insert(event.clone());
        event
    }

    fn after(store: &FimEventStore, event: &FimEvent) -> FimEvent {
        store
            .get_all_events()
            .into_iter()
            .find(|e| e.uid == event.uid)
            .expect("stored")
    }

    /// Runs `event`'s deferred lookup to its end; while it is under way the
    /// event is unmeasured unless a writer was named.
    fn run_out(injected: &Injected, store: &FimEventStore, event: &FimEvent) -> FimEvent {
        let mut work = work_for(event, NotifyAnswer::default());
        let mut attempts = 0;
        while let Some(next) = injected.run(store, work) {
            let now = after(store, event);
            assert!(
                now.writer_unmeasured || !process_attribution_missing(&now),
                "under way"
            );
            work = next;
            attempts += 1;
            assert!(attempts < 16);
        }
        after(store, event)
    }

    /// An event inserted without a writer, as the Windows watcher inserts
    /// it: unmeasured (`unnamed_writer_unmeasured`).
    fn unmeasured_event(store: &FimEventStore, path: &str, event_type: FimEventType) -> FimEvent {
        let mut event = attribution_test_event(path, true, event_type);
        event.writer_unmeasured = true;
        store.insert(event.clone());
        event
    }

    /// On Windows an event without a writer is unmeasured from its
    /// insertion, and stays so whatever its lookup finds unless it names a
    /// writer: the record unsure about the file around the event, or holding
    /// it whole with nobody in it. Finding no one shows what the session
    /// could file under the path, never that nobody wrote the file. Until
    /// 2026-12-15 the second case read as measured: "measured, nobody",
    /// the shape a detector grades as an unknown writer. A writer named
    /// clears it.
    #[test]
    fn a_lookup_that_ends_without_a_writer_leaves_the_event_unmeasured() {
        // The record is unsure about the file around the event.
        let store = FimEventStore::new();
        let event = unmeasured_event(&store, STORE_PATH, FimEventType::Modify);
        let event_ms = event_time_ms(event.timestamp);
        let mut file = crate::etw_fileio_payload::PathAccesses::for_file(true);
        file.mark_unsure(event_ms.saturating_mul(1_000), std::time::Instant::now());
        let injected = Injected::with_accesses(file);
        let got = run_out(&injected, &store, &event);
        assert!(got.process_name.is_none());
        assert!(got.writer_unmeasured);
        // The record holds the file whole, and nobody the session saw wrote
        // it.
        let store = FimEventStore::new();
        let event = unmeasured_event(&store, STORE_PATH, FimEventType::Modify);
        let injected =
            Injected::with_accesses(crate::etw_fileio_payload::PathAccesses::for_file(true));
        let got = run_out(&injected, &store, &event);
        assert!(got.process_name.is_none());
        assert!(got.writer_unmeasured);
        // A record names the writer.
        let store = FimEventStore::new();
        let event = unmeasured_event(&store, STORE_PATH, FimEventType::Modify);
        let injected = Injected::new();
        injected.record(event_time_ms(event.timestamp) - 23, 1848, "w.exe");
        assert!(injected
            .run(&store, work_for(&event, NotifyAnswer::default()))
            .is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(1848));
        assert!(!got.writer_unmeasured);
    }

    const BROWSER: u32 = 12_652;
    /// A table file of an extension's store in a browser profile, as the
    /// watch root spells it (a forward slash in `AppData/Local`).
    const TABLE_FILE: &str = r"C:\Users\alice\AppData/Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop\000123.ldb";

    /// An event the Windows watcher inserted without a writer at `at`:
    /// unmeasured, its size as read when it was handled.
    fn unmeasured_at(
        store: &FimEventStore,
        path: &str,
        event_type: FimEventType,
        at: DateTime<Utc>,
        size: Option<u64>,
    ) -> FimEvent {
        let mut event = attribution_test_event(path, true, event_type);
        event.timestamp = at;
        event.last_modified = at;
        event.uid = FimEvent::compute_uid(path, &event_type, &at);
        event.size = size;
        event.writer_unmeasured = true;
        store.insert(event.clone());
        event
    }

    /// The compaction shape on a Windows 10 host: a browser deletes a table
    /// file of a store it compacted, and the file system notifies a
    /// modification of the file (the file already gone when it is handled)
    /// and its delete 70 µs later. The session holds the delete (its kernel
    /// record and the browser's close of the file), and no write of the
    /// file and no holder. By default the two notifications are handled
    /// behind a burst, 2.5 s after the delete: past the closer's window, so
    /// the close does not answer the modification by itself.
    struct Compaction {
        store: FimEventStore,
        injected: Injected,
        modify: FimEvent,
        delete: FimEvent,
        /// The kernel time of the delete (Unix milliseconds).
        deleted_ms: u64,
    }

    /// What varies around the compaction shape.
    struct Shape {
        /// From the modification's handling to the delete's.
        gap_us: i64,
        first: FimEventType,
        then: FimEventType,
        /// From the delete's kernel time to the modification's handling.
        lag_ms: u64,
        /// The browser's close of the file is in the session's record.
        closed: bool,
        /// Another process closed the file this long before the delete.
        other_close_before_ms: Option<u64>,
    }

    impl Default for Shape {
        fn default() -> Self {
            Self {
                gap_us: 70,
                first: FimEventType::Modify,
                then: FimEventType::Delete,
                lag_ms: 2_500,
                closed: true,
                other_close_before_ms: None,
            }
        }
    }

    /// One object of the file, opened by `pid` and closed at `closed_us`
    /// (its last handle), for the access record.
    fn closed_object(
        file: &mut crate::etw_fileio_payload::PathAccesses,
        pid: u32,
        object: u64,
        closed_us: u64,
    ) {
        use crate::etw_fileio_payload::{FileOperation, ObjectUse};
        for (kind, at_us) in [
            (ObjectUse::Open, closed_us - 2_000),
            (ObjectUse::Use, closed_us - 100),
            (ObjectUse::Cleanup, closed_us),
        ] {
            file.note(&FileOperation {
                pid,
                object,
                kind,
                at_us,
                recorded_at: std::time::Instant::now(),
            });
        }
    }

    impl Compaction {
        fn new() -> Self {
            Self::with(Shape::default())
        }

        fn with(shape: Shape) -> Self {
            Self::shaped(shape, |_, _| {})
        }

        /// `adjust` changes the access record before the lookups read it,
        /// given the delete's kernel time.
        fn shaped(
            shape: Shape,
            adjust: impl FnOnce(&mut crate::etw_fileio_payload::PathAccesses, u64),
        ) -> Self {
            let store = FimEventStore::new();
            let t0 = Utc::now() - chrono::Duration::seconds(10);
            let modify = unmeasured_at(&store, TABLE_FILE, shape.first, t0, None);
            let delete = unmeasured_at(
                &store,
                TABLE_FILE,
                shape.then,
                t0 + chrono::Duration::microseconds(shape.gap_us),
                None,
            );
            let deleted_ms = event_time_ms(t0) - shape.lag_ms;
            let deleted_us = deleted_ms * 1_000;
            let mut file = crate::etw_fileio_payload::PathAccesses::for_file(true);
            if shape.closed {
                closed_object(&mut file, BROWSER, 0xd0, deleted_us + 100);
            }
            if let Some(before_ms) = shape.other_close_before_ms {
                closed_object(&mut file, 4_242, 0xa0, deleted_us - before_ms * 1_000);
            }
            adjust(&mut file, deleted_ms);
            let injected = Injected::with_accesses(file);
            injected
                .removals
                .borrow_mut()
                .push(deleted_ms, actor(BROWSER, "chrome.exe", deleted_ms));
            Self {
                store,
                injected,
                modify,
                delete,
                deleted_ms,
            }
        }

        fn modify_after_lookup(&self) -> FimEvent {
            run_out(&self.injected, &self.store, &self.modify)
        }
    }

    fn assert_unmeasured(event: &FimEvent, case: &str) {
        assert!(process_attribution_missing(event), "{case}: no writer");
        assert!(!event.writer_inferred, "{case}: no guess");
        assert!(event.writer_unmeasured, "{case}: unmeasured");
    }

    /// The modification is named after the delete's remover, as a guess
    /// (`writer_inferred`), whichever lookup runs first, and stays
    /// unmeasured: a guess is no measurement. The delete keeps its measured
    /// remover. The remover is named whoever it is: a reader keeps the guess
    /// only where it explains the write as the file's own application's.
    #[test]
    fn a_modification_notified_with_a_delete_names_its_remover_as_a_guess() {
        // The delete's lookup first.
        let case = Compaction::new();
        let delete = run_out(&case.injected, &case.store, &case.delete);
        assert_eq!(delete.process_pid, Some(BROWSER));
        assert!(!delete.writer_inferred);
        assert!(!delete.writer_unmeasured);
        let got = case.modify_after_lookup();
        assert_eq!(got.process_pid, Some(BROWSER));
        assert_eq!(got.process_name.as_deref(), Some("chrome.exe"));
        assert!(got.writer_inferred);
        assert!(got.writer_unmeasured);
        // The modification's first: the kernel record answers, not the
        // delete event.
        let case = Compaction::new();
        let got = case.modify_after_lookup();
        assert_eq!(got.process_pid, Some(BROWSER));
        assert!(got.writer_inferred);
        assert!(got.writer_unmeasured);
        // At the bounds: the notifications' gap, and how late the
        // modification is handled after the delete.
        for shape in [
            Shape {
                gap_us: DELETE_NOTIFIED_MODIFY_MAX_GAP_US,
                ..Shape::default()
            },
            Shape {
                lag_ms: DELETE_NOTIFIED_MODIFY_MAX_LAG_MS,
                ..Shape::default()
            },
        ] {
            assert!(
                Compaction::with(shape)
                    .modify_after_lookup()
                    .writer_inferred
            );
        }
    }

    /// Handled within the delivery window, the modification is answered by
    /// the close of the file nearest before it: the remover's, measured, by
    /// the closer route. The inference is not reached.
    #[test]
    fn a_modification_handled_with_its_delete_in_time_is_its_closers() {
        let case = Compaction::with(Shape {
            lag_ms: 3,
            ..Shape::default()
        });
        let got = case.modify_after_lookup();
        assert_eq!(got.process_pid, Some(BROWSER));
        assert!(!got.writer_inferred);
        assert!(!got.writer_unmeasured);
    }

    /// What the monitor stores of a burst on Windows: the notifications taken
    /// one after the other, each then handled for `cost`, as when every
    /// event of a file somebody holds had its holders' images read.
    fn burst(notifications: Vec<(&str, EventKind)>, cost: std::time::Duration) -> Vec<FimEvent> {
        let running = Arc::new(AtomicBool::new(true));
        let (mut receipts, notified) = ReceiptQueue::new(16);
        let (done, handled) = std::sync::mpsc::channel();
        let worker = spawn_fim_notification_worker(running, notified, move |event, received_at| {
            std::thread::sleep(cost);
            let mut events = translate_notify_event(
                &event,
                FIM_HASH_SIZE_THRESHOLD,
                &["C:/Users/alice".to_string()],
                Some(received_at),
            )
            .expect("kept");
            let mut event = events.remove(0);
            // As the Windows watcher inserts a store file's event.
            event.is_sensitive = true;
            event.writer_unmeasured = true;
            let _ = done.send(event);
        })
        .expect("spawned");
        for (path, kind) in notifications {
            receipts.take(Event::new(kind).add_path(PathBuf::from(path)));
        }
        drop(receipts);
        worker.join().expect("worker");
        handled.into_iter().collect()
    }

    /// A store compaction as recorded on a Windows 10 host: the browser
    /// writes a new table file and its manifest, then deletes the table file
    /// it replaces; the modification that delete raises is handled 1.05 s
    /// after the burst's first event. An antivirus engine closed the file
    /// within the second before the delete, so the session does not vouch
    /// for the browser's close. The modification is dated by its arrival,
    /// and the close explains it, as a guess; dated by its handling it had
    /// no writer. Another process's write in the same burst is its own
    /// (below).
    #[test]
    fn a_burst_dates_each_event_by_its_arrival() {
        use notify::event::{CreateKind, ModifyKind, RemoveKind};
        const NEW_TABLE: &str = r"C:\Users\alice\AppData/Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop\000125.ldb";
        const MANIFEST: &str = r"C:\Users\alice\AppData/Local\Google\Chrome\User Data\Default\Local Extension Settings\abcdefghijklmnopabcdefghijklmnop\MANIFEST-000001";
        const OTHER: u32 = 4_242;
        const ENGINE: u32 = 3_264;
        let modify = EventKind::Modify(ModifyKind::Any);
        let raised_ms = event_time_ms(Utc::now());
        let events = burst(
            vec![
                (NEW_TABLE, EventKind::Create(CreateKind::Any)),
                (NEW_TABLE, modify),
                (MANIFEST, modify),
                (TABLE_FILE, modify),
                (TABLE_FILE, EventKind::Remove(RemoveKind::Any)),
            ],
            std::time::Duration::from_millis(270),
        );
        assert_eq!(events.len(), 5);
        let [.., modified, deleted] = events.as_slice() else {
            unreachable!()
        };
        // Dated by their arrival, in their order, and new to a reader when
        // they were handled.
        assert!(events
            .windows(2)
            .all(|pair| pair[0].timestamp < pair[1].timestamp));
        let uids: std::collections::HashSet<&str> =
            events.iter().map(|event| event.uid.as_str()).collect();
        assert_eq!(uids.len(), 5);
        assert!(event_time_ms(modified.timestamp) - raised_ms < 200);
        assert!(event_time_ms(modified.last_modified) - raised_ms >= 1_050);
        assert!(deleted.timestamp - modified.timestamp < chrono::Duration::milliseconds(2));

        // The compaction's own modification.
        let store = FimEventStore::new();
        store.insert(modified.clone());
        store.insert(deleted.clone());
        let mut file = crate::etw_fileio_payload::PathAccesses::for_file(true);
        closed_object(&mut file, ENGINE, 0xa0, (raised_ms - 300) * 1_000);
        closed_object(&mut file, BROWSER, 0xd0, (raised_ms - 1) * 1_000);
        let injected = Injected::with_accesses(file);
        injected
            .removals
            .borrow_mut()
            .push(raised_ms - 1, actor(BROWSER, "chrome.exe", raised_ms - 1));
        let got = run_out(&injected, &store, modified);
        assert_eq!(got.process_pid, Some(BROWSER));
        assert!(got.writer_inferred);
        assert!(got.writer_unmeasured);

        // The same burst, the modification raised by another process's
        // write, which the browser writes over 400 ms later: each is
        // answered by its own operation, the first by the other process.
        let store = FimEventStore::new();
        store.insert(modified.clone());
        let injected = Injected::new();
        injected.record(raised_ms - 1, OTHER, "other.exe");
        injected.record(raised_ms + 400, BROWSER, "chrome.exe");
        let got = run_out(&injected, &store, modified);
        assert_eq!(got.process_pid, Some(OTHER));
        assert!(!got.writer_inferred);
        assert!(!got.writer_unmeasured);

        // Written through a mapped view (no record of the write), and the
        // browser deletes the file 400 ms later: the other process's close
        // raised it.
        let store = FimEventStore::new();
        store.insert(modified.clone());
        let mut file = crate::etw_fileio_payload::PathAccesses::for_file(true);
        closed_object(&mut file, OTHER, 0xa0, (raised_ms - 1) * 1_000);
        closed_object(&mut file, BROWSER, 0xd0, (raised_ms + 400) * 1_000);
        let injected = Injected::with_accesses(file);
        injected.removals.borrow_mut().push(
            raised_ms + 400,
            actor(BROWSER, "chrome.exe", raised_ms + 400),
        );
        let got = run_out(&injected, &store, modified);
        assert_eq!(got.process_pid, Some(OTHER));
        assert!(!got.writer_inferred);
    }

    /// Two notifications taken within one tick of the clock are two events,
    /// and a clock set back is followed.
    #[test]
    fn notifications_are_dated_in_their_order() {
        let (mut receipts, _notified) = ReceiptQueue::new(1);
        let now = Utc::now();
        let first = receipts.date(now);
        let second = receipts.date(now);
        assert_eq!(first, now);
        assert_eq!(second, now + chrono::Duration::microseconds(1));
        for (later_s, back_ms) in [(10, 300), (20, 60_000)] {
            let later = now + chrono::Duration::seconds(later_s);
            assert_eq!(receipts.date(later), later);
            let back = later - chrono::Duration::milliseconds(back_ms);
            assert_eq!(receipts.date(back), back);
        }
    }

    /// The lookups of an event that waited for its handling are due when
    /// those of its burst are, and the last one never less than three seconds
    /// after the handling: its holders were listed then.
    #[test]
    fn an_event_that_waited_is_looked_up_when_its_burst_is() {
        let due_in = |waited_ms: i64| {
            let mut event = attribution_test_event(STORE_PATH, true, FimEventType::Modify);
            event.last_modified = event.timestamp + chrono::Duration::milliseconds(waited_ms);
            let counted_from = lookups_counted_from(&event);
            FIM_ATTRIBUTION_RETRY_DELAYS_MS.map(|after_ms| {
                (counted_from + std::time::Duration::from_millis(after_ms))
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis() as i64
            })
        };
        let near = |got: i64, want: i64| (want - 250..=want).contains(&got);
        let [first, last] = due_in(0);
        assert!(near(first, 2_000) && near(last, 8_000), "{first} {last}");
        let [first, last] = due_in(1_500);
        assert!(near(first, 500) && near(last, 6_500), "{first} {last}");
        let [first, last] = due_in(20_000);
        assert!(first == 0 && near(last, 3_000), "{first} {last}");
    }

    /// The holders of a file are judged at the moment they were listed, once
    /// the session has delivered up to it, and its closer at the event's
    /// time: a process that opened the file while the event waited is not
    /// read as one the session never saw.
    #[test]
    fn holders_are_judged_when_they_were_listed() {
        let store = FimEventStore::new();
        let event = unmeasured_event(&store, STORE_PATH, FimEventType::Modify);
        let event_ms = event_time_ms(event.timestamp);
        let held_ms = event_ms + 700;
        let mut injected = Injected::new();
        injected.closer = Some((BROWSER, true));
        injected.delivered.set(Some(event_ms + 300));
        let work = work_for(
            &event,
            NotifyAnswer {
                answered: Answered::Nothing,
                holders: vec![holder(3264)],
                held_ms,
            },
        );
        let work = injected.run(&store, work).expect("not delivered yet");
        assert!(injected.asked_at.borrow().is_empty());
        injected.delivered.set(Some(u64::MAX));
        injected.run(&store, work);
        assert_eq!(*injected.asked_at.borrow(), vec![held_ms, event_ms]);
        assert_eq!(after(&store, &event).process_pid, Some(BROWSER));
    }

    /// A security product opens the file its writer has just closed, to scan
    /// it, and is among the holders when the event's turn comes (0.35 s and
    /// 0.51 s after the browser's rename on a Windows 10 host, the same
    /// content). It opened the file after the notification had arrived, so it
    /// did not raise it: the browser's close did, or the browser that still
    /// holds the file. A process that used the file before the notification
    /// keeps its name on the event, whatever it opened since.
    #[test]
    fn a_holder_that_opened_the_file_after_the_event_did_not_write_it() {
        use crate::etw_fileio_payload::{FileOperation, ObjectUse, PathAccesses};
        const SCANNER: u32 = 3_584;
        const OTHER: u32 = 4_242;
        let open = |file: &mut PathAccesses, pid: u32, object: u64, at_us: u64| {
            for (kind, at_us) in [(ObjectUse::Open, at_us), (ObjectUse::Use, at_us + 100)] {
                file.note(&FileOperation {
                    pid,
                    object,
                    kind,
                    at_us,
                    recorded_at: std::time::Instant::now(),
                });
            }
        };
        let settled = |holders: &[u32], saw: &dyn Fn(&mut PathAccesses, u64)| {
            // As the watcher stores it: the first holder is a guess until
            // the lookups settle it.
            let store = FimEventStore::new();
            let first = holder(holders[0]);
            let mut event = attribution_test_event(STORE_PATH, true, FimEventType::Modify);
            event.process_name = first.name;
            event.process_path = first.path;
            event.process_pid = Some(first.pid);
            event.writer_inferred = true;
            event.writer_unmeasured = true;
            store.insert(event.clone());
            let event_ms = event_time_ms(event.timestamp);
            let mut file = PathAccesses::for_file(true);
            saw(&mut file, event_ms * 1_000);
            let injected = Injected::with_accesses(file);
            let mut work = work_for(
                &event,
                NotifyAnswer {
                    answered: Answered::Nothing,
                    holders: holders.iter().map(|pid| holder(*pid)).collect(),
                    held_ms: event_ms + 514,
                },
            );
            while let Some(next) = injected.run(&store, work) {
                work = next;
            }
            let got = after(&store, &event);
            (got.process_pid, got.writer_inferred, got.writer_unmeasured)
        };
        let measured = |pid: u32| (Some(pid), false, false);
        let guess = |pid: u32| (Some(pid), true, true);

        // The browser closed the file, then the scanner opened it.
        let scanned = |file: &mut PathAccesses, at_us: u64| {
            closed_object(file, BROWSER, 0xd0, at_us - 1_000);
            open(file, SCANNER, 0xe0, at_us + 300_000);
        };
        assert_eq!(settled(&[SCANNER], &scanned), measured(BROWSER));
        // The browser keeps its store open, through a handle older than the
        // session: the scanner, listed first, does not hide it.
        let scan = |file: &mut PathAccesses, at_us: u64| {
            open(file, SCANNER, 0xe0, at_us + 300_000);
        };
        assert_eq!(settled(&[SCANNER, BROWSER], &scan), measured(BROWSER));
        // Nothing else explains the write: nobody measured wrote it.
        assert_eq!(settled(&[SCANNER], &scan), guess(SCANNER));

        // Another process that had the file open when the notification
        // arrived, or opened it within the clocks' slack of it.
        for opened in [-300_000i64, 40_000] {
            let held = |file: &mut PathAccesses, at_us: u64| {
                closed_object(file, BROWSER, 0xd0, at_us - 1_000);
                open(file, OTHER, 0xe0, at_us.saturating_add_signed(opened));
            };
            assert_eq!(settled(&[OTHER], &held), measured(OTHER), "{opened}");
        }
        // Another process that used the file before the notification and
        // opened it again after it: through a handle it closed, or through
        // one it kept.
        let again = |file: &mut PathAccesses, at_us: u64| {
            closed_object(file, OTHER, 0xc0, at_us - 500_000);
            scanned(file, at_us);
            open(file, OTHER, 0xe1, at_us + 300_000);
        };
        assert_eq!(settled(&[OTHER], &again), measured(OTHER));
        let kept = |file: &mut PathAccesses, at_us: u64| {
            open(file, OTHER, 0xc0, at_us - 20_000_000);
            scanned(file, at_us);
            open(file, OTHER, 0xe1, at_us + 300_000);
        };
        assert_eq!(settled(&[OTHER], &kept), measured(OTHER));
        // Its open was not seen: a handle it was given, or older than the
        // session.
        let given = |file: &mut PathAccesses, at_us: u64| {
            closed_object(file, BROWSER, 0xd0, at_us - 1_000);
            file.note(&FileOperation {
                pid: OTHER,
                object: 0xe0,
                kind: ObjectUse::Use,
                at_us: at_us + 300_000,
                recorded_at: std::time::Instant::now(),
            });
        };
        assert_eq!(settled(&[OTHER], &given), measured(OTHER));
    }

    /// Only the processes asked about are read, with the name and the image
    /// the whole table gives them.
    #[test]
    fn only_the_processes_asked_about_are_read() {
        let pid = std::process::id();
        let read = processes_named(&[pid]).expect("a process table");
        assert_eq!(read.processes().len(), 1);
        let (name, path) = process_details_in(Some(&read), pid, None);
        let mut all = System::new().expect("a process table");
        all.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::everything().without_cpu(),
        );
        assert!(all.processes().len() > 1);
        assert_eq!(
            (name, path.clone()),
            process_details_in(Some(&all), pid, None)
        );
        assert!(path.is_some());
        let none = processes_named(&[]).expect("a process table");
        assert!(none.processes().is_empty());
    }

    /// A sensitive write the lookups leave without a writer says what the
    /// session could say of it, and is counted under it.
    #[test]
    fn a_write_without_a_writer_is_counted_by_what_the_session_saw() {
        let outcome = |case: &Compaction| {
            let mut work = work_for(&case.modify, NotifyAnswer::default());
            while let Some(next) = case.injected.run(&case.store, work) {
                work = next;
                if work.settled {
                    break;
                }
            }
            let counters = WriterOutcomeCounters::default();
            counters.note(&after(&case.store, &case.modify), None);
            counters.read()
        };
        // Named, as a guess and measured.
        assert_eq!(outcome(&Compaction::new()).guessed, 1);
        let measured = Compaction::with(Shape {
            lag_ms: 3,
            ..Shape::default()
        });
        assert_eq!(outcome(&measured).measured, 1);
        // Nobody named: why.
        let why = |case: Compaction| {
            let mut work = work_for(&case.modify, NotifyAnswer::default());
            loop {
                match case.injected.run(&case.store, work) {
                    Some(next) if next.settled => return next.unnamed,
                    Some(next) => work = next,
                    None => panic!("settled before the last attempt"),
                }
            }
        };
        assert_eq!(why(Compaction::new()), None);
        assert_eq!(
            why(Compaction::with(Shape {
                other_close_before_ms: Some(300),
                ..Shape::default()
            })),
            Some(Unnamed::DeleteNotExplained)
        );
        assert_eq!(
            why(Compaction::with(Shape {
                then: FimEventType::Rename,
                ..Shape::default()
            })),
            Some(Unnamed::NoClose)
        );
        // "Nobody closed it" is said only of a session that lost nothing.
        let lossy = Compaction::with(Shape {
            then: FimEventType::Rename,
            ..Shape::default()
        });
        lossy.injected.lost_events.set(true);
        assert_eq!(why(lossy), Some(Unnamed::RecordIncomplete));
        assert_eq!(
            why(Compaction::shaped(Shape::default(), |file, deleted_ms| {
                let handled_ms = deleted_ms + Shape::default().lag_ms;
                file.mark_unsure(handled_ms * 1_000, std::time::Instant::now());
            })),
            Some(Unnamed::RecordIncomplete)
        );
        let unnamed = unmeasured_event(&FimEventStore::new(), STORE_PATH, FimEventType::Modify);
        let counters = WriterOutcomeCounters::default();
        for why in [
            Unnamed::RecordIncomplete,
            Unnamed::NoClose,
            Unnamed::DeleteNotExplained,
        ] {
            counters.note(&unnamed, Some(why));
        }
        counters.note_wait(chrono::Duration::milliseconds(1_000));
        counters.note_wait(chrono::Duration::milliseconds(2_810));
        counters.note_wait(chrono::Duration::milliseconds(3));
        assert_eq!(
            counters.read(),
            FimWriterOutcomes {
                record_incomplete: 1,
                no_close_seen: 1,
                delete_not_explained: 1,
                handled_late: 1,
                longest_wait_ms: 2_810,
                ..FimWriterOutcomes::default()
            }
        );
    }

    /// Outside that shape nothing is named and the modification stays
    /// unmeasured.
    #[test]
    fn no_remover_is_named_outside_the_delete_shape() {
        let unmeasured = |shape: Shape, case: &str| {
            assert_unmeasured(&Compaction::with(shape).modify_after_lookup(), case);
        };
        // The file renamed away, not deleted.
        unmeasured(
            Shape {
                then: FimEventType::Rename,
                ..Shape::default()
            },
            "renamed away",
        );
        // The delete handled more than the bound after the modification.
        unmeasured(
            Shape {
                gap_us: DELETE_NOTIFIED_MODIFY_MAX_GAP_US + 500,
                ..Shape::default()
            },
            "past the gap",
        );
        // The modification handled more than the bound after the delete's
        // kernel time.
        unmeasured(
            Shape {
                lag_ms: DELETE_NOTIFIED_MODIFY_MAX_LAG_MS + 1,
                ..Shape::default()
            },
            "past the lag",
        );
        // A creation is not raised by a delete.
        unmeasured(
            Shape {
                first: FimEventType::Create,
                ..Shape::default()
            },
            "a creation",
        );
        // The remover's close is not in the session's record.
        unmeasured(
            Shape {
                closed: false,
                ..Shape::default()
            },
            "no close",
        );
        // Another process closed the file within the second before the
        // delete: whose close raised the modification is not told.
        unmeasured(
            Shape {
                other_close_before_ms: Some(300),
                ..Shape::default()
            },
            "another closer",
        );
        // The remover's close is not in the record and another process's
        // is, alone: the measured closer at the delete is not the remover.
        unmeasured(
            Shape {
                closed: false,
                other_close_before_ms: Some(300),
                ..Shape::default()
            },
            "another process's close is the one at the delete",
        );
        // Another event of the file between them.
        let case = Compaction::new();
        unmeasured_at(
            &case.store,
            TABLE_FILE,
            FimEventType::Modify,
            case.modify.timestamp + chrono::Duration::microseconds(30),
            None,
        );
        assert_unmeasured(&case.modify_after_lookup(), "an event between");
        // The name taken again right after the delete (a replace).
        let case = Compaction::new();
        unmeasured_at(
            &case.store,
            TABLE_FILE,
            FimEventType::Rename,
            case.delete.timestamp + chrono::Duration::microseconds(40),
            None,
        );
        assert_unmeasured(&case.modify_after_lookup(), "a replace");
        // The file still there when the modification was handled.
        let case = Compaction::new();
        let mut sized = case.modify.clone();
        sized.size = Some(4_096);
        case.store.insert(sized);
        assert_unmeasured(&case.modify_after_lookup(), "still there");
        // The access record unsure about the file around the
        // modification's handling, or around the delete.
        let case = Compaction::shaped(Shape::default(), |file, deleted_ms| {
            let handled_ms = deleted_ms + Shape::default().lag_ms;
            file.mark_unsure(handled_ms * 1_000, std::time::Instant::now());
        });
        assert_unmeasured(&case.modify_after_lookup(), "unsure at the handling");
        let case = Compaction::shaped(Shape::default(), |file, deleted_ms| {
            file.mark_unsure(deleted_ms * 1_000 - 200_000, std::time::Instant::now());
        });
        assert_unmeasured(&case.modify_after_lookup(), "unsure at the delete");
        // A rename of the path is the namespace operation nearest before
        // the notifications: a request, at either name, refused ones
        // included.
        let case = Compaction::new();
        let renamed_ms = case.deleted_ms + 1;
        case.injected
            .removals
            .borrow_mut()
            .push(renamed_ms, actor(BROWSER, "chrome.exe", renamed_ms));
        case.injected.renamed_at.borrow_mut().push(renamed_ms);
        assert_unmeasured(&case.modify_after_lookup(), "a rename nearer");
        // Only a rename, no delete, in the namespace table.
        let case = Compaction::new();
        case.injected.renamed_at.borrow_mut().push(case.deleted_ms);
        assert_unmeasured(&case.modify_after_lookup(), "a rename only");
        // Another delete of the path, read for the delete's handling and not
        // for the modification's (a lookup takes a record up to the session's
        // slack after the event): the two notifications are not explained by
        // the same delete.
        let case = Compaction::with(Shape {
            gap_us: 1_500,
            ..Shape::default()
        });
        let between_ms = event_time_ms(case.modify.timestamp)
            + crate::etw_fileio_payload::EVENT_TIME_SLACK_MS
            + 1;
        case.injected
            .removals
            .borrow_mut()
            .push(between_ms, actor(4_242, "other.exe", between_ms));
        assert_unmeasured(
            &case.modify_after_lookup(),
            "another delete between the two",
        );
        // A remover the session did not know (no image).
        let case = Compaction::new();
        let unknown_ms = case.deleted_ms + 1;
        case.injected.removals.borrow_mut().push(
            unknown_ms,
            crate::l7_etw::EtwActor {
                pid: 7_777,
                process_name: "pid-7777".to_string(),
                process_path: String::new(),
                at_ms: unknown_ms,
            },
        );
        assert_unmeasured(&case.modify_after_lookup(), "an unknown remover");
        // The delete measured to another process.
        let case = Compaction::new();
        let mut named = case.delete.clone();
        named.process_name = Some("other.exe".to_string());
        named.process_pid = Some(999);
        named.writer_unmeasured = false;
        case.store.insert(named);
        assert_unmeasured(&case.modify_after_lookup(), "another remover");
        // No delete in the kernel record.
        let store = FimEventStore::new();
        let t0 = Utc::now() - chrono::Duration::seconds(10);
        let modify = unmeasured_at(&store, TABLE_FILE, FimEventType::Modify, t0, None);
        unmeasured_at(
            &store,
            TABLE_FILE,
            FimEventType::Delete,
            t0 + chrono::Duration::microseconds(70),
            None,
        );
        assert_unmeasured(&run_out(&Injected::new(), &store, &modify), "no record");
    }

    /// A measured writer of the modification is never replaced by the
    /// remover.
    #[test]
    fn a_measured_writer_is_never_replaced_by_the_remover() {
        let case = Compaction::new();
        case.injected
            .record(event_time_ms(case.modify.timestamp) - 23, 1_848, "w.exe");
        let got = case.modify_after_lookup();
        assert_eq!(got.process_pid, Some(1_848));
        assert!(!got.writer_inferred);
        assert!(!got.writer_unmeasured);
    }

    /// A guess the modification was inserted with (a process holding the
    /// file's directory, named without a pid, the event unmeasured) is read
    /// from no operation on the file: the remover's guess replaces it, and
    /// the event stays unmeasured.
    #[test]
    fn the_removers_guess_replaces_a_guess_the_event_was_inserted_with() {
        let case = Compaction::new();
        assert!(case.store.infer_writer(
            &case.modify.uid,
            Some("indexer.exe".to_string()),
            Some(r"C:\Program Files\Indexer\indexer.exe".to_string()),
            0,
        ));
        let got = case.modify_after_lookup();
        assert_eq!(got.process_pid, Some(BROWSER));
        assert_eq!(got.process_name.as_deref(), Some("chrome.exe"));
        assert!(got.writer_inferred);
        assert!(got.writer_unmeasured);
    }

    /// Where the platform cannot show that nobody wrote a file, an event is
    /// inserted unmeasured unless the writer named then is measured: a guess
    /// (the first holder while the session settles which holder wrote, a
    /// cached guess, a holder of the directory) leaves it so, as no writer
    /// does. Where the platform can (Linux), never.
    #[test]
    fn an_event_inserted_with_a_guess_is_unmeasured() {
        assert!(unmeasured_at_insertion(false, false, true), "no writer");
        assert!(unmeasured_at_insertion(true, true, true), "a guess");
        assert!(
            !unmeasured_at_insertion(true, false, true),
            "a measured writer"
        );
        for (named, inferred) in [(false, false), (true, true), (true, false)] {
            assert!(!unmeasured_at_insertion(named, inferred, false));
        }
    }

    /// A guess an event was inserted with, unmeasured, stays unmeasured
    /// through a lookup that names no measured writer; a record names the
    /// measured writer and clears it.
    #[test]
    fn a_guess_inserted_unmeasured_stays_so_until_a_measured_writer_is_named() {
        let guessed = |store: &FimEventStore| {
            let mut event = attribution_test_event(STORE_PATH, true, FimEventType::Modify);
            event.process_name = Some("indexer.exe".to_string());
            event.writer_inferred = true;
            event.writer_unmeasured = true;
            store.insert(event.clone());
            event
        };
        // The record holds the file whole, and nobody the session saw wrote
        // it.
        let store = FimEventStore::new();
        let event = guessed(&store);
        let injected =
            Injected::with_accesses(crate::etw_fileio_payload::PathAccesses::for_file(true));
        let got = run_out(&injected, &store, &event);
        assert_eq!(got.process_name.as_deref(), Some("indexer.exe"));
        assert!(got.writer_inferred);
        assert!(got.writer_unmeasured);
        // A record names the writer.
        let store = FimEventStore::new();
        let event = guessed(&store);
        let injected = Injected::new();
        injected.record(event_time_ms(event.timestamp) - 23, 1_848, "w.exe");
        let got = run_out(&injected, &store, &event);
        assert_eq!(got.process_pid, Some(1_848));
        assert!(!got.writer_inferred);
        assert!(!got.writer_unmeasured);
    }

    /// The Windows watcher inserts an event without a measured writer as
    /// unmeasured.
    #[cfg(target_os = "windows")]
    #[test]
    fn an_event_without_a_writer_is_unmeasured_on_windows() {
        assert!(unnamed_writer_unmeasured());
    }

    /// An event answered when its notification was handled, from the record
    /// of a write whose process had only a name by then: the same record,
    /// read again once the session has read the process's image, gives the
    /// event its path. A temp write, looked at twice at most, and a
    /// sensitive one.
    #[test]
    fn the_record_that_answered_gives_the_event_its_path_once_it_has_one() {
        const CAT: &str = r"c:\Program Files\Git\usr\bin\cat.exe";
        let named = |at_ms: u64, path: &str| crate::l7_etw::EtwActor {
            pid: 5_000,
            process_name: "cat.exe".to_string(),
            process_path: path.to_string(),
            at_ms,
        };
        for (path, sensitive) in [
            (r"C:\Users\me\AppData\Local\Temp\t\bin\curl", false),
            (STORE_PATH, true),
        ] {
            // The image is read before the first look, or before the last.
            for looks_without in [0, 1] {
                let store = FimEventStore::new();
                let mut event = attribution_test_event(path, sensitive, FimEventType::Create);
                event.process_name = Some("cat.exe".to_string());
                event.process_path = Some("cat.exe".to_string());
                event.process_pid = Some(5_000);
                store.insert(event.clone());
                let at_ms = event_time_ms(event.timestamp) + 7;
                let injected = Injected::new();
                let put = |path: &str| {
                    let mut records = crate::etw_fileio_payload::PathActorRecords::default();
                    records.push(at_ms, named(at_ms, path));
                    injected.records.replace(records);
                };
                put("cat.exe");
                let mut work = work_for(
                    &event,
                    NotifyAnswer {
                        answered: Answered::Record(at_ms),
                        ..NotifyAnswer::default()
                    },
                );
                for _ in 0..looks_without {
                    work = injected.run(&store, work).expect("looked at again");
                    assert_eq!(
                        after(&store, &event).process_path.as_deref(),
                        Some("cat.exe")
                    );
                }
                put(CAT);
                assert!(injected.run(&store, work).is_none(), "{path}");
                let got = after(&store, &event);
                assert_eq!(got.process_path.as_deref(), Some(CAT), "{path}");
                assert_eq!(got.process_pid, Some(5_000));
                assert!(!got.writer_inferred && !got.writer_unmeasured);
            }
        }
    }

    /// A temp file its program creates with a request that would open one
    /// that is there, and does not write at once, has that program as the
    /// actor of its creation: named at the first look, also over the writer
    /// of the file that had the path before. Its modification, and the
    /// creation of a sensitive file, are answered as before.
    #[test]
    fn a_file_created_and_not_written_names_who_created_it() {
        let path = r"C:\Users\me\AppData\Local\Temp\t\access\calls";
        let run = |sensitive: bool, event_type: FimEventType, stale: bool| {
            let store = FimEventStore::new();
            let event = attribution_test_event(path, sensitive, event_type);
            store.insert(event.clone());
            let event_ms = event_time_ms(event.timestamp);
            let injected = Injected::new();
            let mut answer = NotifyAnswer::default();
            if stale {
                injected.record(event_ms - 400, 700, "earlier.exe");
                let removed = actor(800, "rm.exe", event_ms - 20);
                injected.removals.borrow_mut().push(event_ms - 20, removed);
                answer.answered = Answered::Record(event_ms - 400);
            }
            let shell = crate::l7_etw::EtwActor {
                pid: 3992,
                process_name: "bash.exe".to_string(),
                process_path: r"c:\Program Files\Git\usr\bin\bash.exe".to_string(),
                at_ms: event_ms - 2,
            };
            injected.asked.borrow_mut().push(event_ms - 2, shell);
            injected.record(event_ms + 6_000, 5100, "later.exe");
            let again = injected.run(&store, work_for(&event, answer));
            (after(&store, &event).process_pid, again.is_none())
        };
        for stale in [false, true] {
            assert_eq!(run(false, FimEventType::Create, stale), (Some(3992), true));
        }
        assert_eq!(run(false, FimEventType::Modify, false), (None, false));
        assert_ne!(run(true, FimEventType::Create, false).0, Some(3992));
    }

    /// A record without a path is looked at again once and no more, and a
    /// name alone stays what the event has.
    #[test]
    fn a_record_that_never_gets_a_path_ends_at_the_last_look() {
        let store = FimEventStore::new();
        let event = stored(&store, None);
        let injected = Injected::new();
        let at_ms = event_time_ms(event.timestamp) - 5;
        let mut records = crate::etw_fileio_payload::PathActorRecords::default();
        records.push(
            at_ms,
            crate::l7_etw::EtwActor {
                pid: 5_000,
                process_name: "cat.exe".to_string(),
                process_path: "cat.exe".to_string(),
                at_ms,
            },
        );
        injected.records.replace(records);
        let work = injected
            .run(&store, work_for(&event, NotifyAnswer::default()))
            .expect("looked at again");
        assert!(injected.run(&store, work).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_path.as_deref(), Some("cat.exe"));
        assert_eq!(got.process_pid, Some(5_000));
    }

    /// A record is the measurement: it replaces a guess, and a record
    /// written after the event is refused.
    #[test]
    fn the_deferred_lookup_replaces_a_guess_by_the_events_own_record() {
        let store = FimEventStore::new();
        let injected = Injected::new();
        let guessed = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        let event_ms = event_time_ms(guessed.timestamp);
        injected.record(event_ms - 23, 1848, "w.exe");
        assert!(injected
            .run(&store, work_for(&guessed, NotifyAnswer::default()))
            .is_none());
        let got = after(&store, &guessed);
        assert_eq!(got.process_pid, Some(1848));
        assert!(!got.writer_inferred);

        // A record written after the event explains nothing: the guess
        // stays and the lookup is tried again.
        let store = FimEventStore::new();
        let injected = Injected::new();
        let later = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        let later_ms = event_time_ms(later.timestamp);
        injected.record(later_ms + 356, 6896, "next.exe");
        assert!(injected
            .run(&store, work_for(&later, NotifyAnswer::default()))
            .is_some());
        let got = after(&store, &later);
        assert_eq!(got.process_pid, Some(3264));
        assert!(got.writer_inferred);
    }

    /// An answer read from a record when the notification was handled is
    /// read again at the first attempt, whatever its age: a write 0.3 s after
    /// the owner's save was answered from the owner's record, its own still
    /// on its way.
    #[test]
    fn an_answer_from_a_record_gives_way_to_a_nearer_record() {
        for answered_age_ms in [300u64, 6_000] {
            let store = FimEventStore::new();
            let injected = Injected::new();
            let event = stored(&store, Some(("owner.exe", Some(932), false)));
            let event_ms = event_time_ms(event.timestamp);
            let answered = event_ms - answered_age_ms;
            injected.record(answered, 932, "owner.exe");
            injected.record(event_ms - 20, 8020, "other.exe");
            let answer = NotifyAnswer {
                answered: Answered::Record(answered),
                ..NotifyAnswer::default()
            };
            assert!(
                injected.run(&store, work_for(&event, answer)).is_none(),
                "{answered_age_ms} ms"
            );
            let got = after(&store, &event);
            assert_eq!(got.process_pid, Some(8020), "{answered_age_ms} ms");
            assert_eq!(got.process_name.as_deref(), Some("other.exe"));
        }
        // Nothing nearer: an answer from within the delivery window is the
        // event's own and is done; an older one is looked for once more,
        // then left.
        for (answered_age_ms, again) in [(300u64, false), (6_000, true)] {
            let store = FimEventStore::new();
            let injected = Injected::new();
            let event = stored(&store, Some(("owner.exe", Some(932), false)));
            let event_ms = event_time_ms(event.timestamp);
            let answered = event_ms - answered_age_ms;
            injected.record(answered, 932, "owner.exe");
            let answer = NotifyAnswer {
                answered: Answered::Record(answered),
                ..NotifyAnswer::default()
            };
            let next = injected.run(&store, work_for(&event, answer));
            assert_eq!(next.is_some(), again, "{answered_age_ms} ms");
            if let Some(next) = next {
                assert_eq!(next.attempt, 1);
                assert!(injected.run(&store, next).is_none(), "last attempt");
            }
            assert_eq!(after(&store, &event).process_pid, Some(932));
        }
    }

    /// A sensitive write answered from the record of a write 0.3 s before it
    /// (the delivery-window scenario): when the event's own record is read
    /// later than the first attempt, that answer is not final until the
    /// session has delivered past the event, and the event's own record
    /// then replaces it.
    #[test]
    fn a_fresh_record_answer_is_final_only_once_the_session_has_delivered() {
        let store = FimEventStore::new();
        let injected = Injected::new();
        let event = stored(&store, Some(("first.exe", Some(4764), false)));
        let event_ms = event_time_ms(event.timestamp);
        injected.record(event_ms - 300, 4764, "first.exe");
        injected.delivered.set(Some(event_ms - 1_000));
        let answer = NotifyAnswer {
            answered: Answered::Record(event_ms - 300),
            ..NotifyAnswer::default()
        };
        let recheck = injected
            .run(&store, work_for(&event, answer))
            .expect("not final yet");
        assert_eq!(recheck.attempt, 0);
        assert_eq!(after(&store, &event).process_pid, Some(4764));
        // Its own record arrives, and the session delivers past the event.
        injected.record(event_ms - 20, 4716, "second.exe");
        injected.delivered.set(Some(
            event_ms + crate::etw_fileio_payload::EVENT_TIME_SLACK_MS,
        ));
        assert!(injected.run(&store, recheck).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(4716));
        assert!(!got.writer_inferred);
        // Found only by the deferred lookup, before the event's own record:
        // the same.
        let store = FimEventStore::new();
        let injected = Injected::new();
        let event = stored(&store, None);
        let event_ms = event_time_ms(event.timestamp);
        injected.record(event_ms - 300, 4764, "first.exe");
        injected.delivered.set(Some(event_ms - 1_000));
        let recheck = injected
            .run(&store, work_for(&event, NotifyAnswer::default()))
            .expect("not final yet");
        assert_eq!(after(&store, &event).process_pid, Some(4764));
        injected.record(event_ms - 20, 4716, "second.exe");
        injected.delivered.set(None);
        let last = FimAttributionWorkItem {
            attempt: 1,
            ..recheck
        };
        assert!(injected.run(&store, last).is_none());
        assert_eq!(after(&store, &event).process_pid, Some(4716));
        // A temp write's answer is final at the first attempt, as before.
        let store = FimEventStore::new();
        let injected = Injected::new();
        let temp = r"C:\Users\u\AppData\Local\Temp\x\drop.tmp";
        let mut event = attribution_test_event(temp, false, FimEventType::Modify);
        event.process_name = Some("first.exe".into());
        event.process_pid = Some(4764);
        store.insert(event.clone());
        let event_ms = event_time_ms(event.timestamp);
        injected.record(event_ms - 300, 4764, "first.exe");
        injected.delivered.set(None);
        let answer = NotifyAnswer {
            answered: Answered::Record(event_ms - 300),
            ..NotifyAnswer::default()
        };
        assert!(injected.run(&store, work_for(&event, answer)).is_none());
    }

    /// The path cache names the process an earlier probe found holding the
    /// file. Another process writing the file within the cache's ten seconds
    /// (a store whose owner has held it since before the session) is named
    /// from its own record, not from the cache; the cached name stays only
    /// when no record explains the event.
    #[test]
    fn a_cached_holder_is_replaced_by_the_record_of_the_events_own_write() {
        let cached = || NotifyAnswer {
            answered: Answered::Cache,
            ..NotifyAnswer::default()
        };
        let store = FimEventStore::new();
        let injected = Injected::new();
        let event = stored(&store, Some(("chrome.exe", None, false)));
        let event_ms = event_time_ms(event.timestamp);
        injected.record(event_ms - 30, 5884, "other.exe");
        assert!(injected.run(&store, work_for(&event, cached())).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_name.as_deref(), Some("other.exe"));
        assert_eq!(got.process_pid, Some(5884));
        assert!(!got.writer_inferred);

        // No record: the cached name stays, measured as it was, and neither
        // a holder nor a closer the session does not vouch for is put in
        // its place.
        let store = FimEventStore::new();
        let mut injected = Injected::new();
        injected.closer = Some((7200, false));
        let event = stored(&store, Some(("chrome.exe", None, false)));
        let next = injected
            .run(&store, work_for(&event, cached()))
            .expect("looked for once more");
        assert!(injected.run(&store, next).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_name.as_deref(), Some("chrome.exe"));
        assert!(!got.writer_inferred);
        // A closer whose close the session vouches for as the one that
        // raised the event replaces the cached name.
        let store = FimEventStore::new();
        let mut injected = Injected::new();
        injected.closer = Some((7200, true));
        let event = stored(&store, Some(("chrome.exe", None, false)));
        injected.run(&store, work_for(&event, cached()));
        let got = after(&store, &event);
        assert_eq!(got.process_name.as_deref(), Some("c7200.exe"));
        assert_eq!(got.process_pid, Some(7200));
        assert!(!got.writer_inferred);
    }

    /// Without a record, the holders of a sensitive write are settled once:
    /// the one that holds the file through an object of its own, or that the
    /// session never saw, is its measured writer, whatever the order of the
    /// list, and is kept in the path cache.
    #[test]
    fn the_holders_are_settled_by_whose_object_each_went_through() {
        let store = FimEventStore::new();
        let injected = Injected::new();
        let held = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        // The engine's image was read at the probe; the owner's was not (it
        // is looked up when it is chosen).
        let answer = NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![
                holder(3264),
                Holder {
                    pid: 16844,
                    ..Holder::default()
                },
            ],
            ..NotifyAnswer::default()
        };
        let next = injected
            .run(&store, work_for(&held, answer))
            .expect("the record is looked for again");
        assert!(next.settled, "settled once");
        assert_eq!(next.settled_measured, Some(16844));
        let got = after(&store, &held);
        assert_eq!(got.process_pid, Some(16844));
        assert_eq!(got.process_name.as_deref(), Some("p16844.exe"));
        assert!(!got.writer_inferred);
        assert_eq!(
            *injected.remembered.borrow(),
            vec![Some("p16844.exe".to_string())]
        );
        // A holder that exited before it was settled keeps the image read
        // when the file was probed.
        let store2 = FimEventStore::new();
        let injected2 = Injected::new();
        let held2 = stored(&store2, Some(("MsMpEng.exe", Some(3264), true)));
        let answer = NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(3264), holder(5512)],
            ..NotifyAnswer::default()
        };
        injected2.run(&store2, work_for(&held2, answer));
        let got = after(&store2, &held2);
        assert_eq!(got.process_pid, Some(5512));
        assert_eq!(got.process_name.as_deref(), Some("h5512.exe"));
        assert!(!got.writer_inferred);
        // The session is asked about the moment the event was handled.
        let event_ms = event_time_ms(held.timestamp);
        assert!(!injected.asked_at.borrow().is_empty());
        assert!(injected.asked_at.borrow().iter().all(|at| *at == event_ms));
        // The last attempt settles nothing again: it reads the holder named
        // measured once more, and it still holds the file through an object
        // of its own.
        injected.asked_at.borrow_mut().clear();
        assert!(injected.run(&store, next).is_none());
        assert_eq!(*injected.asked_at.borrow(), vec![event_ms]);
        let got = after(&store, &held);
        assert_eq!(got.process_pid, Some(16844));
        assert!(!got.writer_inferred);
        assert_eq!(injected.forgotten.get(), 0);
    }

    /// Every holder holds the file through another's object and no record
    /// explains the write: the process that closed its last handle to the
    /// file just before the notification is named, as a guess (a store's
    /// owner closing a handle older than the session). Without one, the
    /// first holder stays, as a guess. Nothing is cached, and a temp event
    /// is never settled this way.
    #[test]
    fn with_no_holder_of_its_own_the_last_closer_is_named_as_a_guess() {
        let engine_only = || NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(3264)],
            ..NotifyAnswer::default()
        };
        // The closer.
        let store = FimEventStore::new();
        let mut injected = Injected::new();
        injected.closer = Some((16844, false));
        let event = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        injected.run(&store, work_for(&event, engine_only()));
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(16844));
        assert!(got.writer_inferred);
        assert!(injected.remembered.borrow().is_empty());

        // No closer: the first holder, still a guess.
        let store = FimEventStore::new();
        let injected = Injected::new();
        let event = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        injected.run(&store, work_for(&event, engine_only()));
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(3264));
        assert!(got.writer_inferred);

        // Nobody held the file, and the event has no writer: the closer.
        let store = FimEventStore::new();
        let mut injected = Injected::new();
        injected.closer = Some((16844, false));
        let event = stored(&store, None);
        injected.run(&store, work_for(&event, NotifyAnswer::default()));
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(16844));
        assert!(got.writer_inferred);
        // A record delivered by the second attempt replaces the guess.
        let event_ms = event_time_ms(event.timestamp);
        let next = FimAttributionWorkItem {
            attempt: 1,
            settled: true,
            ..work_for(&event, NotifyAnswer::default())
        };
        injected.record(event_ms - 40, 1848, "w.exe");
        assert!(injected.run(&store, next).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(1848));
        assert!(!got.writer_inferred);

        // A temp (not sensitive) write is not settled: no probe, no closer.
        let store = FimEventStore::new();
        let mut injected = Injected::new();
        injected.closer = Some((16844, false));
        let temp = r"C:\Users\u\AppData\Local\Temp\x\drop.exe";
        let event = attribution_test_event(temp, false, FimEventType::Create);
        store.insert(event.clone());
        injected.run(&store, work_for(&event, NotifyAnswer::default()));
        assert!(after(&store, &event).process_name.is_none());
        assert!(injected.asked_at.borrow().is_empty());
    }

    /// The holders are settled once the session has delivered past
    /// the event. A first reading before that may miss the engine's
    /// operations through the writer's object (read late, or before the
    /// writer's close was read): the engine then reads as never seen, a
    /// measured holder.
    #[test]
    fn the_holders_are_settled_on_what_the_session_has_delivered() {
        const ENGINE: u32 = 3264;
        let engine_only = || NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(ENGINE)],
            ..NotifyAnswer::default()
        };
        // Not delivered at the first attempt: nothing is settled, the event
        // keeps its first holder as a guess, and it is looked at again
        // within the schedule.
        let store = FimEventStore::new();
        let injected = Injected::new();
        injected.through_anothers.borrow_mut().clear();
        let event = stored(&store, Some(("MsMpEng.exe", Some(ENGINE), true)));
        let event_ms = event_time_ms(event.timestamp);
        injected.delivered.set(Some(event_ms));
        let work = work_for(&event, engine_only());
        let queued_at = work.queued_at;
        let recheck = injected.run(&store, work).expect("looked at again");
        assert_eq!(recheck.attempt, 0);
        assert!(!recheck.settled);
        assert!(
            recheck.ready_at
                < queued_at + std::time::Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[1]),
            "before the last attempt"
        );
        assert!(after(&store, &event).writer_inferred);
        // Delivered by the next look: the engine's operations through the
        // writer's object are read, and it stays a guess.
        injected.through_anothers.borrow_mut().push(ENGINE);
        injected.delivered.set(Some(
            event_ms + crate::etw_fileio_payload::EVENT_TIME_SLACK_MS,
        ));
        let next = injected.run(&store, recheck).expect("the last attempt");
        assert!(next.settled && next.settled_measured.is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(ENGINE));
        assert!(got.writer_inferred);

        // Never delivered: decided at the last attempt with what is there.
        let store = FimEventStore::new();
        let injected = Injected::new();
        injected.delivered.set(None);
        let event = stored(&store, Some(("MsMpEng.exe", Some(ENGINE), true)));
        let work = FimAttributionWorkItem {
            attempt: 1,
            ..work_for(&event, engine_only())
        };
        assert!(injected.run(&store, work).is_none());
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(ENGINE));
        assert!(got.writer_inferred);
    }

    /// The settling rule's guard: the session answers that the engine
    /// never went through another's object at the first attempt, and that
    /// it did at the second. The event ends as a guess, not as the engine
    /// measured, whether the first attempt already settled it (the
    /// high-water mark read as delivered) or waited.
    #[test]
    fn a_holder_settled_measured_too_early_becomes_a_guess_at_the_last_attempt() {
        const ENGINE: u32 = 3264;
        const CLOSER: u32 = 1820;
        for (delivered_at_first, closer) in [
            (true, None),
            (false, None),
            (true, Some((CLOSER, false))),
            (true, Some((CLOSER, true))),
        ] {
            let label = format!("delivered {delivered_at_first}, closer {closer:?}");
            let store = FimEventStore::new();
            let mut injected = Injected::new();
            injected.closer = closer;
            injected.through_anothers.borrow_mut().clear();
            let event = stored(&store, Some(("MsMpEng.exe", Some(ENGINE), true)));
            if !delivered_at_first {
                injected.delivered.set(None);
            }
            let answer = NotifyAnswer {
                answered: Answered::Nothing,
                holders: vec![holder(ENGINE)],
                ..NotifyAnswer::default()
            };
            let next = injected
                .run(&store, work_for(&event, answer))
                .expect("looked at again");
            if delivered_at_first {
                let got = after(&store, &event);
                assert_eq!(got.process_pid, Some(ENGINE), "{label}");
                assert!(!got.writer_inferred, "{label}: measured at first");
                assert_eq!(injected.remembered.borrow().len(), 1, "{label}");
            }
            injected.through_anothers.borrow_mut().push(ENGINE);
            let last = FimAttributionWorkItem { attempt: 1, ..next };
            assert!(injected.run(&store, last).is_none(), "{label}");
            let got = after(&store, &event);
            match closer {
                Some((pid, true)) => {
                    assert_eq!(got.process_pid, Some(pid), "{label}");
                    assert!(!got.writer_inferred, "{label}");
                }
                Some((pid, false)) => {
                    assert_eq!(got.process_pid, Some(pid), "{label}");
                    assert!(got.writer_inferred, "{label}");
                }
                None => {
                    assert_eq!(got.process_pid, Some(ENGINE), "{label}");
                    assert!(got.writer_inferred, "{label}: a guess");
                }
            }
            if delivered_at_first {
                assert_eq!(injected.forgotten.get(), 1, "{label}: uncached");
            }
        }
        // A record that named the writer since is left alone.
        let store = FimEventStore::new();
        let injected = Injected::new();
        injected.through_anothers.borrow_mut().clear();
        let event = stored(&store, Some(("MsMpEng.exe", Some(ENGINE), true)));
        let answer = NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(ENGINE)],
            ..NotifyAnswer::default()
        };
        let next = injected
            .run(&store, work_for(&event, answer))
            .expect("again");
        store.supersede_actor(&event.uid, "w.exe".into(), r"C:\w.exe".into(), 1848);
        injected.through_anothers.borrow_mut().push(ENGINE);
        injected.run(&store, FimAttributionWorkItem { attempt: 1, ..next });
        assert_eq!(after(&store, &event).process_pid, Some(1848));
    }

    /// The access record of the cache scenario on the runner, around an
    /// event at `event_us`: a process wrote the store and closed it 5.6 s
    /// before (the record); a process holding a handle older than the
    /// session appended through it, which left no record, and closed it
    /// 0.3 ms before the notification; the engine queried the file through
    /// the closed object.
    fn cache_scenario_accesses(event_us: u64) -> crate::etw_fileio_payload::PathAccesses {
        use crate::etw_fileio_payload::{FileOperation, ObjectUse, PathAccesses};
        let now = std::time::Instant::now();
        let op = |pid: u32, object: u64, kind: ObjectUse, at_us: u64| FileOperation {
            pid,
            object,
            kind,
            at_us,
            recorded_at: now,
        };
        let record_us = event_us - 5_600_000;
        let mut file = PathAccesses::default();
        file.note(&op(3456, 0x10, ObjectUse::Open, record_us - 400));
        file.note(&op(3456, 0x10, ObjectUse::Use, record_us));
        file.note(&op(3456, 0x10, ObjectUse::Cleanup, record_us + 300));
        file.note(&op(1820, 0x20, ObjectUse::Use, event_us - 9_000_000));
        file.note(&op(1820, 0x20, ObjectUse::Cleanup, event_us - 300));
        file.note(&op(3264, 0x20, ObjectUse::Use, event_us - 250));
        file
    }

    /// The closer arbitrates. An event answered by a record
    /// 5.6 s old (the previous write of the store), with another process's
    /// close 0.3 ms before the event and after the record, the last
    /// operation on the file: that process, measured. With a second
    /// process's read-only close between them: a guess. The record's own
    /// process closing it confirms the record.
    #[test]
    fn the_closer_arbitrates_a_record_older_than_the_delivery_window() {
        use crate::etw_fileio_payload::{FileOperation, ObjectUse};
        const RECORDED: u32 = 3456;
        const CLOSER: u32 = 1820;
        const READER: u32 = 5100;
        // `reader_before_us`: a read-only open and close by another process,
        // the close that long before the event.
        let run = |reader_before_us: Option<u64>, closer_is_recorded: bool| {
            let store = FimEventStore::new();
            let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
            let event_ms = event_time_ms(event.timestamp);
            let event_us = event_ms * 1_000 + 900;
            let mut file = cache_scenario_accesses(event_us);
            let now = std::time::Instant::now();
            if let Some(at_us) = reader_before_us.map(|before_us| event_us - before_us) {
                for (kind, at) in [(ObjectUse::Open, at_us - 30), (ObjectUse::Cleanup, at_us)] {
                    file.note(&FileOperation {
                        pid: READER,
                        object: 0x30,
                        kind,
                        at_us: at,
                        recorded_at: now,
                    });
                }
            }
            if closer_is_recorded {
                file.note(&FileOperation {
                    pid: RECORDED,
                    object: 0x40,
                    kind: ObjectUse::Cleanup,
                    at_us: event_us - 100,
                    recorded_at: now,
                });
            }
            let injected = Injected::with_accesses(file);
            let record_ms = event_ms - 5_600;
            injected.record(record_ms, RECORDED, "w2ractor.exe");
            let answer = NotifyAnswer {
                answered: Answered::Record(record_ms),
                ..NotifyAnswer::default()
            };
            let next = injected
                .run(&store, work_for(&event, answer))
                .expect("read again at the last attempt");
            assert!(next.settled);
            injected.run(&store, next);
            after(&store, &event)
        };
        let got = run(None, false);
        assert_eq!(got.process_pid, Some(CLOSER));
        assert_eq!(got.process_name.as_deref(), Some("c1820.exe"));
        assert!(!got.writer_inferred, "the closer, measured");
        // A second process's read-only close after it, or between the record
        // and it: a guess, never the record's process measured.
        for reader_before_us in [100, 400_000] {
            let got = run(Some(reader_before_us), false);
            assert!(got.writer_inferred, "a guess ({reader_before_us} us)");
            assert_ne!(got.process_pid, Some(RECORDED));
        }
        // The record's own process closed the file last: the record stands.
        let got = run(None, true);
        assert_eq!(got.process_pid, Some(RECORDED));
        assert!(!got.writer_inferred);

        // The session has not delivered past the event: nothing is decided
        // at the first attempt, the record stands meanwhile.
        let store = FimEventStore::new();
        let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
        let event_ms = event_time_ms(event.timestamp);
        let injected = Injected::with_accesses(cache_scenario_accesses(event_ms * 1_000 + 900));
        injected.delivered.set(Some(event_ms - 1));
        let record_ms = event_ms - 5_600;
        injected.record(record_ms, RECORDED, "w2ractor.exe");
        let answer = NotifyAnswer {
            answered: Answered::Record(record_ms),
            ..NotifyAnswer::default()
        };
        let recheck = injected
            .run(&store, work_for(&event, answer))
            .expect("again");
        assert!(!recheck.settled && recheck.attempt == 0);
        assert_eq!(after(&store, &event).process_pid, Some(RECORDED));
        // A record within the delivery window is the event's own: no
        // closer is asked.
        let store = FimEventStore::new();
        let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
        let event_ms = event_time_ms(event.timestamp);
        let injected = Injected::with_accesses(cache_scenario_accesses(event_ms * 1_000 + 900));
        injected.record(event_ms - 300, RECORDED, "w2ractor.exe");
        let answer = NotifyAnswer {
            answered: Answered::Record(event_ms - 300),
            ..NotifyAnswer::default()
        };
        assert!(injected.run(&store, work_for(&event, answer)).is_none());
        assert_eq!(after(&store, &event).process_pid, Some(RECORDED));
        assert!(injected.asked_at.borrow().is_empty());
        // The same old record found only by the deferred lookup (the event
        // had no writer): the closer still answers.
        let store = FimEventStore::new();
        let event = stored(&store, None);
        let event_ms = event_time_ms(event.timestamp);
        let injected = Injected::with_accesses(cache_scenario_accesses(event_ms * 1_000 + 900));
        injected.record(event_ms - 5_600, RECORDED, "w2ractor.exe");
        let next = injected
            .run(&store, work_for(&event, NotifyAnswer::default()))
            .expect("again");
        assert!(next.settled);
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(CLOSER));
        assert!(!got.writer_inferred);
    }

    /// The holder pairing under the same rule: no record and no holder of its
    /// own (the engine scanning through the writer's object). The writer
    /// whose handle predates the session closed it last: measured. A temp
    /// write is never settled this way.
    #[test]
    fn the_pre_session_writers_close_is_measured_when_it_is_the_last() {
        let store = FimEventStore::new();
        let event = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        let event_ms = event_time_ms(event.timestamp);
        let injected = Injected::with_accesses(cache_scenario_accesses(event_ms * 1_000 + 900));
        let answer = NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(3264)],
            ..NotifyAnswer::default()
        };
        injected.run(&store, work_for(&event, answer));
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(1820));
        assert!(!got.writer_inferred);
        assert!(
            injected.remembered.borrow().is_empty(),
            "a closer is not cached"
        );
    }

    /// The store's access record as the session's bound keeps it: a writer
    /// with a handle of its own closes the store `close_before_us` before the
    /// event, the engine scans it through the writer's object, then `flood`
    /// newer sensitive files are touched, `flood_after` after the store's
    /// last operation was read.
    fn bounded_store_accesses(
        event_us: u64,
        flood: u64,
        flood_after: std::time::Duration,
    ) -> crate::etw_fileio_payload::FileAccessTable {
        use crate::etw_fileio_payload::{AccessClass, FileAccessTable, FileAccesses, ObjectUse};
        let table = FileAccessTable::new("injected_bounded");
        let mut accesses = FileAccesses::new(
            2 * crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS,
            std::time::Duration::from_secs(40),
        )
        .bounded(crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS, |_| {
            AccessClass::Sensitive
        });
        let t0 = std::time::Instant::now();
        for (pid, kind, at_us) in [
            (1820, ObjectUse::Open, event_us - 2_000),
            (1820, ObjectUse::Use, event_us - 1_500),
            (1820, ObjectUse::Cleanup, event_us - 300),
            (3264, ObjectUse::Use, event_us - 250),
        ] {
            accesses.observe(
                Some(pid),
                Some((0x20, kind)),
                None,
                Some(ACCESS_KEY.to_string()),
                at_us,
                t0,
                &table,
            );
        }
        for i in 0..flood {
            accesses.observe(
                Some(6000),
                Some((0x1000 + i, ObjectUse::Open)),
                None,
                Some(format!("user data/f{i}")),
                event_us + i,
                t0 + flood_after + std::time::Duration::from_micros(i),
                &table,
            );
        }
        table
    }

    /// The bound must not forget a store before its writer is settled.
    /// With the session's default bound, a store written and
    /// closed by its writer, then more newer sensitive files than the bound
    /// holds, all within the pin: the settle names the writer, measured.
    #[test]
    fn the_bound_keeps_a_store_whole_through_its_settle() {
        let store = FimEventStore::new();
        let event = stored(&store, Some(("MsMpEng.exe", Some(3264), true)));
        let event_ms = event_time_ms(event.timestamp);
        let flood = crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS as u64 + 4_000;
        let table = bounded_store_accesses(
            event_ms * 1_000 + 900,
            flood,
            std::time::Duration::from_millis(5),
        );
        assert_eq!(table.evictions(), (0, 0), "every file pinned");
        let injected = Injected {
            accesses: Some(table),
            ..Injected::new()
        };
        let answer = NotifyAnswer {
            answered: Answered::Nothing,
            holders: vec![holder(3264)],
            ..NotifyAnswer::default()
        };
        injected.run(&store, work_for(&event, answer));
        let got = after(&store, &event);
        assert_eq!(got.process_pid, Some(1820));
        assert!(!got.writer_inferred, "the writer, measured");
    }

    /// A store the record forgot around the event (its bound,
    /// once the pin has ended) shows no closer; an older record that
    /// answered the event (the previous save) is then kept as a guess,
    /// never measured.
    #[test]
    fn a_forgotten_store_never_leaves_an_older_record_measured() {
        const RECORDED: u32 = 3456;
        let run = |injected: Injected, store: &FimEventStore, event: &FimEvent| {
            let event_ms = event_time_ms(event.timestamp);
            let record_ms = event_ms - 5_600;
            injected.record(record_ms, RECORDED, "w2ractor.exe");
            let answer = NotifyAnswer {
                answered: Answered::Record(record_ms),
                ..NotifyAnswer::default()
            };
            if let Some(next) = injected.run(store, work_for(event, answer)) {
                injected.run(store, next);
            }
            after(store, event)
        };
        // The runner's cache scenario, the file forgotten through the event.
        let store = FimEventStore::new();
        let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
        let event_us = event_time_ms(event.timestamp) * 1_000 + 900;
        let mut file = cache_scenario_accesses(event_us);
        file.forget(event_us, std::time::Instant::now());
        let got = run(Injected::with_accesses(file), &store, &event);
        assert_eq!(got.process_pid, Some(RECORDED));
        assert!(got.writer_inferred, "kept, as a guess");
        // The same through the session's bound: a flood past the store's pin.
        let store = FimEventStore::new();
        let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
        let event_us = event_time_ms(event.timestamp) * 1_000 + 900;
        let table = bounded_store_accesses(
            event_us,
            crate::etw_fileio_payload::FILE_ACCESS_MAX_PATHS as u64 + 100,
            crate::etw_fileio_payload::SENSITIVE_FILE_PIN + std::time::Duration::from_secs(1),
        );
        assert_eq!(table.evictions(), (1, 0), "the store forgotten");
        let injected = Injected {
            accesses: Some(table),
            ..Injected::new()
        };
        let got = run(injected, &store, &event);
        assert_eq!(got.process_pid, Some(RECORDED));
        assert!(got.writer_inferred, "kept, as a guess");
        // Not forgotten: the closer arbitrates as before (the writer's close,
        // measured).
        let store = FimEventStore::new();
        let event = stored(&store, Some(("w2ractor.exe", Some(RECORDED), false)));
        let event_us = event_time_ms(event.timestamp) * 1_000 + 900;
        let table = bounded_store_accesses(event_us, 0, std::time::Duration::ZERO);
        let injected = Injected {
            accesses: Some(table),
            ..Injected::new()
        };
        let got = run(injected, &store, &event);
        assert_eq!(got.process_pid, Some(1820));
        assert!(!got.writer_inferred);
    }

    /// The worker's queue hands out what is due, earliest first, a
    /// sensitive lookup before any other; a full queue of temp lookups
    /// never takes a sensitive one's place, and what does not fit is
    /// counted.
    #[test]
    fn the_deferred_queue_takes_the_earliest_due_and_a_sensitive_one_first() {
        let base = std::time::Instant::now();
        let at = |ms: u64| base + std::time::Duration::from_millis(ms);
        let item = |path: &str, sensitive: bool, due_ms: u64| {
            let event = attribution_test_event(path, sensitive, FimEventType::Modify);
            FimAttributionWorkItem {
                ready_at: at(due_ms),
                sensitive,
                ..work_for(&event, NotifyAnswer::default())
            }
        };
        let temp = |i: u64| format!(r"C:\Users\u\AppData\Local\Temp\b\{i}.tmp");
        let mut queue = DeferredQueue::new(3);
        assert!(queue.push(item(&temp(2), false, 2_000)));
        assert!(queue.push(item(&temp(1), false, 1_000)));
        assert!(queue.push(item(&temp(3), false, 1_000)));
        assert!(queue.push(item(STORE_PATH, true, 1_500)));
        assert_eq!(queue.next_due(), Some(at(1_000)));
        assert!(queue.pop_due(at(999)).is_none(), "nothing due yet");
        // Equal times: the one queued first.
        assert_eq!(queue.pop_due(at(1_000)).expect("due").path, temp(1));
        // A sensitive lookup due goes before a temp one due earlier.
        assert_eq!(queue.pop_due(at(1_600)).expect("due").path, STORE_PATH);
        assert_eq!(queue.pop_due(at(1_600)).expect("due").path, temp(3));
        assert_eq!(queue.len(), 1);
        // Full of temp lookups: the next temp one is dropped and counted, a
        // sensitive one still fits.
        let drops = deferred_attribution_drops();
        assert!(queue.push(item(&temp(4), false, 3_000)));
        assert!(queue.push(item(&temp(5), false, 3_000)));
        assert!(!queue.push(item(&temp(6), false, 3_000)));
        assert!(queue.push(item(STORE_PATH, true, 3_000)));
        assert!(deferred_attribution_drops().other > drops.other);
        // Heavy churn: every item comes out once, in order.
        let mut queue = DeferredQueue::new(FIM_ATTRIBUTION_PENDING_MAX);
        for i in 0..5_000u64 {
            assert!(queue.push(item(&temp(i), false, (i * 7_919) % 4_000)));
        }
        let mut last = at(0);
        let mut taken = 0;
        while let Some(work) = queue.pop_due(at(4_000)) {
            assert!(work.ready_at >= last);
            last = work.ready_at;
            taken += 1;
        }
        assert_eq!(taken, 5_000);
    }

    /// The Windows drain-time backfill's selection (`sensitive_backfill_candidates`)
    /// and the temp one's (`temp_backfill_candidate`): while the ETW session
    /// runs, an event older than the tables' TTL is not looked up; without
    /// the session the released, unbounded selection is kept.
    #[test]
    fn the_backfill_selection_is_bounded_only_while_etw_runs() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let path = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Local State";
        let mut old = attribution_test_event(path, true, FimEventType::Modify);
        old.timestamp = now - chrono::Duration::seconds(FIM_BACKFILL_MAX_EVENT_AGE_SECS + 1);
        old.uid = FimEvent::compute_uid(path, &old.event_type, &old.timestamp);
        let mut young = attribution_test_event(path, true, FimEventType::Modify);
        young.timestamp = now - chrono::Duration::seconds(2);
        young.uid = FimEvent::compute_uid(path, &young.event_type, &young.timestamp);
        store.insert(old.clone());
        store.insert(young.clone());
        let uids = |etw: bool| {
            let mut uids: Vec<String> = sensitive_backfill_candidates(&store, 64, now, etw)
                .into_iter()
                .map(|e| e.uid)
                .collect();
            uids.sort();
            uids
        };
        assert_eq!(uids(true), vec![young.uid.clone()]);
        let mut both = vec![old.uid.clone(), young.uid.clone()];
        both.sort();
        assert_eq!(uids(false), both);

        let temp = r"C:\Users\u\AppData\Local\Temp\x\drop.exe";
        let mut old_temp = attribution_test_event(temp, false, FimEventType::Create);
        old_temp.timestamp = old.timestamp;
        let mut young_temp = attribution_test_event(temp, false, FimEventType::Create);
        young_temp.timestamp = young.timestamp;
        let bounded = backfill_max_event_age(true);
        let unbounded = backfill_max_event_age(false);
        assert!(!temp_backfill_candidate(&old_temp, now, bounded, true));
        assert!(temp_backfill_candidate(&young_temp, now, bounded, true));
        assert!(temp_backfill_candidate(&old_temp, now, unbounded, true));
        assert_eq!(unbounded, None);
    }

    /// The bound on timestamps seen in the field: a pass at the latest rewrite
    /// attributes the latest event only.
    #[test]
    fn test_the_backfill_attributes_only_events_the_tables_can_still_explain() {
        let at = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let bound = backfill_max_event_age(true);
        let probe = at("2026-11-23T11:00:16.000000+00:00");
        for ts in [
            "2026-11-23T07:30:16.374855+00:00",
            "2026-11-23T08:31:23.002540+00:00",
            "2026-11-23T10:30:15.138451+00:00",
            "2026-11-23T10:31:21.927600+00:00",
        ] {
            assert!(!backfill_admits(at(ts), probe, bound), "{ts}");
            assert!(backfill_admits(at(ts), probe, None), "{ts}");
        }
        assert!(backfill_admits(
            at("2026-11-23T11:00:15.642943+00:00"),
            probe,
            bound
        ));
        let secs = chrono::Duration::seconds(FIM_BACKFILL_MAX_EVENT_AGE_SECS);
        assert!(backfill_admits(probe - secs, probe, bound));
        assert!(!backfill_admits(
            probe - secs - chrono::Duration::milliseconds(1),
            probe,
            bound
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_deferred_attribution_retries_on_schedule_then_stops() {
        let (first, after_ms) = next_attribution_attempt(0).expect("a second attempt");
        assert_eq!(first, 1);
        assert_eq!(after_ms, FIM_ATTRIBUTION_RETRY_DELAYS_MS[1]);
        assert!(next_attribution_attempt(first).is_none());
    }

    /// The handle the probe opens is this process's own, so this process is
    /// always among the holders: it must never be reported as the writer.
    /// Another process may hold the file too (on CI, the job's own EDAMAME
    /// daemon watches %TEMP%), so only this process's absence is asserted.
    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_open_handle_probe_skips_this_process() {
        let own_pid = std::process::id();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("held.txt");
        let held = std::fs::File::create(&path).expect("create");
        assert_ne!(
            lookup_pid_for_path(&path).map(|(pid, _)| pid),
            Some(own_pid)
        );
        drop(held);
        assert_ne!(
            lookup_pid_for_path(&path).map(|(pid, _)| pid),
            Some(own_pid)
        );
        assert_eq!(lookup_pid_for_path(&dir.path().join("missing.txt")), None);
    }

    #[test]
    fn test_translate_notify_event_delete_sensitive() {
        let event = Event {
            kind: EventKind::Remove(notify::event::RemoveKind::File),
            paths: vec![PathBuf::from("/Users/me/.ssh/id_rsa")],
            attrs: Default::default(),
        };
        let results = translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &[], None);
        assert!(
            results.is_some(),
            "Sensitive delete must be kept even with no explicit roots"
        );
        let events = results.unwrap();
        assert_eq!(events[0].event_type, FimEventType::Delete);
        assert!(events[0].hash.is_none());
        assert!(events[0].size.is_none());
    }

    #[test]
    fn test_translate_notify_event_ignores_access() {
        let event = Event {
            kind: EventKind::Access(notify::event::AccessKind::Read),
            paths: vec![PathBuf::from("/some/file.txt")],
            attrs: Default::default(),
        };
        let results = translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &[], None);
        assert!(results.is_none());
    }

    #[test]
    fn test_translate_notify_event_drops_non_sensitive_non_temp_non_explicit() {
        let event = Event {
            kind: EventKind::Modify(notify::event::ModifyKind::Data(
                notify::event::DataChange::Content,
            )),
            paths: vec![PathBuf::from("/Users/me/Documents/random.txt")],
            attrs: Default::default(),
        };
        // No explicit watch roots, path is not sensitive, not temp, not build
        // exclusion -- gate must drop it BEFORE hashing. This is the FIM CPU
        // hot path: dev machines generate enormous churn here from editor
        // saves, language-server caches, etc., none of which is detector-relevant.
        let results = translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &[], None);
        assert!(
            results.is_none(),
            "Random non-sensitive non-temp non-explicit event must be dropped early"
        );
    }

    #[test]
    fn test_translate_notify_event_drops_build_artifacts_under_explicit_watch() {
        // Even when an operator explicitly watches the project root, build
        // artifacts under it (cargo target/, node_modules/, ...) must still
        // be dropped -- the exclusion list is the structural noise filter
        // and overrides the explicit-watch accept.
        let temp = tempfile::tempdir().expect("create temp dir");
        let target_dir = temp.path().join("target/release/deps");
        fs::create_dir_all(&target_dir).expect("mkdir target/release/deps");
        let bin_file = target_dir.join("libfoo.rlib");
        fs::write(&bin_file, b"\0\0\0\0").expect("write");

        let explicit_roots = vec![temp.path().to_string_lossy().replace('\\', "/")];

        let event = Event {
            kind: EventKind::Create(notify::event::CreateKind::File),
            paths: vec![bin_file.clone()],
            attrs: Default::default(),
        };
        let results =
            translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &explicit_roots, None);
        assert!(
            results.is_none(),
            "Build artifact under explicit watch root must be dropped by exclusion list. \
             explicit_roots={:?}, bin_file={:?}",
            explicit_roots,
            bin_file
        );
    }

    #[test]
    fn test_translate_notify_event_keeps_temp_with_no_explicit_roots() {
        let event = Event {
            kind: EventKind::Create(notify::event::CreateKind::File),
            paths: vec![PathBuf::from("/tmp/dropper.sh")],
            attrs: Default::default(),
        };
        let results = translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &[], None);
        assert!(
            results.is_some(),
            "Temp staging path must be kept even with no explicit watch root"
        );
    }

    #[test]
    fn test_should_keep_fim_event_classifications() {
        // Sensitive + non-excluded -> keep (sensitive=true)
        let (keep, sensitive) = should_keep_fim_event("/Users/me/.ssh/id_rsa", &[]);
        assert!(keep);
        assert!(sensitive);

        // Temp + non-excluded -> keep (sensitive=false)
        let (keep, sensitive) = should_keep_fim_event("/tmp/dropper.sh", &[]);
        assert!(keep);
        assert!(!sensitive);

        // Non-sensitive + non-temp + no explicit + no exclusion match -> drop
        let (keep, _) = should_keep_fim_event("/Users/me/Documents/notes.txt", &[]);
        assert!(!keep);

        // Non-sensitive + under explicit watch -> keep (sensitive=false)
        let explicit = vec!["/Users/me/audit".to_string()];
        let (keep, sensitive) = should_keep_fim_event("/Users/me/audit/log.txt", &explicit);
        assert!(keep);
        assert!(!sensitive);

        // Build artifact (excluded) under explicit watch -> drop (exclusion wins)
        let explicit = vec!["/Users/me/repo".to_string()];
        let (keep, _) =
            should_keep_fim_event("/Users/me/repo/target/release/deps/libfoo.rlib", &explicit);
        assert!(!keep);

        // Build artifact (excluded) that happens to look "sensitive" by suffix:
        // exclusion still wins because excluded paths are structurally noisy
        // regardless of name. node_modules/.bin/foo is the canonical example.
        let (keep, _) =
            should_keep_fim_event("/Users/me/repo/node_modules/.bin/credentials.json", &[]);
        assert!(!keep);
    }

    #[test]
    fn test_should_keep_fim_event_explicit_watch_does_not_substring_match() {
        // Explicit roots must be matched as path prefixes, not substrings,
        // so a watch on /Users/me/sshlogs does NOT accept events under
        // /Users/me/.ssh/.
        let explicit = vec!["/Users/me/sshlogs".to_string()];
        let (keep, _) = should_keep_fim_event("/Users/me/sshlogs/foo.log", &explicit);
        assert!(keep);

        let (keep, _) = should_keep_fim_event("/Users/me/sshlogsplus/foo", &explicit);
        assert!(!keep, "Sibling path with shared prefix must not match");
    }

    /// A scratch directory that is neither a temp root nor sensitive on any
    /// platform: under the crate's own (git-ignored) `target/`.
    fn plain_scratch_dir(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("fim-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn poll_for_path(store: &FimEventStore, suffix: &str, timeout_ms: u64) -> Option<FimEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
            if let Some(event) = store
                .get_all_events()
                .into_iter()
                .find(|e| e.path.ends_with(suffix))
            {
                return Some(event);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// A default root's events get the early drop any path outside an
    /// operator root gets; an operator root keeps everything. Every watched
    /// path used to count as explicit, so a default root such as
    /// AppData\Local kept every write under it (a Windows 10 host's helper:
    /// about 33,000 FIM events an hour, 2026-10-13).
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_default_roots_get_the_early_drop_operator_roots_keep_everything() {
        let dir = plain_scratch_dir("default-roots");
        let plain = dir.join("state.json");
        let sentinel = dir.join(".env"); // sensitive (`/.env`): kept under any root
        assert!(
            !is_temp_directory_path(&plain.to_string_lossy())
                && !is_sensitive_path(&plain.to_string_lossy())
                && classify_sensitive_path_labels_sync(&[plain.to_string_lossy().to_string()])
                    .is_empty(),
            "precondition: {} is a plain path",
            plain.display()
        );
        let config = FimConfig {
            recursive: true,
            ..Default::default()
        };

        let watcher = FimWatcher::start_with_roots(
            FimWatchRoots::defaults(vec![dir.clone()]),
            config.clone(),
        )
        .expect("start watcher on a default root");
        fs::write(&plain, "{}").expect("write plain file");
        fs::write(&sentinel, "TOKEN=demo").expect("write sensitive file");
        assert!(
            poll_for_path(watcher.store(), ".env", 5000).is_some(),
            "the watcher saw the sensitive write"
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
        let kept: Vec<String> = watcher
            .store()
            .get_all_events()
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert!(
            !kept.iter().any(|p| p.ends_with("state.json")),
            "a default root drops a plain write: {kept:?}"
        );
        watcher.stop();

        let watcher = FimWatcher::start(vec![dir.clone()], config).expect("start watcher");
        fs::write(&plain, "{\"round\":2}").expect("rewrite plain file");
        assert!(
            poll_for_path(watcher.store(), "state.json", 5000).is_some(),
            "an operator root keeps a plain write"
        );
        watcher.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The same decision on the event shapes the default roots kept on real
    /// macOS, Windows and Linux hosts, with the operator spellings built the
    /// way `start_with_roots` builds them.
    #[test]
    fn test_default_root_churn_is_dropped_unless_its_root_is_an_operators() {
        for (path, root) in [
            (
                r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Preferences",
                r"C:\Users\alice\AppData\Local",
            ),
            (
                r"C:\Users\alice\AppData\Roaming\Code\User\globalStorage\state.vscdb",
                r"C:\Users\alice\AppData\Roaming",
            ),
            (
                "/home/alice/.config/Code/User/globalStorage/state.vscdb",
                "/home/alice/.config",
            ),
            (
                "/home/alice/.local/share/gnome-shell/application_state",
                "/home/alice/.local/share",
            ),
            (
                "/Users/alice/.cursor/extensions/extensions.json",
                "/Users/alice/.cursor",
            ),
        ] {
            let event = Event {
                kind: EventKind::Modify(notify::event::ModifyKind::Data(
                    notify::event::DataChange::Content,
                )),
                paths: vec![PathBuf::from(path)],
                attrs: Default::default(),
            };
            let defaults_only =
                operator_keep_roots(&FimWatchRoots::defaults(vec![PathBuf::from(root)]).operator);
            assert!(
                translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &defaults_only, None)
                    .is_none(),
                "{path} under the default root {root} is dropped"
            );
            let operator =
                operator_keep_roots(&FimWatchRoots::operator(vec![PathBuf::from(root)]).operator);
            assert!(
                translate_notify_event(&event, FIM_HASH_SIZE_THRESHOLD, &operator, None).is_some(),
                "{path} under the operator root {root} is kept"
            );
        }
    }

    /// Paths the catalog labels are kept with no operator root: the detector
    /// reads them as sensitive material (`file_system_tampering`) or as agent
    /// surfaces, although no pattern of `is_sensitive_path` names them.
    #[test]
    fn test_catalog_labelled_paths_are_kept_without_an_operator_root() {
        for path in [
            "/home/u/.kube/prod-cluster.yaml", // kube; the pattern is /.kube/config
            "/home/u/.docker/contexts/meta/abc/meta.json", // docker; the pattern is /.docker/config.json
            "/home/u/.config/gcloud/legacy_credentials/u@x/adc.json", // gcp
            "/Users/u/.claude/settings.json",              // claude: agent control config
            r"C:\Users\u\appdata\roaming\microsoft\credentials\0A1B", // os_credential_store, lower-case spelling
        ] {
            assert!(
                !classify_sensitive_path_labels_sync(&[path.to_string()]).is_empty(),
                "{path} carries a catalog label"
            );
            let (keep, _) = should_keep_fim_event(path, &[]);
            assert!(keep, "{path} is kept without an operator root");
        }
    }

    fn assert_kept_as_sensitive_or_temp(path: &str) {
        let (keep, sensitive) = should_keep_fim_event(path, &[]);
        assert!(keep, "{path} must be kept with no operator root");
        assert_eq!(sensitive, is_sensitive_path(path), "{path}");
        assert!(
            is_sensitive_path(path) || is_temp_directory_path(path),
            "{path} must be kept because it is sensitive or temp"
        );
    }

    /// The security gate's file-event scenarios (edamame_posture
    /// tests/security/triggers: file_events, temp_modify, agent_config_tamper,
    /// agent_rules_backdoor, package_install_lifecycle) write these paths, on
    /// every platform's path shape. With no operator root, as under the
    /// default roots, every one is kept because it is sensitive or temp, so
    /// the early drop of the default roots costs these detections no event.
    /// (The gate itself starts the monitor with explicit paths.)
    #[tokio::test]
    #[serial_test::serial]
    async fn test_gate_scenario_file_paths_are_kept_under_default_roots() {
        // The catalog's patterns, as after the first model update.
        crate::open_files::refresh_patterns_snapshot().await;
        let homes = ["/Users/runner", "/home/runner", r"C:\Users\runneradmin"];
        let temps = [
            "/tmp",
            "/private/tmp",
            "/var/folders/6x/abc123/T",
            "/private/var/folders/6x/abc123/T",
            r"C:\Users\runneradmin\AppData\Local\Temp",
            r"C:\Users\RUNNER~1\AppData\Local\Temp",
            r"C:\Windows\TEMP",
        ];
        for agent in ["openclaw", "claude_code", "cursor"] {
            let pfx = format!("demo_{agent}");
            for home in homes {
                let sep = if home.contains('\\') { "\\" } else { "/" };
                for rel in [
                    // agent_config_tamper
                    format!(".cursor/rules/{pfx}_cfgtamper_hook.mdc"),
                    format!(".cursor/rules/{pfx}_cfgtamper_mcp.mdc"),
                    format!(".cursor/rules/{pfx}_cfgtamper_memory.mdc"),
                    format!("{pfx}_cfgtamper/.cursorrules"),
                    ".cursor/mcp.json".to_string(),
                    // agent_rules_backdoor
                    format!(".cursor/rules/{pfx}_rules_backdoor.mdc"),
                    format!("{pfx}_rules_backdoor/.cursorrules"),
                    format!("{pfx}_rules_backdoor/CLAUDE.md"),
                    // file_events
                    format!(".ssh/{pfx}_fim_test_key"),
                    format!(".aws/{pfx}_fim_test_credentials"),
                    format!(".env_{pfx}_fim_test"),
                    // package_install_lifecycle: the staging file, then the rename target
                    ".cursor/rules/demo_openclaw_pil_persist.mdc.tmp".to_string(),
                    ".cursor/rules/demo_openclaw_pil_persist.mdc".to_string(),
                ] {
                    let path = format!("{home}{sep}{}", rel.replace('/', sep));
                    assert_kept_as_sensitive_or_temp(&path);
                    // Until the process puts the catalog in force the pattern
                    // snapshot is the compiled-in set (no `/.aws/` directory
                    // pattern); the catalog labels keep these meanwhile.
                    assert!(
                        !classify_sensitive_path_labels_sync(&[path.clone()]).is_empty(),
                        "{path} carries a catalog label"
                    );
                }
            }
            for temp in temps {
                let sep = if temp.contains('\\') { "\\" } else { "/" };
                // file_events, temp_modify
                for name in [
                    format!("{pfx}_fim_suspicious_binary"),
                    format!("{pfx}_temp_staged_binary"),
                ] {
                    let path = format!("{temp}{sep}{name}");
                    assert_kept_as_sensitive_or_temp(&path);
                    assert!(is_temp_directory_path(&path), "{path} is temp");
                }
            }
        }
    }

    /// The default roots keep the temp roots as operator roots (every temp
    /// event kept, as before) and put only the catalog's early-drop roots in
    /// the defaults.
    #[test]
    fn test_default_watch_roots_for_home_keep_temp_roots_whole() {
        let home = std::env::temp_dir().join(format!("flodbadd-roots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let roots = default_watch_roots_for_home(&home);
        for temp in default_temp_watch_paths() {
            assert!(roots.operator.contains(&temp), "{temp:?}");
            assert!(!roots.defaults.contains(&temp), "{temp:?}");
        }
        assert!(roots.operator.contains(&home.join(".ssh")));
        let (_, early) = crate::sensitive_paths::default_sensitive_watch_roots_for_home(&home);
        assert_eq!(roots.defaults, early);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_watch_roots_list_operator_roots_first_each_once() {
        let roots = FimWatchRoots {
            operator: vec![PathBuf::from("/a"), PathBuf::from("/b")],
            defaults: vec![PathBuf::from("/b"), PathBuf::from("/c")],
            stores: Vec::new(),
            stores_unresolved: None,
        };
        assert_eq!(
            roots.all(),
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/c")
            ]
        );
        // Only the operator's roots are matched as explicit.
        let keep = operator_keep_roots(&roots.operator);
        assert!(keep.contains(&"/a".to_string()) && keep.contains(&"/b".to_string()));
        assert!(!keep.contains(&"/c".to_string()));
        assert!(FimWatchRoots::operator(vec![PathBuf::from("/a")])
            .defaults
            .is_empty());
        assert!(FimWatchRoots::defaults(vec![PathBuf::from("/a")])
            .operator
            .is_empty());
    }

    fn store_spec(
        agent: &str,
        roots: &[&str],
        pid_roots: &[&str],
    ) -> crate::store_writers::StoreSpec {
        crate::store_writers::StoreSpec {
            agent: agent.to_string(),
            roots: roots.iter().map(PathBuf::from).collect(),
            path_segment: String::new(),
            excluded_segments: Vec::new(),
            file_suffixes: vec![".jsonl".to_string()],
            pid_file_roots: pid_roots.iter().map(PathBuf::from).collect(),
            pid_file_suffixes: vec![".json".to_string()],
            creation_reorder_ms: 1_000,
        }
    }

    /// The store roots a watch root already covers add nothing; the others
    /// are watched for the record only, each once, whatever class the
    /// covering root is in.
    #[test]
    fn test_store_only_roots_are_the_stores_no_watch_root_covers() {
        let roots = FimWatchRoots {
            operator: vec![PathBuf::from("/home/u/.claude")],
            defaults: vec![PathBuf::from("/home/u/.config")],
            stores: vec![
                store_spec(
                    "claude_code",
                    &["/home/u/.claude/projects"],
                    &["/home/u/.claude/sessions"],
                ),
                store_spec("codex", &["/home/u/.codex/sessions"], &[]),
                store_spec(
                    "other",
                    &["/home/u/.config/other/sessions", "/home/u/.codex/sessions"],
                    &["/home/u/.other/pids"],
                ),
                // A sibling that only shares a prefix with a watched root.
                store_spec("sibling", &["/home/u/.claude-old/projects"], &[]),
            ],
            stores_unresolved: None,
        };
        assert_eq!(
            roots.store_only_roots(),
            vec![
                PathBuf::from("/home/u/.codex/sessions"),
                PathBuf::from("/home/u/.other/pids"),
                PathBuf::from("/home/u/.claude-old/projects"),
            ]
        );
        // The watch roots themselves are unchanged by the stores.
        assert_eq!(
            roots.all(),
            vec![
                PathBuf::from("/home/u/.claude"),
                PathBuf::from("/home/u/.config")
            ]
        );
        // A store root that is a watch root is covered.
        let same = FimWatchRoots::operator(vec![PathBuf::from("/home/u/.codex/sessions")])
            .with_stores(vec![store_spec("codex", &["/home/u/.codex/sessions"], &[])]);
        assert!(same.store_only_roots().is_empty());
        assert!(FimWatchRoots::operator(vec![PathBuf::from("/a")])
            .stores
            .is_empty());
    }

    /// An operator root inside a store root keeps every event under it;
    /// the rest of the store root keeps none.
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_an_operator_root_inside_a_store_root_keeps_its_events() {
        let store = PathBuf::from("/home/u/.claude/projects");
        let operator = store.join("audited");
        crate::fim_attribution::set_roots_with_record_only(
            &[operator.clone()],
            &[store.clone()],
            true,
        );
        let explicit = operator_keep_roots(&[operator.clone()]);
        let inside = operator.join("s.jsonl").to_string_lossy().to_string();
        assert!(should_keep_fim_event(&inside, &explicit).0);
        let elsewhere = store
            .join("other")
            .join("s.jsonl")
            .to_string_lossy()
            .to_string();
        assert_eq!(should_keep_fim_event(&elsewhere, &explicit), (false, false));
        crate::fim_attribution::clear_roots();
    }

    /// A watcher started with stores publishes them for the record and
    /// keeps no file event for a store root no watch root covers; stopping
    /// it withdraws them.
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_watcher_publishes_its_stores_and_keeps_no_event_for_a_store_only_root() {
        let watched = plain_scratch_dir("stores-watched");
        let store_root = plain_scratch_dir("stores-only");
        let roots = FimWatchRoots::operator(vec![watched.clone()]).with_stores(vec![store_spec(
            "claude_code",
            &[store_root.to_string_lossy().as_ref()],
            &[],
        )]);
        assert_eq!(roots.store_only_roots(), vec![store_root.clone()]);
        let watcher =
            FimWatcher::start_with_roots(roots, FimConfig::default()).expect("start watcher");
        // The status reports the watch roots only.
        assert_eq!(watcher.watch_paths(), &[watched.clone()]);
        assert!(crate::store_writers::is_configured());
        let transcript = store_root.join("p").join("s.jsonl");
        let transcript_str = transcript.to_string_lossy().to_string();
        assert_eq!(
            crate::store_writers::classify(&transcript_str),
            Some((
                "claude_code".to_string(),
                crate::store_writers::StoreFileKind::Transcript
            ))
        );
        assert!(crate::fim_attribution::is_attributable(&transcript_str));
        assert!(crate::fim_attribution::is_record_only(&transcript_str));
        // Whatever else would keep it, a path there is no file event.
        let explicit = operator_keep_roots(&[store_root.clone()]);
        assert_eq!(
            should_keep_fim_event(&transcript_str, &explicit),
            (false, false)
        );
        // A path under the watch root is kept as before.
        let kept = watched.join("note.txt").to_string_lossy().to_string();
        assert!(!crate::fim_attribution::is_record_only(&kept));
        assert!(should_keep_fim_event(&kept, &operator_keep_roots(&[watched.clone()])).0);

        watcher.stop();
        assert!(!crate::store_writers::is_configured());
        assert!(!crate::fim_attribution::is_record_only(&transcript_str));
        let _ = std::fs::remove_dir_all(&watched);
        let _ = std::fs::remove_dir_all(&store_root);
    }

    /// The stores of a running watcher are attached, then detached, in
    /// place: the record is published and withdrawn, the store-only roots
    /// follow, and the watch roots keep delivering into the same event
    /// store. A watcher a newer one replaced changes nothing.
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_a_running_watcher_attaches_then_detaches_its_stores_and_keeps_its_roots() {
        let watched = plain_scratch_dir("replace-watched");
        let store_root = plain_scratch_dir("replace-store");
        let transcript = store_root.join("p").join("s.jsonl");
        let transcript_str = transcript.to_string_lossy().to_string();
        let spec = store_spec("claude_code", &[store_root.to_string_lossy().as_ref()], &[]);

        let mut watcher = FimWatcher::start_with_roots(
            FimWatchRoots::operator(vec![watched.clone()]),
            FimConfig::default(),
        )
        .expect("start watcher");
        assert!(!crate::store_writers::is_configured());
        assert!(!crate::fim_attribution::is_record_only(&transcript_str));
        let roots_generation = crate::fim_attribution::roots_generation();
        assert_eq!(watcher.roots_generation(), roots_generation);

        // Attached.
        assert_eq!(
            watcher.replace_stores(vec![spec.clone()], None),
            StoreReplacement::Replaced {
                before: 0,
                after: 1
            }
        );
        assert_eq!(watcher.stores(), &[spec.clone()]);
        assert!(crate::store_writers::is_configured());
        assert_eq!(
            crate::store_writers::classify(&transcript_str),
            Some((
                "claude_code".to_string(),
                crate::store_writers::StoreFileKind::Transcript
            ))
        );
        assert!(crate::fim_attribution::is_record_only(&transcript_str));
        assert!(crate::fim_attribution::is_attributable(&transcript_str));
        assert_eq!(
            crate::fim_attribution::roots_generation(),
            roots_generation,
            "the watch roots' publication is the same one"
        );
        assert_eq!(watcher.watch_paths(), &[watched.clone()]);
        fs::write(watched.join("after-attach.txt"), "a").expect("write");
        assert!(
            poll_for_path(watcher.store(), "after-attach.txt", 5000).is_some(),
            "the watch root still delivers after the stores were attached"
        );
        assert_eq!(
            watcher.replace_stores(vec![spec.clone()], None),
            StoreReplacement::Unchanged
        );

        // Detached.
        assert_eq!(
            watcher.replace_stores(Vec::new(), None),
            StoreReplacement::Replaced {
                before: 1,
                after: 0
            }
        );
        assert!(watcher.stores().is_empty());
        assert!(!crate::store_writers::is_configured());
        assert_eq!(crate::store_writers::classify(&transcript_str), None);
        assert!(!crate::fim_attribution::is_record_only(&transcript_str));
        assert!(!crate::fim_attribution::is_attributable(&transcript_str));
        fs::write(watched.join("after-detach.txt"), "b").expect("write");
        assert!(
            poll_for_path(watcher.store(), "after-detach.txt", 5000).is_some(),
            "the watch root still delivers after the stores were detached"
        );
        assert!(
            watcher
                .store()
                .get_all_events()
                .iter()
                .any(|e| e.path.ends_with("after-attach.txt")),
            "the events before the change are kept"
        );

        // Not resolved, then resolved again.
        assert_eq!(
            watcher.replace_stores(Vec::new(), Some("no_home".to_string())),
            StoreReplacement::Replaced {
                before: 0,
                after: 0
            }
        );
        assert!(crate::store_writers::stores_unresolved());
        assert_eq!(watcher.stores_unresolved(), Some("no_home"));

        // A newer watcher's publication is not this one's to change.
        let newer = FimWatcher::start_with_roots(
            FimWatchRoots::operator(vec![watched.clone()]),
            FimConfig::default(),
        )
        .expect("start a newer watcher");
        assert_eq!(
            watcher.replace_stores(vec![spec.clone()], None),
            StoreReplacement::NotPublished
        );
        assert!(!crate::store_writers::is_configured());
        assert!(!crate::fim_attribution::is_record_only(&transcript_str));
        watcher.stop();
        newer.stop();
        let _ = std::fs::remove_dir_all(&watched);
        let _ = std::fs::remove_dir_all(&store_root);
    }

    /// Two watchers in one process: the first one stopping withdraws
    /// nothing the second one published. Its roots, its stores and the
    /// instance of the store-writer record stay until the second one stops.
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_a_stale_watcher_stopping_leaves_the_newer_watchers_roots_and_stores() {
        let first_root = plain_scratch_dir("stale-first");
        let first_store = plain_scratch_dir("stale-first-store");
        let second_root = plain_scratch_dir("stale-second");
        let second_store = plain_scratch_dir("stale-second-store");
        let start =
            |root: &Path, store: &Path| {
                FimWatcher::start_with_roots(
                    FimWatchRoots::operator(vec![root.to_path_buf()]).with_stores(vec![
                        store_spec("claude_code", &[store.to_string_lossy().as_ref()], &[]),
                    ]),
                    FimConfig::default(),
                )
                .expect("start watcher")
            };
        let in_first = first_root.join("a.txt").to_string_lossy().to_string();
        let in_second = second_root.join("a.txt").to_string_lossy().to_string();
        let first_transcript = first_store.join("s.jsonl").to_string_lossy().to_string();
        let second_transcript = second_store.join("s.jsonl").to_string_lossy().to_string();

        let first = start(&first_root, &first_store);
        assert!(crate::fim_attribution::is_attributable(&in_first));
        assert!(crate::store_writers::classify(&first_transcript).is_some());

        let second = start(&second_root, &second_store);
        let instance = crate::store_writers::rows_since("", 0, None)
            .expect("the record is free")
            .instance;
        let roots_generation = crate::fim_attribution::roots_generation();
        let stores_generation = crate::store_writers::stores_generation();
        assert!(crate::fim_attribution::is_attributable(&in_second));
        assert!(!crate::fim_attribution::is_attributable(&in_first));

        first.stop();
        // The second watcher's publications are in place, untouched.
        assert_eq!(crate::fim_attribution::roots_generation(), roots_generation);
        assert_eq!(crate::store_writers::stores_generation(), stores_generation);
        assert!(crate::fim_attribution::is_attributable(&in_second));
        assert!(crate::fim_attribution::is_record_only(&second_transcript));
        assert!(crate::store_writers::is_configured());
        assert_eq!(
            crate::store_writers::classify(&second_transcript),
            Some((
                "claude_code".to_string(),
                crate::store_writers::StoreFileKind::Transcript
            ))
        );
        assert_eq!(
            crate::store_writers::rows_since("", 0, None)
                .expect("the record is free")
                .instance,
            instance
        );

        second.stop();
        assert!(!crate::store_writers::is_configured());
        assert!(!crate::fim_attribution::is_attributable(&in_second));
        assert_eq!(crate::fim_attribution::roots_generation(), 0);
        assert_ne!(
            crate::store_writers::rows_since("", 0, None)
                .expect("the record is free")
                .instance,
            instance
        );
        for dir in [&first_root, &first_store, &second_root, &second_store] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A watcher whose caller had no home for the stores publishes that
    /// state, and withdraws it when it stops.
    #[test]
    #[serial_test::serial(store_writers)]
    fn test_a_watcher_without_a_home_for_the_stores_publishes_that() {
        let watched = plain_scratch_dir("stores-unresolved");
        let roots =
            FimWatchRoots::operator(vec![watched.clone()]).with_unresolved_stores("no_home");
        assert!(roots.stores.is_empty());
        assert!(roots.store_only_roots().is_empty());
        let watcher =
            FimWatcher::start_with_roots(roots, FimConfig::default()).expect("start watcher");
        assert!(crate::store_writers::stores_unresolved());
        assert_eq!(
            crate::store_writers::stores_unresolved_reason().as_deref(),
            Some("no_home")
        );
        assert!(!crate::store_writers::is_configured());
        assert!(crate::store_writers::sensor().stores_unresolved);
        watcher.stop();
        assert!(!crate::store_writers::stores_unresolved());
        // Stores given after all replace the statement.
        assert!(!FimWatchRoots::operator(vec![watched.clone()])
            .with_unresolved_stores("no_home")
            .with_stores(Vec::new())
            .stores_unresolved
            .is_some());
        let _ = std::fs::remove_dir_all(&watched);
    }

    #[test]
    fn test_should_attempt_process_attribution_for_sensitive_or_temp_paths() {
        assert!(should_attempt_process_attribution(
            Path::new("/Users/test/.ssh/id_rsa"),
            true,
            false,
            FimEventType::Create
        ));
        assert!(should_attempt_process_attribution(
            Path::new("/tmp/suspicious-script.sh"),
            false,
            false,
            FimEventType::Modify
        ));
        assert!(!should_attempt_process_attribution(
            Path::new("/tmp/deleted-secret.txt"),
            false,
            false,
            FimEventType::Delete
        ));
        assert!(!should_attempt_process_attribution(
            Path::new("/Users/test/Documents/notes.txt"),
            false,
            false,
            FimEventType::Modify
        ));
    }

    /// A file kept for its catalog label alone (a browser's key database,
    /// `~/.kube/`) is graded as sensitive by the consumers: its writer is
    /// looked up in the kernel tables, and never probed for.
    #[test]
    fn a_labelled_file_is_looked_up_and_never_probed() {
        let store = Path::new("/home/test/.local/share/pki/nssdb/key4.db");
        assert!(!is_sensitive_path(&store.to_string_lossy()));
        for event_type in [
            FimEventType::Create,
            FimEventType::Modify,
            FimEventType::Rename,
        ] {
            assert!(should_attempt_process_attribution(
                store, false, true, event_type
            ));
            for measured in [false, true] {
                assert!(kernel_lookup_eligible(
                    store, false, true, event_type, measured
                ));
            }
        }
        assert!(!kernel_lookup_eligible(
            store,
            false,
            true,
            FimEventType::Delete,
            false
        ));
        assert!(kernel_lookup_eligible(
            store,
            false,
            true,
            FimEventType::Delete,
            true
        ));
        assert!(!may_probe_for_actor(store, false));
        assert!(may_probe_for_actor(store, true));
        assert!(may_probe_for_actor(Path::new("/tmp/x/key4.db"), false));
    }

    /// Without a measured remover (macOS outside Endpoint Security, Linux
    /// without the fanotify removal group, a Windows host without the ETW
    /// session) a non-sensitive delete is not
    /// looked up: every table left would name its writer. With it, a delete
    /// or a rename is looked up on the paths a write is.
    #[test]
    fn test_kernel_lookup_of_a_delete_needs_a_measured_remover() {
        let temp = Path::new("/tmp/wt/tests/test_app.py");
        let elsewhere = Path::new("/Users/test/Documents/notes.txt");
        let secret = Path::new("/Users/test/.ssh/id_rsa");
        assert!(!kernel_lookup_eligible(
            temp,
            false,
            false,
            FimEventType::Delete,
            false
        ));
        assert!(kernel_lookup_eligible(
            temp,
            false,
            false,
            FimEventType::Delete,
            true
        ));
        assert!(kernel_lookup_eligible(
            temp,
            false,
            false,
            FimEventType::Rename,
            true
        ));
        assert!(kernel_lookup_eligible(
            temp,
            false,
            false,
            FimEventType::Rename,
            false
        ));
        assert!(kernel_lookup_eligible(
            secret,
            true,
            false,
            FimEventType::Delete,
            true
        ));
        assert!(!kernel_lookup_eligible(
            elsewhere,
            false,
            false,
            FimEventType::Delete,
            true
        ));
        // Writes are unchanged by the remover's measurement.
        for measured in [false, true] {
            assert!(kernel_lookup_eligible(
                temp,
                false,
                false,
                FimEventType::Create,
                measured
            ));
            assert!(!kernel_lookup_eligible(
                elsewhere,
                false,
                false,
                FimEventType::Modify,
                measured
            ));
        }
    }

    /// A path's writer and its remover are looked up apart: the same path
    /// with a create and a delete pending yields two groups.
    #[test]
    fn test_backfill_candidates_split_by_attribution_kind() {
        fn event(path: &str, event_type: FimEventType) -> FimEvent {
            let ts = Utc::now();
            FimEvent {
                path: path.to_string(),
                event_type,
                timestamp: ts,
                size: None,
                hash: None,
                process_name: None,
                process_path: None,
                process_pid: None,
                writer_inferred: false,
                writer_unmeasured: false,
                parent_process_name: None,
                parent_process_path: None,
                is_sensitive: false,
                labels: vec![],
                uid: FimEvent::compute_uid(path, &event_type, &ts),
                layout_hash: None,
                last_modified: ts,
            }
        }
        let path = "/tmp/wt/tests/__init__.py";
        let candidates = vec![
            event(path, FimEventType::Delete),
            event(path, FimEventType::Modify),
            event(path, FimEventType::Create),
            event("/tmp/ps/b.txt", FimEventType::Rename),
        ];
        let split = split_by_attribution_kind(&candidates);
        assert_eq!(split.len(), 2);
        let (writer_kind, writers) = &split[0];
        assert_eq!(*writer_kind, AttributionKind::Writer);
        assert_eq!(writers.len(), 2);
        let (remover_kind, removers) = &split[1];
        assert_eq!(*remover_kind, AttributionKind::Remover);
        assert_eq!(
            removers.iter().map(|e| e.event_type).collect::<Vec<_>>(),
            vec![FimEventType::Delete, FimEventType::Rename]
        );
        assert!(split_by_attribution_kind(&candidates[1..3])
            .iter()
            .all(|(kind, _)| *kind == AttributionKind::Writer));
    }

    /// The kernel-table pass asks for the actor of a sensitive delete or
    /// rename while removers are measured, never for a sensitive write (that
    /// event has its own pass), and for a delete only as long as a removal
    /// record is kept.
    #[test]
    fn the_kernel_pass_asks_who_deleted_a_sensitive_file() {
        let secret = "/home/test/.ssh/id_rsa";
        let now = Utc::now();
        let candidate = |event_type, sensitive, age_secs, bound, measured| {
            let mut event = attribution_test_event(secret, sensitive, event_type);
            event.timestamp = now - chrono::Duration::seconds(age_secs);
            temp_backfill_candidate(&event, now, bound, measured)
        };
        for event_type in [FimEventType::Delete, FimEventType::Rename] {
            assert!(candidate(event_type, true, 1, None, true));
            assert!(!candidate(event_type, true, 1, None, false));
        }
        for event_type in [FimEventType::Create, FimEventType::Modify] {
            assert!(!candidate(event_type, true, 1, None, true));
        }
        let kept = DELETE_BACKFILL_MAX_AGE_SECS;
        assert!(candidate(FimEventType::Delete, true, kept, None, true));
        assert!(!candidate(FimEventType::Delete, true, kept + 1, None, true));
        assert!(candidate(FimEventType::Rename, true, kept + 1, None, true));
        // A platform's own bound stands (Windows).
        let bound = Some(chrono::Duration::seconds(10));
        assert!(!candidate(FimEventType::Delete, true, 11, bound, true));
        // An actor already named is not asked for again.
        let mut named = attribution_test_event(secret, true, FimEventType::Delete);
        named.process_name = Some("rm".to_string());
        assert!(!temp_backfill_candidate(&named, now, None, true));
    }

    #[test]
    fn test_should_backfill_process_attribution_only_for_sensitive_events() {
        fn event(path: &str, event_type: FimEventType, is_sensitive: bool) -> FimEvent {
            let ts = Utc::now();
            FimEvent {
                path: path.to_string(),
                event_type,
                timestamp: ts,
                size: None,
                hash: None,
                process_name: None,
                process_path: None,
                process_pid: None,
                writer_inferred: false,
                writer_unmeasured: false,
                parent_process_name: None,
                parent_process_path: None,
                is_sensitive,
                labels: vec![],
                uid: FimEvent::compute_uid(path, &event_type, &ts),
                layout_hash: None,
                last_modified: ts,
            }
        }

        assert!(should_backfill_process_attribution(&event(
            "/Users/test/.ssh/id_rsa",
            FimEventType::Modify,
            true,
        )));
        assert!(!should_backfill_process_attribution(&event(
            "/tmp/apt.data.abcdef",
            FimEventType::Modify,
            false,
        )));
        assert!(!should_backfill_process_attribution(&event(
            "/Users/test/.ssh/id_rsa",
            FimEventType::Delete,
            true,
        )));
    }

    /// After an `lsof` overran its deadline, none runs until the suspension
    /// ends: the caller gets no writer at once instead of parking.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_lsof_is_not_run_while_suspended() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("held");
        std::fs::write(&file, b"x").expect("write");
        let _held = std::fs::File::open(&file).expect("open");
        let until = Utc::now().timestamp() as u64 + 3600;
        LSOF_SUSPENDED_UNTIL.store(until, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let found = lookup_pid_for_path(&file);
        LSOF_SUSPENDED_UNTIL.store(0, Ordering::Relaxed);
        assert!(found.is_none(), "{found:?}");
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    /// An `lsof` past its deadline is killed and waited for: the caller
    /// gets no holder and no `<defunct>` child stays behind, and the
    /// overrun is noted (the suspension) before the kill. The child is a
    /// `sleep` that never answers.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_an_lsof_past_its_deadline_leaves_no_zombie() {
        let mut stuck = Command::new("sh");
        stuck.arg("-c").arg("exec sleep 30");
        let mut noted = false;
        let started = std::time::Instant::now();
        // The pid comes back with the overrun: no handshake with the child,
        // which under load may not have run a line before its deadline.
        let pid = match lsof_holders(&mut stuck, std::time::Duration::from_millis(300), || {
            noted = true
        }) {
            Err(LsofOverran { pid }) => pid,
            other => panic!("sleep 30 answered: {other:?}"),
        };
        assert!(noted, "the overrun was not noted");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let state = crate::child_reap::tests::process_state(pid);
        assert_eq!(state, None, "child {pid} left behind");
    }

    /// An `lsof` that answers in time is read as before.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_an_lsof_that_answers_names_the_holder() {
        let mut answers = Command::new("sh");
        answers.arg("-c").arg("printf 'p4242\\nccursor\\nf4\\n'");
        let not_overrun = || panic!("an lsof that answered was noted as overrun");
        assert_eq!(
            lsof_holders(
                &mut answers,
                std::time::Duration::from_secs(10),
                not_overrun
            ),
            Ok(vec![holds(4242, "cursor", false)])
        );
        let mut fails = Command::new("sh");
        fails.arg("-c").arg("printf 'p4242\\n'; exit 1");
        assert_eq!(
            lsof_holders(&mut fails, std::time::Duration::from_secs(10), not_overrun),
            Ok(Vec::new())
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn holds(pid: u32, command: &str, only_as_text: bool) -> LsofHolder {
        LsofHolder {
            pid,
            command: Some(command.to_string()),
            only_as_text,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn lsof_holders_are_read_with_how_they_hold_the_file() {
        assert_eq!(
            parse_lsof_holders("p4242\nccursor\nf4\n"),
            vec![holds(4242, "cursor", false)]
        );
        assert_eq!(
            parse_lsof_holders("p11\nctool\nftxt\np12\ncld\nf3\np13\nctool\nftxt\nf5\n"),
            vec![
                holds(11, "tool", true),
                holds(12, "ld", false),
                holds(13, "tool", false),
            ]
        );
        assert_eq!(parse_lsof_holders(""), Vec::new());
    }

    /// Who runs from a file is not named as its writer; who holds it through
    /// a descriptor is, the program itself included, and so is a program that
    /// maps a file it does not run from (a library).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_program_running_from_the_file_did_not_write_it() {
        let tool = || holds(11, "tool", true);
        let runs_it = |pid: u32| Some(pid == 11);
        assert_eq!(writer_among(vec![tool()], runs_it), None);
        assert_eq!(
            writer_among(vec![tool(), holds(12, "ld", false)], runs_it),
            Some((12, Some("ld".to_string())))
        );
        assert_eq!(
            writer_among(vec![holds(11, "tool", false)], runs_it),
            Some((11, Some("tool".to_string())))
        );
        assert_eq!(
            writer_among(vec![holds(14, "app", true)], runs_it),
            Some((14, Some("app".to_string())))
        );
        assert_eq!(
            writer_among(vec![tool()], |_| None),
            Some((11, Some("tool".to_string())))
        );
    }

    /// The program of the test below: does nothing unless it is asked to stay.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn stays_when_asked() {
        if std::env::var_os("FIM_TEST_STAYS").is_some() {
            println!("staying");
            std::thread::sleep(std::time::Duration::from_secs(120));
        }
    }

    /// The same with a real program: started from a file that was just copied,
    /// it is not its writer, and a process that holds the file open is found
    /// beside it. Needs an `lsof` that answers by field, as the lookup does:
    /// busybox's (Alpine) takes no option and lists every open file.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_program_started_from_a_new_file_is_not_its_writer() {
        let own = std::process::id().to_string();
        let answers_by_field = Command::new("lsof")
            .args(["-n", "-w", "-Fp", "-p", &own])
            .output()
            .is_ok_and(|output| output.stdout.starts_with(format!("p{own}\n").as_bytes()));
        if !answers_by_field {
            eprintln!("no lsof that answers by field here: not tested");
            return;
        }
        let named = |path: &Path| {
            writer_by_lsof(path, std::time::Duration::from_secs(20), || {})
                .expect("lsof answers")
                .map(|(pid, _)| pid)
        };
        let dir = tempfile::tempdir().expect("tempdir");
        // A copy of this program: macOS ends a copy of one of its own.
        let tool = dir.path().join("sitecheck");
        std::fs::copy(std::env::current_exe().expect("image"), &tool).expect("copy");
        let mut running = Command::new(&tool)
            .args(["--exact", "fim::tests::stays_when_asked", "--nocapture"])
            .env("FIM_TEST_STAYS", "1")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start");
        let mut told = std::io::BufReader::new(running.stdout.take().expect("stdout"));
        let mut line = String::new();
        while !line.contains("staying") {
            line.clear();
            let read = std::io::BufRead::read_line(&mut told, &mut line).expect("read");
            assert_ne!(read, 0, "the copied program ended");
        }
        let writer = named(&tool);
        let still_runs = running.try_wait().expect("state").is_none();
        let mut holding = Command::new("sh")
            .arg("-c")
            .arg("exec 3<\"$1\"; echo held; exec sleep 60")
            .arg("sh")
            .arg(&tool)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start");
        let mut said = [0_u8; 5];
        std::io::Read::read_exact(holding.stdout.as_mut().expect("stdout"), &mut said)
            .expect("held");
        let holder = named(&tool);
        let held_by = holding.id();
        for child in [&mut running, &mut holding] {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(still_runs, "the copied program did not run");
        assert_eq!(writer, None);
        assert_eq!(holder, Some(held_by));
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn test_negative_attribution_cache_hit_and_positive_overwrite() {
        clear_attribution_cache();
        let path = "/Users/test/Library/Keychains/login.keychain-db";

        cache_attribution_miss(path);
        assert_eq!(lookup_cache(path), Some((None, None, false)));

        cache_attribution(
            path,
            &Some("securityd".to_string()),
            &Some("/usr/sbin/securityd".to_string()),
            false,
        );
        let hit = lookup_cache(path).expect("positive cache hit");
        assert_eq!(hit.0.as_deref(), Some("securityd"));
        assert_eq!(hit.1.as_deref(), Some("/usr/sbin/securityd"));
        assert!(!hit.2);
        clear_attribution_cache();
    }

    /// A holder found by a directory probe stays inferred through the cache
    /// and onto the event it fills, and a measured writer
    /// already on an event keeps its provenance.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn inferred_writer_survives_the_cache_and_the_backfill() {
        clear_attribution_cache();
        let dir = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Profile 1\Sync Data";
        cache_attribution(
            dir,
            &Some("powershell.exe".to_string()),
            &Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
            true,
        );
        let (name, path, inferred) = lookup_cache(dir).expect("cached");
        assert!(inferred);

        let store = FimEventStore::new();
        let event_by_uid = |uid: &str| {
            store
                .get_all_events()
                .into_iter()
                .find(|event| event.uid == uid)
        };
        let unattributed = attribution_test_event(dir, true, FimEventType::Modify);
        let uid = unattributed.uid.clone();
        store.insert(unattributed);
        store.update_process_attribution(&uid, name.clone(), path.clone(), None, inferred);
        let filled = event_by_uid(&uid).expect("event");
        assert!(filled.writer_inferred);
        assert_eq!(filled.process_name.as_deref(), Some("powershell.exe"));

        let mut measured = attribution_test_event(dir, true, FimEventType::Modify);
        measured.uid = "measured".to_string();
        measured.process_name = Some("chrome.exe".to_string());
        measured.process_path =
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string());
        store.insert(measured);
        store.update_process_attribution("measured", name, path, None, true);
        let kept = event_by_uid("measured").expect("event");
        assert!(!kept.writer_inferred);
        assert_eq!(kept.process_name.as_deref(), Some("chrome.exe"));
        clear_attribution_cache();
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn test_group_backfill_candidates_dedupes_path_and_keeps_recency_order() {
        fn event(path: &str, secs_ago: i64) -> FimEvent {
            let ts = Utc::now() - chrono::Duration::seconds(secs_ago);
            FimEvent {
                path: path.to_string(),
                event_type: FimEventType::Modify,
                timestamp: ts,
                size: None,
                hash: None,
                process_name: None,
                process_path: None,
                process_pid: None,
                writer_inferred: false,
                writer_unmeasured: false,
                parent_process_name: None,
                parent_process_path: None,
                is_sensitive: true,
                labels: vec![],
                uid: FimEvent::compute_uid(path, &FimEventType::Modify, &ts),
                layout_hash: None,
                last_modified: ts,
            }
        }

        let keychain = "/Users/test/Library/Keychains/login.keychain-db";
        let ssh = "/Users/test/.ssh/id_rsa";
        // Candidates arrive newest-first (as the store selector returns them).
        let candidates = vec![
            event(keychain, 0),
            event(keychain, 1),
            event(ssh, 2),
            event(keychain, 3),
        ];

        let (path_order, uids_by_path) = group_backfill_candidates_by_path(&candidates);
        assert_eq!(path_order, vec![keychain.to_string(), ssh.to_string()]);
        assert_eq!(uids_by_path.get(keychain).map(|v| v.len()), Some(3));
        assert_eq!(uids_by_path.get(ssh).map(|v| v.len()), Some(1));
        assert_eq!(FIM_BACKFILL_TIER3_PROBE_LIMIT, 4);
    }
}

/// The layout hash scope: which writes outside the sensitive set the monitor
/// hashes with their writer's image ([`FimLayoutHashScope`]), and how the
/// measurement runs.
#[cfg(test)]
mod layout_hash_tests {
    use super::*;
    use crate::burn_engine::test_bundles::{bundle, Bundle, Signed};
    use std::fs;
    use std::time::{Duration, Instant};

    thread_local! {
        /// Directories a test on this thread created on disk and takes as
        /// Windows roots (lowercase, `/` separators): the scope's temp root
        /// needs one, and off Windows no real file has a drive or UNC root.
        static DECLARED_WINDOWS_ROOTS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// `path` lies in a directory a test on this thread declared a Windows
    /// root ([`has_windows_path_root`]).
    pub(super) fn is_declared_windows_root(path: &str) -> bool {
        DECLARED_WINDOWS_ROOTS.with(|roots| {
            roots
                .borrow()
                .iter()
                .any(|root| path == root || path.starts_with(&format!("{root}/")))
        })
    }

    /// The WiX Burn layout as the detector params describe it.
    fn burn_scope(max_bytes: u64) -> FimLayoutHashScope {
        FimLayoutHashScope {
            folder_prefix: "{".to_string(),
            folder_suffix: "}".to_string(),
            engine_directories: vec![".be".to_string(), ".cr".to_string()],
            executable_extensions: vec![".exe".to_string(), ".ps1".to_string()],
            temp_root_markers: vec![
                "/appdata/local/temp/".to_string(),
                "/windows/temp/".to_string(),
            ],
            max_bytes,
            looks: 12,
            look_interval_ms: 800,
            max_patched_bytes: 24,
        }
    }

    const GUID: &str = "{76826394-CFF1-43D4-BFEE-E57D554D4E7A}";

    #[test]
    fn the_scope_names_an_executable_in_an_engine_directory_of_a_windows_temp_layout() {
        let scope = burn_scope(1 << 20);
        for path in [
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.cr\\python-3.12.7-amd64.exe"),
            format!("C:\\Users\\u\\AppData/Local\\Temp\\{GUID}\\.be\\setup.EXE"),
            format!("C:\\Windows\\Temp\\{GUID}\\.cr\\sub\\setup.exe"),
            // A profile on a share, and the long-path form.
            format!("\\\\server\\profiles\\u\\AppData\\Local\\Temp\\{GUID}\\.cr\\setup.exe"),
            format!("\\\\?\\C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.cr\\setup.exe"),
        ] {
            assert!(scope.matches(&path), "{path}");
        }
        for path in [
            // No such layout off Windows: a temp root of another platform.
            format!("/tmp/{GUID}/.cr/setup.exe"),
            format!("/private/var/folders/ab/cdef/T/{GUID}/.cr/setup.exe"),
            format!("/var/tmp/{GUID}/.be/setup.exe"),
            // Nor below a POSIX directory that ends like a Windows temp root.
            format!("/tmp/x/AppData/Local/Temp/{GUID}/.cr/setup.exe"),
            format!("/private/tmp/x/AppData/Local/Temp/{GUID}/.cr/setup.exe"),
            format!("/home/u/AppData/Local/Temp/{GUID}/.be/setup.exe"),
            format!("/tmp/x/Windows/Temp/{GUID}/.cr/setup.exe"),
            format!("/private/var/folders/ab/cdef/T/x/AppData/Local/Temp/{GUID}/.cr/setup.exe"),
            format!("AppData\\Local\\Temp\\{GUID}\\.cr\\setup.exe"),
            // The folder is not directly in the temp root.
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\stage\\{GUID}\\.cr\\a.exe"),
            // The bootstrapper application directory is not an engine directory.
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.ba\\wixstdba.exe"),
            // Not an executable.
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.cr\\version.dll"),
            // Not a layout folder: no braces, not a GUID.
            "C:\\Users\\u\\AppData\\Local\\Temp\\76826394-CFF1-43D4-BFEE-E57D554D4E7A\\.cr\\a.exe"
                .to_string(),
            "C:\\Users\\u\\AppData\\Local\\Temp\\{evil}\\.cr\\a.exe".to_string(),
            // Not under a temp root.
            format!("C:\\Users\\u\\Downloads\\{GUID}\\.cr\\a.exe"),
            // The engine directory itself, and a file directly in the folder.
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.cr"),
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\setup.exe"),
            // An extension alone is not a file name.
            format!("C:\\Users\\u\\AppData\\Local\\Temp\\{GUID}\\.cr\\.exe"),
        ] {
            assert!(!scope.matches(&path), "{path}");
        }
        // An incomplete scope matches nothing.
        let path = format!("C:\\Windows\\Temp\\{GUID}\\.cr\\setup.exe");
        assert!(scope.matches(&path));
        assert!(!burn_scope(0).matches(&path));
        assert!(!FimLayoutHashScope::default().matches(&path));
        for incomplete in [
            FimLayoutHashScope {
                temp_root_markers: Vec::new(),
                ..burn_scope(1 << 20)
            },
            FimLayoutHashScope {
                looks: 0,
                ..burn_scope(1 << 20)
            },
            FimLayoutHashScope {
                look_interval_ms: 0,
                ..burn_scope(1 << 20)
            },
        ] {
            assert!(!incomplete.matches(&path), "{incomplete:?}");
        }
    }

    #[test]
    fn a_bounded_hash_is_the_file_hash_or_unmeasured() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("image.exe");
        let content = vec![7u8; 200_000];
        fs::write(&file, &content).expect("write");
        let expected = blake3::hash(&content).to_hex().to_string();
        assert_eq!(
            hash_file_bounded(&file, 200_000).as_deref(),
            Some(expected.as_str())
        );
        // Over the bound: unmeasured, never a hash of part of it.
        assert_eq!(hash_file_bounded(&file, 199_999), None);
        assert_eq!(
            hash_file_bounded(&dir.path().join("gone.exe"), 1 << 20),
            None
        );
    }

    /// The writer's image is read once while it is unchanged, and read again
    /// when its size or its modification time changes. Once it
    /// cannot be read any more, the last read stands for it, for `recent`
    /// only.
    #[test]
    fn a_changed_writer_image_is_hashed_again() {
        let dir = tempfile::tempdir().expect("temp dir");
        let image = dir.path().join("bundle.exe");
        let path = image.to_string_lossy().to_string();
        let hash_of = |content: &[u8]| blake3::hash(content).to_hex().to_string();
        let recent = Duration::from_secs(10);
        let now = Instant::now();

        fs::write(&image, b"MZ the first image").expect("write");
        assert_eq!(
            writer_image_hash(&path, 1 << 20, now, recent),
            Some(hash_of(b"MZ the first image"))
        );
        // Another size.
        fs::write(&image, b"MZ another, longer image").expect("write");
        assert_eq!(
            writer_image_hash(&path, 1 << 20, now, recent),
            Some(hash_of(b"MZ another, longer image"))
        );
        // The same size, modified later.
        fs::write(&image, b"MZ another, longEr image").expect("write");
        let later = std::time::SystemTime::now() + Duration::from_secs(120);
        fs::File::options()
            .write(true)
            .open(&image)
            .and_then(|file| file.set_modified(later))
            .expect("set the modification time");
        assert_eq!(
            writer_image_hash(&path, 1 << 20, now, recent),
            Some(hash_of(b"MZ another, longEr image"))
        );
        // Over the bound: unmeasured, whatever was read before.
        assert_eq!(writer_image_hash(&path, 4, now, recent), None);
        // Gone: the last read, while it is recent and within the bound.
        fs::remove_file(&image).expect("remove");
        assert_eq!(
            writer_image_hash(&path, 1 << 20, now + Duration::from_secs(9), recent),
            Some(hash_of(b"MZ another, longEr image"))
        );
        assert_eq!(
            writer_image_hash(&path.to_ascii_uppercase(), 1 << 20, now, recent),
            Some(hash_of(b"MZ another, longEr image")),
            "the key folds case and separators, as Windows paths do"
        );
        assert_eq!(
            writer_image_hash(&path, 1 << 20, now + Duration::from_secs(11), recent),
            None,
            "a read older than `recent` does not stand for a file gone"
        );
        assert_eq!(writer_image_hash(&path, 4, now, recent), None);
        // A file never read is unmeasured once gone.
        let never = dir
            .path()
            .join("never-read.exe")
            .to_string_lossy()
            .to_string();
        assert_eq!(writer_image_hash(&never, 1 << 20, now, recent), None);
    }

    fn hash_of(content: &[u8]) -> String {
        blake3::hash(content).to_hex().to_string()
    }

    fn signed_bundle() -> Bundle {
        bundle(false, Signed::EngineThenBundle)
    }

    /// The count for a write holding `copy` whose writer's image holds
    /// `image`, both hashed as they are.
    fn count_of(copy: &[u8], image: &[u8], limit: u64) -> Option<u64> {
        let dir = tempfile::tempdir().expect("temp dir");
        let image_path = dir.path().join("image.exe");
        fs::write(&image_path, image).expect("image");
        engine_copy_rewritten_bytes(&hash_of(copy), &image_path, &hash_of(image), 1 << 30, limit)
    }

    /// The engine copy a bundle makes of itself has a count: the bytes Burn
    /// put back that differ from the bundle's, at most 24 of them.
    #[test]
    fn a_bundle_engine_copy_is_counted() {
        for pe32_plus in [false, true] {
            for (signed, rewrites) in [
                (Signed::EngineThenBundle, true),
                (Signed::EngineOnly, true),
                (Signed::Never, false),
            ] {
                let bundle = bundle(pe32_plus, signed);
                let rewritten = bundle.rewritten();
                assert_eq!(rewritten > 0, rewrites, "{signed:?}");
                assert!(rewritten <= 24, "{signed:?}");
                let count = |limit| count_of(&bundle.engine, &bundle.image, limit);
                assert_eq!(count(24), Some(rewritten), "{signed:?}");
                assert_eq!(count(rewritten), Some(rewritten), "{signed:?}");
                if rewrites {
                    assert_eq!(count(rewritten - 1), None, "over the scope's bound");
                }
            }
        }
    }

    /// Anything but that copy has none, however few bytes of it differ from
    /// the image's.
    #[test]
    fn a_write_that_is_not_the_engine_copy_has_no_count() {
        let signed = signed_bundle();
        let (engine, image) = (&signed.engine, &signed.image);
        let entry_point_at = signed.optional_at + 16;
        let checksum_at = signed.optional_at + 64;
        let burn_fields_at = signed.burn_at + 28;
        let with = |copy: &[u8], at: usize, bytes: &[u8]| {
            let mut other = copy.to_vec();
            other[at..at + bytes.len()].copy_from_slice(bytes);
            other
        };
        // As the bundle holds it: that field of the copy was not put back.
        let as_in_the_bundle = |at: usize, len: usize| with(engine, at, &image[at..at + len]);
        let first_bytes = &image[..engine.len()];
        for (what, copy) in [
            (
                "the entry point moved",
                with(engine, entry_point_at, &[0x45, 0x23, 0x01, 0x00]),
            ),
            (
                "one byte changed in the code",
                with(engine, 5_000, &[!engine[5_000]]),
            ),
            (
                "the last byte changed",
                with(engine, engine.len() - 1, &[!engine[engine.len() - 1]]),
            ),
            (
                "the bundle's first bytes, a name in them replaced",
                with(first_bytes, 5_000, b"..\\..\\a.dll\0"),
            ),
            (
                "the bundle's first bytes, nothing put back",
                first_bytes.to_vec(),
            ),
            (
                "the checksum not put back",
                as_in_the_bundle(checksum_at, 4),
            ),
            ("another checksum", with(engine, checksum_at, &[1, 2, 3, 4])),
            (
                "the certificate entry's offset not put back",
                as_in_the_bundle(signed.certificate_at, 4),
            ),
            (
                "the certificate entry's size not put back",
                as_in_the_bundle(signed.certificate_at + 4, 4),
            ),
            (
                "the kept checksum not cleared",
                as_in_the_bundle(burn_fields_at, 4),
            ),
            (
                "the kept offset not cleared",
                as_in_the_bundle(burn_fields_at + 4, 4),
            ),
            (
                "the kept size not cleared",
                as_in_the_bundle(burn_fields_at + 8, 4),
            ),
            ("one byte short", engine[..engine.len() - 1].to_vec()),
            (
                "one byte long",
                [engine.as_slice(), &image[engine.len()..engine.len() + 1]].concat(),
            ),
            (
                "21 bytes of another content",
                b"<script src=//x.co/a>".to_vec(),
            ),
            ("the bundle's first 21 bytes", image[..21].to_vec()),
            ("nothing", Vec::new()),
            (
                "the whole bundle, one byte changed",
                with(image, 5_000, &[!image[5_000]]),
            ),
            (
                "the bundle and more",
                [image.as_slice(), b"a payload"].concat(),
            ),
        ] {
            assert_eq!(count_of(&copy, image, 24), None, "{what}");
            assert_eq!(count_of(&copy, image, u64::MAX), None, "{what}, no bound");
        }

        // An engine never signed on its own is the bundle's exact first bytes.
        let never = bundle(false, Signed::Never);
        assert_eq!(count_of(&never.engine, &never.image, 0), Some(0));
        for (what, copy) in [
            (
                "one byte changed",
                with(&never.engine, 5_000, &[!never.engine[5_000]]),
            ),
            (
                "a checksum",
                with(&never.engine, checksum_at, &[1, 2, 3, 4]),
            ),
            (
                "one byte short",
                never.engine[..never.engine.len() - 1].to_vec(),
            ),
            (
                "one byte long",
                never.image[..never.engine.len() + 1].to_vec(),
            ),
        ] {
            assert_eq!(
                count_of(&copy, &never.image, 24),
                None,
                "never signed: {what}"
            );
        }

        // The first bytes of a program that is no bundle.
        let program: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(count_of(&program[..200_000], &program, 24), None);
        assert_eq!(count_of(&program[..21], &program, 24), None);
    }

    /// A count is about the two contents the event reports, read within the
    /// bound.
    #[test]
    fn a_count_is_of_the_two_hashed_contents() {
        let dir = tempfile::tempdir().expect("temp dir");
        let image_path = dir.path().join("image.exe");
        let Bundle { image, engine, .. } = signed_bundle();
        let expected = Some(signed_bundle().rewritten());
        let count = |copy_hash: &str, image_hash: &str, max_bytes: u64| {
            engine_copy_rewritten_bytes(copy_hash, &image_path, image_hash, max_bytes, 24)
        };
        let (engine_hash, image_hash) = (hash_of(&engine), hash_of(&image));
        fs::write(&image_path, &image).expect("image");
        assert_eq!(
            count(&engine_hash, &image_hash, image.len() as u64),
            expected
        );
        // Over the read bound, by the image's length.
        assert_eq!(
            count(&engine_hash, &image_hash, image.len() as u64 - 1),
            None
        );
        // Another content than the one the event reports, on either side.
        assert_eq!(count(&hash_of(b"another"), &image_hash, 1 << 30), None);
        assert_eq!(count(&engine_hash, &hash_of(b"another"), 1 << 30), None);
        // The image replaced since it was hashed by one with the same engine.
        let replaced = [image.as_slice(), b"another container"].concat();
        fs::write(&image_path, &replaced).expect("image");
        assert_eq!(count(&engine_hash, &image_hash, 1 << 30), None);
        assert_eq!(count(&engine_hash, &hash_of(&replaced), 1 << 30), expected);
        // The image gone.
        fs::write(&image_path, &image).expect("image");
        fs::remove_file(&image_path).expect("remove");
        assert_eq!(count(&engine_hash, &image_hash, 1 << 30), None);
    }

    /// A comparison that gave no count (the image gone, or rewritten since it
    /// was hashed) is not kept as an answer: the next event of the same two
    /// contents compares them, and one that gave a count serves for `recent`,
    /// also once the image is gone.
    #[test]
    fn a_comparison_without_a_count_is_not_remembered() {
        let dir = tempfile::tempdir().expect("temp dir");
        let image_path = dir.path().join("image.exe");
        let bundle = signed_bundle();
        let expected = Some(bundle.rewritten());
        let recent = Duration::from_secs(10);
        let start = Instant::now();
        let compare = |at: Instant, limit: u64| {
            engine_copy_comparison(
                &hash_of(&bundle.engine),
                &image_path.to_string_lossy(),
                &hash_of(&bundle.image),
                1 << 30,
                limit,
                at,
                recent,
            )
        };
        assert_eq!(compare(start, 24), None, "the image is not there");
        fs::write(&image_path, b"a payload").expect("image");
        assert_eq!(
            compare(start, 24),
            None,
            "another content than the hashed one"
        );
        fs::write(&image_path, &bundle.image).expect("image");
        assert_eq!(compare(start, 24), expected);
        assert_eq!(compare(start, 1), None, "the bound holds for a kept count");
        fs::remove_file(&image_path).expect("remove");
        assert_eq!(compare(start + Duration::from_secs(9), 24), expected);
        assert_eq!(compare(start + Duration::from_secs(11), 24), None);
    }

    /// A count is of one write and of one image: a copy of the same bundle
    /// with a byte changed does not take the count of the genuine one
    /// compared just before it, and an image replaced at the same path does
    /// not take the count of the one it replaced.
    #[test]
    fn a_kept_count_is_not_another_write_or_image_s() {
        let dir = tempfile::tempdir().expect("temp dir");
        let bundle_one = signed_bundle();
        let bundle_two = bundle(true, Signed::EngineThenBundle);
        let image = dir.path().join("bundle.exe");
        let mut changed_bytes = bundle_one.engine.clone();
        let middle = changed_bytes.len() / 2;
        changed_bytes[middle] ^= 1;
        fs::write(&image, &bundle_one.image).expect("image");
        let (hash_one, hash_two) = (hash_of(&bundle_one.image), hash_of(&bundle_two.image));
        assert_ne!(hash_one, hash_two);
        let now = Instant::now();
        let compare = |copy_hash: &str, image_hash: &str| {
            engine_copy_comparison(
                copy_hash,
                &image.to_string_lossy(),
                image_hash,
                1 << 30,
                24,
                now,
                Duration::from_secs(9),
            )
        };
        let engine_hash = hash_of(&bundle_one.engine);
        assert_eq!(
            compare(&engine_hash, &hash_one),
            Some(bundle_one.rewritten())
        );
        assert_eq!(compare(&hash_of(&changed_bytes), &hash_one), None);
        fs::write(&image, &bundle_two.image).expect("other image");
        assert_eq!(compare(&engine_hash, &hash_two), None);
    }

    /// An image rewritten in place while it is read: a copy that holds one
    /// version's header values and the other version's bytes is no image's
    /// engine copy, whichever moment each part was read at.
    #[test]
    fn an_image_rewritten_during_the_read_gives_no_count() {
        use std::io::{Seek, SeekFrom, Write};
        use std::sync::atomic::{AtomicBool, Ordering};

        let bundle = signed_bundle();
        let dir = tempfile::tempdir().expect("temp dir");
        let image_path = dir.path().join("image.exe");
        // Two images that differ only in the checksum the Burn header keeps.
        // The copy has the first one's checksum put back, and the event says
        // the image was the second one.
        let kept_checksum_at = bundle.burn_at + 28;
        let mut other_image = bundle.image.clone();
        other_image[kept_checksum_at..kept_checksum_at + 4]
            .copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        fs::write(&image_path, &bundle.image).expect("image");
        let (copy_hash, other_hash) = (hash_of(&bundle.engine), hash_of(&other_image));

        let stop = AtomicBool::new(false);
        let accepted = std::thread::scope(|threads| {
            threads.spawn(|| {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .open(&image_path)
                    .expect("image");
                let mut writes = 0u32;
                while !stop.load(Ordering::SeqCst) {
                    for version in [&other_image, &bundle.image] {
                        file.seek(SeekFrom::Start(kept_checksum_at as u64))
                            .expect("seek");
                        file.write_all(&version[kept_checksum_at..kept_checksum_at + 4])
                            .expect("write");
                        // Another delay each time, so the writes fall at every
                        // point of a read.
                        for _ in 0..writes % 4_000 {
                            std::hint::spin_loop();
                        }
                        writes = writes.wrapping_add(1);
                    }
                }
            });
            let accepted = (0..READS_DURING_THE_REWRITE)
                .filter(|_| {
                    engine_copy_rewritten_bytes(&copy_hash, &image_path, &other_hash, 1 << 30, 24)
                        .is_some()
                })
                .count();
            stop.store(true, Ordering::SeqCst);
            accepted
        });
        assert_eq!(accepted, 0);
    }

    /// Enough reads for the two moments of one to fall on either side of a
    /// write many times over.
    const READS_DURING_THE_REWRITE: usize = 3_000;

    /// The measurement lasts the scope's own looks, and at least two look
    /// intervals past the last attribution retry.
    #[test]
    fn the_budget_outlasts_the_attribution_schedule() {
        let last_retry = FIM_ATTRIBUTION_RETRY_DELAYS_MS
            .iter()
            .copied()
            .max()
            .unwrap();
        let scope = burn_scope(1 << 20);
        assert_eq!(
            layout_hash_budget(&scope),
            Duration::from_millis(FIM_HASH_QUIET_DELAY_MS + 12 * 800)
        );
        let short = FimLayoutHashScope {
            looks: 1,
            ..burn_scope(1 << 20)
        };
        assert_eq!(
            layout_hash_budget(&short),
            Duration::from_millis(last_retry + 2 * 800)
        );
        for scope in [scope, short] {
            assert!(
                layout_hash_budget(&scope)
                    >= Duration::from_millis(last_retry + 2 * scope.look_interval_ms)
            );
        }
    }

    /// A layout on disk whose paths have the scope's shape: the copy in a
    /// clean room and the image it was copied from, with the same content.
    struct Layout {
        _dir: tempfile::TempDir,
        copy: PathBuf,
        image: PathBuf,
        content_hash: String,
    }

    fn layout_on_disk() -> Layout {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().canonicalize().expect("canonical temp dir");
        // The layout's root stands for a drive: the scope reads a temp root
        // only on a Windows path.
        let declared = root
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        DECLARED_WINDOWS_ROOTS.with(|roots| roots.borrow_mut().push(declared));
        let temp = root.join("AppData").join("Local").join("Temp");
        let content = b"MZ the bundle's own image".to_vec();
        let image = temp.join("download").join("bundle.exe");
        fs::create_dir_all(image.parent().unwrap()).expect("download directory");
        fs::write(&image, &content).expect("write image");
        let copy = temp.join(GUID).join(".cr").join("bundle.exe");
        fs::create_dir_all(copy.parent().unwrap()).expect("layout");
        fs::write(&copy, &content).expect("write copy");
        Layout {
            _dir: dir,
            copy,
            image,
            content_hash: blake3::hash(&content).to_hex().to_string(),
        }
    }

    fn create_event(path: &Path) -> FimEvent {
        let ts = Utc::now();
        let path = path.to_string_lossy().to_string();
        FimEvent {
            uid: FimEvent::compute_uid(&path, &FimEventType::Create, &ts),
            path,
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(0),
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            layout_hash: None,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            last_modified: ts,
        }
    }

    /// Runs the looks of one layout write as the worker schedules them, with
    /// `before_look` called before each one. Returns the times of the looks,
    /// from the moment the event was handled.
    fn run_looks(
        store: &FimEventStore,
        mut work: FimHashWorkItem,
        handled_at: Instant,
        mut before_look: impl FnMut(Duration),
    ) -> Vec<Duration> {
        let mut looks = Vec::new();
        loop {
            let now = work.ready_at;
            let since = now.duration_since(handled_at);
            before_look(since);
            looks.push(since);
            match process_fim_layout_hash_work_item(store, work, now) {
                Some(again) => work = again,
                None => return looks,
            }
            assert!(looks.len() < 1_000, "the looks never end");
        }
    }

    /// The writer of a layout write is often named seconds after the write.
    /// A writer that only the last attribution retry names is still hashed:
    /// the looks go on past that retry, whatever the scope's own budget.
    #[test]
    fn a_writer_named_by_the_last_attribution_retry_is_still_hashed() {
        let layout = layout_on_disk();
        // A scope whose own looks end long before the attribution schedule.
        let scope = FimLayoutHashScope {
            looks: 1,
            ..burn_scope(1 << 20)
        };
        let last_retry = Duration::from_millis(
            FIM_ATTRIBUTION_RETRY_DELAYS_MS
                .iter()
                .copied()
                .max()
                .unwrap(),
        );
        let store = FimEventStore::new();
        let mut event = create_event(&layout.copy);
        let handled_at = Instant::now();
        let work =
            fim_layout_hash_work_item_for_event(&mut event, &scope, handled_at).expect("in scope");
        let uid = event.uid.clone();
        let pending_until = event
            .layout_hash
            .as_ref()
            .and_then(|measurement| measurement.pending_until)
            .expect("marked as being measured");
        assert_eq!(
            pending_until,
            event.timestamp + chrono::Duration::from_std(layout_hash_budget(&scope)).unwrap()
        );
        store.insert(event);

        let image = layout.image.to_string_lossy().to_string();
        let mut named = false;
        let looks = run_looks(&store, work, handled_at, |since| {
            if !named && since >= last_retry {
                // What the attribution worker's last retry does.
                store.update_process_attribution(
                    &uid,
                    Some("bundle.exe".to_string()),
                    Some(image.clone()),
                    Some(4242),
                    false,
                );
                named = true;
            }
        });
        assert!(named, "no look came after the last retry: {looks:?}");
        let measured = store.events_by_uids(std::slice::from_ref(&uid)).remove(0);
        let measurement = measured.layout_hash.expect("in scope");
        assert_eq!(measured.hash.as_deref(), Some(layout.content_hash.as_str()));
        assert_eq!(
            measurement.writer_image_hash.as_deref(),
            Some(layout.content_hash.as_str())
        );
        assert_eq!(measurement.pending_until, None, "the measurement is over");
        assert!(*looks.last().unwrap() <= layout_hash_budget(&scope));
    }

    /// A writer never named, and a copy gone before a look: the measurement
    /// ends, and what was not hashed is unmeasured.
    #[test]
    fn a_measurement_ends_unmeasured_when_the_writer_or_the_copy_is_missing() {
        let scope = burn_scope(1 << 20);

        // The writer is never named: the content hash alone, at the budget's end.
        let layout = layout_on_disk();
        let store = FimEventStore::new();
        let mut event = create_event(&layout.copy);
        let handled_at = Instant::now();
        let work =
            fim_layout_hash_work_item_for_event(&mut event, &scope, handled_at).expect("in scope");
        let uid = event.uid.clone();
        store.insert(event);
        let looks = run_looks(&store, work, handled_at, |_| {});
        let measured = store.events_by_uids(std::slice::from_ref(&uid)).remove(0);
        let measurement = measured.layout_hash.expect("in scope");
        assert_eq!(measured.hash.as_deref(), Some(layout.content_hash.as_str()));
        assert_eq!(measurement.writer_image_hash, None);
        assert_eq!(measurement.pending_until, None);
        assert!(looks.len() > 2 && *looks.last().unwrap() <= layout_hash_budget(&scope));

        // The copy is gone at the first look: over at once, nothing hashed.
        let layout = layout_on_disk();
        let store = FimEventStore::new();
        let mut event = create_event(&layout.copy);
        event.process_path = Some(layout.image.to_string_lossy().to_string());
        let handled_at = Instant::now();
        let work =
            fim_layout_hash_work_item_for_event(&mut event, &scope, handled_at).expect("in scope");
        let uid = event.uid.clone();
        store.insert(event);
        fs::remove_file(&layout.copy).expect("remove the copy");
        let looks = run_looks(&store, work, handled_at, |_| {});
        let measured = store.events_by_uids(std::slice::from_ref(&uid)).remove(0);
        let measurement = measured.layout_hash.expect("in scope");
        assert_eq!(looks.len(), 1);
        assert!(measured.hash.is_none() && measurement.writer_image_hash.is_none());
        assert_eq!(measurement.pending_until, None);

        // Out of scope, sensitive, or a delete: no measurement at all.
        let layout = layout_on_disk();
        let mut outside = create_event(&layout.image);
        assert!(fim_layout_hash_work_item_for_event(&mut outside, &scope, handled_at).is_none());
        assert!(outside.layout_hash.is_none());
        let mut sensitive = create_event(&layout.copy);
        sensitive.is_sensitive = true;
        assert!(fim_layout_hash_work_item_for_event(&mut sensitive, &scope, handled_at).is_none());
        let mut delete = create_event(&layout.copy);
        delete.event_type = FimEventType::Delete;
        assert!(fim_layout_hash_work_item_for_event(&mut delete, &scope, handled_at).is_none());
        assert!(sensitive.layout_hash.is_none() && delete.layout_hash.is_none());
    }

    /// A layout on disk with the bundle's image and its engine
    /// copy in the clean room (`.cr`), and the path of the engine's copy in
    /// the working folder (`.be`, not written yet).
    struct BundleLayout {
        _dir: tempfile::TempDir,
        image: PathBuf,
        clean_room: PathBuf,
        working: PathBuf,
        bundle: Bundle,
    }

    fn bundle_layout_on_disk(signed: Signed) -> BundleLayout {
        let layout = layout_on_disk();
        let bundle = bundle(false, signed);
        fs::write(&layout.image, &bundle.image).expect("write image");
        fs::write(&layout.copy, &bundle.engine).expect("write the clean-room copy");
        let temp = layout
            .copy
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let working = temp
            .join("{0F6C5E7B-3B1D-4C59-9A4E-2B568D648A83}")
            .join(".be")
            .join("bundle.exe");
        fs::create_dir_all(working.parent().unwrap()).expect("working folder");
        BundleLayout {
            _dir: layout._dir,
            image: layout.image,
            clean_room: layout.copy,
            working,
            bundle,
        }
    }

    /// Queue the measurement of `event`, a write in `scope`, handled at
    /// `handled_at`, and put it in the store: its uid and its work.
    fn handled(
        store: &FimEventStore,
        mut event: FimEvent,
        scope: &FimLayoutHashScope,
        handled_at: Instant,
    ) -> (String, FimHashWorkItem) {
        let work =
            fim_layout_hash_work_item_for_event(&mut event, scope, handled_at).expect("in scope");
        let uid = event.uid.clone();
        store.insert(event);
        (uid, work)
    }

    fn measurement_of(
        store: &FimEventStore,
        uid: &str,
    ) -> (Option<String>, crate::fim_events::LayoutHashMeasurement) {
        let event = store.events_by_uids(&[uid.to_string()]).remove(0);
        (event.hash, event.layout_hash.expect("in scope"))
    }

    /// The bundle's engine copy in its clean room: the monitor reports both
    /// hashes, and the count of the rewritten bytes, when both files are
    /// there at the first look. Another content in its place, or a count over
    /// the scope's bound: the two hashes alone.
    #[test]
    fn a_bundle_engine_copy_is_reported_with_its_rewritten_bytes() {
        let rewritten = signed_bundle().rewritten();
        for (what, signed, change_at, limit, expected) in [
            (
                "the copy",
                Signed::EngineThenBundle,
                None,
                24,
                Some(rewritten),
            ),
            (
                "the copy, at the bound",
                Signed::EngineThenBundle,
                None,
                rewritten,
                Some(rewritten),
            ),
            (
                "the copy, over the bound",
                Signed::EngineThenBundle,
                None,
                rewritten - 1,
                None,
            ),
            ("an engine never signed", Signed::Never, None, 24, Some(0)),
            ("the whole bundle", Signed::BundleOnly, None, 0, Some(0)),
            (
                "another entry point",
                Signed::EngineThenBundle,
                Some(0xf0 + 24 + 16),
                24,
                None,
            ),
            ("another name in it", Signed::Never, Some(9_000), 24, None),
            (
                "the whole bundle, changed",
                Signed::BundleOnly,
                Some(9_000),
                24,
                None,
            ),
        ] {
            let scope = FimLayoutHashScope {
                max_patched_bytes: limit,
                ..burn_scope(1 << 20)
            };
            let layout = bundle_layout_on_disk(signed);
            let mut written = layout.bundle.engine.clone();
            if let Some(at) = change_at {
                written[at] ^= 0x55;
                fs::write(&layout.clean_room, &written).expect("another content");
            }
            let store = FimEventStore::new();
            let mut event = create_event(&layout.clean_room);
            event.size = Some(written.len() as u64);
            event.process_path = Some(layout.image.to_string_lossy().to_string());
            let handled_at = Instant::now();
            let (uid, work) = handled(&store, event, &scope, handled_at);
            let after_the_first_look = std::cell::OnceCell::new();
            run_looks(&store, work, handled_at, |since| {
                if since > Duration::from_millis(FIM_HASH_QUIET_DELAY_MS) {
                    after_the_first_look.get_or_init(|| {
                        let (hash, mut measurement) = measurement_of(&store, &uid);
                        // It could still change with the writer's name.
                        assert!(measurement.measurable_until.take().is_some());
                        (hash, measurement)
                    });
                }
            });
            let (hash, measurement) = measurement_of(&store, &uid);
            assert_eq!(hash, Some(hash_of(&written)), "{what}");
            assert_eq!(
                measurement.writer_image_hash,
                Some(hash_of(&layout.bundle.image)),
                "{what}"
            );
            assert!(measurement.is_about(Some(&layout.image.to_string_lossy())));
            assert_eq!(
                measurement.writer_image_prefix_patched_bytes, expected,
                "{what}"
            );
            assert_eq!(measurement.pending_until, None, "{what}");
            // Both files measured at the first look: over from then on.
            assert_eq!(after_the_first_look.into_inner(), Some((hash, measurement)));
        }
    }

    /// A bundle that only writes a layout (`/layout`) or ends early removes
    /// its engine copy about a second after it wrote it. The first events of
    /// the copy are handled while it is being written, with the size it had
    /// then: each is measured before the copy goes, as the last one is. A
    /// copy still growing is not hashed.
    #[test]
    fn an_engine_copy_removed_within_a_second_is_measured_for_each_of_its_events() {
        let scope = burn_scope(1 << 20);
        let whole = bundle(false, Signed::EngineThenBundle).engine.len() as u64;
        // The size at the event, and until when the copy grows.
        for (size, written_until) in [
            (0, Duration::ZERO),
            (4_096, Duration::ZERO),
            (whole, Duration::ZERO),
            (0, Duration::from_millis(400)),
        ] {
            let what = format!("{size} bytes, written for {written_until:?}");
            let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
            let engine = &layout.bundle.engine;
            let store = FimEventStore::new();
            let mut event = create_event(&layout.clean_room);
            event.size = Some(size);
            event.process_path = Some(layout.image.to_string_lossy().to_string());
            let handled_at = Instant::now();
            let (uid, work) = handled(&store, event, &scope, handled_at);
            run_looks(&store, work, handled_at, |since| {
                if since >= Duration::from_secs(1) {
                    let _ = fs::remove_file(&layout.clean_room);
                } else if since < written_until {
                    fs::write(&layout.clean_room, &engine[..engine.len() / 2]).expect("half of it");
                } else {
                    fs::write(&layout.clean_room, engine).expect("the copy");
                }
            });
            let (hash, measurement) = measurement_of(&store, &uid);
            assert_eq!(hash, Some(hash_of(engine)), "{what}");
            assert_eq!(
                measurement.writer_image_prefix_patched_bytes,
                Some(layout.bundle.rewritten()),
                "{what}"
            );
            assert_eq!(measurement.pending_until, None, "{what}");
        }
    }

    /// The kernel session names a write's writer up to seconds after the
    /// write, and a bundle with little to do has removed its engine copy by
    /// then. The copy's content was hashed while it was there and the image
    /// gives the copy it makes, so the two are compared all the same. A copy
    /// with one byte changed, and the same copy written by another program,
    /// have no count, as when the copy is still there.
    #[test]
    fn a_writer_named_once_the_copy_is_gone_is_still_compared() {
        let scope = burn_scope(1 << 20);
        let named_at = Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0]);
        let removed_at = Duration::from_millis(900);
        assert!(removed_at < named_at);
        for (what, changed, by_the_bundle, counted) in [
            ("the engine copy", false, true, true),
            ("one byte of it changed", true, true, false),
            ("written by another program", false, false, false),
        ] {
            let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
            let mut content = layout.bundle.engine.clone();
            if changed {
                let middle = content.len() / 2;
                content[middle] ^= 1;
                fs::write(&layout.clean_room, &content).expect("the changed copy");
            }
            let writer = if by_the_bundle {
                layout.image.clone()
            } else {
                let other = layout.image.with_file_name("other.exe");
                fs::write(&other, vec![7u8; 300_000]).expect("another program");
                other
            };
            let store = FimEventStore::new();
            let mut event = create_event(&layout.clean_room);
            event.size = Some(content.len() as u64);
            let handled_at = Instant::now();
            let (uid, work) = handled(&store, event, &scope, handled_at);
            let (mut named, mut removed) = (false, false);
            run_looks(&store, work, handled_at, |since| {
                if !removed && since >= removed_at {
                    fs::remove_file(&layout.clean_room).expect("remove the copy");
                    removed = true;
                }
                if !named && since >= named_at {
                    store.update_process_attribution(
                        &uid,
                        Some("bundle.exe".to_string()),
                        Some(writer.to_string_lossy().to_string()),
                        Some(4242),
                        false,
                    );
                    named = true;
                }
            });
            let (hash, measurement) = measurement_of(&store, &uid);
            assert_eq!(hash, Some(hash_of(&content)), "{what}");
            assert_eq!(
                measurement.writer_image_hash,
                Some(hash_of(&fs::read(&writer).expect("the writer's image"))),
                "{what}"
            );
            assert_eq!(
                measurement.writer_image_prefix_patched_bytes,
                counted.then(|| layout.bundle.rewritten()),
                "{what}"
            );
            assert_eq!(measurement.pending_until, None, "{what}");
        }
    }

    /// A copy removed between the looks of two of its events: the event
    /// looked at later takes the content read for the other, when that read
    /// is from after it was handled. A read from before says nothing of what
    /// the event wrote: unmeasured.
    #[test]
    fn a_copy_gone_at_an_event_s_look_is_known_by_a_read_since_that_event() {
        let scope = burn_scope(1 << 20);
        for (later_by, known) in [
            (Duration::from_millis(10), true),
            (Duration::from_millis(400), false),
        ] {
            let what = format!("handled {later_by:?} later");
            let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
            let engine = &layout.bundle.engine;
            let store = FimEventStore::new();
            let event_of_size = |size: u64| {
                let mut event = create_event(&layout.clean_room);
                event.event_type = FimEventType::Modify;
                event.uid = format!("{}-{size}", event.uid);
                event.size = Some(size);
                event.process_path = Some(layout.image.to_string_lossy().to_string());
                event
            };
            let first_at = Instant::now();
            let (first, first_work) =
                handled(&store, event_of_size(engine.len() as u64), &scope, first_at);
            // Read at its first look, then the copy goes.
            let read_at = first_work.ready_at;
            process_fim_layout_hash_work_item(&store, first_work, read_at);
            assert_eq!(measurement_of(&store, &first).0, Some(hash_of(engine)));

            let second_at = first_at + later_by;
            let (second, second_work) = handled(&store, event_of_size(4_096), &scope, second_at);
            fs::remove_file(&layout.clean_room).expect("remove the copy");
            run_looks(&store, second_work, second_at, |_| {});
            let (hash, measurement) = measurement_of(&store, &second);
            assert_eq!(hash, known.then(|| hash_of(engine)), "{what}");
            assert_eq!(
                measurement.writer_image_prefix_patched_bytes,
                known.then(|| layout.bundle.rewritten()),
                "{what}"
            );
            assert_eq!(measurement.pending_until, None, "{what}");
        }
    }

    /// A write named only by the first attribution retry, whose
    /// writer's image is removed a few hundred milliseconds later (a bundle
    /// run from a download folder its caller removes when it exits): looked
    /// at again within the writer poll of the naming, so the image is read
    /// while it is there. The image removed before any look could read it:
    /// unmeasured.
    #[test]
    fn a_writer_named_late_is_read_before_its_image_goes() {
        let scope = burn_scope(1 << 20);
        let named_at = Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0]);
        for (removed_at, measured) in [
            (named_at + Duration::from_millis(300), true),
            (named_at - Duration::from_millis(300), false),
        ] {
            let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
            let store = FimEventStore::new();
            let mut event = create_event(&layout.clean_room);
            let handled_at = Instant::now();
            let work = fim_layout_hash_work_item_for_event(&mut event, &scope, handled_at)
                .expect("in scope");
            let uid = event.uid.clone();
            store.insert(event);
            let image = layout.image.to_string_lossy().to_string();
            let (mut named, mut removed) = (false, false);
            run_looks(&store, work, handled_at, |since| {
                if !removed && since >= removed_at {
                    fs::remove_file(&layout.image).expect("remove the image");
                    removed = true;
                }
                if !named && since >= named_at {
                    store.update_process_attribution(
                        &uid,
                        Some("bundle.exe".to_string()),
                        Some(image.clone()),
                        Some(4242),
                        false,
                    );
                    named = true;
                }
            });
            let (hash, measurement) = measurement_of(&store, &uid);
            assert_eq!(hash, Some(hash_of(&layout.bundle.engine)));
            if measured {
                assert_eq!(
                    measurement.writer_image_hash,
                    Some(hash_of(&layout.bundle.image))
                );
                assert_eq!(
                    measurement.writer_image_prefix_patched_bytes,
                    Some(layout.bundle.rewritten())
                );
            } else {
                assert_eq!(measurement.writer_image_hash, None, "never read, gone");
                assert_eq!(measurement.writer_image_prefix_patched_bytes, None);
            }
            assert_eq!(measurement.pending_until, None);
        }
    }

    /// The events of one copy share its content. An event named
    /// after the copy and the image are gone takes the hash and the
    /// comparison another event of the same content took while both were
    /// there, within the budget; past it, nothing.
    #[test]
    fn a_sibling_event_takes_the_comparison_taken_while_the_files_were_there() {
        let scope = burn_scope(1 << 20);
        let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
        let image = layout.image.to_string_lossy().to_string();
        let store = FimEventStore::new();
        let handled_at = Instant::now();

        // The last write of the copy, named at once: measured at its first look.
        let mut first = create_event(&layout.clean_room);
        first.event_type = FimEventType::Modify;
        first.uid = format!("{}-last", first.uid);
        first.size = Some(layout.bundle.engine.len() as u64);
        first.process_path = Some(image.clone());
        let first_work =
            fim_layout_hash_work_item_for_event(&mut first, &scope, handled_at).expect("in scope");
        let first_uid = first.uid.clone();
        store.insert(first);
        run_looks(&store, first_work, handled_at, |_| {});
        assert_eq!(
            measurement_of(&store, &first_uid)
                .1
                .writer_image_prefix_patched_bytes,
            Some(layout.bundle.rewritten())
        );

        for (handled_at, expected) in [
            (handled_at, true),
            // Its own looks all come later than the budget after the
            // sibling's read: nothing stands for the files gone.
            (
                handled_at + layout_hash_budget(&scope) + Duration::from_secs(1),
                false,
            ),
        ] {
            let layout_files = [layout.clean_room.clone(), layout.image.clone()];
            for file in &layout_files {
                if !file.exists() {
                    fs::write(
                        file,
                        if *file == layout.image {
                            &layout.bundle.image
                        } else {
                            &layout.bundle.engine
                        },
                    )
                    .expect("restore");
                }
            }
            let mut early = create_event(&layout.clean_room);
            early.uid = format!("{}-{}", early.uid, expected);
            let work = fim_layout_hash_work_item_for_event(&mut early, &scope, handled_at)
                .expect("in scope");
            let uid = early.uid.clone();
            store.insert(early);
            let (mut gone, mut named) = (false, false);
            let named_at = Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[1]);
            run_looks(&store, work, handled_at, |since| {
                // Content hashed at its second look; the files go before the
                // last attribution retry names the writer.
                if !gone && since >= Duration::from_secs(3) {
                    for file in &layout_files {
                        fs::remove_file(file).expect("remove");
                    }
                    gone = true;
                }
                if !named && since >= named_at {
                    store.update_process_attribution(
                        &uid,
                        Some("bundle.exe".to_string()),
                        Some(image.to_ascii_uppercase()),
                        Some(4242),
                        false,
                    );
                    named = true;
                }
            });
            assert!(gone && named);
            let (hash, measurement) = measurement_of(&store, &uid);
            if expected {
                assert_eq!(hash, Some(hash_of(&layout.bundle.engine)));
                assert_eq!(
                    measurement.writer_image_hash,
                    Some(hash_of(&layout.bundle.image))
                );
                assert_eq!(
                    measurement.writer_image_prefix_patched_bytes,
                    Some(layout.bundle.rewritten())
                );
            } else {
                assert_eq!(measurement.writer_image_hash, None);
                assert_eq!(measurement.writer_image_prefix_patched_bytes, None);
            }
        }
    }

    /// The clean-room engine copies itself into the working
    /// folder (`.be`) and exits; its copy in the clean room is removed
    /// before the kernel session names the engine as the writer of the
    /// `.be` copy. The engine's image is that clean-room copy, which the
    /// monitor hashed as a write of the scope: its hash stands for the image,
    /// and the `.be` copy equals it.
    #[test]
    fn an_engine_named_after_its_copy_is_gone_is_known_by_that_copy() {
        let scope = burn_scope(1 << 20);
        let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
        let store = FimEventStore::new();
        let handled_at = Instant::now();

        // The bundle's copy into the clean room, its writer named at once.
        let mut clean_room = create_event(&layout.clean_room);
        clean_room.size = Some(layout.bundle.engine.len() as u64);
        clean_room.process_path = Some(layout.image.to_string_lossy().to_string());
        let work = fim_layout_hash_work_item_for_event(&mut clean_room, &scope, handled_at)
            .expect("in scope");
        store.insert(clean_room);
        run_looks(&store, work, handled_at, |_| {});

        // The engine's copy into the working folder, named after the clean
        // room is gone (the kernel session's path: other case, backslashes).
        fs::write(&layout.working, &layout.bundle.engine).expect("write the working copy");
        let mut working = create_event(&layout.working);
        let engine_handled_at = handled_at + Duration::from_millis(400);
        let work = fim_layout_hash_work_item_for_event(&mut working, &scope, engine_handled_at)
            .expect("in scope");
        let uid = working.uid.clone();
        store.insert(working);
        let engine_image = layout
            .clean_room
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_uppercase();
        let (mut gone, mut named) = (false, false);
        run_looks(&store, work, engine_handled_at, |since| {
            if !gone && since >= Duration::from_millis(1_900) {
                fs::remove_file(&layout.clean_room).expect("remove the clean room copy");
                gone = true;
            }
            if !named && since >= Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0]) {
                store.update_process_attribution(
                    &uid,
                    Some("bundle.exe".to_string()),
                    Some(engine_image.clone()),
                    Some(4343),
                    false,
                );
                named = true;
            }
        });
        let (hash, measurement) = measurement_of(&store, &uid);
        assert_eq!(hash, Some(hash_of(&layout.bundle.engine)));
        assert_eq!(
            measurement.writer_image_hash,
            Some(hash_of(&layout.bundle.engine))
        );
        assert_eq!(measurement.writer_image_prefix_patched_bytes, Some(0));
    }

    /// Which writer an event names while its write is measured, and what the
    /// event must say in the end.
    fn measured_through(
        layout: &BundleLayout,
        first: (&Path, bool),
        then: &[(u64, &Path)],
    ) -> (FimEvent, Vec<(Duration, FimEvent)>) {
        let scope = burn_scope(1 << 20);
        let store = FimEventStore::new();
        let mut event = create_event(&layout.clean_room);
        event.size = Some(layout.bundle.engine.len() as u64);
        event.process_path = Some(first.0.to_string_lossy().to_string());
        event.process_name = Some("first.exe".to_string());
        event.writer_inferred = first.1;
        let handled_at = Instant::now();
        let (uid, work) = handled(&store, event, &scope, handled_at);
        let current = || store.events_by_uids(std::slice::from_ref(&uid)).remove(0);
        let mut seen = Vec::new();
        let mut named = 0;
        run_looks(&store, work, handled_at, |since| {
            while then
                .get(named)
                .is_some_and(|(at, _)| since >= Duration::from_millis(*at))
            {
                assert!(store.supersede_actor(
                    &uid,
                    "later.exe".to_string(),
                    then[named].1.to_string_lossy().to_string(),
                    5000 + named as u32,
                ));
                // What a reader sees before the monitor looks again.
                seen.push((since, current()));
                named += 1;
            }
        });
        assert_eq!(named, then.len(), "every later name was given");
        (current(), seen)
    }

    /// The process that held the copy when it was reported (another program,
    /// a guess) is measured first; the kernel session then names the bundle:
    /// the event ends with the bundle's image and the count, and says it is
    /// being measured from the naming on.
    #[test]
    fn a_writer_named_after_a_guess_was_measured_is_measured_itself() {
        let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
        let scanner = layout.image.with_file_name("scanner.exe");
        fs::write(&scanner, b"MZ another program").expect("write");
        let (event, seen) = measured_through(
            &layout,
            (&scanner, true),
            &[(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0], &layout.image)],
        );
        let (named_at, at_the_naming) = &seen[0];
        assert!(*named_at < Duration::from_millis(FIM_ATTRIBUTION_RETRY_DELAYS_MS[0] + 200));
        let dropped = at_the_naming.layout_hash.as_ref().expect("in scope");
        assert_eq!(dropped.writer_image_path, None);
        assert_eq!(dropped.writer_image_hash, None);
        assert_eq!(dropped.writer_image_prefix_patched_bytes, None);
        assert!(dropped.pending_until.is_some(), "a reader waits for it");

        let measurement = event.layout_hash.expect("in scope");
        assert!(measurement.is_about(event.process_path.as_deref()));
        assert_eq!(
            measurement.writer_image_hash,
            Some(hash_of(&layout.bundle.image))
        );
        assert_eq!(
            measurement.writer_image_prefix_patched_bytes,
            Some(layout.bundle.rewritten())
        );
        assert_eq!(measurement.pending_until, None);
    }

    /// The other way: the bundle is measured first, another program is then
    /// named. Nothing measured of the bundle stays on the event: it carries
    /// the other program's image, without a count, or nothing where that
    /// image cannot be read.
    #[test]
    fn what_was_measured_of_a_replaced_writer_does_not_stay() {
        for readable in [true, false] {
            for guess in [true, false] {
                let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
                let other = layout.image.with_file_name("other.exe");
                if readable {
                    fs::write(&other, b"MZ another program").expect("write");
                }
                let (event, seen) = measured_through(
                    &layout,
                    (&layout.image, guess),
                    &[(FIM_ATTRIBUTION_RETRY_DELAYS_MS[1], &other)],
                );
                let dropped = seen[0].1.layout_hash.as_ref().expect("in scope");
                assert_eq!(dropped.writer_image_prefix_patched_bytes, None);
                assert_eq!(dropped.writer_image_hash, None);

                let measurement = event.layout_hash.expect("in scope");
                assert_eq!(event.process_path.as_deref(), other.to_str());
                assert_eq!(
                    measurement.writer_image_hash,
                    readable.then(|| hash_of(b"MZ another program"))
                );
                assert_eq!(
                    measurement.is_about(event.process_path.as_deref()),
                    readable
                );
                assert_eq!(measurement.writer_image_prefix_patched_bytes, None);
                assert_eq!(measurement.pending_until, None);
            }
        }
    }

    /// Named, replaced, named again: the first image's values come back with
    /// its name, also when both changes fall between two looks.
    #[test]
    fn a_writer_named_again_is_measured_again() {
        let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
        let other = layout.image.with_file_name("other.exe");
        fs::write(&other, b"MZ another program").expect("write");
        let [first, second] = [
            FIM_ATTRIBUTION_RETRY_DELAYS_MS[0],
            FIM_ATTRIBUTION_RETRY_DELAYS_MS[1],
        ];
        for then in [
            [(first, other.as_path()), (second, layout.image.as_path())],
            [(first, other.as_path()), (first, layout.image.as_path())],
        ] {
            let (event, _) = measured_through(&layout, (&layout.image, false), &then);
            let measurement = event.layout_hash.expect("in scope");
            assert!(measurement.is_about(layout.image.to_str()));
            assert_eq!(
                measurement.writer_image_hash,
                Some(hash_of(&layout.bundle.image))
            );
            assert_eq!(
                measurement.writer_image_prefix_patched_bytes,
                Some(layout.bundle.rewritten())
            );
            assert_eq!(measurement.pending_until, None);
        }
    }

    /// While the writer is only a guess, its image is measured and the event
    /// still says the measurement may change, until the budget's end.
    #[test]
    fn a_guessed_writer_keeps_the_measurement_open() {
        let layout = bundle_layout_on_disk(Signed::EngineThenBundle);
        let scope = burn_scope(1 << 20);
        for guess in [true, false] {
            let store = FimEventStore::new();
            let mut event = create_event(&layout.clean_room);
            event.uid = format!("{}-{guess}", event.uid);
            event.size = Some(layout.bundle.engine.len() as u64);
            event.process_path = Some(layout.image.to_string_lossy().to_string());
            event.writer_inferred = guess;
            let handled_at = Instant::now();
            let (uid, work) = handled(&store, event, &scope, handled_at);
            let mut looks = 0;
            let times = run_looks(&store, work, handled_at, |_| {
                looks += 1;
                if looks > 1 {
                    let measurement = measurement_of(&store, &uid).1;
                    assert!(measurement.writer_image_prefix_patched_bytes.is_some());
                    assert_eq!(measurement.pending_until.is_some(), guess);
                }
            });
            assert_eq!(measurement_of(&store, &uid).1.pending_until, None);
            // A guess is looked at as often as an unnamed writer.
            let interval = times[1] - times[0];
            assert_eq!(interval <= LAYOUT_WRITER_POLL, guess, "{interval:?}");
        }
    }

    /// Off Windows the monitor takes no layout hash scope: a watcher started
    /// with one keeps none, and a write of the scope's shape is neither
    /// hashed nor marked as measured when it is handled.
    #[cfg(not(target_os = "windows"))]
    #[test]
    #[serial_test::serial(store_writers)]
    fn nothing_of_the_layout_scope_is_hashed_off_windows() {
        let layout = layout_on_disk();
        let scope = burn_scope(1 << 20);
        assert!(scope.matches(&layout.copy.to_string_lossy()));

        let watched = tempfile::tempdir().expect("watch root");
        let config = FimConfig {
            layout_hash_scope: Some(scope),
            ..FimConfig::default()
        };
        let watcher = FimWatcher::start(vec![watched.path().to_path_buf()], config).expect("start");
        assert!(LAYOUT_HASH_SCOPE.load().is_none());

        let image = layout.image.to_string_lossy().to_string();
        let event = Event {
            kind: EventKind::Create(notify::event::CreateKind::File),
            paths: vec![layout.copy.clone()],
            attrs: Default::default(),
        };
        let handled = translate_notify_event_with_attribution(
            &event,
            FIM_HASH_SIZE_THRESHOLD,
            &[],
            Some((4242, "bundle.exe", image.as_str())),
            None,
        )
        .expect("kept")
        .remove(0);
        watcher.stop();
        assert!(handled.hash.is_none(), "hashed off Windows");
        assert!(handled.layout_hash.is_none(), "measured off Windows");
    }
}

/// The probe files of this product's own checks against the kernel session
/// (Windows, the ETW session: run as Administrator with `--ignored`).
#[cfg(all(test, target_os = "windows", feature = "etw"))]
mod own_check_file_tests {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::time::{Duration, Instant};

    fn powershell(temp: &Path, script: &str) -> std::process::Child {
        std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("TEMP", temp)
            .env("TMP", temp)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn powershell")
    }

    fn describe(event: &FimEvent) -> String {
        format!(
            "{} {} pid={:?} name={:?} inferred={} unmeasured={}",
            event.event_type,
            event.path.rsplit(['/', '\\']).next().unwrap_or_default(),
            event.process_pid,
            event.process_name,
            event.writer_inferred,
            event.writer_unmeasured
        )
    }

    /// A PowerShell launched and recorded as this product's check writes a
    /// file of the probe shape into its temp directory (and the shell's own
    /// policy-test files land there too): all kept out of the store, counted.
    /// A PowerShell nobody recorded writes a file of the same shape there,
    /// and another process writes the check's file name again afterwards:
    /// both kept, with their measured writers.
    #[test]
    #[ignore = "needs the ETW kernel session (Administrator)"]
    #[serial_test::serial(store_writers)]
    fn a_recorded_checks_probe_files_stay_out_and_another_writers_are_kept() {
        assert!(
            crate::l7_etw::is_available(),
            "the ETW session is not running"
        );
        std::thread::sleep(Duration::from_secs(3));
        let temp = tempfile::Builder::new()
            .prefix("edamame_own_check_")
            .tempdir()
            .expect("temp dir");
        let dir = temp.path().to_path_buf();
        let config = FimConfig {
            own_check_file_prefixes: vec!["__PSScriptPolicyTest_".to_string()],
            own_check_temp_dirs: vec![dir.clone()],
            ..FimConfig::default()
        };
        let watcher = FimWatcher::start(vec![dir.clone()], config).expect("start watcher");
        std::thread::sleep(Duration::from_secs(2));
        let store = watcher.store_arc();
        let name = "__PSScriptPolicyTest_ownchk.w4t.ps1";

        // The check: recorded from the launcher's handle, as `run_cli` does.
        let mut check = powershell(
            &dir,
            &format!(
                "Set-Content -Path (Join-Path $env:TEMP '{name}') -Value 'probe'; \
                 Start-Sleep -Milliseconds 300; \
                 Remove-Item -Path (Join-Path $env:TEMP '{name}')"
            ),
        );
        let recorded = crate::own_checks::record_launched(check.as_raw_handle())
            .expect("the check is recorded");
        assert_eq!(recorded.pid, check.id());
        check.wait().expect("the check ran");
        // The check's own events come before the next process starts; the
        // other writer's after it started.
        std::thread::sleep(Duration::from_millis(500));
        let check_done = Utc::now();

        // A PowerShell nobody recorded, then another process writing the
        // check's file name again.
        let stranger_name = "__PSScriptPolicyTest_stranger.w4t.ps1";
        let mut stranger = powershell(
            &dir,
            &format!("Set-Content -Path (Join-Path $env:TEMP '{stranger_name}') -Value 'probe'"),
        );
        let stranger_pid = stranger.id();
        stranger.wait().expect("the stranger ran");
        let target = dir.join(name);
        let writer_started = Utc::now();
        // The command line as cmd reads it: Rust's quoting of a single
        // argument escapes the quotes with backslashes, which cmd keeps.
        let mut writer = std::process::Command::new("cmd")
            .raw_arg(format!("/c echo other> \"{}\"", target.display()))
            .spawn()
            .expect("spawn the other writer");
        let writer_pid = writer.id();
        writer.wait().expect("the other writer ran");

        let deadline = Instant::now() + Duration::from_secs(45);
        let (mut own_left, mut others) = (Vec::new(), Vec::new());
        // Every event as last seen, so the ones kept out can be named.
        let mut seen: std::collections::HashMap<String, FimEvent> = Default::default();
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs(1));
            let events = store.get_all_events();
            for event in &events {
                seen.insert(event.uid.clone(), event.clone());
            }
            // The check's own writes, by their time (the store may name the
            // check as the writer of the other writer's first events: the
            // previous record answers until the new one is delivered).
            own_left = events
                .iter()
                .filter(|event| {
                    event.process_pid == Some(recorded.pid) && event.timestamp < check_done
                })
                .cloned()
                .collect();
            others = events
                .iter()
                .filter(|event| {
                    !event.writer_inferred
                        && (event.timestamp >= writer_started
                            || event.process_pid == Some(stranger_pid))
                })
                .cloned()
                .collect();
            let settled = events.iter().all(|event| {
                Utc::now()
                    .signed_duration_since(event.timestamp)
                    .num_milliseconds()
                    > crate::fim_events::OWN_CHECK_FILE_SETTLE_MS + 2_000
            });
            if settled && own_left.is_empty() && store.own_check_files_excluded() > 0 {
                break;
            }
        }
        let events = store.get_all_events();
        let excluded = store.own_check_files_excluded();
        let excluded_uids = store.excluded_since(Utc::now() - chrono::Duration::minutes(5));
        watcher.stop();
        println!(
            "OWN_CHECK recorded pid={} stranger pid={} writer pid={} excluded={}",
            recorded.pid, stranger_pid, writer_pid, excluded
        );
        for event in &events {
            println!("OWN_CHECK kept {}", describe(event));
        }
        for uid in &excluded_uids {
            match seen.get(uid) {
                Some(event) => println!("OWN_CHECK excluded {}", describe(event)),
                None => println!("OWN_CHECK excluded {uid} (never seen by the poll)"),
            }
        }

        assert!(
            own_left.is_empty(),
            "the check's files stayed: {own_left:?}"
        );
        assert_eq!(excluded_uids.len() as u64, excluded);
        // Every event kept out was, as last seen, the recorded check's,
        // written while it ran; never another process's, never a write after.
        for uid in &excluded_uids {
            if let Some(event) = seen.get(uid) {
                if let Some(pid) = event.process_pid {
                    assert_eq!(pid, recorded.pid, "kept out another writer's event");
                }
                assert!(
                    event.timestamp < check_done,
                    "kept out a later write: {event:?}"
                );
            }
        }
        assert!(
            excluded >= 2,
            "the check's create and delete at least: {excluded}"
        );
        // The other writer's events of the same name are all kept, whatever
        // writer the store gave them.
        assert!(
            others
                .iter()
                .any(|event| event.timestamp >= writer_started && event.path.ends_with(name)),
            "the other writer of the same name is kept"
        );
        for event in events
            .iter()
            .filter(|event| event.timestamp >= writer_started)
        {
            println!("OWN_CHECK after the check {}", describe(event));
        }
        assert!(
            others
                .iter()
                .any(|event| event.process_pid == Some(stranger_pid)
                    && event.path.ends_with(stranger_name)),
            "a PowerShell nobody recorded keeps its file of the same shape, measured"
        );
    }

    fn shell() -> String {
        std::path::Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
            .to_string_lossy()
            .to_string()
    }

    /// Adopt `process` once its creation record has arrived (up to 15 s).
    fn adopt_settled(
        process: crate::own_checks::OwnCheckProcess,
        creator_admitted: impl Fn(&str) -> bool,
    ) -> crate::own_checks::OwnCheckAdoption {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let adoption =
                crate::own_checks::adopt_reported_with(&[process], &shell(), &creator_admitted);
            if adoption.pending.is_empty() || Instant::now() > deadline {
                return adoption;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// A report is taken over only for the Windows PowerShell image whose
    /// verified creator is this process or one admitted by its measured
    /// image: a command shell, this test binary itself, and a PowerShell a
    /// command shell launched (unless that creator is admitted) are refused.
    #[test]
    #[ignore = "needs the ETW kernel session (Administrator)"]
    #[serial_test::serial(store_writers)]
    fn a_report_is_adopted_only_for_the_shell_from_an_admitted_creator() {
        assert!(
            crate::l7_etw::is_available(),
            "the ETW session is not running"
        );
        std::thread::sleep(Duration::from_secs(3));
        let never = |_: &str| false;

        // The shell, launched by this process: adopted.
        let mut own_shell = std::process::Command::new(shell())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 8",
            ])
            .spawn()
            .expect("spawn powershell");
        let own_report =
            crate::own_checks::record_launched(own_shell.as_raw_handle()).expect("recorded");
        let adoption = adopt_settled(own_report, never);
        println!(
            "OWN_CHECK_ADOPT own shell pid={} {adoption:?}",
            own_report.pid
        );
        assert_eq!((adoption.adopted, adoption.refused), (1, 0));

        // A command shell this process launched: refused on its image.
        let mut cmd = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "6", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn cmd");
        let cmd_report = crate::own_checks::record_launched(cmd.as_raw_handle()).expect("recorded");
        let adoption = adopt_settled(cmd_report, |_| true);
        println!("OWN_CHECK_ADOPT cmd pid={} {adoption:?}", cmd_report.pid);
        assert_eq!((adoption.adopted, adoption.refused), (0, 1));

        // This test binary itself: refused on its image.
        let own = crate::own_checks::OwnCheckProcess {
            pid: std::process::id(),
            created: crate::own_checks::created_of_pid(std::process::id()).expect("own creation"),
        };
        let adoption = adopt_settled(own, |_| true);
        println!("OWN_CHECK_ADOPT self pid={} {adoption:?}", own.pid);
        assert_eq!((adoption.adopted, adoption.refused), (0, 1));

        // The shell, launched by a command shell: its creator measured as
        // that command shell, refused unless admitted.
        let mut launcher = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/c \"\"{}\" -NoProfile -NonInteractive -Command Start-Sleep -Seconds 8\"",
                shell()
            ))
            .spawn()
            .expect("spawn cmd launching powershell");
        let launcher_pid = launcher.id();
        let deadline = Instant::now() + Duration::from_secs(10);
        let grandchild = loop {
            let found =
                crate::process_events::recent(crate::process_events::PROCESS_EVENT_RING_MAX)
                    .into_iter()
                    .rev()
                    .find(|event| {
                        event.kind == crate::process_events::ProcessEventKind::Exec
                            && event.ppid == Some(launcher_pid)
                            && event.process_name.eq_ignore_ascii_case("powershell.exe")
                    });
            if let Some(found) = found {
                break found.pid;
            }
            assert!(
                Instant::now() < deadline,
                "the launched shell was not recorded"
            );
            std::thread::sleep(Duration::from_millis(300));
        };
        let grandchild_report = crate::own_checks::OwnCheckProcess {
            pid: grandchild,
            created: crate::own_checks::created_of_pid(grandchild).expect("its creation"),
        };
        let refused = adopt_settled(grandchild_report, never);
        println!("OWN_CHECK_ADOPT shell from cmd pid={grandchild} not admitted {refused:?}");
        assert_eq!((refused.adopted, refused.refused), (0, 1));
        let admitted = adopt_settled(grandchild_report, |image| {
            image.to_ascii_lowercase().ends_with(r"\cmd.exe")
        });
        println!("OWN_CHECK_ADOPT shell from cmd pid={grandchild} cmd admitted {admitted:?}");
        assert_eq!(
            (admitted.adopted, admitted.refused),
            (1, 0),
            "the creator's image was measured as the command shell"
        );

        let _ = own_shell.kill();
        let _ = own_shell.wait();
        let _ = cmd.wait();
        let _ = launcher.wait();
    }

    /// The shell's creation record in the ring, under the process that
    /// created it (`ppid`): its pid.
    fn shell_created_by(ppid: u32) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let found =
                crate::process_events::recent(crate::process_events::PROCESS_EVENT_RING_MAX)
                    .into_iter()
                    .rev()
                    .find(|event| {
                        event.kind == crate::process_events::ProcessEventKind::Exec
                            && event.ppid == Some(ppid)
                            && event.process_name.eq_ignore_ascii_case("powershell.exe")
                    });
            if let Some(found) = found {
                return found.pid;
            }
            assert!(Instant::now() < deadline, "no shell recorded under {ppid}");
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn report_of(pid: u32) -> crate::own_checks::OwnCheckProcess {
        crate::own_checks::OwnCheckProcess {
            pid,
            created: crate::own_checks::created_of_pid(pid).expect("its creation time"),
        }
    }

    // Kernel32 entry points for a process whose parent is given at its
    // creation (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS).
    // The system's layout: fields this test never reads are the kernel's.
    #[allow(dead_code)]
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_chars: u32,
        y_chars: u32,
        fill: u32,
        flags: u32,
        show: u16,
        reserved2_len: u16,
        reserved2: *mut u8,
        std_in: *mut std::ffi::c_void,
        std_out: *mut std::ffi::c_void,
        std_err: *mut std::ffi::c_void,
    }

    // The system's layout: fields this test never reads are the kernel's.
    #[allow(dead_code)]
    #[repr(C)]
    struct StartupInfoExW {
        info: StartupInfoW,
        attributes: *mut std::ffi::c_void,
    }

    // The system's layout: fields this test never reads are the kernel's.
    #[allow(dead_code)]
    #[repr(C)]
    struct ProcessInformation {
        process: *mut std::ffi::c_void,
        thread: *mut std::ffi::c_void,
        pid: u32,
        tid: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn InitializeProcThreadAttributeList(
            list: *mut std::ffi::c_void,
            count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            list: *mut std::ffi::c_void,
            flags: u32,
            attribute: usize,
            value: *const std::ffi::c_void,
            size: usize,
            previous: *mut std::ffi::c_void,
            returned: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut std::ffi::c_void);
        fn CreateProcessW(
            application: *const u16,
            command_line: *mut u16,
            process_attributes: *const std::ffi::c_void,
            thread_attributes: *const std::ffi::c_void,
            inherit: i32,
            flags: u32,
            environment: *const std::ffi::c_void,
            directory: *const u16,
            startup: *const std::ffi::c_void,
            information: *mut ProcessInformation,
        ) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    /// Start `command_line` with `parent_pid` given as its parent: this
    /// process creates it. Its pid, and a handle to it the caller closes.
    fn spawn_with_parent(parent_pid: u32, command_line: &str) -> (u32, *mut std::ffi::c_void) {
        const PROCESS_CREATE_PROCESS: u32 = 0x0080;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const PARENT_PROCESS: usize = 0x0002_0000;
        const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        unsafe {
            let parent = OpenProcess(
                PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                parent_pid,
            );
            assert!(!parent.is_null(), "open the parent");
            let mut size = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
            let mut buffer = vec![0u8; size];
            let list = buffer.as_mut_ptr() as *mut std::ffi::c_void;
            assert!(
                InitializeProcThreadAttributeList(list, 1, 0, &mut size) != 0,
                "initialize the attributes"
            );
            let parent_value = parent;
            assert!(
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PARENT_PROCESS,
                    &parent_value as *const *mut std::ffi::c_void as *const std::ffi::c_void,
                    std::mem::size_of::<*mut std::ffi::c_void>(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) != 0,
                "give the parent"
            );
            let mut startup: StartupInfoExW = std::mem::zeroed();
            startup.info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            startup.attributes = list;
            let mut information: ProcessInformation = std::mem::zeroed();
            let mut line: Vec<u16> = command_line.encode_utf16().chain(Some(0)).collect();
            let created = CreateProcessW(
                std::ptr::null(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                std::ptr::null(),
                std::ptr::null(),
                &startup as *const StartupInfoExW as *const std::ffi::c_void,
                &mut information,
            );
            DeleteProcThreadAttributeList(list);
            CloseHandle(parent);
            assert!(created != 0, "create the process with its parent given");
            CloseHandle(information.thread);
            (information.pid, information.process)
        }
    }

    /// A shell whose parent was given at its creation (a command shell the
    /// admission accepts, while this process created it) is refused: the
    /// kernel's record does not vouch for that parent. A shell that command
    /// shell really created is adopted under the same admission.
    #[test]
    #[ignore = "needs the ETW kernel session (Administrator)"]
    #[serial_test::serial(store_writers)]
    fn a_parent_given_at_creation_is_refused() {
        assert!(
            crate::l7_etw::is_available(),
            "the ETW session is not running"
        );
        std::thread::sleep(Duration::from_secs(3));
        let admits_cmd = |image: &str| image.to_ascii_lowercase().ends_with(r"\cmd.exe");
        let mut parent = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "25", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn the parent command shell");
        std::thread::sleep(Duration::from_secs(1));

        // Created by a command shell for real: adopted.
        let mut launcher = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/c \"\"{}\" -NoProfile -NonInteractive -Command Start-Sleep -Seconds 10\"",
                shell()
            ))
            .spawn()
            .expect("spawn cmd launching powershell");
        let real = report_of(shell_created_by(launcher.id()));
        let control = adopt_settled(real, admits_cmd);
        println!(
            "OWN_CHECK_ADOPT shell from cmd pid={} {control:?}",
            real.pid
        );

        // Created by this process, the command shell given as its parent.
        let (given_pid, given_handle) = spawn_with_parent(
            parent.id(),
            &format!(
                "\"{}\" -NoProfile -NonInteractive -Command Start-Sleep -Seconds 10",
                shell()
            ),
        );
        let given = report_of(given_pid);
        let verdict = adopt_settled(given, admits_cmd);
        println!(
            "OWN_CHECK_ADOPT shell with its parent given pid={} parent={} {verdict:?}",
            given.pid,
            parent.id()
        );
        let _ = parent.kill();
        let _ = parent.wait();
        let _ = launcher.wait();
        unsafe {
            CloseHandle(given_handle);
        }
        assert_eq!(
            (control.adopted, control.refused),
            (1, 0),
            "really created: adopted"
        );
        assert_eq!(
            (verdict.adopted, verdict.refused),
            (0, 1),
            "parent given: refused"
        );
    }

    /// The record of an earlier holder of the shell's pid, which read the
    /// shell's start when it was written (another image, created by this
    /// process, verified), does not vouch for the shell: refused. Simulated:
    /// the record is pushed into the ring for a shell a command shell
    /// created.
    #[test]
    #[ignore = "needs the ETW kernel session (Administrator)"]
    #[serial_test::serial(store_writers)]
    fn the_record_of_an_earlier_holder_of_the_pid_does_not_vouch_for_the_shell() {
        assert!(
            crate::l7_etw::is_available(),
            "the ETW session is not running"
        );
        let mut launcher = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/c \"\"{}\" -NoProfile -NonInteractive -Command Start-Sleep -Seconds 6\"",
                shell()
            ))
            .spawn()
            .expect("spawn cmd launching powershell");
        let report = report_of(shell_created_by(launcher.id()));
        let start = crate::process_events::filetime_unix_ms(report.created).expect("its start");
        let earlier_image = std::path::Path::new(
            &std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
        )
        .join(r"System32\ARP.EXE")
        .to_string_lossy()
        .to_string();
        crate::process_events::push(crate::process_events::ProcessEvent {
            timestamp_ms: crate::process_events::now_ms(),
            kind: crate::process_events::ProcessEventKind::Exec,
            pid: report.pid,
            ppid: Some(std::process::id()),
            uid: None,
            process_name: "ARP.EXE".to_string(),
            process_path: earlier_image,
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
            process_start_ms: Some(start),
            creator_verified: Some(true),
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: None,
        });
        let adoption = crate::own_checks::adopt_reported_with(&[report], &shell(), |_| false);
        println!(
            "OWN_CHECK_ADOPT shell under an earlier holder's record pid={} {adoption:?}",
            report.pid
        );
        let _ = launcher.wait();
        assert_eq!((adoption.adopted, adoption.refused), (0, 1));
    }
}
