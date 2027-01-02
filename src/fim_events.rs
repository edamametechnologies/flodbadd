use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use tracing::debug;
use undeadlock::CustomDashMap;

pub static FIM_EVENT_RETENTION_TIMEOUT: ChronoDuration = ChronoDuration::hours(8);
pub const FIM_MAX_EVENTS: usize = 10000;
pub const FIM_HASH_SIZE_THRESHOLD: u64 = 10 * 1024 * 1024; // 10MB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FimEventType {
    Create,
    Modify,
    Delete,
    Rename,
}

impl fmt::Display for FimEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FimEventType::Create => write!(f, "CREATE"),
            FimEventType::Modify => write!(f, "MODIFY"),
            FimEventType::Delete => write!(f, "DELETE"),
            FimEventType::Rename => write!(f, "RENAME"),
        }
    }
}

/// What the monitor measured of a write in its layout hash scope
/// (`fim::FimLayoutHashScope`: an executable an installer writes into the
/// engine directories of its own staging layout), beside the write's own
/// `hash`. Both files are short-lived, so the monitor measures them itself,
/// in the seconds after the event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutHashMeasurement {
    /// The image the two values below were taken from: the writer's, as the
    /// event named it then. A later lookup can name another writer, and the
    /// values say nothing of that one: the store drops them when the writer's
    /// image changes, and a reader that holds the event and its measurement
    /// from two reads compares this path with the writer it reads
    /// ([`Self::is_about`]). `None`: no image measured.
    pub writer_image_path: Option<String>,
    /// The content hash (blake3, as `hash`) of the writer's own image. With
    /// `hash`, it tells a copy of the writer from another program. `None`:
    /// not measured (the image gone, larger than the scope's bound,
    /// unreadable, or the writer unknown).
    pub writer_image_hash: Option<String>,
    /// The write is the engine copy its writer's image makes of itself, and
    /// this many of its bytes changed value. A WiX Burn bundle copies its
    /// engine into its clean room: the first part of its own file, without
    /// the containers attached after it, with the signature fields its
    /// headers kept put back. The headers give the copy's length and every
    /// rewritten value, so the copy is known byte for byte and nothing else
    /// has a count (`burn_engine`), nor has a copy with more changed bytes
    /// than the scope's `max_patched_bytes`. `Some(0)` too when the write's
    /// content equals the whole image (`hash` equals `writer_image_hash`).
    /// `None`: another content, or not compared (the write never hashed, the
    /// image gone or unreadable before the comparison, the writer unknown).
    /// The write itself may be gone by then: its hash was taken from it.
    pub writer_image_prefix_patched_bytes: Option<u64>,
    /// While set, the monitor may still be taking the two values, until
    /// this time at the latest: a reader that grades the write by them waits
    /// for it. Set again when a lookup names another writer before
    /// `measurable_until`. `None`: the measurement is over, and a value still
    /// missing is unmeasured.
    pub pending_until: Option<DateTime<Utc>>,
    /// The end of the time the monitor gives this write's measurement;
    /// `None` once it looks no more. The monitor's own: a payload does not
    /// carry it.
    #[serde(skip)]
    pub measurable_until: Option<DateTime<Utc>>,
}

impl LayoutHashMeasurement {
    /// Whether the measured image is the one at `process_path` (an event's
    /// writer).
    pub fn is_about(&self, process_path: Option<&str>) -> bool {
        match (self.writer_image_path.as_deref(), process_path) {
            (Some(measured), Some(writer)) => {
                windows_path_key(measured) == windows_path_key(writer)
            }
            _ => false,
        }
    }
}

/// A Windows path as two sources of it compare: lowercased, `/` separators.
/// The layout hash scope is Windows paths, where the kernel session and the
/// directory notification name one file with another case and separators.
pub(crate) fn windows_path_key(path: &str) -> String {
    path.trim().replace('\\', "/").to_ascii_lowercase()
}

/// One file event. The helper ships these to the app in a positional
/// encoding (the file-events payload): the helper and the app must be the
/// same build, and a field added here changes the layout for both. The
/// payload names its layout with a version tag (`edamame_foundation`'s
/// `FIM_EVENTS_PAYLOAD_TAG`), which a field added here changes too. The
/// `#[serde(default)]` attributes below only serve named-field encodings
/// (JSON); they do not make a payload of another build readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimEvent {
    pub path: String,
    pub event_type: FimEventType,
    pub timestamp: DateTime<Utc>,
    pub size: Option<u64>,
    pub hash: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    /// Writer pid when the attribution source knew the instance (kernel-time
    /// ES / fanotify / ETW FileIo tables, live lsof). `None` = unmeasured
    /// (cache hits, parent-directory open-handle probes). Lets a consumer
    /// join the writer to its kernel exec record by pid instead of by image
    /// path.
    /// `#[serde(default)]`: in a named-field encoding a missing pid reads as
    /// unmeasured, never as a fabricated value (see the struct's note on the
    /// helper boundary).
    #[serde(default)]
    pub process_pid: Option<u32>,
    /// The writer was inferred, not measured: a process holding a directory
    /// open (the event's own path when it is a directory, or a parent the
    /// Windows tier-3b probe walked up to) may only have been enumerating
    /// it; on Windows while the ETW session measures writes, a process
    /// holding the file itself open is a guess as well (it may only be
    /// reading the file just changed). The flag lets a consumer tell such a
    /// writer from a measured one.
    /// `#[serde(default)]`: in a named-field encoding an event without the
    /// field reads as measured, which is what every event claimed before.
    #[serde(default)]
    pub writer_inferred: bool,
    /// No measured writer was attributed (none, or a guess:
    /// `writer_inferred`) and the monitor cannot show that nobody wrote the
    /// file: on macOS while the kernel source that names writers was not
    /// running yet (the Endpoint Security client still in its Full Disk
    /// Access check after an install, a macOS host, 2026-10-16); on Windows
    /// for every event without a measured writer (the kernel session's
    /// tables hold only the operations they could file under the path: a
    /// lookup under way, dropped, never queued, or that found nothing leaves
    /// it so, and a holder of the file the session does not vouch for, or of
    /// its directory, is a guess). Not "nobody wrote it": the measurement
    /// was missing, and a consumer should read it as degraded evidence,
    /// never as an absent writer. Set at insertion with or without a guess,
    /// and cleared only when a measured writer is named: a guess
    /// (`writer_inferred`) leaves it as it was, and a measured writer the
    /// monitor demotes to a guess sets it.
    /// `#[serde(default)]`: in a named-field encoding an event without the
    /// field reads as measured, as it was graded before.
    #[serde(default)]
    pub writer_unmeasured: bool,
    /// The monitor put this write in its layout hash scope
    /// ([`LayoutHashMeasurement`]). `None`: not in scope.
    pub layout_hash: Option<LayoutHashMeasurement>,
    /// Parent process name when attribution is available (ES, lsof).
    pub parent_process_name: Option<String>,
    /// Parent process path when attribution is available (ES, lsof).
    pub parent_process_path: Option<String>,
    pub is_sensitive: bool,
    pub labels: Vec<String>,
    pub uid: String,
    /// Wall-clock time at which the event was last mutated -- either
    /// when it was first inserted, or when one of its mutable fields
    /// (`process_name` / `process_path` / `hash`) was backfilled by a
    /// later attribution / content-hash pass. Used by the helper-to-app
    /// incremental fetch pipeline so the app cache only needs to ship
    /// events whose state has actually changed since the last tick.
    /// `#[serde(default = "Utc::now")]`: for a named-field encoding only.
    #[serde(default = "Utc::now")]
    pub last_modified: DateTime<Utc>,
}

impl FimEvent {
    pub fn compute_uid(path: &str, event_type: &FimEventType, timestamp: &DateTime<Utc>) -> String {
        let input = format!(
            "{}:{}:{}",
            path,
            event_type,
            timestamp.timestamp_nanos_opt().unwrap_or(0)
        );
        let hash = blake3::hash(input.as_bytes());
        hash.to_hex()[..24].to_string()
    }

    /// Name the event's writer. What was measured of another image than this
    /// writer's says nothing of it and is dropped; the monitor measures the
    /// new one while the write's time lasts, and a reader waits for it
    /// ([`LayoutHashMeasurement::pending_until`]). After that it stays
    /// unmeasured.
    fn set_writer(&mut self, name: Option<String>, path: Option<String>, pid: Option<u32>) {
        self.process_name = name;
        self.process_path = path;
        self.process_pid = pid;
        let Some(measurement) = self.layout_hash.as_mut() else {
            return;
        };
        if measurement.writer_image_path.is_none()
            || measurement.is_about(self.process_path.as_deref())
        {
            return;
        }
        measurement.writer_image_path = None;
        measurement.writer_image_hash = None;
        measurement.writer_image_prefix_patched_bytes = None;
        if measurement.pending_until.is_none() {
            measurement.pending_until = measurement
                .measurable_until
                .filter(|until| *until > Utc::now());
        }
    }
}

/// Minimum spacing of the retention sweep (a full `retain` over the store).
const RETENTION_SWEEP_INTERVAL_MS: i64 = 5_000;

/// How long after its notification an event is first judged by
/// [`FimEventStore::exclude_own_check_files`]: the file monitor's deferred
/// lookups have settled its writer by then
/// ([`crate::fim_attribution::WRITER_SETTLE_MS`]).
pub const OWN_CHECK_FILE_SETTLE_MS: i64 = crate::fim_attribution::WRITER_SETTLE_MS as i64;

/// The oldest event [`FimEventStore::exclude_own_check_files`] judges: the
/// kernel tables keep a write's record this long, and an event whose record
/// is gone cannot be measured again (`fim` asserts it). An older event is
/// kept, whatever its writer.
pub const OWN_CHECK_FILE_HORIZON_MS: i64 = 30_000;

/// A write as the kernel recorded it: the process that made it and the
/// operation's kernel time (epoch milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelWrite {
    pub pid: u32,
    pub at_ms: i64,
}

/// The files [`FimEventStore::exclude_own_check_files`] may keep out of the
/// store, by name and place only: a name starting with one of the probe
/// prefixes (the caller's data, compared in lower case), directly in one of
/// the resolved temp directories (the caller's: the user profile's and the
/// system's, compared as Windows compares paths). The name and the place
/// only narrow what a recorded check may keep out; its measured write
/// decides. Empty when either list is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnCheckFileShape {
    prefixes: Vec<String>,
    temp_dirs: Vec<String>,
}

impl OwnCheckFileShape {
    pub fn new(prefixes: &[String], temp_dirs: &[String]) -> Self {
        let mut prefixes: Vec<String> = prefixes
            .iter()
            .map(|prefix| prefix.trim().to_ascii_lowercase())
            .filter(|prefix| !prefix.is_empty())
            .collect();
        prefixes.sort();
        prefixes.dedup();
        let mut temp_dirs: Vec<String> = temp_dirs
            .iter()
            .map(|dir| normalized_dir(dir))
            .filter(|dir| !dir.is_empty())
            .collect();
        temp_dirs.sort();
        temp_dirs.dedup();
        Self {
            prefixes,
            temp_dirs,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty() || self.temp_dirs.is_empty()
    }

    /// The measured writer's pid of an event of this shape: not sensitive,
    /// its writer named and given by a pid, neither guessed
    /// (`writer_inferred`) nor unmeasured. `None` otherwise.
    fn writer_of(&self, event: &FimEvent) -> Option<u32> {
        if event.is_sensitive || event.writer_inferred || event.writer_unmeasured {
            return None;
        }
        if process_attribution_missing(event) {
            return None;
        }
        let pid = event.process_pid.filter(|pid| *pid > 0)?;
        let leaf = event
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !self.prefixes.iter().any(|prefix| leaf.starts_with(prefix)) {
            return None;
        }
        let normalized = crate::win_path_normalize::normalize_win_path(&event.path);
        let (parent, _) = normalized.rsplit_once('\\')?;
        self.temp_dirs
            .iter()
            .any(|dir| dir == parent)
            .then_some(pid)
    }
}

/// A directory as [`OwnCheckFileShape`] compares it: normalized as Windows
/// compares paths, without a trailing separator.
fn normalized_dir(dir: &str) -> String {
    crate::win_path_normalize::normalize_win_path(dir.trim())
        .trim_end_matches('\\')
        .to_string()
}

/// The same writer on two readings of an event.
fn same_writer(a: &FimEvent, b: &FimEvent) -> bool {
    a.process_pid == b.process_pid
        && a.process_name == b.process_name
        && a.process_path == b.process_path
        && a.writer_inferred == b.writer_inferred
        && a.writer_unmeasured == b.writer_unmeasured
}

/// How long the uid of an excluded event stays readable by an incremental
/// reader ([`FimEventStore::excluded_since`]); one that reads less often
/// keeps such events in its copy.
const EXCLUDED_UID_TTL_MS: i64 = 600_000;

/// The most excluded uids kept for incremental readers.
const EXCLUDED_UID_MAX: usize = 8_192;

pub struct FimEventStore {
    events: DashMap<String, FimEvent>,
    max_events: usize,
    retention: ChronoDuration,
    /// Unix milliseconds of the last retention sweep (see `prune_if_needed`).
    last_retention_sweep_ms: AtomicI64,
    /// The uids [`Self::exclude_own_check_files`] removed, with when: an
    /// incremental reader that copied an event before it was judged drops
    /// its copy ([`Self::excluded_since`]).
    excluded: CustomDashMap<String, DateTime<Utc>>,
    /// Events [`Self::exclude_own_check_files`] removed since the store was
    /// created.
    own_check_files_excluded: AtomicU64,
}

impl FimEventStore {
    pub fn new() -> Self {
        Self::with_limits(FIM_MAX_EVENTS, FIM_EVENT_RETENTION_TIMEOUT)
    }

    pub fn with_limits(max_events: usize, retention: ChronoDuration) -> Self {
        Self {
            events: DashMap::new(),
            max_events,
            retention,
            last_retention_sweep_ms: AtomicI64::new(i64::MIN),
            excluded: CustomDashMap::new("fim_excluded_own_check_events"),
            own_check_files_excluded: AtomicU64::new(0),
        }
    }

    pub fn insert(&self, event: FimEvent) {
        self.events.insert(event.uid.clone(), event);
        self.prune_if_needed();
    }

    /// Insert a batch and prune once. The app core merges thousands of
    /// helper events per sync (a `pip install`, a build); pruning per event
    /// made that merge quadratic in the store size.
    pub fn insert_batch<I: IntoIterator<Item = FimEvent>>(&self, events: I) -> usize {
        let mut inserted = 0usize;
        for event in events {
            self.events.insert(event.uid.clone(), event);
            inserted += 1;
        }
        if inserted > 0 {
            self.prune_if_needed();
        }
        inserted
    }

    pub fn get_all_events(&self) -> Vec<FimEvent> {
        let mut events: Vec<FimEvent> = self.events.iter().map(|e| e.value().clone()).collect();
        events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        events
    }

    pub fn get_events_since(&self, since: DateTime<Utc>) -> Vec<FimEvent> {
        let mut events: Vec<FimEvent> = self
            .events
            .iter()
            .filter(|e| e.value().timestamp >= since)
            .map(|e| e.value().clone())
            .collect();
        events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        events
    }

    /// Return events whose `last_modified` is strictly newer than `since`.
    /// Mirrors `FlodbaddCapture::get_sessions(incremental=true)` semantics:
    /// the caller stores its own cursor (`since`) and asks the store "what
    /// changed since I last looked", picking up both fresh inserts AND
    /// later backfill updates (process attribution, content hash) on
    /// existing events.
    pub fn get_events_modified_since(&self, since: DateTime<Utc>) -> Vec<FimEvent> {
        let mut events: Vec<FimEvent> = self
            .events
            .iter()
            .filter(|e| e.value().last_modified > since)
            .map(|e| e.value().clone())
            .collect();
        events.sort_by(|a, b| b.last_modified.cmp(&a.last_modified));
        events
    }

    /// `(uid, last_modified)` of every event: the store's keys, without the
    /// events. A reader that keeps its own record of what it has seen finds
    /// the entries new to it here and fetches those by uid
    /// (`events_by_uids`) instead of copying the store to look.
    pub fn uids_and_modified(&self) -> Vec<(String, DateTime<Utc>)> {
        self.events
            .iter()
            .map(|e| (e.key().clone(), e.value().last_modified))
            .collect()
    }

    /// `(uid, measurement)` of the events with these uids that the monitor
    /// put in its layout hash scope ([`FimEvent::layout_hash`]), without
    /// copying the events.
    pub fn layout_hash_measurements(
        &self,
        uids: &[String],
    ) -> Vec<(String, LayoutHashMeasurement)> {
        uids.iter()
            .filter_map(|uid| {
                let event = self.events.get(uid)?;
                let measurement = event.value().layout_hash.clone()?;
                Some((uid.clone(), measurement))
            })
            .collect()
    }

    /// The events with these uids, in the given order; a uid the store no
    /// longer holds is skipped.
    pub fn events_by_uids(&self, uids: &[String]) -> Vec<FimEvent> {
        uids.iter()
            .filter_map(|uid| self.events.get(uid).map(|e| e.value().clone()))
            .collect()
    }

    pub fn get_sensitive_events(&self) -> Vec<FimEvent> {
        let mut events: Vec<FimEvent> = self
            .events
            .iter()
            .filter(|e| e.value().is_sensitive)
            .map(|e| e.value().clone())
            .collect();
        events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        events
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn clear(&self) {
        self.events.clear();
        self.excluded.clear();
    }

    /// Keep out of the store the probe files a shell this product launched
    /// for its own checks wrote into its temp directory
    /// (`crate::own_checks`). An event is removed when all of these hold:
    /// - it has the shape (`shape`): a probe name directly in a resolved
    ///   temp directory, not sensitive, a measured writer pid;
    /// - `kernel_write` measures it now: the kernel's record of the write
    ///   (or the delete, the rename) the event's writer came from, by the
    ///   same pid. No record (no kernel session, a writer read from a
    ///   holder, a record gone) keeps the event;
    /// - `launched_at(pid, at_ms)`: at the write's kernel time the pid was a
    ///   process recorded as launched by this product.
    ///
    /// Another process writing the same name, a guessed or missing writer,
    /// a pid reused after the check's release, a write made before the check
    /// existed, any other file the check wrote: kept. An event is judged from
    /// [`OWN_CHECK_FILE_SETTLE_MS`] to [`OWN_CHECK_FILE_HORIZON_MS`] after it,
    /// on every call, so a check recorded after its event (a launcher's
    /// report on its way) is still seen, and judged again as it is at the
    /// removal. Returns how many events it removed; their uids stay readable
    /// by an incremental reader ([`Self::excluded_since`]).
    pub fn exclude_own_check_files(
        &self,
        now: DateTime<Utc>,
        shape: &OwnCheckFileShape,
        kernel_write: impl Fn(&FimEvent) -> Option<KernelWrite>,
        launched_at: impl Fn(u32, i64) -> bool,
    ) -> usize {
        self.prune_excluded(Utc::now());
        if shape.is_empty() {
            return 0;
        }
        // The candidates first, by shape and age, without measuring them
        // while the store is being read.
        let candidates: Vec<FimEvent> = self
            .events
            .iter()
            .filter(|entry| {
                let age_ms = now
                    .signed_duration_since(entry.value().timestamp)
                    .num_milliseconds();
                (OWN_CHECK_FILE_SETTLE_MS..=OWN_CHECK_FILE_HORIZON_MS).contains(&age_ms)
                    && shape.writer_of(entry.value()).is_some()
            })
            .map(|entry| entry.value().clone())
            .collect();
        let mut removed = 0;
        for event in candidates {
            let Some(pid) = shape.writer_of(&event) else {
                continue;
            };
            let Some(write) = kernel_write(&event) else {
                continue;
            };
            if write.pid != pid || !launched_at(pid, write.at_ms) {
                continue;
            }
            // The event may have changed since it was read (a later lookup
            // named another writer): removed only as it was judged.
            let still = self.events.remove_if(&event.uid, |_, current| {
                same_writer(current, &event) && shape.writer_of(current) == Some(pid)
            });
            if still.is_some() {
                // Stamped as it is removed: a reader's cursor taken before
                // this moment lists it.
                self.excluded.insert(event.uid.clone(), Utc::now());
                removed += 1;
            }
        }
        if removed > 0 {
            self.own_check_files_excluded
                .fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// The uids [`Self::exclude_own_check_files`] removed after `since`, for
    /// an incremental reader to drop its copies. Kept
    /// [`EXCLUDED_UID_TTL_MS`]: a reader that reads less often keeps them.
    pub fn excluded_since(&self, since: DateTime<Utc>) -> Vec<String> {
        self.excluded
            .iter()
            .filter(|entry| *entry.value() > since)
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Events [`Self::exclude_own_check_files`] removed since the store was
    /// created.
    pub fn own_check_files_excluded(&self) -> u64 {
        self.own_check_files_excluded.load(Ordering::Relaxed)
    }

    /// Remove, of the events with these uids (those another store kept out,
    /// [`Self::excluded_since`]), the ones of `shape`: a probe name directly
    /// in a resolved temp directory with a measured writer. A uid naming any
    /// other event in this copy removes nothing, so a list cannot take from
    /// it what the store that made the list would not have judged. Returns
    /// how many were removed.
    pub fn remove_excluded_events(&self, uids: &[String], shape: &OwnCheckFileShape) -> usize {
        if shape.is_empty() {
            return 0;
        }
        uids.iter()
            .filter(|uid| {
                self.events
                    .remove_if(uid.as_str(), |_, event| shape.writer_of(event).is_some())
                    .is_some()
            })
            .count()
    }

    fn prune_excluded(&self, now: DateTime<Utc>) {
        let cutoff = now - ChronoDuration::milliseconds(EXCLUDED_UID_TTL_MS);
        self.excluded.retain(|_, at| *at > cutoff);
        let excess = self.excluded.len().saturating_sub(EXCLUDED_UID_MAX);
        if excess > 0 {
            let mut oldest: Vec<(DateTime<Utc>, String)> = self
                .excluded
                .iter()
                .map(|entry| (*entry.value(), entry.key().clone()))
                .collect();
            oldest.sort_unstable();
            for (_, uid) in oldest.into_iter().take(excess) {
                self.excluded.remove(&uid);
            }
        }
    }

    /// Newest `timestamp` over the store, `None` when empty. One pass over
    /// the entries, no copy: the status readers used to sort a clone of the
    /// whole store for this one value.
    pub fn latest_timestamp(&self) -> Option<DateTime<Utc>> {
        self.events.iter().map(|e| e.value().timestamp).max()
    }

    /// The newest `max` events matching `pred`, newest first.
    ///
    /// Only the `(timestamp, uid)` of each match is gathered before the
    /// selection, and only the selected events are cloned. The callers run
    /// this on every `get_file_events` (thousands of times a day on a
    /// host), each used to clone every match of a 10,000-event store, sort
    /// the clones and keep a handful.
    pub fn recent_matching(&self, max: usize, pred: impl Fn(&FimEvent) -> bool) -> Vec<FimEvent> {
        if max == 0 {
            return Vec::new();
        }
        let mut keys: Vec<(DateTime<Utc>, String)> = self
            .events
            .iter()
            .filter(|e| pred(e.value()))
            .map(|e| (e.value().timestamp, e.key().clone()))
            .collect();
        if keys.len() > max {
            // Newest first: the `max` newest end up before index `max`.
            keys.select_nth_unstable_by(max - 1, |a, b| b.0.cmp(&a.0));
            keys.truncate(max);
        }
        keys.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        keys.into_iter()
            .filter_map(|(_, uid)| self.events.get(&uid).map(|e| e.value().clone()))
            .collect()
    }

    /// The event `uid`, and the other events on its file (paths compared as
    /// `key` folds them) timestamped from its time to `within` after it,
    /// oldest first. `None` when the store does not hold `uid`. Only the
    /// events in that span have their path folded.
    pub fn events_on_path_after(
        &self,
        uid: &str,
        within: ChronoDuration,
        key: impl Fn(&str) -> String,
    ) -> Option<(FimEvent, Vec<FimEvent>)> {
        let event = self.events.get(uid).map(|e| e.value().clone())?;
        let until = event.timestamp + within;
        let path_key = key(&event.path);
        let mut later: Vec<FimEvent> = self
            .events
            .iter()
            .filter(|e| {
                let other = e.value();
                other.uid != event.uid
                    && other.timestamp >= event.timestamp
                    && other.timestamp <= until
                    && key(&other.path) == path_key
            })
            .map(|e| e.value().clone())
            .collect();
        later.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.uid.cmp(&b.uid))
        });
        Some((event, later))
    }

    pub fn get_recent_events_missing_process_attribution(
        &self,
        max_events: usize,
    ) -> Vec<FimEvent> {
        self.recent_matching(max_events, process_attribution_missing)
    }

    /// Like [`Self::get_recent_events_missing_process_attribution`], but only
    /// returns events that the drain-time backfill will actually probe:
    /// sensitive, non-delete, attribution still missing.
    ///
    /// Selecting at the store layer (instead of taking any missing-attribution
    /// event and filtering later) keeps `/tmp` / explicit-watch churn from
    /// occupying the backfill window and starving Keychain / credential-store
    /// candidates that need Tier-3 `lsof` / open-handle probes.
    pub fn get_recent_sensitive_events_missing_process_attribution(
        &self,
        max_events: usize,
    ) -> Vec<FimEvent> {
        self.recent_matching(max_events, |event| {
            process_attribution_missing(event)
                && event.is_sensitive
                && event.event_type != FimEventType::Delete
        })
    }

    pub fn update_process_attribution(
        &self,
        uid: &str,
        process_name: Option<String>,
        process_path: Option<String>,
        process_pid: Option<u32>,
        inferred: bool,
    ) {
        if process_name.is_none() && process_path.is_none() && process_pid.is_none() {
            return;
        }

        if let Some(mut event) = self.events.get_mut(uid) {
            let mut changed = false;
            let had_writer = [&event.process_name, &event.process_path]
                .iter()
                .any(|value| value.as_deref().is_some_and(|v| !v.trim().is_empty()));
            if event.process_pid.is_none() && process_pid.is_some() {
                event.process_pid = process_pid;
                changed = true;
            }
            if event
                .process_name
                .as_deref()
                .map(|value| value.trim().is_empty())
                .unwrap_or(true)
            {
                if process_name.is_some() {
                    changed = true;
                }
                event.process_name = process_name;
            }

            if event
                .process_path
                .as_deref()
                .map(|value| value.trim().is_empty())
                .unwrap_or(true)
            {
                if process_path.is_some() {
                    changed = true;
                }
                event.process_path = process_path;
            }

            // The writer this call filled in is as measured as its source; a
            // writer already on the event keeps its own provenance. A
            // measured writer named is no longer an unmeasured one; a guess
            // leaves the event as unmeasured as it was.
            if !had_writer && (event.process_name.is_some() || event.process_path.is_some()) {
                event.writer_inferred = inferred;
                if !inferred {
                    changed |= event.writer_unmeasured;
                    event.writer_unmeasured = false;
                }
            }

            if changed {
                event.last_modified = Utc::now();
            }
        }
    }

    /// The writer's image path as the event holds it now (attribution may
    /// have been backfilled since it was inserted), and whether that writer
    /// is only a guess ([`FimEvent::writer_inferred`]).
    pub fn writer_image(&self, uid: &str) -> Option<(String, bool)> {
        let event = self.events.get(uid)?;
        let path = event
            .process_path
            .clone()
            .filter(|path| !path.trim().is_empty())?;
        Some((path, event.writer_inferred))
    }

    /// Record the hash of the writer's image `image` on an event in the
    /// layout hash scope ([`LayoutHashMeasurement::writer_image_hash`]).
    /// Nothing is recorded of an image that is no longer the event's
    /// writer's; the first hash recorded of one image stays.
    pub fn record_writer_image_hash(&self, uid: &str, image: &str, hash: String) {
        let Some(mut event) = self.events.get_mut(uid) else {
            return;
        };
        let measured = LayoutHashMeasurement {
            writer_image_path: Some(image.to_string()),
            ..Default::default()
        };
        if !measured.is_about(event.process_path.as_deref()) {
            return;
        }
        let Some(measurement) = event.layout_hash.as_mut() else {
            return;
        };
        if measurement.is_about(Some(image)) {
            return;
        }
        measurement.writer_image_path = measured.writer_image_path;
        measurement.writer_image_hash = Some(hash);
        measurement.writer_image_prefix_patched_bytes = None;
        event.last_modified = Utc::now();
    }

    /// Record how many bytes the engine copy `image` makes of itself has
    /// rewritten, on the event of that copy
    /// ([`LayoutHashMeasurement::writer_image_prefix_patched_bytes`]).
    /// Nothing is recorded when the image measured for the event is another
    /// one; the first count recorded of one image stays.
    pub fn record_writer_image_prefix(&self, uid: &str, image: &str, patched_bytes: u64) {
        let Some(mut event) = self.events.get_mut(uid) else {
            return;
        };
        let Some(measurement) = event.layout_hash.as_mut() else {
            return;
        };
        if !measurement.is_about(Some(image))
            || measurement.writer_image_prefix_patched_bytes.is_some()
        {
            return;
        }
        measurement.writer_image_prefix_patched_bytes = Some(patched_bytes);
        event.last_modified = Utc::now();
    }

    /// The monitor has measured this write and the image `image`: the
    /// measurement is over ([`LayoutHashMeasurement::pending_until`]), unless
    /// that image is no longer the event's writer's, or its writer is only a
    /// guess ([`FimEvent::writer_inferred`]) a later lookup may replace.
    pub fn settle_layout_hash(&self, uid: &str, image: &str) {
        let Some(mut event) = self.events.get_mut(uid) else {
            return;
        };
        if event.writer_inferred {
            return;
        }
        let Some(measurement) = event.layout_hash.as_mut() else {
            return;
        };
        if measurement.is_about(Some(image)) && measurement.pending_until.take().is_some() {
            event.last_modified = Utc::now();
        }
    }

    /// The monitor does not look at this write any more
    /// ([`LayoutHashMeasurement::pending_until`]): what it could not measure
    /// stays unmeasured, also for a writer named later.
    pub fn finish_layout_hash(&self, uid: &str) {
        if let Some(mut event) = self.events.get_mut(uid) {
            let Some(measurement) = event.layout_hash.as_mut() else {
                return;
            };
            measurement.measurable_until = None;
            if measurement.pending_until.take().is_some() {
                event.last_modified = Utc::now();
            }
        }
    }

    /// Put the actor a kernel table measured on the event `uid`: over a
    /// missing one, or over one that was only inferred (a process holding
    /// the file or a parent open when the event was handled). An actor
    /// already measured stays: a later lookup has no better claim to the
    /// event than the earlier one. `true` when the event changed; its
    /// `last_modified` moves then, so an incremental reader sees the
    /// correction.
    pub fn attribute_measured_actor(
        &self,
        uid: &str,
        process_name: String,
        process_path: String,
        process_pid: u32,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        if !process_attribution_missing(&event) && !event.writer_inferred {
            return false;
        }
        let name = Some(process_name).filter(|name| !name.trim().is_empty());
        let path = Some(process_path).filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        event.set_writer(name, path, Some(process_pid).filter(|pid| *pid > 0));
        event.writer_inferred = false;
        event.writer_unmeasured = false;
        event.last_modified = Utc::now();
        true
    }

    /// Replace the event's actor with a measured one, whatever it had. Only
    /// for an actor read from a record nearer to the event than the record
    /// its current actor was read from (the earlier one was the previous
    /// operation of the path, the event's own not delivered yet), or than
    /// the path cache's name. `true` when the event changed.
    pub fn supersede_actor(
        &self,
        uid: &str,
        process_name: String,
        process_path: String,
        process_pid: u32,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        let name = Some(process_name).filter(|name| !name.trim().is_empty());
        let path = Some(process_path).filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        let pid = Some(process_pid).filter(|pid| *pid > 0);
        if event.process_name == name
            && event.process_path == path
            && event.process_pid == pid
            && !event.writer_inferred
        {
            return false;
        }
        event.set_writer(name, path, pid);
        event.writer_inferred = false;
        event.writer_unmeasured = false;
        event.last_modified = Utc::now();
        true
    }

    /// Settle the holder an event was given as a provisional guess: the
    /// holder chosen once the kernel session's view of each holder is known,
    /// measured or still a guess. An event whose actor has been measured
    /// meanwhile (a record arrived) is left alone. `true` when it changed.
    pub fn settle_holder(
        &self,
        uid: &str,
        process_name: Option<String>,
        process_path: Option<String>,
        process_pid: u32,
        inferred: bool,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        if !event.writer_inferred {
            return false;
        }
        let name = process_name.filter(|name| !name.trim().is_empty());
        let path = process_path.filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        let pid = Some(process_pid).filter(|pid| *pid > 0);
        if event.process_name == name
            && event.process_path == path
            && event.process_pid == pid
            && event.writer_inferred == inferred
        {
            return false;
        }
        event.set_writer(name, path, pid);
        event.writer_inferred = inferred;
        if !inferred {
            event.writer_unmeasured = false;
        }
        event.last_modified = Utc::now();
        true
    }

    /// Name the process whose close of the file came nearest before the
    /// notification, whatever the event had: measured when the kernel
    /// session vouches for its close as the one that raised the event, a
    /// guess otherwise. Only for the deferred lookup's closer, after a
    /// record older than the delivery window (the previous write of the
    /// path) or in place of a guess or a cached name. `true` when the event
    /// changed.
    pub fn name_closer(
        &self,
        uid: &str,
        process_name: Option<String>,
        process_path: Option<String>,
        process_pid: u32,
        measured: bool,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        let name = process_name.filter(|name| !name.trim().is_empty());
        let path = process_path.filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        let pid = Some(process_pid).filter(|pid| *pid > 0);
        if event.process_name == name
            && event.process_path == path
            && event.process_pid == pid
            && event.writer_inferred == !measured
        {
            return false;
        }
        let was_measured = !event.writer_inferred && !process_attribution_missing(&event);
        event.set_writer(name, path, pid);
        event.writer_inferred = !measured;
        if measured {
            event.writer_unmeasured = false;
        } else if was_measured {
            event.writer_unmeasured = true;
        }
        event.last_modified = Utc::now();
        true
    }

    /// Replace the holder settled earlier as the measured writer of the
    /// event (`settled_pid`), which a later reading of the kernel session
    /// showed holding the file only through another process's object. An
    /// event whose writer is no longer that measured holder (a record named
    /// another since) is left alone. `true` when the event changed.
    pub fn revise_holder(
        &self,
        uid: &str,
        settled_pid: u32,
        process_name: Option<String>,
        process_path: Option<String>,
        process_pid: u32,
        inferred: bool,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        if event.writer_inferred || event.process_pid != Some(settled_pid) {
            return false;
        }
        let name = process_name.filter(|name| !name.trim().is_empty());
        let path = process_path.filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        event.set_writer(name, path, Some(process_pid).filter(|pid| *pid > 0));
        event.writer_inferred = inferred;
        // The measured holder it replaces was the measurement.
        event.writer_unmeasured = inferred;
        event.last_modified = Utc::now();
        true
    }

    /// Keep the event's actor, as a guess: one read from a record older
    /// than the delivery window (the previous write of the path), when the
    /// kernel session forgot the file around the event, so nothing it saw
    /// vouches for that process or any other. The event is unmeasured again.
    /// `true` when the event changed.
    pub fn doubt_actor(&self, uid: &str) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        if event.writer_inferred || process_attribution_missing(&event) {
            return false;
        }
        event.writer_inferred = true;
        event.writer_unmeasured = true;
        event.last_modified = Utc::now();
        true
    }

    /// Name a process as the inferred writer of an event that has no writer
    /// or an inferred one: a guess never replaces a measurement, and leaves
    /// the event as unmeasured as it was (`writer_unmeasured`). `true` when
    /// the event changed.
    pub fn infer_writer(
        &self,
        uid: &str,
        process_name: Option<String>,
        process_path: Option<String>,
        process_pid: u32,
    ) -> bool {
        let Some(mut event) = self.events.get_mut(uid) else {
            return false;
        };
        if !process_attribution_missing(&event) && !event.writer_inferred {
            return false;
        }
        let name = process_name.filter(|name| !name.trim().is_empty());
        let path = process_path.filter(|path| !path.trim().is_empty());
        if name.is_none() && path.is_none() {
            return false;
        }
        let pid = Some(process_pid).filter(|pid| *pid > 0);
        if event.process_name == name
            && event.process_path == path
            && event.process_pid == pid
            && event.writer_inferred
        {
            return false;
        }
        event.set_writer(name, path, pid);
        event.writer_inferred = true;
        event.last_modified = Utc::now();
        true
    }

    pub fn update_content_hash(&self, uid: &str, hash: Option<String>) {
        let Some(hash) = hash else {
            return;
        };

        if let Some(mut event) = self.events.get_mut(uid) {
            if event.hash.is_none() {
                event.hash = Some(hash);
                event.last_modified = Utc::now();
            }
        }
    }

    /// [`Self::has_suspicious_events`] with the CloudModel temp patterns the
    /// attack-pattern detector uses, so both surfaces flag the same events.
    pub fn has_suspicious_events_with(&self, extra_temp_patterns: &[String]) -> bool {
        self.events.iter().any(|e| {
            let ev = e.value();
            ev.is_sensitive || is_temp_directory_path_with(&ev.path, extra_temp_patterns)
        })
    }

    pub fn has_suspicious_events(&self) -> bool {
        self.events.iter().any(|e| {
            let ev = e.value();
            ev.is_sensitive || is_temp_directory_path(&ev.path)
        })
    }

    /// Retention and size cap, amortized.
    ///
    /// Both used to run in full on EVERY insert: a `retain` over the whole
    /// store, and -- once the store sat at `max_events`, which a busy dev host
    /// reaches within minutes -- a collect + sort of every entry to evict one.
    /// Inserting a 7 000-event burst into a full store therefore cost 7 000
    /// full sorts; on the dev Mac the app core's FIM mirror spent 4-11 minutes
    /// per sync in that loop (2026-09-28 FP simulation), and the helper paid
    /// the same per event on its own store. Now:
    ///   * the retention sweep runs at most every `RETENTION_SWEEP_INTERVAL_MS`
    ///     (an expired event may outlive its cutoff by that much), and
    ///   * the cap evicts down to a low watermark 10% under `max_events`, so
    ///     at the cap the O(n) selection runs once per `max_events / 10`
    ///     inserts instead of once per insert. The store never holds more than
    ///     `max_events` after an insert returns.
    fn prune_if_needed(&self) {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let last = self.last_retention_sweep_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) >= RETENTION_SWEEP_INTERVAL_MS
            && self
                .last_retention_sweep_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let cutoff = now - self.retention;
            self.events.retain(|_, v| v.timestamp > cutoff);
        }

        // Cap by snapshot length with saturating_sub: concurrent DashMap
        // mutations can shrink live len below max_events after the check.
        if self.events.len() > self.max_events {
            let low_watermark = self.max_events - self.max_events / 10;
            let mut events: Vec<(DateTime<Utc>, String)> = self
                .events
                .iter()
                .map(|e| (e.value().timestamp, e.key().clone()))
                .collect();
            let to_remove = events.len().saturating_sub(low_watermark);
            if to_remove == 0 {
                return;
            }
            if to_remove < events.len() {
                events.select_nth_unstable(to_remove - 1);
            }
            for (_, uid) in events.into_iter().take(to_remove) {
                self.events.remove(&uid);
                debug!("FIM: pruned event {}", uid);
            }
        }
    }
}

pub(crate) fn process_attribution_missing(event: &FimEvent) -> bool {
    event
        .process_name
        .as_deref()
        .map(|value| value.trim().is_empty())
        .unwrap_or(true)
        && event
            .process_path
            .as_deref()
            .map(|value| value.trim().is_empty())
            .unwrap_or(true)
}

impl Default for FimEventStore {
    fn default() -> Self {
        Self::new()
    }
}

pub use crate::temp_paths::{is_temp_directory_path, is_temp_directory_path_with};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fim_event_uid_deterministic() {
        let ts = Utc::now();
        let uid1 = FimEvent::compute_uid("/test/file.txt", &FimEventType::Create, &ts);
        let uid2 = FimEvent::compute_uid("/test/file.txt", &FimEventType::Create, &ts);
        assert_eq!(uid1, uid2);
    }

    #[test]
    fn test_fim_event_uid_differs_for_different_inputs() {
        let ts = Utc::now();
        let uid1 = FimEvent::compute_uid("/test/file1.txt", &FimEventType::Create, &ts);
        let uid2 = FimEvent::compute_uid("/test/file2.txt", &FimEventType::Create, &ts);
        assert_ne!(uid1, uid2);
    }

    #[test]
    fn test_fim_event_store_insert_and_retrieve() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let event = FimEvent {
            path: "/test/file.txt".to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(100),
            hash: Some("abc123".to_string()),
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid("/test/file.txt", &FimEventType::Create, &ts),
            layout_hash: None,
            last_modified: ts,
        };
        store.insert(event.clone());
        assert_eq!(store.event_count(), 1);
        let events = store.get_all_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, "/test/file.txt");
    }

    #[test]
    fn uid_listing_and_fetch_by_uid_read_without_copying_the_store() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let older = ts - ChronoDuration::minutes(30);
        let make = |path: &str, last_modified: DateTime<Utc>| FimEvent {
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
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid(path, &FimEventType::Modify, &ts),
            layout_hash: None,
            last_modified,
        };
        let recent = make("/w/recent", ts);
        let stale = make("/w/stale", older);
        store.insert(recent.clone());
        store.insert(stale.clone());

        let mut listing = store.uids_and_modified();
        listing.sort();
        let mut expected = vec![(recent.uid.clone(), ts), (stale.uid.clone(), older)];
        expected.sort();
        assert_eq!(listing, expected);

        let fetched = store.events_by_uids(&[
            stale.uid.clone(),
            "not-in-the-store".to_string(),
            recent.uid.clone(),
        ]);
        let paths: Vec<&str> = fetched.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/w/stale", "/w/recent"]);
        assert!(store.events_by_uids(&[]).is_empty());
    }

    #[test]
    fn test_fim_event_store_sensitive_filtering() {
        let store = FimEventStore::new();
        let ts = Utc::now();

        let sensitive = FimEvent {
            path: "/home/user/.ssh/id_rsa".to_string(),
            event_type: FimEventType::Modify,
            timestamp: ts,
            size: Some(2048),
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: true,
            labels: vec!["ssh".to_string()],
            uid: FimEvent::compute_uid("/home/user/.ssh/id_rsa", &FimEventType::Modify, &ts),
            layout_hash: None,
            last_modified: ts,
        };

        let normal = FimEvent {
            path: "/tmp/build.log".to_string(),
            event_type: FimEventType::Create,
            timestamp: ts + ChronoDuration::seconds(1),
            size: Some(500),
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
            uid: FimEvent::compute_uid(
                "/tmp/build.log",
                &FimEventType::Create,
                &(ts + ChronoDuration::seconds(1)),
            ),
            layout_hash: None,
            last_modified: ts + ChronoDuration::seconds(1),
        };

        store.insert(sensitive);
        store.insert(normal);
        assert_eq!(store.event_count(), 2);
        assert_eq!(store.get_sensitive_events().len(), 1);
        assert_eq!(store.get_sensitive_events()[0].labels, vec!["ssh"]);
    }

    #[test]
    fn test_recent_events_missing_process_attribution_only_returns_missing_recent_first() {
        let store = FimEventStore::new();
        let older_ts = Utc::now() - ChronoDuration::minutes(2);
        let newer_ts = Utc::now() - ChronoDuration::minutes(1);

        store.insert(FimEvent {
            path: "/tmp/with-process.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: older_ts,
            size: None,
            hash: None,
            process_name: Some("cursor".to_string()),
            process_path: Some("/Applications/Cursor.app".to_string()),
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid("/tmp/with-process.txt", &FimEventType::Modify, &older_ts),
            layout_hash: None,
            last_modified: older_ts,
        });
        store.insert(FimEvent {
            path: "/tmp/missing-older.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: older_ts,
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
            uid: FimEvent::compute_uid("/tmp/missing-older.txt", &FimEventType::Modify, &older_ts),
            layout_hash: None,
            last_modified: older_ts,
        });
        let newest_uid =
            FimEvent::compute_uid("/tmp/missing-newer.txt", &FimEventType::Create, &newer_ts);
        store.insert(FimEvent {
            path: "/tmp/missing-newer.txt".to_string(),
            event_type: FimEventType::Create,
            timestamp: newer_ts,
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
            uid: newest_uid.clone(),
            layout_hash: None,
            last_modified: newer_ts,
        });

        let missing = store.get_recent_events_missing_process_attribution(1);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].uid, newest_uid);
    }

    #[test]
    fn test_get_recent_sensitive_events_missing_skips_temp_and_delete() {
        let store = FimEventStore::new();
        let now = Utc::now();
        let older = now - chrono::Duration::seconds(5);

        // Non-sensitive /tmp churn -- must not occupy the sensitive window.
        store.insert(FimEvent {
            path: "/tmp/churn.bin".to_string(),
            event_type: FimEventType::Modify,
            timestamp: now,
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
            uid: FimEvent::compute_uid("/tmp/churn.bin", &FimEventType::Modify, &now),
            layout_hash: None,
            last_modified: now,
        });

        // Sensitive delete -- backfill skips deletes.
        store.insert(FimEvent {
            path: "/Users/test/.ssh/id_rsa".to_string(),
            event_type: FimEventType::Delete,
            timestamp: now,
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
            uid: FimEvent::compute_uid("/Users/test/.ssh/id_rsa", &FimEventType::Delete, &now),
            layout_hash: None,
            last_modified: now,
        });

        let keychain_uid = FimEvent::compute_uid(
            "/Users/test/Library/Keychains/login.keychain-db",
            &FimEventType::Rename,
            &older,
        );
        store.insert(FimEvent {
            path: "/Users/test/Library/Keychains/login.keychain-db".to_string(),
            event_type: FimEventType::Rename,
            timestamp: older,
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
            uid: keychain_uid.clone(),
            layout_hash: None,
            last_modified: older,
        });

        let any_missing = store.get_recent_events_missing_process_attribution(10);
        assert_eq!(any_missing.len(), 3);

        let sensitive_missing = store.get_recent_sensitive_events_missing_process_attribution(10);
        assert_eq!(sensitive_missing.len(), 1);
        assert_eq!(sensitive_missing[0].uid, keychain_uid);
    }

    #[test]
    fn test_update_process_attribution_backfills_missing_fields() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let uid = FimEvent::compute_uid("/tmp/event.txt", &FimEventType::Modify, &ts);
        store.insert(FimEvent {
            path: "/tmp/event.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: ts,
            size: None,
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            // Inserted without a writer the monitor could measure.
            writer_unmeasured: true,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: uid.clone(),
            layout_hash: None,
            last_modified: ts,
        });

        store.update_process_attribution(
            &uid,
            Some("cursor".to_string()),
            Some("/Applications/Cursor.app/Contents/MacOS/Cursor".to_string()),
            None,
            false,
        );

        let events = store.get_all_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].process_name.as_deref(), Some("cursor"));
        assert_eq!(
            events[0].process_path.as_deref(),
            Some("/Applications/Cursor.app/Contents/MacOS/Cursor")
        );
        // The writer is named: no longer unmeasured.
        assert!(!events[0].writer_unmeasured);
    }

    #[test]
    fn test_update_content_hash_backfills_missing_hash() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let uid = FimEvent::compute_uid("/tmp/event.txt", &FimEventType::Modify, &ts);
        store.insert(FimEvent {
            path: "/tmp/event.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: ts,
            size: Some(12),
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

        store.update_content_hash(&uid, Some("abc123".to_string()));

        let events = store.get_all_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn test_update_content_hash_preserves_existing_hash() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let uid = FimEvent::compute_uid("/tmp/event.txt", &FimEventType::Modify, &ts);
        store.insert(FimEvent {
            path: "/tmp/event.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: ts,
            size: Some(12),
            hash: Some("original".to_string()),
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

        store.update_content_hash(&uid, Some("replacement".to_string()));

        let events = store.get_all_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].hash.as_deref(), Some("original"));
    }

    #[test]
    fn test_fim_event_store_clear() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        store.insert(FimEvent {
            path: "/test".to_string(),
            event_type: FimEventType::Create,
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
            uid: FimEvent::compute_uid("/test", &FimEventType::Create, &ts),
            layout_hash: None,
            last_modified: ts,
        });
        assert_eq!(store.event_count(), 1);
        store.clear();
        assert_eq!(store.event_count(), 0);
    }

    #[test]
    fn test_fim_event_store_max_events_pruning() {
        let store = FimEventStore::with_limits(5, FIM_EVENT_RETENTION_TIMEOUT);
        let base = Utc::now();
        for i in 0..10 {
            let ts = base + ChronoDuration::seconds(i);
            let path = format!("/test/file_{}.txt", i);
            store.insert(FimEvent {
                path: path.clone(),
                event_type: FimEventType::Create,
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
                uid: FimEvent::compute_uid(&path, &FimEventType::Create, &ts),
                layout_hash: None,
                last_modified: ts,
            });
        }
        assert!(store.event_count() <= 5);
    }

    fn batch_event(i: i64, base: DateTime<Utc>) -> FimEvent {
        let ts = base + ChronoDuration::milliseconds(i);
        let path = format!("/tmp/batch/file_{}.txt", i);
        FimEvent {
            path: path.clone(),
            event_type: FimEventType::Create,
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
            uid: FimEvent::compute_uid(&path, &FimEventType::Create, &ts),
            layout_hash: None,
            last_modified: ts,
        }
    }

    /// The cap keeps the NEWEST events and never exceeds `max_events`, for a
    /// batch and for per-event inserts into a full store.
    #[test]
    fn test_fim_event_store_batch_insert_keeps_newest_under_cap() {
        let store = FimEventStore::with_limits(100, FIM_EVENT_RETENTION_TIMEOUT);
        let base = Utc::now();
        assert_eq!(
            store.insert_batch((0..250).map(|i| batch_event(i, base))),
            250
        );
        assert!(store.event_count() <= 100);
        let oldest_kept = store
            .get_all_events()
            .iter()
            .map(|e| e.timestamp)
            .min()
            .unwrap();
        assert!(oldest_kept >= base + ChronoDuration::milliseconds(150));
        for i in 250..400 {
            store.insert(batch_event(i, base));
            assert!(store.event_count() <= 100);
        }
        let newest = store.get_all_events()[0].timestamp;
        assert_eq!(newest, base + ChronoDuration::milliseconds(399));
    }

    /// Regression (FP simulation 2026-09-28): merging a burst into a full
    /// store must not cost one full sort per event. 20 000 inserts into a
    /// 10 000-entry store took minutes in a debug build when every insert
    /// sorted the store; amortized eviction keeps it well under that.
    #[test]
    fn test_fim_event_store_burst_into_full_store_is_not_quadratic() {
        let store = FimEventStore::new();
        let base = Utc::now() - ChronoDuration::minutes(30);
        store.insert_batch((0..FIM_MAX_EVENTS as i64).map(|i| batch_event(i, base)));
        let started = std::time::Instant::now();
        for i in 0..20_000i64 {
            store.insert(batch_event(FIM_MAX_EVENTS as i64 + i, base));
        }
        assert!(store.event_count() <= FIM_MAX_EVENTS);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "20k inserts into a full store took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn test_fim_event_store_concurrent_prune_does_not_overflow() {
        use std::sync::Arc;
        use std::thread;

        let store = Arc::new(FimEventStore::with_limits(32, FIM_EVENT_RETENTION_TIMEOUT));
        let mut handles = Vec::new();
        for t in 0..4 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                let base = Utc::now();
                for i in 0..200 {
                    if i % 17 == 0 {
                        store.clear();
                    }
                    let ts = base + ChronoDuration::milliseconds(i);
                    let path = format!("/test/t{}_{}.txt", t, i);
                    store.insert(FimEvent {
                        path: path.clone(),
                        event_type: FimEventType::Create,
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
                        uid: FimEvent::compute_uid(&path, &FimEventType::Create, &ts),
                        layout_hash: None,
                        last_modified: ts,
                    });
                }
            }));
        }
        for handle in handles {
            handle.join().expect("prune worker panicked");
        }
        assert!(store.event_count() <= 32);
    }

    #[test]
    fn test_fim_event_store_has_suspicious() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        store.insert(FimEvent {
            path: "/home/user/.ssh/id_rsa".to_string(),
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
            labels: vec!["ssh".to_string()],
            uid: FimEvent::compute_uid("/home/user/.ssh/id_rsa", &FimEventType::Modify, &ts),
            layout_hash: None,
            last_modified: ts,
        });
        assert!(store.has_suspicious_events());
    }

    #[test]
    fn test_is_temp_directory_path() {
        assert!(is_temp_directory_path("/tmp/evil.sh"));
        assert!(is_temp_directory_path("/var/tmp/payload"));
        assert!(is_temp_directory_path(
            "C:\\Users\\user\\AppData\\Local\\Temp\\script.ps1"
        ));
        assert!(!is_temp_directory_path("/home/user/project/src/main.rs"));
        assert!(!is_temp_directory_path("/usr/bin/bash"));
    }

    #[test]
    fn test_fim_event_type_display() {
        assert_eq!(format!("{}", FimEventType::Create), "CREATE");
        assert_eq!(format!("{}", FimEventType::Modify), "MODIFY");
        assert_eq!(format!("{}", FimEventType::Delete), "DELETE");
        assert_eq!(format!("{}", FimEventType::Rename), "RENAME");
    }

    #[test]
    fn test_fim_event_serialization() {
        let ts = Utc::now();
        let event = FimEvent {
            path: "/test/file.txt".to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(100),
            hash: Some("abc123".to_string()),
            process_name: Some("node".to_string()),
            process_path: Some("/usr/bin/node".to_string()),
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: false,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec!["env".to_string()],
            uid: FimEvent::compute_uid("/test/file.txt", &FimEventType::Create, &ts),
            layout_hash: None,
            last_modified: ts,
        };
        let json = serde_json::to_string(&event).expect("serialize");
        let deserialized: FimEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.path, event.path);
        assert_eq!(deserialized.uid, event.uid);
        assert_eq!(deserialized.labels, event.labels);
    }

    /// An event from a helper that predates `writer_unmeasured` reads as
    /// measured: graded exactly as before.
    #[test]
    fn test_fim_event_without_writer_unmeasured_reads_as_measured() {
        let ts = Utc::now();
        let mut value = serde_json::to_value(FimEvent {
            path: "/tmp/x".to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: None,
            hash: None,
            process_name: None,
            process_path: None,
            process_pid: None,
            writer_inferred: false,
            writer_unmeasured: true,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid("/tmp/x", &FimEventType::Create, &ts),
            layout_hash: None,
            last_modified: ts,
        })
        .expect("serialize");
        value
            .as_object_mut()
            .expect("object")
            .remove("writer_unmeasured");
        let older: FimEvent = serde_json::from_value(value).expect("deserialize");
        assert!(!older.writer_unmeasured);
    }

    /// An event at `path` handled five seconds ago, by the program `writer`,
    /// with what the monitor measured of it.
    fn layout_event(
        path: &str,
        writer: Option<&str>,
        layout_hash: Option<LayoutHashMeasurement>,
    ) -> FimEvent {
        let ts = Utc::now() - ChronoDuration::seconds(5);
        FimEvent {
            path: path.to_string(),
            event_type: FimEventType::Create,
            timestamp: ts,
            size: Some(10),
            hash: None,
            process_name: writer.map(|_| "writer.exe".to_string()),
            process_path: writer.map(str::to_string),
            process_pid: writer.map(|_| 42),
            writer_inferred: false,
            writer_unmeasured: false,
            layout_hash,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid(path, &FimEventType::Create, &ts),
            last_modified: ts,
        }
    }

    fn being_measured() -> LayoutHashMeasurement {
        let until = Utc::now() + ChronoDuration::seconds(5);
        LayoutHashMeasurement {
            pending_until: Some(until),
            measurable_until: Some(until),
            ..Default::default()
        }
    }

    const BUNDLE: &str = r"C:\Users\a\Downloads\Bundle.exe";
    const BUNDLE_SEEN_ELSEWHERE: &str = "c:/users/a/downloads/bundle.exe";
    const SCANNER: &str = r"C:\Program Files\Scanner\scanner.exe";

    /// The layout hash measurement on an event: recorded and ended through
    /// the store, each change stamped for the incremental fetch, and listed
    /// only for the events the monitor put in its scope.
    #[test]
    fn test_layout_hash_measurement_is_recorded_and_ended() {
        let store = FimEventStore::new();
        let pending = being_measured();
        let measured = layout_event("/t/a.exe", Some(BUNDLE), Some(pending.clone()));
        let plain = layout_event("/t/b.txt", Some(BUNDLE), None);
        let (uid, plain_uid) = (measured.uid.clone(), plain.uid.clone());
        let (ts, plain_ts) = (measured.last_modified, plain.last_modified);
        store.insert(measured);
        store.insert(plain);
        let uids = vec![uid.clone(), plain_uid.clone(), "gone".to_string()];
        let last_modified =
            |uid: &String| store.events_by_uids(std::slice::from_ref(uid))[0].last_modified;
        assert_eq!(
            store.layout_hash_measurements(&uids),
            vec![(uid.clone(), pending.clone())]
        );

        // A count of an image not measured, and an image that is not the
        // writer's: nothing recorded, nothing ended.
        store.record_writer_image_prefix(&uid, BUNDLE, 15);
        store.record_writer_image_hash(&uid, SCANNER, "cc".to_string());
        store.settle_layout_hash(&uid, BUNDLE);
        assert_eq!(store.layout_hash_measurements(&uids)[0].1, pending);
        assert_eq!(last_modified(&uid), ts);

        store.record_writer_image_hash(&uid, BUNDLE_SEEN_ELSEWHERE, "aa".to_string());
        // The first hash of one image stays.
        store.record_writer_image_hash(&uid, BUNDLE, "bb".to_string());
        // An event outside the scope takes no measurement.
        store.record_writer_image_hash(&plain_uid, BUNDLE, "aa".to_string());
        store.record_writer_image_prefix(&plain_uid, BUNDLE, 15);
        store.settle_layout_hash(&plain_uid, BUNDLE);
        store.finish_layout_hash(&plain_uid);
        let recorded = store.layout_hash_measurements(&uids);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1.writer_image_hash.as_deref(), Some("aa"));
        assert_eq!(recorded[0].1.pending_until, pending.pending_until);
        assert!(recorded[0].1.is_about(Some(BUNDLE)));
        let after_hash = last_modified(&uid);
        assert!(
            after_hash > ts,
            "a recorded hash is a new version of the event"
        );

        // The count, the first one recorded staying; none of another image.
        store.record_writer_image_prefix(&uid, SCANNER, 7);
        store.record_writer_image_prefix(&uid, BUNDLE, 15);
        store.record_writer_image_prefix(&uid, BUNDLE, 3);
        let compared = store.layout_hash_measurements(&uids);
        assert_eq!(compared[0].1.writer_image_prefix_patched_bytes, Some(15));
        assert!(last_modified(&uid) >= after_hash);

        store.settle_layout_hash(&uid, SCANNER);
        assert!(store.layout_hash_measurements(&uids)[0]
            .1
            .pending_until
            .is_some());
        store.settle_layout_hash(&uid, BUNDLE);
        let ended = store.layout_hash_measurements(&uids);
        assert_eq!(ended[0].1.pending_until, None);
        assert_eq!(ended[0].1.writer_image_hash.as_deref(), Some("aa"));
        assert_eq!(ended[0].1.writer_image_prefix_patched_bytes, Some(15));
        assert_eq!(last_modified(&plain_uid), plain_ts);

        // The end of the monitor's time ends one that measured nothing.
        let unmeasured = layout_event("/t/c.exe", None, Some(being_measured()));
        let uid = unmeasured.uid.clone();
        store.insert(unmeasured);
        store.finish_layout_hash(&uid);
        let ended = store.layout_hash_measurements(&[uid]);
        assert_eq!(ended[0].1.pending_until, None);
        assert_eq!(ended[0].1.writer_image_hash, None);
    }

    /// Whatever names another writer drops what was measured of the first
    /// one's image, and re-opens the measurement while its time lasts; the
    /// same image under another spelling keeps it.
    #[test]
    fn test_another_writer_does_not_keep_the_measurement_of_the_first() {
        type Naming = fn(&FimEventStore, &str, &str) -> bool;
        // (the lookup, whether the writer it replaces was a guess)
        let namings: [(&str, bool, Naming); 7] = [
            ("attribute_measured_actor", true, |store, uid, path| {
                store.attribute_measured_actor(uid, "o.exe".into(), path.into(), 7)
            }),
            ("supersede_actor", false, |store, uid, path| {
                store.supersede_actor(uid, "o.exe".into(), path.into(), 7)
            }),
            ("settle_holder", true, |store, uid, path| {
                store.settle_holder(uid, Some("o.exe".into()), Some(path.into()), 7, false)
            }),
            ("settle_holder, a guess", true, |store, uid, path| {
                store.settle_holder(uid, Some("o.exe".into()), Some(path.into()), 7, true)
            }),
            ("name_closer", false, |store, uid, path| {
                store.name_closer(uid, Some("o.exe".into()), Some(path.into()), 7, true)
            }),
            ("revise_holder", false, |store, uid, path| {
                store.revise_holder(uid, 42, Some("o.exe".into()), Some(path.into()), 7, false)
            }),
            ("infer_writer", true, |store, uid, path| {
                store.infer_writer(uid, Some("o.exe".into()), Some(path.into()), 7)
            }),
        ];
        for (what, was_guessed, name) in namings {
            for (path, time_left, kept) in [
                (SCANNER, true, false),
                (SCANNER, false, false),
                (BUNDLE_SEEN_ELSEWHERE, true, true),
                ("", true, false),
            ] {
                let store = FimEventStore::new();
                let until = if time_left { 5 } else { -1 };
                let mut event = layout_event(
                    "/t/a.exe",
                    Some(BUNDLE),
                    Some(LayoutHashMeasurement {
                        writer_image_path: Some(BUNDLE.to_string()),
                        writer_image_hash: Some("aa".to_string()),
                        writer_image_prefix_patched_bytes: Some(15),
                        pending_until: None,
                        measurable_until: Some(Utc::now() + ChronoDuration::seconds(until)),
                    }),
                );
                event.writer_inferred = was_guessed;
                let uid = event.uid.clone();
                store.insert(event);
                assert!(name(&store, &uid, path), "{what}: named");
                let event = store.events_by_uids(std::slice::from_ref(&uid)).remove(0);
                let measurement = event.layout_hash.expect("in scope");
                if kept {
                    assert_eq!(measurement.writer_image_hash.as_deref(), Some("aa"));
                    assert_eq!(measurement.writer_image_prefix_patched_bytes, Some(15));
                    assert_eq!(measurement.pending_until, None, "{what}");
                } else {
                    assert_eq!(measurement.writer_image_path, None, "{what}");
                    assert_eq!(measurement.writer_image_hash, None, "{what}");
                    assert_eq!(measurement.writer_image_prefix_patched_bytes, None);
                    assert_eq!(
                        measurement.pending_until,
                        measurement.measurable_until.filter(|_| time_left),
                        "{what}"
                    );
                }
            }
        }
    }

    /// The end the monitor gave an unfinished measurement is not moved by a
    /// later name, and a writer that is only a guess leaves it open.
    #[test]
    fn test_a_guessed_writers_measurement_stays_open() {
        let store = FimEventStore::new();
        let pending = being_measured();
        let mut event = layout_event("/t/a.exe", Some(SCANNER), Some(pending.clone()));
        event.writer_inferred = true;
        let uid = event.uid.clone();
        store.insert(event);
        let measurement = || {
            store
                .layout_hash_measurements(std::slice::from_ref(&uid))
                .remove(0)
                .1
        };
        assert_eq!(store.writer_image(&uid), Some((SCANNER.to_string(), true)));
        store.record_writer_image_hash(&uid, SCANNER, "cc".to_string());
        store.settle_layout_hash(&uid, SCANNER);
        assert_eq!(measurement().pending_until, pending.pending_until);

        assert!(store.attribute_measured_actor(&uid, "b.exe".into(), BUNDLE.into(), 7));
        assert_eq!(measurement(), pending, "nothing of the scanner's stays");
        assert_eq!(store.writer_image(&uid), Some((BUNDLE.to_string(), false)));
        // A look that read the scanner's image before the name changed.
        store.record_writer_image_hash(&uid, SCANNER, "cc".to_string());
        assert_eq!(measurement(), pending);
        store.record_writer_image_hash(&uid, BUNDLE, "aa".to_string());
        store.record_writer_image_prefix(&uid, SCANNER, 0);
        assert_eq!(measurement().writer_image_prefix_patched_bytes, None);
        store.settle_layout_hash(&uid, BUNDLE);
        assert_eq!(measurement().pending_until, None);

        // Settled, another name opens it again; ended, none does.
        assert!(store.supersede_actor(&uid, "s.exe".into(), SCANNER.into(), 8));
        assert_eq!(measurement(), pending);
        store.record_writer_image_hash(&uid, SCANNER, "cc".to_string());
        store.finish_layout_hash(&uid);
        assert!(store.supersede_actor(&uid, "b.exe".into(), BUNDLE.into(), 7));
        assert_eq!(measurement(), LayoutHashMeasurement::default());
    }

    /// A reader that holds an event and a measurement from two reads tells
    /// whether they are of one writer.
    #[test]
    fn test_a_measurement_names_the_image_it_is_about() {
        let measurement = LayoutHashMeasurement {
            writer_image_path: Some(BUNDLE.to_string()),
            ..Default::default()
        };
        assert!(measurement.is_about(Some(BUNDLE)));
        assert!(measurement.is_about(Some(BUNDLE_SEEN_ELSEWHERE)));
        assert!(!measurement.is_about(Some(SCANNER)));
        assert!(!measurement.is_about(None));
        let unmeasured = LayoutHashMeasurement::default();
        assert!(!unmeasured.is_about(Some(BUNDLE)));
        assert!(!unmeasured.is_about(None));
    }

    /// The path travels to the reader; the monitor's own clock does not.
    #[test]
    fn test_a_layout_measurement_travels_with_its_image() {
        let measurement = LayoutHashMeasurement {
            writer_image_path: Some(BUNDLE.to_string()),
            writer_image_hash: Some("aa".to_string()),
            writer_image_prefix_patched_bytes: Some(15),
            pending_until: Some(Utc::now()),
            measurable_until: Some(Utc::now()),
        };
        let value = serde_json::to_value(&measurement).expect("serialize");
        let mut keys: Vec<_> = value.as_object().expect("object").keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "pending_until",
                "writer_image_hash",
                "writer_image_path",
                "writer_image_prefix_patched_bytes",
            ]
        );
        let read: LayoutHashMeasurement = serde_json::from_value(value).expect("deserialize");
        assert_eq!(
            read,
            LayoutHashMeasurement {
                measurable_until: None,
                ..measurement
            }
        );
    }

    #[test]
    fn test_fim_event_store_get_events_since() {
        let store = FimEventStore::new();
        let base = Utc::now();
        let old_ts = base - ChronoDuration::hours(2);
        let new_ts = base;

        store.insert(FimEvent {
            path: "/old".to_string(),
            event_type: FimEventType::Create,
            timestamp: old_ts,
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
            uid: FimEvent::compute_uid("/old", &FimEventType::Create, &old_ts),
            layout_hash: None,
            last_modified: old_ts,
        });
        store.insert(FimEvent {
            path: "/new".to_string(),
            event_type: FimEventType::Modify,
            timestamp: new_ts,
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
            uid: FimEvent::compute_uid("/new", &FimEventType::Modify, &new_ts),
            layout_hash: None,
            last_modified: new_ts,
        });

        let since = base - ChronoDuration::hours(1);
        let recent = store.get_events_since(since);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].path, "/new");
    }

    /// F2 incremental fetch: a fresh insert after the cursor must be
    /// returned by `get_events_modified_since`, and an event whose
    /// `last_modified` predates the cursor must be filtered out.
    #[test]
    fn test_get_events_modified_since_returns_new_inserts() {
        let store = FimEventStore::new();
        let base = Utc::now();
        let pre_ts = base - ChronoDuration::seconds(10);
        let post_ts = base + ChronoDuration::seconds(10);

        store.insert(FimEvent {
            path: "/before".to_string(),
            event_type: FimEventType::Create,
            timestamp: pre_ts,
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
            uid: FimEvent::compute_uid("/before", &FimEventType::Create, &pre_ts),
            layout_hash: None,
            last_modified: pre_ts,
        });
        store.insert(FimEvent {
            path: "/after".to_string(),
            event_type: FimEventType::Modify,
            timestamp: post_ts,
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
            uid: FimEvent::compute_uid("/after", &FimEventType::Modify, &post_ts),
            layout_hash: None,
            last_modified: post_ts,
        });

        let delta = store.get_events_modified_since(base);
        assert_eq!(delta.len(), 1, "only the post-cursor insert should appear");
        assert_eq!(delta[0].path, "/after");
    }

    /// F2: a backfilled process-attribution update on an already-inserted
    /// event must bump `last_modified` so the next incremental tick picks
    /// up the now-attributed event. Without this, the app-side cache never
    /// learns about process_name / process_path attached after the fact by
    /// `backfill_missing_process_attribution`.
    #[test]
    fn test_get_events_modified_since_picks_up_backfilled_process_attribution() {
        let store = FimEventStore::new();
        let insert_ts = Utc::now() - ChronoDuration::seconds(5);
        let uid = FimEvent::compute_uid("/tmp/missing.txt", &FimEventType::Modify, &insert_ts);

        store.insert(FimEvent {
            path: "/tmp/missing.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: insert_ts,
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
            uid: uid.clone(),
            layout_hash: None,
            last_modified: insert_ts,
        });

        // Cursor advances PAST the original insert, simulating "the app
        // has already pulled this event in a previous incremental tick".
        let cursor = Utc::now();

        // Backfill happens AFTER the cursor.
        std::thread::sleep(std::time::Duration::from_millis(5));
        store.update_process_attribution(
            &uid,
            Some("cursor".to_string()),
            Some("/Applications/Cursor.app/Contents/MacOS/Cursor".to_string()),
            None,
            false,
        );

        let delta = store.get_events_modified_since(cursor);
        assert_eq!(
            delta.len(),
            1,
            "the backfilled event should reappear in the delta"
        );
        assert_eq!(delta[0].uid, uid);
        assert_eq!(delta[0].process_name.as_deref(), Some("cursor"));
    }

    /// F2: a backfilled content-hash update must bump `last_modified` for
    /// the same reason as the process-attribution case above. The hashing
    /// happens out-of-band (Tier-2/Tier-3 hash backfill in the FIM
    /// watcher), so the app-side cache only learns the hash via the next
    /// incremental delta.
    #[test]
    fn test_get_events_modified_since_picks_up_backfilled_content_hash() {
        let store = FimEventStore::new();
        let insert_ts = Utc::now() - ChronoDuration::seconds(5);
        let uid = FimEvent::compute_uid("/tmp/needs-hash.txt", &FimEventType::Modify, &insert_ts);

        store.insert(FimEvent {
            path: "/tmp/needs-hash.txt".to_string(),
            event_type: FimEventType::Modify,
            timestamp: insert_ts,
            size: Some(12),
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
            last_modified: insert_ts,
        });

        let cursor = Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        store.update_content_hash(&uid, Some("blake3-abc".to_string()));

        let delta = store.get_events_modified_since(cursor);
        assert_eq!(
            delta.len(),
            1,
            "the now-hashed event should reappear in the delta"
        );
        assert_eq!(delta[0].uid, uid);
        assert_eq!(delta[0].hash.as_deref(), Some("blake3-abc"));
    }

    /// F2: incremental fetches must be sorted newest-first on
    /// `last_modified` so the cache merge order matches the helper-side
    /// store order (most recent at index 0). Matches the
    /// `get_all_events` sort contract.
    #[test]
    fn test_get_events_modified_since_sort_order() {
        let store = FimEventStore::new();
        let base = Utc::now();
        let cursor = base - ChronoDuration::hours(1);

        for offset in [1_i64, 5, 3] {
            let ts = base + ChronoDuration::seconds(offset);
            let path = format!("/tmp/file_{}.txt", offset);
            store.insert(FimEvent {
                path: path.clone(),
                event_type: FimEventType::Create,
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
                uid: FimEvent::compute_uid(&path, &FimEventType::Create, &ts),
                layout_hash: None,
                last_modified: ts,
            });
        }

        let delta = store.get_events_modified_since(cursor);
        assert_eq!(delta.len(), 3);
        // Newest first: offset=5 then 3 then 1.
        assert!(delta[0].path.contains("file_5"), "{}", delta[0].path);
        assert!(delta[1].path.contains("file_3"), "{}", delta[1].path);
        assert!(delta[2].path.contains("file_1"), "{}", delta[2].path);
    }

    fn plain_event(path: &str, ts: DateTime<Utc>, is_sensitive: bool) -> FimEvent {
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
            is_sensitive,
            labels: vec![],
            uid: FimEvent::compute_uid(path, &FimEventType::Modify, &ts),
            layout_hash: None,
            last_modified: ts,
        }
    }

    const LOCAL_STATE: &str = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Local State";

    /// A browser rewrites its store by renaming a temp file over it; the
    /// modify that follows was handled while an antivirus engine held the
    /// file open to scan it, and the holder probe put the engine on the
    /// event as a guess. The ETW table's record, read once the kernel event
    /// is delivered, names the process that wrote the content: it replaces
    /// the guess, pid included, and the event shows up again for an
    /// incremental reader.
    #[test]
    fn a_measured_actor_replaces_a_guessed_writer() {
        let store = FimEventStore::new();
        let ts = Utc::now() - ChronoDuration::seconds(2);
        let mut event = plain_event(LOCAL_STATE, ts, true);
        event.process_name = Some("MsMpEng.exe".to_string());
        event.process_path = Some(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe".to_string(),
        );
        event.process_pid = Some(3584);
        event.writer_inferred = true;
        let uid = event.uid.clone();
        store.insert(event);
        let cursor = Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(5));

        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert!(store.attribute_measured_actor(
            &uid,
            "chrome.exe".to_string(),
            chrome.to_string(),
            16844
        ));
        let events = store.get_events_modified_since(cursor);
        assert_eq!(events.len(), 1, "the corrected event is read again");
        let corrected = &events[0];
        assert_eq!(corrected.process_name.as_deref(), Some("chrome.exe"));
        assert_eq!(corrected.process_path.as_deref(), Some(chrome));
        assert_eq!(corrected.process_pid, Some(16844));
        assert!(!corrected.writer_inferred);
    }

    /// A missing writer is filled; a measured one is never replaced, by a
    /// later record of the same path or by an empty answer.
    #[test]
    fn a_measured_actor_fills_a_gap_and_never_replaces_a_measurement() {
        let store = FimEventStore::new();
        let ts = Utc::now();
        let event = plain_event(LOCAL_STATE, ts, true);
        let uid = event.uid.clone();
        store.insert(event);
        assert!(!store.attribute_measured_actor(&uid, String::new(), " ".to_string(), 7));
        assert!(store.attribute_measured_actor(&uid, "chrome.exe".to_string(), String::new(), 0));
        let filled = store.get_all_events().remove(0);
        assert_eq!(filled.process_name.as_deref(), Some("chrome.exe"));
        assert_eq!(filled.process_path, None);
        assert_eq!(filled.process_pid, None, "pid 0 is no pid");
        assert!(!filled.writer_inferred);

        assert!(!store.attribute_measured_actor(
            &uid,
            "other.exe".to_string(),
            r"C:\other.exe".to_string(),
            99
        ));
        let kept = store.get_all_events().remove(0);
        assert_eq!(kept.process_name.as_deref(), Some("chrome.exe"));
        assert!(!store.attribute_measured_actor(
            "no-such-uid",
            "x.exe".to_string(),
            String::new(),
            1
        ));
    }

    /// A nearer record replaces a measured actor; a holder settles only an
    /// event still carrying its provisional guess.
    #[test]
    fn a_nearer_record_supersedes_and_a_holder_settles_only_a_guess() {
        let store = FimEventStore::new();
        let mut event = plain_event(LOCAL_STATE, Utc::now(), true);
        event.process_name = Some("prev.exe".to_string());
        event.process_pid = Some(1156);
        let uid = event.uid.clone();
        store.insert(event);
        assert!(store.supersede_actor(&uid, "own.exe".to_string(), String::new(), 2868));
        assert!(!store.supersede_actor(&uid, "own.exe".to_string(), String::new(), 2868));
        let got = store.get_all_events().remove(0);
        assert_eq!(got.process_pid, Some(2868));
        // Measured: a holder never settles over it.
        assert!(!store.settle_holder(&uid, Some("x.exe".to_string()), None, 5, false));

        let mut guess = plain_event(LOCAL_STATE, Utc::now(), true);
        guess.process_name = Some("MsMpEng.exe".to_string());
        guess.process_pid = Some(3264);
        guess.writer_inferred = true;
        let guess_uid = guess.uid.clone();
        store.insert(guess);
        assert!(store.settle_holder(
            &guess_uid,
            Some("chrome.exe".to_string()),
            None,
            16844,
            false
        ));
        let settled = store
            .get_all_events()
            .into_iter()
            .find(|e| e.uid == guess_uid)
            .unwrap();
        assert_eq!(settled.process_pid, Some(16844));
        assert!(!settled.writer_inferred);
        assert!(!store.settle_holder(&guess_uid, Some("y.exe".to_string()), None, 9, true));
    }

    /// A guess fills a missing writer and replaces another guess, never a
    /// measured writer.
    #[test]
    fn an_inferred_writer_never_replaces_a_measured_one() {
        let store = FimEventStore::new();
        let missing = plain_event(LOCAL_STATE, Utc::now(), true);
        let uid = missing.uid.clone();
        store.insert(missing);
        assert!(store.infer_writer(&uid, Some("chrome.exe".to_string()), None, 16844));
        let got = store.get_all_events().remove(0);
        assert_eq!(got.process_pid, Some(16844));
        assert!(got.writer_inferred);
        // The same guess again changes nothing; another guess replaces it.
        assert!(!store.infer_writer(&uid, Some("chrome.exe".to_string()), None, 16844));
        assert!(store.infer_writer(&uid, Some("other.exe".to_string()), None, 7));
        // A measured writer stays.
        assert!(store.attribute_measured_actor(&uid, "w.exe".to_string(), String::new(), 1848));
        assert!(!store.infer_writer(&uid, Some("chrome.exe".to_string()), None, 16844));
        let got = store.get_all_events().remove(0);
        assert_eq!(got.process_pid, Some(1848));
        assert!(!got.writer_inferred);
        assert!(!store.infer_writer("no-such-uid", Some("x".to_string()), None, 1));
        assert!(!store.infer_writer(&uid, None, None, 5));
    }

    /// Only a measured writer clears `writer_unmeasured`: a guess named over
    /// an unmeasured event leaves it unmeasured, and a measured writer
    /// demoted to a guess makes it unmeasured again. Until 2026-12-15 every
    /// writer named cleared it, and a guess a reader then set aside left the
    /// event with no writer, read as measured.
    #[test]
    fn only_a_measured_writer_clears_an_unmeasured_event() {
        let name = |name: &str| Some(name.to_string());
        let unmeasured = || {
            let store = FimEventStore::new();
            let mut event = plain_event(LOCAL_STATE, Utc::now(), true);
            event.writer_unmeasured = true;
            let uid = event.uid.clone();
            store.insert(event);
            (store, uid)
        };
        let got = |store: &FimEventStore| store.get_all_events().remove(0);
        // Guesses keep it.
        let (store, uid) = unmeasured();
        assert!(store.infer_writer(&uid, name("chrome.exe"), None, 16844));
        assert!(got(&store).writer_inferred && got(&store).writer_unmeasured);
        assert!(store.settle_holder(&uid, name("other.exe"), None, 7, true));
        assert!(got(&store).writer_unmeasured);
        assert!(store.name_closer(&uid, name("closer.exe"), None, 9, false));
        assert!(got(&store).writer_unmeasured);
        let (store, uid) = unmeasured();
        store.update_process_attribution(&uid, name("holder.exe"), None, Some(5), true);
        assert!(got(&store).writer_inferred && got(&store).writer_unmeasured);
        // A measurement clears it.
        let (store, uid) = unmeasured();
        store.update_process_attribution(&uid, name("w.exe"), None, Some(5), false);
        assert!(!got(&store).writer_unmeasured);
        let (store, uid) = unmeasured();
        assert!(store.infer_writer(&uid, name("chrome.exe"), None, 16844));
        assert!(store.settle_holder(&uid, name("chrome.exe"), None, 16844, false));
        assert!(!got(&store).writer_unmeasured);
        // A measured writer demoted to a guess makes it unmeasured.
        let (store, uid) = unmeasured();
        assert!(store.attribute_measured_actor(&uid, "w.exe".to_string(), String::new(), 1848));
        assert!(!got(&store).writer_unmeasured);
        assert!(store.doubt_actor(&uid));
        assert!(got(&store).writer_inferred && got(&store).writer_unmeasured);
        let (store, uid) = unmeasured();
        assert!(store.attribute_measured_actor(&uid, "w.exe".to_string(), String::new(), 1848));
        assert!(store.name_closer(&uid, name("closer.exe"), None, 9, false));
        assert!(got(&store).writer_unmeasured);
        let (store, uid) = unmeasured();
        assert!(store.attribute_measured_actor(&uid, "h.exe".to_string(), String::new(), 77));
        assert!(store.revise_holder(&uid, 77, name("other.exe"), None, 8, true));
        assert!(got(&store).writer_unmeasured);
    }

    /// `recent_matching` over a 1,000-event store: the newest N of the
    /// matches, newest first, the predicate applied before the selection.
    #[test]
    fn recent_matching_selects_the_newest_matches_in_order() {
        let store = FimEventStore::with_limits(2_000, ChronoDuration::hours(8));
        let base = Utc::now() - ChronoDuration::hours(1);
        // Insertion order is scrambled on purpose: the store is a map, the
        // selection has to order by timestamp.
        for i in (0..1_000u32)
            .rev()
            .step_by(3)
            .chain((0..1_000u32).filter(|i| i % 3 != 0))
        {
            let ts = base + ChronoDuration::seconds(i64::from(i));
            // Every third event (by timestamp rank) is sensitive.
            store.insert(plain_event(&format!("/w/f{i}"), ts, i % 3 == 0));
        }
        assert_eq!(store.event_count(), 1_000);

        let newest = store.recent_matching(10, |_| true);
        assert_eq!(newest.len(), 10);
        let expected: Vec<String> = (990..1_000u32).rev().map(|i| format!("/w/f{i}")).collect();
        let got: Vec<String> = newest.iter().map(|e| e.path.clone()).collect();
        assert_eq!(got, expected);
        assert!(newest.windows(2).all(|w| w[0].timestamp >= w[1].timestamp));

        // The filter runs before the selection: the N newest SENSITIVE
        // events, not the sensitive ones among the N newest.
        let sensitive = store.recent_matching(5, |e| e.is_sensitive);
        let got: Vec<String> = sensitive.iter().map(|e| e.path.clone()).collect();
        assert_eq!(
            got,
            vec!["/w/f999", "/w/f996", "/w/f993", "/w/f990", "/w/f987"]
        );

        // Fewer matches than asked: all of them, newest first (f100 .. f900).
        let few = store.recent_matching(50, |e| e.path.ends_with("00"));
        assert_eq!(few.len(), 9);
        assert_eq!(few[0].path, "/w/f900");
        assert_eq!(few[8].path, "/w/f100");

        assert!(store.recent_matching(0, |_| true).is_empty());
        assert!(store.recent_matching(10, |_| false).is_empty());

        // The convenience selectors are the same selection.
        let missing = store.get_recent_sensitive_events_missing_process_attribution(5);
        let got: Vec<String> = missing.iter().map(|e| e.path.clone()).collect();
        assert_eq!(
            got,
            vec!["/w/f999", "/w/f996", "/w/f993", "/w/f990", "/w/f987"]
        );
    }

    #[test]
    fn latest_timestamp_is_the_newest_event() {
        let store = FimEventStore::new();
        assert_eq!(store.latest_timestamp(), None);
        let base = Utc::now() - ChronoDuration::minutes(10);
        for offset in [3i64, 9, 1, 7] {
            let ts = base + ChronoDuration::seconds(offset);
            store.insert(plain_event(&format!("/w/f{offset}"), ts, false));
        }
        assert_eq!(
            store.latest_timestamp(),
            Some(base + ChronoDuration::seconds(9))
        );
        assert_eq!(
            store.latest_timestamp(),
            store.get_all_events().first().map(|e| e.timestamp)
        );
    }

    const TEMP: &str = "C:\\Users\\u\\AppData\\Local\\Temp";

    /// A store event directly in the user's temp directory written by `pid`
    /// (measured unless the flags say otherwise), `age_ms` before `now`.
    fn own_check_event(
        name: &str,
        pid: Option<u32>,
        now: DateTime<Utc>,
        age_ms: i64,
        event_type: FimEventType,
    ) -> FimEvent {
        own_check_event_at(&format!("{TEMP}\\{name}"), pid, now, age_ms, event_type)
    }

    fn own_check_event_at(
        path: &str,
        pid: Option<u32>,
        now: DateTime<Utc>,
        age_ms: i64,
        event_type: FimEventType,
    ) -> FimEvent {
        let timestamp = now - ChronoDuration::milliseconds(age_ms);
        FimEvent {
            path: path.to_string(),
            event_type,
            timestamp,
            size: Some(60),
            hash: None,
            process_name: pid.map(|_| "powershell.exe".to_string()),
            process_path: pid.map(|_| {
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string()
            }),
            process_pid: pid,
            writer_inferred: false,
            writer_unmeasured: false,
            layout_hash: None,
            parent_process_name: None,
            parent_process_path: None,
            is_sensitive: false,
            labels: vec![],
            uid: FimEvent::compute_uid(path, &event_type, &timestamp),
            last_modified: timestamp,
        }
    }

    const PROBE: &str = "__psscriptpolicytest_";

    fn shape() -> OwnCheckFileShape {
        OwnCheckFileShape::new(
            &[PROBE.to_string()],
            &[TEMP.to_string(), "C:\\Windows\\Temp\\".to_string()],
        )
    }

    /// The kernel's record of an event as the session would give it: the
    /// event's own writer, 5 ms before the notification.
    fn recorded(event: &FimEvent) -> Option<KernelWrite> {
        Some(KernelWrite {
            pid: event.process_pid?,
            at_ms: event.timestamp.timestamp_millis() - 5,
        })
    }

    /// A pin the test releases by marking the process exited.
    struct HeldPin(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl crate::own_checks::ProcessPin for HeldPin {
        fn exited(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// A recorded check `pid` created `created_ago` before `now`, still held.
    fn recorded_check_pid(
        name: &str,
        pid: u32,
        now: DateTime<Utc>,
        created_ago: ChronoDuration,
    ) -> (
        crate::own_checks::OwnChecks,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let table = crate::own_checks::OwnChecks::new(name, 8);
        let exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let created_ms = (now - created_ago).timestamp_millis();
        let created = (116_444_736_000_000_000 + created_ms * 10_000) as u64;
        assert!(table.insert(
            crate::own_checks::OwnCheckProcess { pid, created },
            Box::new(HeldPin(exited.clone())),
            false,
            now.timestamp_millis(),
        ));
        (table, exited)
    }

    /// A recorded check (pid 5150) created a minute before `now`, still held.
    fn recorded_check(
        name: &str,
        now: DateTime<Utc>,
    ) -> (
        crate::own_checks::OwnChecks,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        recorded_check_pid(name, 5150, now, ChronoDuration::minutes(1))
    }

    #[test]
    fn a_probe_file_written_by_a_recorded_check_is_kept_out_and_counted() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_excluded", now);
        let before = now - ChronoDuration::seconds(60);

        let stub = "__PSScriptPolicyTest_qtusijtj.akh.psm1";
        let created = own_check_event(stub, Some(5150), now, 20_000, FimEventType::Create);
        let modified = own_check_event(stub, Some(5150), now, 19_999, FimEventType::Modify);
        let deleted = own_check_event(stub, Some(5150), now, 19_998, FimEventType::Delete);
        // The same name written by another process, at the same time.
        let other = own_check_event(stub, Some(6000), now, 19_000, FimEventType::Create);
        for event in [&created, &modified, &deleted, &other] {
            store.insert(event.clone());
        }

        let removed = store.exclude_own_check_files(now, &shape(), recorded, |pid, at| {
            checks.launched_at(pid, at)
        });
        assert_eq!(removed, 3);
        assert_eq!(store.own_check_files_excluded(), 3);
        let left: Vec<String> = store
            .get_all_events()
            .iter()
            .map(|e| e.uid.clone())
            .collect();
        assert_eq!(
            left,
            vec![other.uid.clone()],
            "another writer of the same name is kept"
        );
        let mut excluded = store.excluded_since(before);
        excluded.sort();
        let mut expected = vec![created.uid, modified.uid, deleted.uid];
        expected.sort();
        assert_eq!(excluded, expected, "an incremental reader learns what went");
        assert!(store.excluded_since(Utc::now()).is_empty());

        // A second pass finds nothing more, and the count stays.
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, |pid, at| checks
                .launched_at(pid, at)),
            0
        );
        assert_eq!(store.own_check_files_excluded(), 3);
    }

    #[test]
    fn a_guessed_unmeasured_or_missing_writer_is_never_excluded() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_guessed", now);

        let mut guessed = own_check_event(
            "__PSScriptPolicyTest_guess.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        guessed.writer_inferred = true;
        let mut unmeasured = own_check_event(
            "__PSScriptPolicyTest_unmeasured.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        unmeasured.writer_unmeasured = true;
        let missing = own_check_event(
            "__PSScriptPolicyTest_missing.ps1",
            None,
            now,
            20_000,
            FimEventType::Create,
        );
        let mut named_without_pid = own_check_event(
            "__PSScriptPolicyTest_nopid.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        named_without_pid.process_pid = None;
        // A pid without a writer's name or image.
        let mut pid_without_name = own_check_event(
            "__PSScriptPolicyTest_noname.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        pid_without_name.process_name = None;
        pid_without_name.process_path = None;
        for event in [
            &guessed,
            &unmeasured,
            &missing,
            &named_without_pid,
            &pid_without_name,
        ] {
            store.insert(event.clone());
        }
        // Whatever the kernel says of them.
        let any_record = |_: &FimEvent| {
            Some(KernelWrite {
                pid: 5150,
                at_ms: now.timestamp_millis() - 20_000,
            })
        };
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), any_record, |pid, at| checks
                .launched_at(pid, at)),
            0
        );
        assert_eq!(store.event_count(), 5);
        assert_eq!(store.own_check_files_excluded(), 0);
    }

    /// A writer the kernel did not record (no session, a holder read in its
    /// place, a record gone), or recorded as another process, keeps the
    /// event.
    #[test]
    fn an_event_whose_write_the_kernel_did_not_record_by_that_pid_is_kept() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_unrecorded", now);
        let event = own_check_event(
            "__PSScriptPolicyTest_held.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        store.insert(event.clone());
        let launched = |pid, at| checks.launched_at(pid, at);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), |_| None, launched),
            0
        );
        let by_another = |_: &FimEvent| {
            Some(KernelWrite {
                pid: 6000,
                at_ms: now.timestamp_millis() - 20_005,
            })
        };
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), by_another, launched),
            0
        );
        assert_eq!(store.event_count(), 1);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, launched),
            1
        );
    }

    /// The window is read at the write's kernel time: a write the kernel
    /// recorded before the check existed, by the pid's earlier holder, is
    /// kept even when its notification came after the check's creation.
    #[test]
    fn the_window_is_read_at_the_writes_kernel_time() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check_pid(
            "test_fim_own_check_kernel_time",
            77,
            now,
            ChronoDuration::seconds(25),
        );
        // Notified 20 s ago, the check created 25 s ago: inside the window
        // by the notification's time.
        let event = own_check_event(
            "__PSScriptPolicyTest_early.ps1",
            Some(77),
            now,
            20_000,
            FimEventType::Create,
        );
        store.insert(event);
        let before_the_check = |_: &FimEvent| {
            Some(KernelWrite {
                pid: 77,
                at_ms: now.timestamp_millis() - 25_500,
            })
        };
        let launched = |pid, at| checks.launched_at(pid, at);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), before_the_check, launched),
            0
        );
        assert_eq!(store.event_count(), 1);
    }

    #[test]
    fn a_pid_reused_after_the_check_was_released_is_kept() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, exited) = recorded_check("test_fim_own_check_reuse", now);

        // The check exited 50 s ago and its handle was released 20 s ago.
        exited.store(true, Ordering::SeqCst);
        let exit_seen = now - ChronoDuration::seconds(50);
        checks.maintain(exit_seen.timestamp_millis());
        let released = exit_seen
            + ChronoDuration::milliseconds(crate::own_checks::PIN_AFTER_EXIT.as_millis() as i64);
        checks.maintain(released.timestamp_millis());

        // Written by the check before the release: its own.
        let own = own_check_event(
            "__PSScriptPolicyTest_own.ps1",
            Some(5150),
            now,
            25_000,
            FimEventType::Create,
        );
        // The same pid after the release: another process that got it.
        let reused = own_check_event(
            "__PSScriptPolicyTest_reused.ps1",
            Some(5150),
            now,
            15_000,
            FimEventType::Create,
        );
        store.insert(own.clone());
        store.insert(reused.clone());
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, |pid, at| checks
                .launched_at(pid, at)),
            1
        );
        let left: Vec<String> = store
            .get_all_events()
            .iter()
            .map(|e| e.uid.clone())
            .collect();
        assert_eq!(left, vec![reused.uid]);
    }

    /// Only a name starting with a probe prefix, directly in a resolved temp
    /// directory, is judged: a prefix elsewhere in the name, a probe-named
    /// directory, a subdirectory of a temp directory, any other directory
    /// named `temp`, a sensitive file, are kept. Separators and case do not
    /// matter.
    #[test]
    fn only_a_probe_name_directly_in_a_resolved_temp_directory_is_judged() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_shape", now);
        let at =
            |path: &str| own_check_event_at(path, Some(5150), now, 20_000, FimEventType::Create);
        let kept = [
            at(&format!("{TEMP}\\report.txt")),
            at(&format!("{TEMP}\\x__PSScriptPolicyTest_a.ps1")),
            at(&format!("{TEMP}\\__PSScriptPolicyTest_dir\\payload.ps1")),
            at(&format!("{TEMP}\\sub\\__PSScriptPolicyTest_nested.ps1")),
            at("C:\\Users\\u\\Projects\\temp\\__PSScriptPolicyTest_proj.ps1"),
            at("C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\__PSScriptPolicyTest_x.ps1"),
            {
                let mut sensitive = at(&format!("{TEMP}\\__PSScriptPolicyTest_s.ps1"));
                sensitive.is_sensitive = true;
                sensitive
            },
        ];
        let judged = [
            at("c:/users/U/appdata/local/TEMP/__PSSCRIPTPOLICYTEST_UP.PSM1"),
            at("C:\\Windows\\Temp\\__PSScriptPolicyTest_system.ps1"),
        ];
        for event in kept.iter().chain(judged.iter()) {
            store.insert(event.clone());
        }
        let launched = |pid, at| checks.launched_at(pid, at);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, launched),
            judged.len()
        );
        assert_eq!(store.event_count(), kept.len());
        let empty = OwnCheckFileShape::new(&[], &[TEMP.to_string()]);
        assert!(empty.is_empty());
        let no_dirs = OwnCheckFileShape::new(&["  ".to_string(), PROBE.to_string()], &[]);
        assert!(no_dirs.is_empty());
    }

    /// An event is judged once its writer settled and only while the
    /// kernel tables still hold its record: too young waits, older than the
    /// horizon is kept, even inside a recorded check's window.
    #[test]
    fn only_a_settled_event_within_the_horizon_is_judged() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check_pid(
            "test_fim_own_check_ages",
            5150,
            now,
            ChronoDuration::minutes(2),
        );
        let young = own_check_event(
            "__PSScriptPolicyTest_young.ps1",
            Some(5150),
            now,
            OWN_CHECK_FILE_SETTLE_MS - 1,
            FimEventType::Create,
        );
        let old = own_check_event(
            "__PSScriptPolicyTest_old.ps1",
            Some(5150),
            now,
            OWN_CHECK_FILE_HORIZON_MS + 1,
            FimEventType::Create,
        );
        let settled = own_check_event(
            "__PSScriptPolicyTest_settled.ps1",
            Some(5150),
            now,
            OWN_CHECK_FILE_SETTLE_MS,
            FimEventType::Modify,
        );
        for event in [&young, &old, &settled] {
            store.insert(event.clone());
        }
        let launched = |pid, at| checks.launched_at(pid, at);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, launched),
            1
        );
        assert!(store.events_by_uids(&[settled.uid.clone()]).is_empty());
        assert_eq!(store.event_count(), 2, "the young and the old are kept");
        // Settled now; the old one stays kept.
        let later = now + ChronoDuration::seconds(5);
        assert_eq!(
            store.exclude_own_check_files(later, &shape(), recorded, launched),
            1
        );
        assert!(store.events_by_uids(&[young.uid]).is_empty());
        assert_eq!(store.events_by_uids(&[old.uid]).len(), 1);
    }

    /// An event whose writer changed between its reading and its removal is
    /// removed only as it was judged: a later lookup that named another
    /// process keeps it.
    #[test]
    fn an_event_whose_writer_changed_before_its_removal_is_kept() {
        let now = Utc::now();
        let store = std::sync::Arc::new(FimEventStore::new());
        let (checks, _) = recorded_check("test_fim_own_check_changed", now);
        let event = own_check_event(
            "__PSScriptPolicyTest_changed.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        store.insert(event.clone());
        let writer_changes = {
            let store = store.clone();
            let uid = event.uid.clone();
            move |pid: u32, at: i64| {
                store.supersede_actor(
                    &uid,
                    "other.exe".to_string(),
                    "C:\\Users\\u\\other.exe".to_string(),
                    6000,
                );
                checks.launched_at(pid, at)
            }
        };
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, writer_changes),
            0
        );
        let left = store.events_by_uids(&[event.uid]);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].process_pid, Some(6000));
    }

    /// A pid of 0 is no writer, whatever the table and the record say.
    #[test]
    fn a_zero_pid_is_never_excluded() {
        let now = Utc::now();
        let store = FimEventStore::new();
        let (checks, _) = recorded_check_pid(
            "test_fim_own_check_zero",
            0,
            now,
            ChronoDuration::minutes(1),
        );
        let event = own_check_event(
            "__PSScriptPolicyTest_zero.ps1",
            Some(0),
            now,
            20_000,
            FimEventType::Create,
        );
        store.insert(event);
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, |pid, at| checks
                .launched_at(pid, at)),
            0
        );
        assert_eq!(store.event_count(), 1);
    }

    /// A copy drops, of the uids another store kept out, only the events of
    /// the shape that store judges; any other uid removes nothing. The uids
    /// expire, and a clear forgets them.
    #[test]
    fn a_copy_drops_only_what_its_source_could_have_excluded() {
        let now = Utc::now();
        let source = FimEventStore::new();
        let copy = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_copy", now);
        let stub = own_check_event(
            "__PSScriptPolicyTest_copy.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        let kept = own_check_event("kept.txt", Some(5150), now, 20_000, FimEventType::Create);
        for event in [&stub, &kept] {
            source.insert(event.clone());
            copy.insert(event.clone());
        }
        let cursor = now - ChronoDuration::seconds(1);
        assert_eq!(
            source.exclude_own_check_files(now, &shape(), recorded, |pid, at| checks
                .launched_at(pid, at)),
            1
        );
        let gone = source.excluded_since(cursor);
        assert_eq!(copy.remove_excluded_events(&gone, &shape()), 1);
        assert_eq!(copy.event_count(), 1);
        assert_eq!(copy.remove_excluded_events(&gone, &shape()), 0);
        // A list naming another event, or an empty shape, removes nothing.
        assert_eq!(
            copy.remove_excluded_events(&[kept.uid.clone()], &shape()),
            0
        );
        assert_eq!(
            copy.remove_excluded_events(&[kept.uid.clone()], &OwnCheckFileShape::default()),
            0
        );
        assert_eq!(copy.event_count(), 1);

        // The uids expire, and a clear forgets them.
        let later = Utc::now() + ChronoDuration::milliseconds(EXCLUDED_UID_TTL_MS + 60_000);
        source.prune_excluded(later);
        assert!(source.excluded_since(cursor).is_empty());
        source.excluded.insert("x".to_string(), now);
        source.clear();
        assert!(source.excluded_since(cursor).is_empty());
    }

    /// An exclusion is stamped when it is made: a reader whose cursor was
    /// taken just before lists it.
    #[test]
    fn an_exclusion_is_stamped_when_it_is_made() {
        let now = Utc::now() - ChronoDuration::seconds(30);
        let store = FimEventStore::new();
        let (checks, _) = recorded_check("test_fim_own_check_stamp", now);
        let stub = own_check_event(
            "__PSScriptPolicyTest_stamp.ps1",
            Some(5150),
            now,
            20_000,
            FimEventType::Create,
        );
        store.insert(stub.clone());
        // A reader's cursor taken after the pass read its clock.
        let cursor = Utc::now();
        assert_eq!(
            store.exclude_own_check_files(now, &shape(), recorded, |pid, at| checks
                .launched_at(pid, at)),
            1
        );
        assert_eq!(store.excluded_since(cursor), vec![stub.uid]);
    }
}
