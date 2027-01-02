use crate::sensitive_paths_db::*;
use anyhow::Result;
use arc_swap::ArcSwap;
use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use threatmodels_rs::*;
use tracing::{info, warn};

const SENSITIVE_PATHS_NAME: &str = "sensitive-paths-db.json";

/// Per-platform watch-root configuration shipped via the CloudModel so the
/// FIM watcher does not hardcode the directory list in Rust. Every entry is a
/// HOME-relative POSIX path (no leading `/`, no backslashes); the runtime
/// resolves it against the calling user's home.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct WatchRootsJSON {
    #[serde(deserialize_with = "tolerant::inherit")]
    pub common_home_relative: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub linux_home_relative: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub macos_home_relative: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub windows_home_relative: Vec<String>,
}

/// Directories the FIM watcher must never watch recursively, whatever asked
/// for them: a filesystem root or a top-level system tree. Watching one
/// means walking (and watching) the whole tree beneath it -- on Linux
/// through `/proc` and `/sys`, which never finishes and grows the daemon
/// without bound. `unix` applies on macOS, Linux and the mobile targets,
/// `windows` on Windows; compared case-insensitively with `\` folded to `/`
/// and trailing separators ignored. The filesystem root itself is always
/// refused, listed or not.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct FimForbiddenWatchRootsJSON {
    pub unix: Vec<String>,
    pub windows: Vec<String>,
}

/// One lowercase catalog label prefix and its case-preserved home-relative
/// location (`credential_opens.label_home_roots`): macOS
/// `/application support/` lives at `~/Library/Application Support/`.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct LabelHomeRootJSON {
    pub label_prefix: String,
    pub home_prefix: String,
}

/// `credential_opens.label_home_roots`, per platform.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct LabelHomeRootsJSON {
    #[serde(deserialize_with = "tolerant::detection")]
    pub macos: Vec<LabelHomeRootJSON>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub linux: Vec<LabelHomeRootJSON>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub windows: Vec<LabelHomeRootJSON>,
}

/// The cold credential set of the kernel open-notification clients
/// (`crate::credential_opens`): the catalog labels whose files are
/// opened rarely enough to take one notification each, the sub-paths inside
/// them that are hot (left to the open-file poll), how long a closed open
/// stays attached to its process, where the labels' prefixes live under a
/// home, and the user-profile segment the ETW backend prefilters on.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CredentialOpensJSON {
    #[serde(deserialize_with = "tolerant::detection")]
    pub cold_labels: Vec<String>,
    /// Single token files of labels that are not cold (their directories are
    /// too busy to watch whole), home-relative and lowercase: recorded like
    /// the cold set. A read of one counts toward the breadth of a
    /// multi-credential read; it is never egress material by itself (the
    /// detector tells them apart by `cold_labels`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub cold_files: Vec<String>,
    pub hot_subpaths: Vec<String>,
    pub open_ttl_secs: u64,
    pub label_home_roots: LabelHomeRootsJSON,
    pub windows_profile_marker: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SensitivePathsJSON {
    pub date: String,
    pub signature: String,
    pub common_patterns: Vec<String>,
    pub platform_patterns: HashMap<String, Vec<String>>,
    pub labels: HashMap<String, Vec<String>>,
    #[serde(deserialize_with = "tolerant::detection_fields")]
    pub watch_roots: WatchRootsJSON,
    /// The watch roots a CI file monitor watches beside its workspace and
    /// temp directories: the agents' own configuration (2.4.3).
    pub watch_roots_ci: WatchRootsJSON,
    /// The watch roots whose FIM events are kept only when sensitive, temp or
    /// catalog-labelled (the generic per-user application-data trees, 2.0.8);
    /// every other watch root keeps all its events.
    pub watch_roots_early_drop: WatchRootsJSON,
    pub fim_excluded_path_patterns: Vec<String>,
    pub fim_forbidden_watch_roots: FimForbiddenWatchRootsJSON,
    pub credential_opens: CredentialOpensJSON,
}

#[derive(Clone)]
pub struct SensitivePathsDB {
    pub date: String,
    pub signature: String,
    pub common_patterns: Vec<String>,
    pub platform_patterns: HashMap<String, Vec<String>>,
    pub labels: HashMap<String, Vec<String>>,
    pub watch_roots: WatchRootsJSON,
    /// The watch roots a CI file monitor watches beside its workspace and
    /// temp directories: the agents' own configuration (2.4.3).
    pub watch_roots_ci: WatchRootsJSON,
    /// The watch roots whose FIM events are kept only when sensitive, temp or
    /// catalog-labelled (the generic per-user application-data trees, 2.0.8);
    /// every other watch root keeps all its events.
    pub watch_roots_early_drop: WatchRootsJSON,
    pub fim_excluded_path_patterns: Vec<String>,
    pub fim_forbidden_watch_roots: FimForbiddenWatchRootsJSON,
    pub credential_opens: CredentialOpensJSON,
    /// The entries of the published lists this catalog was parsed from that
    /// this build could not read, and skipped ([`catalog_from_published_json`],
    /// `threatmodels_rs::tolerant`). Empty for the embedded catalog (a test
    /// holds it to that) and for a catalog built with `new_from_json`.
    pub skipped_entries: Vec<tolerant::SkippedEntry>,
}

impl CloudSignature for SensitivePathsDB {
    fn get_signature(&self) -> String {
        self.signature.clone()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = signature;
    }
}

/// Whether a normalized path matches one catalog pattern.
///
/// A pattern is a substring of the path, except that a trailing `$` anchors
/// it at the END of the path: `/cookies$` is a file named exactly `Cookies`
/// (Chromium's cookie store at a profile or Electron app root), not every
/// path that merely contains `/cookies` (pip's vendored
/// `requests/cookies.py`, `undici-types/cookies.d.ts`). The caller normalizes
/// the haystack (separators always, case where the table is lowercase).
///
/// A client older than the anchor never matches a `$` pattern, so an anchored
/// entry ships next to the plain substring that keeps older clients covered
/// where one exists (`/network/cookies`).
pub fn catalog_pattern_matches(haystack: &str, pattern: &str) -> bool {
    match pattern.strip_suffix('$') {
        Some(anchored) if !anchored.is_empty() => haystack.ends_with(anchored),
        _ => haystack.contains(pattern),
    }
}

impl SensitivePathsDB {
    pub fn new_from_json(json: &SensitivePathsJSON) -> Self {
        info!(
            "Loading sensitive paths DB: {} common, {} platform sets, {} label groups, {} fim exclusions",
            json.common_patterns.len(),
            json.platform_patterns.len(),
            json.labels.len(),
            json.fim_excluded_path_patterns.len(),
        );

        SensitivePathsDB {
            date: json.date.clone(),
            signature: json.signature.clone(),
            common_patterns: json.common_patterns.clone(),
            platform_patterns: json.platform_patterns.clone(),
            labels: json.labels.clone(),
            watch_roots: json.watch_roots.clone(),
            watch_roots_ci: json.watch_roots_ci.clone(),
            watch_roots_early_drop: json.watch_roots_early_drop.clone(),
            fim_excluded_path_patterns: json.fim_excluded_path_patterns.clone(),
            fim_forbidden_watch_roots: json.fim_forbidden_watch_roots.clone(),
            credential_opens: json.credential_opens.clone(),
            skipped_entries: Vec::new(),
        }
    }

    pub fn get_patterns_for_platform(&self) -> Vec<&str> {
        let platform_key = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            ""
        };

        let mut patterns: Vec<&str> = self.common_patterns.iter().map(|s| s.as_str()).collect();
        if let Some(platform) = self.platform_patterns.get(platform_key) {
            patterns.extend(platform.iter().map(|s| s.as_str()));
        }
        patterns
    }

    /// HOME-relative directory list for the current platform: the common
    /// credential-store dirs (`.ssh`, `.gnupg`, `.aws`, ...) plus whatever
    /// the platform-specific bucket adds (e.g. `Library/Keychains` on macOS,
    /// `AppData/Roaming` + `AppData/Local` on Windows). Used by the FIM
    /// watcher to bootstrap recursive watches without hardcoding paths.
    pub fn watch_roots_for_platform(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .watch_roots
            .common_home_relative
            .iter()
            .map(|s| s.as_str())
            .collect();

        let platform_specific: &[String] = if cfg!(target_os = "macos") {
            &self.watch_roots.macos_home_relative
        } else if cfg!(target_os = "linux") {
            &self.watch_roots.linux_home_relative
        } else if cfg!(target_os = "windows") {
            &self.watch_roots.windows_home_relative
        } else {
            &[]
        };
        out.extend(platform_specific.iter().map(|s| s.as_str()));
        out
    }

    pub fn classify_labels(&self, paths: &[String]) -> Vec<String> {
        let mut result = std::collections::BTreeSet::new();
        for path in paths {
            let normalized = path.trim().to_ascii_lowercase().replace('\\', "/");
            if normalized.is_empty() {
                continue;
            }
            for (label, patterns) in &self.labels {
                if patterns
                    .iter()
                    .any(|pat| catalog_pattern_matches(&normalized, pat))
                {
                    result.insert(label.clone());
                }
            }
        }
        result.into_iter().collect()
    }
}

/// Parses a published `sensitive-paths-db.json` the way every client path
/// does (the embedded catalog at start, a download): an entry of a tolerant
/// list this build cannot read is skipped and recorded in the catalog
/// (`skipped_entries`, one WARN line naming them); a missing field, or an
/// unreadable entry of a strict list (the forbidden watch roots), refuses the
/// file.
pub fn catalog_from_published_json(data: &str) -> Result<SensitivePathsDB> {
    let (json, skipped): (SensitivePathsJSON, _) =
        tolerant::parse_model(SENSITIVE_PATHS_NAME, data)?;
    let mut catalog = SensitivePathsDB::new_from_json(&json);
    catalog.skipped_entries = skipped;
    Ok(catalog)
}

lazy_static! {
    pub static ref SENSITIVE_PATHS: CloudModel<SensitivePathsDB> = {
        let model = CloudModel::initialize(
            SENSITIVE_PATHS_NAME.to_string(),
            &sensitive_paths_json(),
            catalog_from_published_json,
        );
        match model {
            #[cfg(not(test))]
            Ok(m) => m,
            #[cfg(test)]
            Ok(m) => crate::test_published::from_this_process(m),
            Err(e) => {
                eprintln!(
                    "FATAL: Failed to initialize CloudModel for sensitive paths: {:?}",
                    e
                );
                panic!(
                    "Failed to initialize CloudModel for sensitive paths: {:?}",
                    e
                );
            }
        }
    };
}

/// The embedded catalog read as every client path reads it
/// ([`catalog_from_published_json`]), for the sync snapshots before the
/// model is first put in force: the snapshots and the model cannot read the
/// same file differently. `None` when it does not parse, which the
/// embedded-snapshot test rules out (the snapshots then start empty, as
/// before).
fn embedded_catalog() -> Option<SensitivePathsDB> {
    catalog_from_published_json(&sensitive_paths_json()).ok()
}

fn build_fallback_labels() -> HashMap<String, Vec<String>> {
    embedded_catalog().map(|db| db.labels).unwrap_or_default()
}

fn build_fallback_watch_roots() -> WatchRootsJSON {
    embedded_catalog()
        .map(|db| db.watch_roots)
        .unwrap_or_default()
}

fn build_fallback_watch_roots_ci() -> WatchRootsJSON {
    embedded_catalog()
        .map(|db| db.watch_roots_ci)
        .unwrap_or_default()
}

fn build_fallback_watch_roots_early_drop() -> WatchRootsJSON {
    embedded_catalog()
        .map(|db| db.watch_roots_early_drop)
        .unwrap_or_default()
}

fn build_fallback_fim_forbidden_watch_roots() -> FimForbiddenWatchRootsJSON {
    embedded_catalog()
        .map(|db| db.fim_forbidden_watch_roots)
        .unwrap_or_default()
}

fn build_fallback_credential_opens() -> CredentialOpensJSON {
    embedded_catalog()
        .map(|db| db.credential_opens)
        .unwrap_or_default()
}

fn build_fallback_fim_excluded_patterns() -> Vec<String> {
    embedded_catalog()
        .map(|db| {
            db.fim_excluded_path_patterns
                .into_iter()
                .map(|p| p.to_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn build_fallback_skipped_entries() -> Vec<tolerant::SkippedEntry> {
    embedded_catalog()
        .map(|db| db.skipped_entries)
        .unwrap_or_default()
}

lazy_static! {
    static ref LABELS_SNAPSHOT: ArcSwap<HashMap<String, Vec<String>>> =
        ArcSwap::from_pointee(build_fallback_labels());
    static ref WATCH_ROOTS_SNAPSHOT: ArcSwap<WatchRootsJSON> =
        ArcSwap::from_pointee(build_fallback_watch_roots());
    static ref WATCH_ROOTS_CI_SNAPSHOT: ArcSwap<WatchRootsJSON> =
        ArcSwap::from_pointee(build_fallback_watch_roots_ci());
    static ref WATCH_ROOTS_EARLY_DROP_SNAPSHOT: ArcSwap<WatchRootsJSON> =
        ArcSwap::from_pointee(build_fallback_watch_roots_early_drop());
    static ref FIM_EXCLUDED_PATTERNS_SNAPSHOT: ArcSwap<Vec<String>> =
        ArcSwap::from_pointee(build_fallback_fim_excluded_patterns());
    static ref FIM_FORBIDDEN_WATCH_ROOTS_SNAPSHOT: ArcSwap<FimForbiddenWatchRootsJSON> =
        ArcSwap::from_pointee(build_fallback_fim_forbidden_watch_roots());
    static ref CREDENTIAL_OPENS_SNAPSHOT: ArcSwap<CredentialOpensJSON> =
        ArcSwap::from_pointee(build_fallback_credential_opens());
    /// The catalog in force's skipped entries, from the same read of the
    /// embedded catalog as the snapshots above until the model is first put
    /// in force (none: a test holds the embedded catalog to that).
    static ref SKIPPED_ENTRIES_SNAPSHOT: ArcSwap<Vec<tolerant::SkippedEntry>> =
        ArcSwap::from_pointee(build_fallback_skipped_entries());
}

pub async fn refresh_labels_snapshot() {
    let db = SENSITIVE_PATHS.data.read().await;
    LABELS_SNAPSHOT.store(Arc::new(db.labels.clone()));
    WATCH_ROOTS_SNAPSHOT.store(Arc::new(db.watch_roots.clone()));
    WATCH_ROOTS_CI_SNAPSHOT.store(Arc::new(db.watch_roots_ci.clone()));
    WATCH_ROOTS_EARLY_DROP_SNAPSHOT.store(Arc::new(db.watch_roots_early_drop.clone()));
    let exclusions: Vec<String> = db
        .fim_excluded_path_patterns
        .iter()
        .map(|p| p.to_lowercase())
        .collect();
    FIM_EXCLUDED_PATTERNS_SNAPSHOT.store(Arc::new(exclusions));
    FIM_FORBIDDEN_WATCH_ROOTS_SNAPSHOT.store(Arc::new(db.fim_forbidden_watch_roots.clone()));
    CREDENTIAL_OPENS_SNAPSHOT.store(Arc::new(db.credential_opens.clone()));
    SKIPPED_ENTRIES_SNAPSHOT.store(Arc::new(db.skipped_entries.clone()));
}

/// The entries of the published catalog in force that this build could not
/// read and skipped, as of the last refresh of the sync snapshots
/// ([`refresh_catalog_snapshots`]).
pub fn skipped_entries() -> Vec<tolerant::SkippedEntry> {
    Vec::clone(&SKIPPED_ENTRIES_SNAPSHOT.load())
}

/// [`skipped_entries`] counted per list, under this model's file name.
pub fn skip_counts() -> Vec<tolerant::ListSkipCount> {
    tolerant::skip_counts(SENSITIVE_PATHS_NAME, &SKIPPED_ENTRIES_SNAPSHOT.load())
}

/// Synchronous label classifier backed by the cloud model snapshot.
/// Falls back to the ArcSwap snapshot of labels loaded at init / last update.
pub fn classify_sensitive_path_labels_sync(paths: &[String]) -> Vec<String> {
    let labels = LABELS_SNAPSHOT.load();
    let mut result = std::collections::BTreeSet::new();
    for path in paths {
        let normalized = path.trim().to_ascii_lowercase().replace('\\', "/");
        if normalized.is_empty() {
            continue;
        }
        for (label, patterns) in labels.as_ref() {
            if patterns
                .iter()
                .any(|pat| catalog_pattern_matches(&normalized, pat))
            {
                result.insert(label.clone());
            }
        }
    }
    result.into_iter().collect()
}

/// Lowercase label patterns for the given labels, from the same snapshot
/// `classify_sensitive_path_labels_sync` reads.
pub fn label_patterns_sync(labels: &[&str]) -> Vec<String> {
    let snapshot = LABELS_SNAPSHOT.load();
    let mut out: Vec<String> = labels
        .iter()
        .filter_map(|label| snapshot.get(*label))
        .flatten()
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Put the catalog the model holds now in force in every sync snapshot: the
/// patterns (`open_files::is_sensitive_path`), the labels, the watch roots,
/// the FIM exclusions and forbidden roots, and the credential-open set. The
/// model holds the embedded catalog from the start and the last good
/// download after one, so this never installs anything older than what the
/// model holds, and it is safe to call at any time.
///
/// The snapshots start as compile-time fallbacks (the pattern list in
/// `open_files` is a small subset of the catalog). A process that grades
/// anything from them calls this before its first grading: the core at
/// start, before any task or the agentic ticker runs; the helper process
/// before it serves, since its file monitor and capture classify from them.
/// [`update`] calls it after every attempt, whatever the outcome.
pub async fn refresh_catalog_snapshots() {
    crate::open_files::refresh_patterns_snapshot().await;
    refresh_labels_snapshot().await;
}

pub async fn update(branch: &str, force: bool) -> Result<UpdateStatus> {
    info!("Starting sensitive paths update from backend");

    let result = SENSITIVE_PATHS
        .update(branch, force, catalog_from_published_json)
        .await;

    // Refresh whatever the outcome, a failed download included. The model
    // always holds at least the embedded catalog and keeps it, or the last
    // good download, when a download fails, whereas the sync snapshots are
    // seeded from the much smaller compile-time fallback. Refreshing only on
    // `Updated` left a healthy install (embedded signature == remote, so
    // `NotUpdated`) serving the fallback, which drops every pattern that
    // exists only in the model; refreshing after a successful download only
    // left a host that cannot reach the backend serving it until one
    // succeeded.
    refresh_catalog_snapshots().await;

    let status = result?;

    match status {
        UpdateStatus::Updated => info!("Sensitive paths were successfully updated."),
        UpdateStatus::NotUpdated => info!("Sensitive paths are already up to date."),
        UpdateStatus::FormatError => warn!("There was a format error in the sensitive paths data."),
        UpdateStatus::SkippedCustom => {
            info!("Update skipped because custom sensitive paths are in use.")
        }
    }

    Ok(status)
}

pub async fn is_sensitive_path_from_model(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let db = SENSITIVE_PATHS.data.read().await;
    for pat in db.get_patterns_for_platform() {
        if catalog_pattern_matches(&normalized, pat) {
            return true;
        }
    }
    false
}

pub async fn get_patterns() -> Vec<String> {
    let db = SENSITIVE_PATHS.data.read().await;
    db.get_patterns_for_platform()
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub async fn classify_sensitive_path_labels(paths: &[String]) -> Vec<String> {
    let db = SENSITIVE_PATHS.data.read().await;
    db.classify_labels(paths)
}

/// HOME-relative sensitive watch directories for the current platform,
/// resolved against `home`. Backed by the lock-free `WATCH_ROOTS_SNAPSHOT`
/// so this is callable from sync code (FIM startup, tests). Replaces the
/// previously-hardcoded list embedded in `flodbadd::fim`; the source of
/// truth is `sensitive-paths-db.json::watch_roots` shipped via CloudModel
/// with the embedded fallback as last-resort default.
pub fn default_sensitive_watch_paths_for_home(home: &Path) -> Vec<PathBuf> {
    existing_roots(&WATCH_ROOTS_SNAPSHOT.load(), home)
}

/// The agents' own configuration directories a CI file monitor watches under
/// `home` (`sensitive-paths-db.json::watch_roots_ci`), those that exist.
pub fn ci_agent_watch_paths_for_home(home: &Path) -> Vec<PathBuf> {
    existing_roots(&WATCH_ROOTS_CI_SNAPSHOT.load(), home)
}

fn existing_roots(roots: &WatchRootsJSON, home: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for entry in home_relative_entries(roots) {
        let p = home.join(entry);
        if p.exists() && !paths.contains(&p) {
            paths.push(p);
        }
    }
    paths
}

/// [`default_sensitive_watch_paths_for_home`] split by
/// `sensitive-paths-db.json::watch_roots_early_drop`: the roots that keep
/// every event, then the roots whose events the FIM watcher keeps only when
/// sensitive, temp or catalog-labelled.
pub fn default_sensitive_watch_roots_for_home(home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let early_drop: Vec<PathBuf> = home_relative_entries(&WATCH_ROOTS_EARLY_DROP_SNAPSHOT.load())
        .map(|entry| home.join(entry))
        .collect();
    default_sensitive_watch_paths_for_home(home)
        .into_iter()
        .partition(|path| !early_drop.contains(path))
}

/// The common entries of `roots`, then the current platform's.
fn home_relative_entries(roots: &WatchRootsJSON) -> impl Iterator<Item = &String> {
    let platform_specific: &[String] = if cfg!(target_os = "macos") {
        &roots.macos_home_relative
    } else if cfg!(target_os = "linux") {
        &roots.linux_home_relative
    } else if cfg!(target_os = "windows") {
        &roots.windows_home_relative
    } else {
        &[]
    };
    roots
        .common_home_relative
        .iter()
        .chain(platform_specific.iter())
}

/// Returns true if `path` matches one of the FIM exclusion substrings
/// shipped via `sensitive-paths-db.json::fim_excluded_path_patterns`. These
/// are build-tool churn paths (cargo target, gradle caches, node_modules,
/// browser content caches, ...) that we never want to hash, attribute, or
/// store as FIM events because they generate enormous CPU load on dev
/// machines without producing security-relevant signal.
pub fn is_fim_excluded_path(path: &str) -> bool {
    is_fim_excluded_normalized(&path.replace('\\', "/").to_lowercase())
}

/// [`is_fim_excluded_path`] for a path the caller has normalized already
/// (forward slashes, lowercased): no allocation.
pub fn is_fim_excluded_normalized(normalized: &str) -> bool {
    FIM_EXCLUDED_PATTERNS_SNAPSHOT
        .load()
        .iter()
        .any(|pat| normalized.contains(pat.as_str()))
}

/// Returns a copy of the current FIM exclusion pattern list (already
/// lowercased) for diagnostics / tests.
pub fn fim_excluded_path_patterns() -> Vec<String> {
    FIM_EXCLUDED_PATTERNS_SNAPSHOT.load().as_ref().clone()
}

/// The FIM forbidden watch roots of the current platform
/// (`sensitive-paths-db.json::fim_forbidden_watch_roots`): `windows` on
/// Windows, `unix` everywhere else.
pub fn fim_forbidden_watch_roots() -> Vec<String> {
    let snap = FIM_FORBIDDEN_WATCH_ROOTS_SNAPSHOT.load();
    if cfg!(target_os = "windows") {
        snap.windows.clone()
    } else {
        snap.unix.clone()
    }
}

/// The cold credential set (`sensitive-paths-db.json::credential_opens`),
/// lock-free; refreshed with the labels.
pub fn credential_opens_params() -> Arc<CredentialOpensJSON> {
    CREDENTIAL_OPENS_SNAPSHOT.load_full()
}

/// `credential_opens.label_home_roots` of the current platform.
pub fn credential_opens_label_home_roots() -> Vec<LabelHomeRootJSON> {
    let params = CREDENTIAL_OPENS_SNAPSHOT.load();
    let roots = &params.label_home_roots;
    if cfg!(target_os = "macos") {
        roots.macos.clone()
    } else if cfg!(target_os = "linux") {
        roots.linux.clone()
    } else if cfg!(target_os = "windows") {
        roots.windows.clone()
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    /// Regression guard (helper/app/posture startup): the embedded sensitive-
    /// paths snapshot MUST decode and parse. If a bad regen makes it
    /// unparseable, the `SENSITIVE_PATHS` CloudModel `lazy_static` panics on its
    /// first deref and the daemon dies at startup. This catches it in CI
    /// instead. See also whitelists/blacklists/threats/cve_params.
    #[test]
    fn test_embedded_sensitive_paths_snapshot_parses() {
        serde_json::from_str::<SensitivePathsJSON>(&sensitive_paths_json())
            .expect("embedded sensitive paths snapshot must parse as SensitivePathsJSON");
        // The embedded catalog is the build's own file: the client parse
        // skips none of its entries.
        let catalog =
            catalog_from_published_json(&sensitive_paths_json()).expect("embedded catalog parses");
        assert!(
            catalog.skipped_entries.is_empty(),
            "{}",
            tolerant::describe(&catalog.skipped_entries)
        );
    }

    fn embedded_catalog_value() -> serde_json::Value {
        serde_json::from_str(&sensitive_paths_json()).expect("embedded catalog is valid JSON")
    }

    /// The catalog's observation scope (the FIM watch roots, the
    /// credential-open sets and where their labels live under a home) is
    /// read entry by entry: an unreadable entry is skipped and counted as a
    /// detection entry lost; the others apply. The watch roots are a struct
    /// the catalog holds twice: under `watch_roots` they take its class.
    #[test]
    fn test_an_unreadable_catalog_entry_is_skipped() {
        let published = catalog_from_published_json(&sensitive_paths_json()).expect("parses");
        let mut value = embedded_catalog_value();
        value["watch_roots"]["common_home_relative"][0] = serde_json::json!(1);
        value["credential_opens"]["cold_files"][0] = serde_json::json!({"path": "/.kube/config"});
        value["credential_opens"]["label_home_roots"]["macos"][0]
            .as_object_mut()
            .expect("an entry")
            .remove("home_prefix");
        let catalog = catalog_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(
            catalog.watch_roots.common_home_relative.len(),
            published.watch_roots.common_home_relative.len() - 1
        );
        assert_eq!(
            catalog.credential_opens.cold_files.len(),
            published.credential_opens.cold_files.len() - 1
        );
        // The rest of the catalog applies.
        assert_eq!(catalog.common_patterns, published.common_patterns);
        assert_eq!(catalog.labels, published.labels);
        let counts: Vec<(String, tolerant::ListClass, usize)> =
            tolerant::skip_counts(SENSITIVE_PATHS_NAME, &catalog.skipped_entries)
                .into_iter()
                .map(|c| (c.list, c.class, c.skipped))
                .collect();
        assert_eq!(
            counts,
            vec![
                (
                    "credential_opens.cold_files".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
                (
                    "credential_opens.label_home_roots.macos".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
                (
                    "watch_roots.common_home_relative".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
            ]
        );
    }

    /// What decides a grade or bounds the host stays strict: the sensitive
    /// patterns and the labels (`is_sensitive` vetoes reliefs, the labels
    /// decide credential material and the evidence floor), the FIM
    /// exclusions and early-drop roots (event volume), the forbidden watch
    /// roots (never watched recursively). An entry this build cannot read
    /// refuses the file, as a missing field does.
    #[test]
    fn test_a_strict_catalog_entry_or_a_missing_field_refuses_the_file() {
        let mut accepted = Vec::new();
        for pointer in [
            "/common_patterns/0",
            "/platform_patterns/macos/0",
            "/labels/aws/0",
            "/fim_excluded_path_patterns/0",
            "/watch_roots_ci/common_home_relative/0",
            "/watch_roots_early_drop/linux_home_relative/0",
            "/fim_forbidden_watch_roots/unix/0",
            "/credential_opens/hot_subpaths/0",
        ] {
            let mut value = embedded_catalog_value();
            *value.pointer_mut(pointer).expect(pointer) = serde_json::json!(null);
            if catalog_from_published_json(&value.to_string()).is_ok() {
                accepted.push(pointer);
            }
        }
        assert!(
            accepted.is_empty(),
            "an unreadable entry of these must refuse the file: {accepted:?}"
        );
        let mut value = embedded_catalog_value();
        value
            .as_object_mut()
            .expect("an object")
            .remove("common_patterns")
            .expect("the field exists");
        assert!(catalog_from_published_json(&value.to_string()).is_err());
    }

    /// The sync snapshots start from the same read of the embedded catalog
    /// as the model.
    #[test]
    fn test_the_start_snapshots_read_the_catalog_as_the_model_does() {
        let catalog = embedded_catalog().expect("the embedded catalog parses");
        assert_eq!(build_fallback_labels(), catalog.labels);
        assert_eq!(
            build_fallback_watch_roots().common_home_relative,
            catalog.watch_roots.common_home_relative
        );
        assert_eq!(
            build_fallback_fim_forbidden_watch_roots().unix,
            catalog.fim_forbidden_watch_roots.unix
        );
        assert!(build_fallback_skipped_entries().is_empty());
    }

    /// The early-drop roots are watch roots, cover the generic per-user
    /// application-data trees on Linux and Windows, and leave the credential,
    /// agent and persistence roots keeping every event (FIM watch roots,
    /// 2.0.8).
    #[test]
    fn test_embedded_early_drop_roots_are_the_generic_app_data_roots() {
        let json = serde_json::from_str::<SensitivePathsJSON>(&sensitive_paths_json()).unwrap();
        let early = &json.watch_roots_early_drop;
        let roots = &json.watch_roots;
        for (early, roots) in [
            (&early.common_home_relative, &roots.common_home_relative),
            (&early.linux_home_relative, &roots.linux_home_relative),
            (&early.macos_home_relative, &roots.macos_home_relative),
            (&early.windows_home_relative, &roots.windows_home_relative),
        ] {
            for entry in early {
                assert!(roots.contains(entry), "{entry} is not a watch root");
            }
        }
        for generic in [".config", ".local/share"] {
            assert!(early.linux_home_relative.iter().any(|e| e == generic));
        }
        for generic in ["AppData/Roaming", "AppData/Local"] {
            assert!(early.windows_home_relative.iter().any(|e| e == generic));
        }
        for kept in [".ssh", ".aws", ".cursor", ".claude"] {
            assert!(!early.common_home_relative.iter().any(|e| e == kept));
        }
        for kept in [".config/systemd/user", ".config/autostart", ".local/bin"] {
            assert!(!early.linux_home_relative.iter().any(|e| e == kept));
        }
        assert!(early.macos_home_relative.is_empty());
    }

    /// A CI monitor watches the agents' own configuration, which the
    /// catalog names among the watch roots, and no credential directory: a
    /// job's own steps write those.
    #[test]
    fn test_embedded_ci_roots_are_the_agents_configuration() {
        let json = serde_json::from_str::<SensitivePathsJSON>(&sensitive_paths_json()).unwrap();
        let ci = &json.watch_roots_ci;
        assert_eq!(ci.common_home_relative, [".cursor", ".claude"]);
        for entry in &ci.common_home_relative {
            assert!(json.watch_roots.common_home_relative.contains(entry));
        }
        for platform in [
            &ci.linux_home_relative,
            &ci.macos_home_relative,
            &ci.windows_home_relative,
        ] {
            assert!(platform.is_empty(), "{platform:?}");
        }
    }

    /// Every default root of this platform is in exactly one half of the
    /// split, in the early-drop half exactly when the catalog lists it.
    #[test]
    fn test_default_watch_roots_split_by_the_early_drop_list() {
        let home = std::env::temp_dir().join(format!("flodbadd-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let json = serde_json::from_str::<SensitivePathsJSON>(&sensitive_paths_json()).unwrap();
        for entry in home_relative_entries(&json.watch_roots) {
            std::fs::create_dir_all(home.join(entry)).unwrap();
        }
        let early: Vec<PathBuf> = home_relative_entries(&json.watch_roots_early_drop)
            .map(|entry| home.join(entry))
            .collect();
        let all = default_sensitive_watch_paths_for_home(&home);
        let (keep, drop) = default_sensitive_watch_roots_for_home(&home);
        assert_eq!(keep.len() + drop.len(), all.len());
        for path in &all {
            assert_ne!(keep.contains(path), drop.contains(path), "{path:?}");
            assert_eq!(drop.contains(path), early.contains(path), "{path:?}");
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[tokio::test]
    #[serial]
    async fn test_sensitive_paths_loaded() {
        let db = SENSITIVE_PATHS.data.read().await;
        assert!(
            !db.common_patterns.is_empty(),
            "Common patterns should not be empty"
        );
        assert!(!db.labels.is_empty(), "Labels should not be empty");
    }

    #[tokio::test]
    #[serial]
    async fn test_is_sensitive_path() {
        assert!(is_sensitive_path_from_model("/home/user/.ssh/id_rsa").await);
        assert!(is_sensitive_path_from_model("/home/user/.aws/credentials").await);
        assert!(!is_sensitive_path_from_model("/tmp/some_file.txt").await);
    }

    #[tokio::test]
    #[serial]
    async fn test_classify_labels() {
        let paths = vec![
            "/home/user/.ssh/id_rsa".to_string(),
            "/home/user/.aws/credentials".to_string(),
        ];
        let labels = classify_sensitive_path_labels(&paths).await;
        assert!(labels.contains(&"ssh".to_string()));
        assert!(labels.contains(&"aws".to_string()));
    }

    #[tokio::test]
    #[serial]
    async fn test_update_sensitive_paths() {
        let status = update("main", false).await.expect("Update failed");
        // The catalog holds what is published: nothing to download.
        assert_eq!(status, UpdateStatus::NotUpdated);
        let status = update("main", true).await.expect("Update failed");
        assert_eq!(status, UpdateStatus::Updated);
    }

    /// Regression guard: after an `update()` attempt the sync snapshot MUST serve
    /// the model's patterns, not the smaller hardcoded `FALLBACK_*` consts.
    ///
    /// `refresh_patterns_snapshot()` used to run only on `UpdateStatus::Updated`.
    /// A healthy install whose embedded signature already matches remote returns
    /// `NotUpdated`, so the refresh never fired and `is_sensitive_path()` kept
    /// serving the consts for the whole process lifetime -- silently dropping
    /// every pattern that exists only in the model (at the time of the fix, 23 of
    /// 63, including the dir-form `/.aws/` and the browser-extension wallet
    /// paths). Asserting the invariant rather than a specific pattern string
    /// keeps this test valid if a pattern is later promoted into the consts.
    #[tokio::test]
    #[serial]
    async fn test_sync_snapshot_covers_every_model_pattern() {
        let _ = update("main", false).await.expect("update failed");

        let model_patterns: Vec<String> = {
            let db = SENSITIVE_PATHS.data.read().await;
            db.get_patterns_for_platform()
                .into_iter()
                .map(str::to_string)
                .collect()
        };
        assert!(
            !model_patterns.is_empty(),
            "model must expose patterns for this platform"
        );

        let missing: Vec<&String> = model_patterns
            .iter()
            .filter(|pat| {
                let probe = pat.strip_suffix('$').unwrap_or(pat);
                !crate::open_files::is_sensitive_path(&format!("/home/user{probe}"))
            })
            .collect();
        assert!(
            missing.is_empty(),
            "sync snapshot is missing {} model pattern(s): {:?}",
            missing.len(),
            missing,
        );
    }

    /// A download that fails (here a branch the repository does not have)
    /// leaves the model as it was, and the sync snapshots serve that model,
    /// not the compile-time fallback a process starts with. The refresh used
    /// to come after the `?` on the download: a host that could not reach the
    /// backend graded under the fallback patterns until a download succeeded.
    #[tokio::test]
    #[serial]
    async fn test_a_failed_download_leaves_the_snapshots_at_the_model_in_force() {
        let (signature, model_patterns, model_labels) = {
            let db = SENSITIVE_PATHS.data.read().await;
            let patterns: Vec<String> = db
                .get_patterns_for_platform()
                .into_iter()
                .map(str::to_string)
                .collect();
            (db.signature.clone(), patterns, db.labels.clone())
        };
        // The state a process starts in for the patterns. The label
        // snapshot's compile-time seed is already the embedded label table:
        // a marker label that matches no real path shows its refresh too,
        // without taking a label from the tests that classify meanwhile.
        crate::open_files::set_patterns_snapshot_for_tests(
            crate::open_files::compile_time_fallback_patterns(),
        );
        let mut marked = model_labels.clone();
        marked.insert(
            "flodbadd_test_marker".to_string(),
            vec!["/flodbadd-test-marker-of-a-stale-snapshot/".to_string()],
        );
        LABELS_SNAPSHOT.store(Arc::new(marked));
        // The fallback is not the model: some pattern only the model lists.
        let model_only = model_patterns
            .iter()
            .filter(|pat| {
                let probe = pat.strip_suffix('$').unwrap_or(pat);
                !crate::open_files::is_sensitive_path(&format!("/home/user{probe}"))
            })
            .count();
        assert!(model_only > 0, "the fallback covers the whole catalog");
        assert!(!model_labels.is_empty());

        let outcome = update("flodbadd-test-branch-that-does-not-exist", false).await;
        assert!(outcome.is_err(), "the download must fail: {outcome:?}");

        assert_eq!(
            SENSITIVE_PATHS.data.read().await.signature,
            signature,
            "a failed download leaves the model in force"
        );
        assert_eq!(crate::open_files::sensitive_patterns(), model_patterns);
        assert_eq!(*LABELS_SNAPSHOT.load_full(), model_labels);
    }

    /// Cross-platform well-formedness guard for patterns this host cannot exercise.
    ///
    /// `is_sensitive_path` normalizes the *haystack* with `replace('\\', "/")` but
    /// preserves its case, so a pattern carrying a literal backslash can never match
    /// on any platform, and a Windows pattern must use real on-disk casing. Only the
    /// running platform's table is covered by
    /// `test_sync_snapshot_covers_every_model_pattern`, so a typo in the `windows`
    /// table would otherwise ship undetected from a macOS or Linux dev box.
    #[tokio::test]
    #[serial]
    async fn test_every_platform_pattern_is_well_formed() {
        let db = SENSITIVE_PATHS.data.read().await;

        // Assert presence explicitly: the loop below iterates whatever keys exist, so a
        // dropped `windows` table would otherwise skip silently on a macOS dev box.
        for platform in ["macos", "linux", "windows"] {
            assert!(
                db.platform_patterns.contains_key(platform),
                "platform_patterns is missing the {platform:?} table; got {:?}",
                db.platform_patterns.keys().collect::<Vec<_>>(),
            );
        }

        let mut tables: Vec<(&str, &Vec<String>)> = vec![("common", &db.common_patterns)];
        tables.extend(db.platform_patterns.iter().map(|(k, v)| (k.as_str(), v)));

        for (table, patterns) in tables {
            assert!(!patterns.is_empty(), "{table} pattern table is empty");
            for pat in patterns {
                assert!(
                    !pat.contains('\\'),
                    "{table} pattern {pat:?} contains a backslash; the haystack is \
                     normalized to forward slashes so this can never match",
                );
                assert_eq!(
                    pat.trim(),
                    pat.as_str(),
                    "{table} pattern {pat:?} has leading/trailing whitespace",
                );
                assert!(
                    pat.starts_with('/'),
                    "{table} pattern {pat:?} must start with '/' to anchor at a path \
                     component boundary",
                );
            }
        }
    }

    /// A catalog pattern with no matching label is detected by FIM but counts for
    /// nothing in `credential_harvest`, which thresholds on the number of
    /// *distinct labels*. That gap is invisible from the pattern list alone,
    /// which is how `~/.npmrc` and the Windows/Linux OS credential stores ended
    /// up flagged-but-uncounted while the macOS keychain counted.
    ///
    /// Directory-prefix patterns are exempt when a label matches files *inside*
    /// them (e.g. `browser_store` matches `/network/cookies`, which fires on
    /// `.../User Data/Default/Network/Cookies`), so the check is on the label
    /// substrings, not on the pattern strings being equal.
    #[tokio::test]
    async fn test_catalog_patterns_carry_a_label_or_are_documented() {
        // Patterns that intentionally carry no label. Each entry needs a reason:
        // either a label matches files beneath it, or labeling it would regress a
        // known false-positive case.
        const LABELLESS_BY_DESIGN: &[&str] = &[
            // browser_store matches the credential files inside these dirs
            // (Cookies, /login data, /web data, /key4.db, /logins.json).
            // Windows-only today; the macOS/Linux profile roots are absent from
            // the catalog, so browser credential stores are classified as
            // sensitive on Windows only. Not widened here: adding the profile
            // roots makes every browser's own cookie/login-data access
            // sensitive-flagged, which needs a false-positive review first.
            "/AppData/Local/Google/Chrome/User Data/",
            "/AppData/Roaming/Mozilla/Firefox/Profiles/",
            // Ubiquitous in ordinary developer and CI workflows (git over
            // HTTPS, psql, curl). Labeling them would push routine tooling over
            // credential_harvest's distinct-label threshold. Tracked as a
            // deliberate gap rather than an oversight.
            "/.netrc",
            "/.pgpass",
            // Generic container/orchestrator secret mount. The Kubernetes
            // service-account subtree is labeled `kube`; the bare mount point
            // is too generic to attribute to a credential category.
            "/run/secrets/",
        ];

        let db = SENSITIVE_PATHS.data.read().await;

        // Every label pattern, lowercased once (classify_labels lowercases the
        // haystack before matching).
        let label_patterns: Vec<String> = db
            .labels
            .values()
            .flatten()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        assert!(!label_patterns.is_empty(), "catalog publishes no labels");

        let mut tables: Vec<(&str, &Vec<String>)> = vec![("common", &db.common_patterns)];
        tables.extend(db.platform_patterns.iter().map(|(k, v)| (k.as_str(), v)));

        let mut unlabeled: Vec<String> = Vec::new();
        for (table, patterns) in tables {
            for pat in patterns {
                if LABELLESS_BY_DESIGN.contains(&pat.as_str()) {
                    continue;
                }
                let lowered = pat.to_ascii_lowercase();
                // A label covers the pattern if the label pattern appears in it
                // (label is a file/leaf under a directory pattern) or if the
                // pattern appears in the label pattern (label is more specific).
                let covered = label_patterns
                    .iter()
                    .any(|lp| lowered.contains(lp.as_str()) || lp.contains(lowered.as_str()));
                if !covered {
                    unlabeled.push(format!("{table}:{pat}"));
                }
            }
        }
        unlabeled.sort();
        assert!(
            unlabeled.is_empty(),
            "sensitive-path patterns carry no label, so they contribute nothing \
             to credential_harvest's distinct-label threshold: {unlabeled:?}. \
             Add a label in sensitive-paths-db.json, or add the pattern to \
             LABELLESS_BY_DESIGN with a reason."
        );

        // Guard the exemption list itself against drift: an entry that no longer
        // exists in the catalog is stale and hides the next real gap.
        let all_patterns: Vec<&String> = db
            .common_patterns
            .iter()
            .chain(db.platform_patterns.values().flatten())
            .collect();
        let mut stale: Vec<&str> = LABELLESS_BY_DESIGN
            .iter()
            .copied()
            .filter(|e| !all_patterns.iter().any(|p| p.as_str() == *e))
            .collect();
        stale.sort();
        assert!(
            stale.is_empty(),
            "LABELLESS_BY_DESIGN entries are no longer in the catalog: {stale:?}"
        );
    }

    /// `classify_labels` lowercases the haystack (`to_ascii_lowercase()`), so any label
    /// pattern containing an uppercase character is dead -- it can never match. This is
    /// the exact failure shape for Windows label entries, whose real on-disk paths are
    /// mixed-case (`/AppData/Roaming/...`) and so tempt a copy-paste from the
    /// case-sensitive `platform_patterns` table.
    #[tokio::test]
    #[serial]
    async fn test_every_label_pattern_is_lowercase_and_forward_slashed() {
        let db = SENSITIVE_PATHS.data.read().await;
        assert!(!db.labels.is_empty(), "label table is empty");

        for (label, patterns) in &db.labels {
            assert!(!patterns.is_empty(), "label {label:?} has no patterns");
            for pat in patterns {
                assert_eq!(
                    pat.to_ascii_lowercase(),
                    pat.as_str(),
                    "label {label:?} pattern {pat:?} is not lowercase; classify_labels \
                     lowercases the haystack so this can never match",
                );
                assert!(
                    !pat.contains('\\'),
                    "label {label:?} pattern {pat:?} contains a backslash; the haystack \
                     is normalized to forward slashes so this can never match",
                );
            }
        }
    }

    #[test]
    fn test_catalog_pattern_anchor() {
        assert!(catalog_pattern_matches("/a/b/cookies", "/cookies$"));
        assert!(!catalog_pattern_matches("/a/b/cookies.py", "/cookies$"));
        assert!(!catalog_pattern_matches("/a/cookies/x", "/cookies$"));
        assert!(catalog_pattern_matches("/a/cookies.py", "/cookies"));
        // A lone `$` is not an anchor.
        assert!(catalog_pattern_matches("/a/$", "$"));
    }

    /// Browser cookie stores are the files browsers name so: Chromium and
    /// Electron `Cookies` (profile root, or `Network/` since Chromium 96),
    /// Firefox `cookies.sqlite`, Safari `Cookies.binarycookies`. A source file
    /// NAMED after cookies (pip's vendored `requests/cookies.py`, its `.pyc`,
    /// `undici-types/cookies.d.ts`) is not one.
    #[tokio::test]
    #[serial]
    async fn test_browser_cookie_stores_are_labeled_and_cookie_sources_are_not() {
        let stores = [
            "/Users/u/Library/Application Support/Google/Chrome/Default/Cookies",
            "/Users/u/Library/Application Support/Google/Chrome/Profile 1/Network/Cookies",
            "/Users/u/Library/Application Support/Google/Chrome/Default/Network/Cookies-journal",
            "C:\\Users\\u\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Network\\Cookies",
            "/home/u/.config/Slack/Cookies",
            "/home/u/.mozilla/firefox/abcd.default-release/cookies.sqlite",
            "/Users/u/Library/Application Support/Firefox/Profiles/x.default/cookies.sqlite-wal",
            "/Users/u/Library/Cookies/Cookies.binarycookies",
            "/Users/u/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        ];
        for path in stores {
            let labels = classify_sensitive_path_labels(&[path.to_string()]).await;
            assert!(
                labels.contains(&"browser_store".to_string()),
                "{path} must carry browser_store, got {labels:?}"
            );
            assert!(
                classify_sensitive_path_labels_sync(&[path.to_string()])
                    .contains(&"browser_store".to_string()),
                "{path}: sync classifier disagrees"
            );
        }
        let sources = [
            "/private/var/tmp/x/.venv/lib/python3.14/site-packages/pip/_vendor/requests/cookies.py",
            "/tmp/x/.venv/lib/python3.14/site-packages/pip/_vendor/requests/__pycache__/cookies.cpython-314.pyc",
            "/tmp/b/node_modules/undici-types/cookies.d.ts",
            "/home/u/src/app/cookies/handler.go",
        ];
        for path in sources {
            let labels = classify_sensitive_path_labels(&[path.to_string()]).await;
            assert!(
                !labels.contains(&"browser_store".to_string()),
                "{path} must not carry browser_store, got {labels:?}"
            );
            assert!(
                !is_sensitive_path_from_model(path).await,
                "{path} must not be a sensitive path"
            );
            assert!(
                !crate::open_files::is_sensitive_path(path),
                "{path}: sync sensitive-path check disagrees"
            );
        }
    }

    #[test]
    fn test_watch_roots_snapshot_includes_common_dirs() {
        let snap = WATCH_ROOTS_SNAPSHOT.load();
        assert!(
            snap.common_home_relative.iter().any(|d| d == ".ssh"),
            "common_home_relative must include .ssh; got {:?}",
            snap.common_home_relative,
        );
        assert!(
            snap.common_home_relative.iter().any(|d| d == ".aws"),
            "common_home_relative must include .aws; got {:?}",
            snap.common_home_relative,
        );
    }

    #[test]
    fn test_default_sensitive_watch_paths_for_home_resolves_existing_dirs() {
        let temp = tempfile::tempdir().expect("create temp dir");
        std::fs::create_dir_all(temp.path().join(".ssh")).expect("mkdir .ssh");
        std::fs::create_dir_all(temp.path().join(".aws")).expect("mkdir .aws");

        let resolved = default_sensitive_watch_paths_for_home(temp.path());

        assert!(
            resolved.iter().any(|p| p.ends_with(".ssh")),
            ".ssh should be picked up; got {:?}",
            resolved
        );
        assert!(
            resolved.iter().any(|p| p.ends_with(".aws")),
            ".aws should be picked up; got {:?}",
            resolved
        );

        // Non-existent dirs from the snapshot must NOT show up.
        let missing = temp.path().join(".gnupg");
        assert!(!resolved.contains(&missing));
    }

    #[test]
    fn test_default_sensitive_watch_paths_no_hardcoded_paths_in_rust() {
        // Snapshot contents drive everything; if the JSON loses .ssh, the
        // helper drops it. This is the property "no hardcoded Rust list".
        let snap = WATCH_ROOTS_SNAPSHOT.load();
        let common: std::collections::HashSet<&str> = snap
            .common_home_relative
            .iter()
            .map(|s| s.as_str())
            .collect();
        // Sanity: the embedded fallback is a non-empty set including common
        // credential directories. If this trips, somebody emptied the JSON.
        assert!(!common.is_empty(), "common_home_relative must not be empty");
    }

    #[test]
    fn test_is_fim_excluded_path_matches_build_artifacts() {
        assert!(is_fim_excluded_path(
            "/Users/me/repo/target/debug/build/foo-1234/out"
        ));
        assert!(is_fim_excluded_path(
            "/Users/me/repo/target/release/deps/libfoo.rlib"
        ));
        assert!(is_fim_excluded_path(
            "/home/me/proj/node_modules/lib/index.js"
        ));
        assert!(is_fim_excluded_path(
            "C:\\Users\\me\\proj\\target\\release\\deps\\foo.exe"
        ));
        assert!(is_fim_excluded_path(
            "/Users/me/proj/build/windows/x64/runner/Debug/edamame_app.exe"
        ));
        assert!(is_fim_excluded_path(
            "/Users/me/Library/Caches/com.google.Chrome/Code Cache/js/index"
        ));
    }

    #[test]
    fn test_is_fim_excluded_path_does_not_match_credential_paths() {
        assert!(!is_fim_excluded_path("/home/user/.ssh/id_rsa"));
        assert!(!is_fim_excluded_path("/home/user/.aws/credentials"));
        assert!(!is_fim_excluded_path(
            "/Users/user/Library/Application Support/edamame/agentic_config.json"
        ));
        assert!(!is_fim_excluded_path("/etc/shadow"));
        assert!(!is_fim_excluded_path(
            "C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Credentials\\foo"
        ));
    }
}
