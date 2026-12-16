//! Which paths are worth recording kernel-time write attribution for.
//!
//! The macOS Endpoint Security client and the Windows ETW FileIo session both
//! see every file event on the machine. Both used to record an attribution
//! entry -- writer pid, process name, image path -- for every one of them, into
//! a table whose only consumer is `fim::kernel_table_attribution`, which is
//! ever asked about paths under a FIM watch root. On a build machine that is
//! thousands of wasted entries a minute, each costing two string allocations
//! and a map insert, so that a thirty-second TTL can throw them away unread.
//!
//! This module carries the roots so both sensors can answer "will anyone ever
//! ask about this path?" before doing any work. It is deliberately NOT behind
//! the `fim` feature: the sensors that consult it are gated on
//! `endpointsecurity` / `etw`, which are independent features, and a predicate
//! that disappears under a `#[cfg]` would silently stop confining anything.
//!
//! Linux needs none of this. fanotify is mark-based, so the kernel already
//! filters to the marked roots and `fim_fanotify` only ever sees paths it
//! asked for.
//!
//! Roots are published by the FIM watcher on start, whatever event source it
//! then chooses, so the Endpoint Security source and the FSEvents fallback are
//! both covered. With no roots installed nothing is attributable: FIM is not
//! running, so nothing will look the table up.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use once_cell::sync::Lazy;

/// How long after its notification the file monitor may still name the
/// writer of an event, in milliseconds. On Windows the monitor looks a write
/// up again in the kernel session's tables, the last time 8 s after the
/// notification, and the session can deliver an operation up to 2 s after
/// it happened (`fim` asserts the bound against that schedule); past it the
/// monitor's own lookups are over, and an event still without a measured
/// writer (none, or a guess) keeps `writer_unmeasured`. A reader that grades
/// a write by its writer may wait this long before it takes a missing or
/// guessed writer as final. macOS marks an event so only while its kernel
/// source is not running, and Linux never does.
pub const WRITER_SETTLE_MS: u64 = 10_000;

/// Lower-cased, forward-slash form used for prefix matching.
///
/// On Windows this MUST go through `win_path_normalize` first. The same file
/// arrives here in several shapes: the FIM watcher supplies the Win32 form it
/// registered (`C:\Users\...`), while the ETW FileIo session reports the NT
/// object path the kernel saw (`\Device\HarddiskVolume3\Users\...`), and the
/// CI runners' `%TEMP%` is an 8.3 short name. A plain lowercase-and-flip
/// leaves those as different strings, so a device-form path matches no root,
/// nothing is recorded, and every file event loses its writer.
///
/// That is not hypothetical twice over: the same class of mismatch cost a
/// staged file its writer on 2026-09-08, and skipping the canonicaliser here
/// regressed `package_install_lifecycle` on windows-x64 in gate run
/// 34520133863.
pub fn normalize(path: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        // Canonical Windows form is backslash-separated; the matcher below
        // works in forward slashes, so convert after canonicalising.
        crate::win_path_normalize::normalize_win_path(path).replace('\\', "/")
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.replace('\\', "/").to_lowercase()
    }
}

/// Whether `path` (normalized) falls under `root` (normalized) for the given
/// recursion mode.
pub fn path_under_root(path: &str, root: &str, recursive: bool) -> bool {
    let root = root.trim_end_matches('/');
    if root.is_empty() {
        return false;
    }
    let Some(rest) = path.strip_prefix(root) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        // Exact match is the root itself (a directory), never a file event we
        // want; a longer name sharing the prefix is a sibling.
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    recursive || !rest.contains('/')
}

#[derive(Default)]
struct Roots {
    roots: Vec<String>,
    recursive: bool,
    /// Roots published for the sensors only (the store roots of
    /// `store_writers` that no watch root covers): a path under one is
    /// attributable, and the file monitor keeps no event for it. Always
    /// recursive.
    record_only: Vec<String>,
    /// Which publication this set is (0: none): what [`set_roots`] returned
    /// to the watcher that published it.
    generation: u64,
    /// Which installed set this is ([`roots_version`]).
    version: u64,
}

/// Numbers the publications of this process, from 1.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Numbers every set installed in this process, from 1: a publication, a
/// replacement of its sensor-only roots, a withdrawal.
static VERSION: AtomicU64 = AtomicU64::new(0);

fn next_version() -> u64 {
    VERSION.fetch_add(1, Ordering::Relaxed) + 1
}

fn spellings(roots: &[PathBuf]) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for root in roots {
        let raw = normalize(&root.to_string_lossy());
        if !raw.is_empty() {
            set.insert(raw);
        }
        if let Ok(canonical) = std::fs::canonicalize(root) {
            let canonical = normalize(&canonical.to_string_lossy());
            if !canonical.is_empty() {
                set.insert(canonical);
            }
        }
    }
    set.into_iter().collect()
}

/// Published snapshot, replaced whole by `set_roots` / `clear_roots`. The
/// readers are the Endpoint Security and ETW callback threads -- one call per
/// kernel write event -- which must never block and cannot `.await`, so they
/// take a lock-free snapshot (the crate's pattern for sync-path config, e.g.
/// `sensitive_paths`) instead of a lock. A try-lock would have to drop the
/// event's attribution whenever two sensor threads met on it; a raw
/// `std::sync::RwLock` (what this was) escapes the undeadlock diagnostics.
static ROOTS: Lazy<ArcSwap<Roots>> = Lazy::new(|| ArcSwap::from_pointee(Roots::default()));

/// Publish the FIM watch roots. Both the raw and the canonical spelling of
/// each root are kept: Endpoint Security reports `/private/var/...` where
/// callers pass `/var/...`, and an attribution dropped on that mismatch would
/// be a silent loss of the writer pid.
///
/// Replaces any previous set, so a watcher restart re-publishes rather than
/// accumulating. Returns the generation of this publication: the watcher
/// that stops withdraws it with [`clear_roots_if`].
pub fn set_roots(roots: &[PathBuf], recursive: bool) -> u64 {
    set_roots_with_record_only(roots, &[], recursive)
}

/// [`set_roots`], with the roots published for the sensors only
/// (`record_only`, the store roots no watch root covers): a path under one
/// is attributable like a path under a watch root, and [`is_record_only`]
/// tells the file monitor that it keeps no event for it. Both spellings of
/// each are kept, as for the watch roots.
pub fn set_roots_with_record_only(
    roots: &[PathBuf],
    record_only: &[PathBuf],
    recursive: bool,
) -> u64 {
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    ROOTS.store(std::sync::Arc::new(Roots {
        roots: spellings(roots),
        recursive,
        record_only: spellings(record_only),
        generation,
        version: next_version(),
    }));
    generation
}

/// Replace the roots published for the sensors only (`record_only`) of the
/// publication `generation` names, its watch roots and generation kept: the
/// store-only roots of a running watcher whose stores changed. `false` when
/// another publication replaced it.
pub fn replace_record_only_if(generation: u64, record_only: &[PathBuf]) -> bool {
    let current = ROOTS.load_full();
    if generation == 0 || current.generation != generation {
        return false;
    }
    let replaced = std::sync::Arc::new(Roots {
        roots: current.roots.clone(),
        recursive: current.recursive,
        record_only: spellings(record_only),
        generation,
        version: next_version(),
    });
    let previous = ROOTS.compare_and_swap(&current, replaced);
    std::sync::Arc::ptr_eq(&*previous, &current)
}

/// Forget the roots, whoever published them. After this nothing is
/// attributable until a watcher publishes again.
pub fn clear_roots() {
    ROOTS.store(std::sync::Arc::new(Roots {
        version: next_version(),
        ..Roots::default()
    }));
}

/// Forget the roots when they are still the publication `generation` names:
/// a watcher that stops withdraws its own roots, and leaves in place the
/// roots a watcher started after it published. `true` when they were
/// withdrawn.
pub fn clear_roots_if(generation: u64) -> bool {
    let current = ROOTS.load_full();
    if generation == 0 || current.generation != generation {
        return false;
    }
    let withdrawn = std::sync::Arc::new(Roots {
        version: next_version(),
        ..Roots::default()
    });
    let previous = ROOTS.compare_and_swap(&current, withdrawn);
    std::sync::Arc::ptr_eq(&*previous, &current)
}

/// The generation of the installed roots; 0 when none is installed.
pub fn roots_generation() -> u64 {
    ROOTS.load().generation
}

/// Which set of roots is installed: changes with every publication,
/// replacement of the sensor-only roots and withdrawal; 0 before the first.
/// A reader that classified a path against the roots ([`is_attributable`])
/// and kept the answer knows from it when the answer may no longer hold.
/// Read it before the classification, so that a change between the two
/// reads makes the kept answer look older, never newer.
pub fn roots_version() -> u64 {
    ROOTS.load().version
}

/// Number of installed root spellings. For logging and tests.
pub fn root_count() -> usize {
    ROOTS.load().roots.len()
}

/// Whether a kernel-time write to `path` is worth recording.
///
/// `false` when no roots are installed. That is the "FIM is not running" case,
/// where the attribution table has no reader at all -- an absent capability,
/// not a permissive verdict: the effect is that less is recorded, never that
/// something unwatched is treated as watched.
pub fn is_attributable(path: &str) -> bool {
    let roots = ROOTS.load();
    if roots.roots.is_empty() && roots.record_only.is_empty() {
        return false;
    }
    let normalized = normalize(path);
    roots
        .roots
        .iter()
        .any(|root| path_under_root(&normalized, root, roots.recursive))
        || roots
            .record_only
            .iter()
            .any(|root| path_under_root(&normalized, root, true))
}

/// Whether `path` lies under a root published for the sensors only: the file
/// monitor keeps no event for it. `false` when none is published.
pub fn is_record_only(path: &str) -> bool {
    let roots = ROOTS.load();
    if roots.record_only.is_empty() {
        return false;
    }
    let normalized = normalize(path);
    // A path an ordinary watch root covers keeps its events, also inside a
    // store root.
    if roots
        .roots
        .iter()
        .any(|root| path_under_root(&normalized, root, roots.recursive))
    {
        return false;
    }
    roots
        .record_only
        .iter()
        .any(|root| path_under_root(&normalized, root, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test, not several: the roots are process-wide state and Rust runs
    /// tests in parallel, so separate cases would race each other's `set_roots`
    /// and flake. `path_under_root` is pure and gets its own test below.
    #[test]
    fn roots_confine_recording_and_survive_replacement() {
        clear_roots();
        assert!(!is_attributable("/users/me/.ssh/id_rsa"));
        assert_eq!(root_count(), 0);

        set_roots(&[PathBuf::from("/tmp/fim-attr-test")], true);
        assert!(is_attributable("/tmp/fim-attr-test/dropped.sh"));
        assert!(is_attributable("/tmp/fim-attr-test/nested/deep.sh"));
        assert!(!is_attributable("/tmp/other/dropped.sh"));
        // The root itself is a directory, not a file event worth attributing.
        assert!(!is_attributable("/tmp/fim-attr-test"));
        // Case and separator normalisation.
        assert!(is_attributable("/TMP/FIM-ATTR-TEST/Dropped.sh"));

        // Non-recursive mode admits direct children only.
        set_roots(&[PathBuf::from("/tmp/fim-attr-test")], false);
        assert!(is_attributable("/tmp/fim-attr-test/dropped.sh"));
        assert!(!is_attributable("/tmp/fim-attr-test/nested/deep.sh"));

        // A replacement set drops the previous roots rather than adding to them.
        set_roots(&[PathBuf::from("/tmp/fim-attr-other")], true);
        assert!(!is_attributable("/tmp/fim-attr-test/dropped.sh"));
        assert!(is_attributable("/tmp/fim-attr-other/dropped.sh"));

        // Roots published for the sensors only: attributable, at any depth
        // whatever the recursion mode of the watch roots, and told apart.
        set_roots_with_record_only(
            &[PathBuf::from("/tmp/fim-attr-test")],
            &[PathBuf::from("/tmp/fim-attr-store")],
            false,
        );
        assert!(is_attributable("/tmp/fim-attr-test/dropped.sh"));
        assert!(!is_record_only("/tmp/fim-attr-test/dropped.sh"));
        assert!(is_attributable("/tmp/fim-attr-store/p/s/t.jsonl"));
        assert!(is_record_only("/tmp/fim-attr-store/p/s/t.jsonl"));
        assert!(!is_record_only("/tmp/fim-attr-store"));
        assert!(!is_attributable("/tmp/fim-attr-stores/t.jsonl"));
        // With no watch root at all, the record-only roots still confine.
        set_roots_with_record_only(&[], &[PathBuf::from("/tmp/fim-attr-store")], true);
        assert!(is_attributable("/tmp/fim-attr-store/t.jsonl"));
        assert!(!is_attributable("/tmp/fim-attr-test/dropped.sh"));
        // `set_roots` publishes none.
        set_roots(&[PathBuf::from("/tmp/fim-attr-test")], true);
        assert!(!is_record_only("/tmp/fim-attr-store/t.jsonl"));
        assert!(!is_attributable("/tmp/fim-attr-store/t.jsonl"));

        clear_roots();
        assert_eq!(roots_generation(), 0);

        // A publication is withdrawn by the generation it was given: the
        // one a later publication replaced withdraws nothing.
        let first = set_roots(&[PathBuf::from("/tmp/fim-attr-test")], true);
        let second = set_roots(&[PathBuf::from("/tmp/fim-attr-other")], true);
        assert_ne!(first, second);
        assert_eq!(roots_generation(), second);
        assert!(!clear_roots_if(first));
        assert!(is_attributable("/tmp/fim-attr-other/dropped.sh"));
        assert_eq!(roots_generation(), second);
        assert!(clear_roots_if(second));
        assert!(!is_attributable("/tmp/fim-attr-other/dropped.sh"));
        assert_eq!(roots_generation(), 0);
        // Nothing installed is no publication to withdraw.
        assert!(!clear_roots_if(0));
        assert!(!clear_roots_if(second));

        // An ordinary watch root inside a store root keeps its paths: only
        // the rest of the store root is record-only.
        set_roots_with_record_only(
            &[PathBuf::from("/tmp/fim-attr-store/p/audit")],
            &[PathBuf::from("/tmp/fim-attr-store")],
            true,
        );
        assert!(!is_record_only("/tmp/fim-attr-store/p/audit/t.jsonl"));
        assert!(is_record_only("/tmp/fim-attr-store/p/other/t.jsonl"));
        assert!(is_attributable("/tmp/fim-attr-store/p/audit/t.jsonl"));

        // Every change of the installed set is a new version: a publication,
        // a replacement of its sensor-only roots, a withdrawal.
        let published = roots_version();
        let generation = roots_generation();
        assert!(replace_record_only_if(
            generation,
            &[PathBuf::from("/tmp/fim-attr-other")]
        ));
        let replaced = roots_version();
        assert_ne!(replaced, published);
        assert!(clear_roots_if(generation));
        let withdrawn = roots_version();
        assert_ne!(withdrawn, replaced);
        clear_roots();
        assert_ne!(roots_version(), withdrawn);
    }

    #[test]
    fn path_under_root_rejects_prefix_siblings() {
        assert!(!path_under_root("/tmp/foobar/x", "/tmp/foo", true));
        assert!(path_under_root("/tmp/foo/x", "/tmp/foo", true));
        assert!(!path_under_root("/tmp/foo", "/tmp/foo", true));
        assert!(!path_under_root("/tmp/foo/x", "", true));
    }
}
