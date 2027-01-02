//! What the embedded ASN tables hold in heap once loaded, and what a lookup
//! costs.
//!
//! A process that captures traffic loads both tables at its first lookup and
//! keeps them for its life, so their size is paid for as long as it runs.
//! This is one test in a binary of its own: its allocator counts every block
//! of the process, and two tests would count each other's.

use flodbadd::asn_db::Db;
use flodbadd::asn_v4_db::ASN_V4_DB;
use flodbadd::asn_v6_db::ASN_V6_DB;
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The system allocator, counting the bytes and the blocks in use.
struct Counting;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

fn grew(bytes: usize) {
    let live = LIVE_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
}

// SAFETY: every request goes to the system allocator unchanged, which upholds
// the `GlobalAlloc` contract; the counters are atomics outside the heap.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `alloc`'s contract, which is `System`'s.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            grew(layout.size());
            LIVE_BLOCKS.fetch_add(1, Ordering::Relaxed);
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` came from `alloc` or `realloc` above with `layout`.
        unsafe { System.dealloc(block, layout) };
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        LIVE_BLOCKS.fetch_sub(1, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller upholds `realloc`'s contract, which is `System`'s.
        let moved = unsafe { System.realloc(block, layout, new_size) };
        if !moved.is_null() {
            LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
            grew(new_size);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Bytes and blocks in use now.
fn in_use() -> (usize, usize) {
    (
        LIVE_BYTES.load(Ordering::Relaxed),
        LIVE_BLOCKS.load(Ordering::Relaxed),
    )
}

/// What loading one table left in the heap.
struct Loaded {
    db: Db,
    bytes: usize,
    blocks: usize,
    peak_bytes: usize,
    took: Duration,
}

fn load(tsv: &'static str) -> Loaded {
    let (bytes_before, blocks_before) = in_use();
    PEAK_BYTES.store(bytes_before, Ordering::Relaxed);
    let started = Instant::now();
    let db = Db::from_tsv(BufReader::new(tsv.as_bytes())).expect("the embedded table loads");
    let took = started.elapsed();
    let (bytes_after, blocks_after) = in_use();
    Loaded {
        db,
        bytes: bytes_after.saturating_sub(bytes_before),
        blocks: blocks_after.saturating_sub(blocks_before),
        peak_bytes: PEAK_BYTES
            .load(Ordering::Relaxed)
            .saturating_sub(bytes_before),
        took,
    }
}

/// The first address of every row of the data, routed or not, in an order
/// that is the same at every run and follows no range order: a lookup then
/// misses the processor's caches as one for a new session does.
fn probes(tsv: &str) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = tsv
        .lines()
        .filter_map(|line| line.split('\t').next()?.parse().ok())
        .collect();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for last in (1..addresses.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let other = ((state >> 33) as usize) % (last + 1);
        addresses.swap(last, other);
    }
    addresses
}

/// The fastest of three passes over `addresses`, and how many were found.
fn time_lookups(db: &Db, addresses: &[IpAddr]) -> (Duration, usize) {
    let mut best = Duration::MAX;
    let mut found = 0;
    for _ in 0..3 {
        let started = Instant::now();
        found = addresses
            .iter()
            .filter(|address| db.lookup(**address).is_some())
            .count();
        best = best.min(started.elapsed());
    }
    (best, found)
}

/// Most heap the two tables may hold together, and most blocks. They held
/// 71.5 MB in 1,165,780 blocks while every range carried its bounds as
/// `IpAddr`s and its own copies of the owner and country names.
const MAX_TABLE_BYTES: usize = 20 * 1024 * 1024;
const MAX_TABLE_BLOCKS: usize = 64;

/// The time of a lookup is printed, not asserted: it is compared between two
/// builds on one machine (`--release -- --nocapture`).
#[test]
fn the_embedded_tables_hold_few_bytes_in_few_blocks() {
    let v4 = load(ASN_V4_DB);
    let v6 = load(ASN_V6_DB);
    for (family, loaded) in [("IPv4", &v4), ("IPv6", &v6)] {
        println!(
            "asn_memory {family}: {} bytes in {} blocks held, {} bytes at the peak of the load, loaded in {:?}",
            loaded.bytes, loaded.blocks, loaded.peak_bytes, loaded.took
        );
    }

    let v4_probes = probes(ASN_V4_DB);
    let v6_probes = probes(ASN_V6_DB);
    let (v4_took, v4_found) = time_lookups(&v4.db, &v4_probes);
    let (v6_took, v6_found) = time_lookups(&v6.db, &v6_probes);
    for (family, count, found, took) in [
        ("IPv4", v4_probes.len(), v4_found, v4_took),
        ("IPv6", v6_probes.len(), v6_found, v6_took),
    ] {
        println!(
            "asn_memory {family}: {count} lookups ({found} found) in {took:?}, {} ns each",
            took.as_nanos() / count.max(1) as u128
        );
    }
    // The tables hold routed rows only: the first address of each is found,
    // and an address set aside for documentation is in none.
    assert!(v4_probes.len() > 400_000, "{}", v4_probes.len());
    assert!(v6_probes.len() > 100_000, "{}", v6_probes.len());
    assert_eq!(v4_found, v4_probes.len());
    assert_eq!(v6_found, v6_probes.len());
    let in_none =
        |db: &Db, address: &str| db.lookup(address.parse().expect("an address")).is_none();
    assert!(in_none(&v4.db, "192.0.2.1"));
    assert!(in_none(&v6.db, "2001:db8::1"));

    let bytes = v4.bytes + v6.bytes;
    let blocks = v4.blocks + v6.blocks;
    println!("asn_memory total: {bytes} bytes in {blocks} blocks held");
    assert!(
        bytes <= MAX_TABLE_BYTES,
        "the ASN tables hold {bytes} bytes, more than {MAX_TABLE_BYTES}"
    );
    assert!(
        blocks <= MAX_TABLE_BLOCKS,
        "the ASN tables hold {blocks} heap blocks, more than {MAX_TABLE_BLOCKS}"
    );
}
