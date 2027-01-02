//! What a process that watches the network holds in heap: the vendor
//! vulnerability list once loaded, the session table at a steady size and
//! after a burst, and the network names each session carries.
//!
//! One test in a binary of its own, as `asn_memory`: its allocator counts
//! every block of the process.
//!
//!   cargo test --release --features packetcapture --test held_memory -- --nocapture
#![cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]

use chrono::Utc;
use flodbadd::asn_db::Record;
use flodbadd::capture::FlodbaddCapture;
use flodbadd::sessions::{
    DomainResolutionType, Protocol, Session, SessionInfo, SessionStats, SessionStatus,
    WhitelistState,
};
use flodbadd::vendor_vulns;
use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use undeadlock::CustomDashMap;

/// The system allocator, counting the bytes and the blocks in use.
struct Counting;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BLOCKS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every request goes to the system allocator unchanged, which upholds
// the `GlobalAlloc` contract; the counters are atomics outside the heap.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `alloc`'s contract, which is `System`'s.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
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
            LIVE_BYTES.fetch_add(new_size, Ordering::Relaxed);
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

/// The most heap the vendor list may hold once loaded. One copy is 27 MB; it
/// held 58 MB in 377,172 blocks while a second copy, sorted, sat in a cache.
const MAX_VENDOR_LIST_BYTES: usize = 32 * 1024 * 1024;
/// Sessions of a burst, and those left once it is over.
const BURST: u32 = 100_000;
const LEFT: u32 = 28_000;

fn session(index: u32) -> Session {
    Session {
        protocol: Protocol::TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        src_port: 50_000,
        dst_ip: IpAddr::V4(Ipv4Addr::from(0x1700_0000 + index)),
        dst_port: 443,
    }
}

fn session_info(session: &Session, asn: Option<Record>) -> SessionInfo {
    let now = Utc::now();
    SessionInfo {
        session: session.clone(),
        status: SessionStatus::default(),
        stats: SessionStats::new(now),
        is_local_src: true,
        is_local_dst: false,
        is_self_src: true,
        is_self_dst: false,
        src_domain: None,
        dst_domain: None,
        src_domain_type: DomainResolutionType::None,
        dst_domain_type: DomainResolutionType::None,
        dst_name_confirmation: Default::default(),
        dst_service: None,
        l7: None,
        src_asn: None,
        dst_asn: asn,
        is_whitelisted: WhitelistState::Unknown,
        criticality: String::new(),
        dismissed: false,
        whitelist_reason: None,
        uid: String::new(),
        last_modified: now,
    }
}

fn held_since(before: usize) -> usize {
    in_use().0.saturating_sub(before)
}

/// The sizes are asserted, the times printed: they are compared between two
/// builds on one machine.
#[tokio::test]
async fn the_lists_and_the_session_table_hold_what_they_need() {
    // The vendor list, loaded by its first lookup.
    let (bytes, blocks) = in_use();
    let names = vendor_vulns::get_vulns_names_of_vendor("Apple, Inc.").await;
    assert!(!names.is_empty());
    drop(names);
    let vendor_bytes = held_since(bytes);
    println!(
        "held_memory vendor list: {vendor_bytes} bytes in {} blocks held",
        in_use().1.saturating_sub(blocks)
    );
    assert!(
        vendor_bytes <= MAX_VENDOR_LIST_BYTES,
        "the vendor list holds {vendor_bytes} bytes"
    );

    // The table at a steady size, then after a burst.
    let bytes = in_use().0;
    let steady: CustomDashMap<Session, SessionInfo> = CustomDashMap::new("held_memory_steady");
    for index in 0..LEFT {
        let session = session(index);
        steady.insert(session.clone(), session_info(&session, None));
    }
    let steady_bytes = held_since(bytes);
    let most = AtomicUsize::new(0);
    assert!(
        !FlodbaddCapture::release_burst_room(&steady, &most),
        "a steady table keeps its room"
    );
    drop(steady);

    let bytes = in_use().0;
    let table: CustomDashMap<Session, SessionInfo> = CustomDashMap::new("held_memory_burst");
    for index in 0..BURST {
        let session = session(index);
        table.insert(session.clone(), session_info(&session, None));
    }
    let full = held_since(bytes);
    let most = AtomicUsize::new(0);
    assert!(!FlodbaddCapture::release_burst_room(&table, &most));
    for index in LEFT..BURST {
        table.remove(&session(index));
    }
    let after = held_since(bytes);
    let started = Instant::now();
    let released = FlodbaddCapture::release_burst_room(&table, &most);
    let took = started.elapsed();
    let kept = held_since(bytes);
    println!(
        "held_memory session table: {steady_bytes} bytes for {LEFT} sessions; {full} for {BURST}, {after} once {LEFT} are left, {kept} after the room is given back (in {took:?})"
    );
    assert!(released, "a burst's room is given back");
    assert!(kept < after / 2, "{kept} of {after} bytes kept");
    assert_eq!(table.len(), LEFT as usize);
    assert!((0..LEFT).all(|index| table.contains_key(&session(index))));
    // Nothing more to give back.
    assert!(!FlodbaddCapture::release_burst_room(&table, &most));

    // What one session's network names cost, per copy of the session list.
    let record = Record {
        as_number: 15_169,
        country: "US".to_string(),
        owner: "GOOGLE".to_string(),
    };
    let bytes = in_use();
    let copies: Vec<Option<Record>> = (0..LEFT).map(|_| Some(record.clone())).collect();
    println!(
        "held_memory network names: {} bytes in {} blocks for one copy of {LEFT} sessions",
        held_since(bytes.0),
        in_use().1.saturating_sub(bytes.1)
    );
    drop(copies);
}
