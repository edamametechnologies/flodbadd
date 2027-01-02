//! What one packet costs once captured and parsed: the update of its
//! session, which runs for every packet of every flow.
//!
//! The time is printed, not asserted: it is compared between two builds on
//! one machine.
//!
//!   cargo test --release --features packetcapture --test packet_path -- --nocapture
#![cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]

use chrono::Utc;
use flodbadd::packets::{process_parsed_packet, SessionPacketData};
use flodbadd::sessions::{Protocol, Session, SessionFilter, SessionInfo};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use undeadlock::{CustomDashMap, CustomRwLock};

const FLOWS: u32 = 5_000;
const ROUNDS: u32 = 20;

fn packet(flow: u32) -> SessionPacketData {
    SessionPacketData {
        session: Session {
            protocol: Protocol::UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            src_port: 50_000,
            dst_ip: IpAddr::V4(Ipv4Addr::from(0x1700_0000 + flow)),
            dst_port: 4_433,
        },
        packet_length: 1_200,
        ip_packet_length: 1_240,
        flags: None,
        timestamp: Utc::now(),
        tls_client_hello: None,
    }
}

#[tokio::test]
async fn a_packet_of_a_known_session_is_counted_quickly() {
    let sessions: Arc<CustomDashMap<Session, SessionInfo>> =
        Arc::new(CustomDashMap::new("packet_path_sessions"));
    let current = Arc::new(CustomRwLock::new(Vec::new()));
    let own_ips: HashSet<IpAddr> = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))].into();
    let filter = Arc::new(CustomRwLock::new(SessionFilter::All));
    for flow in 0..FLOWS {
        process_parsed_packet(packet(flow), &sessions, &current, &own_ips, &filter, None).await;
    }
    assert_eq!(sessions.len(), FLOWS as usize);

    let mut best = Duration::MAX;
    for _ in 0..5 {
        let packets: Vec<SessionPacketData> =
            (0..FLOWS * ROUNDS).map(|n| packet(n % FLOWS)).collect();
        let count = packets.len() as u32;
        let started = Instant::now();
        for parsed in packets {
            process_parsed_packet(parsed, &sessions, &current, &own_ips, &filter, None).await;
        }
        best = best.min(started.elapsed() / count);
    }
    println!(
        "packet_path: {} ns a packet, {FLOWS} sessions",
        best.as_nanos()
    );

    let counted: u64 = sessions
        .iter()
        .map(|entry| entry.value().stats.orig_pkts)
        .sum();
    assert_eq!(counted, u64::from(FLOWS) * u64::from(1 + 5 * ROUNDS));
}
