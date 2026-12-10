use crate::dns_ebpf;
use crate::sessions::same_dns_name;
use crate::task::TaskHandle;
use dns_parser::Packet as DnsPacket;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::time::interval;
use tracing::{debug, info, trace, warn};
use undeadlock::*;

/// Maximum number of entries in DNS resolution caches before eviction
const DNS_CACHE_MAX_ENTRIES: usize = 50_000;
/// Number of oldest entries to evict when cache is full (10% of max)
const DNS_CACHE_EVICT_COUNT: usize = 5_000;
/// Names kept per address in [`ObservedAnswers`], the most recent ones.
/// Addresses shared by many names (a CDN edge) keep their latest names.
pub const OBSERVED_NAMES_PER_ADDRESS: usize = 8;

/// The names DNS answers gave one address, oldest first.
#[derive(Debug, Clone)]
struct ObservedNames {
    names: Vec<String>,
    updated_at: Instant,
}

/// Every name the DNS answers the capture saw gave an address for, by
/// address: at most [`OBSERVED_NAMES_PER_ADDRESS`] names per address, at
/// most [`DNS_CACHE_MAX_ENTRIES`] addresses (the least recently answered go
/// first). The per-address map of [`DnsPacketProcessor::get_dns_resolutions`]
/// keeps only the last name an address was given, which names sessions;
/// this record answers whether an answer gave an address for a name at all
/// ([`ObservedAnswers::answered`]), which the session pass records as
/// [`crate::sessions::NameConfirmation`]. A clone shares the record.
#[derive(Debug, Clone)]
pub struct ObservedAnswers {
    by_address: Arc<CustomDashMap<IpAddr, ObservedNames>>,
}

impl Default for ObservedAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl ObservedAnswers {
    pub fn new() -> Self {
        Self {
            by_address: Arc::new(CustomDashMap::new("dns_observed_answers")),
        }
    }

    /// Record that a DNS answer gave `ip` for `name`.
    pub fn record(&self, ip: IpAddr, name: &str) {
        let now = Instant::now();
        let mut entry = self.by_address.entry(ip).or_insert_with(|| ObservedNames {
            names: Vec::new(),
            updated_at: now,
        });
        entry.names.retain(|known| !same_dns_name(known, name));
        entry.names.push(name.to_string());
        if entry.names.len() > OBSERVED_NAMES_PER_ADDRESS {
            let excess = entry.names.len() - OBSERVED_NAMES_PER_ADDRESS;
            entry.names.drain(..excess);
        }
        entry.updated_at = now;
    }

    /// Whether a DNS answer the capture saw (and still holds) gave `ip` for
    /// `name` (compared without case and trailing dot).
    pub fn answered(&self, ip: &IpAddr, name: &str) -> bool {
        self.by_address.get(ip).map_or(false, |entry| {
            entry.names.iter().any(|known| same_dns_name(known, name))
        })
    }

    /// The number of addresses held.
    pub fn len(&self) -> usize {
        self.by_address.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_address.len() == 0
    }

    /// Past `max` addresses, drop the `count` least recently answered.
    fn evict_oldest(&self, max: usize, count: usize) {
        if self.by_address.len() <= max {
            return;
        }
        let mut entries: Vec<(IpAddr, Instant)> = self
            .by_address
            .iter()
            .map(|entry| (*entry.key(), entry.value().updated_at))
            .collect();
        entries.sort_by_key(|(_, updated_at)| *updated_at);
        for (ip, _) in entries.into_iter().take(count) {
            self.by_address.remove(&ip);
        }
    }
}

/// DNS query with optional process attribution
struct PendingQuery {
    domain_name: String,
    timestamp: Instant,
    /// Process ID that made this query (from eBPF, if available)
    pid: Option<u32>,
    /// Process name that made this query (from eBPF, if available)
    process_name: Option<String>,
}

/// DNS resolution entry with timestamp for LRU eviction
#[derive(Debug, Clone)]
struct DnsResolutionEntry {
    domain: String,
    inserted_at: Instant,
}

/// DNS resolution with optional process attribution
#[derive(Debug, Clone)]
pub struct DnsResolution {
    pub domain: String,
    /// Process ID that resolved this domain (if known via eBPF)
    pub pid: Option<u32>,
    /// Process name that resolved this domain (if known via eBPF)
    pub process_name: Option<String>,
}

/// DNS resolution entry with process info and timestamp for LRU eviction
#[derive(Debug, Clone)]
struct DnsResolutionWithProcessEntry {
    resolution: DnsResolution,
    inserted_at: Instant,
}

pub struct DnsPacketProcessor {
    pending_dns_queries: Arc<CustomDashMap<u16, PendingQuery>>,
    dns_resolutions: Arc<CustomDashMap<IpAddr, DnsResolutionEntry>>,
    /// Enhanced resolutions with process attribution (from eBPF)
    dns_resolutions_with_process: Arc<CustomDashMap<IpAddr, DnsResolutionWithProcessEntry>>,
    /// Every name the answers gave each address ([`ObservedAnswers`]).
    observed_answers: ObservedAnswers,
    dns_query_cleanup_handle: Option<TaskHandle>,
    /// Whether eBPF DNS tracking is available
    ebpf_available: bool,
}

impl DnsPacketProcessor {
    pub fn new() -> Self {
        let ebpf_available = dns_ebpf::is_available();
        if ebpf_available {
            info!("DNS eBPF tracking enabled - process attribution available");
        } else {
            debug!("DNS eBPF tracking not available - process attribution disabled");
        }

        Self {
            pending_dns_queries: Arc::new(CustomDashMap::new("pending_dns_queries")),
            dns_resolutions: Arc::new(CustomDashMap::new("dns_resolutions")),
            dns_resolutions_with_process: Arc::new(CustomDashMap::new(
                "dns_resolutions_with_process",
            )),
            observed_answers: ObservedAnswers::new(),
            dns_query_cleanup_handle: None,
            ebpf_available,
        }
    }

    /// Get DNS resolutions as a simple IP -> domain map (for external use)
    pub fn get_dns_resolutions(&self) -> Arc<CustomDashMap<IpAddr, String>> {
        let result = CustomDashMap::new("dns_resolutions_export");
        for entry in self.dns_resolutions.iter() {
            result.insert(*entry.key(), entry.value().domain.clone());
        }
        Arc::new(result)
    }

    /// The record of every name the answers seen gave each address (shared,
    /// not copied).
    pub fn observed_answers(&self) -> ObservedAnswers {
        self.observed_answers.clone()
    }

    /// Get DNS resolutions with process attribution (from eBPF if available)
    pub fn get_dns_resolutions_with_process(&self) -> Arc<CustomDashMap<IpAddr, DnsResolution>> {
        let result = CustomDashMap::new("dns_resolutions_with_process_export");
        for entry in self.dns_resolutions_with_process.iter() {
            result.insert(*entry.key(), entry.value().resolution.clone());
        }
        Arc::new(result)
    }

    /// Get the number of cached DNS resolutions
    pub fn dns_cache_size(&self) -> usize {
        self.dns_resolutions.len()
    }

    /// Insert a DNS resolution directly (for testing or manual injection)
    pub fn insert_dns_resolution(&self, ip: IpAddr, domain: String) {
        self.observed_answers.record(ip, &domain);
        self.dns_resolutions.insert(
            ip,
            DnsResolutionEntry {
                domain: domain.clone(),
                inserted_at: Instant::now(),
            },
        );
        self.dns_resolutions_with_process.insert(
            ip,
            DnsResolutionWithProcessEntry {
                resolution: DnsResolution {
                    domain,
                    pid: None,
                    process_name: None,
                },
                inserted_at: Instant::now(),
            },
        );
    }

    /// Check if eBPF DNS tracking is enabled
    pub fn is_ebpf_enabled(&self) -> bool {
        self.ebpf_available
    }

    /// Process a DNS packet with optional source port for eBPF lookup
    ///
    /// If src_port is provided and eBPF is available, we can look up which
    /// process made the DNS query.
    pub async fn process_dns_packet_with_port(&self, dns_payload: Vec<u8>, src_port: Option<u16>) {
        self.process_dns_packet_inner(dns_payload, src_port, None)
            .await
    }

    /// Process a DNS packet exchanged with the DNS server at `server` (the
    /// packet's address on port 53).
    pub async fn process_dns_packet_from(&self, dns_payload: Vec<u8>, server: Option<IpAddr>) {
        self.process_dns_packet_inner(dns_payload, None, server)
            .await
    }

    async fn process_dns_packet_inner(
        &self,
        dns_payload: Vec<u8>,
        src_port: Option<u16>,
        server: Option<IpAddr>,
    ) {
        match DnsPacket::parse(&dns_payload) {
            Ok(dns_packet) => {
                trace!("DNS Packet: {:?}", dns_packet);

                let tx_id = dns_packet.header.id;
                if dns_packet.header.query {
                    // DNS Query
                    if let Some(question) = dns_packet.questions.get(0) {
                        let domain_name = question.qname.to_string();
                        // Exclude reverse lookups
                        if domain_name.ends_with(".in-addr.arpa")
                            || domain_name.ends_with(".ip6.arpa")
                        {
                            return;
                        }
                        // The forward lookups the capture's resolver makes to
                        // check its reverse names are not recorded: they are
                        // the capture's own queries, not an application's, and
                        // their answers would rename the sessions of other
                        // addresses (`crate::resolver::is_own_forward_lookup`).
                        if crate::resolver::is_own_forward_lookup(&domain_name, server) {
                            trace!(
                                "DNS Query to {} ({}) is the capture's own",
                                domain_name,
                                tx_id
                            );
                            return;
                        }

                        // Try to get process info from eBPF using source port
                        let (pid, process_name) = if self.ebpf_available {
                            if let Some(port) = src_port {
                                match dns_ebpf::get_process_by_src_port(port) {
                                    Some(info) => {
                                        debug!(
                                            "DNS Query to {} ({}) from PID {} ({}) [port {}]",
                                            domain_name, tx_id, info.pid, info.process_name, port
                                        );
                                        (Some(info.pid), Some(info.process_name))
                                    }
                                    None => {
                                        debug!(
                                            "DNS Query to {} ({}) - no eBPF info for port {}",
                                            domain_name, tx_id, port
                                        );
                                        (None, None)
                                    }
                                }
                            } else {
                                debug!(
                                    "DNS Query to {} ({}) - no source port provided",
                                    domain_name, tx_id
                                );
                                (None, None)
                            }
                        } else {
                            debug!("DNS Query to {} ({})", domain_name, tx_id);
                            (None, None)
                        };

                        // Store the transaction ID and domain name with process info
                        self.pending_dns_queries.insert(
                            tx_id,
                            PendingQuery {
                                domain_name,
                                timestamp: Instant::now(),
                                pid,
                                process_name,
                            },
                        );
                    }
                } else {
                    // DNS Response
                    // Retrieve the domain name using the transaction ID
                    let pending_query = { self.pending_dns_queries.remove(&tx_id) };
                    if let Some((_, pending_query)) = pending_query {
                        let domain_name = pending_query.domain_name.clone();
                        let pid = pending_query.pid;
                        let process_name = pending_query.process_name.clone();

                        if let Some(ref pname) = process_name {
                            debug!(
                                "DNS Response for {} ({}) from PID {} ({})",
                                domain_name,
                                tx_id,
                                pid.unwrap_or(0),
                                pname
                            );
                        } else {
                            debug!("DNS Response for {} ({})", domain_name, tx_id);
                        }

                        // Collect IP addresses from the answer section
                        let now = Instant::now();
                        for answer in dns_packet.answers {
                            match answer.data {
                                dns_parser::rdata::RData::A(ipv4_addr) => {
                                    let ip_addr = IpAddr::V4(ipv4_addr.0);
                                    self.observed_answers.record(ip_addr, &domain_name);
                                    self.dns_resolutions.insert(
                                        ip_addr,
                                        DnsResolutionEntry {
                                            domain: domain_name.clone(),
                                            inserted_at: now,
                                        },
                                    );

                                    // Store enhanced resolution with process info
                                    self.dns_resolutions_with_process.insert(
                                        ip_addr,
                                        DnsResolutionWithProcessEntry {
                                            resolution: DnsResolution {
                                                domain: domain_name.clone(),
                                                pid,
                                                process_name: process_name.clone(),
                                            },
                                            inserted_at: now,
                                        },
                                    );
                                }
                                dns_parser::rdata::RData::AAAA(ipv6_addr) => {
                                    let ip_addr = IpAddr::V6(ipv6_addr.0);
                                    self.observed_answers.record(ip_addr, &domain_name);
                                    self.dns_resolutions.insert(
                                        ip_addr,
                                        DnsResolutionEntry {
                                            domain: domain_name.clone(),
                                            inserted_at: now,
                                        },
                                    );

                                    // Store enhanced resolution with process info
                                    self.dns_resolutions_with_process.insert(
                                        ip_addr,
                                        DnsResolutionWithProcessEntry {
                                            resolution: DnsResolution {
                                                domain: domain_name.clone(),
                                                pid,
                                                process_name: process_name.clone(),
                                            },
                                            inserted_at: now,
                                        },
                                    );
                                }
                                _ => {
                                    // Handle other record types if necessary
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn!("Failed to parse DNS packet: {}", e);
            }
        }
    }

    /// Process a DNS packet (backward compatible - no source port)
    pub async fn process_dns_packet(&self, dns_payload: Vec<u8>) {
        self.process_dns_packet_with_port(dns_payload, None).await
    }

    pub async fn start(&mut self) {
        let pending_dns_queries = self.pending_dns_queries.clone();
        let dns_resolutions = self.dns_resolutions.clone();
        let dns_resolutions_with_process = self.dns_resolutions_with_process.clone();
        let observed_answers = self.observed_answers.clone();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let stop_tx = Arc::new(stop_tx);

        let handle = tokio::spawn(async move {
            let mut cleanup_interval = interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = cleanup_interval.tick() => {}
                }
                let now = Instant::now();

                // Clean up expired DNS queries (30s TTL)
                pending_dns_queries.retain(|_, pending_query| {
                    now.duration_since(pending_query.timestamp) < Duration::from_secs(30)
                });

                // Evict oldest entries from dns_resolutions if over capacity
                let dns_cache_len = dns_resolutions.len();
                if dns_cache_len > DNS_CACHE_MAX_ENTRIES {
                    info!(
                        "DNS resolution cache at {} entries, evicting {} oldest",
                        dns_cache_len, DNS_CACHE_EVICT_COUNT
                    );

                    // Collect entries with timestamps
                    let mut entries: Vec<(IpAddr, Instant)> = dns_resolutions
                        .iter()
                        .map(|e| (*e.key(), e.value().inserted_at))
                        .collect();

                    // Sort by timestamp (oldest first)
                    entries.sort_by_key(|(_, ts)| *ts);

                    // Remove the oldest entries
                    for (ip, _) in entries.into_iter().take(DNS_CACHE_EVICT_COUNT) {
                        dns_resolutions.remove(&ip);
                    }
                }

                // Evict oldest entries from dns_resolutions_with_process if over capacity
                let dns_with_process_len = dns_resolutions_with_process.len();
                if dns_with_process_len > DNS_CACHE_MAX_ENTRIES {
                    info!(
                        "DNS resolution with process cache at {} entries, evicting {} oldest",
                        dns_with_process_len, DNS_CACHE_EVICT_COUNT
                    );

                    // Collect entries with timestamps
                    let mut entries: Vec<(IpAddr, Instant)> = dns_resolutions_with_process
                        .iter()
                        .map(|e| (*e.key(), e.value().inserted_at))
                        .collect();

                    // Sort by timestamp (oldest first)
                    entries.sort_by_key(|(_, ts)| *ts);

                    // Remove the oldest entries
                    for (ip, _) in entries.into_iter().take(DNS_CACHE_EVICT_COUNT) {
                        dns_resolutions_with_process.remove(&ip);
                    }
                }

                // The same bound for the record of every name answered
                observed_answers.evict_oldest(DNS_CACHE_MAX_ENTRIES, DNS_CACHE_EVICT_COUNT);
            }
            info!("DNS query cleanup task terminated");
        });

        self.dns_query_cleanup_handle = Some(TaskHandle { handle, stop_tx });
    }

    pub async fn stop_dns_query_cleanup_task(&mut self) {
        if let Some(task_handle) = self.dns_query_cleanup_handle.take() {
            let _ = task_handle.stop_tx.send(true);
            let _ = task_handle.handle.await;
        } else {
            warn!("DNS query cleanup task not running");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query};
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    const FIRST_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));

    /// A query for `name` (A and AAAA) with transaction id `id`, and its
    /// answer giving `addresses`.
    fn query_and_answer(id: u16, name: &str, addresses: &[IpAddr]) -> (Vec<u8>, Vec<u8>) {
        let name = Name::from_ascii(name).unwrap();
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name.clone(), RecordType::A));
        let mut answer = Message::response(id, OpCode::Query);
        answer.add_query(Query::query(name.clone(), RecordType::A));
        for address in addresses {
            let rdata = match address {
                IpAddr::V4(v4) => RData::A(A(*v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
            };
            answer.add_answer(Record::from_rdata(name.clone(), 60, rdata));
        }
        (query.to_vec().unwrap(), answer.to_vec().unwrap())
    }

    #[test]
    fn observed_answers_hold_every_name_an_address_was_given() {
        let observed = ObservedAnswers::new();
        assert!(observed.is_empty());
        observed.record(FIRST, "one.example");
        observed.record(FIRST, "two.example");

        assert!(observed.answered(&FIRST, "one.example"));
        assert!(observed.answered(&FIRST, "two.example"));
        assert!(observed.answered(&FIRST, "ONE.Example."));
        assert!(!observed.answered(&FIRST, "three.example"));
        assert!(!observed.answered(&SECOND, "one.example"));
        assert_eq!(observed.len(), 1);

        // A clone shares the record.
        let shared = observed.clone();
        shared.record(SECOND, "one.example");
        assert!(observed.answered(&SECOND, "one.example"));
    }

    #[test]
    fn observed_answers_keep_the_latest_names_of_an_address() {
        let observed = ObservedAnswers::new();
        for i in 0..OBSERVED_NAMES_PER_ADDRESS {
            observed.record(FIRST, &format!("n{i}.example"));
        }
        // Answered again: the oldest name is now n1, not n0.
        observed.record(FIRST, "n0.example");
        observed.record(FIRST, "late.example");
        assert!(observed.answered(&FIRST, "late.example"));
        assert!(observed.answered(&FIRST, "n0.example"));
        assert!(!observed.answered(&FIRST, "n1.example"));
        for i in 2..OBSERVED_NAMES_PER_ADDRESS {
            assert!(observed.answered(&FIRST, &format!("n{i}.example")), "n{i}");
        }
    }

    #[test]
    fn observed_answers_evict_the_least_recently_answered_addresses() {
        let observed = ObservedAnswers::new();
        for i in 1..=5u8 {
            observed.record(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), "x.example");
            std::thread::sleep(Duration::from_millis(2));
        }
        observed.evict_oldest(5, 2);
        assert_eq!(observed.len(), 5, "not over the bound");
        observed.evict_oldest(4, 2);
        assert_eq!(observed.len(), 3);
        for i in 1..=2u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            assert!(!observed.answered(&ip, "x.example"), "{ip}");
        }
        for i in 3..=5u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            assert!(observed.answered(&ip, "x.example"), "{ip}");
        }
    }

    /// An answer records every address it gives for the query's name, in
    /// both the last-name map and the record of every name answered.
    #[tokio::test]
    async fn an_answer_is_recorded_for_its_query_name() {
        let processor = DnsPacketProcessor::new();
        processor.insert_dns_resolution(FIRST, "earlier.example".to_string());
        let (query, answer) = query_and_answer(0x1234, "dst.example.", &[FIRST, FIRST_V6]);
        processor.process_dns_packet(query).await;
        processor.process_dns_packet(answer).await;

        let observed = processor.observed_answers();
        assert!(observed.answered(&FIRST, "dst.example"));
        assert!(observed.answered(&FIRST_V6, "dst.example"));
        assert!(observed.answered(&FIRST, "earlier.example"));
        assert!(!observed.answered(&SECOND, "dst.example"));
        let last_names = processor.get_dns_resolutions();
        assert_eq!(
            last_names.get(&FIRST).map(|name| name.value().clone()),
            Some("dst.example".to_string())
        );
    }

    /// An answer whose query the processor did not see is not recorded.
    #[tokio::test]
    async fn an_answer_without_its_query_is_not_recorded() {
        let processor = DnsPacketProcessor::new();
        let (_, answer) = query_and_answer(0x4321, "dst.example.", &[FIRST]);
        processor.process_dns_packet(answer).await;
        assert!(!processor.observed_answers().answered(&FIRST, "dst.example"));
        assert_eq!(processor.dns_cache_size(), 0);
    }
}
