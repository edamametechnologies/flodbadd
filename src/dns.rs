use crate::dns_ebpf;
use crate::sessions::{ObservedName, Protocol, Session};
use crate::task::TaskHandle;
use chrono::{DateTime, Utc};
use dashmap::mapref::entry::Entry;
use dns_parser::Packet as DnsPacket;
use hickory_resolver::proto::rr::Name;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

/// Name-and-address pairs [`ObservedAnswers`] holds at most.
pub const OBSERVED_PAIRS_MAX: usize = 50_000;
/// Bytes [`ObservedAnswers`] holds at most, by its own estimate
/// ([`ObservedAnswers::bytes`]).
pub const OBSERVED_BYTES_MAX: usize = 16 * 1024 * 1024;
/// Share of each bound, in percent, that [`ObservedAnswers`] keeps after it
/// went past one: a single eviction pass drops the least recently answered
/// pairs down to it, so a burst of answers never waits for a cleanup tick.
const OBSERVED_KEPT_PERCENT: usize = 90;
/// Estimated bytes of one entry of [`ObservedAnswers`] besides its name: the
/// key, the value and the map's own share.
const OBSERVED_ENTRY_OVERHEAD: usize = 96;
/// How long an ended exchange stays in [`OwnQueries`]: the capture reads an
/// exchange's packets after the resolver ended it, by as much as its
/// backlog.
const OWN_QUERY_GRACE: Duration = Duration::from_secs(60);

/// The form of a DNS name that every name comparison uses: its ASCII form
/// (the `xn--` labels of an internationalized name), lowercased, without a
/// trailing dot. A name that is not ASCII and does not convert is lowercased
/// as it is.
pub fn canonical_dns_name(name: &str) -> String {
    let name = name.trim_end_matches('.');
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    match Name::from_utf8(name) {
        Ok(parsed) => parsed.to_ascii().trim_end_matches('.').to_ascii_lowercase(),
        Err(_) => name.to_lowercase(),
    }
}

/// An observed DNS answer: where it came from, and when the capture saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerSource {
    /// The address the answer came from: the server its query was sent to,
    /// as the packet carries it. Nothing authenticates it, and the
    /// configured resolvers are not told apart from other servers.
    pub server: IpAddr,
    /// The capture time of the answer's packet.
    pub seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ObservedPair {
    /// The answer seen first for the pair (the earliest capture time).
    first: AnswerSource,
    /// When an answer last gave the pair, for the eviction order.
    updated_at: Instant,
}

/// A name of held pairs.
#[derive(Debug, Clone, Copy)]
struct ObservedNameEntry {
    /// The number of pairs held for the name.
    pairs: usize,
    /// When the capture first saw an answer for the name, of those held
    /// since the name was last absent. A pair evicted meanwhile can leave it
    /// earlier than the held pairs' (the session pass then reads answers for
    /// other addresses, where none was seen before its session: neither is
    /// an answer for the session's address).
    first_seen: DateTime<Utc>,
}

#[derive(Debug)]
struct ObservedAnswersInner {
    /// (address, name) for each address an answer gave for a name.
    pairs: CustomDashMap<(IpAddr, String), ObservedPair>,
    /// Each name of a held pair.
    names: CustomDashMap<String, ObservedNameEntry>,
    /// The estimated bytes of both maps.
    bytes: AtomicUsize,
    /// An eviction pass is running.
    evicting: AtomicBool,
    max_pairs: usize,
    max_bytes: usize,
}

/// The DNS answers the capture observed: each address an answer gave for
/// the name its query asked, with the first such answer's source and time
/// ([`AnswerSource`]). Names are held in their canonical form
/// ([`canonical_dns_name`]). The per-address map that names sessions
/// ([`DnsPacketProcessor::get_dns_resolutions`]) keeps the last name of each
/// address only; this record tells whether an answer was observed for a
/// name and an address before a time, or for the name and other addresses
/// only ([`ObservedAnswers::observation`]), which the session pass records as
/// [`crate::sessions::NameConfirmation`]. Bounded by [`OBSERVED_PAIRS_MAX`]
/// and [`OBSERVED_BYTES_MAX`]: the insert that goes past a bound drops the
/// least recently answered pairs in one pass, and a name goes with its last
/// pair. A clone shares the record.
#[derive(Debug, Clone)]
pub struct ObservedAnswers {
    inner: Arc<ObservedAnswersInner>,
}

impl Default for ObservedAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl ObservedAnswers {
    pub fn new() -> Self {
        Self::with_bounds(OBSERVED_PAIRS_MAX, OBSERVED_BYTES_MAX)
    }

    /// A record with other bounds than the defaults.
    pub fn with_bounds(max_pairs: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(ObservedAnswersInner {
                pairs: CustomDashMap::new("dns_observed_pairs"),
                names: CustomDashMap::new("dns_observed_names"),
                bytes: AtomicUsize::new(0),
                evicting: AtomicBool::new(false),
                max_pairs,
                max_bytes,
            }),
        }
    }

    fn entry_cost(name: &str) -> usize {
        name.len() + OBSERVED_ENTRY_OVERHEAD
    }

    /// Count one more held pair for `name`, answered at `seen_at`.
    fn hold_name(&self, name: &str, seen_at: DateTime<Utc>) {
        match self.inner.names.entry(name.to_string()) {
            Entry::Occupied(mut held) => {
                let held = held.get_mut();
                held.pairs += 1;
                held.first_seen = held.first_seen.min(seen_at);
            }
            Entry::Vacant(free) => {
                free.insert(ObservedNameEntry {
                    pairs: 1,
                    first_seen: seen_at,
                });
                self.inner
                    .bytes
                    .fetch_add(Self::entry_cost(name), Ordering::Relaxed);
            }
        }
    }

    /// Count one held pair fewer for `name`; the name goes with its last.
    fn release_name(&self, name: &str) {
        if let Entry::Occupied(mut held) = self.inner.names.entry(name.to_string()) {
            if held.get().pairs <= 1 {
                held.remove();
                self.inner
                    .bytes
                    .fetch_sub(Self::entry_cost(name), Ordering::Relaxed);
            } else {
                held.get_mut().pairs -= 1;
            }
        }
    }

    /// Record that an answer from `source` gave `ip` for `name`. A pair
    /// answered again keeps its first answer, unless this one was seen
    /// earlier: its time never moves later.
    pub fn record(&self, ip: IpAddr, name: &str, source: AnswerSource) {
        let name = canonical_dns_name(name);
        if name.is_empty() {
            return;
        }
        let now = Instant::now();
        // The name is counted before its pair exists, so that an eviction
        // running meanwhile never leaves a name counted without its pair.
        self.hold_name(&name, source.seen_at);
        let already_held = match self.inner.pairs.entry((ip, name.clone())) {
            Entry::Occupied(mut held) => {
                let pair = held.get_mut();
                if source.seen_at < pair.first.seen_at {
                    pair.first = source;
                }
                pair.updated_at = now;
                true
            }
            Entry::Vacant(free) => {
                free.insert(ObservedPair {
                    first: source,
                    updated_at: now,
                });
                self.inner
                    .bytes
                    .fetch_add(Self::entry_cost(&name), Ordering::Relaxed);
                false
            }
        };
        if already_held {
            self.release_name(&name);
        }
        if self.inner.pairs.len() > self.inner.max_pairs || self.bytes() > self.inner.max_bytes {
            self.evict();
        }
    }

    /// Drop the least recently answered pairs down to
    /// [`OBSERVED_KEPT_PERCENT`] of both bounds, in one pass.
    fn evict(&self) {
        if self.inner.evicting.swap(true, Ordering::AcqRel) {
            return;
        }
        let keep_pairs = self.inner.max_pairs * OBSERVED_KEPT_PERCENT / 100;
        let keep_bytes = self.inner.max_bytes * OBSERVED_KEPT_PERCENT / 100;
        let mut pairs: Vec<((IpAddr, String), Instant)> = self
            .inner
            .pairs
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().updated_at))
            .collect();
        pairs.sort_by_key(|(_, updated_at)| *updated_at);
        for (key, _) in pairs {
            if self.inner.pairs.len() <= keep_pairs && self.bytes() <= keep_bytes {
                break;
            }
            if self.inner.pairs.remove(&key).is_some() {
                self.inner
                    .bytes
                    .fetch_sub(Self::entry_cost(&key.1), Ordering::Relaxed);
                self.release_name(&key.1);
            }
        }
        self.inner.evicting.store(false, Ordering::Release);
    }

    /// What the answers observed (and still held) by `before` say about
    /// `name` for `ip` ([`ObservedName`]): an answer the capture saw later
    /// does not count. Names compare in their canonical form.
    pub fn observation(&self, ip: &IpAddr, name: &str, before: DateTime<Utc>) -> ObservedName {
        let name = canonical_dns_name(name);
        let for_this_address = self
            .inner
            .pairs
            .get(&(*ip, name.clone()))
            .map_or(false, |pair| pair.value().first.seen_at <= before);
        if for_this_address {
            ObservedName::ForThisAddress
        } else if self
            .inner
            .names
            .get(&name)
            .map_or(false, |held| held.value().first_seen <= before)
        {
            ObservedName::ForOtherAddressesOnly
        } else {
            ObservedName::NotObserved
        }
    }

    /// The first answer that gave `ip` for `name`, while held.
    pub fn answer(&self, ip: &IpAddr, name: &str) -> Option<AnswerSource> {
        self.inner
            .pairs
            .get(&(*ip, canonical_dns_name(name)))
            .map(|pair| pair.value().first)
    }

    /// The number of name-and-address pairs held.
    pub fn len(&self) -> usize {
        self.inner.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.pairs.len() == 0
    }

    /// The number of names held.
    pub fn names_len(&self) -> usize {
        self.inner.names.len()
    }

    /// The estimated bytes held: each pair's and each name's name and
    /// [`OBSERVED_ENTRY_OVERHEAD`].
    pub fn bytes(&self) -> usize {
        self.inner.bytes.load(Ordering::Relaxed)
    }
}

/// A DNS exchange of the capture's resolver.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OwnQueryKey {
    pub(crate) protocol: Protocol,
    pub(crate) local_port: u16,
    pub(crate) id: u16,
}

#[derive(Debug, Clone, Copy)]
struct OwnQueryState {
    in_flight: usize,
    until: Instant,
}

/// The DNS exchanges the capture's resolver runs itself
/// ([`crate::resolver::FlodbaddResolver`]), which the DNS packet processor
/// does not record. A clone shares the registry.
#[derive(Debug, Clone)]
pub(crate) struct OwnQueries {
    entries: Arc<CustomDashMap<OwnQueryKey, OwnQueryState>>,
}

impl Default for OwnQueries {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnQueries {
    pub(crate) fn new() -> Self {
        Self {
            entries: Arc::new(CustomDashMap::new("dns_own_queries")),
        }
    }

    /// Register an exchange, before its query is sent, while the returned
    /// guard lives and [`OWN_QUERY_GRACE`] after.
    pub(crate) fn register(&self, key: OwnQueryKey) -> OwnQueryGuard {
        let now = Instant::now();
        self.entries
            .retain(|_, state| state.in_flight > 0 || state.until > now);
        let mut state = self.entries.entry(key.clone()).or_insert(OwnQueryState {
            in_flight: 0,
            until: now,
        });
        state.in_flight += 1;
        drop(state);
        OwnQueryGuard {
            queries: self.clone(),
            key,
        }
    }

    /// Whether `key` is an exchange of the resolver's own.
    pub(crate) fn contains(&self, key: &OwnQueryKey) -> bool {
        self.entries.get(key).map_or(false, |state| {
            state.in_flight > 0 || state.until > Instant::now()
        })
    }

    /// The number of exchanges registered, ended ones included until a
    /// later registration drops them.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.len() == 0
    }
}

/// Keeps an exchange registered in [`OwnQueries`] (see
/// [`OwnQueries::register`]).
pub(crate) struct OwnQueryGuard {
    queries: OwnQueries,
    key: OwnQueryKey,
}

impl Drop for OwnQueryGuard {
    fn drop(&mut self) {
        if let Some(mut state) = self.queries.entries.get_mut(&self.key) {
            state.in_flight = state.in_flight.saturating_sub(1);
            state.until = Instant::now() + OWN_QUERY_GRACE;
        }
    }
}

/// What the DNS packet processor keeps while destination names are measured
/// (`FlodbaddCapture::set_destination_name_measurement`): the answers it
/// observes, and the exchanges of the capture's resolver, which it does not
/// record ([`DnsPacketProcessor::with_name_measurement`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct NameMeasurement {
    pub(crate) observed: ObservedAnswers,
    pub(crate) own_queries: OwnQueries,
}

/// DNS query with optional process attribution
struct PendingQuery {
    domain_name: String,
    timestamp: Instant,
    /// Process ID that made this query (from eBPF, if available)
    pid: Option<u32>,
    /// Process name that made this query (from eBPF, if available)
    process_name: Option<String>,
    /// The query's packet, when the capture passed it: its transport, the
    /// client's address and port, and the server's.
    packet: Option<Session>,
}

impl PendingQuery {
    /// Whether `response` (a response's packet, its first question
    /// `question`) is this query's answer as the capture can tell: on the
    /// query's transport, from the address and port the query went to, back
    /// to the address and port it came from, for the name it asked.
    fn answered_by(&self, response: &Session, question: Option<&str>) -> bool {
        let (Some(query), Some(question)) = (&self.packet, question) else {
            return false;
        };
        response.protocol == query.protocol
            && response.src_ip == query.dst_ip
            && response.src_port == query.dst_port
            && response.dst_ip == query.src_ip
            && response.dst_port == query.src_port
            && canonical_dns_name(question) == canonical_dns_name(&self.domain_name)
    }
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
    /// The exchanges of the capture's resolver, which the processor does
    /// not record.
    own_queries: Option<OwnQueries>,
    /// Present while destination names are measured: the answers observed.
    observed: Option<ObservedAnswers>,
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
            own_queries: None,
            observed: None,
            dns_query_cleanup_handle: None,
            ebpf_available,
        }
    }

    /// A processor that records neither the queries nor the answers of the
    /// exchanges registered in `own_queries` (the capture's resolver's).
    pub(crate) fn excluding(own_queries: OwnQueries) -> Self {
        let mut processor = Self::new();
        processor.own_queries = Some(own_queries);
        processor
    }

    /// A processor that also keeps the answers it observes in
    /// `measurement.observed`, and records nothing of the exchanges
    /// registered in `measurement.own_queries`.
    pub(crate) fn with_name_measurement(measurement: NameMeasurement) -> Self {
        let mut processor = Self::excluding(measurement.own_queries);
        processor.observed = Some(measurement.observed);
        processor
    }

    /// The answers observed, while destination names are measured (shared,
    /// not copied).
    pub fn observed_answers(&self) -> Option<ObservedAnswers> {
        self.observed.clone()
    }

    /// Get DNS resolutions as a simple IP -> domain map (for external use)
    pub fn get_dns_resolutions(&self) -> Arc<CustomDashMap<IpAddr, String>> {
        let result = CustomDashMap::new("dns_resolutions_export");
        for entry in self.dns_resolutions.iter() {
            result.insert(*entry.key(), entry.value().domain.clone());
        }
        Arc::new(result)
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

    /// Process a DNS packet the capture saw at `seen_at`, with the packet's
    /// own session (its sender is `packet.src_ip`, `packet.src_port`).
    pub(crate) async fn process_captured_dns_packet(
        &self,
        dns_payload: Vec<u8>,
        packet: &Session,
        seen_at: DateTime<Utc>,
    ) {
        self.process_dns_packet_inner(dns_payload, None, Some((packet, seen_at)))
            .await
    }

    /// Whether this exchange is one of the capture's resolver's own.
    fn is_own_exchange(&self, protocol: &Protocol, local_port: u16, id: u16) -> bool {
        self.own_queries.as_ref().map_or(false, |own_queries| {
            own_queries.contains(&OwnQueryKey {
                protocol: protocol.clone(),
                local_port,
                id,
            })
        })
    }

    async fn process_dns_packet_inner(
        &self,
        dns_payload: Vec<u8>,
        src_port: Option<u16>,
        captured: Option<(&Session, DateTime<Utc>)>,
    ) {
        let packet = captured.map(|(packet, _)| packet);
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
                        // The capture's resolver's own query
                        if packet.map_or(false, |packet| {
                            self.is_own_exchange(&packet.protocol, packet.src_port, tx_id)
                        }) {
                            trace!("DNS Query {} is the resolver's own", tx_id);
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
                                packet: packet.cloned(),
                            },
                        );
                    }
                } else {
                    // DNS Response
                    // The answer to the capture's resolver's own query
                    if packet.map_or(false, |packet| {
                        self.is_own_exchange(&packet.protocol, packet.dst_port, tx_id)
                    }) {
                        trace!("DNS Response {} is the resolver's own", tx_id);
                        return;
                    }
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

                        // While names are measured, an answer is observed only
                        // when it is its query's answer (`answered_by`), with
                        // the server it came from and when the capture saw it.
                        // Naming takes every answer, as before.
                        let question = dns_packet
                            .questions
                            .get(0)
                            .map(|question| question.qname.to_string());
                        let observed = match (&self.observed, captured) {
                            (Some(observed), Some((packet, seen_at)))
                                if pending_query.answered_by(packet, question.as_deref()) =>
                            {
                                Some((
                                    observed,
                                    AnswerSource {
                                        server: packet.src_ip,
                                        seen_at,
                                    },
                                ))
                            }
                            _ => None,
                        };

                        // Collect IP addresses from the answer section
                        let now = Instant::now();
                        for answer in dns_packet.answers {
                            match answer.data {
                                dns_parser::rdata::RData::A(ipv4_addr) => {
                                    let ip_addr = IpAddr::V4(ipv4_addr.0);
                                    if let Some((observed, source)) = observed {
                                        observed.record(ip_addr, &domain_name, source);
                                    }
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
                                    if let Some((observed, source)) = observed {
                                        observed.record(ip_addr, &domain_name, source);
                                    }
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
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    const HOST_RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    const OTHER_SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));

    /// A time, `second` seconds into the tests' day.
    fn at(second: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + second, 0).unwrap()
    }

    /// After every answer the tests record.
    fn later() -> DateTime<Utc> {
        at(1_000_000)
    }

    /// An answer from the host's resolver, seen at `second`.
    fn seen(second: i64) -> AnswerSource {
        AnswerSource {
            server: HOST_RESOLVER,
            seen_at: at(second),
        }
    }

    /// A query for `name` (A) with transaction id `id`, and an answer to
    /// `answered_name` with the same id giving `addresses`.
    fn exchange(
        id: u16,
        name: &str,
        answered_name: &str,
        addresses: &[IpAddr],
    ) -> (Vec<u8>, Vec<u8>) {
        let name = Name::from_ascii(name).unwrap();
        let answered_name = Name::from_ascii(answered_name).unwrap();
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name, RecordType::A));
        let mut answer = Message::response(id, OpCode::Query);
        answer.add_query(Query::query(answered_name.clone(), RecordType::A));
        for address in addresses {
            let rdata = match address {
                IpAddr::V4(v4) => RData::A(A(*v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
            };
            answer.add_answer(Record::from_rdata(answered_name.clone(), 60, rdata));
        }
        (query.to_vec().unwrap(), answer.to_vec().unwrap())
    }

    /// A query for `name` with transaction id `id`, and its answer giving
    /// `addresses`.
    fn query_and_answer(id: u16, name: &str, addresses: &[IpAddr]) -> (Vec<u8>, Vec<u8>) {
        exchange(id, name, name, addresses)
    }

    /// The query packet of a client port to `server`, and the answer packet
    /// back.
    fn packets(protocol: Protocol, client_port: u16, server: IpAddr) -> (Session, Session) {
        let query = Session {
            protocol: protocol.clone(),
            src_ip: CLIENT,
            src_port: client_port,
            dst_ip: server,
            dst_port: 53,
        };
        let answer = Session {
            protocol,
            src_ip: server,
            src_port: 53,
            dst_ip: CLIENT,
            dst_port: client_port,
        };
        (query, answer)
    }

    fn measuring() -> (DnsPacketProcessor, NameMeasurement) {
        let measurement = NameMeasurement::default();
        (
            DnsPacketProcessor::with_name_measurement(measurement.clone()),
            measurement,
        )
    }

    fn named(processor: &DnsPacketProcessor, ip: IpAddr) -> Option<String> {
        processor
            .get_dns_resolutions()
            .get(&ip)
            .map(|name| name.value().clone())
    }

    #[test]
    fn canonical_dns_names_are_lowercase_ascii_without_a_trailing_dot() {
        assert_eq!(canonical_dns_name("DST.Example."), "dst.example");
        assert_eq!(canonical_dns_name("dst.example"), "dst.example");
        assert_eq!(
            canonical_dns_name("bücher.example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            canonical_dns_name("BÜCHER.example."),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            canonical_dns_name("XN--BCHER-KVA.Example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(canonical_dns_name(""), "");
    }

    #[test]
    fn observed_answers_tell_this_address_other_addresses_or_none() {
        let observed = ObservedAnswers::new();
        assert!(observed.is_empty());
        observed.record(FIRST, "One.Example.", seen(0));
        observed.record(FIRST, "xn--bcher-kva.example", seen(0));

        assert_eq!(
            observed.observation(&FIRST, "one.example", later()),
            ObservedName::ForThisAddress
        );
        assert_eq!(
            observed.observation(&FIRST, "ONE.example.", later()),
            ObservedName::ForThisAddress
        );
        assert_eq!(
            observed.observation(&FIRST, "bücher.example", later()),
            ObservedName::ForThisAddress,
            "a name compares in its ASCII form"
        );
        assert_eq!(
            observed.observation(&SECOND, "one.example", later()),
            ObservedName::ForOtherAddressesOnly
        );
        assert_eq!(
            observed.observation(&FIRST, "two.example", later()),
            ObservedName::NotObserved
        );
        assert_eq!(observed.len(), 2);
        assert_eq!(observed.names_len(), 2);

        // A clone shares the record.
        let shared = observed.clone();
        shared.record(SECOND, "one.example", seen(0));
        assert_eq!(
            observed.observation(&SECOND, "one.example", later()),
            ObservedName::ForThisAddress
        );
    }

    /// An address answered for many names (a CDN edge) keeps all of them.
    #[test]
    fn an_address_keeps_every_name_it_was_answered_for() {
        let observed = ObservedAnswers::new();
        for i in 0..40 {
            observed.record(FIRST, &format!("tenant-{i}.example"), seen(0));
        }
        for i in 0..40 {
            assert_eq!(
                observed.observation(&FIRST, &format!("tenant-{i}.example"), later()),
                ObservedName::ForThisAddress,
                "tenant-{i}"
            );
        }
        assert_eq!(observed.len(), 40);
    }

    /// The same pair answered again, in any spelling, is one entry: it
    /// counts once and keeps its first answer.
    #[test]
    fn a_pair_answered_again_is_held_once() {
        let observed = ObservedAnswers::new();
        let first = seen(10);
        let again = AnswerSource {
            server: OTHER_SERVER,
            seen_at: at(20),
        };
        observed.record(FIRST, "x.example", first);
        let once = observed.bytes();
        assert_eq!(once, 2 * ("x.example".len() + OBSERVED_ENTRY_OVERHEAD));
        for spelling in ["x.example", "X.Example", "x.example."] {
            observed.record(FIRST, spelling, again);
        }
        assert_eq!(observed.len(), 1);
        assert_eq!(observed.names_len(), 1);
        assert_eq!(observed.bytes(), once);
        assert_eq!(observed.answer(&FIRST, "x.example"), Some(first));
        assert_eq!(observed.answer(&SECOND, "x.example"), None);

        // Another address for the name: one more pair, no new name.
        observed.record(SECOND, "x.example", first);
        assert_eq!(observed.len(), 2);
        assert_eq!(observed.names_len(), 1);
        assert_eq!(
            observed.bytes(),
            3 * ("x.example".len() + OBSERVED_ENTRY_OVERHEAD)
        );

        // A name answered again for its only address goes with that pair.
        let small = ObservedAnswers::with_bounds(2, 1 << 20);
        small.record(FIRST, "x.example", first);
        small.record(FIRST, "x.example", again);
        small.record(SECOND, "y.example", first);
        small.record(FIRST_V6, "z.example", first);
        assert_eq!(small.len(), 1);
        assert_eq!(small.names_len(), 1);
        assert_eq!(
            small.observation(&SECOND, "x.example", later()),
            ObservedName::NotObserved
        );
        assert_eq!(
            small.observation(&FIRST_V6, "z.example", later()),
            ObservedName::ForThisAddress
        );
    }

    fn flood_address(i: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32 + i))
    }

    fn assert_within(observed: &ObservedAnswers, pairs: usize, bytes: usize) {
        assert!(observed.len() <= pairs, "{} pairs", observed.len());
        assert!(observed.bytes() <= bytes, "{} bytes", observed.bytes());
        assert!(observed.names_len() <= observed.len());
    }

    /// A flood of answers between two cleanup ticks never takes the record
    /// past its bounds: the insert that goes past one evicts at once, the
    /// least recently answered first.
    #[test]
    fn observed_answers_stay_within_their_bounds_under_a_flood() {
        let observed = ObservedAnswers::new();
        let total: u32 = 2 * OBSERVED_PAIRS_MAX as u32 + 1_000;
        for i in 0..total {
            observed.record(
                flood_address(i),
                &format!("n{}.flood.example", i % 40_000),
                seen(0),
            );
            if i % 997 == 0 {
                assert_within(&observed, OBSERVED_PAIRS_MAX, OBSERVED_BYTES_MAX);
            }
        }
        assert_within(&observed, OBSERVED_PAIRS_MAX, OBSERVED_BYTES_MAX);
        assert!(observed.len() >= OBSERVED_PAIRS_MAX * OBSERVED_KEPT_PERCENT / 100);
        let last = total - 1;
        assert_eq!(
            observed.observation(
                &flood_address(last),
                &format!("n{}.flood.example", last % 40_000),
                later()
            ),
            ObservedName::ForThisAddress
        );
        assert_ne!(
            observed.observation(&flood_address(0), "n0.flood.example", later()),
            ObservedName::ForThisAddress,
            "the least recently answered went first"
        );
        // Every name held has a pair held: a name goes with its last pair.
        let held_names: std::collections::HashSet<String> = observed
            .inner
            .pairs
            .iter()
            .map(|entry| entry.key().1.clone())
            .collect();
        assert_eq!(held_names.len(), observed.names_len());
        for entry in observed.inner.names.iter() {
            assert!(held_names.contains(entry.key()), "{}", entry.key());
        }
    }

    /// Long names reach the byte bound before the count bounds.
    /// The answer that goes past a bound brings the record down to
    /// [`OBSERVED_KEPT_PERCENT`] of it in one pass, keeping the most recent.
    #[test]
    fn one_pass_brings_the_record_well_under_its_bound() {
        let observed = ObservedAnswers::with_bounds(100, 1 << 20);
        for i in 0..100u32 {
            observed.record(flood_address(i), "pass.example", seen(0));
        }
        assert_eq!(observed.len(), 100);
        observed.record(flood_address(100), "pass.example", seen(0));
        assert_eq!(observed.len(), 100 * OBSERVED_KEPT_PERCENT / 100);
        assert_eq!(
            observed.observation(&flood_address(100), "pass.example", later()),
            ObservedName::ForThisAddress
        );
    }

    #[test]
    fn observed_answers_are_bounded_by_bytes() {
        let max_bytes = 256 * 1024;
        let observed = ObservedAnswers::with_bounds(100_000, max_bytes);
        let label = "l".repeat(60);
        for i in 0..5_000u32 {
            let name = format!("{label}.{label}.{label}.n{i}.example");
            observed.record(flood_address(i), &name, seen(0));
            assert!(observed.bytes() <= max_bytes, "{} bytes", observed.bytes());
        }
        assert!(observed.len() < 5_000);
        assert!(observed.bytes() >= max_bytes * OBSERVED_KEPT_PERCENT / 100 - 1_000);
    }

    #[test]
    fn own_queries_hold_an_exchange_until_it_expires() {
        let queries = OwnQueries::new();
        let key = OwnQueryKey {
            protocol: Protocol::UDP,
            local_port: 53_001,
            id: 0x0a01,
        };
        assert!(queries.is_empty());
        assert!(!queries.contains(&key));
        let guard = queries.register(key.clone());
        assert!(queries.contains(&key));
        for other in [
            OwnQueryKey {
                protocol: Protocol::TCP,
                ..key.clone()
            },
            OwnQueryKey {
                local_port: 53_002,
                ..key.clone()
            },
            OwnQueryKey {
                id: 0x0a02,
                ..key.clone()
            },
        ] {
            assert!(!queries.contains(&other), "{other:?}");
        }
        drop(guard);
        assert!(queries.contains(&key), "still registered");
        assert!(
            queries.entries.get(&key).unwrap().until >= Instant::now() + Duration::from_secs(59),
            "held a minute after the exchange ended"
        );

        // Expired: released, and dropped by the next registration.
        queries.entries.get_mut(&key).unwrap().until = Instant::now() - Duration::from_millis(1);
        assert!(!queries.contains(&key));
        assert_eq!(queries.len(), 1);
        let next = OwnQueryKey {
            id: 0x0a03,
            ..key.clone()
        };
        let _next = queries.register(next.clone());
        assert_eq!(queries.len(), 1);
        assert!(queries.contains(&next));
    }

    /// Without measurement the processor keeps no observed answers and
    /// names addresses from every answer to a query it saw.
    #[tokio::test]
    async fn without_measurement_nothing_is_observed() {
        let processor = DnsPacketProcessor::new();
        assert!(processor.observed_answers().is_none());
        let (query, answer) = query_and_answer(0x1111, "dst.example.", &[FIRST]);
        let (to_server, from_server) = packets(Protocol::UDP, 50_100, HOST_RESOLVER);
        processor
            .process_captured_dns_packet(query, &to_server, at(0))
            .await;
        processor
            .process_captured_dns_packet(answer, &from_server, at(0))
            .await;
        assert_eq!(named(&processor, FIRST).as_deref(), Some("dst.example"));
        assert!(processor.observed_answers().is_none());
    }

    /// A processor that only excludes the resolver's exchanges records
    /// none of them, observes no answer, and names addresses from every
    /// other answer as before.
    #[tokio::test]
    async fn an_excluding_processor_observes_nothing() {
        let own_queries = OwnQueries::new();
        let processor = DnsPacketProcessor::excluding(own_queries.clone());
        assert!(processor.observed_answers().is_none());
        let own = own_queries.register(OwnQueryKey {
            protocol: Protocol::UDP,
            local_port: 53_003,
            id: 0x0c01,
        });
        for (id, ip, port) in [(0x0c01, FIRST, 53_003), (0x0c02, SECOND, 50_107)] {
            let (query, answer) = query_and_answer(id, "dst.example.", &[ip]);
            let (to_server, from_server) = packets(Protocol::UDP, port, HOST_RESOLVER);
            processor
                .process_captured_dns_packet(query, &to_server, at(0))
                .await;
            processor
                .process_captured_dns_packet(answer, &from_server, at(0))
                .await;
        }
        drop(own);
        assert_eq!(named(&processor, FIRST), None);
        assert_eq!(named(&processor, SECOND).as_deref(), Some("dst.example"));
        assert!(processor.observed_answers().is_none());
    }

    /// An answer is observed for every address it gives for the query's
    /// name, with the server it came from and the time it was seen.
    #[tokio::test]
    async fn an_answer_is_observed_for_its_query_name() {
        let (processor, measurement) = measuring();
        processor.insert_dns_resolution(SECOND, "earlier.example".to_string());
        let (query, answer) = query_and_answer(0x1234, "dst.example.", &[FIRST, FIRST_V6]);
        let (to_server, from_server) = packets(Protocol::UDP, 50_101, HOST_RESOLVER);
        processor
            .process_captured_dns_packet(query, &to_server, at(0))
            .await;
        processor
            .process_captured_dns_packet(answer, &from_server, at(0))
            .await;

        let observed = processor.observed_answers().unwrap();
        assert_eq!(observed.len(), measurement.observed.len(), "shared");
        assert_eq!(
            observed.observation(&FIRST, "dst.example", later()),
            ObservedName::ForThisAddress
        );
        assert_eq!(
            observed.observation(&FIRST_V6, "dst.example", later()),
            ObservedName::ForThisAddress
        );
        assert_eq!(
            observed.observation(&SECOND, "dst.example", later()),
            ObservedName::ForOtherAddressesOnly
        );
        assert_eq!(
            observed.observation(&SECOND, "earlier.example", later()),
            ObservedName::NotObserved,
            "a resolution inserted by hand is not an observed answer"
        );
        assert_eq!(observed.answer(&FIRST, "dst.example"), Some(seen(0)));
        assert_eq!(named(&processor, FIRST).as_deref(), Some("dst.example"));
    }

    /// An answer whose query the processor did not see is not recorded.
    #[tokio::test]
    async fn an_answer_without_its_query_is_not_recorded() {
        let (processor, _) = measuring();
        let (_, answer) = query_and_answer(0x4321, "dst.example.", &[FIRST]);
        let (_, from_server) = packets(Protocol::UDP, 50_102, HOST_RESOLVER);
        processor
            .process_captured_dns_packet(answer, &from_server, at(0))
            .await;
        assert_eq!(
            processor
                .observed_answers()
                .unwrap()
                .observation(&FIRST, "dst.example", later()),
            ObservedName::NotObserved
        );
        assert_eq!(processor.dns_cache_size(), 0);
    }

    /// An answer carrying the id of a pending query but another question
    /// names the address as before, and is not observed for the query's
    /// name.
    #[tokio::test]
    async fn an_answer_to_another_question_is_not_observed() {
        let (processor, _) = measuring();
        let forged_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
        let (query, forged) = exchange(0x7301, "allowed.example.", "other.example.", &[forged_ip]);
        let (to_server, from_server) = packets(Protocol::UDP, 50_103, HOST_RESOLVER);
        processor
            .process_captured_dns_packet(query, &to_server, at(0))
            .await;
        processor
            .process_captured_dns_packet(forged, &from_server, at(0))
            .await;
        assert_eq!(
            named(&processor, forged_ip).as_deref(),
            Some("allowed.example")
        );
        let observed = processor.observed_answers().unwrap();
        assert_eq!(
            observed.observation(&forged_ip, "allowed.example", later()),
            ObservedName::NotObserved
        );
        assert_eq!(
            observed.observation(&forged_ip, "other.example", later()),
            ObservedName::NotObserved
        );
    }

    /// Only the answer to the query is observed: on its transport, from the
    /// address and port it went to, back to the address and port it came
    /// from. An answer from another server, from another port, on another
    /// transport, or to another client address or port names the address as
    /// before and is not observed.
    #[tokio::test]
    async fn only_the_answer_to_its_query_is_observed() {
        let (to_server, from_server) = packets(Protocol::UDP, 50_104, HOST_RESOLVER);
        let changed = |change: fn(&mut Session)| {
            let mut packet = from_server.clone();
            change(&mut packet);
            packet
        };
        let cases: [(&str, Session); 6] = [
            ("its answer", from_server.clone()),
            ("another server", changed(|p| p.src_ip = OTHER_SERVER)),
            ("another server port", changed(|p| p.src_port = 5353)),
            ("another client port", changed(|p| p.dst_port = 50_199)),
            (
                "another client address",
                changed(|p| p.dst_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
            ),
            ("another transport", changed(|p| p.protocol = Protocol::TCP)),
        ];
        for (case, answer_packet) in cases {
            let (processor, _) = measuring();
            let (query, answer) = query_and_answer(0x7302, "dst.example.", &[FIRST]);
            processor
                .process_captured_dns_packet(query, &to_server, at(0))
                .await;
            processor
                .process_captured_dns_packet(answer, &answer_packet, at(1))
                .await;
            let observed = processor.observed_answers().unwrap();
            assert_eq!(
                named(&processor, FIRST).as_deref(),
                Some("dst.example"),
                "{case}: naming as before"
            );
            if case == "its answer" {
                assert_eq!(
                    observed.answer(&FIRST, "dst.example"),
                    Some(seen(1)),
                    "{case}"
                );
            } else {
                assert!(observed.is_empty(), "{case}");
                assert_eq!(
                    observed.observation(&FIRST, "dst.example", later()),
                    ObservedName::NotObserved,
                    "{case}"
                );
            }
        }
    }

    /// An answer counts from the time the capture saw it: before that
    /// time it is no answer for the address (nor for its name, unless an
    /// answer for another address was seen earlier). A pair answered again
    /// keeps the time of its first answer; an earlier one replaces it.
    #[test]
    fn an_answer_counts_from_the_time_it_was_seen() {
        let observed = ObservedAnswers::new();
        observed.record(FIRST, "dst.example", seen(10));
        assert_eq!(
            observed.observation(&FIRST, "dst.example", at(9)),
            ObservedName::NotObserved
        );
        assert_eq!(
            observed.observation(&FIRST, "dst.example", at(10)),
            ObservedName::ForThisAddress
        );
        observed.record(FIRST, "dst.example", seen(30));
        assert_eq!(observed.answer(&FIRST, "dst.example"), Some(seen(10)));
        assert_eq!(
            observed.observation(&FIRST, "dst.example", at(20)),
            ObservedName::ForThisAddress,
            "a re-answer keeps the first time"
        );
        observed.record(FIRST, "dst.example", seen(5));
        assert_eq!(observed.answer(&FIRST, "dst.example"), Some(seen(5)));

        // Another address seen later: before it, the name was answered for
        // the first address only.
        observed.record(SECOND, "dst.example", seen(40));
        assert_eq!(
            observed.observation(&SECOND, "dst.example", at(39)),
            ObservedName::ForOtherAddressesOnly
        );
        assert_eq!(
            observed.observation(&SECOND, "dst.example", at(40)),
            ObservedName::ForThisAddress
        );
        assert_eq!(
            observed.observation(&SECOND, "dst.example", at(4)),
            ObservedName::NotObserved
        );
    }

    /// The processor records each answer with its packet's capture time, and
    /// an answer to a later query for the same pair keeps the first time.
    #[tokio::test]
    async fn the_processor_keeps_the_first_time_a_pair_was_answered() {
        let (processor, _) = measuring();
        for (id, port, second) in [(0x7401, 50_120, 100), (0x7402, 50_121, 200)] {
            let (query, answer) = query_and_answer(id, "dst.example.", &[FIRST]);
            let (to_server, from_server) = packets(Protocol::UDP, port, HOST_RESOLVER);
            processor
                .process_captured_dns_packet(query, &to_server, at(second - 1))
                .await;
            processor
                .process_captured_dns_packet(answer, &from_server, at(second))
                .await;
        }
        let observed = processor.observed_answers().unwrap();
        assert_eq!(observed.answer(&FIRST, "dst.example"), Some(seen(100)));
        assert_eq!(
            observed.observation(&FIRST, "dst.example", at(150)),
            ObservedName::ForThisAddress
        );
    }

    /// The resolver's own exchanges are recorded nowhere: neither the
    /// query nor its answer names or is observed. The same name asked by
    /// an application (another port, the same server) is recorded as
    /// before, and so is an exchange that differs in transport or id.
    #[tokio::test]
    async fn the_resolvers_own_exchanges_are_not_recorded() {
        let (processor, measurement) = measuring();
        let own_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21));
        let app_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22));
        let other_id_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23));
        let tcp_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 24));
        let own = measurement.own_queries.register(OwnQueryKey {
            protocol: Protocol::UDP,
            local_port: 53_001,
            id: 0x0a01,
        });

        let run = |id: u16, ip: IpAddr, protocol: Protocol, port: u16| {
            let processor = &processor;
            async move {
                let (query, answer) = query_and_answer(id, "svc.example.", &[ip]);
                let (to_server, from_server) = packets(protocol, port, HOST_RESOLVER);
                processor
                    .process_captured_dns_packet(query, &to_server, at(0))
                    .await;
                processor
                    .process_captured_dns_packet(answer, &from_server, at(0))
                    .await;
            }
        };
        run(0x0a01, own_ip, Protocol::UDP, 53_001).await;
        run(0x0b01, app_ip, Protocol::UDP, 50_105).await;
        run(0x0a02, other_id_ip, Protocol::UDP, 53_001).await;
        run(0x0a01, tcp_ip, Protocol::TCP, 53_001).await;
        drop(own);

        let observed = processor.observed_answers().unwrap();
        assert_eq!(named(&processor, own_ip), None);
        assert_eq!(
            observed.observation(&own_ip, "svc.example", later()),
            ObservedName::ForOtherAddressesOnly
        );
        for ip in [app_ip, other_id_ip, tcp_ip] {
            assert_eq!(
                named(&processor, ip).as_deref(),
                Some("svc.example"),
                "{ip}"
            );
            assert_eq!(
                observed.observation(&ip, "svc.example", later()),
                ObservedName::ForThisAddress,
                "{ip}"
            );
        }
    }

    /// An answer to the resolver's own query that carries the id of an
    /// application's pending query leaves that query pending: the
    /// application's own answer names its address afterwards, and the
    /// resolver's answer names nothing.
    #[tokio::test]
    async fn an_own_answer_does_not_answer_an_application_query() {
        let (processor, measurement) = measuring();
        let own_answer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
        let app_real_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92));
        let (app_query, app_answer) = query_and_answer(0x6201, "app.example.", &[app_real_ip]);
        let (app_to, app_from) = packets(Protocol::UDP, 50_106, HOST_RESOLVER);
        processor
            .process_captured_dns_packet(app_query, &app_to, at(0))
            .await;

        let own = measurement.own_queries.register(OwnQueryKey {
            protocol: Protocol::UDP,
            local_port: 53_002,
            id: 0x6201,
        });
        let (own_query, own_answer) = query_and_answer(0x6201, "own.example.", &[own_answer_ip]);
        let (own_to, own_from) = packets(Protocol::UDP, 53_002, OTHER_SERVER);
        processor
            .process_captured_dns_packet(own_query, &own_to, at(0))
            .await;
        processor
            .process_captured_dns_packet(own_answer, &own_from, at(0))
            .await;
        drop(own);
        processor
            .process_captured_dns_packet(app_answer, &app_from, at(0))
            .await;

        let observed = processor.observed_answers().unwrap();
        assert_eq!(named(&processor, own_answer_ip), None);
        assert_eq!(
            observed.observation(&own_answer_ip, "app.example", later()),
            ObservedName::ForOtherAddressesOnly
        );
        assert_eq!(
            named(&processor, app_real_ip).as_deref(),
            Some("app.example")
        );
        assert_eq!(
            observed.observation(&app_real_ip, "app.example", later()),
            ObservedName::ForThisAddress
        );
    }
}
