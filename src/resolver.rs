use crate::sessions::{same_dns_name, ReverseNameCheck};
use crate::task::TaskHandle;
use futures::StreamExt;
use hickory_resolver::config::{
    NameServerConfig, ResolverConfig, ResolverOpts, ServerGroup, CLOUDFLARE, GOOGLE, QUAD9,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::sync::watch;
use tokio::time::{sleep, Duration};
use tracing::{debug, info, trace, warn};
use undeadlock::*;

// Resolution retry parameters
const MAX_RESOLUTION_ATTEMPTS: usize = 3;
const RESOLUTION_RETRY_DELAY_MS: u64 = 500;

// Cache size limits
const REVERSE_DNS_CACHE_MAX_ENTRIES: usize = 50_000;
const REVERSE_DNS_CACHE_EVICT_COUNT: usize = 5_000;
const RESOLVER_QUEUE_MAX_SIZE: usize = 10_000;

/// Reverse lookups in flight at once. Each one holds a UDP socket (and a TCP
/// one after an I/O failure) for up to its timeout, retries included, and the
/// queue drained after a network change can be hundreds of addresses long.
/// Run all at once, they compete with everything else in the process for its
/// descriptors: a macOS helper hit EMFILE ("Too many open files") on
/// 2026-10-12 while a batch of 154 lookups was in flight.
const MAX_CONCURRENT_REVERSE_LOOKUPS: usize = 16;

/// Addresses one pass of the resolver loop takes from the queue. With
/// lookups bounded to [`MAX_CONCURRENT_REVERSE_LOOKUPS`], taking the whole
/// queue (up to [`RESOLVER_QUEUE_MAX_SIZE`]) on a network that drops DNS to
/// the public resolvers made one pass last until every address had timed
/// out; a bounded pass keeps the cache cleanup running between passes.
const MAX_REVERSE_LOOKUPS_PER_PASS: usize = 256;

// hickory resolver options. These are the hickory-resolver 0.25 values the
// resolvers ran with; they are pinned so a hickory default cannot move them.
/// Per-query timeout.
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(5);
/// Retries of a failed query inside hickory (on top of MAX_RESOLUTION_ATTEMPTS).
const RESOLVER_ATTEMPTS: usize = 2;
/// Responses hickory caches per resolver. 0.26 raised its default from 32 to
/// 8,192; FlodbaddResolver keeps its own reverse DNS cache, so this stays small.
const RESOLVER_CACHE_SIZE: u64 = 32;

/// Run `task` for every item, at most `limit` at a time.
async fn for_each_bounded<T, F, Fut>(items: Vec<T>, limit: usize, task: F)
where
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    futures::stream::iter(items)
        .for_each_concurrent(limit, task)
        .await;
}

/// Forward checks of reverse names in flight at once, as many as reverse
/// lookups.
const MAX_CONCURRENT_FORWARD_CHECKS: usize = MAX_CONCURRENT_REVERSE_LOOKUPS;

/// How long after a forward check ends the capture still does not record
/// its queries: the capture can hand a packet over late.
const OWN_FORWARD_LOOKUP_GRACE: Duration = Duration::from_secs(10);

/// What the forward lookup of a cached name said. A reverse name is cached
/// `Pending` as soon as its reverse lookup answers, so the name reaches the
/// sessions as before, and its forward check runs apart
/// ([`FlodbaddResolver::forward_check_loop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardCheck {
    /// Not a reverse name: a name from a DNS answer the capture saw, or the
    /// "Resolving" / "Unknown" placeholders.
    NotReverse,
    /// A reverse name whose forward lookup has not run yet (or will not:
    /// the resolver stopped, or the queue was full).
    Pending,
    /// The forward lookup returned the address.
    Confirmed,
    /// The forward lookup answered without the address.
    Refuted,
    /// No provider answered the forward lookup.
    Unanswered,
}

/// Reverse DNS cache entry with timestamp for LRU eviction
#[derive(Debug, Clone)]
struct ReverseDnsEntry {
    domain: String,
    inserted_at: Instant,
    /// For a reverse name, what its forward lookup said.
    forward_check: ForwardCheck,
}

/// A name the capture's resolver looks up forward: the servers it asks,
/// the lookups in flight, and until when its queries stay unrecorded after
/// the last one ended.
struct OwnLookup {
    servers: Vec<IpAddr>,
    in_flight: usize,
    until: Instant,
}

/// The names the capture's resolver is checking with forward lookups
/// (lowercase, without a trailing dot).
static OWN_FORWARD_LOOKUPS: LazyLock<CustomDashMap<String, OwnLookup>> =
    LazyLock::new(|| CustomDashMap::new("own_forward_lookups"));

fn own_lookup_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether a query for `name` sent to `server` is one of the capture
/// resolver's forward lookups: the resolver is checking `name` through
/// `server`, or did less than [`OWN_FORWARD_LOOKUP_GRACE`] ago. Without a
/// server (a caller that does not pass it), the name alone decides. The DNS
/// packet processor does not record such a query
/// (`DnsPacketProcessor::process_dns_packet_from`).
pub(crate) fn is_own_forward_lookup(name: &str, server: Option<IpAddr>) -> bool {
    OWN_FORWARD_LOOKUPS
        .get(&own_lookup_key(name))
        .map_or(false, |lookup| {
            (lookup.in_flight > 0 || lookup.until > Instant::now())
                && server.map_or(true, |server| lookup.servers.contains(&server))
        })
}

/// Marks a name as looked up by the capture's resolver through `servers`
/// while it lives, and for [`OWN_FORWARD_LOOKUP_GRACE`] after.
struct OwnForwardLookup {
    key: String,
}

impl OwnForwardLookup {
    fn begin(name: &str, servers: &[IpAddr]) -> Self {
        let key = own_lookup_key(name);
        let now = Instant::now();
        OWN_FORWARD_LOOKUPS.retain(|_, lookup| lookup.in_flight > 0 || lookup.until > now);
        let mut lookup = OWN_FORWARD_LOOKUPS.entry(key.clone()).or_insert(OwnLookup {
            servers: Vec::new(),
            in_flight: 0,
            until: now,
        });
        for server in servers {
            if !lookup.servers.contains(server) {
                lookup.servers.push(*server);
            }
        }
        lookup.in_flight += 1;
        Self { key }
    }
}

impl Drop for OwnForwardLookup {
    fn drop(&mut self) {
        if let Some(mut lookup) = OWN_FORWARD_LOOKUPS.get_mut(&self.key) {
            lookup.in_flight = lookup.in_flight.saturating_sub(1);
            lookup.until = Instant::now() + OWN_FORWARD_LOOKUP_GRACE;
        }
    }
}

/// The reverse-name checks waiting for their forward lookup.
type ForwardCheckQueue = Arc<CustomRwLock<VecDeque<(IpAddr, String)>>>;

/// The resolver options every public resolver uses.
fn resolver_options() -> ResolverOpts {
    let mut options = ResolverOpts::default();
    options.timeout = RESOLVER_TIMEOUT;
    options.attempts = RESOLVER_ATTEMPTS;
    options.cache_size = RESOLVER_CACHE_SIZE;
    // hickory 0.26 sends EDNS0 by default; 0.25 did not.
    options.edns0 = false;
    // Only hickory 0.25 reads this; ProviderResolver does the fallback for 0.26.
    options.try_tcp_on_error = true;
    options
}

/// UDP errors after which hickory 0.25 (`try_tcp_on_error`) retried the query
/// over TCP. A timeout or a DNS answer (NXDOMAIN, no records) is not one.
fn retries_over_tcp(error: &NetError) -> bool {
    matches!(error, NetError::Io(_) | NetError::NoConnections)
}

/// One public DNS provider (Google, Cloudflare or Quad9).
///
/// hickory 0.26 still has `ResolverOpts::try_tcp_on_error`, but its name
/// server pool no longer reads it: a query moves from UDP to TCP only on a
/// truncated answer. `tcp` restores the 0.25 behaviour: the same servers over
/// TCP only, asked when the UDP query fails with an I/O error.
#[derive(Clone, Debug)]
struct ProviderResolver {
    name: &'static str,
    /// UDP first, TCP on a truncated answer.
    udp: TokioResolver,
    /// TCP only.
    tcp: TokioResolver,
    /// The addresses of the servers both ask.
    servers: Vec<IpAddr>,
}

impl ProviderResolver {
    fn new(name: &'static str, servers: &ServerGroup<'_>) -> Result<Self, NetError> {
        Self::from_name_servers(
            name,
            servers.udp_and_tcp().collect(),
            servers.tcp().collect(),
        )
    }

    fn from_name_servers(
        name: &'static str,
        udp_and_tcp: Vec<NameServerConfig>,
        tcp_only: Vec<NameServerConfig>,
    ) -> Result<Self, NetError> {
        let mut servers: Vec<IpAddr> = Vec::new();
        for server in udp_and_tcp.iter().chain(tcp_only.iter()) {
            if !servers.contains(&server.ip) {
                servers.push(server.ip);
            }
        }
        Ok(Self {
            name,
            servers,
            udp: Self::build(udp_and_tcp)?,
            tcp: Self::build(tcp_only)?,
        })
    }

    fn build(name_servers: Vec<NameServerConfig>) -> Result<TokioResolver, NetError> {
        let mut builder = TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(name_servers),
            TokioRuntimeProvider::default(),
        );
        *builder.options_mut() = resolver_options();
        builder.build()
    }

    /// The first PTR name for `ip_addr`, without its trailing dot. `Ok(None)`
    /// when the answer carries no PTR record.
    async fn reverse_lookup(&self, ip_addr: IpAddr) -> Result<Option<String>, NetError> {
        match Self::ptr_name(&self.udp, ip_addr).await {
            Err(e) if retries_over_tcp(&e) => {
                trace!(
                    "UDP lookup of {} via {} failed ({}), retrying over TCP",
                    ip_addr,
                    self.name,
                    e
                );
                Self::ptr_name(&self.tcp, ip_addr).await
            }
            result => result,
        }
    }

    async fn ptr_name(
        resolver: &TokioResolver,
        ip_addr: IpAddr,
    ) -> Result<Option<String>, NetError> {
        let lookup = resolver.reverse_lookup(ip_addr).await?;
        Ok(lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(ptr) => Some(ptr.to_string().trim_end_matches('.').to_string()),
                _ => None,
            }))
    }

    /// Whether a forward lookup of `name` returns `ip`: its A records for an
    /// IPv4 address, its AAAA records for an IPv6 one, over UDP first and
    /// TCP after an I/O error, as for the reverse lookup. A DNS answer
    /// without records (no such name, no address of that family) refutes;
    /// no answer leaves it unanswered. The capture does not record these
    /// queries ([`is_own_forward_lookup`]).
    async fn forward_check(&self, name: &str, ip: IpAddr) -> ForwardCheck {
        let _own = OwnForwardLookup::begin(name, &self.servers);
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let addresses = match Self::forward_addresses(&self.udp, &fqdn, ip).await {
            Err(e) if retries_over_tcp(&e) => {
                trace!(
                    "UDP forward lookup of {} via {} failed ({}), retrying over TCP",
                    name,
                    self.name,
                    e
                );
                Self::forward_addresses(&self.tcp, &fqdn, ip).await
            }
            result => result,
        };
        match addresses {
            Ok(addresses) if addresses.contains(&ip) => ForwardCheck::Confirmed,
            Ok(_) => ForwardCheck::Refuted,
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => ForwardCheck::Refuted,
            Err(e) => {
                debug!("Forward lookup of {} via {} failed: {}", name, self.name, e);
                ForwardCheck::Unanswered
            }
        }
    }

    /// The addresses of `ip`'s family that a forward lookup of `fqdn`
    /// returns.
    async fn forward_addresses(
        resolver: &TokioResolver,
        fqdn: &str,
        ip: IpAddr,
    ) -> Result<Vec<IpAddr>, NetError> {
        let lookup = match ip {
            IpAddr::V4(_) => resolver.ipv4_lookup(fqdn).await?,
            IpAddr::V6(_) => resolver.ipv6_lookup(fqdn).await?,
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                _ => None,
            })
            .collect())
    }
}

#[derive(Debug)]
pub struct FlodbaddResolver {
    resolvers: Arc<CustomRwLock<Vec<ProviderResolver>>>,
    reverse_dns: Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
    resolver_queue: Arc<CustomRwLock<VecDeque<IpAddr>>>,
    /// Reverse names waiting for their forward check.
    forward_check_queue: ForwardCheckQueue,
    resolver_handle: Arc<CustomRwLock<Option<TaskHandle>>>,
}

impl FlodbaddResolver {
    pub fn new() -> Self {
        Self {
            resolvers: Arc::new(CustomRwLock::new(Vec::new())),
            reverse_dns: Arc::new(CustomDashMap::new("reverse_dns")),
            resolver_queue: Arc::new(CustomRwLock::new(VecDeque::new())),
            forward_check_queue: Arc::new(CustomRwLock::new(VecDeque::new())),
            resolver_handle: Arc::new(CustomRwLock::new(None)),
        }
    }

    // Create resolvers for public DNS servers, asked in this order
    fn create_resolvers() -> Vec<ProviderResolver> {
        [
            ("Google", &GOOGLE),
            ("Cloudflare", &CLOUDFLARE),
            ("Quad9", &QUAD9),
        ]
        .into_iter()
        .filter_map(
            |(name, servers)| match ProviderResolver::new(name, servers) {
                Ok(resolver) => Some(resolver),
                Err(e) => {
                    warn!("Unable to create the {} resolver: {}", name, e);
                    None
                }
            },
        )
        .collect()
    }

    async fn perform_reverse_dns_lookup(
        ip_addr: IpAddr,
        reverse_dns: Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
        resolvers: Vec<ProviderResolver>,
        forward_checks: ForwardCheckQueue,
    ) {
        // Skip if already resolved
        if let Some(entry) = reverse_dns.get(&ip_addr) {
            if entry.value().domain != "Resolving" {
                return;
            }
        }

        // Try each resolver with retries
        for resolver in resolvers.iter() {
            for attempt in 1..=MAX_RESOLUTION_ATTEMPTS {
                match resolver.reverse_lookup(ip_addr).await {
                    Ok(Some(domain)) => {
                        trace!(
                            "DNS resolution succeeded using {}: {} -> {}",
                            resolver.name,
                            ip_addr,
                            domain
                        );
                        // The name is cached at once, as before; its forward
                        // check runs apart and only adds the measurement.
                        reverse_dns.insert(
                            ip_addr,
                            ReverseDnsEntry {
                                domain: domain.clone(),
                                inserted_at: Instant::now(),
                                forward_check: ForwardCheck::Pending,
                            },
                        );
                        Self::queue_forward_check(&forward_checks, ip_addr, domain).await;
                        return;
                    }
                    // An answer without a PTR record: next attempt, no delay
                    Ok(None) => {}
                    Err(e) => {
                        if attempt < MAX_RESOLUTION_ATTEMPTS {
                            trace!(
                                "Retry #{} for {} with {}: {}",
                                attempt,
                                ip_addr,
                                resolver.name,
                                e
                            );
                            sleep(Duration::from_millis(RESOLUTION_RETRY_DELAY_MS)).await;
                        } else {
                            debug!("Error with {} for {}: {}", resolver.name, ip_addr, e);
                        }
                    }
                }
            }
        }

        // All resolvers failed
        debug!("All resolvers failed for {}. Marking as Unknown.", ip_addr);
        reverse_dns.insert(
            ip_addr,
            ReverseDnsEntry {
                domain: "Unknown".to_string(),
                inserted_at: Instant::now(),
                forward_check: ForwardCheck::NotReverse,
            },
        );
    }

    /// Queue the forward check of the reverse name `name` of `ip`. A full
    /// queue drops it: the name stays `Pending` and reads unmeasured.
    async fn queue_forward_check(forward_checks: &ForwardCheckQueue, ip: IpAddr, name: String) {
        let mut queue = forward_checks.write().await;
        if queue.len() >= RESOLVER_QUEUE_MAX_SIZE {
            debug!(
                "Forward check queue full ({} entries), not checking {}",
                queue.len(),
                name
            );
            return;
        }
        queue.push_back((ip, name));
    }

    /// The forward check of the reverse name `name` of `ip`, with each
    /// provider in turn until one answers.
    async fn check_reverse_name(
        resolvers: &[ProviderResolver],
        ip: IpAddr,
        name: &str,
    ) -> ForwardCheck {
        for resolver in resolvers {
            match resolver.forward_check(name, ip).await {
                ForwardCheck::Unanswered => continue,
                answered => return answered,
            }
        }
        ForwardCheck::Unanswered
    }

    /// Record a forward check on the cache entry it was made for, when the
    /// address still holds that reverse name.
    fn record_forward_check(
        reverse_dns: &CustomDashMap<IpAddr, ReverseDnsEntry>,
        ip: IpAddr,
        name: &str,
        check: ForwardCheck,
    ) {
        if let Some(mut entry) = reverse_dns.get_mut(&ip) {
            if entry.forward_check == ForwardCheck::Pending && same_dns_name(&entry.domain, name) {
                entry.forward_check = check;
            }
        }
    }

    /// Check `checks` (address, reverse name) with forward lookups, at most
    /// [`MAX_CONCURRENT_FORWARD_CHECKS`] at a time.
    async fn forward_check_batch(
        checks: Vec<(IpAddr, String)>,
        reverse_dns: &Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
        resolvers: &[ProviderResolver],
    ) {
        for_each_bounded(checks, MAX_CONCURRENT_FORWARD_CHECKS, |(ip, name)| {
            let reverse_dns = reverse_dns.clone();
            let resolvers = resolvers.to_vec();
            async move {
                let check = Self::check_reverse_name(&resolvers, ip, &name).await;
                trace!("Forward check of {} for {}: {:?}", name, ip, check);
                Self::record_forward_check(&reverse_dns, ip, &name, check);
            }
        })
        .await;
    }

    /// The forward checks of reverse names, apart from the reverse lookups so
    /// that they do not slow the naming of sessions: one pass of the queue
    /// at a time, then a pause, until asked to stop. A stop abandons the
    /// checks in flight and the queue; their names stay `Pending`.
    async fn forward_check_loop(
        forward_checks: ForwardCheckQueue,
        reverse_dns: Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
        resolvers: Vec<ProviderResolver>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        loop {
            let checks: Vec<(IpAddr, String)> = {
                let mut queue = forward_checks.write().await;
                let take = queue.len().min(MAX_REVERSE_LOOKUPS_PER_PASS);
                queue.drain(..take).collect()
            };
            if !checks.is_empty() {
                tokio::select! {
                    biased;
                    _ = Self::stop_requested(&mut stop_rx) => break,
                    _ = Self::forward_check_batch(checks, &reverse_dns, &resolvers) => {}
                }
            }
            tokio::select! {
                biased;
                _ = Self::stop_requested(&mut stop_rx) => break,
                _ = sleep(Duration::from_secs(2)) => {}
            }
        }
        forward_checks.write().await.clear();
    }

    /// Reverse-resolve `ips` into `reverse_dns`, at most
    /// [`MAX_CONCURRENT_REVERSE_LOOKUPS`] at a time. Each address gets the
    /// same `perform_reverse_dns_lookup` as before; only how many run at
    /// once is bounded.
    async fn resolve_batch(
        ips: Vec<IpAddr>,
        reverse_dns: &Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
        resolvers: &[ProviderResolver],
        forward_checks: &ForwardCheckQueue,
    ) {
        for_each_bounded(ips, MAX_CONCURRENT_REVERSE_LOOKUPS, |ip| {
            let reverse_dns = reverse_dns.clone();
            let resolvers = resolvers.to_vec();
            let forward_checks = forward_checks.clone();
            async move {
                Self::perform_reverse_dns_lookup(ip, reverse_dns, resolvers, forward_checks).await
            }
        })
        .await;
    }

    /// Completes once the resolver task is asked to stop, or once nobody can
    /// ask any more (its handle was dropped).
    async fn stop_requested(stop_rx: &mut watch::Receiver<bool>) {
        let _ = stop_rx.wait_for(|stop| *stop).await;
    }

    /// Marks the addresses of `ips` still waiting for their lookup "Unknown",
    /// as when no resolver answered: a stopped resolver does not look them
    /// up, and a "Resolving" entry would stay so for good, since
    /// `add_ip_to_resolver` skips an address that has an entry. A forward
    /// DNS answer from the capture still replaces "Unknown". Returns how many
    /// it marked.
    fn mark_unresolved(
        reverse_dns: &CustomDashMap<IpAddr, ReverseDnsEntry>,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> usize {
        let mut marked = 0;
        for ip in ips {
            if let Some(mut entry) = reverse_dns.get_mut(&ip) {
                if entry.domain == "Resolving" {
                    entry.domain = "Unknown".to_string();
                    entry.inserted_at = Instant::now();
                    marked += 1;
                }
            }
        }
        marked
    }

    pub async fn start(&self) {
        self.start_with_resolvers(Self::create_resolvers()).await;
    }

    /// [`Self::start`] with the given resolvers instead of the public ones.
    async fn start_with_resolvers(&self, resolvers: Vec<ProviderResolver>) {
        if self.resolver_handle.read().await.is_some() {
            warn!("Resolver task is already running");
            return;
        }

        *self.resolvers.write().await = resolvers.clone();

        // Spawn resolver task
        if !resolvers.is_empty() {
            let resolver_queue = self.resolver_queue.clone();
            let reverse_dns = self.reverse_dns.clone();
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let stop_tx = Arc::new(stop_tx);
            let resolvers_clone = resolvers.clone();
            let forward_checks = self.forward_check_queue.clone();
            let forward_check_loop = Self::forward_check_loop(
                self.forward_check_queue.clone(),
                self.reverse_dns.clone(),
                resolvers.clone(),
                stop_rx.clone(),
            );

            let resolver_handle = tokio::spawn(async move {
                let reverse_lookups = async move {
                    info!("Starting resolver task");
                    let mut cleanup_counter = 0u32;
                    let mut unresolved = 0usize;

                    // Runs until asked to stop. A stop does not wait for the
                    // queue: the capture's stop waits for `stop()`, and on a
                    // network that drops DNS to the public resolvers every lookup
                    // runs through all its timeouts and retries. Lookups in
                    // flight are abandoned and the rest of the queue is left
                    // unresolved.
                    loop {
                        // Take at most one pass of the queue, oldest first
                        let to_resolve: Vec<IpAddr> = {
                            let mut queue = resolver_queue.write().await;
                            let take = queue.len().min(MAX_REVERSE_LOOKUPS_PER_PASS);
                            queue.drain(..take).collect()
                        };
                        let to_resolve_len = to_resolve.len();
                        if to_resolve_len > 0 {
                            trace!("Resolving {} IPs", to_resolve_len);

                            tokio::select! {
                                biased;
                                _ = Self::stop_requested(&mut stop_rx) => {
                                    unresolved += Self::mark_unresolved(&reverse_dns, to_resolve);
                                    break;
                                }
                                _ = Self::resolve_batch(
                                    to_resolve.clone(),
                                    &reverse_dns,
                                    &resolvers_clone,
                                    &forward_checks,
                                ) => {
                                    info!("Resolved {} IPs", to_resolve_len);
                                }
                            }
                        }

                        // Periodic cache cleanup (every ~30 iterations = ~60 seconds)
                        cleanup_counter += 1;
                        if cleanup_counter >= 30 {
                            cleanup_counter = 0;
                            let cache_len = reverse_dns.len();
                            if cache_len > REVERSE_DNS_CACHE_MAX_ENTRIES {
                                info!(
                                    "Reverse DNS cache at {} entries, evicting {} oldest",
                                    cache_len, REVERSE_DNS_CACHE_EVICT_COUNT
                                );

                                // Collect entries with timestamps
                                let mut entries: Vec<(IpAddr, Instant)> = reverse_dns
                                    .iter()
                                    .map(|e| (*e.key(), e.value().inserted_at))
                                    .collect();

                                // Sort by timestamp (oldest first)
                                entries.sort_by_key(|(_, ts)| *ts);

                                // Remove the oldest entries
                                for (ip, _) in
                                    entries.into_iter().take(REVERSE_DNS_CACHE_EVICT_COUNT)
                                {
                                    reverse_dns.remove(&ip);
                                }
                            }
                        }

                        // Sleep briefly before checking queue again
                        tokio::select! {
                            biased;
                            _ = Self::stop_requested(&mut stop_rx) => break,
                            _ = sleep(Duration::from_secs(2)) => {}
                        }
                    }

                    // The rest of the queue is not looked up
                    let left: Vec<IpAddr> = resolver_queue.write().await.drain(..).collect();
                    unresolved += Self::mark_unresolved(&reverse_dns, left);
                    if unresolved > 0 {
                        info!(
                            "Resolver stopped before resolving {} IPs, marked Unknown",
                            unresolved
                        );
                    }

                    info!("Resolver task completed");
                };
                // The forward checks of reverse names run beside the reverse
                // lookups and stop with them.
                tokio::join!(reverse_lookups, forward_check_loop);
            });

            *self.resolver_handle.write().await = Some(TaskHandle {
                handle: resolver_handle,
                stop_tx,
            });
        }
    }

    pub async fn stop(&self) {
        if let Some(task_handle) = self.resolver_handle.write().await.take() {
            let _ = task_handle.stop_tx.send(true);
            let _ = task_handle.handle.await;
            info!("Stopped resolver task");
        } else {
            warn!("Resolver task not running");
        }
    }

    pub async fn add_ip_to_resolver(&self, ip_addr: &IpAddr) {
        // Check if the IP has already been resolved
        if self.reverse_dns.get(ip_addr).is_some() {
            return;
        }

        // Check queue size limit
        {
            let queue = self.resolver_queue.read().await;
            if queue.len() >= RESOLVER_QUEUE_MAX_SIZE {
                debug!(
                    "Resolver queue full ({} entries), dropping IP: {}",
                    queue.len(),
                    ip_addr
                );
                return;
            }
        }

        // Add the IP to the resolver queue
        self.resolver_queue.write().await.push_back(*ip_addr);
        debug!("Added IP to resolver queue: {}", ip_addr);
        // Mark the IP as resolving
        self.reverse_dns.insert(
            *ip_addr,
            ReverseDnsEntry {
                domain: "Resolving".to_string(),
                inserted_at: Instant::now(),
                forward_check: ForwardCheck::NotReverse,
            },
        );
    }

    pub async fn get_resolved_ip(&self, ip_addr: &IpAddr) -> Option<String> {
        // Check if the IP is already resolved
        match self
            .reverse_dns
            .get(ip_addr)
            .map(|e| e.value().domain.clone())
        {
            Some(domain) => match domain.as_str() {
                "Resolving" => None,
                _ => Some(domain),
            },
            None => None,
        }
    }

    // Add a new method to integrate DNS resolutions from packet capture
    pub fn add_dns_resolutions(&self, dns_resolutions: &CustomDashMap<IpAddr, String>) -> usize {
        let mut added_count = 0;
        let now = Instant::now();

        for entry in dns_resolutions.iter() {
            let ip = *entry.key();
            let domain = entry.value().clone();

            // Only use captured DNS if it looks like a proper domain
            // Skip .local and .arpa domains which are typically not useful for user display
            if domain.contains('.') && !domain.ends_with(".local") && !domain.ends_with(".arpa") {
                let should_update = match self.reverse_dns.get(&ip) {
                    Some(existing) => {
                        let existing_domain = &existing.value().domain;
                        // Always update if current value is "Unknown" or "Resolving"
                        if existing_domain == "Unknown" || existing_domain == "Resolving" {
                            true
                        } else {
                            if domain != existing_domain.as_str() {
                                // For other values (likely from reverse DNS), prefer forward DNS
                                // but log that we're replacing the value
                                debug!(
                                    "Replacing reverse DNS {} with forward DNS {} for IP {}",
                                    existing_domain, domain, ip
                                );
                                true
                            } else {
                                false
                            }
                        }
                    }
                    None => true, // No existing entry, so add it
                };

                if should_update {
                    debug!(
                        "Adding forward DNS resolution to resolver cache: {} -> {}",
                        ip, domain
                    );
                    self.reverse_dns.insert(
                        ip,
                        ReverseDnsEntry {
                            domain,
                            inserted_at: now,
                            forward_check: ForwardCheck::NotReverse,
                        },
                    );
                    added_count += 1;
                }
            }
        }

        if added_count > 0 {
            info!(
                "Integrated {} DNS resolutions from packet capture",
                added_count
            );
        }

        added_count
    }

    // Add a specialized method for CustomDashMap
    pub fn add_dns_resolutions_custom(
        &self,
        dns_resolutions: &Arc<CustomDashMap<IpAddr, String>>,
    ) -> usize {
        let mut added_count = 0;
        let now = Instant::now();

        for entry in dns_resolutions.iter() {
            let ip = *entry.key();
            let domain = entry.value().clone();

            // Only use captured DNS if it looks like a proper domain
            // Skip .local and .arpa domains which are typically not useful for user display
            if domain.contains('.') && !domain.ends_with(".local") && !domain.ends_with(".arpa") {
                let should_update = match self.reverse_dns.get(&ip) {
                    Some(existing) => {
                        let existing_domain = &existing.value().domain;
                        // Always update if current value is "Unknown" or "Resolving"
                        if existing_domain == "Unknown" || existing_domain == "Resolving" {
                            true
                        } else {
                            if domain != existing_domain.as_str() {
                                // For other values (likely from reverse DNS), prefer forward DNS
                                // but log that we're replacing the value
                                debug!(
                                    "Replacing reverse DNS {} with forward DNS {} for IP {}",
                                    existing_domain, domain, ip
                                );
                                true
                            } else {
                                false
                            }
                        }
                    }
                    None => true, // No existing entry, so add it
                };

                if should_update {
                    debug!(
                        "Adding forward DNS resolution to resolver cache: {} -> {}",
                        ip, domain
                    );
                    self.reverse_dns.insert(
                        ip,
                        ReverseDnsEntry {
                            domain,
                            inserted_at: now,
                            forward_check: ForwardCheck::NotReverse,
                        },
                    );
                    added_count += 1;
                }
            }
        }

        if added_count > 0 {
            info!(
                "Integrated {} DNS resolutions from packet capture",
                added_count
            );
        }

        added_count
    }

    // Add a method to prioritize DNS resolution for important services
    pub async fn prioritize_resolution(&self, ip: &IpAddr, is_important: bool) {
        // If this IP is already being resolved or has been resolved, we're done
        if self.reverse_dns.contains_key(ip) {
            return;
        }

        // Add to resolver queue
        self.add_ip_to_resolver(ip).await;

        // For important IPs (e.g., connected servers), try to resolve immediately
        // instead of waiting for the background task
        if is_important {
            if let Some(resolver) = self.resolvers.read().await.first().cloned() {
                // Try immediate resolution in a separate task
                let ip_copy = *ip;
                let reverse_dns = self.reverse_dns.clone();
                let resolvers_vec = vec![resolver];
                let forward_checks = self.forward_check_queue.clone();

                tokio::spawn(async move {
                    Self::perform_reverse_dns_lookup(
                        ip_copy,
                        reverse_dns,
                        resolvers_vec,
                        forward_checks,
                    )
                    .await;
                });
            }
        }
    }

    /// What the reverse lookup of `ip` says about the name `name`
    /// ([`ReverseNameCheck`]): whether the address's cached name is this
    /// name, from a reverse lookup, and what its forward check said. A
    /// check not run yet reads unanswered.
    pub fn reverse_name_check(&self, ip: &IpAddr, name: &str) -> ReverseNameCheck {
        match self.reverse_dns.get(ip) {
            Some(entry) if same_dns_name(&entry.domain, name) => match entry.forward_check {
                ForwardCheck::NotReverse => ReverseNameCheck::NotThisName,
                ForwardCheck::Confirmed => ReverseNameCheck::Confirmed,
                ForwardCheck::Refuted => ReverseNameCheck::Refuted,
                ForwardCheck::Pending | ForwardCheck::Unanswered => ReverseNameCheck::Unanswered,
            },
            _ => ReverseNameCheck::NotThisName,
        }
    }

    /// Get the number of reverse names waiting for their forward check
    pub async fn forward_check_queue_size(&self) -> usize {
        self.forward_check_queue.read().await.len()
    }

    /// Get the number of cached reverse DNS entries
    pub fn reverse_dns_cache_size(&self) -> usize {
        self.reverse_dns.len()
    }

    /// Get the current resolver queue size
    pub async fn resolver_queue_size(&self) -> usize {
        self.resolver_queue.read().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
    use hickory_resolver::net::{DnsError, NoRecords};
    use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{A, AAAA, PTR};
    use hickory_resolver::proto::rr::{Name, Record, RecordType};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::time::sleep;

    // ---- Local DNS servers: resolver behaviour without the network ----------

    const LOCAL_PTR: &str = "host.example.";
    // TEST-NET-1: never assigned to this host, so binding it fails with an
    // I/O error before any packet leaves.
    const UNBINDABLE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const LOOKED_UP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    /// The answer to `query`: one PTR record naming LOCAL_PTR.
    fn ptr_answer(query: &[u8]) -> Vec<u8> {
        let query = Message::from_vec(query).expect("a DNS query");
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        answer.metadata.recursion_desired = query.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        for question in &query.queries {
            answer.add_query(question.clone());
            answer.add_answer(Record::from_rdata(
                question.name().clone(),
                60,
                RData::PTR(PTR(Name::from_ascii(LOCAL_PTR).unwrap())),
            ));
        }
        answer.to_vec().expect("an encodable DNS answer")
    }

    /// A UDP DNS server on 127.0.0.1; returns its port.
    async fn udp_dns_server(queries: Arc<AtomicUsize>) -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                queries.fetch_add(1, Ordering::SeqCst);
                let _ = socket.send_to(&ptr_answer(&buf[..len]), peer).await;
            }
        });
        port
    }

    /// A TCP DNS server (two-byte length prefix) on 127.0.0.1; returns its port.
    async fn tcp_dns_server(queries: Arc<AtomicUsize>) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let queries = queries.clone();
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        queries.fetch_add(1, Ordering::SeqCst);
                        let answer = ptr_answer(&query);
                        let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&answer);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    fn localhost(connections: Vec<ConnectionConfig>) -> NameServerConfig {
        NameServerConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), true, connections)
    }

    fn udp_on(port: u16) -> ConnectionConfig {
        let mut connection = ConnectionConfig::udp();
        connection.port = port;
        connection
    }

    fn tcp_on(port: u16) -> ConnectionConfig {
        let mut connection = ConnectionConfig::tcp();
        connection.port = port;
        connection
    }

    #[test]
    fn resolver_options_are_the_hickory_025_ones() {
        let options = resolver_options();
        assert_eq!(options.timeout, Duration::from_secs(5));
        assert_eq!(options.attempts, 2);
        assert_eq!(options.cache_size, 32);
        assert_eq!(options.num_concurrent_reqs, 2);
        assert!(!options.edns0);
        assert!(options.try_tcp_on_error);
    }

    #[test]
    fn providers_ask_udp_first_and_keep_a_tcp_only_fallback() {
        for servers in [&GOOGLE, &CLOUDFLARE, &QUAD9] {
            let udp_and_tcp: Vec<NameServerConfig> = servers.udp_and_tcp().collect();
            let tcp_only: Vec<NameServerConfig> = servers.tcp().collect();
            assert_eq!(udp_and_tcp.len(), 4, "{}", servers.server_name);
            assert_eq!(tcp_only.len(), 4, "{}", servers.server_name);
            for (both, tcp) in udp_and_tcp.iter().zip(&tcp_only) {
                assert_eq!(both.ip, tcp.ip);
                assert!(both.trust_negative_responses);
                assert!(matches!(
                    both.connections.as_slice(),
                    [udp, tcp] if matches!(udp.protocol, ProtocolConfig::Udp)
                        && matches!(tcp.protocol, ProtocolConfig::Tcp)
                        && udp.port == 53
                        && tcp.port == 53
                ));
                assert!(matches!(
                    tcp.connections.as_slice(),
                    [tcp] if matches!(tcp.protocol, ProtocolConfig::Tcp) && tcp.port == 53
                ));
            }
        }
    }

    #[tokio::test]
    async fn resolvers_are_google_then_cloudflare_then_quad9() {
        let names: Vec<&str> = FlodbaddResolver::create_resolvers()
            .iter()
            .map(|resolver| resolver.name)
            .collect();
        assert_eq!(names, ["Google", "Cloudflare", "Quad9"]);
    }

    #[test]
    fn only_io_failures_retry_over_tcp() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(retries_over_tcp(&NetError::Io(Arc::new(refused))));
        assert!(retries_over_tcp(&NetError::NoConnections));

        assert!(!retries_over_tcp(&NetError::Timeout));
        assert!(!retries_over_tcp(&NetError::Busy));
        let query = Query::query(Name::from(LOOKED_UP), RecordType::PTR);
        let nxdomain = NoRecords::new(query, ResponseCode::NXDomain);
        assert!(!retries_over_tcp(&NetError::Dns(DnsError::NoRecordsFound(
            nxdomain
        ))));
    }

    #[tokio::test]
    async fn reverse_lookup_reads_the_ptr_answer_over_udp() {
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        let udp_port = udp_dns_server(udp_queries.clone()).await;
        let tcp_port = tcp_dns_server(tcp_queries.clone()).await;
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(udp_port), tcp_on(tcp_port)])],
            vec![localhost(vec![tcp_on(tcp_port)])],
        )
        .unwrap();

        let name = resolver.reverse_lookup(LOOKED_UP).await.unwrap();

        assert_eq!(name.as_deref(), Some("host.example"));
        assert!(udp_queries.load(Ordering::SeqCst) >= 1);
        assert_eq!(tcp_queries.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_io_failure_over_udp_retries_over_tcp() {
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_port = tcp_dns_server(tcp_queries.clone()).await;
        let mut broken_udp = udp_on(53);
        broken_udp.bind_addr = Some(SocketAddr::new(UNBINDABLE, 0));
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![broken_udp])],
            vec![localhost(vec![tcp_on(tcp_port)])],
        )
        .unwrap();

        let name = resolver.reverse_lookup(LOOKED_UP).await.unwrap();

        assert_eq!(name.as_deref(), Some("host.example"));
        assert!(tcp_queries.load(Ordering::SeqCst) >= 1);
    }

    /// A UDP DNS server on 127.0.0.1 that answers every query after `delay`
    /// and records the most queries it held unanswered at once.
    async fn slow_udp_dns_server(delay: Duration, peak_in_flight: Arc<AtomicUsize>) -> u16 {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let port = socket.local_addr().unwrap().port();
        let in_flight = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                peak_in_flight.fetch_max(now, Ordering::SeqCst);
                let answer = ptr_answer(&buf[..len]);
                let socket = socket.clone();
                let in_flight = in_flight.clone();
                tokio::spawn(async move {
                    sleep(delay).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let _ = socket.send_to(&answer, peer).await;
                });
            }
        });
        port
    }

    /// A queue drained after a network change is resolved at most
    /// MAX_CONCURRENT_REVERSE_LOOKUPS addresses at a time (it was every
    /// address at once), and every address still gets its answer.
    #[tokio::test]
    async fn a_batch_of_reverse_lookups_runs_a_bounded_number_at_once() {
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let port = slow_udp_dns_server(Duration::from_millis(200), peak_in_flight.clone()).await;
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(port)])],
            vec![localhost(vec![tcp_on(port)])],
        )
        .unwrap();
        let ips: Vec<IpAddr> = (1..=64u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)))
            .collect();
        let reverse_dns = Arc::new(CustomDashMap::new("test_reverse_dns"));

        let forward_checks: ForwardCheckQueue = Arc::new(CustomRwLock::new(VecDeque::new()));
        FlodbaddResolver::resolve_batch(ips.clone(), &reverse_dns, &[resolver], &forward_checks)
            .await;

        for ip in &ips {
            let domain = reverse_dns
                .get(ip)
                .map(|entry| entry.value().domain.clone());
            assert_eq!(domain.as_deref(), Some("host.example"), "{ip}");
        }
        let peak = peak_in_flight.load(Ordering::SeqCst);
        assert!(
            peak <= MAX_CONCURRENT_REVERSE_LOOKUPS,
            "{peak} lookups in flight at once"
        );
        assert!(peak > 1, "lookups still run concurrently (peak {peak})");
    }

    /// A UDP DNS server on 127.0.0.1 that counts the queries it gets and
    /// answers none, like a network that drops DNS: each lookup runs through
    /// all its timeouts and retries.
    async fn silent_udp_dns_server(queries: Arc<AtomicUsize>) -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while socket.recv_from(&mut buf).await.is_ok() {
                queries.fetch_add(1, Ordering::SeqCst);
            }
        });
        port
    }

    /// Stopping does not wait for the queue: with lookups in flight that no
    /// server answers and more queued behind them, `stop()` returns at once
    /// (it used to look every queued address up first, 16 at a time), and
    /// every address it did not look up reads "Unknown", not "Resolving".
    /// One pass takes at most MAX_REVERSE_LOOKUPS_PER_PASS addresses from
    /// the queue.
    #[tokio::test]
    async fn stop_abandons_unanswered_lookups_and_the_queue() {
        let queries = Arc::new(AtomicUsize::new(0));
        let port = silent_udp_dns_server(queries.clone()).await;
        let silent = ProviderResolver::from_name_servers(
            "silent",
            vec![localhost(vec![udp_on(port)])],
            vec![localhost(vec![tcp_on(port)])],
        )
        .unwrap();
        let resolver = FlodbaddResolver::new();
        // TEST-NET-2 then TEST-NET-3: 300 documentation addresses.
        let ips: Vec<IpAddr> = (0..=255u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)))
            .chain((0..44u8).map(|i| IpAddr::V4(Ipv4Addr::new(203, 0, 113, i))))
            .collect();
        for ip in &ips {
            resolver.add_ip_to_resolver(ip).await;
        }
        assert_eq!(resolver.resolver_queue_size().await, ips.len());

        resolver.start_with_resolvers(vec![silent]).await;
        // The first pass has taken its share of the queue and its lookups
        // are in flight.
        tokio::time::timeout(Duration::from_secs(10), async {
            while queries.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first pass sends its lookups");
        assert_eq!(
            resolver.resolver_queue_size().await,
            ips.len() - MAX_REVERSE_LOOKUPS_PER_PASS
        );

        let stopping = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), resolver.stop())
            .await
            .expect("stop() returns without resolving the queue");
        let took = stopping.elapsed();
        assert!(took < Duration::from_secs(2), "stop() took {took:?}");

        assert!(resolver.resolver_handle.read().await.is_none());
        assert_eq!(resolver.resolver_queue_size().await, 0);
        for ip in &ips {
            assert_eq!(
                resolver.get_resolved_ip(ip).await.as_deref(),
                Some("Unknown"),
                "{ip}"
            );
        }
    }

    // ---- Forward checks of reverse names (local servers) ---------------------

    /// What a local test server answers to A and AAAA queries; it answers
    /// PTR queries with LOCAL_PTR.
    #[derive(Clone)]
    enum AddressAnswer {
        /// These addresses (those of the queried family).
        Addresses(Vec<IpAddr>),
        /// No such name.
        NoSuchName,
        /// A server failure.
        ServerFailure,
    }

    fn local_answer(query: &[u8], addresses: &AddressAnswer) -> Vec<u8> {
        let query = Message::from_vec(query).expect("a DNS query");
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        answer.metadata.recursion_desired = query.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        for question in &query.queries {
            answer.add_query(question.clone());
            let query_type = question.query_type();
            if query_type == RecordType::PTR {
                answer.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::PTR(PTR(Name::from_ascii(LOCAL_PTR).unwrap())),
                ));
                continue;
            }
            match addresses {
                AddressAnswer::Addresses(list) => {
                    for address in list {
                        let rdata = match (query_type, address) {
                            (RecordType::A, IpAddr::V4(v4)) => RData::A(A(*v4)),
                            (RecordType::AAAA, IpAddr::V6(v6)) => RData::AAAA(AAAA(*v6)),
                            _ => continue,
                        };
                        answer.add_answer(Record::from_rdata(question.name().clone(), 60, rdata));
                    }
                }
                AddressAnswer::NoSuchName => {
                    answer.metadata.response_code = ResponseCode::NXDomain;
                }
                AddressAnswer::ServerFailure => {
                    answer.metadata.response_code = ResponseCode::ServFail;
                }
            }
        }
        answer.to_vec().expect("an encodable DNS answer")
    }

    /// A UDP DNS server on 127.0.0.1 answering with `addresses`; counts the
    /// address queries it gets, and those it got while the capture's
    /// registry held their name as its own. Returns its port.
    async fn address_dns_server(
        addresses: AddressAnswer,
        address_queries: Arc<AtomicUsize>,
        while_own: Arc<AtomicUsize>,
    ) -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                if let Ok(query) = Message::from_vec(&buf[..len]) {
                    for question in &query.queries {
                        if matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
                            address_queries.fetch_add(1, Ordering::SeqCst);
                            let server = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
                            if is_own_forward_lookup(&question.name().to_ascii(), server) {
                                while_own.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                }
                let _ = socket
                    .send_to(&local_answer(&buf[..len], &addresses), peer)
                    .await;
            }
        });
        port
    }

    async fn local_provider(
        addresses: AddressAnswer,
    ) -> (ProviderResolver, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let address_queries = Arc::new(AtomicUsize::new(0));
        let while_own = Arc::new(AtomicUsize::new(0));
        let port = address_dns_server(addresses, address_queries.clone(), while_own.clone()).await;
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(port)])],
            vec![localhost(vec![tcp_on(port)])],
        )
        .unwrap();
        (resolver, address_queries, while_own)
    }

    const LOOKED_UP_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));

    /// The forward lookup of a name confirms the address when it returns
    /// it, refutes it when it answers without it, and leaves it unanswered
    /// on a server failure. The lookups are the capture's own while they run.
    #[tokio::test]
    async fn forward_check_reads_the_address_answer() {
        let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        let (resolver, queries, while_own) =
            local_provider(AddressAnswer::Addresses(vec![other, LOOKED_UP])).await;
        assert_eq!(
            resolver
                .forward_check("confirm.fc.example", LOOKED_UP)
                .await,
            ForwardCheck::Confirmed
        );
        assert!(queries.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            while_own.load(Ordering::SeqCst),
            queries.load(Ordering::SeqCst),
            "every forward query of the check ran while its name was the capture's own"
        );

        let (resolver, _, _) = local_provider(AddressAnswer::Addresses(vec![other])).await;
        assert_eq!(
            resolver.forward_check("refute.fc.example", LOOKED_UP).await,
            ForwardCheck::Refuted
        );

        // An IPv6 address is checked against the AAAA records only.
        let (resolver, _, _) =
            local_provider(AddressAnswer::Addresses(vec![LOOKED_UP, LOOKED_UP_V6])).await;
        assert_eq!(
            resolver.forward_check("v6.fc.example", LOOKED_UP_V6).await,
            ForwardCheck::Confirmed
        );
        let (resolver, _, _) = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        assert_eq!(
            resolver
                .forward_check("v4only.fc.example", LOOKED_UP_V6)
                .await,
            ForwardCheck::Refuted
        );

        let (resolver, _, _) = local_provider(AddressAnswer::NoSuchName).await;
        assert_eq!(
            resolver
                .forward_check("nxdomain.fc.example", LOOKED_UP)
                .await,
            ForwardCheck::Refuted
        );

        let (resolver, _, _) = local_provider(AddressAnswer::ServerFailure).await;
        assert_eq!(
            resolver
                .forward_check("servfail.fc.example", LOOKED_UP)
                .await,
            ForwardCheck::Unanswered
        );
    }

    /// Each provider in turn until one answers.
    #[tokio::test]
    async fn a_reverse_name_is_checked_with_the_next_provider_when_one_fails() {
        let (failing, _, _) = local_provider(AddressAnswer::ServerFailure).await;
        let (answering, queries, _) =
            local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        assert_eq!(
            FlodbaddResolver::check_reverse_name(
                &[failing.clone(), answering],
                LOOKED_UP,
                "next.fc.example"
            )
            .await,
            ForwardCheck::Confirmed
        );
        assert!(queries.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            FlodbaddResolver::check_reverse_name(&[failing], LOOKED_UP, "none.fc.example").await,
            ForwardCheck::Unanswered
        );
    }

    const OWN_SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53));
    const OTHER_SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54));

    /// The registry of the capture's own forward lookups: a name is held
    /// while its lookup runs and for the grace after it ends, by name
    /// (without case and trailing dot) and for the servers the lookup asks,
    /// and released after.
    #[test]
    fn own_forward_lookups_are_held_for_the_grace_then_released() {
        let name = "registry.fc.example";
        let own = Some(OWN_SERVER);
        assert!(!is_own_forward_lookup(name, own));
        {
            let _first = OwnForwardLookup::begin(name, &[OWN_SERVER]);
            let second = OwnForwardLookup::begin("REGISTRY.fc.example.", &[OWN_SERVER]);
            assert!(is_own_forward_lookup(name, own));
            assert!(
                is_own_forward_lookup(name, None),
                "no server: the name decides"
            );
            assert!(
                !is_own_forward_lookup(name, Some(OTHER_SERVER)),
                "the same name asked of another server is not the capture's"
            );
            drop(second);
            assert_eq!(
                OWN_FORWARD_LOOKUPS
                    .get(&own_lookup_key(name))
                    .unwrap()
                    .in_flight,
                1
            );
            assert!(is_own_forward_lookup(name, own));
        }
        assert!(is_own_forward_lookup("Registry.FC.example.", own));
        assert!(!is_own_forward_lookup(
            "Registry.FC.example.",
            Some(OTHER_SERVER)
        ));
        assert!(!is_own_forward_lookup("other.fc.example", own));

        // Past the grace, released.
        OWN_FORWARD_LOOKUPS
            .get_mut(&own_lookup_key(name))
            .unwrap()
            .until = Instant::now() - Duration::from_millis(1);
        assert!(!is_own_forward_lookup(name, own));
        assert!(!is_own_forward_lookup(name, None));
    }

    /// The servers a provider asks are the ones it was built with, once each.
    #[test]
    fn a_provider_knows_the_servers_it_asks() {
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(5353), tcp_on(5353)])],
            vec![localhost(vec![tcp_on(5353)])],
        )
        .unwrap();
        assert_eq!(resolver.servers, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let google = ProviderResolver::new("Google", &GOOGLE).unwrap();
        assert_eq!(google.servers.len(), 4);
        assert!(google
            .servers
            .contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    /// The packet processor does not record a query the capture's resolver
    /// sent for a name it is checking, so its answer names no session; the
    /// same name asked of another server, and another name, are recorded as
    /// before.
    #[tokio::test]
    async fn the_capture_does_not_record_its_own_forward_lookups() {
        use crate::dns::DnsPacketProcessor;
        let packets = |id: u16, name: &str, ip: Ipv4Addr| {
            let name = Name::from_ascii(name).unwrap();
            let mut query = Message::new(id, MessageType::Query, OpCode::Query);
            query.add_query(Query::query(name.clone(), RecordType::A));
            let mut answer = Message::response(id, OpCode::Query);
            answer.add_query(Query::query(name.clone(), RecordType::A));
            answer.add_answer(Record::from_rdata(name, 60, RData::A(A(ip))));
            (query.to_vec().unwrap(), answer.to_vec().unwrap())
        };
        let processor = DnsPacketProcessor::new();
        let own_ip = Ipv4Addr::new(198, 51, 100, 21);
        let app_ip = Ipv4Addr::new(198, 51, 100, 22);
        let elsewhere_ip = Ipv4Addr::new(198, 51, 100, 23);
        let exchange = |id: u16, name: &'static str, ip: Ipv4Addr, server: IpAddr| {
            let (query, answer) = packets(id, name, ip);
            let processor = &processor;
            async move {
                processor.process_dns_packet_from(query, Some(server)).await;
                processor
                    .process_dns_packet_from(answer, Some(server))
                    .await;
            }
        };

        let own = OwnForwardLookup::begin("own.fc.example", &[OWN_SERVER]);
        exchange(0x0a01, "own.fc.example.", own_ip, OWN_SERVER).await;
        exchange(0x0a02, "app.fc.example.", app_ip, OWN_SERVER).await;
        exchange(0x0a03, "own.fc.example.", elsewhere_ip, OTHER_SERVER).await;
        drop(own);

        let observed = processor.observed_answers();
        assert!(!observed.answered(&IpAddr::V4(own_ip), "own.fc.example"));
        assert!(processor
            .get_dns_resolutions()
            .get(&IpAddr::V4(own_ip))
            .is_none());
        assert!(observed.answered(&IpAddr::V4(app_ip), "app.fc.example"));
        assert!(observed.answered(&IpAddr::V4(elsewhere_ip), "own.fc.example"));
    }

    fn cached(domain: &str, forward_check: ForwardCheck) -> ReverseDnsEntry {
        ReverseDnsEntry {
            domain: domain.to_string(),
            inserted_at: Instant::now(),
            forward_check,
        }
    }

    /// `reverse_name_check` per cached entry: only a reverse name of this
    /// address, equal to the name, says anything; a check not run yet or
    /// unanswered reads unanswered.
    #[test]
    fn reverse_name_check_reads_the_cached_forward_check() {
        let resolver = FlodbaddResolver::new();
        let ip = LOOKED_UP;
        assert_eq!(
            resolver.reverse_name_check(&ip, "host.example"),
            ReverseNameCheck::NotThisName
        );
        for (check, expected) in [
            (ForwardCheck::NotReverse, ReverseNameCheck::NotThisName),
            (ForwardCheck::Pending, ReverseNameCheck::Unanswered),
            (ForwardCheck::Confirmed, ReverseNameCheck::Confirmed),
            (ForwardCheck::Refuted, ReverseNameCheck::Refuted),
            (ForwardCheck::Unanswered, ReverseNameCheck::Unanswered),
        ] {
            resolver
                .reverse_dns
                .insert(ip, cached("host.example", check));
            assert_eq!(
                resolver.reverse_name_check(&ip, "HOST.example."),
                expected,
                "{check:?}"
            );
            assert_eq!(
                resolver.reverse_name_check(&ip, "other.example"),
                ReverseNameCheck::NotThisName,
                "{check:?}"
            );
            assert_eq!(
                resolver.reverse_name_check(
                    &IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
                    "host.example"
                ),
                ReverseNameCheck::NotThisName
            );
        }
    }

    /// A forward check is recorded only on the entry it was made for: the
    /// address still holds that reverse name, not yet checked.
    #[test]
    fn a_forward_check_is_recorded_only_on_its_pending_entry() {
        let reverse_dns: CustomDashMap<IpAddr, ReverseDnsEntry> =
            CustomDashMap::new("test_record_forward_check");
        let ip = LOOKED_UP;

        reverse_dns.insert(ip, cached("host.example", ForwardCheck::Pending));
        FlodbaddResolver::record_forward_check(
            &reverse_dns,
            ip,
            "host.example.",
            ForwardCheck::Confirmed,
        );
        assert_eq!(
            reverse_dns.get(&ip).unwrap().forward_check,
            ForwardCheck::Confirmed
        );

        // Renamed by a DNS answer meanwhile: not a reverse name any more.
        reverse_dns.insert(ip, cached("host.example", ForwardCheck::NotReverse));
        FlodbaddResolver::record_forward_check(
            &reverse_dns,
            ip,
            "host.example",
            ForwardCheck::Confirmed,
        );
        assert_eq!(
            reverse_dns.get(&ip).unwrap().forward_check,
            ForwardCheck::NotReverse
        );

        // Another reverse name now.
        reverse_dns.insert(ip, cached("next.example", ForwardCheck::Pending));
        FlodbaddResolver::record_forward_check(
            &reverse_dns,
            ip,
            "host.example",
            ForwardCheck::Confirmed,
        );
        assert_eq!(
            reverse_dns.get(&ip).unwrap().forward_check,
            ForwardCheck::Pending
        );
    }

    /// A reverse name is cached as soon as its reverse lookup answers, with
    /// its forward check queued, not run: naming does not wait for it.
    #[tokio::test]
    async fn a_reverse_name_is_cached_before_its_forward_check() {
        let (provider, address_queries, _) =
            local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        let reverse_dns = Arc::new(CustomDashMap::new("test_reverse_then_forward"));
        let forward_checks: ForwardCheckQueue = Arc::new(CustomRwLock::new(VecDeque::new()));

        FlodbaddResolver::perform_reverse_dns_lookup(
            LOOKED_UP,
            reverse_dns.clone(),
            vec![provider],
            forward_checks.clone(),
        )
        .await;

        let entry = reverse_dns.get(&LOOKED_UP).unwrap().clone();
        assert_eq!(entry.domain, "host.example");
        assert_eq!(entry.forward_check, ForwardCheck::Pending);
        assert_eq!(
            forward_checks
                .read()
                .await
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            vec![(LOOKED_UP, "host.example".to_string())]
        );
        assert_eq!(address_queries.load(Ordering::SeqCst), 0);
    }

    /// Started, the resolver names the address from its reverse lookup and
    /// then checks the name forward: confirmed when the forward lookup
    /// returns the address, refuted when it does not.
    #[tokio::test]
    async fn a_started_resolver_checks_its_reverse_names_forward() {
        for (addresses, expected) in [
            (vec![LOOKED_UP], ReverseNameCheck::Confirmed),
            (
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))],
                ReverseNameCheck::Refuted,
            ),
        ] {
            let (provider, _, _) = local_provider(AddressAnswer::Addresses(addresses)).await;
            let resolver = FlodbaddResolver::new();
            resolver.add_ip_to_resolver(&LOOKED_UP).await;
            resolver.start_with_resolvers(vec![provider]).await;

            let checked = tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    let check = resolver.reverse_name_check(&LOOKED_UP, "host.example");
                    if check != ReverseNameCheck::Unanswered
                        && check != ReverseNameCheck::NotThisName
                    {
                        return check;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the forward check runs");
            assert_eq!(checked, expected);
            assert_eq!(
                resolver.get_resolved_ip(&LOOKED_UP).await.as_deref(),
                Some("host.example")
            );
            assert_eq!(resolver.forward_check_queue_size().await, 0);
            resolver.stop().await;
        }
    }

    // ---- Public resolvers (network) ------------------------------------------

    #[tokio::test]
    async fn test_reverse_dns_lookup_success() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        // Use a real IP address for testing (Google's DNS)
        let ip_addr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        resolver.add_ip_to_resolver(&ip_addr).await;

        // Wait for the resolver to complete
        while resolver.get_resolved_ip(&ip_addr).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }
        let domain = resolver.get_resolved_ip(&ip_addr).await.unwrap();
        assert_eq!(domain, "dns.google");
    }

    #[tokio::test]
    async fn test_reverse_dns_lookup_unknown() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        // Use a non-existent IP address for testing
        let ip_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)); // Reserved IP for documentation
        resolver.add_ip_to_resolver(&ip_addr).await;

        // Wait for the resolver to complete
        while resolver.get_resolved_ip(&ip_addr).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }
        let domain = resolver.get_resolved_ip(&ip_addr).await.unwrap();
        assert_eq!(domain, "Unknown");
    }

    #[tokio::test]
    async fn test_add_same_ip_multiple_times() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        let ip_addr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        resolver.add_ip_to_resolver(&ip_addr).await;
        resolver.add_ip_to_resolver(&ip_addr).await; // Adding the same IP again

        // Wait for the resolver to complete
        while resolver.get_resolved_ip(&ip_addr).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }
        let domain = resolver.get_resolved_ip(&ip_addr).await.unwrap();
        assert_eq!(domain, "dns.google");
    }

    #[tokio::test]
    async fn test_concurrent_ip_additions() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        let ip_addr1 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)); // Google DNS
        let ip_addr2 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)); // Cloudflare DNS

        // Add IPs concurrently
        let resolver_clone = Arc::clone(&resolver);
        let handle1 = tokio::spawn(async move {
            resolver_clone.add_ip_to_resolver(&ip_addr1).await;
        });
        let resolver_clone = Arc::clone(&resolver);
        let handle2 = tokio::spawn(async move {
            resolver_clone.add_ip_to_resolver(&ip_addr2).await;
        });

        let _ = tokio::join!(handle1, handle2);

        // Wait for both to resolve
        while resolver.get_resolved_ip(&ip_addr1).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }
        while resolver.get_resolved_ip(&ip_addr2).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }

        let domain1 = resolver.get_resolved_ip(&ip_addr1).await.unwrap();
        let domain2 = resolver.get_resolved_ip(&ip_addr2).await.unwrap();

        assert_eq!(domain1, "dns.google");
        assert_eq!(domain2, "one.one.one.one");
    }

    #[tokio::test]
    async fn test_stop_resolver() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        // Ensure the resolver is running
        assert!(resolver.resolver_handle.read().await.is_some());

        // Stop the resolver
        resolver.stop().await;

        // Ensure the resolver handle is None after stopping
        assert!(resolver.resolver_handle.read().await.is_none());
    }

    #[tokio::test]
    async fn test_forward_dns_priority_over_reverse() {
        let resolver = Arc::new(FlodbaddResolver::new());
        resolver.start().await;

        // Use a well-known IP address for testing
        let ip_addr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        // First, let's do reverse DNS resolution
        resolver.add_ip_to_resolver(&ip_addr).await;

        // Wait for the resolver to complete
        while resolver.get_resolved_ip(&ip_addr).await.is_none() {
            sleep(Duration::from_millis(100)).await;
        }

        // Verify we got a reverse DNS result (should be something like dns.google)
        let reverse_domain = resolver.get_resolved_ip(&ip_addr).await.unwrap();
        assert!(reverse_domain.contains("dns"));

        // Now simulate a forward DNS resolution from captured DNS packets
        let dns_resolutions = CustomDashMap::new("dns_resolutions");
        let forward_domain = "forward-dns-resolution.example.com";
        dns_resolutions.insert(ip_addr, forward_domain.to_string());

        // Add the forward DNS resolution
        let added = resolver.add_dns_resolutions(&dns_resolutions);
        assert_eq!(added, 1);

        // The forward resolution should override the reverse resolution
        let final_domain = resolver.get_resolved_ip(&ip_addr).await.unwrap();
        assert_eq!(final_domain, forward_domain);
    }
}
