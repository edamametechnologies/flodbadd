use crate::dns::{canonical_dns_name, OwnQueries, OwnQueryKey};
use crate::sessions::{DomainResolutionType, Protocol, ReverseNameCheck};
use crate::task::TaskHandle;
use futures::StreamExt;
use hickory_resolver::config::{
    NameServerConfig, ProtocolConfig, ResolverConfig, ResolverOpts, ServerGroup, CLOUDFLARE,
    GOOGLE, QUAD9,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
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

/// Servers of one provider a forward check asks, in turn, until one
/// answers.
const FORWARD_CHECK_SERVERS_PER_PROVIDER: usize = 2;

/// The largest DNS message a forward check reads.
const FORWARD_CHECK_MAX_MESSAGE: usize = 65_535;

/// What the forward lookup of a cached name said. A reverse name is cached
/// as soon as its reverse lookup answers, so the name reaches the sessions
/// as before, and its forward check runs apart
/// ([`FlodbaddResolver::forward_check_loop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardCheck {
    /// Not a reverse name: a name from a DNS answer the capture saw, or the
    /// "Resolving" / "Unknown" placeholders.
    NotReverse,
    /// A reverse name of a resolver that does not check its names forward.
    NotChecked,
    /// A reverse name whose forward lookup has not run yet (or will not:
    /// the resolver stopped, or the queue was full).
    Pending,
    /// The forward lookup returned the address.
    Confirmed,
    /// The forward lookup answered that no such name exists.
    NoSuchName,
    /// The forward lookup answered with no address of the family.
    NoRecords,
    /// The forward lookup answered with other addresses of the family only.
    OtherAddresses,
    /// No provider answered the forward lookup.
    Unanswered,
}

/// Reverse DNS cache entry with timestamp for LRU eviction
#[derive(Debug, Clone)]
struct ReverseDnsEntry {
    domain: String,
    inserted_at: Instant,
    /// The name came from a DNS answer the capture observed
    /// (`add_dns_resolutions*`), not from a reverse lookup of the address.
    forward: bool,
    /// For a reverse name, what its forward lookup said.
    forward_check: ForwardCheck,
    /// For a reverse name, the PTR name's ASCII form, lowercased, without
    /// a trailing dot: the name its forward lookup asks.
    wire_name: Option<String>,
}

/// The reverse names waiting for their forward check, and whether the
/// resolver takes more: a stopped resolver queues nothing, and its stop
/// empties the queue.
#[derive(Debug, Default)]
struct ForwardCheckQueueState {
    running: bool,
    checks: VecDeque<(IpAddr, String)>,
}

/// The reverse-name checks waiting for their forward lookup.
type ForwardCheckQueue = Arc<CustomRwLock<ForwardCheckQueueState>>;

/// A server the forward checks ask, with its UDP and TCP ports and the
/// local address each binds, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ForwardServer {
    ip: IpAddr,
    udp: Option<(u16, Option<SocketAddr>)>,
    tcp: Option<(u16, Option<SocketAddr>)>,
}

impl ForwardServer {
    /// The servers of `configs`, once each, with the first port each
    /// transport is given.
    fn from_configs<'a>(configs: impl Iterator<Item = &'a NameServerConfig>) -> Vec<Self> {
        let mut servers: Vec<ForwardServer> = Vec::new();
        for config in configs {
            let index = match servers.iter().position(|server| server.ip == config.ip) {
                Some(index) => index,
                None => {
                    servers.push(ForwardServer {
                        ip: config.ip,
                        udp: None,
                        tcp: None,
                    });
                    servers.len() - 1
                }
            };
            let server = &mut servers[index];
            for connection in &config.connections {
                let transport = Some((connection.port, connection.bind_addr));
                if matches!(connection.protocol, ProtocolConfig::Udp) {
                    server.udp = server.udp.or(transport);
                } else if matches!(connection.protocol, ProtocolConfig::Tcp) {
                    server.tcp = server.tcp.or(transport);
                }
            }
        }
        servers
    }
}

/// Why a forward exchange with one server got no usable answer.
#[derive(Debug)]
enum ExchangeFailure {
    /// The socket could not be opened, bound, connected, written or read.
    Io(std::io::Error),
    /// No answer within [`RESOLVER_TIMEOUT`].
    Timeout,
    /// The server has no port for the transport, or the answer was cut.
    Unusable(&'static str),
}

impl std::fmt::Display for ExchangeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExchangeFailure::Io(e) => write!(f, "I/O error: {e}"),
            ExchangeFailure::Timeout => write!(f, "no answer"),
            ExchangeFailure::Unusable(reason) => write!(f, "{reason}"),
        }
    }
}

impl From<std::io::Error> for ExchangeFailure {
    fn from(error: std::io::Error) -> Self {
        ExchangeFailure::Io(error)
    }
}

/// The local address a socket to `server` binds: `bind`, else any address
/// of the server's family.
fn local_address(server: &SocketAddr, bind: Option<SocketAddr>) -> SocketAddr {
    bind.unwrap_or_else(|| match server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    })
}

/// Whether `response` answers `query`: a response, of the same id, whose
/// question is the query's (names compared in their canonical form).
fn answers_query(response: &Message, query: &Message) -> bool {
    response.metadata.message_type == MessageType::Response
        && response.metadata.id == query.metadata.id
        && match (response.queries.first(), query.queries.first()) {
            (Some(asked), Some(sent)) => {
                asked.query_type() == sent.query_type()
                    && canonical_dns_name(&asked.name().to_ascii())
                        == canonical_dns_name(&sent.name().to_ascii())
            }
            _ => false,
        }
}

/// One forward exchange over UDP with `server`, recorded in `own`.
/// Datagrams that do not answer the query are skipped.
async fn udp_exchange(
    server: SocketAddr,
    bind: Option<SocketAddr>,
    query: &Message,
    own: &OwnQueries,
) -> Result<Message, ExchangeFailure> {
    let bytes = query
        .to_vec()
        .map_err(|_| ExchangeFailure::Unusable("the query does not encode"))?;
    let socket = UdpSocket::bind(local_address(&server, bind)).await?;
    socket.connect(server).await?;
    let key = OwnQueryKey {
        protocol: Protocol::UDP,
        local_port: socket.local_addr()?.port(),
        id: query.metadata.id,
    };
    let _registered = own.register(key.clone());
    // The capture can read the query as soon as it leaves.
    debug_assert!(own.contains(&key), "registered before the query leaves");
    socket.send(&bytes).await?;
    let mut buffer = vec![0u8; FORWARD_CHECK_MAX_MESSAGE];
    let receive = async {
        loop {
            let length = socket.recv(&mut buffer).await?;
            if let Ok(response) = Message::from_vec(&buffer[..length]) {
                if answers_query(&response, query) {
                    return Ok::<Message, std::io::Error>(response);
                }
            }
        }
    };
    match tokio::time::timeout(RESOLVER_TIMEOUT, receive).await {
        Ok(result) => Ok(result?),
        Err(_) => Err(ExchangeFailure::Timeout),
    }
}

/// One forward exchange over TCP with `server`, recorded in `own`.
async fn tcp_exchange(
    server: SocketAddr,
    bind: Option<SocketAddr>,
    query: &Message,
    own: &OwnQueries,
) -> Result<Message, ExchangeFailure> {
    let bytes = query
        .to_vec()
        .map_err(|_| ExchangeFailure::Unusable("the query does not encode"))?;
    let exchange = async {
        let socket = match server {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        socket.bind(local_address(&server, bind))?;
        let mut stream = socket.connect(server).await?;
        let key = OwnQueryKey {
            protocol: Protocol::TCP,
            local_port: stream.local_addr()?.port(),
            id: query.metadata.id,
        };
        let _registered = own.register(key.clone());
        // The capture can read the query as soon as it leaves.
        debug_assert!(own.contains(&key), "registered before the query leaves");
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut response).await?;
        Ok::<Vec<u8>, std::io::Error>(response)
    };
    let response = match tokio::time::timeout(RESOLVER_TIMEOUT, exchange).await {
        Ok(result) => result?,
        Err(_) => return Err(ExchangeFailure::Timeout),
    };
    match Message::from_vec(&response) {
        Ok(response) if answers_query(&response, query) => Ok(response),
        _ => Err(ExchangeFailure::Unusable("the answer is not the query's")),
    }
}

/// What a forward answer says about `ip`: confirmed when it carries the
/// address; when the server answered without it, no such name, no address
/// of the family, or other addresses of the family only; unanswered on any
/// other code. The answer is read for `ip` only: its addresses name nothing.
fn judge_forward_answer(response: &Message, ip: IpAddr) -> ForwardCheck {
    match response.metadata.response_code {
        ResponseCode::NoError => {
            let addresses: Vec<IpAddr> = response
                .answers
                .iter()
                .filter_map(|record| match (&record.data, ip) {
                    (RData::A(a), IpAddr::V4(_)) => Some(IpAddr::V4(a.0)),
                    (RData::AAAA(aaaa), IpAddr::V6(_)) => Some(IpAddr::V6(aaaa.0)),
                    _ => None,
                })
                .collect();
            if addresses.contains(&ip) {
                ForwardCheck::Confirmed
            } else if addresses.is_empty() {
                ForwardCheck::NoRecords
            } else {
                ForwardCheck::OtherAddresses
            }
        }
        ResponseCode::NXDomain => ForwardCheck::NoSuchName,
        _ => ForwardCheck::Unanswered,
    }
}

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
    /// The servers the forward checks ask, in the providers' order.
    forward_servers: Vec<ForwardServer>,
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
        let forward_servers =
            ForwardServer::from_configs(udp_and_tcp.iter().chain(tcp_only.iter()));
        Ok(Self {
            name,
            forward_servers,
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

    /// The first PTR name for `ip_addr`, without its trailing dot, as
    /// displayed (an internationalized label in Unicode) and in its ASCII
    /// form. `Ok(None)` when the answer carries no PTR record.
    async fn reverse_lookup(&self, ip_addr: IpAddr) -> Result<Option<PtrName>, NetError> {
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
    ) -> Result<Option<PtrName>, NetError> {
        let lookup = resolver.reverse_lookup(ip_addr).await?;
        Ok(lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(ptr) => Some(PtrName {
                    display: ptr.to_string().trim_end_matches('.').to_string(),
                    wire: canonical_dns_name(&ptr.0.to_ascii()),
                }),
                _ => None,
            }))
    }

    /// Whether a forward lookup of `name` (ASCII, lowercase) returns `ip`:
    /// its A records for an IPv4 address, its AAAA records for an IPv6 one.
    /// Each of the provider's first [`FORWARD_CHECK_SERVERS_PER_PROVIDER`]
    /// servers in turn until one answers, over UDP, and over TCP when the
    /// UDP answer is cut or UDP fails. The exchanges are recorded in `own`.
    async fn forward_check(&self, name: &str, ip: IpAddr, own: &OwnQueries) -> ForwardCheck {
        let mut query_name = match Name::from_ascii(name) {
            Ok(query_name) => query_name,
            Err(e) => {
                debug!("Forward lookup of {} not sent: {}", name, e);
                return ForwardCheck::Unanswered;
            }
        };
        query_name.set_fqdn(true);
        let record_type = match ip {
            IpAddr::V4(_) => RecordType::A,
            IpAddr::V6(_) => RecordType::AAAA,
        };
        for server in self
            .forward_servers
            .iter()
            .take(FORWARD_CHECK_SERVERS_PER_PROVIDER)
        {
            let mut query = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Query);
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(query_name.clone(), record_type));

            let udp = match server.udp {
                Some((port, bind)) => {
                    udp_exchange(SocketAddr::new(server.ip, port), bind, &query, own).await
                }
                None => Err(ExchangeFailure::Unusable("no UDP port")),
            };
            let response = match udp {
                Ok(response) if !response.metadata.truncation => Ok(response),
                Err(ExchangeFailure::Timeout) => Err(ExchangeFailure::Timeout),
                other => {
                    trace!(
                        "UDP forward lookup of {} via {} ({}): {}, asking over TCP",
                        name,
                        self.name,
                        server.ip,
                        match &other {
                            Ok(_) => "answer cut".to_string(),
                            Err(e) => e.to_string(),
                        }
                    );
                    match server.tcp {
                        Some((port, bind)) => {
                            tcp_exchange(SocketAddr::new(server.ip, port), bind, &query, own).await
                        }
                        None => Err(ExchangeFailure::Unusable("no TCP port")),
                    }
                }
            };
            match response {
                Ok(response) => match judge_forward_answer(&response, ip) {
                    ForwardCheck::Unanswered => continue,
                    judged => return judged,
                },
                Err(e) => {
                    debug!(
                        "Forward lookup of {} via {} ({}) failed: {}",
                        name, self.name, server.ip, e
                    );
                }
            }
        }
        ForwardCheck::Unanswered
    }
}

/// A PTR name, as displayed and in its ASCII form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PtrName {
    /// Without its trailing dot, an internationalized label in Unicode: the
    /// name the sessions get.
    display: String,
    /// [`canonical_dns_name`] of its ASCII form: the name its forward
    /// lookup asks.
    wire: String,
}

#[derive(Debug)]
pub struct FlodbaddResolver {
    resolvers: Arc<CustomRwLock<Vec<ProviderResolver>>>,
    reverse_dns: Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
    resolver_queue: Arc<CustomRwLock<VecDeque<IpAddr>>>,
    /// Reverse names waiting for their forward check.
    forward_check_queue: ForwardCheckQueue,
    /// Present when the resolver checks its reverse names forward
    /// ([`Self::with_forward_checks`]): the exchanges it runs for them.
    own_queries: Option<OwnQueries>,
    resolver_handle: Arc<CustomRwLock<Option<TaskHandle>>>,
}

impl FlodbaddResolver {
    pub fn new() -> Self {
        Self {
            resolvers: Arc::new(CustomRwLock::new(Vec::new())),
            reverse_dns: Arc::new(CustomDashMap::new("reverse_dns")),
            resolver_queue: Arc::new(CustomRwLock::new(VecDeque::new())),
            forward_check_queue: Arc::new(CustomRwLock::new(ForwardCheckQueueState::default())),
            own_queries: None,
            resolver_handle: Arc::new(CustomRwLock::new(None)),
        }
    }

    /// A resolver that also checks each reverse name with a forward lookup
    /// once started, registering its exchanges in `own_queries` (the DNS
    /// packet processor's [`crate::dns::NameMeasurement`]).
    pub(crate) fn with_forward_checks(own_queries: OwnQueries) -> Self {
        let mut resolver = Self::new();
        resolver.own_queries = Some(own_queries);
        resolver
    }

    /// The queue of forward checks, when the resolver makes them.
    fn forward_checks(&self) -> Option<ForwardCheckQueue> {
        self.own_queries
            .as_ref()
            .map(|_| self.forward_check_queue.clone())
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
        forward_checks: Option<ForwardCheckQueue>,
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
                    Ok(Some(ptr)) => {
                        trace!(
                            "DNS resolution succeeded using {}: {} -> {}",
                            resolver.name,
                            ip_addr,
                            ptr.display
                        );
                        // The name is cached at once, as before, unless a DNS
                        // answer observed while the lookup ran named the
                        // address (that name and its source stay); its forward
                        // check, when the resolver makes them, runs apart and
                        // only adds the measurement, for a name recorded here.
                        let recorded = Self::record_lookup_result(
                            &reverse_dns,
                            ip_addr,
                            ptr.display,
                            if forward_checks.is_some() {
                                ForwardCheck::Pending
                            } else {
                                ForwardCheck::NotChecked
                            },
                            Some(ptr.wire.clone()),
                        );
                        if recorded {
                            if let Some(forward_checks) = &forward_checks {
                                Self::queue_forward_check(forward_checks, ip_addr, ptr.wire).await;
                            }
                        }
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
        Self::record_lookup_result(
            &reverse_dns,
            ip_addr,
            "Unknown".to_string(),
            ForwardCheck::NotReverse,
            None,
        );
    }

    /// Records what the reverse lookup of `ip` found ("Unknown" when no
    /// resolver answered), unless a DNS answer the capture observed named
    /// the address while the lookup ran: that name and its source stay.
    /// Whether it recorded it.
    fn record_lookup_result(
        reverse_dns: &CustomDashMap<IpAddr, ReverseDnsEntry>,
        ip: IpAddr,
        domain: String,
        forward_check: ForwardCheck,
        wire_name: Option<String>,
    ) -> bool {
        let found = ReverseDnsEntry {
            domain,
            inserted_at: Instant::now(),
            forward: false,
            forward_check,
            wire_name,
        };
        let mut recorded = true;
        reverse_dns
            .entry(ip)
            .and_modify(|entry| {
                if entry.forward {
                    recorded = false;
                } else {
                    *entry = found.clone();
                }
            })
            .or_insert(found);
        recorded
    }

    /// Queue the forward check of the reverse name `name` (ASCII,
    /// lowercase) of `ip`, while the resolver runs. A stopped resolver or a
    /// full queue drops it: the name stays `Pending` and reads unmeasured.
    /// The running state is read under the queue's lock, which the stop
    /// takes to empty the queue, so a lookup that ends after a stop (a
    /// detached `prioritize_resolution` task) queues nothing.
    async fn queue_forward_check(forward_checks: &ForwardCheckQueue, ip: IpAddr, name: String) {
        let mut queue = forward_checks.write().await;
        if !queue.running {
            trace!("Resolver stopped, not checking {}", name);
            return;
        }
        if queue.checks.len() >= RESOLVER_QUEUE_MAX_SIZE {
            debug!(
                "Forward check queue full ({} entries), not checking {}",
                queue.checks.len(),
                name
            );
            return;
        }
        queue.checks.push_back((ip, name));
    }

    /// Stop taking forward checks and drop the ones waiting.
    async fn close_forward_checks(forward_checks: &ForwardCheckQueue) {
        let mut queue = forward_checks.write().await;
        queue.running = false;
        queue.checks.clear();
    }

    /// The forward check of the reverse name `name` of `ip`, with each
    /// provider in turn until one answers.
    async fn check_reverse_name(
        resolvers: &[ProviderResolver],
        ip: IpAddr,
        name: &str,
        own: &OwnQueries,
    ) -> ForwardCheck {
        for resolver in resolvers {
            match resolver.forward_check(name, ip, own).await {
                ForwardCheck::Unanswered => continue,
                answered => return answered,
            }
        }
        ForwardCheck::Unanswered
    }

    /// Record a forward check on the cache entry it was made for, when the
    /// address still holds that reverse name (`name`, the ASCII form the
    /// check asked) unchecked.
    fn record_forward_check(
        reverse_dns: &CustomDashMap<IpAddr, ReverseDnsEntry>,
        ip: IpAddr,
        name: &str,
        check: ForwardCheck,
    ) {
        if let Some(mut entry) = reverse_dns.get_mut(&ip) {
            if entry.forward_check == ForwardCheck::Pending
                && entry.wire_name.as_deref() == Some(name)
            {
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
        own: &OwnQueries,
    ) {
        for_each_bounded(checks, MAX_CONCURRENT_FORWARD_CHECKS, |(ip, name)| {
            let reverse_dns = reverse_dns.clone();
            let resolvers = resolvers.to_vec();
            let own = own.clone();
            async move {
                let check = Self::check_reverse_name(&resolvers, ip, &name, &own).await;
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
        own: OwnQueries,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        loop {
            let checks: Vec<(IpAddr, String)> = {
                let mut queue = forward_checks.write().await;
                let take = queue.checks.len().min(MAX_REVERSE_LOOKUPS_PER_PASS);
                queue.checks.drain(..take).collect()
            };
            if !checks.is_empty() {
                tokio::select! {
                    biased;
                    _ = Self::stop_requested(&mut stop_rx) => break,
                    _ = Self::forward_check_batch(checks, &reverse_dns, &resolvers, &own) => {}
                }
            }
            tokio::select! {
                biased;
                _ = Self::stop_requested(&mut stop_rx) => break,
                _ = sleep(Duration::from_secs(2)) => {}
            }
        }
        Self::close_forward_checks(&forward_checks).await;
    }

    /// Reverse-resolve `ips` into `reverse_dns`, at most
    /// [`MAX_CONCURRENT_REVERSE_LOOKUPS`] at a time. Each address gets the
    /// same `perform_reverse_dns_lookup` as before; only how many run at
    /// once is bounded.
    async fn resolve_batch(
        ips: Vec<IpAddr>,
        reverse_dns: &Arc<CustomDashMap<IpAddr, ReverseDnsEntry>>,
        resolvers: &[ProviderResolver],
        forward_checks: &Option<ForwardCheckQueue>,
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
                    entry.forward = false;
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
            let forward_checks = self.forward_checks();
            // The forward checks run only on a resolver that makes them.
            let forward_check_loop = match &self.own_queries {
                Some(own) => {
                    self.forward_check_queue.write().await.running = true;
                    Some(Self::forward_check_loop(
                        self.forward_check_queue.clone(),
                        self.reverse_dns.clone(),
                        resolvers.clone(),
                        own.clone(),
                        stop_rx.clone(),
                    ))
                }
                None => None,
            };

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
                let forward_check_task = async move {
                    if let Some(forward_check_loop) = forward_check_loop {
                        forward_check_loop.await;
                    }
                };
                tokio::join!(reverse_lookups, forward_check_task);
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
            Self::close_forward_checks(&self.forward_check_queue).await;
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
                forward: false,
                forward_check: ForwardCheck::NotReverse,
                wire_name: None,
            },
        );
    }

    /// Records `domain` as the answer of a completed reverse lookup of `ip`
    /// (tests: no resolver is queried).
    #[cfg(test)]
    pub(crate) fn record_reverse_lookup_for_tests(&self, ip: IpAddr, domain: &str) {
        Self::record_lookup_result(
            &self.reverse_dns,
            ip,
            domain.to_string(),
            ForwardCheck::NotChecked,
            None,
        );
    }

    /// The name the resolver has for `ip_addr`, with where it came from: an
    /// observed DNS answer (`Forward`) or a reverse lookup of the address
    /// (`Reverse`). `None` while the lookup is pending.
    pub async fn get_resolved_name(
        &self,
        ip_addr: &IpAddr,
    ) -> Option<(String, DomainResolutionType)> {
        let entry = self.reverse_dns.get(ip_addr)?;
        let entry = entry.value();
        if entry.domain == "Resolving" {
            return None;
        }
        let source = if entry.forward {
            DomainResolutionType::Forward
        } else {
            DomainResolutionType::Reverse
        };
        Some((entry.domain.clone(), source))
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
                            if domain != existing_domain.as_str() || !existing.value().forward {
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
                            forward: true,
                            forward_check: ForwardCheck::NotReverse,
                            wire_name: None,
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
                            if domain != existing_domain.as_str() || !existing.value().forward {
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
                            forward: true,
                            forward_check: ForwardCheck::NotReverse,
                            wire_name: None,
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
                let forward_checks = self.forward_checks();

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
    /// name (both in their canonical form), from a reverse lookup, and what
    /// its forward check said. A check not run yet reads unanswered.
    pub fn reverse_name_check(&self, ip: &IpAddr, name: &str) -> ReverseNameCheck {
        match self.reverse_dns.get(ip) {
            Some(entry) if canonical_dns_name(&entry.domain) == canonical_dns_name(name) => {
                match entry.forward_check {
                    ForwardCheck::NotReverse => ReverseNameCheck::NotThisName,
                    ForwardCheck::Confirmed => ReverseNameCheck::Confirmed,
                    ForwardCheck::NoSuchName => ReverseNameCheck::NoSuchName,
                    ForwardCheck::NoRecords => ReverseNameCheck::NoRecords,
                    ForwardCheck::OtherAddresses => ReverseNameCheck::OtherAddresses,
                    ForwardCheck::NotChecked | ForwardCheck::Pending | ForwardCheck::Unanswered => {
                        ReverseNameCheck::Unanswered
                    }
                }
            }
            _ => ReverseNameCheck::NotThisName,
        }
    }

    /// Whether the resolver checks its reverse names forward (tests of the
    /// capture's start).
    #[cfg(test)]
    pub(crate) fn checks_reverse_names_forward(&self) -> bool {
        self.own_queries.is_some()
    }

    /// Cache `name` as the reverse name of `ip`, with what its forward check
    /// said (tests of the name pass).
    #[cfg(test)]
    pub(crate) fn cache_reverse_name_for_tests(
        &self,
        ip: IpAddr,
        name: &str,
        check: ReverseNameCheck,
    ) {
        let forward_check = match check {
            ReverseNameCheck::NotThisName => ForwardCheck::NotReverse,
            ReverseNameCheck::Confirmed => ForwardCheck::Confirmed,
            ReverseNameCheck::NoSuchName => ForwardCheck::NoSuchName,
            ReverseNameCheck::NoRecords => ForwardCheck::NoRecords,
            ReverseNameCheck::OtherAddresses => ForwardCheck::OtherAddresses,
            ReverseNameCheck::Unanswered => ForwardCheck::Pending,
        };
        self.reverse_dns.insert(
            ip,
            ReverseDnsEntry {
                domain: name.to_string(),
                inserted_at: Instant::now(),
                forward: false,
                forward_check,
                wire_name: Some(canonical_dns_name(name)),
            },
        );
    }

    /// Get the number of reverse names waiting for their forward check
    pub async fn forward_check_queue_size(&self) -> usize {
        self.forward_check_queue.read().await.checks.len()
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
    use crate::dns::{DnsPacketProcessor, NameMeasurement};
    use crate::sessions::{ObservedName, Session};
    use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
    use hickory_resolver::net::{DnsError, NoRecords};
    use hickory_resolver::proto::op::{Message, OpCode, Query, ResponseCode};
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

        assert_eq!(name.map(|ptr| ptr.display).as_deref(), Some("host.example"));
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

        assert_eq!(name.map(|ptr| ptr.display).as_deref(), Some("host.example"));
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

        FlodbaddResolver::resolve_batch(ips.clone(), &reverse_dns, &[resolver], &None).await;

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
    /// PTR queries with its PTR name.
    #[derive(Clone)]
    enum AddressAnswer {
        /// These addresses (those of the queried family).
        Addresses(Vec<IpAddr>),
        /// No such name.
        NoSuchName,
        /// A server failure.
        ServerFailure,
    }

    fn local_answer(query: &[u8], addresses: &AddressAnswer, ptr_name: &str) -> Vec<u8> {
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
                    RData::PTR(PTR(Name::from_ascii(ptr_name).unwrap())),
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

    /// The answer to `query` with its truncation bit set and no record.
    fn cut_answer(query: &[u8]) -> Vec<u8> {
        let query = Message::from_vec(query).expect("a DNS query");
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        answer.metadata.truncation = true;
        for question in &query.queries {
            answer.add_query(question.clone());
        }
        answer.to_vec().expect("an encodable DNS answer")
    }

    /// What a local test server saw: the address queries it got, those
    /// whose exchange (transport, sender's port, query id) the resolver held
    /// as its own when they arrived, and the names they asked.
    #[derive(Clone)]
    struct Seen {
        address_queries: Arc<AtomicUsize>,
        while_own: Arc<AtomicUsize>,
        asked: Arc<CustomRwLock<Vec<String>>>,
    }

    impl Seen {
        fn new() -> Self {
            Self {
                address_queries: Arc::new(AtomicUsize::new(0)),
                while_own: Arc::new(AtomicUsize::new(0)),
                asked: Arc::new(CustomRwLock::new(Vec::new())),
            }
        }

        async fn note(&self, query: &[u8], protocol: Protocol, peer: SocketAddr, own: &OwnQueries) {
            let Ok(query) = Message::from_vec(query) else {
                return;
            };
            for question in &query.queries {
                if matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
                    self.address_queries.fetch_add(1, Ordering::SeqCst);
                    self.asked.write().await.push(question.name().to_ascii());
                    if own.contains(&OwnQueryKey {
                        protocol: protocol.clone(),
                        local_port: peer.port(),
                        id: query.metadata.id,
                    }) {
                        self.while_own.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }

        fn queries(&self) -> usize {
            self.address_queries.load(Ordering::SeqCst)
        }

        fn own(&self) -> usize {
            self.while_own.load(Ordering::SeqCst)
        }

        async fn asked(&self) -> Vec<String> {
            self.asked.read().await.clone()
        }
    }

    /// The packet of `from` to `to` as the capture sees it.
    fn packet_of(from: SocketAddr, to: SocketAddr) -> Session {
        Session {
            protocol: Protocol::UDP,
            src_ip: from.ip(),
            src_port: from.port(),
            dst_ip: to.ip(),
            dst_port: to.port(),
        }
    }

    /// How a local UDP test server answers.
    #[derive(Clone)]
    struct UdpServer {
        addresses: AddressAnswer,
        ptr_name: &'static str,
        /// Answer address queries cut (truncation bit, no record).
        cut: bool,
        /// A capture's DNS packet processor, handed every query and answer
        /// as the capture would see them.
        capture: Option<Arc<DnsPacketProcessor>>,
    }

    /// A UDP DNS server on 127.0.0.1; returns its port.
    async fn udp_address_server(server: UdpServer, own: OwnQueries, seen: Seen) -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let query = buf[..len].to_vec();
                seen.note(&query, Protocol::UDP, peer, &own).await;
                let is_address_query = Message::from_vec(&query).map_or(false, |message| {
                    message
                        .queries
                        .iter()
                        .any(|q| matches!(q.query_type(), RecordType::A | RecordType::AAAA))
                });
                let answer = if server.cut && is_address_query {
                    cut_answer(&query)
                } else {
                    local_answer(&query, &server.addresses, server.ptr_name)
                };
                if let Some(capture) = &server.capture {
                    capture
                        .process_captured_dns_packet(
                            query,
                            &packet_of(peer, local),
                            chrono::Utc::now(),
                        )
                        .await;
                    capture
                        .process_captured_dns_packet(
                            answer.clone(),
                            &packet_of(local, peer),
                            chrono::Utc::now(),
                        )
                        .await;
                }
                let _ = socket.send_to(&answer, peer).await;
            }
        });
        local.port()
    }

    /// A TCP DNS server on 127.0.0.1 answering with `addresses`; returns its
    /// port.
    async fn tcp_address_server(addresses: AddressAnswer, own: OwnQueries, seen: Seen) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, peer)) = listener.accept().await {
                let (addresses, own, seen) = (addresses.clone(), own.clone(), seen.clone());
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
                        seen.note(&query, Protocol::TCP, peer, &own).await;
                        let answer = local_answer(&query, &addresses, LOCAL_PTR);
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

    /// A provider asking one local UDP server, the registry of its forward
    /// exchanges, and what the server saw.
    struct LocalProvider {
        resolver: ProviderResolver,
        own: OwnQueries,
        seen: Seen,
    }

    async fn local_provider_with(server: UdpServer, own: OwnQueries) -> LocalProvider {
        let seen = Seen::new();
        let port = udp_address_server(server, own.clone(), seen.clone()).await;
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(port)])],
            vec![localhost(vec![tcp_on(port)])],
        )
        .unwrap();
        LocalProvider {
            resolver,
            own,
            seen,
        }
    }

    async fn local_provider(addresses: AddressAnswer) -> LocalProvider {
        local_provider_with(
            UdpServer {
                addresses,
                ptr_name: LOCAL_PTR,
                cut: false,
                capture: None,
            },
            OwnQueries::new(),
        )
        .await
    }

    const LOOKED_UP_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));

    /// The forward lookup of a name confirms the address when it returns
    /// it; when it answers without it, it tells no such name, no address of
    /// the family and other addresses of the family only apart; a server
    /// failure leaves it unanswered. Every query runs from an exchange
    /// recorded as the resolver's own.
    #[tokio::test]
    async fn forward_check_reads_the_address_answer() {
        let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        let local = local_provider(AddressAnswer::Addresses(vec![other, LOOKED_UP])).await;
        assert_eq!(
            local
                .resolver
                .forward_check("confirm.fc.example", LOOKED_UP, &local.own)
                .await,
            ForwardCheck::Confirmed
        );
        assert_eq!(local.seen.queries(), 1);
        assert_eq!(
            local.seen.own(),
            local.seen.queries(),
            "every forward query ran from a registered exchange"
        );
        assert_eq!(local.own.len(), 1, "still recorded");

        let local = local_provider(AddressAnswer::Addresses(vec![other])).await;
        assert_eq!(
            local
                .resolver
                .forward_check("refute.fc.example", LOOKED_UP, &local.own)
                .await,
            ForwardCheck::OtherAddresses
        );
        let local = local_provider(AddressAnswer::Addresses(vec![])).await;
        assert_eq!(
            local
                .resolver
                .forward_check("nodata.fc.example", LOOKED_UP, &local.own)
                .await,
            ForwardCheck::NoRecords
        );

        // An IPv6 address is checked against the AAAA records only.
        let local = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP, LOOKED_UP_V6])).await;
        assert_eq!(
            local
                .resolver
                .forward_check("v6.fc.example", LOOKED_UP_V6, &local.own)
                .await,
            ForwardCheck::Confirmed
        );
        let local = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        assert_eq!(
            local
                .resolver
                .forward_check("v4only.fc.example", LOOKED_UP_V6, &local.own)
                .await,
            ForwardCheck::NoRecords
        );

        let local = local_provider(AddressAnswer::NoSuchName).await;
        assert_eq!(
            local
                .resolver
                .forward_check("nxdomain.fc.example", LOOKED_UP, &local.own)
                .await,
            ForwardCheck::NoSuchName
        );

        let local = local_provider(AddressAnswer::ServerFailure).await;
        assert_eq!(
            local
                .resolver
                .forward_check("servfail.fc.example", LOOKED_UP, &local.own)
                .await,
            ForwardCheck::Unanswered
        );
    }

    /// Each provider in turn until one answers.
    #[tokio::test]
    async fn a_reverse_name_is_checked_with_the_next_provider_when_one_fails() {
        let failing = local_provider(AddressAnswer::ServerFailure).await;
        let answering = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        let own = OwnQueries::new();
        assert_eq!(
            FlodbaddResolver::check_reverse_name(
                &[failing.resolver.clone(), answering.resolver.clone()],
                LOOKED_UP,
                "next.fc.example",
                &own
            )
            .await,
            ForwardCheck::Confirmed
        );
        assert_eq!(answering.seen.queries(), 1);
        assert_eq!(
            FlodbaddResolver::check_reverse_name(
                &[failing.resolver.clone()],
                LOOKED_UP,
                "none.fc.example",
                &own
            )
            .await,
            ForwardCheck::Unanswered
        );
    }

    /// A cut UDP answer is asked again over TCP, from a registered TCP
    /// exchange.
    #[tokio::test]
    async fn a_cut_udp_answer_is_asked_again_over_tcp() {
        let own = OwnQueries::new();
        let udp_seen = Seen::new();
        let tcp_seen = Seen::new();
        let udp_port = udp_address_server(
            UdpServer {
                addresses: AddressAnswer::Addresses(vec![LOOKED_UP]),
                ptr_name: LOCAL_PTR,
                cut: true,
                capture: None,
            },
            own.clone(),
            udp_seen.clone(),
        )
        .await;
        let tcp_port = tcp_address_server(
            AddressAnswer::Addresses(vec![LOOKED_UP]),
            own.clone(),
            tcp_seen.clone(),
        )
        .await;
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(udp_port), tcp_on(tcp_port)])],
            vec![localhost(vec![tcp_on(tcp_port)])],
        )
        .unwrap();

        assert_eq!(
            resolver
                .forward_check("cut.fc.example", LOOKED_UP, &own)
                .await,
            ForwardCheck::Confirmed
        );
        assert_eq!(udp_seen.queries(), 1);
        assert_eq!(udp_seen.own(), 1);
        assert_eq!(tcp_seen.queries(), 1);
        assert_eq!(tcp_seen.own(), 1);
    }

    /// Each exchange is registered before its query leaves, and stays so
    /// while the server answers: over UDP and over TCP the server reads every
    /// query as a registered one.
    #[tokio::test]
    async fn an_exchange_is_registered_before_its_query_leaves() {
        let own = OwnQueries::new();
        let udp_seen = Seen::new();
        let tcp_seen = Seen::new();
        let udp_port = udp_address_server(
            UdpServer {
                addresses: AddressAnswer::Addresses(vec![LOOKED_UP]),
                ptr_name: LOCAL_PTR,
                cut: false,
                capture: None,
            },
            own.clone(),
            udp_seen.clone(),
        )
        .await;
        let tcp_port = tcp_address_server(
            AddressAnswer::Addresses(vec![LOOKED_UP]),
            own.clone(),
            tcp_seen.clone(),
        )
        .await;
        let mut query = Message::new(0x5a01, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("registered.fc.example.").unwrap(),
            RecordType::A,
        ));
        let local = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        assert!(udp_exchange(local(udp_port), None, &query, &own)
            .await
            .is_ok());
        assert!(tcp_exchange(local(tcp_port), None, &query, &own)
            .await
            .is_ok());
        assert_eq!((udp_seen.queries(), udp_seen.own()), (1, 1));
        assert_eq!((tcp_seen.queries(), tcp_seen.own()), (1, 1));
    }

    /// The servers a provider asks are the ones it was built with, once each,
    /// with the port of each transport.
    #[test]
    fn a_provider_knows_the_servers_it_asks() {
        let resolver = ProviderResolver::from_name_servers(
            "local",
            vec![localhost(vec![udp_on(5353), tcp_on(5354)])],
            vec![localhost(vec![tcp_on(5355)])],
        )
        .unwrap();
        assert_eq!(
            resolver.forward_servers,
            vec![ForwardServer {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                udp: Some((5353, None)),
                tcp: Some((5354, None)),
            }]
        );
        let google = ProviderResolver::new("Google", &GOOGLE).unwrap();
        assert_eq!(google.forward_servers.len(), 4);
        assert_eq!(
            google.forward_servers[0],
            ForwardServer {
                ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                udp: Some((53, None)),
                tcp: Some((53, None)),
            }
        );
    }

    /// A resolver that checks its names forward, with its queue taking checks.
    async fn checking_resolver(own: OwnQueries) -> FlodbaddResolver {
        let resolver = FlodbaddResolver::with_forward_checks(own);
        resolver.forward_check_queue.write().await.running = true;
        resolver
    }

    /// The capture records neither the forward queries of reverse names nor
    /// their answers, whatever the case or the script of the reverse name:
    /// the query asks the name's ASCII form, lowercased, and the check is
    /// recorded for the cached name.
    #[tokio::test]
    async fn the_capture_does_not_record_the_forward_checks() {
        for (ptr_name, display, wire) in [
            ("Plain-NC.Example.", "Plain-NC.Example", "plain-nc.example"),
            (
                "xn--bcher-kva.nc.example.",
                "bücher.nc.example",
                "xn--bcher-kva.nc.example",
            ),
        ] {
            let measurement = NameMeasurement::default();
            let capture = Arc::new(DnsPacketProcessor::with_name_measurement(
                measurement.clone(),
            ));
            let local = local_provider_with(
                UdpServer {
                    addresses: AddressAnswer::Addresses(vec![LOOKED_UP]),
                    ptr_name,
                    cut: false,
                    capture: Some(capture.clone()),
                },
                measurement.own_queries.clone(),
            )
            .await;
            let resolver = checking_resolver(local.own.clone()).await;

            FlodbaddResolver::perform_reverse_dns_lookup(
                LOOKED_UP,
                resolver.reverse_dns.clone(),
                vec![local.resolver.clone()],
                resolver.forward_checks(),
            )
            .await;
            let entry = resolver.reverse_dns.get(&LOOKED_UP).unwrap().clone();
            assert_eq!(entry.domain, display);
            assert_eq!(entry.wire_name.as_deref(), Some(wire));
            let queued: Vec<(IpAddr, String)> = resolver
                .forward_check_queue
                .write()
                .await
                .checks
                .drain(..)
                .collect();
            assert_eq!(queued, vec![(LOOKED_UP, wire.to_string())]);

            FlodbaddResolver::forward_check_batch(
                queued,
                &resolver.reverse_dns,
                &[local.resolver.clone()],
                &local.own,
            )
            .await;
            for name in [display, wire] {
                assert_eq!(
                    resolver.reverse_name_check(&LOOKED_UP, name),
                    ReverseNameCheck::Confirmed,
                    "{name}"
                );
            }
            assert_eq!(local.seen.asked().await, vec![format!("{wire}.")]);
            assert_eq!(local.seen.own(), local.seen.queries());

            let observed = capture.observed_answers().unwrap();
            assert!(observed.is_empty(), "{display}");
            assert_eq!(
                observed.observation(&LOOKED_UP, wire, chrono::Utc::now()),
                ObservedName::NotObserved
            );
            assert_eq!(capture.dns_cache_size(), 0, "{display}");
        }
    }

    fn cached(
        domain: &str,
        wire_name: Option<&str>,
        forward_check: ForwardCheck,
    ) -> ReverseDnsEntry {
        ReverseDnsEntry {
            domain: domain.to_string(),
            inserted_at: Instant::now(),
            forward: false,
            forward_check,
            wire_name: wire_name.map(str::to_string),
        }
    }

    /// `reverse_name_check` per cached entry: only a reverse name of this
    /// address, equal to the name in its canonical form, says anything; a
    /// check not run yet, not made or unanswered reads unanswered.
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
            (ForwardCheck::NotChecked, ReverseNameCheck::Unanswered),
            (ForwardCheck::Pending, ReverseNameCheck::Unanswered),
            (ForwardCheck::Confirmed, ReverseNameCheck::Confirmed),
            (ForwardCheck::NoSuchName, ReverseNameCheck::NoSuchName),
            (ForwardCheck::NoRecords, ReverseNameCheck::NoRecords),
            (
                ForwardCheck::OtherAddresses,
                ReverseNameCheck::OtherAddresses,
            ),
            (ForwardCheck::Unanswered, ReverseNameCheck::Unanswered),
        ] {
            resolver
                .reverse_dns
                .insert(ip, cached("host.example", Some("host.example"), check));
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

        // An internationalized name, in either form.
        resolver.reverse_dns.insert(
            ip,
            cached(
                "bücher.example",
                Some("xn--bcher-kva.example"),
                ForwardCheck::Confirmed,
            ),
        );
        for name in ["bücher.example", "BÜCHER.example.", "xn--bcher-kva.example"] {
            assert_eq!(
                resolver.reverse_name_check(&ip, name),
                ReverseNameCheck::Confirmed,
                "{name}"
            );
        }
    }

    /// A forward check is recorded only on the entry it was made for: the
    /// address still holds the reverse name it asked, not yet checked.
    #[test]
    fn a_forward_check_is_recorded_only_on_its_pending_entry() {
        let reverse_dns: CustomDashMap<IpAddr, ReverseDnsEntry> =
            CustomDashMap::new("test_record_forward_check");
        let ip = LOOKED_UP;

        reverse_dns.insert(
            ip,
            cached("Host.Example", Some("host.example"), ForwardCheck::Pending),
        );
        FlodbaddResolver::record_forward_check(
            &reverse_dns,
            ip,
            "host.example",
            ForwardCheck::Confirmed,
        );
        assert_eq!(
            reverse_dns.get(&ip).unwrap().forward_check,
            ForwardCheck::Confirmed
        );

        // Already checked.
        FlodbaddResolver::record_forward_check(
            &reverse_dns,
            ip,
            "host.example",
            ForwardCheck::OtherAddresses,
        );
        assert_eq!(
            reverse_dns.get(&ip).unwrap().forward_check,
            ForwardCheck::Confirmed
        );

        // Renamed by a DNS answer meanwhile: not a reverse name any more.
        reverse_dns.insert(ip, cached("host.example", None, ForwardCheck::NotReverse));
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
        reverse_dns.insert(
            ip,
            cached("next.example", Some("next.example"), ForwardCheck::Pending),
        );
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
    /// its forward check queued, not run: naming does not wait for it. A
    /// resolver that does not check its names forward caches the same name
    /// and queues nothing, and neither does a stopped one.
    #[tokio::test]
    async fn a_reverse_name_is_cached_before_its_forward_check() {
        let local = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;

        let resolver = checking_resolver(local.own.clone()).await;
        FlodbaddResolver::perform_reverse_dns_lookup(
            LOOKED_UP,
            resolver.reverse_dns.clone(),
            vec![local.resolver.clone()],
            resolver.forward_checks(),
        )
        .await;
        let entry = resolver.reverse_dns.get(&LOOKED_UP).unwrap().clone();
        assert_eq!(entry.domain, "host.example");
        assert_eq!(entry.wire_name.as_deref(), Some("host.example"));
        assert_eq!(entry.forward_check, ForwardCheck::Pending);
        assert_eq!(
            resolver
                .forward_check_queue
                .read()
                .await
                .checks
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            vec![(LOOKED_UP, "host.example".to_string())]
        );
        assert_eq!(local.seen.queries(), 0);

        let plain = FlodbaddResolver::new();
        assert!(plain.forward_checks().is_none());
        FlodbaddResolver::perform_reverse_dns_lookup(
            LOOKED_UP,
            plain.reverse_dns.clone(),
            vec![local.resolver.clone()],
            plain.forward_checks(),
        )
        .await;
        let entry = plain.reverse_dns.get(&LOOKED_UP).unwrap().clone();
        assert_eq!(entry.domain, "host.example");
        assert_eq!(entry.forward_check, ForwardCheck::NotChecked);
        assert_eq!(plain.forward_check_queue_size().await, 0);

        let stopped = FlodbaddResolver::with_forward_checks(OwnQueries::new());
        FlodbaddResolver::perform_reverse_dns_lookup(
            LOOKED_UP,
            stopped.reverse_dns.clone(),
            vec![local.resolver.clone()],
            stopped.forward_checks(),
        )
        .await;
        assert_eq!(
            stopped.reverse_dns.get(&LOOKED_UP).unwrap().forward_check,
            ForwardCheck::Pending
        );
        assert_eq!(stopped.forward_check_queue_size().await, 0);
        assert_eq!(local.seen.queries(), 0);
    }

    /// A stop empties the queue of forward checks and takes no more: a
    /// lookup that ends after the stop queues nothing.
    #[tokio::test]
    async fn a_stopped_resolver_queues_no_forward_check() {
        let local = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        let resolver = FlodbaddResolver::with_forward_checks(local.own.clone());
        resolver
            .start_with_resolvers(vec![local.resolver.clone()])
            .await;
        assert!(resolver.forward_check_queue.read().await.running);
        resolver
            .forward_check_queue
            .write()
            .await
            .checks
            .push_back((LOOKED_UP, "waiting.example".to_string()));
        resolver.stop().await;
        assert!(!resolver.forward_check_queue.read().await.running);
        assert_eq!(resolver.forward_check_queue_size().await, 0);

        FlodbaddResolver::perform_reverse_dns_lookup(
            LOOKED_UP,
            resolver.reverse_dns.clone(),
            vec![local.resolver.clone()],
            resolver.forward_checks(),
        )
        .await;
        assert_eq!(resolver.forward_check_queue_size().await, 0);
    }

    /// Started, a resolver that checks its names forward names the address
    /// from its reverse lookup and then checks the name: confirmed when the
    /// forward lookup returns the address, other addresses when it returns
    /// others only. A
    /// resolver that does not check them names the address the same way and
    /// sends no forward query.
    #[tokio::test]
    async fn a_started_resolver_checks_its_reverse_names_forward() {
        for (addresses, expected) in [
            (vec![LOOKED_UP], ReverseNameCheck::Confirmed),
            (
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))],
                ReverseNameCheck::OtherAddresses,
            ),
        ] {
            let local = local_provider(AddressAnswer::Addresses(addresses)).await;
            let resolver = FlodbaddResolver::with_forward_checks(local.own.clone());
            resolver.add_ip_to_resolver(&LOOKED_UP).await;
            resolver
                .start_with_resolvers(vec![local.resolver.clone()])
                .await;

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
            assert_eq!(local.seen.own(), local.seen.queries());
            resolver.stop().await;
        }

        let local = local_provider(AddressAnswer::Addresses(vec![LOOKED_UP])).await;
        let resolver = FlodbaddResolver::new();
        resolver.add_ip_to_resolver(&LOOKED_UP).await;
        resolver
            .start_with_resolvers(vec![local.resolver.clone()])
            .await;
        tokio::time::timeout(Duration::from_secs(15), async {
            while resolver.get_resolved_ip(&LOOKED_UP).await.is_none() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the reverse lookup runs");
        // Longer than a pass of the forward check loop would wait.
        sleep(Duration::from_millis(2_500)).await;
        assert_eq!(
            resolver.get_resolved_ip(&LOOKED_UP).await.as_deref(),
            Some("host.example")
        );
        assert_eq!(
            resolver.reverse_name_check(&LOOKED_UP, "host.example"),
            ReverseNameCheck::Unanswered
        );
        assert_eq!(local.seen.queries(), 0);
        assert!(!resolver.forward_check_queue.read().await.running);
        resolver.stop().await;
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

    /// A name keeps where it came from: a reverse lookup, or a DNS answer
    /// the capture observed, also when the answer names what the reverse
    /// lookup named.
    #[tokio::test]
    async fn test_resolved_name_carries_its_source() {
        let resolver = FlodbaddResolver::new();
        let ptr_named = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let same_name = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let pending = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));
        for (ip, domain) in [
            (ptr_named, "host-10.reverse.example.net"),
            (same_name, "api.example.com"),
            (pending, "Resolving"),
        ] {
            resolver.reverse_dns.insert(
                ip,
                ReverseDnsEntry {
                    domain: domain.to_string(),
                    inserted_at: Instant::now(),
                    forward: false,
                    forward_check: ForwardCheck::NotChecked,
                    wire_name: None,
                },
            );
        }
        assert_eq!(
            resolver.get_resolved_name(&ptr_named).await,
            Some((
                "host-10.reverse.example.net".to_string(),
                DomainResolutionType::Reverse
            ))
        );
        assert_eq!(resolver.get_resolved_name(&pending).await, None);

        let answers = Arc::new(CustomDashMap::new("dns_resolutions"));
        answers.insert(same_name, "api.example.com".to_string());
        assert_eq!(resolver.add_dns_resolutions_custom(&answers), 1);
        assert_eq!(
            resolver.get_resolved_name(&same_name).await,
            Some(("api.example.com".to_string(), DomainResolutionType::Forward))
        );
        // Unchanged afterwards: nothing more to record.
        assert_eq!(resolver.add_dns_resolutions_custom(&answers), 0);

        let answers = CustomDashMap::new("dns_resolutions");
        answers.insert(ptr_named, "storage.example.com".to_string());
        assert_eq!(resolver.add_dns_resolutions(&answers), 1);
        assert_eq!(
            resolver.get_resolved_name(&ptr_named).await,
            Some((
                "storage.example.com".to_string(),
                DomainResolutionType::Forward
            ))
        );

        // A reverse lookup that completes after the DNS answer, or fails,
        // leaves the answer and its source.
        for found in ["host-10.reverse.example.net", "Unknown"] {
            FlodbaddResolver::record_lookup_result(
                &resolver.reverse_dns,
                ptr_named,
                found.to_string(),
                ForwardCheck::NotChecked,
                None,
            );
            assert_eq!(
                resolver.get_resolved_name(&ptr_named).await,
                Some((
                    "storage.example.com".to_string(),
                    DomainResolutionType::Forward
                ))
            );
        }
        // Without a DNS answer, the lookup's result is recorded.
        let fresh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13));
        FlodbaddResolver::record_lookup_result(
            &resolver.reverse_dns,
            fresh,
            "host-13.reverse.example.net".to_string(),
            ForwardCheck::NotChecked,
            None,
        );
        assert_eq!(
            resolver.get_resolved_name(&fresh).await,
            Some((
                "host-13.reverse.example.net".to_string(),
                DomainResolutionType::Reverse
            ))
        );
    }
}
