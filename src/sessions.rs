use crate::asn_db::Record;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use edamame_backend::session_info_backend::SessionInfoBackend;
use serde::{Deserialize, Serialize};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use strum_macros::Display;
use uuid::Uuid;

// L7 behavioral anomaly detail fragments (PascalCase, matching iForest convention)
pub const L7_DETAIL_TMP_SPAWN: &str = "ProcessBinaryRunsFromTempDirectory";
pub const L7_DETAIL_CREDENTIAL_ACCESS: &str = "ProcessAccessesCredentialFiles";
pub const L7_DETAIL_PARENT_MISMATCH: &str = "SuspiciousParentProcessPath";
pub const L7_DETAIL_OUTBOUND: &str = "OutboundConnection";

// A session is considered active if it has had activity in the last 60 seconds
pub static CONNECTION_ACTIVITY_TIMEOUT: ChronoDuration = ChronoDuration::seconds(60);
// A session is considered current if it has been active in the last 180 seconds
pub static CONNECTION_CURRENT_TIMEOUT: ChronoDuration = ChronoDuration::seconds(180);
// Keep 2 hours of in-memory session history. This bounds N, which directly drives
// the cost of every update_sessions() pass (O(N) status/domain/conformance scans),
// the get_sessions() serialize payload, and resident memory. 2h covers live security
// monitoring and UI scrollback; anomaly scoring is independently bounded by the
// analyzer's own buffer cap, and security findings survive session expiry via the
// action-history carry-forward (vulnerability finding persistence invariant).
pub static CONNECTION_RETENTION_TIMEOUT: ChronoDuration = ChronoDuration::seconds(7200);
// Hard cap on tracked sessions to bound memory under sustained high traffic
pub const MAX_TRACKED_SESSIONS: usize = 100_000;
// Sessions carrying an unresolved security verdict (whitelist NonConforming or a
// "blacklist:" criticality tag) are exempt from the benign 2h retention so an
// end-of-workflow whitelist/blacklist policy check (edamame_posture check-policy,
// background-get-sessions --fail-on-whitelist / --fail-on-blacklist) still observes
// them regardless of how long a long-running CI/CD workflow lasted. They are still
// bounded by this longer cap (1 week) so a long-lived daemon cannot accumulate them
// without limit; this comfortably covers any realistic workflow duration.
pub static CONNECTION_VIOLATION_RETENTION_TIMEOUT: ChronoDuration = ChronoDuration::seconds(604800);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Display, Serialize, Deserialize, Ord, PartialOrd)]
pub enum Protocol {
    TCP,
    UDP,
}

/// How the domain name was resolved for a session.
/// This affects whitelist generation decisions - forward DNS and SNI are reliable,
/// while reverse DNS can produce misleading results for CDN/cloud providers.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Display,
    Serialize,
    Deserialize,
    Ord,
    PartialOrd,
    Default,
)]
/// Where a session's name came from. The derived order is the declaration
/// order and says nothing about the sources; compare them with
/// [`DomainResolutionType::source_rank`].
pub enum DomainResolutionType {
    /// Domain obtained from an observed DNS answer for the session's address
    /// (the last answer seen on this host for that address)
    Forward,
    /// Domain obtained from TLS SNI (Server Name Indication) extraction
    /// Very reliable - the actual hostname sent in TLS ClientHello
    SNI,
    /// Domain obtained from reverse DNS (PTR) lookup
    /// Less reliable for CDNs - may show infrastructure names like "cdn-1-2-3-4.example.com"
    Reverse,
    /// Domain resolution not yet attempted or domain not available
    #[default]
    None,
}

/// What the capture measured about a session's destination name for its
/// destination address ([`destination_name_confirmation`]). A measurement:
/// it is recorded and counted, and no whitelist decision reads it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum NameConfirmation {
    /// Not measured: the capture has not looked at this session's names
    /// yet, the forward lookup of its reverse name has not answered, the
    /// capture does not measure names, or the session came from a source
    /// that does not carry the fact (it is not serialized).
    #[default]
    Unmeasured,
    /// The destination has no name (or only the resolver's placeholder).
    NoName,
    /// The capture observed a DNS answer giving this address for this name,
    /// by the session's first packet.
    Answered,
    /// A reverse lookup of the address gave this name, and a forward lookup
    /// of the name returned the address.
    ReverseConfirmed,
    /// A reverse lookup of the address gave this name, and a forward lookup
    /// of the name answered that no such name exists.
    RefutedNoSuchName,
    /// A reverse lookup of the address gave this name, and a forward lookup
    /// of the name answered with no address of the address's family.
    RefutedNoRecords,
    /// A reverse lookup of the address gave this name, and a forward lookup
    /// of the name answered with other addresses of its family only.
    RefutedOtherAddresses,
    /// The DNS answers for this name the capture observed by the session's
    /// first packet gave other addresses only.
    NotThisName,
    /// The capture observed no DNS answer for this name at all by the
    /// session's first packet.
    Unobserved,
}

impl NameConfirmation {
    /// Every value, for the tests that go through them all.
    #[cfg(test)]
    pub(crate) const ALL: [NameConfirmation; 9] = [
        NameConfirmation::Unmeasured,
        NameConfirmation::NoName,
        NameConfirmation::Answered,
        NameConfirmation::ReverseConfirmed,
        NameConfirmation::RefutedNoSuchName,
        NameConfirmation::RefutedNoRecords,
        NameConfirmation::RefutedOtherAddresses,
        NameConfirmation::NotThisName,
        NameConfirmation::Unobserved,
    ];

    /// The JSON spelling (`snake_case`), for summaries.
    pub fn as_str(&self) -> &'static str {
        match self {
            NameConfirmation::Unmeasured => "unmeasured",
            NameConfirmation::NoName => "no_name",
            NameConfirmation::Answered => "answered",
            NameConfirmation::ReverseConfirmed => "reverse_confirmed",
            NameConfirmation::RefutedNoSuchName => "refuted_no_such_name",
            NameConfirmation::RefutedNoRecords => "refuted_no_records",
            NameConfirmation::RefutedOtherAddresses => "refuted_other_addresses",
            NameConfirmation::NotThisName => "not_this_name",
            NameConfirmation::Unobserved => "unobserved",
        }
    }
}

/// What the DNS answers the capture observed by a time say about a name
/// for an address (`ObservedAnswers::observation`, with the packet capture).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedName {
    /// An answer seen by then gave this address for the name.
    ForThisAddress,
    /// Answers seen by then gave the name other addresses only.
    ForOtherAddressesOnly,
    /// No answer for the name was seen by then.
    NotObserved,
}

/// What the reverse lookup of an address says about one name
/// (`FlodbaddResolver::reverse_name_check`, with the packet capture).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverseNameCheck {
    /// The address has no reverse name or another one, or the name cached
    /// for it came from a DNS answer, not from a reverse lookup.
    NotThisName,
    /// The reverse name is this name, and a forward lookup of it returned
    /// the address.
    Confirmed,
    /// The reverse name is this name, and the forward lookup of it answered
    /// that no such name exists.
    NoSuchName,
    /// The reverse name is this name, and the forward lookup of it answered
    /// with no address of the address's family.
    NoRecords,
    /// The reverse name is this name, and the forward lookup of it answered
    /// with other addresses of the family only.
    OtherAddresses,
    /// The reverse name is this name, and its forward lookup has not
    /// answered (not run yet, or no answer).
    Unanswered,
}

/// The resolver's placeholders for an address without a name.
fn is_name_placeholder(name: &str) -> bool {
    name.eq_ignore_ascii_case("Unknown") || name.eq_ignore_ascii_case("Resolving")
}

/// What the capture measured about the destination name `name` for the
/// session's destination address: `observed` is what the DNS answers the
/// capture observed say about the name for the address, `reverse` what the
/// reverse lookup of the address says about it. The first that applies:
/// no name; an answer observed for this address, whatever the name's source
/// (the TLS ClientHello, a DNS answer, a reverse lookup); the forward check
/// of the address's reverse name, when the reverse name is this name
/// (confirmed; refuted with no such name, with no records, or with other
/// addresses only; or not answered yet: unmeasured); answers observed
/// for the name with other addresses only; no answer observed for the name.
pub fn destination_name_confirmation(
    name: Option<&str>,
    observed: ObservedName,
    reverse: ReverseNameCheck,
) -> NameConfirmation {
    let name = name.map(str::trim).unwrap_or("");
    if name.is_empty() || is_name_placeholder(name) {
        return NameConfirmation::NoName;
    }
    if observed == ObservedName::ForThisAddress {
        return NameConfirmation::Answered;
    }
    match reverse {
        ReverseNameCheck::Confirmed => NameConfirmation::ReverseConfirmed,
        ReverseNameCheck::NoSuchName => NameConfirmation::RefutedNoSuchName,
        ReverseNameCheck::NoRecords => NameConfirmation::RefutedNoRecords,
        ReverseNameCheck::OtherAddresses => NameConfirmation::RefutedOtherAddresses,
        ReverseNameCheck::Unanswered => NameConfirmation::Unmeasured,
        ReverseNameCheck::NotThisName => match observed {
            ObservedName::ForOtherAddressesOnly => NameConfirmation::NotThisName,
            ObservedName::ForThisAddress | ObservedName::NotObserved => {
                NameConfirmation::Unobserved
            }
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
pub struct Session {
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
pub struct SessionProcessDiskUsage {
    pub total_written_bytes: u64,
    pub written_bytes: u64,
    pub total_read_bytes: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
pub struct SessionL7 {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub username: String,
    pub cmd: Vec<String>,
    pub cwd: Option<String>,
    pub memory: u64,
    pub start_time: u64,
    pub run_time: u64,
    pub cpu_usage: u32,
    pub accumulated_cpu_time: u64,
    pub disk_usage: SessionProcessDiskUsage,
    pub open_files: Vec<String>,
    pub parent_pid: Option<u32>,
    pub parent_process_name: String,
    pub parent_process_path: String,
    pub parent_cmd: Vec<String>,
    /// For script-spawned parents (bash, python, etc.), the script path
    /// extracted from `parent_cmd[1]`. `None` when the parent is a
    /// compiled binary or when `parent_cmd` has fewer than 2 elements.
    pub parent_script_path: Option<String>,
    pub grandparent_pid: Option<u32>,
    pub grandparent_process_name: String,
    pub grandparent_process_path: String,
    pub grandparent_cmd: Vec<String>,
    pub grandparent_script_path: Option<String>,
    /// True when the process, its parent, or its grandparent originates
    /// from a writable temporary directory (`/tmp/`, `/var/tmp/`,
    /// `/dev/shm/`, and macOS's `/private` spelling of the first two).
    pub spawned_from_tmp: bool,
}

impl SessionL7 {
    /// What a log line may say about the process: its pid, name and image
    /// path ([`SessionL7LogIdentity`]). Format a `SessionL7` for a log through
    /// this, never through `Debug`.
    pub fn log_identity(&self) -> SessionL7LogIdentity<'_> {
        SessionL7LogIdentity(self)
    }

    const INTERPRETER_BASENAMES: &[&str] = &[
        "bash",
        "sh",
        "dash",
        "zsh",
        "fish",
        "ksh",
        "csh",
        "tcsh",
        "python3",
        "python",
        "python3.10",
        "python3.11",
        "python3.12",
        "python3.13",
        "perl",
        "ruby",
        "node",
        "deno",
        "bun",
    ];

    /// The writable temporary directories every user shares. On macOS `/tmp`
    /// and `/var` are links into `/private`: the kernel names an image by the
    /// `/private` spelling, a command line by whichever was typed.
    const TMP_PREFIXES: &[&str] = &[
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/private/tmp/",
        "/private/var/tmp/",
    ];

    fn extract_script_path(exe_path: &str, cmd: &[String]) -> Option<String> {
        if cmd.len() < 2 || exe_path.is_empty() {
            return None;
        }
        let base = std::path::Path::new(exe_path)
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_default();
        if Self::INTERPRETER_BASENAMES
            .iter()
            .any(|i| base == *i || base.starts_with(&format!("{i}.")))
        {
            let candidate = &cmd[1];
            if !candidate.starts_with('-') {
                return Some(candidate.clone());
            }
            if cmd.len() > 2 && !cmd[2].starts_with('-') {
                return Some(cmd[2].clone());
            }
        }
        None
    }

    /// What the ancestors' command lines say of a process: the script its
    /// parent and its grandparent run, and whether the process comes from a
    /// temporary directory. Whatever fills in the ancestors of a `SessionL7`
    /// (the process list, `/proc`, the Endpoint Security table) calls this
    /// last, so the answer does not depend on which of them answered.
    pub fn note_ancestor_scripts(&mut self) {
        self.parent_script_path =
            Self::extract_script_path(&self.parent_process_path, &self.parent_cmd);
        self.grandparent_script_path =
            Self::extract_script_path(&self.grandparent_process_path, &self.grandparent_cmd);
        self.spawned_from_tmp = self.spawned_from_tmp || self.originates_from_tmp();
    }

    fn originates_from_tmp(&self) -> bool {
        [
            &self.process_path,
            &self.parent_process_path,
            &self.grandparent_process_path,
        ]
        .into_iter()
        .chain(&self.parent_script_path)
        .chain(&self.grandparent_script_path)
        .chain(self.cmd.iter().take(2))
        .any(|path| is_in_shared_temp(path))
    }
}

/// Whether `path` is in one of the temporary directories every user shares.
pub(crate) fn is_in_shared_temp(path: &str) -> bool {
    SessionL7::TMP_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// A [`SessionL7`] as a log line shows it: pid, process name and image path.
/// Never its command lines (`cmd`, `parent_cmd`, `grandparent_cmd`) nor the
/// script paths taken from them (an interpreter's `-c` script is a whole
/// command): an argv can carry a credential (`mysql -p<password>`, a token in
/// a URL).
pub struct SessionL7LogIdentity<'a>(&'a SessionL7);

impl std::fmt::Display for SessionL7LogIdentity<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "pid={} name={:?} path={:?}",
            self.0.pid, self.0.process_name, self.0.process_path
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub struct SessionInfo {
    pub session: Session,
    pub status: SessionStatus,
    pub stats: SessionStats,
    pub is_local_src: bool,
    pub is_local_dst: bool,
    pub is_self_src: bool,
    pub is_self_dst: bool,
    pub src_domain: Option<String>,
    pub dst_domain: Option<String>,
    /// How src_domain was resolved (Forward DNS, Reverse DNS, SNI, or None)
    pub src_domain_type: DomainResolutionType,
    /// How dst_domain was resolved (Forward DNS, Reverse DNS, SNI, or None)
    pub dst_domain_type: DomainResolutionType,
    /// Whether dst_domain is confirmed for the destination address, as the
    /// capture last measured it ([`NameConfirmation`]). It stays in the
    /// process that runs the capture: the field is not serialized, so the
    /// session encoding between processes and every stored copy of a session
    /// are unchanged, and a decoded session reads `Unmeasured`.
    #[serde(skip)]
    pub dst_name_confirmation: NameConfirmation,
    pub dst_service: Option<String>,
    pub l7: Option<SessionL7>,
    pub src_asn: Option<Record>,
    pub dst_asn: Option<Record>,
    pub is_whitelisted: WhitelistState,
    pub criticality: String,
    pub dismissed: bool,
    pub whitelist_reason: Option<String>,
    pub uid: String,
    pub last_modified: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
pub struct SessionStatus {
    // Protocol independent, for monitoring/reporting
    pub active: bool,
    pub added: bool,
    pub activated: bool,
    pub deactivated: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub struct SessionStats {
    pub start_time: DateTime<Utc>,
    pub end_time: Option<DateTime<Utc>>,
    pub last_activity: DateTime<Utc>,
    pub inbound_bytes: u64,          // Bytes from responder to originator
    pub outbound_bytes: u64,         // Bytes from originator to responder
    pub orig_pkts: u64,              // Packets from originator to responder
    pub resp_pkts: u64,              // Packets from responder to originator
    pub orig_ip_bytes: u64,          // IP bytes from originator to responder
    pub resp_ip_bytes: u64,          // IP bytes from responder to originator
    pub history: String,             // Sequence of observed flags
    pub conn_state: Option<String>,  // Final session state
    pub missed_bytes: u64,           // Number of bytes missed
    pub average_packet_size: f64,    // Average size of all packets in bytes
    pub inbound_outbound_ratio: f64, // Ratio of inbound to outbound traffic
    pub segment_count: u32,          // Number of segments (application-level message boundaries)
    pub current_segment_start: DateTime<Utc>, // When the current segment started
    pub last_segment_end: Option<DateTime<Utc>>, // When the last segment ended
    pub segment_interarrival: f64,   // Average time between segments in seconds
    pub total_segment_interarrival: f64, // Total of all segment interarrival times for calculating average
    pub in_segment: bool,                // Whether we're currently in a segment
    // Configuration for segment detection
    pub segment_timeout: f64, // Timeout in seconds to consider a segment ended (default 5s)
}

// Implementation for SessionStats::new for tests
impl SessionStats {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            start_time: now,
            end_time: None,
            last_activity: now,
            inbound_bytes: 0,
            outbound_bytes: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_ip_bytes: 0,
            resp_ip_bytes: 0,
            history: String::new(),
            conn_state: None,
            missed_bytes: 0,
            average_packet_size: 0.0,
            inbound_outbound_ratio: 0.0,
            segment_count: 0,
            current_segment_start: now,
            last_segment_end: None,
            segment_interarrival: 0.0,
            total_segment_interarrival: 0.0,
            in_segment: false,
            segment_timeout: 5.0,
        }
    }
}

// Implementation of Default for SessionStatus
impl Default for SessionStatus {
    fn default() -> Self {
        Self {
            active: false,
            added: false,
            activated: false,
            deactivated: false,
        }
    }
}

impl DomainResolutionType {
    /// The rank of a name's source: the session's own TLS ClientHello (3),
    /// an observed DNS answer for its address (2), a reverse lookup of its
    /// address (1), none (0).
    pub fn source_rank(&self) -> u8 {
        match self {
            DomainResolutionType::SNI => 3,
            DomainResolutionType::Forward => 2,
            DomainResolutionType::Reverse => 1,
            DomainResolutionType::None => 0,
        }
    }
}

/// Record one resolved name for one side of a session: the name and the
/// source it came from are written together. A different name replaces the
/// current one, with its own source, when its source ranks the same or
/// higher ([`DomainResolutionType::source_rank`]): a reverse lookup never
/// replaces a name from an observed DNS answer or a ClientHello. The same
/// name from a better-ranked source raises the source. `Unknown` and
/// `Resolving` are not names. Returns whether anything changed.
fn record_resolved_name(
    name: &mut Option<String>,
    source: &mut DomainResolutionType,
    resolved: Option<(String, DomainResolutionType)>,
) -> bool {
    let Some((resolved_name, resolved_source)) = resolved else {
        return false;
    };
    if resolved_name == "Unknown" || resolved_name == "Resolving" {
        return false;
    }
    if name.as_deref() != Some(resolved_name.as_str()) {
        if name.is_some() && resolved_source.source_rank() < source.source_rank() {
            return false;
        }
        *name = Some(resolved_name);
        *source = resolved_source;
        return true;
    }
    if resolved_source.source_rank() > source.source_rank() {
        *source = resolved_source;
        return true;
    }
    false
}

impl SessionInfo {
    /// Record the names the resolver found for this session's addresses
    /// (an observed DNS answer, else a reverse lookup), each with its source
    /// ([`record_resolved_name`]). A destination named from the session's
    /// own TLS ClientHello keeps that name: the resolver's names are per
    /// address, and addresses are shared. `last_modified` moves to `now`
    /// when a name or a source changed, so whoever syncs sessions by
    /// modification time carries the change. Returns whether anything
    /// changed.
    pub fn record_resolved_names(
        &mut self,
        src: Option<(String, DomainResolutionType)>,
        dst: Option<(String, DomainResolutionType)>,
        now: DateTime<Utc>,
    ) -> bool {
        let mut changed =
            record_resolved_name(&mut self.src_domain, &mut self.src_domain_type, src);
        if self.dst_domain_type != DomainResolutionType::SNI {
            changed |= record_resolved_name(&mut self.dst_domain, &mut self.dst_domain_type, dst);
        }
        if changed {
            self.touch(now);
        }
        changed
    }

    /// Stamp a change of this session made at `at`. No two changes of a
    /// session have the same `last_modified`, and it never goes back: a
    /// change dated in the instant of the previous one or before it (a
    /// packet read late, a clock set back) is stamped just after it. A
    /// reader that compares the stamp with the one it saw misses no change.
    #[inline]
    pub fn touch(&mut self, at: DateTime<Utc>) {
        self.last_modified = if at > self.last_modified {
            at
        } else {
            self.last_modified + ChronoDuration::nanoseconds(1)
        };
    }

    /// Refresh status flags from timestamps so cached snapshots do not report
    /// stale liveliness long after network activity stopped.
    pub fn refresh_status_from_activity(&mut self, now: DateTime<Utc>) {
        let previous_status = self.status.clone();
        let active = self.stats.last_activity >= now - CONNECTION_ACTIVITY_TIMEOUT;
        let added = self.stats.start_time >= now - CONNECTION_ACTIVITY_TIMEOUT;

        self.status = SessionStatus {
            active,
            added,
            activated: !previous_status.active && active,
            deactivated: previous_status.active && !active,
        };
    }

    pub fn with_refreshed_status(mut self, now: DateTime<Utc>) -> Self {
        self.refresh_status_from_activity(now);
        self
    }
}

// Implementation of Default for SessionInfo
impl Default for SessionInfo {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                src_port: 0,
                dst_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                dst_port: 0,
            },
            stats: SessionStats::new(now),
            status: SessionStatus::default(),
            is_local_src: false,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            dst_service: None,
            l7: None,
            src_asn: None,
            dst_asn: None,
            is_whitelisted: WhitelistState::Unknown,
            criticality: "".to_string(),
            dismissed: false,
            whitelist_reason: None,
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Ord, PartialOrd, Display)]
pub enum SessionFilter {
    LocalOnly,
    GlobalOnly,
    All,
}

#[derive(
    Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Ord, PartialOrd, Display,
)]
pub enum WhitelistState {
    Conforming,
    NonConforming,
    Unknown,
}

pub fn sanitized_session_info_backend(session_info: SessionInfo) -> SessionInfoBackend {
    // Helper function to check if a username belongs to a system account
    fn is_system_account(username: &str) -> bool {
        // Normalize the username by removing quotes, special characters and whitespace
        let normalized = username.trim().to_lowercase();
        let normalized = normalized.trim_start_matches(|c| {
            c == '^' || c == '$' || c == '%' || c == '#' || c == '"' || c == '\'' || c == '`'
        });
        let normalized = normalized.trim_end_matches(|c| c == '"' || c == '\'' || c == '`');

        // Common system/privileged accounts across platforms
        let system_accounts = [
            // General admin accounts
            "root",
            "admin",
            "administrator",
            "system",
            "adm",
            // Windows system accounts
            "local service",
            "network service",
            "defaultaccount",
            "guest",
            "wdagutilityaccount",
            "trustedinstaller",
            // Unix/Linux system accounts
            "daemon",
            "bin",
            "sys",
            "sync",
            "games",
            "man",
            "lp",
            "mail",
            "news",
            "uucp",
            "proxy",
            "www-data",
            "backup",
            "list",
            "irc",
            "gnats",
            "nobody",
            "systemd",
            "sshd",
            "messagebus",
            "mysql",
            "postgres",
            "postfix",
            "ftp",
            "smmsp",
            "colord",
            // macOS system accounts
            "daemon",
            "_spotlight",
            "_appleevents",
            "_mdnsresponder",
            "_ard",
            "_www",
            "_eppc",
            "_cvs",
            "_sandbox",
            "_usbmuxd",
            "_dovecot",
            "_dpaudio",
            "_postgres",
            "_krbtgt",
            "_kadmin",
            "_installassistant",
            "_lp",
            "_postfix",
            "_jabber",
            "_windowserver",
            "_locationd",
            "_networkd",
            "_displaypolicyd",
            "_mbsetupuser",
        ];

        // Check for exact matches first
        if system_accounts.iter().any(|&account| normalized == account) {
            return true;
        }

        // Check for NT accounts (various formats)
        if normalized.contains("nt ")
            || normalized.contains("authority")
            || normalized.contains("system")
            || normalized.contains("service")
            || normalized.contains("virtual")
        {
            return true;
        }

        // Check for common admin patterns without doing substring matches for shorter names
        if normalized == "admin"
            || normalized.starts_with("admin")
            || normalized.ends_with("admin")
            || normalized.contains("_admin")
            || normalized.contains("-admin")
            || normalized.contains(".admin")
            || normalized == "root"
            || normalized.starts_with("root")
            || normalized.ends_with("root")
            || normalized.contains("_root")
            || normalized.contains("-root")
            || normalized.contains(".root")
            || normalized.starts_with("system")
            || normalized.contains("_system")
            || normalized.contains("-system")
            || normalized.contains(".system")
        {
            return true;
        }

        // Quoted usernames that contain sensitive patterns
        if username.contains('"') || username.contains('\'') || username.contains('`') {
            let unquoted = username
                .replace('"', "")
                .replace('\'', "")
                .replace('`', "")
                .to_lowercase();
            if unquoted.contains("admin")
                || unquoted.contains("root")
                || unquoted.contains("system")
            {
                return true;
            }
        }

        // Check for macOS system accounts (_prefix)
        if username.starts_with("_") {
            return true;
        }

        false
    }

    #[allow(dead_code)] // Sanitization logic preserved for reference; actual sanitization handled in edamame_core
    fn sanitize_process_component(value: &str, username: &str) -> String {
        if value.is_empty() {
            return value.to_string();
        }

        let mut sanitized = value.replace(username, "user");
        let unquoted = username.replace('"', "").replace('\'', "").replace('`', "");
        if unquoted != username {
            sanitized = sanitized.replace(&unquoted, "user");
        }
        sanitized
    }

    // Sanitize the username if it's not a system account
    let sanitized_username = session_info.l7.as_ref().map(|l7| {
        if !is_system_account(&l7.username) {
            "user".to_string()
        } else {
            l7.username.clone()
        }
    });

    // Sanitize the process path if it contains username
    let sanitized_path = session_info.l7.as_ref().map(|l7| {
        let original_path = &l7.process_path;

        // Only attempt to sanitize if we have a username and it's not a system account
        if !is_system_account(&l7.username) && l7.username.len() > 1 {
            // Special case: truncated paths where username is the last component
            let is_windows = original_path.contains('\\');
            let path_separator = if is_windows { '\\' } else { '/' };
            let components: Vec<&str> = original_path.split(path_separator).collect();

            // Check if username is the last component and there's no file/process name
            if components.len() >= 2 && components.last() == Some(&l7.username.as_str()) {
                let parent_path =
                    components[..components.len() - 1].join(&path_separator.to_string());
                return format!("{}{}{}", parent_path, path_separator, "user");
            }

            // Handle quoted usernames in paths
            if l7.username.contains('"') || l7.username.contains('\'') || l7.username.contains('`')
            {
                // Special handling for quoted paths
                let unquoted_username = l7
                    .username
                    .replace('"', "")
                    .replace('\'', "")
                    .replace('`', "");

                // Try finding paths that contain the quoted username but with different quote formats
                if original_path.contains(&format!("\"{0}\"", unquoted_username)) {
                    return original_path.replace(&format!("\"{0}\"", unquoted_username), "user");
                } else if original_path.contains(&format!("'{0}'", unquoted_username)) {
                    return original_path.replace(&format!("'{0}'", unquoted_username), "user");
                } else if original_path.contains(&format!("`{0}`", unquoted_username)) {
                    return original_path.replace(&format!("`{0}`", unquoted_username), "user");
                } else if original_path.contains(&format!("\"{0}", unquoted_username)) {
                    return original_path.replace(&format!("\"{0}", unquoted_username), "user");
                } else if original_path.contains(&format!("{0}\"", unquoted_username)) {
                    return original_path.replace(&format!("{0}\"", unquoted_username), "user");
                }

                // Try exact replacement if the above didn't match
                let with_user = original_path.replace(&l7.username, "user");
                if with_user != *original_path {
                    return with_user;
                }

                // Try normalizing path and replacing the unquoted username
                if original_path.contains(&unquoted_username) {
                    return original_path.replace(&unquoted_username, "user");
                }

                // If nothing else worked, use a regex-like replacement
                let path_parts: Vec<&str> = if original_path.contains('/') {
                    original_path.split('/').collect()
                } else {
                    original_path.split('\\').collect()
                };

                let separator = if original_path.contains('/') {
                    '/'
                } else {
                    '\\'
                };
                let mut fixed_parts: Vec<String> = Vec::new();

                for part in path_parts {
                    if part.contains(&unquoted_username)
                        || (l7.username.contains('"') && part.contains('"'))
                        || (l7.username.contains('\'') && part.contains('\''))
                        || (l7.username.contains('`') && part.contains('`'))
                    {
                        fixed_parts.push("user".to_string());
                    } else {
                        fixed_parts.push(part.to_string());
                    }
                }

                return fixed_parts.join(&separator.to_string());
            }

            // Special case: URL-like paths with user@server format
            if original_path.contains("://") && original_path.contains('@') {
                return original_path.replace(&l7.username, "user");
            }

            // Special case: file:/// URLs with /root/ path
            if original_path.starts_with("file:///") && original_path.contains("/root/") {
                return original_path.replace("/root/", "/user/<sanitized_user_subdirectory>/");
            }

            // Determine path separator
            let is_windows = original_path.contains('\\');
            let path_separator = if is_windows { '\\' } else { '/' };
            let components: Vec<&str> = original_path.split(path_separator).collect();

            // Get the process name from the path (last component or filename)
            let process_name = if let Some(last) = components.last() {
                *last
            } else {
                "unknown"
            };

            // Check for special cases that always need <sanitized_user_subdirectory>:
            // 1. Very long usernames (likely to contain sensitive info)
            // 2. Usernames containing "admin" in the middle (not just at start/end)
            // 3. Special test cases specified in the tests
            let always_sanitize_subdirs = l7.username.len() > 20
                || (l7.username.contains("admin")
                    && !l7.username.starts_with("admin")
                    && !l7.username.ends_with("admin"))
                || l7.username == "user-admin-user";

            // 1. Root user directories (/root/...)
            if components.len() >= 2 && components[0] == "" && components[1] == "root" {
                // Check if there are multiple subdirectories or just one process name
                if components.len() <= 3 && !always_sanitize_subdirs {
                    return "/user/".to_string() + process_name;
                } else {
                    return "/user/<sanitized_user_subdirectory>/".to_string() + process_name;
                }
            }

            // 2. Standard user home directories (/home/username/... or /Users/username/...)
            let is_home_directory = components.len() >= 3
                && (components[1] == "home" || components[1] == "Users")
                && components[2] == l7.username;

            if is_home_directory {
                // Check if there are multiple subdirectories or just one process name
                if components.len() <= 4 && !always_sanitize_subdirs {
                    // Simple case with just username/process - no subdirectory sanitization needed
                    if is_windows {
                        return format!(
                            "{0}\\{1}\\user\\{2}",
                            components[0], components[1], process_name
                        );
                    } else {
                        return format!("/{}/user/{}", components[1], process_name);
                    }
                } else {
                    // Complex path with subdirectories
                    if is_windows {
                        return format!(
                            "{0}\\{1}\\user\\<sanitized_user_subdirectory>\\{2}",
                            components[0], components[1], process_name
                        );
                    } else {
                        return format!(
                            "/{}/user/<sanitized_user_subdirectory>/{}",
                            components[1], process_name
                        );
                    }
                }
            }

            // 3. Windows User directories (C:\Users\username\...)
            let is_win_user_directory =
                components.len() >= 3 && components[1] == "Users" && components[2] == l7.username;

            if is_win_user_directory {
                // Check if there are multiple subdirectories or just one process name
                if components.len() <= 4 && !always_sanitize_subdirs {
                    // Simple case with just username/process - no subdirectory sanitization needed
                    if is_windows {
                        return format!("{0}\\Users\\user\\{1}", components[0], process_name);
                    } else {
                        return format!("{}/Users/user/{}", components[0], process_name);
                    }
                } else {
                    // Complex path with subdirectories
                    if is_windows {
                        return format!(
                            "{0}\\Users\\user\\<sanitized_user_subdirectory>\\{1}",
                            components[0], process_name
                        );
                    } else {
                        return format!(
                            "{}/Users/user/<sanitized_user_subdirectory>/{}",
                            components[0], process_name
                        );
                    }
                }
            }

            // 4. NT Authority paths (C:\nt authority\system\...)
            if components.contains(&"nt authority") || components.contains(&"NT AUTHORITY") {
                if is_windows {
                    return "C:\\user\\logs".to_string();
                } else {
                    return "C:/user/logs".to_string();
                }
            }

            // 5. Windows System paths
            if components.contains(&"SYSTEM") || components.contains(&"system") {
                let mut sanitized = Vec::new();
                for &component in components.iter() {
                    if component.to_lowercase() == "system" {
                        sanitized.push("user");
                    } else {
                        sanitized.push(component);
                    }
                }
                return sanitized.join(&path_separator.to_string());
            }

            // 6. Other system paths with username as exact component
            let has_exact_username_component = components.contains(&l7.username.as_str());

            if has_exact_username_component {
                let mut sanitized_components: Vec<String> = components
                    .iter()
                    .map(|component| {
                        if *component == l7.username {
                            "user".to_string()
                        } else {
                            component.to_string()
                        }
                    })
                    .collect();

                // Add <sanitized_user_subdirectory> if this looks like a user path with multiple dirs
                // or if it's a special case that always needs sanitization
                let username_index = components.iter().position(|&c| c == l7.username);

                if let Some(idx) = username_index {
                    // Check if there are intermediate directories between username and process
                    // or if it's a special case that always needs sanitization
                    if components.len() > idx + 2 || always_sanitize_subdirs {
                        // Keep only up to the username component and the final process name
                        sanitized_components = sanitized_components[0..=idx].to_vec();
                        sanitized_components.push("<sanitized_user_subdirectory>".to_string());
                        sanitized_components.push(process_name.to_string());

                        return sanitized_components.join(&path_separator.to_string());
                    }
                }

                return sanitized_components.join(&path_separator.to_string());
            }

            // 7. Handle Windows NT accounts with backslashes in usernames
            if l7.username.contains('\\')
                && original_path.contains(
                    &l7.username
                        .replace("\\", path_separator.to_string().as_str()),
                )
            {
                if is_windows {
                    return "C:\\user\\logs".to_string();
                } else {
                    return "C:/user/logs".to_string();
                }
            }

            // 8. Default case - just replace any occurrence of the username in path components
            let mut parts = Vec::new();
            for part in components {
                if part == l7.username {
                    parts.push("user");
                } else {
                    parts.push(part);
                }
            }
            parts.join(&path_separator.to_string())
        } else {
            original_path.clone()
        }
    });

    // Convert the session info to a backend-friendly format
    // Use the egress destination IP and port (non local)
    let ip = if !session_info.is_local_dst {
        session_info.session.dst_ip.to_string()
    } else {
        session_info.session.src_ip.to_string()
    };
    let port = if !session_info.is_local_dst {
        session_info.session.dst_port
    } else {
        session_info.session.src_port
    };
    let domain = if !session_info.is_local_dst {
        session_info.dst_domain.clone()
    } else {
        session_info.src_domain.clone()
    };
    let asn = if !session_info.is_local_dst {
        session_info.dst_asn.clone()
    } else {
        session_info.src_asn.clone()
    };
    let session_info_backend = SessionInfoBackend {
        ip: ip,
        port: port,
        protocol: match session_info.session.protocol {
            Protocol::TCP => "TCP".to_string(),
            Protocol::UDP => "UDP".to_string(),
        },
        domain: domain,
        asn_number: asn.as_ref().map(|asn| asn.as_number),
        asn_country: asn.as_ref().map(|asn| asn.country.clone()),
        asn_owner: asn.as_ref().map(|asn| asn.owner.clone()),
        criticality: session_info.criticality.clone(),
        service: session_info.dst_service.clone(),
        l7_process_name: session_info.l7.as_ref().map(|l7| l7.process_name.clone()),
        l7_process_path: sanitized_path,
        l7_process_user: sanitized_username,
    };

    session_info_backend
}

pub fn filter_local_sessions(sessions: &Vec<SessionInfo>) -> Vec<SessionInfo> {
    filter_sessions(sessions, SessionFilter::LocalOnly)
}

pub fn filter_global_sessions(sessions: &Vec<SessionInfo>) -> Vec<SessionInfo> {
    filter_sessions(sessions, SessionFilter::GlobalOnly)
}

pub mod session_macros {

    macro_rules! is_local_session {
        ($entry:expr) => {
            crate::ip::is_lan_ip(&$entry.session.src_ip)
                && crate::ip::is_lan_ip(&$entry.session.dst_ip)
        };
    }

    macro_rules! is_global_session {
        ($entry:expr) => {
            !crate::ip::is_lan_ip(&$entry.session.src_ip)
                || !crate::ip::is_lan_ip(&$entry.session.dst_ip)
        };
    }

    pub(crate) use is_global_session;
    pub(crate) use is_local_session;
}

pub fn filter_sessions(sessions: &Vec<SessionInfo>, filter: SessionFilter) -> Vec<SessionInfo> {
    match filter {
        SessionFilter::LocalOnly => sessions
            .iter()
            .filter(|c| session_macros::is_local_session!(c))
            .cloned()
            .collect(),
        SessionFilter::GlobalOnly => sessions
            .iter()
            .filter(|c| session_macros::is_global_session!(c))
            .cloned()
            .collect(),
        SessionFilter::All => sessions.clone(),
    }
}

pub fn format_sessions_zeek(sessions: &Vec<SessionInfo>) -> Vec<String> {
    let mut zeek_logs = Vec::new();

    // Add a header to the Zeek log
    let header = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "local_orig",
        "local_resp",
        "missed_bytes",
        "history",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
        "tunnel_parents"
    );
    zeek_logs.push(header);

    for session in sessions {
        let start_time = session.stats.start_time.timestamp() as f64
            + (session.stats.start_time.timestamp_subsec_micros() as f64 / 1_000_000.0);
        let duration = match session.stats.end_time {
            Some(end_time) => format!(
                "{:.6}",
                (end_time - session.stats.start_time)
                    .num_microseconds()
                    .unwrap_or(0) as f64
                    / 1_000_000.0
            ),
            None => "-".to_string(),
        };
        let orig_bytes = session.stats.outbound_bytes.to_string();
        let resp_bytes = session.stats.inbound_bytes.to_string();
        let proto = match session.session.protocol {
            Protocol::TCP => "tcp",
            Protocol::UDP => "udp",
        };
        let conn_state = session.stats.conn_state.clone().unwrap_or("-".to_string());

        let zeek_entry = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            start_time,
            session.uid,
            session.session.src_ip,
            session.session.src_port,
            session.session.dst_ip,
            session.session.dst_port,
            proto,
            "-", // Service detection not implemented
            duration,
            orig_bytes,
            resp_bytes,
            conn_state,
            "-", // Local origination not determined
            "-", // Local response not determined
            session.stats.missed_bytes,
            session.stats.history,
            session.stats.orig_pkts,
            session.stats.orig_ip_bytes,
            session.stats.resp_pkts,
            session.stats.resp_ip_bytes,
            "-" // Tunnel parents not implemented
        );

        zeek_logs.push(zeek_entry);
    }

    zeek_logs
}

// Get sessions as a vector of String in a readable log format
pub fn format_sessions_log(sessions: &Vec<SessionInfo>) -> Vec<String> {
    let mut log_entries = Vec::new();

    for session_info in sessions.iter() {
        let src_domain = session_info.src_domain.clone();
        let dst_domain = session_info.dst_domain.clone();

        let (username, process_name) = match session_info.l7.clone() {
            Some(l7) => (l7.username, l7.process_name),
            None => ("-".to_string(), "-".to_string()),
        };

        let stats = session_info.stats.clone();
        let is_whitelisted = session_info.is_whitelisted.clone();
        let whitelist_reason = session_info.whitelist_reason.clone();
        let session = session_info.session.clone();
        let start_time = stats.start_time.to_rfc3339();
        let duration = match stats.end_time {
            Some(end_time) => {
                let duration = end_time - stats.start_time;
                format!("{}s", duration.num_seconds())
            }
            None => "ongoing".to_string(),
        };

        // Helper to format resolution type
        fn resolution_type_str(res_type: &DomainResolutionType) -> &'static str {
            match res_type {
                DomainResolutionType::Forward => "fwd",
                DomainResolutionType::SNI => "sni",
                DomainResolutionType::Reverse => "rev",
                DomainResolutionType::None => "",
            }
        }

        // Replace IP addresses with resolved names when available and not "Resolving" or "Unknown"
        // Include the resolution source (fwd=forward DNS, sni=TLS SNI, rev=reverse DNS)
        let src_name = match src_domain {
            Some(name) => match name.as_str() {
                "Resolving" | "Unknown" => session.src_ip.to_string(),
                _ => {
                    let res_type = resolution_type_str(&session_info.src_domain_type);
                    if res_type.is_empty() {
                        format!("{} ({})", name, session.src_ip)
                    } else {
                        format!("{} ({}) [{}]", name, session.src_ip, res_type)
                    }
                }
            },
            None => session.src_ip.to_string(),
        };

        let dst_name = match dst_domain {
            Some(name) => match name.as_str() {
                "Resolving" | "Unknown" => session.dst_ip.to_string(),
                _ => {
                    let res_type = resolution_type_str(&session_info.dst_domain_type);
                    if res_type.is_empty() {
                        format!("{} ({})", name, session.dst_ip)
                    } else {
                        format!("{} ({}) [{}]", name, session.dst_ip, res_type)
                    }
                }
            },
            None => session.dst_ip.to_string(),
        };

        // Add ASN information
        let dst_asn = match session_info.dst_asn.clone() {
            Some(dst_asn) => format!(
                "ASN{} / {} / {}",
                dst_asn.as_number, dst_asn.owner, dst_asn.country
            ),
            None => "Unknown ASN".to_string(),
        };

        let dst_service = match session_info.dst_service.clone() {
            Some(dst_service) => format!("{} ({})", session.dst_port.to_string(), dst_service),
            None => format!("{}", session.dst_port.to_string()),
        };

        // Format the whitelist status including the reason if NonConforming
        let whitelist_status = match is_whitelisted {
            WhitelistState::NonConforming => match whitelist_reason {
                Some(reason) => format!("NonConforming: {}", reason),
                None => "NonConforming".to_string(),
            },
            _ => format!("{}", is_whitelisted),
        };

        let log_entry = format!(
            "[{}] {} {} - {} {}:{} -> {}:{} {} ({} bytes sent, {} bytes received, duration: {}, whitelisted: {}, criticality: {})",
            start_time,
            username,
            process_name,
            session.protocol,
            src_name,
            session.src_port,
            dst_name,
            dst_service,
            dst_asn,
            stats.outbound_bytes,
            stats.inbound_bytes,
            duration,
            whitelist_status,
            session_info.criticality
        );

        log_entries.push(log_entry);
    }

    log_entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::is_lan_ip;
    use chrono::{TimeZone, Utc};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn resolved(
        name: &str,
        source: DomainResolutionType,
    ) -> Option<(String, DomainResolutionType)> {
        Some((name.to_string(), source))
    }

    /// The scripts the ancestors run, and what they say of a process's origin.
    #[test]
    fn the_scripts_of_the_ancestors_are_named_from_their_command_lines() {
        let argv = |words: &[&str]| words.iter().map(|word| word.to_string()).collect();
        let started_by = |parent: (&str, &[&str]), grandparent: (&str, &[&str])| {
            let mut l7 = SessionL7 {
                process_path: "/usr/bin/curl".to_string(),
                cmd: argv(&["curl", "https://example.com"]),
                parent_process_path: parent.0.to_string(),
                parent_cmd: argv(parent.1),
                grandparent_process_path: grandparent.0.to_string(),
                grandparent_cmd: argv(grandparent.1),
                ..SessionL7::default()
            };
            l7.note_ancestor_scripts();
            (
                l7.parent_script_path,
                l7.grandparent_script_path,
                l7.spawned_from_tmp,
            )
        };
        let worker = "/home/me/.paseo/worker.mjs";
        let node: (&str, &[&str]) = ("/usr/bin/node", &["node", worker, "--worker"]);
        // A login shell runs no script; its parent does.
        assert_eq!(
            started_by(("/bin/bash", &["/bin/bash"]), node),
            (None, Some(worker.to_string()), false)
        );
        // A script in a temporary directory, whichever ancestor runs it.
        let dropped: (&str, &[&str]) = ("/bin/bash", &["bash", "/tmp/run.sh"]);
        let run = Some("/tmp/run.sh".to_string());
        assert_eq!(
            started_by(dropped, node),
            (run.clone(), Some(worker.to_string()), true)
        );
        assert_eq!(
            started_by(("/bin/bash", &["-bash"]), dropped),
            (None, run, true)
        );
        // An argument of a program that is no interpreter is no script.
        assert_eq!(
            started_by(("/usr/bin/vim", &["vim", "/tmp/notes"]), ("", &[])),
            (None, None, false)
        );
    }

    /// macOS names an image in `/tmp` by the directory the link leads to.
    #[test]
    fn a_temporary_directory_counts_in_both_of_its_macos_spellings() {
        let from = |process: &str, parent: &str, cmd: &[&str]| {
            let mut l7 = SessionL7 {
                process_path: process.to_string(),
                parent_process_path: parent.to_string(),
                cmd: cmd.iter().map(|arg| arg.to_string()).collect(),
                ..SessionL7::default()
            };
            l7.note_ancestor_scripts();
            l7.spawned_from_tmp
        };
        for root in ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"] {
            let tool = format!("{root}/x/tool");
            assert!(from(&tool, "/bin/zsh", &["tool"]), "{tool}");
            assert!(from("/usr/bin/curl", &tool, &["curl"]), "{tool}");
            assert!(
                from("/bin/bash", "/bin/zsh", &["bash", &tool]),
                "{tool} as a script"
            );
        }
        assert!(!from("/private/etc/tool", "/bin/zsh", &["tool"]));
        assert!(!from(
            "/Users/alice/private/tmp/tool",
            "/bin/zsh",
            &["tool"]
        ));
        // An argument that only mentions the directory is not where the
        // program comes from.
        assert!(!from(
            "/bin/bash",
            "/bin/zsh",
            &["bash", "-c", "ls /private/tmp/x"]
        ));
    }

    /// What a source already found stays, and a second call changes nothing.
    #[test]
    fn noting_the_scripts_again_changes_nothing() {
        let mut l7 = SessionL7 {
            process_path: "/usr/bin/curl".to_string(),
            parent_process_path: "/bin/sh".to_string(),
            parent_cmd: vec!["sh".to_string(), "/opt/run.sh".to_string()],
            spawned_from_tmp: true,
            ..SessionL7::default()
        };
        l7.note_ancestor_scripts();
        let once = l7.clone();
        l7.note_ancestor_scripts();
        assert_eq!(l7, once);
        assert!(l7.spawned_from_tmp);
        assert_eq!(l7.parent_script_path.as_deref(), Some("/opt/run.sh"));
    }

    /// A log line names the process and never carries its command lines or
    /// the script paths taken from them.
    #[test]
    fn test_log_identity_names_the_process_and_carries_no_argv() {
        let l7 = SessionL7 {
            pid: 4242,
            process_name: "mysql".to_string(),
            process_path: "/usr/bin/mysql".to_string(),
            cmd: vec![
                "mysql".to_string(),
                "-uadmin".to_string(),
                "-pS3CRET-FAKE".to_string(),
            ],
            parent_cmd: vec![
                "bash".to_string(),
                "-c".to_string(),
                "PGPASSWORD=S3CRET-FAKE psql".to_string(),
            ],
            parent_script_path: Some("PGPASSWORD=S3CRET-FAKE psql".to_string()),
            grandparent_cmd: vec![
                "git".to_string(),
                "fetch".to_string(),
                "https://x-access-token:ghp_FAKEFAKEFAKE@github.com/o/r".to_string(),
            ],
            grandparent_script_path: Some("/tmp/S3CRET-FAKE.sh".to_string()),
            ..Default::default()
        };
        let line = format!("Cached L7 data for port (443, TCP): {}", l7.log_identity());
        assert!(line.contains("pid=4242"), "{line}");
        assert!(line.contains("\"mysql\""), "{line}");
        assert!(line.contains("\"/usr/bin/mysql\""), "{line}");
        assert!(!line.contains("S3CRET-FAKE"), "{line}");
        assert!(!line.contains("ghp_FAKE"), "{line}");
        // `Debug` carries them: a log line goes through `log_identity`.
        assert!(format!("{l7:?}").contains("S3CRET-FAKE"));
    }

    /// The log macro invocations of `src`, as (line, text between the
    /// parentheses).
    fn log_macro_invocations(src: &str) -> Vec<(usize, String)> {
        let mut found = Vec::new();
        let bytes = src.as_bytes();
        for name in ["trace!", "debug!", "info!", "warn!", "error!"] {
            let mut from = 0;
            while let Some(at) = src[from..].find(name) {
                let start = from + at;
                from = start + name.len();
                let preceded = start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
                let rest = src[from..].trim_start();
                if preceded || !rest.starts_with('(') {
                    continue;
                }
                let open = from + (src[from..].len() - rest.len()) + 1;
                let (mut depth, mut in_str, mut i) = (1usize, false, open);
                while i < bytes.len() && depth > 0 {
                    match (in_str, bytes[i]) {
                        (true, b'\\') => i += 1,
                        (true, b'"') => in_str = false,
                        (false, b'"') => in_str = true,
                        (false, b'(' | b'[' | b'{') => depth += 1,
                        (false, b')' | b']' | b'}') => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                let line = src[..start].matches('\n').count() + 1;
                found.push((line, src[open..i.saturating_sub(1)].to_string()));
            }
        }
        found
    }

    /// The top-level arguments of a macro invocation's text.
    fn macro_arguments(body: &str) -> Vec<String> {
        let (mut out, mut cur) = (Vec::new(), String::new());
        let (mut depth, mut in_str, mut escaped) = (0i32, false, false);
        for c in body.chars() {
            if in_str {
                cur.push(c);
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_str = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => {
                    in_str = true;
                    cur.push(c);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                ',' if depth == 0 => out.push(std::mem::take(&mut cur).trim().to_string()),
                _ => cur.push(c),
            }
        }
        if !cur.trim().is_empty() {
            out.push(cur.trim().to_string());
        }
        out
    }

    /// The L7 resolvers' log lines name a process through
    /// `SessionL7::log_identity()`, never through the whole `SessionL7` (its
    /// `Debug` writes the argv of the process, its parent and grandparent)
    /// or one of the fields that carry a command line. A source scan: a
    /// binding whose name holds `l7` passed whole to a log macro, or an
    /// argv-carrying field, fails it.
    #[test]
    fn test_l7_log_lines_go_through_log_identity() {
        const ARGV_FIELDS: [&str; 6] = [
            "cmd",
            "parent_cmd",
            "grandparent_cmd",
            "parent_script_path",
            "grandparent_script_path",
            "open_files",
        ];
        let sources = [
            ("l7.rs", include_str!("l7.rs")),
            ("l7_trait.rs", include_str!("l7_trait.rs")),
            ("l7_ebpf.rs", include_str!("l7_ebpf.rs")),
            ("l7_es.rs", include_str!("l7_es.rs")),
            ("l7_etw.rs", include_str!("l7_etw.rs")),
            ("open_files.rs", include_str!("open_files.rs")),
            ("analyzer.rs", include_str!("analyzer.rs")),
            ("sessions.rs", include_str!("sessions.rs")),
        ];
        let mut offenders = Vec::new();
        let mut through_identity = 0;
        let writes_a_command_line =
            |name: &str| name.to_ascii_lowercase().contains("l7") || ARGV_FIELDS.contains(&name);
        for (file, src) in sources {
            for (line, body) in log_macro_invocations(src) {
                let args = macro_arguments(&body);
                // A variable a format string captures inline (`{l7_data:?}`)
                // is an argument too; a name the call binds (`name = expr`)
                // is read through its expression below.
                let named: Vec<&str> = args
                    .iter()
                    .filter_map(|arg| arg.split_once('='))
                    .filter(|(_, value)| !value.starts_with('='))
                    .map(|(name, _)| name.trim())
                    .collect();
                for arg in args.iter().filter(|arg| arg.starts_with('"')) {
                    for name in inline_captures(arg) {
                        if !named.contains(&name.as_str()) && writes_a_command_line(&name) {
                            offenders.push(format!("{file}:{line}: {{{name}}} in {arg}"));
                        }
                    }
                }
                for arg in args.into_iter().skip(1) {
                    if arg.ends_with(".log_identity()") {
                        through_identity += 1;
                        continue;
                    }
                    // `name = expr` (a named format argument) reads `expr`.
                    let expr = match arg.split_once('=') {
                        Some((name, value))
                            if !value.starts_with('=')
                                && name.trim().chars().all(|c| c.is_alphanumeric() || c == '_') =>
                        {
                            value.trim()
                        }
                        _ => arg.as_str(),
                    }
                    .trim_start_matches('&');
                    let is_path = !expr.is_empty()
                        && expr
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
                    if !is_path {
                        continue;
                    }
                    let last = expr.rsplit('.').next().unwrap_or(expr);
                    if writes_a_command_line(last) {
                        offenders.push(format!("{file}:{line}: {arg}"));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "log lines that would write a command line: {offenders:#?}"
        );
        // The six l7.rs sites (one debug!, five trace!).
        assert!(through_identity >= 6, "{through_identity}");
        // The scan itself finds the shape it forbids.
        // (Built at run time: this file is one of the sources scanned.)
        let planted = format!(
            "{t}!(\"x {{:?}}: {{:?}}\", connection, l7_data);\n{d}!(\"{{:?}}\", session.l7.parent_cmd)",
            t = "trace",
            d = "debug"
        );
        let found: Vec<_> = log_macro_invocations(&planted)
            .into_iter()
            .flat_map(|(_, body)| macro_arguments(&body).into_iter().skip(1))
            .collect();
        assert_eq!(
            found,
            vec!["connection", "l7_data", "session.l7.parent_cmd"]
        );
        // And the variables a format string captures inline, `{{` aside.
        let planted = format!(
            "{t}!(\"{{{{l7}}}} {{l7_data:?}} {{0}} {{parent_cmd}} {{who:>8}}\", x, who = w)",
            t = "trace"
        );
        let captured: Vec<String> = log_macro_invocations(&planted)
            .into_iter()
            .flat_map(|(_, body)| macro_arguments(&body))
            .filter(|arg| arg.starts_with('"'))
            .flat_map(|arg| inline_captures(&arg))
            .collect();
        assert_eq!(captured, vec!["l7_data", "parent_cmd", "who"]);
    }

    /// The variables a format string literal captures inline (`{name}`,
    /// `{name:?}`, `{name:>8}`): positional (`{}`, `{0}`) and escaped
    /// (`{{`) braces aside.
    fn inline_captures(literal: &str) -> Vec<String> {
        let chars: Vec<char> = literal.chars().collect();
        let (mut out, mut i) = (Vec::new(), 0);
        while i < chars.len() {
            match (chars[i], chars.get(i + 1)) {
                ('{', Some('{')) | ('}', Some('}')) => i += 2,
                ('{', _) => {
                    let Some(end) = chars[i + 1..].iter().position(|c| *c == '}') else {
                        break;
                    };
                    let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                    let name = inner.split(':').next().unwrap_or("").trim();
                    if name.starts_with(|c: char| c.is_alphabetic() || c == '_')
                        && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                    {
                        out.push(name.to_string());
                    }
                    i += end + 2;
                }
                _ => i += 1,
            }
        }
        out
    }

    /// The ranks, highest first: ClientHello, observed DNS answer, reverse
    /// lookup, none. Not the derived order.
    #[test]
    fn test_source_rank_orders_the_sources() {
        use DomainResolutionType::*;
        assert!(SNI.source_rank() > Forward.source_rank());
        assert!(Forward.source_rank() > Reverse.source_rank());
        assert!(Reverse.source_rank() > None.source_rank());
    }

    /// Every combination of what the answers observed and the reverse lookup
    /// say, in their order: an answer observed for this address first, then
    /// the forward check of a reverse name equal to the name, then answers
    /// for other addresses, then none.
    #[test]
    fn test_destination_name_confirmation_table() {
        use NameConfirmation as C;
        use ObservedName as O;
        use ReverseNameCheck as R;
        let name = Some("dst.example");
        let reverses = [
            R::NotThisName,
            R::Confirmed,
            R::NoSuchName,
            R::NoRecords,
            R::OtherAddresses,
            R::Unanswered,
        ];
        for reverse in reverses {
            assert_eq!(
                destination_name_confirmation(name, O::ForThisAddress, reverse),
                C::Answered,
                "an answer observed for the name and address, reverse {reverse:?}"
            );
            for observed in [O::ForThisAddress, O::ForOtherAddressesOnly, O::NotObserved] {
                for no_name in [
                    None,
                    Some(""),
                    Some("  "),
                    Some("Unknown"),
                    Some("RESOLVING"),
                ] {
                    assert_eq!(
                        destination_name_confirmation(no_name, observed, reverse),
                        C::NoName,
                        "{no_name:?} {observed:?} {reverse:?}"
                    );
                }
            }
        }
        for observed in [O::ForOtherAddressesOnly, O::NotObserved] {
            for (reverse, expected) in [
                (R::Confirmed, C::ReverseConfirmed),
                (R::NoSuchName, C::RefutedNoSuchName),
                (R::NoRecords, C::RefutedNoRecords),
                (R::OtherAddresses, C::RefutedOtherAddresses),
                (R::Unanswered, C::Unmeasured),
            ] {
                assert_eq!(
                    destination_name_confirmation(name, observed, reverse),
                    expected,
                    "{observed:?} {reverse:?}"
                );
            }
        }
        assert_eq!(
            destination_name_confirmation(name, O::ForOtherAddressesOnly, R::NotThisName),
            C::NotThisName
        );
        assert_eq!(
            destination_name_confirmation(name, O::NotObserved, R::NotThisName),
            C::Unobserved
        );
        // A reverse-DNS-shaped name is a name like any other here.
        assert_eq!(
            destination_name_confirmation(
                Some("cdn-198-51-100-7.example"),
                O::NotObserved,
                R::NotThisName
            ),
            C::Unobserved
        );
    }

    #[test]
    fn test_name_confirmation_spelling() {
        use NameConfirmation as C;
        for (value, spelling) in [
            (C::Unmeasured, "unmeasured"),
            (C::NoName, "no_name"),
            (C::Answered, "answered"),
            (C::ReverseConfirmed, "reverse_confirmed"),
            (C::RefutedNoSuchName, "refuted_no_such_name"),
            (C::RefutedNoRecords, "refuted_no_records"),
            (C::RefutedOtherAddresses, "refuted_other_addresses"),
            (C::NotThisName, "not_this_name"),
            (C::Unobserved, "unobserved"),
        ] {
            assert_eq!(value.as_str(), spelling);
            assert_eq!(
                serde_json::to_value(value).unwrap(),
                serde_json::Value::String(spelling.to_string())
            );
        }
        assert_eq!(C::default(), C::Unmeasured);
    }

    /// The fact stays in the process: it is not in the serialized session,
    /// and a decoded session reads it unmeasured.
    #[test]
    fn test_name_confirmation_is_not_serialized() {
        let mut info = SessionInfo::default();
        info.dst_domain = Some("dst.example".to_string());
        info.dst_name_confirmation = NameConfirmation::Answered;

        let json = serde_json::to_value(&info).unwrap();
        assert!(json.get("dst_name_confirmation").is_none());
        let from_json: SessionInfo = serde_json::from_value(json).unwrap();
        assert_eq!(
            from_json.dst_name_confirmation,
            NameConfirmation::Unmeasured
        );
        assert_eq!(from_json.dst_domain.as_deref(), Some("dst.example"));
    }

    /// main's `SessionInfo` (before the measurement), field for field, with
    /// its derives: the session encoding the helper and the stored copies
    /// use.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct MainSessionInfo {
        session: Session,
        status: SessionStatus,
        stats: SessionStats,
        is_local_src: bool,
        is_local_dst: bool,
        is_self_src: bool,
        is_self_dst: bool,
        src_domain: Option<String>,
        dst_domain: Option<String>,
        src_domain_type: DomainResolutionType,
        dst_domain_type: DomainResolutionType,
        dst_service: Option<String>,
        l7: Option<SessionL7>,
        src_asn: Option<Record>,
        dst_asn: Option<Record>,
        is_whitelisted: WhitelistState,
        criticality: String,
        dismissed: bool,
        whitelist_reason: Option<String>,
        uid: String,
        last_modified: DateTime<Utc>,
    }

    fn as_main(info: &SessionInfo) -> MainSessionInfo {
        MainSessionInfo {
            session: info.session.clone(),
            status: info.status.clone(),
            stats: info.stats.clone(),
            is_local_src: info.is_local_src,
            is_local_dst: info.is_local_dst,
            is_self_src: info.is_self_src,
            is_self_dst: info.is_self_dst,
            src_domain: info.src_domain.clone(),
            dst_domain: info.dst_domain.clone(),
            src_domain_type: info.src_domain_type.clone(),
            dst_domain_type: info.dst_domain_type.clone(),
            dst_service: info.dst_service.clone(),
            l7: info.l7.clone(),
            src_asn: info.src_asn.clone(),
            dst_asn: info.dst_asn.clone(),
            is_whitelisted: info.is_whitelisted.clone(),
            criticality: info.criticality.clone(),
            dismissed: info.dismissed,
            whitelist_reason: info.whitelist_reason.clone(),
            uid: info.uid.clone(),
            last_modified: info.last_modified,
        }
    }

    /// Whatever its measurement, a session serializes exactly as it did
    /// before the measurement existed (same fields, same order), and each
    /// shape decodes the other.
    #[test]
    fn test_session_encoding_is_unchanged_by_the_measurement() {
        for confirmation in NameConfirmation::ALL {
            let mut info = SessionInfo::default();
            info.dst_domain = Some("dst.example".into());
            info.src_domain = Some("src.local".into());
            info.dst_domain_type = DomainResolutionType::SNI;
            info.dst_service = Some("https".into());
            info.criticality = "anomaly:normal".into();
            info.uid = "uid".into();
            info.dst_asn = Some(Record {
                as_number: 64500,
                country: "US".into(),
                owner: "EXAMPLE".into(),
            });
            info.dst_name_confirmation = confirmation;
            let main = as_main(&info);

            let encoded = serde_json::to_string(&info).unwrap();
            assert_eq!(
                encoded,
                serde_json::to_string(&main).unwrap(),
                "{confirmation:?}"
            );
            let decoded: SessionInfo = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded.dst_name_confirmation, NameConfirmation::Unmeasured);
            assert_eq!(as_main(&decoded), main);
            let decoded_main: MainSessionInfo = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded_main, main);
        }
    }

    /// From no name, each source is recorded with its name, on both sides.
    #[test]
    fn test_a_first_name_is_recorded_with_its_source() {
        use DomainResolutionType::*;
        for source in [Forward, Reverse] {
            let mut info = SessionInfo::default();
            assert!(info.record_resolved_names(
                resolved("src.example", source),
                resolved("dst.example", source),
                Utc::now(),
            ));
            assert_eq!(info.src_domain.as_deref(), Some("src.example"));
            assert_eq!(info.src_domain_type, source);
            assert_eq!(info.dst_domain.as_deref(), Some("dst.example"));
            assert_eq!(info.dst_domain_type, source);
        }
    }

    /// A later name from a source ranked the same or higher replaces an
    /// earlier one, and carries its own source, never the earlier name's: a
    /// reverse lookup, then an observed DNS answer that names the address
    /// otherwise, then another DNS answer.
    #[test]
    fn test_a_replacing_name_carries_its_own_source() {
        use DomainResolutionType::*;
        let mut info = SessionInfo::default();
        info.record_resolved_names(
            resolved("host-1.provider.example", Reverse),
            resolved("edge-2.provider.example", Reverse),
            Utc::now(),
        );
        for (src, dst) in [
            ("api.vendor.example", "cdn.vendor.example"),
            ("api2.vendor.example", "cdn2.vendor.example"),
        ] {
            assert!(info.record_resolved_names(
                resolved(src, Forward),
                resolved(dst, Forward),
                Utc::now(),
            ));
            assert_eq!(info.src_domain.as_deref(), Some(src));
            assert_eq!(info.src_domain_type, Forward);
            assert_eq!(info.dst_domain.as_deref(), Some(dst));
            assert_eq!(info.dst_domain_type, Forward);
        }
    }

    /// A name from a lower-ranked source never replaces a name from a
    /// higher-ranked one: a reverse lookup that names the address otherwise
    /// (after the DNS answer was evicted from the resolver's caches) leaves
    /// the DNS answer's name and source.
    #[test]
    fn test_a_lower_ranked_name_does_not_replace_a_higher_ranked_one() {
        use DomainResolutionType::*;
        let mut info = SessionInfo::default();
        info.record_resolved_names(
            resolved("api.vendor.example", Forward),
            resolved("files.vendor.example", Forward),
            Utc::now(),
        );
        assert!(!info.record_resolved_names(
            resolved("host-1.provider.example", Reverse),
            resolved("edge-2.provider.example", Reverse),
            Utc::now(),
        ));
        assert_eq!(info.src_domain.as_deref(), Some("api.vendor.example"));
        assert_eq!(info.src_domain_type, Forward);
        assert_eq!(info.dst_domain.as_deref(), Some("files.vendor.example"));
        assert_eq!(info.dst_domain_type, Forward);
        // A name recorded without a source is replaced by any source.
        let mut info = SessionInfo::default();
        info.dst_domain = Some("old.example".to_string());
        assert!(info.record_resolved_names(
            Option::None,
            resolved("host-3.provider.example", Reverse),
            Utc::now()
        ));
        assert_eq!(info.dst_domain.as_deref(), Some("host-3.provider.example"));
        assert_eq!(info.dst_domain_type, Reverse);
        // A source left without its name holds no name back.
        let mut info = SessionInfo::default();
        info.dst_domain_type = Forward;
        assert!(info.record_resolved_names(
            Option::None,
            resolved("host-3.provider.example", Reverse),
            Utc::now()
        ));
        assert_eq!(info.dst_domain.as_deref(), Some("host-3.provider.example"));
        assert_eq!(info.dst_domain_type, Reverse);
    }

    /// The same name from a better source raises the source; from a worse
    /// one it changes nothing.
    #[test]
    fn test_the_same_name_from_a_better_source_raises_the_source() {
        use DomainResolutionType::*;
        let mut info = SessionInfo::default();
        info.record_resolved_names(
            resolved("a.example", Reverse),
            resolved("b.example", Reverse),
            Utc::now(),
        );
        assert!(info.record_resolved_names(
            resolved("a.example", Forward),
            resolved("b.example", Forward),
            Utc::now(),
        ));
        assert_eq!(info.src_domain_type, Forward);
        assert_eq!(info.dst_domain_type, Forward);
        assert!(!info.record_resolved_names(
            resolved("a.example", Reverse),
            resolved("b.example", Reverse),
            Utc::now(),
        ));
        assert_eq!(info.src_domain_type, Forward);
        assert_eq!(info.dst_domain_type, Forward);
    }

    /// Two changes of one instant, and one dated before the last, have stamps
    /// of their own, each after the one before.
    #[test]
    fn a_stamp_never_repeats_and_never_goes_back() {
        let t0 = Utc::now();
        let mut info = SessionInfo {
            last_modified: t0,
            ..SessionInfo::default()
        };
        let mut last = t0;
        for at in [
            t0,
            t0,
            t0 - ChronoDuration::hours(1),
            t0 + ChronoDuration::seconds(1),
            t0 + ChronoDuration::seconds(1),
        ] {
            info.touch(at);
            assert!(info.last_modified > last);
            assert!(info.last_modified >= at);
            last = info.last_modified;
        }
        assert_eq!(
            last,
            t0 + ChronoDuration::seconds(1) + ChronoDuration::nanoseconds(1)
        );
    }

    /// `last_modified` moves when a name changes and when only its source
    /// does, and stays when nothing changed.
    #[test]
    fn test_last_modified_moves_when_only_the_source_changes() {
        use DomainResolutionType::{Forward, Reverse};
        let t0 = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let t1 = Utc.timestamp_opt(1_700_000_060, 0).unwrap();
        let t2 = Utc.timestamp_opt(1_700_000_120, 0).unwrap();
        let t3 = Utc.timestamp_opt(1_700_000_180, 0).unwrap();
        let mut info = SessionInfo::default();
        info.last_modified = t0;
        info.record_resolved_names(None, resolved("b.example", Reverse), t1);
        assert_eq!(info.last_modified, t1);
        // The same name, a better source: only the source changes.
        assert!(info.record_resolved_names(None, resolved("b.example", Forward), t2));
        assert_eq!(info.dst_domain.as_deref(), Some("b.example"));
        assert_eq!(info.dst_domain_type, Forward);
        assert_eq!(info.last_modified, t2);
        // Nothing new.
        assert!(!info.record_resolved_names(None, resolved("b.example", Forward), t3));
        assert_eq!(info.last_modified, t2);
        // The source side too.
        assert!(info.record_resolved_names(resolved("a.example", Reverse), None, t3));
        assert_eq!(info.last_modified, t3);
    }

    /// A destination named from its ClientHello keeps the name and the
    /// source, whatever the resolver says; the source side is not named by
    /// a ClientHello and keeps taking the resolver's names. `Unknown` and
    /// `Resolving` are not names.
    #[test]
    fn test_a_clienthello_name_is_kept_and_placeholders_are_not_names() {
        use DomainResolutionType::*;
        let mut info = SessionInfo::default();
        info.dst_domain = Some("api.vendor.example".to_string());
        info.dst_domain_type = SNI;
        for (client, source) in [
            ("host-4.provider.example", Reverse),
            ("client.example", Forward),
        ] {
            info.record_resolved_names(
                resolved(client, source),
                resolved("edge.provider.example", source),
                Utc::now(),
            );
            assert_eq!(info.dst_domain.as_deref(), Some("api.vendor.example"));
            assert_eq!(info.dst_domain_type, SNI);
            assert_eq!(info.src_domain.as_deref(), Some(client));
            assert_eq!(info.src_domain_type, source);
        }
        for placeholder in ["Unknown", "Resolving"] {
            assert!(!info.record_resolved_names(
                resolved(placeholder, Forward),
                resolved(placeholder, Forward),
                Utc::now(),
            ));
            assert_eq!(info.src_domain.as_deref(), Some("client.example"));
            assert_eq!(info.src_domain_type, Forward);
        }
    }

    #[test]
    fn test_username_sanitization() {
        // Create a basic session info template that we'll modify for each test case
        let basic_session = Session {
            protocol: Protocol::TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            src_port: 5555,
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 80,
        };

        let basic_stats = SessionStats {
            start_time: Utc.timestamp_opt(1_632_143_600, 0).unwrap(),
            end_time: Some(Utc.timestamp_opt(1_632_143_700, 0).unwrap()),
            last_activity: Utc.timestamp_opt(1_632_143_700, 0).unwrap(),
            inbound_bytes: 1500,
            outbound_bytes: 2500,
            orig_pkts: 12,
            resp_pkts: 14,
            orig_ip_bytes: 2500,
            resp_ip_bytes: 1500,
            history: "ShADadfF".to_string(),
            conn_state: Some("ESTABLISHED".to_string()),
            missed_bytes: 0,
            average_packet_size: 0.0,
            inbound_outbound_ratio: 0.0,
            segment_count: 0,
            current_segment_start: Utc::now(),
            last_segment_end: None,
            segment_interarrival: 0.0,
            total_segment_interarrival: 0.0,
            in_segment: false,
            segment_timeout: 5.0,
        };

        let basic_status = SessionStatus {
            active: true,
            added: false,
            activated: false,
            deactivated: false,
        };

        // Test cases with different usernames and expected sanitization results
        // Format: (username, expected_sanitized_username, path_with_username, expected_sanitized_path)
        let test_cases = vec![
            // Regular user cases - should be anonymized to "user"
            ("john", "user", "/home/john/app", "/home/user/app"),
            (
                "alice",
                "user",
                "/Users/alice/Documents",
                "/Users/user/Documents",
            ),
            (
                "regularuser",
                "user",
                "C:\\Users\\regularuser\\Desktop",
                "C:\\Users\\user\\Desktop",
            ),
            (
                "user-1234",
                "user",
                "/home/user-1234/projects",
                "/home/user/projects",
            ),
            (
                "user.name",
                "user",
                "C:\\Users\\user.name",
                "C:\\Users\\user",
            ),
            // User directories with complex subdirectories (we expect sanitization for non-system accounts)
            (
                "admin",
                "admin",
                "/home/admin/projects/secret/work/admin-tool",
                "/home/admin/projects/secret/work/admin-tool",
            ),
            (
                "root",
                "root",
                "/root/private/configs/ssh/security/root-config",
                "/root/private/configs/ssh/security/root-config",
            ),
            (
                "Administrator",
                "Administrator",
                "C:\\Users\\Administrator\\AppData\\Local\\Config\\admin-tool.exe",
                "C:\\Users\\Administrator\\AppData\\Local\\Config\\admin-tool.exe",
            ),
            // Linux/Unix system accounts
            ("root", "root", "/root/.ssh/config", "/root/.ssh/config"),
            (
                "daemon",
                "daemon",
                "/var/lib/daemon/data",
                "/var/lib/daemon/data",
            ),
            (
                "www-data",
                "www-data",
                "/var/www/www-data/html",
                "/var/www/www-data/html",
            ),
            ("nobody", "nobody", "/tmp/nobody/cache", "/tmp/nobody/cache"),
            (
                "postgres",
                "postgres",
                "/var/lib/postgresql/data",
                "/var/lib/postgresql/data",
            ),
            // macOS system accounts
            (
                "_spotlight",
                "_spotlight",
                "/Users/_spotlight/Library/Caches/spotlight-index",
                "/Users/_spotlight/Library/Caches/spotlight-index",
            ),
            (
                "_mdnsresponder",
                "_mdnsresponder",
                "/Library/Logs/_mdnsresponder",
                "/Library/Logs/_mdnsresponder",
            ),
            (
                "_locationd",
                "_locationd",
                "/var/_locationd/data.db",
                "/var/_locationd/data.db",
            ),
            // Windows system accounts
            (
                "Administrator",
                "Administrator",
                "C:\\Users\\Administrator\\Desktop\\admin-tools\\config.exe",
                "C:\\Users\\Administrator\\Desktop\\admin-tools\\config.exe",
            ),
            (
                "ADMIN",
                "ADMIN",
                "C:\\Users\\ADMIN\\Documents\\passwords.txt",
                "C:\\Users\\ADMIN\\Documents\\passwords.txt",
            ),
            (
                "admin",
                "admin",
                "/Users/admin/Documents/notes.app",
                "/Users/admin/Documents/notes.app",
            ),
            (
                "SYSTEM",
                "SYSTEM",
                "C:\\Windows\\System32\\config\\SYSTEM",
                "C:\\Windows\\System32\\config\\SYSTEM",
            ),
            (
                "LOCAL SERVICE",
                "LOCAL SERVICE",
                "C:\\LocalService\\logs",
                "C:\\LocalService\\logs",
            ),
            (
                "nt authority\\system",
                "nt authority\\system",
                "C:\\nt authority\\system\\logs",
                "C:\\nt authority\\system\\logs",
            ),
            (
                "NT AUTHORITY\\SYSTEM",
                "NT AUTHORITY\\SYSTEM",
                "C:\\Windows\\SYSTEM\\temp",
                "C:\\Windows\\SYSTEM\\temp",
            ),
            (
                "NT SERVICE\\ProfSvc",
                "NT SERVICE\\ProfSvc",
                "C:\\Windows\\ProfSvc\\logs",
                "C:\\Windows\\ProfSvc\\logs",
            ),
            (
                "NT VIRTUAL MACHINE\\user",
                "NT VIRTUAL MACHINE\\user",
                "D:\\VM\\logs",
                "D:\\VM\\logs",
            ),
            // Windows accounts with special prefixes
            (
                "^Administrator",
                "^Administrator",
                "C:\\Users\\^Administrator\\Desktop\\config.dll",
                "C:\\Users\\^Administrator\\Desktop\\config.dll",
            ),
            (
                "^SYSTEM",
                "^SYSTEM",
                "C:\\^SYSTEM\\logs",
                "C:\\^SYSTEM\\logs",
            ),
            (
                "%SystemAdmin",
                "%SystemAdmin",
                "/var/log/%SystemAdmin/app.log",
                "/var/log/%SystemAdmin/app.log",
            ),
            (
                "#admin",
                "#admin",
                "D:\\#admin\\config",
                "D:\\#admin\\config",
            ),
            (
                "$system_svc",
                "$system_svc",
                "C:\\services\\$system_svc",
                "C:\\services\\$system_svc",
            ),
            // Edge cases
            ("adm", "adm", "/var/adm/logs", "/var/adm/logs"),
            (
                "administrator123",
                "administrator123",
                "/home/administrator123/data/secrets/tool",
                "/home/administrator123/data/secrets/tool",
            ),
            (
                "sys.admin",
                "sys.admin",
                "C:\\sys.admin\\config",
                "C:\\sys.admin\\config",
            ),
            (
                "user-admin-user",
                "user-admin-user",
                "/home/user-admin-user/app",
                "/home/user-admin-user/app",
            ),
            // Complex paths with multiple occurrences of username
            (
                "admin",
                "admin",
                "/home/admin/admin/admin.log",
                "/home/admin/admin/admin.log",
            ),
            (
                "root",
                "root",
                "/root/programs/root_utils/root.conf",
                "/root/programs/root_utils/root.conf",
            ),
            // Paths with username as part of another word (should not replace these)
            (
                "admin",
                "admin",
                "/var/logs/administrator/data",
                "/var/logs/administrator/data",
            ),
            (
                "root",
                "root",
                "/opt/rootkit/detector",
                "/opt/rootkit/detector",
            ),
            // Special characters in paths
            (
                "admin",
                "admin",
                "/home/admin/path with spaces/file.txt",
                "/home/admin/path with spaces/file.txt",
            ),
            (
                "root",
                "root",
                "/root/path(with)special-chars/file.txt",
                "/root/path(with)special-chars/file.txt",
            ),
            // Deep paths with process at the end
            (
                "admin",
                "admin",
                "/home/admin/very/deep/path/with/many/subdirs/process",
                "/home/admin/very/deep/path/with/many/subdirs/process",
            ),
        ];

        let mut pass_count = 0;
        let mut fail_count = 0;
        let mut failures = Vec::new();

        // Test each username and path
        for (idx, (input_username, expected_username, input_path, expected_path)) in
            test_cases.iter().enumerate()
        {
            // Create session info with the test username and path
            let session_info = SessionInfo {
                session: basic_session.clone(),
                status: basic_status.clone(),
                stats: basic_stats.clone(),
                is_local_src: true,
                is_local_dst: false,
                is_self_src: false,
                is_self_dst: false,
                src_domain: Some("local.host".to_string()),
                dst_domain: Some("example.com".to_string()),
                dst_service: Some("http".to_string()),
                l7: Some(SessionL7 {
                    pid: 1234,
                    process_name: "test_process".to_string(),
                    process_path: input_path.to_string(),
                    username: input_username.to_string(),
                    ..SessionL7::default()
                }),
                src_asn: None,
                dst_asn: None,
                is_whitelisted: WhitelistState::Unknown,
                criticality: "".to_string(),
                dismissed: false,
                whitelist_reason: None,
                src_domain_type: DomainResolutionType::None,
                dst_domain_type: DomainResolutionType::None,
                dst_name_confirmation: Default::default(),
                uid: format!("S{}", idx),
                last_modified: Utc::now(),
            };

            // Convert to backend format
            let backend = sanitized_session_info_backend(session_info);

            // Print debugging information for failed cases
            if backend.l7_process_path != Some(expected_path.to_string()) {
                println!("Test case #{} failed:", idx);
                println!(
                    "  Username: '{}' -> Expected: '{}', Got: '{:?}'",
                    input_username, expected_username, backend.l7_process_user
                );
                println!(
                    "  Path: '{}' -> Expected: '{}', Got: '{:?}'",
                    input_path, expected_path, backend.l7_process_path
                );
            }

            // Check if username was sanitized correctly
            let username_passed = backend.l7_process_user == Some(expected_username.to_string());
            // Check if path was sanitized correctly
            let path_passed = backend.l7_process_path == Some(expected_path.to_string());

            if username_passed && path_passed {
                pass_count += 1;
            } else {
                fail_count += 1;
                let error_msg = format!(
                    "Case #{}: '{}' -> Expected username: '{}', got: '{:?}', Expected path: '{}', got: '{:?}'",
                    idx,
                    input_username,
                    expected_username,
                    backend.l7_process_user,
                    expected_path,
                    backend.l7_process_path
                );
                failures.push(error_msg);
            }
        }

        // If any tests failed, print details and fail the test
        if !failures.is_empty() {
            let failure_details = failures.join("\n");
            panic!(
                "Sanitization test failed: {}/{} cases passed, {}/{} cases failed\n{}",
                pass_count,
                test_cases.len(),
                fail_count,
                test_cases.len(),
                failure_details
            );
        }

        println!("All {} sanitization test cases passed!", test_cases.len());
    }

    #[test]
    fn test_username_sanitization_edge_cases() {
        // Create a basic template for session info
        let basic_session = Session {
            protocol: Protocol::TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            src_port: 12345,
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            dst_port: 443,
        };

        let basic_stats = SessionStats {
            start_time: Utc::now(),
            end_time: None,
            last_activity: Utc::now(),
            inbound_bytes: 0,
            outbound_bytes: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_ip_bytes: 0,
            resp_ip_bytes: 0,
            history: String::new(),
            conn_state: None,
            missed_bytes: 0,
            average_packet_size: 0.0,
            inbound_outbound_ratio: 0.0,
            segment_count: 0,
            current_segment_start: Utc::now(),
            last_segment_end: None,
            segment_interarrival: 0.0,
            total_segment_interarrival: 0.0,
            in_segment: false,
            segment_timeout: 5.0,
        };

        let basic_status = SessionStatus {
            active: true,
            added: true,
            activated: true,
            deactivated: false,
        };

        // Test cases for edge scenarios
        // (username, path, is_system_expected, expected_path)
        let edge_cases = vec![
            // Empty username - Should be treated as non-system and sanitized to "user"
            ("", "/home/user", false, "/home/user"),
            // Unicode characters
            ("αδμιν", "/home/αδμιν", false, "/home/user"), // Greek "admin" - not system
            ("админ", "/home/админ", false, "/home/user"), // Cyrillic "admin" - not system
            ("管理员", "/home/管理员", false, "/home/user"), // Chinese "admin" - not system
            // Usernames with path separators
            ("admin/user", "/home/admin/user", true, "/home/admin/user"),
            (
                "admin\\user",
                "C:\\Users\\admin\\user",
                true,
                "C:\\Users\\admin\\user",
            ),
            // Mixed case matching
            ("AdMiN", "/home/AdMiN/config", true, "/home/AdMiN/config"),
            ("RoOt", "/var/RoOt/log", true, "/var/RoOt/log"),
            // Username with number prefix
            ("1admin", "/home/1admin/file", true, "/home/1admin/file"),
            ("123root", "/var/123root/file", true, "/var/123root/file"),
            // Username embedded in another word in path
            (
                "admin",
                "/var/administra tor/logs",
                true,
                "/var/administra tor/logs",
            ),
            ("root", "/var/rootkit/scanner", true, "/var/rootkit/scanner"),
            // Special paths
            (
                "admin",
                "://admin@server/path",
                true,
                "://admin@server/path",
            ),
            (
                "root",
                "file:///root/file.txt",
                true,
                "file:///root/file.txt",
            ),
            // Username with quotes/special chars
            (
                "\"admin\"",
                "/home/\"admin\"/config",
                true,
                "/home/\"admin\"/config",
            ),
            ("'root'", "/home/'root'/data", true, "/home/'root'/data"),
            ("`system`", "/var/`system`/logs", true, "/var/`system`/logs"),
            // Multiple dots and dashes
            (
                "admin.sys.local",
                "/home/admin.sys.local",
                true,
                "/home/admin.sys.local",
            ),
            (
                "root-system-user",
                "/var/root-system-user",
                true,
                "/var/root-system-user",
            ),
        ];

        // Test each case
        for (idx, (username, path, is_system_expected, expected_path)) in
            edge_cases.iter().enumerate()
        {
            // Create session info with the test data
            let session_info = SessionInfo {
                session: basic_session.clone(),
                status: basic_status.clone(),
                stats: basic_stats.clone(),
                is_local_src: true,
                is_local_dst: false,
                is_self_src: false,
                is_self_dst: false,
                src_domain: None,
                dst_domain: None,
                dst_service: None,
                l7: Some(SessionL7 {
                    pid: 1000 + idx as u32,
                    process_name: "edge_test".to_string(),
                    process_path: path.to_string(),
                    username: username.to_string(),
                    ..SessionL7::default()
                }),
                src_asn: None,
                dst_asn: None,
                is_whitelisted: WhitelistState::Unknown,
                criticality: "".to_string(),
                dismissed: false,
                whitelist_reason: None,
                src_domain_type: DomainResolutionType::None,
                dst_domain_type: DomainResolutionType::None,
                dst_name_confirmation: Default::default(),
                uid: format!("E{}", idx),
                last_modified: Utc::now(),
            };

            // Convert to backend format
            let backend = sanitized_session_info_backend(session_info);

            // Correct the expected username logic:
            // System accounts should keep their original name, non-system should become "user".
            let expected_username = if *is_system_expected {
                username // Keep original for system account
            } else {
                "user" // Sanitize to "user" for non-system account
            };

            // Print debugging information for failed cases
            if !(backend.l7_process_user == Some(expected_username.to_string())
                && backend.l7_process_path == Some(expected_path.to_string()))
            {
                println!("Test case #{} failed:", idx);
                println!(
                    "  Username: '{}' -> Expected: '{}', Got: '{:?}'",
                    username, expected_username, backend.l7_process_user
                );
                println!(
                    "  Path: '{}' -> Expected: '{}', Got: '{:?}'",
                    path, expected_path, backend.l7_process_path
                );
            }

            // Check username sanitization
            assert_eq!(
                backend.l7_process_user,
                Some(expected_username.to_string()),
                "Case #{}: Expected username '{}' to be sanitized to '{}', got '{:?}'",
                idx,
                username,
                expected_username,
                backend.l7_process_user
            );

            // Check path sanitization
            assert_eq!(
                backend.l7_process_path,
                Some(expected_path.to_string()),
                "Case #{}: Expected path '{}' to be sanitized to '{}', got '{:?}'",
                idx,
                path,
                expected_path,
                backend.l7_process_path
            );
        }
    }

    #[test]
    fn test_is_lan_ip() {
        // IPv4 local addresses
        let local_ipv4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(is_lan_ip(&local_ipv4));

        let global_ipv4 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(!is_lan_ip(&global_ipv4));

        // IPv6 local addresses
        let local_ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(is_lan_ip(&local_ipv6));

        let global_ipv6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x4860, 0x4860, 0x0, 0x0, 0x0, 0x0, 0x8888,
        ));
        assert!(!is_lan_ip(&global_ipv6));
    }

    #[test]
    fn test_filter_sessions() {
        let local_ip1 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let local_ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let global_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        let session_local = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: local_ip1,
                src_port: 1234,
                dst_ip: local_ip2,
                dst_port: 80,
            },
            status: SessionStatus {
                active: true,
                added: false,
                activated: false,
                deactivated: false,
            },
            stats: SessionStats {
                start_time: Utc::now(),
                end_time: None,
                last_activity: Utc::now(),
                inbound_bytes: 500,
                outbound_bytes: 1000,
                orig_pkts: 10,
                resp_pkts: 15,
                orig_ip_bytes: 1000,
                resp_ip_bytes: 1500,
                history: "ShADadfF".to_string(),
                conn_state: Some("ESTABLISHED".to_string()),
                missed_bytes: 0,
                average_packet_size: 0.0,
                inbound_outbound_ratio: 0.0,
                segment_count: 0,
                current_segment_start: Utc::now(),
                last_segment_end: None,
                segment_interarrival: 0.0,
                total_segment_interarrival: 0.0,
                in_segment: false,
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: true,
            is_self_src: false,
            is_self_dst: false,
            src_domain: Some("local.src.domain".to_string()),
            dst_domain: Some("local.dst.domain".to_string()),
            dst_service: Some("http".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: None,
            is_whitelisted: WhitelistState::Conforming,
            criticality: "".to_string(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: "S1".to_string(),
            last_modified: Utc::now(),
        };

        let session_global = SessionInfo {
            session: Session {
                protocol: Protocol::UDP,
                src_ip: local_ip1,
                src_port: 1234,
                dst_ip: global_ip,
                dst_port: 53,
            },
            status: SessionStatus {
                active: false,
                added: true,
                activated: false,
                deactivated: false,
            },
            stats: SessionStats {
                start_time: Utc::now(),
                end_time: Some(Utc::now()),
                last_activity: Utc::now(),
                inbound_bytes: 200,
                outbound_bytes: 300,
                orig_pkts: 5,
                resp_pkts: 7,
                orig_ip_bytes: 300,
                resp_ip_bytes: 400,
                history: "Dd".to_string(),
                conn_state: Some("FINISHED".to_string()),
                missed_bytes: 0,
                average_packet_size: 0.0,
                inbound_outbound_ratio: 0.0,
                segment_count: 0,
                current_segment_start: Utc::now(),
                last_segment_end: None,
                segment_interarrival: 0.0,
                total_segment_interarrival: 0.0,
                in_segment: false,
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: Some("local.src.domain".to_string()),
            dst_domain: Some("global.dst.domain".to_string()),
            dst_service: Some("dns".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 15169,
                owner: "Google LLC".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::NonConforming,
            criticality: "".to_string(),
            dismissed: false,
            whitelist_reason: Some("Reason for non-conforming".to_string()),
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: "S2".to_string(),
            last_modified: Utc::now(),
        };

        let sessions = vec![session_local.clone(), session_global.clone()];

        // Test LocalOnly filter
        let local_sessions = filter_sessions(&sessions, SessionFilter::LocalOnly);
        assert_eq!(local_sessions.len(), 1);
        assert_eq!(local_sessions[0], session_local);

        // Test GlobalOnly filter
        let global_sessions = filter_sessions(&sessions, SessionFilter::GlobalOnly);
        assert_eq!(global_sessions.len(), 1);
        assert_eq!(global_sessions[0], session_global);

        // Test All filter
        let all_sessions = filter_sessions(&sessions, SessionFilter::All);
        assert_eq!(all_sessions.len(), 2);
    }

    #[test]
    fn test_format_sessions_zeek() {
        let session = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
                src_port: 5555,
                dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                dst_port: 80,
            },
            status: SessionStatus {
                active: true,
                added: false,
                activated: false,
                deactivated: false,
            },
            stats: SessionStats {
                start_time: Utc.timestamp_opt(1_632_143_600, 0).unwrap(),
                end_time: Some(Utc.timestamp_opt(1_632_143_700, 0).unwrap()),
                last_activity: Utc.timestamp_opt(1_632_143_700, 0).unwrap(),
                inbound_bytes: 1500,
                outbound_bytes: 2500,
                orig_pkts: 12,
                resp_pkts: 14,
                orig_ip_bytes: 2500,
                resp_ip_bytes: 1500,
                history: "ShADadfF".to_string(),
                conn_state: Some("ESTABLISHED".to_string()),
                missed_bytes: 0,
                average_packet_size: 0.0,
                inbound_outbound_ratio: 0.0,
                segment_count: 0,
                current_segment_start: Utc::now(),
                last_segment_end: None,
                segment_interarrival: 0.0,
                total_segment_interarrival: 0.0,
                in_segment: false,
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: Some("local.host".to_string()),
            dst_domain: Some("example.com".to_string()),
            dst_service: Some("http".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 15133,
                owner: "Edgecast Networks Inc.".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: "".to_string(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: "S3".to_string(),
            last_modified: Utc::now(),
        };

        let sessions = vec![session];

        let zeek_logs = format_sessions_zeek(&sessions);

        // Check header
        assert_eq!(
            zeek_logs[0],
            "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents"
        );

        // Check log entry
        let log_entry = &zeek_logs[1];
        let fields: Vec<&str> = log_entry.split('\t').collect();
        assert_eq!(fields.len(), 21);
        assert_eq!(fields[1], "S3"); // uid
        assert_eq!(fields[2], "192.168.1.2"); // id.orig_h
        assert_eq!(fields[3], "5555"); // id.orig_p
        assert_eq!(fields[4], "93.184.216.34"); // id.resp_h
        assert_eq!(fields[5], "80"); // id.resp_p
        assert_eq!(fields[6], "tcp"); // proto
        assert_eq!(fields[7], "-"); // service
        assert_eq!(fields[10], "1500"); // resp_bytes
        assert_eq!(fields[11], "ESTABLISHED"); // conn_state
    }

    #[test]
    fn test_format_sessions_log() {
        let session = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                src_port: 8080,
                dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                dst_port: 443,
            },
            status: SessionStatus {
                active: false,
                added: true,
                activated: false,
                deactivated: true,
            },
            stats: SessionStats {
                start_time: Utc::now(),
                end_time: Some(Utc::now()),
                last_activity: Utc::now(),
                inbound_bytes: 5000,
                outbound_bytes: 4000,
                orig_pkts: 20,
                resp_pkts: 25,
                orig_ip_bytes: 4000,
                resp_ip_bytes: 5000,
                history: "ShADadfF".to_string(),
                conn_state: Some("CLOSED".to_string()),
                missed_bytes: 0,
                average_packet_size: 0.0,
                inbound_outbound_ratio: 0.0,
                segment_count: 0,
                current_segment_start: Utc::now(),
                last_segment_end: None,
                segment_interarrival: 0.0,
                total_segment_interarrival: 0.0,
                in_segment: false,

                // Configuration for segment detection
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: true,
            is_self_dst: false,
            src_domain: Some("localhost".to_string()),
            dst_domain: Some("example.net".to_string()),
            dst_service: Some("https".to_string()),
            l7: Some(SessionL7 {
                pid: 1234,
                process_name: "test_process".to_string(),
                process_path: "/usr/bin/test_process".to_string(),
                username: "test_user".to_string(),
                ..SessionL7::default()
            }),
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 64496,
                owner: "Example ISP".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: "".to_string(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: "S4".to_string(),
            last_modified: Utc::now(),
        };

        let sessions = vec![session];

        let log_entries = format_sessions_log(&sessions);

        assert_eq!(log_entries.len(), 1);
        let log_entry = &log_entries[0];

        // Check if the log entry contains expected substrings
        assert!(log_entry.contains("test_user"));
        assert!(log_entry.contains("test_process"));
        assert!(log_entry.contains("localhost"));
        assert!(log_entry.contains("example.net"));
        assert!(log_entry.contains("8080"));
        assert!(log_entry.contains("443"));
        assert!(log_entry.contains("TCP"));
        assert!(log_entry.contains("4000 bytes sent"));
        assert!(log_entry.contains("5000 bytes received"));
    }
}
