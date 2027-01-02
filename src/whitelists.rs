use crate::asn_db::network_name;
use crate::dns_patterns::is_reverse_dns_pattern;
use crate::session_cursor::SessionCursor;
use crate::sessions::{
    DomainResolutionType, NameConfirmation, Session, SessionInfo, WhitelistState,
};
use crate::shared_infrastructure_db::shared_infrastructure_json;
use crate::whitelists_db::whitelists_json;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use chrono;
use chrono::{DateTime, Utc};
use dashmap::DashSet;
use ipnet::IpNet;
use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use threatmodels_rs::*;
use tracing::{error, info, trace, warn};
use undeadlock::*;

// -------------------------------------------------------------------------------------------------
// Model-change tracking for whitelists
// -------------------------------------------------------------------------------------------------

// Incremented on every structural change to the whitelist model (custom list
// loaded, default reset, augmentation, etc.).  Having a monotonic counter lets
// concurrent workers detect mid-flight changes without relying on lossy
// boolean flags.
static WHITELIST_REVISION: AtomicU64 = AtomicU64::new(0);

// Constants
const WHITELISTS_FILE_NAME: &str = "whitelists-db.json";

/// Name of the whitelist that custom whitelists (set, created or learned) are
/// loaded under.
pub const CUSTOM_WHITELIST_NAME: &str = "custom_whitelist";

/// File name of the published shared-infrastructure owners.
const SHARED_INFRASTRUCTURE_FILE_NAME: &str = "shared-infrastructure-db.json";

/// The published shared-infrastructure owners
/// (`shared-infrastructure-db.json`): keywords of the AS owners whose
/// addresses are shared by many tenants, CDNs and the cloud front ends (object
/// storage, load balancers, edge caches). An address there names the
/// provider, not the destination: gist.githubusercontent.com and
/// raw.githubusercontent.com answer on the same Fastly addresses, and any
/// customer's S3 bucket, Azure storage account or Cloudflare site sits behind
/// the provider's front-end addresses. Every whitelist reads them, a custom
/// one included (see [`is_shared_infrastructure`]).
///
/// A file of its own rather than a field of `whitelists-db.json`:
/// [`WhitelistsJSON`] refuses unknown fields, in this build and in every
/// earlier one, so a new field there would make the builds that do not know
/// it refuse every later update of the lists. This struct reads past the
/// fields it does not know, so the published file can gain one; no field has
/// a default, the published file carries them all.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SharedInfrastructureJSON {
    pub date: String,
    pub signature: String,
    /// Owner keywords, each matched case-insensitively as a substring of the
    /// name of the network ([`network_name`]); see
    /// [`shared_infrastructure_from_published_json`].
    pub shared_infrastructure_owners: Vec<String>,
    /// The AS numbers of the shared networks whose name holds none of the
    /// keywords (Amazon's government cloud is "GOVCLOUD").
    pub shared_infrastructure_networks: Vec<u32>,
}

/// What the matcher and the learner read of the published
/// shared-infrastructure file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedInfrastructureInForce {
    owners: Vec<String>,
    networks: Vec<u32>,
}

impl From<&SharedInfrastructureJSON> for SharedInfrastructureInForce {
    fn from(data: &SharedInfrastructureJSON) -> Self {
        SharedInfrastructureInForce {
            owners: data.shared_infrastructure_owners.clone(),
            networks: data.shared_infrastructure_networks.clone(),
        }
    }
}

impl CloudSignature for SharedInfrastructureJSON {
    fn get_signature(&self) -> String {
        self.signature.clone()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = signature;
    }
}

/// Parses a published `shared-infrastructure-db.json` the way every client
/// path reads it: the embedded snapshot, a kept copy, a download. The list is
/// a guard (an entry keeps an address entry from covering a named destination
/// on that owner's network), so it is read strictly: an empty list (a list
/// that was not read, never a fact that nothing is shared) or one entry that
/// is not an owner keyword refuses the file, and the model keeps the list it
/// holds. An owner keyword is a non-empty string of printable ASCII
/// characters, none of them an uppercase letter, with no space at either end:
/// the matcher lowercases the owner, so an uppercase or padded keyword would
/// match nothing.
pub fn shared_infrastructure_from_published_json(data: &str) -> Result<SharedInfrastructureJSON> {
    let parsed: SharedInfrastructureJSON = serde_json::from_str(data)
        .with_context(|| "Failed to parse the shared-infrastructure owners")?;
    if parsed.shared_infrastructure_owners.is_empty() {
        return Err(anyhow!("the shared-infrastructure owner list is empty"));
    }
    if let Some(index) = parsed
        .shared_infrastructure_owners
        .iter()
        .position(|entry| !is_owner_keyword(entry))
    {
        return Err(anyhow!(
            "shared_infrastructure_owners[{}] is not an owner keyword (printable ASCII, no uppercase letter, no space at either end)",
            index
        ));
    }
    if parsed.shared_infrastructure_networks.contains(&0) {
        return Err(anyhow!(
            "shared_infrastructure_networks holds 0, which is no AS number"
        ));
    }
    Ok(parsed)
}

/// See [`shared_infrastructure_from_published_json`].
fn is_owner_keyword(entry: &str) -> bool {
    !entry.is_empty()
        && !entry.starts_with(' ')
        && !entry.ends_with(' ')
        && entry
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !b.is_ascii_uppercase())
}

lazy_static! {
    static ref SHARED_INFRASTRUCTURE: CloudModel<SharedInfrastructureJSON> = {
        match CloudModel::initialize(
            SHARED_INFRASTRUCTURE_FILE_NAME.to_string(),
            &shared_infrastructure_json(),
            shared_infrastructure_from_published_json,
        ) {
            Ok(model) => {
                // The list this model starts from (its verified kept copy,
                // when the process keeps one that passes its checks) is in
                // force from its start, not only after its first update.
                put_in_force_at_start(&model);
                model
            }
            Err(e) => {
                eprintln!(
                    "FATAL: Failed to initialize CloudModel for the shared-infrastructure owners: {:?}",
                    e
                );
                panic!(
                    "Failed to initialize CloudModel for the shared-infrastructure owners: {:?}",
                    e
                );
            }
        }
    };

    /// The owners the matcher and the learner read, synchronously, through
    /// [`owners_in_force`]: those of the list the model holds, put in force
    /// at the model's start ([`put_in_force_at_start`]) and after each update
    /// attempt ([`update_shared_infrastructure`]). It holds the embedded
    /// snapshot's only until the model starts, which the first reader makes
    /// happen. The embedded snapshot parses, as the model's own start
    /// requires (a test holds it to that).
    static ref SHARED_INFRASTRUCTURE_IN_FORCE: ArcSwap<SharedInfrastructureInForce> =
        ArcSwap::from_pointee(SharedInfrastructureInForce::from(
            &shared_infrastructure_from_published_json(&shared_infrastructure_json())
                .expect("the embedded shared-infrastructure owners parse")
        ));
}

/// Puts the list `model` starts from in force for the matcher and the
/// learner. At the model's start nothing else holds the model, so the read
/// does not wait and cannot be refused; were it refused, the list in force
/// would stay until the first update attempt. `try_read` answers an `Option`
/// in undeadlock's instrumented builds and a `Result` in its pass-through
/// builds: both yield the guard as an iterator.
fn put_in_force_at_start(model: &CloudModel<SharedInfrastructureJSON>) {
    if let Some(data) = model.data.try_read().into_iter().next() {
        SHARED_INFRASTRUCTURE_IN_FORCE.store(Arc::new((&*data).into()));
    }
}

/// The owners in force, read after the model has started: the first reader
/// starts it, and its start puts the list it starts from in force.
fn owners_in_force() -> arc_swap::Guard<Arc<SharedInfrastructureInForce>> {
    lazy_static::initialize(&SHARED_INFRASTRUCTURE);
    SHARED_INFRASTRUCTURE_IN_FORCE.load()
}

/// The published shared-infrastructure owners in force (see
/// [`SharedInfrastructureJSON`]).
pub fn shared_infrastructure_owners() -> Vec<String> {
    owners_in_force().owners.clone()
}

/// Whether a network is shared infrastructure: its number is one of the
/// published networks in force, or the lowercase form of its name
/// ([`network_name`]) contains one of the published shared-infrastructure
/// owners ([`shared_infrastructure_owners`]). An address in it does not
/// identify a destination, only a domain does.
pub fn is_shared_infrastructure(as_number: Option<u32>, as_owner: Option<&str>) -> bool {
    let in_force = owners_in_force();
    as_number.is_some_and(|number| in_force.networks.contains(&number))
        || as_owner.is_some_and(|owner| {
            let name = network_name(owner).to_lowercase();
            in_force
                .owners
                .iter()
                .any(|keyword| name.contains(keyword.as_str()))
        })
}

/// Whether an AS owner a whitelist entry names is the owner of a session's
/// network, for an entry that gives no AS number. The names come from a
/// published table whose wording changes ("COGENT-174" became "COGENT-174 -
/// Cogent Communications, LLC", "WIDE-BB WIDE Project" became "WIDE-BB - WIDE
/// Project"), so an entry that holds an earlier wording still matches: the
/// whole owner, the name of the network alone, or the two parts without the
/// dash between them. Compared ignoring ASCII case.
fn owner_is(named: &str, owner: &str) -> bool {
    named.eq_ignore_ascii_case(owner)
        || named.eq_ignore_ascii_case(network_name(owner))
        || owner
            .split_once(" - ")
            .is_some_and(|(handle, organization)| {
                named.eq_ignore_ascii_case(&format!("{handle} {organization}"))
            })
}

/// Updates the published shared-infrastructure owners from `branch`. Every
/// whitelist reads them, a custom one included, so the capture runs this
/// whatever list it has loaded. Whatever the outcome, the matcher and the
/// learner then read the list the model holds (a failed download leaves the
/// one in force); when that list changed, the capture evaluates every session
/// against its whitelist again.
pub async fn update_shared_infrastructure(branch: &str, force: bool) -> Result<UpdateStatus> {
    info!("Starting shared-infrastructure owners update from backend");

    let result = SHARED_INFRASTRUCTURE
        .update(branch, force, shared_infrastructure_from_published_json)
        .await;

    put_in_force(|| async {
        SharedInfrastructureInForce::from(&*SHARED_INFRASTRUCTURE.data.read().await)
    })
    .await;

    let status = result?;
    match status {
        UpdateStatus::Updated => info!("Shared-infrastructure owners were successfully updated."),
        UpdateStatus::NotUpdated => info!("Shared-infrastructure owners are already up to date."),
        UpdateStatus::FormatError => {
            warn!("There was a format error in the shared-infrastructure owners data.")
        }
        UpdateStatus::SkippedCustom => {
            info!("Shared-infrastructure owners update skipped because custom data is in use.")
        }
    }
    Ok(status)
}

/// Puts the list `read_held` reads from the model in force, and asks for
/// every session to be evaluated again when it differs from the list in
/// force; returns whether it did. The core's update task and the capture's
/// refresh run on their own threads: the list in force is replaced only if
/// no other refresh replaced it since this one began (`compare_and_swap`),
/// and otherwise the model is read again. Each refresh reads the model after
/// it saw the list in force, so a refresh that read the model before another
/// one put a later list in force reads it again, and the list left in force
/// is the model's as the last refresh read it, never an earlier read's.
async fn put_in_force<F, Fut>(mut read_held: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = SharedInfrastructureInForce>,
{
    loop {
        let before = SHARED_INFRASTRUCTURE_IN_FORCE.load_full();
        let held = read_held().await;
        if *before == held {
            return false;
        }
        let replaced = {
            let previous = SHARED_INFRASTRUCTURE_IN_FORCE.compare_and_swap(&before, Arc::new(held));
            Arc::ptr_eq(&before, &previous)
        };
        if replaced {
            NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
            WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);
            return true;
        }
    }
}

/// Whether a session's destination name identifies what was contacted: a
/// name is present, it is not one of the resolver's placeholders
/// ("Unknown", "Resolving"), and it is not a reverse-DNS name built from the
/// address (`cdn-185-199-110-133.github.com`), which says nothing the address
/// does not. A session without an identifying name is matched by address.
pub fn is_identifying_domain(domain: Option<&str>) -> bool {
    match domain.map(str::trim) {
        Some(d) => {
            !d.is_empty()
                && !d.eq_ignore_ascii_case("Unknown")
                && !d.eq_ignore_ascii_case("Resolving")
                && !is_reverse_dns_pattern(d)
        }
        None => false,
    }
}

/// Whitelist evaluation covers egress only: sessions this host (or a local
/// peer) opened toward a non-local destination.
pub fn is_egress_session(session: &SessionInfo) -> bool {
    session.is_self_src || (session.is_local_src && !session.is_local_dst)
}

// -------------------------------------------------------------------------------------------------
// Learned host families
// -------------------------------------------------------------------------------------------------

/// Start of the description the learner writes on an entry learned from one
/// destination (see [`Whitelists::new_from_sessions_with_options`]). Folding
/// reads it to tell a learned entry from one a person wrote.
pub const LEARNED_ENTRY_DESCRIPTION_PREFIX: &str = "Learned from ";

/// Start of the description of a learned host family, followed by its
/// pattern and `from <count> names` (see [`Whitelists::fold_host_families`]).
pub const LEARNED_FAMILY_DESCRIPTION_PREFIX: &str = "Learned family ";

/// Characters a learned family keeps fixed in the label that varies, around
/// the span. A label with fewer fixed characters is mostly an identifier
/// (`o12345`, `a1`), and a family of it would admit names nobody in
/// particular controls.
pub const MIN_FAMILY_FIXED_CHARS: usize = 4;

/// Longest digit run a `<digits:1-N>` span may name: a DNS label holds at
/// most 63 characters.
const MAX_FAMILY_DIGITS: usize = 63;
const FAMILY_CHARS_SPAN: &str = "<chars>";
const FAMILY_DIGITS_SPAN_START: &str = "<digits:1-";

/// Who owns the labels of a host name, as far as two published lists tell:
/// the shared-hosting suffixes (under one of them every name belongs to
/// whoever registered it with the provider: a storage account, an app, a
/// bucket) and the second-level labels that make a registrable domain three
/// labels long under a two-letter top-level label (`example.co.uk`).
///
/// The whitelist learner reads it to decide how widely one label of learned
/// names may vary in a family ([`Whitelists::fold_host_families`]). A learner
/// without it (`None`) folds by digits only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOwnership {
    /// Each suffix as its labels, lowercase.
    shared_hosting_suffixes: Vec<Vec<String>>,
    registrable_second_level_labels: HashSet<String>,
}

impl HostOwnership {
    /// The ownership facts read from the two lists, or `None` when either is
    /// empty or holds an entry that is not a lowercase host name (a suffix) or
    /// label (a second-level label): an empty label, a wildcard, an uppercase
    /// letter, a space. The learner reads both lists as guards (an entry keeps
    /// names apart), so an entry it skipped would widen what folds: an empty
    /// or unreadable list is a list that was not read, never a fact that
    /// nothing is shared. A refusal of lists that are not both empty is
    /// logged once per distinct content ([`note_ownership_refusal`]).
    pub fn from_lists(
        shared_hosting_suffixes: &[String],
        registrable_second_level_labels: &[String],
    ) -> Option<Self> {
        let suffixes: Vec<Vec<String>> = shared_hosting_suffixes
            .iter()
            .map(|suffix| suffix.split('.').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let suffixes_unread = suffixes.is_empty()
            || suffixes
                .iter()
                .flatten()
                .any(|label| !is_ownership_label(label));
        let labels_unread = registrable_second_level_labels.is_empty()
            || registrable_second_level_labels
                .iter()
                .any(|label| !is_ownership_label(label));
        if suffixes_unread || labels_unread {
            note_ownership_refusal(shared_hosting_suffixes, registrable_second_level_labels);
            return None;
        }
        Some(HostOwnership {
            shared_hosting_suffixes: suffixes,
            registrable_second_level_labels: registrable_second_level_labels
                .iter()
                .cloned()
                .collect(),
        })
    }

    /// The label count of the longest shared-hosting suffix the name (its
    /// lowercase labels) is, or sits under. The label of a learned family's
    /// pattern stands for every label its span can take: a suffix any of them
    /// would complete counts.
    fn shared_hosting_suffix_len(&self, labels: &[String]) -> Option<usize> {
        self.shared_hosting_suffixes
            .iter()
            .filter(|suffix| {
                suffix.len() <= labels.len()
                    && labels[labels.len() - suffix.len()..]
                        .iter()
                        .zip(suffix.iter())
                        .all(|(label, fixed)| {
                            label == fixed
                                || (label.contains(['<', '>'])
                                    && family_pattern_matches(fixed, label))
                        })
            })
            .map(Vec::len)
            .max()
    }

    /// The label count of the registrable domain of a name that sits under no
    /// shared-hosting suffix: three under a two-letter top-level label whose
    /// second-level label is listed, two otherwise.
    fn registrable_domain_len(&self, labels: &[String]) -> usize {
        let n = labels.len();
        if n >= 3
            && is_two_letter_label(&labels[n - 1])
            && self
                .registrable_second_level_labels
                .contains(&labels[n - 2])
        {
            3
        } else {
            2
        }
    }
}

lazy_static! {
    /// The contents of the ownership lists [`HostOwnership::from_lists`]
    /// refused, by hash: a refusal is logged once per content, not on every
    /// learning call.
    static ref REFUSED_OWNERSHIP_LISTS: CustomDashMap<u64, ()> =
        CustomDashMap::new("refused_ownership_lists");
}

/// Log a refusal of the ownership lists, once per distinct content: which
/// list was not read and how many entries it holds, never the entries. Two
/// empty lists are no policy at all and are not logged. Returns whether it
/// logged.
fn note_ownership_refusal(
    shared_hosting_suffixes: &[String],
    registrable_second_level_labels: &[String],
) -> bool {
    use std::hash::{Hash, Hasher};
    if shared_hosting_suffixes.is_empty() && registrable_second_level_labels.is_empty() {
        return false;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    shared_hosting_suffixes.hash(&mut hasher);
    registrable_second_level_labels.hash(&mut hasher);
    match REFUSED_OWNERSHIP_LISTS.entry(hasher.finish()) {
        dashmap::mapref::entry::Entry::Occupied(_) => return false,
        dashmap::mapref::entry::Entry::Vacant(vacant) => {
            vacant.insert(());
        }
    }
    let mut reasons = Vec::new();
    if shared_hosting_suffixes.is_empty() {
        reasons.push("the shared-hosting suffix list is empty".to_string());
    } else if shared_hosting_suffixes
        .iter()
        .any(|suffix| suffix.split('.').any(|label| !is_ownership_label(label)))
    {
        reasons.push(format!(
            "the shared-hosting suffix list ({} entries) holds an entry that is not a lowercase host name",
            shared_hosting_suffixes.len()
        ));
    }
    if registrable_second_level_labels.is_empty() {
        reasons.push("the registrable second-level label list is empty".to_string());
    } else if registrable_second_level_labels
        .iter()
        .any(|label| !is_ownership_label(label))
    {
        reasons.push(format!(
            "the registrable second-level label list ({} entries) holds an entry that is not a lowercase label",
            registrable_second_level_labels.len()
        ));
    }
    warn!(
        "Host ownership facts not read: {}. Learned names fold by digits only.",
        reasons.join("; ")
    );
    true
}

/// A label of an ownership list: lowercase ASCII letters, digits and `-`, not
/// at either end.
fn is_ownership_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_two_letter_label(label: &str) -> bool {
    label.len() == 2 && label.bytes().all(|b| b.is_ascii_alphabetic())
}

/// How widely the label at one position of a group of learned names may vary.
/// Ordered from the most to the least restrictive.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FamilyForm {
    /// The label belongs to the public suffix or is the registrant's own
    /// label: different values are different owners.
    NoFamily,
    /// One run of digits may vary. `shared_suffix` is the shared-hosting
    /// suffix the label sits under, `None` when ownership was not measured.
    Digits { shared_suffix: Option<String> },
    /// The label sits below one owner's registrable domain.
    OneLabel,
}

impl FamilyForm {
    fn rank(&self) -> u8 {
        match self {
            FamilyForm::NoFamily => 0,
            FamilyForm::Digits { .. } => 1,
            FamilyForm::OneLabel => 2,
        }
    }

    fn stricter(self, other: FamilyForm) -> FamilyForm {
        if other.rank() < self.rank() {
            other
        } else {
            self
        }
    }
}

/// The form a family may take when the label at `varying` of `labels` (a
/// plain learned name, lowercase, or a learned family's labels) varies.
///
/// - Ownership not measured: digits only, and never in the last two labels,
///   nor the third from the end under a two-letter top-level label (where the
///   registrable domain may be three labels long).
/// - Under a shared-hosting suffix: no family in the suffix; digits only in
///   the tenant label and in any label left of it. The curated list names a
///   provider's broadest suffix (`amazonaws.com` covers buckets two and three
///   labels further left), so a label left of the one next to the suffix is
///   not known to belong to a single tenant.
/// - Otherwise: no family in the registrable domain's labels (its public
///   suffix and the registrant's label); one label below it. The lists name
///   the facts they know: under a two-letter top-level label, a second-level
///   label they do not list keeps the unmeasured floor (three labels never
///   vary), so the measured policy is never wider than no policy there.
fn family_form(labels: &[String], varying: usize, ownership: Option<&HostOwnership>) -> FamilyForm {
    let n = labels.len();
    // The labels that never vary when ownership is not measured.
    let floor = if is_two_letter_label(&labels[n - 1]) {
        3
    } else {
        2
    };
    let Some(ownership) = ownership else {
        return if varying + floor >= n {
            FamilyForm::NoFamily
        } else {
            FamilyForm::Digits {
                shared_suffix: None,
            }
        };
    };
    if let Some(k) = ownership.shared_hosting_suffix_len(labels) {
        return if varying + k >= n {
            FamilyForm::NoFamily
        } else {
            FamilyForm::Digits {
                shared_suffix: Some(labels[n - k..].join(".")),
            }
        };
    }
    if varying + ownership.registrable_domain_len(labels).max(floor) >= n {
        FamilyForm::NoFamily
    } else {
        FamilyForm::OneLabel
    }
}

/// The span of a family pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilySpan {
    /// 1 to N ASCII digits.
    Digits(usize),
    /// One or more ASCII letters, digits, `-` or `_` of the same label.
    Chars,
}

impl FamilySpan {
    fn token(&self) -> String {
        match self {
            FamilySpan::Digits(max) => format!("{FAMILY_DIGITS_SPAN_START}{max}>"),
            FamilySpan::Chars => FAMILY_CHARS_SPAN.to_string(),
        }
    }
}

/// A family pattern split at its span: what comes before it, the span, what
/// comes after it.
struct FamilyPattern<'a> {
    head: &'a str,
    span: FamilySpan,
    tail: &'a str,
}

/// Parse a family pattern (lowercase). `None` unless the pattern holds
/// exactly one well-formed span and no other `<`, `>` or `*`.
fn parse_family_pattern(pattern: &str) -> Option<FamilyPattern<'_>> {
    let open = pattern.find('<')?;
    let close = open + pattern[open..].find('>')?;
    let head = &pattern[..open];
    let token = &pattern[open..=close];
    let tail = &pattern[close + 1..];
    if [head, tail]
        .iter()
        .any(|part| part.contains(['<', '>', '*']))
    {
        return None;
    }
    let span = if token == FAMILY_CHARS_SPAN {
        FamilySpan::Chars
    } else {
        let max = token
            .strip_prefix(FAMILY_DIGITS_SPAN_START)?
            .strip_suffix('>')?;
        if max.is_empty() || max.starts_with('0') || !max.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let max: usize = max.parse().ok()?;
        if max > MAX_FAMILY_DIGITS {
            return None;
        }
        FamilySpan::Digits(max)
    };
    Some(FamilyPattern { head, span, tail })
}

/// Whether `domain` matches the family pattern `pattern` (both lowercase).
/// The span takes what lies between the pattern's head and tail: at least
/// one character, never a dot; for a `<chars>` span, only the characters a
/// learned label holds (ASCII letters, digits, `-`, `_`); for a digit span,
/// only digits, at most N.
fn family_pattern_matches(domain: &str, pattern: &str) -> bool {
    let Some(family) = parse_family_pattern(pattern) else {
        return false;
    };
    let Some(rest) = domain.strip_prefix(family.head) else {
        return false;
    };
    let Some(middle) = rest.strip_suffix(family.tail) else {
        return false;
    };
    if middle.is_empty() || middle.contains('.') {
        return false;
    }
    match family.span {
        FamilySpan::Chars => is_plain_label_part(middle),
        FamilySpan::Digits(max) => {
            middle.len() <= max && middle.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

/// Whether a label holds only the characters a learned name is folded on.
fn is_plain_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The lowercase labels of a name the learner may fold: two labels or more,
/// each of ASCII letters, digits, `-` and `_`, and not an address.
fn plain_host_labels(name: &str) -> Option<Vec<String>> {
    if name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<String> = name.split('.').map(|l| l.to_ascii_lowercase()).collect();
    if labels.len() < 2 || !labels.iter().all(|l| is_plain_label(l)) {
        return None;
    }
    Some(labels)
}

/// Endpoint rule supporting domain(s), IPs and ports with list/range semantics.
///
/// Notes:
/// - Domains can be expressed as a single `domain` or a list in `domains`.
///   Each entry supports wildcards (e.g. `*.example.com`, `example.*`, or `api.*.example.com`);
///   `*` may stand for several labels.
/// - Two family forms vary one label of a name and never cross a dot. Each
///   holds exactly one span, the rest of the name is matched exactly, and a
///   pattern that holds `<` or `>` in any other shape matches nothing:
///   - `<digits:1-N>` stands for a run of 1 to N ASCII digits:
///     `store<digits:1-2>.blob.core.windows.net` matches `store6` and `store18`,
///     not `store123` or `storeab`;
///   - `<chars>` stands for one or more ASCII letters, digits, `-` or `_` of
///     the same label: `node-<chars>.example.com` matches
///     `node-eu-01.example.com`, not `node-.example.com`,
///     `node-a.b.example.com` or `node-a b.example.com`.
///
///   The learner writes them when it folds learned names into a family (see
///   [`Whitelists::fold_host_families`]). A release that predates the forms
///   compares such a pattern as a plain name: only a name equal to the
///   pattern string itself matches it there, and the learner never folds such
///   a name.
/// - IPs can be a single `ip` or a list in `ips`. Each entry can be an IP, CIDR,
///   or explicit inclusive range in the form `start-end` for IPv4/IPv6.
/// - Ports can be a single `port` or a list/ranges via `ports`.
/// - Matching is domain first: a session whose destination has an identifying
///   name (see [`is_identifying_domain`]) matches an entry with domains only by
///   name; the entry's addresses stand in only for sessions without a name.
///   An address-only entry does not cover a named destination on shared
///   infrastructure (see [`is_shared_infrastructure`]).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)] // Enforce no unknown fields
pub struct WhitelistEndpoint {
    pub domain: Option<String>,
    pub domains: Option<Vec<String>>,
    pub ip: Option<String>,
    pub ips: Option<Vec<String>>,
    pub port: Option<u16>,
    pub ports: Option<Vec<PortSpec>>,
    pub protocol: Option<String>,
    pub as_number: Option<u32>,
    pub as_country: Option<String>,
    pub as_owner: Option<String>,
    pub process: Option<String>,
    pub description: Option<String>,
    /// When `true`, the entry matches only sessions whose destination has no
    /// identifying name (no forward DNS answer, no TLS SNI; an address-derived
    /// reverse name does not count). The learner writes such entries, keyed on
    /// the AS, for traffic to shared infrastructure it could not identify
    /// (connections opened before the capture started, for instance), so a
    /// learned CDN or cloud network never admits a named destination.
    /// Omitted from the JSON when unset, so lists without such entries keep
    /// the format older releases read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_only: Option<bool>,
}

impl WhitelistEndpoint {
    fn is_unresolved_only(&self) -> bool {
        self.unresolved_only == Some(true)
    }

    /// The country and the owner that decide what the entry allows: none
    /// where it gives the network's number, which decides alone.
    fn network_words(&self) -> (Option<&str>, Option<&str>) {
        match self.as_number {
            Some(_) => (None, None),
            None => (self.as_country.as_deref(), self.as_owner.as_deref()),
        }
    }

    /// The entry's domain patterns, ASCII lowercase, sorted, without
    /// duplicates.
    fn domain_set(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .domain
            .iter()
            .chain(self.domains.iter().flatten())
            // ASCII case only, as the matcher compares names.
            .map(|d| d.to_ascii_lowercase())
            .collect();
        domains.sort();
        domains.dedup();
        domains
    }

    /// The entry's ports as sorted inclusive ranges, without duplicates.
    fn port_ranges(&self) -> Vec<(u16, u16)> {
        let mut ports: Vec<(u16, u16)> = self
            .port
            .iter()
            .map(|p| (*p, *p))
            .chain(self.ports.iter().flatten().map(|spec| match spec {
                PortSpec::Single(v) => (*v, *v),
                PortSpec::Range { start, end } => (*start.min(end), *start.max(end)),
            }))
            .collect();
        ports.sort();
        ports.dedup();
        ports
    }

    /// What an entry with domains allows besides its names: ports, protocol,
    /// process and `unresolved_only`. Protocol and process ignore ASCII case
    /// only, as the matcher compares them.
    fn identity_beside_names(&self) -> String {
        serde_json::json!({
            "ports": self.port_ranges(),
            "protocol": self.protocol.as_ref().map(|p| p.to_ascii_uppercase()),
            "process": self.process.as_ref().map(|p| p.to_ascii_lowercase()),
            "unresolved_only": self.is_unresolved_only(),
        })
        .to_string()
    }

    /// Whether an entry with plain names only allows what family entries of
    /// `old` allow: every one of its names matches a family pattern of an old
    /// entry that allows the same ports, protocol and process. A session
    /// covered by an existing family is then nothing new.
    fn covered_by_family(&self, old: &[&WhitelistEndpoint]) -> bool {
        let names = self.domain_set();
        if names.is_empty() || names.iter().any(|name| name.contains(['<', '>', '*'])) {
            return false;
        }
        let beside = self.identity_beside_names();
        let families: Vec<String> = old
            .iter()
            .filter(|o| o.identity_beside_names() == beside)
            .flat_map(|o| o.domain_set())
            .filter(|pattern| parse_family_pattern(pattern).is_some())
            .collect();
        !families.is_empty()
            && names.iter().all(|name| {
                families
                    .iter()
                    .any(|pattern| family_pattern_matches(name, pattern))
            })
    }

    /// What an entry allows, for comparing whitelists: the domain set when it
    /// has one (its addresses only stand in for unnamed sessions and rotate on
    /// CDNs), otherwise its addresses and network; plus ports, protocol and
    /// process (ignoring ASCII case only, as the matcher compares them). The
    /// description is not part of it.
    fn identity(&self) -> String {
        let domains = self.domain_set();
        let ports = self.port_ranges();
        let (ips, as_number) = if domains.is_empty() {
            let mut ips: Vec<String> = self
                .ip
                .iter()
                .chain(self.ips.iter().flatten())
                .cloned()
                .collect();
            ips.sort();
            ips.dedup();
            (ips, self.as_number)
        } else {
            (Vec::new(), None)
        };
        serde_json::json!({
            "domains": domains,
            "ips": ips,
            "as_number": as_number,
            "ports": ports,
            "protocol": self.protocol.as_ref().map(|p| p.to_ascii_uppercase()),
            "process": self.process.as_ref().map(|p| p.to_ascii_lowercase()),
            "unresolved_only": self.is_unresolved_only(),
        })
        .to_string()
    }
}

/// Port specification supporting single values or inclusive ranges.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum PortSpec {
    Single(u16),
    Range { start: u16, end: u16 },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)] // Enforce no unknown fields
pub struct WhitelistInfo {
    pub name: String,
    pub extends: Option<Vec<String>>,
    pub endpoints: Vec<WhitelistEndpoint>,
}

/// A whitelist file: the published `whitelists-db.json` and every custom
/// whitelist. Unknown fields are refused here, as in every earlier build, so
/// a field added to the published file would make the builds that do not
/// know it refuse every later update of the lists: data the matcher needs
/// besides the lists is published in a file of its own
/// ([`SharedInfrastructureJSON`]).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)] // Enforce no unknown fields
pub struct WhitelistsJSON {
    pub date: String,
    pub signature: Option<String>,
    pub whitelists: Vec<WhitelistInfo>,
}

impl WhitelistsJSON {
    /// Compare two whitelists: the percentage of this (new) whitelist's
    /// entries that allow something the old one's entries did not.
    ///
    /// Entries are compared on what they allow (see
    /// `WhitelistEndpoint::identity`), not field for field: a new address on a
    /// known domain (CDN rotation) or a different description is not a change,
    /// nor is an entry whose names a learned host family of the old whitelist
    /// already matches with the same ports, protocol and process.
    /// Removals are not counted.
    ///
    /// # Arguments
    /// * `old_whitelist_json` - The old whitelist to compare against
    ///
    /// # Returns
    /// * `f64` - The percentage of new entries not in the old whitelist
    pub fn compare_whitelist(self, old_whitelist_json: WhitelistsJSON) -> f64 {
        let mut different = 0;
        let mut total = 0;
        for new_whitelist in &self.whitelists {
            let old_endpoints: Vec<&WhitelistEndpoint> = old_whitelist_json
                .whitelists
                .iter()
                .filter(|old_whitelist| old_whitelist.name == new_whitelist.name)
                .flat_map(|old_whitelist| old_whitelist.endpoints.iter())
                .collect();
            let old_identities: HashSet<String> = old_endpoints
                .iter()
                .map(|endpoint| endpoint.identity())
                .collect();
            for new_endpoint in &new_whitelist.endpoints {
                total += 1;
                if !old_identities.contains(&new_endpoint.identity())
                    && !new_endpoint.covered_by_family(&old_endpoints)
                {
                    different += 1;
                }
            }
        }
        if total == 0 {
            0.0 // avoid division by zero
        } else {
            (different as f64 / total as f64) * 100.0
        }
    }

    /// The entries of `custom_whitelist` in this whitelist that allow
    /// something `custom_whitelist` in `old` does not (see
    /// [`WhitelistsJSON::compare_whitelist`]).
    pub fn entries_not_in(&self, old: &WhitelistsJSON) -> Vec<WhitelistEndpoint> {
        let old_endpoints: Vec<&WhitelistEndpoint> = old
            .whitelists
            .iter()
            .filter(|w| w.name == CUSTOM_WHITELIST_NAME)
            .flat_map(|w| w.endpoints.iter())
            .collect();
        let old_identities: HashSet<String> = old_endpoints
            .iter()
            .map(|endpoint| endpoint.identity())
            .collect();
        self.whitelists
            .iter()
            .filter(|w| w.name == CUSTOM_WHITELIST_NAME)
            .flat_map(|w| w.endpoints.iter())
            .filter(|ep| {
                !old_identities.contains(&ep.identity()) && !ep.covered_by_family(&old_endpoints)
            })
            .cloned()
            .collect()
    }

    pub fn create_empty_whitelist() -> WhitelistsJSON {
        WhitelistsJSON {
            date: chrono::Local::now().format("%B %dth %Y").to_string(),
            signature: None,
            whitelists: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct Whitelists {
    pub date: String,
    pub signature: Option<String>,
    pub whitelists: Arc<CustomDashMap<String, WhitelistInfo>>,
}

impl From<Whitelists> for WhitelistsJSON {
    fn from(whitelists: Whitelists) -> Self {
        WhitelistsJSON {
            date: whitelists.date,
            signature: whitelists.signature,
            whitelists: whitelists
                .whitelists
                .iter()
                .map(|r| r.value().clone())
                .collect(),
        }
    }
}

impl CloudSignature for Whitelists {
    fn get_signature(&self) -> String {
        self.signature.clone().unwrap_or_default()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = Some(signature);
    }
}

impl Whitelists {
    /// Creates a new Whitelists instance from the provided JSON data.
    pub fn new_from_json(whitelist_info: WhitelistsJSON) -> Self {
        info!("Loading whitelists from JSON");

        let whitelists = Arc::new(CustomDashMap::new("whitelists"));

        for info in whitelist_info.whitelists {
            whitelists.insert(info.name.clone(), info);
        }

        info!("Loaded {} whitelists", whitelists.len());

        Whitelists {
            date: whitelist_info.date,
            signature: whitelist_info.signature,
            whitelists,
        }
    }

    // Create a whitelist from a list of sessions
    // If include_process is true, process names will be included in the whitelist entries.
    // This provides stricter matching but may cause whitelist instability across runs.
    pub fn new_from_sessions(sessions: &Vec<SessionInfo>) -> Self {
        Self::new_from_sessions_with_options(sessions, false)
    }

    // Create a whitelist from a list of sessions with process info included
    pub fn new_from_sessions_with_process(sessions: &Vec<SessionInfo>) -> Self {
        Self::new_from_sessions_with_options(sessions, true)
    }

    /// Create a whitelist (`custom_whitelist`) from a list of sessions.
    ///
    /// One entry per distinct destination, learned the way matching reads it:
    /// - a destination with an identifying name (forward DNS, TLS SNI, or a
    ///   reverse name that is not built from the address) becomes a domain
    ///   entry. Its address is kept as the stand-in for sessions without a
    ///   name, except on shared infrastructure, where an address identifies
    ///   nothing;
    /// - an unnamed destination on shared infrastructure (a CDN or cloud front
    ///   end: see [`is_shared_infrastructure`]) becomes an entry for its
    ///   network (AS) that covers unnamed sessions only
    ///   ([`WhitelistEndpoint::unresolved_only`]): shared addresses are never
    ///   learned;
    /// - any other unnamed destination becomes an address-only entry.
    ///
    /// If `include_process` is true, entries carry the process name, and
    /// sessions without a resolved process are skipped.
    pub fn new_from_sessions_with_options(
        sessions: &Vec<SessionInfo>,
        include_process: bool,
    ) -> Self {
        let whitelists = Arc::new(CustomDashMap::new("whitelists"));

        // Create a whitelist with the current sessions
        let mut endpoints = Vec::new();
        // HashSet to track unique endpoint fingerprints for deduplication
        let mut unique_fingerprints = std::collections::HashSet::new();

        for session in sessions {
            // Not feature-gated: `is_reverse_dns_pattern` (behind
            // `is_identifying_domain`) is pure string analysis (see
            // `crate::dns_patterns`), so every build applies it.
            let identified = is_identifying_domain(session.dst_domain.as_deref());
            let shared_infrastructure = session
                .dst_asn
                .as_ref()
                .is_some_and(|asn| is_shared_infrastructure(Some(asn.as_number), Some(&asn.owner)));

            // When include_process is enabled, we need a valid process name.
            // Skip sessions without resolved process info to avoid creating wildcard entries.
            let process_name: Option<String> = if include_process {
                let name = session.l7.as_ref().and_then(|l7| {
                    let name = &l7.process_name;
                    // Filter out unresolved/unknown process names
                    if name.is_empty() || name == "Unknown" || name == "Resolving" {
                        None
                    } else {
                        Some(name.clone())
                    }
                });
                // If include_process is true but we couldn't get a valid process name,
                // skip this session - we don't want to create wildcard entries
                if name.is_none() {
                    warn!(
                        "Skipping session without resolved process (include_process=true): {}:{} -> {}:{}",
                        session.session.src_ip,
                        session.session.src_port,
                        session.session.dst_ip,
                        session.session.dst_port
                    );
                    continue;
                }
                name
            } else {
                None
            };

            // Propagate ASN info when the capture pipeline resolved it. The
            // MaxMind lookup runs per-session, so the (owner, number, country)
            // triple is available even when DNS attachment failed. It is what
            // an unnamed session on shared infrastructure is learned by.
            let (ep_as_number, ep_as_country, ep_as_owner) = match &session.dst_asn {
                Some(asn) => {
                    let country = if asn.country.is_empty() {
                        None
                    } else {
                        Some(asn.country.clone())
                    };
                    let owner = if asn.owner.is_empty() {
                        None
                    } else {
                        Some(asn.owner.clone())
                    };
                    (Some(asn.as_number), country, owner)
                }
                None => (None, None, None),
            };

            let destination = format!("{}:{}", session.session.dst_ip, session.session.dst_port);
            let (domain, ip, unresolved_only, description) = if identified {
                // Named destination: the name is the identity. The address
                // only stands in for later sessions to it that carry no name,
                // and on shared infrastructure it would stand in for every
                // tenant behind that address, so it is not learned there.
                let name = session.dst_domain.clone();
                let ip = if shared_infrastructure {
                    None
                } else {
                    Some(session.session.dst_ip.to_string())
                };
                let description = format!(
                    "{}{} ({})",
                    LEARNED_ENTRY_DESCRIPTION_PREFIX,
                    name.as_deref().unwrap_or_default(),
                    destination
                );
                (name, ip, None, description)
            } else if shared_infrastructure {
                // Unnamed session on shared infrastructure (for instance a
                // connection opened before the capture started): its address
                // identifies nothing and rotates, so the network is learned,
                // for unnamed sessions only. A named destination on it still
                // needs a domain entry.
                let description = format!(
                    "{}unnamed traffic to AS{} {} (e.g. {})",
                    LEARNED_ENTRY_DESCRIPTION_PREFIX,
                    ep_as_number.unwrap_or_default(),
                    ep_as_owner.as_deref().unwrap_or_default(),
                    destination
                );
                (None, None, Some(true), description)
            } else {
                // Unnamed session to an address that is not shared
                // infrastructure (or whose network is unknown): the address
                // is the identity.
                let description = format!(
                    "{}unnamed destination {}",
                    LEARNED_ENTRY_DESCRIPTION_PREFIX, destination
                );
                (
                    None,
                    Some(session.session.dst_ip.to_string()),
                    None,
                    description,
                )
            };

            let endpoint = WhitelistEndpoint {
                domain,
                domains: None,
                ip,
                // Always include the port
                port: Some(session.session.dst_port),
                // Always include the protocol
                protocol: Some(session.session.protocol.to_string()),
                as_number: ep_as_number,
                as_country: ep_as_country,
                as_owner: ep_as_owner,
                // Process name is set above (with validation when include_process is true)
                process: process_name,
                description: Some(description),
                ports: None,
                ips: None,
                unresolved_only,
            };

            // Create a fingerprint tuple that uniquely identifies this endpoint
            // (excluding description which doesn't affect deduplication)
            // Include process in fingerprint when include_process is enabled
            let fingerprint = (
                endpoint.domain.clone(),
                endpoint.ip.clone(),
                endpoint.port,
                endpoint.protocol.clone(),
                endpoint.as_number,
                endpoint.process.clone(),
                endpoint.unresolved_only,
            );

            // Only add the endpoint if we haven't seen this fingerprint before
            if unique_fingerprints.insert(fingerprint) {
                endpoints.push(endpoint);
            }
        }

        let whitelist_info = WhitelistInfo {
            name: CUSTOM_WHITELIST_NAME.to_string(),
            extends: None,
            endpoints,
        };

        whitelists.insert(whitelist_info.name.clone(), whitelist_info);

        // Use "Month DDth YYYY" format as seen in whitelists-db.json
        let today = chrono::Local::now().format("%B %dth %Y").to_string();

        Whitelists {
            date: today,
            signature: None, // No signature for auto-generated whitelists
            whitelists,
        }
    }

    /// Retrieves all endpoints for a given whitelist, including inherited ones.
    fn get_all_endpoints(
        &self,
        whitelist_name: &str,
        visited: &mut HashSet<String>,
    ) -> Result<Vec<WhitelistEndpoint>> {
        // The root is always part of the visited set: `is_session_in_whitelist`
        // pre-seeds it, but the recursion must not depend on the caller doing
        // so -- otherwise an `A extends B extends A` cycle re-enters A and
        // duplicates its endpoints.
        visited.insert(whitelist_name.to_string());

        // Get the whitelist info and handle the case where it's not found
        let info = self
            .whitelists
            .get(whitelist_name)
            .ok_or_else(|| anyhow!("Whitelist not found: {}", whitelist_name))?;

        // Clone the necessary data
        let endpoints = info.endpoints.clone();
        let extends = info.extends.clone();

        // Drop the Ref to release the lock on the DashMap
        drop(info);

        // Initialize the list of all endpoints with the current ones
        let mut all_endpoints = endpoints;

        if let Some(extends) = extends {
            for parent in extends {
                if !visited.contains(&parent) {
                    visited.insert(parent.clone());
                    // Recursively get endpoints from inherited whitelists
                    all_endpoints.extend(self.get_all_endpoints(&parent, visited)?);
                }
            }
        }
        Ok(all_endpoints)
    }

    /// Evaluate one session against the whitelist `whitelist_name` of this
    /// model (with its `extends` chain), independently of the whitelist the
    /// capture has loaded. Returns whether it conforms and, when it does not,
    /// why. A whitelist that is not defined, or that has no endpoints,
    /// conforms nothing.
    pub fn match_session(
        &self,
        whitelist_name: &str,
        session: &SessionInfo,
    ) -> (bool, Option<String>) {
        let endpoints = match self.get_all_endpoints(whitelist_name, &mut HashSet::new()) {
            Ok(endpoints) => endpoints,
            Err(e) => {
                return (
                    false,
                    Some(format!(
                        "Whitelist '{}' cannot be evaluated: {}",
                        whitelist_name, e
                    )),
                )
            }
        };
        match_endpoints(whitelist_name, &endpoints, &SessionFields::of(session))
    }

    /// [`Whitelists::match_session`], with what identified the session in
    /// the entry it matched ([`MatchBasis`], `None` when it does not
    /// conform). The decision is `match_session`'s.
    pub fn match_session_with_basis(
        &self,
        whitelist_name: &str,
        session: &SessionInfo,
    ) -> (bool, Option<String>, Option<MatchBasis>) {
        let (conforms, reason, matched) = self.match_session_with_entry(whitelist_name, session);
        (conforms, reason, matched.map(|matched| matched.basis))
    }

    /// [`Whitelists::match_session`], with the entry the session matched
    /// ([`EntryMatch`], `None` when it does not conform). The decision is
    /// `match_session`'s.
    pub fn match_session_with_entry(
        &self,
        whitelist_name: &str,
        session: &SessionInfo,
    ) -> (bool, Option<String>, Option<EntryMatch>) {
        let endpoints = match self.get_all_endpoints(whitelist_name, &mut HashSet::new()) {
            Ok(endpoints) => endpoints,
            Err(e) => {
                return (
                    false,
                    Some(format!(
                        "Whitelist '{}' cannot be evaluated: {}",
                        whitelist_name, e
                    )),
                    None,
                )
            }
        };
        match_endpoints_with_entry(whitelist_name, &endpoints, &SessionFields::of(session))
    }

    /// Learn from a set of sessions on top of an existing custom whitelist.
    ///
    /// `base` is the whitelist to extend (it must define
    /// `custom_whitelist`). Every egress session in `sessions` that does not
    /// conform to it becomes an entry (see
    /// [`Whitelists::new_from_sessions_with_options`], without process), the
    /// result is factorized, and its learned names are folded into host
    /// families under `ownership` ([`Whitelists::fold_host_families`]): the
    /// learned entries of the base fold with the new ones, so a family forms
    /// across runs. The entries a person wrote are kept as they are: process
    /// bindings and inheritance survive.
    ///
    /// The base is read under the policy in force first: a learned family it
    /// would not form is dropped before the sessions are matched
    /// ([`Whitelists::fold_host_families`]), so the sessions under it in this
    /// run do not conform and are learned under the policy. A dropped family
    /// whose names this run does not meet leaves the result without them, and
    /// `added` does not show it: a caller that counts runs without change
    /// compares the endpoints it stored with the result.
    ///
    /// Returns the new whitelist, the entries it allows that the base, read
    /// under the policy in force, did not (the names learned in place of a
    /// dropped family included), the number of egress sessions evaluated and
    /// how many did not conform to that base.
    pub fn augment_with_sessions(
        base: &WhitelistsJSON,
        sessions: &[SessionInfo],
        ownership: Option<&HostOwnership>,
    ) -> Result<AugmentOutcome> {
        // The base as the policy in force reads it: a learned family it would
        // not form is dropped before the sessions are matched, so this run's
        // sessions under it do not conform, are learned under the policy and
        // are reported in `added`.
        let read = ReadUnderPolicy::new(base, CUSTOM_WHITELIST_NAME, ownership);
        let evaluated = sessions.iter().filter(|s| is_egress_session(s)).count();
        let non_conforming: Vec<SessionInfo> = sessions
            .iter()
            .filter(|s| !read.covers(s))
            .cloned()
            .collect();
        let kept = read.kept;

        let learned = Whitelists::new_from_sessions(&non_conforming);
        let learned_endpoints = learned
            .whitelists
            .get(CUSTOM_WHITELIST_NAME)
            .map(|info| info.endpoints.clone())
            .unwrap_or_default();

        let mut whitelists = Vec::with_capacity(kept.whitelists.len());
        for info in &kept.whitelists {
            if info.name == CUSTOM_WHITELIST_NAME {
                let mut endpoints = info.endpoints.clone();
                endpoints.extend(learned_endpoints.iter().cloned());
                let factorized = Whitelists::factorize_whitelist(&WhitelistInfo {
                    name: info.name.clone(),
                    extends: info.extends.clone(),
                    endpoints,
                });
                whitelists.push(Whitelists::fold_host_families(&factorized, ownership));
            } else {
                whitelists.push(info.clone());
            }
        }

        let augmented = WhitelistsJSON {
            date: chrono::Local::now().format("%B %dth %Y").to_string(),
            signature: None,
            whitelists,
        };
        // Against the base the policy in force reads: a dropped family allows
        // nothing, so the names learned in its place are reported.
        let added = augmented.entries_not_in(&kept);
        Ok(AugmentOutcome {
            whitelist: augmented,
            added,
            evaluated,
            non_conforming: non_conforming.len(),
        })
    }

    //--------------------------------------------------------------------
    /// Merge two JSON whitelist blobs (same `WhitelistsJSON` format) and
    /// return a single JSON string with endpoints deduplicated.
    ///
    /// If the same whitelist `name` exists in both inputs the endpoints are
    /// merged and deduplicated; the `extends` field is kept from the *first*
    /// argument unless it is `None`, in which case the second's value is
    /// used.  Metadata fields (`date`, `signature`) from the first JSON are
    /// preserved.
    //--------------------------------------------------------------------
    pub fn merge_custom_whitelists(json_a: &str, json_b: &str) -> Result<String> {
        use serde_json;

        let a: WhitelistsJSON =
            serde_json::from_str(json_a).context("Failed to parse first whitelist JSON")?;
        let b: WhitelistsJSON =
            serde_json::from_str(json_b).context("Failed to parse second whitelist JSON")?;

        // Build a map name -> WhitelistInfo (merged)
        let mut merged: std::collections::HashMap<String, WhitelistInfo> =
            std::collections::HashMap::new();

        // Closure to insert/merge info into map
        let mut add_info = |info: &WhitelistInfo| {
            let entry = merged
                .entry(info.name.clone())
                .or_insert_with(|| WhitelistInfo {
                    name: info.name.clone(),
                    extends: info.extends.clone(),
                    endpoints: Vec::new(),
                });

            // Prefer extends from the first source that specified it
            if entry.extends.is_none() {
                entry.extends = info.extends.clone();
            }

            entry.endpoints.extend(info.endpoints.clone());
        };

        for info in &a.whitelists {
            add_info(info);
        }
        for info in &b.whitelists {
            add_info(info);
        }

        // Deduplicate endpoints per whitelist
        for info in merged.values_mut() {
            let mut seen = std::collections::HashSet::new();
            info.endpoints
                .retain(|ep| seen.insert(endpoint_fingerprint(ep)));
        }

        // Assemble output JSON using metadata from first blob
        let output = WhitelistsJSON {
            date: a.date,
            signature: a.signature, // Could compute new; keep original for now
            whitelists: merged.into_values().collect(),
        };

        Ok(serde_json::to_string(&output)?)
    }

    /// Produce a factorized version of a single whitelist by merging endpoints that share
    /// the same non-address attributes (protocol, AS, process) and combining their address
    /// specifications:
    /// - Domains are merged into `domains` (keeping `domain` when only one remains).
    /// - Ports are coalesced, merging overlapping/adjacent ranges (e.g., 80, 81-82 → 80-82).
    /// - IP specs are deduplicated (preserving list semantics; no CIDR synthesis is attempted).
    pub fn factorize_whitelist(input: &WhitelistInfo) -> WhitelistInfo {
        // Group key excludes ports. IPs are only used as key for IP-only endpoints.
        // When domains are present, IPs are accumulated into the ips list instead.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        struct Key {
            domains: Vec<String>, // normalized, empty means no domain restriction
            ip: String,           // only populated when domains is empty (IP-only endpoints)
            protocol: Option<String>,
            as_number: Option<u32>,
            as_country: Option<String>,
            as_owner: Option<String>,
            process: Option<String>,
            // Entries that cover unnamed sessions only never merge with
            // entries that cover every session.
            unresolved_only: bool,
            // An entry without names holds addresses, or allows every
            // address its AS fields (if any) allow: the two never merge, or
            // the merged entry would allow only the addresses.
            holds_addresses: bool,
        }

        fn normalize_ports(single: Option<u16>, list: &Option<Vec<PortSpec>>) -> Vec<PortSpec> {
            let mut out: Vec<PortSpec> = Vec::new();
            if let Some(v) = single {
                out.push(PortSpec::Single(v));
            }
            if let Some(vec) = list {
                out.extend(vec.clone());
            }
            // Dedup and merge overlapping/adjacent ranges
            // First expand to ranges
            let mut ranges: Vec<(u16, u16)> = Vec::new();
            for spec in out {
                match spec {
                    PortSpec::Single(v) => ranges.push((v, v)),
                    PortSpec::Range { start, end } => {
                        let (a, b) = if start <= end {
                            (start, end)
                        } else {
                            (end, start)
                        };
                        ranges.push((a, b));
                    }
                }
            }
            if ranges.is_empty() {
                return Vec::new();
            }
            ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            let mut merged: Vec<(u16, u16)> = Vec::new();
            for (s, e) in ranges {
                if let Some(last) = merged.last_mut() {
                    if s <= last.1.saturating_add(1) {
                        if e > last.1 {
                            last.1 = e;
                        }
                        continue;
                    }
                }
                merged.push((s, e));
            }
            // Convert back to PortSpec
            merged
                .into_iter()
                .map(|(s, e)| {
                    if s == e {
                        PortSpec::Single(s)
                    } else {
                        PortSpec::Range { start: s, end: e }
                    }
                })
                .collect()
        }

        fn normalize_ips(single: &Option<String>, list: &Option<Vec<String>>) -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            if let Some(s) = single {
                out.push(s.clone());
            }
            if let Some(vec) = list {
                out.extend(vec.clone());
            }
            out.sort();
            out.dedup();
            out
        }

        // Ports, addresses, the description, whether an entry a person wrote
        // is in the group, and the country and owner an entry with a number
        // is labelled with: the last one's, the most recent wording.
        type Labels = (Option<String>, Option<String>);
        let mut groups: std::collections::HashMap<
            Key,
            (Vec<PortSpec>, Vec<String>, Option<String>, bool, Labels),
        > = std::collections::HashMap::new();

        for ep in &input.endpoints {
            // Normalize domain(s)
            let mut domains_vec: Vec<String> = Vec::new();
            if let Some(d) = &ep.domain {
                domains_vec.push(d.clone());
            }
            if let Some(ds) = &ep.domains {
                domains_vec.extend(ds.clone());
            }
            domains_vec.sort();
            domains_vec.dedup();

            // Grouping key strategy:
            //
            // - Domain present: key on the domain set, never on the IP. Multiple
            //   IPs for the same domain accumulate into the `ips` list.
            //   (Same behavior as before.)
            //
            // - Domain absent AND ASN populated: key on (protocol, ASN, process),
            //   NOT on the IP. Multiple IPs that share the same ASN/owner
            //   accumulate into the `ips` list. This is what lets the auto-
            //   whitelist converge on hosted CI runners where the same handful
            //   of vendor backends (GitHub, Azure, AWS) issue from a rotating
            //   pool of IPs without consistent DNS attachment.
            //
            // - Domain absent AND ASN absent: fall back to keying on the IP
            //   itself, one endpoint per literal IP. This preserves the prior
            //   behavior for sessions where MaxMind lookup also failed (the
            //   safest fallback -- we'd rather over-fragment than over-merge
            //   when we have no aggregation signal at all).
            //
            // - Domain absent: an entry that holds addresses never merges with
            //   one that holds none (a network entry, or an entry for every
            //   address): the merged entry would hold the addresses, and allow
            //   only them.
            let ips = normalize_ips(&ep.ip, &ep.ips);
            let group_by_asn =
                domains_vec.is_empty() && (ep.as_number.is_some() || ep.as_owner.is_some());
            let key = Key {
                domains: domains_vec.clone(),
                ip: if domains_vec.is_empty() && !group_by_asn {
                    ep.ip.clone().unwrap_or_default()
                } else {
                    String::new()
                },
                protocol: ep.protocol.clone(),
                as_number: ep.as_number,
                as_country: ep.network_words().0.map(str::to_owned),
                as_owner: ep.network_words().1.map(str::to_owned),
                process: ep.process.clone(),
                unresolved_only: ep.is_unresolved_only(),
                holds_addresses: domains_vec.is_empty() && !ips.is_empty(),
            };

            let ports = normalize_ports(ep.port, &ep.ports);

            let entry = groups
                .entry(key)
                .or_insert_with(|| (Vec::new(), Vec::new(), None, false, (None, None)));
            entry.0.extend(ports);
            entry.1.extend(ips);
            if ep.as_country.is_some() {
                entry.4 .0 = ep.as_country.clone();
            }
            if ep.as_owner.is_some() {
                entry.4 .1 = ep.as_owner.clone();
            }
            // Keep the first description present, but a learned description
            // never replaces the description of an entry a person wrote, none
            // included: the fold reads a learned description as the
            // learner's own entry (`fold_host_families`).
            let written = !is_learned_description(ep.description.as_deref());
            if written && !entry.3 {
                entry.3 = true;
                entry.2 = ep.description.clone();
            } else if entry.2.is_none() && (written || !entry.3) {
                entry.2 = ep.description.clone();
            }
        }

        // Post-process to dedup and merge port ranges per group
        let mut endpoints: Vec<WhitelistEndpoint> = Vec::with_capacity(groups.len());
        for (key, (ports, mut ips, description, _written, labels)) in groups {
            // Merge port ranges again (in case multiple endpoints added overlapping specs)
            let merged_ports = {
                // Convert to Option<u16> + list and reuse normalize
                fn merge_all(list: Vec<PortSpec>) -> Vec<PortSpec> {
                    let mut ranges: Vec<(u16, u16)> = Vec::new();
                    for spec in list {
                        match spec {
                            PortSpec::Single(v) => ranges.push((v, v)),
                            PortSpec::Range { start, end } => {
                                let (a, b) = if start <= end {
                                    (start, end)
                                } else {
                                    (end, start)
                                };
                                ranges.push((a, b));
                            }
                        }
                    }
                    if ranges.is_empty() {
                        return Vec::new();
                    }
                    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
                    let mut merged: Vec<(u16, u16)> = Vec::new();
                    for (s, e) in ranges {
                        if let Some(last) = merged.last_mut() {
                            if s <= last.1.saturating_add(1) {
                                if e > last.1 {
                                    last.1 = e;
                                }
                                continue;
                            }
                        }
                        merged.push((s, e));
                    }
                    merged
                        .into_iter()
                        .map(|(s, e)| {
                            if s == e {
                                PortSpec::Single(s)
                            } else {
                                PortSpec::Range { start: s, end: e }
                            }
                        })
                        .collect()
                }
                merge_all(ports)
            };

            // Dedup IPs strings
            ips.sort();
            ips.dedup();
            let (ip, ips) = if ips.len() > 1 {
                (None, Some(ips))
            } else if ips.len() == 1 {
                (Some(ips[0].clone()), None)
            } else {
                (None, None)
            };

            // Preserve single domain when exactly one, else store in `domains`
            let (domain_single, domains_list) = if key.domains.len() == 1 {
                (Some(key.domains[0].clone()), None)
            } else if key.domains.is_empty() {
                (None, None)
            } else {
                (None, Some(key.domains.clone()))
            };

            let (port, ports) = if merged_ports.len() == 1 {
                match merged_ports[0] {
                    PortSpec::Single(v) => (Some(v), None),
                    PortSpec::Range { start, end } => {
                        if start == end {
                            (Some(start), None)
                        } else {
                            (None, Some(merged_ports))
                        }
                    }
                }
            } else if merged_ports.is_empty() {
                (None, None)
            } else {
                (None, Some(merged_ports))
            };

            endpoints.push(WhitelistEndpoint {
                domain: domain_single,
                domains: domains_list,
                ip,
                port,
                protocol: key.protocol,
                as_number: key.as_number,
                as_country: labels.0,
                as_owner: labels.1,
                process: key.process,
                description,
                ports,
                ips: ips,
                unresolved_only: key.unresolved_only.then_some(true),
            });
        }

        WhitelistInfo {
            name: input.name.clone(),
            extends: input.extends.clone(),
            endpoints,
        }
    }

    /// The whitelist without the learned families the measured policy in
    /// force would not form ([`policy_keeps_family`]: no family at the
    /// family's label, or `<chars>` where only digits may vary). Their names
    /// no longer conform, so a learning run that meets them learns them
    /// again under the policy. Without a policy nothing is dropped: a reading
    /// that was not measured neither narrows nor widens. Families a person
    /// wrote and every other entry are kept. [`Whitelists::fold_host_families`]
    /// and [`Whitelists::augment_with_sessions`] (before it matches the
    /// sessions) both call it.
    fn drop_disallowed_families(
        input: &WhitelistInfo,
        ownership: Option<&HostOwnership>,
    ) -> WhitelistInfo {
        let endpoints = input
            .endpoints
            .iter()
            .enumerate()
            .filter(
                |(index, endpoint)| match family_candidate(*index, endpoint) {
                    Some(FamilyCandidate {
                        labels,
                        kind: CandidateKind::Family { varying, span, .. },
                        ..
                    }) => policy_keeps_family(&labels, varying, span, ownership),
                    _ => true,
                },
            )
            .map(|(_, endpoint)| endpoint.clone())
            .collect();
        WhitelistInfo {
            name: input.name.clone(),
            extends: input.extends.clone(),
            endpoints,
        }
    }

    /// Fold the learned names of a whitelist into host families.
    ///
    /// Members are the entries the learner wrote for one plain name (their
    /// description starts with [`LEARNED_ENTRY_DESCRIPTION_PREFIX`]; `domain`
    /// set, no `domains`, no process, not `unresolved_only`) that agree on
    /// what gates a named session besides its name: protocol and ports. The AS
    /// fields are not compared: a session with a name matches an entry with
    /// domains by name alone, and one host answers from several networks. A
    /// learned family (description starting with
    /// [`LEARNED_FAMILY_DESCRIPTION_PREFIX`] and naming its pattern and count)
    /// grows when a new member fits its template, and only then. Entries a
    /// person wrote, patterns, process-bound and address-only entries are never
    /// touched.
    ///
    /// The members have the same number of labels and differ in one label.
    /// Who owns that label decides the form ([`HostOwnership`]):
    /// - in the public suffix, or the registrant's own label: no family;
    /// - under a shared-hosting suffix: the members differ only in one run of
    ///   ASCII digits, matched as `<digits:1-N>` where N is the longest run
    ///   seen;
    /// - below one owner's registrable domain: the members' longest common
    ///   prefix and suffix in that label are kept and `<chars>` stands for the
    ///   rest of the label.
    ///
    /// The label keeps at least [`MIN_FAMILY_FIXED_CHARS`] fixed characters,
    /// and a family has at least two distinct members. Without ownership facts
    /// (`ownership` is `None`) only digit families form, never in the last
    /// two labels (three under a two-letter top-level label).
    ///
    /// The family entry carries its members' addresses (their stand-in for
    /// unnamed sessions), their ports and protocol, their AS fields where they
    /// all agree, and a description naming the pattern, the member count and,
    /// for a digit family, why only digits vary. Folding the result again
    /// changes nothing.
    ///
    /// With ownership facts, a learned family the policy in force would not
    /// form (no family at its label, or `<chars>` where only digits may vary)
    /// is dropped first: its names no longer conform, and a learning run that
    /// meets them learns them again under the policy. A family is formed by
    /// the same rule, read on its pattern: a family the fold forms is never
    /// one the next fold drops. Without them no family is dropped.
    ///
    /// Learning paths call it after [`Whitelists::factorize_whitelist`];
    /// loading a whitelist ([`set_custom_whitelists`]) never does.
    pub fn fold_host_families(
        input: &WhitelistInfo,
        ownership: Option<&HostOwnership>,
    ) -> WhitelistInfo {
        let input = &Whitelists::drop_disallowed_families(input, ownership);
        let candidates: Vec<FamilyCandidate> = input
            .endpoints
            .iter()
            .enumerate()
            .filter_map(|(index, endpoint)| family_candidate(index, endpoint))
            .collect();
        let mut folded = vec![false; input.endpoints.len()];
        let mut families: Vec<WhitelistEndpoint> = Vec::new();
        let longest = candidates.iter().map(|c| c.labels.len()).max().unwrap_or(0);
        // Leftmost label first: a name is folded on its deepest varying
        // label, and an entry folded at one position is not folded again.
        for varying in 0..longest {
            let mut groups: BTreeMap<FamilyGroupKey, Vec<usize>> = BTreeMap::new();
            for (position, candidate) in candidates.iter().enumerate() {
                if folded[candidate.index] || candidate.labels.len() <= varying {
                    continue;
                }
                if let CandidateKind::Family { varying: own, .. } = candidate.kind {
                    if own != varying {
                        continue;
                    }
                }
                let endpoint = &input.endpoints[candidate.index];
                let mut labels = candidate.labels.clone();
                labels[varying].clear();
                groups
                    .entry(FamilyGroupKey {
                        protocol: endpoint.protocol.as_ref().map(|p| p.to_uppercase()),
                        ports: endpoint.port_ranges(),
                        labels,
                        varying,
                    })
                    .or_default()
                    .push(position);
            }
            for (key, members) in &groups {
                for family in fold_group(key, members, &candidates, input, ownership) {
                    for &index in &family.sources {
                        folded[index] = true;
                    }
                    families.push(family.endpoint);
                }
            }
        }

        let mut endpoints: Vec<WhitelistEndpoint> = input
            .endpoints
            .iter()
            .enumerate()
            .filter(|(index, _)| !folded[*index])
            .map(|(_, endpoint)| endpoint.clone())
            .collect();
        endpoints.extend(families);
        WhitelistInfo {
            name: input.name.clone(),
            extends: input.extends.clone(),
            endpoints,
        }
    }
}

/// A learned entry that may take part in a host family.
struct FamilyCandidate {
    /// Index of the entry in the whitelist.
    index: usize,
    /// The name's lowercase labels; a family's pattern label stays in place.
    labels: Vec<String>,
    kind: CandidateKind,
}

enum CandidateKind {
    /// A name learned from one destination.
    Plain,
    /// A learned family: its varying label is `head`, the span, `tail`.
    Family {
        varying: usize,
        head: String,
        span: FamilySpan,
        tail: String,
        count: usize,
    },
}

/// Characters a family's head or tail may hold (none is fine).
fn is_plain_label_part(part: &str) -> bool {
    part.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether a description is one the learner writes (an entry for one
/// destination, or a family).
pub(crate) fn is_learned_description(description: Option<&str>) -> bool {
    description.map_or(false, |d| {
        d.starts_with(LEARNED_ENTRY_DESCRIPTION_PREFIX)
            || d.starts_with(LEARNED_FAMILY_DESCRIPTION_PREFIX)
    })
}

/// The member count a learned family's description gives, when the
/// description is the learner's own for this pattern.
fn learned_family_count(description: &str, pattern: &str) -> Option<usize> {
    let rest = description
        .strip_prefix(LEARNED_FAMILY_DESCRIPTION_PREFIX)?
        .strip_prefix(pattern)?
        .strip_prefix(" from ")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let count: usize = rest[..digits].parse().ok()?;
    (rest[digits..].starts_with(" names") && count >= 2).then_some(count)
}

fn family_candidate(index: usize, endpoint: &WhitelistEndpoint) -> Option<FamilyCandidate> {
    if endpoint.process.is_some()
        || endpoint.is_unresolved_only()
        || endpoint.domains.as_ref().map_or(false, |d| !d.is_empty())
    {
        return None;
    }
    let name = endpoint.domain.as_deref()?;
    let description = endpoint.description.as_deref().unwrap_or_default();
    if description.starts_with(LEARNED_ENTRY_DESCRIPTION_PREFIX) {
        return Some(FamilyCandidate {
            index,
            labels: plain_host_labels(name)?,
            kind: CandidateKind::Plain,
        });
    }
    let count = learned_family_count(description, name)?;
    let labels: Vec<String> = name.split('.').map(|l| l.to_ascii_lowercase()).collect();
    if labels.len() < 2 {
        return None;
    }
    let mut varying = None;
    for (position, label) in labels.iter().enumerate() {
        if label.contains(['<', '>']) {
            if varying.is_some() {
                return None;
            }
            varying = Some(position);
        } else if !is_plain_label(label) {
            return None;
        }
    }
    let varying = varying?;
    let family = parse_family_pattern(&labels[varying])?;
    if !is_plain_label_part(family.head) || !is_plain_label_part(family.tail) {
        return None;
    }
    let kind = CandidateKind::Family {
        varying,
        head: family.head.to_string(),
        span: family.span,
        tail: family.tail.to_string(),
        count,
    };
    Some(FamilyCandidate {
        index,
        labels,
        kind,
    })
}

/// Learned entries that may fold together: same protocol and ports, same
/// labels but the one at `varying`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FamilyGroupKey {
    protocol: Option<String>,
    ports: Vec<(u16, u16)>,
    /// The name's labels, the varying one left empty.
    labels: Vec<String>,
    varying: usize,
}

/// A family formed (or grown) from some members of a group.
struct FamilyCluster {
    head: String,
    span: FamilySpan,
    tail: String,
    count: usize,
    /// Indices of the entries it replaces.
    sources: Vec<usize>,
}

/// A family entry and the entries it replaces.
struct FoldedFamily {
    sources: Vec<usize>,
    endpoint: WhitelistEndpoint,
}

fn fold_group(
    key: &FamilyGroupKey,
    members: &[usize],
    candidates: &[FamilyCandidate],
    input: &WhitelistInfo,
    ownership: Option<&HostOwnership>,
) -> Vec<FoldedFamily> {
    // The distinct values of the varying label, each with its entries (one
    // name can be learned under several networks), and the learned families.
    let mut plain: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut families: Vec<&FamilyCandidate> = Vec::new();
    let mut form = FamilyForm::OneLabel;
    for &member in members {
        let candidate = &candidates[member];
        match candidate.kind {
            CandidateKind::Plain => {
                form = form.stricter(family_form(&candidate.labels, key.varying, ownership));
                plain
                    .entry(candidate.labels[key.varying].clone())
                    .or_default()
                    .push(candidate.index);
            }
            CandidateKind::Family { .. } => families.push(candidate),
        }
    }
    // A family grows only from a new observation.
    if plain.is_empty() {
        return Vec::new();
    }
    let clusters = match &form {
        FamilyForm::NoFamily => return Vec::new(),
        FamilyForm::Digits { .. } => digit_families(&plain, &families),
        FamilyForm::OneLabel => label_families(&plain, &families),
    };
    // The members' form allows the cluster; its pattern must too, by the rule
    // the drop reads: a pattern that could complete a listed suffix (or
    // reach the registrable domain) is refused here rather than formed and
    // dropped by the next fold.
    clusters
        .into_iter()
        .filter(|cluster| {
            policy_keeps_family(
                &cluster_pattern_labels(key, cluster),
                key.varying,
                cluster.span,
                ownership,
            )
        })
        .map(|cluster| family_endpoint(key, &form, cluster, input))
        .collect()
}

/// Whether the measured policy in force keeps a family whose pattern has the
/// lowercase `labels`, varying at `varying` by `span`: the form it gives the
/// pattern's labels ([`family_form`], which reads a family's label as every
/// label its span can take) must allow the span. No family refuses it, and
/// digits refuse a `<chars>` span. Without a policy every family is kept.
/// The drop of a learned family and the formation of a new one read this
/// one rule.
fn policy_keeps_family(
    labels: &[String],
    varying: usize,
    span: FamilySpan,
    ownership: Option<&HostOwnership>,
) -> bool {
    if ownership.is_none() {
        return true;
    }
    match family_form(labels, varying, ownership) {
        FamilyForm::NoFamily => false,
        FamilyForm::Digits { .. } => span != FamilySpan::Chars,
        FamilyForm::OneLabel => true,
    }
}

/// The lowercase labels of the pattern a cluster would write.
fn cluster_pattern_labels(key: &FamilyGroupKey, cluster: &FamilyCluster) -> Vec<String> {
    let mut labels = key.labels.clone();
    labels[key.varying] = format!("{}{}{}", cluster.head, cluster.span.token(), cluster.tail);
    labels
}

/// A run of a label: ASCII digits, other characters, or a family's digit span.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum LabelRun {
    Text(String),
    Digits(String),
    Span(usize),
}

impl LabelRun {
    fn text(&self) -> &str {
        match self {
            LabelRun::Text(text) | LabelRun::Digits(text) => text,
            LabelRun::Span(_) => "",
        }
    }
}

/// A label split into maximal runs of ASCII digits and of other characters.
fn label_runs(label: &str) -> Vec<LabelRun> {
    let mut runs = Vec::new();
    let mut current = String::new();
    let mut digits = false;
    for c in label.chars() {
        let is_digit = c.is_ascii_digit();
        if !current.is_empty() && is_digit != digits {
            let text = std::mem::take(&mut current);
            runs.push(if digits {
                LabelRun::Digits(text)
            } else {
                LabelRun::Text(text)
            });
        }
        digits = is_digit;
        current.push(c);
    }
    if !current.is_empty() {
        runs.push(if digits {
            LabelRun::Digits(current)
        } else {
            LabelRun::Text(current)
        });
    }
    runs
}

/// One value of the varying label in a digit group.
struct DigitValue {
    runs: Vec<LabelRun>,
    /// The runs that may vary: every digit run of a name, a family's span.
    positions: Vec<usize>,
    plain: bool,
    count: usize,
    sources: Vec<usize>,
}

/// Digit families of a group: values identical outside one run of digits.
/// The largest set of values that agree at one position folds first.
fn digit_families(
    plain: &BTreeMap<String, Vec<usize>>,
    families: &[&FamilyCandidate],
) -> Vec<FamilyCluster> {
    let mut values: Vec<DigitValue> = Vec::new();
    for (label, sources) in plain {
        let runs = label_runs(label);
        let positions = runs
            .iter()
            .enumerate()
            .filter(|(_, run)| matches!(run, LabelRun::Digits(_)))
            .map(|(position, _)| position)
            .collect();
        values.push(DigitValue {
            runs,
            positions,
            plain: true,
            count: 1,
            sources: sources.clone(),
        });
    }
    for family in families {
        let CandidateKind::Family {
            head,
            span: FamilySpan::Digits(max),
            tail,
            count,
            ..
        } = &family.kind
        else {
            // A `<chars>` family is wider than digits allow here: left as it is.
            continue;
        };
        let mut runs = label_runs(head);
        let tail_runs = label_runs(tail);
        // A span next to a digit run is not one run of digits.
        if matches!(runs.last(), Some(LabelRun::Digits(_)))
            || matches!(tail_runs.first(), Some(LabelRun::Digits(_)))
        {
            continue;
        }
        let position = runs.len();
        runs.push(LabelRun::Span(*max));
        runs.extend(tail_runs);
        values.push(DigitValue {
            runs,
            positions: vec![position],
            plain: false,
            count: *count,
            sources: vec![family.index],
        });
    }

    let mut taken = vec![false; values.len()];
    let mut clusters = Vec::new();
    loop {
        let mut groups: BTreeMap<(usize, Vec<LabelRun>), Vec<usize>> = BTreeMap::new();
        for (index, value) in values.iter().enumerate() {
            if taken[index] {
                continue;
            }
            for &position in &value.positions {
                let mut shape = value.runs.clone();
                shape[position] = LabelRun::Span(0);
                groups.entry((position, shape)).or_default().push(index);
            }
        }
        let longest_run = |members: &[usize], position: usize| -> usize {
            members
                .iter()
                .map(|&m| match &values[m].runs[position] {
                    LabelRun::Digits(digits) => digits.len(),
                    LabelRun::Span(max) => *max,
                    LabelRun::Text(_) => 0,
                })
                .max()
                .unwrap_or(0)
        };
        let best = groups
            .into_iter()
            .filter(|((position, shape), members)| {
                let fixed: usize = shape.iter().map(|run| run.text().len()).sum();
                members.len() >= 2
                    && members.iter().any(|&m| values[m].plain)
                    && fixed >= MIN_FAMILY_FIXED_CHARS
                    && longest_run(members, *position) <= MAX_FAMILY_DIGITS
            })
            .max_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| b.0.cmp(&a.0)));
        let Some(((position, shape), members)) = best else {
            break;
        };
        let head: String = shape[..position].iter().map(LabelRun::text).collect();
        let tail: String = shape[position + 1..].iter().map(LabelRun::text).collect();
        clusters.push(FamilyCluster {
            head,
            span: FamilySpan::Digits(longest_run(&members, position)),
            tail,
            count: members.iter().map(|&m| values[m].count).sum(),
            sources: members
                .iter()
                .flat_map(|&m| values[m].sources.iter().copied())
                .collect(),
        });
        for m in members {
            taken[m] = true;
        }
    }
    clusters
}

/// One cluster of the varying label in a one-label group.
struct LabelCluster {
    prefix: String,
    suffix: String,
    /// The length of the shortest member, or a lower bound for a family's.
    min_len: usize,
    count: usize,
    values: usize,
    plain: bool,
    alive: bool,
    sources: Vec<usize>,
}

fn common_prefix(a: &str, b: &str) -> String {
    let n = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    a[..n].to_string()
}

fn common_suffix(a: &str, b: &str) -> String {
    let n = a
        .bytes()
        .rev()
        .zip(b.bytes().rev())
        .take_while(|(x, y)| x == y)
        .count();
    a[a.len() - n..].to_string()
}

/// The prefix and suffix two clusters would keep together, or `None` when
/// they keep fewer than [`MIN_FAMILY_FIXED_CHARS`] characters or neither
/// holds a new observation. Every member keeps at least one character for
/// the span.
fn merged_ends(a: &LabelCluster, b: &LabelCluster) -> Option<(String, String)> {
    if !(a.plain || b.plain) {
        return None;
    }
    let mut prefix = common_prefix(&a.prefix, &b.prefix);
    let mut suffix = common_suffix(&a.suffix, &b.suffix);
    let min_len = a.min_len.min(b.min_len);
    while prefix.len() + suffix.len() >= min_len {
        if prefix.len() >= suffix.len() {
            prefix.pop();
        } else {
            suffix.remove(0);
        }
    }
    (prefix.len() + suffix.len() >= MIN_FAMILY_FIXED_CHARS).then_some((prefix, suffix))
}

/// One-label families of a group: clusters merge, the pair keeping the
/// most fixed characters first, while they keep at least
/// [`MIN_FAMILY_FIXED_CHARS`].
fn label_families(
    plain: &BTreeMap<String, Vec<usize>>,
    families: &[&FamilyCandidate],
) -> Vec<FamilyCluster> {
    let mut clusters: Vec<LabelCluster> = plain
        .iter()
        .map(|(label, sources)| LabelCluster {
            prefix: label.clone(),
            suffix: label.clone(),
            min_len: label.len(),
            count: 1,
            values: 1,
            plain: true,
            alive: true,
            sources: sources.clone(),
        })
        .collect();
    for family in families {
        if let CandidateKind::Family {
            head, tail, count, ..
        } = &family.kind
        {
            clusters.push(LabelCluster {
                prefix: head.clone(),
                suffix: tail.clone(),
                min_len: head.len() + tail.len() + 1,
                count: *count,
                values: 1,
                plain: false,
                alive: true,
                sources: vec![family.index],
            });
        }
    }

    let mut heap: BinaryHeap<(usize, Reverse<(String, String, usize, usize)>)> = BinaryHeap::new();
    for a in 0..clusters.len() {
        for b in a + 1..clusters.len() {
            if let Some((prefix, suffix)) = merged_ends(&clusters[a], &clusters[b]) {
                heap.push((prefix.len() + suffix.len(), Reverse((prefix, suffix, a, b))));
            }
        }
    }
    while let Some((_, Reverse((prefix, suffix, a, b)))) = heap.pop() {
        if !clusters[a].alive || !clusters[b].alive {
            continue;
        }
        clusters[a].alive = false;
        clusters[b].alive = false;
        let mut sources = std::mem::take(&mut clusters[a].sources);
        sources.extend(std::mem::take(&mut clusters[b].sources));
        let merged = LabelCluster {
            prefix,
            suffix,
            min_len: clusters[a].min_len.min(clusters[b].min_len),
            count: clusters[a].count + clusters[b].count,
            values: clusters[a].values + clusters[b].values,
            plain: clusters[a].plain || clusters[b].plain,
            alive: true,
            sources,
        };
        let new = clusters.len();
        clusters.push(merged);
        for other in 0..new {
            if !clusters[other].alive {
                continue;
            }
            if let Some((prefix, suffix)) = merged_ends(&clusters[other], &clusters[new]) {
                heap.push((
                    prefix.len() + suffix.len(),
                    Reverse((prefix, suffix, other, new)),
                ));
            }
        }
    }
    clusters
        .into_iter()
        .filter(|cluster| cluster.alive && cluster.values >= 2)
        .map(|cluster| FamilyCluster {
            head: cluster.prefix,
            span: FamilySpan::Chars,
            tail: cluster.suffix,
            count: cluster.count,
            sources: cluster.sources,
        })
        .collect()
}

/// The value every one of `values` holds, if they all hold the same one.
fn agreed<T: PartialEq>(mut values: impl Iterator<Item = Option<T>>) -> Option<T> {
    let first = values.next()??;
    values.all(|v| v.as_ref() == Some(&first)).then_some(first)
}

fn family_endpoint(
    key: &FamilyGroupKey,
    form: &FamilyForm,
    cluster: FamilyCluster,
    input: &WhitelistInfo,
) -> FoldedFamily {
    let pattern = cluster_pattern_labels(key, &cluster).join(".");
    let sources: Vec<&WhitelistEndpoint> = cluster
        .sources
        .iter()
        .map(|&index| &input.endpoints[index])
        .collect();
    let mut addresses: Vec<String> = sources
        .iter()
        .flat_map(|e| e.ip.iter().chain(e.ips.iter().flatten()).cloned())
        .collect();
    addresses.sort();
    addresses.dedup();
    let (ip, ips) = match addresses.len() {
        0 => (None, None),
        1 => (addresses.pop(), None),
        _ => (None, Some(addresses)),
    };
    let mut description = format!(
        "{}{} from {} names",
        LEARNED_FAMILY_DESCRIPTION_PREFIX, pattern, cluster.count
    );
    if let FamilyForm::Digits { shared_suffix } = form {
        match shared_suffix {
            Some(suffix) => description.push_str(&format!(
                ": {} is shared hosting, only the digits vary",
                suffix
            )),
            None => description.push_str(": host ownership not measured, only the digits vary"),
        }
    }
    let first = sources[0];
    let endpoint = WhitelistEndpoint {
        domain: Some(pattern),
        domains: None,
        ip,
        ips,
        port: first.port,
        ports: first.ports.clone(),
        protocol: first.protocol.clone(),
        as_number: agreed(sources.iter().map(|e| e.as_number)),
        as_country: agreed(sources.iter().map(|e| e.as_country.clone())),
        as_owner: agreed(sources.iter().map(|e| e.as_owner.clone())),
        process: None,
        description: Some(description),
        unresolved_only: None,
    };
    FoldedFamily {
        sources: cluster.sources,
        endpoint,
    }
}

/// A whitelist read under the policy in force, the learning paths' first
/// step ([`Whitelists::augment_with_sessions`] and the capture's augment):
/// a learned family of `custom_whitelist` that the policy would not form is
/// dropped ([`Whitelists::drop_disallowed_families`]), and sessions are then
/// matched against the whitelist `whitelist_name` of what is left (with its
/// `extends` chain). A session under a dropped family therefore does not
/// conform, and the run that drops the family learns its names under the
/// policy. A whitelist that is not defined conforms nothing.
pub(crate) struct ReadUnderPolicy {
    /// `base` without the learned families of `custom_whitelist` the policy
    /// in force would not form.
    pub(crate) kept: WhitelistsJSON,
    whitelist_name: String,
    /// The endpoints of `whitelist_name` in `kept`, flattened once for every
    /// session (see [`Whitelists::match_session`]).
    endpoints: Result<Vec<WhitelistEndpoint>>,
}

impl ReadUnderPolicy {
    pub(crate) fn new(
        base: &WhitelistsJSON,
        whitelist_name: &str,
        ownership: Option<&HostOwnership>,
    ) -> Self {
        let mut kept = base.clone();
        for info in kept
            .whitelists
            .iter_mut()
            .filter(|info| info.name == CUSTOM_WHITELIST_NAME)
        {
            *info = Whitelists::drop_disallowed_families(info, ownership);
        }
        let endpoints = Whitelists::new_from_json(kept.clone())
            .get_all_endpoints(whitelist_name, &mut HashSet::new());
        ReadUnderPolicy {
            kept,
            whitelist_name: whitelist_name.to_string(),
            endpoints,
        }
    }

    /// Whether the whitelist read under the policy covers `session`: a
    /// session that is not egress is not judged ([`is_egress_session`]), an
    /// egress session is covered when it conforms.
    pub(crate) fn covers(&self, session: &SessionInfo) -> bool {
        !is_egress_session(session)
            || self.endpoints.as_ref().map_or(false, |endpoints| {
                match_endpoints(&self.whitelist_name, endpoints, &SessionFields::of(session)).0
            })
    }
}

/// Result of [`Whitelists::augment_with_sessions`].
#[derive(Debug, Clone)]
pub struct AugmentOutcome {
    /// The base whitelist plus the learned entries, factorized.
    pub whitelist: WhitelistsJSON,
    /// Entries of the new `custom_whitelist` that allow something the base,
    /// read under the policy in force, did not: a learned family the policy
    /// drops allows nothing there, so the names learned in its place count.
    pub added: Vec<WhitelistEndpoint>,
    /// Egress sessions evaluated.
    pub evaluated: usize,
    /// Egress sessions that did not conform to the base whitelist, read under
    /// the policy in force.
    pub non_conforming: usize,
}

/// A key of everything in `ep` that changes what it allows: its names,
/// addresses and ports (lists in a stable order), protocol, AS fields (the
/// number alone where there is one, see [`WhitelistEndpoint::network_words`]),
/// process and whether it covers unnamed sessions only. Two entries with the
/// same key allow the same sessions; the description is not part of it.
pub(crate) fn endpoint_fingerprint(ep: &WhitelistEndpoint) -> String {
    // Normalize ports and ips to stable JSON for hashing/dedup
    let mut obj = serde_json::json!({
        "domain": ep.domain,
        "domains": ep.domains,
        "ip": ep.ip,
        "port": ep.port,
        "protocol": ep.protocol,
        "as_number": ep.as_number,
        "as_country": ep.network_words().0,
        "as_owner": ep.network_words().1,
        "process": ep.process,
        "unresolved_only": ep.is_unresolved_only(),
    });
    if let Some(domains) = &ep.domains {
        let mut d = domains.clone();
        d.sort();
        obj["domains"] = serde_json::Value::Array(
            d.into_iter()
                .map(|s| serde_json::Value::String(s))
                .collect(),
        );
    }
    if let Some(ports) = &ep.ports {
        let mut ports_norm: Vec<serde_json::Value> = ports
            .iter()
            .map(|p| match p {
                PortSpec::Single(v) => serde_json::json!({"single": v}),
                PortSpec::Range { start, end } => {
                    serde_json::json!({"start": start, "end": end})
                }
            })
            .collect();
        ports_norm.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
        obj["ports"] = serde_json::Value::Array(ports_norm);
    }
    if let Some(ips) = &ep.ips {
        let mut ips_norm = ips.clone();
        ips_norm.sort();
        obj["ips"] = serde_json::Value::Array(
            ips_norm
                .into_iter()
                .map(|s| serde_json::Value::String(s))
                .collect(),
        );
    }
    obj.to_string()
}

/// Parse and check a custom whitelist JSON before anything is loaded: it
/// must parse (unknown fields are refused), define `custom_whitelist`, and
/// every whitelist in it must resolve its `extends` chain within the JSON.
/// A custom whitelist replaces the built-in lists, so a parent it names that
/// the JSON does not define would leave the list without those endpoints.
pub fn parse_custom_whitelists(whitelist_json: &str) -> Result<WhitelistsJSON> {
    let parsed: WhitelistsJSON =
        serde_json::from_str(whitelist_json).context("the custom whitelist JSON is malformed")?;
    if !parsed
        .whitelists
        .iter()
        .any(|info| info.name == CUSTOM_WHITELIST_NAME)
    {
        return Err(anyhow!(
            "the custom whitelist JSON defines no whitelist named '{}'",
            CUSTOM_WHITELIST_NAME
        ));
    }
    let model = Whitelists::new_from_json(parsed.clone());
    for info in &parsed.whitelists {
        model
            .get_all_endpoints(&info.name, &mut HashSet::new())
            .with_context(|| format!("whitelist '{}' does not resolve", info.name))?;
    }
    Ok(parsed)
}

/// Whether a destination's name, with this source, came only from a reverse
/// lookup of its address: no observed DNS answer and no TLS ClientHello
/// named it. The one place the capture path and [`SessionFields::of`] decide
/// it ([`endpoint_matches_fields`]).
fn name_from_reverse_lookup_only(source: DomainResolutionType) -> bool {
    source == DomainResolutionType::Reverse
}

/// The destination name `endpoint` reads for a session: none for an entry
/// restricted to destinations without a name when the name came from a
/// reverse lookup alone ([`name_from_reverse_lookup_only`]), else the
/// session's.
fn effective_domain<'a>(
    fields: &SessionFields<'a>,
    endpoint: &WhitelistEndpoint,
) -> Option<&'a str> {
    if fields.domain_from_reverse_lookup && endpoint.is_unresolved_only() {
        None
    } else {
        fields.domain
    }
}

/// The session attributes an endpoint is matched on.
struct SessionFields<'a> {
    domain: Option<&'a str>,
    /// See [`name_from_reverse_lookup_only`].
    domain_from_reverse_lookup: bool,
    ip: String,
    port: u16,
    protocol: String,
    as_number: Option<u32>,
    as_country: Option<&'a str>,
    as_owner: Option<&'a str>,
    process: Option<&'a str>,
}

impl<'a> SessionFields<'a> {
    fn of(session: &'a SessionInfo) -> Self {
        SessionFields {
            domain: session.dst_domain.as_deref(),
            domain_from_reverse_lookup: name_from_reverse_lookup_only(session.dst_domain_type),
            ip: session.session.dst_ip.to_string(),
            port: session.session.dst_port,
            protocol: session.session.protocol.to_string(),
            as_number: session.dst_asn.as_ref().map(|asn| asn.as_number),
            as_country: session.dst_asn.as_ref().map(|asn| asn.country.as_str()),
            as_owner: session.dst_asn.as_ref().map(|asn| asn.owner.as_str()),
            process: session.l7.as_ref().map(|l7| l7.process_name.as_str()),
        }
    }
}

/// What identified a conforming session in the entry it matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchBasis {
    /// The entry's domains, for a destination with an identifying name
    /// ([`is_identifying_domain`]).
    Name,
    /// The entry's addresses.
    Address,
    /// Neither: the entry's AS fields, or only its protocol, ports and
    /// process.
    Network,
}

/// The entry a conforming session matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryMatch {
    /// What identified the session in the entry.
    pub basis: MatchBasis,
    /// The entry's position: in the whitelist's own `endpoints` when it is
    /// below their number, else among the entries the whitelist inherits,
    /// which follow its own. The first entry that matches is the one named.
    pub index: usize,
}

impl MatchBasis {
    /// The identity of `endpoint` that matched a session whose destination
    /// name, as the endpoint reads it ([`effective_domain`]), is
    /// `session_domain`, the endpoint having matched it: its domains for a
    /// named destination, else its addresses, else its other fields. It
    /// follows the branches of [`endpoint_matches_with_reason`].
    fn of_match(session_domain: Option<&str>, endpoint: &WhitelistEndpoint) -> Self {
        let domain_specified =
            endpoint.domain.is_some() || endpoint.domains.as_ref().map_or(false, |v| !v.is_empty());
        let ip_specified =
            endpoint.ip.is_some() || endpoint.ips.as_ref().map_or(false, |list| !list.is_empty());
        if domain_specified {
            if is_identifying_domain(session_domain) {
                MatchBasis::Name
            } else {
                MatchBasis::Address
            }
        } else if ip_specified {
            MatchBasis::Address
        } else {
            MatchBasis::Network
        }
    }
}

/// How the destination names of the sessions a whitelist matched by name
/// ([`MatchBasis::Name`]) were measured ([`NameConfirmation`]), for an
/// evaluation's report. Sessions matched otherwise, and sessions that do
/// not conform, are not counted. Each matched session is in exactly one of
/// the other counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NameMatchCounts {
    /// Sessions matched by their destination name.
    pub matched: usize,
    /// Of those, names the capture observed a DNS answer giving the address
    /// for.
    pub answered: usize,
    /// Of those, reverse names of the address whose forward lookup returned
    /// it.
    pub reverse_confirmed: usize,
    /// Of those, reverse names of the address whose forward lookup answered
    /// that the name does not exist.
    pub refuted_no_such_name: usize,
    /// Of those, reverse names of the address whose forward lookup answered
    /// with no address of its family.
    pub refuted_no_records: usize,
    /// Of those, reverse names of the address whose forward lookup answered
    /// with other addresses only.
    pub refuted_other_addresses: usize,
    /// Of those, names the capture observed DNS answers for, with other
    /// addresses only.
    pub not_this_name: usize,
    /// Of those, names the capture observed no DNS answer for.
    pub unobserved: usize,
    /// Of those, names not measured: the capture does not measure names,
    /// sessions read from another process, a forward check without an
    /// answer yet, a name newer than the measurement.
    pub unmeasured: usize,
}

impl NameMatchCounts {
    /// Count one evaluated session: its match basis (`None` when it does
    /// not conform) and its destination name's measurement.
    pub fn add(&mut self, basis: Option<MatchBasis>, confirmation: NameConfirmation) {
        if basis != Some(MatchBasis::Name) {
            return;
        }
        self.matched += 1;
        match confirmation {
            NameConfirmation::Answered => self.answered += 1,
            NameConfirmation::ReverseConfirmed => self.reverse_confirmed += 1,
            NameConfirmation::RefutedNoSuchName => self.refuted_no_such_name += 1,
            NameConfirmation::RefutedNoRecords => self.refuted_no_records += 1,
            NameConfirmation::RefutedOtherAddresses => self.refuted_other_addresses += 1,
            NameConfirmation::NotThisName => self.not_this_name += 1,
            NameConfirmation::Unobserved => self.unobserved += 1,
            // A name the session did not have when it was measured.
            NameConfirmation::Unmeasured | NameConfirmation::NoName => self.unmeasured += 1,
        }
    }
}

/// Match a session against a flattened endpoint list.
fn match_endpoints(
    whitelist_name: &str,
    endpoints: &[WhitelistEndpoint],
    fields: &SessionFields,
) -> (bool, Option<String>) {
    let (matches, reason, _entry) = match_endpoints_with_entry(whitelist_name, endpoints, fields);
    (matches, reason)
}

/// [`match_endpoints`], with the [`MatchBasis`] of the first endpoint that
/// matched.
fn match_endpoints_with_entry(
    whitelist_name: &str,
    endpoints: &[WhitelistEndpoint],
    fields: &SessionFields,
) -> (bool, Option<String>, Option<EntryMatch>) {
    if endpoints.is_empty() {
        return (
            false,
            Some(format!(
                "Whitelist '{}' contains no endpoints",
                whitelist_name
            )),
            None,
        );
    }
    for (index, endpoint) in endpoints.iter().enumerate() {
        let (matches, _reason) = endpoint_matches_fields(fields, endpoint);
        if matches {
            return (
                true,
                None,
                Some(EntryMatch {
                    basis: MatchBasis::of_match(effective_domain(fields, endpoint), endpoint),
                    index,
                }),
            );
        }
    }
    (
        false,
        Some(format!(
            "No matching endpoint found in whitelist '{}' for domain: {:?}, ip: {}, port: {}, protocol: {}, ASN: {:?}, country: {:?}, owner: {:?}, process: {:?}",
            whitelist_name,
            fields.domain,
            fields.ip,
            fields.port,
            fields.protocol,
            fields.as_number,
            fields.as_country,
            fields.as_owner,
            fields.process
        )),
        None,
    )
}

lazy_static! {
    static ref LISTS: CloudModel<Whitelists> = {
        let model = CloudModel::initialize(WHITELISTS_FILE_NAME.to_string(), &whitelists_json(), |data| {
            let whitelist_info_json: WhitelistsJSON =
                serde_json::from_str(data).with_context(|| "Failed to parse JSON data")?;
            Ok(Whitelists::new_from_json(whitelist_info_json))
        });
        match model {
            Ok(m) => m,
            Err(e) => {
                eprintln!("FATAL: Failed to initialize CloudModel for whitelists: {:?}", e);
                panic!("Failed to initialize CloudModel for whitelists: {:?}", e);
            }
        }
    };

    // Cache aggregated endpoints per whitelist per signature
    // Flattening errors (an undefined whitelist or parent) are cached too, so
    // every session reports why it cannot conform.
    static ref ENDPOINT_CACHE: CustomDashMap<String, Arc<Result<Vec<WhitelistEndpoint>, String>>> = CustomDashMap::new("whitelist_endpoint_cache");

    // Tracks whitelists currently being flattened so that concurrent callers
    // can wait instead of spawning duplicate expensive work ("single-flight").
    static ref ENDPOINT_PENDING: DashSet<String> = DashSet::new();

    // The sessions the recomputation has evaluated, in the state it saw them.
    static ref EVALUATED_SESSIONS: CustomMutex<SessionCursor> =
        CustomMutex::new(SessionCursor::default());

    // Flag indicating a full whitelist recompute is required.
    static ref NEED_FULL_RECOMPUTE_WHITELIST: AtomicBool = AtomicBool::new(false);
}

/// Checks if a whitelist name exists in the current model (default or custom).
pub async fn is_valid_whitelist(whitelist_name: &str) -> bool {
    LISTS
        .data
        .read()
        .await
        .whitelists
        .contains_key(whitelist_name)
}

/// Names of the whitelists in the current model (default or custom), sorted.
pub async fn whitelist_names() -> Vec<String> {
    let mut names: Vec<String> = LISTS
        .data
        .read()
        .await
        .whitelists
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    names.sort();
    names
}

/// Checks if a given session is in the specified whitelist.
/// `session_domain_source` is where the destination's name came from
/// (`SessionInfo::dst_domain_type`); see [`endpoint_matches_fields`].
/// Returns a tuple (bool, Option<String>) where:
/// - The boolean indicates whether the session is in the whitelist
/// - If false, the Option<String> contains a reason why the session didn't match
pub async fn is_session_in_whitelist(
    session_domain: Option<&str>,
    session_ip: Option<&str>,
    port: u16,
    protocol: &str,
    whitelist_name: &str,
    as_number: Option<u32>,
    as_country: Option<&str>,
    as_owner: Option<&str>,
    process: Option<&str>,
    session_domain_source: DomainResolutionType,
) -> (bool, Option<String>) {
    trace!(
        "Checking if domain: {:?}, ip: {:?}, port: {} ({}) is in whitelist {} with ASN {:?}, Country {:?}, Owner {:?}, L7 Process {:?}",
        session_domain,
        session_ip,
        port,
        protocol,
        whitelist_name,
        as_number,
        as_country,
        as_owner,
        process
    );

    let mut visited = HashSet::new();
    visited.insert(whitelist_name.to_string());

    // Pre-snapshot the model once to avoid holding async locks during flatten
    let model_clone = LISTS.data.read().await.clone();
    // Try cache first
    let endpoints_arc = if let Some(entry) = ENDPOINT_CACHE.get(whitelist_name) {
        entry.clone()
    } else {
        // Single-flight guard: if another task is already building this cache, wait.
        let key = whitelist_name.to_string();
        if ENDPOINT_PENDING.insert(key.clone()) {
            // We are the first – do the expensive flatten.
            let spawn_key = key.clone();
            let mut visited_clone = visited.clone();
            let eps_result = tokio::task::spawn_blocking(move || {
                model_clone.get_all_endpoints(&spawn_key, &mut visited_clone)
            })
            .await;

            let eps = match eps_result {
                Ok(Ok(eps)) => Ok(eps),
                Ok(Err(err)) => {
                    warn!(
                        "Error retrieving endpoints for whitelist '{}': {}",
                        key, err
                    );
                    Err(err.to_string())
                }
                Err(e) => {
                    warn!("Join error flattening whitelist '{}': {}", key, e);
                    Err(format!("flatten join error: {}", e))
                }
            };

            let arc_eps = Arc::new(eps);
            ENDPOINT_CACHE.insert(key.clone(), arc_eps.clone());
            ENDPOINT_PENDING.remove(&key);
            arc_eps
        } else {
            // Somebody else is working; spin-wait (very short) until cache filled.
            loop {
                if let Some(entry) = ENDPOINT_CACHE.get(whitelist_name) {
                    break entry.clone();
                }
                tokio::task::yield_now().await;
            }
        }
    };

    let endpoints = match endpoints_arc.as_ref() {
        Ok(endpoints) => endpoints,
        Err(err) => {
            return (
                false,
                Some(format!(
                    "Whitelist '{}' cannot be evaluated: {}",
                    whitelist_name, err
                )),
            )
        }
    };

    let fields = SessionFields {
        domain: session_domain,
        domain_from_reverse_lookup: name_from_reverse_lookup_only(session_domain_source),
        ip: session_ip.unwrap_or_default().to_string(),
        port,
        protocol: protocol.to_string(),
        as_number,
        as_country,
        as_owner,
        process,
    };
    let (matches, reason) = match_endpoints(whitelist_name, endpoints, &fields);
    if matches {
        trace!("Session matched whitelist '{}'", whitelist_name);
    }
    (matches, reason)
}

/// Match one session against one endpoint, with the reason when it does not.
///
/// An entry marked `unresolved_only` covers destinations without a name, and
/// a name the destination got only from a reverse lookup of its address is no
/// name for it. The lookup is answered after the connection opened, so the
/// same session would otherwise conform before the answer and not after; a
/// later DNS answer or ClientHello for the session makes the name count again
/// (`SessionInfo::record_resolved_names`). Every other entry reads such a
/// name as a name ([`endpoint_matches_with_reason`]).
fn endpoint_matches_fields(
    fields: &SessionFields,
    endpoint: &WhitelistEndpoint,
) -> (bool, Option<String>) {
    endpoint_matches_with_reason(
        effective_domain(fields, endpoint),
        Some(fields.ip.as_str()),
        fields.port,
        &fields.protocol,
        fields.as_number,
        fields.as_country,
        fields.as_owner,
        fields.process,
        endpoint,
    )
}

/// Helper function to match the session against a whitelist endpoint with reason.
///
/// Domain first. After the protocol, port and process gates:
/// - an entry with domains matches a session whose destination has an
///   identifying name (see [`is_identifying_domain`]) only by name. Its
///   addresses stand in only for sessions without a name: a learned
///   `raw.githubusercontent.com` entry never admits `gist.githubusercontent.com`
///   because the two share Fastly addresses;
/// - an address-only entry matches by address, except a named destination on
///   shared infrastructure (see [`is_shared_infrastructure`]), which only
///   a domain entry identifies;
/// - an AS-only entry is checked on its AS fields;
/// - an entry marked `unresolved_only` never matches a named destination.
fn endpoint_matches_with_reason(
    session_domain: Option<&str>,
    session_ip: Option<&str>,
    port: u16,
    protocol: &str,
    as_number: Option<u32>,
    as_country: Option<&str>,
    as_owner: Option<&str>,
    process: Option<&str>,
    endpoint: &WhitelistEndpoint,
) -> (bool, Option<String>) {
    // Process name, protocol and port are fundamental for service identification - they must match
    let protocol_match = protocol_matches(protocol, &endpoint.protocol);
    let port_match = ports_match(port, endpoint.port, &endpoint.ports);
    let process_match = process_matches(process, &endpoint.process);

    if !protocol_match || !port_match || !process_match {
        // If protocol or port don't match, there's no need to proceed further
        let mut reasons = Vec::new();
        if !protocol_match {
            reasons.push(format!(
                "Protocol mismatch: {} not matching {:?}",
                protocol, endpoint.protocol
            ));
        }
        if !port_match {
            reasons.push(format!(
                "Port mismatch: {} not matching {:?}",
                port, endpoint.port
            ));
        }
        if !process_match {
            reasons.push(format!(
                "Process mismatch: {:?} not matching {:?}",
                process, endpoint.process
            ));
        }
        return (false, Some(reasons.join(", ")));
    }

    let named_destination = is_identifying_domain(session_domain);

    if endpoint.is_unresolved_only() && named_destination {
        return (
            false,
            Some(format!(
                "Entry covers destinations without a name only; this one is named {:?}",
                session_domain
            )),
        );
    }

    let domain_specified =
        endpoint.domain.is_some() || endpoint.domains.as_ref().map_or(false, |v| !v.is_empty());
    let ip_specified =
        endpoint.ip.is_some() || endpoint.ips.as_ref().map_or(false, |list| !list.is_empty());

    if domain_specified {
        if named_destination {
            // The name is the identity: no address fallback.
            if domains_match(session_domain, &endpoint.domain, &endpoint.domains) {
                return (true, None);
            }
            return (
                false,
                Some(format!(
                    "Domain mismatch: {:?} not matching {:?}{}",
                    session_domain,
                    endpoint.domain.as_ref().or(endpoint
                        .domains
                        .as_ref()
                        .and_then(|domains| domains.first())),
                    if ip_specified {
                        " (the entry's addresses only stand in for destinations without a name)"
                    } else {
                        ""
                    }
                )),
            );
        }
        // No identifying name: the entry's addresses are the stand-in.
        if ip_specified && ip_matches_any(session_ip, &endpoint.ip, &endpoint.ips) {
            return (true, None);
        }
        return (
            false,
            Some(format!(
                "Domain mismatch: the destination has no name ({:?}) and its address {:?} is not one of the entry's {:?}",
                session_domain,
                session_ip,
                endpoint.ip.as_ref().or(endpoint.ips.as_ref().and_then(|ips| ips.first()))
            )),
        );
    }

    if ip_specified {
        if named_destination && is_shared_infrastructure(as_number, as_owner) {
            return (
                false,
                Some(format!(
                    "Address entry does not cover the named destination {:?}: {:?} is shared infrastructure ({:?}), where only a domain entry identifies a destination",
                    session_domain, session_ip, as_owner
                )),
            );
        }
        if ip_matches_any(session_ip, &endpoint.ip, &endpoint.ips) {
            return (true, None);
        }
        return (
            false,
            Some(format!(
                "IP mismatch: {:?} not matching {:?}",
                session_ip,
                endpoint
                    .ip
                    .as_ref()
                    .or(endpoint.ips.as_ref().and_then(|ips| ips.first()))
            )),
        );
    }

    // No domain and no address: the AS fields, when present, are the identity.
    // Check AS number if specified (most specific identifier)
    if let Some(whitelist_asn) = endpoint.as_number {
        match as_number {
            Some(session_asn) if session_asn == whitelist_asn => {
                // ASN matches, continue to next checks
            }
            _ => {
                return (
                    false,
                    Some(format!(
                        "AS number mismatch: {:?} not matching {:?}",
                        as_number, endpoint.as_number
                    )),
                );
            }
        }
    }

    // The owner and the country identify a network only where the entry gives
    // no number: they are the wording of the table the entry was written from,
    // which changes while the network stays the same.
    if endpoint.as_number.is_some() {
        return (true, None);
    }

    // Check AS owner if specified
    if let Some(ref whitelist_owner) = endpoint.as_owner {
        match as_owner {
            Some(session_owner) if owner_is(whitelist_owner, session_owner) => {
                // Owner matches, continue
            }
            _ => {
                return (
                    false,
                    Some(format!(
                        "Owner mismatch: {:?} not matching {:?}",
                        as_owner, endpoint.as_owner
                    )),
                );
            }
        }
    }

    // Check AS country if specified
    if let Some(ref whitelist_country) = endpoint.as_country {
        match as_country {
            Some(session_country) if session_country.eq_ignore_ascii_case(whitelist_country) => {
                // Country matches, continue
            }
            _ => {
                return (
                    false,
                    Some(format!(
                        "Country mismatch: {:?} not matching {:?}",
                        as_country, endpoint.as_country
                    )),
                );
            }
        }
    }

    // All required checks passed
    (true, None)
}

/// Helper function to match domain names with optional wildcards.
fn domain_matches(session_domain: Option<&str>, endpoint_domain: &Option<String>) -> bool {
    match endpoint_domain {
        Some(pattern) => session_domain
            .map(|d| single_domain_matches(d, pattern))
            .unwrap_or(false),
        None => true,
    }
}

fn domains_match(
    session_domain: Option<&str>,
    single: &Option<String>,
    many: &Option<Vec<String>>,
) -> bool {
    // If multiple domains are provided, any can match
    if let Some(list) = many {
        if let Some(d) = session_domain {
            for pat in list {
                if single_domain_matches(d, pat) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }
    domain_matches(session_domain, single)
}

fn single_domain_matches(session_domain: &str, pattern: &str) -> bool {
    // Case-insensitive for ASCII letters only: Unicode case folding maps
    // some other characters onto ASCII letters (U+212A KELVIN SIGN onto `k`),
    // and a name that is not the pattern's must not equal it.
    let domain = session_domain.to_ascii_lowercase();
    let pattern = pattern.to_ascii_lowercase();

    // A family form varies one label (see `WhitelistEndpoint`); a pattern
    // holding `<` or `>` in any other shape matches nothing.
    if pattern.contains(['<', '>']) {
        return family_pattern_matches(&domain, &pattern);
    }
    if pattern.contains('*') {
        // Prefix wildcard (*.example.com)
        if pattern.starts_with("*.") {
            let suffix = &pattern[2..];
            if domain == suffix {
                return false;
            }
            return domain.ends_with(suffix)
                && domain.len() > suffix.len()
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.';
        }
        // Suffix wildcard (example.*)
        if pattern.ends_with(".*") {
            let prefix = &pattern[..pattern.len() - 2];
            if domain.starts_with(prefix) {
                if domain.len() == prefix.len() {
                    return true;
                }
                if domain.len() > prefix.len() && domain.as_bytes()[prefix.len()] == b'.' {
                    return true;
                }
            }
            return false;
        }
        // Middle wildcard prefix.*.suffix
        if let Some(pos) = pattern.find('*') {
            let (pre, suf_with) = pattern.split_at(pos);
            let suf = &suf_with[1..];
            return domain.starts_with(pre)
                && domain.ends_with(suf)
                && domain.len() > pre.len() + suf.len();
        }
        return false;
    }
    domain == pattern
}

/// Helper function to match IP addresses against single, CIDR, or explicit range patterns.
fn ip_matches_pattern(session_ip: &IpAddr, pattern: &str) -> bool {
    if pattern.contains('/') {
        // CIDR notation
        return pattern
            .parse::<IpNet>()
            .map(|net| net.contains(session_ip))
            .unwrap_or(false);
    }
    if let Some((start, end)) = pattern.split_once('-') {
        // Explicit inclusive range start-end
        if let (Ok(start_ip), Ok(end_ip)) =
            (start.trim().parse::<IpAddr>(), end.trim().parse::<IpAddr>())
        {
            if std::mem::discriminant(&start_ip) != std::mem::discriminant(&end_ip) {
                return false;
            }
            match (start_ip, end_ip, session_ip) {
                (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(cur)) => {
                    let s = u32::from(s);
                    let e = u32::from(e);
                    let c = u32::from(*cur);
                    return if s <= e {
                        c >= s && c <= e
                    } else {
                        c >= e && c <= s
                    };
                }
                (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(cur)) => {
                    let s = u128::from(s);
                    let e = u128::from(e);
                    let c = u128::from(*cur);
                    return if s <= e {
                        c >= s && c <= e
                    } else {
                        c >= e && c <= s
                    };
                }
                _ => return false,
            }
        }
        return false;
    }
    // Single IP
    pattern
        .parse::<IpAddr>()
        .map(|addr| &addr == session_ip)
        .unwrap_or(false)
}

/// Match against optional single ip or a list of ip specs.
fn ip_matches_any(
    session_ip: Option<&str>,
    endpoint_ip: &Option<String>,
    endpoint_ips: &Option<Vec<String>>,
) -> bool {
    let ip_str = match session_ip {
        Some(s) => s,
        None => return false,
    };
    let addr: IpAddr = match ip_str.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    // If a single IP spec is provided, try it first
    if let Some(spec) = endpoint_ip.as_ref() {
        if ip_matches_pattern(&addr, spec) {
            return true;
        }
    }
    // Then try the list of specs
    if let Some(specs) = endpoint_ips.as_ref() {
        for spec in specs {
            if ip_matches_pattern(&addr, spec) {
                return true;
            }
        }
    }
    // If neither is specified, it's a match (no IP restriction)
    endpoint_ip.is_none() && endpoint_ips.is_none()
}

/// Helper function to match ports.
fn ports_match(
    port: u16,
    whitelist_port: Option<u16>,
    whitelist_ports: &Option<Vec<PortSpec>>,
) -> bool {
    // If a list exists, it takes precedence; also accept when neither is provided
    if let Some(list) = whitelist_ports {
        return list.iter().any(|spec| match spec {
            PortSpec::Single(v) => *v == port,
            PortSpec::Range { start, end } => {
                if start <= end {
                    port >= *start && port <= *end
                } else {
                    port >= *end && port <= *start
                }
            }
        });
    }
    whitelist_port.map_or(true, |wp| wp == port)
}

fn process_matches(session_l7: Option<&str>, whitelist_l7: &Option<String>) -> bool {
    match whitelist_l7 {
        Some(w_l7) => match session_l7 {
            Some(s_l7) => s_l7.eq_ignore_ascii_case(w_l7),
            None => false,
        },
        None => true,
    }
}

fn protocol_matches(session_protocol: &str, whitelist_protocol: &Option<String>) -> bool {
    match whitelist_protocol {
        // Convert to uppercase both sides
        Some(w_protocol) => session_protocol.eq_ignore_ascii_case(w_protocol),
        None => true,
    }
}

/// Updates the whitelists by fetching the latest data from the specified branch.
/// This function utilizes the `CloudModel` to perform the update.
pub async fn update(branch: &str, force: bool) -> Result<UpdateStatus> {
    info!("Starting whitelists update from backend");

    // Perform the update directly on the model
    let status = LISTS
        .update(branch, force, |data| {
            let whitelist_info_json: WhitelistsJSON =
                serde_json::from_str(data).with_context(|| "Failed to parse JSON data")?;
            Ok(Whitelists::new_from_json(whitelist_info_json))
        })
        .await?;

    // Clear cache whenever we update underlying data
    ENDPOINT_CACHE.clear();
    // Signal downstream that a full whitelist recomputation is needed
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);

    match status {
        UpdateStatus::Updated => info!("Whitelists were successfully updated."),
        UpdateStatus::NotUpdated => info!("Whitelists are already up to date."),
        UpdateStatus::FormatError => warn!("There was a format error in the whitelists data."),
        UpdateStatus::SkippedCustom => {
            info!("Update skipped because custom whitelists are in use.")
        }
    }

    Ok(status)
}

/// Sets custom whitelist data, replacing the current data (default or previous custom).
/// An empty string resets to the built-in lists. Clears the endpoint cache upon
/// successful update or reset.
///
/// All or nothing: the JSON is checked first (see [`parse_custom_whitelists`]),
/// and a JSON that fails the check leaves the current whitelists in place and
/// returns the error.
pub async fn set_custom_whitelists(whitelist_json: &str) -> Result<(), anyhow::Error> {
    info!("Attempting to set custom whitelists.");
    // Clear the custom whitelists if the JSON is empty
    if whitelist_json.is_empty() {
        info!("Received empty JSON, resetting whitelists to default.");
        LISTS.reset_to_default().await;
        ENDPOINT_CACHE.clear(); // Clear cache after reset
        NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
        WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }

    let whitelist_data = match parse_custom_whitelists(whitelist_json) {
        Ok(whitelist_data) => whitelist_data,
        Err(e) => {
            error!(
                "Refusing custom whitelist JSON: {:#}. The current whitelists stay in place.",
                e
            );
            return Err(anyhow!("Refusing custom whitelist JSON: {:#}", e));
        }
    };

    info!("Successfully parsed custom whitelist JSON.");
    // Factorize each whitelist before loading
    let mut factored = whitelist_data;
    factored.whitelists = factored
        .whitelists
        .into_iter()
        .map(|info| Whitelists::factorize_whitelist(&info))
        .collect();

    let whitelist = Whitelists::new_from_json(factored);
    LISTS.set_custom_data(whitelist).await;
    ENDPOINT_CACHE.clear(); // Clear cache after successful set
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

/// Incrementally recomputes whitelist conformance for the provided session map.
///
/// The function will:
/// 1. Determine if the underlying whitelist database has changed via the
///    NEED_FULL_RECOMPUTE_WHITELIST flag – this triggers a full recompute.
/// 2. Otherwise evaluate only the sessions that changed since an execution
///    last saw them **or** are still in `Unknown` state.
/// 3. Refresh `whitelist_exceptions` vector & `whitelist_conformance` flag.
pub async fn recompute_whitelist_for_sessions(
    whitelist_name_arc: &Arc<CustomRwLock<String>>, // currently configured name
    sessions: &Arc<CustomDashMap<Session, SessionInfo>>,
    whitelist_exceptions: &Arc<CustomRwLock<Vec<Session>>>,
    whitelist_conformance: &Arc<AtomicBool>,
    last_exception_time: &Arc<CustomRwLock<DateTime<Utc>>>,
) {
    use tracing::{info, trace};
    trace!("Starting incremental whitelist recomputation");

    // Snapshot of current configuration
    let wl_name_now = whitelist_name_arc.read().await.clone();

    // Determine if a full recompute has been requested via the global flag.
    let flag_full_recompute = NEED_FULL_RECOMPUTE_WHITELIST.swap(false, Ordering::SeqCst);

    // Decide whether to run a full recompute or an incremental pass.  The
    // decision now depends solely on the module-wide flag that is set whenever
    // the underlying whitelist database changes (e.g., update / custom load).
    let full_recompute = flag_full_recompute;

    // Collect sessions needing evaluation and gather snapshots first
    // ----------------------------------------------------------------------------------
    // Skip the whole process if no whitelist is active (empty name) and model not custom
    let should_skip = wl_name_now.is_empty() && !LISTS.is_custom().await;

    if should_skip {
        trace!("Skipping whitelist evaluation because no whitelist is active");
        return;
    }

    // Given back at the end: a run cut short leaves none, and the next one
    // evaluates every session.
    let mut evaluated = std::mem::take(&mut *EVALUATED_SESSIONS.lock().await);

    // Build working sets for faster processing: Keep exceptions that still exist + find all sessions to evaluate
    let (current_exceptions, sessions_to_evaluate, session_snapshots) = {
        // 1. Get current exceptions (we'll filter only those still in sessions map)
        let exceptions = whitelist_exceptions.read().await.clone();

        // 2. Collect all sessions needing evaluation
        // Every session on a full recompute, otherwise those that changed since
        // a run evaluated them or are in Unknown state
        let mut to_evaluate: Vec<Session> = {
            let mut read = evaluated.read(full_recompute);
            sessions
                .iter()
                .filter(|entry| {
                    read.takes(entry.key(), entry.value().last_modified)
                        || entry.value().is_whitelisted == WhitelistState::Unknown
                })
                .map(|entry| entry.key().clone())
                .collect()
        };

        // Always re-evaluate current exceptions
        for exception in &exceptions {
            if !to_evaluate.contains(exception) && sessions.contains_key(exception) {
                to_evaluate.push(exception.clone());
            }
        }

        // 3. Take a snapshot of all session info we're about to evaluate
        // This avoids holding locks during evaluation
        let mut snapshots = HashMap::with_capacity(to_evaluate.len());
        for session_key in &to_evaluate {
            if let Some(entry) = sessions.get(session_key) {
                snapshots.insert(session_key.clone(), entry.clone());
            }
        }

        // Return all three working sets
        (exceptions, to_evaluate, snapshots)
    };

    // Perform all whitelist checks for all sessions WITHOUT locks
    // ----------------------------------------------------------------------------------

    trace!(
        "Pre-computing whitelist results for {} sessions",
        sessions_to_evaluate.len()
    );

    // Pre-calculate whitelist status for all sessions (this is the expensive part)
    let mut evaluation_results = Vec::with_capacity(sessions_to_evaluate.len());
    let mut new_exceptions = Vec::<Session>::new(); // We'll accumulate non-conforming sessions here

    // Important: First add exceptions that still exist in the sessions map.
    // Use the sessions map directly, not snapshots, to keep current exceptions
    // even if not selected for re-evaluation
    for exception in &current_exceptions {
        if sessions.contains_key(exception) {
            new_exceptions.push(exception.clone());
        }
    }

    info!("Processing {} sessions", sessions_to_evaluate.len());

    for (wl_idx, session_key) in sessions_to_evaluate.iter().enumerate() {
        // Skip if we don't have a snapshot (might have been removed)
        if let Some(snapshot) = session_snapshots.get(session_key) {
            // Egress-only whitelist policy: only evaluate sessions where traffic originates from us/local
            if !is_egress_session(snapshot) {
                // Mark as conforming for whitelist purposes and continue. A
                // session can stop being egress once more packets settle its
                // orientation, or when the host's own addresses change: it
                // then leaves the exceptions as well, or the list reports a
                // session its state says conforms.
                evaluation_results.push((session_key.clone(), true, None));
                new_exceptions.retain(|s| s != session_key);
                continue;
            }
            // Perform the whitelist check - this is done WITHOUT any locks held
            let (is_ok, reason) = is_session_in_whitelist(
                snapshot.dst_domain.as_deref(),
                Some(&snapshot.session.dst_ip.to_string()),
                snapshot.session.dst_port,
                snapshot.session.protocol.to_string().as_str(),
                &wl_name_now,
                snapshot.dst_asn.as_ref().map(|asn| asn.as_number),
                snapshot.dst_asn.as_ref().map(|asn| asn.country.as_str()),
                snapshot.dst_asn.as_ref().map(|asn| asn.owner.as_str()),
                snapshot.l7.as_ref().map(|l7| l7.process_name.as_str()),
                snapshot.dst_domain_type,
            )
            .await;

            // Store the result directly in the main results collection
            evaluation_results.push((session_key.clone(), is_ok, reason));

            // Track non-conforming sessions for the exceptions list
            if !is_ok && !new_exceptions.contains(session_key) {
                trace!("Adding to new_exceptions: {:?}", session_key);
                new_exceptions.push(session_key.clone());
            } else if is_ok {
                // If it's now conforming, remove from exceptions if present
                new_exceptions.retain(|s| s != session_key);
            }
        }

        // Yield periodically to avoid starving the tokio runtime
        if (wl_idx + 1) % 200 == 0 {
            tokio::task::yield_now().await;
        }
    }

    // Apply all results with minimal lock time
    // ----------------------------------------------------------------------------------

    trace!(
        "Applying {} whitelist evaluations with minimal lock time",
        evaluation_results.len(),
    );

    // Prepare exception list
    new_exceptions.sort();
    new_exceptions.dedup();

    // Fast bulk update of session status - very brief locks per session
    for (apply_idx, (session_key, is_conforming, reason)) in
        evaluation_results.into_iter().enumerate()
    {
        // Re-acquire a write lock briefly to update just this session
        // This minimizes lock contention by holding the lock for the absolute minimum time
        if let Some(mut entry) = sessions.get_mut(&session_key) {
            let info_mut = entry.value_mut();

            // Get the current values
            let changed_at = info_mut.last_modified;
            let current_state = info_mut.is_whitelisted;
            let current_reason = info_mut.whitelist_reason.clone();

            // Determine new values
            let new_state = if is_conforming {
                WhitelistState::Conforming
            } else {
                WhitelistState::NonConforming
            };

            let new_reason = if is_conforming { None } else { reason };

            // Only update if values changed
            let state_changed = current_state != new_state;
            let reason_changed = current_reason != new_reason;

            if state_changed || reason_changed {
                info_mut.is_whitelisted = new_state;
                info_mut.whitelist_reason = new_reason;
                info_mut.touch(Utc::now());
                // This verdict asks for no other look; what changed since
                // the snapshot does.
                if let Some(snapshot) = session_snapshots.get(&session_key) {
                    if snapshot.last_modified == changed_at {
                        evaluated.own_change(&session_key, changed_at, info_mut.last_modified);
                    }
                }
            }
        }
        // entry is dropped here, releasing the shard lock

        // Yield periodically to avoid starving the tokio runtime
        if (apply_idx + 1) % 500 == 0 {
            tokio::task::yield_now().await;
        }
    }

    // Update the whitelist exceptions list atomically
    let exception_list_changed = {
        let guard = whitelist_exceptions.read().await;
        trace!("Current exceptions: {:?}", *guard);
        trace!("New exceptions: {:?}", new_exceptions);
        *guard != new_exceptions
    };

    if exception_list_changed {
        trace!(
            "Updating whitelist exceptions list: {} items",
            new_exceptions.len()
        );
        *whitelist_exceptions.write().await = new_exceptions.clone();
    }

    // Update conformance flag & timestamp
    let nonconforming_exists = !new_exceptions.is_empty();

    if nonconforming_exists {
        whitelist_conformance.store(false, Ordering::Relaxed);
        *last_exception_time.write().await = Utc::now();
    } else {
        whitelist_conformance.store(true, Ordering::Relaxed);
    }

    *EVALUATED_SESSIONS.lock().await = evaluated;

    info!(
        "Whitelist recomputation completed with {} exceptions for {} sessions",
        new_exceptions.len(),
        sessions_to_evaluate.len()
    );
}

// ---- Public wrapper helpers for access while keeping LISTS private ----

/// Reset whitelist model to default bundled lists and clear caches.
pub async fn reset_to_default() {
    LISTS.reset_to_default().await;
    ENDPOINT_CACHE.clear();
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);
}

/// `true` when custom whitelist data is loaded.
pub async fn is_custom() -> bool {
    LISTS.is_custom().await
}

/// Snapshot as JSON struct.
pub async fn current_json() -> WhitelistsJSON {
    let data = LISTS.data.read().await.clone();
    WhitelistsJSON::from(data)
}

#[cfg(test)]
pub async fn overwrite_with_test_data(data: Whitelists) {
    LISTS.overwrite_with_test_data(data).await;
    ENDPOINT_CACHE.clear();
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    WHITELIST_REVISION.fetch_add(1, Ordering::SeqCst);
}

pub async fn get_whitelists() -> String {
    let list_model = &LISTS;
    let data = list_model.data.read().await;
    let json_data = WhitelistsJSON::from(data.clone()); // Clone the data inside the lock
    serde_json::to_string(&json_data).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::DomainResolutionType;
    use serial_test::serial;
    use std::net::{IpAddr, Ipv4Addr};

    //--------------------------------------------------------------------
    // Enforcement core: domain_matches / endpoint_matches_with_reason /
    // is_session_in_whitelist / get_all_endpoints
    //--------------------------------------------------------------------

    fn ep() -> WhitelistEndpoint {
        WhitelistEndpoint {
            domain: None,
            domains: None,
            ip: None,
            ips: None,
            port: None,
            ports: None,
            protocol: None,
            as_number: None,
            as_country: None,
            as_owner: None,
            process: None,
            description: None,
            unresolved_only: None,
        }
    }

    fn wl(
        name: &str,
        extends: Option<Vec<&str>>,
        endpoints: Vec<WhitelistEndpoint>,
    ) -> WhitelistInfo {
        WhitelistInfo {
            name: name.to_string(),
            extends: extends.map(|v| v.into_iter().map(|s| s.to_string()).collect()),
            endpoints,
        }
    }

    fn model(infos: Vec<WhitelistInfo>) -> Whitelists {
        let map = CustomDashMap::new("whitelists");
        for info in infos {
            map.insert(info.name.clone(), info);
        }
        Whitelists {
            date: "June 18th 2025".into(),
            signature: None,
            whitelists: Arc::new(map),
        }
    }

    #[test]
    fn test_domain_matches_exact() {
        let pat = Some("api.github.com".to_string());
        assert!(domain_matches(Some("api.github.com"), &pat));
        assert!(
            domain_matches(Some("API.GitHub.COM"), &pat),
            "case-insensitive"
        );
        assert!(!domain_matches(Some("github.com"), &pat));
        assert!(!domain_matches(Some("xapi.github.com"), &pat));
        assert!(
            !domain_matches(None, &pat),
            "no session domain never matches a pattern"
        );
    }

    #[test]
    fn test_domain_matches_no_pattern_is_unconstrained() {
        // `domain: None` means "domain is not part of this endpoint's identity".
        assert!(domain_matches(Some("anything.example"), &None));
        assert!(domain_matches(None, &None));
    }

    #[test]
    fn test_domain_matches_prefix_wildcard() {
        let pat = Some("*.github.com".to_string());
        assert!(domain_matches(Some("api.github.com"), &pat));
        assert!(
            domain_matches(Some("a.b.github.com"), &pat),
            "wildcard spans labels"
        );
        assert!(domain_matches(Some("API.GITHUB.COM"), &pat));
        // Security contract: a suffix match must sit on a label boundary and
        // must not match the apex itself.
        assert!(
            !domain_matches(Some("evil-github.com"), &pat),
            "*.github.com must NOT match evil-github.com"
        );
        assert!(
            !domain_matches(Some("evilgithub.com"), &pat),
            "*.github.com must NOT match evilgithub.com"
        );
        assert!(
            !domain_matches(Some("github.com"), &pat),
            "*.github.com must NOT match the bare apex"
        );
        assert!(!domain_matches(Some("github.com.evil"), &pat));
        assert!(!domain_matches(None, &pat));
    }

    #[test]
    fn test_domain_matches_suffix_and_middle_wildcards() {
        let suffix = Some("example.*".to_string());
        assert!(domain_matches(Some("example.com"), &suffix));
        assert!(domain_matches(Some("example.co.uk"), &suffix));
        assert!(domain_matches(Some("example"), &suffix));
        assert!(
            !domain_matches(Some("examplex.com"), &suffix),
            "label boundary"
        );
        assert!(!domain_matches(Some("notexample.com"), &suffix));

        let middle = Some("cdn*.example.com".to_string());
        assert!(domain_matches(Some("cdn1.example.com"), &middle));
        assert!(domain_matches(Some("cdn-eu.example.com"), &middle));
        assert!(
            !domain_matches(Some("cdn.example.com"), &middle),
            "star must consume >= 1 char"
        );
        assert!(!domain_matches(Some("xcdn1.example.com"), &middle));
    }

    #[test]
    fn test_domains_match_list_any() {
        let many = Some(vec!["*.github.com".to_string(), "gitlab.com".to_string()]);
        assert!(domains_match(Some("api.github.com"), &None, &many));
        assert!(domains_match(Some("gitlab.com"), &None, &many));
        assert!(!domains_match(Some("bitbucket.org"), &None, &many));
        assert!(!domains_match(None, &None, &many));
        // When `domains` is present it takes precedence over `domain`.
        assert!(!domains_match(
            Some("solo.example"),
            &Some("solo.example".to_string()),
            &many
        ));
    }

    #[test]
    fn test_endpoint_matches_domain_port_protocol() {
        let e = WhitelistEndpoint {
            domain: Some("*.github.com".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let m = |d: Option<&str>, port: u16, proto: &str| {
            endpoint_matches_with_reason(d, None, port, proto, None, None, None, None, &e)
        };
        assert_eq!(m(Some("api.github.com"), 443, "TCP"), (true, None));
        assert_eq!(
            m(Some("api.github.com"), 443, "tcp").0,
            true,
            "protocol is case-insensitive"
        );

        let (ok, why) = m(Some("api.github.com"), 80, "TCP");
        assert!(!ok);
        assert!(why.unwrap().contains("Port mismatch"));

        let (ok, why) = m(Some("api.github.com"), 443, "UDP");
        assert!(!ok);
        assert!(why.unwrap().contains("Protocol mismatch"));

        let (ok, why) = m(Some("evil-github.com"), 443, "TCP");
        assert!(!ok);
        assert!(why.unwrap().contains("Domain mismatch"));

        let (ok, why) = m(None, 443, "TCP");
        assert!(
            !ok,
            "domain-identified endpoint must not match a session without a domain"
        );
        assert!(why.unwrap().contains("Domain mismatch"));
    }

    #[test]
    fn test_endpoint_matches_port_and_protocol_are_mandatory_gates() {
        // Port/protocol mismatch short-circuits before any entity check, and
        // the reason lists every failing gate.
        let e = WhitelistEndpoint {
            domain: Some("api.github.com".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            process: Some("git".into()),
            ..ep()
        };
        let (ok, why) = endpoint_matches_with_reason(
            Some("api.github.com"),
            None,
            80,
            "UDP",
            None,
            None,
            None,
            None,
            &e,
        );
        assert!(!ok);
        let why = why.unwrap();
        assert!(why.contains("Protocol mismatch"), "{}", why);
        assert!(why.contains("Port mismatch"), "{}", why);
        assert!(why.contains("Process mismatch"), "{}", why);
    }

    #[test]
    fn test_endpoint_matches_process() {
        let e = WhitelistEndpoint {
            domain: Some("api.github.com".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            process: Some("git".into()),
            ..ep()
        };
        let m = |proc_: Option<&str>| {
            endpoint_matches_with_reason(
                Some("api.github.com"),
                None,
                443,
                "TCP",
                None,
                None,
                None,
                proc_,
                &e,
            )
        };
        assert_eq!(m(Some("git")), (true, None));
        assert_eq!(m(Some("GIT")).0, true, "process is case-insensitive");
        let (ok, why) = m(Some("curl"));
        assert!(!ok);
        assert!(why.unwrap().contains("Process mismatch"));
        let (ok, why) = m(None);
        assert!(
            !ok,
            "process-pinned endpoint must not match an unattributed session"
        );
        assert!(why.unwrap().contains("Process mismatch"));

        // Endpoint without a process pin accepts any / no process.
        let free = WhitelistEndpoint {
            process: None,
            ..e.clone()
        };
        assert!(
            endpoint_matches_with_reason(
                Some("api.github.com"),
                None,
                443,
                "TCP",
                None,
                None,
                None,
                None,
                &free
            )
            .0
        );
    }

    #[test]
    fn test_endpoint_matches_domain_first_address_only_for_unnamed_sessions() {
        // An entry with a domain and an address: the name decides for a named
        // session; the address stands in only when the session has no name.
        let e = WhitelistEndpoint {
            domain: Some("dns.google".into()),
            ip: Some("8.8.8.8".into()),
            port: Some(53),
            protocol: Some("UDP".into()),
            ..ep()
        };
        let m = |d: Option<&str>, ip: Option<&str>| {
            endpoint_matches_with_reason(d, ip, 53, "UDP", None, None, None, None, &e)
        };
        assert!(
            m(Some("dns.google"), Some("1.1.1.1")).0,
            "domain matches, ip does not"
        );
        let (ok, why) = m(Some("other.example"), Some("8.8.8.8"));
        assert!(
            !ok,
            "a named destination on a learned address must match by name, not by address"
        );
        assert!(why.unwrap().contains("Domain mismatch"));
        assert!(
            m(None, Some("8.8.8.8")).0,
            "unnamed session: address stands in"
        );
        assert!(
            m(Some("Unknown"), Some("8.8.8.8")).0,
            "resolver placeholder is no name"
        );
        assert!(
            m(Some("Resolving"), Some("8.8.8.8")).0,
            "resolver placeholder is no name"
        );
        assert!(
            m(Some("dns-8-8-8-8.example.net"), Some("8.8.8.8")).0,
            "an address-derived reverse name is no name"
        );
        let (ok, why) = m(None, Some("1.1.1.1"));
        assert!(!ok);
        assert!(why.unwrap().contains("Domain mismatch"));
        let (ok, _) = m(None, None);
        assert!(
            !ok,
            "no session identity at all cannot satisfy an identified endpoint"
        );
    }

    /// Two names on the same shared addresses: a whitelist that learned
    /// raw.githubusercontent.com (with its Fastly addresses, or as
    /// address-only entries for them) does not admit gist.githubusercontent.com.
    #[test]
    fn test_gist_fetch_on_shared_github_addresses_does_not_conform() {
        let raw = WhitelistEndpoint {
            domain: Some("raw.githubusercontent.com".into()),
            ips: Some(vec![
                "185.199.108.133".into(),
                "185.199.109.133".into(),
                "185.199.110.133".into(),
                "185.199.111.133".into(),
            ]),
            port: Some(443),
            protocol: Some("TCP".into()),
            as_number: Some(54113),
            as_owner: Some("FASTLY".into()),
            ..ep()
        };
        let legacy_address_only = WhitelistEndpoint {
            ips: Some(vec!["185.199.108.133".into(), "185.199.110.133".into()]),
            port: Some(443),
            protocol: Some("TCP".into()),
            as_number: Some(54113),
            as_owner: Some("FASTLY".into()),
            ..ep()
        };
        for entry in [&raw, &legacy_address_only] {
            let (ok, why) = endpoint_matches_with_reason(
                Some("gist.githubusercontent.com"),
                Some("185.199.110.133"),
                443,
                "TCP",
                Some(54113),
                Some("US"),
                Some("FASTLY"),
                Some("python3"),
                entry,
            );
            assert!(!ok, "gist fetch conformed through {:?}", entry);
            assert!(why.is_some());
        }
        // The legitimate fetch still conforms by name.
        assert!(
            endpoint_matches_with_reason(
                Some("raw.githubusercontent.com"),
                Some("185.199.110.133"),
                443,
                "TCP",
                Some(54113),
                Some("US"),
                Some("FASTLY"),
                None,
                &raw,
            )
            .0
        );
    }

    #[test]
    fn test_address_only_entry_covers_named_destination_off_shared_infrastructure() {
        // A single-tenant address identifies its destination, named or not.
        let e = WhitelistEndpoint {
            ip: Some("203.0.113.10".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let m = |d: Option<&str>, owner: Option<&str>| {
            endpoint_matches_with_reason(
                d,
                Some("203.0.113.10"),
                443,
                "TCP",
                Some(64500),
                Some("US"),
                owner,
                None,
                &e,
            )
        };
        assert!(m(Some("artifacts.example.com"), Some("EXAMPLE-HOSTING")).0);
        assert!(m(None, Some("EXAMPLE-HOSTING")).0);
        assert!(
            m(Some("artifacts.example.com"), None).0,
            "unknown network: the address decides"
        );
        let (ok, why) = m(Some("tenant.example.com"), Some("CLOUDFLARENET"));
        assert!(
            !ok,
            "a named destination on shared infrastructure needs a domain entry"
        );
        assert!(why.unwrap().contains("shared infrastructure"));
        assert!(
            m(None, Some("CLOUDFLARENET")).0,
            "unnamed: the address still stands in"
        );
    }

    /// The shared-infrastructure owners as shipped: the list of the published
    /// file, which the embedded snapshot carries.
    const SHIPPED_SHARED_INFRASTRUCTURE_OWNERS: [&str; 16] = [
        "akamai",
        "amazon",
        "aws",
        "azure",
        "cdn",
        "cloudflare",
        "cloudfront",
        "edgecast",
        "fastly",
        "google",
        "highwinds",
        "imperva",
        "incapsula",
        "limelight",
        "microsoft",
        "stackpath",
    ];

    /// The embedded snapshot carries the shipped list, and it is the list in
    /// force where the model starts from it (no verified copy is kept in a
    /// test). Serial: other tests put another list in force for a while.
    #[test]
    #[serial]
    fn test_embedded_shared_infrastructure_owners_are_the_shipped_list() {
        let embedded = shared_infrastructure_from_published_json(&shared_infrastructure_json())
            .expect("the embedded snapshot parses");
        assert_eq!(
            embedded.shared_infrastructure_owners,
            SHIPPED_SHARED_INFRASTRUCTURE_OWNERS
        );
        assert_eq!(
            shared_infrastructure_owners(),
            SHIPPED_SHARED_INFRASTRUCTURE_OWNERS
        );
    }

    /// Puts the embedded owners back in force, the model back on its embedded
    /// data and the recompute request as it was, when dropped: after a failed
    /// assertion too, since other tests read the shipped list.
    struct EmbeddedOwnersRestored {
        recompute_requested: bool,
    }

    impl EmbeddedOwnersRestored {
        fn new() -> Self {
            // The model starts first, so its start cannot replace a list a
            // test puts in force.
            lazy_static::initialize(&SHARED_INFRASTRUCTURE);
            EmbeddedOwnersRestored {
                recompute_requested: NEED_FULL_RECOMPUTE_WHITELIST.load(Ordering::SeqCst),
            }
        }
    }

    impl Drop for EmbeddedOwnersRestored {
        fn drop(&mut self) {
            // A drop cannot await: the model is reset on a thread and a
            // runtime of its own.
            let _ = std::thread::spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime for the reset")
                    .block_on(SHARED_INFRASTRUCTURE.reset_to_default());
            })
            .join();
            SHARED_INFRASTRUCTURE_IN_FORCE.store(Arc::new(
                (&shared_infrastructure_from_published_json(&shared_infrastructure_json())
                    .expect("the embedded snapshot parses"))
                    .into(),
            ));
            NEED_FULL_RECOMPUTE_WHITELIST.store(self.recompute_requested, Ordering::SeqCst);
        }
    }

    /// The shipped list with `extra` added, as published data.
    fn shipped_with(extra: &str) -> SharedInfrastructureJSON {
        let mut data = shared_infrastructure_from_published_json(&shared_infrastructure_json())
            .expect("the embedded snapshot parses");
        data.shared_infrastructure_owners.push(extra.to_string());
        data
    }

    /// A model that starts from other data than the embedded snapshot (as
    /// from a verified kept copy) puts that list in force at its start,
    /// before any update attempt.
    #[test]
    #[serial]
    fn test_the_list_a_model_starts_from_is_in_force_from_its_start() {
        let _restored = EmbeddedOwnersRestored::new();
        assert!(!is_shared_infrastructure(None, Some("AS-STARTHOST-1")));
        let kept = serde_json::to_string(&shipped_with("starthost")).unwrap();
        let model = CloudModel::initialize(
            "shared-infrastructure-start-test.json".to_string(),
            &kept,
            shared_infrastructure_from_published_json,
        )
        .expect("the data parses");
        put_in_force_at_start(&model);
        assert!(
            is_shared_infrastructure(None, Some("AS-STARTHOST-1")),
            "the list the model starts from is in force"
        );
        assert_eq!(
            shared_infrastructure_owners(),
            shipped_with("starthost").shared_infrastructure_owners
        );
    }

    /// Run alone in a fresh process by
    /// `test_the_first_reader_starts_the_model`: a list stands in force
    /// before the model starts, and the first reader starts the model, whose
    /// start puts the list it starts from (here the embedded one) in force.
    #[test]
    #[ignore]
    fn shared_infrastructure_first_reader_child() {
        if std::env::var_os("FLODBADD_OWNERS_FIRST_READER_CHILD").is_none() {
            return;
        }
        SHARED_INFRASTRUCTURE_IN_FORCE.store(Arc::new(SharedInfrastructureInForce {
            owners: vec!["beforestart".to_string()],
            networks: Vec::new(),
        }));
        assert!(
            !is_shared_infrastructure(None, Some("AS-BEFORESTART-1")),
            "the list in force before the model started is still read"
        );
        assert_eq!(
            shared_infrastructure_owners(),
            SHIPPED_SHARED_INFRASTRUCTURE_OWNERS
        );
    }

    /// The first reader of the owners starts the model, and the model's start
    /// puts its list in force (a process of its own: the model starts once).
    #[test]
    fn test_the_first_reader_starts_the_model() {
        let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--ignored",
                "--exact",
                "whitelists::tests::shared_infrastructure_first_reader_child",
                "--test-threads=1",
            ])
            .env("FLODBADD_OWNERS_FIRST_READER_CHILD", "1")
            .stderr(std::process::Stdio::null())
            .output()
            .expect("run the test binary");
        assert!(
            output.status.success(),
            "the child failed: {}",
            output.status
        );
        // libtest exits 0 when no test matches: the child must have run.
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed"),
            "the child test did not run: {stdout}"
        );
    }

    /// An owner list that changes is put in force for the matcher and
    /// requests a full recompute; an unchanged one requests none. The model
    /// holds custom data, so the update returns before any download.
    #[tokio::test]
    #[serial]
    async fn test_update_puts_the_held_list_in_force_and_requests_a_recompute() {
        let _restored = EmbeddedOwnersRestored::new();
        assert!(!is_shared_infrastructure(None, Some("AS-REVIEWHOST-1")));

        SHARED_INFRASTRUCTURE
            .set_custom_data(shipped_with("reviewhost"))
            .await;
        NEED_FULL_RECOMPUTE_WHITELIST.store(false, Ordering::SeqCst);
        let status = update_shared_infrastructure("main", false).await.unwrap();
        assert_eq!(status, UpdateStatus::SkippedCustom);
        assert!(
            is_shared_infrastructure(None, Some("AS-REVIEWHOST-1")),
            "the changed list is in force"
        );
        assert!(
            NEED_FULL_RECOMPUTE_WHITELIST.load(Ordering::SeqCst),
            "a change requests a full recompute"
        );

        NEED_FULL_RECOMPUTE_WHITELIST.store(false, Ordering::SeqCst);
        update_shared_infrastructure("main", false).await.unwrap();
        assert!(
            !NEED_FULL_RECOMPUTE_WHITELIST.load(Ordering::SeqCst),
            "no change, no recompute"
        );
    }

    /// Two refreshes on two threads: one read the model before the other put
    /// a later list in force. The one that read first finds the list in force
    /// changed and reads the model again instead of putting its older list
    /// back.
    #[tokio::test]
    #[serial]
    async fn test_a_refresh_never_puts_an_older_list_back_in_force() {
        let _restored = EmbeddedOwnersRestored::new();
        let older = SharedInfrastructureInForce::from(&shipped_with("olderhost"));
        let later = SharedInfrastructureInForce::from(&shipped_with("laterhost"));
        NEED_FULL_RECOMPUTE_WHITELIST.store(false, Ordering::SeqCst);
        let revision = WHITELIST_REVISION.load(Ordering::SeqCst);
        let mut reads = 0;
        let replaced = put_in_force(|| {
            reads += 1;
            let first = reads == 1;
            let (older, later) = (older.clone(), later.clone());
            async move {
                if first {
                    // The other refresh puts the later list in force after
                    // this one read the model.
                    SHARED_INFRASTRUCTURE_IN_FORCE.store(Arc::new(later));
                    older
                } else {
                    later
                }
            }
        })
        .await;
        assert_eq!(reads, 2, "the model is read again");
        assert!(!replaced, "the later list was already in force");
        assert!(
            !NEED_FULL_RECOMPUTE_WHITELIST.load(Ordering::SeqCst),
            "a swap that did not happen requests no recompute"
        );
        assert_eq!(
            WHITELIST_REVISION.load(Ordering::SeqCst),
            revision,
            "a swap that did not happen leaves the revision"
        );
        assert_eq!(shared_infrastructure_owners(), later.owners);
        assert!(!is_shared_infrastructure(None, Some("AS-OLDERHOST-1")));
    }

    /// Every shipped owner, in any case inside the AS owner, keeps an address
    /// entry from covering a named destination on its network, and keeps the
    /// learner from learning the address of a named destination there; on a
    /// network none of them names, the address decides and is learned.
    #[test]
    fn test_every_shipped_owner_is_read_by_the_matcher_and_the_learner() {
        let e = WhitelistEndpoint {
            ip: Some("203.0.113.10".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let covered = |owner: &str| {
            endpoint_matches_with_reason(
                Some("tenant.example.com"),
                Some("203.0.113.10"),
                443,
                "TCP",
                Some(64500),
                Some("US"),
                Some(owner),
                None,
                &e,
            )
            .0
        };
        let learned_ip = |owner: &str| {
            let learned = Whitelists::new_from_sessions(&vec![learner_session(
                [203, 0, 113, 10],
                443,
                Some("tenant.example.com"),
                Some((64500, owner)),
            )]);
            let info = learned.whitelists.get(CUSTOM_WHITELIST_NAME).unwrap();
            assert_eq!(info.endpoints.len(), 1);
            info.endpoints[0].ip.clone()
        };
        for keyword in SHIPPED_SHARED_INFRASTRUCTURE_OWNERS {
            let owner = format!("AS-{}-Edge", keyword.to_uppercase());
            assert!(is_shared_infrastructure(None, Some(&owner)), "{owner}");
            assert!(!covered(&owner), "{owner}: an address covered a name");
            assert_eq!(learned_ip(&owner), None, "{owner}: an address learned");
        }
        assert!(!is_shared_infrastructure(None, Some("EXAMPLE-HOSTING")));
        assert!(covered("EXAMPLE-HOSTING"));
        assert_eq!(
            learned_ip("EXAMPLE-HOSTING"),
            Some("203.0.113.10".to_string())
        );
    }

    /// The published list is a guard, read strictly: one entry a client
    /// cannot read, an empty list or a missing field refuses the whole file;
    /// nothing is skipped. A field this build does not know is read past.
    #[test]
    fn test_shared_infrastructure_owners_are_read_strictly() {
        let file = |owners: serde_json::Value| {
            serde_json::json!({
                "date": "December 10th 2026",
                "signature": "x",
                "shared_infrastructure_owners": owners,
                "shared_infrastructure_networks": [8987],
            })
            .to_string()
        };
        let parsed = shared_infrastructure_from_published_json(&file(serde_json::json!([
            "cdn",
            "fastly",
            "amazon-02"
        ])))
        .expect("readable entries");
        assert_eq!(
            parsed.shared_infrastructure_owners,
            vec!["cdn", "fastly", "amazon-02"]
        );

        for refused in [
            serde_json::json!(["cdn", 7]),
            serde_json::json!(["cdn", null]),
            serde_json::json!(["cdn", {"owner": "fastly"}]),
            serde_json::json!(["cdn", "Fastly"]),
            serde_json::json!(["cdn", " fastly"]),
            serde_json::json!(["cdn", "fastly "]),
            serde_json::json!(["cdn", ""]),
            serde_json::json!(["cdn", "caf\u{e9}"]),
            serde_json::json!(["cdn", "fast\tly"]),
            serde_json::json!([]),
            serde_json::json!("cdn"),
            serde_json::json!(null),
        ] {
            assert!(
                shared_infrastructure_from_published_json(&file(refused.clone())).is_err(),
                "{refused} was read"
            );
        }

        for missing in [
            "date",
            "signature",
            "shared_infrastructure_owners",
            "shared_infrastructure_networks",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&file(serde_json::json!(["cdn"]))).unwrap();
            value.as_object_mut().unwrap().remove(missing);
            assert!(
                shared_infrastructure_from_published_json(&value.to_string()).is_err(),
                "read without {missing}"
            );
        }

        let mut value: serde_json::Value =
            serde_json::from_str(&file(serde_json::json!(["cdn"]))).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("a_later_field".into(), serde_json::json!([1, 2]));
        assert!(shared_infrastructure_from_published_json(&value.to_string()).is_ok());
    }

    #[test]
    fn test_unresolved_only_entry_never_matches_a_named_destination() {
        let e = WhitelistEndpoint {
            as_number: Some(8075),
            as_owner: Some("MICROSOFT-CORP-MSN-AS-BLOCK".into()),
            as_country: Some("US".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            unresolved_only: Some(true),
            ..ep()
        };
        let m = |d: Option<&str>| {
            endpoint_matches_with_reason(
                d,
                Some("52.239.172.36"),
                443,
                "TCP",
                Some(8075),
                Some("US"),
                Some("MICROSOFT-CORP-MSN-AS-BLOCK"),
                None,
                &e,
            )
        };
        assert!(m(None).0, "unnamed session on the learned network conforms");
        assert!(m(Some("Unknown")).0);
        let (ok, why) = m(Some("other-tenant.blob.core.windows.net"));
        assert!(
            !ok,
            "a named destination on the network needs a domain entry"
        );
        assert!(why.unwrap().contains("without a name"));
        // Another network does not match either way.
        assert!(
            !endpoint_matches_with_reason(
                None,
                Some("1.2.3.4"),
                443,
                "TCP",
                Some(13335),
                Some("US"),
                Some("CLOUDFLARENET"),
                None,
                &e
            )
            .0
        );
        // Serialized only when set: lists without it keep the old format.
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"unresolved_only\":true"), "{}", json);
        let plain = serde_json::to_string(&ep()).unwrap();
        assert!(!plain.contains("unresolved_only"), "{}", plain);
        // And an old list without the field still parses.
        let parsed: WhitelistEndpoint =
            serde_json::from_str(r#"{"domain":"a.com","port":443}"#).unwrap();
        assert_eq!(parsed.unresolved_only, None);
    }

    /// One entry per identity: a domain entry with an address, an
    /// address-only entry, an AS entry.
    fn basis_model() -> Whitelists {
        model(vec![wl(
            "basis",
            None,
            vec![
                WhitelistEndpoint {
                    domain: Some("api.example.com".into()),
                    ip: Some("203.0.113.5".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    ..ep()
                },
                WhitelistEndpoint {
                    ip: Some("198.51.100.10".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    ..ep()
                },
                WhitelistEndpoint {
                    as_number: Some(64500),
                    port: Some(8443),
                    protocol: Some("TCP".into()),
                    ..ep()
                },
            ],
        )])
    }

    /// A TCP session to `dst_ip:port` named `dst_domain`, its name measured
    /// `confirmation`.
    fn basis_session(
        dst_domain: Option<&str>,
        dst_ip: Ipv4Addr,
        port: u16,
        confirmation: NameConfirmation,
    ) -> SessionInfo {
        let mut info = SessionInfo::default();
        info.session = Session {
            protocol: crate::sessions::Protocol::TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            src_port: 50123,
            dst_ip: IpAddr::V4(dst_ip),
            dst_port: port,
        };
        info.dst_domain = dst_domain.map(str::to_string);
        info.dst_asn = Some(crate::asn_db::Record {
            as_number: 64500,
            owner: "EXAMPLE-HOSTING".to_string(),
            country: "US".to_string(),
        });
        info.dst_name_confirmation = confirmation;
        info
    }

    /// The basis names the identity of the entry that matched, and the
    /// decision is `match_session`'s.
    #[test]
    fn test_match_basis_follows_the_entry_that_matched() {
        let model = basis_model();
        let unmeasured = NameConfirmation::Unmeasured;
        for (session, expected) in [
            (
                basis_session(
                    Some("api.example.com"),
                    Ipv4Addr::new(203, 0, 113, 99),
                    443,
                    unmeasured,
                ),
                Some(MatchBasis::Name),
            ),
            (
                basis_session(None, Ipv4Addr::new(203, 0, 113, 5), 443, unmeasured),
                Some(MatchBasis::Address),
            ),
            (
                basis_session(
                    Some("files.example.org"),
                    Ipv4Addr::new(198, 51, 100, 10),
                    443,
                    unmeasured,
                ),
                Some(MatchBasis::Address),
            ),
            (
                basis_session(None, Ipv4Addr::new(192, 0, 2, 1), 8443, unmeasured),
                Some(MatchBasis::Network),
            ),
            (
                basis_session(
                    Some("other.example"),
                    Ipv4Addr::new(192, 0, 2, 1),
                    443,
                    unmeasured,
                ),
                None,
            ),
        ] {
            let (conforms, reason, basis) = model.match_session_with_basis("basis", &session);
            assert_eq!(basis, expected, "{:?}", session.dst_domain);
            assert_eq!(conforms, expected.is_some());
            assert_eq!(
                (conforms, reason),
                model.match_session("basis", &session),
                "{:?}",
                session.dst_domain
            );
        }
        let (conforms, reason, basis) = model.match_session_with_basis(
            "missing",
            &basis_session(None, Ipv4Addr::new(203, 0, 113, 5), 443, unmeasured),
        );
        assert!(!conforms);
        assert!(reason.unwrap().contains("cannot be evaluated"));
        assert_eq!(basis, None);
    }

    /// A destination named with a whitelisted name, on an address no DNS
    /// answer observed gave for that name and whose reverse lookup does not
    /// give it, reads unobserved (no answer for the name at all) or
    /// not-this-name (answers for the name gave other addresses) and is
    /// counted so; the measurement changes no match result.
    #[test]
    fn test_a_whitelisted_name_on_an_unanswered_address_is_counted_and_matches_unchanged() {
        let model = basis_model();
        let not_this_name = crate::sessions::destination_name_confirmation(
            Some("api.example.com"),
            crate::sessions::ObservedName::ForOtherAddressesOnly,
            crate::sessions::ReverseNameCheck::NotThisName,
        );
        assert_eq!(not_this_name, NameConfirmation::NotThisName);
        let measured = crate::sessions::destination_name_confirmation(
            Some("api.example.com"),
            crate::sessions::ObservedName::NotObserved,
            crate::sessions::ReverseNameCheck::NotThisName,
        );
        assert_eq!(measured, NameConfirmation::Unobserved);
        let session = basis_session(
            Some("api.example.com"),
            Ipv4Addr::new(192, 0, 2, 66),
            443,
            measured,
        );

        let (conforms, reason, basis) = model.match_session_with_basis("basis", &session);
        assert!(conforms, "{reason:?}");
        assert_eq!(basis, Some(MatchBasis::Name));
        let mut counts = NameMatchCounts::default();
        counts.add(basis, session.dst_name_confirmation);
        counts.add(basis, not_this_name);
        assert_eq!(
            counts,
            NameMatchCounts {
                matched: 2,
                unobserved: 1,
                not_this_name: 1,
                ..NameMatchCounts::default()
            }
        );

        // Whatever the measurement, every session matches as it did.
        for confirmation in ALL_NAME_CONFIRMATIONS {
            for (domain, ip, port) in [
                (Some("api.example.com"), Ipv4Addr::new(192, 0, 2, 66), 443),
                (Some("other.example"), Ipv4Addr::new(203, 0, 113, 5), 443),
                (None, Ipv4Addr::new(203, 0, 113, 5), 443),
                (None, Ipv4Addr::new(192, 0, 2, 1), 8443),
            ] {
                let plain = basis_session(domain, ip, port, NameConfirmation::Unmeasured);
                let measured = basis_session(domain, ip, port, confirmation);
                assert_eq!(
                    model.match_session_with_basis("basis", &measured),
                    model.match_session_with_basis("basis", &plain),
                    "{confirmation:?} {domain:?}"
                );
                assert_eq!(
                    model.match_session("basis", &measured),
                    model.match_session("basis", &plain)
                );
            }
        }
    }

    const ALL_NAME_CONFIRMATIONS: [NameConfirmation; 9] = NameConfirmation::ALL;

    /// Only sessions matched by name are counted, each in its measurement,
    /// once.
    #[test]
    fn test_name_match_counts_count_name_matches_only() {
        use MatchBasis::*;
        use NameConfirmation::*;
        let mut counts = NameMatchCounts::default();
        for (basis, confirmation) in [
            (Some(Name), Answered),
            (Some(Name), Answered),
            (Some(Name), ReverseConfirmed),
            (Some(Name), RefutedNoSuchName),
            (Some(Name), RefutedNoRecords),
            (Some(Name), RefutedNoRecords),
            (Some(Name), RefutedOtherAddresses),
            (Some(Name), RefutedOtherAddresses),
            (Some(Name), RefutedOtherAddresses),
            (Some(Name), NotThisName),
            (Some(Name), NotThisName),
            (Some(Name), NotThisName),
            (Some(Name), Unobserved),
            (Some(Name), Unobserved),
            (Some(Name), Unobserved),
            (Some(Name), Unobserved),
            (Some(Name), Unmeasured),
            (Some(Name), NoName),
            (Some(Address), Unobserved),
            (Some(Address), Answered),
            (Some(Network), NotThisName),
            (None, RefutedNoSuchName),
            (Some(Address), RefutedOtherAddresses),
            (None, Answered),
        ] {
            counts.add(basis, confirmation);
        }
        assert_eq!(
            counts,
            NameMatchCounts {
                matched: 18,
                answered: 2,
                reverse_confirmed: 1,
                refuted_no_such_name: 1,
                refuted_no_records: 2,
                refuted_other_addresses: 3,
                not_this_name: 3,
                unobserved: 4,
                unmeasured: 2,
            }
        );
        for confirmation in ALL_NAME_CONFIRMATIONS {
            let mut one = NameMatchCounts::default();
            one.add(Some(Name), confirmation);
            assert_eq!(
                one.answered
                    + one.reverse_confirmed
                    + one.refuted_no_such_name
                    + one.refuted_no_records
                    + one.refuted_other_addresses
                    + one.not_this_name
                    + one.unobserved
                    + one.unmeasured,
                1,
                "{confirmation:?}"
            );
        }
    }

    /// An entry restricted to destinations without a name reads a name
    /// from a reverse lookup alone as no name: when it matches such a
    /// session by its addresses, the session is matched by address, not by
    /// name, and is not counted as a name match. The same name from a DNS
    /// answer or a ClientHello is a name: the entry does not match it.
    #[test]
    fn test_a_reverse_lookup_name_matches_an_unresolved_only_entry_by_address() {
        let model = model(vec![wl(
            "owner",
            None,
            vec![WhitelistEndpoint {
                domain: Some("host.example.com".into()),
                ip: Some("203.0.113.0/24".into()),
                port: Some(443),
                protocol: Some("TCP".into()),
                unresolved_only: Some(true),
                ..ep()
            }],
        )]);
        for source in [
            DomainResolutionType::Reverse,
            DomainResolutionType::Forward,
            DomainResolutionType::SNI,
            DomainResolutionType::None,
        ] {
            let mut session = basis_session(
                Some("host.example.com"),
                Ipv4Addr::new(203, 0, 113, 5),
                443,
                NameConfirmation::RefutedNoSuchName,
            );
            session.dst_domain_type = source;
            let (conforms, reason, basis) = model.match_session_with_basis("owner", &session);
            assert_eq!(
                (conforms, basis),
                if source == DomainResolutionType::Reverse {
                    (true, Some(MatchBasis::Address))
                } else {
                    (false, None)
                },
                "{source:?}: {reason:?}"
            );
            let mut counts = NameMatchCounts::default();
            counts.add(basis, session.dst_name_confirmation);
            assert_eq!(counts, NameMatchCounts::default(), "{source:?}");
        }
    }

    /// A destination without an identifying name (the resolver's
    /// placeholder, a name in the reverse-DNS shape of an address) that
    /// matches a domain entry matches it by the entry's address, whatever
    /// the measurement, and is not counted as a name match.
    #[test]
    fn test_a_destination_without_an_identifying_name_matches_by_address() {
        let model = basis_model();
        for name in [
            "Unknown",
            "Resolving",
            "cdn-203-0-113-5.example.net",
            "5.113.0.203.example.net",
        ] {
            for confirmation in ALL_NAME_CONFIRMATIONS {
                let session =
                    basis_session(Some(name), Ipv4Addr::new(203, 0, 113, 5), 443, confirmation);
                let (conforms, reason, basis) = model.match_session_with_basis("basis", &session);
                assert!(conforms, "{name}: {reason:?}");
                assert_eq!(basis, Some(MatchBasis::Address), "{name}");
                let mut counts = NameMatchCounts::default();
                counts.add(basis, session.dst_name_confirmation);
                assert_eq!(counts, NameMatchCounts::default(), "{name}");
            }
        }
    }

    #[test]
    fn test_endpoint_matches_ip_cidr() {
        let e = WhitelistEndpoint {
            ip: Some("10.0.0.0/8".into()),
            port: Some(22),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let m = |ip: Option<&str>| {
            endpoint_matches_with_reason(None, ip, 22, "TCP", None, None, None, None, &e)
        };
        assert!(m(Some("10.1.2.3")).0);
        assert!(!m(Some("11.1.2.3")).0);
        assert!(!m(Some("not-an-ip")).0);
        assert!(!m(None).0);
    }

    #[test]
    fn test_endpoint_matches_as_only_endpoint() {
        // No domain / ip: the AS fields are the identity.
        let e = WhitelistEndpoint {
            as_number: Some(15169),
            as_owner: Some("GOOGLE".into()),
            as_country: Some("US".into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let m = |asn: Option<u32>, country: Option<&str>, owner: Option<&str>| {
            endpoint_matches_with_reason(
                Some("x.example"),
                Some("1.2.3.4"),
                443,
                "TCP",
                asn,
                country,
                owner,
                None,
                &e,
            )
        };
        assert_eq!(m(Some(15169), Some("us"), Some("google")), (true, None));
        let (ok, why) = m(Some(13335), Some("US"), Some("GOOGLE"));
        assert!(!ok);
        assert!(why.unwrap().contains("AS number mismatch"));
        // The number is the network: the owner and the country are the
        // table's wording for it, and change without it.
        for (country, owner) in [
            ("US", "GOOGLE - Google LLC"),
            ("US", "a later wording"),
            ("IE", "GOOGLE"),
        ] {
            assert_eq!(
                m(Some(15169), Some(country), Some(owner)),
                (true, None),
                "{country} {owner}"
            );
        }
        let (ok, why) = m(None, None, None);
        assert!(
            !ok,
            "session without ASN data cannot satisfy an AS-identified endpoint"
        );
        assert!(why.unwrap().contains("AS number mismatch"));
    }

    /// An entry that names an owner and no number: the owner, in the wording
    /// of the table it was written from or a later one, and the country.
    #[test]
    fn an_owner_only_entry_follows_the_wording_of_the_table() {
        let matches = |named: &str, country: Option<&str>, owner: &str| {
            let e = WhitelistEndpoint {
                as_owner: Some(named.into()),
                as_country: country.map(str::to_owned),
                port: Some(443),
                protocol: Some("TCP".into()),
                ..ep()
            };
            endpoint_matches_with_reason(
                None,
                Some("1.2.3.4"),
                443,
                "TCP",
                Some(64500),
                Some("US"),
                Some(owner),
                None,
                &e,
            )
            .0
        };
        for (named, owner) in [
            ("COGENT-174", "COGENT-174 - Cogent Communications, LLC"),
            ("wide-bb wide project", "WIDE-BB - WIDE Project"),
            ("Example Cloud", "AS64500 - Example Cloud"),
            (
                "COGENT-174 - Cogent Communications, LLC",
                "COGENT-174 - Cogent Communications, LLC",
            ),
        ] {
            assert!(matches(named, None, owner), "{named} / {owner}");
        }
        for (named, owner) in [
            ("COGENT", "COGENT-174 - Cogent Communications, LLC"),
            (
                "Cogent Communications, LLC",
                "COGENT-174 - Cogent Communications, LLC",
            ),
            ("COGENT-174", "OTHER - COGENT-174"),
        ] {
            assert!(!matches(named, None, owner), "{named} / {owner}");
        }
        assert!(matches("COGENT-174", Some("us"), "COGENT-174 - Cogent"));
        assert!(!matches("COGENT-174", Some("FR"), "COGENT-174 - Cogent"));
    }

    /// The published whitelists name networks by number alone: no entry
    /// depends on the wording of an owner.
    #[test]
    fn the_published_whitelists_name_networks_by_number() {
        let published: WhitelistsJSON =
            serde_json::from_str(&whitelists_json()).expect("the embedded whitelists parse");
        let mut numbered = 0;
        for list in &published.whitelists {
            for endpoint in &list.endpoints {
                numbered += usize::from(endpoint.as_number.is_some());
                assert!(
                    endpoint.as_number.is_some()
                        || (endpoint.as_owner.is_none() && endpoint.as_country.is_none()),
                    "{}: {:?}",
                    list.name,
                    endpoint.description
                );
            }
        }
        assert!(numbered > 0, "the lists were read");
    }

    #[test]
    fn test_endpoint_matches_domain_match_short_circuits_as_checks() {
        // Documented contract: "If domain is specified and matches, other
        // checks are irrelevant" -- AS constraints are not re-checked.
        let e = WhitelistEndpoint {
            domain: Some("api.github.com".into()),
            as_number: Some(36459),
            port: Some(443),
            protocol: Some("TCP".into()),
            ..ep()
        };
        let (ok, _) = endpoint_matches_with_reason(
            Some("api.github.com"),
            None,
            443,
            "TCP",
            Some(1),
            None,
            None,
            None,
            &e,
        );
        assert!(ok);
    }

    #[test]
    fn test_endpoint_matches_unconstrained_endpoint_matches_everything() {
        // An endpoint with no identity at all is a catch-all. This is the
        // current contract (a whitelist author must opt into it by writing
        // such an endpoint); pinned here so any tightening is deliberate.
        let e = ep();
        assert_eq!(
            endpoint_matches_with_reason(None, None, 1, "TCP", None, None, None, None, &e),
            (true, None)
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_is_session_in_whitelist_empty_whitelist_fails_closed() {
        overwrite_with_test_data(model(vec![wl("empty", None, vec![])])).await;
        let (ok, why) = is_session_in_whitelist(
            Some("api.github.com"),
            Some("1.2.3.4"),
            443,
            "TCP",
            "empty",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(
            !ok,
            "a whitelist with no endpoints must reject every session"
        );
        assert!(why.unwrap().contains("contains no endpoints"));
    }

    #[tokio::test]
    #[serial]
    async fn test_is_session_in_whitelist_unknown_name_fails_closed() {
        overwrite_with_test_data(model(vec![wl(
            "known",
            None,
            vec![WhitelistEndpoint {
                domain: Some("api.github.com".into()),
                ..ep()
            }],
        )]))
        .await;
        let (ok, why) = is_session_in_whitelist(
            Some("api.github.com"),
            None,
            443,
            "TCP",
            "does_not_exist",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(!ok, "an unknown whitelist name must reject every session");
        assert!(why.is_some());
    }

    #[tokio::test]
    #[serial]
    async fn test_is_session_in_whitelist_matching_and_non_matching() {
        overwrite_with_test_data(model(vec![wl(
            "gh",
            None,
            vec![WhitelistEndpoint {
                domain: Some("*.github.com".into()),
                port: Some(443),
                protocol: Some("TCP".into()),
                ..ep()
            }],
        )]))
        .await;

        let (ok, why) = is_session_in_whitelist(
            Some("api.github.com"),
            Some("140.82.112.5"),
            443,
            "TCP",
            "gh",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert_eq!((ok, why), (true, None));

        let (ok, why) = is_session_in_whitelist(
            Some("evil-github.com"),
            Some("1.2.3.4"),
            443,
            "TCP",
            "gh",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(!ok);
        assert!(why
            .unwrap()
            .contains("No matching endpoint found in whitelist 'gh'"));

        let (ok, _) = is_session_in_whitelist(
            Some("api.github.com"),
            None,
            22,
            "TCP",
            "gh",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(!ok, "port must still gate a domain match");
    }

    #[tokio::test]
    #[serial]
    async fn test_is_session_in_whitelist_follows_extends() {
        // `child` declares nothing itself but inherits `base`'s endpoint.
        overwrite_with_test_data(model(vec![
            wl(
                "base",
                None,
                vec![WhitelistEndpoint {
                    ip: Some("8.8.8.8".into()),
                    port: Some(53),
                    protocol: Some("UDP".into()),
                    ..ep()
                }],
            ),
            wl("child", Some(vec!["base"]), vec![]),
        ]))
        .await;
        let (ok, _) = is_session_in_whitelist(
            None,
            Some("8.8.8.8"),
            53,
            "UDP",
            "child",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(ok, "inherited endpoints must be enforced");
        let (ok, _) = is_session_in_whitelist(
            None,
            Some("8.8.4.4"),
            53,
            "UDP",
            "child",
            None,
            None,
            None,
            None,
            DomainResolutionType::None,
        )
        .await;
        assert!(!ok);
    }

    #[test]
    fn test_get_all_endpoints_flattens_extends_chain() {
        let m = model(vec![
            wl(
                "a",
                None,
                vec![WhitelistEndpoint {
                    domain: Some("a.example".into()),
                    ..ep()
                }],
            ),
            wl(
                "b",
                Some(vec!["a"]),
                vec![WhitelistEndpoint {
                    domain: Some("b.example".into()),
                    ..ep()
                }],
            ),
            wl(
                "c",
                Some(vec!["b"]),
                vec![WhitelistEndpoint {
                    domain: Some("c.example".into()),
                    ..ep()
                }],
            ),
        ]);
        let mut visited = HashSet::new();
        visited.insert("c".to_string());
        let eps = m.get_all_endpoints("c", &mut visited).unwrap();
        let mut domains: Vec<String> = eps.iter().map(|e| e.domain.clone().unwrap()).collect();
        domains.sort();
        assert_eq!(domains, vec!["a.example", "b.example", "c.example"]);
        assert!(visited.contains("a") && visited.contains("b") && visited.contains("c"));
    }

    #[test]
    fn test_get_all_endpoints_multiple_parents_and_diamond() {
        // d extends b and c, both of which extend a: a must be included once.
        let m = model(vec![
            wl(
                "a",
                None,
                vec![WhitelistEndpoint {
                    domain: Some("a.example".into()),
                    ..ep()
                }],
            ),
            wl(
                "b",
                Some(vec!["a"]),
                vec![WhitelistEndpoint {
                    domain: Some("b.example".into()),
                    ..ep()
                }],
            ),
            wl(
                "c",
                Some(vec!["a"]),
                vec![WhitelistEndpoint {
                    domain: Some("c.example".into()),
                    ..ep()
                }],
            ),
            wl("d", Some(vec!["b", "c"]), vec![]),
        ]);
        let mut visited = HashSet::new();
        visited.insert("d".to_string());
        let eps = m.get_all_endpoints("d", &mut visited).unwrap();
        let mut domains: Vec<String> = eps.iter().map(|e| e.domain.clone().unwrap()).collect();
        domains.sort();
        assert_eq!(domains, vec!["a.example", "b.example", "c.example"]);
    }

    #[test]
    fn test_get_all_endpoints_cycle_terminates_without_duplicates() {
        let m = model(vec![
            wl(
                "a",
                Some(vec!["b"]),
                vec![WhitelistEndpoint {
                    domain: Some("a.example".into()),
                    ..ep()
                }],
            ),
            wl(
                "b",
                Some(vec!["a"]),
                vec![WhitelistEndpoint {
                    domain: Some("b.example".into()),
                    ..ep()
                }],
            ),
        ]);
        // Caller convention (is_session_in_whitelist): root pre-seeded.
        let mut visited = HashSet::new();
        visited.insert("a".to_string());
        let eps = m.get_all_endpoints("a", &mut visited).unwrap();
        let mut domains: Vec<String> = eps.iter().map(|e| e.domain.clone().unwrap()).collect();
        domains.sort();
        assert_eq!(domains, vec!["a.example", "b.example"]);

        // Same result when the caller forgets to seed the root.
        let mut visited = HashSet::new();
        let eps = m.get_all_endpoints("a", &mut visited).unwrap();
        let mut domains: Vec<String> = eps.iter().map(|e| e.domain.clone().unwrap()).collect();
        domains.sort();
        assert_eq!(domains, vec!["a.example", "b.example"]);

        // Self-cycle.
        let m = model(vec![wl(
            "s",
            Some(vec!["s"]),
            vec![WhitelistEndpoint {
                domain: Some("s.example".into()),
                ..ep()
            }],
        )]);
        let mut visited = HashSet::new();
        let eps = m.get_all_endpoints("s", &mut visited).unwrap();
        assert_eq!(eps.len(), 1);
    }

    #[test]
    fn test_get_all_endpoints_missing_whitelist_errors() {
        let m = model(vec![wl("orphan", Some(vec!["ghost"]), vec![])]);
        let mut visited = HashSet::new();
        assert!(m.get_all_endpoints("nope", &mut visited).is_err());
        let err = m.get_all_endpoints("orphan", &mut visited).unwrap_err();
        assert!(err.to_string().contains("ghost"), "{}", err);
    }

    /// Regression guard (helper/app/posture startup): the embedded whitelists
    /// snapshot MUST decode and parse. If a bad regen of `whitelists_db.bin`
    /// makes it unparseable, the `LISTS` CloudModel `lazy_static` panics on its
    /// first deref and the daemon dies at startup. This catches it in CI
    /// instead. See also blacklists/sensitive_paths/threats/cve_params.
    #[test]
    fn test_embedded_whitelists_snapshot_parses() {
        serde_json::from_str::<WhitelistsJSON>(&whitelists_json())
            .expect("embedded whitelists snapshot must parse as WhitelistsJSON");
    }

    /// Test that WhitelistInfo serialization includes name and extends fields
    #[test]
    fn test_whitelist_info_serialization() {
        let whitelist_info = WhitelistInfo {
            name: "test_whitelist".to_string(),
            extends: None,
            endpoints: vec![WhitelistEndpoint {
                domain: Some("example.com".to_string()),
                domains: None,
                ip: Some("192.168.1.1".to_string()),
                port: Some(443),
                protocol: Some("TCP".to_string()),
                as_number: None,
                as_country: None,
                as_owner: None,
                process: Some("test_process".to_string()),
                description: Some("Test endpoint".to_string()),
                ports: None,
                ips: None,
                unresolved_only: None,
            }],
        };

        let json = serde_json::to_string_pretty(&whitelist_info).unwrap();
        println!("Serialized WhitelistInfo: {}", json);

        // Verify the JSON contains the required fields
        assert!(
            json.contains("\"name\""),
            "JSON should contain 'name' field"
        );
        assert!(
            json.contains("\"extends\""),
            "JSON should contain 'extends' field"
        );
        assert!(
            json.contains("\"endpoints\""),
            "JSON should contain 'endpoints' field"
        );
        assert!(
            json.contains("\"test_whitelist\""),
            "JSON should contain the name value"
        );
    }

    #[test]
    fn test_ports_match_list_and_ranges() {
        // Single port
        assert!(ports_match(80, Some(80), &None));
        assert!(!ports_match(81, Some(80), &None));

        // List with singles and ranges
        let list = Some(vec![
            PortSpec::Single(80),
            PortSpec::Range {
                start: 1000,
                end: 1002,
            },
        ]);
        assert!(ports_match(80, None, &list));
        assert!(ports_match(1001, None, &list));
        assert!(!ports_match(1003, None, &list));
    }

    #[test]
    fn test_ip_matches_any_list_and_ranges() {
        // Only single or CIDR
        assert!(ip_matches_any(
            Some("10.0.0.1"),
            &Some("10.0.0.1".into()),
            &None
        ));
        assert!(ip_matches_any(
            Some("10.0.0.2"),
            &Some("10.0.0.0/24".into()),
            &None
        ));
        assert!(!ip_matches_any(
            Some("10.0.1.2"),
            &Some("10.0.0.0/24".into()),
            &None
        ));

        // With list including explicit range and CIDR
        let ips = Some(vec![
            "10.0.0.5-10.0.0.7".into(),
            "192.168.0.0/30".into(),
            "1.2.3.4".into(),
        ]);
        assert!(ip_matches_any(Some("10.0.0.5"), &None, &ips));
        assert!(ip_matches_any(Some("10.0.0.7"), &None, &ips));
        assert!(!ip_matches_any(Some("10.0.0.8"), &None, &ips));
        assert!(ip_matches_any(Some("192.168.0.2"), &None, &ips));
        assert!(!ip_matches_any(Some("192.168.0.4"), &None, &ips));
        assert!(ip_matches_any(Some("1.2.3.4"), &None, &ips));
    }

    #[test]
    fn test_factorize_whitelist_merges_ports_ips_and_preserves_domain() {
        let info = WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("10.0.0.1".into()),
                    port: Some(120),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: None,
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: Some("a.com".into()),
                    domains: None,
                    ip: None,
                    port: Some(82),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: Some("proc".into()),
                    description: Some("d2".into()),
                    ports: None,
                    ips: Some(vec!["10.0.0.2".into()]),
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("10.0.0.1".into()),
                    port: Some(53),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: None,
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
            ],
        };

        let factored = Whitelists::factorize_whitelist(&info);
        // Expect 2 groups (a.com and b.com)
        assert_eq!(factored.endpoints.len(), 2);

        // Find a.com
        let a = factored
            .endpoints
            .iter()
            .find(|e| e.ip.as_deref() == Some("10.0.0.1"))
            .unwrap();
        // Ports should be merged into a single range 80..=82
        let ports = a.ports.as_ref().unwrap();
        assert_eq!(ports.len(), 2);

        // b.com remains separate
        assert!(factored
            .endpoints
            .iter()
            .any(|e| e.domain.as_deref() == Some("a.com")));
    }

    /// Test that endpoints with the same domain but different IPs are merged together.
    /// This is critical for auto-whitelist stability - without this, the same domain
    /// appearing with different CDN/load-balancer IPs would create separate endpoints
    /// and prevent the whitelist from ever stabilizing.
    #[test]
    fn test_factorize_whitelist_merges_same_domain_different_ips() {
        let info = WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![
                // Same domain "github.com" with different IPs (like CDN/load balancer)
                WhitelistEndpoint {
                    domain: Some("github.com".into()),
                    domains: None,
                    ip: Some("140.82.114.3".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("First GitHub IP".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: Some("github.com".into()),
                    domains: None,
                    ip: Some("140.82.114.4".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Second GitHub IP".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: Some("github.com".into()),
                    domains: None,
                    ip: Some("140.82.112.4".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Third GitHub IP".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                // IP-only endpoint (no domain) - should remain separate
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("10.0.0.1".into()),
                    port: Some(8080),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Internal IP only".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
            ],
        };

        let factored = Whitelists::factorize_whitelist(&info);

        // Should have exactly 2 endpoints:
        // 1. github.com with merged IPs
        // 2. 10.0.0.1 (IP-only)
        assert_eq!(
            factored.endpoints.len(),
            2,
            "Expected 2 endpoints after factorization, got {}",
            factored.endpoints.len()
        );

        // Find the github.com endpoint
        let github_ep = factored
            .endpoints
            .iter()
            .find(|e| e.domain.as_deref() == Some("github.com"))
            .expect("Should have github.com endpoint");

        // Should have merged all 3 IPs into the ips list
        let ips = github_ep.ips.as_ref().expect("Should have ips list");
        assert_eq!(ips.len(), 3, "Should have 3 merged IPs, got {}", ips.len());
        assert!(ips.contains(&"140.82.114.3".to_string()));
        assert!(ips.contains(&"140.82.114.4".to_string()));
        assert!(ips.contains(&"140.82.112.4".to_string()));

        // Find the IP-only endpoint - should still exist separately
        let ip_only_ep = factored
            .endpoints
            .iter()
            .find(|e| e.domain.is_none() && e.ip.as_deref() == Some("10.0.0.1"))
            .expect("Should have IP-only endpoint");
        assert_eq!(ip_only_ep.port, Some(8080));
    }

    /// Test that IP-only endpoints (no domain) that share the same ASN are
    /// folded into a single endpoint with multiple IPs. This is what lets the
    /// auto-whitelist converge on hosted CI runners where a handful of vendor
    /// backends (GitHub, Azure, AWS) issue from a rotating pool of IPs without
    /// consistent DNS attachment. Without this fold, every new CDN IP becomes
    /// a new whitelist entry and the auto-whitelist never reaches stability
    /// within the iteration budget.
    #[test]
    fn test_factorize_whitelist_folds_ip_only_by_asn() {
        let info = WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![
                // Three IP-only endpoints, all AS 8075 (Microsoft), same proto/port.
                // These represent the typical Azure-hosted runner pattern where
                // GitHub Actions reaches multiple Azure backend IPs without ever
                // resolving a hostname (telemetry, blob storage, etc.).
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("20.42.65.84".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: Some(8075),
                    as_country: Some("US".into()),
                    as_owner: Some("MICROSOFT-CORP-MSN-AS-BLOCK".into()),
                    process: None,
                    description: Some("Azure IP 1".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("20.42.73.27".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: Some(8075),
                    as_country: Some("US".into()),
                    as_owner: Some("MICROSOFT-CORP-MSN-AS-BLOCK".into()),
                    process: None,
                    description: Some("Azure IP 2".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("13.107.42.16".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: Some(8075),
                    as_country: Some("US".into()),
                    as_owner: Some("MICROSOFT-CORP-MSN-AS-BLOCK".into()),
                    process: None,
                    description: Some("Azure IP 3".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                // Different ASN (GitHub, AS 36459) - must stay separate from
                // the Microsoft fold above.
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("140.82.114.3".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: Some(36459),
                    as_country: Some("US".into()),
                    as_owner: Some("GITHUB".into()),
                    process: None,
                    description: Some("GitHub IP".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                // No ASN at all - must stay per-IP (the safe fallback when we
                // have zero aggregation signal).
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("10.0.0.1".into()),
                    port: Some(8080),
                    protocol: Some("TCP".into()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Internal IP, no ASN".into()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
            ],
        };

        let factored = Whitelists::factorize_whitelist(&info);

        // Expected: 3 endpoints
        //   1. Microsoft AS 8075 fold (3 IPs collapsed)
        //   2. GitHub AS 36459 (1 IP)
        //   3. Internal 10.0.0.1 (no ASN, kept per-IP)
        assert_eq!(
            factored.endpoints.len(),
            3,
            "Expected 3 endpoints after ASN fold, got {}",
            factored.endpoints.len()
        );

        // Find the Microsoft fold: domain is None, AS 8075, contains all 3 IPs.
        let ms = factored
            .endpoints
            .iter()
            .find(|e| e.domain.is_none() && e.as_number == Some(8075))
            .expect("Should have Microsoft AS 8075 fold");
        let ms_ips = ms
            .ips
            .as_ref()
            .expect("Microsoft fold should have ips list");
        assert_eq!(
            ms_ips.len(),
            3,
            "Microsoft fold should merge all 3 IPs, got {}",
            ms_ips.len()
        );
        assert!(ms_ips.contains(&"20.42.65.84".to_string()));
        assert!(ms_ips.contains(&"20.42.73.27".to_string()));
        assert!(ms_ips.contains(&"13.107.42.16".to_string()));
        assert_eq!(ms.port, Some(443));
        assert_eq!(ms.as_owner.as_deref(), Some("MICROSOFT-CORP-MSN-AS-BLOCK"));

        // GitHub stays separate (different ASN).
        let gh = factored
            .endpoints
            .iter()
            .find(|e| e.domain.is_none() && e.as_number == Some(36459))
            .expect("Should have GitHub AS 36459 endpoint");
        assert_eq!(gh.ip.as_deref(), Some("140.82.114.3"));
        assert_eq!(gh.as_owner.as_deref(), Some("GITHUB"));

        // No-ASN endpoint stays separate, per-IP.
        let nope = factored
            .endpoints
            .iter()
            .find(|e| e.domain.is_none() && e.as_number.is_none())
            .expect("Should have no-ASN IP-only endpoint");
        assert_eq!(nope.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(nope.port, Some(8080));
    }

    /// Two learned entries of one network written before and after its owner
    /// was reworded are one entry, labelled with the later wording, and have
    /// one fingerprint.
    #[test]
    fn a_reworded_owner_does_not_split_a_learned_network() {
        let learned = |ip: &str, owner: &str| WhitelistEndpoint {
            ip: Some(ip.into()),
            port: Some(443),
            protocol: Some("TCP".into()),
            as_number: Some(8075),
            as_country: Some("US".into()),
            as_owner: Some(owner.into()),
            ..ep()
        };
        let reworded = "MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation";
        let factored = Whitelists::factorize_whitelist(&WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![
                learned("20.42.65.84", "MICROSOFT-CORP-MSN-AS-BLOCK"),
                learned("20.42.73.27", reworded),
            ],
        });
        assert_eq!(factored.endpoints.len(), 1, "{:?}", factored.endpoints);
        assert_eq!(factored.endpoints[0].as_owner.as_deref(), Some(reworded));
        assert_eq!(
            endpoint_fingerprint(&learned("20.42.65.84", "MICROSOFT-CORP-MSN-AS-BLOCK")),
            endpoint_fingerprint(&learned("20.42.65.84", reworded)),
        );
    }

    /// A shared network whose name holds no keyword is listed by number.
    #[test]
    #[serial]
    fn a_shared_network_is_known_by_its_number_or_its_name() {
        assert!(is_shared_infrastructure(Some(8987), Some("AWS-EXPANSION")));
        assert!(is_shared_infrastructure(Some(21245), None));
        assert!(is_shared_infrastructure(
            Some(13335),
            Some("CLOUDFLARENET - Cloudflare, Inc.")
        ));
        assert!(!is_shared_infrastructure(Some(64500), Some("EXAMPLE-NET")));
        // A customer of a shared network is not one: the organization's
        // words do not count where the network has a name of its own.
        assert!(!is_shared_infrastructure(
            Some(64500),
            Some("EXAMPLE-NET - Example, hosted on Amazon")
        ));
        assert!(!is_shared_infrastructure(None, None));
    }

    /// Test that IP-only endpoints with the same ASN but *different* protocols
    /// or processes do NOT merge. The fold key is (proto, ASN, process), so
    /// these axes must remain discriminators even within a single ASN.
    #[test]
    fn test_factorize_whitelist_asn_fold_preserves_proto_and_process() {
        let info = WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("8.8.8.8".into()),
                    port: Some(53),
                    protocol: Some("UDP".into()),
                    as_number: Some(15169),
                    as_country: Some("US".into()),
                    as_owner: Some("GOOGLE".into()),
                    process: None,
                    description: None,
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("8.8.4.4".into()),
                    port: Some(53),
                    protocol: Some("UDP".into()),
                    as_number: Some(15169),
                    as_country: Some("US".into()),
                    as_owner: Some("GOOGLE".into()),
                    process: None,
                    description: None,
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
                // Same Google ASN but TCP/443 - different protocol slot.
                WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("142.250.80.110".into()),
                    port: Some(443),
                    protocol: Some("TCP".into()),
                    as_number: Some(15169),
                    as_country: Some("US".into()),
                    as_owner: Some("GOOGLE".into()),
                    process: None,
                    description: None,
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                },
            ],
        };

        let factored = Whitelists::factorize_whitelist(&info);
        // Expected: 2 endpoints (UDP/53 Google fold with 2 IPs, TCP/443 Google with 1 IP).
        assert_eq!(factored.endpoints.len(), 2);

        let udp = factored
            .endpoints
            .iter()
            .find(|e| e.protocol.as_deref() == Some("UDP"))
            .expect("UDP fold");
        let udp_ips = udp.ips.as_ref().expect("UDP fold should have ips list");
        assert_eq!(udp_ips.len(), 2);

        let tcp = factored
            .endpoints
            .iter()
            .find(|e| e.protocol.as_deref() == Some("TCP"))
            .expect("TCP entry");
        assert_eq!(tcp.ip.as_deref(), Some("142.250.80.110"));
    }

    /// Test that `new_from_sessions` propagates ASN from `SessionInfo.dst_asn`
    /// onto the generated `WhitelistEndpoint`. Without this propagation,
    /// `factorize_whitelist` has nothing to fold on for IP-only sessions and
    /// the auto-whitelist degrades to one entry per IP.
    #[test]
    fn test_new_from_sessions_propagates_asn() {
        use crate::asn_db::Record;
        use crate::sessions::{
            Protocol, Session, SessionInfo, SessionStats, SessionStatus, WhitelistState,
        };
        use chrono::Utc;
        use uuid::Uuid;

        let now = Utc::now();

        // Two IP-only sessions to different addresses of one single-tenant
        // network (no DNS attachment, both carrying the same ASN record from
        // the MaxMind lookup). Shared infrastructure is learned differently:
        // see test_new_from_sessions_learns_unnamed_shared_traffic_by_network.
        let make_ms_session = |dst_ip: Ipv4Addr, src_port: u16| SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port,
                dst_ip: IpAddr::V4(dst_ip),
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: None,
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 64500,
                owner: "EXAMPLE-HOSTING-AS".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        let sessions = vec![
            make_ms_session(Ipv4Addr::new(198, 51, 100, 84), 50000),
            make_ms_session(Ipv4Addr::new(198, 51, 100, 27), 50001),
        ];

        let whitelist = Whitelists::new_from_sessions(&sessions);
        let json = WhitelistsJSON::from(whitelist);
        let endpoints = &json.whitelists[0].endpoints;

        // 2 endpoints before factorize -- one per IP. ASN must be populated on
        // both so the downstream factorize step can fold them.
        assert_eq!(endpoints.len(), 2, "Expected 2 endpoints (one per session)");
        for ep in endpoints {
            assert_eq!(
                ep.as_number,
                Some(64500),
                "ASN must be propagated from session"
            );
            assert_eq!(ep.as_owner.as_deref(), Some("EXAMPLE-HOSTING-AS"));
            assert_eq!(ep.as_country.as_deref(), Some("US"));
            assert!(
                ep.domain.is_none(),
                "Session has no domain -> endpoint IP-only"
            );
        }

        // And now confirm the fold collapses them into a single entry with 2 IPs.
        let factored = Whitelists::factorize_whitelist(&WhitelistInfo {
            name: "tmp".into(),
            extends: None,
            endpoints: endpoints
                .iter()
                .map(|e| WhitelistEndpoint {
                    domain: e.domain.clone(),
                    domains: e.domains.clone(),
                    ip: e.ip.clone(),
                    ips: e.ips.clone(),
                    port: e.port,
                    ports: e.ports.clone(),
                    protocol: e.protocol.clone(),
                    as_number: e.as_number,
                    as_country: e.as_country.clone(),
                    as_owner: e.as_owner.clone(),
                    process: e.process.clone(),
                    description: e.description.clone(),
                    unresolved_only: e.unresolved_only,
                })
                .collect(),
        });
        assert_eq!(
            factored.endpoints.len(),
            1,
            "Two same-ASN IP-only endpoints must fold into a single entry"
        );
        let folded = &factored.endpoints[0];
        let ips = folded.ips.as_ref().expect("Fold should produce ips list");
        assert_eq!(ips.len(), 2);
        assert_eq!(folded.as_number, Some(64500));
    }

    fn learner_session(
        dst: [u8; 4],
        dst_port: u16,
        dst_domain: Option<&str>,
        asn: Option<(u32, &str)>,
    ) -> SessionInfo {
        use crate::asn_db::Record;
        use crate::sessions::{Protocol, SessionStats, SessionStatus};
        let now = Utc::now();
        SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4)),
                src_port: 50123,
                dst_ip: IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3])),
                dst_port,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: true,
            is_self_dst: false,
            src_domain: None,
            dst_domain: dst_domain.map(str::to_string),
            dst_service: None,
            l7: None,
            src_asn: None,
            dst_asn: asn.map(|(as_number, owner)| Record {
                as_number,
                owner: owner.to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: uuid::Uuid::new_v4().to_string(),
            last_modified: now,
        }
    }

    /// Unnamed sessions to shared infrastructure (connections a CI runner
    /// opened before the capture started, for instance) are learned by
    /// network, for unnamed sessions only: their rotating addresses are never
    /// learned, and a named destination on the network still needs a domain.
    #[test]
    fn test_new_from_sessions_learns_unnamed_shared_traffic_by_network() {
        let sessions = vec![
            learner_session(
                [20, 42, 65, 84],
                443,
                None,
                Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK")),
            ),
            learner_session(
                [20, 42, 73, 27],
                443,
                Some("Unknown"),
                Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK")),
            ),
            learner_session(
                [40, 80, 44, 0],
                443,
                None,
                Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK")),
            ),
        ];
        let json = WhitelistsJSON::from(Whitelists::new_from_sessions(&sessions));
        let endpoints = &json.whitelists[0].endpoints;
        assert_eq!(endpoints.len(), 1, "one network entry: {:?}", endpoints);
        let ep = &endpoints[0];
        assert_eq!(ep.unresolved_only, Some(true));
        assert_eq!(ep.as_number, Some(8075));
        assert!(
            ep.ip.is_none() && ep.ips.is_none(),
            "shared addresses are never learned"
        );
        assert!(ep.domain.is_none());

        // The model matches what it learned, and nothing named.
        let model = Whitelists::new_from_json(json);
        assert!(
            model
                .match_session(
                    CUSTOM_WHITELIST_NAME,
                    &learner_session(
                        [20, 42, 99, 1],
                        443,
                        None,
                        Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK"))
                    )
                )
                .0
        );
        let (ok, _) = model.match_session(
            CUSTOM_WHITELIST_NAME,
            &learner_session(
                [20, 42, 99, 1],
                443,
                Some("other-tenant.blob.core.windows.net"),
                Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK")),
            ),
        );
        assert!(!ok);
    }

    /// A named destination on shared infrastructure is learned by name only;
    /// elsewhere its address is kept as the stand-in for unnamed sessions.
    #[test]
    fn test_new_from_sessions_named_destinations() {
        let sessions = vec![
            learner_session(
                [185, 199, 108, 133],
                443,
                Some("raw.githubusercontent.com"),
                Some((54113, "FASTLY")),
            ),
            learner_session(
                [140, 82, 112, 5],
                443,
                Some("api.github.com"),
                Some((36459, "GITHUB")),
            ),
        ];
        let json = WhitelistsJSON::from(Whitelists::new_from_sessions(&sessions));
        let endpoints = &json.whitelists[0].endpoints;
        let raw = endpoints
            .iter()
            .find(|e| e.domain.as_deref() == Some("raw.githubusercontent.com"))
            .expect("raw entry");
        assert!(
            raw.ip.is_none(),
            "no shared address on a named entry: {:?}",
            raw
        );
        let api = endpoints
            .iter()
            .find(|e| e.domain.as_deref() == Some("api.github.com"))
            .expect("api entry");
        assert_eq!(api.ip.as_deref(), Some("140.82.112.5"));

        let model = Whitelists::new_from_json(json);
        // gist on raw's addresses: not learned, not conforming.
        let (ok, why) = model.match_session(
            CUSTOM_WHITELIST_NAME,
            &learner_session(
                [185, 199, 108, 133],
                443,
                Some("gist.githubusercontent.com"),
                Some((54113, "FASTLY")),
            ),
        );
        assert!(!ok, "{:?}", why);
        // An unnamed session to GitHub's own address conforms through api's stand-in.
        assert!(
            model
                .match_session(
                    CUSTOM_WHITELIST_NAME,
                    &learner_session([140, 82, 112, 5], 443, None, Some((36459, "GITHUB")))
                )
                .0
        );
    }

    /// Learning from a job's sessions on top of a reviewed whitelist: only
    /// what does not conform is added, the base entries (with their process
    /// binding) are kept, and the added entries are reported.
    #[test]
    fn test_augment_with_sessions_learns_only_non_conforming_sessions() {
        let base: WhitelistsJSON = serde_json::from_str(
            r#"{"date":"x","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[
                {"domain":"api.github.com","port":443,"protocol":"TCP","process":"git"},
                {"domain":"registry.npmjs.org","port":443,"protocol":"TCP"}
            ]}]}"#,
        )
        .unwrap();
        let mut git = learner_session(
            [140, 82, 112, 5],
            443,
            Some("api.github.com"),
            Some((36459, "GITHUB")),
        );
        git.l7 = Some(crate::sessions::SessionL7 {
            process_name: "git".to_string(),
            ..Default::default()
        });
        let npm = learner_session(
            [104, 16, 1, 34],
            443,
            Some("registry.npmjs.org"),
            Some((13335, "CLOUDFLARENET")),
        );
        let gist = learner_session(
            [185, 199, 110, 133],
            443,
            Some("gist.githubusercontent.com"),
            Some((54113, "FASTLY")),
        );
        let mut inbound =
            learner_session([37, 77, 150, 112], 2142, None, Some((210644, "PROTON66")));
        inbound.is_self_src = false;
        inbound.is_local_src = false;
        inbound.is_local_dst = true;

        let outcome =
            Whitelists::augment_with_sessions(&base, &[git, npm, gist, inbound], None).unwrap();
        assert_eq!(outcome.evaluated, 3, "the inbound session is not egress");
        assert_eq!(outcome.non_conforming, 1);
        assert_eq!(outcome.added.len(), 1, "{:?}", outcome.added);
        assert_eq!(
            outcome.added[0].domain.as_deref(),
            Some("gist.githubusercontent.com")
        );
        let custom = outcome
            .whitelist
            .whitelists
            .iter()
            .find(|w| w.name == CUSTOM_WHITELIST_NAME)
            .unwrap();
        assert!(custom
            .endpoints
            .iter()
            .any(|e| e.domain.as_deref() == Some("api.github.com")
                && e.process.as_deref() == Some("git")));
        assert_eq!(custom.endpoints.len(), 3);
    }

    //--------------------------------------------------------------------
    // Learned host families
    //--------------------------------------------------------------------

    /// The two published ownership lists, in the shape the params carry them
    /// (a subset of the shared-hosting suffixes).
    fn ownership() -> HostOwnership {
        HostOwnership::from_lists(
            &[
                "amazonaws.com",
                "azurewebsites.net",
                "blob.core.windows.net",
                "cloudapp.azure.com",
                "githubusercontent.com",
            ]
            .map(String::from),
            &["ac", "co", "com", "edu", "gov", "net", "org"].map(String::from),
        )
        .expect("both lists hold entries")
    }

    /// An entry as the learner writes it for one named destination.
    fn learned(name: &str) -> WhitelistEndpoint {
        WhitelistEndpoint {
            domain: Some(name.to_string()),
            port: Some(443),
            protocol: Some("TCP".to_string()),
            as_number: Some(36459),
            as_country: Some("US".to_string()),
            as_owner: Some("GITHUB".to_string()),
            description: Some(format!(
                "{}{} (192.0.2.1:443)",
                LEARNED_ENTRY_DESCRIPTION_PREFIX, name
            )),
            ..ep()
        }
    }

    fn learned_all(names: &[&str]) -> WhitelistInfo {
        wl(
            CUSTOM_WHITELIST_NAME,
            None,
            names.iter().map(|name| learned(name)).collect(),
        )
    }

    fn domains_of(info: &WhitelistInfo) -> Vec<String> {
        let mut domains: Vec<String> = info
            .endpoints
            .iter()
            .flat_map(|e| e.domain.iter().chain(e.domains.iter().flatten()).cloned())
            .collect();
        domains.sort();
        domains
    }

    fn conforms(info: &WhitelistInfo, domain: &str) -> bool {
        let model = Whitelists::new_from_json(WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![info.clone()],
        });
        model
            .match_session(
                CUSTOM_WHITELIST_NAME,
                &learner_session([192, 0, 2, 10], 443, Some(domain), Some((36459, "GITHUB"))),
            )
            .0
    }

    const STORAGE_TENANTS: [&str; 5] = [
        "productionresultssa19.blob.core.windows.net",
        "productionresultssa11.blob.core.windows.net",
        "productionresultssa6.blob.core.windows.net",
        "productionresultssa18.blob.core.windows.net",
        "productionresultssa1.blob.core.windows.net",
    ];

    const ORCHESTRATORS: [&str; 9] = [
        "hosted-compute-request-orchestrator-prod-iad-01.githubapp.com",
        "hosted-compute-request-orchestrator-gccus02-01.githubapp.com",
        "hosted-compute-request-orchestrator-prod-iad-02.githubapp.com",
        "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
        "hosted-compute-request-orchestrator-gccus02-02.githubapp.com",
        "hosted-compute-watchdog-prod-iad-01.githubapp.com",
        "hosted-compute-watchdog-gccus02-01.githubapp.com",
        "hosted-compute-watchdog-prod-iad-02.githubapp.com",
        "hosted-compute-watchdog-prod-eus-02.githubapp.com",
    ];

    /// Under a shared-hosting suffix the tenant label varies by digits only:
    /// one run, at most as long as the longest seen, the rest exact.
    #[test]
    fn test_fold_shared_hosting_tenants_vary_by_digits_only() {
        let folded =
            Whitelists::fold_host_families(&learned_all(&STORAGE_TENANTS), Some(&ownership()));
        assert_eq!(
            domains_of(&folded),
            vec!["productionresultssa<digits:1-2>.blob.core.windows.net"]
        );
        assert_eq!(
            folded.endpoints[0].description.as_deref(),
            Some(
                "Learned family productionresultssa<digits:1-2>.blob.core.windows.net from 5 names: \
                 blob.core.windows.net is shared hosting, only the digits vary"
            )
        );
        assert_eq!(folded.endpoints[0].port, Some(443));
        assert_eq!(folded.endpoints[0].protocol.as_deref(), Some("TCP"));
        for name in [
            "productionresultssa2.blob.core.windows.net",
            "productionresultssa47.blob.core.windows.net",
            "PRODUCTIONRESULTSSA8.blob.core.windows.net",
        ] {
            assert!(conforms(&folded, name), "{name}");
        }
        for name in [
            "productionresultssaevil.blob.core.windows.net",
            "productionresultssa123.blob.core.windows.net",
            "productionresultssa.blob.core.windows.net",
            "productionresultssa6x.blob.core.windows.net",
            "productionresultssa6.blob.core.windows.net.example.org",
            "x.productionresultssa6.blob.core.windows.net",
            "productionresultssa6.blob.core.windows.com",
        ] {
            assert!(!conforms(&folded, name), "{name}");
        }

        // Tenants whose letters vary are different registrants: no family,
        // whatever they share.
        for names in [
            [
                "alpha-results.blob.core.windows.net",
                "beta-results.blob.core.windows.net",
            ],
            [
                "results1a.blob.core.windows.net",
                "results2b.blob.core.windows.net",
            ],
            [
                "bucket-one.s3.eu-west-1.amazonaws.com",
                "bucket-two.s3.eu-west-1.amazonaws.com",
            ],
            [
                "webapp-east.azurewebsites.net",
                "webapp-west.azurewebsites.net",
            ],
        ] {
            let folded = Whitelists::fold_host_families(&learned_all(&names), Some(&ownership()));
            assert_eq!(domains_of(&folded), names.to_vec(), "{names:?}");
        }
        // Left of the label next to a listed suffix, digits only too: the
        // list names a provider's broadest suffix.
        let names = [
            "results-a.westeurope.cloudapp.azure.com",
            "results-b.westeurope.cloudapp.azure.com",
        ];
        let folded = Whitelists::fold_host_families(&learned_all(&names), Some(&ownership()));
        assert_eq!(domains_of(&folded), names.to_vec());
        let folded = Whitelists::fold_host_families(
            &learned_all(&[
                "vm1.westeurope.cloudapp.azure.com",
                "vm22.westeurope.cloudapp.azure.com",
            ]),
            Some(&ownership()),
        );
        assert_eq!(
            domains_of(&folded),
            [
                "vm1.westeurope.cloudapp.azure.com",
                "vm22.westeurope.cloudapp.azure.com"
            ]
            .to_vec(),
            "two fixed characters are too few"
        );
        let folded = Whitelists::fold_host_families(
            &learned_all(&[
                "node1.westeurope.cloudapp.azure.com",
                "node22.westeurope.cloudapp.azure.com",
            ]),
            Some(&ownership()),
        );
        assert_eq!(
            domains_of(&folded),
            vec!["node<digits:1-2>.westeurope.cloudapp.azure.com"]
        );
    }

    /// Below one owner's registrable domain one label varies: the members'
    /// common prefix and suffix are kept, the span stays within the label.
    #[test]
    fn test_fold_one_label_below_one_owner() {
        let mut info = learned_all(&ORCHESTRATORS);
        // One of them answers from another network: the AS is not compared.
        info.endpoints[3].as_number = Some(8075);
        info.endpoints[3].as_owner = Some("MICROSOFT-CORP-MSN-AS-BLOCK".to_string());
        info.endpoints[0].ip = Some("140.82.114.23".to_string());
        info.endpoints[5].ips = Some(vec![
            "140.82.113.24".to_string(),
            "140.82.114.23".to_string(),
        ]);
        let folded = Whitelists::fold_host_families(&info, Some(&ownership()));
        assert_eq!(
            domains_of(&folded),
            vec!["hosted-compute-<chars>.githubapp.com"]
        );
        let family = &folded.endpoints[0];
        assert_eq!(
            family.description.as_deref(),
            Some("Learned family hosted-compute-<chars>.githubapp.com from 9 names")
        );
        assert_eq!(
            family.ips,
            Some(vec![
                "140.82.113.24".to_string(),
                "140.82.114.23".to_string()
            ]),
            "the members' stand-in addresses are kept"
        );
        assert_eq!(family.as_number, None, "the members' networks differ");
        assert_eq!(family.as_country.as_deref(), Some("US"));
        for name in [
            "hosted-compute-request-orchestrator-prod-eus-01.githubapp.com",
            "hosted-compute-watchdog-prod-eus-01.githubapp.com",
        ] {
            assert!(conforms(&folded, name), "{name}");
        }
        for name in [
            "hosted-compute-.githubapp.com",
            "hosted-compute-evil.example.githubapp.com",
            "hosted-compute-x.githubapp.com.example.org",
            "evil.hosted-compute-x.githubapp.com",
            "hosted-compute-x.githubapp.co",
            "hosted-computex.githubapp.com",
        ] {
            assert!(!conforms(&folded, name), "{name}");
        }

        // Hex-named front ends: four fixed characters are enough.
        let folded = Whitelists::fold_host_families(
            &learned_all(&[
                "glb-db52c2cf8be544.github.com",
                "glb-2a3c35e1f0aa11.github.com",
            ]),
            Some(&ownership()),
        );
        assert_eq!(domains_of(&folded), vec!["glb-<chars>.github.com"]);
        assert!(conforms(&folded, "glb-77aa01.github.com"));
        assert!(!conforms(&folded, "glb-.github.com"));
        assert!(!conforms(&folded, "api.github.com"));
        // Nothing in common, or another registrable domain: no family.
        for names in [
            ["api.github.com", "glb-db52c2cf8be544.github.com"],
            [
                "glb-db52c2cf8be544.github.com",
                "glb-2a3c35-public-internal.githubapp.com",
            ],
            ["dns.quad9.net", "dns9.quad9.net"],
        ] {
            let folded = Whitelists::fold_host_families(&learned_all(&names), Some(&ownership()));
            assert_eq!(
                domains_of(&folded),
                {
                    let mut v = names.to_vec();
                    v.sort();
                    v
                },
                "{names:?}"
            );
        }
        // Two groups that share fewer than four characters stay apart.
        let folded = Whitelists::fold_host_families(
            &learned_all(&[
                "backend-alpha-prod.example.net",
                "backend-beta-prod.example.net",
                "edge-01.example.net",
                "edge-02.example.net",
            ]),
            Some(&ownership()),
        );
        assert_eq!(
            domains_of(&folded),
            vec![
                "backend-<chars>a-prod.example.net",
                "edge-0<chars>.example.net"
            ]
        );
        // Under a three-label registrable domain the registrant's label stays
        // exact; a label below it may vary.
        let folded = Whitelists::fold_host_families(
            &learned_all(&["node-a.shop.co.uk", "node-b.shop.co.uk"]),
            Some(&ownership()),
        );
        assert_eq!(domains_of(&folded), vec!["node-<chars>.shop.co.uk"]);
    }

    /// The registrant's label and the public suffix never vary: different
    /// values are different owners.
    #[test]
    fn test_fold_never_varies_the_registrant_or_the_public_suffix() {
        for names in [
            vec!["foo1.com", "foo2.com"],
            vec!["foo1.co.uk", "foo2.co.uk"],
            vec!["store-east.co.uk", "store-west.co.uk"],
            vec!["shop.example1.com", "shop.example2.com"],
            vec!["shop.example.com", "shop.example.net"],
            vec![
                "store1.blob.core.windows.net",
                "store1.blob.core.windows.com",
            ],
            vec!["x.blob.core.windows.net", "x.blub.core.windows.net"],
        ] {
            for ownership in [Some(ownership()), None] {
                let folded =
                    Whitelists::fold_host_families(&learned_all(&names), ownership.as_ref());
                let mut expected = names.clone();
                expected.sort();
                assert_eq!(domains_of(&folded), expected, "{names:?} {ownership:?}");
            }
        }
        let folded = Whitelists::fold_host_families(
            &learned_all(&["foo1.com", "foo2.com"]),
            Some(&ownership()),
        );
        assert!(!conforms(&folded, "foo3.com"));
    }

    /// Without ownership facts only digit families form, never in the last
    /// two labels (three under a two-letter top-level label).
    #[test]
    fn test_fold_without_ownership_is_digits_only() {
        assert!(HostOwnership::from_lists(&[], &["co".to_string()]).is_none());
        assert!(HostOwnership::from_lists(&["blob.core.windows.net".to_string()], &[]).is_none());
        // One entry that is not a lowercase host name or label makes the
        // policy unread: an entry skipped would widen what folds.
        let labels = ["co".to_string(), "com".to_string()];
        for bad in [
            " ",
            ".",
            "*.queue.core.windows.net",
            "queue..core.windows.net",
            ".blob.core.windows.net",
            "Blob.core.windows.net",
            "blob.core.windows.net ",
            "-x.example.net",
            "blob.core.windows.net/x",
        ] {
            assert!(
                HostOwnership::from_lists(&["amazonaws.com".to_string(), bad.to_string()], &labels)
                    .is_none(),
                "{bad:?}"
            );
        }
        for bad in ["", "co.uk", "CO", " co", "*"] {
            assert!(
                HostOwnership::from_lists(
                    &["amazonaws.com".to_string()],
                    &["com".to_string(), bad.to_string()]
                )
                .is_none(),
                "{bad:?}"
            );
        }
        assert!(HostOwnership::from_lists(&["amazonaws.com".to_string()], &labels).is_some());

        let folded = Whitelists::fold_host_families(&learned_all(&STORAGE_TENANTS), None);
        assert_eq!(
            domains_of(&folded),
            vec!["productionresultssa<digits:1-2>.blob.core.windows.net"]
        );
        assert_eq!(
            folded.endpoints[0].description.as_deref(),
            Some(
                "Learned family productionresultssa<digits:1-2>.blob.core.windows.net from 5 names: \
                 host ownership not measured, only the digits vary"
            )
        );
        // The front ends differ in letters: only the names that differ in
        // their digits alone fold.
        let folded = Whitelists::fold_host_families(&learned_all(&ORCHESTRATORS), None);
        assert_eq!(
            domains_of(&folded),
            vec![
                "hosted-compute-request-orchestrator-gccus02-<digits:1-2>.githubapp.com",
                "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
                "hosted-compute-request-orchestrator-prod-iad-<digits:1-2>.githubapp.com",
                "hosted-compute-watchdog-gccus02-01.githubapp.com",
                "hosted-compute-watchdog-prod-eus-02.githubapp.com",
                "hosted-compute-watchdog-prod-iad-<digits:1-2>.githubapp.com",
            ]
        );
        let folded = Whitelists::fold_host_families(
            &learned_all(&["node1.example.com", "node2.example.com"]),
            None,
        );
        assert_eq!(domains_of(&folded), vec!["node<digits:1-1>.example.com"]);
        for names in [
            ["node1.com", "node2.com"],
            ["node1.co.uk", "node2.co.uk"],
            [
                "glb-db52c2cf8be544.github.com",
                "glb-2a3c35e1f0aa11.github.com",
            ],
        ] {
            let folded = Whitelists::fold_host_families(&learned_all(&names), None);
            let mut expected = names.to_vec();
            expected.sort();
            assert_eq!(domains_of(&folded), expected, "{names:?}");
        }
    }

    /// Only plain names the learner wrote fold: patterns, entries bound to a
    /// process, address and network entries, and entries a person wrote are
    /// left as they are.
    #[test]
    fn test_fold_leaves_patterns_bound_unnamed_and_written_entries() {
        let mut endpoints = vec![learned("productionresultssa4.blob.core.windows.net")];
        let mut pattern = learned("*.blob.core.windows.net");
        pattern.description = Some(format!(
            "{}*.blob.core.windows.net",
            LEARNED_ENTRY_DESCRIPTION_PREFIX
        ));
        endpoints.push(pattern);
        let mut bound = learned("productionresultssa1.blob.core.windows.net");
        bound.process = Some("azcopy".to_string());
        endpoints.push(bound);
        let mut several = learned("productionresultssa2.blob.core.windows.net");
        several.domain = None;
        several.domains = Some(vec![
            "productionresultssa2.blob.core.windows.net".to_string(),
            "productionresultssa3.blob.core.windows.net".to_string(),
        ]);
        endpoints.push(several);
        let mut written = learned("productionresultssa5.blob.core.windows.net");
        written.description = None;
        endpoints.push(written);
        let mut described = learned("productionresultssa6.blob.core.windows.net");
        described.description = Some("CI result storage".to_string());
        endpoints.push(described);
        let mut network = learned("x.example.com");
        network.domain = None;
        network.unresolved_only = Some(true);
        endpoints.push(network);
        for address in ["192.0.2.1", "192.0.2.2"] {
            let mut entry = learned(address);
            entry.description = Some(format!(
                "{}{} (192.0.2.1:443)",
                LEARNED_ENTRY_DESCRIPTION_PREFIX, address
            ));
            endpoints.push(entry);
        }
        let info = wl(CUSTOM_WHITELIST_NAME, None, endpoints);
        for ownership in [Some(ownership()), None] {
            let folded = Whitelists::fold_host_families(&info, ownership.as_ref());
            assert_eq!(folded.endpoints, info.endpoints, "{ownership:?}");
        }
    }

    /// A family grows only from a new name, and folding again changes nothing.
    #[test]
    fn test_fold_grows_only_from_a_new_observation() {
        let ownership = ownership();
        let family =
            Whitelists::fold_host_families(&learned_all(&STORAGE_TENANTS[..2]), Some(&ownership));
        assert_eq!(
            domains_of(&family),
            vec!["productionresultssa<digits:1-2>.blob.core.windows.net"]
        );
        assert_eq!(
            Whitelists::fold_host_families(&family, Some(&ownership)).endpoints,
            family.endpoints
        );

        let mut grown = family.clone();
        grown
            .endpoints
            .push(learned("productionresultssa123.blob.core.windows.net"));
        let grown = Whitelists::fold_host_families(&grown, Some(&ownership));
        assert_eq!(
            domains_of(&grown),
            vec!["productionresultssa<digits:1-3>.blob.core.windows.net"]
        );
        assert!(grown.endpoints[0]
            .description
            .as_deref()
            .unwrap()
            .contains(" from 3 names"));
        assert_eq!(
            Whitelists::fold_host_families(&grown, Some(&ownership)).endpoints,
            grown.endpoints
        );

        // A one-label family widens to take a new member in, and stays.
        let first = Whitelists::fold_host_families(
            &learned_all(&ORCHESTRATORS[..1]).clone(),
            Some(&ownership),
        );
        let mut two = first.clone();
        two.endpoints.push(learned(ORCHESTRATORS[5]));
        let two = Whitelists::fold_host_families(&two, Some(&ownership));
        assert_eq!(
            domains_of(&two),
            vec!["hosted-compute-<chars>-prod-iad-01.githubapp.com"]
        );
        let mut more = two.clone();
        more.endpoints.push(learned(ORCHESTRATORS[1]));
        more.endpoints.push(learned(ORCHESTRATORS[6]));
        let more = Whitelists::fold_host_families(&more, Some(&ownership));
        assert_eq!(
            domains_of(&more),
            vec!["hosted-compute-<chars>-01.githubapp.com"]
        );
        assert!(more.endpoints[0]
            .description
            .as_deref()
            .unwrap()
            .contains(" from 4 names"));
        assert_eq!(
            Whitelists::fold_host_families(&more, Some(&ownership)).endpoints,
            more.endpoints
        );
        // A family alone never widens, and two families never merge without a
        // new name.
        let mut pair = Whitelists::fold_host_families(
            &learned_all(&["edge-a-east.example.net", "edge-b-east.example.net"]),
            Some(&ownership),
        );
        pair.endpoints.extend(
            Whitelists::fold_host_families(
                &learned_all(&["edge-a-west.example.net", "edge-b-west.example.net"]),
                Some(&ownership),
            )
            .endpoints,
        );
        assert_eq!(
            Whitelists::fold_host_families(&pair, Some(&ownership)).endpoints,
            pair.endpoints
        );
        // A family's description edited by a person makes it theirs.
        let mut edited = family.clone();
        edited.endpoints[0].description = Some("storage".to_string());
        edited
            .endpoints
            .push(learned("productionresultssa123.blob.core.windows.net"));
        let edited_folded = Whitelists::fold_host_families(&edited, Some(&ownership));
        assert_eq!(edited_folded.endpoints, edited.endpoints);
    }

    /// Factorizing keeps the description of an entry a person wrote, none
    /// included, whatever learned entry it merges with, so the fold never
    /// reads it as learned.
    #[test]
    fn test_factorize_keeps_a_written_description() {
        let learned_entry = learned("node1.example.com");
        for written in [None, Some("build farm".to_string())] {
            let mut person = learned("node1.example.com");
            person.port = Some(8443);
            person.description = written.clone();
            for order in [
                vec![learned_entry.clone(), person.clone()],
                vec![person.clone(), learned_entry.clone()],
            ] {
                let factorized =
                    Whitelists::factorize_whitelist(&wl(CUSTOM_WHITELIST_NAME, None, order));
                assert_eq!(factorized.endpoints.len(), 1);
                assert_eq!(factorized.endpoints[0].description, written, "{written:?}");
            }
        }
        // Learned entries alone keep the first learned description.
        let factorized = Whitelists::factorize_whitelist(&wl(
            CUSTOM_WHITELIST_NAME,
            None,
            vec![learned_entry.clone(), learned_entry.clone()],
        ));
        assert_eq!(
            factorized.endpoints[0].description,
            learned_entry.description
        );
    }

    /// An entry without names that holds no address (a network entry, or an
    /// entry for every address) is never merged with entries that hold
    /// addresses: it keeps allowing every address it allowed. Entries of one
    /// network that hold addresses still merge.
    #[test]
    fn test_factorize_keeps_an_entry_without_names_or_addresses_apart() {
        let network = |port: u16| WhitelistEndpoint {
            port: Some(port),
            protocol: Some("TCP".to_string()),
            as_number: Some(64510),
            as_country: Some("US".to_string()),
            as_owner: Some("EXAMPLE-HOSTING".to_string()),
            ..ep()
        };
        let in_network = WhitelistEndpoint {
            ip: Some("198.51.100.9".to_string()),
            ..network(8443)
        };
        let open = WhitelistEndpoint {
            port: Some(443),
            protocol: Some("TCP".to_string()),
            ..ep()
        };
        let addresses = WhitelistEndpoint {
            ips: Some(vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()]),
            ..open.clone()
        };
        let allows = |entries: &[WhitelistEndpoint], ip: &str, port: u16, asn: Option<u32>| {
            entries.iter().any(|e| {
                endpoint_matches_with_reason(
                    None,
                    Some(ip),
                    port,
                    "TCP",
                    asn,
                    asn.map(|_| "US"),
                    asn.map(|_| "EXAMPLE-HOSTING"),
                    None,
                    e,
                )
                .0
            })
        };
        for order in [
            vec![network(443), in_network.clone()],
            vec![in_network.clone(), network(443)],
        ] {
            let factorized =
                Whitelists::factorize_whitelist(&wl(CUSTOM_WHITELIST_NAME, None, order));
            assert_eq!(factorized.endpoints.len(), 2, "{:?}", factorized.endpoints);
            assert!(allows(
                &factorized.endpoints,
                "198.51.100.7",
                443,
                Some(64510)
            ));
            assert!(allows(
                &factorized.endpoints,
                "198.51.100.9",
                8443,
                Some(64510)
            ));
        }
        for order in [
            vec![open.clone(), addresses.clone()],
            vec![addresses.clone(), open.clone()],
        ] {
            let factorized =
                Whitelists::factorize_whitelist(&wl(CUSTOM_WHITELIST_NAME, None, order));
            assert_eq!(factorized.endpoints.len(), 2, "{:?}", factorized.endpoints);
            assert!(allows(&factorized.endpoints, "203.0.113.5", 443, None));
        }
        let other_address = WhitelistEndpoint {
            ip: Some("198.51.100.10".to_string()),
            ..network(443)
        };
        let factorized = Whitelists::factorize_whitelist(&wl(
            CUSTOM_WHITELIST_NAME,
            None,
            vec![in_network, other_address],
        ));
        assert_eq!(factorized.endpoints.len(), 1);
        assert_eq!(
            factorized.endpoints[0].ips,
            Some(vec![
                "198.51.100.10".to_string(),
                "198.51.100.9".to_string()
            ])
        );
    }

    /// A learned family the measured policy in force would not form is
    /// dropped, and its names are learned again under the policy; a family a
    /// person wrote, and every family under no policy, is kept.
    #[test]
    fn test_fold_drops_a_learned_family_the_policy_no_longer_allows() {
        let family = |pattern: &str| WhitelistEndpoint {
            description: Some(format!(
                "{}{} from 2 names",
                LEARNED_FAMILY_DESCRIPTION_PREFIX, pattern
            )),
            ..learned(pattern)
        };
        let kept = [
            "productionresultssa<digits:1-2>.blob.core.windows.net",
            "hosted-compute-<chars>.githubapp.com",
            "node<digits:1-1>.example.com",
        ];
        let dropped = [
            // `<chars>` where only digits may vary.
            "results<chars>.blob.core.windows.net",
            // The registrant's label under a two-letter top-level label.
            "shop<chars>.ne.jp",
            // A span that could complete a shared-hosting suffix.
            "acct.<chars>.core.windows.net",
        ];
        let mut endpoints: Vec<WhitelistEndpoint> = kept
            .iter()
            .chain(dropped.iter())
            .map(|p| family(p))
            .collect();
        let mut written = family("store<chars>.blob.core.windows.net");
        written.description = Some("storage accounts".to_string());
        endpoints.push(written);
        let info = wl(CUSTOM_WHITELIST_NAME, None, endpoints);

        let folded = Whitelists::fold_host_families(&info, Some(&ownership()));
        let mut expected: Vec<&str> = kept.to_vec();
        expected.push("store<chars>.blob.core.windows.net");
        expected.sort();
        assert_eq!(domains_of(&folded), expected);
        assert_eq!(
            Whitelists::fold_host_families(&info, None).endpoints,
            info.endpoints,
            "nothing is dropped without a policy"
        );

        // Through the augment: the family is dropped before the sessions are
        // matched, so the run that drops it learns its names it meets under
        // the policy, and reports them; a run that meets none of them leaves
        // the result without the family and reports nothing added.
        let base = WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![wl(
                CUSTOM_WHITELIST_NAME,
                None,
                vec![family("results<chars>.blob.core.windows.net")],
            )],
        };
        let sessions = [
            learner_session(
                [192, 0, 2, 7],
                443,
                Some("resultsone.blob.core.windows.net"),
                None,
            ),
            learner_session(
                [192, 0, 2, 8],
                443,
                Some("resultstwo.blob.core.windows.net"),
                None,
            ),
        ];
        let first =
            Whitelists::augment_with_sessions(&base, &sessions, Some(&ownership())).unwrap();
        assert_eq!(first.non_conforming, 2);
        let relearned = vec![
            "resultsone.blob.core.windows.net",
            "resultstwo.blob.core.windows.net",
        ];
        assert_eq!(domains_of(&first.whitelist.whitelists[0]), relearned);
        let mut added: Vec<String> = first
            .added
            .iter()
            .filter_map(|e| e.domain.clone())
            .collect();
        added.sort();
        assert_eq!(added, relearned, "the names learned in place of the family");
        assert!(!conforms(
            &first.whitelist.whitelists[0],
            "resultsevil.blob.core.windows.net"
        ));
        // The next run meets the same names: nothing new.
        let second =
            Whitelists::augment_with_sessions(&first.whitelist, &sessions, Some(&ownership()))
                .unwrap();
        assert_eq!(second.non_conforming, 0);
        assert!(second.added.is_empty());
        // A run that meets none of the family's names drops it all the same,
        // and adds nothing: only the endpoints the caller stored show it.
        let unseen = Whitelists::augment_with_sessions(&base, &[], Some(&ownership())).unwrap();
        assert!(unseen.whitelist.whitelists[0].endpoints.is_empty());
        assert!(unseen.added.is_empty());
        // Without a policy the family stays and its names conform.
        let unmeasured = Whitelists::augment_with_sessions(&base, &sessions, None).unwrap();
        assert_eq!(unmeasured.non_conforming, 0);
        assert_eq!(
            domains_of(&unmeasured.whitelist.whitelists[0]),
            vec!["results<chars>.blob.core.windows.net"]
        );
    }

    /// The new pattern forms: one span, within one label; anything else holding
    /// `<` or `>` matches nothing.
    #[test]
    fn test_family_patterns_match_one_label_only() {
        for odd in ["a b", "a*b", "a/b", "a:443", "\u{e9}", "<chars>"] {
            assert!(
                !single_domain_matches(&format!("glb-{odd}.github.com"), "glb-<chars>.github.com"),
                "{odd:?}"
            );
        }
        assert!(single_domain_matches(
            "a12b.example.com",
            "a<digits:1-2>b.example.com"
        ));
        assert!(!single_domain_matches(
            "a123b.example.com",
            "a<digits:1-2>b.example.com"
        ));
        assert!(single_domain_matches(
            "a-x_y-b.example.com",
            "a<chars>b.example.com"
        ));
        assert!(!single_domain_matches(
            "ab.example.com",
            "a<chars>b.example.com"
        ));
        for pattern in [
            "a<digits:1-0>b.example.com",
            "a<digits:1-02>b.example.com",
            "a<digits:1-64>b.example.com",
            "a<digits:1-x>b.example.com",
            "a<digits:0-2>b.example.com",
            "a<chars><chars>b.example.com",
            "a<chars>b.*.example.com",
            "a<any>b.example.com",
            "a<charsb.example.com",
            "a>b.example.com",
            "<chars",
        ] {
            for domain in [
                "a1b.example.com",
                "axb.example.com",
                "a<charsb.example.com",
                pattern,
            ] {
                assert!(
                    !single_domain_matches(domain, pattern),
                    "{domain} {pattern}"
                );
            }
        }
        // `*` keeps its meaning: it may stand for several labels.
        assert!(single_domain_matches("a.b.example.com", "*.example.com"));
    }

    /// A name an existing family covers is nothing new to the comparison.
    #[test]
    fn test_compare_sees_a_name_covered_by_a_family_as_nothing_new() {
        let family =
            Whitelists::fold_host_families(&learned_all(&STORAGE_TENANTS), Some(&ownership()));
        let old = WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![family.clone()],
        };
        let mut new = old.clone();
        new.whitelists[0]
            .endpoints
            .push(learned("productionresultssa7.blob.core.windows.net"));
        assert_eq!(new.clone().compare_whitelist(old.clone()), 0.0);
        assert!(new.entries_not_in(&old).is_empty());

        for outside in [
            "productionresultssa123.blob.core.windows.net",
            "productionresultssaevil.blob.core.windows.net",
        ] {
            let mut new = old.clone();
            new.whitelists[0].endpoints.push(learned(outside));
            assert_eq!(
                new.clone().compare_whitelist(old.clone()),
                50.0,
                "{outside}"
            );
            assert_eq!(new.entries_not_in(&old).len(), 1, "{outside}");
        }
        // Another port is something new.
        let mut new = old.clone();
        let mut http = learned("productionresultssa7.blob.core.windows.net");
        http.port = Some(80);
        new.whitelists[0].endpoints.push(http);
        assert_eq!(new.entries_not_in(&old).len(), 1);
    }

    fn replay_session(
        (domain, dst, port, udp, asn): (Option<&str>, [u8; 4], u16, bool, (u32, &str)),
    ) -> SessionInfo {
        let mut session = learner_session(dst, port, domain, Some(asn));
        if udp {
            session.session.protocol = crate::sessions::Protocol::UDP;
        }
        session
    }

    type ReplaySession = (
        Option<&'static str>,
        [u8; 4],
        u16,
        bool,
        (u32, &'static str),
    );

    /// The sessions behind the entries a hosted CI runner's learning lifecycle
    /// added, iteration by iteration (the job's own backends renamed).
    const LIFECYCLE: [&[ReplaySession]; 7] = [
        // Iteration 1: 25 entries added.
        &[
            (
                Some("api.ipify.org"),
                [104, 26, 12, 205],
                443,
                false,
                (13335, "CLOUDFLARENET"),
            ),
            (
                Some("ip-api.com"),
                [208, 95, 112, 1],
                80,
                false,
                (53334, "TUT-AS"),
            ),
            (
                None,
                [20, 85, 130, 105],
                80,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                None,
                [20, 85, 130, 105],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                None,
                [20, 85, 130, 105],
                23456,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                None,
                [20, 85, 130, 105],
                32526,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("launch.actions.githubusercontent.com"),
                [140, 82, 114, 22],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("github.com"),
                [140, 82, 112, 3],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("backend-alpha-prod.example.net"),
                [108, 132, 38, 76],
                443,
                false,
                (16509, "AMAZON-02"),
            ),
            (
                Some("registry.npmjs.org"),
                [104, 16, 1, 34],
                443,
                false,
                (13335, "CLOUDFLARENET"),
            ),
            (
                Some("dns.quad9.net"),
                [149, 112, 112, 112],
                53,
                true,
                (19281, "QUAD9-AS-1"),
            ),
            (None, [140, 82, 112, 21], 443, false, (36459, "GITHUB")),
            (None, [140, 82, 113, 23], 443, false, (36459, "GITHUB")),
            (
                Some("raw.githubusercontent.com"),
                [185, 199, 108, 133],
                443,
                false,
                (54113, "FASTLY"),
            ),
            (
                Some("backend-beta-prod.example.net"),
                [40, 180, 19, 199],
                443,
                false,
                (16509, "AMAZON-02"),
            ),
            (
                Some("bucket.s3.eu-west-1.amazonaws.com"),
                [3, 5, 66, 8],
                443,
                false,
                (16509, "AMAZON-02"),
            ),
            (
                Some("hosted-compute-watchdog-prod-iad-01.githubapp.com"),
                [140, 82, 114, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("productionresultssa19.blob.core.windows.net"),
                [57, 150, 4, 193],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("s3-r-w.eu-west-1.amazonaws.com"),
                [3, 5, 72, 105],
                443,
                false,
                (16509, "AMAZON-02"),
            ),
            (
                Some("one.one.one.one"),
                [1, 1, 1, 1],
                53,
                true,
                (13335, "CLOUDFLARENET"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-iad-01.githubapp.com"),
                [140, 82, 113, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-iad-01.githubapp.com"),
                [140, 82, 113, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-iad-01.githubapp.com"),
                [140, 82, 114, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("dns9.quad9.net"),
                [9, 9, 9, 9],
                53,
                true,
                (19281, "QUAD9-AS-1"),
            ),
            (
                Some("api-eu.telemetry.example.com"),
                [34, 96, 125, 79],
                443,
                false,
                (396982, "GOOGLE-CLOUD-PLATFORM"),
            ),
            (
                Some("api.github.com"),
                [140, 82, 112, 6],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("api.github.com"),
                [140, 82, 113, 5],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("api.github.com"),
                [140, 82, 114, 6],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("dns.google"),
                [8, 8, 4, 4],
                53,
                true,
                (15169, "GOOGLE"),
            ),
            (
                None,
                [168, 63, 129, 16],
                53,
                true,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (None, [185, 199, 108, 133], 443, false, (54113, "FASTLY")),
            (
                Some("results-receiver.actions.githubusercontent.com"),
                [140, 82, 112, 22],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                None,
                [34, 96, 125, 79],
                443,
                false,
                (396982, "GOOGLE-CLOUD-PLATFORM"),
            ),
        ],
        // Iteration 2: 9 entries added.
        &[
            (None, [140, 82, 112, 21], 443, false, (36459, "GITHUB")),
            (None, [140, 82, 112, 24], 443, false, (36459, "GITHUB")),
            (None, [140, 82, 113, 22], 443, false, (36459, "GITHUB")),
            (None, [140, 82, 113, 23], 443, false, (36459, "GITHUB")),
            (None, [140, 82, 114, 21], 443, false, (36459, "GITHUB")),
            (
                Some("hosted-compute-watchdog-gccus02-01.githubapp.com"),
                [140, 82, 114, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-gccus02-01.githubapp.com"),
                [140, 82, 113, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-gccus02-01.githubapp.com"),
                [140, 82, 114, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-gccus02-01.githubapp.com"),
                [140, 82, 114, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (None, [98, 90, 149, 73], 443, false, (14618, "AMAZON-AES")),
            (
                Some("lb1.platformio.org"),
                [88, 198, 170, 159],
                443,
                false,
                (24940, "HETZNER-AS"),
            ),
            (
                Some("productionresultssa11.blob.core.windows.net"),
                [20, 209, 52, 65],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                None,
                [168, 119, 107, 249],
                443,
                false,
                (24940, "HETZNER-AS"),
            ),
            (None, [13, 249, 141, 97], 443, false, (16509, "AMAZON-02")),
            (
                Some("www.npmjs.com"),
                [104, 17, 135, 117],
                443,
                false,
                (13335, "CLOUDFLARENET"),
            ),
        ],
        // Iteration 3: 5 entries added.
        &[
            (
                Some("glb-db52c2cf8be544.github.com"),
                [140, 82, 113, 21],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-iad-02.githubapp.com"),
                [140, 82, 112, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-iad-02.githubapp.com"),
                [140, 82, 114, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("s3-eu-west-1-r-w.amazonaws.com"),
                [52, 92, 32, 90],
                443,
                false,
                (16509, "AMAZON-02"),
            ),
            (
                Some("productionresultssa6.blob.core.windows.net"),
                [57, 150, 75, 161],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("hosted-compute-watchdog-prod-iad-02.githubapp.com"),
                [140, 82, 114, 23],
                443,
                false,
                (36459, "GITHUB"),
            ),
        ],
        // Iteration 4: 4 entries added.
        &[
            (
                Some("hosted-compute-request-orchestrator-prod-eus-02.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("hosted-compute-watchdog-prod-eus-02.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("productionresultssa18.blob.core.windows.net"),
                [52, 239, 172, 36],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                None,
                [104, 19, 192, 177],
                443,
                false,
                (13335, "CLOUDFLARENET"),
            ),
        ],
        // Iteration 5: 4 entries added.
        &[
            (None, [142, 251, 147, 7], 443, false, (15169, "GOOGLE")),
            (
                Some("productionresultssa1.blob.core.windows.net"),
                [135, 130, 36, 161],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (None, [185, 199, 108, 133], 80, false, (54113, "FASTLY")),
            (None, [185, 199, 108, 133], 443, false, (54113, "FASTLY")),
            (
                Some("hosted-compute-request-orchestrator-gccus02-02.githubapp.com"),
                [140, 82, 113, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                Some("hosted-compute-request-orchestrator-gccus02-02.githubapp.com"),
                [140, 82, 114, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
        ],
        // Iteration 6: 4 entries added.
        &[
            (None, [217, 160, 0, 215], 80, false, (8560, "IONOS-AS")),
            (None, [217, 160, 0, 215], 443, false, (8560, "IONOS-AS")),
            (
                Some("park-8d750cc5.hosting.ch"),
                [128, 65, 195, 180],
                80,
                false,
                (29222, "INFOMANIAK-AS"),
            ),
            (
                Some("glb-2a3c35-public-internal.githubapp.com"),
                [140, 82, 114, 24],
                443,
                false,
                (36459, "GITHUB"),
            ),
            (
                None,
                [104, 19, 192, 177],
                80,
                false,
                (13335, "CLOUDFLARENET"),
            ),
            (
                None,
                [104, 19, 192, 177],
                443,
                false,
                (13335, "CLOUDFLARENET"),
            ),
        ],
        // Iteration 7: the sessions the enforcing run found non-conforming.
        &[
            (None, [1, 1, 1, 1], 53, true, (13335, "CLOUDFLARENET")),
            (
                Some("hosted-compute-watchdog-prod-eus-01.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("hosted-compute-request-orchestrator-prod-eus-01.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("gist.githubusercontent.com"),
                [185, 199, 108, 133],
                443,
                false,
                (54113, "FASTLY"),
            ),
            (
                Some("productionresultssa2.blob.core.windows.net"),
                [135, 130, 13, 193],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
        ],
    ];

    /// Learning in order through the augment path: names from rotating
    /// families fold, and a family covers the members later runs reach.
    #[test]
    fn test_augment_replay_of_a_learning_lifecycle() {
        let ownership = ownership();
        let mut base: WhitelistsJSON = serde_json::from_str(
            r#"{"date":"x","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[]}]}"#,
        )
        .unwrap();
        let mut added_per_iteration = Vec::new();
        for (iteration, sessions) in LIFECYCLE.iter().enumerate() {
            let sessions: Vec<SessionInfo> = sessions.iter().copied().map(replay_session).collect();
            let outcome =
                Whitelists::augment_with_sessions(&base, &sessions, Some(&ownership)).unwrap();
            println!(
                "iteration {}: {} added, {} entries",
                iteration + 1,
                outcome.added.len(),
                outcome.whitelist.whitelists[0].endpoints.len()
            );
            for entry in &outcome.added {
                println!(
                    "    + {:?} {:?} {:?}",
                    entry.domain, entry.port, entry.ports
                );
            }
            added_per_iteration.push(outcome.added.len());
            base = outcome.whitelist;
        }
        let custom = base.whitelists[0].clone();
        let families: Vec<String> = domains_of(&custom)
            .into_iter()
            .filter(|d| d.contains('<'))
            .collect();
        assert_eq!(
            families,
            vec![
                "backend-<chars>a-prod.example.net",
                "hosted-compute-<chars>.githubapp.com",
                "productionresultssa<digits:1-2>.blob.core.windows.net",
            ]
        );
        // The names the next run reached are covered; the others are not.
        // Without families the runs added 25, 9, 5, 4, 4 and 4 entries, and
        // the enforcing run met 5 more: the rotating names were most of them.
        // Its storage tenant and its two front ends were covered by then;
        // what is left is a name and a network port never seen before.
        assert_eq!(added_per_iteration, vec![23, 8, 3, 1, 2, 4, 2]);
        for name in [
            "hosted-compute-watchdog-prod-eus-01.githubapp.com",
            "hosted-compute-request-orchestrator-prod-eus-01.githubapp.com",
            "productionresultssa2.blob.core.windows.net",
        ] {
            assert!(conforms(&custom, name), "{name}");
        }
        for name in [
            "productionresultssaevil.blob.core.windows.net",
            "productionresultssa123.blob.core.windows.net",
            "glb-2a3c35-public-internal.example.githubapp.com",
            "hosted-compute-x.githubapp.com.example.org",
        ] {
            assert!(!conforms(&custom, name), "{name}");
        }

        // A later run that meets other members of the families adds nothing.
        let members: Vec<SessionInfo> = [
            (
                Some("hosted-compute-request-orchestrator-prod-weu-03.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("hosted-compute-watchdog-gccus02-02.githubapp.com"),
                [20, 75, 202, 224],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
            (
                Some("productionresultssa14.blob.core.windows.net"),
                [135, 130, 13, 193],
                443,
                false,
                (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
            ),
        ]
        .into_iter()
        .map(replay_session)
        .collect();
        let outcome = Whitelists::augment_with_sessions(&base, &members, Some(&ownership)).unwrap();
        assert_eq!(outcome.non_conforming, 0);
        assert!(outcome.added.is_empty(), "{:?}", outcome.added);
        assert_eq!(
            outcome.whitelist.clone().compare_whitelist(base.clone()),
            0.0
        );
    }

    /// Under one policy, folding a fold's output again changes nothing: at
    /// every run of the replayed lifecycle, under the lists and without them,
    /// and for all its names learned at once.
    #[test]
    fn test_fold_is_idempotent_on_the_lifecycle_replay() {
        let published = ownership();
        for policy in [Some(&published), None] {
            let mut base: WhitelistsJSON = serde_json::from_str(
                r#"{"date":"x","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[]}]}"#,
            )
            .unwrap();
            let mut all: Vec<SessionInfo> = Vec::new();
            for (iteration, sessions) in LIFECYCLE.iter().enumerate() {
                let sessions: Vec<SessionInfo> =
                    sessions.iter().copied().map(replay_session).collect();
                all.extend(sessions.iter().cloned());
                let outcome = Whitelists::augment_with_sessions(&base, &sessions, policy).unwrap();
                let custom = &outcome.whitelist.whitelists[0];
                assert_eq!(
                    Whitelists::fold_host_families(custom, policy).endpoints,
                    custom.endpoints,
                    "run {} under {:?}",
                    iteration + 1,
                    policy
                );
                base = outcome.whitelist;
            }
            let learned = Whitelists::new_from_sessions(&all)
                .whitelists
                .get(CUSTOM_WHITELIST_NAME)
                .map(|info| info.endpoints.clone())
                .unwrap_or_default();
            let info = Whitelists::factorize_whitelist(&wl(CUSTOM_WHITELIST_NAME, None, learned));
            let once = Whitelists::fold_host_families(&info, policy);
            assert!(
                domains_of(&once).iter().any(|d| d.contains('<')),
                "the names fold under {policy:?}"
            );
            let twice = Whitelists::fold_host_families(&once, policy);
            assert_eq!(
                twice.endpoints, once.endpoints,
                "all names under {policy:?}"
            );
        }
    }

    /// A refusal of the ownership lists is logged once per content; two empty
    /// lists are no policy, not a refusal, and readable lists are not logged.
    #[test]
    fn test_ownership_refusal_is_logged_once_per_content() {
        let labels = vec!["co".to_string(), "refusal-once".to_string()];
        let unreadable = vec!["Upper.example.net".to_string()];
        assert!(HostOwnership::from_lists(&unreadable, &labels).is_none());
        assert!(
            !note_ownership_refusal(&unreadable, &labels),
            "from_lists logged this content already"
        );
        let other = vec!["upper..example.net".to_string()];
        assert!(note_ownership_refusal(&other, &labels), "another content");
        assert!(!note_ownership_refusal(&other, &labels), "the same content");
        assert!(HostOwnership::from_lists(&[], &[]).is_none());
        assert!(!note_ownership_refusal(&[], &[]), "no lists at all");
        let readable = vec!["refusal-once.example.net".to_string()];
        assert!(HostOwnership::from_lists(&readable, &labels).is_some());
        assert!(
            note_ownership_refusal(&readable, &labels),
            "from_lists does not log lists it read"
        );
    }

    /// Names compare without ASCII case only: a character that Unicode case
    /// folding maps onto an ASCII letter (U+212A KELVIN SIGN onto `k`) keeps
    /// a name apart from the pattern, exact, family or wildcard.
    #[test]
    fn test_domain_match_folds_ascii_case_only() {
        assert!(single_domain_matches(
            "KUBE.Example.COM",
            "kube.example.com"
        ));
        assert!(single_domain_matches(
            "kube.example.com",
            "KUBE.example.com"
        ));
        assert!(single_domain_matches(
            "KUBE-A1.example.com",
            "kube-<chars>.example.com"
        ));
        assert!(single_domain_matches(
            "node.KUBE.example.com",
            "*.kube.example.com"
        ));
        assert!(!single_domain_matches(
            "\u{212A}ube.example.com",
            "kube.example.com"
        ));
        assert!(!single_domain_matches(
            "kube.example.com",
            "\u{212A}ube.example.com"
        ));
        assert!(!single_domain_matches(
            "\u{212A}ube-a1.example.com",
            "kube-<chars>.example.com"
        ));
        assert!(!single_domain_matches(
            "node.\u{212A}ube.example.com",
            "*.kube.example.com"
        ));
        // Compare reads names as the matcher does: such a name is not covered
        // by the family it does not match, so it is new.
        let family = WhitelistEndpoint {
            description: Some(format!(
                "{}kube-<chars>.example.com from 2 names",
                LEARNED_FAMILY_DESCRIPTION_PREFIX
            )),
            ..learned("kube-<chars>.example.com")
        };
        let old = WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![wl(CUSTOM_WHITELIST_NAME, None, vec![family])],
        };
        let new = WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![wl(
                CUSTOM_WHITELIST_NAME,
                None,
                vec![
                    learned("KUBE-A1.example.com"),
                    learned("\u{212A}ube-a2.example.com"),
                ],
            )],
        };
        let added: Vec<Option<String>> = new
            .entries_not_in(&old)
            .into_iter()
            .map(|e| e.domain)
            .collect();
        assert_eq!(added, vec![Some("\u{212A}ube-a2.example.com".to_string())]);
    }

    /// Compare reads an entry's process and protocol as the matcher does,
    /// ignoring ASCII case only: a process that differs from an old entry's
    /// only by a character Unicode case folding maps onto an ASCII letter is
    /// another process, and the entry is new, also beside a family.
    #[test]
    fn test_compare_reads_process_and_protocol_case_as_the_matcher_does() {
        let bound = |name: &str, process: &str, protocol: &str| WhitelistEndpoint {
            process: Some(process.to_string()),
            protocol: Some(protocol.to_string()),
            ..learned(name)
        };
        let json = |endpoints: Vec<WhitelistEndpoint>| WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![wl(CUSTOM_WHITELIST_NAME, None, endpoints)],
        };
        let family = WhitelistEndpoint {
            description: Some(format!(
                "{}kube-<chars>.example.com from 2 names",
                LEARNED_FAMILY_DESCRIPTION_PREFIX
            )),
            ..bound("kube-<chars>.example.com", "kubectl", "TCP")
        };
        let old = json(vec![bound("api.example.com", "kubectl", "TCP"), family]);
        let kelvin = "\u{212A}ubectl";
        assert!(!process_matches(Some(kelvin), &Some("kubectl".to_string())));
        for (name, process, protocol, new) in [
            ("api.example.com", "KUBECTL", "tcp", false),
            ("api.example.com", kelvin, "TCP", true),
            ("kube-a1.example.com", "KUBECTL", "tcp", false),
            ("kube-a1.example.com", kelvin, "TCP", true),
        ] {
            let added = json(vec![bound(name, process, protocol)]).entries_not_in(&old);
            assert_eq!(added.len(), usize::from(new), "{name} {process} {protocol}");
        }
    }

    /// A person's whitelist is loaded as written: loading never folds.
    #[tokio::test]
    #[serial]
    async fn test_set_custom_whitelists_does_not_fold() {
        let info = learned_all(&["node1.example.com", "node2.example.com"]);
        assert_eq!(
            domains_of(&Whitelists::fold_host_families(&info, None)),
            vec!["node<digits:1-1>.example.com"],
            "the list would fold on a learning path"
        );
        let json = serde_json::to_string(&WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![info],
        })
        .unwrap();
        set_custom_whitelists(&json).await.expect("set ok");
        let loaded = current_json().await;
        let custom = loaded
            .whitelists
            .iter()
            .find(|w| w.name == CUSTOM_WHITELIST_NAME)
            .unwrap();
        assert_eq!(
            domains_of(custom),
            vec!["node1.example.com", "node2.example.com"]
        );
        set_custom_whitelists("").await.unwrap();
    }

    /// The capture's augment folds the loaded list's learned names with the
    /// new ones under the ownership it is given.
    #[cfg(all(
        any(target_os = "macos", target_os = "linux", target_os = "windows"),
        feature = "packetcapture"
    ))]
    #[tokio::test]
    #[serial]
    async fn test_capture_augment_folds_under_the_given_ownership() {
        let json = serde_json::to_string(&WhitelistsJSON {
            date: "x".to_string(),
            signature: None,
            whitelists: vec![learned_all(&ORCHESTRATORS)],
        })
        .unwrap();
        set_custom_whitelists(&json).await.expect("set ok");
        let cap = crate::capture::FlodbaddCapture::new();

        let (out, _) = cap
            .augment_custom_whitelists_with_ownership(Some(&ownership()))
            .await
            .expect("augment ok");
        let parsed: WhitelistsJSON = serde_json::from_str(&out).unwrap();
        assert_eq!(
            domains_of(&parsed.whitelists[0]),
            vec!["hosted-compute-<chars>.githubapp.com"]
        );
        // Without ownership facts the letters may not vary.
        let (out, _) = cap.augment_custom_whitelists().await.expect("augment ok");
        let parsed: WhitelistsJSON = serde_json::from_str(&out).unwrap();
        let domains = domains_of(&parsed.whitelists[0]);
        assert_eq!(domains.len(), 6, "{domains:?}");
        assert!(
            !domains.iter().any(|d| d.contains("<chars>")),
            "{domains:?}"
        );
        set_custom_whitelists("").await.unwrap();
    }

    #[tokio::test]
    #[serial]
    async fn test_set_custom_whitelists_factorizes() {
        let json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "name": "custom_whitelist",
                    "extends": null,
                    "endpoints": [
                        {"domain":"a.com","port":80,"protocol":"TCP","process":"p"},
                        {"domain":"a.com","port":81,"protocol":"TCP","process":"p"}
                    ]
                }
            ]
        }"#;

        set_custom_whitelists(json).await.expect("set ok");
        let snap = current_json().await;
        let info = snap
            .whitelists
            .iter()
            .find(|w| w.name == "custom_whitelist")
            .expect("exists");

        // Expect a single endpoint with merged ports list/range
        assert_eq!(info.endpoints.len(), 1);
        let ep = &info.endpoints[0];
        assert!(ep.ports.is_some());
    }

    #[cfg(all(
        any(target_os = "macos", target_os = "linux", target_os = "windows"),
        feature = "packetcapture"
    ))]
    #[tokio::test]
    #[serial]
    async fn test_augment_custom_whitelists_factorizes() {
        // seed custom list with two endpoints that can be merged
        let json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "name": "custom_whitelist",
                    "extends": null,
                    "endpoints": [
                        {"domain":"a.com","port":80,"protocol":"TCP","process":"p"},
                        {"domain":"a.com","port":81,"protocol":"TCP","process":"p"}
                    ]
                }
            ]
        }"#;
        set_custom_whitelists(json).await.expect("set ok");

        let cap = crate::capture::FlodbaddCapture::new();
        let out = cap.augment_custom_whitelists().await.expect("augment ok");
        let parsed: WhitelistsJSON = serde_json::from_str(&out.0).unwrap();
        let info = parsed
            .whitelists
            .iter()
            .find(|w| w.name == "custom_whitelist")
            .unwrap();
        assert_eq!(info.endpoints.len(), 1);
        assert!(info.endpoints[0].ports.is_some());
    }

    #[tokio::test]
    #[serial]
    async fn test_egress_only_evaluation() {
        // Prepare a whitelist that matches 8.8.8.8:53/UDP only
        let wl_info = WhitelistInfo {
            name: "egress_test".into(),
            extends: None,
            endpoints: vec![WhitelistEndpoint {
                domain: None,
                domains: None,
                ip: Some("8.8.8.8".into()),
                port: Some(53),
                protocol: Some("UDP".into()),
                as_number: None,
                as_country: None,
                as_owner: None,
                process: None,
                description: None,
                ports: None,
                ips: None,
                unresolved_only: None,
            }],
        };
        let map = CustomDashMap::new("whitelists");
        map.insert("egress_test".into(), wl_info);
        let model = Whitelists {
            date: "June 18th 2025".into(),
            signature: None,
            whitelists: Arc::new(map),
        };
        overwrite_with_test_data(model).await;

        // Build sessions: one ingress (local dst) and one egress non-matching
        let sessions = Arc::new(CustomDashMap::new("sessions"));
        let ingress_key = Session {
            protocol: crate::sessions::Protocol::UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            src_port: 12345,
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            dst_port: 9999,
        };
        let egress_key = Session {
            protocol: crate::sessions::Protocol::UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            src_port: 12345,
            dst_ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            dst_port: 9999,
        };
        let now = Utc::now();
        sessions.insert(
            ingress_key.clone(),
            SessionInfo {
                session: ingress_key.clone(),
                status: crate::sessions::SessionStatus::default(),
                stats: crate::sessions::SessionStats::new(now),
                is_local_src: false,
                is_local_dst: true,
                is_self_src: false,
                is_self_dst: false,
                src_domain: None,
                dst_domain: None,
                dst_service: None,
                l7: None,
                src_asn: None,
                dst_asn: None,
                is_whitelisted: WhitelistState::Unknown,
                criticality: String::new(),
                dismissed: false,
                whitelist_reason: None,
                src_domain_type: DomainResolutionType::None,
                dst_domain_type: DomainResolutionType::None,
                dst_name_confirmation: Default::default(),
                uid: "i".into(),
                last_modified: now,
            },
        );
        sessions.insert(
            egress_key.clone(),
            SessionInfo {
                session: egress_key.clone(),
                status: crate::sessions::SessionStatus::default(),
                stats: crate::sessions::SessionStats::new(now),
                is_local_src: true,
                is_local_dst: false,
                is_self_src: false,
                is_self_dst: false,
                src_domain: None,
                dst_domain: None,
                dst_service: None,
                l7: None,
                src_asn: None,
                dst_asn: None,
                is_whitelisted: WhitelistState::Unknown,
                criticality: String::new(),
                dismissed: false,
                whitelist_reason: None,
                src_domain_type: DomainResolutionType::None,
                dst_domain_type: DomainResolutionType::None,
                dst_name_confirmation: Default::default(),
                uid: "e".into(),
                last_modified: now,
            },
        );

        let whitelist_name = Arc::new(CustomRwLock::new("egress_test".into()));
        let whitelist_exceptions = Arc::new(CustomRwLock::new(Vec::new()));
        let whitelist_conformance = Arc::new(AtomicBool::new(true));
        let last_exception_time = Arc::new(CustomRwLock::new(now));

        // Run recompute
        recompute_whitelist_for_sessions(
            &whitelist_name,
            &sessions,
            &whitelist_exceptions,
            &whitelist_conformance,
            &last_exception_time,
        )
        .await;

        // Ingress should be treated as conforming (egress-only policy)
        let ingress = sessions.get(&ingress_key).unwrap();
        assert_eq!(ingress.is_whitelisted, WhitelistState::Conforming);

        // Egress non-matching should be non-conforming and in exceptions
        let egress = sessions.get(&egress_key).unwrap();
        assert_eq!(egress.is_whitelisted, WhitelistState::NonConforming);
        let ex = whitelist_exceptions.read().await.clone();
        assert!(ex.contains(&egress_key));
        assert!(!ex.contains(&ingress_key));
    }
    /// Test that WhitelistsJSON serialization works correctly
    #[test]
    fn test_whitelists_json_serialization() {
        let whitelists_json = WhitelistsJSON {
            date: "June 18th 2025".to_string(),
            signature: None,
            whitelists: vec![WhitelistInfo {
                name: "custom_whitelist".to_string(),
                extends: None,
                endpoints: vec![WhitelistEndpoint {
                    domain: None,
                    domains: None,
                    ip: Some("192.168.1.1".to_string()),
                    port: Some(443),
                    protocol: Some("TCP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: Some("test_process".to_string()),
                    description: Some("Auto-generated endpoint".to_string()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                }],
            }],
        };

        let json = serde_json::to_string_pretty(&whitelists_json).unwrap();
        println!("Serialized WhitelistsJSON: {}", json);

        // Verify the JSON structure
        assert!(
            json.contains("\"name\""),
            "JSON should contain 'name' field"
        );
        assert!(
            json.contains("\"extends\""),
            "JSON should contain 'extends' field"
        );
        assert!(
            json.contains("\"custom_whitelist\""),
            "JSON should contain the whitelist name"
        );
        assert!(
            json.contains("\"whitelists\""),
            "JSON should contain 'whitelists' array"
        );
    }

    /// Test direct WhitelistsJSON to verify structure
    #[test]
    fn test_new_from_sessions_structure_mock() {
        // Instead of creating a real SessionInfo (which has complex dependencies),
        // we'll test the structure that new_from_sessions should create
        let whitelists_json = WhitelistsJSON {
            date: "June 18th 2025".to_string(),
            signature: None,
            whitelists: vec![WhitelistInfo {
                name: "custom_whitelist".to_string(),
                extends: None,
                endpoints: vec![WhitelistEndpoint {
                    domain: Some("example.com".to_string()),
                    domains: None,
                    ip: Some("93.184.216.34".to_string()),
                    port: Some(443),
                    protocol: Some("TCP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: Some("firefox".to_string()),
                    description: Some(
                        "Auto-generated from session: 192.168.1.100:50000 -> 93.184.216.34:443"
                            .to_string(),
                    ),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                }],
            }],
        };

        // Test serialization
        let json = serde_json::to_string_pretty(&whitelists_json).unwrap();
        println!("Generated JSON: {}", json);

        assert!(
            json.contains("\"name\""),
            "Generated JSON should contain 'name' field"
        );
        assert!(
            json.contains("\"extends\""),
            "Generated JSON should contain 'extends' field"
        );
        assert!(
            json.contains("\"custom_whitelist\""),
            "Generated JSON should contain the whitelist name"
        );

        // Test round-trip
        let parsed: WhitelistsJSON = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.whitelists[0].name, "custom_whitelist");
        assert!(parsed.whitelists[0].extends.is_none());
    }

    /// Test set_custom_whitelists functionality
    #[tokio::test]
    #[serial]
    async fn test_set_custom_whitelists() {
        // Test valid JSON
        let valid_json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "name": "custom_whitelist",
                    "extends": null,
                    "endpoints": [
                        {
                            "domain": "example.com",
                            "ip": "192.168.1.1",
                            "port": 443,
                            "protocol": "TCP",
                            "as_number": null,
                            "as_country": null,
                            "as_owner": null,
                            "process": "test_process",
                            "description": "Test endpoint"
                        }
                    ]
                }
            ]
        }"#;

        // Test setting valid custom whitelist
        let result = set_custom_whitelists(valid_json).await;
        assert!(result.is_ok(), "Should successfully set valid whitelist");
        assert!(
            is_custom().await,
            "Should indicate custom whitelist is active"
        );

        // Test clearing custom whitelist with empty string
        let result = set_custom_whitelists("").await;
        assert!(result.is_ok(), "Should successfully clear whitelist");
        assert!(
            !is_custom().await,
            "Should indicate custom whitelist is not active"
        );

        // Test invalid JSON
        let invalid_json = r#"{
            "date": "June 18th 2025",
            "whitelists": [
                {
                    "endpoints": []
                }
            ]
        }"#;

        let result = set_custom_whitelists(invalid_json).await;
        assert!(
            result.is_err(),
            "Should fail with invalid JSON missing required fields"
        );
    }

    /// A custom whitelist JSON that fails the check is refused as a whole and
    /// leaves the loaded whitelist in place.
    #[tokio::test]
    #[serial]
    async fn test_set_custom_whitelists_refusal_keeps_the_loaded_whitelist() {
        let good = r#"{"date":"d","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[{"domain":"a.example","port":443,"protocol":"TCP"}]}]}"#;
        set_custom_whitelists(good).await.expect("valid list loads");
        let refused = [
            ("not json", "malformed"),
            (
                r#"{"date":"d","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[{"domain":"a.example","color":"red"}]}]}"#,
                "unknown field",
            ),
            (
                r#"{"date":"d","signature":null,"whitelists":[{"name":"mine","extends":null,"endpoints":[]}]}"#,
                "no custom_whitelist",
            ),
            (
                r#"{"date":"d","signature":null,"whitelists":[{"name":"custom_whitelist","extends":["github"],"endpoints":[]}]}"#,
                "undefined parent",
            ),
        ];
        for (json, what) in refused {
            let result = set_custom_whitelists(json).await;
            assert!(result.is_err(), "{} must be refused", what);
            assert!(is_custom().await, "{}: the loaded list must stay", what);
            let current = current_json().await;
            let custom = current
                .whitelists
                .iter()
                .find(|w| w.name == CUSTOM_WHITELIST_NAME)
                .unwrap_or_else(|| panic!("{}: custom_whitelist gone", what));
            assert_eq!(custom.endpoints.len(), 1, "{}", what);
            assert_eq!(custom.endpoints[0].domain.as_deref(), Some("a.example"));
        }
        assert!(parse_custom_whitelists(good).is_ok());
        set_custom_whitelists("").await.unwrap();
    }

    /// An undefined whitelist name conforms nothing, and says why.
    #[tokio::test]
    #[serial]
    async fn test_recompute_with_undefined_whitelist_fails_closed() {
        overwrite_with_test_data(model(vec![wl(
            "github_ubuntu",
            None,
            vec![WhitelistEndpoint {
                domain: Some("api.github.com".into()),
                ..ep()
            }],
        )]))
        .await;
        let sessions = Arc::new(CustomDashMap::new("sessions"));
        let egress = learner_session(
            [140, 82, 112, 5],
            443,
            Some("api.github.com"),
            Some((36459, "GITHUB")),
        );
        sessions.insert(egress.session.clone(), egress.clone());
        let name = Arc::new(CustomRwLock::new("github_Linux".to_string()));
        let exceptions = Arc::new(CustomRwLock::new(Vec::new()));
        let conformance = Arc::new(AtomicBool::new(true));
        let last = Arc::new(CustomRwLock::new(Utc::now()));
        recompute_whitelist_for_sessions(&name, &sessions, &exceptions, &conformance, &last).await;
        let info = sessions.get(&egress.session).unwrap();
        assert_eq!(info.is_whitelisted, WhitelistState::NonConforming);
        assert!(
            info.whitelist_reason
                .as_deref()
                .unwrap_or_default()
                .contains("cannot be evaluated"),
            "{:?}",
            info.whitelist_reason
        );
        assert!(!conformance.load(Ordering::Relaxed));
        assert_eq!(exceptions.read().await.len(), 1);
    }

    /// A session that stops being egress conforms as non-egress and leaves
    /// the exceptions too: get_whitelist_exceptions used to keep returning it
    /// (a whitelist violation for a session whose state conforms).
    #[tokio::test]
    #[serial]
    async fn test_a_session_that_stops_being_egress_leaves_the_exceptions() {
        overwrite_with_test_data(model(vec![wl(
            "github_ubuntu",
            None,
            vec![WhitelistEndpoint {
                domain: Some("api.github.com".into()),
                ..ep()
            }],
        )]))
        .await;
        let sessions = Arc::new(CustomDashMap::new("sessions"));
        let mut session = learner_session(
            [140, 82, 112, 5],
            443,
            Some("api.github.com"),
            Some((36459, "GITHUB")),
        );
        sessions.insert(session.session.clone(), session.clone());
        // An undefined name conforms nothing: the egress session is an exception.
        let name = Arc::new(CustomRwLock::new("github_Linux".to_string()));
        let exceptions = Arc::new(CustomRwLock::new(Vec::new()));
        let conformance = Arc::new(AtomicBool::new(true));
        let last = Arc::new(CustomRwLock::new(Utc::now()));
        recompute_whitelist_for_sessions(&name, &sessions, &exceptions, &conformance, &last).await;
        assert_eq!(exceptions.read().await.len(), 1);
        assert!(!conformance.load(Ordering::Relaxed));

        // The same session, read as inbound once its orientation settled.
        session.is_self_src = false;
        session.is_local_src = false;
        session.is_self_dst = true;
        session.is_local_dst = true;
        session.last_modified = Utc::now();
        sessions.insert(session.session.clone(), session.clone());
        recompute_whitelist_for_sessions(&name, &sessions, &exceptions, &conformance, &last).await;
        assert_eq!(
            sessions.get(&session.session).unwrap().is_whitelisted,
            WhitelistState::Conforming
        );
        assert!(
            exceptions.read().await.is_empty(),
            "a conforming session is not an exception"
        );
        assert!(conformance.load(Ordering::Relaxed));
    }

    /// The capture path's matcher: an owner entry restricted to
    /// destinations without a name covers a session named only by a
    /// reverse lookup, and not one named by an observed DNS answer, by the
    /// session's own ClientHello, or by a source not recorded.
    #[tokio::test]
    #[serial]
    async fn test_is_session_in_whitelist_reads_only_a_reverse_lookup_name_as_no_name() {
        overwrite_with_test_data(model(vec![wl(
            "owner_only",
            None,
            vec![WhitelistEndpoint {
                as_number: Some(8075),
                port: Some(443),
                unresolved_only: Some(true),
                ..ep()
            }],
        )]))
        .await;
        let name = "files.example.net";
        for (domain, source, expected) in [
            (None, DomainResolutionType::None, true),
            (Some(name), DomainResolutionType::Reverse, true),
            (Some(name), DomainResolutionType::Forward, false),
            (Some(name), DomainResolutionType::SNI, false),
            (Some(name), DomainResolutionType::None, false),
        ] {
            let (ok, why) = is_session_in_whitelist(
                domain,
                Some("20.60.10.10"),
                443,
                "TCP",
                "owner_only",
                Some(8075),
                Some("US"),
                Some("MICROSOFT-CORP-MSN-AS-BLOCK"),
                None,
                source,
            )
            .await;
            assert_eq!(ok, expected, "{:?} from {:?}: {:?}", domain, source, why);
        }
    }

    /// The capture's pass reads where a destination's name came from. A
    /// session an owner entry covers while it has no name still conforms once
    /// the reverse lookup of its address names it, and no longer once an
    /// observed DNS answer gives the same name.
    #[tokio::test]
    #[serial]
    async fn test_recompute_reads_a_reverse_lookup_name_as_no_name_for_owner_entries() {
        overwrite_with_test_data(model(vec![wl(
            "github_ubuntu",
            None,
            vec![
                WhitelistEndpoint {
                    as_number: Some(8075),
                    port: Some(443),
                    unresolved_only: Some(true),
                    ..ep()
                },
                WhitelistEndpoint {
                    domain: Some("api.github.com".into()),
                    port: Some(443),
                    ..ep()
                },
            ],
        )]))
        .await;
        let sessions = Arc::new(CustomDashMap::new("sessions"));
        let session = learner_session(
            [20, 60, 10, 10],
            443,
            None,
            Some((8075, "MICROSOFT-CORP-MSN-AS-BLOCK")),
        );
        sessions.insert(session.session.clone(), session.clone());
        let name = Arc::new(CustomRwLock::new("github_ubuntu".to_string()));
        let exceptions = Arc::new(CustomRwLock::new(Vec::new()));
        let conformance = Arc::new(AtomicBool::new(true));
        let last = Arc::new(CustomRwLock::new(Utc::now()));
        recompute_whitelist_for_sessions(&name, &sessions, &exceptions, &conformance, &last).await;
        assert_eq!(
            sessions.get(&session.session).unwrap().is_whitelisted,
            WhitelistState::Conforming
        );

        let ptr_name = "blob.ams07prdstr02a.store.core.windows.net";
        for (source, expected) in [
            (DomainResolutionType::Reverse, WhitelistState::Conforming),
            (DomainResolutionType::Forward, WhitelistState::NonConforming),
        ] {
            assert!(sessions
                .get_mut(&session.session)
                .unwrap()
                .record_resolved_names(None, Some((ptr_name.to_string(), source)), Utc::now()));
            recompute_whitelist_for_sessions(&name, &sessions, &exceptions, &conformance, &last)
                .await;
            let info = sessions.get(&session.session).unwrap();
            assert_eq!(info.dst_domain.as_deref(), Some(ptr_name));
            assert_eq!(info.dst_domain_type, source);
            assert_eq!(
                info.is_whitelisted, expected,
                "{:?}: {:?}",
                source, info.whitelist_reason
            );
        }
        assert_eq!(exceptions.read().await.len(), 1);
        assert!(!conformance.load(Ordering::Relaxed));
    }

    #[test]
    fn test_compare_whitelist_counts_what_entries_allow() {
        let parse = |json: &str| -> WhitelistsJSON { serde_json::from_str(json).unwrap() };
        let old = parse(
            r#"{"date":"a","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[
            {"domain":"s3.eu-west-1.amazonaws.com","ips":["3.5.72.72"],"port":443,"protocol":"TCP","description":"first"},
            {"as_number":8075,"port":443,"protocol":"TCP","unresolved_only":true}
        ]}]}"#,
        );
        // Rotated addresses and a new description: nothing new is allowed.
        let rotated = parse(
            r#"{"date":"b","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[
            {"domain":"s3.eu-west-1.amazonaws.com","ips":["3.5.72.72","52.92.36.170"],"port":443,"protocol":"tcp","description":"second"},
            {"as_number":8075,"port":443,"protocol":"TCP","unresolved_only":true}
        ]}]}"#,
        );
        assert_eq!(rotated.clone().compare_whitelist(old.clone()), 0.0);
        assert!(rotated.entries_not_in(&old).is_empty());
        // A new port on a known domain, and the network entry covering named
        // sessions too, are changes.
        let widened = parse(
            r#"{"date":"b","signature":null,"whitelists":[{"name":"custom_whitelist","extends":null,"endpoints":[
            {"domain":"s3.eu-west-1.amazonaws.com","ports":[80,443],"protocol":"TCP"},
            {"as_number":8075,"port":443,"protocol":"TCP"}
        ]}]}"#,
        );
        assert_eq!(widened.clone().compare_whitelist(old.clone()), 100.0);
        assert_eq!(widened.entries_not_in(&old).len(), 2);
    }

    /// Test augment functionality by testing merge_custom_whitelists
    #[test]
    fn test_merge_custom_whitelists() {
        let whitelist1_json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "name": "base_whitelist",
                    "extends": null,
                    "endpoints": [
                        {
                            "domain": "example.com",
                            "ip": null,
                            "port": 443,
                            "protocol": "TCP",
                            "as_number": null,
                            "as_country": null,
                            "as_owner": null,
                            "process": null,
                            "description": "Base endpoint"
                        }
                    ]
                }
            ]
        }"#;

        let whitelist2_json = r#"{
            "date": "June 19th 2025",
            "signature": "different",
            "whitelists": [
                {
                    "name": "base_whitelist",
                    "extends": ["other"],
                    "endpoints": [
                        {
                            "domain": "test.com",
                            "ip": null,
                            "port": 443,
                            "protocol": "TCP",
                            "as_number": null,
                            "as_country": null,
                            "as_owner": null,
                            "process": null,
                            "description": "Additional endpoint"
                        }
                    ]
                }
            ]
        }"#;

        let result = Whitelists::merge_custom_whitelists(whitelist1_json, whitelist2_json);
        assert!(result.is_ok(), "Should successfully merge whitelists");

        let merged_json = result.unwrap();
        assert!(
            merged_json.contains("\"name\""),
            "Merged JSON should contain 'name' field"
        );
        assert!(
            merged_json.contains("\"extends\""),
            "Merged JSON should contain 'extends' field"
        );
        assert!(
            merged_json.contains("\"base_whitelist\""),
            "Merged JSON should contain whitelist name"
        );
        assert!(
            merged_json.contains("example.com"),
            "Should contain endpoints from first whitelist"
        );
        assert!(
            merged_json.contains("test.com"),
            "Should contain endpoints from second whitelist"
        );

        // Verify it's valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&merged_json).unwrap();
        assert!(
            parsed["whitelists"].is_array(),
            "Should have whitelists array"
        );
        assert!(
            parsed["whitelists"][0]["name"].is_string(),
            "Should have name field"
        );
        assert!(
            parsed["whitelists"][0]["extends"].is_array(),
            "Should have extends field"
        );
    }

    /// Test the core serialization bug fix
    #[test]
    fn test_whitelist_json_contains_all_required_fields() {
        // Create a whitelist structure that mimics what create_custom_whitelists generates
        let whitelist_info = WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: vec![WhitelistEndpoint {
                domain: Some("example.com".to_string()),
                domains: None,
                ip: Some("192.168.1.1".to_string()),
                port: Some(443),
                protocol: Some("TCP".to_string()),
                as_number: None,
                as_country: None,
                as_owner: None,
                process: Some("test_process".to_string()),
                description: Some(
                    "Auto-generated from session: 192.168.1.100:50000 -> 192.168.1.1:443"
                        .to_string(),
                ),
                ports: None,
                ips: None,
                unresolved_only: None,
            }],
        };

        let whitelists_json = WhitelistsJSON {
            date: "June 18th 2025".to_string(),
            signature: None,
            whitelists: vec![whitelist_info],
        };

        // Test serialization
        let json_result = serde_json::to_string_pretty(&whitelists_json);
        assert!(
            json_result.is_ok(),
            "Should successfully serialize WhitelistsJSON"
        );

        let json = json_result.unwrap();
        println!("Generated JSON:\n{}", json);

        // Verify all required fields are present
        assert!(
            json.contains("\"date\""),
            "JSON should contain 'date' field"
        );
        assert!(
            json.contains("\"signature\""),
            "JSON should contain 'signature' field"
        );
        assert!(
            json.contains("\"whitelists\""),
            "JSON should contain 'whitelists' field"
        );
        assert!(
            json.contains("\"name\""),
            "JSON should contain 'name' field in whitelist"
        );
        assert!(
            json.contains("\"extends\""),
            "JSON should contain 'extends' field in whitelist"
        );
        assert!(
            json.contains("\"endpoints\""),
            "JSON should contain 'endpoints' field in whitelist"
        );
        assert!(
            json.contains("\"custom_whitelist\""),
            "JSON should contain the actual whitelist name"
        );

        // Verify the structure can be parsed back
        let parsed_result: Result<WhitelistsJSON, _> = serde_json::from_str(&json);
        assert!(
            parsed_result.is_ok(),
            "Generated JSON should be parseable back to WhitelistsJSON"
        );

        let parsed = parsed_result.unwrap();
        assert_eq!(parsed.whitelists.len(), 1, "Should have one whitelist");
        assert_eq!(
            parsed.whitelists[0].name, "custom_whitelist",
            "Should preserve whitelist name"
        );
        assert!(
            parsed.whitelists[0].extends.is_none(),
            "Should preserve extends field"
        );
        assert_eq!(
            parsed.whitelists[0].endpoints.len(),
            1,
            "Should have one endpoint"
        );
    }

    /// Test that the bug from the original toto file is fixed
    #[test]
    fn test_whitelist_file_bug_fix() {
        // This tests that we can parse a JSON that was previously missing name/extends fields
        // and that our generation now includes them

        // First, test that missing fields cause parsing to fail (as expected)
        let incomplete_json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "endpoints": [
                        {
                            "domain": null,
                            "ip": "192.168.1.1",
                            "port": 443,
                            "protocol": "TCP",
                            "as_number": null,
                            "as_country": null,
                            "as_owner": null,
                            "process": "test_process",
                            "description": "Test endpoint"
                        }
                    ]
                }
            ]
        }"#;

        let parse_result: Result<WhitelistsJSON, _> = serde_json::from_str(incomplete_json);
        assert!(
            parse_result.is_err(),
            "Should fail to parse JSON missing required fields"
        );

        // Now test that our generation includes all fields
        let complete_json = r#"{
            "date": "June 18th 2025",
            "signature": null,
            "whitelists": [
                {
                    "name": "custom_whitelist",
                    "extends": null,
                    "endpoints": [
                        {
                            "domain": null,
                            "ip": "192.168.1.1",
                            "port": 443,
                            "protocol": "TCP",
                            "as_number": null,
                            "as_country": null,
                            "as_owner": null,
                            "process": "test_process",
                            "description": "Test endpoint"
                        }
                    ]
                }
            ]
        }"#;

        let parse_result: Result<WhitelistsJSON, _> = serde_json::from_str(complete_json);
        assert!(
            parse_result.is_ok(),
            "Should successfully parse JSON with all required fields"
        );

        let parsed = parse_result.unwrap();
        assert_eq!(parsed.whitelists[0].name, "custom_whitelist");
        assert!(parsed.whitelists[0].extends.is_none());
    }

    /// Test creating custom whitelist with extends field
    #[test]
    fn test_custom_whitelist_with_extends() {
        let whitelist_with_extends = WhitelistsJSON {
            date: "June 18th 2025".to_string(),
            signature: None,
            whitelists: vec![WhitelistInfo {
                name: "extended_custom".to_string(),
                extends: Some(vec!["base".to_string(), "builder".to_string()]),
                endpoints: vec![WhitelistEndpoint {
                    domain: Some("test.example.com".to_string()),
                    domains: None,
                    ip: None,
                    port: Some(8080),
                    protocol: Some("TCP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: Some("nodejs".to_string()),
                    description: Some("Custom Node.js service".to_string()),
                    ports: None,
                    ips: None,
                    unresolved_only: None,
                }],
            }],
        };

        let json = serde_json::to_string_pretty(&whitelist_with_extends).unwrap();
        println!("Extended whitelist JSON:\n{}", json);

        // Verify extends field is properly serialized
        assert!(json.contains("\"extends\""), "Should contain extends field");
        assert!(
            json.contains("\"base\""),
            "Should contain base in extends array"
        );
        assert!(
            json.contains("\"builder\""),
            "Should contain builder in extends array"
        );

        // Test parsing back
        let parsed: WhitelistsJSON = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.whitelists[0].extends.as_ref().unwrap().len(), 2);
        assert_eq!(parsed.whitelists[0].extends.as_ref().unwrap()[0], "base");
        assert_eq!(parsed.whitelists[0].extends.as_ref().unwrap()[1], "builder");
    }

    /// Test edge case with empty endpoints
    #[test]
    fn test_whitelist_with_empty_endpoints() {
        let empty_endpoints_whitelist = WhitelistsJSON {
            date: "June 18th 2025".to_string(),
            signature: None,
            whitelists: vec![WhitelistInfo {
                name: "empty_endpoints".to_string(),
                extends: None,
                endpoints: vec![],
            }],
        };

        let json = serde_json::to_string_pretty(&empty_endpoints_whitelist).unwrap();
        println!("Empty endpoints whitelist JSON:\n{}", json);

        // Should still contain all required fields
        assert!(json.contains("\"name\""), "Should contain name field");
        assert!(json.contains("\"extends\""), "Should contain extends field");
        assert!(
            json.contains("\"endpoints\""),
            "Should contain endpoints field"
        );
        assert!(
            json.contains("\"empty_endpoints\""),
            "Should contain the whitelist name"
        );

        // Test parsing back
        let parsed: WhitelistsJSON = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.whitelists[0].name, "empty_endpoints");
        assert!(parsed.whitelists[0].extends.is_none());
        assert!(parsed.whitelists[0].endpoints.is_empty());
    }

    #[test]
    fn test_compare_whitelist_basic() {
        // Create old whitelist with one entry
        let old_whitelist = WhitelistsJSON {
            date: "2024-01-01".to_string(),
            signature: Some("old_sig".to_string()),
            whitelists: vec![WhitelistInfo {
                name: "test_whitelist".to_string(),
                extends: None,
                endpoints: vec![WhitelistEndpoint {
                    domain: Some("example.com".to_string()),
                    domains: None,
                    ip: Some("192.168.1.1".to_string()),
                    ips: None,
                    port: Some(80),
                    ports: None,
                    protocol: Some("HTTP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Old endpoint".to_string()),
                    unresolved_only: None,
                }],
            }],
        };

        // Create new whitelist with same entry plus a new one
        let new_whitelist = WhitelistsJSON {
            date: "2024-01-02".to_string(),
            signature: Some("new_sig".to_string()),
            whitelists: vec![WhitelistInfo {
                name: "test_whitelist".to_string(),
                extends: None,
                endpoints: vec![
                    WhitelistEndpoint {
                        domain: Some("example.com".to_string()),
                        domains: None,
                        ip: Some("192.168.1.1".to_string()),
                        ips: None,
                        port: Some(80),
                        ports: None,
                        protocol: Some("HTTP".to_string()),
                        as_number: None,
                        as_country: None,
                        as_owner: None,
                        process: None,
                        description: Some("Old endpoint".to_string()),
                        unresolved_only: None,
                    },
                    WhitelistEndpoint {
                        domain: Some("new-example.com".to_string()),
                        domains: None,
                        ip: Some("192.168.1.2".to_string()),
                        ips: None,
                        port: Some(443),
                        ports: None,
                        protocol: Some("HTTPS".to_string()),
                        as_number: None,
                        as_country: None,
                        as_owner: None,
                        process: None,
                        description: Some("New endpoint".to_string()),
                        unresolved_only: None,
                    },
                ],
            }],
        };

        let result = new_whitelist.compare_whitelist(old_whitelist);
        // Expected: 1 difference out of 2 total = 0 (due to integer division bug)
        assert_eq!(result, 50.0);
    }

    #[test]
    fn test_compare_whitelist_new_whitelist() {
        // Empty old whitelist
        let old_whitelist = WhitelistsJSON {
            date: "2024-01-01".to_string(),
            signature: Some("old_sig".to_string()),
            whitelists: vec![],
        };

        // New whitelist with one entry
        let new_whitelist = WhitelistsJSON {
            date: "2024-01-02".to_string(),
            signature: Some("new_sig".to_string()),
            whitelists: vec![WhitelistInfo {
                name: "new_whitelist".to_string(),
                extends: None,
                endpoints: vec![WhitelistEndpoint {
                    domain: Some("example.com".to_string()),
                    domains: None,
                    ip: Some("192.168.1.1".to_string()),
                    ips: None,
                    port: Some(80),
                    ports: None,
                    protocol: Some("HTTP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("New endpoint".to_string()),
                    unresolved_only: None,
                }],
            }],
        };

        let result = new_whitelist.compare_whitelist(old_whitelist);
        // Expected: 1 difference out of 1 total = 1
        assert_eq!(result, 100.0);
    }

    #[test]
    fn test_compare_whitelist_no_differences() {
        // Same whitelist content
        let whitelist_content = WhitelistsJSON {
            date: "2024-01-01".to_string(),
            signature: Some("sig".to_string()),
            whitelists: vec![WhitelistInfo {
                name: "test_whitelist".to_string(),
                extends: None,
                endpoints: vec![WhitelistEndpoint {
                    domain: Some("example.com".to_string()),
                    domains: None,
                    ip: Some("192.168.1.1".to_string()),
                    ips: None,
                    port: Some(80),
                    ports: None,
                    protocol: Some("HTTP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some("Test endpoint".to_string()),
                    unresolved_only: None,
                }],
            }],
        };

        let old_whitelist = whitelist_content.clone();
        let new_whitelist = whitelist_content;

        let result = new_whitelist.compare_whitelist(old_whitelist);
        // Expected: 0 differences out of 1 total = 0
        assert_eq!(result, 0.0);
    }

    #[test]
    fn test_compare_whitelist_complex() {
        // Old whitelist with two lists
        let old_whitelist = WhitelistsJSON {
            date: "2024-01-01".to_string(),
            signature: Some("old_sig".to_string()),
            whitelists: vec![
                WhitelistInfo {
                    name: "whitelist_a".to_string(),
                    extends: None,
                    endpoints: vec![
                        WhitelistEndpoint {
                            domain: Some("a.com".to_string()),
                            domains: None,
                            ip: Some("10.0.0.1".to_string()),
                            ips: None,
                            port: Some(80),
                            ports: None,
                            protocol: Some("HTTP".to_string()),
                            as_number: None,
                            as_country: None,
                            as_owner: None,
                            process: None,
                            description: Some("A old endpoint".to_string()),
                            unresolved_only: None,
                        },
                        WhitelistEndpoint {
                            domain: Some("b.com".to_string()),
                            domains: None,
                            ip: Some("10.0.0.2".to_string()),
                            ips: None,
                            port: Some(443),
                            ports: None,
                            protocol: Some("HTTPS".to_string()),
                            as_number: None,
                            as_country: None,
                            as_owner: None,
                            process: None,
                            description: Some("B old endpoint".to_string()),
                            unresolved_only: None,
                        },
                    ],
                },
                WhitelistInfo {
                    name: "whitelist_b".to_string(),
                    extends: None,
                    endpoints: vec![WhitelistEndpoint {
                        domain: Some("x.com".to_string()),
                        domains: None,
                        ip: Some("172.16.0.1".to_string()),
                        ips: None,
                        port: Some(25),
                        ports: None,
                        protocol: Some("SMTP".to_string()),
                        as_number: None,
                        as_country: None,
                        as_owner: None,
                        process: None,
                        description: Some("X endpoint".to_string()),
                        unresolved_only: None,
                    }],
                },
            ],
        };

        // New whitelist:
        // - whitelist_a: 1 existing endpoint, 1 changed (new IP), 1 completely new endpoint
        // - whitelist_b: identical
        // - whitelist_c: completely new whitelist
        let new_whitelist = WhitelistsJSON {
            date: "2024-01-02".to_string(),
            signature: Some("new_sig".to_string()),
            whitelists: vec![
                WhitelistInfo {
                    name: "whitelist_a".to_string(),
                    extends: None,
                    endpoints: vec![
                        // unchanged
                        WhitelistEndpoint {
                            domain: Some("a.com".to_string()),
                            domains: None,
                            ip: Some("10.0.0.1".to_string()),
                            ips: None,
                            port: Some(80),
                            ports: None,
                            protocol: Some("HTTP".to_string()),
                            as_number: None,
                            as_country: None,
                            as_owner: None,
                            process: None,
                            description: Some("A old endpoint".to_string()),
                            unresolved_only: None,
                        },
                        // new address on a known domain: not a change (the
                        // address only stands in for unnamed sessions)
                        WhitelistEndpoint {
                            domain: Some("b.com".to_string()),
                            domains: None,
                            ip: Some("10.0.0.99".to_string()),
                            ips: None,
                            port: Some(443),
                            ports: None,
                            protocol: Some("HTTPS".to_string()),
                            as_number: None,
                            as_country: None,
                            as_owner: None,
                            process: None,
                            description: Some("B endpoint new IP".to_string()),
                            unresolved_only: None,
                        },
                        // brand new endpoint
                        WhitelistEndpoint {
                            domain: Some("c.com".to_string()),
                            domains: None,
                            ip: Some("10.0.0.3".to_string()),
                            ips: None,
                            port: Some(8080),
                            ports: None,
                            protocol: Some("HTTP".to_string()),
                            as_number: None,
                            as_country: None,
                            as_owner: None,
                            process: None,
                            description: Some("C new endpoint".to_string()),
                            unresolved_only: None,
                        },
                    ],
                },
                // unchanged whitelist_b
                WhitelistInfo {
                    name: "whitelist_b".to_string(),
                    extends: None,
                    endpoints: vec![WhitelistEndpoint {
                        domain: Some("x.com".to_string()),
                        domains: None,
                        ip: Some("172.16.0.1".to_string()),
                        ips: None,
                        port: Some(25),
                        ports: None,
                        protocol: Some("SMTP".to_string()),
                        as_number: None,
                        as_country: None,
                        as_owner: None,
                        process: None,
                        description: Some("X endpoint".to_string()),
                        unresolved_only: None,
                    }],
                },
                // new whitelist_c
                WhitelistInfo {
                    name: "whitelist_c".to_string(),
                    extends: None,
                    endpoints: vec![WhitelistEndpoint {
                        domain: Some("newlist.com".to_string()),
                        domains: None,
                        ip: Some("192.168.100.1".to_string()),
                        ips: None,
                        port: Some(21),
                        ports: None,
                        protocol: Some("FTP".to_string()),
                        as_number: None,
                        as_country: None,
                        as_owner: None,
                        process: None,
                        description: Some("New list endpoint".to_string()),
                        unresolved_only: None,
                    }],
                },
            ],
        };

        let result = new_whitelist.compare_whitelist(old_whitelist);
        // Total endpoints in new list = 3 (whitelist_a) + 1 (whitelist_b) + 1 (whitelist_c) = 5
        // Different ones (what the entry allows, not its fields):
        //  - whitelist_a: c.com new (b.com's new address and description are not a change)
        //  - whitelist_c: all endpoints new (1)
        //  => different = 2 / total 5 = 40%
        assert_eq!(result, 40.0);
    }

    /// Test that CDN sessions without resolved domains are skipped
    #[test]
    fn test_new_from_sessions_skips_cdn_without_domain() {
        use crate::asn_db::Record;
        use crate::sessions::{
            Protocol, Session, SessionInfo, SessionStats, SessionStatus, WhitelistState,
        };
        use chrono::Utc;
        use uuid::Uuid;

        let now = Utc::now();

        // Test case 1: CDN (Fastly) session with reverse DNS PATTERN - should be SKIPPED
        // Reverse DNS patterns like "cdn-185-199-111-133.github.com" are unreliable for CDNs
        // GitHub CDN is actually served by Fastly infrastructure
        let cdn_reverse_pattern = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(185, 199, 110, 133)), // Fastly IP (serves GitHub CDN)
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("cdn-185-199-110-133.github.com".to_string()), // Reverse DNS pattern
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 54113,
                owner: "FASTLY".to_string(), // Fastly is the actual CDN provider
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::Reverse, // Reverse DNS
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        // Test case 2: CDN (Fastly) session with resolved domain - should be INCLUDED
        let cdn_resolved = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50001,
                dst_ip: IpAddr::V4(Ipv4Addr::new(185, 199, 108, 133)), // Different Fastly IP
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("gist.githubusercontent.com".to_string()), // Resolved domain
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 54113,
                owner: "FASTLY".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        // Test case 3: Non-CDN session with unresolved domain - should be INCLUDED (IP-only)
        let non_cdn_unresolved = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50002,
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), // Internal IP
                dst_port: 8080,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("Resolving".to_string()), // Unresolved domain
            dst_service: Some("http".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 64496, // Private ASN
                owner: "Example ISP".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        // Test case 4: Non-CDN session with resolved domain - should be INCLUDED
        let non_cdn_resolved = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50003,
                dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), // example.com
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("example.com".to_string()), // Resolved domain
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 15133,
                owner: "Edgecast Networks Inc.".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        // Test case 5: Session with no ASN info and unresolved domain - should be INCLUDED (backwards compatibility)
        let no_asn_unresolved = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50004,
                dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200)),
                dst_port: 22,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("Unknown".to_string()),
            dst_service: Some("ssh".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: None, // No ASN info
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        // Test case 6: Cloudflare CDN with unresolved domain - should be INCLUDED
        // CDN sessions with unresolved domains are included to support non-eBPF environments
        // (Windows, macOS, containers) where forward DNS capture isn't available
        // Only CDN sessions with reverse DNS patterns are skipped
        let cloudflare_unresolved = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50005,
                dst_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 0, 1)), // Cloudflare IP
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("Resolving".to_string()),
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 13335,
                owner: "CLOUDFLARE".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        let sessions = vec![
            cdn_reverse_pattern,
            cdn_resolved,
            non_cdn_unresolved,
            non_cdn_resolved,
            no_asn_unresolved,
            cloudflare_unresolved,
        ];

        let whitelist = Whitelists::new_from_sessions(&sessions);
        let whitelist_json = WhitelistsJSON::from(whitelist);

        // 6 endpoints, one per session:
        // 1. cdn_reverse_pattern: an address-derived name on Fastly is no name
        //    -> network entry for unnamed sessions (AS 54113), no address
        // 2. cdn_resolved (gist.githubusercontent.com) -> domain entry, no
        //    shared address
        // 3. non_cdn_unresolved (10.0.0.1:8080) -> address-only
        // 4. non_cdn_resolved (example.com on Edgecast, a CDN) -> domain entry,
        //    no shared address
        // 5. no_asn_unresolved (192.168.1.200:22) -> address-only (network unknown)
        // 6. cloudflare_unresolved -> network entry for unnamed sessions (AS 13335)
        assert_eq!(
            whitelist_json.whitelists.len(),
            1,
            "Should have one whitelist"
        );
        let endpoints = &whitelist_json.whitelists[0].endpoints;
        assert_eq!(endpoints.len(), 6, "{:#?}", endpoints);

        assert!(
            endpoints.iter().any(
                |ep| ep.domain == Some("gist.githubusercontent.com".to_string()) && ep.ip.is_none()
            ),
            "Named CDN destination is learned by name, without the shared address"
        );
        assert!(
            endpoints.iter().any(|ep| ep.domain.is_none()
                && ep.ip == Some("10.0.0.1".to_string())
                && ep.port == Some(8080)
                && ep.unresolved_only.is_none()),
            "Unnamed single-tenant destination is learned by address"
        );
        assert!(
            endpoints
                .iter()
                .any(|ep| ep.domain == Some("example.com".to_string()) && ep.ip.is_none()),
            "Named destination on a CDN is learned by name only"
        );
        assert!(
            endpoints.iter().any(|ep| ep.domain.is_none()
                && ep.ip == Some("192.168.1.200".to_string())
                && ep.port == Some(22)),
            "Session with no ASN and unresolved domain should be included (backwards compatibility)"
        );
        for (asn, what) in [
            (54113, "Fastly reverse-pattern"),
            (13335, "Cloudflare unresolved"),
        ] {
            assert!(
                endpoints.iter().any(|ep| ep.as_number == Some(asn)
                    && ep.domain.is_none()
                    && ep.ip.is_none()
                    && ep.ips.is_none()
                    && ep.unresolved_only == Some(true)),
                "{} session is learned by network for unnamed sessions only",
                what
            );
        }
        for shared_ip in [
            "185.199.110.133",
            "185.199.108.133",
            "104.16.0.1",
            "93.184.216.34",
        ] {
            assert!(
                !endpoints
                    .iter()
                    .any(|ep| ep.ip.as_deref() == Some(shared_ip)),
                "shared address {} must never be learned",
                shared_ip
            );
        }
    }

    /// Test that CDN reverse DNS patterns are detected and skipped correctly
    /// CDN sessions with unresolved domains ("Unknown") are INCLUDED to support non-eBPF environments
    /// Only CDN sessions with reverse DNS patterns (like "cdn-185-199-111-133.github.com") are skipped
    #[test]
    #[cfg(feature = "packetcapture")]
    fn test_cdn_reverse_dns_pattern_detection() {
        use crate::asn_db::Record;
        use crate::sessions::{
            Protocol, Session, SessionInfo, SessionStats, SessionStatus, WhitelistState,
        };
        use chrono::Utc;
        use uuid::Uuid;

        let now = Utc::now();
        let mut sessions = Vec::new();

        // Test CDN sessions with reverse DNS patterns - these should be SKIPPED
        // Reverse DNS patterns are unreliable for CDNs as they show infrastructure names
        // Using actual CDN provider names from CDN_PROVIDERS
        // IMPORTANT: Each IP must be unique across all test sessions in this test
        let reverse_dns_patterns = vec![
            // Fastly serves GitHub CDN
            (
                "cdn-185-199-111-133.github.com",
                "FASTLY",
                "185.199.111.133",
            ),
            // Cloudflare with a reverse pattern (different IP from cloudflare_unresolved)
            (
                "cdn-104-16-100-1.cloudflare.com",
                "CLOUDFLARE",
                "104.16.100.1",
            ),
            // Google Cloud reverse DNS pattern
            (
                "51.241.186.35.bc.googleusercontent.com",
                "Google Cloud",
                "35.186.241.51",
            ),
            // AWS EC2 reverse DNS pattern
            (
                "ec2-54-171-230-55.eu-west-1.compute.amazonaws.com",
                "Amazon Technologies Inc.",
                "54.171.230.55",
            ),
            // Azure reverse DNS pattern
            (
                "lb-20-150-82-228-azure.microsoft.com",
                "Microsoft Azure",
                "20.150.82.228",
            ),
        ];

        // Five networks: an entry is keyed on the number, whatever the owner.
        for (number, (domain, owner, ip_str)) in (64501..).zip(&reverse_dns_patterns) {
            let ip: IpAddr = ip_str.parse().unwrap();
            sessions.push(SessionInfo {
                session: Session {
                    protocol: Protocol::TCP,
                    src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                    src_port: 50000,
                    dst_ip: ip,
                    dst_port: 443,
                },
                status: SessionStatus::default(),
                stats: SessionStats::new(now),
                is_local_src: true,
                is_local_dst: false,
                is_self_src: false,
                is_self_dst: false,
                src_domain: None,
                dst_domain: Some(domain.to_string()),
                dst_service: Some("https".to_string()),
                l7: None,
                src_asn: None,
                dst_asn: Some(Record {
                    as_number: number,
                    owner: owner.to_string(),
                    country: "US".to_string(),
                }),
                is_whitelisted: WhitelistState::Unknown,
                criticality: String::new(),
                dismissed: false,
                whitelist_reason: None,
                src_domain_type: DomainResolutionType::None,
                dst_domain_type: DomainResolutionType::Reverse, // Reverse DNS
                dst_name_confirmation: Default::default(),
                uid: Uuid::new_v4().to_string(),
                last_modified: now,
            });
        }

        // Add CDN session with unresolved domain - should be INCLUDED (supports non-eBPF environments)
        sessions.push(SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50001,
                dst_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 0, 1)), // Cloudflare IP
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("Unknown".to_string()), // Unresolved
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 13335,
                owner: "CLOUDFLARE".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None, // No resolution type
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        });

        // Add CDN session with resolved domain (Forward DNS) - should be INCLUDED
        sessions.push(SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50002,
                dst_ip: IpAddr::V4(Ipv4Addr::new(185, 199, 108, 133)),
                dst_port: 443,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("gist.githubusercontent.com".to_string()), // Forward DNS resolved
            dst_service: Some("https".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: Some(Record {
                as_number: 54113,
                owner: "FASTLY".to_string(),
                country: "US".to_string(),
            }),
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::Forward, // Forward DNS
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        });

        let whitelist = Whitelists::new_from_sessions(&sessions);
        let whitelist_json = WhitelistsJSON::from(whitelist);

        // Address-derived reverse names are no names: each of the 5 reverse
        // pattern sessions (5 shared-infrastructure owners) and the unresolved
        // Cloudflare session become a network entry for unnamed sessions, and
        // the forward-resolved gist session a domain entry. No address of any
        // of them is learned.
        assert_eq!(
            whitelist_json.whitelists.len(),
            1,
            "Should have one whitelist"
        );
        let endpoints = &whitelist_json.whitelists[0].endpoints;
        assert_eq!(endpoints.len(), 7, "{:#?}", endpoints);

        assert!(
            endpoints.iter().any(
                |ep| ep.domain == Some("gist.githubusercontent.com".to_string()) && ep.ip.is_none()
            ),
            "Forward DNS resolved CDN session should be learned by name"
        );
        assert_eq!(
            endpoints
                .iter()
                .filter(|ep| ep.unresolved_only == Some(true) && ep.domain.is_none())
                .count(),
            6,
            "unnamed shared-infrastructure sessions are learned by network, unnamed only"
        );
        for (domain, _, ip_str) in &reverse_dns_patterns {
            assert!(
                !endpoints
                    .iter()
                    .any(|ep| ep.ip == Some(ip_str.to_string())
                        || ep.domain.as_deref() == Some(domain)),
                "reverse DNS pattern session {} ({}) must not be learned by name or address",
                ip_str,
                domain
            );
        }
        assert!(!endpoints
            .iter()
            .any(|ep| ep.ip == Some("104.16.0.1".to_string())));
    }

    /// Test that sessions without ASN info are not skipped (backwards compatibility)
    #[test]
    fn test_no_asn_backwards_compatibility() {
        use crate::sessions::{
            Protocol, Session, SessionInfo, SessionStats, SessionStatus, WhitelistState,
        };
        use chrono::Utc;
        use uuid::Uuid;

        let now = Utc::now();

        // Session with unresolved domain but no ASN info - should be included (backwards compatibility)
        let session_no_asn = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
                src_port: 50000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                dst_port: 8080,
            },
            status: SessionStatus::default(),
            stats: SessionStats::new(now),
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("Resolving".to_string()), // Unresolved
            dst_service: Some("http".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: None, // No ASN info - should not be skipped
            is_whitelisted: WhitelistState::Unknown,
            criticality: String::new(),
            dismissed: false,
            whitelist_reason: None,
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::None,
            dst_name_confirmation: Default::default(),
            uid: Uuid::new_v4().to_string(),
            last_modified: now,
        };

        let sessions = vec![session_no_asn];
        let whitelist = Whitelists::new_from_sessions(&sessions);
        let whitelist_json = WhitelistsJSON::from(whitelist);

        // Should have 1 endpoint (IP-only, backwards compatibility)
        assert_eq!(
            whitelist_json.whitelists.len(),
            1,
            "Should have one whitelist"
        );
        let endpoints = &whitelist_json.whitelists[0].endpoints;
        assert_eq!(
            endpoints.len(),
            1,
            "Session without ASN info should be included for backwards compatibility"
        );
        assert!(
            endpoints.iter().any(|ep| ep.domain.is_none()
                && ep.ip == Some("10.0.0.1".to_string())
                && ep.port == Some(8080)),
            "Session without ASN should be included as IP-only endpoint"
        );
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    #[test]
    fn test_merge_custom_whitelists_basic() {
        // JSON A – one endpoint
        let json_a = r#"{
            "date":"May 1st 2025",
            "signature":null,
            "whitelists":[
              {"name":"custom_whitelist","extends":null,
               "endpoints":[{"domain":"a.com","port":80}]}
            ]
        }"#;

        // JSON B – another endpoint (plus duplicate of a.com:80 and new extends)
        let json_b = r#"{
            "date":"May 2nd 2025",
            "signature":null,
            "whitelists":[
              {"name":"custom_whitelist","extends":["builder"],
               "endpoints":[{"domain":"a.com","port":80},{"domain":"b.com","port":443}]}
            ]
        }"#;

        let merged = Whitelists::merge_custom_whitelists(json_a, json_b).expect("merge ok");
        let merged_json: WhitelistsJSON = serde_json::from_str(&merged).unwrap();
        assert_eq!(merged_json.whitelists.len(), 1);
        let info = &merged_json.whitelists[0];
        // extends should be from first (null) or second if first none – here first none so second preserved
        assert_eq!(info.extends.as_ref().unwrap(), &vec!["builder".to_string()]);
        // endpoints deduped – should be 2 unique entries
        assert_eq!(info.endpoints.len(), 2);
    }
}

#[cfg(test)]
#[path = "whitelists_review_hf_tests.rs"]
mod review_hf_tests;

#[cfg(test)]
#[path = "whitelists_replay_tests.rs"]
mod replay_tests;

#[cfg(test)]
#[path = "whitelists_builtin_tests.rs"]
mod builtin_tests;

#[cfg(test)]
#[path = "whitelists_match_basis_tests.rs"]
mod match_basis_tests;
