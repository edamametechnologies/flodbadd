# Flodbadd Whitelist System

## Overview

The Flodbadd whitelist system provides a flexible and powerful way to control network access through a hierarchical structure with clear matching priorities. This document explains how whitelists work, how to create them, and provides examples for common use cases.

## Whitelist Structure

### Basic Components

```rust
// Main whitelist container (from whitelists.rs)
pub struct Whitelists {
    pub date: String,                                    // Creation/update date
    pub signature: Option<String>,                       // Cryptographic signature for integrity
    pub whitelists: Arc<CustomDashMap<String, WhitelistInfo>>, // Named whitelist collection
}

// Individual whitelist definition
pub struct WhitelistInfo {
    pub name: String,                        // Unique identifier
    pub extends: Option<Vec<String>>,        // Parent whitelists to inherit from
    pub endpoints: Vec<WhitelistEndpoint>,   // List of allowed endpoints
}

// Network endpoint specification with comprehensive matching criteria
pub struct WhitelistEndpoint {
    pub domain: Option<String>,       // Single domain (wildcards supported)
    pub domains: Option<Vec<String>>, // List of domains (wildcards supported)
    pub ip: Option<String>,           // Single IP or CIDR
    pub port: Option<u16>,            // Single port
    pub protocol: Option<String>,     // Protocol (TCP, UDP, ICMP, etc.)
    pub as_number: Option<u32>,       // Autonomous System number
    pub as_country: Option<String>,   // Country code for the AS (case-insensitive); a label where as_number is given
    pub as_owner: Option<String>,     // AS owner name (case-insensitive); a label where as_number is given
    pub process: Option<String>,      // Process name (case-insensitive)
    pub description: Option<String>,  // Human-readable description for documentation
    pub ports: Option<Vec<PortSpec>>, // List of ports and/or ranges
    pub ips: Option<Vec<String>>,     // List of IP specs (IP, CIDR, or explicit range "start-end")
    pub unresolved_only: Option<bool>, // Match only sessions whose destination has no name
}

// Port specification supports a single port or an inclusive range
#[serde(untagged)]
pub enum PortSpec { Single(u16), Range { start: u16, end: u16 } }
```

### JSON Serialization Format

The system uses a flattened JSON structure for persistence and interchange:

```rust
// JSON representation for serialization
pub struct WhitelistsJSON {
    pub date: String,
    pub signature: Option<String>,
    pub whitelists: Vec<WhitelistInfo>,  // Flattened array format
}
```

## Whitelist Building and Inheritance

### Basic Whitelist Setup

Whitelists are defined in JSON format and can be loaded at runtime or embedded as defaults:

```json
{
  "date": "2024-01-01",
  "signature": "cryptographic-signature-here",
  "whitelists": [
    {
      "name": "basic_services",
      "endpoints": [
        {
          "domain": "api.example.com", 
          "port": 443, 
          "protocol": "TCP",
          "description": "Example API server HTTPS"
        },
        {
          "ip": "192.168.1.0/24",
          "port": 22,
          "protocol": "TCP",
          "description": "Internal SSH access"
        }
      ]
    }
  ]
}
```

### Advanced Inheritance System

The inheritance system supports complex hierarchical structures with circular dependency detection:

```json
{
  "date": "2024-01-01",
  "whitelists": [
    {
      "name": "base_infrastructure",
      "endpoints": [
        { "domain": "dns.google.com", "port": 53, "protocol": "UDP", "description": "Google DNS" },
        { "domain": "time.nist.gov", "port": 123, "protocol": "UDP", "description": "NTP servers" }
      ]
    },
    {
      "name": "corporate_services", 
      "extends": ["base_infrastructure"],
      "endpoints": [
        { "domain": "*.corp.example.com", "port": 443, "protocol": "TCP", "description": "Corporate services" }
      ]
    },
    {
      "name": "development_environment",
      "extends": ["corporate_services"],
      "endpoints": [
        { "ip": "10.0.0.0/8", "description": "Development network access" },
        { "domain": "*.dev.example.com", "protocol": "TCP", "description": "Development services" }
      ]
    }
  ]
}
```

### Inheritance Resolution Algorithm

The system implements depth-first inheritance resolution with cycle detection.
A whitelist already visited is skipped: a cycle terminates without an error,
and a parent reached through two children contributes its endpoints once. A
name that is not defined is an error.

```rust
fn get_all_endpoints(&self, whitelist_name: &str, visited: &mut HashSet<String>) -> Result<Vec<WhitelistEndpoint>> {
    visited.insert(whitelist_name.to_string());

    let info = self.whitelists.get(whitelist_name)
        .ok_or_else(|| anyhow!("Whitelist not found: {}", whitelist_name))?;
    let mut all_endpoints = info.endpoints.clone();
    let extends = info.extends.clone();
    drop(info);

    // Recursively collect from the parent whitelists not visited yet
    if let Some(extends) = extends {
        for parent in extends {
            if !visited.contains(&parent) {
                visited.insert(parent.clone());
                all_endpoints.extend(self.get_all_endpoints(&parent, visited)?);
            }
        }
    }
    Ok(all_endpoints)
}
```

## Matching

`endpoint_matches_with_reason` decides whether one session matches one
endpoint. A session conforms when it matches any endpoint of the whitelist
(with its `extends` chain); an undefined whitelist, or one without endpoints,
conforms nothing.

1. **Gates**: protocol, port (`port`/`ports`) and process must match when the
   endpoint sets them.
2. **Named or not**: a session's destination has an identifying name when it
   has a forward DNS answer or a TLS SNI name. The resolver's placeholders
   (`Unknown`, `Resolving`) and reverse-DNS names built from the address
   (`cdn-185-199-110-133.github.com`, see `dns_patterns::is_reverse_dns_pattern`)
   are not names (`is_identifying_domain`).
3. **Domain first**: an endpoint with `domain`/`domains` matches a named
   session only by name. Its `ip`/`ips` stand in only for sessions without a
   name.
4. **Addresses**: an endpoint with addresses and no domain matches by
   address, except a named destination on shared infrastructure (an AS owner
   that is a CDN or a cloud front end, `is_shared_infrastructure`; the
   owner keywords and numbers are published data, see
   [Shared infrastructure owners](#shared-infrastructure-owners)): many sites
   answer on those addresses, so only a domain entry identifies one of them.
5. **Networks**: an endpoint with neither domain nor address matches on its
   AS number. Where it gives a number, `as_owner` and `as_country` are labels
   and decide nothing: they are the wording of the address table the entry was
   written from, which changes while the network stays the same. An endpoint
   without a number matches on `as_owner` and `as_country`: the owner as the
   table writes it now ("HANDLE - Organization"), its handle alone, or an
   earlier wording ("HANDLE Organization").
6. **`unresolved_only: true`** restricts an endpoint to sessions without a
   name. For such an endpoint, a name the destination got only from a
   reverse lookup of its address (`DomainResolutionType::Reverse`) is no
   name: the lookup is answered after the connection opened, and the session
   would otherwise conform before the answer and not after. An observed DNS
   answer or the session's own ClientHello makes the name count again
   (`SessionInfo::record_resolved_names`). The resolver's copy of an observed
   DNS answer keeps that source, and a reverse lookup that completes later
   does not replace it (`FlodbaddResolver::get_resolved_name`); on the
   session, a reverse-lookup name never replaces a name from a DNS answer or
   a ClientHello, whatever the resolver answers later. Every other
   endpoint reads a reverse-lookup name as a name.

Evaluation covers egress sessions only (`is_egress_session`).

`Whitelists::match_session_with_entry` returns `match_session`'s decision with
the entry the session matched: its position (the whitelist's own `endpoints`
first, then those it inherits; the first entry that matches) and what
identified the session in it.

`Whitelists::match_session_with_basis` returns `match_session`'s decision
with what identified the session in the endpoint it matched (`MatchBasis`):
`Name` for a named destination matched by a domain endpoint, `Address` for a
match by the endpoint's addresses, `Network` otherwise. `NameMatchCounts`
counts the sessions matched by name by how their destination name was
measured (`SessionInfo::dst_name_confirmation`, see
[ARCHITECTURE.md](ARCHITECTURE.md#destination-names)): answered, reverse
confirmed, refuted (no such name, no records, other addresses only), not
this name, unobserved, unmeasured. An entry restricted to destinations
without a name reads a name from a reverse lookup alone as no name, for the
basis as for the decision. Neither changes a decision.

## Session-based Whitelist Generation

### Automatic Whitelist Creation from Traffic

`Whitelists::new_from_sessions` learns one entry per distinct destination,
the way matching reads it:

- a named destination becomes a domain entry; its address is kept as the
  stand-in for unnamed sessions, except on shared infrastructure, where an
  address identifies nothing and is not learned;
- an unnamed destination on shared infrastructure (a connection opened before
  the capture started, for instance) becomes an entry for its AS with
  `unresolved_only: true`;
- any other unnamed destination becomes an address entry.

Factorizing merges the entries that allow the same names (their ports and
addresses united) and, among entries without names, those of one network or
one address. An entry without names that holds no address (it allows every
address of its network, or every address) is never merged with entries that
hold addresses: the merged entry would allow only those addresses.

`Whitelists::augment_with_sessions` learns on top of a given whitelist: the
sessions that do not conform to it become entries, the given entries are kept
as they are, and the result is factorized and its host families folded (below).
It reports the entries that allow something new. With host ownership facts it
reads the given whitelist under them first: a learned family they would not
form is dropped before the sessions are matched (below), and what is new is
read against the whitelist after that drop.

`WhitelistsJSON::compare_whitelist` compares on what entries allow: domains
(or addresses and network for entries without a domain), ports, protocol and
process. A new address on a known domain, or a new description, is not a
change, nor is an entry whose names a family pattern of an old entry (written
or learned) already matches with the same ports, protocol, process and
`unresolved_only` (`WhitelistsJSON::entries_not_in` reads entries the same
way). Names, protocol and process ignore ASCII case only, as the matcher
compares them.

### Learned host families

Some services answer under a name that changes from one connection to the
next (a numbered storage account, a per-region or per-role front end). An
entry per name keeps a learned whitelist from settling: every run meets a
name it has not seen. `Whitelists::fold_host_families` folds such names into
one entry. The learning paths call it after factorizing:
`FlodbaddCapture::create_custom_whitelists_with_options`,
`FlodbaddCapture::augment_custom_whitelists_with_ownership` and
`Whitelists::augment_with_sessions`. Loading a whitelist
(`set_custom_whitelists`) never folds: a list is enforced as written.

- **Candidates.** Only entries the learner wrote and that name one plain host:
  a `description` starting with `Learned from ` (`LEARNED_ENTRY_DESCRIPTION_PREFIX`)
  or a family the learner wrote (`Learned family `,
  `LEARNED_FAMILY_DESCRIPTION_PREFIX`), no `domains` list, no `process`, no
  `unresolved_only`, a name of at least two labels of letters, digits, `-` and
  `_`. A pattern, an address, an entry bound to a process and any entry whose
  description was written or edited by a person stay as they are; when
  factorizing merges an entry a person wrote with a learned one, the person's
  description is kept, none included. The learner tells its entries apart by
  their description only: an entry a person copied from a learned list, or a
  learned entry whose name a person edited, keeps the learned description and
  folds. `FlodbaddCapture::augment_custom_whitelists*` drops `process` from
  the learned entries of the loaded list (process labels from sessions are not
  reliable for whitelists) and keeps it in an entry a person wrote.
  `Whitelists::augment_with_sessions` keeps every process binding.
- **Members.** Candidates with the same protocol and ports, the same number of
  labels, differing in exactly one label. AS fields are not compared: matching
  a named session reads its name only. A family needs at least two names, at
  least one of them a plain learned name: two families never merge, and a
  family never widens, without a name it does not match yet.
- **Who owns the varying label** decides the form, from a `HostOwnership`
  the caller passes (built from two lists: shared-hosting suffixes, and the
  second-level labels that make a registrable domain three labels long under a
  two-letter top-level label):
  - in the public suffix or the registrable domain: no family. Outside a
    listed shared-hosting suffix, under a two-letter top-level label the last
    three labels never vary, as without a policy: the lists name the
    second-level labels they know, and a label they do not list (`ne.jp`,
    `or.kr`) is not read as one owner's;
  - in or left of the label directly below a shared-hosting suffix: the
    label may vary by its digits only, as one run of 1 to N digits, N the
    longest run observed (`<digits:1-N>`); it grows only when a longer run is
    observed;
  - otherwise, below one registrable domain: the label may vary between the
    members' longest common prefix and suffix within that label (`<chars>`).
  The fixed part of the label is at least `MIN_FAMILY_FIXED_CHARS` (4)
  characters, and the varying part is never empty. The form is read from the
  members' labels and then from the pattern they would make, a pattern label
  standing for every label it can match: a family is formed only when both
  allow it, the rule that reads families already learned (below), so folding a
  fold's output again changes nothing.
- **Without a policy** (`None`, a list that is empty, or a list holding an
  entry that is not a lowercase host name or label: an entry skipped would
  widen what folds): digit families only,
  never in the last two labels (three under a two-letter top-level label).
  Lists refused that are not both empty are logged once per distinct content,
  with the list and its entry count, never its entries.
- **Families already learned** are read again under the policy in force: a
  learned family it would not form (no family at its label, or `<chars>`
  where only digits may vary) is dropped
  (`Whitelists::drop_disallowed_families`). Both augments,
  `Whitelists::augment_with_sessions` and
  `FlodbaddCapture::augment_custom_whitelists*`, drop it before matching the
  sessions, in one shared step, so the names of it the run meets do not
  conform and are learned again under the policy, in the same run, and
  reported as new (in `added`, and in the capture's percentage of changes,
  which is read against the loaded list as the policy reads it). A dropped
  family whose names the run does not meet is only removed: nothing is
  reported new for it, so a caller that counts runs without change compares
  the endpoints it stored with the result. A family a person wrote is kept,
  and without a policy no family is dropped. A list that is only enforced is
  never augmented: a narrower policy reaches it when it is learned again. The
  capture's augment matches every egress session the capture holds, those its
  own evaluation has not reached yet included, not only the live list's
  exceptions, against the whitelist it enforces; none while it enforces none
  (an empty name with the built-in lists loaded). It copies the egress
  sessions first and matches the copies, as the evaluation does, so no part
  of the session map stays locked while they are matched. Its result keeps
  every entry of the loaded `custom_whitelist` that differs in what it allows
  (the deduplication of `Whitelists::merge_custom_whitelists`: entries a person
  wrote with other names, addresses or ports are all kept) and, when the
  loaded list is a custom one, its other whitelists as they are, so a parent
  `custom_whitelist` extends is still defined; the percentage of changes
  counts the entries of `custom_whitelist` only.
- **The family entry** keeps the members' ports and protocol, the union of
  their stand-in addresses, the AS fields they all agree on, and a description
  naming the pattern and its member count (`Learned family <pattern> from <n>
  names`), plus, for a digit family, the shared-hosting suffix or that host
  ownership was not measured.

### Family pattern forms

Two forms, distinct from `*`, each standing for part of one label and never
for a dot:

- `<digits:1-N>`: 1 to N ASCII digits (N from 1 to 63, written without a
  leading zero): `store<digits:1-2>.blob.core.windows.net` matches
  `store7.blob.core.windows.net` and `store42...`, not `store123...` or
  `storex...`;
- `<chars>`: one or more ASCII letters, digits, `-` or `_` of the same
  label (what a learned label holds): `node-<chars>.example.com` matches
  `node-a1.example.com`, not `node-.example.com`, `node-a.b.example.com` or
  `node-a b.example.com`.

A pattern holds at most one of them, and no `*` beside it; a pattern with
any other `<` or `>` matches nothing. Releases before these forms compare
such a pattern as a plain name, so only a name equal to the pattern string
itself matches it there (the learner never folds such a name).

### Loading a custom whitelist

`set_custom_whitelists` checks the JSON first (`parse_custom_whitelists`):
it must parse (unknown fields are refused), define `custom_whitelist`, and
resolve every `extends` within the JSON. A JSON that fails the check is
refused and the whitelists in force stay. `FlodbaddCapture::set_whitelist`
with a name that is not defined still enforces it (every egress session is
non-conforming) and returns an error.

### Whitelist Merging and Composition

Support for merging multiple whitelist sources:

```rust
impl Whitelists {
    pub fn merge_custom_whitelists(json_a: &str, json_b: &str) -> Result<String> { /* see code */ }
}
```

Whitelists with the same `name` have their endpoints concatenated and
deduplicated: two endpoints are the same when their domains, addresses, ports,
protocol, AS fields, process and `unresolved_only` are equal (the description
is not compared). `extends` comes from the first input that sets it, and
`date` and `signature` are kept from the first JSON.

## Pattern Matching Implementation

### Enhanced Domain Matching

The domain matching system supports sophisticated wildcard patterns:

```rust
fn domain_matches(session_domain: Option<&str>, endpoint_domain: &Option<String>) -> bool {
    match endpoint_domain {
        Some(pattern) => session_domain
            .map(|d| single_domain_matches(d, pattern))
            .unwrap_or(false),
        None => true, // no pattern: no constraint
    }
}

fn single_domain_matches(session_domain: &str, pattern: &str) -> bool {
    // ASCII case only: other characters are compared as written
    let domain = session_domain.to_ascii_lowercase();
    let pattern = pattern.to_ascii_lowercase();

    // Learned host family forms (`<digits:1-N>`, `<chars>`), see above
    if pattern.contains(['<', '>']) {
        return family_pattern_matches(&domain, &pattern);
    }

    if pattern.contains('*') {
        // Prefix wildcard: *.example.com
        if pattern.starts_with("*.") {
            let suffix = &pattern[2..];
            if domain == suffix {
                return false;
            }
            return domain.ends_with(suffix)
                && domain.len() > suffix.len()
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.';
        }
        // Suffix wildcard: example.*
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
        // Middle wildcard: api.*.example.com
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
```

An endpoint's `domains` list matches when any of its patterns does
(`domains_match`); when `domains` is set, the single `domain` is not consulted.

### CIDR, IP List and IP Range Matching

Comprehensive IP address and CIDR range matching:

```rust
fn ip_matches_any(session_ip: Option<&str>, endpoint_ip: &Option<String>, endpoint_ips: &Option<Vec<String>>) -> bool { /* see code */ }
```

## Integration with Session Analysis

### Real-time Whitelist Evaluation (Egress-only)

The system integrates tightly with the session analysis pipeline:

```rust
pub async fn recompute_whitelist_for_sessions(
    whitelist_name_arc: &Arc<CustomRwLock<String>>,
    sessions: &Arc<CustomDashMap<Session, SessionInfo>>,
    whitelist_exceptions: &Arc<CustomRwLock<Vec<Session>>>,
    whitelist_conformance: &Arc<AtomicBool>,
    last_exception_time: &Arc<CustomRwLock<DateTime<Utc>>>,
) { /* see code */ }
```

Each pass:

1. Returns at once when no whitelist name is set and no custom whitelist is
   loaded.
2. Selects the sessions to evaluate: every session after the whitelist model
   changed (update, custom load, reset), otherwise the sessions modified since
   the previous pass or still in the `Unknown` state, plus the current
   exceptions.
3. Evaluates snapshots of them without holding locks. A session that is not
   egress (`is_egress_session`) is marked conforming and leaves the
   exceptions; an egress session goes through `is_session_in_whitelist`.
4. Writes `is_whitelisted` (`Conforming` or `NonConforming`) and
   `whitelist_reason` back, moving `last_modified` only when one of them
   changed.
5. Replaces the exception list and sets the conformance flag: `false` while
   an exception remains (`last_exception_time` moves to now), `true`
   otherwise.

## Cloud Model Integration

### Dynamic Updates and Versioning

The whitelist system supports dynamic updates with cryptographic verification:

```rust
impl CloudSignature for Whitelists {
    fn get_signature(&self) -> String {
        self.signature.clone().unwrap_or_default()
    }
    
    fn set_signature(&mut self, signature: String) {
        self.signature = Some(signature);
    }
}

// Condensed: logging and the revision counter are left out
pub async fn update(branch: &str, force: bool) -> Result<UpdateStatus> {
    let status = LISTS.update(branch, force, |data| {
        let whitelist_info_json: WhitelistsJSON = serde_json::from_str(data)
            .with_context(|| "Failed to parse JSON data")?;
        Ok(Whitelists::new_from_json(whitelist_info_json))
    }).await?;

    // The flattened endpoints are stale and every session is evaluated again
    ENDPOINT_CACHE.clear();
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    Ok(status)
}

pub async fn set_custom_whitelists(whitelist_json: &str) -> Result<(), anyhow::Error> {
    // An empty string resets to the built-in lists
    if whitelist_json.is_empty() {
        LISTS.reset_to_default().await;
        ENDPOINT_CACHE.clear();
        NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
        return Ok(());
    }

    // All or nothing: a JSON that fails the check leaves the current whitelists in place
    let mut whitelist_data = parse_custom_whitelists(whitelist_json)
        .map_err(|e| anyhow!("Refusing custom whitelist JSON: {:#}", e))?;

    // Each whitelist is factorized before loading
    whitelist_data.whitelists = whitelist_data.whitelists.into_iter()
        .map(|info| Whitelists::factorize_whitelist(&info))
        .collect();

    LISTS.set_custom_data(Whitelists::new_from_json(whitelist_data)).await;
    ENDPOINT_CACHE.clear();
    NEED_FULL_RECOMPUTE_WHITELIST.store(true, Ordering::SeqCst);
    Ok(())
}
```

While a custom whitelist is loaded, `update` is skipped unless forced
(`UpdateStatus::SkippedCustom`).

### Shared infrastructure owners

The AS owner keywords that mark shared infrastructure (matching rule 4, and
the learner's choice not to keep an address there) are a published model of
their own, `shared-infrastructure-db.json`, with its embedded snapshot in
`shared_infrastructure_db.rs` (`SharedInfrastructureJSON`,
`shared_infrastructure_owners`):

- The list in force is the one the model holds, from the model's start: the
  first reader of the keywords starts the model, which starts from its
  verified kept copy when the process keeps one that passes its checks, and
  puts that list in force at once, before any update attempt.
- `update_shared_infrastructure` fetches it. The capture's hourly model
  refresh calls it whatever whitelist is loaded, a custom one included: the
  keywords say which owners are shared, not what a list allows. A change of
  the list re-evaluates every session (`NEED_FULL_RECOMPUTE_WHITELIST`) and
  moves `WHITELIST_REVISION`. Two refreshes on two threads never leave an
  older list in force: one replaces the list in force only if nothing
  replaced it since it began, and otherwise reads the model again.
- The list is read strictly (`shared_infrastructure_from_published_json`):
  each entry is a non-empty lowercase printable ASCII keyword without leading
  or trailing spaces, and the list is not empty. A file with one entry that
  is not, or without one of its fields, is refused whole and the list in
  force stays. Skipping an entry would treat that provider's addresses as
  identifying a destination.
- A keyword is looked for in the name of the network, not in the
  organization behind it ("HANDLE - Organization": the handle).
  `shared_infrastructure_networks` lists by AS number the shared networks
  whose name holds none of the keywords.
- The keywords are not a field of `whitelists-db.json`: `WhitelistsJSON`
  refuses unknown fields, and so does every released build, which would then
  refuse the whole whitelist file.

## Usage Examples

### Capture Integration

```rust
use flodbadd::capture::FlodbaddCapture;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let capture = FlodbaddCapture::new();
    
    // Set a predefined whitelist (a name that is not defined returns an error)
    capture.set_whitelist("github").await?;
    
    // Or create a custom whitelist from current traffic
    let custom_whitelist = capture.create_custom_whitelists().await?;
    capture.set_custom_whitelists(&custom_whitelist).await;
    
    // Check conformance
    let is_conformant = capture.get_whitelist_conformance().await;
    if !is_conformant {
        let exceptions = capture.get_whitelist_exceptions(false).await;
        println!("Non-conforming sessions: {}", exceptions.len());
    }
    
    Ok(())
}
```

### Testing and Validation

```rust
#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_whitelist_inheritance() {
        let json = r#"{
            "date": "2024-01-01",
            "whitelists": [
                {
                    "name": "base",
                    "endpoints": [{"domain": "api.example.com", "port": 443, "protocol": "TCP"}]
                },
                {
                    "name": "extended",
                    "extends": ["base"],
                    "endpoints": [{"domain": "cdn.example.com", "port": 443, "protocol": "TCP"}]
                }
            ]
        }"#;
        
        let whitelists = Whitelists::new_from_json(serde_json::from_str(json).unwrap());
        let endpoints = whitelists.get_all_endpoints("extended", &mut HashSet::new()).unwrap();
        
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().any(|e| e.domain == Some("api.example.com".to_string())));
        assert!(endpoints.iter().any(|e| e.domain == Some("cdn.example.com".to_string())));
    }
}
```

## Performance Considerations

### Caching and Optimization

- **Endpoint Resolution Caching**: Inheritance chains are flattened once per whitelist name and cached to avoid repeated computation
- **Single-flight Flattening**: Concurrent evaluations of a whitelist that is not cached yet wait for one flattening instead of repeating it
- **Concurrent Access**: CustomDashMap provides sharded concurrent access for high-throughput scenarios; sessions are evaluated on snapshots, without holding its locks

### Memory Management

- **Lazy Flattening**: Every whitelist of the model is loaded; an `extends` chain is flattened the first time its whitelist is evaluated
- **Cache Invalidation**: The endpoint cache is cleared when the model changes (update, custom load, reset), not on a timer
- **Incremental Updates**: Between model changes only modified sessions and the current exceptions are re-evaluated; a model change triggers a full pass

## Security Considerations

### Cryptographic Verification

- **Signature Validation**: All distributed whitelists must be cryptographically signed
- **Integrity Checking**: JSON structure is validated against schema before loading
- **Version Control**: Whitelist updates include version tracking and rollback capability

### Privilege Separation

- **Read-only Operation**: Whitelist matching operates in read-only mode during evaluation
- **Atomic Updates**: Whitelist changes are applied atomically to prevent inconsistent states
- **Audit Logging**: All whitelist changes and violations are logged for security auditing

## Best Practices

### Design Guidelines

1. **Principle of Least Privilege**: Start with restrictive rules and add exceptions as needed
2. **Clear Documentation**: Always include meaningful descriptions for endpoints
3. **Hierarchical Structure**: Use inheritance to avoid duplication and maintain consistency
4. **Regular Auditing**: Periodically review and update whitelist rules
5. **Testing**: Validate whitelist changes in development environments before production

### Common Patterns

```json
{
  "name": "secure_corporate_whitelist",
  "extends": ["base_infrastructure"],
  "endpoints": [
    {
      "domain": "*.internal.corp.com",
      "protocol": "TCP",
      "description": "Internal corporate services"
    },
    {
      "as_number": 15169,
      "as_country": "US", 
      "protocol": "TCP",
      "port": 443,
      "description": "Google services (ASN-based)"
    },
    {
      "ip": "10.0.0.0/8",
      "description": "Internal network access"
    }
  ]
}
```

## Troubleshooting

### Common Issues

1. **Inheritance**: Check that every whitelist named in `extends` is defined: an undefined parent makes the whitelist impossible to evaluate, and every egress session is then non-conforming. A cycle in `extends` chains is tolerated
2. **Pattern Syntax**: Verify wildcard patterns follow supported formats
3. **Case Sensitivity**: Remember that protocols, countries, and owners are case-insensitive
   - Name a network by `as_number`: an entry with `as_owner` alone depends on the wording of the address table
4. **CIDR Notation**: Ensure IP ranges use valid CIDR format

### Debug Tools

```rust
// Enable detailed logging
RUST_LOG=flodbadd::whitelists=debug cargo run

// Test specific patterns
let result = domain_matches(Some("api.example.com"), &Some("*.example.com".to_string()));
println!("Match result: {}", result);
```

## API Reference

### Core Functions

- `is_session_in_whitelist()` - Main matching function
- `match_session()` / `match_session_with_basis()` / `match_session_with_entry()` - Evaluate one session against a named whitelist of a model (with the match basis, `MatchBasis`, or the entry it matched, `EntryMatch`)
- `new_from_sessions()` - Generate whitelist from traffic
- `augment_with_sessions()` - Learn on top of a given whitelist
- `fold_host_families()` - Fold learned rotating host names into families (`HostOwnership`)
- `merge_custom_whitelists()` - Combine multiple whitelists
- `get_all_endpoints()` - Resolve inheritance chain

### Configuration

- `set_custom_whitelists()` - Load custom whitelist
- `reset_to_default()` - Revert to embedded defaults
- `update()` - Fetch updates from cloud source
- `update_shared_infrastructure()` - Fetch the shared-infrastructure owner keywords
- `shared_infrastructure_owners()` - The owner keywords in force

---

*For more information, see the [Flodbadd README](README.md).*