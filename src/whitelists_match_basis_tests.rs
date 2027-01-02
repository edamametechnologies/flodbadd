// The match basis and the destination-name measurement leave the matcher's
// decisions as they were: `previous_match_endpoints` and
// `previous_endpoint_matches_fields` are `match_endpoints` and
// `endpoint_matches_fields` as they were before the basis (with the
// reverse-lookup name source), copied verbatim from `whitelists.rs` at
// flodbadd 1489755 (unchanged at 3ff06f5), and every decision and
// reason is compared with them, over sessions named from each source. The
// basis is checked against the entry that matched, its name read as that
// matcher reads it. A change to the matcher in `whitelists.rs` is copied
// here in the same change, with the commit named. A child of `whitelists`.

use super::*;
use crate::asn_db::Record;
use crate::sessions::{DomainResolutionType, Protocol, Session, SessionL7};
use std::net::Ipv4Addr;

fn previous_match_endpoints(
    whitelist_name: &str,
    endpoints: &[WhitelistEndpoint],
    fields: &SessionFields,
) -> (bool, Option<String>) {
    if endpoints.is_empty() {
        return (
            false,
            Some(format!(
                "Whitelist '{}' contains no endpoints",
                whitelist_name
            )),
        );
    }
    for endpoint in endpoints {
        let (matches, _reason) = previous_endpoint_matches_fields(fields, endpoint);
        if matches {
            return (true, None);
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
    )
}

fn previous_endpoint_matches_fields(
    fields: &SessionFields,
    endpoint: &WhitelistEndpoint,
) -> (bool, Option<String>) {
    let domain = if fields.domain_from_reverse_lookup && endpoint.is_unresolved_only() {
        None
    } else {
        fields.domain
    };
    endpoint_matches_with_reason(
        domain,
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

/// The basis of the first endpoint of `name` the previous matcher matches,
/// with the name as that endpoint reads it (none for an entry restricted to
/// destinations without a name when the name came from a reverse lookup
/// alone), and whether the name was read so.
fn expected_basis(
    model: &Whitelists,
    name: &str,
    session: &SessionInfo,
) -> Option<(MatchBasis, bool)> {
    let endpoints = model.get_all_endpoints(name, &mut HashSet::new()).ok()?;
    let fields = SessionFields::of(session);
    let endpoint = endpoints
        .iter()
        .find(|endpoint| previous_endpoint_matches_fields(&fields, endpoint).0)?;
    let read_as_unnamed = session.dst_domain_type == DomainResolutionType::Reverse
        && endpoint.unresolved_only == Some(true);
    let domain = if read_as_unnamed {
        None
    } else {
        session.dst_domain.as_deref()
    };
    let has_domains = endpoint.domain.is_some()
        || endpoint
            .domains
            .as_ref()
            .map_or(false, |domains| !domains.is_empty());
    let has_ips =
        endpoint.ip.is_some() || endpoint.ips.as_ref().map_or(false, |ips| !ips.is_empty());
    let basis = if has_domains && is_identifying_domain(domain) {
        MatchBasis::Name
    } else if has_domains || has_ips {
        MatchBasis::Address
    } else {
        MatchBasis::Network
    };
    Some((basis, read_as_unnamed))
}

/// The position of the first endpoint of `name` the previous matcher matches.
fn expected_index(model: &Whitelists, name: &str, session: &SessionInfo) -> Option<usize> {
    let endpoints = model.get_all_endpoints(name, &mut HashSet::new()).ok()?;
    let fields = SessionFields::of(session);
    endpoints
        .iter()
        .position(|endpoint| previous_endpoint_matches_fields(&fields, endpoint).0)
}

/// `Whitelists::match_session` as it was before the basis.
fn previous_match_session(
    model: &Whitelists,
    name: &str,
    session: &SessionInfo,
) -> (bool, Option<String>) {
    let endpoints = match model.get_all_endpoints(name, &mut HashSet::new()) {
        Ok(endpoints) => endpoints,
        Err(e) => {
            return (
                false,
                Some(format!("Whitelist '{}' cannot be evaluated: {}", name, e)),
            )
        }
    };
    previous_match_endpoints(name, &endpoints, &SessionFields::of(session))
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() as usize) % items.len()]
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

const NAMES: &[&str] = &[
    "api.example.com",
    "API.Example.com.",
    "cdn.example.com",
    "x.cdn.example.com",
    "gist.githubusercontent.com",
    "raw.githubusercontent.com",
    "cdn-185-199-110-133.github.com",
    "ec2-3-5-7-9.compute-1.amazonaws.com",
    "Unknown",
    "Resolving",
    "",
    "  ",
    "other.example",
    "lb-140-82-112-5-iad.github.com",
];
const PATTERNS: &[&str] = &[
    "api.example.com",
    "*.example.com",
    "*.cdn.example.com",
    "*.githubusercontent.com",
    "gist.githubusercontent.com",
    "*.github.com",
    "other.example",
    "*",
];
const IPS: &[&str] = &[
    "203.0.113.5",
    "203.0.113.0/24",
    "198.51.100.10",
    "140.82.112.0/20",
    "185.199.110.133",
];
const SESSION_IPS: &[[u8; 4]] = &[
    [203, 0, 113, 5],
    [203, 0, 113, 99],
    [198, 51, 100, 10],
    [140, 82, 112, 5],
    [185, 199, 110, 133],
    [192, 0, 2, 1],
];
const OWNERS: &[&str] = &[
    "FASTLY",
    "GITHUB",
    "AMAZON-02",
    "EXAMPLE-HOSTING",
    "Cloudflare, Inc.",
];
const PROCESSES: &[&str] = &["curl", "git", "node", "cargo"];
const ALL_CONFIRMATIONS: [NameConfirmation; 9] = NameConfirmation::ALL;
const SOURCES: &[DomainResolutionType] = &[
    DomainResolutionType::Forward,
    DomainResolutionType::SNI,
    DomainResolutionType::Reverse,
    DomainResolutionType::None,
];

fn random_endpoint(rng: &mut Lcg) -> WhitelistEndpoint {
    let mut e = WhitelistEndpoint {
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
    };
    if rng.chance(40) {
        e.domain = Some(rng.pick(PATTERNS).to_string());
    }
    if rng.chance(15) {
        e.domains = Some(vec![
            rng.pick(PATTERNS).to_string(),
            rng.pick(PATTERNS).to_string(),
        ]);
    }
    if rng.chance(35) {
        e.ip = Some(rng.pick(IPS).to_string());
    }
    if rng.chance(10) {
        e.ips = Some(vec![rng.pick(IPS).to_string()]);
    }
    if rng.chance(80) {
        e.port = Some(*rng.pick(&[443u16, 80, 22, 8443]));
    }
    if rng.chance(10) {
        e.ports = Some(vec![PortSpec::Range {
            start: 400,
            end: 500,
        }]);
    }
    if rng.chance(70) {
        e.protocol = Some(rng.pick(&["TCP", "UDP", "tcp"]).to_string());
    }
    if rng.chance(20) {
        e.as_number = Some(*rng.pick(&[54113u32, 36459, 16509, 64500]));
    }
    if rng.chance(10) {
        e.as_owner = Some(rng.pick(OWNERS).to_string());
    }
    if rng.chance(10) {
        e.as_country = Some(rng.pick(&["US", "FR"]).to_string());
    }
    if rng.chance(15) {
        e.process = Some(rng.pick(PROCESSES).to_string());
    }
    if rng.chance(15) {
        e.unresolved_only = Some(rng.chance(50));
    }
    e
}

fn random_session(rng: &mut Lcg) -> SessionInfo {
    let mut info = SessionInfo::default();
    let ip = rng.pick(SESSION_IPS);
    info.session = Session {
        protocol: if rng.chance(85) {
            Protocol::TCP
        } else {
            Protocol::UDP
        },
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        src_port: 50000 + (rng.next() % 1000) as u16,
        dst_ip: IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
        dst_port: *rng.pick(&[443u16, 80, 22, 8443, 450]),
    };
    if rng.chance(80) {
        info.dst_domain = Some(rng.pick(NAMES).to_string());
    }
    info.dst_domain_type = *rng.pick(SOURCES);
    if rng.chance(80) {
        info.dst_asn = Some(Record {
            as_number: *rng.pick(&[54113u32, 36459, 16509, 64500]),
            country: rng.pick(&["US", "FR"]).to_string(),
            owner: rng.pick(OWNERS).to_string(),
        });
    }
    if rng.chance(60) {
        let mut l7 = SessionL7::default();
        l7.process_name = rng.pick(PROCESSES).to_string();
        info.l7 = Some(l7);
    }
    info.dst_name_confirmation = *rng.pick(&ALL_CONFIRMATIONS);
    info
}

/// Random whitelists (with `extends`) and sessions named from each source:
/// `match_session` and `match_session_with_basis` give the previous
/// decision and reason for every pair, whatever the measurement, and the
/// basis is the matched entry's, set exactly when the session conforms.
#[test]
fn the_matcher_decides_as_before_on_random_inputs() {
    let mut rng = Lcg(0x5eed_4e43);
    let mut compared = 0usize;
    let mut conforming = 0usize;
    let mut by_name = 0usize;
    let mut read_as_unnamed = 0usize;
    let mut named_read_as_unnamed = 0usize;
    for round in 0..400 {
        let base: Vec<WhitelistEndpoint> = (0..(1 + rng.next() % 6))
            .map(|_| random_endpoint(&mut rng))
            .collect();
        let own: Vec<WhitelistEndpoint> = (0..(rng.next() % 6))
            .map(|_| random_endpoint(&mut rng))
            .collect();
        let json = WhitelistsJSON {
            date: "d".into(),
            signature: None,
            whitelists: vec![
                WhitelistInfo {
                    name: "base".into(),
                    extends: None,
                    endpoints: base,
                },
                WhitelistInfo {
                    name: "top".into(),
                    extends: if round % 3 == 0 {
                        None
                    } else {
                        Some(vec!["base".into()])
                    },
                    endpoints: own,
                },
            ],
        };
        let model = Whitelists::new_from_json(json);
        for _ in 0..60 {
            let session = random_session(&mut rng);
            for name in ["top", "base", "missing"] {
                let previous = previous_match_session(&model, name, &session);
                let now = model.match_session(name, &session);
                let (c, r, basis) = model.match_session_with_basis(name, &session);
                assert_eq!(now, previous, "{name} {session:?}");
                assert_eq!((c, r), previous, "{name} {session:?}");
                assert_eq!(basis.is_some(), c);
                let (_, _, entry) = model.match_session_with_entry(name, &session);
                assert_eq!(
                    entry.map(|entry| entry.index),
                    expected_index(&model, name, &session),
                    "{name} {session:?}"
                );
                let expected = expected_basis(&model, name, &session);
                assert_eq!(
                    basis,
                    expected.map(|(basis, _)| basis),
                    "{name} {session:?}"
                );
                if basis == Some(MatchBasis::Name) {
                    by_name += 1;
                    assert!(is_identifying_domain(session.dst_domain.as_deref()));
                }
                if let Some((basis, true)) = expected {
                    read_as_unnamed += 1;
                    if is_identifying_domain(session.dst_domain.as_deref())
                        && basis == MatchBasis::Address
                    {
                        named_read_as_unnamed += 1;
                    }
                }
                // The measurement does not enter the decision.
                for other in ALL_CONFIRMATIONS {
                    let mut s = session.clone();
                    s.dst_name_confirmation = other;
                    assert_eq!(
                        model.match_session_with_basis(name, &s),
                        (c, model.match_session(name, &s).1, basis)
                    );
                }
                compared += 1;
                conforming += c as usize;
            }
        }
    }
    println!(
        "compared {compared}, conforming {conforming}, by name {by_name}, \
         reverse-lookup names read as none {read_as_unnamed} \
         ({named_read_as_unnamed} identifying, matched by address)"
    );
    assert!(
        conforming > 1000 && by_name > 300 && named_read_as_unnamed > 0,
        "the corpus exercises matches"
    );
}

/// The published whitelists: every list, a random session corpus.
#[test]
fn the_matcher_decides_as_before_on_the_published_lists() {
    let json: WhitelistsJSON = serde_json::from_str(&whitelists_json()).unwrap();
    let names: Vec<String> = json.whitelists.iter().map(|w| w.name.clone()).collect();
    let model = Whitelists::new_from_json(json);
    let mut rng = Lcg(0xfeed_4e43);
    let mut compared = 0usize;
    for _ in 0..3000 {
        let session = random_session(&mut rng);
        for name in &names {
            let previous = previous_match_session(&model, name, &session);
            assert_eq!(model.match_session(name, &session), previous);
            let (c, r, basis) = model.match_session_with_basis(name, &session);
            assert_eq!((c, r), previous);
            assert_eq!(basis.is_some(), c);
            assert_eq!(
                basis,
                expected_basis(&model, name, &session).map(|(basis, _)| basis)
            );
            compared += 1;
        }
    }
    println!("compared {compared} over {} lists", names.len());
}
