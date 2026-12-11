// The match basis and the destination-name measurement leave the matcher's
// decisions as they were: `previous_match_endpoints` is `match_endpoints` as
// it was before the basis (flodbadd d95b52e), copied verbatim, and every
// decision and reason is compared with it. A child of `whitelists`.

use super::*;
use crate::asn_db::Record;
use crate::sessions::{Protocol, Session, SessionL7};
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
        let (matches, _reason) = endpoint_matches_with_reason(
            fields.domain,
            Some(fields.ip.as_str()),
            fields.port,
            &fields.protocol,
            fields.as_number,
            fields.as_country,
            fields.as_owner,
            fields.process,
            endpoint,
        );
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
const ALL_CONFIRMATIONS: [NameConfirmation; 7] = [
    NameConfirmation::Unmeasured,
    NameConfirmation::NoName,
    NameConfirmation::Answered,
    NameConfirmation::ReverseConfirmed,
    NameConfirmation::Refuted,
    NameConfirmation::NotThisName,
    NameConfirmation::Unobserved,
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

/// Random whitelists (with `extends`) and sessions: `match_session` and
/// `match_session_with_basis` give the previous decision and reason for
/// every pair, whatever the measurement, and the basis is set exactly when
/// the session conforms.
#[test]
fn the_matcher_decides_as_before_on_random_inputs() {
    let mut rng = Lcg(0x5eed_4e43);
    let mut compared = 0usize;
    let mut conforming = 0usize;
    let mut by_name = 0usize;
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
                if basis == Some(MatchBasis::Name) {
                    by_name += 1;
                    assert!(is_identifying_domain(session.dst_domain.as_deref()));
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
    println!("compared {compared}, conforming {conforming}, by name {by_name}");
    assert!(
        conforming > 1000 && by_name > 300,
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
            compared += 1;
        }
    }
    println!("compared {compared} over {} lists", names.len());
}
