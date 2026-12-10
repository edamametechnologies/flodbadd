//! Review tests of the learned host families: the matcher's two forms, the
//! ownership policy, what the fold may rewrite, its determinism and cost, and
//! a replay of a learning lifecycle read from its artifact.

use super::*;
use crate::sessions::{DomainResolutionType, Protocol, Session, SessionStats, SessionStatus};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const SECOND_LEVEL: [&str; 7] = ["ac", "co", "com", "edu", "gov", "net", "org"];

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

fn ownership_of(suffixes: &[&str], labels: &[&str]) -> HostOwnership {
    HostOwnership::from_lists(
        &suffixes.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        &labels.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    )
    .expect("both lists hold entries")
}

fn ownership() -> HostOwnership {
    ownership_of(
        &[
            "amazonaws.com",
            "blob.core.windows.net",
            "cloudapp.azure.com",
            "github.io",
            "githubusercontent.com",
        ],
        &SECOND_LEVEL,
    )
}

fn learned_on(name: &str, port: u16) -> WhitelistEndpoint {
    WhitelistEndpoint {
        domain: Some(name.to_string()),
        port: Some(port),
        protocol: Some("TCP".to_string()),
        as_number: Some(64500),
        as_country: Some("US".to_string()),
        as_owner: Some("EXAMPLE".to_string()),
        description: Some(format!(
            "{}{} (192.0.2.1:{})",
            LEARNED_ENTRY_DESCRIPTION_PREFIX, name, port
        )),
        ..ep()
    }
}

fn info_of(endpoints: Vec<WhitelistEndpoint>) -> WhitelistInfo {
    WhitelistInfo {
        name: CUSTOM_WHITELIST_NAME.to_string(),
        extends: None,
        endpoints,
    }
}

fn learned_all(names: &[&str]) -> WhitelistInfo {
    info_of(names.iter().map(|n| learned_on(n, 443)).collect())
}

fn json_of(infos: Vec<WhitelistInfo>) -> WhitelistsJSON {
    WhitelistsJSON {
        date: "x".to_string(),
        signature: None,
        whitelists: infos,
    }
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

fn session(
    dst: IpAddr,
    dst_port: u16,
    udp: bool,
    dst_domain: Option<&str>,
    asn: Option<(u32, &str, &str)>,
) -> SessionInfo {
    use crate::asn_db::Record;
    let now = Utc::now();
    SessionInfo {
        session: Session {
            protocol: if udp { Protocol::UDP } else { Protocol::TCP },
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4)),
            src_port: 50123,
            dst_ip: dst,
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
        dst_asn: asn.map(|(as_number, owner, country)| Record {
            as_number,
            owner: owner.to_string(),
            country: country.to_string(),
        }),
        is_whitelisted: WhitelistState::Unknown,
        criticality: String::new(),
        dismissed: false,
        whitelist_reason: None,
        src_domain_type: DomainResolutionType::None,
        dst_domain_type: DomainResolutionType::None,
        dst_name_confirmation: Default::default(),
        uid: format!("review-{dst}-{dst_port}"),
        last_modified: now,
    }
}

fn named(domain: &str, port: u16) -> SessionInfo {
    session(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        port,
        false,
        Some(domain),
        Some((64500, "EXAMPLE", "US")),
    )
}

fn conforms_json(json: &WhitelistsJSON, domain: &str) -> bool {
    Whitelists::new_from_json(json.clone())
        .match_session(CUSTOM_WHITELIST_NAME, &named(domain, 443))
        .0
}

fn conforms(info: &WhitelistInfo, domain: &str) -> bool {
    conforms_json(&json_of(vec![info.clone()]), domain)
}

fn family_entry(pattern: &str, count: usize) -> WhitelistEndpoint {
    WhitelistEndpoint {
        domain: Some(pattern.to_string()),
        port: Some(443),
        protocol: Some("TCP".to_string()),
        description: Some(format!(
            "{}{} from {} names",
            LEARNED_FAMILY_DESCRIPTION_PREFIX, pattern, count
        )),
        ..ep()
    }
}

//------------------------------------------------------------------------
// The ownership policy
//------------------------------------------------------------------------

/// A family formed while a suffix was not listed as shared hosting does not
/// stay as wide as it was once the params list it: the names of a learned
/// family conform to it and are never learned again, so the fold re-reads
/// the family itself under the policy in force.
#[test]
fn review_hf_family_kept_wide_after_its_suffix_becomes_shared() {
    let before = ownership_of(&["amazonaws.com"], &SECOND_LEVEL);
    let wide = Whitelists::fold_host_families(
        &learned_all(&[
            "resultsone.blob.core.windows.net",
            "resultstwo.blob.core.windows.net",
        ]),
        Some(&before),
    );
    assert_eq!(
        domains_of(&wide),
        vec!["results<chars>.blob.core.windows.net"],
        "formed while the suffix was not listed"
    );
    let after = ownership_of(&["amazonaws.com", "blob.core.windows.net"], &SECOND_LEVEL);
    // Folded again under the policy in force, with and without a new name.
    let mut next = wide.clone();
    next.endpoints
        .push(learned_on("othertenant7.blob.core.windows.net", 443));
    for list in [wide.clone(), next] {
        let refolded = Whitelists::fold_host_families(&list, Some(&after));
        assert!(
            !conforms(&refolded, "resultsevil.blob.core.windows.net"),
            "a learned family the policy in force does not allow is kept: {:?}",
            domains_of(&refolded)
        );
    }
}

/// The same for a family varying a registrant's label under a two-letter
/// top-level label. The learner no longer forms it (the unmeasured floor), so
/// the family is written as an earlier build learned it; whether the policy
/// in force lists the second-level label or not, it is not kept.
#[test]
fn review_hf_family_kept_wide_after_its_label_becomes_registrable() {
    let wide = info_of(vec![family_entry("shop<chars>.ne.jp", 2)]);
    assert!(conforms(&wide, "shopevil.ne.jp"), "the family as learned");
    for labels in [vec!["co"], vec!["co", "ne"]] {
        let policy = ownership_of(&["amazonaws.com"], &labels);
        let refolded = Whitelists::fold_host_families(&wide, Some(&policy));
        assert!(
            !conforms(&refolded, "shopevil.ne.jp"),
            "{labels:?}: a learned family varying a registrant's label is kept: {:?}",
            domains_of(&refolded)
        );
    }
}

/// The measured policy is wider than the unmeasured one at a registrant's
/// label: under a two-letter top-level label whose second-level label is
/// not listed (`ne.jp`, `or.kr`, `gob.mx`), the policy reads the registrant
/// as a label below one owner and folds it by `<chars>`, where no policy
/// (`None`) refuses any family. A shared-hosting provider the list does not
/// name is read the same way: its tenants fold by letters.
#[test]
fn review_hf_a_fact_missing_from_the_lists_reads_as_one_owner() {
    for names in [
        ["shopone.ne.jp", "shoptwo.ne.jp"],
        ["storeone.or.kr", "storetwo.or.kr"],
        ["tiendauno.gob.mx", "tiendados.gob.mx"],
    ] {
        let mut sorted = names.to_vec();
        sorted.sort();
        let unmeasured = Whitelists::fold_host_families(&learned_all(&names), None);
        assert_eq!(domains_of(&unmeasured), sorted, "{names:?} unmeasured");
        let measured = Whitelists::fold_host_families(&learned_all(&names), Some(&ownership()));
        assert_eq!(
            domains_of(&measured),
            sorted,
            "{names:?}: the measured policy folds what the unmeasured one refuses"
        );
    }
}

/// `HostOwnership::from_lists` drops an entry it cannot read and keeps the
/// rest; a suffix written with a wildcard label is kept as a label `*` that
/// no name holds. Either way the provider's tenants read as one owner's
/// labels. One unreadable entry should make the policy unread (`None`, digits
/// only), as one unreadable entry refuses a strict params list.
#[test]
fn review_hf_an_unreadable_suffix_entry_makes_the_policy_unread() {
    for suffixes in [
        vec!["blob.core.windows.net", "*.queue.core.windows.net"],
        vec!["blob.core.windows.net", "queue..core.windows.net"],
    ] {
        let suffixes: Vec<String> = suffixes.into_iter().map(String::from).collect();
        let labels: Vec<String> = SECOND_LEVEL.iter().map(|s| s.to_string()).collect();
        let policy = HostOwnership::from_lists(&suffixes, &labels);
        let folded = Whitelists::fold_host_families(
            &learned_all(&[
                "resultsone.queue.core.windows.net",
                "resultstwo.queue.core.windows.net",
            ]),
            policy.as_ref(),
        );
        assert!(
            !conforms(&folded, "resultsevil.queue.core.windows.net"),
            "{suffixes:?}: {:?}",
            domains_of(&folded)
        );
    }
}

/// Without a policy, the tenant label of a shared-hosting suffix of two
/// labels or more is the third label from the end at the least, and folds by
/// digits; the registrable domain and the public suffix never vary.
#[test]
fn review_hf_unmeasured_policy_boundaries() {
    let fold =
        |names: &[&str]| domains_of(&Whitelists::fold_host_families(&learned_all(names), None));
    assert_eq!(
        fold(&["node1.com", "node2.com"]),
        vec!["node1.com", "node2.com"]
    );
    assert_eq!(
        fold(&["node1.co.uk", "node2.co.uk"]),
        vec!["node1.co.uk", "node2.co.uk"]
    );
    assert_eq!(
        fold(&["node1.example.de", "node2.example.de"]),
        vec!["node1.example.de", "node2.example.de"]
    );
    assert_eq!(
        fold(&["tenant1.herokuapp.com", "tenant2.herokuapp.com"]),
        vec!["tenant<digits:1-1>.herokuapp.com"]
    );
    assert_eq!(
        fold(&["tenantone.herokuapp.com", "tenanttwo.herokuapp.com"]),
        vec!["tenantone.herokuapp.com", "tenanttwo.herokuapp.com"]
    );
    // A name that is a listed suffix, or shorter than it.
    let policy = ownership();
    let fold_p = |names: &[&str]| {
        domains_of(&Whitelists::fold_host_families(
            &learned_all(names),
            Some(&policy),
        ))
    };
    assert_eq!(
        fold_p(&["blob.core.windows.net", "blub.core.windows.net"]),
        vec!["blob.core.windows.net", "blub.core.windows.net"]
    );
}

//------------------------------------------------------------------------
// The matcher
//------------------------------------------------------------------------

/// Case, a trailing dot, punycode, a `domains` list, `extends`.
#[test]
fn review_hf_matcher_edges() {
    let chars = "glb-<chars>.github.com";
    let digits = "store<digits:1-2>.blob.core.windows.net";
    assert!(single_domain_matches("GLB-A1.GITHUB.COM", chars));
    assert!(single_domain_matches(
        "STORE6.BLOB.CORE.WINDOWS.NET",
        digits
    ));
    assert!(single_domain_matches(
        "glb-a1.github.com",
        "GLB-<CHARS>.GITHUB.COM"
    ));
    assert!(single_domain_matches(
        "store6.blob.core.windows.net",
        "STORE<DIGITS:1-2>.BLOB.CORE.WINDOWS.NET"
    ));
    // A trailing dot matches neither a family nor an exact entry.
    assert!(!single_domain_matches("glb-a1.github.com.", chars));
    assert!(!single_domain_matches(
        "store6.blob.core.windows.net.",
        digits
    ));
    assert!(!single_domain_matches("github.com.", "github.com"));
    // Punycode is a plain label.
    assert!(single_domain_matches("glb-xn--bcher-kva.github.com", chars));
    assert!(!single_domain_matches(
        "store\u{0663}.blob.core.windows.net",
        digits
    ));
    assert!(!single_domain_matches(
        "store00.blob.core.windows.net.evil.org",
        digits
    ));
    assert!(single_domain_matches(
        "store00.blob.core.windows.net",
        digits
    ));
    // A digit span at the start of the head side and no fixed text.
    assert!(single_domain_matches(
        "7.example.com",
        "<digits:1-1>.example.com"
    ));
    // A pattern in a `domains` list, and in a parent reached through `extends`.
    let mut listed = ep();
    listed.domains = Some(vec!["api.example.org".to_string(), chars.to_string()]);
    listed.port = Some(443);
    let parent = WhitelistInfo {
        name: "parent".to_string(),
        extends: None,
        endpoints: vec![listed],
    };
    let child = WhitelistInfo {
        name: CUSTOM_WHITELIST_NAME.to_string(),
        extends: Some(vec!["parent".to_string()]),
        endpoints: vec![WhitelistEndpoint {
            domain: Some("unrelated.example.org".to_string()),
            port: Some(443),
            ..ep()
        }],
    };
    let json = json_of(vec![child, parent]);
    assert!(conforms_json(&json, "glb-77.github.com"));
    assert!(!conforms_json(&json, "glb-.github.com"));
    assert!(!conforms_json(&json, "glb-a.b.github.com"));
}

/// The `<chars>` span takes any character but a dot, so a pattern the
/// learner wrote from plain labels (letters, digits, `-`, `_`) also matches
/// names no member could have had: a space, `<`, `*`, `/`, `:`, non-ASCII.
/// Restricting the span to the members' alphabet costs nothing.
#[test]
fn review_hf_chars_span_takes_only_label_characters() {
    let chars = "glb-<chars>.github.com";
    for odd in [
        "glb-a b.github.com",
        "glb-<chars>.github.com",
        "glb-*.github.com",
        "glb-a/b.github.com",
        "glb-a:443.github.com",
        "glb-\u{e9}.github.com",
    ] {
        assert!(!single_domain_matches(odd, chars), "{odd:?}");
    }
}

//------------------------------------------------------------------------
// What the fold may rewrite
//------------------------------------------------------------------------

/// An entry a person wrote without a description takes a learned entry's
/// description when factorizing merges the two (same name, protocol, AS
/// fields and process; the first description present is kept), and is then
/// folded into a family: the person's entry is rewritten.
#[test]
fn review_hf_a_person_entry_without_description_is_never_folded() {
    let mut person = learned_on("node1.example.com", 443);
    person.description = None;
    let base = json_of(vec![info_of(vec![person.clone()])]);
    let sessions = vec![
        named("node1.example.com", 8443),
        named("node2.example.com", 443),
        named("node2.example.com", 8443),
    ];
    let outcome = Whitelists::augment_with_sessions(&base, &sessions, None).unwrap();
    let custom = &outcome.whitelist.whitelists[0];
    assert!(
        custom
            .endpoints
            .iter()
            .any(|e| e.domain.as_deref() == Some("node1.example.com")),
        "the person's entry was folded: {:?}",
        domains_of(custom)
    );
}

/// What the description-prefix test lets fold, by design: an entry a person
/// copied from a learned list keeps its description and folds; so does a
/// learned entry whose name a person edited (the description is not checked
/// against the name). Recorded for the report.
#[test]
fn review_hf_copied_and_edited_learned_entries_fold() {
    let copied = learned_all(&["node1.example.com", "node2.example.com"]);
    let folded = Whitelists::fold_host_families(&copied, None);
    assert_eq!(domains_of(&folded), vec!["node<digits:1-1>.example.com"]);
    let mut edited = learned_on("node1.example.com", 443);
    edited.domain = Some("build7.example.com".to_string());
    let list = info_of(vec![edited, learned_on("build8.example.com", 443)]);
    let folded = Whitelists::fold_host_families(&list, None);
    assert_eq!(domains_of(&folded), vec!["build<digits:1-1>.example.com"]);
}

//------------------------------------------------------------------------
// Determinism and cost
//------------------------------------------------------------------------

fn canonical(info: &WhitelistInfo) -> Vec<String> {
    let mut v: Vec<String> = info
        .endpoints
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    v.sort();
    v
}

/// A fixed permutation from a linear congruential sequence.
fn shuffled<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
    let mut v = items.to_vec();
    let mut state = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    for i in (1..v.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = (state >> 33) as usize % (i + 1);
        v.swap(i, j);
    }
    v
}

fn assert_order_independent(endpoints: Vec<WhitelistEndpoint>, policy: Option<&HostOwnership>) {
    let reference = canonical(&Whitelists::fold_host_families(
        &info_of(endpoints.clone()),
        policy,
    ));
    let mut reversed = endpoints.clone();
    reversed.reverse();
    let mut orders = vec![reversed];
    for seed in 1..40 {
        orders.push(shuffled(&endpoints, seed));
    }
    for (n, order) in orders.into_iter().enumerate() {
        let got = canonical(&Whitelists::fold_host_families(&info_of(order), policy));
        assert_eq!(got, reference, "order {n}");
    }
}

/// The fold's output does not depend on the order of its input: plain names,
/// a name learned under two networks, learned families of both forms, an
/// entry a person wrote.
#[test]
fn review_hf_fold_is_independent_of_entry_order() {
    let mut endpoints: Vec<WhitelistEndpoint> = [
        "productionresultssa19.blob.core.windows.net",
        "productionresultssa11.blob.core.windows.net",
        "productionresultssa6.blob.core.windows.net",
        "productionresultssa123.blob.core.windows.net",
        "hosted-compute-request-orchestrator-prod-iad-01.githubapp.com",
        "hosted-compute-request-orchestrator-gccus02-01.githubapp.com",
        "hosted-compute-watchdog-prod-iad-01.githubapp.com",
        "hosted-compute-watchdog-prod-eus-02.githubapp.com",
        "glb-db52c2cf8be544.github.com",
        "glb-2a3c35e1f0aa11.github.com",
        "backend-alpha-prod.example.net",
        "backend-beta-prod.example.net",
        "edge-01.example.net",
        "edge-02.example.net",
        "node42.example.org",
        "abcd-1x.example.io",
        "abcd-2x.example.io",
        "abcd-3y.example.io",
    ]
    .iter()
    .map(|n| learned_on(n, 443))
    .collect();
    let mut other_network = learned_on("productionresultssa19.blob.core.windows.net", 443);
    other_network.as_number = Some(8075);
    other_network.ip = Some("192.0.2.77".to_string());
    endpoints.push(other_network);
    endpoints.push(family_entry("node<digits:1-1>.example.org", 2));
    endpoints.push(family_entry("abcd-<chars>z.example.io", 3));
    let mut person = learned_on("edge-03.example.net", 443);
    person.description = Some("edge proxy".to_string());
    endpoints.push(person);
    for policy in [Some(ownership()), None] {
        assert_order_independent(endpoints.clone(), policy.as_ref());
    }
}

/// Two learned families with the same pattern (two lists merged, or a list
/// two releases augmented) and a new member: which family takes the member
/// in must not depend on the order of the entries.
#[test]
fn review_hf_fold_ties_are_independent_of_entry_order() {
    let mut first = family_entry("edge-<chars>-east.example.net", 2);
    first.as_number = Some(64500);
    let mut second = family_entry("edge-<chars>-east.example.net", 3);
    second.as_number = Some(64501);
    let endpoints = vec![first, second, learned_on("edge-new-east.example.net", 443)];
    assert_order_independent(endpoints, Some(&ownership()));
}

/// The cost of the fold on large groups. Reported, with a generous bound.
#[test]
fn review_hf_fold_cost_on_large_groups() {
    let hex = |i: usize| format!("{:012x}", (i as u64).wrapping_mul(0x9e3779b97f4a7c15) >> 16);
    for k in [250usize, 500, 1000] {
        // One-label form: every pair shares `glb-`.
        let names: Vec<String> = (0..k)
            .map(|i| format!("glb-{}.github.com", hex(i)))
            .collect();
        let list = info_of(names.iter().map(|n| learned_on(n, 443)).collect());
        let start = Instant::now();
        let folded = Whitelists::fold_host_families(&list, Some(&ownership()));
        let chars_secs = start.elapsed().as_secs_f64();
        assert_eq!(folded.endpoints.len(), 1);

        // Digit form: k/2 pairs, each pair its own shape, so one pair folds
        // per round.
        let words: Vec<String> = (0..k / 2)
            .map(|i| {
                let mut w = String::from("tenant");
                let mut n = i;
                loop {
                    w.push((b'a' + (n % 26) as u8) as char);
                    n /= 26;
                    if n == 0 {
                        break;
                    }
                }
                w
            })
            .collect();
        let names: Vec<String> = words
            .iter()
            .flat_map(|w| {
                [
                    format!("{w}1.blob.core.windows.net"),
                    format!("{w}2.blob.core.windows.net"),
                ]
            })
            .collect();
        let list = info_of(names.iter().map(|n| learned_on(n, 443)).collect());
        let start = Instant::now();
        let folded = Whitelists::fold_host_families(&list, Some(&ownership()));
        let digit_secs = start.elapsed().as_secs_f64();
        assert_eq!(folded.endpoints.len(), k / 2);
        println!("review_hf cost: k={k} one-label {chars_secs:.2}s, digits {digit_secs:.2}s");
        assert!(chars_secs < 120.0 && digit_secs < 120.0);
    }
}

//------------------------------------------------------------------------
// Stability
//------------------------------------------------------------------------

/// A family that grows is an entry the base did not have: the run is not
/// stable. A member on another port is new too. A member the family covers
/// is not learned at all.
#[test]
fn review_hf_growth_is_reported_and_covered_members_are_not_learned() {
    let policy = ownership();
    let family = Whitelists::fold_host_families(
        &learned_all(&[
            "productionresultssa1.blob.core.windows.net",
            "productionresultssa18.blob.core.windows.net",
        ]),
        Some(&policy),
    );
    let base = json_of(vec![family]);
    let outcome = Whitelists::augment_with_sessions(
        &base,
        &[named("productionresultssa123.blob.core.windows.net", 443)],
        Some(&policy),
    )
    .unwrap();
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(
        outcome.added[0].domain.as_deref(),
        Some("productionresultssa<digits:1-3>.blob.core.windows.net")
    );
    assert!(outcome.whitelist.clone().compare_whitelist(base.clone()) > 0.0);

    let outcome = Whitelists::augment_with_sessions(
        &base,
        &[named("productionresultssa7.blob.core.windows.net", 80)],
        Some(&policy),
    )
    .unwrap();
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(outcome.added[0].port, Some(80));

    let outcome = Whitelists::augment_with_sessions(
        &base,
        &[named("productionresultssa7.blob.core.windows.net", 443)],
        Some(&policy),
    )
    .unwrap();
    assert_eq!(outcome.non_conforming, 0);
    assert!(outcome.added.is_empty());
}

//------------------------------------------------------------------------
// What the review's surviving mutants changed
//------------------------------------------------------------------------

/// Every name the fold took in still conforms to the folded list: the span
/// keeps at least one character of every member (a member that is the
/// others' common prefix, one that ends where another's suffix begins), and
/// a digit run longer than a span may name never becomes a pattern that
/// matches nothing.
#[test]
fn review_hf_every_member_conforms_to_its_family() {
    let policy = ownership();
    let long_one = format!("store{}.blob.core.windows.net", "1".repeat(64));
    let long_two = format!("store{}.blob.core.windows.net", "2".repeat(64));
    let groups: Vec<Vec<&str>> = vec![
        vec!["build-x.example.com", "build-xx.example.com"],
        vec!["node-ab.example.com", "node-abb.example.com"],
        vec![
            "edge-a.example.com",
            "edge-ab.example.com",
            "edge-abc.example.com",
        ],
        vec![
            "relay-q.example.com",
            "relay-qq.example.com",
            "relay-qqq.example.com",
        ],
        vec![long_one.as_str(), long_two.as_str()],
    ];
    for names in groups {
        let folded = Whitelists::fold_host_families(&learned_all(&names), Some(&policy));
        for name in &names {
            assert!(
                conforms(&folded, name),
                "{name} no longer conforms to {:?}",
                domains_of(&folded)
            );
        }
    }
}

/// Two learned families of one group stay apart when the new observation
/// beside them belongs to neither: a family grows only from a new name.
#[test]
fn review_hf_two_families_beside_an_unrelated_name_stay_apart() {
    let list = info_of(vec![
        family_entry("node-<chars>-east.example.com", 2),
        family_entry("node-<chars>-west.example.com", 2),
        learned_on("unrelated.example.com", 443),
    ]);
    let folded = Whitelists::fold_host_families(&list, Some(&ownership()));
    assert_eq!(
        domains_of(&folded),
        vec![
            "node-<chars>-east.example.com",
            "node-<chars>-west.example.com",
            "unrelated.example.com",
        ]
    );
    assert!(!conforms(&folded, "node-evil-north.example.com"));
}

/// A name that could vary at two labels folds once, on the leftmost: the
/// entry folded there takes no part in a family at another label.
#[test]
fn review_hf_a_name_folds_on_its_leftmost_varying_label_once() {
    let folded = Whitelists::fold_host_families(
        &learned_all(&[
            "node1.zone1.example.com",
            "node2.zone1.example.com",
            "node1.zone2.example.com",
        ]),
        Some(&ownership()),
    );
    assert_eq!(
        domains_of(&folded),
        vec!["node1.zone2.example.com", "node<chars>.zone1.example.com"]
    );
    assert!(!conforms(&folded, "node1.zone9.example.com"));
}

/// Under nested shared-hosting suffixes the longest one says where the
/// tenant is: a label of the longer suffix never varies, even where the
/// shorter suffix alone would read it as a tenant's.
#[test]
fn review_hf_nested_shared_suffixes_take_the_longest() {
    let policy = ownership_of(
        &["cloudprovider.net", "region1.cloudprovider.net"],
        &SECOND_LEVEL,
    );
    let folded = Whitelists::fold_host_families(
        &learned_all(&[
            "app.region1.cloudprovider.net",
            "app.region2.cloudprovider.net",
        ]),
        Some(&policy),
    );
    assert_eq!(
        domains_of(&folded),
        vec![
            "app.region1.cloudprovider.net",
            "app.region2.cloudprovider.net"
        ]
    );
}

/// Compare counts an entry as covered only when every one of its names
/// matches a family of an old entry that allows the same process.
#[test]
fn review_hf_compare_needs_every_name_and_the_same_process() {
    let family = family_entry("node<digits:1-2>.example.com", 2);
    let old = json_of(vec![info_of(vec![family.clone()])]);
    let mixed = WhitelistEndpoint {
        domains: Some(vec![
            "node3.example.com".to_string(),
            "exfil.example.org".to_string(),
        ]),
        port: Some(443),
        protocol: Some("TCP".to_string()),
        ..ep()
    };
    let new = json_of(vec![info_of(vec![family.clone(), mixed])]);
    assert_eq!(new.entries_not_in(&old).len(), 1, "a name no family covers");
    assert!(new.clone().compare_whitelist(old.clone()) > 0.0);

    let bound = WhitelistEndpoint {
        process: Some("curl".to_string()),
        description: Some("written by a person".to_string()),
        ..family.clone()
    };
    let old = json_of(vec![info_of(vec![bound])]);
    let any_process = WhitelistEndpoint {
        domain: Some("node3.example.com".to_string()),
        port: Some(443),
        protocol: Some("TCP".to_string()),
        ..ep()
    };
    let new = json_of(vec![info_of(vec![any_process])]);
    assert_eq!(
        new.entries_not_in(&old).len(),
        1,
        "the old family allows one process only"
    );
    assert!(new.compare_whitelist(old) > 0.0);
}

//------------------------------------------------------------------------
// The drop of a learned family (review 2)
//------------------------------------------------------------------------

/// Every egress session augment learns from conforms to the whitelist it
/// returns, and a change of what conforms is reported. A learned family the
/// policy in force drops is matched before it is dropped: its names in this
/// run's sessions read as conforming, are not learned, and the run reports
/// nothing added while those very sessions no longer conform. A lifecycle
/// counts such a run as stable, and when it completes the stable window the
/// next (enforcing) run fails on names the list held for many runs.
#[test]
fn review_hf_every_session_augment_learns_from_conforms_to_its_result() {
    let policy = ownership();
    let base = json_of(vec![info_of(vec![family_entry(
        "results<chars>.blob.core.windows.net",
        2,
    )])]);
    let sessions = [
        named("resultsone.blob.core.windows.net", 443),
        named("resultstwo.blob.core.windows.net", 443),
    ];
    let outcome = Whitelists::augment_with_sessions(&base, &sessions, Some(&policy)).unwrap();
    let model = Whitelists::new_from_json(outcome.whitelist.clone());
    for session in &sessions {
        assert!(
            model.match_session(CUSTOM_WHITELIST_NAME, session).0,
            "{:?} was learned from and does not conform to the result {:?}",
            session.dst_domain,
            domains_of(&outcome.whitelist.whitelists[0])
        );
    }
    assert!(
        !outcome.added.is_empty(),
        "the run changed what conforms and reports nothing added"
    );
}

/// Under one policy, folding a folded list again changes nothing. A family
/// is formed from what its members are and re-read from what its pattern
/// could be: a pattern that could complete a listed shared-hosting suffix
/// (`se<chars>ce` can be `service`) is formed from two names that are not
/// under it, then dropped by the next fold, formed again when its names come
/// back, and so on.
#[test]
fn review_hf_fold_is_idempotent_under_a_fixed_policy() {
    let policies = [
        ownership(),
        ownership_of(&["service.example-cloud.net"], &SECOND_LEVEL),
    ];
    let groups: [&[&str]; 4] = [
        &["seabce.example-cloud.net", "sexyce.example-cloud.net"],
        &["node1.zone1.example.com", "node2.zone1.example.com"],
        &[
            "productionresultssa1.blob.core.windows.net",
            "productionresultssa18.blob.core.windows.net",
        ],
        &[
            "hosted-compute-watchdog-prod-iad-01.githubapp.com",
            "hosted-compute-request-orchestrator-prod-iad-01.githubapp.com",
        ],
    ];
    for policy in &policies {
        for names in groups {
            let once = Whitelists::fold_host_families(&learned_all(names), Some(policy));
            let twice = Whitelists::fold_host_families(&once, Some(policy));
            assert_eq!(
                domains_of(&twice),
                domains_of(&once),
                "{names:?} under {policy:?}"
            );
        }
    }
}

/// After a drop, what is added is read against the base without the dropped
/// family: a name another entry of the base allows still conforms, is not
/// learned and is not reported; only the names the family alone allowed are.
/// A family a person wrote is not dropped by the augment.
#[test]
fn review_hf_after_a_drop_only_the_names_the_family_alone_allowed_are_added() {
    let policy = ownership();
    let mine = WhitelistEndpoint {
        domain: Some("resultsone.blob.core.windows.net".to_string()),
        port: Some(443),
        protocol: Some("TCP".to_string()),
        description: Some("our results account".to_string()),
        ..ep()
    };
    let base = json_of(vec![info_of(vec![
        family_entry("results<chars>.blob.core.windows.net", 2),
        mine,
    ])]);
    let sessions = [
        named("resultsone.blob.core.windows.net", 443),
        named("resultstwo.blob.core.windows.net", 443),
    ];
    let outcome = Whitelists::augment_with_sessions(&base, &sessions, Some(&policy)).unwrap();
    assert_eq!(
        outcome.non_conforming, 1,
        "resultsone conforms to the written entry"
    );
    let added: Vec<String> = outcome
        .added
        .iter()
        .flat_map(|e| e.domain.clone())
        .collect();
    assert_eq!(added, vec!["resultstwo.blob.core.windows.net".to_string()]);
    assert!(!conforms_json(
        &outcome.whitelist,
        "resultsevil.blob.core.windows.net"
    ));

    let written = WhitelistEndpoint {
        description: Some("our results accounts".to_string()),
        ..family_entry("results<chars>.blob.core.windows.net", 2)
    };
    let base = json_of(vec![info_of(vec![written])]);
    let outcome = Whitelists::augment_with_sessions(&base, &sessions, Some(&policy)).unwrap();
    assert_eq!(outcome.non_conforming, 0);
    assert!(outcome.added.is_empty());
    assert!(conforms_json(
        &outcome.whitelist,
        "resultsevil.blob.core.windows.net"
    ));
}

/// An entry for a network (no name, no address) allows every address in it.
/// Factorizing keys an entry without a name on its AS fields, not on whether
/// it holds addresses, so an address entry learned in the same network (here
/// on another port) is merged into it, and the merged entry allows the
/// learned address only: the augment narrows the entry a person wrote.
/// Not introduced by the families (factorizing did this before them); the
/// action's removal count does not see it either.
#[test]
fn review_hf_a_network_entry_keeps_every_address_after_an_augment() {
    let network = WhitelistEndpoint {
        port: Some(443),
        protocol: Some("TCP".to_string()),
        as_number: Some(64510),
        as_country: Some("US".to_string()),
        as_owner: Some("EXAMPLE-HOSTING".to_string()),
        description: Some("our hosting network".to_string()),
        ..ep()
    };
    let base = json_of(vec![info_of(vec![network])]);
    let asn = Some((64510, "EXAMPLE-HOSTING", "US"));
    let elsewhere = session(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        443,
        false,
        None,
        asn,
    );
    assert!(
        Whitelists::new_from_json(base.clone())
            .match_session(CUSTOM_WHITELIST_NAME, &elsewhere)
            .0,
        "the network entry allows any address in it"
    );
    let other_port = session(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        8443,
        false,
        None,
        asn,
    );
    let policy = ownership();
    for policy in [Some(&policy), None] {
        let outcome =
            Whitelists::augment_with_sessions(&base, &[other_port.clone()], policy).unwrap();
        assert!(
            Whitelists::new_from_json(outcome.whitelist.clone())
                .match_session(CUSTOM_WHITELIST_NAME, &elsewhere)
                .0,
            "the augment narrowed the network entry: {:?}",
            outcome.whitelist.whitelists[0].endpoints
        );
    }
}

//------------------------------------------------------------------------
// Replay of a learning lifecycle from its artifact
//------------------------------------------------------------------------

/// The address of an entry's description (`(a.b.c.d:port)`, `e.g. a.b.c.d:port`).
fn address_in(description: &str) -> Option<IpAddr> {
    description
        .split(|c: char| c == '(' || c == ')' || c == ' ')
        .filter_map(|token| token.rsplit_once(':'))
        .filter_map(|(ip, _)| ip.parse::<IpAddr>().ok())
        .last()
}

fn ports_of(entry: &serde_json::Value) -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(p) = entry["port"].as_u64() {
        ports.push(p as u16);
    }
    if let Some(list) = entry["ports"].as_array() {
        for spec in list {
            if let Some(p) = spec.as_u64() {
                ports.push(p as u16);
            } else if let Some(start) = spec["start"].as_u64() {
                ports.push(start as u16);
            }
        }
    }
    ports
}

/// The sessions behind the entries one iteration added.
fn sessions_of_added(entries: &[serde_json::Value]) -> Vec<SessionInfo> {
    let mut sessions = Vec::new();
    for entry in entries {
        let udp = entry["protocol"].as_str() == Some("UDP");
        let asn = entry["as_number"].as_u64().map(|n| {
            (
                n as u32,
                entry["as_owner"].as_str().unwrap_or("").to_string(),
                entry["as_country"].as_str().unwrap_or("US").to_string(),
            )
        });
        let description = entry["description"].as_str().unwrap_or("");
        let mut addresses: Vec<IpAddr> = entry["ip"]
            .as_str()
            .into_iter()
            .chain(
                entry["ips"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str()),
            )
            .filter_map(|ip| ip.parse().ok())
            .collect();
        if addresses.is_empty() {
            addresses.extend(address_in(description));
        }
        let domain = entry["domain"].as_str();
        let addresses = if domain.is_some() {
            addresses.into_iter().take(1).collect::<Vec<_>>()
        } else {
            addresses
        };
        for address in addresses {
            for port in ports_of(entry) {
                sessions.push(session(
                    address,
                    port,
                    udp,
                    domain,
                    asn.as_ref().map(|(n, o, c)| (*n, o.as_str(), c.as_str())),
                ));
            }
        }
    }
    sessions
}

/// The country a verdict's reason names (`country: Some("US")`).
fn country_in(reason: &str) -> String {
    reason
        .split_once("country: Some(\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(country, _)| country.to_string())
        .unwrap_or_default()
}

/// The sessions one iteration's verdict lists as not conforming.
fn sessions_of_verdict(verdict: &serde_json::Value) -> Vec<SessionInfo> {
    verdict["non_conforming"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let country = country_in(s["reason"].as_str().unwrap_or(""));
            session(
                s["dst_ip"].as_str().unwrap().parse().unwrap(),
                s["dst_port"].as_u64().unwrap() as u16,
                s["protocol"].as_str() == Some("UDP"),
                s["dst_domain"].as_str(),
                s["as_number"].as_u64().map(|n| {
                    (
                        n as u32,
                        s["as_owner"].as_str().unwrap_or(""),
                        country.as_str(),
                    )
                }),
            )
        })
        .collect()
}

fn read_json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Learn the artifact's iterations in order through the augment path, under
/// the published ownership lists, and count what each adds; then run the
/// enforcing iteration's sessions against the result. Runs only with
/// `HF_LIFECYCLE_DIR` (the artifact) and `HF_PARAMS_JSON` (the detection
/// params) set. With `HF_NO_FOLD`, learns without folding (the code before
/// the families), for the counts before the change; with `HF_NO_POLICY`,
/// folds without ownership facts. With `HF_FROM_VERDICT`, each run learns
/// the sessions its verdict lists as not conforming, otherwise sessions
/// rebuilt from the entries it added.
#[test]
fn review_hf_replay_of_the_lifecycle_artifact() {
    let (Ok(dir), Ok(params)) = (
        std::env::var("HF_LIFECYCLE_DIR"),
        std::env::var("HF_PARAMS_JSON"),
    ) else {
        return;
    };
    let no_fold = std::env::var("HF_NO_FOLD").is_ok();
    let no_policy = std::env::var("HF_NO_POLICY").is_ok();
    let from_verdict = std::env::var("HF_FROM_VERDICT").is_ok();
    let params = read_json(std::path::Path::new(&params));
    let list = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let policy = HostOwnership::from_lists(
        &list(&params["shared_hosting_public_suffixes"]),
        &list(&params["destination_history"]["registrable_domain_second_level_labels"]),
    )
    .expect("the published lists");
    let mode = format!(
        "{}{}{}",
        if no_fold { " (no fold)" } else { "" },
        if no_policy { " (no policy)" } else { "" },
        if from_verdict {
            " (verdicts)"
        } else {
            " (added)"
        },
    );
    let dir = std::path::Path::new(&dir);
    let mut base = json_of(vec![info_of(Vec::new())]);
    let mut counts = Vec::new();
    for iteration in 1..=6 {
        let sessions = if from_verdict {
            sessions_of_verdict(&read_json(
                &dir.join(format!("iteration_{iteration}/auto_whitelist_verdict.json")),
            ))
        } else {
            let added =
                read_json(&dir.join(format!("iteration_{iteration}/auto_whitelist_added.json")));
            sessions_of_added(added.as_array().unwrap())
        };
        let not_covered = {
            let model = Whitelists::new_from_json(base.clone());
            sessions
                .iter()
                .filter(|s| !model.match_session(CUSTOM_WHITELIST_NAME, s).0)
                .count()
        };
        let outcome = if no_fold {
            // The augment before the families: learn, factorize, compare.
            let model = Whitelists::new_from_json(base.clone());
            let non_conforming: Vec<SessionInfo> = sessions
                .iter()
                .filter(|s| !model.match_session(CUSTOM_WHITELIST_NAME, s).0)
                .cloned()
                .collect();
            let learned = Whitelists::new_from_sessions(&non_conforming);
            let mut endpoints = base.whitelists[0].endpoints.clone();
            endpoints.extend(
                learned
                    .whitelists
                    .get(CUSTOM_WHITELIST_NAME)
                    .map(|i| i.endpoints.clone())
                    .unwrap_or_default(),
            );
            let whitelist = json_of(vec![Whitelists::factorize_whitelist(&info_of(endpoints))]);
            let added = whitelist.entries_not_in(&base);
            (whitelist, added)
        } else {
            let o = Whitelists::augment_with_sessions(
                &base,
                &sessions,
                if no_policy { None } else { Some(&policy) },
            )
            .unwrap();
            (o.whitelist, o.added)
        };
        println!(
            "review_hf replay{}: iteration {iteration}: {} sessions, {} not covered, {} added, {} entries",
            mode,
            sessions.len(),
            not_covered,
            outcome.1.len(),
            outcome.0.whitelists[0].endpoints.len()
        );
        for entry in &outcome.1 {
            println!(
                "    + {:?} {:?} {:?}",
                entry.domain, entry.port, entry.ports
            );
        }
        counts.push(outcome.1.len());
        // With `HF_DUMP_DIR`, each run's stored and learned whitelists, for
        // the action's removal count.
        if let Ok(dump) = std::env::var("HF_DUMP_DIR") {
            let dump = std::path::Path::new(&dump);
            std::fs::create_dir_all(dump).unwrap();
            for (side, json) in [("stored", &base), ("learned", &outcome.0)] {
                std::fs::write(
                    dump.join(format!("iteration_{iteration}_{side}.json")),
                    serde_json::to_string_pretty(json).unwrap(),
                )
                .unwrap();
            }
        }
        base = outcome.0;
    }
    let verdict = read_json(&dir.join("iteration_7/auto_whitelist_verdict.json"));
    let model = Whitelists::new_from_json(base.clone());
    let mut violations = std::collections::BTreeSet::new();
    let enforced = sessions_of_verdict(&verdict);
    let mut violating_sessions = 0;
    for s in &enforced {
        if !model.match_session(CUSTOM_WHITELIST_NAME, s).0 {
            violating_sessions += 1;
            violations.insert(format!(
                "{:?} {}:{} {}",
                s.dst_domain, s.session.dst_ip, s.session.dst_port, s.session.protocol
            ));
        }
    }
    println!(
        "review_hf replay{}: added per iteration {:?}; the enforcing iteration: {} of {} sessions not conforming, {} distinct",
        mode,
        counts,
        violating_sessions,
        enforced.len(),
        violations.len()
    );
    for v in &violations {
        println!("    ! {v}");
    }
    let families: Vec<String> = domains_of(&base.whitelists[0])
        .into_iter()
        .filter(|d| d.contains('<'))
        .collect();
    println!("review_hf replay families: {families:?}");
}
