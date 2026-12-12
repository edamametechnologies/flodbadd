//! The shape of the built-in named whitelists, read from the embedded
//! snapshot (`whitelists_json()`), with the matcher the capture uses.
//!
//! - An entry that names a network owner, without a name or an address,
//!   covers only destinations without a name; a name the destination got
//!   only from a reverse lookup of its address is no name for it.
//! - A name another customer of a shared hosting suffix can hold does not
//!   conform, and no list but `builder` holds a wildcard over such a suffix.
//! - Each runner image list holds its own operating system's endpoints, and
//!   `github_windows` covers the Windows runner's own endpoints.
//! - The one entry that names no destination is NTP, over UDP.

use super::*;
use crate::asn_db::Record;
use crate::sessions::{Protocol, SessionL7};

const ALL_LISTS: [&str; 6] = [
    "edamame",
    "builder",
    "github",
    "github_macos",
    "github_ubuntu",
    "github_windows",
];

const GITHUB_LISTS: [&str; 4] = ["github", "github_macos", "github_ubuntu", "github_windows"];

const OS_LISTS: [&str; 3] = ["github_macos", "github_ubuntu", "github_windows"];

/// Processes a session to another customer's name may come from: EDAMAME's
/// own, none known, the job's tools and shells, and an unrelated one.
const PROCESSES: [Option<&str>; 9] = [
    Some("edamame_posture"),
    Some("edamame_posture.exe"),
    None,
    Some("curl"),
    Some("bash"),
    Some("pwsh"),
    Some("Runner.Worker"),
    Some("python3"),
    Some("unrelated-tool"),
];

fn builtin_json() -> WhitelistsJSON {
    serde_json::from_str(&whitelists_json())
        .expect("embedded whitelists snapshot must parse as WhitelistsJSON")
}

fn builtin() -> Whitelists {
    Whitelists::new_from_json(builtin_json())
}

/// A TCP session to `ip:port`, named `domain` (None: no name), on the given
/// network owner, opened by `process` (None: process unknown).
fn session(
    domain: Option<&str>,
    ip: &str,
    port: u16,
    owner: Option<(u32, &str)>,
    process: Option<&str>,
) -> SessionInfo {
    SessionInfo {
        session: Session {
            protocol: Protocol::TCP,
            src_ip: "10.1.0.4".parse().unwrap(),
            src_port: 50123,
            dst_ip: ip.parse().unwrap(),
            dst_port: port,
        },
        is_local_src: true,
        is_self_src: true,
        dst_domain: domain.map(str::to_string),
        dst_asn: owner.map(|(as_number, name)| Record {
            as_number,
            country: "US".to_string(),
            owner: name.to_string(),
        }),
        l7: process.map(|process_name| SessionL7 {
            process_name: process_name.to_string(),
            ..SessionL7::default()
        }),
        ..SessionInfo::default()
    }
}

fn conforms(model: &Whitelists, list: &str, session: &SessionInfo) -> bool {
    model.match_session(list, session).0
}

/// The names an entry's domain patterns stand for: the name itself, or one
/// name under a wildcard pattern.
fn sample_names(endpoint: &WhitelistEndpoint) -> Vec<String> {
    endpoint
        .domain
        .iter()
        .chain(endpoint.domains.iter().flatten())
        .map(|pattern| match pattern.find('*') {
            Some(pos) => format!("{}sample{}", &pattern[..pos], &pattern[pos + 1..]),
            None => pattern.clone(),
        })
        .collect()
}

/// An entry for one domain pattern on one port, as the lists write them.
fn domain_entry(domain: &str, port: u16, process: Option<&str>) -> WhitelistEndpoint {
    WhitelistEndpoint {
        domain: Some(domain.to_string()),
        domains: None,
        ip: None,
        ips: None,
        port: Some(port),
        ports: None,
        protocol: None,
        as_number: None,
        as_country: None,
        as_owner: None,
        process: process.map(str::to_string),
        description: None,
        unresolved_only: None,
    }
}

const MICROSOFT: (u32, &str) = (8075, "MICROSOFT-CORP-MSN-AS-BLOCK");
const FASTLY: (u32, &str) = (54113, "FASTLY");
const GITHUB: (u32, &str) = (36459, "GITHUB");
const CLOUDFLARE: (u32, &str) = (13335, "CLOUDFLARENET");
const AMAZON: (u32, &str) = (16509, "AMAZON-02");
const GOOGLE_CLOUD: (u32, &str) = (396982, "GOOGLE-CLOUD-PLATFORM");

#[test]
fn builtin_owner_entries_apply_only_to_destinations_without_a_name() {
    let json = builtin_json();
    let mut owner_entries = 0;
    for list in &json.whitelists {
        for endpoint in &list.endpoints {
            let names_owner = endpoint.as_number.is_some()
                || endpoint.as_country.is_some()
                || endpoint.as_owner.is_some();
            let names_destination = endpoint.domain.is_some()
                || endpoint.domains.is_some()
                || endpoint.ip.is_some()
                || endpoint.ips.is_some();
            if names_owner && !names_destination {
                owner_entries += 1;
                assert_eq!(
                    endpoint.unresolved_only,
                    Some(true),
                    "{}: an entry naming a network owner without a name or an address must be unresolved_only: {:?}",
                    list.name,
                    endpoint
                );
            }
        }
    }
    assert!(owner_entries > 0, "the built-in lists hold owner entries");
}

#[test]
fn builtin_owner_entry_does_not_cover_a_named_destination() {
    let model = builtin();
    // Named destinations on networks a built-in owner entry names, with no
    // entry of their own.
    let named = [
        session(
            Some("unlisted-tenant.example.net"),
            "20.60.10.10",
            443,
            Some(MICROSOFT),
            None,
        ),
        session(
            Some("unlisted-tenant.example.net"),
            "20.60.10.10",
            23456,
            Some(MICROSOFT),
            None,
        ),
        session(
            Some("gist.githubusercontent.com"),
            "185.199.108.133",
            443,
            Some(FASTLY),
            Some("curl"),
        ),
        session(
            Some("unlisted-tenant.example.org"),
            "104.16.1.1",
            443,
            Some(CLOUDFLARE),
            Some("edamame_posture"),
        ),
        session(
            Some("unlisted-tenant.example.org"),
            "140.82.112.21",
            443,
            Some(GITHUB),
            None,
        ),
    ];
    for list in ALL_LISTS {
        for s in &named {
            assert!(
                !conforms(&model, list, s),
                "{}: {:?} on AS{} must not conform through an owner entry",
                list,
                s.dst_domain,
                s.dst_asn.as_ref().unwrap().as_number
            );
        }
    }
}

#[test]
fn builtin_owner_entry_still_covers_a_destination_without_a_name() {
    let model = builtin();
    let unnamed_microsoft = session(None, "20.60.10.10", 443, Some(MICROSOFT), None);
    let unnamed_github = session(None, "140.82.113.22", 443, Some(GITHUB), None);
    // Names built from the address are not names. No named entry of any list
    // covers these two, so they conform only through the owner entries.
    let address_shaped = [
        session(
            Some("lb-140-82-113-22-iad.example.net"),
            "140.82.113.22",
            443,
            Some(GITHUB),
            None,
        ),
        session(
            Some("vm-20-60-10-10.reverse.example.net"),
            "20.60.10.10",
            443,
            Some(MICROSOFT),
            None,
        ),
    ];
    for s in &address_shaped {
        assert!(
            !is_identifying_domain(s.dst_domain.as_deref()),
            "{:?} is built from its address",
            s.dst_domain
        );
    }
    for list in GITHUB_LISTS {
        for s in [&unnamed_microsoft, &unnamed_github]
            .into_iter()
            .chain(address_shaped.iter())
        {
            assert!(
                conforms(&model, list, s),
                "{}: {} ({:?}) without a name must conform",
                list,
                s.session.dst_ip,
                s.dst_domain
            );
        }
    }
    let unnamed_cloudflare_posture = session(
        None,
        "104.16.1.1",
        443,
        Some(CLOUDFLARE),
        Some("edamame_posture"),
    );
    for list in ALL_LISTS {
        assert!(
            conforms(&model, list, &unnamed_cloudflare_posture),
            "{}",
            list
        );
    }
    assert!(conforms(
        &model,
        "builder",
        &session(None, "185.199.108.133", 443, Some(FASTLY), None)
    ));
}

/// A connection is evaluated as soon as it is seen, before the reverse lookup
/// of its address is answered. An owner entry covers it then, and still
/// covers it once that lookup names it; the same name from an observed DNS
/// answer or from the session's own ClientHello is a name.
#[test]
fn owner_entries_read_a_reverse_lookup_name_as_no_name() {
    let model = builtin();
    // A storage front end's reverse name: a real name, not built from the
    // address, that no built-in entry lists.
    let ptr_name = "blob.ams07prdstr02a.store.core.windows.net";
    assert!(is_identifying_domain(Some(ptr_name)));
    let now = Utc::now();

    let mut seen = session(None, "20.60.10.10", 443, Some(MICROSOFT), None);
    for list in GITHUB_LISTS {
        assert!(conforms(&model, list, &seen), "{}: before the lookup", list);
    }
    // The reverse lookup answers.
    assert!(seen.record_resolved_names(
        None,
        Some((ptr_name.to_string(), DomainResolutionType::Reverse)),
        now,
    ));
    assert_eq!(seen.dst_domain.as_deref(), Some(ptr_name));
    assert_eq!(seen.dst_domain_type, DomainResolutionType::Reverse);
    for list in GITHUB_LISTS {
        assert!(conforms(&model, list, &seen), "{}: after the lookup", list);
    }
    // An observed DNS answer for the same address and name raises the
    // source: the name counts again.
    assert!(seen.record_resolved_names(
        None,
        Some((ptr_name.to_string(), DomainResolutionType::Forward)),
        now,
    ));
    assert_eq!(seen.dst_domain_type, DomainResolutionType::Forward);
    for list in GITHUB_LISTS {
        assert!(
            !conforms(&model, list, &seen),
            "{}: named from DNS after the lookup",
            list
        );
    }

    // The same name from DNS, or from the session's ClientHello, from the
    // start.
    for source in [DomainResolutionType::Forward, DomainResolutionType::SNI] {
        let mut named = session(Some(ptr_name), "20.60.10.10", 443, Some(MICROSOFT), None);
        named.dst_domain_type = source;
        for list in GITHUB_LISTS {
            assert!(!conforms(&model, list, &named), "{}: {:?}", list, source);
        }
    }

    // On a network no owner entry of the list covers, an entry that names a
    // destination still matches a reverse-lookup name by name, and nothing
    // else does.
    let mut backend = session(
        Some("backend-score-prod.edamame.tech"),
        "3.250.10.12",
        443,
        Some(AMAZON),
        None,
    );
    backend.dst_domain_type = DomainResolutionType::Reverse;
    assert!(conforms(&model, "edamame", &backend));
    let mut elsewhere = session(
        Some("unlisted-tenant.example.net"),
        "3.250.10.13",
        443,
        Some(AMAZON),
        None,
    );
    elsewhere.dst_domain_type = DomainResolutionType::Reverse;
    assert!(!conforms(&model, "edamame", &elsewhere));
}

/// Names another customer can hold under the shared hosting suffixes the
/// lists no longer admit whole. Each name is a real name (not built from its
/// address) that the removed entry matched, and no list that entry reached
/// covers it now, from any process. Every name under
/// `.bc.googleusercontent.com`, and under `.compute.` of `amazonaws.com`,
/// reads as no name (`is_reverse_dns_pattern`): the entries that listed those
/// two suffixes never covered a named destination and have no case here.
#[test]
fn former_any_tenant_names_of_another_tenant_do_not_conform() {
    let model = builtin();
    let posture = Some("edamame_posture");
    // (the removed entry, the lists it reached, another customer's name under it)
    let cases: Vec<(WhitelistEndpoint, &[&str], &str, (u32, &str))> = vec![
        (
            domain_entry("*.blob.core.windows.net", 443, posture),
            &ALL_LISTS[..],
            "othertenant.blob.core.windows.net",
            MICROSOFT,
        ),
        (
            domain_entry("*.azurefd.net", 443, posture),
            &ALL_LISTS[..],
            "othertenant-a1b2c3.z01.azurefd.net",
            MICROSOFT,
        ),
        // `builder` keeps `*.amazonaws.com`: these two reached `edamame` alone.
        (
            domain_entry("*.compute-1.amazonaws.com", 443, posture),
            &["edamame"][..],
            "othertenant.compute-1.amazonaws.com",
            AMAZON,
        ),
        (
            domain_entry("*.execute-api.eu-west-1.amazonaws.com", 443, posture),
            &["edamame"][..],
            "othertenant.execute-api.eu-west-1.amazonaws.com",
            AMAZON,
        ),
        (
            domain_entry("*.googleusercontent.com", 443, None),
            &ALL_LISTS[..],
            "othertenant.googleusercontent.com",
            GOOGLE_CLOUD,
        ),
        (
            domain_entry("*.fastly.net", 443, None),
            &ALL_LISTS[..],
            "othertenant.global.ssl.fastly.net",
            FASTLY,
        ),
        (
            domain_entry("*.cloudfront.net", 443, None),
            &ALL_LISTS[..],
            "d1a2b3c4d5e6f7.cloudfront.net",
            AMAZON,
        ),
        (
            domain_entry("*.t-msedge.net", 443, None),
            &ALL_LISTS[..],
            "othertenant.t-msedge.net",
            MICROSOFT,
        ),
        (
            domain_entry("*.t-msedge.net", 443, Some("_apt")),
            &ALL_LISTS[..],
            "othertenant.t-msedge.net",
            MICROSOFT,
        ),
        // A region the Ubuntu mirror's name does not resolve to.
        (
            domain_entry("cloud-mirror-lb.*.cloudapp.azure.com", 80, None),
            &ALL_LISTS[..],
            "cloud-mirror-lb.italynorth.cloudapp.azure.com",
            MICROSOFT,
        ),
    ];
    for (entry, lists, name, owner) in &cases {
        assert!(
            is_identifying_domain(Some(name)),
            "{} must be a name, not one built from an address",
            name
        );
        let port = entry.port.unwrap();
        let probe = session(
            Some(name),
            "20.60.10.10",
            port,
            Some(*owner),
            entry.process.as_deref(),
        );
        assert!(
            endpoint_matches_fields(&SessionFields::of(&probe), entry).0,
            "the removed entry {:?} covered {}",
            entry.domain,
            name
        );
        for list in lists.iter() {
            for process in PROCESSES.into_iter().chain([entry.process.as_deref()]) {
                let s = session(Some(name), "20.60.10.10", port, Some(*owner), process);
                assert!(
                    !conforms(&model, list, &s),
                    "{}: {} from {:?} must not conform",
                    list,
                    name,
                    process
                );
            }
        }
    }

    // The storage accounts the lists name are listed by name: one that does
    // not resolve today, or a name that only starts like a listed one, is
    // not covered.
    for name in [
        "productionresultssa200.blob.core.windows.net",
        "productionresultssa22.blob.core.windows.net",
        "xproductionresultssa1.blob.core.windows.net",
        "productionresultssa1.blob.core.windows.net.example.net",
        "xumsa1cgfn35wzdf3p1m4.blob.core.windows.net",
    ] {
        for list in ALL_LISTS {
            for process in PROCESSES {
                let s = session(Some(name), "20.60.10.10", 443, Some(MICROSOFT), process);
                assert!(
                    !conforms(&model, list, &s),
                    "{}: {} from {:?} must not conform",
                    list,
                    name,
                    process
                );
            }
        }
    }

    // The names that replace them conform where they are listed, and only
    // there.
    assert!(conforms(
        &model,
        "github",
        &session(
            Some("productionresultssa11.blob.core.windows.net"),
            "20.60.10.10",
            443,
            Some(MICROSOFT),
            Some("Runner.Worker"),
        )
    ));
    // An Azure storage account whose name starts with umsa (seen on the
    // hosted Ubuntu runners): the pattern admits every account so named,
    // whoever holds it, and only the Ubuntu list carries it.
    let umsa_account = session(
        Some("umsa1cgfn35wzdf3p1m4.blob.core.windows.net"),
        "20.60.10.10",
        443,
        Some(MICROSOFT),
        None,
    );
    assert!(conforms(&model, "github_ubuntu", &umsa_account));
    for list in [
        "edamame",
        "builder",
        "github",
        "github_macos",
        "github_windows",
    ] {
        assert!(!conforms(&model, list, &umsa_account), "{}", list);
    }
    let mirror = session(
        Some("cloud-mirror-lb.eastus.cloudapp.azure.com"),
        "20.60.10.10",
        80,
        Some(MICROSOFT),
        Some("http"),
    );
    assert!(conforms(&model, "github_ubuntu", &mirror));
    assert!(!conforms(&model, "github_windows", &mirror));
    assert!(conforms(
        &model,
        "edamame",
        &session(
            Some("backend-score-prod.edamame.tech"),
            "3.250.10.12",
            443,
            Some(AMAZON),
            None,
        )
    ));
}

/// No list holds a wildcard over a suffix under which any customer of the
/// provider can name a host, except the one `builder` keeps (a known wide
/// entry) and, on the Ubuntu list, the Azure storage accounts whose names
/// start with umsa (seen on the hosted Ubuntu runners; the pattern admits
/// any account so named, not one owner's). A pattern that ends in a
/// wildcard covers every suffix. Host-family forms are not published:
/// releases before them read one as a literal name.
#[test]
fn no_list_holds_a_wildcard_over_a_shared_suffix() {
    const SHARED_SUFFIXES: [&str; 10] = [
        "blob.core.windows.net",
        "amazonaws.com",
        "cloudfront.net",
        "fastly.net",
        "googleusercontent.com",
        "azurefd.net",
        "cloudapp.azure.com",
        "t-msedge.net",
        "sentry.io",
        "mixpanel.com",
    ];
    const KEPT: [(&str, &str); 2] = [
        ("builder", "*.amazonaws.com"),
        // Azure storage accounts whose names start with umsa.
        ("github_ubuntu", "umsa*.blob.core.windows.net"),
    ];
    let json = builtin_json();
    let mut kept_in_builder = Vec::new();
    for list in &json.whitelists {
        for endpoint in &list.endpoints {
            for pattern in endpoint
                .domain
                .iter()
                .chain(endpoint.domains.iter().flatten())
            {
                assert!(
                    !pattern.contains(['<', '>']),
                    "{}: {} is a host-family form",
                    list.name,
                    pattern
                );
                let Some(star) = pattern.rfind('*') else {
                    continue;
                };
                let tail = pattern[star + 1..].to_ascii_lowercase();
                assert!(
                    !tail.is_empty(),
                    "{}: {} covers every suffix",
                    list.name,
                    pattern
                );
                let shared = SHARED_SUFFIXES.iter().any(|suffix| {
                    tail.trim_start_matches('.') == *suffix
                        || tail.ends_with(&format!(".{}", suffix))
                });
                if !shared {
                    continue;
                }
                assert!(
                    KEPT.contains(&(list.name.as_str(), pattern.as_str())),
                    "{}: {} is a wildcard over a shared hosting suffix",
                    list.name,
                    pattern
                );
                if list.name == "builder" {
                    kept_in_builder.push(pattern.clone());
                }
            }
        }
    }
    assert_eq!(kept_in_builder, vec!["*.amazonaws.com".to_string()]);
}

/// The wildcards of each list, pinned: a new one widens what the list admits
/// and is a reviewed change of this test.
#[test]
fn builtin_wildcards_are_pinned() {
    let expected: [(&str, &[&str]); 6] = [
        ("edamame", &[]),
        (
            "builder",
            &["*.amazonaws.com", "*.digicert.com", "*.globalsign.com"],
        ),
        (
            "github",
            &[
                "*.actions.githubusercontent.com",
                "*.github.com",
                "hosted-compute-*.githubapp.com",
            ],
        ),
        (
            "github_macos",
            &[
                "*.aaplimg.com",
                "*.apple-dns.net",
                "*.apple.com",
                "*.apple.com.akadns.net",
                "*.idms-apple.com.akadns.net",
                "*.itunes-apple.com.akadns.net",
                "*.push-apple.com.akadns.net",
            ],
        ),
        (
            "github_ubuntu",
            &[
                "*.alpinelinux.org",
                "*.canonical.com",
                "*.ubuntu.com",
                "umsa*.blob.core.windows.net",
            ],
        ),
        ("github_windows", &["*.prod.do.dsp.mp.microsoft.com"]),
    ];
    let json = builtin_json();
    assert_eq!(json.whitelists.len(), expected.len());
    for (name, wildcards) in expected {
        let list = json
            .whitelists
            .iter()
            .find(|list| list.name == name)
            .unwrap_or_else(|| panic!("{} is defined", name));
        let mut found: Vec<String> = list
            .endpoints
            .iter()
            .flat_map(|e| e.domain.iter().chain(e.domains.iter().flatten()))
            .filter(|pattern| pattern.contains('*'))
            .cloned()
            .collect();
        found.sort();
        found.dedup();
        assert_eq!(found, wildcards.to_vec(), "{}", name);
    }
}

/// Each runner image list's own names conform there and in no other list of
/// the set: a name one image needs belongs to that image's list, not to a
/// list the others inherit.
#[test]
fn runner_image_names_are_in_their_own_list_only() {
    let model = builtin();
    let json = builtin_json();
    let mut checked = 0;
    for own in OS_LISTS {
        let list = json
            .whitelists
            .iter()
            .find(|list| list.name == own)
            .unwrap_or_else(|| panic!("{} is defined", own));
        for endpoint in &list.endpoints {
            let port = endpoint.port.unwrap_or(443);
            for name in sample_names(endpoint) {
                let mut s = session(
                    Some(&name),
                    "198.51.100.10",
                    port,
                    None,
                    endpoint.process.as_deref(),
                );
                if endpoint
                    .protocol
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case("UDP"))
                {
                    s.session.protocol = Protocol::UDP;
                }
                assert!(
                    conforms(&model, own, &s),
                    "{}: its own {}:{} must conform",
                    own,
                    name,
                    port
                );
                for other in ALL_LISTS.iter().filter(|other| **other != own) {
                    assert!(
                        !conforms(&model, other, &s),
                        "{}: {}:{} belongs to {}",
                        other,
                        name,
                        port,
                        own
                    );
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 80, "{} names checked", checked);
}

/// The operating system names the lists gained in this release, pinned to
/// their own list: moving one into `github` (or another list) widens every
/// list that inherits it, and the test above would no longer see it.
#[test]
fn added_os_names_stay_in_their_own_list() {
    let pinned: [(&str, &[&str]); 3] = [
        (
            "github_macos",
            &[
                "api.apple-cloudkit.com",
                "apple-relay.fastly-edge.com",
                "apps.mzstatic.com",
                "assets-mercury.mzstatic.com",
                "background-weighted.ls4-apple.com.akadns.net",
                "bugs.swift.org",
                "calendars.icloud.com",
                "ci-external.swift.org",
                "dc4-001-edge.digitalhub.com",
                "formulae.brew.sh",
                "gateway.icloud.com",
                "h3.apis.apple.map.fastly.net",
                "help.origin-apple.com.akadns.net",
                "images-mercury.mzstatic.com",
                "is1-ssl.mzstatic.com",
                "is2-ssl.mzstatic.com",
                "is3-ssl.mzstatic.com",
                "is4-ssl.mzstatic.com",
                "is5-ssl.mzstatic.com",
                "mask-api.icloud.com",
                "mask.icloud.com",
                "mesu-cdn.origin-apple.com.akadns.net",
                "metrics.icloud.com",
                "ohttp-relay1.fastly-edge.com",
                "proxy.safebrowsing.apple",
                "publicassets.cdn-apple.com",
                "s.mzstatic.com",
                "setup.icloud.com",
                "token.safebrowsing.apple",
                "updates-http.cdn-apple.com",
                "updates.cdn-apple.com",
            ],
        ),
        (
            "github_windows",
            &[
                "*.prod.do.dsp.mp.microsoft.com",
                "aka.ms",
                "arc.msn.com",
                "au.download.windowsupdate.com",
                "c.pki.goog",
                "client.wns.windows.com",
                "config.edge.skype.com",
                "crl.microsoft.com",
                "displaycatalog-caching.bigcatalog-frontdoor-prod.commerce.microsoft.com",
                "displaycatalog.mp.microsoft.com",
                "download.windowsupdate.com",
                "ecs.office.com",
                "edge.microsoft.com",
                "fd.api.iris.microsoft.com",
                "fe2cr.update.microsoft.com",
                "fe3cr.delivery.mp.microsoft.com",
                "fs.microsoft.com",
                "g.live.com",
                "login.live.com",
                "mobile.events.data.microsoft.com",
                "msedge.api.cdp.microsoft.com",
                "ocsp.digicert.com",
                "ocsp.r2m01.amazontrust.com",
                "oneocsp.microsoft.com",
                "self.events.data.microsoft.com",
                "settings-win.data.microsoft.com",
                "storecatalogrevocation.storequality.microsoft.com",
                "tas01.cwsapp.update.microsoft.com",
                "tas02.cws.update.microsoft.com",
                "tas02.cwsapp.update.microsoft.com",
                "tas02.sls.update.microsoft.com",
                "telemetry.visualstudio.microsoft.com",
                "tsfe.trafficshaping.dsp.mp.microsoft.com",
                "tsfecr.trafficshaping.dsp.mp.microsoft.com",
                "v10.events.data.microsoft.com",
                "watson.events.data.microsoft.com",
                "wdcp.microsoft.com",
                "www.microsoft.com",
            ],
        ),
        (
            "github_ubuntu",
            &[
                "cloud-mirror-lb.eastus.cloudapp.azure.com",
                "cloud-mirror-lb.westeurope.cloudapp.azure.com",
                "tuf-repo-cdn.sigstore.dev",
                "umsa*.blob.core.windows.net",
            ],
        ),
    ];
    let model = builtin();
    let json = builtin_json();
    for (own, names) in pinned {
        let list = json
            .whitelists
            .iter()
            .find(|list| list.name == own)
            .unwrap_or_else(|| panic!("{} is defined", own));
        for pattern in names {
            let endpoint = list
                .endpoints
                .iter()
                .find(|e| {
                    e.domain.as_deref() == Some(*pattern)
                        || e.domains
                            .iter()
                            .flatten()
                            .any(|name| name.as_str() == *pattern)
                })
                .unwrap_or_else(|| panic!("{}: {} is in its own entries", own, pattern));
            let name = pattern.replacen('*', "sample", 1);
            let port = endpoint.port.unwrap_or(443);
            let mut s = session(
                Some(&name),
                "198.51.100.10",
                port,
                None,
                endpoint.process.as_deref(),
            );
            if endpoint
                .protocol
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("UDP"))
            {
                s.session.protocol = Protocol::UDP;
            }
            assert!(conforms(&model, own, &s), "{}: {} conforms", own, name);
            for other in ALL_LISTS.iter().filter(|other| **other != own) {
                assert!(
                    !conforms(&model, other, &s),
                    "{}: {}:{} belongs to {} only",
                    other,
                    name,
                    port,
                    own
                );
            }
        }
    }
}

/// An entry that names no destination (no name, address or network owner)
/// admits every destination on its port. The one kept is NTP, over UDP:
/// TCP on port 123 to the same address does not conform.
#[test]
fn only_ntp_over_udp_names_no_destination() {
    let json = builtin_json();
    let mut found = Vec::new();
    for list in &json.whitelists {
        for endpoint in &list.endpoints {
            let names_destination = endpoint.domain.is_some()
                || endpoint.domains.as_ref().is_some_and(|d| !d.is_empty())
                || endpoint.ip.is_some()
                || endpoint.ips.as_ref().is_some_and(|ips| !ips.is_empty())
                || endpoint.as_number.is_some()
                || endpoint.as_country.is_some()
                || endpoint.as_owner.is_some();
            if names_destination {
                continue;
            }
            assert_eq!(endpoint.port, Some(123), "{}: {:?}", list.name, endpoint);
            assert!(
                endpoint
                    .protocol
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case("UDP")),
                "{}: NTP entry {:?} is UDP only",
                list.name,
                endpoint
            );
            found.push(list.name.clone());
        }
    }
    assert_eq!(found, vec!["builder".to_string()]);

    let model = builtin();
    let mut ntp = session(None, "203.0.113.123", 123, None, None);
    ntp.session.protocol = Protocol::UDP;
    let tcp = session(None, "203.0.113.123", 123, None, None);
    for list in ["builder", "github", "github_ubuntu"] {
        assert!(conforms(&model, list, &ntp), "{}: NTP over UDP", list);
        assert!(!conforms(&model, list, &tcp), "{}: TCP on port 123", list);
    }
}

#[test]
fn github_windows_covers_its_runner_endpoints() {
    let model = builtin();
    let json = builtin_json();
    let own = json
        .whitelists
        .iter()
        .find(|list| list.name == "github_windows")
        .expect("github_windows is defined");
    assert!(
        !own.endpoints.is_empty(),
        "github_windows has endpoints of its own"
    );
    assert_eq!(own.extends.as_deref(), Some(&["github".to_string()][..]));

    let akamai = Some((16625, "AKAMAI-AS"));
    let runner = [
        // The runner and the hosted runner service.
        session(
            Some("productionresultssa11.blob.core.windows.net"),
            "20.60.10.10",
            443,
            Some(MICROSOFT),
            Some("Runner.Worker.exe"),
        ),
        session(
            Some("results-receiver.actions.githubusercontent.com"),
            "20.60.10.11",
            443,
            Some(MICROSOFT),
            Some("Runner.Worker.exe"),
        ),
        session(
            Some("hosted-compute-watchdog-prod-iad-02.githubapp.com"),
            "140.82.113.30",
            443,
            Some(GITHUB),
            Some("hosted-compute-agent"),
        ),
        session(
            None,
            "140.82.113.22",
            443,
            Some(GITHUB),
            Some("Runner.Worker.exe"),
        ),
        // The image's own services.
        session(
            Some("fe2cr.update.microsoft.com"),
            "20.60.10.12",
            443,
            Some(MICROSOFT),
            Some("svchost.exe"),
        ),
        session(
            Some("kv801.prod.do.dsp.mp.microsoft.com"),
            "23.50.10.10",
            443,
            akamai,
            Some("svchost.exe"),
        ),
        session(
            Some("settings-win.data.microsoft.com"),
            "20.60.10.13",
            443,
            Some(MICROSOFT),
            Some("taskhostw.exe"),
        ),
        session(
            Some("mobile.events.data.microsoft.com"),
            "20.60.10.14",
            443,
            Some(MICROSOFT),
            Some("MpDefenderCoreService.exe"),
        ),
        session(
            Some("download.windowsupdate.com"),
            "23.50.10.11",
            80,
            akamai,
            Some("svchost.exe"),
        ),
        session(
            Some("ocsp.digicert.com"),
            "104.16.2.2",
            80,
            Some(CLOUDFLARE),
            None,
        ),
        // EDAMAME's own traffic, from posture or from no known process.
        session(
            Some("backend-score-prod.edamame.tech"),
            "3.250.10.12",
            443,
            Some(AMAZON),
            Some("edamame_posture.exe"),
        ),
        session(
            Some("api-eu.mixpanel.com"),
            "35.190.10.10",
            443,
            Some(GOOGLE_CLOUD),
            Some("edamame_posture.exe"),
        ),
        session(
            Some("api-eu.mixpanel.com"),
            "35.190.10.10",
            443,
            Some(GOOGLE_CLOUD),
            None,
        ),
        session(
            Some("o4505427156795392.ingest.sentry.io"),
            "34.120.10.10",
            443,
            Some(GOOGLE_CLOUD),
            Some("edamame_posture.exe"),
        ),
    ];
    for s in &runner {
        assert!(
            conforms(&model, "github_windows", s),
            "github_windows: {:?} ({}:{}) must conform",
            s.dst_domain,
            s.session.dst_ip,
            s.session.dst_port
        );
    }
    // The Windows endpoints are github_windows' own: the other runner lists
    // do not take them.
    for list in ["github", "github_macos", "github_ubuntu"] {
        assert!(!conforms(&model, list, &runner[4]), "{}", list);
    }
    // Other names under the error-reporting and analytics hosts' suffixes do
    // not conform.
    for name in [
        "o1234567890.ingest.sentry.io",
        "o4505427156795392.ingest.us.sentry.io",
        "api-othertenant.mixpanel.com",
    ] {
        let s = session(
            Some(name),
            "34.120.10.11",
            443,
            Some(GOOGLE_CLOUD),
            Some("edamame_posture.exe"),
        );
        for list in ALL_LISTS {
            assert!(!conforms(&model, list, &s), "{}: {}", list, name);
        }
    }
}
