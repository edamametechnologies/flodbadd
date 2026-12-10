//! The shape of the built-in named whitelists, read from the embedded
//! snapshot (`whitelists_json()`), with the matcher the capture uses.
//!
//! - An entry that names a network owner, without a name or an address,
//!   covers only destinations without a name.
//! - A name another customer of a shared hosting suffix can hold does not
//!   conform.
//! - `github_windows` covers the Windows runner's own endpoints.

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

fn builtin() -> Whitelists {
    let json: WhitelistsJSON = serde_json::from_str(&whitelists_json())
        .expect("embedded whitelists snapshot must parse as WhitelistsJSON");
    Whitelists::new_from_json(json)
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

const MICROSOFT: (u32, &str) = (8075, "MICROSOFT-CORP-MSN-AS-BLOCK");
const FASTLY: (u32, &str) = (54113, "FASTLY");
const GITHUB: (u32, &str) = (36459, "GITHUB");
const CLOUDFLARE: (u32, &str) = (13335, "CLOUDFLARENET");
const AMAZON: (u32, &str) = (16509, "AMAZON-02");

#[test]
fn builtin_owner_entries_apply_only_to_destinations_without_a_name() {
    let json: WhitelistsJSON = serde_json::from_str(&whitelists_json()).unwrap();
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
    // An address-shaped reverse name is not a name.
    let reverse_named_github = session(
        Some("lb-140-82-113-22-iad.github.com"),
        "140.82.113.22",
        443,
        Some(GITHUB),
        None,
    );
    let unnamed_cloudflare_posture = session(
        None,
        "104.16.1.1",
        443,
        Some(CLOUDFLARE),
        Some("edamame_posture"),
    );
    for list in ["github", "github_macos", "github_ubuntu", "github_windows"] {
        for s in [&unnamed_microsoft, &unnamed_github, &reverse_named_github] {
            assert!(
                conforms(&model, list, s),
                "{}: {} without a name must conform",
                list,
                s.session.dst_ip
            );
        }
    }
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

#[test]
fn former_any_tenant_names_of_another_tenant_do_not_conform() {
    let model = builtin();
    let posture = Some("edamame_posture");
    // Another customer's names under the suffixes the `edamame` list used to
    // admit whole, from the process those entries named.
    let edamame_only = [
        session(
            Some("othertenant.blob.core.windows.net"),
            "20.60.10.10",
            443,
            Some(MICROSOFT),
            posture,
        ),
        session(
            Some("othertenant-a1b2c3.z01.azurefd.net"),
            "13.107.246.1",
            443,
            Some(MICROSOFT),
            posture,
        ),
        session(
            Some("othertenant.bc.googleusercontent.com"),
            "34.96.10.10",
            443,
            Some((396982, "GOOGLE-CLOUD-PLATFORM")),
            posture,
        ),
        session(
            Some("othertenant.compute-1.amazonaws.com"),
            "3.80.10.10",
            443,
            Some(AMAZON),
            posture,
        ),
        session(
            Some("othertenant.eu-west-1.compute.amazonaws.com"),
            "3.250.10.10",
            443,
            Some(AMAZON),
            posture,
        ),
        session(
            Some("othertenant.execute-api.eu-west-1.amazonaws.com"),
            "3.250.10.11",
            443,
            Some(AMAZON),
            posture,
        ),
    ];
    for s in &edamame_only {
        assert!(
            !conforms(&model, "edamame", s),
            "edamame: {:?} must not conform",
            s.dst_domain
        );
    }
    // The Azure suffixes are covered by no other list either, from any
    // process. (The `builder` list's own provider entries still cover the
    // Google and Amazon names above.)
    for list in ALL_LISTS {
        for process in [posture, None, Some("curl")] {
            for name in [
                "othertenant.blob.core.windows.net",
                "productionresultssa99.blob.core.windows.net",
                "xproductionresultssa1.blob.core.windows.net",
                "othertenant-a1b2c3.z01.azurefd.net",
            ] {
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
    // The names that replace them still conform where they are listed.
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

#[test]
fn github_windows_covers_its_runner_endpoints() {
    let model = builtin();
    let json: WhitelistsJSON = serde_json::from_str(&whitelists_json()).unwrap();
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
        // EDAMAME's own traffic.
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
            Some((396982, "GOOGLE-CLOUD-PLATFORM")),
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
}
