//! Replay of recorded sessions against two versions of a whitelists file.
//!
//! A change to the published named whitelists reaches every client at its
//! next model refresh, so it is replayed before it ships: every recorded
//! session is evaluated against each named list of the old file and of the
//! new one, with the matcher the capture uses (`Whitelists::match_session`,
//! and `endpoint_matches_fields`, which it applies to each entry). The
//! report says, per list and per session, whether the session conforms on
//! each side and which entries cover it there.
//!
//! Ignored by default: it reads the files named in the environment.
//!
//! ```text
//! WHITELIST_REPLAY_OLD=<old whitelists JSON> \
//! WHITELIST_REPLAY_NEW=<new whitelists JSON> \
//! WHITELIST_REPLAY_SESSIONS=<sessions JSON> \
//! WHITELIST_REPLAY_OUT=<report JSON> \
//! [WHITELIST_REPLAY_LISTS=github_ubuntu,github_macos] \
//! cargo test --lib -- --ignored replay_recorded_sessions_against_two_whitelist_files
//! ```
//!
//! The sessions file is a JSON array of objects with `ip`, `port`, `protocol`
//! (`TCP` or `UDP`), and `domain`, `as_number`, `as_country`, `as_owner` and
//! `process`, each of which may be null (a null `domain` is a destination
//! without a name). An optional `domain_source` (`Forward`, `SNI` or
//! `Reverse`) says where the name came from; without it the name is read as
//! one the session's own traffic gave (not a reverse lookup). Other fields
//! are ignored. Without `WHITELIST_REPLAY_LISTS` every list of the new file
//! is replayed.

use super::*;
use crate::asn_db::Record;
use crate::sessions::{Protocol, SessionL7};

#[derive(Debug, Deserialize)]
struct RecordedSession {
    domain: Option<String>,
    ip: String,
    port: u16,
    protocol: String,
    as_number: Option<u32>,
    as_country: Option<String>,
    as_owner: Option<String>,
    process: Option<String>,
    domain_source: Option<String>,
}

impl RecordedSession {
    fn session_info(&self) -> SessionInfo {
        let protocol = match self.protocol.to_ascii_uppercase().as_str() {
            "TCP" => Protocol::TCP,
            "UDP" => Protocol::UDP,
            other => panic!("unknown protocol {:?} in a recorded session", other),
        };
        let dst_ip: IpAddr = self
            .ip
            .parse()
            .unwrap_or_else(|e| panic!("bad address {:?} in a recorded session: {}", self.ip, e));
        let src_ip: IpAddr = if dst_ip.is_ipv4() {
            "10.1.0.4".parse().unwrap()
        } else {
            "fd00::4".parse().unwrap()
        };
        let dst_domain_type = match self.domain_source.as_deref() {
            None => DomainResolutionType::None,
            Some("Forward") => DomainResolutionType::Forward,
            Some("SNI") => DomainResolutionType::SNI,
            Some("Reverse") => DomainResolutionType::Reverse,
            Some(other) => panic!("unknown domain_source {:?} in a recorded session", other),
        };
        SessionInfo {
            session: Session {
                protocol,
                src_ip,
                src_port: 50123,
                dst_ip,
                dst_port: self.port,
            },
            is_local_src: true,
            is_self_src: true,
            dst_domain: self.domain.clone(),
            dst_domain_type,
            dst_asn: self.as_number.map(|as_number| Record {
                as_number,
                country: self.as_country.clone().unwrap_or_default(),
                owner: self.as_owner.clone().unwrap_or_default(),
            }),
            l7: self.process.as_ref().map(|process_name| SessionL7 {
                process_name: process_name.clone(),
                ..SessionL7::default()
            }),
            ..SessionInfo::default()
        }
    }
}

/// One list of one file: its entries with inheritance, in the order the
/// matcher reads them, and for each session whether it conforms and which
/// entries cover it.
fn replay_list(
    model: &Whitelists,
    name: &str,
    sessions: &[SessionInfo],
) -> (
    Vec<WhitelistEndpoint>,
    Vec<(bool, Option<String>, Vec<usize>)>,
) {
    let entries = model
        .get_all_endpoints(name, &mut HashSet::new())
        .unwrap_or_else(|e| panic!("whitelist {:?} cannot be flattened: {}", name, e));
    let results = sessions
        .iter()
        .map(|session| {
            let (conforms, reason) = model.match_session(name, session);
            let fields = SessionFields::of(session);
            let covering: Vec<usize> = entries
                .iter()
                .enumerate()
                .filter(|(_, endpoint)| endpoint_matches_fields(&fields, endpoint).0)
                .map(|(index, _)| index)
                .collect();
            assert_eq!(
                conforms,
                !covering.is_empty(),
                "list {:?}: a session conforms exactly when one of the list's entries covers it",
                name
            );
            (conforms, reason, covering)
        })
        .collect();
    (entries, results)
}

fn load_whitelists(path: &str) -> Whitelists {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
    let json: WhitelistsJSON =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} does not parse: {}", path, e));
    Whitelists::new_from_json(json)
}

#[test]
#[ignore = "replays the sessions file named in WHITELIST_REPLAY_SESSIONS"]
fn replay_recorded_sessions_against_two_whitelist_files() {
    let var = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("{} is not set (see the module doc)", name))
    };
    let old = load_whitelists(&var("WHITELIST_REPLAY_OLD"));
    let new = load_whitelists(&var("WHITELIST_REPLAY_NEW"));
    let sessions_path = var("WHITELIST_REPLAY_SESSIONS");
    let recorded: Vec<RecordedSession> = serde_json::from_str(
        &std::fs::read_to_string(&sessions_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", sessions_path, e)),
    )
    .unwrap_or_else(|e| panic!("{} does not parse: {}", sessions_path, e));
    let sessions: Vec<SessionInfo> = recorded.iter().map(RecordedSession::session_info).collect();

    let lists: Vec<String> = match std::env::var("WHITELIST_REPLAY_LISTS") {
        Ok(names) => names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect(),
        Err(_) => {
            let mut names: Vec<String> = new
                .whitelists
                .iter()
                .map(|entry| entry.key().clone())
                .collect();
            names.sort();
            names
        }
    };

    let mut report = serde_json::Map::new();
    for name in &lists {
        let (old_entries, old_results) = replay_list(&old, name, &sessions);
        let (new_entries, new_results) = replay_list(&new, name, &sessions);
        let rows: Vec<serde_json::Value> = old_results
            .into_iter()
            .zip(new_results)
            .enumerate()
            .map(
                |(
                    index,
                    ((old_conforms, _, old_covering), (new_conforms, new_reason, new_covering)),
                )| {
                    serde_json::json!({
                        "index": index,
                        "old": old_conforms,
                        "new": new_conforms,
                        "old_entries": old_covering,
                        "new_entries": new_covering,
                        "new_reason": new_reason,
                    })
                },
            )
            .collect();
        let newly_failing = rows
            .iter()
            .filter(|row| row["old"] == true && row["new"] == false)
            .count();
        let newly_conforming = rows
            .iter()
            .filter(|row| row["old"] == false && row["new"] == true)
            .count();
        println!(
            "{}: {} sessions, {} conform before and not after, {} conform after and not before",
            name,
            rows.len(),
            newly_failing,
            newly_conforming
        );
        report.insert(
            name.clone(),
            serde_json::json!({
                "old_entries": old_entries,
                "new_entries": new_entries,
                "sessions": rows,
            }),
        );
    }
    let out = var("WHITELIST_REPLAY_OUT");
    std::fs::write(
        &out,
        serde_json::to_string_pretty(&serde_json::Value::Object(report)).unwrap(),
    )
    .unwrap_or_else(|e| panic!("cannot write {}: {}", out, e));
}
