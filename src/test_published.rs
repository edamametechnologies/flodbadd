//! The published lists of this crate, for the tests: a server in the test
//! process that answers with the embedded snapshots.
//!
//! The tests of an update check what a download does to a list, not GitHub:
//! read from GitHub they failed whenever it answered 503, and right after a
//! publication, while the signed manifest did not name the new file yet. One
//! test reads the published lists themselves
//! (`the_published_lists_parse_with_this_code`).

use crate::port_vulns_db::port_vulns_json;
use crate::profiles_db::device_profiles_json;
use crate::sensitive_paths_db::sensitive_paths_json;
use crate::vendor_vulns_db::vendor_vulns_json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::OnceLock;
use std::time::Duration;
use threatmodels_rs::{CloudModel, CloudSignature};

/// `model`, updated from this process and without the signed manifest of the
/// published files, which names none of these.
pub(crate) fn from_this_process<T>(model: CloudModel<T>) -> CloudModel<T>
where
    T: CloudSignature + Send + Sync + Clone + 'static,
{
    model.with_base_url(origin()).with_authenticator(None)
}

fn origin() -> &'static str {
    static ORIGIN: OnceLock<String> = OnceLock::new();
    ORIGIN.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port for the lists");
        let base = format!("http://{}", listener.local_addr().expect("its address"));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || answer(stream));
            }
        });
        base
    })
}

/// One request, one answer: the file, or 404 for any other path, as GitHub
/// answers for a branch that does not exist.
fn answer(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut head = Vec::new();
    let mut part = [0u8; 1024];
    while !head.windows(4).any(|end| end == b"\r\n\r\n") {
        match stream.read(&mut part) {
            Ok(n) if n > 0 => head.extend_from_slice(&part[..n]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let (status, body) = match head.split_whitespace().nth(1).and_then(published_file) {
        Some(body) => ("200 OK", body),
        None => ("404 Not Found", String::new()),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// The embedded snapshot, or the signature it carries, that `path` names on
/// branch `main`.
fn published_file(path: &str) -> Option<String> {
    let file = path.strip_prefix("/main/")?;
    let (list, signature_only) = match file.strip_suffix(".sig") {
        Some(name) => (name, true),
        None => (file.strip_suffix(".json")?, false),
    };
    let json: String = match list {
        "lanscan-profiles-db" => device_profiles_json(),
        "lanscan-port-vulns-db" => port_vulns_json(),
        "lanscan-vendor-vulns-db" => vendor_vulns_json(),
        "sensitive-paths-db" => sensitive_paths_json(),
        _ => return None,
    };
    if !signature_only {
        return Some(json);
    }
    let list: serde_json::Value = serde_json::from_str(&json).expect("the snapshot is JSON");
    Some(
        list["signature"]
            .as_str()
            .expect("the snapshot is signed")
            .to_string(),
    )
}

/// Whether an update failed because GitHub did not serve the file: an answer
/// of its own fault, or none after the attempts. A file that is not there
/// (404) is a failure of what is published.
fn not_served(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}");
    text.contains("HTTP Status: 5")
        || text.contains("HTTP Status: 429")
        || (text.contains("Failed to fetch") && text.contains("attempts:"))
}

#[test]
fn only_a_file_github_does_not_serve_is_not_measured() {
    let refused = |status: &str| {
        anyhow::anyhow!("Failed to fetch data from: https://x/y.json. HTTP Status: {status}")
            .context("Failed to fetch signature from: https://x/y.sig")
    };
    assert!(not_served(&refused("503 Service Unavailable")));
    assert!(not_served(&refused("429 Too Many Requests")));
    assert!(!not_served(&refused("404 Not Found")));
    assert!(not_served(&anyhow::anyhow!(
        "Failed to fetch https://x/y.json after 3 attempts: operation timed out"
    )));
    assert!(!not_served(&anyhow::anyhow!("Failed to parse JSON data")));
}

/// The files published on `main` parse with this code: with one that does
/// not, every client keeps its embedded snapshot and ignores what is
/// published. Reads GitHub; a list it does not serve is said to be not
/// measured, and does not fail the test.
#[tokio::test]
async fn the_published_lists_parse_with_this_code() {
    use threatmodels_rs::UpdateStatus;

    async fn check<T, F>(name: &str, embedded: &str, parser: F)
    where
        T: CloudSignature + Send + Sync + Clone + 'static,
        F: Fn(&str) -> anyhow::Result<T>,
    {
        // The published file as it is, whether the signed manifest names it
        // yet or not.
        let model = CloudModel::initialize(name.to_string(), embedded, &parser)
            .expect("the embedded snapshot parses")
            .with_authenticator(None);
        match model.update("main", true, &parser).await {
            Ok(status) => assert_eq!(status, UpdateStatus::Updated, "{name}"),
            Err(error) if not_served(&error) => {
                println!("{name}: not measured, GitHub did not serve it: {error:#}")
            }
            Err(error) => panic!("{name}: {error:#}"),
        }
    }

    check(
        "lanscan-profiles-db.json",
        &device_profiles_json(),
        |data| {
            Ok(crate::profiles::DeviceTypeList::new_from_json(
                serde_json::from_str(data)?,
            ))
        },
    )
    .await;
    check("lanscan-port-vulns-db.json", &port_vulns_json(), |data| {
        Ok(crate::port_vulns::VulnerabilityPortInfoList::new_from_json(
            serde_json::from_str(data)?,
        ))
    })
    .await;
    check(
        "lanscan-vendor-vulns-db.json",
        &vendor_vulns_json(),
        |data| {
            Ok(crate::vendor_vulns::VulnerabilityInfoList::new_from_json(
                serde_json::from_str(data)?,
            ))
        },
    )
    .await;
    check(
        "sensitive-paths-db.json",
        &sensitive_paths_json(),
        crate::sensitive_paths::catalog_from_published_json,
    )
    .await;
}
