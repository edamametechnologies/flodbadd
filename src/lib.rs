pub mod analyzer;
pub mod arp;
pub mod asn;
pub mod asn_db;
pub mod asn_v4_db;
pub mod asn_v6_db;
pub mod blacklists;
pub mod blacklists_db;
pub mod broadcast;
/// The engine a WiX Burn bundle copies out of its image, from the bundle's
/// own headers (pure; tested on every host). The file monitor reads it on
/// Windows only.
#[cfg(all(feature = "fim", any(target_os = "windows", test)))]
mod burn_engine;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod capture;
/// How far the clock that stamps a capture's packets is behind the system's.
/// Always compiled: the application reads it from its helper.
pub mod capture_clock;
/// How a capture task ended: asked, failed or killed. Always compiled: the
/// application reads it from its helper.
pub mod capture_end;
/// Why a packet capture did not start, and when that is logged.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod capture_start;
/// Bounded waits for child processes that never leave a zombie behind.
pub mod child_reap;
pub mod cloud_model_fallback;
/// Recent cold credential-file opens (kernel open notifications).
pub mod credential_opens;
pub mod device_info;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod dns;
pub mod dns_ebpf;
pub mod error;
/// ETW kernel `FileIo` payload decoding (pure; tested on every host).
pub mod etw_fileio_payload;
/// Which process held a pid at a given time, and its image, whatever the
/// order the ETW events are read in (pure; tested on every host).
pub mod etw_pid_lives;
/// ETW kernel `Process` payload decoding (pure; tested on every host).
pub mod etw_process_payload;
/// Process starts held until Windows names their image (pure; tested on every
/// host).
pub mod etw_start_hold;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub mod fim;
/// FIM watch roots, published for the kernel-time attribution sensors.
/// Always compiled: the sensors that consult it are gated on independent
/// features, and a predicate that vanishes under a `#[cfg]` stops confining.
pub mod fim_attribution;
/// The file monitor's delivery probe: whether events still reach the watcher.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub mod fim_delivery;
/// Endpoint Security as the FIM event source (macOS): the ES handler hands
/// file events under the FIM roots, writer attached, to the watcher.
#[cfg(all(target_os = "macos", feature = "fim"))]
pub mod fim_es;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub mod fim_events;
/// Kernel-time FIM writer attribution (fanotify). Linux only; rides the
/// `ebpf` feature set for the `nix` dependency and `fim` for the watcher.
#[cfg(all(target_os = "linux", feature = "fim", feature = "ebpf"))]
pub mod fim_fanotify;
/// Whether a process's descriptor holds the file its path names for reading
/// (Linux; its rules are pure and tested on every host).
#[cfg(any(target_os = "linux", test))]
mod held_file;
pub mod interface;
pub mod ip;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod l7;
pub mod l7_ebpf;
/// Endpoint-consistency rule shared by the socket-table, cache and libproc
/// attribution fallbacks. Always compiled: `l7_macos` uses it without
/// `packetcapture`.
pub mod l7_endpoints;
pub mod l7_es;
pub mod l7_etw;
#[cfg(target_os = "macos")]
pub mod l7_macos;
pub mod l7_trait;
#[cfg(target_os = "linux")]
pub mod linux_process;
/// Whether this process downloads the published lists while it captures.
pub mod list_updates;
/// The processes holding the client end of a loopback connection, and the
/// live parent chain of a process. Always compiled: the resolvers are gated
/// inside (`caller-lookup`), and a build without one answers unmeasured.
pub mod local_peer;
pub mod mdns;
pub mod name_lookup;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub mod neighbors;
pub mod process_args;
pub mod process_events;
#[cfg(target_os = "windows")]
pub mod windows_npcap;
#[cfg(target_os = "windows")]
pub use windows_npcap as npcap_utils; // backward-compatible re-export
pub mod dns_patterns;
pub mod open_files;
pub mod oui;
pub mod oui_db;
/// The processes this product launched for its own checks, recorded from
/// their handles so the file monitor can tell their writes by a measured
/// fact (Windows; always compiled, empty elsewhere).
pub mod own_checks;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod packets;
pub mod packetstats;
#[cfg(any(
    all(any(target_os = "macos", target_os = "linux"), feature = "fim"),
    all(target_os = "linux", feature = "ebpf")
))]
mod plain_open;
pub mod port_info;
pub mod port_vulns;
pub mod port_vulns_db;
pub mod profiles;
pub mod profiles_db;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod resolver;
pub mod sensitive_paths;
pub mod sensitive_paths_db;
/// What a reader of the session map has already been given.
pub(crate) mod session_cursor;
pub mod sessions;
pub mod shared_infrastructure_db;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub mod sni;
/// The processes recorded per file under the configured store roots. Always
/// compiled: the sensors that feed it are gated on independent features.
pub mod store_writers;
pub mod task;
/// Temp-directory predicate shared with the core detector (always compiled).
pub mod temp_paths;
#[cfg(test)]
mod test_logs;
#[cfg(test)]
mod test_published;
pub mod vendor_vulns;
pub mod vendor_vulns_db;
pub mod vulnerability_info;
pub mod whitelists;
pub mod whitelists_db;
pub mod win_path_normalize;

// Automatic initialization for Windows tests - adds Npcap DLL directory to PATH
#[cfg(all(test, target_os = "windows"))]
mod test_init {
    use crate::npcap_utils;

    #[ctor::ctor]
    fn init_npcap_path() {
        // Use shared utility to configure Npcap runtime
        match npcap_utils::configure_npcap_runtime() {
            Ok(_) => {
                let npcap_dir = npcap_utils::get_npcap_dir();
                println!(
                    "[Test Init] ✓ Npcap DLL path configured: {}",
                    npcap_dir.display()
                );
            }
            Err(e) => {
                println!(
                    "[Test Init] [WARN] Warning: Failed to configure Npcap: {}",
                    e
                );
                println!("[Test Init] Tests may fail with STATUS_DLL_NOT_FOUND");
            }
        }
    }
}
