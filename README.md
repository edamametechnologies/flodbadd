# Flodbadd

Flodbadd is the host visibility library behind [EDAMAME Security](https://github.com/edamametechnologies/edamame_security):
it sees the network sessions of a machine, the processes behind them, and what
those processes do to files and to each other.

- **Network half:** live packet capture turned into enriched sessions (DNS,
  TLS server names, ASN, owning process), checked against whitelists and
  blacklists and scored by an on-device anomaly model.
- **Kernel half:** one observe-only sensor per desktop platform (Endpoint
  Security on macOS, Event Tracing for Windows, eBPF and fanotify on Linux)
  that attributes sessions and file writes to processes at kernel time and
  streams process lifecycle and cross-process memory access.
- **File integrity monitoring:** file events with the process that wrote,
  deleted or renamed them.
- **LAN discovery:** neighbor scanning, mDNS, device profiling and port
  vulnerability lookups.

Every sensor is observe-only and fail-open: flodbadd never blocks or delays a
syscall, and when a sensor cannot start (missing privilege, entitlement or
kernel support) its consumers fall back to polling and report the sensor's
status.

---

## Platform support

| Platform | Packet capture | Kernel sensor | Without the sensor | Privileges |
|---|---|---|---|---|
| macOS | libpcap | Endpoint Security (`endpointsecurity`), macOS 13+ | libproc, FSEvents, `lsof` | Root; Endpoint Security also needs its entitlement and an embedded provisioning profile |
| Linux | libpcap | eBPF via Aya (`ebpf`, x86_64 and aarch64, kernel 5.8+), fanotify | netstat2, inotify, `lsof` | `CAP_NET_RAW` for capture; root (`CAP_SYS_ADMIN`) for eBPF and fanotify |
| Windows | Npcap | ETW, two sessions (`etw`) | netstat2, open-handle queries | Administrator; ETW needs Administrator or LocalSystem |
| iOS / Android | -- | -- | -- | The library builds (CI checks both); capture and the sensors are desktop only |

What each sensor adds:

| | macOS | Windows | Linux |
|---|---|---|---|
| Session to process | libproc names the pid; the process table adds identity and lineage at kernel time | TcpIp events, consulted before netstat2 (which already resolves instant-close sessions) | kprobes on `tcp_v4_connect` / `tcp_v6_connect` / `tcp_set_state` |
| File writer attribution | The Endpoint Security file events are the FIM event source | FileIo events: writers, and who deleted or renamed | fanotify writer group, a creation group for new directories, and a removal group: who deleted or renamed |
| Process events | exec / fork / exit, plus a rundown of running processes | Process start / end, plus the DCStart rundown | `sched_process_*` tracepoints |
| Cross-process memory access | `GET_TASK`, `GET_TASK_READ` | `PsOpenProcess` (Kernel-Audit-API-Calls) | `ptrace_may_access` kprobe |
| Credential-file opens | A second client with target-path muting | FileIo opens | fanotify open marks |

---

## Cargo features

| Feature | Enables |
|---|---|
| `packetcapture` | Live packet capture, session tracking, DNS, process attribution |
| `caller-lookup` | The processes behind a local connection (`local_peer`), without packet capture; `packetcapture` turns it on. Never with `appstore` |
| `asyncpacketcapture` | Async channel-based packet delivery (with `packetcapture`) |
| `fim` | File integrity monitoring (`notify`, BLAKE3 hashing) |
| `endpointsecurity` | macOS Endpoint Security sensor |
| `etw` | Windows ETW sensor |
| `ebpf` | Linux eBPF sensor and the fanotify credential-open sensor; with `fim`, the fanotify writer tables |
| `platform_certs` | Default. Use the OS certificate store for downloads (enterprise TLS inspection proxies) |
| `appstore` | App Store builds only: no private process-enumeration API, hence no process lineage |
| `lock-diagnostics` | Lock hold-time and contention instrumentation in release builds |
| `examples` | Build the example binaries |

A full desktop build: `packetcapture,asyncpacketcapture,fim` plus the sensor of
the platform (`endpointsecurity`, `etw` or `ebpf`).

---

## Documentation

| Document | Covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Module map, data flow, sessions and retention, the FIM path, the kernel sensors, the process-event stream |
| [L7.md](L7.md) | Session-to-process attribution on each platform, with benchmarks |
| [ENDPOINTSECURITY.md](ENDPOINTSECURITY.md) | The macOS sensor: events, tables, FIM source, requirements |
| [ETW.md](ETW.md) | The Windows sensor: both sessions, what they decode and feed |
| [EBPF.md](EBPF.md) | The Linux sensor: eBPF programs, fanotify, requirements, troubleshooting |
| [ANALYZER.md](ANALYZER.md) | Anomaly detection: features, model, thresholds |
| [WHITELISTS.md](WHITELISTS.md), [CDN.md](CDN.md) | Whitelist format, matching and generation |
| [PROFILES.md](PROFILES.md) | Device profiling |
| [GAPS.md](GAPS.md) | Known limitations |

---

## Usage

```toml
[dependencies]
flodbadd = { git = "https://github.com/edamametechnologies/flodbadd", features = ["packetcapture", "asyncpacketcapture"] }
```

### Session capture

```rust
use flodbadd::capture::FlodbaddCapture;
use flodbadd::interface::get_valid_network_interfaces;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let interfaces = get_valid_network_interfaces();
    let capture = FlodbaddCapture::new();
    capture.start(&interfaces).await?;

    tokio::time::sleep(std::time::Duration::from_secs(30)).await;

    // What is captured now, and what ended without being asked
    println!("Capturing on {:?}", capture.capture_run().await.running);

    // false = every session; true = only those modified since the last call
    let sessions = capture.get_sessions(false).await;
    println!("Captured {} sessions", sessions.len());
    for session in &sessions {
        if let Some(l7) = &session.l7 {
            println!("{:?} by {} (pid {})", session.dst_domain, l7.process_path, l7.pid);
        }
    }

    capture.stop().await;
    Ok(())
}
```

### Whitelists and blacklists

```rust
let blacklisted = capture.get_blacklisted_sessions(false).await;
println!("{} sessions to blacklisted addresses", blacklisted.len());

if !capture.get_whitelist_conformance().await {
    let exceptions = capture.get_whitelist_exceptions(false).await;
    println!("{} sessions outside the whitelist", exceptions.len());
}

capture
    .set_custom_blacklists(r#"{
        "date": "2026-01-01",
        "signature": "",
        "blacklists": [{ "name": "custom_threats", "ip_ranges": ["192.0.2.0/24"] }]
    }"#)
    .await?;
```

### File integrity monitoring (`fim`)

```rust
use flodbadd::fim::{FimConfig, FimWatcher};

let watcher = FimWatcher::start(vec!["/etc".into()], FimConfig::default())?;
// ...
for event in watcher.get_events(false).await {
    println!("{} {} by {:?} (pid {:?})", event.event_type, event.path, event.process_path, event.process_pid);
}
println!("{:?}", watcher.delivery_status());
watcher.stop();
```

### Process events

```rust
// Filled by whichever sensor is running; empty when none is.
for event in flodbadd::process_events::recent(100) {
    println!("{:?} pid {} {}", event.kind, event.pid, event.process_path);
}
println!("{:?}", flodbadd::process_events::counters());
```

More in [examples/](examples/): `capture_sessions`, `session_analyzer`,
`lan_scan`, `whitelist_management`, `process_events_monitor` (the sensor
stream live, on any platform) and `etw_file_deletes` (Windows: who wrote,
deleted and renamed each file, end to end). Build them with the `examples`
feature.

---

## Anomaly detection

`SessionAnalyzer` scores each session with an Extended Isolation Forest
trained on the host's own recent traffic; nothing leaves the device. The
embedding application feeds it sessions (`analyze_sessions`); capture does not
drive it on its own.

- **12 features per session:** how common the process is and how common the
  destination port is in the training window (frequency-encoded), duration,
  bytes, packets, segment interarrival, packet rate, missed data and segment
  count (log scale), in/out ratio, average packet size and interarrival
  regularity. Each is standardised with a robust scaler fitted at training.
- **Model:** 100 trees, sample size up to 256, trained on a window of 800
  flow samples (blacklisted sessions excluded), retrained every hour with the
  thresholds.
- **Thresholds:** the 99.5th (`anomaly:suspicious`) and 99.75th
  (`anomaly:abnormal`) percentiles of the training scores.
- **Warm-up:** nothing is classified for the first 3 minutes and until 200
  distinct samples were seen; sessions read `anomaly:normal/warming_up` meanwhile.

Tags are comma-joined in the session's `criticality` (for example
`anomaly:suspicious,blacklist:firehol_level1`), and a non-normal tag carries
the score, the thresholds and the features that stood out. Sessions are
re-evaluated as the model changes. See [ANALYZER.md](ANALYZER.md).

```rust
use flodbadd::analyzer::SessionAnalyzer;

let analyzer = SessionAnalyzer::new();
analyzer.start().await;
let result = analyzer.analyze_sessions(&mut sessions).await;
println!("{} anomalous in this batch", result.batch_anomalous_count);
for session in analyzer.get_anomalous_sessions().await {
    println!("{} -> {} {}", session.session.src_ip, session.session.dst_ip, session.criticality);
}
analyzer.stop().await;
```

---

## Whitelists

Whitelists describe the traffic a host is expected to produce: endpoints by
domain (exact or wildcard), IP or CIDR, port or port range, protocol, AS
number, country or owner, and process, with inheritance between lists
(`extends`). Flodbadd can also build a whitelist from observed sessions
(`create_custom_whitelists`), extend one with the egress sessions it does not
cover, read under the host-ownership policy (`augment_custom_whitelists`), and
compare two (`compare_whitelist`). See [WHITELISTS.md](WHITELISTS.md) and, for
CDN traffic, [CDN.md](CDN.md).

A custom whitelist replaces the built-in ones, so it must define
`custom_whitelist` and resolve every `extends` within the same JSON; one that
does not is refused and the current lists stay in place:

```rust
capture
    .set_custom_whitelists(r#"{
        "date": "2026-01-01",
        "whitelists": [
            { "name": "base", "endpoints": [
                { "domain": "*.company.com", "port": 443, "protocol": "TCP",
                  "description": "Corporate HTTPS traffic" } ] },
            { "name": "custom_whitelist", "extends": ["base"], "endpoints": [
                { "domain": "api.github.com", "port": 443, "protocol": "TCP" } ] }
        ]
    }"#)
    .await;
```

---

## Building and testing

The sensors need privileges, so the platform test targets run as root or
elevated, with the platform's sensor feature on:

```bash
make macos_test       # signs the test binaries for Endpoint Security first
make linux_test       # eBPF + fanotify, as root
make windows_test     # ETW, from an elevated shell

make anomaly_test     # anomaly detection scenarios
make metrics_test

make macos_benchmark  # L7 attribution benchmark, with and without the sensor:
make macos_benchmark_no_es   # see L7.md (linux_/windows_ variants too)
```

eBPF builds on Linux need `clang`, `llvm`, `libbpf-dev` and the kernel
headers. Windows builds download the Npcap SDK. CI runs the suite on macOS,
Linux (x86_64 and aarch64, glibc and musl containers) and Windows.

`tools/doc_sync_check.py` checks that the paths, make targets, features and
Rust names these documents cite still exist; CI runs it.

---

## Privacy

- All analysis runs on the device. The library's own outbound traffic is the
  download of its public data models, the DNS lookups below, and the probes of
  LAN discovery when it is used.
- While a capture runs, the library by default asks public DNS services for the host
  names of the source and destination addresses of the sessions, local ones
  included: Google (8.8.8.8, 8.8.4.4), then Cloudflare (1.1.1.1, 1.0.0.1),
  then Quad9 (9.9.9.9, 149.112.112.112), or their IPv6 addresses, each asked
  only when the one before gave no name. It does not use the resolver
  configured on the device. These services see the addresses looked up and the
  public address of the device. An address the capture already named from an
  observed DNS answer is normally not looked up. A caller that turns on the
  measurement of destination names also has the names found looked up there.
  `FlodbaddCapture::set_name_lookup` asks the device's own resolvers instead
  (`NameLookup::System`), or nobody (`NameLookup::None`).
- The process-event stream never stores a command line: only a SHA-256 digest
  of it and the argument count.
- The kernel tables hold process identities and file paths, bounded and
  expired. The only file content read is the file monitor's BLAKE3 hash of
  sensitive files (up to 10 MB).

---

## License

Licensed under the Apache License, Version 2.0, except the eBPF programs in
`ebpf/l7_ebpf_program`, which are licensed under MIT or GPL-2.0-only at your
choice, as their objects tell the kernel ("Dual MIT/GPL").

The names of the embedded port list come from IANA's port-number registry
(CC0 1.0). The embedded port and vendor vulnerability lists copy names and
descriptions from the CVE List, Copyright © 1999-2026, The MITRE Corporation;
each carries MITRE's notice and licence under its `notice` key.
