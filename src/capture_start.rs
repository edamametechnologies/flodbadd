//! Why a packet capture did not start, and when that is logged.
//!
//! The product asks for a start again for as long as the capture is wanted,
//! every few minutes, and a host without Npcap, or with no interface to
//! capture on, answers each of them the same way. Such a condition of the
//! host is a warning; a failure of the capture itself is an error, which
//! reports upstream, so its text is stable and the detail (a device name, a
//! library's message) goes in a warning after it. Either is logged when it is
//! news: once when the capture stops starting for a cause, again when the
//! cause changes or after a start that worked. Every attempt in between is
//! at debug level, and every failed start still returns its error.

use std::sync::atomic::{AtomicU8, Ordering};
use tracing::{debug, error, warn};

/// Why no capture task runs after a start or a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaptureStartCause {
    // 0 is `StartFailureLog`'s "nothing logged".
    /// Npcap is not installed (Windows).
    PcapNotInstalled = 1,
    /// The pcap library lists no device to capture on.
    NoDevice = 2,
    /// The pcap library lists no device for the host's usable interfaces,
    /// and the one it offers instead is none of them (a loopback, an adapter
    /// that is not connected).
    NoMatchingInterface = 3,
    /// The pcap library is there and fails to list its devices.
    DeviceListFailed = 4,
    /// No capture task was left running, and no step of the start said why.
    Unexplained = 5,
    /// The process may not capture (no root, no `CAP_NET_RAW`).
    NoCaptureRights = 6,
    /// No device of the capture opened, for another reason.
    DeviceNotOpened = 7,
    /// The capture ran, and stopped because reading its devices failed.
    ReadFailed = 8,
}

impl CaptureStartCause {
    /// Whether the host, not the product, keeps the capture from starting:
    /// a start works again once the host has Npcap or a usable interface.
    pub fn is_host_condition(self) -> bool {
        match self {
            CaptureStartCause::PcapNotInstalled
            | CaptureStartCause::NoDevice
            | CaptureStartCause::NoMatchingInterface
            | CaptureStartCause::NoCaptureRights => true,
            CaptureStartCause::DeviceListFailed
            | CaptureStartCause::Unexplained
            | CaptureStartCause::DeviceNotOpened
            | CaptureStartCause::ReadFailed => false,
        }
    }

    /// Why a device did not open, from what the pcap library said: it gives
    /// a text and no code, and each system has its own for missing rights.
    pub(crate) fn of_open_failure(library_message: &str) -> Self {
        const NO_RIGHTS: [&str; 4] = [
            "not permitted",
            "ermission denied",
            "privileges may be required",
            "CAP_NET_RAW may be required",
        ];
        if NO_RIGHTS.iter().any(|text| library_message.contains(text)) {
            CaptureStartCause::NoCaptureRights
        } else {
            CaptureStartCause::DeviceNotOpened
        }
    }

    /// The cause in words: the same text for every host and every attempt.
    fn text(self) -> &'static str {
        match self {
            CaptureStartCause::PcapNotInstalled => "Npcap is not installed",
            CaptureStartCause::NoDevice => "there is no device to capture on",
            CaptureStartCause::NoMatchingInterface => {
                "the capture device is none of the usable interfaces"
            }
            CaptureStartCause::DeviceListFailed => "the pcap library cannot list its devices",
            CaptureStartCause::Unexplained => "no capture task was left running",
            CaptureStartCause::NoCaptureRights => "the process has no right to capture",
            CaptureStartCause::DeviceNotOpened => "no capture device opened",
            CaptureStartCause::ReadFailed => "reading the capture device keeps failing",
        }
    }
}

/// A capture that did not start or restart. `FlodbaddCapture::start` and
/// `FlodbaddCapture::restart` return it inside their `anyhow::Error`, and
/// have logged its cause when it was news: a caller that finds it there
/// (`anyhow::Error::is`) has nothing to log as an error. It reads as its
/// message alone.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct CaptureStartError {
    pub(crate) cause: CaptureStartCause,
    message: String,
}

impl CaptureStartError {
    pub fn new(cause: CaptureStartCause, message: impl Into<String>) -> Self {
        Self {
            cause,
            message: message.into(),
        }
    }
}

/// The cause a capture's failed starts were last logged for, 0 for none.
#[derive(Debug, Default)]
pub(crate) struct StartFailureLog(AtomicU8);

impl StartFailureLog {
    /// The capture runs: the next failure is news, whatever its cause. A
    /// device that opens and then fails to be read is started again and
    /// again: that cause stays the one logged until a packet is read
    /// ([`Self::packet_read`]).
    pub(crate) fn started(&self) {
        let last = self.0.load(Ordering::Acquire);
        if last != CaptureStartCause::ReadFailed as u8 {
            // A failure logged in between stays the last one.
            let _ = self
                .0
                .compare_exchange(last, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// The first packet of a capture task was read.
    pub(crate) fn packet_read(&self) {
        self.0.store(0, Ordering::Release);
    }

    /// Whether `cause` is not the one logged last, and remember it.
    fn is_news(&self, cause: CaptureStartCause) -> bool {
        self.0.swap(cause as u8, Ordering::AcqRel) != cause as u8
    }

    /// Log a start or restart that failed. The message of `failure` may name
    /// a device: it never enters the error line.
    pub(crate) fn failed(&self, failure: &CaptureStartError) {
        let cause = failure.cause;
        if !self.is_news(cause) {
            debug!("Packet capture still off, {}: {}", cause.text(), failure);
        } else if cause.is_host_condition() {
            warn!("Packet capture off, {}: {}", cause.text(), failure);
        } else {
            error!("Packet capture failed to start: {}", cause.text());
            warn!("Packet capture start failure: {}", failure);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_logs;

    const CAUSES: [CaptureStartCause; 8] = [
        CaptureStartCause::PcapNotInstalled,
        CaptureStartCause::NoDevice,
        CaptureStartCause::NoMatchingInterface,
        CaptureStartCause::DeviceListFailed,
        CaptureStartCause::Unexplained,
        CaptureStartCause::NoCaptureRights,
        CaptureStartCause::DeviceNotOpened,
        CaptureStartCause::ReadFailed,
    ];

    #[test]
    fn what_the_host_lacks_is_a_host_condition_and_the_rest_is_not() {
        let host: Vec<CaptureStartCause> = CAUSES
            .into_iter()
            .filter(|cause| cause.is_host_condition())
            .collect();
        assert_eq!(
            host,
            [
                CaptureStartCause::PcapNotInstalled,
                CaptureStartCause::NoDevice,
                CaptureStartCause::NoMatchingInterface,
                CaptureStartCause::NoCaptureRights,
            ]
        );
    }

    /// The pcap library's own texts, on each system.
    #[test]
    fn missing_rights_are_read_from_the_librarys_text() {
        for text in [
            "socket: Operation not permitted",
            "eth0: You don't have permission to perform this capture on that device\n(socket: Operation not permitted)",
            "Attempt to create packet socket failed - CAP_NET_RAW may be required",
            "(cannot open BPF device) /dev/bpf0: Permission denied",
            "Attempt to open /dev/bpf0 failed - root privileges may be required",
        ] {
            assert_eq!(
                CaptureStartCause::of_open_failure(text),
                CaptureStartCause::NoCaptureRights,
                "{text}"
            );
        }
        for text in [
            "eth7: No such device exists",
            "BIOCSETIF failed: Device not configured",
            "",
        ] {
            assert_eq!(
                CaptureStartCause::of_open_failure(text),
                CaptureStartCause::DeviceNotOpened,
                "{text}"
            );
        }
    }

    /// A device that opens and then cannot be read is opened again for as
    /// long as the capture is wanted: one line, until a packet is read.
    #[test]
    fn a_capture_that_opens_and_never_reads_is_news_once() {
        let log = StartFailureLog::default();
        for attempt in 0..3 {
            log.started();
            assert_eq!(
                log.is_news(CaptureStartCause::ReadFailed),
                attempt == 0,
                "attempt {attempt}"
            );
        }
        log.packet_read();
        assert!(log.is_news(CaptureStartCause::ReadFailed));
        // Another cause is news at once, and a start that works after it
        // makes the next failure news again.
        assert!(log.is_news(CaptureStartCause::NoDevice));
        log.started();
        assert!(log.is_news(CaptureStartCause::NoDevice));
    }

    #[test]
    fn a_cause_is_news_once_until_it_changes_or_the_capture_starts() {
        let log = StartFailureLog::default();
        for cause in CAUSES {
            assert!(log.is_news(cause), "{cause:?} after another cause");
            assert!(!log.is_news(cause), "{cause:?} again");
            assert!(!log.is_news(cause), "{cause:?} a third time");
        }
        assert!(log.is_news(CaptureStartCause::NoDevice));
        log.started();
        assert!(
            log.is_news(CaptureStartCause::NoDevice),
            "the same cause after a start that worked"
        );
    }

    #[test]
    fn a_host_condition_is_one_warning_and_never_an_error() {
        for cause in CAUSES.into_iter().filter(|c| c.is_host_condition()) {
            let (_guard, logged) = test_logs::capture("Packet capture");
            let log = StartFailureLog::default();
            for _ in 0..5 {
                log.failed(&CaptureStartError::new(cause, "device-7"));
            }
            assert_eq!(logged.error(), 0, "{cause:?}");
            assert_eq!(logged.warn_or_error(), 1, "{cause:?}");
            assert_eq!(logged.debug_or_trace(), 4, "{cause:?}");
        }
    }

    #[test]
    fn a_product_failure_is_one_error_that_names_no_device() {
        for cause in CAUSES.into_iter().filter(|c| !c.is_host_condition()) {
            {
                let (_guard, logged) = test_logs::capture("Packet capture");
                let log = StartFailureLog::default();
                for _ in 0..5 {
                    log.failed(&CaptureStartError::new(cause, "device-7"));
                }
                assert_eq!(logged.error(), 1, "{cause:?}");
                // The error, then the warning with the detail.
                assert_eq!(logged.warn_or_error(), 2, "{cause:?}");
            }
            let (_guard, naming_the_device) = test_logs::capture("device-7");
            StartFailureLog::default().failed(&CaptureStartError::new(cause, "device-7"));
            assert_eq!(naming_the_device.error(), 0, "{cause:?}");
            assert_eq!(naming_the_device.warn_or_error(), 1, "{cause:?}");
        }
    }

    #[test]
    fn the_error_reads_as_its_message() {
        let message = "Capture task(s) failed to start after 53ms (tasks=0).";
        let error = anyhow::Error::new(CaptureStartError::new(
            CaptureStartCause::NoMatchingInterface,
            message,
        ));
        assert_eq!(error.to_string(), message);
        assert_eq!(format!("{error:#}"), message);
        assert!(error.is::<CaptureStartError>());
    }
}
