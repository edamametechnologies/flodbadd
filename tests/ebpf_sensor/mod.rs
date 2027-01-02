//! Whether the eBPF sensor runs here, for the live tests that need it.

use flodbadd::l7_ebpf;
use std::io::Write;

/// Set where the sensor is expected to run: a test that finds it off then
/// fails instead of doing nothing.
const REQUIRED: &str = "FLODBADD_REQUIRE_EBPF";

/// The calling test does nothing, for `reason`. Written past the test
/// harness, which shows the output of a failed test only: a test that did
/// nothing does not read as one that passed.
#[track_caller]
pub fn skip(reason: &str) {
    let at = std::panic::Location::caller();
    let line = format!("SKIPPED {at}: {reason}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// Whether the sensor runs; where it does not, the test is skipped.
#[track_caller]
pub fn runs() -> bool {
    let runs = l7_ebpf::is_fully_functional();
    if !runs {
        let status = l7_ebpf::ebpf_support();
        assert!(
            std::env::var_os(REQUIRED).is_none(),
            "{REQUIRED} is set and the sensor is off: {status}"
        );
        skip(&status);
    }
    runs
}

/// Whether the program reads the kernel's structures: a kernel that shows no
/// BTF gives it no process start, no image and no name of a task, and
/// processes are told apart by the time of their events.
#[allow(dead_code)]
pub fn reads_kernel_structures() -> bool {
    !l7_ebpf::ebpf_support().contains("no BTF")
}
