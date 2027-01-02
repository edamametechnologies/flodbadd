//! Whether this process downloads the published lists (blacklists,
//! whitelists and their shared-infrastructure owners) while it captures.
//!
//! It does, unless the program that runs the capture was started without a
//! connection (`edamame_posture background-start-disconnected`): the lists in
//! force then stay the embedded ones, the last verified downloads an earlier
//! run kept, or the custom ones the operator loads.

use std::sync::atomic::{AtomicBool, Ordering};

static OFF: AtomicBool = AtomicBool::new(false);

/// This process downloads no list from now on.
pub fn turn_off() {
    OFF.store(true, Ordering::Relaxed);
}

/// Whether [`turn_off`] was called.
pub fn are_off() -> bool {
    OFF.load(Ordering::Relaxed)
}
