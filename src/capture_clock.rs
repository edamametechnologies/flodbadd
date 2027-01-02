//! How far the clock that stamps a capture's packets is behind the system's.
//!
//! A session's times are packet times, and not every capture driver stamps
//! with the system clock: Npcap's default is a counter put in step with it
//! when the capture starts, which drifts from it afterwards
//! (`ARCHITECTURE.md`, "Session Times"). A reader that orders a packet and
//! another event of the system has to know by how much.
//!
//! A packet is read after it was stamped, so the system time at the read
//! minus the stamp is the lag plus the time the packet waited. The smallest
//! value of a minute is therefore an upper bound of the lag in that minute,
//! close to it where one packet of the minute was read at once. What is told
//! is the largest of the last half hour's minutes: added to a stamp, it gives
//! a moment at which the packet had been sent, whichever clock was set
//! meanwhile.
//!
//! What a reader gets (`CaptureClockLag`) is compiled everywhere, what
//! measures it goes with the capture.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub(crate) use measure::{CaptureClocks, ClockOfTask};

/// How far a capture's clock is behind the system's
/// (`capture_end::CaptureRun::clock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureClockLag {
    /// The packet stamp the measurement goes back to. It says nothing of a
    /// packet stamped before.
    pub since: DateTime<Utc>,
    /// By how many milliseconds, at most, a packet stamped since then was
    /// stamped too early. Negative when the stamps are ahead of the system
    /// clock: every one of them was then too late.
    pub lag_ms: i64,
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
mod measure {
    use super::CaptureClockLag;
    use arc_swap::ArcSwap;
    use chrono::{DateTime, TimeDelta, Utc};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// How long the packets of one window are read.
    const WINDOW: Duration = Duration::from_secs(60);
    /// How long a window counts after it closed.
    const WINDOW_KEPT: Duration = Duration::from_secs(30 * 60);
    /// The most windows kept, whatever closes them.
    const WINDOWS_KEPT: usize = 512;
    /// A packet stamped this soon after the last one measured is not
    /// measured: a fast transfer costs no clock read per packet.
    const MEASURE_EVERY: TimeDelta = TimeDelta::milliseconds(10);
    /// A clock that moved by more than this against the other was set, and
    /// does not only drift or wait.
    const CLOCK_WAS_SET: TimeDelta = TimeDelta::milliseconds(50);
    /// The largest lag told, in either direction. A driver's clock drifts by
    /// several seconds over days; a larger distance is a clock that was set or
    /// a machine that slept, and no measure of the packets in between.
    const LARGEST_LAG_TOLD_MS: i64 = 10_000;

    /// One moment, by the system clock and by the clock nobody sets.
    #[derive(Debug, Clone, Copy)]
    struct Moment {
        system: DateTime<Utc>,
        steady: Instant,
    }

    impl Moment {
        fn now() -> Self {
            Self {
                system: Utc::now(),
                steady: Instant::now(),
            }
        }
    }

    /// The smallest lag of the packets a task read in one window.
    #[derive(Debug, Clone, Copy)]
    struct Window {
        id: u64,
        opened: Instant,
        first_stamp: DateTime<Utc>,
        lag_us: i64,
    }

    /// The windows of all tasks of a capture, its restarts included.
    #[derive(Debug, Default)]
    pub(crate) struct CaptureClocks {
        measured: ArcSwap<Measured>,
        last_window: AtomicU64,
    }

    #[derive(Debug, Clone, Default)]
    struct Measured {
        windows: Vec<Window>,
        /// The stamps before this one were in a window no longer kept.
        forgotten_until: Option<DateTime<Utc>>,
    }

    impl Measured {
        fn forget_old(&mut self, now: Instant) {
            let excess = self.windows.len().saturating_sub(WINDOWS_KEPT);
            let mut forgotten_until = self.forgotten_until;
            let mut position = 0;
            self.windows.retain(|window| {
                let kept = position >= excess
                    && now.saturating_duration_since(window.opened) < WINDOW + WINDOW_KEPT;
                position += 1;
                if !kept {
                    forgotten_until = forgotten_until.max(Some(window.first_stamp + WINDOW));
                }
                kept
            });
            self.forgotten_until = forgotten_until;
        }

        fn told(&self) -> Option<CaptureClockLag> {
            let lag_us = self.windows.iter().map(|window| window.lag_us).max()?;
            let first_stamp = self.windows.iter().map(|window| window.first_stamp).min();
            // Rounded up: a bound stays one.
            let lag_ms = lag_us.saturating_add(999).div_euclid(1_000);
            (-LARGEST_LAG_TOLD_MS..=LARGEST_LAG_TOLD_MS)
                .contains(&lag_ms)
                .then_some(CaptureClockLag {
                    since: first_stamp.max(self.forgotten_until)?,
                    lag_ms,
                })
        }
    }

    impl CaptureClocks {
        /// The lag of the packets read lately. `None` when none was, or when
        /// the distance is no drift.
        pub(crate) fn told(&self) -> Option<CaptureClockLag> {
            self.told_at(Instant::now())
        }

        fn told_at(&self, now: Instant) -> Option<CaptureClockLag> {
            let mut measured = Measured::clone(&self.measured.load());
            measured.forget_old(now);
            measured.told()
        }

        fn keep(&self, window: Window, now: Instant) {
            self.measured.rcu(|measured| {
                let mut measured = Measured::clone(measured);
                match measured
                    .windows
                    .iter_mut()
                    .find(|kept| kept.id == window.id)
                {
                    Some(kept) => *kept = window,
                    None => measured.windows.push(window),
                }
                measured.forget_old(now);
                measured
            });
        }
    }

    /// Held by a capture task: measures the packets it reads.
    pub(crate) struct ClockOfTask {
        clocks: Arc<CaptureClocks>,
        open: Option<OpenWindow>,
    }

    struct OpenWindow {
        window: Window,
        opened: Moment,
        last_stamp: DateTime<Utc>,
    }

    impl OpenWindow {
        /// Whether a packet belongs to this window: read within its minute,
        /// by the clocks of its first packet. A clock set meanwhile begins
        /// another one, or the smallest lag would hide the larger one.
        fn takes(&self, stamp: DateTime<Utc>, now: Moment) -> bool {
            let steady = now.steady.saturating_duration_since(self.opened.steady);
            let moved = (now.system - self.opened.system)
                - TimeDelta::from_std(steady).unwrap_or(TimeDelta::MAX);
            steady < WINDOW && moved.abs() <= CLOCK_WAS_SET && !self.was_set_back(stamp)
        }

        fn was_set_back(&self, stamp: DateTime<Utc>) -> bool {
            stamp < self.last_stamp - CLOCK_WAS_SET
        }
    }

    impl ClockOfTask {
        pub(crate) fn new(clocks: Arc<CaptureClocks>) -> Self {
            Self { clocks, open: None }
        }

        /// A packet stamped `stamp` was read now.
        pub(crate) fn packet_read(&mut self, stamp: DateTime<Utc>) {
            let just_measured = self.open.as_ref().is_some_and(|open| {
                stamp < open.last_stamp + MEASURE_EVERY && !open.was_set_back(stamp)
            });
            if !just_measured {
                self.packet_read_at(stamp, Moment::now());
            }
        }

        fn packet_read_at(&mut self, stamp: DateTime<Utc>, now: Moment) {
            let lag_us = (now.system - stamp).num_microseconds().unwrap_or(i64::MAX);
            match self.open.as_mut().filter(|open| open.takes(stamp, now)) {
                Some(open) => {
                    open.last_stamp = open.last_stamp.max(stamp);
                    if lag_us < open.window.lag_us {
                        open.window.lag_us = lag_us;
                        self.clocks.keep(open.window, now.steady);
                    }
                }
                None => {
                    let window = Window {
                        id: self.clocks.last_window.fetch_add(1, Ordering::Relaxed),
                        opened: now.steady,
                        first_stamp: stamp,
                        lag_us,
                    };
                    self.clocks.keep(window, now.steady);
                    self.open = Some(OpenWindow {
                        window,
                        opened: now,
                        last_stamp: stamp,
                    });
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A machine whose system clock and capture clock a test sets.
        struct Machine {
            began: Moment,
            clocks: Arc<CaptureClocks>,
            task: ClockOfTask,
            /// How long it runs.
            steady_ms: i64,
            /// The system clock minus the steady one.
            system_ms: i64,
            /// How far the capture's clock is behind the steady one.
            behind_ms: i64,
        }

        impl Machine {
            fn new(behind_ms: i64) -> Self {
                let clocks = Arc::new(CaptureClocks::default());
                Self {
                    began: Moment::now(),
                    task: ClockOfTask::new(clocks.clone()),
                    clocks,
                    steady_ms: 0,
                    system_ms: 0,
                    behind_ms,
                }
            }

            fn steady(&self) -> Instant {
                self.began.steady + Duration::from_millis(self.steady_ms.try_into().unwrap())
            }

            fn stamp(&self) -> DateTime<Utc> {
                self.began.system + TimeDelta::milliseconds(self.steady_ms - self.behind_ms)
            }

            /// A packet comes `after_ms` later and is read `waited_ms` after
            /// it was stamped.
            fn packet(&mut self, after_ms: i64, waited_ms: i64) -> DateTime<Utc> {
                self.steady_ms += after_ms;
                let stamp = self.stamp();
                self.steady_ms += waited_ms;
                let now = Moment {
                    system: self.began.system
                        + TimeDelta::milliseconds(self.steady_ms + self.system_ms),
                    steady: self.steady(),
                };
                self.task.packet_read_at(stamp, now);
                stamp
            }

            fn lag_ms(&self) -> Option<i64> {
                self.clocks.told_at(self.steady()).map(|lag| lag.lag_ms)
            }
        }

        #[test]
        fn nothing_read_tells_nothing() {
            assert_eq!(Machine::new(0).lag_ms(), None);
        }

        /// The packet that waited least gives the bound.
        #[test]
        fn the_wait_of_a_packet_is_no_lag() {
            let mut machine = Machine::new(19);
            let first = machine.packet(0, 300);
            assert_eq!(machine.lag_ms(), Some(319));
            machine.packet(20, 2);
            machine.packet(20, 80);
            assert_eq!(machine.lag_ms(), Some(21));
            assert_eq!(
                machine.clocks.told_at(machine.steady()).unwrap().since,
                first
            );
        }

        #[test]
        fn a_clock_ahead_has_a_negative_lag() {
            let mut machine = Machine::new(-40);
            machine.packet(0, 1);
            assert_eq!(machine.lag_ms(), Some(-39));
        }

        /// The system clock is set back: the flows from before keep the lag
        /// they had, and a larger one is told from the first packet after it
        /// is set forward.
        #[test]
        fn a_system_clock_that_is_set_lowers_no_lag() {
            let mut machine = Machine::new(700);
            machine.packet(0, 0);
            machine.system_ms = -600;
            machine.packet(1_000, 0);
            assert_eq!(machine.lag_ms(), Some(700));
            machine.system_ms = 900;
            machine.packet(1_000, 0);
            assert_eq!(machine.lag_ms(), Some(1_600));
        }

        /// The capture's clock jumps back within a minute whose smallest lag
        /// was none.
        #[test]
        fn a_capture_clock_that_jumps_back_is_told_at_once() {
            let mut machine = Machine::new(0);
            machine.packet(0, 0);
            machine.packet(1_000, 0);
            machine.behind_ms = 2_000;
            machine.packet(500, 0);
            assert_eq!(machine.lag_ms(), Some(2_000));
        }

        /// Packets of several processors come a little out of order.
        #[test]
        fn packets_out_of_order_set_no_clock() {
            let mut machine = Machine::new(0);
            machine.packet(0, 0);
            machine.behind_ms = 30;
            machine.packet(20, 0);
            assert_eq!(machine.lag_ms(), Some(0));
        }

        /// A lag that is over is told for half an hour, and nothing is said
        /// afterwards of the packets it was measured on.
        #[test]
        fn a_lag_is_told_for_half_an_hour() {
            let mut machine = Machine::new(400);
            let first = machine.packet(0, 0);
            machine.behind_ms = 0;
            for _ in 0..30 {
                machine.packet(60_000, 0);
            }
            assert_eq!(machine.lag_ms(), Some(400));
            let later = machine.packet(60_000, 0);
            let told = machine.clocks.told_at(machine.steady()).unwrap();
            assert_eq!(told.lag_ms, 0);
            assert!(told.since > first && told.since < later);
            machine.steady_ms += 32 * 60_000;
            assert_eq!(machine.lag_ms(), None, "nothing was read since");
        }

        /// The largest of the interfaces' lags is told, and the capture that
        /// starts again adds to what was measured.
        #[test]
        fn every_task_of_the_capture_counts() {
            let mut machine = Machine::new(250);
            machine.packet(0, 0);
            machine.task = ClockOfTask::new(machine.clocks.clone());
            machine.behind_ms = 5;
            machine.packet(1_000, 0);
            assert_eq!(machine.lag_ms(), Some(250));
        }

        /// A distance that is no drift is not told as one.
        #[test]
        fn an_implausible_distance_is_not_told() {
            for (behind_ms, told) in [
                (10_000, Some(10_000)),
                (10_001, None),
                (-10_000, Some(-10_000)),
                (-10_001, None),
            ] {
                let mut machine = Machine::new(behind_ms);
                machine.packet(0, 0);
                assert_eq!(machine.lag_ms(), told);
            }
        }

        /// A clock that is set over and over keeps the windows bounded.
        #[test]
        fn the_windows_are_bounded() {
            let mut machine = Machine::new(0);
            for turn in 0..(WINDOWS_KEPT as i64 + 20) {
                machine.system_ms = (turn % 2) * 1_000;
                machine.packet(10, 0);
            }
            assert_eq!(machine.clocks.measured.load().windows.len(), WINDOWS_KEPT);
        }

        /// A fast transfer is measured every 10 ms of its stamps, and a stamp
        /// that goes back always.
        #[test]
        fn a_burst_is_measured_once() {
            let clocks = Arc::new(CaptureClocks::default());
            let mut task = ClockOfTask::new(clocks.clone());
            let stamp = Utc::now();
            task.packet_read(stamp);
            let lag_us = || clocks.measured.load().windows.last().unwrap().lag_us;
            let first = lag_us();
            task.packet_read(stamp + TimeDelta::milliseconds(9));
            assert_eq!(lag_us(), first);
            task.packet_read(stamp + TimeDelta::milliseconds(200));
            assert!(lag_us() < first);
            task.packet_read(stamp);
            assert_eq!(clocks.measured.load().windows.len(), 2);
        }
    }
}
