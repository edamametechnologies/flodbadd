//! One Linux process, told apart from a later holder of its pid.
//!
//! A kernel event names a process by its pid. What it does not carry (the
//! image path, the arguments, the files held open) is read from
//! `/proc/<pid>` when the event is delivered, or later still, and by then
//! the process may have ended and its pid may name another one. The eBPF
//! programs therefore record when the process started, and every such read
//! goes through [`ProcessRef::read`], which keeps an answer only when
//! `/proc/<pid>` is still that process: an answer that cannot be checked is
//! unmeasured, never another process's.
//!
//! `/proc/<pid>/stat` shows the start the kernel holds, in clock ticks since
//! boot. The programs read the same value in nanoseconds, and the division
//! the kernel makes gives the same ticks, so the comparison is exact to the
//! tick.
//!
//! A kernel without BTF gives the programs no start. They record a moment at
//! which the process held its pid instead, and the process that holds it
//! later is taken when it had started by then ([`ProcessRef::holding_at`]).
//!
//! In a time namespace with a boot offset `/proc` shows every start moved by
//! that offset. A moment read here ([`BootTicks::now`]) is moved with them,
//! so the holder of a pid at that moment is found there as elsewhere. What a
//! program recorded is not: a start of [`ProcessRef::at_event`] matches no
//! process there and nothing is read for it, and the time of an event is not
//! compared at all ([`in_initial_namespaces`]).

/// The clock ticks a second of the `/proc` files, on every architecture
/// flodbadd builds for.
const USER_HZ: u64 = 100;
const NANOSECONDS_PER_TICK: u64 = 1_000_000_000 / USER_HZ;

/// A process: its pid and its start, in clock ticks since boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessRef {
    pid: u32,
    start_ticks: u64,
}

/// A moment on the boot clock, in clock ticks: what a process that existed
/// then is checked against when its own start was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BootTicks(u64);

impl BootTicks {
    /// The moment `boot_ns` nanoseconds after boot; `None` for 0, which a
    /// program writes for what it did not read.
    pub fn from_ns(boot_ns: u64) -> Option<Self> {
        (boot_ns != 0).then_some(Self(boot_ns / NANOSECONDS_PER_TICK))
    }

    /// Now, on the clock the starts of `/proc/<pid>/stat` are taken from.
    /// Not from `/proc/uptime`: a container's may count from its own start
    /// (lxcfs), before every process.
    #[cfg(feature = "ebpf")]
    pub fn now() -> Option<Self> {
        let mut now = nix::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid out pointer for the call's duration.
        if unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_BOOTTIME, &mut now) } != 0 {
            return None;
        }
        (now.tv_sec as u64)
            .checked_mul(1_000_000_000)?
            .checked_add(now.tv_nsec as u64)
            .and_then(Self::from_ns)
    }

    /// The moment in milliseconds since the Unix epoch, as
    /// [`crate::process_events::process_start_ms`] gives a start.
    pub fn unix_ms(self) -> Option<u64> {
        crate::process_events::linux_ticks_to_unix_ms(self.0)
    }
}

impl ProcessRef {
    /// The process `pid` whose start an eBPF program recorded (nanoseconds
    /// on the boot clock). `None` when the program did not read it.
    pub fn at_event(pid: u32, start_ns: u64) -> Option<Self> {
        (pid != 0).then_some(())?;
        Some(Self {
            pid,
            start_ticks: BootTicks::from_ns(start_ns)?.0,
        })
    }

    /// The process that held `pid` at `moment`, when it still holds it: a
    /// pid belongs to one process at a time, so the holder now is the holder
    /// then exactly when it started no later. To the tick: one that took the
    /// pid within the hundredth of a second of `moment` would pass.
    pub fn holding_at(pid: u32, moment: BootTicks) -> Option<Self> {
        let start_ticks = start_ticks_of(pid)?;
        (start_ticks <= moment.0).then_some(Self { pid, start_ticks })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The start in milliseconds since the Unix epoch, equal to what
    /// [`crate::process_events::process_start_ms`] reads for the live
    /// process.
    pub fn start_ms(&self) -> Option<u64> {
        BootTicks(self.start_ticks).unix_ms()
    }

    /// When the process started, on the boot clock.
    pub fn started(&self) -> BootTicks {
        BootTicks(self.start_ticks)
    }

    /// Whether `/proc/<pid>` is this process.
    pub fn is_live(&self) -> bool {
        start_ticks_of(self.pid) == Some(self.start_ticks)
    }

    /// What `read` finds of the process `pid`, when `/proc/<pid>` is this
    /// process after the read, which it then was throughout: a pid goes to
    /// another process only once its holder has ended.
    pub fn read<T>(&self, read: impl FnOnce(u32) -> Option<T>) -> Option<T> {
        let found = read(self.pid)?;
        self.is_live().then_some(found)
    }

    /// The path of the image the process runs now.
    pub fn image_path(&self) -> Option<String> {
        self.read(exe_path)
    }

    /// The arguments of the process; `None` when it shows none.
    pub fn arguments(&self) -> Option<Vec<String>> {
        self.read(|pid| Some(arguments_of(pid)).filter(|arguments| !arguments.is_empty()))
    }

    /// The parent of the process now, when it started no later than the
    /// process did (a pid read a moment before its holder ended can name a
    /// younger one, which is no parent). The pid alone, without a process,
    /// when that could not be checked.
    pub fn parent(&self) -> Option<(u32, Option<ProcessRef>)> {
        let parent = self
            .read(|pid| crate::process_events::proc_stat_ppid(&stat_of(pid)?))
            .filter(|parent| *parent != 0)?;
        Some((parent, Self::holding_at(parent, self.started())))
    }

    /// The image the stream recorded for the process, when it ended or its
    /// image cannot be read: the newest start of it the ring holds, or its
    /// rundown row. Only an absolute path: a record may hold the path as the
    /// program was asked for.
    pub fn recorded_image(&self) -> Option<String> {
        crate::process_events::recorded_image(self.pid, self.start_ms()?)
            .filter(|path| path.starts_with('/'))
    }
}

fn stat_of(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
}

fn start_ticks_of(pid: u32) -> Option<u64> {
    crate::process_events::proc_stat_start_ticks(&stat_of(pid)?)
}

/// The path of the image `/proc/<pid>` shows, whoever holds the pid.
pub(crate) fn exe_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().to_string())
}

/// The arguments `/proc/<pid>` shows, whoever holds the pid.
pub(crate) fn arguments_of(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|raw| {
            raw.split(|byte| *byte == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether this process runs in the kernel's initial pid and time
/// namespaces, whose inodes are fixed (`PROC_PID_INIT_INO`,
/// `PROC_TIME_INIT_INO`): elsewhere `/proc` may show other pids and other
/// times than the ones the kernel's events carry. A kernel without time
/// namespaces (before 5.6, or built without) shows no link for them.
pub fn in_initial_namespaces() -> bool {
    static INITIAL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INITIAL.get_or_init(|| {
        let link = |kind: &str| std::fs::read_link(format!("/proc/self/ns/{kind}"));
        link("pid").is_ok_and(|pid| pid.as_os_str() == "pid:[4026531836]")
            && match link("time") {
                Ok(time) => time.as_os_str() == "time:[4026531834]",
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_events as pe;

    /// A child that has taken its image: its arguments show a moment after
    /// `spawn` returns, and until then none or this process's.
    fn sleeping_child() -> std::process::Child {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep starts");
        for _ in 0..500 {
            if arguments_of(child.id()) == ["sleep", "30"] {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child
    }

    /// The program's nanoseconds and the ticks of `/proc` name one process:
    /// the last nanosecond of a tick is still that tick, the next is not.
    #[test]
    fn a_start_in_nanoseconds_is_the_tick_proc_shows() {
        let pid = std::process::id();
        let ticks = start_ticks_of(pid).expect("own start");
        for within in [0, 1, NANOSECONDS_PER_TICK - 1] {
            let me = ProcessRef::at_event(pid, ticks * NANOSECONDS_PER_TICK + within)
                .expect("a start was given");
            assert!(me.is_live(), "{within} ns into the tick");
            assert_eq!(me.start_ms(), pe::process_start_ms(pid));
        }
        for other in [
            ticks * NANOSECONDS_PER_TICK - 1,
            (ticks + 1) * NANOSECONDS_PER_TICK,
        ] {
            assert!(!ProcessRef::at_event(pid, other).unwrap().is_live());
        }
        assert_eq!(ProcessRef::at_event(pid, 0), None, "a start not read");
        assert_eq!(ProcessRef::at_event(0, 1), None, "no process");
    }

    /// The same pid with another start is another process: nothing of the
    /// one that holds the pid now is given for it.
    #[test]
    fn a_later_holder_of_the_pid_answers_for_nobody_else() {
        let mut child = sleeping_child();
        let pid = child.id();
        let now = ProcessRef::holding_at(pid, BootTicks(u64::MAX)).expect("the child");
        let image = now.image_path();
        let arguments = now.arguments();
        let parent = now.parent();
        // The process that held the pid before, by its start.
        let before = ProcessRef {
            pid,
            start_ticks: now.start_ticks - 1,
        };
        let nothing = (before.image_path(), before.arguments(), before.parent());
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(image.is_some_and(|path| path.starts_with('/')));
        assert_eq!(arguments, Some(vec!["sleep".to_string(), "30".to_string()]));
        let (parent_pid, parent) = parent.expect("a parent");
        assert_eq!(parent_pid, std::process::id());
        assert!(parent.is_some_and(|parent| parent.is_live()));
        assert_eq!(nothing, (None, None, None));
        // And the child that ended answers no more.
        assert_eq!(now.image_path(), None);
    }

    /// The moment read here and the starts `/proc` shows are of one clock,
    /// whatever `/proc/uptime` says: a process started between two readings
    /// shows a start between them, to the tick.
    #[cfg(feature = "ebpf")]
    #[test]
    fn now_is_on_the_clock_of_the_starts() {
        let before = BootTicks::now().expect("the boot clock");
        let mut child = sleeping_child();
        let after = BootTicks::now().expect("the boot clock");
        let start = start_ticks_of(child.id()).map(BootTicks);
        child.kill().unwrap();
        child.wait().unwrap();
        let start = start.expect("the child's start");
        assert!(before <= start, "{before:?} {start:?}");
        assert!(start <= after, "{start:?} {after:?}");
        let me = start_ticks_of(std::process::id()).map(BootTicks);
        assert!(me.expect("own start") <= before);
    }

    /// The holder of a pid at a moment is the one that started by then.
    #[test]
    fn the_holder_at_a_moment_started_no_later() {
        let mut child = sleeping_child();
        let start = start_ticks_of(child.id()).expect("the child's start");
        let at = |ticks: u64| ProcessRef::holding_at(child.id(), BootTicks(ticks));
        let (held, before) = (at(start), at(start - 1));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(held.is_some());
        assert_eq!(before, None, "the child did not exist yet");
    }
}
