//! Process events on their way to the ring, in the order they were read,
//! while the image of one of them is still to come.
//!
//! The NT Kernel Logger's `Process/Start` names a process's image by a bare
//! file name. While the process runs, Windows gives the path; one that
//! exited before its start was read is named by the `Image/Load` event of its
//! own image, logged as its first thread starts and so read right after the
//! start, or a buffer flush later when another processor logged it. Its start
//! waits here for that event, and every process event read after it waits
//! behind it, so a consumer still reads a process before its children and its
//! exit.
//!
//! Every event has its own deadline, counted from its own time and its own
//! arrival, so waits never add up however many starts come one after the
//! other, and the number held is bounded. An event past either goes out as it
//! was pushed: a start marked as naming no image Windows gave.
//!
//! Pure over its own state: only the session's thread uses it, and the tests
//! run on every host.

use crate::etw_process_payload::{image_name, names_mapped_image, same_process_creation};
use crate::process_events::ProcessEvent;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The start a process image is awaited for.
#[derive(Debug, Clone)]
pub struct AwaitedImage {
    /// The image's file name as the start event gives it.
    pub image_file_name: String,
    /// The start event's time (FILETIME).
    pub started: Option<u64>,
}

#[derive(Debug)]
struct Held {
    event: ProcessEvent,
    /// The earliest time (Unix milliseconds) of this event and of every one
    /// behind it: they all go once the session vouches for it. Never
    /// decreases along the queue, so the front's is the first reached.
    due_ms: u64,
    arrived: Instant,
    awaits: Option<AwaitedImage>,
}

/// The process events held back (see the module).
#[derive(Debug)]
pub struct StartHold {
    queue: VecDeque<Held>,
    /// Events released so far: the place of the queue's front in the stream.
    released: u64,
    /// The place of the start that waits, by pid (its latest one: the pid of
    /// an earlier one was handed out again).
    waiting: HashMap<u32, u64>,
    max_events: usize,
    max_wait: Duration,
}

impl StartHold {
    /// Holds at most `max_events` events, each at most `max_wait` after it
    /// arrived.
    pub fn new(max_events: usize, max_wait: Duration) -> Self {
        Self {
            queue: VecDeque::new(),
            released: 0,
            waiting: HashMap::new(),
            max_events,
            max_wait,
        }
    }

    /// How many events wait.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// The next event of the stream, `at_ms` its own time; `awaits`: a start
    /// whose image is still to come, built as it goes without it. Returns the
    /// event when nothing holds it: push it now.
    pub fn push(
        &mut self,
        event: ProcessEvent,
        at_ms: u64,
        awaits: Option<AwaitedImage>,
        now: Instant,
    ) -> Option<ProcessEvent> {
        if self.queue.is_empty() && awaits.is_none() {
            return Some(event);
        }
        if awaits.is_some() {
            self.waiting
                .insert(event.pid, self.released + self.queue.len() as u64);
        }
        // Two processors' events can be read a little out of order.
        for held in self.queue.iter_mut().rev() {
            if held.due_ms <= at_ms {
                break;
            }
            held.due_ms = at_ms;
        }
        self.queue.push_back(Held {
            event,
            due_ms: at_ms,
            arrived: now,
            awaits,
        });
        None
    }

    /// Whether a start of `pid` waits for its image.
    pub fn awaits(&self, pid: u32) -> bool {
        self.waiting.contains_key(&pid)
    }

    /// When the start of `pid` that waits for its image was logged.
    pub fn awaited_start(&self, pid: u32) -> Option<u64> {
        let place = usize::try_from(self.waiting.get(&pid)? - self.released).ok()?;
        self.queue.get(place)?.awaits.as_ref()?.started
    }

    /// An image mapped into `pid` at `loaded` (FILETIME): it is the image of
    /// the start that waits for it when it was mapped as that process was
    /// created and has the name the start gave.
    pub fn image_loaded(&mut self, pid: u32, loaded: Option<u64>, path: &str) {
        let Some(held) = self
            .waiting
            .get(&pid)
            .and_then(|place| usize::try_from(place - self.released).ok())
            .and_then(|index| self.queue.get_mut(index))
        else {
            return;
        };
        let own = held.awaits.as_ref().is_some_and(|awaited| {
            same_process_creation(awaited.started, loaded)
                && names_mapped_image(&awaited.image_file_name, path)
        });
        if own {
            held.awaits = None;
            held.event.process_name = image_name(path).to_string();
            held.event.process_path = path.to_string();
            held.event.image_verified = Some(true);
            self.waiting.remove(&pid);
        }
    }

    /// The events to push now, in order (asked before each record of the
    /// session is read): up to the first start that still
    /// waits, and past it every event the session is about to vouch for
    /// (those up to `through_ms`: none stays behind), every one that has
    /// waited `max_wait`, and the oldest beyond `max_events`.
    pub fn ready(&mut self, through_ms: u64, now: Instant) -> Vec<ProcessEvent> {
        let mut out = Vec::new();
        while let Some(front) = self.queue.front() {
            let waits = front.awaits.is_some()
                && front.due_ms > through_ms
                && now.saturating_duration_since(front.arrived) < self.max_wait
                && self.queue.len() <= self.max_events;
            if waits {
                break;
            }
            out.extend(self.release_front());
        }
        out
    }

    /// Everything held: the session has ended.
    pub fn drain(&mut self) -> Vec<ProcessEvent> {
        std::iter::from_fn(|| self.release_front()).collect()
    }

    fn release_front(&mut self) -> Option<ProcessEvent> {
        let held = self.queue.pop_front()?;
        if held.awaits.is_some() && self.waiting.get(&held.event.pid) == Some(&self.released) {
            self.waiting.remove(&held.event.pid);
        }
        self.released += 1;
        Some(held.event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_events::ProcessEventKind;

    /// A start's time as a FILETIME, and the same as Unix milliseconds.
    const T: u64 = 134_000_000_000_000_000;
    const T_MS: u64 = 1_755_526_400_000;
    const NAMED: &str = r"C:\Program Files\Vendor\tool.exe";
    const RAN: &str = r"C:\Users\me\AppData\Local\Temp\x\tool.exe";

    fn event(kind: ProcessEventKind, pid: u32, path: &str) -> ProcessEvent {
        ProcessEvent {
            timestamp_ms: T_MS,
            kind,
            pid,
            ppid: Some(4),
            uid: None,
            process_name: image_name(path).to_string(),
            process_path: path.to_string(),
            parent_process_path: None,
            argv_sha256: None,
            argv_len: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
            platform_path_marked: false,
            target_pid: None,
            target_process_path: None,
            task_access_mode: None,
            task_access_mask: None,
            net_dst: None,
            process_start_ms: None,
            creator_verified: None,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: None,
        }
    }

    /// A start as the sensor pushes it without its image.
    fn unnamed_start(pid: u32) -> ProcessEvent {
        ProcessEvent {
            image_verified: Some(false),
            ..event(ProcessEventKind::Exec, pid, NAMED)
        }
    }

    fn awaited() -> Option<AwaitedImage> {
        Some(AwaitedImage {
            image_file_name: "tool.exe".to_string(),
            started: Some(T),
        })
    }

    fn hold() -> StartHold {
        StartHold::new(8, Duration::from_secs(2))
    }

    fn pids(events: &[ProcessEvent]) -> Vec<u32> {
        events.iter().map(|event| event.pid).collect()
    }

    /// A start takes the path of its own image event, and the events read
    /// behind it follow it in order.
    #[test]
    fn a_start_goes_with_the_path_of_its_own_image() {
        let (mut hold, now) = (hold(), Instant::now());
        assert!(hold.push(unnamed_start(10), T_MS, awaited(), now).is_none());
        // Its child, named already, and its exit.
        assert!(hold
            .push(event(ProcessEventKind::Exec, 11, RAN), T_MS + 1, None, now)
            .is_none());
        assert!(hold
            .push(event(ProcessEventKind::Exit, 10, ""), T_MS + 2, None, now)
            .is_none());
        assert!(hold.awaits(10) && !hold.awaits(11));
        assert!(hold.ready(T_MS - 1, now).is_empty());

        hold.image_loaded(10, Some(T + 20_000), RAN);
        assert!(!hold.awaits(10));
        let out = hold.ready(T_MS - 1, now);
        assert_eq!(pids(&out), [10, 11, 10]);
        assert_eq!(out[0].process_path, RAN);
        assert_eq!(out[0].process_name, "tool.exe");
        assert_eq!(out[0].image_verified, Some(true));
        // Nothing waits any more: the next event goes at once.
        assert!(hold
            .push(event(ProcessEventKind::Exec, 12, RAN), T_MS + 3, None, now)
            .is_some());
    }

    /// Only the start's own image names it: another process's, one of an
    /// earlier or later process under the pid, a library, do not.
    #[test]
    fn another_image_does_not_name_a_start() {
        let (mut hold, now) = (hold(), Instant::now());
        hold.push(unnamed_start(10), T_MS, awaited(), now);
        hold.image_loaded(11, Some(T), RAN);
        hold.image_loaded(10, Some(T + 30_000_000), RAN);
        hold.image_loaded(10, None, RAN);
        hold.image_loaded(10, Some(T), r"C:\Windows\System32\ntdll.dll");
        assert!(hold.awaits(10));
        let out = hold.drain();
        assert_eq!(out[0].process_path, NAMED);
        assert_eq!(out[0].image_verified, Some(false));
    }

    /// A start that gives no name takes the program image mapped into its
    /// process, not a library read before it.
    #[test]
    fn a_library_does_not_name_a_start_without_a_name() {
        let (mut hold, now) = (hold(), Instant::now());
        let nameless = Some(AwaitedImage {
            image_file_name: String::new(),
            started: Some(T),
        });
        hold.push(unnamed_start(10), T_MS, nameless, now);
        hold.image_loaded(10, Some(T), r"C:\Windows\System32\ntdll.dll");
        assert!(hold.awaits(10));
        hold.image_loaded(10, Some(T), RAN);
        assert_eq!(hold.drain()[0].process_path, RAN);
    }

    /// No event stays behind once the session vouches for its time, whatever
    /// place it has in the queue; the ones after it that wait for nothing go
    /// with it.
    #[test]
    fn a_vouched_time_releases_every_event_up_to_it() {
        let (mut hold, now) = (hold(), Instant::now());
        hold.push(unnamed_start(10), T_MS, awaited(), now);
        hold.push(event(ProcessEventKind::Exec, 11, RAN), T_MS - 5, None, now);
        hold.push(event(ProcessEventKind::Exec, 12, RAN), T_MS + 9, None, now);
        hold.push(unnamed_start(13), T_MS + 10, awaited(), now);
        assert!(hold.ready(T_MS - 6, now).is_empty());
        // The second event's time is reached before the first one's.
        let out = hold.ready(T_MS - 5, now);
        assert_eq!(pids(&out), [10, 11, 12]);
        assert_eq!(out[0].image_verified, Some(false));
        assert!(hold.awaits(13) && !hold.awaits(10));
        assert!(hold.ready(T_MS + 9, now).is_empty());
        assert_eq!(pids(&hold.ready(T_MS + 10, now)), [13]);
    }

    /// The bounds: a count, and a time by this host's own clock (the event
    /// times can step back).
    #[test]
    fn a_start_never_waits_past_the_bounds() {
        let now = Instant::now();
        let mut hold = StartHold::new(2, Duration::from_secs(2));
        for pid in 10..13 {
            hold.push(unnamed_start(pid), T_MS, awaited(), now);
        }
        assert_eq!(pids(&hold.ready(0, now)), [10]);
        assert!(hold.ready(0, now + Duration::from_secs(1)).is_empty());
        let later = now + Duration::from_secs(2);
        assert_eq!(pids(&hold.ready(0, later)), [11, 12]);
        assert!(!hold.awaits(11) && hold.is_empty());
    }

    /// A pid handed out again while its earlier start still waits: the image
    /// is the later one's, by its time.
    #[test]
    fn an_image_goes_to_the_process_it_was_mapped_into() {
        let (mut hold, now) = (hold(), Instant::now());
        hold.push(unnamed_start(10), T_MS, awaited(), now);
        let later = AwaitedImage {
            image_file_name: "tool.exe".to_string(),
            started: Some(T + 15_000_000),
        };
        hold.push(unnamed_start(10), T_MS + 1_500, Some(later), now);
        hold.image_loaded(10, Some(T + 15_010_000), RAN);
        let out = hold.drain();
        assert_eq!(out[0].image_verified, Some(false));
        assert_eq!(out[1].image_verified, Some(true));
        assert!(!hold.awaits(10));
    }

    /// Thousands of programs that exit at once and whose image never comes,
    /// started one after the other for ten seconds: each event goes within
    /// the wait counted from its own arrival, in order, the number held stays
    /// within the bound, and past the bound the oldest go at once.
    #[test]
    fn a_stream_of_unnamed_starts_adds_up_no_wait() {
        const WAIT: Duration = Duration::from_secs(2);
        let begin = Instant::now();
        for (per_second, max_events) in [(500u64, 4_096usize), (4_000, 4_096)] {
            let mut hold = StartHold::new(max_events, WAIT);
            let mut arrived = VecDeque::new();
            let (mut longest, mut most, mut sent, mut out) = (Duration::ZERO, 0, 0u32, 0u32);
            for tick in 0..per_second * 10 {
                let at = Duration::from_micros(tick * 1_000_000 / per_second);
                let now = begin + at;
                let at_ms = T_MS + at.as_millis() as u64;
                // The session vouches two seconds behind the event it reads.
                for event in hold.ready(at_ms - 2_000, now) {
                    let (pid, since): (u32, Instant) = arrived.pop_front().unwrap();
                    assert_eq!(event.pid, pid);
                    longest = longest.max(now - since);
                    out += 1;
                }
                let pid = 1_000 + tick as u32;
                assert!(hold
                    .push(unnamed_start(pid), at_ms, awaited(), now)
                    .is_none());
                assert!(hold
                    .push(event(ProcessEventKind::Exit, pid, ""), at_ms, None, now)
                    .is_none());
                arrived.extend([(pid, now), (pid, now)]);
                sent += 2;
                most = most.max(hold.len());
            }
            assert!(longest <= WAIT + Duration::from_millis(3), "{longest:?}");
            // The bound is applied before the next record is read: the two
            // events of the last one come on top.
            assert!(most <= max_events + 2, "{most}");
            assert_eq!(sent - out, hold.len() as u32);
            assert!(hold.waiting.len() <= hold.len());
            println!(
                "{per_second} starts/s: longest wait {longest:?}, most held {most}, \
                 {} bytes an event",
                std::mem::size_of::<Held>()
            );
        }
        // Real time: twenty seconds of the stream above in well under one.
        println!("computed in {:?}", begin.elapsed());
    }
}
