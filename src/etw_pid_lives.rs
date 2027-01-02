//! Which process held a pid at a given time, and the image it ran, from the
//! kernel session's process and image events.
//!
//! The NT Kernel Logger has one buffer per processor, delivered when it
//! fills or once a second: the start of a process, the record of its image,
//! its operations and its end can be read in any order, and a program that
//! lives a few milliseconds has often ended before any of them is. Windows
//! hands its pid out again, sometimes within a second. So nothing here
//! follows the order the events are read in: each is kept with its kernel
//! time, and an operation belongs to the process that had started last under
//! its pid when it happened.
//!
//! An image path is a process's own when it was the first program image
//! mapped while that process held the pid, as it was created, under the file
//! name its start gives. Where the events do not say whose it is, there is no
//! path: it never comes from another process.
//!
//! Pure over its own state: the session's thread writes it, the lookups read
//! it, and the tests run on every host. Times are FILETIMEs.

use crate::etw_process_payload::{
    image_name, is_program_image, is_rooted_path, names_mapped_image, names_started_image,
    same_process_creation,
};

/// Processes kept per pid. A lookup asks about the last thirty seconds.
const LIVES_MAX: usize = 4;
/// Images, and ends, kept per pid.
const IMAGES_MAX: usize = 8;
const ENDS_MAX: usize = 8;
/// How long an ended process is kept once its pid was handed out again
/// (100 ns).
const ENDED_KEPT: u64 = 60 * 10_000_000;
/// How long before a start its image may have been mapped, when no process
/// is known to have held the pid then (100 ns): the two are logged by two
/// threads as the process is created. A pid is not handed out, used, given
/// back and handed out again in that time.
const IMAGE_BEFORE_START: u64 = 50 * 10_000;
/// How long after a process's end an operation is still its own (100 ns):
/// what the clock conversion of two events can differ by. A new process
/// needs longer than that to be created and reach its first file operation.
const OPERATION_AFTER_END: u64 = 10_000;
/// How long after its end the kernel may still close a process's handles
/// (100 ns), while the pid is not known to have been handed out again.
const CLOSE_AFTER_END: u64 = 30 * 10_000_000;

/// One process that held the pid.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Life {
    started: u64,
    /// The image's file name as its start gives it.
    file_name: String,
    /// The path Windows gave for the process itself, if it did.
    path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappedImage {
    at: u64,
    path: String,
}

/// The process behind an operation of a pid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PidHolder {
    /// This one; `path` is `None` while Windows has not given it.
    Process { name: String, path: Option<String> },
    /// The last process known under the pid had ended: a later one, whose
    /// start has not been read.
    NotRead,
    /// Nothing is recorded about the pid at that time.
    Unrecorded,
}

/// The processes that held one pid, and the program images mapped under it.
#[derive(Debug, Default)]
pub struct PidLives {
    /// By start.
    lives: Vec<Life>,
    /// When a process ended under the pid, by time. Each is the end of the
    /// one that had started last by then, whichever of the two events was
    /// read first.
    ends: Vec<u64>,
    /// By time.
    images: Vec<MappedImage>,
}

impl PidLives {
    /// A process started under the pid at `at`, its image named `file_name`
    /// by its start event, at `path` when Windows gave it. Returns the path
    /// of its image, from `path` or from its image record when that was read
    /// first.
    pub fn started(&mut self, at: u64, file_name: &str, path: Option<&str>) -> Option<String> {
        let until = self.lives_until(at);
        let known = until
            .checked_sub(1)
            .filter(|&last| self.lives[last].started == at);
        let place = known.unwrap_or(until);
        if known.is_none() {
            self.lives.insert(
                place,
                Life {
                    started: at,
                    file_name: file_name.to_string(),
                    path: path.map(str::to_string),
                },
            );
        }
        let own = self.image_path(place).map(str::to_string);
        while self.lives.len() > 1
            && (self.lives.len() > LIVES_MAX
                || self
                    .end_of(0)
                    .is_some_and(|ended| ended.saturating_add(ENDED_KEPT) < at))
        {
            self.lives.remove(0);
        }
        own
    }

    /// A program image mapped under the pid at `at`. Returns the start of the
    /// process it names, when it names one that has no other path.
    pub fn image_mapped(&mut self, at: u64, path: &str) -> Option<u64> {
        let place = self.images.partition_point(|image| image.at <= at);
        self.images.insert(
            place,
            MappedImage {
                at,
                path: path.to_string(),
            },
        );
        let owner = self.image_owner(at);
        let named = owner
            .filter(|&life| self.lives[life].path.is_none() && self.own_image(life) == Some(place));
        let started = named.map(|life| self.lives[life].started);
        if self.images.len() > IMAGES_MAX {
            // A process can map programs as data for as long as it runs: the
            // image of a process kept here is not the one that goes.
            let own: Vec<usize> = (0..self.lives.len())
                .filter_map(|life| self.own_image(life))
                .collect();
            let oldest = (0..self.images.len()).find(|image| !own.contains(image));
            self.images.remove(oldest.unwrap_or(0));
        }
        started
    }

    /// The process holding the pid ended at `at`. `known`: its start, name
    /// and path as the caller knows them, for one whose start is not here
    /// (older than the session).
    pub fn ended(&mut self, at: u64, known: Option<(u64, &str, &str)>) {
        let place = self.ends.partition_point(|&end| end <= at);
        self.ends.insert(place, at);
        if self.ends.len() > ENDS_MAX {
            self.ends.remove(0);
        }
        if self.lives_until(at) > 0 {
            return;
        }
        if let Some((started, name, path)) = known.filter(|&(started, _, _)| started <= at) {
            self.lives.insert(
                0,
                Life {
                    started,
                    file_name: name.to_string(),
                    path: is_rooted_path(path).then(|| path.to_string()),
                },
            );
        }
    }

    /// Whether the process that started last under the pid has no path yet
    /// and `image` has the name its start gave: its own image need not be
    /// named `.exe`.
    pub fn awaits(&self, image: &str) -> bool {
        self.lives.len().checked_sub(1).is_some_and(|last| {
            let life = &self.lives[last];
            !life.file_name.trim().is_empty()
                && names_started_image(&life.file_name, image)
                && self.image_path(last).is_none()
        })
    }

    /// The process that made an operation at `at`.
    pub fn holder_at(&self, at: u64) -> PidHolder {
        let Some(last) = self.lives_until(at).checked_sub(1) else {
            return PidHolder::Unrecorded;
        };
        match self.end_of(last) {
            Some(ended) if at > ended.saturating_add(OPERATION_AFTER_END) => PidHolder::NotRead,
            _ => self.process(last),
        }
    }

    /// The process one of whose handles closed at `at`: the kernel closes
    /// what a process left open after its end.
    pub fn closer_at(&self, at: u64) -> PidHolder {
        let Some(last) = self.lives_until(at).checked_sub(1) else {
            return PidHolder::Unrecorded;
        };
        match self.end_of(last) {
            Some(ended) if at > ended.saturating_add(CLOSE_AFTER_END) => PidHolder::NotRead,
            _ => self.process(last),
        }
    }

    /// The image path of the process that started at `started`.
    pub fn path_of(&self, started: u64) -> Option<&str> {
        let life = self.lives.iter().position(|life| life.started == started)?;
        self.image_path(life)
    }

    /// [`Self::path_of`] for a process known by the Unix milliseconds of its
    /// start, as the records that keep no FILETIME give it.
    pub fn path_of_started_ms(&self, started_ms: u64) -> Option<&str> {
        let life = self.lives.iter().position(|life| {
            crate::process_events::filetime_unix_ms(life.started) == Some(started_ms)
        })?;
        self.image_path(life)
    }

    fn process(&self, life: usize) -> PidHolder {
        let path = self.image_path(life).map(str::to_string);
        let named = path.as_deref().unwrap_or(&self.lives[life].file_name);
        PidHolder::Process {
            name: image_name(named).to_string(),
            path,
        }
    }

    /// How many of the processes had started by `at`.
    fn lives_until(&self, at: u64) -> usize {
        self.lives.partition_point(|life| life.started <= at)
    }

    /// When the process ended, if that was read.
    fn end_of(&self, life: usize) -> Option<u64> {
        let end = self.first_end(self.lives[life].started)?;
        let next = self.lives.get(life + 1);
        next.is_none_or(|next| end < next.started).then_some(end)
    }

    fn first_end(&self, from: u64) -> Option<u64> {
        self.ends
            .get(self.ends.partition_point(|&end| end < from))
            .copied()
    }

    /// The process an image mapped at `at` was mapped into.
    fn image_owner(&self, at: u64) -> Option<usize> {
        let next = self.lives_until(at);
        if let Some(last) = next.checked_sub(1) {
            if self.end_of(last).is_none_or(|ended| at <= ended) {
                return Some(last);
            }
        }
        // No process known to have held the pid then: the start of its own
        // may come a moment later, unless another one ended in between.
        let started = self.lives.get(next)?.started;
        let another_ended = self.first_end(at).is_some_and(|ended| ended < started);
        (!another_ended && started - at <= IMAGE_BEFORE_START).then_some(next)
    }

    /// The image a process was created from: the first one mapped into it.
    fn own_image(&self, life: usize) -> Option<usize> {
        let first = self
            .images
            .iter()
            .position(|image| self.image_owner(image.at) == Some(life))?;
        let (image, life) = (&self.images[first], &self.lives[life]);
        (same_process_creation(Some(life.started), Some(image.at))
            && names_mapped_image(&life.file_name, &image.path))
        .then_some(first)
    }

    fn image_path(&self, life: usize) -> Option<&str> {
        self.lives[life].path.as_deref().or_else(|| {
            self.own_image(life)
                .map(|image| self.images[image].path.as_str())
        })
    }
}

/// Whether the process holding a pid now, created at `created`, is the one
/// whose start under that pid was logged at `started`, for the path read from
/// it: it was there by then. The next process of the pid is created later,
/// however soon, and can run a program of the same name from elsewhere. An
/// unread time is no.
pub fn runs_since_start(created: Option<u64>, started: Option<u64>) -> bool {
    created
        .zip(started)
        .is_some_and(|(created, started)| created <= started.saturating_add(OPERATION_AFTER_END))
}

/// Whether an image event is worth a [`PidLives`]: a program, or the image
/// `awaited` by a process that names it otherwise.
pub fn is_kept_image(image: &str, awaited: impl FnOnce() -> bool) -> bool {
    is_program_image(image) || awaited()
}

/// The name and path an operation of `pid` is reported with: those of the
/// process that made it, or what was recorded with the operation (`name`,
/// `path`) where nothing else is known of the pid then. A process whose path
/// is not known has its file name in both, one whose start was not read has
/// `pid-N` and no path.
pub fn operation_image(holder: PidHolder, pid: u32, name: &str, path: &str) -> (String, String) {
    match holder {
        PidHolder::Process {
            name,
            path: Some(path),
        } => (name, path),
        PidHolder::Process { name, path: None } if !name.is_empty() => (name.clone(), name),
        PidHolder::Unrecorded => (name.to_string(), path.to_string()),
        PidHolder::Process { .. } | PidHolder::NotRead => (format!("pid-{pid}"), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 134_000_000_000_000_000;
    const MS: u64 = 10_000;
    const GIT_CAT: &str = r"c:\Program Files\Git\usr\bin\cat.exe";
    const OTHER_CAT: &str = r"c:\Users\me\AppData\Local\Temp\x\cat.exe";

    /// One event of the kernel session, with its time in milliseconds.
    #[derive(Debug, Clone, Copy)]
    enum Event {
        Start(u64, &'static str),
        Image(u64, &'static str),
        End(u64),
    }
    use Event::{End, Image, Start};

    fn read(lives: &mut PidLives, event: Event) {
        match event {
            Start(at, name) => {
                lives.started(T + at * MS, name, None);
            }
            Image(at, path) => {
                lives.image_mapped(T + at * MS, path);
            }
            End(at) => lives.ended(T + at * MS, None),
        }
    }

    fn all(events: &[Event]) -> PidLives {
        let mut lives = PidLives::default();
        events.iter().for_each(|event| read(&mut lives, *event));
        lives
    }

    /// The path an operation at `at` ms is reported with, whatever was
    /// recorded with it when it was read.
    fn path_at(lives: &PidLives, at: u64) -> String {
        operation_image(lives.holder_at(T + at * MS), 5000, "stored.exe", "stored").1
    }

    /// Every order of `events` (Heap's algorithm).
    fn orders(events: &[Event], mut check: impl FnMut(&[Event])) -> usize {
        let mut order = events.to_vec();
        let (mut counters, mut at, mut seen) = (vec![0; order.len()], 0, 1);
        check(&order);
        while at < order.len() {
            if counters[at] < at {
                order.swap(if at % 2 == 0 { 0 } else { counters[at] }, at);
                check(&order);
                seen += 1;
                counters[at] += 1;
                at = 0;
            } else {
                counters[at] = 0;
                at += 1;
            }
        }
        seen
    }

    /// Two programs of one file name under one pid, 400 ms apart: a write of
    /// each is reported with its own path in every order the seven events
    /// can be read in.
    #[test]
    fn a_pid_handed_out_again_within_a_second_names_each_program() {
        let events = [
            Start(0, "cat.exe"),
            Image(1, GIT_CAT),
            End(9),
            Start(400, "cat.exe"),
            Image(401, OTHER_CAT),
            // A program mapped as data is not the process's own image.
            Image(405, r"c:\Program Files\Git\usr\bin\bash.exe"),
            End(409),
        ];
        let seen = orders(&events, |order| {
            let lives = all(order);
            assert_eq!(path_at(&lives, 7), GIT_CAT, "{order:?}");
            assert_eq!(path_at(&lives, 407), OTHER_CAT, "{order:?}");
            assert_eq!(path_at(&lives, 200), "", "{order:?}");
        });
        assert_eq!(seen, 5_040);
    }

    /// The session can lose an event. Whichever one of the seven is missing,
    /// no write is reported with the other program's path.
    #[test]
    fn a_lost_event_leaves_a_path_out_and_takes_no_other() {
        let events = [
            Start(0, "cat.exe"),
            Image(1, GIT_CAT),
            End(9),
            Start(400, "cat.exe"),
            Image(401, OTHER_CAT),
            End(409),
        ];
        for lost in 0..events.len() {
            let mut left = events.to_vec();
            left.remove(lost);
            orders(&left, |order| {
                let lives = all(order);
                assert_ne!(path_at(&lives, 7), OTHER_CAT, "without {lost}: {order:?}");
                assert_ne!(path_at(&lives, 407), GIT_CAT, "without {lost}: {order:?}");
            });
        }
        // Without its image a write has its program's file name, and without
        // its start it has the pid.
        let lives = all(&[Start(0, "cat.exe"), End(9)]);
        assert_eq!(path_at(&lives, 7), "cat.exe");
        let lives = all(&[Start(0, "cat.exe"), Image(1, GIT_CAT), End(9)]);
        assert_eq!(
            operation_image(lives.holder_at(T + 407 * MS), 5000, "cat.exe", GIT_CAT),
            ("pid-5000".to_string(), String::new())
        );
    }

    /// What the start returns when the image was read first, and which
    /// process an image read later names.
    #[test]
    fn a_start_and_its_image_find_each_other_in_either_order() {
        let mut lives = PidLives::default();
        assert_eq!(lives.image_mapped(T + MS, GIT_CAT), None);
        assert_eq!(lives.started(T, "cat.exe", None).as_deref(), Some(GIT_CAT));
        assert_eq!(lives.path_of(T), Some(GIT_CAT));

        let mut lives = PidLives::default();
        assert_eq!(lives.started(T, "cat.exe", None), None);
        assert!(lives.awaits(r"\Device\HarddiskVolume3\t\cat.exe"));
        assert!(!lives.awaits(r"\Device\HarddiskVolume3\Windows\System32\ntdll.dll"));
        assert_eq!(lives.image_mapped(T + MS, GIT_CAT), Some(T));
        assert!(!lives.awaits(GIT_CAT));
        // Logged a moment before the start itself.
        let lives = all(&[Image(10, GIT_CAT), Start(11, "cat.exe")]);
        assert_eq!(path_at(&lives, 12), GIT_CAT);
        // Another program's image, or one mapped long after the creation.
        let lives = all(&[Start(0, "cat.exe"), Image(1, r"c:\t\rm.exe")]);
        assert_eq!(path_at(&lives, 2), "cat.exe");
        let lives = all(&[Start(0, "cat.exe"), Image(1_500, GIT_CAT)]);
        assert_eq!(path_at(&lives, 1_600), "cat.exe");
    }

    /// The records that keep a start in milliseconds find the image of the
    /// process that started then, not of the pid's other one.
    #[test]
    fn an_image_is_found_by_a_start_in_milliseconds() {
        let lives = all(&[
            Start(0, "cat.exe"),
            Image(1, GIT_CAT),
            End(200),
            Start(300, "cat.exe"),
            Image(301, OTHER_CAT),
        ]);
        let ms = |at: u64| crate::process_events::filetime_unix_ms(T + at * MS).unwrap();
        assert_eq!(lives.path_of_started_ms(ms(0)), Some(GIT_CAT));
        assert_eq!(lives.path_of_started_ms(ms(300)), Some(OTHER_CAT));
        assert_eq!(lives.path_of_started_ms(ms(150)), None);
        let unnamed = all(&[Start(0, "cat.exe")]);
        assert_eq!(unnamed.path_of_started_ms(ms(0)), None);
    }

    /// The path read from the process holding the pid now is the starting
    /// one's only when it was created by its start: not one created 40 ms
    /// later under the pid, nor one whose creation was not read.
    #[test]
    fn a_later_process_of_the_pid_gives_no_path_to_a_start() {
        let started = Some(T);
        assert!(runs_since_start(Some(T - 3 * MS), started));
        assert!(runs_since_start(Some(T + MS / 2), started), "clock reading");
        assert!(!runs_since_start(Some(T + 40 * MS), started));
        assert!(!runs_since_start(None, started));
        assert!(!runs_since_start(Some(T), None));
    }

    /// The path Windows gave for the running process stands, whatever is
    /// mapped into it.
    #[test]
    fn the_path_of_the_running_process_stands() {
        let mut lives = PidLives::default();
        let given = lives.started(T, "cat.exe", Some(GIT_CAT));
        assert_eq!(given.as_deref(), Some(GIT_CAT));
        assert_eq!(lives.image_mapped(T + MS, OTHER_CAT), None);
        assert_eq!(path_at(&lives, 5), GIT_CAT);
    }

    /// A process older than the session is known by its end, with what the
    /// process table had of it; nothing is recorded of one still running.
    #[test]
    fn a_process_older_than_the_session_keeps_what_was_recorded() {
        let mut lives = PidLives::default();
        assert_eq!(path_at(&lives, 5), "stored");
        lives.ended(T + 50 * MS, Some((T - 900 * MS, "cat.exe", GIT_CAT)));
        assert_eq!(path_at(&lives, 5), GIT_CAT);
        read(&mut lives, Start(400, "cat.exe"));
        read(&mut lives, Image(401, OTHER_CAT));
        assert_eq!(path_at(&lives, 5), GIT_CAT);
        assert_eq!(path_at(&lives, 407), OTHER_CAT);
    }

    /// The kernel closes what a process left open after its end; a write
    /// that late is another process's.
    #[test]
    fn a_handle_closed_after_the_end_is_the_ended_process() {
        let lives = all(&[Start(0, "cat.exe"), Image(1, GIT_CAT), End(9)]);
        let named = PidHolder::Process {
            name: "cat.exe".to_string(),
            path: Some(GIT_CAT.to_string()),
        };
        assert_eq!(lives.closer_at(T + 12 * MS), named);
        assert_eq!(lives.holder_at(T + 12 * MS), PidHolder::NotRead);
        assert_eq!(lives.closer_at(T + 40_000 * MS), PidHolder::NotRead);
        // Within what two converted times differ by.
        assert_eq!(lives.holder_at(T + 9 * MS + 500), named);
    }

    /// The bounds: a pid handed out for hours and a process that maps
    /// programs for as long as it runs keep their last lives and their own
    /// image.
    #[test]
    fn the_record_of_a_pid_is_bounded() {
        let mut lives = PidLives::default();
        for n in 0..100 {
            read(&mut lives, Start(n * 500, "cat.exe"));
            read(&mut lives, Image(n * 500 + 1, GIT_CAT));
            read(&mut lives, End(n * 500 + 9));
        }
        assert!(lives.lives.len() <= LIVES_MAX && lives.images.len() <= IMAGES_MAX);
        assert!(lives.ends.len() <= ENDS_MAX);
        assert_eq!(path_at(&lives, 99 * 500 + 5), GIT_CAT);
        assert_eq!(path_at(&lives, 98 * 500 + 5), GIT_CAT);

        let mut lives = all(&[Start(0, "shell.exe"), Image(1, r"c:\w\shell.exe")]);
        for n in 0..100 {
            read(&mut lives, Image(10 + n, GIT_CAT));
        }
        assert!(lives.images.len() <= IMAGES_MAX);
        assert_eq!(path_at(&lives, 5_000), r"c:\w\shell.exe");
        read(&mut lives, End(100_000));
        read(&mut lives, Start(200_000, "cat.exe"));
        assert_eq!(lives.lives.len(), 1);
    }

    /// The payloads as the kernel logs them: a program that lived ten
    /// milliseconds, its write read first and its image record last.
    #[test]
    fn the_events_of_a_short_lived_writer_name_its_path() {
        use crate::etw_process_payload::{parse_image_load, parse_process_start};
        let wide = |text: &str| -> Vec<u8> {
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let mut start = vec![0u8; 8];
        for field in [5000u32, 1860, 1, 259] {
            start.extend(field.to_le_bytes());
        }
        // DirectoryTableBase, Flags, a null UserSID.
        start.extend([0u8; 8 + 4 + 8]);
        start.extend(b"cat.exe\0");
        start.extend(wide("cat"));
        let mut image = vec![0u8; 16];
        image.extend(5000u32.to_le_bytes());
        image.extend([0u8; 12 + 8 + 16]);
        image.extend(wide(
            r"\Device\HarddiskVolume1\Program Files\Git\usr\bin\cat.exe",
        ));

        let mut lives = PidLives::default();
        let written = T + 7 * MS;
        let reported =
            |lives: &PidLives| operation_image(lives.holder_at(written), 5000, "pid-5000", "");
        assert_eq!(reported(&lives), ("pid-5000".into(), String::new()));
        let started = parse_process_start(&start, 4, 8).unwrap();
        assert_eq!((started.pid, started.ppid), (5000, 1860));
        lives.started(T, &started.image_file_name, None);
        assert_eq!(reported(&lives), ("cat.exe".into(), "cat.exe".into()));
        lives.ended(T + 9 * MS, None);
        let (pid, path) = parse_image_load(&image, 8).unwrap();
        assert_eq!(pid, 5000);
        assert!(is_kept_image(&path, || lives.awaits(&path)));
        assert_eq!(lives.image_mapped(T + MS, &path), Some(T));
        assert_eq!(reported(&lives), ("cat.exe".into(), path));
    }
}
