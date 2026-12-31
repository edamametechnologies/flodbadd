//! Windows-only measurement: how many file events of programs that live a few
//! milliseconds name their writer's image path.
//!
//! Starts the kernel trace and a file monitor on a directory of its own below
//! `%TEMP%`, has another process start a few hundred programs that each write
//! one file and exit, and judges every event eleven seconds after it, when
//! the monitor has settled its writer. Five rounds:
//!
//! - `1quiet`: the writers alone;
//! - `2busy`: while another process opens files in bursts (the kernel logger
//!   has one buffer per processor, delivered when it fills or once a second,
//!   so uneven load has events of one program delivered out of order);
//! - `3again`: shell scripts that remove a directory and lay it down again
//!   at once, over and over: a file filled by a program of its own, and one
//!   created empty that another program appends to later;
//! - `4churn`: `1quiet` and `3again` together, under the load of `2busy`,
//!   while another process starts threads by the thousand. Threads take their
//!   ids where processes do, so pids are handed out again within a second:
//!   the round counts how often;
//! - `5late`: one order of the kernel's records made on purpose. The writers
//!   are started, and write, on the first processor, whose buffer another
//!   process keeps filling, and their image is mapped on whichever other one
//!   they start on, whose buffer goes out once a second; a stream of other
//!   files in the watched directory keeps the monitor's notifications
//!   waiting. A writer's image record is then read after its event has been
//!   answered.
//!
//! In the first, second and fourth rounds, shells also create files empty, once
//! each, which another shell appends to seconds later. Their names carry the
//! pid of the shell, so these creations are judged by the process and not only
//! by the program.
//!
//! The writers are two copies of this program under one file name in two
//! directories, so a path taken from another process shows, and Git for
//! Windows' `bash.exe` and `cat.exe` where they are installed.
//!
//! ```text
//! cargo build --release --example etw_short_lived_writers --features etw,fim
//! target\release\examples\etw_short_lived_writers.exe [writers per round] [lanes]
//! ```
//!
//! Needs an elevated token, and nothing else on the machine using the NT
//! Kernel Logger: the session this starts takes it over. About two minutes.
//! Exit code: 0 when every event names its writer's path, 1 when one does
//! not, 2 when nothing could be measured.

#[cfg(all(target_os = "windows", feature = "etw", feature = "fim"))]
fn main() {
    std::process::exit(windows::main());
}

#[cfg(not(all(target_os = "windows", feature = "etw", feature = "fim")))]
fn main() {
    println!("etw_short_lived_writers is Windows-only and needs the `etw` and `fim` features");
}

#[cfg(all(target_os = "windows", feature = "etw", feature = "fim"))]
mod windows {
    use flodbadd::etw_process_payload::{image_name, is_rooted_path};
    use flodbadd::fim::{FimConfig, FimWatcher};
    use flodbadd::fim_events::{FimEvent, FimEventType};
    use flodbadd::process_events::{self, ProcessEventKind};
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// How long after its time an event is judged: past the monitor's last
    /// look at its writer (`fim_attribution::WRITER_SETTLE_MS`).
    const JUDGED_AFTER_MS: i64 = 11_000;
    const GIT: &str = r"C:\Program Files\Git\usr\bin";

    pub fn main() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let arg = |at: usize| args.get(at).cloned().unwrap_or_default();
        match args.first().map(String::as_str) {
            Some("--write") => std::fs::write(arg(1), b"echo short lived\n").map_or(1, |()| 0),
            Some("--open") => {
                open_files(Path::new(&arg(1)));
                0
            }
            Some("--write-first") => {
                run_on_the_first_processor();
                std::fs::write(arg(1), b"echo short lived\n").map_or(1, |()| 0)
            }
            Some("--open-first") => {
                run_on_the_first_processor();
                open_files(Path::new(&arg(1)));
                0
            }
            Some("--stream") => {
                write_a_stream(Path::new(&arg(1)));
                0
            }
            Some("--churn") => {
                start_threads();
                0
            }
            Some("--drive") => drive(
                Path::new(&arg(1)),
                &arg(2),
                arg(3).parse().unwrap_or(0),
                arg(4).parse().unwrap_or(1),
            ),
            _ => measure(
                arg(0).parse().unwrap_or(300),
                arg(1).parse::<usize>().unwrap_or(4).max(1),
            ),
        }
    }

    /// Opens a file that is not there in bursts, until this process is ended.
    fn open_files(dir: &Path) {
        let missing = dir.join("missing");
        loop {
            for _ in 0..200 {
                let _ = std::fs::File::open(&missing);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Keeps the calling thread on the first processor.
    fn run_on_the_first_processor() {
        use ::windows::Win32::System::Threading::{GetCurrentThread, SetThreadAffinityMask};
        // SAFETY: this thread's own pseudo handle and a plain mask.
        let _ = unsafe { SetThreadAffinityMask(GetCurrentThread(), 1) };
    }

    /// Writes files next to the measured ones, a hundred at a time, until
    /// this process is ended.
    fn write_a_stream(load: &Path) {
        let dir = load.with_file_name("out").join("stream");
        let _ = std::fs::create_dir_all(&dir);
        loop {
            for n in 0..100 {
                let _ = std::fs::write(dir.join(format!("x-{n}.txt")), b"x");
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Starts threads that end at once, until this process is ended.
    fn start_threads() {
        loop {
            let threads: Vec<_> = (0..128)
                .filter_map(|_| std::thread::Builder::new().spawn(|| {}).ok())
                .collect();
            for thread in threads {
                let _ = thread.join();
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The programs of one round, in `root\out`.
    fn drive(root: &Path, round: &str, writers: usize, lanes: usize) -> i32 {
        let mut shells = match round {
            "3again" | "4churn" => write_again(root, round, writers / 15, lanes),
            _ => Vec::new(),
        };
        if !matches!(round, "3again" | "5late") {
            shells.extend(create_once(root, round, lanes));
        }
        match round {
            "3again" => {}
            "5late" => start_writers(root, round, writers / 2, lanes, true),
            _ => write_once(root, round, writers, lanes),
        }
        for thread in shells {
            let _ = thread.join();
        }
        0
    }

    /// One bash.exe a lane: files it creates empty, and another bash.exe that
    /// appends to them three seconds later.
    fn create_once(root: &Path, round: &str, lanes: usize) -> Vec<std::thread::JoinHandle<()>> {
        const SCRIPT: &str = "export PATH=/usr/bin; read -r pid < /proc/$$/winpid; \
             mkdir -p access; for i in 1 2 3 4 5; do \
             : > \"access/git-once-$1-$i-$pid\"; sleep 0.2; done; sleep 3; \
             bash -c 'for f in access/git-once-*; do echo called >> \"$f\"; done'";
        (0..lanes)
            .filter_map(|lane| shell(root, format!("{round}-{lane}"), "once.1", SCRIPT, 0))
            .collect()
    }

    /// One bash.exe a lane, `times` times: a directory removed and laid down
    /// again, with a file its cat.exe fills and one the shell creates empty,
    /// which another bash.exe appends to a moment later.
    fn write_again(
        root: &Path,
        round: &str,
        times: usize,
        lanes: usize,
    ) -> Vec<std::thread::JoinHandle<()>> {
        const SCRIPT: &str = "export PATH=/usr/bin; i=0; while [ $i -lt $2 ]; do \
             rm -rf access; mkdir -p access/bin; : > \"access/git-calls-$1\"; \
             cat > \"access/bin/git-curl-$1\" <<< 'echo short lived'; sleep 0.2; \
             bash -c 'echo called >> \"$0\"' \"access/git-calls-$1\"; \
             i=$((i+1)); done";
        (0..lanes)
            .filter_map(|lane| shell(root, format!("{round}-{lane}"), "tmp.1", SCRIPT, times))
            .collect()
    }

    /// Git's bash.exe running `script` with `name` and `times`, in a
    /// directory of its own; `None` where Git is not installed.
    fn shell(
        root: &Path,
        name: String,
        temp: &str,
        script: &'static str,
        times: usize,
    ) -> Option<std::thread::JoinHandle<()>> {
        let bash = Path::new(GIT).join("bash.exe");
        let dir = root.join("out").join(&name).join(temp).join("a_case");
        bash.is_file().then(|| {
            std::thread::spawn(move || {
                let _ = std::fs::create_dir_all(&dir);
                let _ = quiet(&bash)
                    .args(["--noprofile", "--norc", "-c", script, "bash", &name])
                    .arg(times.to_string())
                    .current_dir(&dir)
                    .status();
            })
        })
    }

    /// The writers, then a shell script that writes a fifth as many files.
    fn write_once(root: &Path, round: &str, writers: usize, lanes: usize) {
        start_writers(root, round, writers, lanes, false);
        let bash = Path::new(GIT).join("bash.exe");
        if bash.is_file() {
            // The shape of a shell script that writes files: one cat.exe a file.
            let script = "export PATH=/usr/bin; i=0; while [ $i -lt $2 ]; do \
                          rm -f \"git-$1-$i.sh\"; cat > \"git-$1-$i.sh\" <<< 'echo short lived'; \
                          i=$((i+1)); done";
            let _ = quiet(&bash)
                .args(["--noprofile", "--norc", "-c", script, "bash", round])
                .arg((writers / 5).to_string())
                .current_dir(root.join("out"))
                .status();
        }
    }

    /// Starts `writers` programs, `lanes` at a time, each writing one file in
    /// `root\out`, named after the program that writes it; started from the
    /// first processor and writing there when `first`.
    fn start_writers(root: &Path, round: &str, writers: usize, lanes: usize, first: bool) {
        let threads: Vec<_> = (0..lanes)
            .map(|lane| {
                let (root, round) = (root.to_path_buf(), round.to_string());
                std::thread::spawn(move || {
                    if first {
                        run_on_the_first_processor();
                    }
                    for n in (lane..writers).step_by(lanes) {
                        let program = if n % 2 == 0 { "a" } else { "b" };
                        let file = root.join("out").join(format!("{program}-{round}-{n}.sh"));
                        let _ = quiet(&root.join(program).join("writer.exe"))
                            .arg(if first { "--write-first" } else { "--write" })
                            .arg(file)
                            .status();
                    }
                })
            })
            .collect();
        for thread in threads {
            let _ = thread.join();
        }
    }

    fn quiet(program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// Ends the process it started when it goes.
    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[derive(Default)]
    struct Round {
        events: usize,
        named: usize,
        /// The path of a program that did not write the file.
        another_program: usize,
        /// A file name in place of the path.
        bare_name: usize,
        /// Of those, how many the kernel session can name by now.
        bare_name_known_now: usize,
        /// Of those, how many the process events name.
        bare_name_in_process_events: usize,
        /// A pid in place of the name.
        pid_only: usize,
        pid_only_known_now: usize,
        no_writer: usize,
        /// Of those, how many are the creation of a file whose first write
        /// the session knows came later than an event's own can.
        created_before_its_write: usize,
        /// The creations of files a shell created empty, once.
        created_once: usize,
        /// Of those, how many name that very shell, by its pid.
        created_once_by_its_shell: usize,
        files: HashSet<String>,
        examples: Vec<String>,
    }

    impl Round {
        fn without_path(&self) -> usize {
            self.bare_name + self.pid_only + self.no_writer
        }

        fn judge(&mut self, root: &Path, event: &FimEvent) {
            let file = image_name(&event.path).to_string();
            let lower = |path: &str| path.to_ascii_lowercase();
            let name = event.process_name.clone().unwrap_or_default();
            let path = event.process_path.clone().unwrap_or_default();
            let expected = match file.split('-').next() {
                Some("git") => lower(GIT),
                Some(program @ ("a" | "b")) => lower(&root.join(program).to_string_lossy()),
                _ => return,
            };
            self.events += 1;
            self.files.insert(file.clone());
            if file.starts_with("git-once-") && event.event_type == FimEventType::Create {
                self.created_once += 1;
                let shell = file.rsplit('-').next().and_then(|pid| pid.parse().ok());
                if shell.is_some() && event.process_pid == shell {
                    self.created_once_by_its_shell += 1;
                } else if let Some(pid) = event.process_pid {
                    self.examples
                        .push(format!("ANOTHER PROCESS {file} <- pid={pid} {path:?}"));
                }
            }
            if is_rooted_path(&path) {
                // The temp directory can be spelled by its short name.
                let dir = lower(path.rsplit_once('\\').map_or("", |(dir, _)| dir));
                let tail = |dir: &str| dir.rsplitn(3, '\\').take(2).collect::<Vec<_>>().join("\\");
                if tail(&dir) == tail(&expected) {
                    self.named += 1;
                } else {
                    self.another_program += 1;
                    self.examples.push(format!("ANOTHER {file} <- {path}"));
                }
                return;
            }
            let event_ms = u64::try_from(event.timestamp.timestamp_millis()).unwrap_or(0);
            let now = flodbadd::l7_etw::file_writer_at(&event.path, event_ms);
            let known_now = now
                .as_ref()
                .is_some_and(|actor| is_rooted_path(&actor.process_path));
            let pid = event.process_pid.or(now.as_ref().map(|actor| actor.pid));
            let started = pid.and_then(process_events::latest_exec_image);
            // The write after the event, if the session has one by now.
            let written = flodbadd::l7_etw::file_writer_at(&event.path, process_events::now_ms())
                .map(|actor| actor.at_ms.saturating_sub(event_ms));
            if name.is_empty() && path.is_empty() {
                self.no_writer += 1;
                self.created_before_its_write += usize::from(
                    event.event_type == FimEventType::Create
                        && written.is_none_or(|after| {
                            after > flodbadd::etw_fileio_payload::EVENT_TIME_SLACK_MS
                        }),
                );
            } else if name.starts_with("pid-") {
                self.pid_only += 1;
                self.pid_only_known_now += usize::from(known_now);
            } else {
                self.bare_name += 1;
                self.bare_name_known_now += usize::from(known_now);
                self.bare_name_in_process_events +=
                    usize::from(started.as_ref().is_some_and(|(_, path)| {
                        is_rooted_path(path) && image_name(path).eq_ignore_ascii_case(&name)
                    }));
            }
            self.examples.push(format!(
                "NO PATH {file} {:?} name={name:?} path={path:?} pid={pid:?} now={now:?} \
                 started={started:?} last write {written:?} ms after",
                event.event_type
            ));
        }
    }

    /// This process's own processor time.
    fn cpu() -> Duration {
        use ::windows::Win32::Foundation::FILETIME;
        use ::windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: this process's own pseudo handle, and local out parameters.
        let read = unsafe { GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user) };
        if read.is_err() {
            return Duration::ZERO;
        }
        let ticks = |t: &FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        Duration::from_nanos((ticks(&times[2]) + ticks(&times[3])) * 100)
    }

    fn measure(writers: usize, lanes: usize) -> i32 {
        flodbadd::l7_etw::init_and_log_status();
        let asked = Instant::now();
        while !flodbadd::l7_etw::is_available() {
            if asked.elapsed() > Duration::from_secs(20) {
                println!(
                    "RESULT: NOT MEASURED, no kernel session ({}); an elevated token is needed",
                    flodbadd::l7_etw::etw_support()
                );
                return 2;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let root = std::env::temp_dir().join(format!("short_lived_writers_{}", std::process::id()));
        let code = match prepare(&root) {
            Ok(exe) => rounds(&root, &exe, writers, lanes),
            Err(error) => {
                println!("RESULT: NOT MEASURED, {error}");
                2
            }
        };
        let _ = std::fs::remove_dir_all(&root);
        flodbadd::l7_etw::shutdown();
        code
    }

    fn prepare(root: &Path) -> std::io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        for dir in ["out", "load", "a", "b"] {
            std::fs::create_dir_all(root.join(dir))?;
        }
        for program in ["a", "b"] {
            std::fs::copy(&exe, root.join(program).join("writer.exe"))?;
        }
        Ok(exe)
    }

    fn rounds(root: &Path, exe: &Path, writers: usize, lanes: usize) -> i32 {
        let watcher = match FimWatcher::start(vec![root.join("out")], FimConfig::default()) {
            Ok(watcher) => watcher,
            Err(error) => {
                println!("RESULT: NOT MEASURED, no file monitor: {error:#}");
                return 2;
            }
        };
        std::thread::sleep(Duration::from_secs(3));
        let mut judged: HashSet<String> = HashSet::new();
        let (mut measured, mut failed) = (BTreeMap::new(), false);
        for round in ["1quiet", "2busy", "3again", "4churn", "5late"] {
            let load = |arg: &str, rounds: &[&str]| {
                rounds
                    .contains(&round)
                    .then(|| quiet(exe).arg(arg).arg(root.join("load")).spawn().ok())
                    .flatten()
                    .map(Running)
            };
            let load = [
                load("--open", &["2busy", "4churn"]),
                load("--churn", &["4churn"]),
                load("--open-first", &["5late"]),
                load("--stream", &["5late"]),
            ];
            let (cpu_before, started) = (cpu(), Instant::now());
            let (lost_before, opens_before) = (
                flodbadd::l7_etw::lost_event_reports(),
                flodbadd::l7_etw::file_event_stats(),
            );
            let since_ms = process_events::now_ms();
            let driven = quiet(exe)
                .arg("--drive")
                .arg(root)
                .args([round, &writers.to_string(), &lanes.to_string()])
                .spawn();
            let mut driver = match driven {
                Ok(child) => Running(child),
                Err(error) => {
                    println!("RESULT: NOT MEASURED, the writers did not start: {error}");
                    return 2;
                }
            };
            let mut result = Round::default();
            let mut ended: Option<Instant> = None;
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let now = chrono::Utc::now();
                for event in watcher.store().get_all_events() {
                    if (now - event.timestamp).num_milliseconds() < JUDGED_AFTER_MS
                        || event.event_type == FimEventType::Delete
                        || !judged.insert(event.uid.clone())
                    {
                        continue;
                    }
                    result.judge(root, &event);
                }
                if ended.is_none() && !matches!(driver.0.try_wait(), Ok(None)) {
                    ended = Some(Instant::now());
                }
                let over = |since: Instant| since.elapsed().as_millis() as i64;
                if ended.is_some_and(|at| over(at) > JUDGED_AFTER_MS + 2_000)
                    || started.elapsed() > Duration::from_secs(90)
                {
                    break;
                }
            }
            let writing = ended.map_or(started.elapsed(), |at| at - started);
            let spent = cpu().saturating_sub(cpu_before);
            drop(load);

            let (starts, reused) = pids_handed_out_again(since_ms);
            println!(
                "{round}: {} events of {} files; {} name their writer's path, {} another program's, \
                 {} no path ({} a bare name, {} of those known to the session now, {} to the process \
                 events; {} a pid, {} known now; {} no writer, {} of those a creation not written \
                 within {} ms)",
                result.events,
                result.files.len(),
                result.named,
                result.another_program,
                result.without_path(),
                result.bare_name,
                result.bare_name_known_now,
                result.bare_name_in_process_events,
                result.pid_only,
                result.pid_only_known_now,
                result.no_writer,
                result.created_before_its_write,
                flodbadd::etw_fileio_payload::EVENT_TIME_SLACK_MS,
            );
            println!(
                "{round}: {starts} process starts, {reused} under a pid started less than a second \
                 before; written in {writing:?}; own processor time {spent:?} in {:?}; \
                 {} lost-event reports, {} table writes",
                started.elapsed(),
                flodbadd::l7_etw::lost_event_reports() - lost_before,
                flodbadd::l7_etw::file_event_stats() - opens_before,
            );
            if result.created_once > 0 {
                println!(
                    "{round}: {} files created empty by a shell, once, and written seconds later; \
                     {} of these creations name that shell by its pid",
                    result.created_once, result.created_once_by_its_shell
                );
            }
            for line in result.examples.iter().take(12) {
                println!("  {line}");
            }
            failed |= result.without_path() + result.another_program > 0
                || result.created_once_by_its_shell < result.created_once
                || result.events == 0;
            measured.insert(
                round,
                serde_json::json!({
                    "events": result.events,
                    "files": result.files.len(),
                    "named": result.named,
                    "another_program": result.another_program,
                    "without_path": result.without_path(),
                    "bare_name": result.bare_name,
                    "bare_name_known_now": result.bare_name_known_now,
                    "bare_name_in_process_events": result.bare_name_in_process_events,
                    "pid_only": result.pid_only,
                    "pid_only_known_now": result.pid_only_known_now,
                    "no_writer": result.no_writer,
                    "created_before_its_write": result.created_before_its_write,
                    "created_once": result.created_once,
                    "created_once_by_its_shell": result.created_once_by_its_shell,
                    "process_starts": starts,
                    "pid_reused_within_1s": reused,
                    "own_cpu_ms": spent.as_millis() as u64,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "lost_event_reports": flodbadd::l7_etw::lost_event_reports() - lost_before,
                }),
            );
        }
        watcher.stop();
        println!("BENCHMARK_JSON_START");
        println!(
            "{}",
            serde_json::json!({ "writers": writers, "lanes": lanes, "rounds": measured })
        );
        println!("BENCHMARK_JSON_END");
        println!("RESULT: {}", if failed { "PATHS MISSING" } else { "PASS" });
        i32::from(failed)
    }

    /// The process starts delivered since `since_ms`, and how many of them
    /// took a pid whose previous start came less than a second before.
    fn pids_handed_out_again(since_ms: u64) -> (usize, usize) {
        let events = process_events::since(since_ms, usize::MAX)
            .map(|(events, _)| events)
            .unwrap_or_default();
        let mut last: HashMap<u32, u64> = HashMap::new();
        let (mut starts, mut reused) = (0, 0);
        for event in events {
            if event.kind != ProcessEventKind::Exec {
                continue;
            }
            starts += 1;
            if let Some(before) = last.insert(event.pid, event.timestamp_ms) {
                reused += usize::from(event.timestamp_ms.saturating_sub(before) < 1_000);
            }
        }
        (starts, reused)
    }
}
