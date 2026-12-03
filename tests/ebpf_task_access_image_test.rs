//! Live check of the image a task-access event names (Linux, eBPF, root).
//!
//! The requester's path is read from procfs when the event is delivered,
//! after the access. A requester that execs another image in between would
//! be named by that image; the sensor compares the kernel's identity of the
//! image at the access with the one it sees when it reads the path, and says
//! whether they match (`ProcessEvent::image_verified`). Skipped where the
//! program is not loaded (not root, no BTF, no kprobe), in a nested pid
//! namespace (the program names host pids) and where `python3` or
//! `/usr/bin/sleep` is missing.

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod task_access_image {
    use flodbadd::l7_ebpf;
    use flodbadd::process_events::{self, ProcessEvent, ProcessEventKind};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// Opens the victim's memory (an ATTACH-mode access check), then either
    /// execs another program or keeps running its own image.
    const OPEN_THEN_EXEC: &str = "import os, sys\n\
        os.open('/proc/%s/mem' % sys.argv[1], os.O_RDONLY)\n\
        os.execv('/usr/bin/sleep', ['sleep', '2'])\n";
    const OPEN_THEN_STAY: &str = "import os, sys, time\n\
        os.open('/proc/%s/mem' % sys.argv[1], os.O_RDONLY)\n\
        time.sleep(2)\n";

    fn spawn_requester(script: &str, victim: u32) -> Child {
        Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(victim.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("python3 runs")
    }

    /// The requester's events once its access is in the stream.
    fn events_of(pid: u32, victim: u32) -> Vec<ProcessEvent> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let events: Vec<ProcessEvent> = process_events::recent(16_384)
                .into_iter()
                .filter(|event| event.pid == pid)
                .collect();
            let accessed = events.iter().any(|event| {
                event.kind == ProcessEventKind::TaskAccess && event.target_pid == Some(victim)
            });
            if accessed || Instant::now() >= deadline {
                return events;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn the_access(events: &[ProcessEvent], victim: u32) -> &ProcessEvent {
        events
            .iter()
            .find(|event| {
                event.kind == ProcessEventKind::TaskAccess && event.target_pid == Some(victim)
            })
            .expect("the access reached the stream")
    }

    /// This process runs in a pid namespace below the host's: its status
    /// lists more than one pid (`NSpid`). The program names processes by
    /// their host pids there, which this process cannot match.
    fn in_a_nested_pid_namespace() -> bool {
        // The initial pid namespace has a fixed inode number
        // (PROC_PID_INIT_INO, 0xEFFFFFFC). Inside a container `/proc` is the
        // container's own, so `NSpid` shows one pid there: the namespace link
        // is what tells.
        let not_initial = std::fs::read_link("/proc/self/ns/pid")
            .map(|link| link.to_string_lossy() != "pid:[4026531836]")
            .unwrap_or(false);
        let nspid_nested = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("NSpid:"))
                    .map(|line| line.split_whitespace().count() > 2)
            })
            .unwrap_or(false);
        not_initial || nspid_nested
    }

    /// The programs the test runs are present.
    fn tools_present() -> bool {
        std::path::Path::new("/usr/bin/sleep").exists()
            && Command::new("python3")
                .arg("-c")
                .arg("pass")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
    }

    fn python_exec(events: &[ProcessEvent]) -> &ProcessEvent {
        events
            .iter()
            .find(|event| {
                event.kind == ProcessEventKind::Exec && event.process_path.contains("python")
            })
            .expect("the requester's exec reached the stream")
    }

    #[test]
    fn a_task_access_names_the_image_that_made_it_or_says_it_cannot() {
        if !nix::unistd::geteuid().is_root() || !l7_ebpf::is_fully_functional() {
            println!("skipped: needs root and a loaded eBPF program");
            return;
        }
        if in_a_nested_pid_namespace() {
            println!("skipped: a nested pid namespace (the kernel names host pids)");
            return;
        }
        if !tools_present() {
            println!("skipped: needs python3 and /usr/bin/sleep");
            return;
        }
        // Load the program and let the consumer thread register.
        let _ = l7_ebpf::ebpf_support();
        std::thread::sleep(Duration::from_millis(500));
        let mut victim = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .spawn()
            .expect("sleep runs");
        let victim_pid = victim.id();

        // A requester that keeps its image: the path it is named by is
        // checked and is its own.
        let mut stays = spawn_requester(OPEN_THEN_STAY, victim_pid);
        let events = events_of(stays.id(), victim_pid);
        let _ = stays.wait();
        let access = the_access(&events, victim_pid);
        let exec = python_exec(&events);
        assert!(access.image_identity.is_some(), "{access:?}");
        assert_eq!(access.image_identity, exec.image_identity, "{events:?}");
        assert_eq!(access.image_verified, Some(true), "{access:?}");
        assert!(access.process_path.contains("python"), "{access:?}");

        // A requester that execs `sleep` once the access is made: the access
        // is python's whatever the path read says, and a path naming `sleep`
        // is never checked.
        let mut execs = spawn_requester(OPEN_THEN_EXEC, victim_pid);
        let events = events_of(execs.id(), victim_pid);
        let _ = execs.wait();
        let access = the_access(&events, victim_pid);
        let exec = python_exec(&events);
        assert!(access.image_identity.is_some(), "{access:?}");
        assert_eq!(access.image_identity, exec.image_identity, "{events:?}");
        assert!(access.image_verified.is_some(), "{access:?}");
        if access.process_path.contains("sleep") {
            assert_eq!(access.image_verified, Some(false), "{access:?}");
        }
        if access.image_verified == Some(true) {
            assert!(access.process_path.contains("python"), "{access:?}");
        }
        let later = events
            .iter()
            .find(|event| {
                event.kind == ProcessEventKind::Exec && event.process_path.ends_with("/sleep")
            })
            .expect("the exec into sleep reached the stream");
        assert_ne!(later.image_identity, access.image_identity, "{events:?}");
        println!(
            "exec after the access: path read {:?}, checked {:?}",
            access.process_path, access.image_verified
        );
        let _ = victim.kill();
        let _ = victim.wait();
    }
}
