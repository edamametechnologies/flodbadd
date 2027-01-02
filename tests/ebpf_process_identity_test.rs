//! Live check that what is attached to a process is that process's (Linux,
//! eBPF, root).
//!
//! The image, the arguments and the parent's image are read from `/proc` by
//! pid after the event. These tests end the process and hand its pid to
//! another program first (`kernel.ns_last_pid` chooses the next pid), the
//! case a busy host meets by chance. Skipped where the program is not loaded
//! (not root), in a nested pid namespace (the program names host pids), and
//! where the kernel does not let the pid be chosen. On a kernel without BTF
//! the program reads no process start: what ended is then left unnamed, and
//! never named by the program that took its pid.

#[cfg(all(target_os = "linux", feature = "ebpf", feature = "packetcapture"))]
mod ebpf_sensor;

#[cfg(all(target_os = "linux", feature = "ebpf", feature = "packetcapture"))]
mod process_identity {
    use super::ebpf_sensor;
    use flodbadd::l7::FlodbaddL7;
    use flodbadd::process_events::{self, ProcessEvent, ProcessEventKind};
    use flodbadd::sessions::{Protocol, Session, SessionL7};
    use serial_test::serial;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// The image of the program that takes the pid.
    const TAKES_THE_PID: &str = "sleep";

    fn can_run() -> bool {
        if !ebpf_sensor::runs() {
            return false;
        }
        // The initial pid namespace has a fixed inode (PROC_PID_INIT_INO).
        let initial = std::fs::read_link("/proc/self/ns/pid")
            .is_ok_and(|link| link.to_string_lossy() == "pid:[4026531836]");
        if !initial {
            ebpf_sensor::skip("a nested pid namespace (the kernel names host pids)");
            return false;
        }
        // Let the consumer thread read the stream.
        std::thread::sleep(Duration::from_millis(500));
        true
    }

    /// A program holding `pid`, which no process holds now. `None` when the
    /// kernel does not let the pid be chosen.
    fn take_pid(pid: u32) -> Option<Child> {
        for _ in 0..200 {
            if let Err(e) = std::fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()) {
                ebpf_sensor::skip(&format!("the next pid cannot be chosen ({e})"));
                return None;
            }
            let mut child = Command::new(TAKES_THE_PID)
                .arg("20")
                .stdout(Stdio::null())
                .spawn()
                .expect("sleep runs");
            if child.id() == pid {
                return Some(child);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        ebpf_sensor::skip("another program took the pid each time");
        None
    }

    fn wait_for<T>(mut found: impl FnMut() -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let now = found();
            if now.is_some() || Instant::now() >= deadline {
                return now;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The exec of `pid` whose image ends with one of `images`.
    fn exec_of(pid: u32, images: &[&str]) -> Option<ProcessEvent> {
        process_events::recent(16_384).into_iter().find(|event| {
            event.pid == pid
                && event.kind == ProcessEventKind::Exec
                && images.iter().any(|name| event.process_path.ends_with(name))
        })
    }

    fn has_python() -> bool {
        let has = Command::new("python3")
            .arg("--version")
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !has {
            ebpf_sensor::skip("needs python3");
        }
        has
    }

    /// What the resolver says of the connection from `peer` to `port`.
    async fn resolved(peer: std::net::SocketAddr, port: u16) -> Option<SessionL7> {
        let l7 = FlodbaddL7::new();
        let session = Session {
            protocol: Protocol::TCP,
            src_ip: peer.ip(),
            src_port: peer.port(),
            dst_ip: "127.0.0.1".parse().unwrap(),
            dst_port: port,
        };
        l7.add_connection_to_resolver(&session).await;
        l7.get_resolved_l7(&session).await?.l7
    }

    /// A program that runs is named in full, by its start or by the time of
    /// its connect: its image, its arguments, its parent and its start, in
    /// the session and in the record of its exec.
    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn a_program_that_runs_is_named_in_full() {
        if !can_run() || !has_python() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut connects = Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket, time; s=socket.create_connection(('127.0.0.1',{port})); \
                 time.sleep(20)"
            ))
            .spawn()
            .expect("python3 runs");
        let pid = connects.id();
        let (_stream, peer) = listener.accept().expect("the program connects");
        let exec = wait_for(|| exec_of(pid, &["/python3"]));
        let found = resolved(peer, port).await;
        let image = std::fs::read_link(format!("/proc/{pid}/exe")).expect("its image");
        let start_ms = process_events::process_start_ms(pid).expect("its start");
        let _ = connects.kill();
        let _ = connects.wait();

        let me = std::env::current_exe().unwrap();
        let found = found.expect("the session is resolved");
        assert_eq!(found.pid, pid);
        assert_eq!(found.process_path, image.to_string_lossy(), "{found:?}");
        assert_eq!(found.cmd.first().map(String::as_str), Some("python3"));
        assert_eq!(found.start_time, start_ms / 1_000, "{found:?}");
        assert_eq!(found.parent_pid, Some(std::process::id()), "{found:?}");
        assert_eq!(found.parent_process_path, me.to_string_lossy(), "{found:?}");
        assert!(found.grandparent_pid.is_some(), "{found:?}");
        let exec = exec.expect("the program's exec is recorded");
        assert_eq!(exec.ppid, Some(std::process::id()), "{exec:?}");
        assert_eq!(exec.parent_process_path.as_deref(), me.to_str(), "{exec:?}");
        assert_eq!(exec.process_start_ms, Some(start_ms), "{exec:?}");
        assert!(exec.argv_len.is_some(), "{exec:?}");
    }

    /// A program's parent that ended before the program's exec was read is
    /// named by the record of its own start, and not by the program that took
    /// its pid. Without that start it has no name.
    #[test]
    #[serial]
    fn a_parent_that_ended_is_not_the_program_that_took_its_pid() {
        if !can_run() {
            return;
        }
        // The shell forks another one and ends; the second execs `true` once
        // the first one's pid is another program's. The first one lives for
        // a few clock ticks, the unit a start is known in.
        let marker = format!("/tmp/flodbadd-identity-{}", std::process::id());
        let _ = std::fs::remove_file(&marker);
        let mut shell = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "(while [ ! -e {marker} ]; do sleep 0.05; done; exec true --of-the-child) & \
                 echo $!; sleep 0.05"
            ))
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh runs");
        let parent = shell.id();
        let child = {
            use std::io::BufRead;
            let mut line = String::new();
            std::io::BufReader::new(shell.stdout.take().unwrap())
                .read_line(&mut line)
                .expect("the shell names its child");
            line.trim().parse::<u32>().expect("a pid")
        };
        shell.wait().expect("the shell ends");
        let taker = take_pid(parent);
        std::fs::write(&marker, "").expect("the marker is written");
        let exec = wait_for(|| exec_of(child, &["/true"]));
        let _ = std::fs::remove_file(&marker);
        let Some(mut taker) = taker else {
            return;
        };
        let _ = taker.kill();
        let _ = taker.wait();
        let exec = exec.expect("the child's exec reached the stream");
        let shell = exec_of(parent, &["/sh", "/dash", "/bash"]).expect("the shell's own exec");
        assert_eq!(exec.ppid, Some(parent), "{exec:?}");
        assert_eq!(
            exec.parent_process_path.as_deref(),
            ebpf_sensor::reads_kernel_structures().then_some(shell.process_path.as_str()),
            "{exec:?}"
        );
        println!("parent {parent} ended and its pid taken: {exec:?}");
    }

    /// A session of a program that ended is the program's, and not that of
    /// the one that took its pid: its name, its image, its parent and its
    /// start, and nothing read from `/proc`. Where the kernel does not give
    /// the start, the image and the start are not known, and the name is the
    /// one of the thread that connected.
    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn a_session_is_not_the_program_that_took_the_pid() {
        if !can_run() || !has_python() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut connects = Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket; s=socket.create_connection(('127.0.0.1',{port})); s.close()"
            ))
            .spawn()
            .expect("python3 runs");
        let pid = connects.id();
        let (stream, peer) = listener.accept().expect("the program connects");
        drop(stream);
        connects.wait().expect("the program ends");
        let started =
            wait_for(|| exec_of(pid, &["/python3"])).expect("the program's exec is recorded");
        let Some(mut taker) = take_pid(pid) else {
            return;
        };

        let found = resolved(peer, port).await;
        let _ = taker.kill();
        let _ = taker.wait();

        let found = found.expect("the session is resolved");
        assert_eq!(found.pid, pid);
        if ebpf_sensor::reads_kernel_structures() {
            assert_eq!(found.process_path, started.process_path, "{found:?}");
            assert_eq!(
                Some(found.start_time),
                started.process_start_ms.map(|start| start / 1_000)
            );
        } else {
            assert_eq!(found.process_path, "", "{found:?}");
            assert_eq!(found.start_time, 0, "{found:?}");
        }
        assert_eq!(found.process_name, "python3", "{found:?}");
        assert!(found.cmd.is_empty() && found.cwd.is_none(), "{found:?}");
        assert_eq!(found.parent_pid, Some(std::process::id()));
        assert_eq!(
            found.parent_process_path,
            std::env::current_exe().unwrap().to_string_lossy()
        );
        println!("program {pid} ended and its pid taken: {found:?}");
    }
}
