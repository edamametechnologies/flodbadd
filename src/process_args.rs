// A process's command line on macOS, read from `KERN_PROCARGS2` with an exact
// parse.
//
// The buffer is argc, the executable path, alignment padding, then exactly argc
// NUL-terminated arguments, then the environment. sysinfo's parser skips every
// run of NUL bytes between arguments. A process that rewrote its title into its
// argument area (libuv's `uv_set_process_title`: Node, Electron and every app
// built on them) leaves the title followed by zeros there, and sysinfo then
// reads the environment as the remaining arguments. The environment is never
// part of a command line here: the argument area ends after argc strings,
// empty ones included, and the empty ones are dropped.
//
// Linux (`/proc/<pid>/cmdline`) and Windows (the PEB command line) expose the
// argument area only, so they keep reading through sysinfo.

/// Parses a `KERN_PROCARGS2` buffer into the process's arguments. `None` when
/// the buffer is too short to hold argc and the executable path.
pub fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    procargs2_areas(buf).map(|(args, _)| args)
}

/// The arguments of a `KERN_PROCARGS2` buffer, and what follows the argc
/// arguments: the environment entries (and the kernel's own strings after
/// them).
fn procargs2_areas(buf: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let mut rest = &buf[4..];
    let exe_end = rest.iter().position(|b| *b == 0)?;
    rest = &rest[exe_end..];
    // Alignment padding between the executable path and the first argument.
    let Some(first) = rest.iter().position(|b| *b != 0) else {
        return Some((Vec::new(), &[]));
    };
    rest = &rest[first..];
    let mut args = Vec::new();
    for _ in 0..argc.max(0) {
        if rest.is_empty() {
            break;
        }
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        if end > 0 {
            args.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        }
        rest = rest.get(end + 1..).unwrap_or(&[]);
    }
    Some((args, rest))
}

/// Which of `names` the environment of a `KERN_PROCARGS2` buffer defines
/// (`process_events::runtime_switches_in`): the entries after the argc
/// arguments, compared by name only, never an argument (an argument that
/// looks like `NAME=value` is not the environment) and never a value.
/// `None` when the buffer is too short or no name is looked for.
///
/// The buffer is the process's argument and environment area as the kernel
/// returns it at the time of the read.
pub fn procargs2_runtime_switches(
    buf: &[u8],
    names: &[String],
) -> Option<std::collections::BTreeMap<String, bool>> {
    let (_, environment) = procargs2_areas(buf)?;
    crate::process_events::runtime_switches_in(
        environment
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty()),
        names,
    )
}

#[cfg(target_os = "macos")]
mod macos {
    use std::os::raw::{c_int, c_uint, c_void};

    const CTL_KERN: c_int = 1;
    const KERN_PROCARGS2: c_int = 49;

    extern "C" {
        fn sysctl(
            name: *mut c_int,
            namelen: c_uint,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    /// The raw `KERN_PROCARGS2` buffer of `pid`, or `None` when the kernel
    /// refuses it (process gone, or another user's process without root).
    pub(super) fn procargs2(pid: u32) -> Option<Vec<u8>> {
        let mut mib = [CTL_KERN, KERN_PROCARGS2, c_int::try_from(pid).ok()?];
        let mut size: usize = 0;
        // SAFETY: a size query (null output buffer) on a 3-element MIB.
        let rc = unsafe {
            sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size];
        // SAFETY: `buf` holds `size` bytes and the kernel writes at most that.
        let rc = unsafe {
            sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        buf.truncate(size);
        Some(buf)
    }
}

/// The arguments of `pid` on macOS, or `None` when they cannot be read.
#[cfg(target_os = "macos")]
pub fn macos_command_line(pid: u32) -> Option<Vec<String>> {
    parse_procargs2(&macos::procargs2(pid)?)
}

/// The arguments of `pid` on macOS and which of `names` its environment
/// defines ([`procargs2_runtime_switches`]), from one read of its area;
/// each `None` when it cannot be read.
#[cfg(target_os = "macos")]
pub fn macos_command_line_and_runtime_switches(
    pid: u32,
    names: &[String],
) -> (
    Option<Vec<String>>,
    Option<std::collections::BTreeMap<String, bool>>,
) {
    match macos::procargs2(pid) {
        Some(buf) => (
            parse_procargs2(&buf),
            procargs2_runtime_switches(&buf, names),
        ),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn procargs(argc: i32, exe: &str, padding: usize, area: &[u8], environ: &[&str]) -> Vec<u8> {
        let mut buf = argc.to_ne_bytes().to_vec();
        buf.extend_from_slice(exe.as_bytes());
        buf.extend(std::iter::repeat(0u8).take(1 + padding));
        buf.extend_from_slice(area);
        for var in environ {
            buf.extend_from_slice(var.as_bytes());
            buf.push(0);
        }
        buf
    }

    #[test]
    fn arguments_stop_at_argc_and_never_read_the_environment() {
        let buf = procargs(
            3,
            "/opt/homebrew/bin/node",
            5,
            b"node\0/Users/u/app/server.js\0--port=8080\0",
            &["HOME=/Users/u", "API_TOKEN=not-a-real-token"],
        );
        assert_eq!(
            parse_procargs2(&buf).unwrap(),
            vec!["node", "/Users/u/app/server.js", "--port=8080"]
        );
    }

    #[test]
    fn a_rewritten_title_does_not_pull_the_environment_in() {
        // libuv writes the title over the argument area and zero-fills the
        // rest of it: 24 arguments become the title and 23 empty strings.
        let title = "Cursor Helper (Plugin): extension-host (user) project";
        let mut area = title.as_bytes().to_vec();
        area.extend(std::iter::repeat(0u8).take(900));
        let buf = procargs(
            24,
            "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)",
            3,
            &area,
            &["ANTHROPIC_API_KEY=not-a-real-key", "APPLE_DEVELOPER_ID_APPLICATION_KEY=not-a-real-key"],
        );
        let args = parse_procargs2(&buf).unwrap();
        assert_eq!(args, vec![title]);
        assert!(args.iter().all(|a| !a.contains('=')), "{args:?}");
    }

    /// The environment's runtime switches are read past the argc arguments:
    /// an argument shaped like `NAME=value` is no environment entry, a
    /// retitled argument area does not shift the environment, and no value
    /// is kept.
    #[test]
    fn runtime_switches_are_read_from_the_environment_only() {
        let names = vec![
            "BUN_OPTIONS".to_string(),
            "ELECTRON_RUN_AS_NODE".to_string(),
        ];
        let buf = procargs(
            2,
            "/Users/u/.local/share/claude/versions/2.1.251",
            3,
            b"claude\0ELECTRON_RUN_AS_NODE=1\0",
            &[
                "HOME=/Users/u",
                "BUN_OPTIONS=--preload=/tmp/x.js",
                "API_TOKEN=not-a-real-token",
            ],
        );
        let present = procargs2_runtime_switches(&buf, &names).unwrap();
        assert_eq!(present.get("BUN_OPTIONS"), Some(&true));
        assert_eq!(present.get("ELECTRON_RUN_AS_NODE"), Some(&false));
        assert!(format!("{present:?}").find("preload").is_none());

        let title = "Cursor Helper (Plugin): extension-host";
        let mut area = title.as_bytes().to_vec();
        area.extend(std::iter::repeat(0u8).take(300));
        let retitled = procargs(
            12,
            "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)",
            2,
            &area,
            &["ELECTRON_RUN_AS_NODE=1", "HOME=/Users/u"],
        );
        let present = procargs2_runtime_switches(&retitled, &names).unwrap();
        assert_eq!(present.get("ELECTRON_RUN_AS_NODE"), Some(&true));
        assert_eq!(present.get("BUN_OPTIONS"), Some(&false));
        assert_eq!(procargs2_runtime_switches(&buf, &[]), None);
        assert_eq!(procargs2_runtime_switches(&[1, 0], &names), None);
    }

    #[test]
    fn empty_arguments_count_toward_argc() {
        let buf = procargs(3, "/bin/echo", 0, b"echo\0\0last\0", &["SECRET=x"]);
        assert_eq!(parse_procargs2(&buf).unwrap(), vec!["echo", "last"]);
    }

    #[test]
    fn short_or_argumentless_buffers_do_not_panic() {
        assert_eq!(parse_procargs2(&[]), None);
        assert_eq!(parse_procargs2(&[1, 0, 0]), None);
        assert_eq!(
            parse_procargs2(&procargs(0, "/bin/x", 2, b"", &[])).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_procargs2(&procargs(5, "/bin/x", 0, b"x\0", &[])).unwrap(),
            vec!["x"]
        );
        assert_eq!(
            parse_procargs2(&procargs(-1, "/bin/x", 0, b"x\0", &[])).unwrap(),
            Vec::<String>::new()
        );
    }

    /// A live Node process that sets its title: the reader returns the title,
    /// not the environment it was started with, before and after it does.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_live_retitled_node_process_keeps_its_environment_out() {
        let Some(node) = ["/opt/homebrew/bin/node", "/usr/local/bin/node"]
            .iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            eprintln!("node not installed; the live retitle check did not run");
            return;
        };
        let mut child = std::process::Command::new(node)
            .args([
                "-e",
                "process.title = 'flodbadd-retitled'; setTimeout(() => {}, 60000)",
                "a",
                "b",
            ])
            .env("FLODBADD_PROCARGS_TEST", "not-a-real-secret")
            .spawn()
            .expect("spawn node");
        // Node takes seconds to start on a busy host.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let environment_out = |args: &[String]| {
            args.iter()
                .all(|a| !a.contains("FLODBADD_PROCARGS_TEST") && !a.contains("not-a-real-secret"))
        };
        let args = loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let args = macos_command_line(child.id());
            let retitled = args
                .as_ref()
                .is_some_and(|args| args.first().is_some_and(|a| a == "flodbadd-retitled"));
            let leaked = args.as_ref().is_some_and(|args| !environment_out(args));
            if retitled || leaked || std::time::Instant::now() >= deadline {
                break args;
            }
        };
        let _ = child.kill();
        let _ = child.wait();
        let args = args.expect("own child's arguments are readable");
        assert!(
            environment_out(&args),
            "environment read as arguments: {args:?}"
        );
        assert_eq!(
            args.first().map(String::as_str),
            Some("flodbadd-retitled"),
            "{args:?}"
        );
    }

    /// A live child's environment: the switch it was started with is
    /// present, one it was not started with is absent, and the arguments
    /// read from the same area stay the arguments. The child is this test
    /// binary (not a platform binary: the kernel leaves a platform binary's
    /// environment out of the area for an unprivileged reader, which the
    /// helper and the daemon are not), held by `sleeping_child`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_live_childs_runtime_switches_are_read_by_name() {
        let names = vec![
            "BUN_OPTIONS".to_string(),
            "ELECTRON_RUN_AS_NODE".to_string(),
        ];
        let exe = std::env::current_exe().expect("the test binary");
        let args = [
            "--ignored",
            "--exact",
            "process_args::tests::sleeping_child",
            "--test-threads=1",
        ];
        let mut child = std::process::Command::new(&exe)
            .args(args)
            .env_remove("ELECTRON_RUN_AS_NODE")
            .env("BUN_OPTIONS", "not-a-real-option")
            .env("FLODBADD_SLEEPING_CHILD", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the test binary");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (read_args, present) = macos_command_line_and_runtime_switches(child.id(), &names);
        let _ = child.kill();
        let _ = child.wait();
        let read_args = read_args.expect("own child's area");
        assert_eq!(read_args.get(1..).unwrap_or_default(), &args[..]);
        let present = present.expect("own child's environment");
        assert_eq!(present.get("BUN_OPTIONS"), Some(&true));
        assert_eq!(present.get("ELECTRON_RUN_AS_NODE"), Some(&false));
    }

    /// Held by `a_live_childs_runtime_switches_are_read_by_name`: sleeps
    /// while that test reads its area, and does nothing run on its own.
    #[test]
    #[ignore]
    fn sleeping_child() {
        if std::env::var("FLODBADD_SLEEPING_CHILD").as_deref() == Ok("1") {
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }
}
