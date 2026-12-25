//! Opens of paths under a user's directories, by a process that may have
//! more rights than that user. No open here waits, and what is opened is
//! checked on the open file or by the open itself, so that nothing put at the
//! path in between is read.

use std::fs::OpenOptions;
use std::io::Result;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// `O_NONBLOCK` and `O_NOCTTY` of the platforms the file monitor runs on:
/// this crate has no direct dependency on `libc`.
#[cfg(all(target_os = "macos", feature = "fim"))]
const NONBLOCK_NOCTTY: i32 = 0x4 | 0x20000;
#[cfg(all(not(target_os = "macos"), feature = "fim"))]
const NONBLOCK_NOCTTY: i32 = 0o4000 | 0o400;

/// The bytes of the regular file at `path`, links followed. An error when it
/// is anything else, or holds more than `max_bytes`.
#[cfg(feature = "fim")]
pub(crate) fn read_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    use std::io::{Error, ErrorKind, Read};
    // Before the open too: opening a device can act on it.
    if !std::fs::metadata(path)?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    open_checked(path)?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(Error::new(ErrorKind::InvalidData, "larger than its bound"));
    }
    Ok(bytes)
}

/// The open, whatever is at `path` by now, and the check on what was opened.
#[cfg(feature = "fim")]
fn open_checked(path: &Path) -> Result<std::fs::File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NONBLOCK_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// The directory at `path`, links followed, for a mark or a file handle; the
/// kernel refuses anything else at once (`O_DIRECTORY`).
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(crate) fn open_directory(path: &Path) -> Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY)
        .open(path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// What `open` answers, waited for within a time: an open that waits
    /// fails the test and does not hold the suite.
    pub(crate) fn answers<T: Send + 'static>(open: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(open()));
        answer
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("an answer within the time")
    }

    pub(crate) fn a_pipe_in(directory: &Path) -> PathBuf {
        let pipe = directory.join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("mkfifo").success());
        pipe
    }

    #[cfg(feature = "fim")]
    #[test]
    fn a_regular_file_is_read_up_to_its_bound() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let (file, link) = (temp.path().join("f"), temp.path().join("link"));
        std::fs::write(&file, b"four").expect("write");
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        assert_eq!(read_regular_file(&file, 4).unwrap(), b"four");
        assert_eq!(read_regular_file(&link, u64::MAX).unwrap(), b"four");
        assert!(read_regular_file(&file, 3).is_err());
        assert!(read_regular_file(&temp.path().join("none"), 4).is_err());
    }

    #[cfg(feature = "fim")]
    #[test]
    fn only_a_regular_file_is_read() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let link = temp.path().join("link");
        let pipe = a_pipe_in(temp.path());
        std::os::unix::fs::symlink(&pipe, &link).expect("symlink");
        for path in [pipe, link, temp.path().into(), "/dev/null".into()] {
            let what = path.display().to_string();
            let refused = answers(move || {
                (
                    read_regular_file(&path, 10).is_err(),
                    open_checked(&path).is_err(),
                )
            });
            assert_eq!(refused, (true, true), "{what}");
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[test]
    fn only_a_directory_is_opened_as_one() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let (file, link) = (temp.path().join("f"), temp.path().join("link"));
        std::fs::write(&file, b"x").expect("write");
        std::os::unix::fs::symlink(temp.path(), &link).expect("symlink");
        assert!(open_directory(temp.path()).is_ok());
        assert!(open_directory(&link).is_ok());
        let pipe = a_pipe_in(temp.path());
        for path in [pipe, file, "/dev/null".into()] {
            let what = path.display().to_string();
            assert!(answers(move || open_directory(&path).is_err()), "{what}");
        }
    }
}
