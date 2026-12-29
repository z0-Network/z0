//! The log of a z0d that another program runs: a file it gave z0d as standard error, which
//! nobody rotates. z0d empties it when it has grown past [`MAX_LOG`].

use std::fs::File;
use std::io::{self, Seek, Write};
use std::time::Duration;

/// Largest log, in bytes.
const MAX_LOG: u64 = 16 << 20;
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// Empty `log` if it is a file of more than `max` bytes. Handles copied from the same one
/// share its position and go on at the new start.
fn cut(mut log: &File, max: u64) -> io::Result<bool> {
    let m = log.metadata()?;
    if !m.is_file() || m.len() <= max {
        return Ok(false);
    }
    log.set_len(0)?;
    log.rewind()?;
    Ok(true)
}

#[cfg(unix)]
fn standard_error() -> io::Result<File> {
    use std::os::fd::AsFd;
    Ok(io::stderr().as_fd().try_clone_to_owned()?.into())
}

#[cfg(windows)]
fn standard_error() -> io::Result<File> {
    use std::os::windows::io::AsHandle;
    Ok(io::stderr().as_handle().try_clone_to_owned()?.into())
}

/// Keep the file behind standard error below [`MAX_LOG`]; nothing to do when it is no file.
/// An emptied log starts with `line`, which the program that reads it looks for.
pub fn keep_small(line: String) {
    let Ok(log) = standard_error() else { return };
    if !log.metadata().is_ok_and(|m| m.is_file()) {
        return;
    }
    let _ = std::thread::Builder::new().name("log".into()).spawn(move || loop {
        std::thread::sleep(CHECK_EVERY);
        // No line of another thread falls between the cut and the new start.
        let mut err = io::stderr().lock();
        if matches!(cut(&log, MAX_LOG), Ok(true)) {
            let _ = writeln!(err, "{line}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_log_starts_over() {
        let path = std::env::temp_dir().join(format!("z0d-log-{}", std::process::id()));
        let mut log = File::create(&path).unwrap();
        let copy = log.try_clone().unwrap();
        log.write_all(&[b'a'; 100]).unwrap();
        assert!(!cut(&copy, 100).unwrap());
        log.write_all(b"b").unwrap();
        assert!(cut(&copy, 100).unwrap());
        log.write_all(b"next").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"next");
        std::fs::remove_file(&path).unwrap();
    }
}
