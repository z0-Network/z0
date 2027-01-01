//! An exclusive advisory lock on an open file, released when the file is closed.
//! `std::fs::File` has no lock on Android, so there it is `flock` directly.

use std::fs::{File, TryLockError};
use std::io;

#[cfg(not(target_os = "android"))]
pub fn try_lock(file: &File) -> Result<(), TryLockError> {
    file.try_lock()
}

#[cfg(not(target_os = "android"))]
pub fn lock(file: &File) -> io::Result<()> {
    file.lock()
}

#[cfg(not(target_os = "android"))]
pub fn unlock(file: &File) -> io::Result<()> {
    file.unlock()
}

#[cfg(target_os = "android")]
pub fn try_lock(file: &File) -> Result<(), TryLockError> {
    use rustix::{fs::FlockOperation, io::Errno};
    match rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(Errno::WOULDBLOCK) => Err(TryLockError::WouldBlock),
        Err(e) => Err(TryLockError::Error(e.into())),
    }
}

#[cfg(target_os = "android")]
pub fn lock(file: &File) -> io::Result<()> {
    use rustix::{fs::FlockOperation, io::Errno};
    loop {
        match rustix::fs::flock(file, FlockOperation::LockExclusive) {
            Err(Errno::INTR) => {}
            done => return Ok(done?),
        }
    }
}

#[cfg(target_os = "android")]
pub fn unlock(file: &File) -> io::Result<()> {
    Ok(rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_handle_waits_until_the_first_lets_go() {
        let path = std::env::temp_dir().join(format!("z0-file-lock-{}", std::process::id()));
        let (first, second) = (File::create(&path).unwrap(), File::create(&path).unwrap());
        try_lock(&first).unwrap();
        assert!(matches!(try_lock(&second), Err(TryLockError::WouldBlock)));
        unlock(&first).unwrap();
        lock(&second).unwrap();
        assert!(matches!(try_lock(&first), Err(TryLockError::WouldBlock)));
        drop(second);
        try_lock(&first).unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
