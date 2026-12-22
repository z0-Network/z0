//! Running out of file descriptors. Accepts that fail back off and are logged once a minute;
//! the listeners the node cannot run without hold a [`Vital`] guard: if one ends while the
//! node is not stopping, the process exits with an error and the service manager starts it
//! again, instead of a node that runs on without it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static LIMIT: AtomicU64 = AtomicU64::new(0);

/// The soft limit on open files once z0d has read it; `None` before or without one.
pub fn limit() -> Option<u64> {
    match LIMIT.load(Ordering::SeqCst) {
        0 => None,
        n => Some(n),
    }
}

/// Whether `e` says the process or the system is out of file descriptors.
pub fn exhausted(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// A message logged at most once per interval, with how often it was held back.
pub struct Every {
    interval: Duration,
    last: Mutex<Option<Instant>>,
    held: AtomicU64,
}

impl Every {
    pub const fn new(interval: Duration) -> Self {
        Self { interval, last: Mutex::new(None), held: AtomicU64::new(0) }
    }

    /// `Some(times held back since the last one)` when the message is due now.
    pub fn due(&self) -> Option<u64> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if last.is_some_and(|at| now.duration_since(at) < self.interval) {
            self.held.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *last = Some(now);
        Some(self.held.swap(0, Ordering::Relaxed))
    }
}

/// A thread the node cannot run without. Dropped while armed (the thread returned or
/// panicked), it ends the process with an error.
pub struct Vital(&'static str);

impl Vital {
    pub fn new(what: &'static str) -> Self {
        Self(what)
    }

    /// The thread ends on purpose: the node is stopping.
    pub fn release(self) {
        std::mem::forget(self);
    }
}

impl Drop for Vital {
    fn drop(&mut self) {
        eprintln!("z0d: the {} stopped; exiting", self.0);
        std::process::exit(70);
    }
}

/// Waits after accepts that fail: from 20 ms, doubling, up to 640 ms while they keep failing.
#[derive(Default)]
pub struct Backoff(u32);

impl Backoff {
    pub fn failed(&mut self) -> Duration {
        self.0 = (self.0 + 1).min(6);
        Duration::from_millis(20 << (self.0 - 1))
    }

    pub fn ok(&mut self) {
        self.0 = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_accept_backs_off() {
        let mut b = Backoff::default();
        let waits: Vec<u128> = (0..8).map(|_| b.failed().as_millis()).collect();
        assert_eq!(waits, [20, 40, 80, 160, 320, 640, 640, 640]);
        b.ok();
        assert_eq!(b.failed(), Duration::from_millis(20));
    }

    #[test]
    fn a_message_is_logged_once_per_interval() {
        let e = Every::new(Duration::from_secs(3600));
        assert_eq!(e.due(), Some(0));
        assert_eq!(e.due(), None);
        assert_eq!(e.due(), None);
        let always = Every::new(Duration::ZERO);
        assert_eq!(always.due(), Some(0));
        assert_eq!(always.due(), Some(0));
    }
}
