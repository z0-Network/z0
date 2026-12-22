//! Open files. z0d raises its soft limit on open files to the hard limit at start and keeps
//! a reserve for the RPC listeners, the store and its indexes, child processes and the
//! outbound peers; inbound peers are capped to what fits beside it. When descriptors run short
//! all the same, new inbound peers are refused first, outbound dials next, the RPC never.
//!
//! Out of descriptors anyway, accepts that fail back off and are logged once a minute; the
//! listeners the node cannot run without hold a [`Vital`] guard: if one ends while the node
//! is not stopping, the process exits with an error and the service manager starts it again,
//! instead of a node that runs on without it.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Descriptors one connected peer holds: the socket, its writer and the handle that closes it.
pub const PEER_FDS: usize = 3;
/// The local RPC: tiny_http holds two descriptors per connection.
pub const RPC_FDS: usize = 64;
/// The store, statements index, journal, verifier cache, address book, pipes to child processes
/// and short reads of stored blocks.
pub const FILE_FDS: usize = 96;
/// Configured peers and seeds beyond the outbound target.
pub const EXTRA_OUTBOUND: usize = 8;

static LIMIT: AtomicU64 = AtomicU64::new(0);
static RPC_RESERVE: AtomicUsize = AtomicUsize::new(RPC_FDS);
static OUTBOUND_RESERVE: AtomicUsize = AtomicUsize::new(0);

/// Raise the soft limit on open files to the hard limit and return the limit now in force.
/// `None` where the system has no such limit (Windows).
#[cfg(unix)]
pub fn raise_limit() -> Option<u64> {
    // SAFETY: getrlimit and setrlimit on a local struct.
    let soft = unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
            return None;
        }
        // Linux refuses more than fs.nr_open (2^20 by default), macOS more than OPEN_MAX.
        for want in [r.rlim_max, 1 << 20, 10240] {
            let want = want.min(r.rlim_max);
            if want <= r.rlim_cur {
                break;
            }
            let next = libc::rlimit { rlim_cur: want, rlim_max: r.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &next) == 0 {
                r.rlim_cur = want;
                break;
            }
        }
        r.rlim_cur
    };
    let soft = soft as u64;
    LIMIT.store(soft, Ordering::SeqCst);
    Some(soft)
}

#[cfg(not(unix))]
pub fn raise_limit() -> Option<u64> {
    None
}

/// The soft limit on open files as [`raise_limit`] left it; `None` before or without one.
pub fn limit() -> Option<u64> {
    match LIMIT.load(Ordering::SeqCst) {
        0 => None,
        n => Some(n),
    }
}

/// Descriptors kept from inbound peers: the RPC (`public`: connections of the public RPC, 0
/// without one), files and `outbound` peers.
pub fn reserve_for(public: usize, outbound: usize) -> usize {
    RPC_FDS + public + FILE_FDS + (outbound + EXTRA_OUTBOUND) * PEER_FDS
}

/// Keep the reserve of [`reserve_for`].
pub fn set_reserve(public: usize, outbound: usize) {
    RPC_RESERVE.store(RPC_FDS + public, Ordering::SeqCst);
    OUTBOUND_RESERVE.store((outbound + EXTRA_OUTBOUND) * PEER_FDS, Ordering::SeqCst);
}

/// Inbound peers that fit `limit` open files beside `reserve` and `handshaking` connections
/// that hold one descriptor each before they become peers.
pub fn inbound_fit(limit: u64, reserve: usize, handshaking: usize) -> usize {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    limit.saturating_sub(reserve + handshaking) / PEER_FDS
}

/// Descriptors open in this process; `None` where they cannot be counted.
pub fn open_count() -> Option<usize> {
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else if cfg!(unix) {
        "/dev/fd"
    } else {
        return None;
    };
    match std::fs::read_dir(dir) {
        // One entry is the directory being read.
        Ok(d) => Some(d.count().saturating_sub(1)),
        Err(e) if exhausted(&e) => limit().map(|l| l as usize),
        Err(_) => None,
    }
}

fn room(reserved: usize) -> bool {
    let (Some(limit), Some(open)) = (limit(), open_count()) else { return true };
    (open + reserved + PEER_FDS) as u64 <= limit
}

/// Whether one more inbound peer leaves the reserve whole.
pub fn room_for_inbound() -> bool {
    room(RPC_RESERVE.load(Ordering::SeqCst) + FILE_FDS + OUTBOUND_RESERVE.load(Ordering::SeqCst))
}

/// Whether one more outbound peer leaves the RPC and file reserve whole.
pub fn room_for_outbound() -> bool {
    room(RPC_RESERVE.load(Ordering::SeqCst) + FILE_FDS)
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
    fn the_inbound_cap_follows_from_the_limit() {
        let reserve = reserve_for(0, 8);
        assert_eq!(reserve, RPC_FDS + FILE_FDS + 16 * PEER_FDS);
        // The 1,024 of a default service limit leave room for fewer than 256 inbound peers.
        let fit = inbound_fit(1024, reserve, 64 + 4);
        assert!(fit > 200 && fit < 256, "{fit}");
        assert_eq!(fit, (1024 - reserve - 68) / PEER_FDS);
        assert!(inbound_fit(65536, reserve, 68) > 4096);
        assert_eq!(inbound_fit(100, reserve, 68), 0);
        // The public RPC keeps its connections out of the inbound share.
        assert_eq!(reserve_for(256, 8), reserve + 256);
        assert_eq!(inbound_fit(1024, reserve_for(256, 8), 68), (1024 - reserve - 256 - 68) / PEER_FDS);
    }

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
