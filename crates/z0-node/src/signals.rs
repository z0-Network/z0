//! SIGINT and SIGTERM end z0d the way the RPC method `stop` does: peers are let go and the
//! node lock is taken, so no block write is half done, before the process exits. A second
//! signal ends it at once.
//!
//! The signals are blocked in every thread and one thread waits for them, so the stop runs as
//! ordinary code and not in a signal handler.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

type Stop = Box<dyn FnOnce() + Send>;

static STOP: Mutex<Option<Stop>> = Mutex::new(None);
static STOPPING: AtomicBool = AtomicBool::new(false);

/// What a signal runs before the process exits. Until it is set, a signal ends the process at
/// once: a node still replaying its store replays from its last checkpoint on the next start.
pub fn on_stop(f: impl FnOnce() + Send + 'static) {
    *STOP.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(f));
}

/// A line on stderr, which may be a pipe nobody reads any more: `eprintln!` would panic, and
/// the stop has to go on.
pub fn say(line: std::fmt::Arguments) {
    let _ = writeln!(std::io::stderr(), "z0d: {line}");
}

fn stop(name: &str) {
    if STOPPING.swap(true, Ordering::SeqCst) {
        // The stop under way ends the process once its checkpoint is written.
        say(format_args!("{name}, already stopping"));
        return;
    }
    say(format_args!("{name}, stopping"));
    let f = STOP.lock().unwrap_or_else(|e| e.into_inner()).take();
    std::thread::spawn(move || {
        let done = f.is_none_or(|f| std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok());
        std::process::exit(if done { 0 } else { 1 });
    });
}

/// How long a stop asked for by [`stop_with_stdin`] may take.
const STDIN_STOP: std::time::Duration = std::time::Duration::from_secs(30);

/// Stop as on a signal once standard input closes. Call it after [`catch`].
pub fn stop_with_stdin() -> std::io::Result<()> {
    std::thread::Builder::new().name("parent".into()).spawn(|| {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
        stop("standard input closed");
        std::thread::sleep(STDIN_STOP);
        std::process::exit(1);
    })?;
    Ok(())
}

/// Catch SIGINT and SIGTERM. Call it before any other thread starts: threads inherit the
/// blocked signals from the one that starts them.
#[cfg(unix)]
pub fn catch() -> std::io::Result<()> {
    // SAFETY: plain libc calls on a local signal set, made before other threads exist.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGINT, libc::SIGTERM] {
            libc::sigaddset(&mut set, s);
            // A shell starts background jobs with SIGINT ignored.
            libc::signal(s, libc::SIG_DFL);
        }
        match libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
            0 => set,
            e => return Err(std::io::Error::from_raw_os_error(e)),
        }
    };
    std::thread::Builder::new().name("signals".into()).spawn(move || {
        let mut stopping = false;
        loop {
            let mut sig = 0;
            // SAFETY: waits on the signal set built above.
            if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                continue;
            }
            let name = if sig == libc::SIGINT { "SIGINT" } else { "SIGTERM" };
            if stopping {
                say(format_args!("{name} again, exiting now"));
                std::process::exit(1);
            }
            stopping = true;
            stop(name);
        }
    })?;
    Ok(())
}

#[cfg(not(unix))]
pub fn catch() -> std::io::Result<()> {
    Ok(())
}
