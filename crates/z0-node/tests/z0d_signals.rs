//! z0d ends within seconds of SIGINT or SIGTERM, also when it was started with SIGINT ignored
//! (as a shell starts background jobs), and opens its store again afterwards.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Start z0d on `dir`, wait for its RPC, send `signal` and return how long it took to exit and
/// its stderr.
fn run_and_signal(dir: &std::path::Path, signal: i32) -> (Duration, std::process::ExitStatus, String) {
    let (rpc, p2p) = (format!("127.0.0.1:{}", free_port()), format!("127.0.0.1:{}", free_port()));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_z0d"));
    cmd.args(["--network", "dev", "--no-discovery"]).arg(dir).args([&rpc, &p2p]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    // SAFETY: only changes a signal disposition in the child before exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let (tx, rx) = mpsc::channel();
    let err = child.stderr.take().unwrap();
    let lines = std::thread::spawn(move || {
        let mut all = String::new();
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            if line.contains("RPC on") {
                let _ = tx.send(());
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    if rx.recv_timeout(Duration::from_secs(120)).is_err() {
        let _ = child.kill();
        panic!("z0d did not start: {}", lines.join().unwrap());
    }
    let sent = Instant::now();
    // SAFETY: sends a signal to the child started above.
    assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if sent.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            panic!("z0d still running 30 s after signal {signal}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    (sent.elapsed(), status, lines.join().unwrap())
}

#[test]
fn z0d_stops_cleanly_on_sigint_and_sigterm() {
    let dir = std::env::temp_dir().join(format!("z0d-signals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let (took, status, log) = run_and_signal(&dir, signal);
        assert!(status.success(), "exit {status:?} (signal {:?}): {log}", status.signal());
        assert!(took < Duration::from_secs(10), "{took:?}");
        assert!(log.contains("stopping") && log.contains("z0d: stopped"), "{log}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
