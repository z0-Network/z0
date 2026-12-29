//! z0d ends within seconds of SIGINT or SIGTERM, also when it was started with SIGINT ignored
//! (as a shell starts background jobs), and opens its store again afterwards. With
//! `--parent-stdin` it ends the same way once its standard input closes.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Start z0d on `dir`, wait for its RPC, send `signal` (or close its standard input) and return how long it took to exit and
/// its stderr.
fn run_and_signal(dir: &std::path::Path, signal: Option<i32>) -> (Duration, std::process::ExitStatus, String) {
    let (rpc, p2p) = (format!("127.0.0.1:{}", free_port()), format!("127.0.0.1:{}", free_port()));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_z0d"));
    cmd.args(["--network", "dev", "--no-discovery"]).arg(dir).args([&rpc, &p2p]).stdin(if signal.is_some() { Stdio::null() } else { Stdio::piped() }).stdout(Stdio::null()).stderr(Stdio::piped());
    if signal.is_none() {
        cmd.arg("--parent-stdin");
    }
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
    assert!(child.try_wait().unwrap().is_none(), "z0d runs until it is asked to stop");
    match signal {
        // SAFETY: sends a signal to the child started above.
        Some(s) => assert_eq!(unsafe { libc::kill(child.id() as i32, s) }, 0),
        None => drop(child.stdin.take()),
    }
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if sent.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            panic!("z0d still running 30 s after {signal:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    (sent.elapsed(), status, lines.join().unwrap())
}

#[test]
fn z0d_stops_cleanly_on_a_signal_and_when_its_parent_is_gone() {
    let dir = std::env::temp_dir().join(format!("z0d-signals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for signal in [Some(libc::SIGINT), Some(libc::SIGTERM), None] {
        let (took, status, log) = run_and_signal(&dir, signal);
        assert!(status.success(), "exit {status:?} (signal {:?}): {log}", status.signal());
        assert!(took < Duration::from_secs(10), "{took:?}");
        assert!(log.contains("stopping") && log.contains("z0d: stopped"), "{log}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// A program that ran z0d on pipes and died closes its standard input and stderr together.
#[test]
fn z0d_stops_when_its_parent_and_its_stderr_are_gone() {
    let dir = std::env::temp_dir().join(format!("z0d-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for signal in [None, Some(libc::SIGTERM)] {
        let (rpc, p2p) = (format!("127.0.0.1:{}", free_port()), format!("127.0.0.1:{}", free_port()));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_z0d"));
        cmd.args(["--network", "dev", "--no-discovery", "--parent-stdin"]).arg(&dir).args([&rpc, &p2p]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut err = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("RPC on") {
            line.clear();
            assert!(err.read_line(&mut line).unwrap() > 0, "z0d did not start");
        }
        drop(err);
        match signal {
            // SAFETY: sends a signal to the child started above.
            Some(s) => assert_eq!(unsafe { libc::kill(child.id() as i32, s) }, 0),
            None => drop(child.stdin.take()),
        }
        let sent = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if sent.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                panic!("z0d still running 20 s after {signal:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{status:?} after {signal:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
