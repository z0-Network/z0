//! z0-voter as z0d runs it: with `--parent-stdin` it stops once the other end of its standard
//! input closes, which happens when z0d ends on any OS.
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn the_voter_stops_when_its_parent_closes_the_pipe() {
    let dir = std::env::temp_dir().join(format!("z0-voter-process-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let voter = env!("CARGO_BIN_EXE_z0-voter");
    let init = Command::new(voter).arg("--dir").arg(&dir).args(["init", "--address", "127.0.0.1:39771"]).output().unwrap();
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let code = String::from_utf8(init.stdout).unwrap();
    assert!(z0_wallet::voter::PairingCode::parse(&code).unwrap().secret.is_some(), "{code}");
    // No node answers on port 1: the voter waits for it, and would wait forever.
    let mut child = Command::new(voter)
        .arg("--dir")
        .arg(&dir)
        .args(["run", "--node", "http://127.0.0.1:1", "--token-file"])
        .arg(dir.join("no-token"))
        .args(["--listen", "127.0.0.1:0", "--parent-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(b"\n").unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_none(), "the voter runs while the pipe is open");
    drop(pipe);
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the voter did not stop after its parent went away");
        std::thread::sleep(Duration::from_millis(200));
    }
    std::fs::remove_dir_all(&dir).ok();
}
