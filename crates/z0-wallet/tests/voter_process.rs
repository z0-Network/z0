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

/// `z0-voter answer` writes the answer readable only by its owner, as the pairing file.
#[cfg(unix)]
#[test]
fn an_answer_file_is_readable_only_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("z0-voter-answer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let voter = env!("CARGO_BIN_EXE_z0-voter");
    let init = Command::new(voter).arg("--dir").arg(&dir).args(["init", "--address", "127.0.0.1:39771"]).output().unwrap();
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    // What a first `run` against the node leaves: the voter pinned to its chain.
    drop(z0_wallet::voter::Voter::open(&dir, Some([7u8; 32])).unwrap());
    let request = z0_wallet::voter::PendingRequest::new(&[7u8; 32], 3, &[[1u8; 32]]).unwrap().request;
    let (req, out) = (dir.join("request.json"), dir.join("answer.json"));
    std::fs::write(&req, serde_json::to_vec(&request).unwrap()).unwrap();
    let answer = Command::new(voter).arg("--dir").arg(&dir).arg("answer").arg(&req).arg(&out).output().unwrap();
    assert!(answer.status.success(), "{}", String::from_utf8_lossy(&answer.stderr));
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::remove_dir_all(&dir).ok();
}
