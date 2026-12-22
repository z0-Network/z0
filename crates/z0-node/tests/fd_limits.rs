//! A node out of file descriptors: new peers are closed instead of left waiting, nothing panics,
//! and the RPC listens again once descriptors are free.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use z0_node::p2p::{Network, PeerConn};
use z0_node::transport::Identity;
use z0_node::{rpc, NetworkParams, Node};

const CHILD: &str = "Z0_FD_LIMITS_CHILD";
const TOKEN: &str = "fd-limits-test-token-0001";

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Run test `name` alone in a new process of this binary, where it may lower its own limits.
fn in_child(name: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{log}");
    assert!(log.contains("1 passed"), "{log}");
    // tiny_http may panic in its own accept thread; nothing of the node does.
    assert!(!log.contains("panicked at crates/z0-node") && !log.contains("PoisonError"), "{log}");
}

fn set_open_files(soft: u64) {
    // SAFETY: getrlimit and setrlimit on a local struct.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut r), 0);
        r.rlim_cur = soft as libc::rlim_t;
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &r), 0);
    }
}

/// One RPC call; the answer's `result`, or why there is none.
fn call(addr: &str, token: &str, method: &str, params: serde_json::Value, timeout: Duration) -> Result<serde_json::Value, String> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), timeout).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).unwrap();
    let body = serde_json::json!({"method": method, "params": params}).to_string();
    let head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    s.write_all(format!("{head}{body}").as_bytes()).map_err(|e| e.to_string())?;
    let mut answer = String::new();
    s.read_to_string(&mut answer).map_err(|e| e.to_string())?;
    let json = answer.split_once("\r\n\r\n").map(|(_, b)| b).ok_or("no answer")?;
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    v.get("result").cloned().ok_or_else(|| v.to_string())
}

#[test]
fn out_of_descriptors_new_peers_are_closed_and_the_rpc_listens_again() {
    if std::env::var_os(CHILD).is_none() {
        return in_child("out_of_descriptors_new_peers_are_closed_and_the_rpc_listens_again");
    }
    set_open_files(256);
    let dir = std::env::temp_dir().join(format!("z0-fd-exhausted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = Arc::new(Mutex::new(Node::open_with(&dir, NetworkParams::dev(1_700_000_000)).unwrap().0));
    let net = Network::new(node.clone(), now);
    let p2p: SocketAddr = net.listen("127.0.0.1:0").unwrap();
    let rpc_addr = format!("127.0.0.1:{}", free_port());
    {
        let (node, addr, net) = (node.clone(), rpc_addr.clone(), net.clone());
        std::thread::spawn(move || rpc::serve_with(node, &addr, TOKEN.into(), Some(net)));
    }
    let started = Instant::now();
    while call(&rpc_addr, TOKEN, "getblockcount", serde_json::json!({}), Duration::from_secs(2)).is_err() {
        assert!(started.elapsed() < Duration::from_secs(20), "the RPC does not answer");
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut hog = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        hog.push(f);
    }
    // Each client socket of this test takes the one descriptor freed for it.
    hog.pop();
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let peer = PeerConn::dial(p2p, &Identity::generate().unwrap(), None);
        let _ = done.send(peer.and_then(|mut c| c.recv().map(|_| ())).is_err());
    });
    assert_eq!(ended.recv_timeout(Duration::from_secs(10)), Ok(true), "a new peer is closed, not left waiting");
    hog.push(std::fs::File::open("/dev/null").unwrap());
    hog.pop();
    // Answered or not, this request runs the RPC listener out of descriptors too.
    let _ = call(&rpc_addr, TOKEN, "getblockcount", serde_json::json!({}), Duration::from_secs(2));
    std::thread::sleep(Duration::from_secs(1));

    drop(hog);
    let freed = Instant::now();
    let height = loop {
        if let Ok(h) = call(&rpc_addr, TOKEN, "getblockcount", serde_json::json!({}), Duration::from_secs(2)) {
            break h;
        }
        assert!(freed.elapsed() < Duration::from_secs(10), "the RPC listens again once descriptors are free");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(height.is_u64() || height.is_object(), "{height}");
    assert_eq!(net.peer_count(), 0);
    net.shutdown();
    std::fs::remove_dir_all(&dir).ok();
}

/// A dev z0d limited to `open_files` (soft and hard) with `args`, with its RPC and P2P
/// addresses, once its RPC is up.
fn z0d_limited(tag: &str, open_files: u64, args: &[&str]) -> (Z0d, String, SocketAddr) {
    use std::io::BufRead;
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("z0-fd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (rpc, p2p) = (format!("127.0.0.1:{}", free_port()), format!("127.0.0.1:{}", free_port()));
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_z0d"));
    cmd.args(["--network", "dev", "--no-discovery"]).args(args).arg(&dir).args([&rpc, &p2p]);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped());
    // SAFETY: only sets a resource limit in the child before exec.
    unsafe {
        cmd.pre_exec(move || {
            let r = libc::rlimit { rlim_cur: open_files as libc::rlim_t, rlim_max: open_files as libc::rlim_t };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &r) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        });
    }
    let mut child = cmd.spawn().unwrap();
    let err = child.stderr.take().unwrap();
    let log = Arc::new(Mutex::new(String::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let log = log.clone();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                if line.contains("RPC on") {
                    let _ = tx.send(());
                }
                let mut l = log.lock().unwrap();
                l.push_str(&line);
                l.push('\n');
            }
        });
    }
    let z = Z0d { child, log, dir: dir.clone() };
    assert!(rx.recv_timeout(Duration::from_secs(120)).is_ok(), "z0d did not start: {}", z.log());
    (z, rpc, p2p.parse().unwrap())
}

struct Z0d {
    child: std::process::Child,
    log: Arc<Mutex<String>>,
    dir: std::path::PathBuf,
}

impl Z0d {
    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Z0d {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

#[test]
fn the_inbound_cap_follows_from_the_open_file_limit() {
    let (z, _, _) = z0d_limited("cap", 600, &["--max-inbound", "256"]);
    let fit = z0_node::fds::inbound_fit(600, z0_node::fds::reserve_for(0, 8), 64 + z0_node::p2p::REDIRECT_PARALLEL);
    let log = z.log();
    assert!(log.contains("WARNING: 256 inbound peers do not fit the limit of 600 open files"), "{log}");
    assert!(log.contains(&format!("{fit} inbound peers (")), "{log}");
    let (z, _, _) = z0d_limited("cap-fits", 8192, &["--max-inbound", "256"]);
    let log = z.log();
    assert!(!log.contains("WARNING") && log.contains("256 inbound peers ("), "{log}");
}

#[test]
fn with_inbound_peers_at_the_limit_the_rpc_answers_in_normal_time() {
    // SAFETY: getrlimit and setrlimit on a local struct; this process holds the test's sockets.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut r), 0);
        r.rlim_cur = r.rlim_max.min(8192);
        libc::setrlimit(libc::RLIMIT_NOFILE, &r);
    }
    let (z, rpc, p2p) = z0d_limited("rpc-first", 400, &["--max-inbound", "256"]);
    let token = std::fs::read_to_string(z.dir.join("rpc-token")).unwrap().trim().to_string();
    let fit = z0_node::fds::inbound_fit(400, z0_node::fds::reserve_for(0, 8), 64 + z0_node::p2p::REDIRECT_PARALLEL) as u64;
    let mut peers = Vec::new();
    for _ in 0..fit + 20 {
        if let Ok(c) = PeerConn::dial(p2p, &Identity::generate().unwrap(), None) {
            peers.push(c);
        }
    }
    let waiting: Vec<TcpStream> = (0..150).filter_map(|_| TcpStream::connect(p2p).ok()).collect();
    for _ in 0..3 {
        for (method, params) in [("getinfo", serde_json::json!({})), ("getblocks", serde_json::json!({"from": 0, "count": 10})), ("getpeerinfo", serde_json::json!({}))] {
            let asked = Instant::now();
            let answer = call(&rpc, &token, method, params, Duration::from_secs(10));
            assert!(answer.is_ok(), "{method}: {answer:?}\n{}", z.log());
            assert!(asked.elapsed() < Duration::from_secs(2), "{method} took {:?}", asked.elapsed());
            if method == "getpeerinfo" {
                let inbound = answer.unwrap()["inbound"].as_u64().unwrap();
                assert!(inbound <= fit, "{inbound} inbound peers, {fit} fit");
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let mut z = z;
    assert!(z.child.try_wait().unwrap().is_none(), "z0d still runs: {}", z.log());
    let log = z.log();
    assert!(!log.contains("panicked") && !log.contains("PoisonError"), "{log}");
    drop((peers, waiting));
}
