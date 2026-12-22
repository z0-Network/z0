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
