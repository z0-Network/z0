//! z0d peer networking over the encrypted transport: initial sync, relay, fork convergence,
//! misbehaviour handling, identity pinning, man-in-the-middle and version refusal.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::Seal;
use z0_node::p2p::{digest_signal, Msg, Network, PeerConn, PeerLimits, PeerTarget, WireBlock, ADDR_SIGNAL, CHAIN_SIGNAL, SERVED_PATIENCE};
use z0_node::transport::Identity;
use z0_node::store::StoredBlock;
use z0_node::{NetworkParams, Node};

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(1_700_000_000);
    p.qpow_target_bits = 244;
    p
}

fn node(tag: &str) -> (Arc<Mutex<Node>>, Network, PathBuf) {
    let d = std::env::temp_dir().join(format!("z0p2p-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let n = Arc::new(Mutex::new(Node::open_with(&d, params()).unwrap().0));
    let net = Network::new(n.clone(), now);
    (n, net, d)
}

/// Mine one QPoW block on `n`'s tip at `time` and relay it (as the RPC path would).
fn mine(n: &Arc<Mutex<Node>>, net: &Network, time: u64, salt: u8) -> StoredBlock {
    let (t, seal) = {
        let node = n.lock().unwrap();
        let t = node.template(ProofFamily::QuantusQpow, &format!("m{salt}"), time).unwrap();
        let s = z0_qpow::mine(z0_qpow::test_header(salt, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24)
            .unwrap();
        (t, Seal::Qpow(s))
    };
    let b = StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: Node::encode_body(&t.body) };
    n.lock().unwrap().submit(&b.header, &b.seal, &b.body, time.max(now())).unwrap();
    net.relay(&b, None);
    b
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tip(n: &Arc<Mutex<Node>>) -> (u64, [u8; 64]) {
    let n = n.lock().unwrap();
    (n.height(), n.chain().ledger().tip_id())
}

#[test]
fn fresh_node_syncs_and_blocks_relay_across_a_line() {
    let (a, net_a, _) = node("a");
    let t0 = now();
    for i in 1..=6 {
        mine(&a, &net_a, t0 + i, i as u8);
    }
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let (b, net_b, _) = node("b");
    let addr_b = net_b.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("b to sync 6 blocks", || tip(&b) == tip(&a));
    // C only knows B; a new block mined on A must reach C through B.
    let (c, net_c, _) = node("c");
    net_c.connect(addr_b).unwrap();
    wait_for("c to sync", || tip(&c) == tip(&a));
    mine(&a, &net_a, t0 + 20, 20);
    wait_for("relay A -> B -> C", || tip(&c).0 == 7 && tip(&c) == tip(&a));
}

/// A peer that answers `GetBlocks` with one block at a time, as peers do when blocks are
/// large. `chain`: it also names the ids of its chain. Counts the blocks it sent.
fn one_block_peer(addr: std::net::SocketAddr, hello: Msg, blocks: Vec<([u8; 64], StoredBlock)>, chain: bool) -> Arc<Mutex<Vec<usize>>> {
    let genesis = match &hello {
        Msg::Hello { genesis, .. } => *genesis,
        _ => unreachable!(),
    };
    let mut c = raw_peer(addr, &[hello, Msg::GetBlock { block: ADDR_SIGNAL }, Msg::GetBlock { block: digest_signal(0) }]);
    if chain {
        c.send(&Msg::GetBlock { block: CHAIN_SIGNAL }).unwrap();
    }
    let sent = Arc::new(Mutex::new(vec![]));
    let count = sent.clone();
    std::thread::spawn(move || {
        while let Ok(m) = c.recv() {
            let next = |locator: &[[u8; 64]]| locator.iter().find_map(|l| blocks.iter().position(|(id, _)| id == l).map(|i| i + 1)).unwrap_or(0);
            let answer = match m {
                Msg::GetChain { locator } => {
                    let i = next(&locator);
                    Msg::Chain { from: if i == 0 { genesis } else { blocks[i - 1].0 }, ids: blocks[i..].iter().map(|(id, _)| *id).collect() }
                }
                Msg::GetBlocks { locator } => {
                    let i = next(&locator);
                    let found: Vec<WireBlock> = blocks.get(i).map(|(_, b)| b.clone().into()).into_iter().collect();
                    std::thread::sleep(Duration::from_millis(20));
                    count.lock().unwrap().push(i);
                    Msg::Blocks { more: i + 1 < blocks.len(), blocks: found }
                }
                _ => continue,
            };
            if c.send(&answer).is_err() {
                break;
            }
        }
    });
    sent
}

#[test]
fn a_node_far_behind_takes_different_blocks_from_several_peers() {
    let (a, net_a, _) = node("many-a");
    let t0 = now();
    let blocks: Vec<_> = (1..=24u8)
        .map(|i| {
            let b = mine(&a, &net_a, t0 + u64::from(i), i);
            (tip(&a).1, b)
        })
        .collect();
    let hello = {
        let n = a.lock().unwrap();
        Msg::Hello { network: n.params().network.clone(), genesis: n.chain().ledger().genesis_id(), height: n.height() }
    };
    let (b, net_b, _) = node("many-b");
    // A node that keeps its proofs takes whole blocks below the checkpoint too.
    b.lock().unwrap().set_prune_depth(None);
    let addr = net_b.listen("127.0.0.1:0").unwrap();
    // Only one peer names the chain; the others speak what earlier releases speak.
    let peers: Vec<_> = [true, false, false].into_iter().map(|chain| one_block_peer(addr, hello.clone(), blocks.clone(), chain)).collect();
    wait_for("b to sync from its peers", || tip(&b) == tip(&a));
    let sent: Vec<Vec<usize>> = peers.iter().map(|p| p.lock().unwrap().clone()).collect();
    assert!(sent.iter().all(|s| s.len() >= 4), "{sent:?}");
    let total: usize = sent.iter().map(Vec::len).sum();
    assert!(total <= 24 + 8, "blocks asked for twice: {sent:?}");
}

#[test]
fn split_nodes_converge_on_the_heavier_chain() {
    let (a, net_a, _) = node("fa");
    let (b, net_b, _) = node("fb");
    let t0 = now();
    for i in 1..=3 {
        mine(&a, &net_a, t0 + i, 30 + i as u8);
    }
    mine(&b, &net_b, t0 + 1, 99);
    assert_ne!(tip(&a), tip(&b));
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("b to reorganize onto a's longer chain", || tip(&b) == tip(&a));
    assert_eq!(tip(&b).0, 3);
}

/// A hand-driven peer: completes the encrypted handshake, then sends `msgs`.
fn raw_peer(addr: std::net::SocketAddr, msgs: &[Msg]) -> PeerConn {
    let mut c = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    for m in msgs {
        c.send(m).unwrap();
    }
    c
}

/// Whether the node closes the connection (within 10 s), reading past its own messages.
fn is_disconnected(mut c: PeerConn) -> bool {
    c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    loop {
        match c.recv() {
            Ok(_) => continue, // the node's own Hello etc.
            Err(e) => return !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
        }
    }
}

fn plain_is_disconnected(mut s: TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => continue,
            Err(e) => return e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }
}

#[test]
fn invalid_blocks_and_foreign_networks_are_refused() {
    let (a, net_a, dir) = node("bad");
    let t0 = now();
    let good = mine(&a, &net_a, t0 + 1, 1);
    let addr = net_a.listen("127.0.0.1:0").unwrap();
    let genesis = a.lock().unwrap().chain().ledger().genesis_id();
    let hello = Msg::Hello { network: "z0-dev".into(), genesis, height: 0 };

    // A block whose seal pays a non-treasury Quantus author: consensus-invalid.
    let bad = {
        let node = a.lock().unwrap();
        let t = node.template(ProofFamily::QuantusQpow, "evil", t0 + 2).unwrap();
        let s = z0_qpow::mine(z0_qpow::test_header(7, [0x55; 32]), t.commitment, &t.target_be, 1 << 24).unwrap();
        WireBlock { header: t.header.to_bytes().to_vec(), seal: Seal::Qpow(s).to_bytes(), body: Node::encode_body(&t.body) }
    };
    let size_before = std::fs::metadata(dir.join("blocks.z0")).unwrap().len();
    let s = raw_peer(addr, &[hello.clone(), Msg::NewBlock { block: bad }]);
    assert!(is_disconnected(s), "peer sending an invalid block is dropped");
    assert_eq!(tip(&a).0, 1);
    assert_eq!(std::fs::metadata(dir.join("blocks.z0")).unwrap().len(), size_before, "nothing stored");

    // Re-sending a known good block is harmless (no disconnect needed, no duplicate stored).
    let _ = raw_peer(addr, &[hello, Msg::NewBlock { block: WireBlock::from_stored(&good) }]);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(std::fs::metadata(dir.join("blocks.z0")).unwrap().len(), size_before);

    // Another network's node is refused at Hello.
    let s = raw_peer(addr, &[Msg::Hello { network: "other".into(), genesis, height: 9 }]);
    assert!(is_disconnected(s));
    let s = raw_peer(addr, &[Msg::Hello { network: "z0-dev".into(), genesis: [1u8; 64], height: 9 }]);
    assert!(is_disconnected(s));

    // A malformed message inside a valid record: dropped. So is a valid one with a byte more.
    let mut s = raw_peer(addr, &[]);
    s.send_raw(b"{not json").unwrap();
    assert!(is_disconnected(s));
    let mut s = raw_peer(addr, &[]);
    s.send_raw(&[z0_node::wire::encode(&Msg::GetBlocks { locator: vec![] }), vec![0]].concat()).unwrap();
    assert!(is_disconnected(s));
    // A tampered record (valid length, garbage ciphertext): fails authentication, dropped.
    let mut s = raw_peer(addr, &[]);
    s.stream().write_all(&64u32.to_be_bytes()).unwrap();
    s.stream().write_all(&[0x42; 64]).unwrap();
    assert!(is_disconnected(s));
    // A pre-transport node (plain length-prefixed JSON Hello): refused at the first bytes.
    let mut s = TcpStream::connect(addr).unwrap();
    let j = serde_json::to_vec(&serde_json::json!({"Hello": {"network": "z0-dev", "genesis": "00", "height": 0}})).unwrap();
    s.write_all(&(j.len() as u32).to_be_bytes()).unwrap();
    s.write_all(&j).unwrap();
    assert!(plain_is_disconnected(s));
}

#[test]
fn a_peer_that_was_sent_blocks_gets_time_to_validate_them() {
    let (a, net_a, dir) = node("served");
    mine(&a, &net_a, now(), 1);
    let idle = Duration::from_millis(500);
    net_a.set_limits(PeerLimits { ping_interval: Duration::from_millis(200), idle_timeout: idle, ..PeerLimits::default() });
    let addr = net_a.listen("127.0.0.1:0").unwrap();
    // Asks for blocks, gets one, and reads nothing more (as a node busy validating a batch).
    let mut syncing = raw_peer(addr, &[Msg::GetBlocks { locator: vec![] }]);
    syncing.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    loop {
        if let Msg::Blocks { blocks, .. } = syncing.recv().unwrap() {
            assert_eq!(blocks.len(), 1);
            break;
        }
    }
    let start = Instant::now();
    std::thread::sleep(idle * 4);
    assert_eq!(net_a.peer_count(), 1, "kept beyond the plain idle timeout");
    wait_for("the patience to end", || net_a.peer_count() == 0);
    assert!(start.elapsed() >= idle * (SERVED_PATIENCE - 1), "{:?}", start.elapsed());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn large_frames_pass_and_oversized_messages_disconnect() {
    let (a, net_a, _) = node("large");
    let addr = net_a.listen("127.0.0.1:0").unwrap();
    let genesis = a.lock().unwrap().chain().ledger().genesis_id();
    let hello = Msg::Hello { network: "z0-dev".into(), genesis, height: 0 };
    // Before its Hello a peer is held to small messages.
    let mut s = raw_peer(addr, &[]);
    let _ = s.send(&Msg::NewPayment { statement: vec![0], proof: vec![0xab; 3 << 20], reference_height: 0, proof_suite: 1 });
    assert!(is_disconnected(s));
    // A 40 MiB payment message (this node refuses payments: not a reason to disconnect) splits
    // into 40 records and arrives whole; the connection then keeps working.
    let big = vec![0xab; 40 << 20];
    let mut s = raw_peer(addr, &[hello.clone(), Msg::NewPayment { statement: vec![0], proof: big, reference_height: 0, proof_suite: 1 }]);
    s.send(&Msg::GetBlocks { locator: vec![] }).unwrap();
    s.stream().set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    loop {
        match s.recv().unwrap() {
            Msg::Blocks { .. } => break,
            _ => continue,
        }
    }
    // Over this node's 64 MiB cap: dropped.
    let huge = vec![0xab; 65 << 20];
    let mut s = raw_peer(addr, &[hello]);
    let _ = s.send(&Msg::NewPayment { statement: vec![0], proof: huge, reference_height: 0, proof_suite: 1 }); // the node hangs up mid-message
    assert!(is_disconnected(s));
}

#[test]
fn pinned_peers_must_match_and_unpinned_identities_are_reported() {
    let (a, net_a, _) = node("pin-a");
    mine(&a, &net_a, now() + 1, 91);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let fp_a = net_a.identity().fingerprint();

    // Right pin: connects and syncs; the peer list shows A's authenticated identity.
    let (b, net_b, _) = node("pin-b");
    assert_eq!(net_b.connect_target(&PeerTarget { addr: addr_a.to_string(), pin: Some(fp_a) }).unwrap(), fp_a);
    wait_for("b syncs from pinned a", || tip(&b) == tip(&a));
    assert_eq!(net_b.peers()[0].identity, fp_a);
    assert!(net_b.peers()[0].outbound);
    // A sees B's identity on the inbound side.
    wait_for("a sees b", || net_a.peers().iter().any(|p| p.identity == net_b.identity().fingerprint() && !p.outbound));

    // Wrong pin: refused before anything is exchanged; maintain keeps refusing (no connection).
    let (_c, net_c, _) = node("pin-c");
    let wrong = PeerTarget { addr: addr_a.to_string(), pin: Some([7; 32]) };
    let e = net_c.connect_target(&wrong).unwrap_err();
    assert!(e.to_string().contains("does not match the pinned"), "{e}");
    net_c.maintain(vec![wrong.to_string()], Duration::from_millis(100));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(net_c.peer_count(), 0);

    // Inbound peers are never pinned: any identity may connect (permissionless).
    let stranger = PeerConn::dial(addr_a, &Identity::generate().unwrap(), Some(&fp_a)).unwrap();
    assert_eq!(stranger.peer(), fp_a);
}

/// A man in the middle (M) between B and A: B pinned A, so B refuses M; unpinned, B ends up
/// talking to M's identity, never to "A".
#[test]
fn man_in_the_middle_is_refused_by_a_pinned_peer() {
    let (_a, net_a, _) = node("mitm-a");
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let fp_a = net_a.identity().fingerprint();
    let m_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_m = m_listener.local_addr().unwrap();
    let m_id = Identity::generate().unwrap();
    let fp_m = m_id.fingerprint();
    std::thread::spawn(move || loop {
        // M terminates B's handshake with its own identity and opens its own session to A.
        let Ok(_to_b) = PeerConn::accept(&m_listener, &m_id) else { continue };
        let _to_a = PeerConn::dial(addr_a, &m_id, None);
        std::thread::sleep(Duration::from_secs(2));
    });
    let (_b, net_b, _) = node("mitm-b");
    let e = net_b.connect_target(&PeerTarget { addr: addr_m.to_string(), pin: Some(fp_a) }).unwrap_err();
    assert!(e.to_string().contains("does not match the pinned"), "{e}");
    assert_eq!(net_b.peer_count(), 0);
    // Unpinned (TOFU): the connection is to M and says so.
    assert_eq!(net_b.connect(addr_m).unwrap(), fp_m);
    assert_ne!(fp_m, fp_a);
}

#[test]
fn a_different_transport_version_is_refused_cleanly() {
    let (_a, net_a, _) = node("ver");
    let addr = net_a.listen("127.0.0.1:0").unwrap();
    let mut s = TcpStream::connect(addr).unwrap();
    let mut hello = z0_node::transport::MAGIC.to_vec();
    hello.extend_from_slice(&(z0_node::transport::PROTOCOL_VERSION + 1).to_be_bytes());
    s.write_all(&hello).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).unwrap();
    assert_eq!(&answer[..4], &z0_node::transport::MAGIC);
    assert_eq!(u16::from_be_bytes([answer[4], answer[5]]), z0_node::transport::PROTOCOL_VERSION);
    assert_eq!(answer[6], 1, "status: refused");
    assert_eq!(answer.len(), 7, "nothing else is said");
    assert_eq!(net_a.peer_count(), 0);
}

#[test]
fn a_node_of_the_json_protocol_is_refused_both_ways() {
    use z0_node::transport::{MAGIC, PROTOCOL_VERSION};
    assert_eq!(PROTOCOL_VERSION, 2);
    let (_a, net_a, _) = node("json-peer");
    // It dials this node.
    let addr = net_a.listen("127.0.0.1:0").unwrap();
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&[MAGIC.as_slice(), &1u16.to_be_bytes()].concat()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).unwrap();
    assert_eq!(answer, [MAGIC.as_slice(), &2u16.to_be_bytes(), &[1]].concat());
    // This node dials it, and it answers as a version 1 node does.
    let old = TcpListener::bind("127.0.0.1:0").unwrap();
    let old_addr = old.local_addr().unwrap();
    let answering = std::thread::spawn(move || {
        let (mut s, _) = old.accept().unwrap();
        let mut head = [0u8; 6];
        s.read_exact(&mut head).unwrap();
        s.write_all(&[MAGIC.as_slice(), &1u16.to_be_bytes(), &[1]].concat()).unwrap();
        head
    });
    let e = net_a.connect(old_addr).unwrap_err();
    assert!(e.to_string().contains("version"), "{e}");
    assert_eq!(answering.join().unwrap(), *[MAGIC.as_slice(), &2u16.to_be_bytes()].concat());
    assert_eq!(net_a.peer_count(), 0);
}

#[test]
fn onion_peers_need_a_proxy() {
    let (_a, net, _) = node("onion");
    let t = PeerTarget::parse("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:9931").unwrap();
    assert!(net.connect_target(&t).unwrap_err().to_string().contains("--proxy"));
    // Through a (dead) proxy the name is not resolved locally: the error is the proxy's.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    net.set_proxy(Some(dead.to_string()));
    let e = net.connect_target(&t).unwrap_err();
    assert!(!e.to_string().contains("--proxy"), "{e}");
}

#[test]
fn node_reconnects_to_a_peer_that_comes_up_later() {
    // Reserve a port, then start B maintaining a connection to it before A exists.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (b, net_b, _) = node("rb");
    net_b.maintain(vec![format!("127.0.0.1:{port}")], Duration::from_millis(200));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(net_b.peer_count(), 0);
    let (a, net_a, _) = node("ra");
    let t0 = now();
    for i in 1..=3 {
        mine(&a, &net_a, t0 + i, 60 + i as u8);
    }
    net_a.listen(&format!("127.0.0.1:{port}")).unwrap();
    wait_for("b to dial a once it is up and sync", || tip(&b) == tip(&a));
    assert_eq!(net_b.peer_count(), 1, "exactly one connection, no duplicate dials");
}

#[test]
fn getinfo_and_getpeerinfo_report_connections_without_inbound_addresses() {
    use serde_json::json;
    use z0_node::rpc;
    let (a, net_a, _) = node("peers-a");
    let (b, net_b, _) = node("peers-b");
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("both sides to see the connection", || net_a.peer_count() == 1 && net_b.peer_count() == 1);
    let call = |n: &Arc<Mutex<Node>>, net: &Network, m: &str| rpc::handle_with(n, &json!({"method": m}), Some(net))["result"].clone();
    assert_eq!(call(&a, &net_a, "getinfo")["peers"], json!({"count": 1, "inbound": 1, "outbound": 0}));
    assert_eq!(call(&b, &net_b, "getinfo")["peers"], json!({"count": 1, "inbound": 0, "outbound": 1}));
    let pa = call(&a, &net_a, "getpeerinfo");
    assert_eq!(pa["p2p"], true);
    assert_eq!(pa["peers"], json!([{"direction": "inbound"}]), "no address for an inbound peer");
    let pb = call(&b, &net_b, "getpeerinfo");
    assert_eq!(pb["peers"], json!([{"direction": "outbound", "kind": "peer", "address": addr_a.to_string()}]));
    // Without a network (tests, embedded nodes): null counts and an empty list.
    assert!(rpc::handle(&a, &json!({"method": "getinfo"}))["result"]["peers"].is_null());
    assert_eq!(rpc::handle(&a, &json!({"method": "getpeerinfo"}))["result"]["p2p"], false);
}
