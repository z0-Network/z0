//! Peer discovery with several local nodes: a new node finds the others through one seed and
//! keeps syncing after the seed goes down; a full seed redirects a newcomer to wallet nodes
//! that accept connections; the address book survives a restart; a node that was not
//! upgraded for a fork is dropped at the fork height, not banned.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::Seal;
use z0_node::p2p::{Advertise, Discovery, Msg, Network, PeerConn, PeerKind, PeerLimits, PeerTarget};
use z0_node::params::AuxLockPins;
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

struct Peer {
    node: Arc<Mutex<Node>>,
    net: Network,
    addr: SocketAddr,
    dir: PathBuf,
}

impl Peer {
    fn kinds(&self, k: PeerKind) -> usize {
        self.net.peers().iter().filter(|p| p.kind == k).count()
    }

    fn target(&self) -> PeerTarget {
        PeerTarget::parse(&self.addr.to_string()).unwrap()
    }
}

/// A node on a local test network that discovers peers. `advertise`: it accepts connections
/// and says so once a peer has dialed it back (a public node, or a wallet that is reachable).
fn peer(tag: &str, limits: PeerLimits, advertise: bool) -> Peer {
    peer_with(tag, limits, advertise, params())
}

fn peer_with(tag: &str, limits: PeerLimits, advertise: bool, params: NetworkParams) -> Peer {
    let dir = std::env::temp_dir().join(format!("z0disc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = Arc::new(Mutex::new(Node::open_with(&dir, params).unwrap().0));
    let net = Network::new(node.clone(), now);
    net.set_limits(limits);
    net.set_discovery(Discovery {
        local: true,
        advertise: if advertise { Advertise::Auto } else { Advertise::Off },
        tick: Duration::from_millis(100),
        ..Discovery::default()
    });
    net.set_book_path(dir.join("peers.txt"));
    let addr = net.listen("127.0.0.1:0").unwrap();
    Peer { node, net, addr, dir }
}

fn mine(p: &Peer, time: u64, salt: u8) {
    let (t, seal) = {
        let node = p.node.lock().unwrap();
        let t = node.template(ProofFamily::QuantusQpow, &format!("m{salt}"), time).unwrap();
        let s = z0_qpow::mine(z0_qpow::test_header(salt, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24).unwrap();
        (t, Seal::Qpow(s))
    };
    let b = StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: Node::encode_body(&t.body) };
    p.node.lock().unwrap().submit(&b.header, &b.seal, &b.body, time.max(now())).unwrap();
    p.net.relay(&b, None);
}

fn tip(p: &Peer) -> (u64, [u8; 64]) {
    let n = p.node.lock().unwrap();
    (n.height(), n.chain().ledger().tip_id())
}

fn wait_for(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A pinned seed that shows another identity is skipped; the node bootstraps from the other.
#[test]
fn a_seed_with_another_identity_than_its_pin_is_skipped() {
    let good = peer("pin-good", PeerLimits::default(), true);
    let moved = peer("pin-moved", PeerLimits::default(), true);
    mine(&good, now() + 1, 61);
    let other = Identity::generate().unwrap().fingerprint();
    let wallet = peer("pin-wallet", PeerLimits::default(), false);
    let pinned = |p: &Peer, pin| PeerTarget { addr: p.addr.to_string(), pin: Some(pin) };
    wallet.net.discover(vec![pinned(&moved, other), pinned(&good, good.net.identity().fingerprint())]);
    wait_for("the wallet to sync from the seed it can verify", 30, || tip(&wallet) == tip(&good));
    let moved_id = moved.net.identity().fingerprint();
    assert!(wallet.net.peers().iter().all(|p| p.identity != moved_id), "the seed with another identity is not connected");
    assert_eq!(wallet.kinds(PeerKind::Seed), 1);
    for p in [good, moved, wallet] {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_new_node_finds_the_others_through_one_seed_and_syncs_without_it() {
    let seed = peer("seed", PeerLimits::default(), true);
    let t0 = now();
    for i in 1..=4 {
        mine(&seed, t0 + i, 10 + i as u8);
    }
    let others: Vec<Peer> = ["a", "b", "c"].iter().map(|t| peer(t, PeerLimits::default(), true)).collect();
    for o in &others {
        o.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to learn the three public nodes", 30, || seed.net.address_count() >= 3);
    wait_for("the three to sync", 30, || others.iter().all(|o| tip(o) == tip(&seed)));
    assert!(others.iter().all(|o| o.net.advertised() == Some(o.addr)), "each was dialed back and advertises its address");

    // A wallet node behind NAT: it accepts nothing and advertises nothing.
    let wallet = peer("wallet", PeerLimits::default(), false);
    wallet.net.discover(vec![seed.target()]);
    wait_for("the wallet to dial the three it learned from the seed", 30, || wallet.kinds(PeerKind::Discovered) == 3);
    wait_for("the wallet to sync", 30, || tip(&wallet) == tip(&seed));
    assert_eq!(wallet.net.advertised(), None);

    // The seed goes down; blocks keep coming through the discovered peers.
    seed.net.shutdown();
    wait_for("the seed connection gone", 30, || wallet.kinds(PeerKind::Seed) == 0);
    mine(&others[0], t0 + 10, 40);
    wait_for("the wallet to follow without the seed", 30, || tip(&wallet).0 == 5 && tip(&wallet) == tip(&others[0]));
    wait_for("the block to reach the others through the wallet", 30, || others.iter().all(|o| tip(o) == tip(&wallet)));
    assert_eq!(wallet.kinds(PeerKind::Discovered), 3);

    // Its book survives a restart and lists the three.
    wallet.net.shutdown();
    let text = std::fs::read_to_string(wallet.dir.join("peers.txt")).unwrap();
    for o in &others {
        assert!(text.contains(&format!("addr {} ", o.addr)), "{text}");
    }
    for p in others.iter().chain([&seed, &wallet]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

/// A seed's address learned like any other is not dialed as a book peer, and the node stays
/// connected to the seed with other peers too: blocks only the seed has still arrive.
#[test]
fn a_seed_is_never_a_book_peer_and_stays_connected() {
    let seed = peer("seed-book", PeerLimits::default(), true);
    let t0 = now();
    mine(&seed, t0 + 1, 70);
    let others: Vec<Peer> = ["sa", "sb", "sc"].iter().map(|t| peer(t, PeerLimits::default(), true)).collect();
    for o in &others {
        o.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to learn the three public nodes", 30, || seed.net.address_count() >= 3);
    let wallet = peer("wallet-book", PeerLimits::default(), false);
    assert!(wallet.net.add_address(seed.addr));
    wallet.net.discover(vec![seed.target()]);
    wait_for("the wallet to dial the three it learned from the seed", 30, || wallet.kinds(PeerKind::Discovered) == 3);
    assert!(wallet.net.peers().iter().all(|p| p.kind != PeerKind::Discovered || p.addr != Some(seed.addr)), "the seed is not a book peer");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!((wallet.kinds(PeerKind::Seed), wallet.kinds(PeerKind::Discovered)), (1, 3));
    for o in &others {
        o.net.shutdown();
    }
    mine(&seed, t0 + 2, 71);
    wait_for("the wallet to follow the seed", 30, || tip(&wallet) == tip(&seed) && tip(&wallet).0 == 2);
    for p in others.iter().chain([&seed, &wallet]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

/// A seed lets go of a node that held it long, and that node goes on to the next seed; a node
/// that knows no other comes back and keeps it.
#[test]
fn a_node_goes_on_to_the_next_seed_when_one_lets_it_go() {
    let seed = peer("rot-seed", PeerLimits::default(), true);
    mine(&seed, now() + 1, 80);
    seed.net.rotate_as_seed(Duration::from_secs(2));
    let others: Vec<Peer> = ["ra", "rb"].iter().map(|t| peer(t, PeerLimits::default(), true)).collect();
    for o in &others {
        o.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to learn the two public nodes", 30, || seed.net.address_count() >= 2);
    let wallet = peer("rot-wallet", PeerLimits::default(), false);
    let next = peer("rot-next", PeerLimits::default(), true);
    wallet.net.discover(vec![seed.target(), next.target()]);
    let on = |s: &Peer| wallet.net.peers().iter().any(|p| p.kind == PeerKind::Seed && p.target.as_deref() == Some(&s.addr.to_string()));
    wait_for("the wallet to end up at the seed that keeps it", 60, || on(&next));
    std::thread::sleep(Duration::from_secs(4));
    assert!(on(&next) && wallet.kinds(PeerKind::Seed) == 1);

    let alone = peer("rot-alone", PeerLimits::default(), false);
    alone.net.maintain_peers(vec![seed.target()], Duration::from_millis(500));
    wait_for("the lone node to reach the seed", 30, || alone.kinds(PeerKind::Manual) == 1);
    std::thread::sleep(Duration::from_secs(8));
    wait_for("the lone node to keep the seed", 5, || alone.kinds(PeerKind::Manual) == 1);
    mine(&seed, now() + 2, 81);
    wait_for("blocks to reach the lone node", 30, || tip(&alone) == tip(&seed));
    for p in others.iter().chain([&seed, &next, &wallet, &alone]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

/// A node whose tip is stuck holds a second seed until it moves, whatever its peer count.
#[test]
fn a_node_with_a_stuck_tip_asks_a_second_seed() {
    let seed = peer("back-seed", PeerLimits::default(), true);
    // An old tip: the node is stuck as soon as its tip has not moved for `stale_tip`.
    mine(&seed, now() - 7200, 85);
    let others: Vec<Peer> = ["ba", "bb", "bc"].iter().map(|t| peer(t, PeerLimits::default(), true)).collect();
    for o in &others {
        o.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to learn the three public nodes", 30, || seed.net.address_count() >= 3);
    let wallet = peer("back-wallet", PeerLimits::default(), false);
    let second = peer("back-second", PeerLimits::default(), true);
    wallet.net.discover(vec![seed.target(), second.target()]);
    wait_for("the wallet to dial the three", 30, || wallet.kinds(PeerKind::Discovered) == 3);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(wallet.kinds(PeerKind::Seed), 1);

    wallet.net.set_discovery(Discovery { stale_tip: Duration::from_secs(3), ..wallet.net.discovery() });
    wait_for("the stuck wallet to dial the second seed", 30, || wallet.kinds(PeerKind::Seed) == 2);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(wallet.kinds(PeerKind::Seed), 2, "kept while the tip is stuck");
    wallet.net.set_discovery(Discovery { stale_tip: Duration::from_secs(600), ..wallet.net.discovery() });
    wait_for("the second seed to be let go", 30, || wallet.kinds(PeerKind::Seed) == 1);

    let fresh = peer("back-fresh", PeerLimits::default(), false);
    fresh.net.discover(vec![seed.target()]);
    wait_for("the fresh wallet to dial the three", 30, || fresh.kinds(PeerKind::Discovered) == 3);
    // Their side of the connections is set up too.
    std::thread::sleep(Duration::from_secs(2));
    for o in &others {
        o.net.shutdown();
    }
    wait_for("the fresh wallet to be left with the seed", 30, || fresh.kinds(PeerKind::Discovered) == 0 && fresh.kinds(PeerKind::Seed) == 1);
    for p in others.iter().chain([&seed, &second, &wallet, &fresh]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_node_in_step_lets_spare_outbound_peers_go_and_keeps_its_seed() {
    let seed = peer("spare-seed", PeerLimits::default(), true);
    let others: Vec<Peer> = ["sa", "sb", "sc"].iter().map(|t| peer(t, PeerLimits::default(), true)).collect();
    for o in &others {
        o.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to learn the three public nodes", 30, || seed.net.address_count() >= 3);
    let wallet = peer("spare-wallet", PeerLimits::default(), false);
    wallet.net.discover(vec![seed.target()]);
    wait_for("the wallet to dial the three", 30, || wallet.kinds(PeerKind::Discovered) == 3);

    wallet.net.set_discovery(Discovery { settled_outbound: 1, ..wallet.net.discovery() });
    wait_for("two of them to be let go", 30, || wallet.kinds(PeerKind::Discovered) == 1);
    for i in 0..3 {
        mine(&seed, now() + i, 90 + i as u8);
    }
    wait_for("the wallet to follow the chain", 30, || tip(&wallet) == tip(&seed));
    assert_eq!((wallet.kinds(PeerKind::Discovered), wallet.kinds(PeerKind::Seed)), (1, 1));
    for p in others.iter().chain([&seed, &wallet]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_full_seed_redirects_a_newcomer_to_wallet_peers() {
    // A seed with two inbound slots that never evicts.
    let seed = peer("full-seed", PeerLimits { max_inbound: 2, evict: false, ..PeerLimits::default() }, true);
    let t0 = now();
    for i in 1..=5 {
        mine(&seed, t0 + i, 50 + i as u8);
    }
    // Two wallets that accept a few connections and are reachable take both slots.
    let wallet_limits = PeerLimits { max_inbound: 16, ..PeerLimits::default() };
    let wallets: Vec<Peer> = ["w1", "w2"].iter().map(|t| peer(t, wallet_limits, true)).collect();
    for w in &wallets {
        w.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to know both wallets", 30, || seed.net.address_count() >= 2);
    // It names only peers it reached itself.
    seed.net.discover(vec![]);
    wait_for("the seed to dial both wallets", 30, || seed.kinds(PeerKind::Discovered) == 2);
    wait_for("both wallets to sync", 30, || wallets.iter().all(|w| tip(w) == tip(&seed)));
    assert_eq!(seed.kinds(PeerKind::Inbound), 2);

    // A newcomer that knows only the seed: turned away with the wallets' addresses, it syncs
    // from them.
    let newcomer = peer("newcomer", PeerLimits::default(), false);
    newcomer.net.discover(vec![seed.target()]);
    wait_for("the newcomer to reach the wallets", 30, || newcomer.kinds(PeerKind::Discovered) == 2);
    wait_for("the newcomer to sync through the wallets", 30, || tip(&newcomer) == tip(&seed));
    wait_for("the full seed to have turned the newcomer away", 10, || newcomer.kinds(PeerKind::Seed) == 0);
    assert_eq!(seed.kinds(PeerKind::Inbound), 2, "the seed kept its two peers");
    mine(&wallets[0], t0 + 20, 70);
    wait_for("a new block to reach the newcomer", 30, || tip(&newcomer) == tip(&wallets[0]) && tip(&newcomer).0 == 6);
    for p in wallets.iter().chain([&seed, &newcomer]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_node_through_a_proxy_dials_discovered_peers_through_it_and_never_advertises_itself() {
    let seed = peer("proxy-seed", PeerLimits::default(), true);
    let public = peer("proxy-public", PeerLimits::default(), true);
    public.net.discover(vec![seed.target()]);
    wait_for("the seed to learn the public node", 30, || seed.net.address_count() == 1);
    let hidden = peer("proxy-node", PeerLimits::default(), true);
    let dialed = Arc::new(Mutex::new(Vec::<String>::new()));
    // A proxy that relays to the seed (stands in for Tor's SOCKS port).
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let seen = dialed.clone();
    std::thread::spawn(move || {
        for c in proxy.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || socks_relay(c, &seen));
        }
    });
    hidden.net.set_proxy(Some(proxy_addr.to_string()));
    hidden.net.discover(vec![seed.target()]);
    wait_for("the proxied node to reach the seed", 30, || hidden.kinds(PeerKind::Seed) == 1);
    wait_for("the proxied node to dial the public node it learned of", 30, || hidden.kinds(PeerKind::Discovered) == 1);
    let dialed = dialed.lock().unwrap().clone();
    assert!(dialed.contains(&seed.addr.to_string()) && dialed.contains(&public.addr.to_string()), "both through the proxy: {dialed:?}");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(hidden.net.advertised(), None);
    assert_eq!(seed.net.address_count(), 1, "nothing of the proxied node reached the seed's book");
    for p in [&seed, &public, &hidden] {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

/// A minimal SOCKS5 server: no authentication, CONNECT to an IPv4 address or a name. Each
/// target is noted in `seen`.
fn socks_relay(mut c: std::net::TcpStream, seen: &Mutex<Vec<String>>) {
    use std::io::{Read, Write};
    let mut b = [0u8; 262];
    if c.read_exact(&mut b[..2]).is_err() {
        return;
    }
    let methods = b[1] as usize;
    if c.read_exact(&mut b[..methods]).is_err() || c.write_all(&[5, 0]).is_err() {
        return;
    }
    if c.read_exact(&mut b[..4]).is_err() {
        return;
    }
    let target = match b[3] {
        1 => {
            let mut a = [0u8; 6];
            if c.read_exact(&mut a).is_err() {
                return;
            }
            format!("{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], u16::from_be_bytes([a[4], a[5]]))
        }
        3 => {
            let mut n = [0u8; 1];
            if c.read_exact(&mut n).is_err() {
                return;
            }
            let mut name = vec![0u8; n[0] as usize + 2];
            if c.read_exact(&mut name).is_err() {
                return;
            }
            let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
            format!("{}:{port}", String::from_utf8_lossy(&name[..name.len() - 2]))
        }
        _ => return,
    };
    seen.lock().unwrap().push(target.clone());
    let Ok(up) = std::net::TcpStream::connect(target) else { return };
    if c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_err() {
        return;
    }
    let (mut c2, mut up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut up2);
    });
    let mut up = up;
    let _ = std::io::copy(&mut up, &mut c);
}

#[test]
fn a_node_not_upgraded_for_a_fork_is_dropped_at_the_fork_height_not_banned() {
    const FORK: u64 = 4;
    let upgraded = || {
        let mut p = params();
        p.aux_lock = Some(AuxLockPins { height: FORK, free_parents: false });
        p
    };
    let seed = peer_with("rules-seed", PeerLimits::default(), true, upgraded());
    let new = peer_with("rules-new", PeerLimits::default(), true, upgraded());
    let old = peer_with("rules-old", PeerLimits::default(), true, params());
    let t0 = now();
    for i in 1..FORK - 1 {
        mine(&seed, t0 + i, 70 + i as u8);
    }
    new.net.discover(vec![seed.target()]);
    old.net.discover(vec![seed.target()]);
    wait_for("both to sync before the fork", 30, || tip(&new) == tip(&seed) && tip(&old) == tip(&seed));
    wait_for("the new node to dial the old one it learned of", 30, || new.kinds(PeerKind::Discovered) == 1);
    let has = |p: &Peer, other: &Peer| p.net.peers().iter().any(|i| i.identity == other.net.identity().fingerprint());
    assert!(has(&old, &seed) && has(&new, &old), "before the fork the old node is a peer like any other");

    // The next block is at the fork height: the old node no longer follows the same rules.
    mine(&seed, t0 + 10, 80);
    wait_for("the old node dropped by both", 30, || !has(&old, &seed) && !has(&new, &old));
    mine(&seed, t0 + 11, 81);
    wait_for("the new node to follow past the fork", 30, || tip(&new) == tip(&seed) && tip(&new).0 == FORK);
    std::thread::sleep(Duration::from_secs(2));
    assert!(!has(&new, &old), "the old node is not dialed again");
    assert!(has(&new, &seed));
    assert_eq!((seed.net.banned_count(), new.net.banned_count(), old.net.banned_count()), (0, 0, 0), "dropped, not banned");

    // A node of the release before the address exchange sends no signal and no rules.
    let mut raw = PeerConn::dial(seed.addr, &Identity::generate().unwrap(), None).unwrap();
    let (network, genesis) = {
        let n = seed.node.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    raw.send(&Msg::Hello { network, genesis, height: FORK - 1 }).unwrap();
    raw.send(&Msg::GetBlocks { locator: vec![genesis] }).unwrap();
    raw.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let closed = loop {
        match raw.recv() {
            Ok(_) => continue,
            Err(e) => break !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
        }
    };
    assert!(closed, "an un-upgraded node is dropped past the fork");
    assert_eq!(seed.net.banned_count(), 0);

    // A message of a later protocol closes the connection without blame.
    let mut later = PeerConn::dial(new.addr, &Identity::generate().unwrap(), None).unwrap();
    later.send_raw(&[200, 1, 2, 3]).unwrap();
    later.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    while later.recv().is_ok() {}
    assert_eq!(new.net.banned_count(), 0, "an unknown message is not misbehaviour");
    for p in [&seed, &new, &old] {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_full_seed_redirects_newcomers_at_the_fork_height() {
    const FORK: u64 = 4;
    let upgraded = || {
        let mut p = params();
        p.aux_lock = Some(AuxLockPins { height: FORK, free_parents: false });
        p
    };
    let seed = peer_with("fork-full-seed", PeerLimits { max_inbound: 2, evict: false, ..PeerLimits::default() }, true, upgraded());
    let t0 = now();
    for i in 1..FORK {
        mine(&seed, t0 + i, 90 + i as u8);
    }
    let wallet_limits = PeerLimits { max_inbound: 16, ..PeerLimits::default() };
    let wallets: Vec<Peer> = ["fork-w1", "fork-w2"].iter().map(|t| peer_with(t, wallet_limits, true, upgraded())).collect();
    for w in &wallets {
        w.net.discover(vec![seed.target()]);
    }
    wait_for("the seed to know both wallets", 30, || seed.net.address_count() >= 2);
    // It names only peers it reached itself.
    seed.net.discover(vec![]);
    wait_for("the seed to dial both wallets", 30, || seed.kinds(PeerKind::Discovered) == 2);
    wait_for("both wallets to sync", 30, || wallets.iter().all(|w| tip(w) == tip(&seed)));

    // The next block is at the fork height: `Full` is no sign of a node left on the old rules.
    let newcomer = peer_with("fork-newcomer", PeerLimits::default(), false, upgraded());
    newcomer.net.discover(vec![seed.target()]);
    wait_for("the newcomer to reach the wallets", 30, || newcomer.kinds(PeerKind::Discovered) == 2);
    wait_for("the newcomer to sync", 30, || tip(&newcomer) == tip(&seed));
    mine(&wallets[0], t0 + 20, 99);
    wait_for("the fork block to reach the newcomer", 30, || tip(&newcomer).0 == FORK && tip(&newcomer) == tip(&wallets[0]));
    assert_eq!(newcomer.net.banned_count(), 0);

    // Only a node that announced the address messages after its `Hello` is sent `Full`.
    let (network, genesis) = {
        let n = seed.node.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    let hello = Msg::Hello { network, genesis, height: FORK - 1 };
    let mut old = PeerConn::dial(seed.addr, &Identity::generate().unwrap(), None).unwrap();
    old.send(&hello).unwrap();
    old.send(&Msg::GetBlocks { locator: vec![genesis] }).unwrap();
    old.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert!(old.recv().is_err(), "closed without a message");
    let mut new = PeerConn::dial(seed.addr, &Identity::generate().unwrap(), None).unwrap();
    new.send(&hello).unwrap();
    new.send(&Msg::GetBlock { block: z0_node::p2p::ADDR_SIGNAL }).unwrap();
    new.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert!(matches!(new.recv(), Ok(Msg::Full { .. })));
    for p in wallets.iter().chain([&seed, &newcomer]) {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_node_behind_a_proxy_takes_no_inbound_peers() {
    let open = peer("noin-open", PeerLimits::default(), true);
    let hidden = peer("noin-hidden", PeerLimits::default(), true);
    hidden.net.set_proxy(Some("127.0.0.1:1".to_string()));
    let dialer = peer("noin-dialer", PeerLimits::default(), false);
    dialer.net.connect(open.addr).unwrap();
    assert!(dialer.net.connect(hidden.addr).is_err());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(open.kinds(PeerKind::Inbound), 1);
    assert_eq!(hidden.kinds(PeerKind::Inbound), 0);
    assert_eq!(hidden.net.advertised(), None);
    for p in [&open, &hidden, &dialer] {
        p.net.shutdown();
        let _ = std::fs::remove_dir_all(&p.dir);
    }
}

#[test]
fn a_node_advertises_its_address_only_after_a_peer_reached_it() {
    let lone = peer("lone", PeerLimits::default(), true);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(lone.net.advertised(), None, "nobody dialed it back");
    lone.net.shutdown();
    let _ = std::fs::remove_dir_all(&lone.dir);
}
