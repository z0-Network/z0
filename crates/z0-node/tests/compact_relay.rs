//! Compact block relay between in-process nodes over the encrypted transport, with a TEST
//! DOUBLE payment verifier: a proof is SHA3-512(statement || ledger-derived context) followed
//! by any padding (so a proof can have a size). It is not a proof system; it counts its calls.
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha3::{Digest, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::header::{ChildHeader, TxDigests};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, U320};
use z0_node::compact::{short_id, Compact, RelayBlock};
use z0_node::node::{synced, Incoming};
use z0_node::p2p::{Msg, Network, PeerConn, WireBlock, ADDR_SIGNAL, CHAIN_SIGNAL, DIGEST_SIGNAL, EPOCH_SIGNAL, TX_SIGNAL};
use z0_node::store::StoredBlock;
use z0_node::transport::Identity;
use z0_node::{submit_payment, NetworkParams, Node};
use z0_relation::{output_encryption_context, Digest64, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;

fn now() -> u64 {
    T0 + 3600
}

struct Bound {
    calls: Arc<AtomicUsize>,
    /// Accept everything (a node that admits what the others refuse).
    lax: bool,
}

fn bound(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for Bound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.lax || p.get(..64) == Some(bound(s, c).as_slice())).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

struct Peer {
    node: Arc<Mutex<Node>>,
    net: Network,
    /// Calls of the real verifier.
    verified: Arc<AtomicUsize>,
}

fn peer_with(tag: &str, lax: bool) -> Peer {
    peer_on(tag, lax, None)
}

fn peer_on(tag: &str, lax: bool, state_commitments: Option<u64>) -> Peer {
    let dir: PathBuf = std::env::temp_dir().join(format!("z0compact-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p.state_commitments = state_commitments;
    let verified = Arc::new(AtomicUsize::new(0));
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&dir, p, Arc::new(Bound { calls: verified.clone(), lax })).unwrap().0));
    let net = Network::new(node.clone(), now);
    Peer { node, net, verified }
}

fn peer(tag: &str) -> Peer {
    peer_with(tag, false)
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn connect(from: &Peer, to: &Peer) {
    let (f, t) = (from.net.peer_count(), to.net.peer_count());
    let addr = to.net.listen("127.0.0.1:0").unwrap();
    from.net.connect(addr).unwrap();
    wait_for("peers", || from.net.peer_count() > f && to.net.peer_count() > t);
}

/// A payment spending nullifier `n`, its proof padded to `proof_bytes`, bound to the context
/// of the block on top of the tip.
fn payment(node: &Mutex<Node>, n: u8, proof_bytes: usize) -> (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
    let (c, anchor): (_, Digest64) = {
        let node = node.lock().unwrap();
        (node.chain().ledger().params().clone(), node.chain().ledger().note_root_at(0).unwrap())
    };
    let commitment = [0xC0 ^ n; 64];
    let ctx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
    let statement = PaymentStatement {
        chain_id: c.chain_id,
        protocol_version: c.protocol_version,
        validation_tag: c.validation_tag,
        anchor,
        input_nullifiers: vec![[n; 64]],
        outputs: vec![PaymentOutput { commitment, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }],
        native_fee: z0_core::Amount::from_atomic(3),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap();
    let mut proof = bound(&statement, &node.lock().unwrap().chain().ledger().expected_context(anchor));
    proof.resize(proof_bytes.max(64), 0x5A);
    (statement, proof)
}

/// Admit a payment on `p` and broadcast it, as its RPC would.
fn admit(p: &Peer, (s, proof): &(Vec<u8>, Vec<u8>), broadcast: bool) {
    let (id, _) = submit_payment(&p.node, s.clone(), proof.clone(), None, z0_ledger::DEFAULT_PROOF_SUITE).unwrap();
    if broadcast {
        p.net.announce_payment(id, s, proof, 0, z0_ledger::DEFAULT_PROOF_SUITE);
    }
}

/// Mine the next block of `p` from its pools at `time`; not submitted.
fn mine(p: &Peer, time: u64) -> StoredBlock {
    let t = p.node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: Node::encode_body(&t.body) }
}

/// Submit a mined block on `p` and announce it, as `submitblock` does.
fn submit_and_announce(p: &Peer, b: &StoredBlock, time: u64) {
    let prepared = p.net.prepare(b).unwrap();
    p.node.lock().unwrap().submit(&b.header, &b.seal, &b.body, time).unwrap();
    p.net.relay_prepared(prepared, None);
}

fn height(p: &Peer) -> u64 {
    p.node.lock().unwrap().height()
}

fn key_of(b: &StoredBlock) -> [u8; 64] {
    ChildHeader::from_bytes(&b.header).unwrap().commitment()
}

fn compact_of(b: &StoredBlock) -> Compact {
    RelayBlock::from_stored(b, |_, _| (vec![], vec![])).unwrap().compact()
}

fn message_bytes(m: &Msg) -> usize {
    z0_node::wire::encode(m).len()
}

/// A hand-driven peer of `p`: the handshake and its `Hello`.
fn raw(p: &Peer) -> PeerConn {
    let addr = p.net.listen("127.0.0.1:0").unwrap();
    let mut c = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    let (network, genesis) = {
        let n = p.node.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    c.send(&Msg::Hello { network, genesis, height: 0 }).unwrap();
    c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c
}

/// The next message of the node that is not its `Hello`; `None` when it closed the connection.
fn next(c: &mut PeerConn) -> Option<Msg> {
    loop {
        match c.recv() {
            Ok(Msg::Hello { .. }) => continue,
            Ok(Msg::GetBlock { block }) if block == ADDR_SIGNAL || block == EPOCH_SIGNAL || block == TX_SIGNAL || block == CHAIN_SIGNAL => continue,
            Ok(Msg::GetBlock { block }) if block[..56] == DIGEST_SIGNAL[..56] => continue,
            Ok(m) => return Some(m),
            Err(e) => {
                assert!(!matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut), "the node neither answered nor closed");
                return None;
            }
        }
    }
}

#[test]
fn a_block_of_known_transactions_needs_only_the_compact_message() {
    let (a, b, c) = (peer("known-a"), peer("known-b"), peer("known-c"));
    // A line: C only knows B.
    connect(&b, &a);
    connect(&c, &b);
    let pay = payment(&a.node, 1, 200_000);
    admit(&a, &pay, true);
    wait_for("the payment in every pool", || b.node.lock().unwrap().mempool().len() == 1 && c.node.lock().unwrap().mempool().len() == 1);
    assert_eq!((a.verified.load(Ordering::SeqCst), b.verified.load(Ordering::SeqCst), c.verified.load(Ordering::SeqCst)), (1, 1, 1));

    let block = mine(&a, T0 + 60);
    submit_and_announce(&a, &block, T0 + 60);
    wait_for("the block on B and C", || height(&b) == 1 && height(&c) == 1);
    assert!(c.node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));

    let (sa, sb, sc) = (a.net.relay_stats(), b.net.relay_stats(), c.net.relay_stats());
    assert_eq!((sa.compact_blocks, sa.full_blocks, sa.tx_answers), (1, 0, 0));
    assert_eq!((sb.compact_blocks, sb.full_blocks, sb.tx_requests, sb.block_requests), (1, 0, 0, 0));
    assert_eq!((sc.tx_requests, sc.block_requests), (0, 0));
    // The proof the mempool verified is not verified again when the block is connected.
    assert_eq!((a.verified.load(Ordering::SeqCst), b.verified.load(Ordering::SeqCst), c.verified.load(Ordering::SeqCst)), (1, 1, 1));
    let full = message_bytes(&Msg::NewBlock { block: WireBlock::from_stored(&block) });
    assert!(sa.bytes < 8_192 && full > 200_000, "compact {} bytes, full block {full} bytes", sa.bytes);
    eprintln!("known transactions: compact announcement {} bytes, full block message {full} bytes", sa.bytes);
}

#[test]
fn blocks_that_commit_to_the_chain_state_are_rebuilt_from_compact_messages() {
    let (a, b) = (peer_on("commit-a", false, Some(1)), peer_on("commit-b", false, Some(1)));
    connect(&b, &a);
    let pay = payment(&a.node, 1, 20_000);
    admit(&a, &pay, true);
    wait_for("the payment on B", || b.node.lock().unwrap().mempool().len() == 1);
    for h in 1..=4u64 {
        let block = mine(&a, T0 + 60 * h);
        submit_and_announce(&a, &block, T0 + 60 * h);
        wait_for("the block on B", || height(&b) == h);
    }
    let (sa, sb) = (a.net.relay_stats(), b.net.relay_stats());
    assert_eq!((sa.compact_blocks, sa.full_blocks, sb.tx_requests, sb.block_requests), (4, 0, 0, 0));
    let commits = |p: &Peer| (1..=4).map(|h| p.node.lock().unwrap().chain().ledger().commit_at(h)).collect::<Vec<_>>();
    assert_eq!(commits(&b), commits(&a));
    assert!(commits(&b).iter().all(Option::is_some));
    assert!(b.node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
}

#[test]
fn an_unknown_transaction_costs_one_request() {
    let (a, b) = (peer("unknown-a"), peer("unknown-b"));
    connect(&b, &a);
    // B has the first payment, not the second.
    let first = payment(&a.node, 1, 50_000);
    admit(&a, &first, true);
    wait_for("the first payment on B", || b.node.lock().unwrap().mempool().len() == 1);
    let second = payment(&a.node, 2, 50_000);
    admit(&a, &second, false);

    let block = mine(&a, T0 + 60);
    submit_and_announce(&a, &block, T0 + 60);
    wait_for("the block on B", || height(&b) == 1);
    let (sa, sb) = (a.net.relay_stats(), b.net.relay_stats());
    assert_eq!((sb.tx_requests, sb.block_requests), (1, 0));
    assert_eq!((sa.compact_blocks, sa.tx_answers, sa.full_blocks), (1, 1, 0));
    // One proof at admission, the unknown one before the block is connected, none at connect.
    assert_eq!(b.verified.load(Ordering::SeqCst), 2);
    let full = message_bytes(&Msg::NewBlock { block: WireBlock::from_stored(&block) });
    assert!(sa.bytes < (full * 2 / 3) as u64, "sent {} bytes, the full block is {full}", sa.bytes);
    assert_eq!(b.net.banned_count(), 0);
}

#[test]
fn a_wrong_short_id_falls_back_to_the_full_block() {
    let (a, b) = (peer("wrong-a"), peer("wrong-b"));
    // The block carries one payment; B holds another one.
    let mined = payment(&a.node, 1, 1000);
    admit(&a, &mined, false);
    let other = payment(&b.node, 2, 1000);
    admit(&b, &other, false);
    let block = mine(&a, T0 + 60);

    // The announcement names B's payment where the block has its own: the short id matches a
    // pooled transaction, as a collision would, and the rebuilt body is not the header's.
    let mut compact = compact_of(&block);
    compact.payments = vec![short_id(&key_of(&block), 0, &TxDigests::of(&other.0, &other.1), 0, z0_ledger::DEFAULT_PROOF_SUITE)];
    let mut c = raw(&b);
    c.send(&Msg::CompactBlock(compact)).unwrap();
    assert_eq!(next(&mut c), Some(Msg::GetBlock { block: key_of(&block) }));
    assert_eq!(height(&b), 0);
    c.send(&Msg::NewBlock { block: WireBlock::from_stored(&block) }).unwrap();
    wait_for("the full block on B", || height(&b) == 1);
    assert!(b.node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    assert_eq!((b.net.relay_stats().block_requests, b.net.banned_count(), b.net.peer_count()), (1, 0, 1));
    // B's own payment at admission, the block's unknown one once: before the lock, not again
    // at connect.
    assert_eq!(b.verified.load(Ordering::SeqCst), 2);
}

#[test]
fn a_malformed_compact_block_costs_the_sender_its_connection() {
    let (a, b) = (peer("malformed-a"), peer("malformed-b"));
    let block = mine(&a, T0 + 60);
    let good = compact_of(&block);
    let broken: Vec<(&str, Compact)> = vec![
        ("header cut", Compact { header: good.header[..100].into(), ..good.clone() }),
        ("seal is no seal", Compact { seal: vec![0xFF], ..good.clone() }),
        ("rewards of another header", Compact { rewards: Node::encode_body(&z0_ledger::BlockBody { header_commitment: [9; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None }), ..good.clone() }),
        ("too many payments", Compact { payments: vec![[0; 8]; z0_ledger::MAX_BLOCK_PAYMENTS + 1], ..good.clone() }),
        (
            "prefilled out of range",
            Compact { prefilled: vec![z0_node::compact::WireTx { index: 5, kind: 0, statement: vec![], proof: vec![], reference_height: 0, proof_suite: 1 }], ..good.clone() },
        ),
    ];
    for (what, compact) in broken {
        let mut c = raw(&b);
        c.send(&Msg::CompactBlock(compact)).unwrap();
        assert_eq!(next(&mut c), None, "{what}: disconnected");
    }
    // The encoding itself cut short, or followed by a byte more.
    let bytes = z0_node::wire::encode(&Msg::CompactBlock(good.clone()));
    for (what, raw_bytes) in [("cut", bytes[..bytes.len() - 3].to_vec()), ("trailing byte", [bytes.as_slice(), &[0]].concat())] {
        let mut c = raw(&b);
        c.send_raw(&raw_bytes).unwrap();
        assert_eq!(next(&mut c), None, "{what}: disconnected");
    }
    // A seal that does not meet the target: the work check, before anything is rebuilt.
    let mut seal = good.seal.clone();
    let last = seal.len() - 1;
    seal[last] ^= 1;
    let mut c = raw(&b);
    c.send(&Msg::CompactBlock(Compact { seal, ..good.clone() })).unwrap();
    assert_eq!(next(&mut c), None, "bad seal: disconnected");
    // Transactions nobody asked for.
    let mut c = raw(&b);
    c.send(&Msg::BlockTxs { block: [7u8; 64], txs: vec![] }).unwrap();
    assert_eq!(next(&mut c), None, "unasked transactions: disconnected");
    assert_eq!(height(&b), 0);
    // The untouched announcement is accepted from a new connection.
    let mut c = raw(&b);
    c.send(&Msg::CompactBlock(good)).unwrap();
    wait_for("the block on B", || height(&b) == 1);
}

#[test]
fn a_block_with_valid_work_that_the_ledger_refuses_does_not_cost_the_relayer() {
    // A admits anything, so it mines a payment whose proof does not verify.
    let (a, b) = (peer_with("refused-a", true), peer("refused-b"));
    connect(&b, &a);
    let (statement, _) = payment(&a.node, 1, 1000);
    admit(&a, &(statement, vec![0u8; 1000]), false);
    let block = mine(&a, T0 + 60);
    submit_and_announce(&a, &block, T0 + 60);
    wait_for("B asking for the payment", || a.net.relay_stats().tx_answers == 1);
    wait_for("B verifying it", || b.verified.load(Ordering::SeqCst) >= 2);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(height(&b), 0, "the block is not connected");
    assert_eq!((b.net.peer_count(), b.net.banned_count()), (1, 0), "the relayer keeps its connection");
    // The same announcement again is dropped without another request.
    a.net.relay(&block, None);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(b.net.relay_stats().tx_requests, 1);
}

/// The time one hop takes to pass a block with a proof of `mib` MiB on, full against compact.
/// Every node holds the payment (verified at admission), as on a network that relayed it.
fn relay_cost(mib: usize) {
    let tag = |n: &str| format!("cost{mib}-{n}");
    let (a, b, c, d) = (peer(&tag("a")), peer(&tag("b")), peer(&tag("c")), peer(&tag("d")));
    let pay = payment(&a.node, 1, mib << 20);
    for p in [&a, &b, &c, &d] {
        admit(p, &pay, false);
    }
    let block = mine(&a, T0 + 60);

    let t = Instant::now();
    let digest = Sha3_512::digest(&pay.1);
    let pass = t.elapsed();
    let full = Msg::NewBlock { block: WireBlock::from_stored(&block) };
    let t = Instant::now();
    let wire = message_bytes(&full);
    let encode = t.elapsed();
    let compact = message_bytes(&Msg::CompactBlock(compact_of(&block)));
    eprintln!("proof {mib} MiB: body {} bytes, full message {wire} bytes, compact {compact} bytes, digest {}", block.body.len(), hex::encode(&digest[..4]));

    // One transfer of the full message between two bare connections, decoded on arrival.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let receiver = std::thread::spawn(move || {
        let mut c = PeerConn::accept(&listener, &Identity::generate().unwrap()).unwrap();
        c.recv().unwrap();
    });
    let mut sender = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    let t = Instant::now();
    sender.send(&full).unwrap();
    receiver.join().unwrap();
    let transfer = t.elapsed();

    // Full: the block arrives whole, is connected, then goes whole to the next hop.
    let mut conn = raw(&c);
    let t = Instant::now();
    conn.send(&full).unwrap();
    wait_for("the full block on C", || height(&c) == 1);
    let connected = t.elapsed();

    // Submit alone, in its three parts: decode and hash, under the node lock, fsync.
    let t = Instant::now();
    let incoming = Incoming::decode(&block.header, &block.seal, &block.body).unwrap();
    let decode = t.elapsed();
    let t = Instant::now();
    let submitted = d.node.lock().unwrap().submit_incoming(incoming, T0 + 60);
    let locked = t.elapsed();
    let t = Instant::now();
    synced(&d.node, submitted).unwrap();
    let sync = t.elapsed();
    let submit = decode + locked + sync;

    // Compact: A announces, B rebuilds it from its mempool and passes it on before connecting.
    connect(&b, &a);
    let _next = raw(&b);
    wait_for("the second peer of B", || b.net.peer_count() == 2);
    let prepared = a.net.prepare(&block).unwrap();
    a.node.lock().unwrap().submit(&block.header, &block.seal, &block.body, T0 + 60).unwrap();
    let t = Instant::now();
    a.net.relay_prepared(prepared, None);
    wait_for("B forwarding the block", || b.net.relay_stats().compact_blocks == 1);
    let forwarded = t.elapsed();
    wait_for("the block on B", || height(&b) == 1);
    let on_b = t.elapsed();

    eprintln!("  SHA3-512 pass over the proof {pass:?}, encode {encode:?}, transfer and decode {transfer:?}");
    eprintln!("  submit {submit:?}: decode and hash {decode:?}, node lock held {locked:?}, fsync {sync:?}");
    eprintln!("  full: received to connected {connected:?}, to the next hop holding it {:?}", connected + transfer);
    eprintln!("  compact: announced to forwarded {forwarded:?}, to connected {on_b:?}");
    assert_eq!((b.net.relay_stats().tx_requests, b.net.relay_stats().block_requests), (0, 0));
}

/// Measurement, not a check: `cargo test --release --test compact_relay -- --ignored
/// --nocapture relay_cost`. Proof sizes in MiB from Z0_RELAY_PROOF_MIB (default 4,8,24).
#[test]
#[ignore]
fn relay_cost_of_blocks_with_large_proofs() {
    let sizes = std::env::var("Z0_RELAY_PROOF_MIB").unwrap_or_else(|_| "4,8,24".into());
    for mib in sizes.split(',').filter_map(|s| s.trim().parse().ok()) {
        relay_cost(mib);
    }
}
