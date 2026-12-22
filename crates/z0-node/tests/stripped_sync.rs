//! Blocks in digest form between nodes and in snapshots: below the checkpoint a new node takes
//! old blocks without their proofs, from a pruned node or from an archive node, and the rest
//! whole; an archive node and an earlier node are never sent them; a snapshot can carry them.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;
use sha3::{Digest, Sha3_512};
use z0_ledger::{BlockId, PaymentProofVerifier};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::{set_test_checkpoints, synced, Incoming};
use z0_node::p2p::{digest_signal, Msg, Network, PeerConn, WireBlock, ADDR_SIGNAL};
use z0_node::transport::Identity;
use z0_node::{prune, rpc, snapshot, store, NetworkParams, Node, NodeError};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const PROOF: usize = 100_000;

struct Padded;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    let mut p = h.finalize().to_vec();
    p.resize(PROOF, 0x5A);
    p
}
impl PaymentProofVerifier for Padded {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn now() -> u64 {
    T0 + 100_000
}

/// The checkpoints are one table for the process: one test at a time.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-digest-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p
}

fn open(d: &Path) -> Arc<Mutex<Node>> {
    Arc::new(Mutex::new(Node::open_with_verifier(d, params(), Arc::new(Padded)).unwrap().0))
}

fn pay(node: &Mutex<Node>, n: u8) {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
    let (c, anchor) = {
        let n = node.lock().unwrap();
        (n.chain().ledger().params().clone(), n.chain().ledger().note_root_at(0).unwrap())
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
        native_fee: z0_core::Amount::from_atomic(1),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap();
    let proof = proof_for(&statement, &node.lock().unwrap().chain().ledger().expected_context(anchor));
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&statement), "proof_hex": hex::encode(&proof)}}));
    assert!(r.get("error").is_none(), "{r}");
}

/// Blocks `heights` of one payment each.
fn chain(node: &Mutex<Node>, heights: std::ops::RangeInclusive<u64>) {
    branch(node, heights, 0);
}

/// As `chain`, with payments of its own: another branch at the same heights.
fn branch(node: &Mutex<Node>, heights: std::ops::RangeInclusive<u64>, salt: u8) {
    for h in heights {
        pay(node, salt + h as u8);
        let time = T0 + 30 * h;
        let t = node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap();
        let target = U320::from_le_bytes(&t.header.target);
        let script = TreasuryParams::dev().sha256d_script;
        let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
            build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
        }));
        node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap();
    }
}

fn ids(node: &Mutex<Node>, to: u64) -> Vec<BlockId> {
    let n = node.lock().unwrap();
    (1..=to).map(|h| n.best_block_at(h).unwrap().0).collect()
}

fn tip(node: &Mutex<Node>) -> (BlockId, [u8; 64]) {
    let n = node.lock().unwrap();
    (n.chain().ledger().tip_id(), n.chain().ledger().state_digest())
}

/// The heights of the stored blocks kept in digest form.
fn digest_heights(d: &Path) -> Vec<u64> {
    let mut out = vec![];
    store::scan(&d.join("blocks.z0"), |_, _, o| {
        if o.stripped {
            out.push(o.header.height);
        }
        Ok(())
    })
    .unwrap();
    out
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_new_node_takes_old_blocks_in_digest_form_and_the_rest_whole() {
    let _serial = serial();
    let (da, db, dc, dd) = (dir("a"), dir("b"), dir("c"), dir("d"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=30);
    set_test_checkpoints(ids(&a, 20));
    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();

    // From an archive node: blocks 1 to 20 come in digest form, the rest whole.
    let b = open(&db);
    let net_b = Network::new(b.clone(), now);
    let addr_b = net_b.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("b to sync from a", || tip(&b) == tip(&a));
    assert_eq!(digest_heights(&db), (1..=20).collect::<Vec<_>>());
    assert!(digest_heights(&da).is_empty());
    // Its wallet witness index reads the blocks in digest form, so it writes checkpoints.
    assert!(b.lock().unwrap().leaves().is_ok());
    b.lock().unwrap().checkpoint().unwrap();

    // From that pruned node: the same.
    let c = open(&dc);
    let net_c = Network::new(c.clone(), now);
    net_c.connect(addr_b).unwrap();
    wait_for("c to sync from b", || tip(&c) == tip(&a));
    assert_eq!(digest_heights(&dc), (1..=20).collect::<Vec<_>>());

    // An archive node gets nothing from a pruned node, and everything whole from an archive.
    let d = open(&dd);
    d.lock().unwrap().set_prune_depth(None);
    let net_d = Network::new(d.clone(), now);
    net_d.connect(addr_b).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(d.lock().unwrap().height(), 0);
    net_d.connect(addr_a).unwrap();
    wait_for("d to sync from a", || tip(&d) == tip(&a));
    assert!(digest_heights(&dd).is_empty());

    // A new block reaches them as usual.
    chain(&a, 31..=31);
    net_a.relay(&a.lock().unwrap().best_block_at(31).unwrap().1, None);
    wait_for("the new block to reach b and c", || tip(&b) == tip(&a) && tip(&c) == tip(&a));
    set_test_checkpoints(vec![]);
}

#[test]
fn an_earlier_node_is_never_sent_a_block_in_digest_form() {
    let _serial = serial();
    let d = dir("old");
    let a = open(&d);
    chain(&a, 1..=8);
    set_test_checkpoints(ids(&a, 8));
    a.lock().unwrap().set_prune_depth(Some(2));
    assert_eq!(prune::with_floor(6, || prune::run(&a)).unwrap().records, 6);
    let genesis = a.lock().unwrap().chain().ledger().genesis_id();
    let net = Network::new(a.clone(), now);
    let addr = net.listen("127.0.0.1:0").unwrap();
    let mut old = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    old.send(&Msg::Hello { network: "z0-dev".into(), genesis, height: 0 }).unwrap();
    old.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
    old.send(&Msg::GetBlocks { locator: vec![genesis] }).unwrap();
    old.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    loop {
        match old.recv().unwrap() {
            Msg::Blocks { blocks, more } => {
                assert!(blocks.is_empty() && !more, "block 1 is pruned: the answer ends before it");
                break;
            }
            m => assert!(!matches!(m, Msg::DigestBlocks { .. })),
        }
    }
    // Every block it still holds whole goes to it whole.
    let held = ids(&a, 8)[5];
    old.send(&Msg::GetBlocks { locator: vec![held, genesis] }).unwrap();
    loop {
        match old.recv().unwrap() {
            Msg::Blocks { blocks, .. } => {
                assert_eq!(blocks.len(), 2, "blocks 7 and 8");
                assert!(blocks.iter().all(|b| b.body.len() > PROOF), "whole blocks");
                break;
            }
            m => assert!(!matches!(m, Msg::DigestBlocks { .. })),
        }
    }
    // Digest-form blocks are asked for only after the signal.
    old.send(&Msg::GetDigestBlocks { locator: vec![[0; 64], genesis], below: 8 }).unwrap();
    old.send(&Msg::GetBlock { block: digest_signal(0) }).unwrap();
    // Asked as a new node, the same node sends the pruned blocks in digest form, never above
    // its own checkpoint.
    old.send(&Msg::GetDigestBlocks { locator: vec![[0; 64], genesis], below: u64::MAX }).unwrap();
    loop {
        if let Msg::DigestBlocks { blocks, .. } = old.recv().unwrap() {
            let marks: Vec<bool> = blocks.iter().map(|(_, digest)| *digest).collect();
            assert_eq!(marks, [true, true, true, true, true, true, true, true]);
            break;
        }
    }
    old.stream().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    while let Ok(m) = old.recv() {
        assert!(!matches!(m, Msg::DigestBlocks { .. }), "the request sent before the signal is not answered");
    }
    set_test_checkpoints(vec![]);
}

/// The blocks in digest form that `node` sends a new node asking from the genesis.
fn served_digest_form(node: &Arc<Mutex<Node>>) -> Vec<(WireBlock, bool)> {
    let genesis = node.lock().unwrap().chain().ledger().genesis_id();
    let net = Network::new(node.clone(), now);
    let addr = net.listen("127.0.0.1:0").unwrap();
    let mut peer = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    peer.send(&Msg::Hello { network: "z0-dev".into(), genesis, height: 0 }).unwrap();
    peer.send(&Msg::GetBlock { block: digest_signal(0) }).unwrap();
    peer.send(&Msg::GetDigestBlocks { locator: vec![genesis], below: u64::MAX }).unwrap();
    peer.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let blocks = loop {
        if let Msg::DigestBlocks { blocks, .. } = peer.recv().unwrap() {
            break blocks;
        }
    };
    net.shutdown();
    blocks
}

#[test]
fn an_archive_node_serves_the_digest_form_from_its_statements_index_byte_for_byte() {
    let _serial = serial();
    let d = dir("served");
    let a = open(&d);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=12);
    set_test_checkpoints(ids(&a, 12));
    // What the node sent before it kept the digest form: each block stripped as it is read.
    let expected: Vec<(WireBlock, bool)> = {
        let n = a.lock().unwrap();
        (1..=12).map(|h| z0_node::stripped::wire(WireBlock::from(n.best_block_at(h).unwrap().1))).collect()
    };
    assert!(expected.iter().all(|(b, digest)| *digest && b.body.len() < PROOF));
    // Entries written as the blocks were accepted.
    assert_eq!(served_digest_form(&a), expected);
    drop(a);
    // Entries added by the fill after the index was lost, and none at all.
    std::fs::remove_file(d.join(z0_node::statements::INDEX_FILE)).unwrap();
    let a = open(&d);
    a.lock().unwrap().set_prune_depth(None);
    assert_eq!(served_digest_form(&a), expected);
    assert_eq!(z0_node::statements::fill(&a).unwrap(), 12);
    assert_eq!(served_digest_form(&a), expected);
    set_test_checkpoints(vec![]);
}

#[test]
fn a_block_in_digest_form_off_the_checkpointed_chain_is_refused() {
    let _serial = serial();
    let (da, db) = (dir("src"), dir("dst"));
    let a = open(&da);
    chain(&a, 1..=3);
    let block = a.lock().unwrap().best_block_at(1).unwrap().1;
    let (wire, digest) = z0_node::stripped::wire(WireBlock::from(block));
    assert!(digest);
    set_test_checkpoints(vec![[9; 64]; 3]);
    let b = open(&db);
    let genesis = b.lock().unwrap().chain().ledger().genesis_id();
    let net = Network::new(b.clone(), now);
    let addr = net.listen("127.0.0.1:0").unwrap();
    let mut peer = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    peer.send(&Msg::Hello { network: "z0-dev".into(), genesis, height: 3 }).unwrap();
    peer.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
    peer.send(&Msg::DigestBlocks { blocks: vec![(wire, true)], more: false }).unwrap();
    peer.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let closed = loop {
        match peer.recv() {
            Ok(_) => continue,
            Err(e) => break !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
        }
    };
    assert!(closed, "a block in digest form off the checkpointed chain is misbehaviour");
    assert_eq!(b.lock().unwrap().height(), 0);
    set_test_checkpoints(vec![]);
}

#[test]
fn off_the_checkpointed_chain_a_new_node_takes_every_block_whole() {
    let _serial = serial();
    let (da, db) = (dir("plain-src"), dir("plain-dst"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=4);
    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();

    let b = open(&db);
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_a).unwrap();
    wait_for("b to sync from a", || tip(&b) == tip(&a));
    assert!(digest_heights(&db).is_empty());
}

/// Block `h` of the best chain of `from` offered to `node`, whole or in digest form as a peer
/// below the checkpoint sends it.
fn offer(node: &Mutex<Node>, from: &Mutex<Node>, h: u64, digest_form: bool) -> Result<Submitted, NodeError> {
    let block = WireBlock::from(from.lock().unwrap().best_block_at(h).unwrap().1);
    let submitted = if digest_form {
        let (wire, digest) = z0_node::stripped::wire(block);
        assert!(digest);
        let incoming = Incoming::digest_form(&wire.header, &wire.seal, &wire.body).unwrap();
        let mut n = node.lock().unwrap();
        let work = n.block_proofs(&incoming);
        work.assume(&incoming);
        work.submit(&mut n, incoming, now())
    } else {
        let incoming = Incoming::decode(&block.header, &block.seal, &block.body).unwrap();
        let mut n = node.lock().unwrap();
        let work = n.block_proofs(&incoming);
        work.run(&incoming);
        work.submit(&mut n, incoming, now())
    };
    synced(node, submitted)
}

/// Blocks `heights` of `from`, whole or in digest form.
fn take(node: &Mutex<Node>, from: &Mutex<Node>, heights: std::ops::RangeInclusive<u64>, digest_form: bool) {
    for h in heights {
        if let Err(e) = offer(node, from, h, digest_form) {
            panic!("block {h}: {e:?}");
        }
    }
}

#[test]
fn with_its_tip_off_the_checkpointed_chain_a_node_takes_whole_blocks_and_returns_to_it() {
    let _serial = serial();
    let (da, db, dc) = (dir("tie-main"), dir("tie-node"), dir("tie-side"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=10);
    set_test_checkpoints(ids(&a, 10));
    let c = open(&dc);
    c.lock().unwrap().set_prune_depth(None);
    take(&c, &a, 1..=5, false);
    branch(&c, 6..=6, 100);
    let b = open(&db);
    take(&b, &a, 1..=5, true);
    take(&b, &c, 6..=6, false);
    assert_eq!(tip(&b), tip(&c));

    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_a).unwrap();
    wait_for("b to reach the checkpointed chain", || tip(&b) == tip(&a));
    assert!(!digest_heights(&db).contains(&6));
    set_test_checkpoints(vec![]);
}

#[test]
fn a_node_whose_tip_left_the_checkpointed_chain_returns_to_it_after_a_restart_too() {
    let _serial = serial();
    let (da, dc) = (dir("one-main"), dir("one-side"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=12);
    set_test_checkpoints(ids(&a, 12));
    let c = open(&dc);
    c.lock().unwrap().set_prune_depth(None);
    take(&c, &a, 1..=5, false);
    branch(&c, 6..=6, 100);
    for restart in [false, true] {
        let db = dir(&format!("one-{restart}"));
        let mut b = open(&db);
        take(&b, &a, 1..=5, true);
        take(&b, &c, 6..=6, false);
        assert_eq!(tip(&b), tip(&c));
        if restart {
            drop(b);
            b = open(&db);
            assert_eq!(tip(&b), tip(&c));
        }
        take(&b, &a, 6..=7, false);
        assert_eq!(tip(&b).0, ids(&a, 7)[6]);
        take(&b, &a, 8..=12, true);
        assert_eq!(tip(&b), tip(&a));
        assert!(!b.lock().unwrap().is_poisoned());
    }
    set_test_checkpoints(vec![]);
}

#[test]
fn a_node_with_blocks_in_digest_form_takes_no_branch_that_forks_below_the_checkpoint() {
    let _serial = serial();
    let (da, dc) = (dir("keep-main"), dir("keep-side"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=12);
    set_test_checkpoints(ids(&a, 12));
    let c = open(&dc);
    c.lock().unwrap().set_prune_depth(None);
    take(&c, &a, 1..=5, false);
    branch(&c, 6..=9, 100);
    for depth in [2, 3] {
        for restart in [false, true] {
            let db = dir(&format!("keep-{depth}-{restart}"));
            let mut b = open(&db);
            take(&b, &a, 1..=5 + depth, true);
            b.lock().unwrap().checkpoint().unwrap();
            if restart {
                drop(b);
                b = open(&db);
            }
            let held = tip(&b);
            assert_eq!(held.0, ids(&a, 5 + depth)[4 + depth as usize]);
            // Heavier than the blocks in digest form it would disconnect.
            for h in 6..=6 + depth {
                assert!(matches!(offer(&b, &c, h, false), Err(NodeError::OffCheckpoint)));
            }
            assert_eq!(tip(&b), held);
            take(&b, &a, 6 + depth..=12, true);
            drop(b);
            let b = open(&db);
            assert_eq!(tip(&b), tip(&a));
            assert!(!b.lock().unwrap().is_poisoned());
        }
    }
    // An archive node follows the heavier branch and comes back, as before.
    let dd = dir("keep-archive");
    let d = open(&dd);
    d.lock().unwrap().set_prune_depth(None);
    take(&d, &a, 1..=8, false);
    take(&d, &c, 6..=9, false);
    assert_eq!(tip(&d), tip(&c));
    take(&d, &a, 9..=12, false);
    assert_eq!(tip(&d), tip(&a));
    set_test_checkpoints(vec![]);
}

#[test]
fn a_peer_on_a_branch_below_the_checkpoint_is_not_blamed_for_it() {
    let _serial = serial();
    let (da, db, dc) = (dir("blame-main"), dir("blame-node"), dir("blame-side"));
    let a = open(&da);
    a.lock().unwrap().set_prune_depth(None);
    chain(&a, 1..=12);
    set_test_checkpoints(ids(&a, 12));
    let c = open(&dc);
    c.lock().unwrap().set_prune_depth(None);
    take(&c, &a, 1..=5, false);
    branch(&c, 6..=9, 100);
    let b = open(&db);
    take(&b, &a, 1..=8, true);
    let held = tip(&b);

    let net_c = Network::new(c.clone(), now);
    let addr_c = net_c.listen("127.0.0.1:0").unwrap();
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_c).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(tip(&b), held);
    assert_eq!(net_b.peer_count(), 1);
    assert_eq!(net_b.banned_count(), 0);

    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("b to reach the checkpointed tip", || tip(&b) == tip(&a));
    assert_eq!(net_b.banned_count(), 0);
    set_test_checkpoints(vec![]);
}

#[test]
fn a_snapshot_in_digest_form_is_small_and_replays_to_the_same_chain() {
    let _serial = serial();
    let (da, dn, dp) = (dir("snap"), dir("snap-new"), dir("snap-pruned"));
    let a = open(&da);
    chain(&a, 1..=12);
    set_test_checkpoints(ids(&a, 12));
    let store_path = da.join("blocks.z0");
    let whole = da.join("whole.z0");
    let lean = da.join("lean.z0");
    snapshot::export(&store_path, &whole, 12, false).unwrap();
    snapshot::export(&store_path, &lean, 12, true).unwrap();
    let size = |p: &Path| std::fs::metadata(p).unwrap().len();
    assert!(size(&whole) > 12 * PROOF as u64);
    assert!(size(&lean) < PROOF as u64, "{} bytes", size(&lean));
    assert_eq!(snapshot::verify(&lean), Ok(12));
    std::fs::create_dir_all(&dn).unwrap();
    assert_eq!(snapshot::install(&lean, &dn), Ok(12));
    let n = open(&dn);
    assert_eq!(tip(&n), tip(&a));
    assert_eq!(digest_heights(&dn).len(), 12);
    // A pruned store gives a small snapshot either way.
    a.lock().unwrap().set_prune_depth(Some(2));
    assert_eq!(prune::with_floor(10, || prune::run(&a)).unwrap().records, 10);
    let from_pruned = dp.join("s.z0");
    std::fs::create_dir_all(&dp).unwrap();
    snapshot::export(&store_path, &from_pruned, 12, false).unwrap();
    assert_eq!(snapshot::verify(&from_pruned), Ok(12));
    assert!(size(&from_pruned) < size(&whole) / 4);
    set_test_checkpoints(vec![]);
}
