#![cfg(unix)]
//! Proof pruning on a node: old blocks rewritten in digest form keep their ids, statements and
//! replay, and the space of their proofs is given back. The proof test double accepts a proof
//! that starts with SHA3-512(statement || context) and runs on to a realistic size.
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{prune, rpc, store, NetworkParams, Node};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const PROOF: usize = 200_000;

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

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-prune-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p
}

fn mine(node: &Mutex<Node>, t: &TemplateInfo, time: u64) -> Submitted {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

fn template(node: &Mutex<Node>, payout: &str, time: u64) -> TemplateInfo {
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, payout, time).unwrap()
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

fn statements(node: &Mutex<Node>) -> Value {
    rpc::handle(node, &json!({"method": "getblocks", "params": {"from": 0, "count": 100, "statements": true}}))["result"]["blocks"].clone()
}

/// (blocks kept in digest form, bytes the store takes on disk)
fn store_state(d: &std::path::Path) -> (usize, u64) {
    let path = d.join("blocks.z0");
    let mut stripped = 0;
    store::scan(&path, |_, _, o| {
        stripped += usize::from(o.stripped);
        Ok(())
    })
    .unwrap();
    (stripped, std::fs::metadata(&path).unwrap().blocks() * 512)
}

#[test]
fn old_blocks_lose_their_proofs_and_keep_everything_else() {
    let d = dir("node");
    let open = || Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(Padded)).unwrap().0);
    let node = open();
    for h in 1..=30u64 {
        pay(&node, h as u8);
        if h == 3 {
            // A rival of block 3, mined later: a side branch with its own copy of the payment.
            let rival = template(&node, "rival", T0 + 60 * h + 1);
            assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
            pay(&node, 200);
            assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h + 30), T0 + 60 * h + 30), Submitted::Extended);
            assert_eq!(mine(&node, &rival, T0 + 60 * h + 40), Submitted::SideBranch);
            continue;
        }
        assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
    }
    let tip = node.lock().unwrap().chain().ledger().tip_id();
    let before = statements(&node);
    let (none, full_size) = store_state(&d);
    assert_eq!(none, 0);

    // An archive node prunes nothing.
    node.lock().unwrap().set_prune_depth(None);
    assert_eq!(prune::with_floor(31, || prune::run(&node)).unwrap(), prune::Pruned::default());
    // Without a settled height nothing is old enough.
    node.lock().unwrap().set_prune_depth(Some(10));
    assert_eq!(prune::run(&node).unwrap().records, 0);
    // Settled to 25, ten blocks deep: best-chain blocks 1 to 21 (block 4 and the rival
    // included) lose their proofs.
    let done = prune::with_floor(25, || prune::run(&node)).unwrap();
    assert_eq!(done.records, 22);
    assert!(done.freed >= 22 * (PROOF as u64 - 1000));
    let (stripped, pruned_size) = store_state(&d);
    assert_eq!(stripped, 22);
    assert!(pruned_size < full_size / 2, "{pruned_size} of {full_size} bytes");
    // A second pass has nothing left below the same limits; later blocks wait for theirs.
    assert_eq!(prune::with_floor(25, || prune::run(&node)).unwrap().records, 0);

    assert_eq!(statements(&node), before, "statements and rewards are served as before");
    {
        let n = node.lock().unwrap();
        let (_, b) = n.best_block_at(5).unwrap();
        let (body, _) = z0_ledger::decode_block_body(&b.body).unwrap();
        assert!(body.payments[0].proof.is_empty() && !body.payments[0].statement.is_empty());
        let (_, r) = n.best_ref_at(5).unwrap();
        assert_eq!(n.block_reader().read(r).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        let (_, r) = n.best_ref_at(28).unwrap();
        assert!(n.block_reader().read(r).is_ok(), "recent blocks stay whole");
    }
    let state = node.lock().unwrap().chain().ledger().state_digest();
    drop(node);
    // From the checkpoint, and by a full replay of the pruned store: the same chain.
    let node = open();
    let reopened = |n: &Node| (n.chain().ledger().tip_id(), n.chain().ledger().state_digest());
    assert_eq!(reopened(&node.lock().unwrap()), (tip, state));
    drop(node);
    std::fs::remove_file(d.join(z0_node::checkpoint::CHECKPOINT_FILE)).unwrap();
    let (n, report) = Node::open_with_verifier(&d, params(), Arc::new(Padded)).unwrap();
    assert_eq!(report.replayed, 32);
    assert_eq!((n.chain().ledger().tip_id(), n.chain().ledger().state_digest()), (tip, state));
    let node = Mutex::new(n);
    assert_eq!(statements(&node), before);
    // The chain goes on.
    pay(&node, 99);
    assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * 40), T0 + 60 * 40), Submitted::Extended);
    let _ = std::fs::remove_dir_all(&d);
}

/// A store holds two branches of the same heights, both pruned since. Its replay goes from one
/// to the other and back, over blocks whose proofs are gone.
#[test]
fn a_pruned_store_with_two_branches_replays() {
    let dirs = [dir("branches"), dir("branches-other")];
    let open = |d: &PathBuf| Mutex::new(Node::open_with_verifier(d, params(), Arc::new(Padded)).unwrap().0);
    let (node, other) = (open(&dirs[0]), open(&dirs[1]));
    let grow = |n: &Mutex<Node>, h: u64, tag: u8| {
        pay(n, tag + h as u8);
        assert_eq!(mine(n, &template(n, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
    };
    let copy = |from: &Mutex<Node>, to: &Mutex<Node>, h: u64| {
        let (_, b) = from.lock().unwrap().best_block_at(h).unwrap();
        to.lock().unwrap().submit(&b.header, &b.seal, &b.body, T0 + 60 * 20).unwrap()
    };
    let main = open(&dir("branches-main"));
    for h in 1..=2 {
        grow(&main, h, 0);
        copy(&main, &other, h);
        copy(&main, &node, h);
    }
    (3..=20).for_each(|h| grow(&main, h, 0));
    (3..=12).for_each(|h| grow(&other, h, 100));
    (3..=8).for_each(|h| assert_eq!(copy(&main, &node, h), Submitted::Extended));
    let back = (3..=12).filter(|&h| copy(&other, &node, h) == Submitted::Reorganized).count();
    let forth = (9..=20).filter(|&h| copy(&main, &node, h) == Submitted::Reorganized).count();
    assert_eq!((back, forth), (1, 1));

    let at = |n: &Node| (n.chain().ledger().tip_id(), n.chain().ledger().state_digest());
    let before = at(&node.lock().unwrap());
    assert_eq!(before, at(&main.lock().unwrap()));
    node.lock().unwrap().set_prune_depth(Some(2));
    assert!(prune::with_floor(18, || prune::run(&node)).unwrap().records >= 16);
    drop(node);
    let _ = std::fs::remove_file(dirs[0].join(z0_node::checkpoint::CHECKPOINT_FILE));
    let (n, report) = Node::open_with_verifier(&dirs[0], params(), Arc::new(Padded)).unwrap();
    assert_eq!(report.replayed, 30);
    assert_eq!(at(&n), before);
    drop((n, other, main));
    for d in dirs.into_iter().chain([std::env::temp_dir().join(format!("z0node-prune-branches-main-{}", std::process::id()))]) {
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// An archive node on a store that was pruned knows from which height it is whole.
#[test]
fn an_archive_node_on_a_pruned_store_knows_where_it_is_whole() {
    let d = dir("archive");
    let node = Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(Padded)).unwrap().0);
    for h in 1..=12u64 {
        // Blocks 7 and 8 carry no payment, so there is nothing to drop in them.
        if h != 7 && h != 8 {
            pay(&node, h as u8);
        }
        assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
    }
    node.lock().unwrap().set_prune_depth(None);
    assert_eq!(prune::highest_dropped(&node).unwrap(), None);
    node.lock().unwrap().set_prune_depth(Some(4));
    assert_eq!(prune::with_floor(12, || prune::run(&node)).unwrap().records, 6);
    node.lock().unwrap().set_prune_depth(None);
    assert_eq!(prune::highest_dropped(&node).unwrap(), Some(6));
    let mut n = node.lock().unwrap();
    let whole = n.reorg_horizon();
    n.set_whole_from(7);
    assert_eq!((n.whole_from(), n.reorg_horizon()), (7, prune::MIN_DEPTH));
    assert!(n.reorg_horizon() < whole);
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

/// A node that keeps two blocks of proofs keeps two blocks of undo data: it follows a
/// reorganization that deep and refuses a deeper one, and prunes everything below.
#[test]
fn a_shallow_node_reorganizes_only_as_deep_as_it_keeps_proofs() {
    let (da, db, dc) = (dir("shallow-a"), dir("shallow-b"), dir("shallow-c"));
    let open = |d: &PathBuf| Mutex::new(Node::open_with_verifier(d, params(), Arc::new(Padded)).unwrap().0);
    let a = open(&da);
    {
        let mut n = a.lock().unwrap();
        n.set_prune_depth(Some(2));
        n.set_prune_past_checkpoint(true);
        assert_eq!(n.reorg_horizon(), 2);
    }
    for h in 1..=6u64 {
        pay(&a, h as u8);
        assert_eq!(mine(&a, &template(&a, "x", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
    }
    let whole = |node: &Mutex<Node>| node.lock().unwrap().blocks_after_bounded(&[], 100, usize::MAX).0;
    let x = whole(&a);
    assert_eq!(x.len(), 6);
    assert_eq!(prune::run(&a).unwrap().records, 4, "blocks 1 to 4, two below the tip");
    let submit = |node: &Mutex<Node>, s: &z0_node::store::StoredBlock, time: u64| node.lock().unwrap().submit(&s.header, &s.seal, &s.body, time).unwrap();

    // A heavier branch from the genesis is beyond the horizon: refused, the tip stays.
    let b = open(&db);
    for h in 1..=7u64 {
        assert_eq!(mine(&b, &template(&b, "y", T0 + 61 * h), T0 + 61 * h), Submitted::Extended);
    }
    let x_tip = a.lock().unwrap().chain().ledger().tip_id();
    let last = whole(&b).iter().enumerate().map(|(i, s)| submit(&a, s, T0 + 61 * (i as u64 + 1))).last();
    assert_eq!(last, Some(Submitted::ReorgRejected(z0_ledger::LedgerError::BelowReorgHorizon)));
    let (tip, stats) = {
        let n = a.lock().unwrap();
        (n.chain().ledger().tip_id(), n.reorg_stats())
    };
    assert_eq!(tip, x_tip);
    assert!(stats.beyond_horizon >= 1, "{stats:?}");

    // A heavier branch from block 5 is within it: followed.
    let c = open(&dc);
    for (i, s) in x.iter().enumerate().take(5) {
        assert_eq!(submit(&c, s, T0 + 60 * (i as u64 + 1)), Submitted::Extended);
    }
    for h in 6..=7u64 {
        assert_eq!(mine(&c, &template(&c, "z", T0 + 62 * h), T0 + 62 * h), Submitted::Extended);
    }
    for (i, s) in whole(&c).iter().enumerate().skip(5) {
        submit(&a, s, T0 + 62 * (i as u64 + 1));
    }
    let c_tip = c.lock().unwrap().chain().ledger().tip_id();
    assert_eq!(a.lock().unwrap().chain().ledger().tip_id(), c_tip);
    drop((a, b, c));
    for d in [da, db, dc] {
        let _ = std::fs::remove_dir_all(d);
    }
}
