//! Epoch roots between nodes: a node that makes roots serves them, a new node verifies them and
//! takes the epochs they cover without their payment proofs, and a root that does not match the
//! chain only sends the new node back to whole blocks.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;
use sha3::{Digest, Sha3_512};
use z0_ledger::epoch::EpochRootProver;
use z0_ledger::{BlockId, PaymentProofVerifier};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, U320};
use z0_node::epochs::{self, DevRoot, Package, DEV_LENGTH};
use z0_node::node::set_test_checkpoints;
use z0_node::p2p::{Msg, Network, PeerConn, WireBlock, ADDR_SIGNAL, EPOCH_SIGNAL};
use z0_node::transport::Identity;
use z0_node::{rpc, store, NetworkParams, Node};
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

fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-roots-{tag}-{}", std::process::id()));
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

fn id_at(node: &Mutex<Node>, h: u64) -> BlockId {
    node.lock().unwrap().best_block_at(h).unwrap().0
}

fn tip(node: &Mutex<Node>) -> (BlockId, [u8; 64]) {
    let n = node.lock().unwrap();
    (n.chain().ledger().tip_id(), n.chain().ledger().state_digest())
}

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

fn store_bytes(d: &Path) -> u64 {
    std::fs::metadata(d.join("blocks.z0")).unwrap().len()
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A node that makes roots: an archive node recording from genesis, with `blocks` blocks of one
/// payment each and the roots of every final epoch.
fn producer(d: &Path, blocks: u64) -> Arc<Mutex<Node>> {
    let a = open(d);
    {
        let mut n = a.lock().unwrap();
        n.set_prune_depth(None);
        n.record_epochs(true);
    }
    chain(&a, 1..=blocks);
    let (next, made) = epochs::produce_final(&a, &DevRoot, 0);
    let made: Vec<u64> = made.into_iter().map(Result::unwrap).collect();
    let final_epochs = (blocks - epochs::DEV_FINAL_DEPTH + 1) / DEV_LENGTH;
    assert_eq!(made, (0..final_epochs).map(|e| e * DEV_LENGTH).collect::<Vec<_>>());
    assert_eq!(next, final_epochs * DEV_LENGTH);
    a
}

#[test]
fn a_new_node_takes_epochs_under_roots_without_their_payment_proofs() {
    let _serial = serial();
    let (da, db, dc) = (dir("a"), dir("b"), dir("c"));
    let a = producer(&da, 50);
    assert_eq!(a.lock().unwrap().epochs().held(), [0, DEV_LENGTH]);
    // Below the checkpoint the digest form of earlier releases applies; roots start above it.
    set_test_checkpoints(vec![id_at(&a, 1)]);
    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();

    let started = Instant::now();
    let b = open(&db);
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_a).unwrap();
    wait_for("b to sync from a", || tip(&b) == tip(&a));
    let rooted = started.elapsed();
    assert_eq!(digest_heights(&db), (1..2 * DEV_LENGTH).collect::<Vec<_>>(), "epochs 0 and 20 without their proofs, the rest whole");
    assert_eq!(b.lock().unwrap().epochs().held(), [0, DEV_LENGTH], "b keeps the roots it verified");

    // The same chain whole, from a node that takes no roots.
    let started = Instant::now();
    let c = open(&dc);
    c.lock().unwrap().set_prune_depth(None);
    let net_c = Network::new(c.clone(), now);
    net_c.connect(addr_a).unwrap();
    wait_for("c to sync from a", || tip(&c) == tip(&a));
    let whole = started.elapsed();
    assert!(digest_heights(&dc).is_empty());
    let root_bytes: usize = [0, DEV_LENGTH].iter().map(|s| a.lock().unwrap().epochs().package(*s).unwrap().len()).sum();
    eprintln!(
        "epoch roots: 50 blocks, synced in {:.2} s with {} store bytes under roots ({root_bytes} bytes of root packages), {:.2} s with {} bytes whole",
        rooted.as_secs_f64(),
        store_bytes(&db),
        whole.as_secs_f64(),
        store_bytes(&dc)
    );
    assert!(store_bytes(&db) < store_bytes(&dc) / 3);

    // A new block reaches the rooted node as usual.
    chain(&a, 51..=51);
    net_a.relay(&a.lock().unwrap().best_block_at(51).unwrap().1, None);
    wait_for("block 51 to reach b", || tip(&b) == tip(&a));
    set_test_checkpoints(vec![]);
}

#[test]
fn a_root_that_does_not_match_the_chain_sends_the_node_back_to_whole_blocks() {
    let _serial = serial();
    let (da, db) = (dir("src"), dir("dst"));
    let a = producer(&da, 50);
    set_test_checkpoints(vec![id_at(&a, 1)]);

    // A root of epoch 20 that verifies but attests another context for block 21's payment, and
    // a root of epoch 0 whose proof is broken.
    let rules = DevRoot::rules(&[z0_ledger::DEFAULT_PROOF_SUITE]);
    let chain_params = a.lock().unwrap().chain().ledger().params().clone();
    let mut other = Package::decode(&a.lock().unwrap().epochs().package(DEV_LENGTH).unwrap()).unwrap();
    other.blocks[1].entries[0].context[40] ^= 1;
    let (digest, _) = rules.statement_digest(&chain_params, &other.blocks).unwrap();
    other.root.proof = DevRoot.prove(&digest, &[], &[], &[]).unwrap();
    let mut broken = Package::decode(&a.lock().unwrap().epochs().package(0).unwrap()).unwrap();
    broken.root.proof[0] ^= 1;
    let roots = db.join(epochs::DIR);
    std::fs::create_dir_all(&roots).unwrap();
    std::fs::write(roots.join(format!("{DEV_LENGTH}.root")), other.encode()).unwrap();
    std::fs::write(roots.join("0.root"), broken.encode()).unwrap();

    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let b = open(&db);
    assert_eq!(b.lock().unwrap().epochs().held(), [DEV_LENGTH], "the broken root is not loaded");
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_a).unwrap();
    wait_for("b to sync from a", || tip(&b) == tip(&a));
    // Epoch 0 under a's root; block 20 under the other root, then whole from block 21 on.
    assert_eq!(digest_heights(&db), (1..=DEV_LENGTH).collect::<Vec<_>>());
    let epochs = b.lock().unwrap().epochs();
    assert_eq!(epochs.held(), [0]);
    assert!(epochs.failed(DEV_LENGTH));
    assert!(!roots.join(format!("{DEV_LENGTH}.root")).exists());
    assert_eq!(net_b.peers().len(), 1, "nobody is blamed");
    set_test_checkpoints(vec![]);
}

#[test]
fn with_its_tip_off_the_attested_chain_a_node_takes_whole_blocks_and_returns_to_it() {
    let _serial = serial();
    let (da, db) = (dir("tie-main"), dir("tie-node"));
    let a = producer(&da, 50);
    set_test_checkpoints(vec![id_at(&a, 1)]);
    let roots = db.join(epochs::DIR);
    std::fs::create_dir_all(&roots).unwrap();
    std::fs::write(roots.join(format!("{DEV_LENGTH}.root")), a.lock().unwrap().epochs().package(DEV_LENGTH).unwrap().as_slice()).unwrap();
    let b = open(&db);
    for h in 1..=DEV_LENGTH + 1 {
        let block = a.lock().unwrap().best_block_whole(h).unwrap();
        b.lock().unwrap().submit(&block.header, &block.seal, &block.body, now()).unwrap();
    }
    branch(&b, DEV_LENGTH + 2..=DEV_LENGTH + 2, 100);
    assert_ne!(id_at(&b, DEV_LENGTH + 2), id_at(&a, DEV_LENGTH + 2));
    assert!(digest_heights(&db).is_empty());

    let net_a = Network::new(a.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let net_b = Network::new(b.clone(), now);
    net_b.connect(addr_a).unwrap();
    wait_for("b to reach the attested chain", || tip(&b) == tip(&a));
    assert!(b.lock().unwrap().epochs().held().contains(&DEV_LENGTH));
    assert_eq!(net_b.peers().len(), 1, "nobody is blamed");
    set_test_checkpoints(vec![]);
}

#[test]
fn an_epoch_root_ask_takes_one_answer_per_peer() {
    let _serial = serial();
    let (da, db) = (dir("once-src"), dir("once-dst"));
    let a = producer(&da, 50);
    let good = a.lock().unwrap().epochs().package(0).unwrap().to_vec();
    let later = a.lock().unwrap().epochs().package(DEV_LENGTH).unwrap().to_vec();
    set_test_checkpoints(vec![id_at(&a, 1)]);

    let b = open(&db);
    {
        let one = a.lock().unwrap().best_block_whole(1).unwrap();
        b.lock().unwrap().submit(&one.header, &one.seal, &one.body, now()).unwrap();
    }
    let net_b = Network::new(b.clone(), now);
    let addr = net_b.listen("127.0.0.1:0").unwrap();
    let mut c = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    let (network, genesis) = {
        let n = b.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    c.send(&Msg::Hello { network, genesis, height: 50 }).unwrap();
    c.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
    c.send(&Msg::GetBlock { block: EPOCH_SIGNAL }).unwrap();
    // A root nobody asked for is ignored, valid or not.
    c.send(&Msg::EpochRoot { start: DEV_LENGTH, package: later }).unwrap();
    c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    loop {
        match c.recv().unwrap() {
            Msg::GetEpochRoot { start } => {
                assert_eq!(start, 0);
                break;
            }
            _ => continue,
        }
    }
    c.send(&Msg::EpochRoot { start: 0, package: good.clone() }).unwrap();
    wait_for("the root to be verified and held", || b.lock().unwrap().epochs().holds(0));

    // A second answer that also verifies, over another context: the ask is used up, so it
    // cannot replace the held root.
    let rules = DevRoot::rules(&[z0_ledger::DEFAULT_PROOF_SUITE]);
    let chain_params = b.lock().unwrap().chain().ledger().params().clone();
    let mut other = Package::decode(&good).unwrap();
    other.blocks[1].entries[0].context[40] ^= 1;
    let (digest, _) = rules.statement_digest(&chain_params, &other.blocks).unwrap();
    other.root.proof = DevRoot.prove(&digest, &[], &[], &[]).unwrap();
    c.send(&Msg::EpochRoot { start: 0, package: other.encode() }).unwrap();
    c.send(&Msg::GetEpochRoot { start: 0 }).unwrap();
    let served = loop {
        match c.recv().unwrap() {
            Msg::EpochRoot { start, package } => {
                assert_eq!(start, 0);
                break package;
            }
            _ => continue,
        }
    };
    assert_eq!(served, good, "the held root stays");
    assert!(!b.lock().unwrap().epochs().holds(DEV_LENGTH), "the unasked root was not taken");
    set_test_checkpoints(vec![]);
}

#[test]
fn a_block_that_keeps_proofs_the_root_attests_is_taken_and_the_root_stays() {
    let _serial = serial();
    let (da, db) = (dir("keep-src"), dir("keep-dst"));
    let a = producer(&da, 50);
    let package = a.lock().unwrap().epochs().package(0).unwrap().to_vec();
    set_test_checkpoints(vec![id_at(&a, 1)]);
    let roots = db.join(epochs::DIR);
    std::fs::create_dir_all(&roots).unwrap();
    std::fs::write(roots.join("0.root"), &package).unwrap();

    let b = open(&db);
    assert!(b.lock().unwrap().epochs().holds(0));
    {
        let one = a.lock().unwrap().best_block_whole(1).unwrap();
        b.lock().unwrap().submit(&one.header, &one.seal, &one.body, now()).unwrap();
    }
    let net_b = Network::new(b.clone(), now);
    let addr = net_b.listen("127.0.0.1:0").unwrap();
    let mut c = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    let (network, genesis) = {
        let n = b.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    c.send(&Msg::Hello { network, genesis, height: 50 }).unwrap();
    c.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
    c.send(&Msg::GetBlock { block: EPOCH_SIGNAL }).unwrap();
    // Any late message makes the node ask the peer it is behind for blocks.
    c.send(&Msg::GetBlock { block: [0x42; 64] }).unwrap();
    c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    loop {
        match c.recv().unwrap() {
            Msg::GetRootBlocks { below, .. } => {
                assert_eq!(below, DEV_LENGTH - 1);
                break;
            }
            _ => continue,
        }
    }
    // Block 2 in digest form that drops nothing: its payment proof stays, so the root only has
    // to attest what is dropped, and it keeps covering the epoch.
    let stored = a.lock().unwrap().best_block_whole(2).unwrap();
    let mut body = vec![0u8; 8];
    body.extend_from_slice(&stored.body);
    let block = WireBlock { header: stored.header.clone(), seal: stored.seal.clone(), body };
    c.send(&Msg::DigestBlocks { blocks: vec![(block, true)], more: false }).unwrap();
    wait_for("block 2 to be taken", || b.lock().unwrap().height() == 2);
    assert!(b.lock().unwrap().epochs().holds(0), "the root stays held");
    assert_eq!(net_b.peers().len(), 1);
    set_test_checkpoints(vec![]);
}
