//! Aggregated payments on a running node: aggregation of suite 2 from height 3 with a TEST
//! DOUBLE root (the prover hashes the statement digest after checking every leaf proof; the
//! verifier recomputes that hash). Configuration, `getpaymentsuites`, template folding, block
//! acceptance, compact relay to a second node, restart, and a node without a root verifier.
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::aggregate::{is_aggregated, RootProofVerifier};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::aggregation::{Leaf, RootProver};
use z0_node::compact::{Partial, RelayBlock};
use z0_node::node::{Incoming, TemplateInfo};
use z0_node::params::{AggregationPins, PaymentSuitePins, PQZK_PARAMS_ID};
use z0_node::store::StoredBlock;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, Digest64, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const ACTIVATION: u64 = 3;
const ROOT_SUITE: u16 = 9;
const KIND: &str = "pa2-d2-pqzk";

struct KindBound;

fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(KIND.as_bytes());
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for KindBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof rejected".into())
    }
}

fn stub_root(digest: &Digest64, count: u32) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"stub-root");
    h.update(digest);
    h.update(count.to_be_bytes());
    h.finalize().to_vec()
}

struct StubRoot;
impl RootProofVerifier for StubRoot {
    fn verify(&self, digest: &Digest64, count: u32, proof: &[u8]) -> Result<(), String> {
        (proof == stub_root(digest, count).as_slice()).then_some(()).ok_or_else(|| "root rejected".into())
    }
}

/// Proves only what holds: every leaf proof verifies against its entry's context.
struct StubProver;
impl RootProver for StubProver {
    fn prove(&self, digest: &Digest64, leaves: &[Leaf<'_>]) -> Result<Vec<u8>, String> {
        for l in leaves {
            KindBound.verify(l.statement, l.proof, &l.entry.context)?;
        }
        Ok(stub_root(digest, leaves.len() as u32))
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-agg-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn pins() -> AggregationPins {
    AggregationPins {
        root_suite: ROOT_SUITE,
        name: "ROOT-TEST".into(),
        kind: "root-test".into(),
        activation_height: ACTIVATION,
        sunset_height: None,
        max_root_proof_bytes: 4096,
        leaves: vec![2],
        keys: "root-test".into(),
        manifest_sha3_512: "cd".repeat(64),
    }
}

fn params(aggregation: Option<AggregationPins>) -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p.payment_window = 2;
    p.payment_suites = vec![PaymentSuitePins {
        suite: 2,
        name: "PA2-TEST".into(),
        kind: KIND.into(),
        protocol_version: None,
        activation_height: 0,
        sunset_height: None,
        keys: "k2".into(),
        manifest_sha3_512: "ab".repeat(64),
        params_id: PQZK_PARAMS_ID.into(),
    }];
    p.aggregation = aggregation;
    p
}

fn open_dir(d: &std::path::Path, p: NetworkParams) -> Result<Node, String> {
    let loader = Arc::new(|_: &PaymentSuitePins| Arc::new(KindBound) as Arc<dyn PaymentProofVerifier>);
    let root = Arc::new(|_: &AggregationPins| Box::new(StubRoot) as Box<dyn RootProofVerifier>);
    Node::open_with_loaders(d, p, loader, root).map(|(n, _)| n).map_err(|e| format!("{e:?}"))
}

fn open(tag: &str, prover: bool) -> Mutex<Node> {
    let mut n = open_dir(&dir(tag), params(Some(pins()))).unwrap();
    if prover {
        n.set_root_prover(Some(Arc::new(StubProver)));
    }
    Mutex::new(n)
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

/// A template once the root of its selection is proved (roots are proved off the node lock:
/// the first template starts the root, a later one carries it).
fn settled_template(node: &Mutex<Node>, time: u64) -> TemplateInfo {
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap();
    let start = Instant::now();
    while node.lock().unwrap().root_proof_pending() {
        assert!(start.elapsed() < Duration::from_secs(20), "root not proved");
        std::thread::sleep(Duration::from_millis(5));
    }
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap()
}

/// Mine the node's own template at height `h`; the block as stored.
fn mine(node: &Mutex<Node>, h: u64) -> (TemplateInfo, StoredBlock) {
    let time = T0 + 60 * h;
    let t = settled_template(node, time);
    let seal = seal_for(&t);
    let stored = StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: Node::encode_body(&t.body) };
    let r = node.lock().unwrap().submit(&stored.header, &stored.seal, &stored.body, time).unwrap();
    assert_eq!(r, Submitted::Extended, "height {h}");
    (t, stored)
}

fn statement(node: &Mutex<Node>, nullifier: u8) -> Vec<u8> {
    let key = WalletKeys::generate().unwrap().recipient_key().public_key().to_vec();
    let n = node.lock().unwrap();
    let c = n.chain().ledger().params().clone();
    let anchor = n.chain().ledger().note_root_at(0).unwrap();
    let commitment = [0xC0 ^ nullifier; 64];
    let ctx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
    PaymentStatement {
        chain_id: c.chain_id,
        protocol_version: c.protocol_version,
        validation_tag: c.validation_tag,
        anchor,
        input_nullifiers: vec![[nullifier; 64]],
        outputs: vec![PaymentOutput { commitment, envelope: z0_crypto::seal(&key, &ctx, &[7u8; 410]).unwrap() }],
        native_fee: z0_core::Amount::from_atomic(5),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap()
}

fn submit(node: &Mutex<Node>, nullifier: u8) -> Result<Value, String> {
    let s = statement(node, nullifier);
    let p = {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        proof_for(&s, &l.expected_context(l.note_root_at(0).unwrap()))
    };
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p), "proof_suite": 2}}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn aggregation_rpc(node: &Mutex<Node>) -> Value {
    rpc::handle(node, &json!({"method": "getpaymentsuites"}))["result"]["aggregation"].clone()
}

#[test]
fn a_node_with_aggregation_rules_needs_a_root_verifier() {
    let loader = Arc::new(|_: &PaymentSuitePins| Arc::new(KindBound) as Arc<dyn PaymentProofVerifier>);
    let e = Node::open_with_suite_loader(&dir("noroot"), params(Some(pins())), loader).map(|_| ()).unwrap_err();
    assert!(format!("{e:?}").contains("verifies no root kind"), "{e:?}");
    // Rules whose leaves are not configured suites, or that do not check, refuse too.
    assert!(open_dir(&dir("badleaf"), params(Some(AggregationPins { leaves: vec![3], ..pins() }))).err().unwrap().contains("leaf suite 3"));
    assert!(open_dir(&dir("badpins"), params(Some(AggregationPins { activation_height: 0, ..pins() }))).is_err());
    assert!(open_dir(&dir("rootid"), params(Some(AggregationPins { root_suite: 2, ..pins() }))).err().unwrap().contains("payment suite id"));
    // Without rules, nothing changes: no root needed, no aggregation object.
    let plain = Mutex::new(open_dir(&dir("none"), params(None)).unwrap());
    assert_eq!(aggregation_rpc(&plain), Value::Null);
}

#[test]
fn main_and_test_take_aggregation_only_from_the_release() {
    assert!(z0_node::profile::rules::AGGREGATION.is_none(), "no aggregation is scheduled in this release");
    let mut p = params(Some(pins()));
    p.profile = Some(z0_node::profile::ProfilePins { name: "main".into(), launch_reserve: String::new(), founders: [String::new(), String::new()], dev_options: vec![] });
    p.network = "z0-main".into();
    assert_eq!(p.aggregation_pins().unwrap(), None, "a genesis file's aggregation is never used on main");
    // Not part of the validation tag; files without it keep their bytes.
    assert_eq!(params(Some(pins())).validation_tag(), params(None).validation_tag());
    assert!(!serde_json::to_string(&params(None)).unwrap().contains("aggregation"));
}

#[test]
fn templates_fold_payments_from_the_activation_height() {
    let node = open("fold", true);
    let a = aggregation_rpc(&node);
    assert_eq!((a["root_suite"].as_u64(), a["leaves"].clone(), a["active_next"].as_bool()), (Some(ROOT_SUITE as u64), json!([2]), Some(false)));
    // Before activation the template carries plain payments.
    submit(&node, 1).unwrap();
    submit(&node, 2).unwrap();
    let (t, _) = mine(&node, 1);
    assert_eq!(t.body.aggregate, None);
    assert_eq!(t.body.payments.iter().filter(|p| p.proof_suite == 2).count(), 2);
    mine(&node, 2);
    assert_eq!(aggregation_rpc(&node)["active_next"], true);
    // One covered payment is not worth a root.
    submit(&node, 3).unwrap();
    let t = settled_template(&node, T0 + 180);
    assert_eq!(t.body.aggregate, None);
    // Three are folded: empty proofs, canonical order, one section; the block is accepted and
    // every input spent.
    submit(&node, 4).unwrap();
    submit(&node, 5).unwrap();
    let (t, stored) = mine(&node, 3);
    let s = t.body.aggregate.clone().expect("a section");
    assert_eq!((s.root_suite, s.count), (ROOT_SUITE, 3));
    let flagged: Vec<_> = t.body.payments.iter().filter(|p| is_aggregated(p.proof_suite)).collect();
    assert_eq!(flagged.len(), 3);
    assert!(flagged.iter().all(|p| p.proof.is_empty()));
    let digests: Vec<[u8; 64]> = flagged.iter().map(|p| Sha3_512::digest(&p.statement).into()).collect();
    assert!(digests.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(z0_ledger::decode_body(&stored.body).unwrap(), t.body);
    // Explorers see the section and which payments it covers.
    let info = |h: u64| rpc::handle(&node, &json!({"method": "getblockinfo", "params": {"height": h}}))["result"].clone();
    let b = info(3);
    assert_eq!(b["aggregate"], json!({"version": 1, "root_suite": ROOT_SUITE, "root_suite_name": "ROOT-TEST", "count": 3, "root_proof_bytes": 64}));
    let pays = b["payments"].as_array().unwrap();
    assert_eq!(pays.iter().filter(|p| p["aggregated"] == true && p["leaf_suite"] == 2 && p["proof_bytes"] == 0).count(), 3);
    assert!(pays.iter().all(|p| p["suite_name"] == "PA2-TEST"));
    let b = info(1);
    assert!(b.get("aggregate").is_none());
    assert!(b["payments"].as_array().unwrap().iter().all(|p| p.get("aggregated").is_none() && p["suite_name"] == "PA2-TEST"));
    let n = node.lock().unwrap();
    for x in 3..=5 {
        assert!(n.chain().ledger().is_spent(&[x; 64]));
    }
}

#[test]
fn a_node_without_a_prover_mines_plain_payments_and_accepts_aggregated_blocks() {
    let producer = open("producer", true);
    let peer = open("peer", false);
    for h in 1..ACTIVATION {
        let (_, b) = mine(&producer, h);
        peer.lock().unwrap().submit(&b.header, &b.seal, &b.body, T0 + 60 * h).unwrap();
    }
    for x in [1, 2] {
        submit(&producer, x).unwrap();
        submit(&peer, x).unwrap();
    }
    let t = peer.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", T0 + 180).unwrap();
    assert_eq!(t.body.aggregate, None, "no prover, plain payments");
    let (t, stored) = mine(&producer, ACTIVATION);
    assert!(t.body.aggregate.is_some());

    // Compact relay: the announcement carries the section and the aggregated payments; the
    // peer rebuilds the same block id and connects it.
    let whole = RelayBlock::from_stored(&stored, |_, _| (vec![], vec![])).unwrap();
    let compact = whole.compact();
    assert!(compact.aggregate.is_some());
    let compact = match z0_node::wire::decode(&z0_node::wire::encode(&z0_node::p2p::Msg::CompactBlock(compact))).unwrap() {
        z0_node::p2p::Msg::CompactBlock(c) => c,
        other => panic!("{other:?}"),
    };
    let p = Partial::decode(compact).unwrap();
    assert!(p.missing().is_empty(), "every payment of the block was aggregated and travels whole");
    let rebuilt = p.complete().expect("same body root");
    assert_eq!(rebuilt.body_bytes(), stored.body);
    let r = peer.lock().unwrap().submit(&rebuilt.header, &rebuilt.seal, &rebuilt.body_bytes(), T0 + 180).unwrap();
    assert_eq!(r, Submitted::Extended);
    assert_eq!(peer.lock().unwrap().chain().ledger().tip_id(), producer.lock().unwrap().chain().ledger().tip_id());
    assert!(peer.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    assert_eq!(rpc::handle(&peer, &json!({"method": "getmempool"}))["result"]["count"], 0, "folded payments leave the peer's pool");
}

#[test]
fn a_restart_replays_aggregated_blocks() {
    let d = dir("restart");
    let mut n = open_dir(&d, params(Some(pins()))).unwrap();
    n.set_root_prover(Some(Arc::new(StubProver)));
    let node = Mutex::new(n);
    for h in 1..ACTIVATION {
        mine(&node, h);
    }
    submit(&node, 1).unwrap();
    submit(&node, 2).unwrap();
    let (t, _) = mine(&node, ACTIVATION);
    assert!(t.body.aggregate.is_some());
    let digest = node.lock().unwrap().chain().ledger().state_digest();
    drop(node);
    assert_eq!(open_dir(&d, params(Some(pins()))).unwrap().chain().ledger().state_digest(), digest);
    // Without the rules the stored aggregated block no longer replays.
    std::fs::write(d.join("network.json"), serde_json::to_vec_pretty(&params(None)).unwrap()).unwrap();
    assert!(open_dir(&d, params(None)).is_err());
}

/// Counts its calls and fails or panics on demand.
struct Counting {
    calls: AtomicUsize,
    mode: u8,
}

impl RootProver for Counting {
    fn prove(&self, digest: &Digest64, leaves: &[Leaf<'_>]) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            1 => Err("no root today".into()),
            2 => panic!("prover bug"),
            3 => Ok(vec![1; 64]),
            _ => StubProver.prove(digest, leaves),
        }
    }
}

fn node_with(tag: &str, mode: u8) -> (Mutex<Node>, Arc<Counting>) {
    let prover = Arc::new(Counting { calls: AtomicUsize::new(0), mode });
    let mut n = open_dir(&dir(tag), params(Some(pins()))).unwrap();
    n.set_root_prover(Some(prover.clone()));
    (Mutex::new(n), prover)
}

#[test]
fn roots_are_proved_once_per_selection_and_tip() {
    let (node, prover) = node_with("cache", 0);
    for h in 1..ACTIVATION {
        mine(&node, h);
    }
    submit(&node, 1).unwrap();
    submit(&node, 2).unwrap();
    for _ in 0..5 {
        assert!(settled_template(&node, T0 + 180).body.aggregate.is_some());
    }
    assert_eq!(prover.calls.load(Ordering::SeqCst), 1, "polling templates reuse the root");
    // Another selection is another root.
    submit(&node, 3).unwrap();
    assert_eq!(settled_template(&node, T0 + 180).body.aggregate.unwrap().count, 3);
    assert_eq!(prover.calls.load(Ordering::SeqCst), 2);
    // The node is never locked while a root is proved: templates answer meanwhile.
    mine(&node, ACTIVATION);
}

#[test]
fn a_failing_or_panicking_prover_leaves_plain_payments_and_a_working_node() {
    for mode in [1, 2] {
        let (node, prover) = node_with(&format!("bad{mode}"), mode);
        for h in 1..ACTIVATION {
            mine(&node, h);
        }
        submit(&node, 1).unwrap();
        submit(&node, 2).unwrap();
        let (t, _) = mine(&node, ACTIVATION);
        assert_eq!(t.body.aggregate, None, "mode {mode}");
        assert_eq!(t.body.payments.iter().filter(|p| p.proof_suite == 2).count(), 2);
        assert_eq!(prover.calls.load(Ordering::SeqCst), 1, "a failed root is not tried again on the same tip");
        assert!(!node.is_poisoned());
        assert!(node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    }
}

/// Counts the roots the node verifies.
struct CountedRoot(Arc<AtomicUsize>);
impl RootProofVerifier for CountedRoot {
    fn verify(&self, digest: &Digest64, count: u32, proof: &[u8]) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        StubRoot.verify(digest, count, proof)
    }
}

fn counted_peer(tag: &str) -> (Mutex<Node>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let loader = Arc::new(|_: &PaymentSuitePins| Arc::new(KindBound) as Arc<dyn PaymentProofVerifier>);
    let root = Arc::new(move |_: &AggregationPins| Box::new(CountedRoot(c.clone())) as Box<dyn RootProofVerifier>);
    let (n, _) = Node::open_with_loaders(&dir(tag), params(Some(pins())), loader, root).map_err(|e| format!("{e:?}")).unwrap();
    (Mutex::new(n), calls)
}

/// A template of `producer` at height `h` sealed, but not submitted to it.
fn sealed(producer: &Mutex<Node>, h: u64) -> StoredBlock {
    let t = settled_template(producer, T0 + 60 * h);
    assert!(t.body.aggregate.is_some());
    StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal_for(&t).to_bytes(), body: Node::encode_body(&t.body) }
}

#[test]
fn a_block_root_is_verified_ahead_without_the_node_lock() {
    let (producer, _) = node_with("ahead-good", 0);
    let (liar, _) = node_with("ahead-bad", 3);
    let (peer, calls) = counted_peer("ahead-peer");
    for h in 1..ACTIVATION {
        let (_, b) = mine(&producer, h);
        for n in [&liar, &peer] {
            n.lock().unwrap().submit(&b.header, &b.seal, &b.body, T0 + 60 * h).unwrap();
        }
    }
    for x in [1, 2] {
        submit(&producer, x).unwrap();
        submit(&liar, x).unwrap();
    }
    let now = T0 + 60 * ACTIVATION;

    // A bad root fails ahead and is not remembered: the ledger verifies it again and refuses.
    let bad = sealed(&liar, ACTIVATION);
    let incoming = Incoming::decode(&bad.header, &bad.seal, &bad.body).unwrap();
    let work = peer.lock().unwrap().block_proofs(&incoming);
    assert!(!work.is_empty());
    work.run(&incoming);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(work.submit(&mut peer.lock().unwrap(), incoming, now).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // A good root verified ahead is taken as verified when the block connects.
    let good = sealed(&producer, ACTIVATION);
    let incoming = Incoming::decode(&good.header, &good.seal, &good.body).unwrap();
    let work = peer.lock().unwrap().block_proofs(&incoming);
    work.run(&incoming);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let (outcome, _) = work.submit(&mut peer.lock().unwrap(), incoming, now).unwrap();
    assert_eq!(outcome, Submitted::Extended);
    assert_eq!(calls.load(Ordering::SeqCst), 3, "the ledger found the root verified");
    let again = Incoming::decode(&good.header, &good.seal, &good.body).unwrap();
    assert!(peer.lock().unwrap().block_proofs(&again).is_empty(), "nothing left to verify");
}

#[test]
fn a_reorganization_gives_the_producer_its_folded_payments_back() {
    let wide = || {
        let mut p = params(Some(pins()));
        p.payment_window = 20;
        p
    };
    let open_wide = |tag: &str, prover: bool| {
        let mut n = open_dir(&dir(tag), wide()).unwrap();
        if prover {
            n.set_root_prover(Some(Arc::new(StubProver)));
        }
        Mutex::new(n)
    };
    let producer = open_wide("reorg-producer", true);
    let rival = open_wide("reorg-rival", false);
    let peer = open_wide("reorg-peer", false);
    for h in 1..ACTIVATION {
        let (_, b) = mine(&producer, h);
        for n in [&rival, &peer] {
            n.lock().unwrap().submit(&b.header, &b.seal, &b.body, T0 + 60 * h).unwrap();
        }
    }
    for x in [1, 2] {
        submit(&producer, x).unwrap();
        submit(&peer, x).unwrap();
    }
    let (t, folded) = mine(&producer, ACTIVATION);
    assert_eq!(t.body.aggregate.map(|a| a.count), Some(2));
    peer.lock().unwrap().submit(&folded.header, &folded.seal, &folded.body, T0 + 60 * ACTIVATION).unwrap();
    assert!(peer.lock().unwrap().mempool().is_empty(), "mined, so out of the peer's pool");

    // A heavier branch without the payments replaces the aggregated block everywhere.
    let branch: Vec<StoredBlock> = (ACTIVATION..ACTIVATION + 2).map(|h| mine(&rival, h).1).collect();
    for n in [&producer, &peer] {
        let outcomes: Vec<Submitted> = branch
            .iter()
            .zip(ACTIVATION..)
            .map(|(b, h)| z0_node::node::submit_block(n, Incoming::decode(&b.header, &b.seal, &b.body).unwrap(), T0 + 60 * h).unwrap())
            .collect();
        assert!(outcomes.contains(&Submitted::Reorganized), "{outcomes:?}");
        assert_eq!(n.lock().unwrap().chain().ledger().tip_id(), rival.lock().unwrap().chain().ledger().tip_id());
        assert!(!n.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    }
    // The producer kept the plain proofs and pools the payments again; the peer, which only
    // saw them folded, does not.
    assert_eq!(producer.lock().unwrap().mempool().len(), 2);
    assert!(peer.lock().unwrap().mempool().is_empty());
    let (t, _) = mine(&producer, ACTIVATION + 2);
    assert_eq!(t.body.aggregate.map(|a| a.count), Some(2));
    assert!(producer.lock().unwrap().chain().ledger().is_spent(&[1; 64]) && producer.lock().unwrap().chain().ledger().is_spent(&[2; 64]));
}
