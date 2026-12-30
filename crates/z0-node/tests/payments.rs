//! z0d payments on suite 1: RPC refusal on a node without a verifier, and the
//! mempool / template / chain path with a TEST DOUBLE verifier that accepts a "proof" only if it
//! equals SHA3-512(statement || ledger-derived context). It is not a proof system; it shows the
//! node hands the verifier exactly the context the ledger will use when connecting the block.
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
use z0_node::{rpc, NetworkParams, Node, NodeError};
use z0_relation::{output_encryption_context, Digest64, TransportContext, PaymentOutput, PaymentStatement, WalletKeys};

const T0: u64 = 1_900_000_000;

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-pay-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

fn mine_template(node: &Mutex<Node>, t: &TemplateInfo, time: u64) -> Submitted {
    let seal = seal_for(t);
    node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

fn template(node: &Mutex<Node>, time: u64) -> TemplateInfo {
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap()
}

fn statement(node: &Mutex<Node>, anchor: Digest64, nullifiers: &[u8], fee: u64) -> Vec<u8> {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
    let c = node.lock().unwrap().chain().ledger().params().clone();
    let commitment = [0xC0 ^ nullifiers[0]; 64];
    let ctx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
    PaymentStatement {
        chain_id: c.chain_id,
        protocol_version: c.protocol_version,
        validation_tag: c.validation_tag,
        anchor,
        input_nullifiers: nullifiers.iter().map(|n| [*n; 64]).collect(),
        outputs: vec![PaymentOutput { commitment, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }],
        native_fee: z0_core::Amount::from_atomic(fee),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap()
}

/// Genesis note root: final (height 0) and inside the anchor window for the first 100 blocks.
fn anchor(node: &Mutex<Node>) -> Digest64 {
    node.lock().unwrap().chain().ledger().note_root_at(0).unwrap()
}

/// A statement plus the test proof bound to the context of the block on top of the tip.
fn payment(node: &Mutex<Node>, nullifiers: &[u8], fee: u64) -> (Vec<u8>, Vec<u8>) {
    let a = anchor(node);
    let s = statement(node, a, nullifiers, fee);
    let p = proof_for(&s, &node.lock().unwrap().chain().ledger().expected_context(a));
    (s, p)
}

fn submit(node: &Mutex<Node>, (s, p): &(Vec<u8>, Vec<u8>)) -> Result<Value, String> {
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(s), "proof_hex": hex::encode(p)}}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn mempool(node: &Mutex<Node>) -> Value {
    rpc::handle(node, &json!({"method": "getmempool"}))["result"].clone()
}

fn open(tag: &str) -> Mutex<Node> {
    Mutex::new(Node::open_with_verifier(&dir(tag), params(), Arc::new(ContextBound)).unwrap().0)
}

#[test]
fn node_without_verifier_refuses_payments() {
    let node = Mutex::new(Node::open_with(&dir("off"), params()).unwrap().0);
    assert!(!node.lock().unwrap().payments_enabled());
    let p = payment(&node, &[1], 3);
    assert_eq!(submit(&node, &p).unwrap_err(), "refused: payments are not enabled on this node");
    assert_eq!(mempool(&node)["count"], 0);
    assert_eq!(rpc::handle(&node, &json!({"method": "getinfo"}))["result"]["payments"], false);
}

#[test]
fn openvm_payment_pins_refuse_to_start() {
    use z0_node::params::PaymentPins;
    let mut p = params();
    p.payments = Some(PaymentPins { vk_path: "app.vk".into(), vk_sha3_512: "00".repeat(64), exe_commit: "0x00".into() });
    match Node::open_with(&dir("nofeature"), p) {
        Err(NodeError::Params(e)) => assert!(e.contains("no longer supports"), "{e}"),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("must refuse to start"),
    }
    let pins = || PaymentPins { vk_path: "app.vk".into(), vk_sha3_512: "00".repeat(64), exe_commit: "0x00".into() };
    let mut p = params();
    p.staking_proofs = Some(z0_node::stake_verifier::StakingProofPins { bond: pins(), stake: pins() });
    match Node::open_with(&dir("nostake"), p) {
        Err(NodeError::Params(e)) => assert!(e.contains("`staking_proofs`") && e.contains("no longer supports"), "{e}"),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("must refuse to start"),
    }
}

#[test]
fn admitted_payment_is_mined_and_spent() {
    let node = open("mined");
    let p = payment(&node, &[1, 2], 5);
    let r = submit(&node, &p).unwrap();
    assert_eq!(r["reference_height"], 0);
    assert_eq!(r["valid_until_height"], 241, "dev payment window 240");
    let pool = mempool(&node);
    assert_eq!(pool["count"], 1);
    assert_eq!(pool["ids"][0], r["id"]);
    assert_eq!(pool["bytes"], (p.0.len() + p.1.len()) as u64);
    let status = |id: &Value| rpc::handle(&node, &json!({"method": "gettxstatus", "params": {"id": id}}))["result"].clone();
    assert_eq!(status(&r["id"]), json!({"found": false, "kind": "payment", "in_mempool": true, "reference_height": 0}));

    let t = template(&node, T0 + 60);
    assert_eq!(t.body.payments.len(), 1);
    assert_eq!(mine_template(&node, &t, T0 + 60), Submitted::Extended);
    let s = status(&r["id"]);
    assert_eq!((s["found"].as_bool(), s["kind"].as_str(), s["height"].as_u64(), s["in_mempool"].as_bool()), (Some(true), Some("payment"), Some(1), Some(false)));
    assert_eq!(s["confirmations"], 1);
    let b = rpc::handle(&node, &json!({"method": "getblockinfo", "params": {"height": 1}}))["result"].clone();
    assert_eq!(s["block_id"], b["id"]);
    assert_eq!(b["payments"][0]["id"], r["id"]);
    assert_eq!(b["payments"][0]["proof_suite"], z0_ledger::DEFAULT_PROOF_SUITE);
    let n = node.lock().unwrap();
    assert!(n.chain().ledger().is_spent(&[1; 64]) && n.chain().ledger().is_spent(&[2; 64]));
    assert_eq!(n.chain().ledger().total_fees(), 5);
    assert!(n.mempool().is_empty());
    drop(n);
    // Same nullifier again, proven against the new tip: spent.
    assert_eq!(submit(&node, &payment(&node, &[2], 5)).unwrap_err(), "refused: nullifier already spent");
}

/// A node that rebuilds its explorer index from the block records on disk, where the
/// statements index keeps the payments without their proofs, still finds a mined payment
/// by its id.
#[test]
fn reopened_node_finds_a_mined_payment_by_id() {
    let d = dir("reopened");
    let node = Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(ContextBound)).unwrap().0);
    let p = payment(&node, &[3, 4], 5);
    let id = submit(&node, &p).unwrap()["id"].clone();
    let t = template(&node, T0 + 60);
    assert_eq!(mine_template(&node, &t, T0 + 60), Submitted::Extended);
    let status = |node: &Mutex<Node>| rpc::handle(node, &json!({"method": "gettxstatus", "params": {"id": id}}))["result"].clone();
    let before = status(&node);
    assert_eq!((before["found"].as_bool(), before["height"].as_u64()), (Some(true), Some(1)));
    // The statements index has the block now, without proofs.
    rpc::handle(&node, &json!({"method": "getblocksummary", "params": {"from": 1, "count": 1}}));
    drop(node);
    let node = Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(ContextBound)).unwrap().0);
    let after = status(&node);
    assert_eq!(after["found"], true, "{after}");
    assert_eq!(after["height"], 1);
    assert_eq!(after["block_id"], before["block_id"]);
    let b = rpc::handle(&node, &json!({"method": "getblockinfo", "params": {"height": 1}}))["result"].clone();
    assert_eq!(b["payments"][0]["id"], id);
}

#[test]
fn refusal_paths() {
    let node = open("refuse");
    let bad = |r: Result<Value, String>| r.unwrap_err();
    // Hex.
    let r = rpc::handle(&node, &json!({"method": "submitpayment", "params": {"statement_hex": "zz", "proof_hex": ""}}));
    assert_eq!(r["error"], "statement_hex: bad hex");
    // Not canonical / not decodable.
    let (mut s, p) = payment(&node, &[1], 3);
    s.push(0);
    assert!(bad(submit(&node, &(s, p))).starts_with("refused: statement"));
    // Anchor not eligible.
    let s = statement(&node, [9; 64], &[1], 3);
    assert_eq!(bad(submit(&node, &(s, vec![1]))), "refused: anchor not eligible for this reference height at the tip");
    // Wrong chain: a statement for another chain id.
    let (s, p) = payment(&node, &[1], 3);
    let mut st = PaymentStatement::from_bytes(&s).unwrap();
    st.chain_id = [0x77; 32];
    assert!(bad(submit(&node, &(st.canonical_bytes().unwrap(), p.clone()))).contains("not for this chain"));
    // Repeated nullifier inside one statement.
    assert_eq!(bad(submit(&node, &payment(&node, &[4, 4], 3))), "refused: nullifier repeated in statement");
    // Proof not bound to the ledger's context (e.g. proven for another parent height).
    let mut wrong = p.clone();
    wrong[0] ^= 1;
    assert!(bad(submit(&node, &(s.clone(), wrong))).starts_with("refused: proof rejected"));
    assert_eq!(mempool(&node)["count"], 0);
    // Admit, then duplicate and a conflicting spend of the same nullifier.
    submit(&node, &(s.clone(), p.clone())).unwrap();
    assert_eq!(bad(submit(&node, &(s, p))), "refused: payment already in the mempool");
    assert_eq!(bad(submit(&node, &payment(&node, &[1], 9))), "refused: nullifier already spent by a pending payment");
    assert_eq!(mempool(&node)["count"], 1);
}

/// A mined template for the tip WITHOUT the mempool's payments (another miner's block).
fn empty_template(node: &Mutex<Node>, time: u64) -> TemplateInfo {
    let mut t = template(node, time);
    t.body.payments.clear();
    let n = node.lock().unwrap();
    let tip = n.chain().ledger().tip_id();
    // Fees go to the miner: without the payments, the miner note is the plain share again.
    let p = n.params();
    let rule = z0_ledger::issuance::SplitIssuance {
        chain_id: p.chain().chain_id,
        protocol_version: p.chain().protocol_version,
        development_capability: p.development_capability_bytes().unwrap(),
    };
    let budget = n.chain().ledger().next_block_budget().unwrap();
    let (outs, opens) = rule
        .rewards_for_budget(t.height, &budget, &n.payout_capability("miner").unwrap(), &tip)
        .unwrap();
    t.body.reward_outputs = outs;
    t.body.reward_openings = opens;
    let index = n.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
    t.header = n.chain().template(&tip, index, &t.body, time).unwrap();
    t.body.header_commitment = t.header.commitment();
    t.commitment = t.header.aux_hash();
    t
}

fn open_with(tag: &str, p: NetworkParams) -> Mutex<Node> {
    Mutex::new(Node::open_with_verifier(&dir(tag), p, Arc::new(ContextBound)).unwrap().0)
}

#[test]
fn payments_survive_new_tips_inside_the_window_and_expire_after() {
    const W: u64 = 3;
    let mut p = params();
    p.payment_window = W;
    let node = open_with("window", p);
    let r = submit(&node, &payment(&node, &[1], 3)).unwrap();
    assert_eq!((r["reference_height"].as_u64(), r["valid_until_height"].as_u64()), (Some(0), Some(W + 1)));
    // Other miners' blocks: the payment stays admitted while parent - 0 <= W.
    for h in 1..=W {
        assert_eq!(mine_template(&node, &empty_template(&node, T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
        assert_eq!(mempool(&node)["count"], 1, "still valid at parent {h}");
        assert_eq!(mempool(&node)["entries"][0]["reference_height"], 0);
    }
    // Parent W + 1: expired, dropped, not in templates.
    let t = W + 1;
    assert_eq!(mine_template(&node, &empty_template(&node, T0 + 60 * t), T0 + 60 * t), Submitted::Extended);
    assert_eq!(mempool(&node)["count"], 0);
    assert!(template(&node, T0 + 60 * (t + 1)).body.payments.is_empty());
    // The same statement proven at the old reference is refused now; re-proven at the tip it is fine.
    let (s, proof_at_0) = payment(&node, &[1], 3);
    let _ = proof_at_0;
    let r = rpc::handle(&node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": "00", "reference_height": 0}}));
    assert!(r["error"].as_str().unwrap().contains("payment window"), "{r}");
    submit(&node, &payment(&node, &[1], 3)).unwrap();
}

#[test]
fn payment_proven_at_an_older_tip_is_mined_later() {
    let node = open("later");
    let r = submit(&node, &payment(&node, &[1], 3)).unwrap();
    assert_eq!(r["reference_height"], 0);
    for h in 1..=5 {
        mine_template(&node, &empty_template(&node, T0 + 60 * h), T0 + 60 * h);
    }
    // A second payment proven at tip 5, submitted with an explicit reference height.
    let (s, p) = payment(&node, &[2], 7);
    let req = json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p), "reference_height": 5}});
    assert_eq!(rpc::handle(&node, &req)["result"]["reference_height"], 5);
    // A proof for reference 5 claimed at reference 4 (another origin snapshot / height): refused.
    let (s, p) = payment(&node, &[3], 7);
    let req = json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p), "reference_height": 4}});
    assert!(rpc::handle(&node, &req)["error"].as_str().unwrap().starts_with("refused: proof rejected"));
    let t = template(&node, T0 + 360);
    assert_eq!(t.body.payments.iter().map(|p| p.reference_height).collect::<Vec<_>>(), vec![5, 0]);
    assert_eq!(mine_template(&node, &t, T0 + 360), Submitted::Extended);
    let n = node.lock().unwrap();
    assert!(n.chain().ledger().is_spent(&[1; 64]) && n.chain().ledger().is_spent(&[2; 64]));
    assert!(n.mempool().is_empty());
}

#[test]
fn depth_finalizes_nothing_and_deep_forks_are_taken_by_header() {
    let mut p = params();
    p.finality_depth = Some(2);
    let d = dir("finality");
    let node = Mutex::new(Node::open_with_verifier(&d, p.clone(), Arc::new(ContextBound)).unwrap().0);
    let side = template(&node, T0 + 61); // a competing child of genesis, mined later
    for h in 1..=5 {
        mine_template(&node, &template(&node, T0 + 60 * h), T0 + 60 * h);
        assert_eq!(node.lock().unwrap().finalized_height(), 0, "no stake checkpoint, nothing final");
        assert_eq!(node.lock().unwrap().depth_hint_height(), Some(h.saturating_sub(2)));
    }
    assert_eq!(rpc::handle(&node, &json!({"method": "getinfo"}))["result"]["finalized_height"], 0);
    // A fork five blocks below the tip is not refused for its depth. It is lighter, so the
    // tip stays; the node keeps its header and no body.
    let seal = seal_for(&side);
    let r = node.lock().unwrap().submit(&side.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&side.body), T0 + 400);
    assert!(matches!(r, Ok(Submitted::SideBranch)), "{r:?}");
    assert_eq!(node.lock().unwrap().chain().detached_len(), 1);
    // Restart: the detached block was not stored; the replay ends on the same tip.
    let tip = node.lock().unwrap().chain().ledger().tip_id();
    drop(node);
    let (n, report) = Node::open_with_verifier(&d, p, Arc::new(ContextBound)).unwrap();
    assert_eq!((report.replayed, n.finalized_height(), n.chain().ledger().tip_id()), (5, 0, tip));
}

#[test]
fn a_heavier_chain_is_followed_below_the_depth_hint() {
    use z0_node::p2p::Network;
    let mut p = params();
    p.finality_depth = Some(2);
    let a = Arc::new(open_with("deep-a", p.clone()));
    let b = Arc::new(open_with("deep-b", p));
    // A: 4 blocks, depth hint 2, nothing final. B: an independent, heavier 7-block chain from
    // genesis. A locked at depth would refuse it for good; A follows it.
    for h in 1..=4 {
        mine_template(&a, &template(&a, T0 + 60 * h), T0 + 60 * h);
    }
    for h in 1..=7 {
        let t = b.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "other-miner", T0 + 60 * h).unwrap();
        mine_template(&b, &t, T0 + 60 * h);
    }
    let a_tip = a.lock().unwrap().chain().ledger().tip_id();
    let net_a = Network::new(a.clone(), test_now);
    let net_b = Network::new(b.clone(), test_now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    // A asks B for blocks (B is higher) and reorganizes four blocks deep.
    let tip = |n: &Arc<Mutex<Node>>| n.lock().unwrap().chain().ledger().tip_id();
    let wait = |what: &str, height: u64| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while a.lock().unwrap().height() != height || tip(&a) != tip(&b) {
            assert!(std::time::Instant::now() < deadline, "timeout: {what}");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    wait("A moves to B's chain", 7);
    assert_ne!(tip(&a), a_tip);
    let stats = a.lock().unwrap().reorg_stats();
    assert_eq!((stats.deep_count, stats.deepest, a.lock().unwrap().finalized_height()), (1, 4, 0));
    // B keeps extending and relaying: A follows.
    let t = b.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "other-miner", T0 + 480).unwrap();
    mine_template(&b, &t, T0 + 480);
    let stored = b.lock().unwrap().best_block_at(8).unwrap().1.clone();
    net_b.relay(&stored, None);
    wait("A takes the next block", 8);
    assert_eq!((net_a.peer_count(), net_b.peer_count()), (1, 1));
}

#[test]
fn reorg_drops_payments_and_replay_reproduces_the_state() {
    let d = dir("reorg");
    let node = Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(ContextBound)).unwrap().0);
    // Two competing children of genesis: A (with a payment) and B; then B2 on B wins.
    let side = template(&node, T0 + 61);
    submit(&node, &payment(&node, &[1], 3)).unwrap();
    let a = template(&node, T0 + 60);
    assert_eq!(a.body.payments.len(), 1);
    assert_eq!(mine_template(&node, &a, T0 + 60), Submitted::Extended);
    assert!(node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    // A payment bound to A's tip is pending when the reorg happens.
    submit(&node, &payment(&node, &[2], 3)).unwrap();
    // Equal weight: the block with the smaller id becomes the tip. B2 decides either way.
    let side_first = z0_ledger::block_id(&side.header.parent, side.height, &side.body) < node.lock().unwrap().chain().ledger().tip_id();
    assert_eq!(mine_template(&node, &side, T0 + 61), if side_first { Submitted::Reorganized } else { Submitted::SideBranch });
    // Build B2 on the side block by hand: template() always extends the tip.
    let b2 = {
        let n = node.lock().unwrap();
        let side_id = z0_ledger::block_id(&side.header.parent, side.height, &side.body);
        let index = n.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
        let mut body = z0_ledger::BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        let (outs, opens) = z0_ledger::issuance::SplitIssuance {
            chain_id: n.params().chain().chain_id,
            protocol_version: n.params().chain().protocol_version,
            development_capability: n.params().development_capability_bytes().unwrap(),
        }
        .rewards_for(2, n.chain().ledger().issued_at(1).unwrap(), &n.payout_capability("miner").unwrap(), &side_id)
        .unwrap();
        body.reward_outputs = outs;
        body.reward_openings = opens;
        let header = n.chain().template(&side_id, index, &body, T0 + 180).unwrap();
        body.header_commitment = header.commitment();
        let commitment = header.aux_hash();
        let target_be = header.target_value().to_be_bytes().unwrap();
        TemplateInfo { family: ProofFamily::Sha256dAuxPow, height: 2, header, body, stake: vec![], commitment, target_be, relay: vec![], declared: vec![], skipped: vec![] }
    };
    assert_eq!(mine_template(&node, &b2, T0 + 180), if side_first { Submitted::Extended } else { Submitted::Reorganized });
    let n = node.lock().unwrap();
    // Payment 1 was only on A: unspent again; pending payment 2 was bound to A: dropped.
    assert!(!n.chain().ledger().is_spent(&[1; 64]));
    assert!(n.mempool().is_empty());
    let digest = n.chain().ledger().state_digest();
    drop(n);
    drop(node);
    // Restart: every stored block (including A with its payment) replays; stored proofs were
    // verified before they were written.
    let (node, report) = Node::open_with_verifier(&d, params(), Arc::new(ContextBound)).unwrap();
    assert_eq!(report.replayed, 3);
    assert_eq!(node.chain().ledger().state_digest(), digest);
}

#[test]
fn reorg_returns_payments_the_new_chain_still_allows() {
    // Y mines A with payments 1 and 3. X spends 3 another way in B, then builds B2 on it.
    let x = open("return-x");
    let y = open("return-y");
    submit(&y, &payment(&y, &[1], 3)).unwrap();
    submit(&y, &payment(&y, &[3], 3)).unwrap();
    let a = template(&y, T0 + 60);
    assert_eq!(a.body.payments.len(), 2);
    assert_eq!(mine_template(&y, &a, T0 + 60), Submitted::Extended);
    submit(&x, &payment(&x, &[3], 9)).unwrap();
    for h in 1..=2 {
        assert_eq!(mine_template(&x, &template(&x, T0 + 60 * h + 1), T0 + 60 * h + 1), Submitted::Extended);
    }
    for h in 1..=2 {
        let b = x.lock().unwrap().best_block_at(h).unwrap().1;
        let block = z0_node::node::Incoming::decode(&b.header, &b.seal, &b.body).unwrap();
        z0_node::node::submit_block(&y, block, test_now()).unwrap();
    }
    let n = y.lock().unwrap();
    assert_eq!(n.chain().ledger().tip_id(), x.lock().unwrap().chain().ledger().tip_id());
    // Payment 1 is pending again, checked against the new tip; payment 3 is spent by B.
    assert_eq!(n.mempool().len(), 1);
    assert!(n.mempool().spends(&[1; 64]) && !n.chain().ledger().is_spent(&[1; 64]));
    assert!(!n.mempool().spends(&[3; 64]) && n.chain().ledger().is_spent(&[3; 64]));
    drop(n);
    // It is mined on the new chain like any other.
    let t = template(&y, T0 + 240);
    assert_eq!(t.body.payments.len(), 1);
    assert_eq!(mine_template(&y, &t, T0 + 240), Submitted::Extended);
    assert!(y.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
}

/// Peers' local clock for the relay test (the test chain's times are in the future).
fn test_now() -> u64 {
    T0 + 10_000
}

#[test]
fn payments_relay_to_peers_and_the_mined_block_clears_both_pools() {
    use z0_node::p2p::Network;
    let open_shared = |tag: &str| {
        let n = Arc::new(open(tag));
        let net = Network::new(n.clone(), test_now);
        (n, net)
    };
    let (a, net_a) = open_shared("relay-a");
    let (b, net_b) = open_shared("relay-b");
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    let wait = |what: &str, cond: &dyn Fn() -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "timeout waiting for {what}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };
    wait("peers", &|| net_a.peer_count() == 1 && net_b.peer_count() == 1);
    let (s, p) = payment(&a, &[1], 3);
    let req = json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p)}});
    assert!(rpc::handle_with(&a, &req, Some(&net_a)).get("result").is_some());
    wait("B admits the relayed payment", &|| b.lock().unwrap().mempool().len() == 1);
    // B mines it and relays the block; A connects it and both pools are empty.
    let t = template(&b, T0 + 60);
    assert_eq!(t.body.payments.len(), 1);
    assert_eq!(mine_template(&b, &t, T0 + 60), Submitted::Extended);
    let stored = b.lock().unwrap().best_block_at(1).unwrap().1.clone();
    net_b.relay(&stored, None);
    wait("A connects B's block", &|| a.lock().unwrap().height() == 1);
    assert!(a.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
    assert!(a.lock().unwrap().mempool().is_empty() && b.lock().unwrap().mempool().is_empty());
}

fn wait_until(what: &str, cond: &dyn Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn dandelion(fluff_probability: f64, embargo_secs: u64) -> z0_node::dandelion::DandelionParams {
    z0_node::dandelion::DandelionParams {
        enabled: true,
        epoch: std::time::Duration::from_secs(600),
        fluff_probability,
        embargo_base: std::time::Duration::from_secs(embargo_secs),
        embargo_mean_extra: std::time::Duration::ZERO,
    }
}

fn submit_via(node: &Mutex<Node>, net: &z0_node::p2p::Network, (s, p): &(Vec<u8>, Vec<u8>)) -> [u8; 64] {
    let req = json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(s), "proof_hex": hex::encode(p)}});
    let r = rpc::handle_with(node, &req, Some(net));
    hex::decode(r["result"]["id"].as_str().expect("admitted")).unwrap().try_into().unwrap()
}

/// Dandelion stem, embargo and fluff: A's only outbound peer is a "black hole" H that takes stem
/// payments and never relays them; C is connected to A inbound. A's own payment goes ONLY to H
/// (as a stem message), stays out of A's templates, and C does not see it, until A's embargo
/// timer fires: then A fluffs it, C admits it and A's template includes it.
#[test]
fn dandelion_stem_goes_to_one_outbound_peer_and_the_embargo_fluffs_it() {
    use z0_node::p2p::{Msg, Network, PeerConn};
    use z0_node::transport::Identity;
    let a = Arc::new(open("dand-a"));
    let net_a = Network::new(a.clone(), test_now);
    net_a.set_dandelion(dandelion(0.0, 2));
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    let c = Arc::new(open("dand-c"));
    let net_c = Network::new(c.clone(), test_now);
    net_c.connect(addr_a).unwrap();
    // The black hole.
    let hole = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_h = hole.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Msg>>> = Arc::default();
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        let mut conn = PeerConn::accept(&hole, &Identity::generate().unwrap()).unwrap();
        while let Ok(m) = conn.recv() {
            seen2.lock().unwrap().push(m);
        }
    });
    net_a.connect(addr_h).unwrap();
    wait_until("A has 2 peers", &|| net_a.peer_count() == 2 && net_c.peer_count() == 1);

    let id = submit_via(&a, &net_a, &payment(&a, &[1], 3));
    assert!(net_a.is_embargoed(&id));
    assert!(a.lock().unwrap().mempool().is_embargoed(&id));
    assert!(template(&a, T0 + 60).body.payments.is_empty(), "an embargoed payment is not mined by a stem node");
    let stems = |v: &Vec<Msg>| v.iter().filter(|m| matches!(m, Msg::NewStemPayment { .. })).count();
    let fluffs = |v: &Vec<Msg>| v.iter().filter(|m| matches!(m, Msg::NewPayment { .. })).count();
    wait_until("H gets the stem payment", &|| stems(&seen.lock().unwrap()) == 1);
    std::thread::sleep(std::time::Duration::from_millis(800));
    assert!(c.lock().unwrap().mempool().is_empty(), "the inbound peer does not see a stem payment");
    assert_eq!(fluffs(&seen.lock().unwrap()), 0);

    // H withholds it: A's embargo (2 s) fires and A fluffs it to everyone.
    wait_until("C admits the fluffed payment", &|| c.lock().unwrap().mempool().len() == 1);
    wait_until("H also gets the fluff", &|| fluffs(&seen.lock().unwrap()) == 1);
    assert!(!net_a.is_embargoed(&id));
    assert_eq!(template(&a, T0 + 60).body.payments.len(), 1, "after the fluff it is minable");
    assert!(!c.lock().unwrap().mempool().is_embargoed(&id));
}

/// A stem along a line A -> B -> C (each dials the next; fluff probability 0 on A and B, 1 on C):
/// A and B forward it as a stem, C ends the stem and broadcasts it, so D (connected to C) gets it
/// as a fluff. A and B still hold it embargoed (they never saw the fluff), C does not.
#[test]
fn dandelion_stem_is_forwarded_hop_by_hop_and_a_fluff_node_broadcasts() {
    use z0_node::p2p::Network;
    let mk = |tag: &str, fluff: f64| {
        let n = Arc::new(open(tag));
        let net = Network::new(n.clone(), test_now);
        net.set_dandelion(dandelion(fluff, 60));
        (n, net)
    };
    let (a, net_a) = mk("line-a", 0.0);
    let (b, net_b) = mk("line-b", 0.0);
    let (c, net_c) = mk("line-c", 1.0);
    let (d, net_d) = mk("line-d", 0.0);
    let addr_b = net_b.listen("127.0.0.1:0").unwrap();
    let addr_c = net_c.listen("127.0.0.1:0").unwrap();
    net_a.connect(addr_b).unwrap();
    net_b.connect(addr_c).unwrap();
    net_d.connect(addr_c).unwrap();
    wait_until("line connected", &|| net_b.peer_count() == 2 && net_c.peer_count() == 2);

    let id = submit_via(&a, &net_a, &payment(&a, &[1], 3));
    wait_until("D gets the fluff from C", &|| d.lock().unwrap().mempool().len() == 1);
    assert!(b.lock().unwrap().mempool().contains(&id) && c.lock().unwrap().mempool().contains(&id));
    assert!(net_a.is_embargoed(&id) && net_b.is_embargoed(&id), "stem nodes wait for their embargo");
    assert!(!net_c.is_embargoed(&id) && !net_d.is_embargoed(&id));
    assert!(b.lock().unwrap().mempool().is_embargoed(&id));
    assert!(!c.lock().unwrap().mempool().is_embargoed(&id));
    assert_eq!(template(&c, T0 + 60).body.payments.len(), 1, "the fluff node may mine it");
    assert!(template(&b, T0 + 60).body.payments.is_empty());
}

/// Dandelion off: the old behaviour, every payment is broadcast at once.
#[test]
fn dandelion_disabled_broadcasts_at_once() {
    use z0_node::p2p::Network;
    let a = Arc::new(open("doff-a"));
    let net_a = Network::new(a.clone(), test_now);
    net_a.set_dandelion(z0_node::dandelion::DandelionParams { enabled: false, ..Default::default() });
    let b = Arc::new(open("doff-b"));
    let net_b = Network::new(b.clone(), test_now);
    let addr_b = net_b.listen("127.0.0.1:0").unwrap();
    net_a.connect(addr_b).unwrap();
    wait_until("peers", &|| net_b.peer_count() == 1);
    let id = submit_via(&a, &net_a, &payment(&a, &[1], 3));
    assert!(!net_a.is_embargoed(&id));
    wait_until("B admits it", &|| b.lock().unwrap().mempool().len() == 1);
    assert!(!b.lock().unwrap().mempool().is_embargoed(&id));
}

fn params_v3() -> NetworkParams {
    let mut p = params();
    p.network = "z0-dev-v3".into();
    p.note_version = Some(3);
    p.registry = Some(z0_node::params::RegistryPins { activation_height: 0, burn: 1_000, max_per_block: 2 });
    // The development capability has the network's note version.
    p.with_dev_development()
}

/// A version 3 dev network: a burn output and an address registration go through the mempool
/// and a block, and the RPC reports them. The fee part burned for the registration does not
/// reach the miner.
#[test]
fn burns_and_registrations_on_a_version_3_network() {
    use z0_relation::{AttachmentEntry, BurnOpening, PaymentAttachment, RecipientCapability};
    let node = Mutex::new(Node::open_with_verifier(&dir("v3"), params_v3(), Arc::new(ContextBound)).unwrap().0);
    let c = node.lock().unwrap().chain().ledger().params().clone();
    let call = |method: &str, params: Value| {
        let r = rpc::handle(&node, &json!({"method": method, "params": params}));
        assert!(r.get("error").is_none(), "{method}: {r}");
        r["result"].clone()
    };
    // A payment spending `nullifier` whose first output is `output` (if given), with this attachment.
    let attached = |nullifier: u8, fee: u64, output: Option<Digest64>, attachment: Option<Vec<u8>>| {
        let a = anchor(&node);
        let mut st = PaymentStatement::from_bytes(&statement(&node, a, &[nullifier], fee)).unwrap();
        if let Some(o) = output {
            st.outputs[0].commitment = o;
        }
        st.attachment = attachment;
        let s = st.canonical_bytes().unwrap();
        let p = proof_for(&s, &node.lock().unwrap().chain().ledger().expected_context(a));
        (s, p)
    };
    let entries = |e: Vec<AttachmentEntry>| Some(PaymentAttachment::new(c.chain_id, e).unwrap().to_bytes());

    // Before anything is burned.
    let before = call("getburns", json!({}));
    assert_eq!((before["supported"].as_bool(), before["burned"].as_u64(), before["count"].as_u64()), (Some(true), Some(0), Some(0)));
    let burn_address = before["burn_address"].as_str().unwrap().to_string();
    assert_eq!(z0_address::decode(&burn_address, c.chain_id).unwrap(), z0_relation::burn_capability(c.chain_id).to_bytes());

    // This chain takes statements with the attachment field only.
    assert!(submit(&node, &payment(&node, &[1], 3)).unwrap_err().contains("attachment refused"));

    let burn = BurnOpening { output_index: 0, amount: 700, serial: [1; 32], blinding: [2; 32] };
    let burn_note = burn.commitment(c.chain_id, c.protocol_version).unwrap();
    // The address registered here is the miner's payout address, so later blocks name the miner
    // by handle.
    let cap = RecipientCapability::from_bytes(&node.lock().unwrap().payout_capability("miner").unwrap(), c.chain_id).unwrap();
    let handle = cap.registry_handle();

    // Refused: an opening for another amount, and a registration whose burn the fee does not cover.
    let wrong = attached(1, 5, Some(burn_note), entries(vec![AttachmentEntry::Burn(BurnOpening { amount: 701, ..burn })]));
    assert!(submit(&node, &wrong).unwrap_err().contains("BurnMismatch"));
    let cheap = attached(2, 999, None, entries(vec![AttachmentEntry::Registration(cap.clone())]));
    assert!(submit(&node, &cheap).unwrap_err().contains("BurnNotCovered"));

    // Admitted: a burn, a registration; a second registration of the same handle waits for neither.
    let burning = submit(&node, &attached(1, 5, Some(burn_note), entries(vec![AttachmentEntry::Burn(burn)]))).unwrap();
    let registering = submit(&node, &attached(2, 1_004, None, entries(vec![AttachmentEntry::Registration(cap.clone())]))).unwrap();
    let again = attached(3, 2_000, None, entries(vec![AttachmentEntry::Registration(cap.clone())]));
    assert_eq!(submit(&node, &again).unwrap_err(), "refused: a payment in the mempool registers the same address");
    assert_eq!(mempool(&node)["count"], 2);

    let issued_before = call("getsupply", json!({}))["issued"].as_u64().unwrap();
    let t = template(&node, T0 + 60);
    assert_eq!(t.body.payments.len(), 2);
    // Compact reward openings: the development one is implied (75 bytes); the miner is not
    // registered yet, so its opening is the full one.
    let full_len = z0_ledger::issuance::RewardOpening::from_bytes(&t.body.reward_openings[0]).unwrap().to_bytes().len();
    assert_eq!(t.body.reward_openings[1].len(), z0_ledger::issuance::IMPLIED_REWARD_OPENING_BYTES);
    assert_eq!(mine_template(&node, &t, T0 + 60), Submitted::Extended);
    assert_eq!(mempool(&node)["count"], 0);
    // The next block names the registered miner by handle (106 bytes), and RPC serves the full
    // openings of both blocks.
    let t2 = template(&node, T0 + 120);
    assert_eq!(t2.body.reward_openings.iter().map(Vec::len).collect::<Vec<_>>(), vec![z0_ledger::issuance::HANDLE_REWARD_OPENING_BYTES, z0_ledger::issuance::IMPLIED_REWARD_OPENING_BYTES]);
    assert_eq!(mine_template(&node, &t2, T0 + 120), Submitted::Extended);
    let blocks = call("getblocks", json!({"from": 1, "count": 2}));
    for b in blocks["blocks"].as_array().unwrap() {
        let served: Vec<usize> = b["reward_openings"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().len() / 2).collect();
        assert_eq!(served, vec![full_len, full_len], "{b}");
    }

    // Supply: 700 (the output) and 1,000 (the registration) left circulation.
    let supply = call("getsupply", json!({}));
    let issued = supply["issued"].as_u64().unwrap();
    assert!(issued > issued_before);
    assert_eq!((supply["burned"].as_u64(), supply["circulating"].as_u64()), (Some(1_700), Some(issued - 1_700)));
    assert_eq!(supply["burn_address"], burn_address);
    // The miner got the fees less the registration burn: 5 + (1,004 - 1,000).
    assert_eq!(node.lock().unwrap().chain().ledger().total_fees(), 9);

    // The burn list: both kinds, newest first, and its totals are the supply's.
    let burns = call("getburns", json!({}));
    assert_eq!((burns["burned"].as_u64(), burns["outputs"].as_u64(), burns["registrations"].as_u64(), burns["count"].as_u64()), (Some(1_700), Some(700), Some(1_000), Some(2)));
    let list = burns["burns"].as_array().unwrap();
    assert_eq!(list.iter().map(|b| b["amount"].as_u64().unwrap()).sum::<u64>(), 1_700);
    let of = |kind: &str| list.iter().find(|b| b["kind"] == kind).unwrap();
    assert_eq!((of("output")["payment_id"].clone(), of("output")["amount"].as_u64(), of("output")["height"].as_u64()), (burning["id"].clone(), Some(700), Some(1)));
    assert_eq!((of("registration")["payment_id"].clone(), of("registration")["amount"].as_u64()), (registering["id"].clone(), Some(1_000)));
    assert_eq!(call("getburns", json!({"from": 1, "count": 5}))["burns"].as_array().unwrap().len(), 1);

    // The registry: by handle, by short address (with a subaddress tag), by bucket.
    let by_handle = call("resolveaddress", json!({"handle": hex::encode(handle)}));
    assert_eq!((by_handle["found"].as_bool(), by_handle["capability"].as_str(), by_handle["height"].as_u64(), by_handle["index"].as_u64()), (Some(true), Some(hex::encode(cap.to_bytes()).as_str()), Some(1), Some(0)));
    assert_eq!(z0_address::decode(by_handle["address"].as_str().unwrap(), c.chain_id).unwrap(), cap.to_bytes());
    let short = z0_address::short::ShortAddress::of_capability(&c.chain_id, &cap.to_bytes()).with_tag([1, 2, 3, 4]).encode(&c.chain_id);
    let by_address = call("resolveaddress", json!({"address": short}));
    assert_eq!((by_address["found"].as_bool(), by_address["tag"].as_str(), by_address["capability"].clone()), (Some(true), Some("01020304"), by_handle["capability"].clone()));
    assert_eq!(call("resolveaddress", json!({"handle": "ab".repeat(32)}))["found"], false);
    let bucket = u16::from(handle[0]) << 4 | u16::from(handle[1] >> 4);
    let b = call("getregistrybucket", json!({"bucket": bucket}));
    assert_eq!((b["registered"].as_u64(), b["entries"].as_array().unwrap().len(), b["entries"][0]["handle"].as_str()), (Some(1), 1, Some(hex::encode(handle).as_str())));
    assert_eq!(call("getregistrybucket", json!({"bucket": bucket ^ 1}))["entries"].as_array().unwrap().len(), 0);

    // Wallet view: the network rules in getinfo, and origin records carry note version 3.
    let info = call("getinfo", json!({}));
    assert_eq!((info["note_version"].as_u64(), info["registry"]["burn"].as_u64(), info["registry"]["max_per_block"].as_u64()), (Some(3), Some(1_000), Some(2)));
    let origin = call("getoriginpath", json!({"commitment": hex::encode(burn_note)}));
    assert_eq!((origin["note_version"].as_u64(), origin["height"].as_u64(), origin["kind"].as_str()), (Some(3), Some(1), Some("ordinary")));

    // The handle is taken: registering it again is refused at the door.
    assert!(submit(&node, &attached(3, 2_000, None, entries(vec![AttachmentEntry::Registration(cap)]))).unwrap_err().contains("AlreadyRegistered"));
}

/// A network with note version 2 has no burns: the statement form with an attachment is
/// refused and the RPC says so.
#[test]
fn a_version_2_network_has_no_burns() {
    let node = open("v2burns");
    let (s, _) = payment(&node, &[1], 3);
    let mut st = PaymentStatement::from_bytes(&s).unwrap();
    st.attachment = Some(vec![]);
    let s = st.canonical_bytes().unwrap();
    let a = anchor(&node);
    let p = proof_for(&s, &node.lock().unwrap().chain().ledger().expected_context(a));
    assert!(submit(&node, &(s, p)).unwrap_err().contains("attachment refused"));
    let burns = rpc::handle(&node, &json!({"method": "getburns"}))["result"].clone();
    assert_eq!((burns["supported"].as_bool(), burns["burned"].as_u64(), burns["burn_address"].is_null()), (Some(false), Some(0), true));
    let supply = rpc::handle(&node, &json!({"method": "getsupply"}))["result"].clone();
    assert_eq!((supply["circulating"].clone(), supply["burn_address"].is_null()), (supply["issued"].clone(), true));
}

/// A peer that asked for transaction announcements gets a payment by id and the body on
/// request; a peer of an earlier release, which never asks, gets the body at once.
#[test]
fn a_payment_is_announced_to_a_peer_that_asked_for_it_and_pushed_to_an_older_one() {
    use std::time::Duration;
    use z0_node::p2p::{Msg, Network, PeerConn, TX_SIGNAL};
    use z0_node::transport::Identity;
    let a = Arc::new(open("announce-a"));
    let net = Network::new(a.clone(), test_now);
    net.set_dandelion(z0_node::dandelion::DandelionParams { enabled: false, ..Default::default() });
    let addr = net.listen("127.0.0.1:0").unwrap();
    let next = |c: &mut PeerConn| loop {
        match c.recv().expect("a message") {
            Msg::Hello { .. } | Msg::Rules { .. } => continue,
            Msg::GetBlock { block } if block == z0_node::p2p::ADDR_SIGNAL || block == z0_node::p2p::EPOCH_SIGNAL || block == TX_SIGNAL || block == z0_node::p2p::CHAIN_SIGNAL || block[..56] == z0_node::p2p::DIGEST_SIGNAL[..56] => continue,
            m => return m,
        }
    };
    let mut old = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    old.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut new = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    new.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let (network, genesis) = {
        let n = a.lock().unwrap();
        (n.params().network.clone(), n.chain().ledger().genesis_id())
    };
    new.send(&Msg::Hello { network, genesis, height: 0 }).unwrap();
    new.send(&Msg::GetBlock { block: TX_SIGNAL }).unwrap();
    wait_until("both peers", &|| net.peer_count() == 2);
    // The signal is read by the serving thread; give it a moment before the broadcast.
    std::thread::sleep(Duration::from_millis(300));
    let (s, p) = payment(&a, &[1], 3);
    let id = submit_via(&a, &net, &(s.clone(), p.clone()));
    match next(&mut old) {
        Msg::NewPayment { statement, proof, .. } => assert_eq!((statement, proof), (s.clone(), p.clone())),
        m => panic!("the older peer got {m:?}"),
    }
    match next(&mut new) {
        Msg::HaveTx { ids } => assert_eq!(ids, vec![(0, id)]),
        m => panic!("the announced peer got {m:?}"),
    }
    new.send(&Msg::GetTx { ids: vec![(0, id), (1, [7; 64])] }).unwrap();
    match next(&mut new) {
        Msg::NewPayment { statement, proof, .. } => assert_eq!((statement, proof), (s, p)),
        m => panic!("the request was answered with {m:?}"),
    }
    // The announced peer announces one of its own: the node asks for it, and only once.
    let (s2, p2) = payment(&a, &[2], 3);
    let id2 = z0_node::mempool::payment_id(&z0_ledger::PaymentTx { statement: s2.clone(), proof: p2.clone(), reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE });
    new.send(&Msg::HaveTx { ids: vec![(0, id2)] }).unwrap();
    new.send(&Msg::HaveTx { ids: vec![(0, id2)] }).unwrap();
    assert_eq!(next(&mut new), Msg::GetTx { ids: vec![(0, id2)] });
    new.send(&Msg::NewPayment { statement: s2, proof: p2, reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE }).unwrap();
    wait_until("the second payment", &|| a.lock().unwrap().mempool().len() == 2);
    // The older peer gets the body; the announcer gets nothing back.
    assert!(matches!(next(&mut old), Msg::NewPayment { .. }));
    new.stream().set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    assert!(new.recv().is_err(), "nothing goes back to the peer it came from");
    let stats = net.relay_stats();
    assert_eq!((stats.announced, stats.asked, stats.payments), (1, 1, 3));
}

/// A peer that sends payments with invalid proofs is scored, then disconnected
/// and banned (on loopback by its identity); the same identity is refused on reconnecting,
/// another peer is served as before.
#[test]
fn a_peer_sending_invalid_payment_proofs_is_dropped_and_banned() {
    use std::time::Duration;
    use z0_node::p2p::{Msg, Network, PeerConn, SCORE_INVALID_PROOF_NEAR_TIP};
    use z0_node::transport::Identity;
    let a = Arc::new(open("ban-a"));
    let net = Network::new(a.clone(), test_now);
    let addr = net.listen("127.0.0.1:0").unwrap();
    let closed = |c: &mut PeerConn| {
        c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        loop {
            match c.recv() {
                Ok(Msg::Hello { .. }) => continue,
                Ok(Msg::GetBlock { block }) if block == z0_node::p2p::ADDR_SIGNAL || block == z0_node::p2p::EPOCH_SIGNAL || block == z0_node::p2p::TX_SIGNAL || block == z0_node::p2p::CHAIN_SIGNAL || block[..56] == z0_node::p2p::DIGEST_SIGNAL[..56] => continue,
                Ok(m) => panic!("unexpected {m:?}"),
                Err(e) => return !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
            }
        }
    };
    let bad_id = Identity::generate().unwrap();
    let mut c = PeerConn::dial(addr, &bad_id, None).unwrap();
    let (s, _) = payment(&a, &[1], 3);
    // A well-formed statement with a proof that does not verify. Its reference height is the
    // tip, where an honest peer on another branch could fail our context: 25 points each.
    let bad = Msg::NewPayment { statement: s.clone(), proof: vec![0u8; 64], reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE };
    let needed = 100 / SCORE_INVALID_PROOF_NEAR_TIP;
    for _ in 0..needed {
        let _ = c.send(&bad);
    }
    assert!(closed(&mut c), "disconnected after {needed} invalid proofs");
    assert_eq!(net.banned_count(), 1);
    assert!(a.lock().unwrap().mempool().is_empty());
    // The banned identity is refused right after the handshake.
    if let Ok(mut again) = PeerConn::dial(addr, &bad_id, None) {
        assert!(closed(&mut again), "a banned identity is refused");
    }
    // Another peer is served: its valid payment is admitted.
    let mut good = PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap();
    let (s, p) = payment(&a, &[2], 3);
    good.send(&Msg::NewPayment { statement: s.clone(), proof: p.clone(), reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE }).unwrap();
    wait_until("the honest peer's payment", &|| a.lock().unwrap().mempool().len() == 1);
    assert_eq!(net.peer_count(), 1);
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Value {
    rpc::handle(node, &json!({"method": method, "params": params}))
}

/// A template over RPC and its seal.
fn rpc_template(node: &Mutex<Node>, payout: &str, split: bool) -> (Value, String) {
    let t = call(node, "getblocktemplate", json!({"family": "qpow", "payout": payout, "split": split}))["result"].clone();
    let bytes = |k: &str| -> [u8; 32] { hex::decode(t[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    let header = z0_qpow::test_header(9, TreasuryParams::dev().quantus_rewards_preimage);
    let seal = Seal::Qpow(z0_qpow::mine(header, bytes("commitment_hex"), &bytes("target_hex"), 1 << 24).unwrap());
    (t, hex::encode(seal.to_bytes()))
}

#[test]
fn a_split_template_is_the_whole_one_in_parts() {
    let node = open("split");
    submit(&node, &payment(&node, &[1, 2], 5)).unwrap();
    submit(&node, &payment(&node, &[3], 9)).unwrap();
    let n = node.lock().unwrap();
    let family = ProofFamily::Sha256dAuxPow;
    let whole = n.template_payouts(family, "miner", &[], &[], &[], T0 + 60).unwrap();
    let (t, txs) = n.template_split(family, "miner", &[], &[], &[], T0 + 60).unwrap();
    assert_eq!((t.header.clone(), t.commitment), (whole.header.clone(), whole.commitment));
    assert_eq!((txs.payments(), txs.stake()), (2, 0));
    let (head, openings) = z0_ledger::encode_reward_parts(&t.body);
    assert_eq!(txs.body(&head, &openings), whole.body_bytes());
    let (payments, tail) = txs.parts();
    assert_eq!(txs.bytes(), payments.len() + tail.len());

    // Another payout: another header and other rewards, the same transactions.
    let (other, same) = n.template_split(family, "somebody else", &[], &[], &[], T0 + 60).unwrap();
    assert_ne!(other.commitment, t.commitment);
    assert_eq!(same.id(), txs.id());
    drop(n);

    // Another payment gives other transactions; the earlier ones are still served.
    submit(&node, &payment(&node, &[4], 7)).unwrap();
    let n = node.lock().unwrap();
    let (_, more) = n.template_split(family, "miner", &[], &[], &[], T0 + 60).unwrap();
    assert_ne!(more.id(), txs.id());
    assert_eq!(n.template_txs(txs.id()).unwrap().parts(), (payments, tail));
    assert!(n.template_txs(&[7; 64]).is_none());
}

#[test]
fn split_templates_over_rpc() {
    // RPC templates use the local clock.
    let p = NetworkParams { genesis_time: rpc::now() - 600, ..params() };
    let node = Mutex::new(Node::open_with_verifier(&dir("split-rpc"), p, Arc::new(ContextBound)).unwrap().0);
    submit(&node, &payment(&node, &[1], 5)).unwrap();
    let (t, seal) = rpc_template(&node, "solo-1", true);
    assert!(t.get("body_hex").is_none());
    assert_eq!(t["payments"], 1);
    let txs = call(&node, "gettemplatetxs", json!({"txs_id": t["txs_id"]}))["result"].clone();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    assert_eq!(t["txs_bytes"], (text(&txs["payments_hex"]).len() + text(&txs["tail_hex"]).len()) / 2);
    let block = |id: &Value, head: &Value| json!({"header_hex": t["header_hex"], "seal_hex": seal, "txs_id": id, "head_hex": head, "openings_hex": t["openings_hex"]});

    let unknown = call(&node, "submitblock", block(&json!("07".repeat(64)), &t["head_hex"]));
    assert_eq!(unknown["error"], "unknown txs_id: its block is no longer next; submit body_hex");
    let (other, other_seal) = rpc_template(&node, "solo-2", true);
    assert_eq!(other["txs_id"], t["txs_id"]);
    assert!(call(&node, "submitblock", block(&t["txs_id"], &other["head_hex"]))["error"].is_string(), "the rewards of another template");
    assert_eq!(call(&node, "submitblock", block(&t["txs_id"], &t["head_hex"]))["result"], "extended");
    assert_eq!(mempool(&node)["count"], 0);

    // A block found late on the parent is still put together, here joined by the caller.
    let body = [&other["head_hex"], &txs["payments_hex"], &other["openings_hex"], &txs["tail_hex"]].map(text).concat();
    let late = call(&node, "submitblock", json!({"header_hex": other["header_hex"], "seal_hex": other_seal, "body_hex": body}));
    // Either tip may win: the two blocks have equal work.
    assert!(late["result"] == "side_branch" || late["result"] == "reorganized", "{late}");
    assert_eq!(call(&node, "getblocktemplate", json!({"family": "qpow", "payout": "p", "split": 1}))["error"], "split must be true or false");
}

/// Accepts a proof that starts with the test proof, whatever follows.
struct Padded;
impl PaymentProofVerifier for Padded {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        p.starts_with(&proof_for(s, c)).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

/// Time and size of 16 templates, one per payout, on a pool of large payments:
/// `Z0_TEMPLATE_PAYMENTS` (20) proofs of 1.4 MB.
#[test]
#[ignore = "timing"]
fn template_time() {
    let count = std::env::var("Z0_TEMPLATE_PAYMENTS").ok().and_then(|v| v.parse().ok()).unwrap_or(20u8);
    let node = Mutex::new(Node::open_with_verifier(&dir("time"), params(), Arc::new(Padded)).unwrap().0);
    for i in 0..count {
        let (s, mut proof) = payment(&node, &[i + 1], 1 << 30);
        proof.resize(1_400_000, i);
        submit(&node, &(s, proof)).unwrap();
    }
    for split in [false, true] {
        let start = std::time::Instant::now();
        let (mut bytes, mut first) = (0, 0.0);
        for i in 0..16 {
            let t = call(&node, "getblocktemplate", json!({"family": "qpow", "payout": format!("solo-{i}"), "split": split}));
            bytes += t.to_string().len();
            if split && i == 0 {
                bytes += call(&node, "gettemplatetxs", json!({"txs_id": t["result"]["txs_id"]})).to_string().len();
            }
            if i == 0 {
                first = start.elapsed().as_secs_f64();
            }
        }
        eprintln!("split {split}: 16 templates over {count} payments in {:.3} s (first {first:.3} s), {bytes} bytes of answers", start.elapsed().as_secs_f64());
    }
}
