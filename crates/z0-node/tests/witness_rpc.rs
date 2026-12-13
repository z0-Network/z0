//! Wallet witness RPCs (`getanchors`, `getnotepath`, `getoriginpath`, `getpaymentcontext`,
//! `getspendwitness`, `isspent`, `getblocks {statements}`): every path is checked against an
//! independent rebuild of the trees and against the ledger's own roots and contexts, including
//! payment outputs and a reorg. Payments use the context-bound TEST DOUBLE verifier (not a proof
//! system), as in tests/payments.rs.
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::issuance::SplitIssuance;
use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::{BlockBody, PaymentProofVerifier};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{
    output_encryption_context, Digest64, TransportContext, MerklePath, OriginFrontier, OriginKindClaim, OriginRecord, PaymentOutput,
    PaymentStatement, WalletKeys,
};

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
    let d = std::env::temp_dir().join(format!("z0node-witness-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.finality_depth = Some(3);
    p
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

fn mine(node: &Mutex<Node>, payout: &str) -> Submitted {
    let mut n = node.lock().unwrap();
    let time = T0 + 120 * (n.height() + 1);
    let t = n.template(ProofFamily::Sha256dAuxPow, payout, time).unwrap();
    n.submit(&t.header.to_bytes(), &seal_for(&t).to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

/// A block on top of the best-chain block at `parent_height` (a fork when below the tip).
fn mine_on(node: &Mutex<Node>, parent_height: u64, payout: &str, time: u64) -> Submitted {
    let mut n = node.lock().unwrap();
    let parent = n.chain().ledger().block_at(parent_height).unwrap();
    mine_on_id(&mut n, parent, parent_height, payout, time).1
}

fn mine_on_id(n: &mut Node, parent: Digest64, parent_height: u64, payout: &str, time: u64) -> (Digest64, Submitted) {
    let p = n.params().clone();
    let c = p.chain();
    let rule = SplitIssuance { chain_id: c.chain_id, protocol_version: c.protocol_version, development_capability: p.development_capability_bytes().unwrap() };
    let issued = n.chain().ledger().issued_at(parent_height).unwrap();
    let (reward_outputs, reward_openings) = rule.rewards_for(parent_height + 1, issued, &n.payout_capability(payout).unwrap(), &parent).unwrap();
    let mut body = BlockBody { header_commitment: [0; 64], reward_outputs, payments: vec![], reward_openings, aggregate: None };
    let index = n.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
    let header = n.chain().template(&parent, index, &body, time).unwrap();
    body.header_commitment = header.commitment();
    let t = TemplateInfo {
        family: ProofFamily::Sha256dAuxPow,
        height: parent_height + 1,
        commitment: header.aux_hash(),
        target_be: [0; 32],
        header,
        body: body.clone(),
        stake: vec![],
        relay: vec![],
        declared: vec![],
        skipped: vec![],
    };
    let id = z0_ledger::block_id(&parent, parent_height + 1, &body);
    (id, n.submit(&t.header.to_bytes(), &seal_for(&t).to_bytes(), &Node::encode_body(&body), time).unwrap())
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Result<Value, String> {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn h64(v: &Value) -> Digest64 {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn siblings(v: &Value) -> Vec<Digest64> {
    v["siblings"].as_array().unwrap().iter().map(h64).collect()
}

/// Best-chain leaves (commitment, height, reward?) rebuilt from `getblocks` (statements on).
fn leaves(node: &Mutex<Node>) -> Vec<(Digest64, u64, bool)> {
    let r = call(node, "getblocks", json!({"from": 0, "count": 500, "statements": true})).unwrap();
    let mut out = Vec::new();
    for b in r["blocks"].as_array().unwrap() {
        let h = b["height"].as_u64().unwrap();
        for c in b["reward_outputs"].as_array().unwrap() {
            out.push((h64(c), h, true));
        }
        for s in b["payment_statements"].as_array().unwrap() {
            let s = PaymentStatement::from_bytes(&hex::decode(s.as_str().unwrap()).unwrap()).unwrap();
            out.extend(s.outputs.iter().map(|o| (o.commitment, h, false)));
        }
    }
    out
}

fn origin_frontier(node: &Mutex<Node>, upto: usize) -> OriginFrontier {
    let c = node.lock().unwrap().chain().ledger().params().clone();
    let mut f = OriginFrontier::new(c.chain_id);
    for (commitment, h, reward) in leaves(node).into_iter().take(upto) {
        let kind = if reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
        f.append_batch(&[OriginRecord::new(c.chain_id, commitment, 2, c.protocol_version, c.validation_tag, h, kind)]).unwrap();
    }
    f
}

/// Every path the node serves, at every height, equals the one rebuilt from all the leaves.
fn check_all_paths(node: &Mutex<Node>) {
    let all = leaves(node);
    let (c, tip) = {
        let n = node.lock().unwrap();
        (n.chain().ledger().params().clone(), n.height())
    };
    let notes: Vec<Digest64> = all.iter().map(|l| l.0).collect();
    let records: Vec<Digest64> = all
        .iter()
        .map(|(commitment, h, reward)| {
            let kind = if *reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
            OriginRecord::new(c.chain_id, *commitment, 2, c.protocol_version, c.validation_tag, *h, kind).commitment()
        })
        .collect();
    for h in 0..=tip {
        let count = all.iter().filter(|l| l.1 <= h).count();
        for i in 0..count {
            let p = call(node, "getnotepath", json!({"commitment": hex::encode(notes[i]), "anchor_height": h})).unwrap();
            assert_eq!((h64(&p["anchor"]), siblings(&p)), note_path(&c.chain_id, &notes[..count], i).unwrap(), "note path {i} at {h}");
            let o = call(node, "getoriginpath", json!({"commitment": hex::encode(notes[i]), "reference_height": h})).unwrap();
            assert_eq!((h64(&o["origin_root"]), siblings(&o)), origin_path(&c.chain_id, &records[..count], i).unwrap(), "origin path {i} at {h}");
        }
    }
}

/// Check `getspendwitness` for `commitment` against the ledger and independent rebuilds.
fn check_witness(node: &Mutex<Node>, commitment: Digest64, expect_reward: bool) -> Value {
    let w = call(node, "getspendwitness", json!({"commitments": [hex::encode(commitment)]})).unwrap();
    let n = node.lock().unwrap();
    let ledger = n.chain().ledger();
    let (r, ah) = (w["reference_height"].as_u64().unwrap(), w["anchor_height"].as_u64().unwrap());
    assert_eq!(r, ledger.tip_height());
    assert_eq!(ah, ledger.branch_final_height(r), "newest eligible anchor = the anchor rule's height");
    let anchor = ledger.note_root_at(ah).unwrap();
    let ctx = ledger.context_at(anchor, r).unwrap();
    let c = &w["context"];
    assert_eq!(h64(&c["anchor"]), ctx.anchor);
    assert_eq!(h64(&c["origin_root"]), ctx.origin_root);
    assert_eq!(c["origin_count"], ctx.origin_count);
    assert_eq!(c["parent_height"], r);
    assert_eq!(c["validation_tag"], hex::encode(ctx.validation_tag));
    let chain = ledger.params().chain_id;
    let item = &w["inputs"][0];
    let np = &item["note_path"];
    let path = MerklePath::new(np["leaf_index"].as_u64().unwrap(), siblings(np)).unwrap();
    assert_eq!(path.root(&chain, &commitment), anchor, "membership path proves the note under the anchor");
    let og = &item["origin"];
    assert_eq!(og["index"], np["leaf_index"], "same index in both trees");
    assert_eq!(og["kind"], if expect_reward { "reward" } else { "ordinary" });
    let count = ctx.origin_count as usize;
    let tag = ledger.params().validation_tag;
    let kind = if expect_reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
    let record = OriginRecord::new(chain, commitment, 2, og["creation_protocol"].as_u64().unwrap() as u32, tag, og["height"].as_u64().unwrap(), kind);
    drop(n);
    let frontier = origin_frontier(node, count);
    assert_eq!(frontier.snapshot().root(), ctx.origin_root, "independent origin rebuild = ledger snapshot at r");
    record.check_inclusion(&frontier.snapshot(), og["index"].as_u64().unwrap(), &siblings(og)).unwrap();
    w
}

#[test]
fn witness_rpcs_match_the_ledger() {
    let node = Mutex::new(Node::open_with_verifier(&dir("main"), params(), Arc::new(ContextBound)).unwrap().0);
    for _ in 0..10 {
        assert_eq!(mine(&node, "w"), Submitted::Extended);
    }
    let info = call(&node, "getinfo", json!({})).unwrap();
    assert_eq!(info["finalized_height"], 0, "depth finalizes nothing");
    assert_eq!(info["validation_tag"], hex::encode(node.lock().unwrap().chain().ledger().params().validation_tag));

    // Anchors: final roots, newest first, bounded.
    let a = call(&node, "getanchors", json!({"count": 3})).unwrap();
    let list = a["anchors"].as_array().unwrap();
    assert_eq!(list.iter().map(|x| x["height"].as_u64().unwrap()).collect::<Vec<_>>(), vec![7, 6, 5]);
    for x in list {
        let h = x["height"].as_u64().unwrap();
        assert_eq!(h64(&x["root"]), node.lock().unwrap().chain().ledger().note_root_at(h).unwrap());
        assert_eq!(x["note_count"], 2 * h, "two reward notes (miner, development) per block");
    }
    assert_eq!(call(&node, "getanchors", json!({})).unwrap()["anchors"].as_array().unwrap().len(), 8, "heights 7..=0");
    assert!(call(&node, "getanchors", json!({"count": 0})).is_err());
    assert!(call(&node, "getanchors", json!({"count": 5000})).is_err());
    assert_eq!(call(&node, "getanchors", json!({"reference_height": 99})).unwrap()["anchors"], json!([]));

    // A reward note from block 2.
    let all = leaves(&node);
    let (c2, h2, _) = all[2];
    assert_eq!(h2, 2);
    check_witness(&node, c2, true);
    let p = call(&node, "getnotepath", json!({"commitment": hex::encode(c2), "anchor_height": 4})).unwrap();
    assert_eq!(p["note_count"], 8);
    let chain = node.lock().unwrap().chain().ledger().params().chain_id;
    assert_eq!(MerklePath::new(p["leaf_index"].as_u64().unwrap(), siblings(&p)).unwrap().root(&chain, &c2), h64(&p["anchor"]));
    // Refusals.
    let e = call(&node, "getnotepath", json!({"commitment": hex::encode(c2), "anchor_height": 1})).unwrap_err();
    assert!(e.contains("created later"), "{e}");
    let e = call(&node, "getnotepath", json!({"commitment": hex::encode([3u8; 64]), "anchor_height": 7})).unwrap_err();
    assert!(e.contains("unknown note commitment"), "{e}");
    assert!(call(&node, "getnotepath", json!({"commitment": hex::encode(c2), "anchor_height": 11})).is_err());
    assert!(call(&node, "getnotepath", json!({"commitment": "abcd", "anchor_height": 7})).unwrap_err().contains("64-byte hex"));
    let o = call(&node, "getoriginpath", json!({"commitment": hex::encode(c2), "reference_height": 1})).unwrap_err();
    assert!(o.contains("not in the origin snapshot"), "{o}");
    let o = call(&node, "getoriginpath", json!({"commitment": hex::encode(c2)})).unwrap();
    assert_eq!((o["reference_height"].as_u64(), o["height"].as_u64(), o["kind"].as_str()), (Some(10), Some(2), Some("reward")));

    // Context: exactly the ledger's, only for eligible (anchor, r).
    let ctx = call(&node, "getpaymentcontext", json!({"anchor_height": 7, "reference_height": 9})).unwrap();
    {
        let want = {
            let n = node.lock().unwrap();
            let l = n.chain().ledger();
            l.context_at(l.note_root_at(7).unwrap(), 9).unwrap()
        };
        assert_eq!(h64(&ctx["context"]["origin_root"]), want.origin_root);
        assert_eq!(ctx["context"]["origin_count"], want.origin_count);
        assert_eq!(ctx["context"]["parent_height"], 9);
        assert_eq!(ctx["valid_until_height"], 9 + 240 + 1);
        let by_root = call(&node, "getpaymentcontext", json!({"anchor": hex::encode(want.anchor), "reference_height": 9}));
        assert_eq!(by_root.unwrap()["context"], ctx["context"]);
    }
    let e = call(&node, "getpaymentcontext", json!({"anchor_height": 9})).unwrap_err();
    assert!(e.contains("not eligible"), "an anchor above the finalized height: {e}");
    assert!(call(&node, "getpaymentcontext", json!({"anchor_height": 7, "reference_height": 11})).unwrap_err().contains("payment window"));
    assert!(call(&node, "getpaymentcontext", json!({})).is_err());
    assert!(call(&node, "getspendwitness", json!({"commitments": []})).is_err());
    assert!(call(&node, "getspendwitness", json!({"commitments": vec![hex::encode(c2); 9]})).is_err());

    // A payment (test-double proof) spending a fake nullifier, with one output.
    let key = WalletKeys::generate().unwrap();
    let cp = node.lock().unwrap().chain().ledger().params().clone();
    let out_c = [0xC5; 64];
    let ectx = output_encryption_context(cp.chain_id, 1, cp.validation_tag, 0, &out_c).unwrap();
    let anchor = node.lock().unwrap().chain().ledger().note_root_at(7).unwrap();
    let statement = PaymentStatement {
        chain_id: cp.chain_id,
        protocol_version: 1,
        validation_tag: cp.validation_tag,
        anchor,
        input_nullifiers: vec![[0x11; 64]],
        outputs: vec![PaymentOutput { commitment: out_c, envelope: z0_crypto::seal(&key.recipient_key().public_key(), &ectx, &[7u8; 410]).unwrap() }],
        native_fee: z0_core::Amount::from_atomic(2),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap();
    let proof = proof_for(&statement, &node.lock().unwrap().chain().ledger().context_at(anchor, 10).unwrap());
    let nf = json!({"nullifiers": [hex::encode([0x11u8; 64]), hex::encode([0x12u8; 64])]});
    call(&node, "submitpayment", json!({"statement_hex": hex::encode(&statement), "proof_hex": hex::encode(&proof), "reference_height": 10})).unwrap();
    assert_eq!(call(&node, "isspent", nf.clone()).unwrap()["pending"], json!([true, false]));
    assert_eq!(mine(&node, "w"), Submitted::Extended);
    let s = call(&node, "isspent", nf).unwrap();
    assert_eq!((s["spent"].clone(), s["pending"].clone()), (json!([true, false]), json!([false, false])));
    assert!(call(&node, "isspent", json!({"nullifiers": vec![hex::encode([1u8; 64]); 65]})).is_err());
    let b = call(&node, "getblocks", json!({"from": 11, "count": 1, "statements": true})).unwrap();
    assert_eq!(b["blocks"][0]["payment_statements"], json!([hex::encode(&statement)]));
    assert_eq!(b["more"], false);
    assert!(call(&node, "getblocks", json!({"from": 11, "count": 1})).unwrap()["blocks"][0].get("payment_statements").is_none());
    // The output is leaf 2*11 + 0 (after the block's two reward notes); spendable once final.
    let e = call(&node, "getspendwitness", json!({"commitments": [hex::encode(out_c)]})).unwrap_err();
    assert!(e.contains("created later"), "not under a final anchor yet: {e}");
    for _ in 0..3 {
        mine(&node, "w");
    }
    let w = check_witness(&node, out_c, false);
    // Blocks 1..=10 hold 20 reward notes; block 11's two rewards come first, then the output.
    assert_eq!(w["inputs"][0]["note_path"]["leaf_index"], 22, "rewards first, then payment outputs");
    assert_eq!(w["inputs"][0]["origin"]["height"], 11);
    let at = |node: &Mutex<Node>, h: u64| leaves(node).into_iter().find(|l| l.1 == h).unwrap().0;

    // Reorg: a longer branch forking at 12 replaces 13 and 14; the index follows it.
    let old13 = at(&node, 13);
    {
        let mut n = node.lock().unwrap();
        let fork = n.chain().ledger().block_at(12).unwrap();
        let (a, _) = mine_on_id(&mut n, fork, 12, "other", T0 + 120 * 13 + 7);
        // At equal work the smaller id wins, so the switch comes at the tie or one block later.
        let (b, tie) = mine_on_id(&mut n, a, 13, "other", T0 + 120 * 14 + 7);
        let last = mine_on_id(&mut n, b, 14, "other", T0 + 120 * 15 + 7).1;
        match tie {
            Submitted::Reorganized => assert_eq!(last, Submitted::Extended),
            Submitted::SideBranch => assert_eq!(last, Submitted::Reorganized),
            o => panic!("unexpected outcome at the tie: {o:?}"),
        }
        assert_eq!(n.height(), 15);
    }
    let e = call(&node, "getoriginpath", json!({"commitment": hex::encode(old13)})).unwrap_err();
    assert!(e.contains("unknown note commitment"), "a note of the replaced branch: {e}");
    let new13 = at(&node, 13);
    assert_ne!(new13, old13);
    assert_eq!(mine_on(&node, 15, "w", T0 + 120 * 16 + 9), Submitted::Extended);
    check_witness(&node, out_c, false);
    check_all_paths(&node);
    // After a restart the index is rebuilt from the block store identically.
    let d = std::env::temp_dir().join(format!("z0node-witness-main-{}", std::process::id()));
    drop(node);
    let node = Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(ContextBound)).unwrap().0);
    check_witness(&node, out_c, false);
    let w = check_witness(&node, c2, true);
    assert_eq!(w["tip_height"], 16);
    check_all_paths(&node);
    drop(node);
    let _ = std::fs::remove_dir_all(&d);
}
