//! Recovery phrase, subaddresses, payment proofs, watch-only wallets, the exchange wallet RPC
//! and the explorer RPC (`getsupply`, `gettxstatus`, ...) against an embedded z0d.
//!
//! Payments TO the exchange wallet are built by hand: real note openings, real ML-KEM
//! envelopes, a fresh random nullifier as input and the context-bound TEST DOUBLE verifier
//! (as `wallet_send.rs`), so no reward has to mature. The exchange wallet's own payment (through
//! `z0-wallet-rpc`'s `transfer`) is a real wallet send: it spends a note received on a
//! subaddress, and the pinned relation checks its witness natively in `prepare_send`.
mod wallet_flow;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use wallet_flow::{dir, mine, params, InProcess};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_ledger::PaymentProofVerifier;
use z0_node::{rpc, Node};
use z0_relation::{
    output_encryption_context, TransportContext, NoteOpening, NoteParameters, NotePolicy, PaymentOutput, PaymentStatement, RecipientCapability,
    NATIVE_ASSET_ID,
};
use z0_wallet::node::unwrap_response;
use z0_wallet::payproof::{self, Creator, PaymentProof};
use z0_wallet::viewkey::{ViewKey, ViewLevel};
use z0_wallet::wallet_rpc::{NodeFactory, ProveFn, WalletService};
use z0_wallet::{receive, sync, KdfParams, NodeRpc, Wallet, WalletError};

const PASS: &[u8] = b"recovery test passphrase";
const FEE: u64 = 1_000;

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

/// An owned in-process node client (for the wallet RPC service's factory).
struct Shared(Arc<Mutex<Node>>);
impl NodeRpc for Shared {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(&self.0, &json!({"method": method, "params": params})))
    }
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Value {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
    assert!(r.get("error").is_none(), "{method}: {r}");
    r["result"].clone()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Submit and mine one hand-built payment paying `outputs` (capability bytes, atoms) from a
/// fresh random nullifier. Returns the outputs' (commitment, opening bytes) and the height.
fn pay(node: &Mutex<Node>, outputs: &[(Vec<u8>, u64)]) -> (Vec<([u8; 64], Vec<u8>)>, u64) {
    let tip = node.lock().unwrap().height();
    let anchors = call(node, "getanchors", json!({"count": 1}));
    let anchor = anchors["anchors"][0]["root"].as_str().unwrap().to_string();
    let ctx = z0_wallet::send::parse_context(&call(node, "getpaymentcontext", json!({"anchor": anchor, "reference_height": tip}))["context"]).unwrap();
    let mut outs = Vec::new();
    let mut made = Vec::new();
    for (j, (cap, amount)) in outputs.iter().enumerate() {
        let cap = RecipientCapability::from_bytes(cap, ctx.chain_id).unwrap();
        let o = NoteOpening::new_recipient(
            NoteParameters { chain_id: ctx.chain_id, creation_version: ctx.protocol_version, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(*amount), serial: random(), policy: NotePolicy::Payment },
            &cap,
            random(),
        )
        .unwrap();
        let c = o.commitment();
        let ectx = output_encryption_context(ctx.chain_id, ctx.protocol_version, ctx.validation_tag, j as u32, &c).unwrap();
        let (envelope, _) = seal_for_relation(cap.recipient_public_key(), &ectx, &o.private_opening_bytes()).unwrap();
        outs.push(PaymentOutput { commitment: c, envelope });
        made.push((c, o.private_opening_bytes().to_vec()));
    }
    let s = PaymentStatement {
        chain_id: ctx.chain_id,
        protocol_version: ctx.protocol_version,
        validation_tag: ctx.validation_tag,
        anchor: ctx.anchor,
        input_nullifiers: vec![random()],
        outputs: outs,
        native_fee: Amount::from_atomic(FEE),
        attachment: None,
    };
    let bytes = s.canonical_bytes().unwrap();
    call(node, "submitpayment", json!({"statement_hex": hex::encode(&bytes), "proof_hex": hex::encode(proof_for(&bytes, &ctx)), "reference_height": tip}));
    assert_eq!(mine(node, "someone-else"), 1);
    (made, tip + 1)
}

fn mine_n(node: &Mutex<Node>, n: u64) {
    for _ in 0..n {
        mine(node, "someone-else");
    }
}

#[test]
fn phrase_subaddresses_proofs_watch_only_rpc_and_supply() {
    let d = dir("recovery");
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), params(), Arc::new(ContextBound)).unwrap().0));
    let mut rpc = InProcess(&node);
    // A coinbase to a subaddress later on; first enough blocks for a final anchor.
    mine_n(&node, 70);

    // The exchange wallet: created from a phrase, two customer subaddresses.
    let e_path = d.join("exchange.json");
    let (mut e, phrase) = Wallet::create_with_phrase("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    assert_eq!(phrase.split(' ').count(), 24);
    let keys = e.unlock(PASS).unwrap();
    let alice = e.new_address(Some(&keys), "alice").unwrap();
    let bob = e.new_address(Some(&keys), "bob").unwrap();
    assert_eq!((alice.index, bob.index), (1, 2));
    e.save_new(&e_path).unwrap();
    let caps: Vec<Vec<u8>> = (0..=2).map(|i| e.address_capability(i).unwrap()).collect();
    let cap = |i: u32| caps[i as usize].clone();
    // Index 5 was never handed out by this file: a payment to it is found in the lookahead.
    let chain = e.chain_id();
    let sub5 = z0_wallet::subaddress::capability(chain, &keys.authorization_key().public_key(), &keys.recipient_key().public_key(), keys.nullifier_secret(), 5).unwrap().to_bytes();

    let (p1, h1) = pay(&node, &[(cap(1), 700_000), (cap(2), 300_000)]);
    let (p2, _) = pay(&node, &[(cap(0), 50_000), (sub5.clone(), 5_000)]);
    // A coinbase paying bob's subaddress (reward openings are public).
    mine(&node, &hex::encode(cap(2)));

    // 1) Attribution: one trial decryption per output, notes per subaddress.
    sync(&mut e, &mut rpc).unwrap();
    let r = receive(&mut e, &keys, &mut rpc).unwrap();
    assert_eq!((r.new_notes, r.received), (4, 1_055_000));
    let idx = |c: &[u8; 64]| e.scan().address_index(&hex::encode(c));
    assert_eq!((idx(&p1[0].0), idx(&p1[1].0), idx(&p2[0].0), idx(&p2[1].0)), (1, 2, 0, 5));
    assert_eq!(e.addresses().iter().map(|a| a.index).collect::<Vec<_>>(), [1, 2, 5], "index 5 added by the scan");
    let reward = e.scan().notes.iter().find(|n| n.role == z0_wallet::NoteRole::Miner).expect("the coinbase to bob's subaddress");
    assert_eq!(e.scan().address_index(&reward.commitment), 2);
    let t = z0_wallet::transfers::list(&e, true, false, 0);
    assert_eq!(t.iter().filter(|t| t.address_index == 1).map(|t| t.amount).sum::<u64>(), 700_000);
    assert_eq!(t.iter().filter(|t| t.address_index == 2).count(), 2);
    let ids = |w: &Wallet| w.scan().notes.iter().map(|n| n.commitment.clone()).collect::<std::collections::BTreeSet<_>>();
    e.save(&e_path).unwrap();

    // 2) Payment proofs: recipient side.
    let proof = payproof::prove_received(&e, &hex::encode(p1[0].0)).unwrap();
    assert!(proof.starts_with("z0pay1"));
    let v = payproof::verify(&mut rpc, &proof, Some(&e.address_of(1).unwrap())).unwrap();
    assert_eq!((v.amount, v.height, v.is_final, v.creator), (700_000, h1, false, Creator::Recipient));
    assert_eq!(v.address, e.address_of(1).unwrap());
    assert_eq!(v.confirmations, node.lock().unwrap().height() - h1 + 1);
    assert!(payproof::verify(&mut rpc, &proof, Some(&e.address_of(2).unwrap())).unwrap_err().to_string().contains("different address"));
    // Tampering: a changed character, a changed amount (re-encoded validly), a wrong height.
    let mut bad = proof.clone().into_bytes();
    bad[200] = if bad[200] == b'q' { b'p' } else { b'q' };
    assert!(payproof::verify(&mut rpc, std::str::from_utf8(&bad).unwrap(), None).is_err());
    let mut forged = PaymentProof::decode(&proof).unwrap();
    // The amount field: frames 0..=4 are domain(27), version(2), chain(32), creation(4), asset(32).
    let amount_at = 4 * 6 + 27 + 2 + 32 + 4 + 32;
    forged.opening[amount_at..amount_at + 8].copy_from_slice(&7_000_000u64.to_be_bytes());
    assert_eq!(forged.check_offline().unwrap().1, 7_000_000, "still pays the address offline...");
    assert!(payproof::verify(&mut rpc, &forged.encode(), None).unwrap_err().to_string().contains("not on the node's best chain"), "...but is not on chain");
    let mut moved = PaymentProof::decode(&proof).unwrap();
    moved.height += 1;
    assert!(payproof::verify(&mut rpc, &moved.encode(), None).is_err());
    let mut other = PaymentProof::decode(&proof).unwrap();
    other.capability = cap(2);
    assert!(payproof::verify(&mut rpc, &other.encode(), None).is_err(), "the opening does not pay bob's subaddress");
    // Sender side: the payer kept the opening.
    let sent = PaymentProof { creator: Creator::Sender, chain_id: chain, height: h1, opening: p1[1].1.clone(), capability: cap(2) }.encode();
    let v = payproof::verify(&mut rpc, &sent, None).unwrap();
    assert_eq!((v.amount, v.creator), (300_000, Creator::Sender));
    // A reward note has a proof too.
    let rp = payproof::prove_received(&e, &reward.commitment.clone()).unwrap();
    assert_eq!(payproof::verify(&mut rpc, &rp, None).unwrap().kind, "reward_output");

    // 3) Restore from the 24 words with a birthday: notes and subaddresses come back.
    let birthday = h1 - 2;
    let mut r = Wallet::restore_from_phrase("z0-dev", &phrase, b"another passphrase", KdfParams::insecure_for_tests(), birthday).unwrap();
    assert_eq!(r.capability(), e.capability());
    let rs = sync(&mut r, &mut rpc).unwrap();
    assert_eq!(rs.scanned_blocks, node.lock().unwrap().height() - birthday + 1, "scan starts at the birthday");
    let rk = r.unlock(b"another passphrase").unwrap();
    receive(&mut r, &rk, &mut rpc).unwrap();
    assert_eq!(ids(&r), ids(&e));
    assert_eq!(r.balance(), e.balance());
    assert_eq!(r.addresses().iter().map(|a| (a.index, a.capability.clone())).collect::<Vec<_>>(), e.addresses().iter().map(|a| (a.index, a.capability.clone())).collect::<Vec<_>>());
    assert_eq!(r.recovery_phrase(b"another passphrase").unwrap().unwrap(), phrase);
    // A birthday after the payments finds none of them.
    let mut late = Wallet::restore_from_phrase("z0-dev", &phrase, b"another passphrase", KdfParams::insecure_for_tests(), h1 + 3).unwrap();
    sync(&mut late, &mut rpc).unwrap();
    receive(&mut late, &rk, &mut rpc).unwrap();
    assert!(late.scan().notes.is_empty());

    // 4) Watch-only wallets.
    let full_vk = ViewKey::from_json(&ViewKey::from_wallet(&e, &keys, ViewLevel::Full).unwrap().to_json()).unwrap();
    let in_vk = ViewKey::from_json(&ViewKey::from_wallet(&e, &keys, ViewLevel::Incoming).unwrap().to_json()).unwrap();
    let mut wf = Wallet::create_watch_only(&full_vk, PASS, KdfParams::insecure_for_tests(), 0).unwrap();
    let mut wi = Wallet::create_watch_only(&in_vk, PASS, KdfParams::insecure_for_tests(), 0).unwrap();
    for w in [&mut wf, &mut wi] {
        sync(w, &mut rpc).unwrap();
        z0_wallet::receive::receive_watch(w, &mut rpc).unwrap();
        assert_eq!(ids(w), ids(&e));
        assert_eq!(w.balance().total, e.balance().total);
        // Never spends: no keys to unseal, no backup, no transfer.
        assert!(matches!(w.unlock(PASS), Err(WalletError::Keys(m)) if m.contains("watch-only")));
        assert!(w.export_backup(PASS).is_err());
        assert!(w.recovery_phrase(PASS).unwrap().is_none());
        let back = Wallet::from_bytes(&w.to_bytes().unwrap(), PASS).unwrap();
        assert!(back.is_watch_only());
    }
    assert_eq!(wf.scan().nullifiers.len(), e.scan().nullifiers.len(), "a full view key learns nullifiers");
    assert!(wi.scan().nullifiers.is_empty(), "an incoming-only view key cannot");
    assert!(wi.new_address(None, "x").is_err());
    let derived = wf.new_address(None, "from the view key").unwrap();
    assert_eq!(derived.index, 6);
    let mut e2 = Wallet::from_bytes(&e.to_bytes().unwrap(), PASS).unwrap();
    assert_eq!(e2.new_address(Some(&keys), "").unwrap().capability, derived.capability, "same subaddress as the spending wallet");
    // A view key whose KEM key belongs to someone else is refused.
    let stranger = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    let sk = stranger.unlock(PASS).unwrap();
    let mut mixed: Value = serde_json::from_slice(&ViewKey::from_wallet(&e, &keys, ViewLevel::Incoming).unwrap().to_json()).unwrap();
    mixed["kem_seed"] = json!(hex::encode(*sk.recipient_key().export_backup_seed()));
    let mixed = ViewKey::from_json(&serde_json::to_vec(&mixed).unwrap()).unwrap();
    assert!(Wallet::create_watch_only(&mixed, PASS, KdfParams::insecure_for_tests(), 0).is_err());

    // 5) The exchange wallet RPC: payments to subaddresses become spendable, then a transfer
    // that spends bob's subaddress note.
    mine_n(&node, 62);
    let a_path = d.join("a.json");
    let mut a = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    a.save_new(&a_path).unwrap();
    let shared = node.clone();
    let factory: NodeFactory = Arc::new(move || Box::new(Shared(shared.clone())) as Box<dyn NodeRpc>);
    let prove: ProveFn = Arc::new(|p: &z0_wallet::PreparedSend, _: &AtomicBool| Ok(proof_for(&p.statement, &p.context)));
    let svc = WalletService::new(Wallet::open(&e_path, PASS).unwrap(), e_path.clone(), Some(e.unlock(PASS).unwrap()), factory.clone(), Some(prove));
    let ok = |method: &str, params: Value| -> Value {
        let r = svc.handle(&json!({"method": method, "params": params}));
        assert!(r.get("error").is_none(), "{method}: {r}");
        r["result"].clone()
    };
    let bal = ok("get_balance", json!({}));
    assert_eq!(bal["balance"].as_u64().unwrap(), e.balance().total);
    assert_eq!(bal["unlocked"].as_u64().unwrap(), 1_055_000, "payment notes spendable; the reward is immature");
    let per = bal["per_subaddress"].as_array().unwrap();
    assert_eq!(per.iter().find(|p| p["index"] == 1).unwrap()["balance"], 700_000);
    let addrs = ok("list_addresses", json!({}));
    assert_eq!(addrs["addresses"].as_array().unwrap().len(), 4);
    let carol = ok("new_address", json!({"label": "carol"}));
    assert_eq!(carol["index"], 6);
    let va = ok("validate_address", json!({"address": carol["address"]}));
    assert_eq!((va["valid"].clone(), va["subaddress"].clone()), (json!(true), json!(6)));
    assert_eq!(ok("validate_address", json!({"address": a.address()}))["subaddress"], Value::Null);
    assert_eq!(ok("validate_address", json!({"address": "z0dev1qqqq"}))["valid"], false);
    let tin = ok("get_transfers", json!({"out": false}));
    let list = tin["transfers"].as_array().unwrap();
    assert_eq!(list.len(), 5);
    // Deep and spendable, not final: this chain has no stake checkpoints.
    assert_eq!(tin["finalized_height"], 0);
    assert!(list.iter().filter(|t| t["kind"] == "payment").all(|t| t["final"] == false && t["confirmations"].as_u64() > Some(60)));
    let only1 = ok("get_transfers", json!({"subaddress": 1}));
    assert_eq!(only1["transfers"].as_array().unwrap().len(), 1);
    assert!(svc.handle(&json!({"method": "transfer", "params": {"address": "nope", "amount": 1}}))["error"].is_string());
    let job = ok("transfer", json!({"address": a.address(), "amount": 100_000, "fee": FEE}))["job"].as_u64().unwrap();
    let t0 = Instant::now();
    let status = loop {
        let s = ok("get_transfer_status", json!({"job": job}));
        if s["status"] == "submitted" || s["status"] == "failed" {
            break s;
        }
        assert!(t0.elapsed() < Duration::from_secs(300), "{s}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status["status"], "submitted", "{status}");
    assert_eq!(mine(&node, "someone-else"), 1, "the transfer is mined");
    let out = ok("get_transfers", json!({"in": false}));
    let o = &out["transfers"].as_array().unwrap()[0];
    assert_eq!((o["amount"].as_u64(), o["fee"].as_u64(), o["confirmations"].as_u64()), (Some(100_000), Some(FEE), Some(1)));
    let pid = status["payment_id"].as_str().unwrap();
    let sp = ok("prove_payment", json!({"id": pid}))["proof"].as_str().unwrap().to_string();
    let vp = ok("verify_payment", json!({"proof": sp, "address": a.address()}));
    assert_eq!((vp["valid"].clone(), vp["amount"].clone(), vp["creator"].clone()), (json!(true), json!(100_000), json!("sender")));
    // The input was bob's 300000 note (smallest that covers it): the subaddress spend worked.
    let mut e_now = Wallet::open(&e_path, PASS).unwrap();
    sync(&mut e_now, &mut rpc).unwrap();
    let spent: Vec<_> = e_now.scan().notes.iter().filter(|n| n.spent_height.is_some()).collect();
    assert_eq!(spent.len(), 1);
    assert_eq!((spent[0].amount, e_now.scan().address_index(&spent[0].commitment)), (300_000, 2));
    // The recipient finds it; the full watch-only wallet sees the spend, the incoming one not.
    sync(&mut a, &mut rpc).unwrap();
    let ka = a.unlock(PASS).unwrap();
    assert_eq!(receive(&mut a, &ka, &mut rpc).unwrap().received, 100_000);
    for w in [&mut wf, &mut wi] {
        sync(w, &mut rpc).unwrap();
        z0_wallet::receive::receive_watch(w, &mut rpc).unwrap();
    }
    let spent_in = |w: &Wallet| w.scan().notes.iter().filter(|n| n.spent_height.is_some()).count();
    assert_eq!((spent_in(&wf), spent_in(&wi)), (1, 0));
    assert_eq!(wf.balance().total, e_now.balance().total, "change found too");

    // 6) Explorer RPC: supply adds up, tx status, blocks, dev fund, issuance history.
    let s = call(&node, "getsupply", json!({}));
    let issued = s["issued"].as_u64().unwrap();
    let by = &s["issued_by"];
    assert_eq!(by["miner"].as_u64().unwrap() + by["development"].as_u64().unwrap() + by["staking_claims"].as_u64().unwrap(), issued);
    assert_eq!(s["consistent"], true);
    let tip = node.lock().unwrap().height();
    let (mut miner, mut dev) = (0u64, 0u64);
    for h in 1..=tip {
        let b = call(&node, "getblockinfo", json!({"height": h}));
        for r in b["rewards"].as_array().unwrap() {
            match r["role"].as_str().unwrap() {
                "miner" => miner += r["amount"].as_u64().unwrap(),
                "development" => dev += r["amount"].as_u64().unwrap(),
                other => panic!("{other}"),
            }
        }
    }
    // Miner notes carry the miner issuance plus any fees paid to the miner (0 while fees are
    // burned); development notes exactly the development issuance.
    let fees = &s["fees"];
    let (paid, burned) = (fees["paid_to_miners"].as_u64().unwrap(), fees["burned"].as_u64().unwrap());
    assert_eq!((by["miner"].as_u64().unwrap() + paid, by["development"].as_u64().unwrap()), (miner, dev));
    assert_eq!(issued, node.lock().unwrap().chain().ledger().total_issued());
    assert_eq!(fees["total"].as_u64().unwrap(), 3 * FEE);
    assert_eq!(paid + burned, 3 * FEE);
    assert!(paid == 0 || paid == 3 * FEE, "one rule for every block");
    assert_eq!(s["outstanding"].as_u64().unwrap(), issued - burned);
    assert_eq!(s["remaining"].as_u64().unwrap(), 63_000_000 * 100_000_000 - issued);
    let dv = call(&node, "getdevfund", json!({}));
    assert_eq!((dv["total"].as_u64().unwrap(), dv["receipts"].as_u64().unwrap()), (dev, tip));
    let hist = call(&node, "getissuance", json!({"points": 5}));
    let pts = hist["points"].as_array().unwrap();
    assert_eq!(pts.last().unwrap()["issued"].as_u64().unwrap(), issued);
    assert!(pts.windows(2).all(|w| w[0]["issued"].as_u64() <= w[1]["issued"].as_u64()));
    let pay_block = call(&node, "getblockinfo", json!({"height": h1}));
    let p = &pay_block["payments"][0];
    assert_eq!((p["fee"].as_u64(), p["commitments"].as_array().unwrap().len()), (Some(FEE), 2));
    assert!(pay_block.to_string().contains(&hex::encode(p1[0].0)));
    let by_id = call(&node, "getblockinfo", json!({"id": pay_block["id"]}));
    assert_eq!(by_id["height"], h1);
    let nf = p["nullifiers"][0].as_str().unwrap();
    let st = call(&node, "gettxstatus", json!({"nullifier": nf}));
    assert_eq!((st["found"].clone(), st["height"].clone(), st["final"].clone()), (json!(true), json!(h1), json!(false)));
    let st = call(&node, "gettxstatus", json!({"commitment": hex::encode(p1[0].0)}));
    assert_eq!((st["kind"].clone(), st["height"].clone()), (json!("output"), json!(h1)));
    assert_eq!(call(&node, "gettxstatus", json!({"commitment": "ab".repeat(64)}))["found"], false);
    let sum = call(&node, "getblocksummary", json!({"count": 3}));
    assert_eq!(sum["blocks"][0]["height"].as_u64().unwrap(), tip);
    let _ = std::fs::remove_dir_all(&d);
}
