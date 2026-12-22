//! The statements index behind `getblocks` and `getstatements`: written as blocks are stored,
//! filled in when missing, and the same answers as reading the blocks.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_256, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, U320};
use z0_node::{public_rpc, rpc, statements, NetworkParams, Node};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const PROOF: usize = 50_000;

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
    let d = std::env::temp_dir().join(format!("z0node-statements-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open(d: &Path) -> Mutex<Node> {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    Mutex::new(Node::open_with_verifier(d, p, Arc::new(Padded)).unwrap().0)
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

fn chain(node: &Mutex<Node>, blocks: u64) {
    for h in 1..=blocks {
        pay(node, h as u8);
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

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Value {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
    assert!(r.get("error").is_none(), "{r}");
    r["result"].clone()
}

/// No run of the proof padding, and fewer bytes than two proofs for the whole chain.
fn assert_holds_no_proofs(index: &Path) {
    let bytes = std::fs::read(index).unwrap();
    assert!(bytes.len() > statements::MAGIC.len() && bytes.len() < 2 * PROOF, "{} bytes", bytes.len());
    assert!(!bytes.windows(256).any(|w| w.iter().all(|b| *b == 0x5A)), "the index holds proof bytes");
}

fn blocks(node: &Mutex<Node>) -> Value {
    call(node, "getblocks", json!({"from": 1, "count": 100, "statements": true}))["blocks"].clone()
}

#[test]
fn getstatements_answers_from_the_index_as_getblocks_does() {
    let d = dir("ranged");
    let node = open(&d);
    chain(&node, 12);
    let all = call(&node, "getstatements", json!({"from": 1, "to": 50}));
    assert_eq!((all["more"].clone(), all["next"].clone(), all["tip_height"].clone()), (json!(false), json!(13), json!(12)));
    let got = all["blocks"].as_array().unwrap();
    let want = blocks(&node);
    assert_eq!(got.len(), 12);
    for (g, w) in got.iter().zip(want.as_array().unwrap()) {
        assert_eq!((&g["height"], &g["id"], &g["payment_statements"], &g["stake_statements"]), (&w["height"], &w["id"], &w["payment_statements"], &w["stake_statements"]));
    }
    // A small answer stops early and says where to go on.
    let part = rpc::get_statements_limited(&node, &json!({"from": 3, "to": 12}), 1).unwrap().0;
    assert_eq!((part["blocks"].as_array().unwrap().len(), part["more"].clone(), part["next"].clone()), (1, json!(true), json!(4)));
    assert!(rpc::handle(&node, &json!({"method": "getstatements", "params": {"from": 0, "to": 3}})).get("error").is_some());
    assert!(rpc::handle(&node, &json!({"method": "getstatements", "params": {"from": 5, "to": 4}})).get("error").is_some());
    let public = public_rpc::handle_public(&node, &json!({"method": "getstatements", "params": {"from": 1, "to": 2}}), None);
    assert_eq!(public["result"]["blocks"].as_array().map(Vec::len), Some(2));
}

#[test]
fn a_lost_index_is_rebuilt_and_the_answers_stay_the_same() {
    let d = dir("lost");
    let node = open(&d);
    chain(&node, 8);
    let index = d.join(statements::INDEX_FILE);
    assert_holds_no_proofs(&index);
    let before = blocks(&node);
    drop(node);
    std::fs::remove_file(&index).unwrap();
    let node = open(&d);
    assert_eq!(statements::fill(&node).unwrap(), 8);
    assert_eq!(statements::fill(&node).unwrap(), 0);
    assert_eq!(blocks(&node), before);
    assert_holds_no_proofs(&index);
    // A damaged entry is passed over and the block read from the store.
    drop(node);
    let mut bytes = std::fs::read(&index).unwrap();
    let last = bytes.len() - 40;
    bytes[last] ^= 1;
    std::fs::write(&index, &bytes).unwrap();
    let node = open(&d);
    assert_eq!(blocks(&node), before);
    assert_eq!(statements::fill(&node).unwrap(), 0, "the read put the entry back");
}

#[test]
fn an_index_that_kept_whole_blocks_is_built_again_without_proofs() {
    let d = dir("whole");
    let node = open(&d);
    chain(&node, 8);
    let before = blocks(&node);
    // What a release before this one wrote: whole blocks, no file magic.
    let mut old = Vec::new();
    {
        let n = node.lock().unwrap();
        for h in 1..=8 {
            let (id, r) = n.best_ref_at(h).unwrap();
            let (_, b) = n.best_block_at(h).unwrap();
            assert!(b.body.len() > PROOF);
            let mut entry = r.offset.to_be_bytes().to_vec();
            entry.extend_from_slice(&id);
            entry.extend_from_slice(&((b.header.len() + b.body.len()) as u32).to_be_bytes());
            entry.extend_from_slice(&b.header);
            entry.extend_from_slice(&b.body);
            let mut c = Sha3_256::new();
            c.update(b"z0.node.statements.v1");
            c.update(&entry);
            entry.extend_from_slice(&c.finalize());
            old.extend_from_slice(&entry);
        }
    }
    drop(node);
    let index = d.join(statements::INDEX_FILE);
    std::fs::write(&index, &old).unwrap();
    let node = open(&d);
    assert_eq!(statements::fill(&node).unwrap(), 8);
    assert_holds_no_proofs(&index);
    assert_eq!(blocks(&node), before);
}
