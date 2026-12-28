//! The public light-wallet RPC (`z0d --public-rpc`): only the allowlisted methods are served,
//! a payment can be submitted through it without a token, the limits refuse floods and
//! oversized requests, and the light wallet client (failover, decoy witnesses) works against
//! it. Payments use the context-bound TEST DOUBLE verifier, as in tests/witness_rpc.rs.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::public_rpc::{self, PublicRpcConfig, NOT_PUBLIC, PUBLIC_METHODS};
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, MerklePath, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};
use z0_wallet::light::{spend_witness, RealInput};
use z0_wallet::{NodeRpc, PublicNodes};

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
    let d = std::env::temp_dir().join(format!("z0node-public-{tag}-{}", std::process::id()));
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

fn mine(node: &Mutex<Node>) -> Submitted {
    let mut n = node.lock().unwrap();
    let time = T0 + 120 * (n.height() + 1);
    let t = n.template(ProofFamily::Sha256dAuxPow, "w", time).unwrap();
    n.submit(&t.header.to_bytes(), &seal_for(&t).to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

fn node_with_blocks(tag: &str, blocks: u64) -> Arc<Mutex<Node>> {
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&dir(tag), params(), Arc::new(ContextBound)).unwrap().0));
    for _ in 0..blocks {
        assert_eq!(mine(&node), Submitted::Extended);
    }
    node
}

/// One raw HTTP request; (status, JSON body).
fn http(addr: SocketAddr, method: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    let mut head = format!("{method} / HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let json = text.split_once("\r\n\r\n").and_then(|(_, b)| serde_json::from_str(b).ok()).unwrap_or(Value::Null);
    (status, json)
}

fn post(addr: SocketAddr, method: &str, params: Value) -> (u16, Value) {
    http(addr, "POST", &[], json!({"method": method, "params": params}).to_string().as_bytes())
}

/// Every lowercase string literal of rpc.rs's request dispatch (`handle_with`) that the local
/// RPC serves: all the methods there are (a superset of words is filtered by asking the RPC).
fn served_methods(node: &Mutex<Node>) -> Vec<String> {
    let src = include_str!("../src/rpc.rs");
    let start = src.find("pub fn handle_with").unwrap();
    let end = start + src[start..].find("pub const MAX_REQUEST").unwrap();
    let mut words: Vec<String> = src[start..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|w| !w.is_empty() && w.len() < 40 && w.bytes().all(|b| b.is_ascii_lowercase()))
        .map(str::to_string)
        .collect();
    words.sort();
    words.dedup();
    words.into_iter().filter(|m| rpc::handle(node, &json!({"method": m, "params": {}}))["error"] != "unknown method").collect()
}

#[test]
fn only_allowlisted_methods_are_served() {
    let node = node_with_blocks("allow", 4);
    let served = served_methods(&node);
    // The scan found the dispatch (the administrative methods among them).
    for m in ["getblocktemplate", "submitblock", "submitparentheaders", "getanchorstate", "getpeerinfo", "getmempool", "submitbond", "submitexit", "submitattestation", "submitevidence", "submitvote", "submitvoteevidence", "getvotetarget", "getvotekeys", "getcheckpoint", "getfinality", "getepochinfo", "getvote", "getsupply", "getinfo", "submitpayment"] {
        assert!(served.contains(&m.to_string()), "{m} not found in rpc.rs");
    }
    // Every public method exists on the local RPC.
    for m in PUBLIC_METHODS {
        assert!(served.contains(&m.to_string()), "public method {m} is not an RPC method");
    }
    // Every method that is not on the list is refused, whatever the params.
    let mut refused = 0;
    for m in &served {
        let answer = public_rpc::handle_public(&node, &json!({"method": m, "params": {}}), None);
        if PUBLIC_METHODS.contains(&m.as_str()) {
            assert_ne!(answer["error"], NOT_PUBLIC, "{m} is public");
        } else {
            assert_eq!(answer, json!({"error": NOT_PUBLIC}), "{m} must be refused");
            refused += 1;
        }
    }
    assert!(refused >= 20, "{refused} refused methods");
    for m in ["", "GETINFO", "getinfo ", "debug", "stop", "setgenerate", "dumpwallet"] {
        assert_eq!(public_rpc::handle_public(&node, &json!({"method": m}), None), json!({"error": NOT_PUBLIC}), "{m:?}");
    }
    assert_eq!(public_rpc::handle_public(&node, &json!({"params": {}}), None), json!({"error": NOT_PUBLIC}));
    // getinfo does not report peers.
    let info = public_rpc::handle_public(&node, &json!({"method": "getinfo"}), None);
    assert_eq!(info["result"]["peers"], Value::Null);
    assert_eq!(info["result"]["height"], 4);

    // Over HTTP: no token needed for public methods; refused methods, GET and garbage refused.
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", PublicRpcConfig::default(), None).unwrap();
    assert_eq!(post(p.addr, "getblockcount", json!({})), (200, json!({"result": 4})));
    assert_eq!(post(p.addr, "getblocktemplate", json!({"family": "sha256d"})), (200, json!({"error": NOT_PUBLIC})));
    assert_eq!(post(p.addr, "submitblock", json!({})), (200, json!({"error": NOT_PUBLIC})));
    assert_eq!(post(p.addr, "getpeerinfo", json!({})), (200, json!({"error": NOT_PUBLIC})));
    assert_eq!(http(p.addr, "GET", &[], b"").0, 405);
    assert_eq!(http(p.addr, "POST", &[], b"{not json").0, 400);
    let blocks = post(p.addr, "getblocks", json!({"from": 0, "count": 5, "statements": true})).1;
    assert_eq!(blocks["result"]["blocks"].as_array().unwrap().len(), 5);
}

#[test]
fn limits_refuse_floods_and_oversized_requests() {
    let node = node_with_blocks("limits", 2);
    let cfg = PublicRpcConfig { rate_per_sec: 0.01, burst: 5.0, max_request: 4096, max_small_request: 1024, large_slots: 1, ..PublicRpcConfig::default() };
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", cfg, None).unwrap();
    for _ in 0..5 {
        assert_eq!(post(p.addr, "getblockcount", json!({})).0, 200);
    }
    let (code, body) = post(p.addr, "getblockcount", json!({}));
    assert_eq!((code, body), (429, json!({"error": "rate limited"})));
    // Too large for the listener at all; large but not a payment. A fresh listener, since a
    // large body is charged before it is read.
    let cfg = PublicRpcConfig { rate_per_sec: 0.01, burst: 1000.0, max_request: 4096, max_small_request: 1024, large_slots: 1, ..PublicRpcConfig::default() };
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", cfg, None).unwrap();
    let big = vec![b' '; 5000];
    assert_eq!(http(p.addr, "POST", &[], &big).0, 413);
    let padded = format!("{{\"method\": \"getinfo\", \"pad\": \"{}\"}}", "x".repeat(2000));
    assert_eq!(http(p.addr, "POST", &[], padded.as_bytes()).0, 413);
    // No chunked bodies.
    assert_eq!(http(p.addr, "POST", &[("Transfer-Encoding", "chunked")], b"").0, 411);

    // Behind a trusted proxy each forwarded client has its own bucket; untrusted, the header is
    // ignored.
    let cfg = PublicRpcConfig { rate_per_sec: 0.01, burst: 2.0, trust_proxy: true, ..PublicRpcConfig::default() };
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", cfg, None).unwrap();
    let req = json!({"method": "getblockcount"}).to_string();
    for ip in ["198.51.100.1", "198.51.100.2"] {
        for _ in 0..2 {
            assert_eq!(http(p.addr, "POST", &[("X-Forwarded-For", ip)], req.as_bytes()).0, 200, "{ip}");
        }
        assert_eq!(http(p.addr, "POST", &[("X-Forwarded-For", ip)], req.as_bytes()).0, 429, "{ip}");
    }
}

#[test]
fn staking_submissions_pay_like_payments() {
    for m in ["submitpayment", "submitbond", "submitunbond", "submitexit", "submitattestation"] {
        assert!(public_rpc::carries_proof(m) && public_rpc::is_public(m), "{m}");
        assert_eq!(public_rpc::method_cost(m, &Value::Null), 30.0, "{m}");
    }
    assert_eq!(public_rpc::method_cost("submitfreeregistration", &Value::Null), 30.0);
    for m in ["submitevidence", "submitvoteevidence", "submitregistryupdate", "submitblock"] {
        assert!(!public_rpc::is_public(m), "{m}");
    }

    let node = node_with_blocks("stake", 2);
    let cfg = PublicRpcConfig { rate_per_sec: 0.01, burst: 65.0, max_request: 8192, max_small_request: 1024, ..PublicRpcConfig::default() };
    let p = public_rpc::spawn(node, "127.0.0.1:0", cfg, None).unwrap();
    let bond = json!({"statement_hex": "00".repeat(1000), "proof_hex": "00", "reference_height": 1});
    // A large bond reaches the node, which refuses it; two of them empty the bucket.
    for _ in 0..2 {
        let (code, answer) = post(p.addr, "submitbond", bond.clone());
        assert_eq!(code, 200);
        assert!(answer["error"].as_str().unwrap().starts_with("refused"), "{answer}");
    }
    assert_eq!(post(p.addr, "submitbond", bond).0, 429);
}

/// A payment (test-double proof) spending a fake nullifier, proven at reference 10 under the
/// anchor at height 7.
fn payment(node: &Mutex<Node>) -> (Vec<u8>, Vec<u8>) {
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
    (statement, proof)
}

#[test]
fn light_wallet_submits_and_fails_over() {
    let node = node_with_blocks("submit", 10);
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", PublicRpcConfig::for_node(&node.lock().unwrap()), None).unwrap();
    // The first node is down (nothing listens there): the client moves to the second.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut client = PublicNodes::new(&[format!("http://{dead}"), format!("http://{}", p.addr)]).unwrap();
    assert!(client.third_party());
    let info = client.call("getinfo", json!({})).unwrap();
    assert_eq!(info["height"], 10);
    assert_eq!(client.current_url(), format!("http://{}", p.addr));
    // A node's own refusal is returned, not failed over.
    let e = client.call("getblocktemplate", json!({})).unwrap_err().to_string();
    assert!(e.contains(NOT_PUBLIC), "{e}");

    // Submission through the public listener, without a token.
    let (statement, proof) = payment(&node);
    let r = client.call("submitpayment", json!({"statement_hex": hex::encode(&statement), "proof_hex": hex::encode(&proof), "reference_height": 10})).unwrap();
    assert_eq!(r["reference_height"], 10);
    assert_eq!(node.lock().unwrap().mempool().len(), 1);
    let s = client.call("isspent", json!({"nullifiers": [hex::encode([0x11u8; 64])]})).unwrap();
    assert_eq!(s["pending"], json!([true]));
    // The same payment again is refused by the node (not a transport failure).
    assert!(client.call("submitpayment", json!({"statement_hex": hex::encode(&statement), "proof_hex": hex::encode(&proof), "reference_height": 10})).is_err());
    assert_eq!(mine(&node), Submitted::Extended);
    assert_eq!(client.call("isspent", json!({"nullifiers": [hex::encode([0x11u8; 64])]})).unwrap()["spent"], json!([true]));

    // A wallet of another chain does not use the node.
    let mut wrong = PublicNodes::new(&[format!("http://{}", p.addr)]).unwrap().with_chain(Some([9; 32]));
    assert!(wrong.call("getblockcount", json!({})).unwrap_err().to_string().contains("another chain"));
}

#[test]
fn decoy_witness_through_the_public_node() {
    let node = node_with_blocks("decoys", 40);
    let p = public_rpc::spawn(node.clone(), "127.0.0.1:0", PublicRpcConfig::for_node(&node.lock().unwrap()), None).unwrap();
    let mut client = PublicNodes::new(&[format!("http://{}", p.addr)]).unwrap();
    // A reward note of block 12 (the wallet knows its height and kind from its scan).
    let blocks = client.call("getblocks", json!({"from": 12, "count": 1})).unwrap();
    let c: [u8; 64] = hex::decode(blocks["blocks"][0]["reward_outputs"][0].as_str().unwrap()).unwrap().try_into().unwrap();
    let w = spend_witness(&mut client, &[RealInput { commitment: c, height: 12, reward: true }]).unwrap();
    let inputs = w["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0]["commitment"], hex::encode(c));
    // The path proves the note under the anchor the node chose.
    let n = node.lock().unwrap();
    let ledger = n.chain().ledger();
    let anchor_height = w["anchor_height"].as_u64().unwrap();
    assert_eq!(anchor_height, ledger.branch_final_height(ledger.tip_height()));
    let np = &inputs[0]["note_path"];
    let siblings: Vec<[u8; 64]> = np["siblings"].as_array().unwrap().iter().map(|s| hex::decode(s.as_str().unwrap()).unwrap().try_into().unwrap()).collect();
    let path = MerklePath::new(np["leaf_index"].as_u64().unwrap(), siblings).unwrap();
    assert_eq!(path.root(&ledger.params().chain_id, &c), ledger.note_root_at(anchor_height).unwrap());
    assert_eq!(inputs[0]["origin"]["height"], 12);
}
