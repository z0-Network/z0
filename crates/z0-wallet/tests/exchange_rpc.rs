//! The wallet server against an embedded z0 node: a background sync keeps the served wallet
//! current, reads answer from memory while the node is slow, the wallet file is written only
//! when something changed, and deposits become safe to credit at the credit depth.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_mining::treasury::TreasuryParams;
use z0_mining::Seal;
use z0_node::{rpc, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::wallet_rpc::{NodeFactory, WalletService};
use z0_wallet::{KdfParams, NodeRpc, Wallet, WalletError};

const PASS: &[u8] = b"integration passphrase";

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0wallet-xrpc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// The node's RPC handler in-process; while `slow` is set every call takes a second.
struct InProcess {
    node: Arc<Mutex<Node>>,
    slow: Arc<AtomicBool>,
}

impl NodeRpc for InProcess {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        if self.slow.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(1));
        }
        unwrap_response(rpc::handle(&self.node, &json!({"method": method, "params": params})))
    }
}

fn mine(node: &Mutex<Node>, payout: &str) {
    let t = rpc::handle(node, &json!({"method": "getblocktemplate", "params": {"family": "qpow", "payout": payout}}));
    let r = &t["result"];
    assert!(r.is_object(), "{t}");
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target: [u8; 32] = hex::decode(r["target_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let height = r["height"].as_u64().unwrap();
    let seal = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(height as u8, TreasuryParams::dev().quantus_rewards_preimage), commitment, &target, 1 << 24).unwrap());
    let sub = rpc::handle(node, &json!({"method": "submitblock", "params": {"header_hex": r["header_hex"], "body_hex": r["body_hex"], "seal_hex": hex::encode(seal.to_bytes())}}));
    assert_eq!(sub["result"], "extended", "{sub}");
}

fn call(s: &WalletService, method: &str, params: Value) -> Value {
    let v = s.handle(&json!({"method": method, "params": params}));
    assert!(v.get("error").is_none(), "{method}: {v}");
    v["result"].clone()
}

fn wait_height(s: &WalletService, height: u64) -> Value {
    let start = Instant::now();
    loop {
        let v = call(s, "get_height", json!({}));
        if v["height"] == height && v["sync_error"].is_null() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "the background sync did not reach {height}: {v}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn file(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn a_background_sync_serves_reads_from_memory_and_saves_only_changes() {
    let d = dir("bg");
    let node = Arc::new(Mutex::new(Node::open_with(&d.join("node"), z0_node::NetworkParams::dev(rpc::now() - 3600)).unwrap().0));
    let wallet = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    let path = d.join("hot.json");
    wallet.save_new(&path).unwrap();
    let cap = wallet.capability_hex().to_string();
    for payout in [cap.as_str(), "someone-else", cap.as_str()] {
        mine(&node, payout);
    }
    let slow = Arc::new(AtomicBool::new(false));
    let factory: NodeFactory = {
        let (node, slow) = (node.clone(), slow.clone());
        Arc::new(move || Box::new(InProcess { node: node.clone(), slow: slow.clone() }) as Box<dyn NodeRpc>)
    };
    let keys = wallet.unlock(PASS).unwrap();
    let s = Arc::new(WalletService::new(wallet, path.clone(), Some(keys), factory, None).with_credit_depth(3));
    s.background_sync(Duration::from_millis(50));

    let h = wait_height(&s, 3);
    assert!(h["synced_unix"].as_u64().unwrap() > 0 && h["sync_error"].is_null(), "{h}");
    // Rewards at 1 and 3: the first is 3 confirmations deep, safe without finality.
    let t = call(&s, "get_transfers", json!({}));
    let seen: Vec<(u64, u64, bool, bool)> = t["transfers"].as_array().unwrap().iter().map(|t| (t["height"].as_u64().unwrap(), t["confirmations"].as_u64().unwrap(), t["final"].as_bool().unwrap(), t["safe"].as_bool().unwrap())).collect();
    assert_eq!(t["credit_depth"], 3);
    assert_eq!(seen.iter().map(|x| (x.0, x.1, x.3 || x.2)).collect::<Vec<_>>(), [(1, 3, true), (3, 1, seen[1].2)]);

    // Nothing new: syncs and reads leave the file as it is.
    std::thread::sleep(Duration::from_millis(200));
    let before = file(&path);
    for _ in 0..5 {
        call(&s, "get_balance", json!({}));
        call(&s, "get_transfers", json!({}));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(file(&path), before, "no change, no write");

    // A slow node holds up the sync, not the reads.
    slow.store(true, Ordering::SeqCst);
    mine(&node, &cap);
    s.sync_soon();
    std::thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    let b = call(&s, "get_balance", json!({}));
    let t = call(&s, "get_transfers", json!({}));
    assert!(start.elapsed() < Duration::from_millis(500), "reads waited {:?} for the node", start.elapsed());
    assert_eq!((b["height"].as_u64(), t["transfers"].as_array().unwrap().len()), (Some(3), 2), "the state of the last sync");
    slow.store(false, Ordering::SeqCst);
    wait_height(&s, 4);
    assert_eq!(call(&s, "get_transfers", json!({}))["transfers"].as_array().unwrap().len(), 3);
    // What a sync finds is written with the next save, minutes apart: a restart before it
    // reads those blocks again.
    assert_eq!(file(&path), before, "the file was written a moment ago");
    let reopened = Wallet::open(&path, PASS).unwrap();
    assert_eq!(reopened.scan().notes.len(), 2);

    // `refresh` syncs at once whatever the timer says.
    mine(&node, "someone-else");
    assert_eq!(call(&s, "refresh", json!({}))["height"], 5);
    s.cancel_jobs();
    std::fs::remove_dir_all(&d).ok();
}

/// Without a background sync every read syncs first, as before.
#[test]
fn without_a_background_sync_every_read_is_current() {
    let d = dir("fg");
    let node = Arc::new(Mutex::new(Node::open_with(&d.join("node"), z0_node::NetworkParams::dev(rpc::now() - 3600)).unwrap().0));
    let wallet = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    let path = d.join("hot.json");
    wallet.save_new(&path).unwrap();
    let cap = wallet.capability_hex().to_string();
    let factory: NodeFactory = {
        let node = node.clone();
        Arc::new(move || Box::new(InProcess { node: node.clone(), slow: Arc::new(AtomicBool::new(false)) }) as Box<dyn NodeRpc>)
    };
    let keys = wallet.unlock(PASS).unwrap();
    let s = WalletService::new(wallet, path.clone(), Some(keys), factory, None);
    mine(&node, &cap);
    assert_eq!(call(&s, "get_balance", json!({}))["height"], 1);
    mine(&node, &cap);
    let t = call(&s, "get_transfers", json!({}));
    assert_eq!((t["height"].as_u64(), t["transfers"].as_array().unwrap().len(), t["credit_depth"].as_u64()), (Some(2), 2, Some(40)));
    assert_eq!(t["transfers"][0]["safe"], t["transfers"][0]["final"], "two blocks are not the default depth");
    std::fs::remove_dir_all(&d).ok();
}
