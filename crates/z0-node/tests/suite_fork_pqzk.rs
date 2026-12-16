//! The payment suite fork with REAL proofs: suite 2 (`pa2-d2-pqzk`, launch circuits) from
//! genesis, suite 3 (`pa2-d2g-pqzk`, circuit revision 2 with the Keccak GKR) from `ACTIVATION`, suite 2 retired from
//! `RETIREMENT`. A node with the real verifiers of both kinds and a d2 wallet proving with
//! `pa2-prover` (feature `pqzk`). Ignored by default:
//!   Z0_PA2_PROVER=<pa2-prover of the pqzk build>
//!   Z0_PA2_KEYS=<`export_keys d2 <dir> --maturity 10080 --note 3 1x2`>
//!   Z0_PA2G_KEYS=<`export_keys d2g <dir> --maturity 10080 --note 3 1x2`>
//!   cargo test --release -p z0-node --features pqzk --test suite_fork_pqzk -- --include-ignored --nocapture
//!
//! Before the activation height a suite 3 proof is refused and the suite 2 proof of the same
//! payment is mined. In the overlap both suites are mined, and a proof of one suite is refused
//! under the other. From the retirement height a suite 2 proof is refused and the suite 3 proof
//! of the same payment is mined. A restart replays every block under the same rules.
#![cfg(feature = "pqzk")]
mod wallet_flow;

use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use sha3::{Digest, Sha3_512};
use wallet_flow::*;
use z0_node::params::{payment_kind_params_id, PaymentSuiteFork, PaymentSuitePins};
use z0_node::Node;
use z0_wallet::{check_suite, prepare_send, prove, record_pending, submit_suite, sync, NodeRpc, Pa2Config, PreparedSend, ProverConfig, SendRequest, Wallet};

const REWARDS: u64 = 4;
const ACTIVATION: u64 = 10_090;
const RETIREMENT: u64 = 10_100;
const WINDOW: u64 = 8;

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn manifest_pin(keys: &Path) -> String {
    hex::encode(Sha3_512::digest(std::fs::read(keys.join("manifest.txt")).expect("manifest.txt")))
}

fn suite_pins(suite: u16, kind: &str, keys: &Path, activation_height: u64) -> PaymentSuitePins {
    PaymentSuitePins {
        suite,
        name: kind.to_ascii_uppercase(),
        kind: kind.into(),
        protocol_version: None,
        activation_height,
        sunset_height: None,
        keys: keys.to_string_lossy().into_owned(),
        manifest_sha3_512: manifest_pin(keys),
        params_id: payment_kind_params_id(kind).expect("payment kind").into(),
    }
}

fn prover(exe: &Path, suite: u16, kind: &str, keys: &Path, work: &Path) -> ProverConfig {
    let p = Pa2Config { exe: exe.into(), suite, kind: kind.into(), keys: keys.into(), manifest_sha3_512: manifest_pin(keys), cache: work.join(format!("cache-{suite}")) };
    ProverConfig { nice: None, work_dir: Some(work.into()), ..ProverConfig::pa2(p) }
}

struct Chain<'a> {
    node: &'a Mutex<Node>,
    a: Wallet,
    a_path: PathBuf,
    b: Wallet,
    d2: ProverConfig,
    d2g: ProverConfig,
}

impl Chain<'_> {
    fn prepare(&mut self) -> PreparedSend {
        sync(&mut self.a, &mut InProcess(self.node)).unwrap();
        let keys = self.a.unlock(PASS).unwrap();
        let amount = self.a.scan().notes.iter().filter(|n| n.spent_height.is_none()).map(|n| n.amount).max().unwrap() / 3;
        let req = SendRequest { recipient: self.b.capability().to_vec(), label: "B".into(), amount, fee: FEE };
        prepare_send(&self.a, &keys, &mut InProcess(self.node), &req).unwrap()
    }

    fn proof(&self, p: &PreparedSend, suite: u16) -> Vec<u8> {
        let cfg = if suite == 2 { &self.d2 } else { &self.d2g };
        let out = prove(cfg, &p.prover_input, &mut |_| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(out.proof_suite, suite);
        eprintln!("suite {suite} proof: {} bytes in {:.1} s", out.proof.len(), out.elapsed.as_secs_f64());
        out.proof
    }

    fn refused(&self, p: &PreparedSend, proof: &[u8], suite: u16, why: &str) {
        let e = submit_suite(&mut InProcess(self.node), p, proof, suite).expect_err(why);
        eprintln!("refused at next height {} ({why}): {e}", self.node.lock().unwrap().height() + 1);
    }

    fn mined(&mut self, p: &PreparedSend, proof: &[u8], suite: u16) {
        let s = submit_suite(&mut InProcess(self.node), p, proof, suite).unwrap_or_else(|e| panic!("suite {suite} admitted: {e}"));
        record_pending(&mut self.a, p, &s, 0);
        self.a.save(&self.a_path).unwrap();
        let h = self.node.lock().unwrap().height() + 1;
        assert_eq!(mine(self.node, "someone-else"), 1, "block {h} carries the suite {suite} payment");
        let spent = InProcess(self.node).call("isspent", serde_json::json!({"nullifiers": [p.nullifiers[0]]})).unwrap();
        assert_eq!(spent["spent"], serde_json::json!([true]));
        eprintln!("suite {suite} payment mined at {h}");
    }

    fn mine_to(&self, height: u64) {
        while self.node.lock().unwrap().height() < height {
            mine(self.node, "someone-else");
        }
    }
}

#[test]
#[ignore = "real payment proofs of two suites on the CPU (see the module docs)"]
fn payments_cross_the_suite_fork() {
    let d = dir("fork-pqzk");
    let exe = PathBuf::from(var("Z0_PA2_PROVER"));
    let (keys2, keys3) = (PathBuf::from(var("Z0_PA2_KEYS")), PathBuf::from(var("Z0_PA2G_KEYS")));
    let mut p = params();
    p.note_version = Some(3);
    let mut p = p.with_dev_development();
    p.payment_window = WINDOW;
    p.payment_suites = vec![suite_pins(2, "pa2-d2-pqzk", &keys2, 0)];
    p.payment_forks = vec![PaymentSuiteFork { suite: suite_pins(3, "pa2-d2g-pqzk", &keys3, ACTIVATION), retires: 2, retirement_height: Some(RETIREMENT) }];
    let node = Mutex::new(Node::open_with(&d.join("node"), p.clone()).unwrap().0);

    let d2 = prover(&exe, 2, "pa2-d2-pqzk", &keys2, &d);
    let d2g = prover(&exe, 3, "pa2-d2g-pqzk", &keys3, &d);
    for cfg in [&d2, &d2g] {
        cfg.check().unwrap();
    }
    check_suite(&d2, &mut InProcess(&node)).expect("the wallet's manifest is the node's");
    assert!(check_suite(&d2g, &mut InProcess(&node)).is_err(), "suite 3 is not offered before its activation height");
    let binding = |pk: &[u8]| z0_wallet::prover::owner_binding(&exe, "pa2-d2-pqzk", pk);
    let make = |path: &Path| {
        let form = z0_wallet::CapabilityForm::V3(Some(("pa2-d2-pqzk", &binding)));
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, z0_wallet::KdfParams::insecure_for_tests(), form).unwrap();
        w.save_new(path).unwrap();
        w
    };
    let a_path = d.join("a.json");
    let (a, b) = (make(&a_path), make(&d.join("b.json")));
    for _ in 0..REWARDS {
        mine(&node, a.capability_hex());
    }
    let mut c = Chain { node: &node, a, a_path, b, d2, d2g };
    c.mine_to(10_080 + REWARDS);

    // Before the fork: suite 3 is not active yet, suite 2 is.
    let p1 = c.prepare();
    let n1 = c.proof(&p1, 3);
    c.refused(&p1, &n1, 3, "suite 3 before its activation height");
    let l1 = c.proof(&p1, 2);
    c.refused(&p1, &n1, 2, "a suite 3 proof under suite 2");
    c.mined(&p1, &l1, 2);

    // The overlap [ACTIVATION, RETIREMENT): both suites, each with its own proofs only.
    c.mine_to(ACTIVATION - 1);
    check_suite(&c.d2g, &mut InProcess(c.node)).expect("suite 3 is offered for the activation block");
    let p2 = c.prepare();
    let n2 = c.proof(&p2, 3);
    c.refused(&p2, &n2, 2, "a suite 3 proof under suite 2");
    c.mined(&p2, &n2, 3);
    let p3 = c.prepare();
    let l3 = c.proof(&p3, 2);
    c.refused(&p3, &l3, 3, "a suite 2 proof under suite 3");
    c.mined(&p3, &l3, 2);

    // From the retirement height: suite 2 refused, suite 3 mined.
    c.mine_to(RETIREMENT - 1);
    let p4 = c.prepare();
    let l4 = c.proof(&p4, 2);
    c.refused(&p4, &l4, 2, "suite 2 at its retirement height");
    let n4 = c.proof(&p4, 3);
    c.mined(&p4, &n4, 3);
    let tip = node.lock().unwrap().height();
    assert_eq!(tip, RETIREMENT);

    drop(c);
    drop(node);
    let (again, _) = Node::open_with(&d.join("node"), p).unwrap();
    assert_eq!(again.height(), tip, "the store replays across both heights");
    drop(again);
    let _ = std::fs::remove_dir_all(&d);
}
