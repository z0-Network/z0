//! The payment suite forks with REAL proofs: an old suite from genesis, a new one from
//! `ACTIVATION`, the old one retired from `RETIREMENT`. A node with the real verifiers of both
//! kinds and a d2 wallet proving with `pa2-prover` (feature `pqzk`). Two forks: suite 2
//! (`pa2-d2-pqzk`) to suite 3 (`pa2-d2g-pqzk`), and suite 4 (`pa2-d2g-pqzk`) to suite 5
//! (`pa2-d2w-pqzk`). Ignored by default:
//!   Z0_PA2_PROVER=<pa2-prover of the pqzk build>
//!   Z0_PA2_KEYS=<`export_keys d2 <dir> --maturity 10080 --note 3 1x2`>
//!   Z0_PA2G_KEYS=<`export_keys d2g <dir> --maturity 10080 --note 3 1x2`>
//!   Z0_PA2W_KEYS=<`export_keys d2w <dir> --maturity 10080 --note 3 1x2@19`>
//!   cargo test --release -p z0-node --features pqzk --test suite_fork_pqzk -- --include-ignored --nocapture
//!
//! Before the activation height a new suite proof is refused and the old suite proof of the same
//! payment is mined. In the overlap both suites are mined, and a proof of one suite is refused
//! under the other. From the retirement height an old suite proof is refused and the new suite
//! proof of the same payment is mined. A restart replays every block under the same rules.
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
    old: (u16, ProverConfig),
    new: (u16, ProverConfig),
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
        let cfg = if suite == self.old.0 { &self.old.1 } else { &self.new.1 };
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
    cross("fork-pqzk", (2, "pa2-d2-pqzk", "Z0_PA2_KEYS"), (3, "pa2-d2g-pqzk", "Z0_PA2G_KEYS"));
}

#[test]
#[ignore = "real payment proofs of two suites on the CPU (see the module docs)"]
fn payments_cross_the_row_layout_fork() {
    cross("fork-rows", (4, "pa2-d2g-pqzk", "Z0_PA2G_KEYS"), (5, "pa2-d2w-pqzk", "Z0_PA2W_KEYS"));
}

/// One fork from suite `old` to suite `new`, each `(suite, kind, key directory variable)`.
fn cross(tag: &str, old: (u16, &str, &str), new: (u16, &str, &str)) {
    let d = dir(tag);
    let exe = PathBuf::from(var("Z0_PA2_PROVER"));
    let (keys_old, keys_new) = (PathBuf::from(var(old.2)), PathBuf::from(var(new.2)));
    let (o, n) = (old.0, new.0);
    let mut p = params();
    p.note_version = Some(3);
    let mut p = p.with_dev_development();
    p.payment_window = WINDOW;
    p.payment_suites = vec![suite_pins(o, old.1, &keys_old, 0)];
    p.payment_forks = vec![PaymentSuiteFork { suite: suite_pins(n, new.1, &keys_new, ACTIVATION), retires: o, retirement_height: Some(RETIREMENT) }];
    let node = Mutex::new(Node::open_with(&d.join("node"), p.clone()).unwrap().0);

    let cfg_old = prover(&exe, o, old.1, &keys_old, &d);
    let cfg_new = prover(&exe, n, new.1, &keys_new, &d);
    for cfg in [&cfg_old, &cfg_new] {
        cfg.check().unwrap();
    }
    check_suite(&cfg_old, &mut InProcess(&node)).expect("the wallet's manifest is the node's");
    assert!(check_suite(&cfg_new, &mut InProcess(&node)).is_err(), "the new suite is not offered before its activation height");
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
    let mut c = Chain { node: &node, a, a_path, b, old: (o, cfg_old), new: (n, cfg_new) };
    c.mine_to(10_080 + REWARDS);

    // Before the fork: only the old suite is active.
    let p1 = c.prepare();
    let n1 = c.proof(&p1, n);
    c.refused(&p1, &n1, n, "the new suite before its activation height");
    let l1 = c.proof(&p1, o);
    c.refused(&p1, &n1, o, "a new suite proof under the old suite");
    c.mined(&p1, &l1, o);

    // The overlap [ACTIVATION, RETIREMENT): both suites, each with its own proofs only.
    c.mine_to(ACTIVATION - 1);
    check_suite(&c.new.1, &mut InProcess(c.node)).expect("the new suite is offered for the activation block");
    let p2 = c.prepare();
    let n2 = c.proof(&p2, n);
    c.refused(&p2, &n2, o, "a new suite proof under the old suite");
    c.mined(&p2, &n2, n);
    let p3 = c.prepare();
    let l3 = c.proof(&p3, o);
    c.refused(&p3, &l3, n, "an old suite proof under the new suite");
    c.mined(&p3, &l3, o);

    // From the retirement height: the old suite refused, the new one mined.
    c.mine_to(RETIREMENT - 1);
    let p4 = c.prepare();
    let l4 = c.proof(&p4, o);
    c.refused(&p4, &l4, o, "the old suite at its retirement height");
    let n4 = c.proof(&p4, n);
    c.mined(&p4, &n4, n);
    let tip = node.lock().unwrap().height();
    assert_eq!(tip, RETIREMENT);

    drop(c);
    drop(node);
    let (again, _) = Node::open_with(&d.join("node"), p).unwrap();
    assert_eq!(again.height(), tip, "the store replays across both heights");
    drop(again);
    let _ = std::fs::remove_dir_all(&d);
}
