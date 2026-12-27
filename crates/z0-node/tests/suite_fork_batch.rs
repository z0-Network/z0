//! The second payment suite fork: suite 4 (suite 3's circuit with the batch shapes, kind
//! `pa2-d2g-pqzk`) from `BATCH`, suite 3 retired one payment window later, on a chain that had
//! the first fork (suite 3 from `FIRST`). Each suite's verifier is a TEST DOUBLE bound to its
//! package name, the statement and the ledger's context. Also the compiled table of main and
//! test: suite 4 joins it at the height of release 2.0.0 only.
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
use z0_node::params::{PaymentSuiteFork, PaymentSuitePins, PQZK_PARAMS_ID};
use z0_node::profile::{check_fork_table, rules, Profile};
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const FIRST: u64 = 2;
const BATCH: u64 = 5;
const WINDOW: u64 = 2;
const KIND: &str = "pa2-d2g-pqzk";

struct NameBound(String);

fn proof_for(name: &str, statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(name.as_bytes());
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for NameBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(&self.0, s, c).as_slice()).then_some(()).ok_or_else(|| "proof not of this suite".into())
    }
}

fn pins(suite: u16, kind: &str, activation_height: u64) -> PaymentSuitePins {
    PaymentSuitePins {
        suite,
        name: format!("PA2-{suite}"),
        kind: kind.into(),
        protocol_version: None,
        activation_height,
        sunset_height: None,
        keys: format!("pa2-{suite}"),
        manifest_sha3_512: format!("{suite:02x}").repeat(64),
        params_id: PQZK_PARAMS_ID.into(),
    }
}

fn params(batch: bool) -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p.payment_window = WINDOW;
    p.payment_suites = vec![pins(2, "pa2-d2-pqzk", 0)];
    p.payment_forks = vec![PaymentSuiteFork { suite: pins(3, KIND, FIRST), retires: 2, retirement_height: Some(FIRST + WINDOW) }];
    if batch {
        p.payment_forks.push(PaymentSuiteFork { suite: pins(4, KIND, BATCH), retires: 3, retirement_height: Some(BATCH + WINDOW) });
    }
    p
}

fn open(tag: &str, batch: bool) -> Mutex<Node> {
    let d: PathBuf = std::env::temp_dir().join(format!("z0node-batch-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let loader = Arc::new(|p: &PaymentSuitePins| Arc::new(NameBound(p.name.clone())) as Arc<dyn PaymentProofVerifier>);
    Mutex::new(Node::open_with_suite_loader(&d, params(batch), loader).unwrap().0)
}

fn mine(node: &Mutex<Node>, h: u64) -> TemplateInfo {
    let time = T0 + 60 * h;
    let t = node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    let r = node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time);
    assert_eq!(r.map_err(|e| format!("{e:?}")).unwrap(), Submitted::Extended, "height {h}");
    t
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

/// A payment proven for suite `suite`'s package, sent as suite `suite`.
fn submit(node: &Mutex<Node>, nullifier: u8, suite: u16) -> Result<Value, String> {
    let s = statement(node, nullifier);
    let p = {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        proof_for(&format!("PA2-{suite}"), &s, &l.expected_context(l.note_root_at(0).unwrap()))
    };
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p), "proof_suite": suite}}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn active_next(node: &Mutex<Node>) -> Vec<u64> {
    let s = rpc::handle(node, &json!({"method": "getpaymentsuites"}))["result"].clone();
    s["suites"].as_array().unwrap().iter().filter(|s| s["active_next"] == true && s["suite"] != 1).map(|s| s["suite"].as_u64().unwrap()).collect()
}

const INACTIVE: &str = "no payment suite with this id is active";

#[test]
fn suite_4_is_refused_before_its_height_and_taken_after() {
    let node = open("heights", true);
    let effective = params(true).effective_payment_suites().unwrap();
    assert_eq!(
        effective.iter().map(|s| (s.suite, s.activation_height, s.sunset_height)).collect::<Vec<_>>(),
        [(2, 0, Some(FIRST + WINDOW)), (3, FIRST, Some(BATCH + WINDOW)), (4, BATCH, None)]
    );
    assert_eq!(active_next(&node), [2]);
    assert!(submit(&node, 1, 4).unwrap_err().contains(INACTIVE));
    mine(&node, 1);
    // From the first fork: suite 3 taken, suite 4 still refused.
    assert_eq!(active_next(&node), [2, 3]);
    submit(&node, 2, 3).unwrap();
    assert!(submit(&node, 3, 4).unwrap_err().contains(INACTIVE));
    mine(&node, 2);
    mine(&node, 3);
    assert_eq!(active_next(&node), [3]);
    assert!(submit(&node, 3, 4).unwrap_err().contains(INACTIVE), "one block before the fork");
    mine(&node, 4);
    // From the second fork: both, and a proof of one package is not one of the other.
    assert_eq!(active_next(&node), [3, 4]);
    assert!(submit(&node, 3, 4).is_ok());
    submit(&node, 4, 3).unwrap();
    let t = mine(&node, 5);
    assert_eq!(t.body.payments.iter().map(|p| p.proof_suite).collect::<std::collections::BTreeSet<_>>(), [3, 4].into());
    mine(&node, 6);
    // Suite 3 retired one window later.
    assert_eq!(active_next(&node), [4]);
    assert!(submit(&node, 5, 3).unwrap_err().contains(INACTIVE));
    submit(&node, 5, 4).unwrap();
    let t = mine(&node, 7);
    assert_eq!(t.body.payments.len(), 1);
    assert!(node.lock().unwrap().chain().ledger().is_spent(&[5; 64]));
}

#[test]
fn a_node_without_the_second_fork_never_takes_suite_4() {
    let node = open("without", false);
    for h in 1..=7 {
        assert!(submit(&node, 10 + h as u8, 4).unwrap_err().contains(INACTIVE), "height {h}");
        mine(&node, h);
    }
    assert_eq!(active_next(&node), [3]);
}

#[test]
fn the_release_table_adds_suite_4_at_the_weekly_keys_height() {
    let first = rules::PaymentForkRule::d2g(rules::FORK_HEIGHT, Some(rules::FORK_HEIGHT + rules::PAYMENT_WINDOW));
    let rows = rules::PaymentForkRule::rows(rules::ROWS_HEIGHT, Some(rules::ROWS_HEIGHT + rules::PAYMENT_WINDOW));
    let expected = match rules::WEEKLY_KEYS_FROM {
        Some(h) => vec![first, rules::PaymentForkRule::batch(h, Some(h + rules::PAYMENT_WINDOW)), rows],
        None => vec![first],
    };
    assert_eq!(rules::PAYMENT_FORKS, expected.as_slice());
    assert_eq!((rows.suite, rows.kind, rows.retires), (5, "pa2-d2w-pqzk", 4));
    assert_eq!(rows.activation_height, z0_ledger::z0_core::RULES_HEIGHT);
    assert_eq!(rows.retirement_height, Some(z0_ledger::z0_core::RULES_HEIGHT + rules::PAYMENT_WINDOW));
    // The table of a release that sets the height passes the startup checks.
    let h = 4 * 20_160;
    let batch = rules::PaymentForkRule::batch(h, Some(h + rules::PAYMENT_WINDOW));
    assert_eq!((batch.suite, batch.kind, batch.retires), (4, KIND, 3));
    for (a, b) in [(batch.main, first.main), (batch.test, first.test)] {
        assert_ne!(a.manifest_sha3_512, b.manifest_sha3_512);
        assert_ne!(a.keys, b.keys);
    }
    for p in [Profile::Main, Profile::Test] {
        check_fork_table(p, &[first, batch], rules::FORK_FLOOR).unwrap();
        let bad = |e: rules::PaymentForkRule| check_fork_table(p, &[first, e], rules::FORK_FLOOR).unwrap_err();
        assert!(bad(rules::PaymentForkRule { retirement_height: Some(h + 1), ..batch }).contains("payment window"));
        assert!(bad(rules::PaymentForkRule { activation_height: rules::FORK_HEIGHT, ..batch }).contains("before the suite it retires"));
        assert!(bad(rules::PaymentForkRule { suite: 3, ..batch }).contains("already in use"));
        // Without the first fork there is no suite 3 to retire.
        assert!(check_fork_table(p, &[batch], rules::FORK_FLOOR).unwrap_err().contains("not configured"));
    }
}
