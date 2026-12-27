//! A payment suite fork on a running node: suite 3 (`pa2-d2n-pqzk`) from height 3, suite 2
//! (`pa2-d2-pqzk`) retired from height 6. Each suite's verifier is a TEST DOUBLE bound to its
//! kind, the statement and the ledger's context, so a proof of one suite never passes as the
//! other. Admission, mempool pruning, templates, blocks, reorganization, `getpaymentsuites`
//! and a node without the fork are checked against the same heights.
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
use z0_node::params::{PaymentKind, PaymentSuiteFork, PaymentSuitePins, PQZK_PARAMS_ID};
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const ACTIVATION: u64 = 3;
const RETIREMENT: u64 = 6;

struct KindBound(String);

fn proof_for(kind: &str, statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(kind.as_bytes());
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for KindBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(&self.0, s, c).as_slice()).then_some(()).ok_or_else(|| "proof not of this suite".into())
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-fork-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn pins(suite: u16, kind: &str, activation_height: u64) -> PaymentSuitePins {
    PaymentSuitePins {
        suite,
        name: kind.to_ascii_uppercase(),
        kind: kind.into(),
        protocol_version: None,
        activation_height,
        sunset_height: None,
        keys: kind.into(),
        manifest_sha3_512: format!("{suite:02x}").repeat(64),
        params_id: PQZK_PARAMS_ID.into(),
    }
}

fn d2n_fork() -> PaymentSuiteFork {
    PaymentSuiteFork { suite: pins(3, "pa2-d2n-pqzk", ACTIVATION), retires: 2, retirement_height: Some(RETIREMENT) }
}

fn params(fork: bool) -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p.payment_window = 2;
    p.payment_suites = vec![pins(2, "pa2-d2-pqzk", 0)];
    if fork {
        p.payment_forks = vec![d2n_fork()];
    }
    p
}

fn open_dir(d: &std::path::Path, fork: bool) -> Mutex<Node> {
    let loader = Arc::new(|p: &PaymentSuitePins| Arc::new(KindBound(p.kind.clone())) as Arc<dyn PaymentProofVerifier>);
    Mutex::new(Node::open_with_suite_loader(d, params(fork), loader).unwrap().0)
}

fn open(tag: &str, fork: bool) -> Mutex<Node> {
    open_dir(&dir(tag), fork)
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

fn template(node: &Mutex<Node>, time: u64) -> TemplateInfo {
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap()
}

fn submit_block(node: &Mutex<Node>, t: &TemplateInfo, time: u64) -> Result<Submitted, String> {
    let seal = seal_for(t);
    node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).map_err(|e| format!("{e:?}"))
}

/// Mine the node's own template (with its mempool) at height `h`.
fn mine(node: &Mutex<Node>, h: u64) -> TemplateInfo {
    let t = template(node, T0 + 60 * h);
    assert_eq!(submit_block(node, &t, T0 + 60 * h).unwrap(), Submitted::Extended, "height {h}");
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

/// A payment proven under `kind` against the context of the next block, sent as suite `suite`.
fn submit(node: &Mutex<Node>, nullifier: u8, kind: &str, suite: u16) -> Result<Value, String> {
    let s = statement(node, nullifier);
    let p = {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        proof_for(kind, &s, &l.expected_context(l.note_root_at(0).unwrap()))
    };
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&s), "proof_hex": hex::encode(&p), "proof_suite": suite}}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_string()),
        None => Ok(r["result"].clone()),
    }
}

const D2: (&str, u16) = ("pa2-d2-pqzk", 2);
const D2N: (&str, u16) = ("pa2-d2n-pqzk", 3);

fn suites(node: &Mutex<Node>) -> Value {
    rpc::handle(node, &json!({"method": "getpaymentsuites"}))["result"].clone()
}

fn active_next(node: &Mutex<Node>, suite: u16) -> bool {
    suites(node)["suites"].as_array().unwrap().iter().find(|s| s["suite"] == suite).map(|s| s["active_next"] == true).unwrap_or(false)
}

fn mempool_count(node: &Mutex<Node>) -> u64 {
    rpc::handle(node, &json!({"method": "getmempool"}))["result"]["count"].as_u64().unwrap()
}

#[test]
fn kinds_are_mapped_explicitly() {
    for k in PaymentKind::ALL {
        assert_eq!(PaymentKind::parse(k.name()), Some(k));
    }
    assert_eq!(PaymentKind::parse("pa2-d2n-pqzk"), Some(PaymentKind::Pa2D2nPqzk));
    assert_eq!(PaymentKind::parse("pa2-d2g-pqzk"), Some(PaymentKind::Pa2D2gPqzk));
    assert!(PaymentKind::Pa2D2gPqzk.d2_binding() && PaymentKind::Pa2D2gPqzk.zero_knowledge());
    assert!(PaymentKind::Pa2D2nPqzk.d2_binding() && PaymentKind::Pa2D2nPqzk.zero_knowledge());
    for unknown in ["pa2-d2x", "pa2-d2-pqzk2", "pa2-d2n", "PA2-D2", "pa2-d2n-pqzk "] {
        assert_eq!(PaymentKind::parse(unknown), None, "{unknown}");
        assert!(PaymentSuitePins { kind: unknown.into(), ..pins(3, "pa2-d2n-pqzk", 3) }.check().is_err());
    }
    assert!(PaymentSuitePins { suite: 0x8003, ..pins(3, "pa2-d2n-pqzk", 3) }.check().is_err(), "aggregated ids are not suites");
}

#[test]
fn fork_schedule_checks() {
    let effective = params(true).effective_payment_suites().unwrap();
    assert_eq!(effective.iter().map(|s| (s.suite, s.activation_height, s.sunset_height)).collect::<Vec<_>>(), vec![(2, 0, Some(RETIREMENT)), (3, ACTIVATION, None)]);
    assert_eq!(params(false).effective_payment_suites().unwrap(), params(false).payment_suites, "no fork, no change");
    let bad = |f: PaymentSuiteFork| {
        let mut p = params(false);
        p.payment_forks = vec![f];
        p.effective_payment_suites().unwrap_err()
    };
    assert!(bad(PaymentSuiteFork { retirement_height: Some(ACTIVATION + 1), ..d2n_fork() }).contains("payment window"));
    assert!(bad(PaymentSuiteFork { retires: 4, ..d2n_fork() }).contains("not configured"));
    assert!(bad(PaymentSuiteFork { suite: pins(2, "pa2-d2n-pqzk", 3), ..d2n_fork() }).contains("already in use"));
    assert!(bad(PaymentSuiteFork { suite: pins(3, "pa2-v1-pqzk", 3), ..d2n_fork() }).contains("owner binding"));
    assert!(bad(PaymentSuiteFork { suite: pins(3, "pa2-d2n-pqzk", 0), ..d2n_fork() }).contains("above 0"));
    // An unscheduled retirement leaves the old suite open.
    let mut p = params(false);
    p.payment_forks = vec![PaymentSuiteFork { retirement_height: None, ..d2n_fork() }];
    assert_eq!(p.effective_payment_suites().unwrap()[0].sunset_height, None);
    // Forks are no part of the validation tag, and files without them keep their bytes.
    assert_eq!(params(true).validation_tag(), params(false).validation_tag());
    assert!(!serde_json::to_string(&params(false)).unwrap().contains("payment_forks"));
    let back: NetworkParams = serde_json::from_str(&serde_json::to_string(&params(true)).unwrap()).unwrap();
    assert_eq!(back, params(true));
}

#[test]
fn main_and_test_take_forks_only_from_the_release() {
    let table = z0_node::profile::rules::PAYMENT_FORKS;
    assert_eq!(table.len(), 1 + 2 * usize::from(z0_node::profile::rules::WEEKLY_KEYS_FROM.is_some()));
    assert_eq!((table[0].suite, table[0].activation_height), (3, z0_node::profile::rules::FORK_HEIGHT));
    assert_eq!(z0_node::profile::rules::AUX_LOCK_HEIGHT, Some(z0_node::profile::rules::FORK_HEIGHT), "one height for both rules");
    assert_eq!(z0_node::profile::fork_pins(z0_node::profile::Profile::Main).len(), table.len());
    let mut p = params(true);
    p.profile = Some(z0_node::profile::ProfilePins { name: "main".into(), launch_reserve: String::new(), founders: [String::new(), String::new()], dev_options: vec![] });
    p.network = "z0-main".into();
    assert_eq!(p.payment_forks().unwrap().len(), table.len(), "main takes the compiled forks, not a genesis file's");
    p.profile.as_mut().unwrap().name = "mian".into();
    assert!(p.payment_forks().is_err(), "an unknown profile is an error, not a dev network");
}

#[test]
fn suites_follow_the_fork_heights_in_admission_templates_and_blocks() {
    let node = open("heights", true);
    // Before activation: suite 3 refused, suite 2 admitted.
    assert!(!active_next(&node, 3) && active_next(&node, 2));
    assert!(submit(&node, 1, D2N.0, D2N.1).unwrap_err().contains("no payment suite with this id is active"));
    submit(&node, 1, D2.0, D2.1).unwrap();
    mine(&node, 1);
    mine(&node, 2);
    // Overlap from 3: both admitted and mined in one block; a proof of one suite never passes
    // as the other.
    assert!(active_next(&node, 3) && active_next(&node, 2));
    assert!(submit(&node, 2, D2.0, D2N.1).unwrap_err().contains("proof rejected"));
    submit(&node, 2, D2N.0, D2N.1).unwrap();
    submit(&node, 3, D2.0, D2.1).unwrap();
    let t = mine(&node, 3);
    assert_eq!(t.body.payments.iter().map(|p| p.proof_suite).collect::<std::collections::BTreeSet<_>>(), [2, 3].into());
    mine(&node, 4);
    // A suite 2 payment admitted for block 5 is dropped when the tip reaches 5 without it:
    // block 6 no longer takes suite 2.
    submit(&node, 4, D2.0, D2.1).unwrap();
    let mut empty = template(&node, T0 + 300);
    empty.body.payments.clear();
    let empty = rebuild(&node, empty, T0 + 300);
    assert_eq!(submit_block(&node, &empty, T0 + 300).unwrap(), Submitted::Extended);
    assert_eq!(mempool_count(&node), 0, "retired suite pruned from the mempool");
    assert!(template(&node, T0 + 360).body.payments.is_empty());
    assert!(!active_next(&node, 2) && active_next(&node, 3));
    let s = suites(&node);
    let s2 = s["suites"].as_array().unwrap().iter().find(|x| x["suite"] == 2).unwrap().clone();
    assert_eq!(s2["sunset_height"], RETIREMENT, "wallets see the retirement height");
    assert!(submit(&node, 4, D2.0, D2.1).unwrap_err().contains("no payment suite with this id is active"));
    // A block at 6 with a suite 2 payment is refused; the same spend under suite 3 is mined.
    let mut stale = template(&node, T0 + 360);
    stale.body.payments = vec![signed(&node, 4, D2)];
    let stale = rebuild(&node, stale, T0 + 360);
    assert!(submit_block(&node, &stale, T0 + 360).unwrap_err().contains("UnknownProofSuite"));
    submit(&node, 4, D2N.0, D2N.1).unwrap();
    mine(&node, 6);
    assert!(node.lock().unwrap().chain().ledger().is_spent(&[4; 64]));
}

/// A payment proven under `kind` for the next block, as a block would carry it.
fn signed(node: &Mutex<Node>, nullifier: u8, (kind, suite): (&str, u16)) -> z0_ledger::PaymentTx {
    let s = statement(node, nullifier);
    let n = node.lock().unwrap();
    let l = n.chain().ledger();
    let p = proof_for(kind, &s, &l.expected_context(l.note_root_at(0).unwrap()));
    z0_ledger::PaymentTx { statement: s, proof: p, reference_height: l.tip_height(), proof_suite: suite }
}

/// `t` with its rewards, header and commitment remade for its (changed) payments.
fn rebuild(node: &Mutex<Node>, mut t: TemplateInfo, time: u64) -> TemplateInfo {
    let n = node.lock().unwrap();
    let tip = n.chain().ledger().tip_id();
    let p = n.params();
    let rule = z0_ledger::issuance::SplitIssuance {
        chain_id: p.chain().chain_id,
        protocol_version: p.chain().protocol_version,
        development_capability: p.development_capability_bytes().unwrap(),
    };
    let budget = n.chain().ledger().next_block_budget().unwrap();
    let fees = z0_ledger::block_fees(&t.body.payments, &[]);
    let (outs, opens) = rule.rewards_for_budget_with_fees(t.height, &budget, fees, &n.payout_capability("miner").unwrap(), &tip).unwrap();
    t.body.reward_outputs = outs;
    t.body.reward_openings = opens;
    let index = n.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
    t.header = n.chain().template(&tip, index, &t.body, time).unwrap();
    t.body.header_commitment = t.header.commitment();
    t.commitment = t.header.aux_hash();
    t
}

#[test]
fn a_node_without_the_fork_keeps_the_old_rules() {
    let new = open("split-new", true);
    let old = open("split-old", false);
    assert!(!suites(&old)["suites"].as_array().unwrap().iter().any(|s| s["suite"] == 3));
    // Both agree on every block before the activation height, byte for byte.
    for h in 1..ACTIVATION {
        let t = mine(&new, h);
        assert_eq!(submit_block(&old, &t, T0 + 60 * h).unwrap(), Submitted::Extended);
    }
    assert_eq!(new.lock().unwrap().chain().ledger().tip_id(), old.lock().unwrap().chain().ledger().tip_id());
    // The first block with a suite 3 payment splits them.
    submit(&new, 1, D2N.0, D2N.1).unwrap();
    let t = mine(&new, ACTIVATION);
    assert!(submit_block(&old, &t, T0 + 60 * ACTIVATION).unwrap_err().contains("UnknownProofSuite"));
    assert!(submit(&old, 1, D2N.0, D2N.1).is_err());
    // And the old node still takes suite 2 after the retirement height.
    for h in ACTIVATION..RETIREMENT {
        mine(&old, h);
    }
    submit(&old, 2, D2.0, D2.1).unwrap();
    let t = mine(&old, RETIREMENT);
    assert_eq!(t.body.payments.len(), 1);
}

#[test]
fn a_restart_replays_the_same_rules() {
    let d = dir("restart");
    let node = open_dir(&d, true);
    for h in 1..ACTIVATION {
        mine(&node, h);
    }
    submit(&node, 1, D2N.0, D2N.1).unwrap();
    mine(&node, ACTIVATION);
    let digest = node.lock().unwrap().chain().ledger().state_digest();
    drop(node);
    let node = open_dir(&d, true);
    assert_eq!(node.lock().unwrap().chain().ledger().state_digest(), digest);
    drop(node);
    // Without the fork the stored suite 3 block no longer replays: the split is explicit.
    std::fs::write(d.join("network.json"), serde_json::to_vec_pretty(&params(false)).unwrap()).unwrap();
    let loader = Arc::new(|p: &PaymentSuitePins| Arc::new(KindBound(p.kind.clone())) as Arc<dyn PaymentProofVerifier>);
    assert!(Node::open_with_suite_loader(&d, params(false), loader).is_err());
}

#[test]
fn reorganizing_across_the_activation_height_drops_and_restores_by_height() {
    let node = open("reorg", true);
    // Competing children of block 2: A at 3 with a suite 3 payment; B at 3, then B4.
    mine(&node, 1);
    mine(&node, 2);
    let side = template(&node, T0 + 181);
    submit(&node, 1, D2N.0, D2N.1).unwrap();
    let a = mine(&node, 3);
    assert_eq!(a.body.payments[0].proof_suite, 3);
    let side_first = z0_ledger::block_id(&side.header.parent, side.height, &side.body) < node.lock().unwrap().chain().ledger().tip_id();
    let r = submit_block(&node, &side, T0 + 181).unwrap();
    assert_eq!(r, if side_first { Submitted::Reorganized } else { Submitted::SideBranch });
    let b4 = {
        let n = node.lock().unwrap();
        let side_id = z0_ledger::block_id(&side.header.parent, side.height, &side.body);
        let index = n.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
        let mut body = z0_ledger::BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        let (outs, opens) = z0_ledger::issuance::SplitIssuance {
            chain_id: n.params().chain().chain_id,
            protocol_version: n.params().chain().protocol_version,
            development_capability: n.params().development_capability_bytes().unwrap(),
        }
        .rewards_for(4, n.chain().ledger().issued_at(3).unwrap(), &n.payout_capability("miner").unwrap(), &side_id)
        .unwrap();
        body.reward_outputs = outs;
        body.reward_openings = opens;
        let header = n.chain().template(&side_id, index, &body, T0 + 240).unwrap();
        body.header_commitment = header.commitment();
        let commitment = header.aux_hash();
        let target_be = header.target_value().to_be_bytes().unwrap();
        TemplateInfo { family: ProofFamily::Sha256dAuxPow, height: 4, header, body, stake: vec![], commitment, target_be, relay: vec![], declared: vec![], skipped: vec![] }
    };
    let r = submit_block(&node, &b4, T0 + 240).unwrap();
    assert_eq!(r, if side_first { Submitted::Extended } else { Submitted::Reorganized });
    let n = node.lock().unwrap();
    assert_eq!(n.height(), 4);
    assert!(!n.chain().ledger().is_spent(&[1; 64]), "the suite 3 spend left with block A");
    drop(n);
    // Suite 3 is still active on the new branch: the same spend is admitted and mined again.
    submit(&node, 1, D2N.0, D2N.1).unwrap();
    mine(&node, 5);
    assert!(node.lock().unwrap().chain().ledger().is_spent(&[1; 64]));
}

#[test]
fn the_compiled_fork_table_passes_the_startup_checks() {
    use z0_node::profile::{check_fork_table, rules, Profile};
    for p in [Profile::Main, Profile::Test] {
        check_fork_table(p, &rules::PAYMENT_FORKS, rules::FORK_FLOOR).unwrap();
    }
    let floor = rules::FORK_FLOOR;
    let entry = rules::PaymentForkRule::d2g(floor + 1, Some(floor + 1 + rules::PAYMENT_WINDOW));
    assert_eq!((entry.suite, entry.kind, entry.retires), (3, "pa2-d2g-pqzk", 2));
    assert_ne!(entry.main.manifest_sha3_512, rules::PA2_MAIN.manifest_sha3_512);
    assert_ne!(entry.test.manifest_sha3_512, rules::PA2_TEST.manifest_sha3_512);
    for p in [Profile::Main, Profile::Test] {
        check_fork_table(p, &[entry], floor).unwrap();
        let bad = |e: rules::PaymentForkRule| check_fork_table(p, &[e], floor).unwrap_err();
        assert!(bad(rules::PaymentForkRule { retirement_height: Some(floor + rules::PAYMENT_WINDOW), ..entry }).contains("payment window"));
        assert!(bad(rules::PaymentForkRule { activation_height: floor, retirement_height: None, ..entry }).contains("above"));
        assert!(bad(rules::PaymentForkRule { kind: "pa2-d2x", ..entry }).contains("pa2-d2x"));
        assert!(bad(rules::PaymentForkRule { retires: 1, ..entry }).contains("not configured"));
        assert!(bad(rules::PaymentForkRule { kind: "pa2-v1-pqzk", ..entry }).contains("owner binding"));
    }
    assert!(check_fork_table(Profile::Dev, &[entry], floor).is_err());
}
