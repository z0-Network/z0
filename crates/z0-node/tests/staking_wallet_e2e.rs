//! Staking P5/P6 end to end, dev-native (NOT private), on an embedded z0d with fake PoW:
//!
//! wallet stakes (bond from an exact note) -> the wallet's staking daemon attests and claims in
//! each epoch's window automatically -> the wallet sees the claims (fresh capability per claim,
//! spendable by derived keys) -> unstake at unlock + 7 returns the principal.
//!
//! Along the way, the anti-double-sign guarantees are exercised against the real node:
//! * crash between signing and submitting: the restarted daemon resubmits the byte-identical
//!   statement (the journal accepts it as idempotent);
//! * reorg / changed checkpoint view for an epoch already signed: the daemon refuses to sign the
//!   other checkpoint (the bond misses that epoch instead of equivocating);
//! * restore from backup on another "machine": bonds are recovered from the public registry, and
//!   the new journal's restore barrier refuses the current epoch even when the node hides the
//!   earlier vote; the next epoch is attested normally;
//! * a second daemon on the same wallet is refused (journal lock).
//!
//! Runs ~66k blocks (unlock at epoch 39, exit at 46), on tmpfs where available.

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};
use stake_fixtures::{MintRewards, D1000};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{public_rpc, rpc, NetworkParams, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::stake::{self, BondStatus};
use z0_wallet::stake_daemon::{read_daemon_log, DaemonConfig, StakingDaemon, ATTESTED_ELSEWHERE};
use z0_wallet::{receive, sync, CapabilityForm, KdfParams, NodeRpc, NoteRole, Wallet, WalletError};

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;
const PASS: &[u8] = b"staking e2e passphrase";

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0-staking-wallet-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The same dev network with note version 3 (version 3 capabilities, tagged subaddresses).
fn params_v3() -> NetworkParams {
    let mut p = params();
    p.note_version = Some(3);
    p.with_dev_development()
}

fn open_node(d: &Path) -> Node {
    open_node_with(d, params())
}

fn open_node_with(d: &Path, p: NetworkParams) -> Node {
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(&d.join("node"), p.clone(), p.chain(), rewards).unwrap().0
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

/// Mine one block with `openings` as its reward notes (pooled stake transactions included).
fn mine(node: &Mutex<Node>, openings: &[RewardOpening]) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1);
    let c = n.params().chain();
    let outs = openings.iter().map(|o| o.commitment(c.chain_id, c.protocol_version).unwrap()).collect();
    let opens = openings.iter().map(|o| o.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let seal = seal_for(&t);
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

fn mine_to(node: &Mutex<Node>, height: u64) {
    while node.lock().unwrap().height() < height {
        mine(node, &[]);
    }
}

/// The node's RPC handler in-process, with test taps: fail the next attestation submission
/// (a crash after signing), rewrite the checkpoint the node reports (another branch's view),
/// hide accepted votes, lose bond creations on the way (accepted, never mined), or show an
/// empty bond registry (what a wallet that never looked there knew).
struct Tap<'a> {
    node: &'a Mutex<Node>,
    fail_next_submit: bool,
    fake_checkpoint: Option<[u8; 64]>,
    hide_votes: bool,
    lose_bonds: bool,
    hide_registry: bool,
    /// Hide the registry from this many more `getbonds` calls only.
    hide_registry_calls: usize,
    submitted: Vec<Value>,
}

impl<'a> Tap<'a> {
    fn new(node: &'a Mutex<Node>) -> Self {
        Self { node, fail_next_submit: false, fake_checkpoint: None, hide_votes: false, lose_bonds: false, hide_registry: false, hide_registry_calls: 0, submitted: Vec::new() }
    }
}

impl NodeRpc for Tap<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        if method == "submitattestation" {
            self.submitted.push(params.clone());
            if std::mem::take(&mut self.fail_next_submit) {
                return Err(WalletError::Node("simulated crash after signing".into()));
            }
        }
        if method == "getvote" && self.hide_votes {
            return Ok(Value::Null);
        }
        if method == "submitbond" && self.lose_bonds {
            return Ok(json!({"id": "cd".repeat(32)}));
        }
        if method == "getbonds" && (self.hide_registry || self.hide_registry_calls > 0) {
            self.hide_registry_calls = self.hide_registry_calls.saturating_sub(1);
            return Ok(json!({"total": 0, "from": 0, "bonds": [], "slashed": [], "forfeited": []}));
        }
        let mut v = unwrap_response(rpc::handle(self.node, &json!({"method": method, "params": params})))?;
        if let (Some(cp), "getstakinginfo") = (self.fake_checkpoint, method) {
            if v["attestation_context"].is_object() {
                v["attestation_context"]["checkpoint_id"] = json!(hex::encode(cp));
            }
        }
        Ok(v)
    }
}

/// The node as its public listener shows it.
struct Public<'a> {
    node: &'a Mutex<Node>,
    asked: Vec<String>,
}

impl NodeRpc for Public<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.asked.push(method.into());
        unwrap_response(public_rpc::handle_public(self.node, &json!({"method": method, "params": params}), None))
    }

    fn third_party(&self) -> bool {
        true
    }
}

fn instant() -> f64 {
    0.0
}

fn cfg() -> DaemonConfig {
    DaemonConfig { window_fraction: 0.0, resubmit_after_blocks: 5, ..Default::default() }
}

fn open_wallet(path: &Path) -> (Wallet, z0_relation::WalletKeys) {
    Wallet::open_with_keys(path, PASS).unwrap()
}

fn statuses(w: &Wallet, rpc: &mut dyn NodeRpc) -> Vec<BondStatus> {
    let info = stake::staking_info(rpc).unwrap();
    stake::bond_views(w, &info).iter().map(|v| v.status).collect()
}

/// Two wallet files restored from one phrase (two computers), funded with `notes` notes of
/// exactly 1000 Z0, synced at height 10,152 (epoch 7) of a note version 3 chain.
fn two_files(d: &Path, node: &Mutex<Node>, notes: u8) -> (PathBuf, PathBuf) {
    let (apath, bpath) = (d.join("a.json"), d.join("b.json"));
    let (a, phrase) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
    a.save_new(&apath).unwrap();
    let b = Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::V3(None)).unwrap();
    assert_eq!(a.capability(), b.capability());
    b.save_new(&bpath).unwrap();
    let note = |s: u8| RewardOpening { role: RewardRole::Miner, capability: a.capability().to_vec(), amount: D1000, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    mine(node, &(0..notes).map(|i| note(0x40 + i)).collect::<Vec<_>>());
    mine_to(node, 10_080 + 2 + 70);
    (apath, bpath)
}

fn synced(path: &Path, rpc: &mut dyn NodeRpc) -> (Wallet, z0_relation::WalletKeys) {
    let (mut w, keys) = open_wallet(path);
    sync(&mut w, rpc).unwrap();
    receive(&mut w, &keys, rpc).unwrap();
    (w, keys)
}

fn indices(w: &Wallet) -> Vec<u32> {
    w.staking().bonds.iter().map(|b| b.index).collect()
}

fn claim_epochs(w: &Wallet) -> Vec<u64> {
    let mut e: Vec<u64> = w.scan().notes.iter().filter_map(|n| n.key.as_deref().and_then(stake::parse_claim_note_key)).map(|(_, e)| e).collect();
    e.sort();
    e
}

#[test]
fn wallet_stakes_daemon_attests_and_claims_then_unstakes() {
    let d = dir("e2e");
    let node = Mutex::new(open_node(&d));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let (backup, recovery) = w.export_backup(PASS).unwrap();
    let chain = w.chain_id();

    // 0. Rewards at height 1: a note of exactly 1000 Z0 and one of 1500 Z0. Asking for a bond
    //    with a fee first shows the "no exact note" explanation (the 1500 note covers it, so the
    //    wallet proposes a send to itself of exactly the amount).
    //    The exact note pays a SUBADDRESS of the wallet: a bond input may come from any of the
    //    wallet's addresses (its own nullifier secret, the shared owner key).
    let mut w = w;
    let sub = {
        let k = w.unlock(PASS).unwrap();
        w.new_address(Some(&k), "for staking").unwrap()
    };
    w.save(&wpath).unwrap();
    let sub_cap = hex::decode(&sub.capability).unwrap();
    let note = |cap: &[u8], amount, s| RewardOpening { role: RewardRole::Miner, capability: cap.to_vec(), amount, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    mine(&node, &[note(w.capability(), D1000 + D1000 / 2, 0x11), note(&sub_cap, D1000, 0x22)]);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Tap::new(&node);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();
    let e = stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 1_000).unwrap_err().to_string();
    assert!(e.contains("exactly 1000.00001"), "{e}");
    assert!(e.contains("Send yourself exactly"), "explains the send-to-self: {e}");
    assert!(stake::create_bond(&mut w, &keys, &mut rpc, &wpath, 999 * 100_000_000, 30, 0).is_err(), "denomination menu");
    assert!(stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 31, 0).is_err(), "term menu");
    // (A real send-to-self needs the OpenVM payment prover; the test minted the exact note.)

    // 1. Stake: creation in epoch 7 -> attests epochs 9..=38, exit from epoch 46.
    let created = stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    w.save(&wpath).unwrap();
    assert_eq!((created.index, created.creation_epoch, created.activation_epoch, created.unlock_epoch), (0, 7, 9, 39));
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::Submitted]);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::PendingActivation]);
    assert!(w.scan().notes.iter().any(|n| n.amount == D1000 && n.spent_height.is_some()), "the exact note was spent into the bond");
    let ks = stake::read_keystore(&wpath, &stake::keystore_key(&mut w).unwrap(), &chain).unwrap();
    assert_eq!((ks.bonds.len(), ks.bonds[0].claim_capabilities.len()), (1, 30));
    let keystore_text = String::from_utf8(std::fs::read(stake::keystore_path(&wpath)).unwrap()).unwrap();
    assert!(!keystore_text.contains(&ks.bonds[0].stake_secret), "keystore is encrypted at rest");
    w.save(&wpath).unwrap();

    // 2. Auto-attest: the daemon holds only K_s (the wallet is dropped, as on auto-lock).
    let key = stake::keystore_key(&mut w).unwrap();
    drop((w, keys));
    let (mut daemon, start) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    assert!(start.new_journal);
    assert_eq!(start.barrier, Some(7), "first journal: barrier at the current epoch (the bond is not active yet)");
    assert!(StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).is_err(), "one daemon per wallet (journal lock)");

    // Epoch 9: nothing before the window; then attested automatically and mined.
    mine_to(&node, 9 * L + 58);
    let r = daemon.step(&mut rpc).unwrap();
    assert!(!r.window_open && r.submitted.is_empty());
    mine(&node, &[]);
    let r = daemon.step(&mut rpc).unwrap();
    assert_eq!(r.submitted.len(), 1, "{r:?}");
    assert_eq!(daemon.step(&mut rpc).unwrap().submitted.len(), 0, "not resubmitted while pending");
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    daemon.step(&mut rpc).unwrap();
    assert_eq!(daemon.log().events.last().unwrap().status, "included");

    // Epoch 10: CRASH after signing, before submitting. The restarted daemon reopens the journal
    // at its recorded tip and submits the byte-identical statement.
    mine_to(&node, 10 * L + 59);
    rpc.fail_next_submit = true;
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.submitted.is_empty() && !r.messages.is_empty(), "{r:?}");
    drop(daemon);
    let (mut daemon, start) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    assert!(!start.new_journal, "{}", start.note);
    assert_eq!(daemon.step(&mut rpc).unwrap().submitted.len(), 1);
    let n = rpc.submitted.len();
    assert_eq!(rpc.submitted[n - 1]["statement_hex"], rpc.submitted[n - 2]["statement_hex"], "identical message after the crash");
    mine(&node, &[]);

    // Epoch 11: the node first shows ANOTHER checkpoint (a branch the node later leaves). The
    // daemon signs that one (the node refuses it here), and then refuses to sign the real
    // checkpoint: the bond misses epoch 11 instead of equivocating.
    mine_to(&node, 11 * L + 59);
    rpc.fake_checkpoint = Some([0xEE; 64]);
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.submitted.is_empty() && r.messages.iter().any(|m| m.contains("WrongCheckpoint")), "{r:?}");
    rpc.fake_checkpoint = None;
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.submitted.is_empty(), "never signs a second checkpoint for one epoch");
    assert!(r.messages.iter().any(|m| m.contains("conflicting checkpoint")), "{r:?}");
    assert_eq!(daemon.log().events.last().unwrap().status, "refused");
    mine_to(&node, 12 * L + 59);
    assert_eq!(daemon.step(&mut rpc).unwrap().submitted.len(), 1, "epoch 12 attests normally again");
    mine(&node, &[]);
    drop(daemon);

    // 3. The wallet sees its claims: fresh capability per epoch, spendable by derived keys.
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(claim_epochs(&w), vec![9, 10, 12]);
    let claims: Vec<_> = w.scan().notes.iter().filter(|n| n.role == NoteRole::Staking).cloned().collect();
    assert!(claims.iter().all(|c| c.amount > 0));
    for c in &claims {
        let k = stake::keys_for_note(&keys, &chain, c).unwrap().expect("claim notes have their own keys");
        assert_ne!(k.recipient_capability(chain).unwrap().to_bytes(), w.capability(), "fresh capability, not the wallet address");
        let opening = z0_wallet::send::rebuild_opening(&w, &keys, c).unwrap();
        assert_eq!(hex::encode(opening.commitment()), c.commitment, "the wallet can rebuild (and so spend) its claim");
    }
    assert_eq!(w.balance().staking, claims.iter().map(|c| c.amount).sum::<u64>());
    let views = stake::bond_views(&w, &stake::staking_info(&mut rpc).unwrap());
    assert_eq!((views[0].status, views[0].claims, views[0].missed), (BondStatus::Active, 3, 1), "epoch 11 missed");
    let log = read_daemon_log(&wpath, &key, &chain).unwrap();
    assert!(log.events.iter().any(|e| e.epoch == 11 && e.status == "refused"));
    w.save(&wpath).unwrap();
    drop((w, keys));

    // 4. RESTORE on another machine (new directory: no keystore, no journal, no log). Bonds are
    //    re-found from the backup's keys and the public registry; the new journal's barrier
    //    refuses epoch 13 even though the node there hides the vote that already exists.
    mine_to(&node, 13 * L + 59);
    let mut original = {
        let (d1, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
        d1
    };
    assert_eq!(original.step(&mut rpc).unwrap().submitted.len(), 1, "the original machine attests epoch 13");
    mine(&node, &[]);
    drop(original);
    let other = d.join("restored");
    std::fs::create_dir_all(&other).unwrap();
    let rpath = other.join("wallet.json");
    let mut r = Wallet::restore(&backup, recovery.clone(), PASS, KdfParams::insecure_for_tests()).unwrap();
    let rkeys = r.unlock(PASS).unwrap();
    assert_eq!(stake::recover_bonds(&mut r, &rkeys, &mut rpc, &rpath).unwrap(), 1);
    stake::rebuild_keystore(&mut r, &rkeys, &rpath).unwrap();
    sync(&mut r, &mut rpc).unwrap();
    receive(&mut r, &rkeys, &mut rpc).unwrap();
    stake::refresh_bonds(&mut r, &mut rpc, &rpath).unwrap();
    assert_eq!(claim_epochs(&r), vec![9, 10, 12, 13], "a restore finds every claim");
    let rkey = stake::keystore_key(&mut r).unwrap();
    r.save_new(&rpath).unwrap();
    let mut hiding = Tap::new(&node);
    hiding.hide_votes = true;
    let (mut restored, start) = StakingDaemon::start_with_rng(&rpath, rkey.clone(), chain, &mut hiding, cfg(), instant).unwrap();
    assert!(start.new_journal);
    assert_eq!(start.barrier, Some(13));
    let rep = restored.step(&mut hiding).unwrap();
    assert!(rep.submitted.is_empty(), "{rep:?}");
    let (_, target) = rep.waiting[0];
    assert!(target >= 13 * L + 60 + (1379 * 3) / 4, "the restore check signs in the last quarter of the window: {target}");
    mine_to(&node, target - 1);
    let votes = node.lock().unwrap().chain().ledger().tally(13).count;
    let rep = restored.step(&mut hiding).unwrap();
    assert_eq!(rep.submitted.len(), 1, "no vote in sight: signed late, {rep:?}");
    mine(&node, &[]);
    assert_eq!(node.lock().unwrap().chain().ledger().tally(13).count, votes, "the chain already held this bond's vote: the repeat is refused, nothing doubles");
    drop(restored);
    // A restore whose node shows the vote leaves epoch 13 alone and says so.
    let third = d.join("restored-again");
    std::fs::create_dir_all(&third).unwrap();
    let tpath = third.join("wallet.json");
    let mut t = Wallet::restore(&backup, recovery.clone(), PASS, KdfParams::insecure_for_tests()).unwrap();
    let tkeys = t.unlock(PASS).unwrap();
    assert_eq!(stake::recover_bonds(&mut t, &tkeys, &mut rpc, &tpath).unwrap(), 1);
    stake::rebuild_keystore(&mut t, &tkeys, &tpath).unwrap();
    let tkey = stake::keystore_key(&mut t).unwrap();
    t.save_new(&tpath).unwrap();
    let (mut seeing, start) = StakingDaemon::start_with_rng(&tpath, tkey, chain, &mut rpc, cfg(), instant).unwrap();
    assert_eq!(start.barrier, Some(13));
    let rep = seeing.step(&mut rpc).unwrap();
    assert!(rep.submitted.is_empty() && rep.waiting.is_empty(), "{rep:?}");
    assert!(rep.messages.iter().any(|m| m.ends_with(z0_wallet::stake_daemon::ATTESTED_BEFORE_RESTORE)), "{rep:?}");
    assert_eq!(seeing.log().events.last().unwrap().status, "included");
    drop(seeing);
    let (mut restored, _) = StakingDaemon::start_with_rng(&rpath, rkey.clone(), chain, &mut hiding, cfg(), instant).unwrap();
    mine_to(&node, 14 * L + 59);
    assert_eq!(restored.step(&mut hiding).unwrap().submitted.len(), 1, "the restored wallet attests from the next epoch");
    mine(&node, &[]);
    drop(restored);

    // 5. Unstake at unlock + 7 = epoch 46; the principal returns as an ordinary note.
    mine_to(&node, 40 * L);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::Unlocking]);
    let e = stake::exit_bond(&mut w, &keys, &mut rpc, 0, 0).unwrap_err().to_string();
    assert!(e.contains("exit from epoch 46"), "{e}");
    mine_to(&node, 46 * L - 1);
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::Exitable]);
    stake::exit_bond(&mut w, &keys, &mut rpc, 0, 0).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::Exiting]);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    mine_to(&node, 46 * L + 70);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::Exited]);
    let principal = w.scan().notes.iter().find(|n| n.role == NoteRole::Payment && n.amount == D1000).expect("exit note found").clone();
    assert!(w.scan().is_spendable(&principal), "the principal is spendable (no extra maturity)");
    let opening = z0_wallet::send::rebuild_opening(&w, &keys, &principal).unwrap();
    assert_eq!(hex::encode(opening.commitment()), principal.commitment);
    assert_eq!(claim_epochs(&w), vec![9, 10, 12, 13, 14]);
    w.save(&wpath).unwrap();
    drop((w, keys));
    let _ = std::fs::remove_dir_all(&d);
}

/// A note version 3 wallet stakes on a note version 3 chain: the bond input is a version 3 note,
/// the claims go to version 3 claim capabilities (a version 3 chain pays claims to nothing
/// else), the wallet rebuilds them, a restore finds them, and the exit returns the principal as
/// a version 3 note to the wallet's own capability. Note version 3 is stake statement v3: the
/// bond is open-ended and ends with an owner-signed unbond request; the exit opens 8 epochs after
/// the request's epoch, not one block earlier.
#[test]
fn a_note_version_3_wallet_stakes_claims_and_unstakes() {
    let d = dir("v3");
    let node = Mutex::new(open_node_with(&d, params_v3()));
    stakes_claims_and_unstakes(&d, &node, &mut Tap::new(&node));
    let _ = std::fs::remove_dir_all(&d);
}

/// The same life of a bond for a wallet that has only a public node.
#[test]
fn a_light_wallet_stakes_claims_and_unstakes() {
    let d = dir("light");
    let node = Mutex::new(open_node_with(&d, params_v3()));
    let mut public = Public { node: &node, asked: Vec::new() };
    stakes_claims_and_unstakes(&d, &node, &mut public);
    for m in ["submitbond", "submitattestation", "submitunbond", "submitexit"] {
        assert!(public.asked.iter().any(|a| a == m), "{m}");
    }
    // These would name the wallet's own bond.
    assert!(!public.asked.iter().any(|a| a == "getbond" || a == "getunbond"));
    let _ = std::fs::remove_dir_all(&d);
}

fn stakes_claims_and_unstakes(d: &Path, node: &Mutex<Node>, rpc: &mut dyn NodeRpc) {
    let wpath = d.join("wallet.json");
    let w = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0;
    w.save_new(&wpath).unwrap();
    let (backup, recovery) = w.export_backup(PASS).unwrap();
    let chain = w.chain_id();
    let version = |cap: &[u8]| z0_relation::RecipientCapability::from_bytes(cap, chain).unwrap().version();
    assert_eq!(version(w.capability()), 3);
    let note = |cap: &[u8], amount, s| RewardOpening { role: RewardRole::Miner, capability: cap.to_vec(), amount, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    // The other notes are decoys for a wallet that asks a public node.
    let other = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0;
    mine(node, &[note(w.capability(), D1000, 0x22)]);
    for s in 0x30..0x48 {
        mine(node, &[note(other.capability(), D1000 / 2, s)]);
    }
    mine_to(node, 10_080 + 2 + 70);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, rpc).unwrap();

    // Stake: creation in epoch 7, open-ended (the term asked for is ignored), attests from 9.
    let created = stake::create_bond(&mut w, &keys, rpc, &wpath, D1000, 30, 0).unwrap();
    w.save(&wpath).unwrap();
    assert_eq!((created.activation_epoch, created.unlock_epoch), (9, u64::MAX));
    assert_eq!(mine(node, &[]).stake.len(), 1);
    sync(&mut w, rpc).unwrap();
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, rpc), vec![BondStatus::PendingActivation]);
    let ks = stake::read_keystore(&wpath, &stake::keystore_key(&mut w).unwrap(), &chain).unwrap();
    assert!(ks.bonds[0].claim_capabilities.iter().all(|c| version(&hex::decode(c).unwrap()) == 3), "version 3 claim capabilities");
    let key = stake::keystore_key(&mut w).unwrap();
    w.save(&wpath).unwrap();
    drop((w, keys));

    // The daemon attests epochs 9 and 10; the claims are paid as version 3 notes.
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, rpc, cfg(), instant).unwrap();
    for epoch in [9, 10] {
        mine_to(node, epoch * L + 59);
        assert_eq!(daemon.step(rpc).unwrap().submitted.len(), 1, "epoch {epoch}");
        assert_eq!(mine(node, &[]).stake.len(), 1);
        daemon.step(rpc).unwrap();
        assert_eq!(daemon.log().events.last().unwrap().status, "included");
    }
    drop(daemon);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, rpc).unwrap();
    assert_eq!(claim_epochs(&w), vec![9, 10]);
    for c in w.scan().notes.iter().filter(|n| n.role == NoteRole::Staking) {
        let (_, cap) = stake::claim_owner(&w, &keys, c).unwrap().expect("claim keys");
        assert_eq!(cap.version(), 3);
        let opening = z0_wallet::send::rebuild_opening(&w, &keys, c).unwrap();
        assert_eq!((hex::encode(opening.commitment()), opening.encoding_version()), (c.commitment.clone(), 3));
    }
    w.save(&wpath).unwrap();
    drop((w, keys));

    // A version 2 claim capability is refused on this chain (consensus).
    // (The daemon only makes version 3 ones; the ledger test covers the refusal itself.)

    // Restore: bonds and claims are found again.
    let other = d.join("restored");
    std::fs::create_dir_all(&other).unwrap();
    let rpath = other.join("wallet.json");
    let mut r = Wallet::restore(&backup, recovery.clone(), PASS, KdfParams::insecure_for_tests()).unwrap();
    assert_eq!(version(r.capability()), 3);
    let rkeys = r.unlock(PASS).unwrap();
    assert_eq!(stake::recover_bonds(&mut r, &rkeys, rpc, &rpath).unwrap(), 1);
    sync(&mut r, rpc).unwrap();
    receive(&mut r, &rkeys, rpc).unwrap();
    assert_eq!(claim_epochs(&r), vec![9, 10], "a restore finds every claim");
    drop((r, rkeys));

    // Unstake in epoch 11: the owner-signed request, mined in 11; the exit opens at epoch 19.
    mine_to(node, 11 * L + 100);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, rpc).unwrap();
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert!(w.staking().bonds[0].is_open());
    let req = stake::request_unstake(&mut w, &keys, rpc, &wpath, stake::UnstakeTarget::Bond(0), None, &stake::StakeTiming::default(), &mut |_| {}, &mut |_| {}).unwrap();
    assert_eq!((req.len(), req[0].request_epoch, req[0].exit_epoch, req[0].exit_height), (1, 11, 19, 19 * L));
    assert_eq!(mine(node, &[]).stake.len(), 1);
    sync(&mut w, rpc).unwrap();
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert_eq!(w.staking().bonds[0].unlock_epoch, 12, "ends at the request epoch + 1");
    assert!(stake::unstakeable(&w).is_empty(), "requested once");
    mine_to(node, 19 * L - 2);
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert_ne!(statuses(&w, rpc), vec![BondStatus::Exitable], "one block before the exit opens");
    mine_to(node, 19 * L - 1);
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, rpc), vec![BondStatus::Exitable]);
    stake::exit_bond(&mut w, &keys, rpc, 0, 0).unwrap();
    assert_eq!(mine(node, &[]).stake.len(), 1);
    mine_to(node, 19 * L + 70);
    sync(&mut w, rpc).unwrap();
    stake::refresh_bonds(&mut w, rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, rpc), vec![BondStatus::Exited]);
    let principal = w.scan().notes.iter().find(|n| n.role == NoteRole::Payment && n.amount == D1000 && n.spent_height.is_none()).expect("exit note found").clone();
    assert!(w.scan().is_spendable(&principal));
    let opening = z0_wallet::send::rebuild_opening(&w, &keys, &principal).unwrap();
    assert_eq!((hex::encode(opening.commitment()), opening.encoding_version()), (principal.commitment.clone(), 3));
}

/// One phrase on two computers: each wallet file finds the other's bonds when the registry
/// grows, without a restore, and a bond made from a file that has not looked yet still takes
/// the next unused index.
#[test]
fn two_wallet_files_on_one_phrase_find_each_others_bonds() {
    let d = dir("twofiles");
    let node = Mutex::new(open_node_with(&d, params_v3()));
    let (apath, bpath) = two_files(&d, &node, 3);
    let mut rpc = Tap::new(&node);
    let (mut a, akeys) = synced(&apath, &mut rpc);
    let (mut b, bkeys) = synced(&bpath, &mut rpc);
    let seen = stake::registry_size(&mut rpc).unwrap();

    assert_eq!(stake::create_bond(&mut a, &akeys, &mut rpc, &apath, D1000, 30, 0).unwrap().index, 0);
    a.save(&apath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    assert_eq!(stake::registry_size(&mut rpc).unwrap(), seen + 1);
    assert_eq!(stake::recover_bonds_from(&mut b, &bkeys, &mut rpc, &bpath, seen).unwrap(), 1);
    assert_eq!((indices(&b), b.staking().next_index), (vec![0], 1));
    assert_eq!(b.staking().bonds[0].commitment, a.staking().bonds[0].commitment);

    sync(&mut b, &mut rpc).unwrap();
    receive(&mut b, &bkeys, &mut rpc).unwrap();
    assert_eq!(stake::create_bond(&mut b, &bkeys, &mut rpc, &bpath, D1000, 30, 0).unwrap().index, 1);
    b.save(&bpath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);

    // A has not looked since: its file still says index 1 is free, the registry says otherwise.
    sync(&mut a, &mut rpc).unwrap();
    receive(&mut a, &akeys, &mut rpc).unwrap();
    assert_eq!(a.staking().next_index, 1);
    assert_eq!(stake::next_unused_index(&a, &akeys, &mut rpc).unwrap(), 2);
    assert_eq!(stake::create_bond(&mut a, &akeys, &mut rpc, &apath, D1000, 30, 0).unwrap().index, 2);
    a.save(&apath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);

    assert_eq!(stake::recover_bonds_from(&mut a, &akeys, &mut rpc, &apath, seen + 1).unwrap(), 1);
    assert_eq!(stake::recover_bonds_from(&mut b, &bkeys, &mut rpc, &bpath, seen + 2).unwrap(), 1);
    assert_eq!(stake::recover_bonds_from(&mut b, &bkeys, &mut rpc, &bpath, 0).unwrap(), 0, "nothing twice");
    let commitments = |w: &Wallet| w.staking().bonds.iter().map(|b| b.commitment.clone()).collect::<Vec<_>>();
    assert_eq!((indices(&a), indices(&b)), (vec![0, 1, 2], vec![0, 1, 2]));
    assert_eq!(commitments(&a), commitments(&b));
    assert!(stake::reused_indices(&a, &akeys, &mut rpc).unwrap().is_empty());
    let chain = a.chain_id();
    for (w, path) in [(&mut a, &apath), (&mut b, &bpath)] {
        let key = stake::keystore_key(w).unwrap();
        let ks = stake::read_keystore(path, &key, &chain).unwrap();
        assert_eq!(ks.bonds.iter().map(|b| b.index).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(w.staking().next_index, 3);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// What a bond index used twice does (a wallet file that never looked in the registry): in the
/// same epoch the second creation is the same bond and is refused; one epoch later it is a new
/// bond with the same stake secret. The two share one vote per epoch and one end tag: the
/// second daemon finds the vote already taken (and says another computer runs these keys), an
/// unstake of one ends both, and after one is withdrawn the other can never leave.
#[test]
fn a_bond_index_used_twice_shares_one_vote_and_one_end_tag() {
    let d = dir("reuse");
    let node = Mutex::new(open_node_with(&d, params_v3()));
    let (apath, bpath) = two_files(&d, &node, 2);
    let mut rpc = Tap::new(&node);
    let (mut a, akeys) = synced(&apath, &mut rpc);
    let chain = a.chain_id();
    let first = stake::create_bond(&mut a, &akeys, &mut rpc, &apath, D1000, 30, 0).unwrap();
    a.save(&apath).unwrap();
    assert_eq!((first.index, first.activation_epoch), (0, 9));
    assert_eq!(mine(&node, &[]).stake.len(), 1);

    let (mut b, bkeys) = synced(&bpath, &mut rpc);
    rpc.hide_registry = true;
    let same = stake::create_bond(&mut b, &bkeys, &mut rpc, &bpath, D1000, 30, 0).unwrap_err().to_string();
    assert!(same.contains("DuplicateBond"), "{same}");
    mine_to(&node, 8 * L + 10);
    sync(&mut b, &mut rpc).unwrap();
    // The registry seen only when the bond is ready to go: the creation stops before submitting.
    (rpc.hide_registry, rpc.hide_registry_calls) = (false, 1);
    let taken = stake::create_bond(&mut b, &bkeys, &mut rpc, &bpath, D1000, 30, 0).unwrap_err().to_string();
    assert!(taken.contains("took bond #0 while this one was proving"), "{taken}");
    assert_eq!((b.staking().next_index, b.staking().bonds.len()), (0, 0));
    rpc.hide_registry = true;
    let second = stake::create_bond(&mut b, &bkeys, &mut rpc, &bpath, D1000, 30, 0).unwrap();
    rpc.hide_registry = false;
    b.save(&bpath).unwrap();
    assert_eq!((second.index, second.activation_epoch), (0, 10));
    assert_eq!(mine(&node, &[]).stake.len(), 1, "the node takes the second bond");
    stake::refresh_bonds(&mut a, &mut rpc, &apath).unwrap();
    stake::refresh_bonds(&mut b, &mut rpc, &bpath).unwrap();
    let (ab, bb) = (a.staking().bonds[0].clone(), b.staking().bonds[0].clone());
    assert_ne!(ab.commitment, bb.commitment);
    assert_eq!(ab.exit_tag, bb.exit_tag);
    assert!(ab.registered_height.is_some() && bb.registered_height.is_some());
    assert_eq!(stake::reused_indices(&a, &akeys, &mut rpc).unwrap(), vec![0]);

    let (akey, bkey) = (stake::keystore_key(&mut a).unwrap(), stake::keystore_key(&mut b).unwrap());
    a.save(&apath).unwrap();
    b.save(&bpath).unwrap();
    let (mut da, _) = StakingDaemon::start_with_rng(&apath, akey, chain, &mut rpc, cfg(), instant).unwrap();
    let late = DaemonConfig { window_fraction: 0.5, ..cfg() };
    let (mut db, _) = StakingDaemon::start_with_rng(&bpath, bkey, chain, &mut rpc, late, instant).unwrap();

    // Epoch 10: both bonds weigh in W_elig, one vote is accepted for the two.
    mine_to(&node, 10 * L + 59);
    let info = stake::staking_info(&mut rpc).unwrap();
    assert_eq!(info.eligible_weight, 2 * D1000);
    let r = da.step(&mut rpc).unwrap();
    assert_eq!(r.submitted.len(), 1, "{r:?}");
    assert_eq!(u128::from(r.submitted[0].2), u128::from(D1000) * u128::from(info.reward_budget) / u128::from(2 * D1000), "half the epoch's share");
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    let r = db.step(&mut rpc).unwrap();
    assert!(r.submitted.is_empty(), "{r:?}");
    assert_eq!(r.elsewhere, vec![0]);
    assert!(r.messages.iter().any(|m| m.ends_with(ATTESTED_ELSEWHERE)), "{r:?}");
    assert!(da.step(&mut rpc).unwrap().elsewhere.is_empty(), "the first daemon signed it itself");

    // Epoch 11: the second daemon now waits for the late part of the window.
    mine_to(&node, 11 * L + 59);
    let r = db.step(&mut rpc).unwrap();
    assert!(r.submitted.is_empty(), "{r:?}");
    assert_eq!(r.waiting, vec![(0, r.window.0 + (r.window.1 - r.window.0) / 2)], "{r:?}");
    assert_eq!(da.step(&mut rpc).unwrap().submitted.len(), 1);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    drop((da, db));

    // A unstakes its bond; B's ends with it, and once A withdraws, B's principal is stuck.
    sync(&mut a, &mut rpc).unwrap();
    stake::refresh_bonds(&mut a, &mut rpc, &apath).unwrap();
    let req = stake::request_unstake(&mut a, &akeys, &mut rpc, &apath, stake::UnstakeTarget::Bond(0), None, &stake::StakeTiming::default(), &mut |_| {}, &mut |_| {}).unwrap();
    assert_eq!((req.len(), req[0].exit_epoch), (1, 19));
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut b, &mut rpc).unwrap();
    stake::refresh_bonds(&mut b, &mut rpc, &bpath).unwrap();
    assert_eq!(b.staking().bonds[0].unlock_epoch, 12, "B never asked to unstake");
    assert!(stake::unstakeable(&b).is_empty());
    mine_to(&node, 19 * L - 1);
    stake::refresh_bonds(&mut a, &mut rpc, &apath).unwrap();
    stake::exit_bond(&mut a, &akeys, &mut rpc, 0, 0).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut b, &mut rpc).unwrap();
    stake::refresh_bonds(&mut b, &mut rpc, &bpath).unwrap();
    assert_eq!(statuses(&b, &mut rpc), vec![BondStatus::Exitable]);
    let stuck = stake::exit_bond(&mut b, &bkeys, &mut rpc, 0, 0).unwrap_err().to_string();
    assert!(stuck.contains("AlreadyExited"), "{stuck}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Keystore bonds the wallet no longer holds (an earlier chain) and a creation that was never
/// mined are passed over without a word and leave the keystore at the next refresh; the
/// registered bond keeps attesting.
#[test]
fn stale_keystore_bonds_are_skipped_and_pruned() {
    let d = dir("stale");
    let node = Mutex::new(open_node(&d));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let chain = w.chain_id();
    let note = |amount, s| RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    mine(&node, &[note(D1000, 0x31), note(D1000, 0x32)]);
    drop(w);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Tap::new(&node);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();

    let real = stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(statuses(&w, &mut rpc), vec![BondStatus::PendingActivation]);

    rpc.lose_bonds = true;
    let lost = stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    rpc.lose_bonds = false;
    assert_eq!(mine(&node, &[]).stake.len(), 0);
    assert_eq!(lost.activation_epoch, real.activation_epoch);

    // Two bonds of an earlier chain: dropped from the wallet, still in the keystore (wallet 1.0.2).
    let mut old = w.staking().bonds[0].clone();
    for (i, c) in [(2u32, "ab"), (3, "ef")] {
        old.index = i;
        old.commitment = c.repeat(64);
        w.staking_mut().bonds.push(old.clone());
    }
    w.staking_mut().next_index = 4;
    stake::rebuild_keystore(&mut w, &keys, &wpath).unwrap();
    w.staking_mut().bonds.retain(|b| b.index < 2);
    let key = stake::keystore_key(&mut w).unwrap();
    let indices = || stake::read_keystore(&wpath, &key, &chain).unwrap().bonds.iter().map(|b| b.index).collect::<Vec<_>>();
    assert_eq!(indices(), vec![0, 1, 2, 3]);
    w.save(&wpath).unwrap();

    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    let foreign = |r: &z0_wallet::stake_daemon::StepReport| r.messages.iter().filter(|m| !m.starts_with("bond #0 ")).cloned().collect::<Vec<_>>();

    // Without the wallet's bonds the registry alone decides.
    mine_to(&node, 9 * L + 59);
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.window_open);
    assert_eq!((r.active_bonds, r.submitted.iter().map(|s| s.0).collect::<Vec<_>>()), (1, vec![real.index]), "{r:?}");
    assert!(foreign(&r).is_empty(), "{r:?}");
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    daemon.set_held_bonds(Some(stake::HeldBonds::of(&w)));
    let r = daemon.step(&mut rpc).unwrap();
    assert_eq!(r.active_bonds, 1, "{r:?}");
    assert!(foreign(&r).is_empty(), "{r:?}");
    assert!(daemon.log().events.iter().all(|e| e.bond == real.index), "{:?}", daemon.log().events);

    // The lost creation is past its epoch: the refresh drops it from the wallet, its input is
    // spendable again, and the keystore keeps bond 0.
    mine_to(&node, 9 * L + 200);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(w.staking().bonds.iter().map(|b| b.index).collect::<Vec<_>>(), vec![real.index]);
    assert_eq!(w.scan().notes.iter().filter(|n| n.amount == D1000 && w.scan().is_spendable(n)).count(), 1);
    assert_eq!(indices(), vec![real.index]);
    w.save(&wpath).unwrap();

    daemon.set_held_bonds(Some(stake::HeldBonds::of(&w)));
    mine_to(&node, 10 * L + 59);
    let r = daemon.step(&mut rpc).unwrap();
    assert_eq!(r.submitted.iter().map(|s| s.0).collect::<Vec<_>>(), vec![real.index], "{r:?}");
    assert!(foreign(&r).is_empty(), "{r:?}");
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    drop((daemon, w, keys));
    let _ = std::fs::remove_dir_all(&d);
}

/// On a dev network with the long claim window from epoch 10: a wallet whose daemon was away
/// for two epochs collects them when it returns, oldest first, before the current epoch, and
/// the node pays every claim from the budget of the epoch before each.
#[test]
fn a_returning_daemon_claims_the_epochs_it_missed() {
    let d = dir("late");
    let mut p = params();
    p.dev_long_claim_window = true;
    let node = Mutex::new(open_node_with(&d, p));
    assert_eq!(node.lock().unwrap().params().emission().long_claim_window_from, Some(10 * L));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let chain = w.chain_id();
    let note = RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount: D1000, serial: [0x33; 32], blinding: [0x69; 32] };
    mine(&node, &[note]);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Tap::new(&node);
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();
    let created = stake::create_bond(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    assert_eq!((created.creation_epoch, created.activation_epoch), (7, 9));
    w.save(&wpath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    let key = stake::keystore_key(&mut w).unwrap();
    drop((w, keys));
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();

    // Epoch 9 as usual.
    mine_to(&node, 9 * L + 59);
    assert_eq!(daemon.step(&mut rpc).unwrap().submitted.len(), 1);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    daemon.step(&mut rpc).unwrap();
    let info = stake::staking_info(&mut rpc).unwrap();
    assert!(info.late.is_empty());

    // The daemon is away for epochs 10 and 11. Back in epoch 12 before its window opens, the
    // node still takes attestations for 10 and 11 (budgets 9 and 10 have the long window;
    // budget 8 closed with epoch 10 as before).
    mine_to(&node, 12 * L + 4);
    let info = stake::staking_info(&mut rpc).unwrap();
    assert_eq!(info.late.iter().map(|(e, c)| (*e, c.epoch)).collect::<Vec<_>>(), vec![(10, 10), (11, 11)]);
    assert!(info.context.is_none());
    let r = daemon.step(&mut rpc).unwrap();
    assert_eq!(r.submitted.iter().map(|(_, e, _)| *e).collect::<Vec<_>>(), vec![10, 11], "{r:?}");
    assert_eq!(mine(&node, &[]).stake.len(), 2);
    daemon.step(&mut rpc).unwrap();
    assert!(daemon.log().events.iter().filter(|e| e.status == "included").map(|e| e.epoch).eq([9, 10, 11]));
    let info = stake::staking_info(&mut rpc).unwrap();
    assert_eq!(info.late.len(), 2, "still open, already voted");
    assert!(daemon.step(&mut rpc).unwrap().submitted.is_empty(), "once per epoch");
    // Then the current epoch in its window.
    mine_to(&node, 12 * L + 59);
    let r = daemon.step(&mut rpc).unwrap();
    assert_eq!(r.submitted.iter().map(|(_, e, _)| *e).collect::<Vec<_>>(), vec![12]);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    drop(daemon);

    // Every claim is in the wallet, each paid from its own budget.
    let (mut w, keys) = open_wallet(&wpath);
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert_eq!(claim_epochs(&w), vec![9, 10, 11, 12]);
    let claims: Vec<_> = w.scan().notes.iter().filter(|n| n.role == NoteRole::Staking).cloned().collect();
    assert_eq!(claims.len(), 4);
    for c in &claims {
        let opening = z0_wallet::send::rebuild_opening(&w, &keys, c).unwrap();
        assert_eq!(hex::encode(opening.commitment()), c.commitment);
    }
    let n = node.lock().unwrap();
    let supply = n.chain().ledger().epoch_supply();
    for e in [9u64, 10, 11] {
        let b = supply.epoch_budget(e).unwrap();
        assert_eq!(b.claimed(), b.budget(), "B_{e} claimed in full by the only bond");
    }
    assert_eq!(n.chain().ledger().late_attestation_epochs(), vec![10, 11], "the current epoch is not late");
    drop(n);
    let views = stake::bond_views(&w, &stake::staking_info(&mut rpc).unwrap());
    assert_eq!((views[0].claims, views[0].missed), (4, 0), "nothing missed");
}
