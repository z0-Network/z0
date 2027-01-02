//! Finality S2a end to end with the wallet's staking daemon against an embedded z0d (dev-native,
//! NOT private; fake PoW): the wallet stakes one 1k bond (all the weight), the daemon proves a
//! day of session-key registrations ahead into its queue, releases each at its own random
//! height, votes with the registered keys, and checkpoints become final. A second installation
//! of the same keys (another journal) registers nothing new and never votes.
//!
//! Runs ~14.6k blocks, on tmpfs where available.

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use stake_fixtures::{MintRewards, D1000};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_ledger::finality::{session_key_duty_id, VoteEvidence, VoteLink, VoteSigner};
use z0_ledger::{StakeKind, DEFAULT_STAKE_PROOF_SUITE};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::params::FinalityPins;
use z0_node::{rpc, NetworkParams, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::stake;
use z0_wallet::stake_daemon::{DaemonConfig, StakingDaemon};
use z0_wallet::voter::{self, Pairing, PairingCode, Voter, VoterKey};
use z0_wallet::{receive, sync, CapabilityForm, KdfParams, NodeRpc, Wallet, WalletError};

const T0: u64 = 1_900_000_000;
const A: u64 = 14_400;
const ROOT: u64 = A / 10;
const PASS: &[u8] = b"finality daemon passphrase";

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p.finality = Some(FinalityPins::dev(A));
    p
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0-finality-daemon-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open_node(d: &Path) -> Node {
    let p = params();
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

struct Local<'a>(&'a Mutex<Node>);

impl NodeRpc for Local<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(self.0, &json!({"method": method, "params": params})))
    }
}

fn cfg() -> DaemonConfig {
    DaemonConfig { window_fraction: 0.0, resubmit_after_blocks: 5, ..Default::default() }
}

fn instant() -> f64 {
    0.0
}

fn fin(rpc: &mut Local) -> Value {
    rpc.call("getfinality", json!({})).unwrap()
}

#[test]
fn staking_daemon_pre_proves_registrations_and_finalizes_checkpoints() {
    let d = dir("e2e");
    let node = Mutex::new(open_node(&d));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let chain = w.chain_id();
    mine(&node, &[RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount: D1000, serial: [0x22; 32], blinding: [0x5A; 32] }]);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Local(&node);
    let (mut w2, keys) = Wallet::open_with_keys(&wpath, PASS).unwrap();
    sync(&mut w2, &mut rpc).unwrap();
    stake::create_bond(&mut w2, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    w2.save(&wpath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut w2, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w2, &mut rpc, &wpath).unwrap();
    let key = stake::keystore_key(&mut w2).unwrap();
    w2.save(&wpath).unwrap();
    drop((w, w2, keys));

    // The daemon starts in epoch 7 (its new journal's restore barrier: epoch 7, so epoch 9's
    // attestation and registrations may be signed).
    let (mut daemon, start) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    assert_eq!(start.barrier, Some(7));
    mine_to(&node, 13_900);
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.messages.is_empty(), "{r:?}");

    // Online once in epoch 9: one step proves every registration of that epoch, periods 240
    // and 241 (242 and later register in epoch 10), queued with independent random release
    // heights up to the epoch-9 deadline 14399.
    let queue = wpath.with_extension("registrations");
    let queued: Vec<Value> = serde_json::from_slice(&std::fs::read(&queue).unwrap()).unwrap();
    let periods: BTreeSet<u64> = queued.iter().map(|q| q["period"].as_u64().unwrap()).collect();
    assert_eq!(periods, BTreeSet::from([240, 241]));
    assert!(queued.iter().all(|q| q["deadline_height"].as_u64() == Some(A - 1)));

    // The wallet goes offline; only the voting part keeps running (it proves nothing).
    let mut inclusion = BTreeSet::new();
    while node.lock().unwrap().height() < A + 75 {
        daemon.step(&mut rpc).unwrap();
        let t = mine(&node, &[]);
        let regs = t.stake.iter().filter(|s| s.kind == StakeKind::Attestation).count();
        if regs > 0 {
            inclusion.insert(t.height);
        }
    }
    assert!(inclusion.len() > 1, "a bond's registrations are not released together: {inclusion:?}");
    let keys240 = rpc.call("getvotekeys", json!({"period": 240})).unwrap();
    assert_eq!(keys240["keys"].as_array().unwrap().len(), 1);
    let f = fin(&mut rpc);
    assert!(f["final_slot"].as_u64().unwrap() >= ROOT + 1, "{f}");
    assert_eq!(f["mode"], json!("checkpoint"));
    // Every vote was reserved in the journal first; those at or below the final slot are
    // dropped again and the journal keeps the floor.
    let journal = std::fs::read_to_string(wpath.with_extension("votes")).unwrap();
    let mut lines = journal.lines().map(|l| serde_json::from_str::<Value>(l).unwrap());
    let floor = lines.next().unwrap()["floor"].as_u64().expect("final records dropped");
    let targets: Vec<u64> = lines.map(|r| r["target_slot"].as_u64().unwrap()).collect();
    assert!(floor >= ROOT && !targets.is_empty() && targets.iter().all(|t| *t > floor), "{journal}");

    // A second installation of the same keys (another journal: another machine with the same
    // bundle) sees the first installation's keys registered and stays silent.
    let other = d.join("second");
    std::fs::create_dir_all(&other).unwrap();
    let opath = other.join("wallet.json");
    for ext in ["json", "staking-keystore", "keystore"] {
        let src = wpath.with_extension(ext);
        if src.exists() {
            std::fs::copy(&src, opath.with_extension(ext)).unwrap();
        }
    }
    let _ = std::fs::copy(stake::keystore_path(&wpath), stake::keystore_path(&opath));
    drop(daemon);
    let (mut second, _) = StakingDaemon::start_with_rng(&opath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    let before = node.lock().unwrap().vote_pool().len();
    let r = second.step(&mut rpc).unwrap();
    assert!(!r.messages.iter().any(|m| m.contains("vote: voted")), "{r:?}");
    assert_eq!(node.lock().unwrap().vote_pool().len(), before);
    std::fs::remove_dir_all(&d).ok();
}

/// A registration proof that runs as long as it likes (here: until the test ends) is on the
/// daemon's worker thread: every step returns at once and keeps voting, and checkpoints become
/// final while that proof is still running.
#[test]
fn a_slow_registration_proof_does_not_delay_votes() {
    let d = dir("slow");
    let node = Mutex::new(open_node(&d));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let chain = w.chain_id();
    mine(&node, &[RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount: D1000, serial: [0x23; 32], blinding: [0x5B; 32] }]);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Local(&node);
    let (mut w2, keys) = Wallet::open_with_keys(&wpath, PASS).unwrap();
    sync(&mut w2, &mut rpc).unwrap();
    stake::create_bond(&mut w2, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    w2.save(&wpath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut w2, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w2, &mut rpc, &wpath).unwrap();
    let key = stake::keystore_key(&mut w2).unwrap();
    w2.save(&wpath).unwrap();
    drop((w, w2, keys));

    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key, chain, &mut rpc, cfg(), instant).unwrap();
    // Periods 240 and 241 (the ones voted in below) prove at once; the next proof (period 242,
    // from the first registration height of epoch 10, A + 60) never ends until the daemon
    // cancels it.
    let fast = [session_key_duty_id(240), session_key_duty_id(241)];
    let slow_started = Arc::new(AtomicUsize::new(0));
    let cancelled = Arc::new(AtomicUsize::new(0));
    let (started, stopped) = (slow_started.clone(), cancelled.clone());
    daemon.set_registration_prover(Some(Arc::new(move |transport: &[u8], duty: &[u8; 32], cancel: &AtomicBool| {
        if !fast.contains(duty) {
            started.fetch_add(1, Ordering::SeqCst);
            let pause = (Mutex::new(()), Condvar::new());
            let mut g = pause.0.lock().unwrap();
            while !cancel.load(Ordering::Relaxed) {
                g = pause.1.wait_timeout(g, Duration::from_millis(20)).unwrap().0;
            }
            stopped.fetch_add(1, Ordering::SeqCst);
            return Err(WalletError::Format("cancelled".into()));
        }
        Ok((transport.to_vec(), DEFAULT_STAKE_PROOF_SUITE))
    })));
    mine_to(&node, 13_900);
    let mut votes_during_slow_proof = 0;
    while node.lock().unwrap().height() < A + 120 {
        let t0 = Instant::now();
        let r = daemon.step(&mut rpc).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5), "a step waited for the registration prover: {r:?}");
        if slow_started.load(Ordering::SeqCst) > 0 && r.messages.iter().any(|m| m.contains("vote: voted")) {
            votes_during_slow_proof += 1;
        }
        mine(&node, &[]);
    }
    assert_eq!(slow_started.load(Ordering::SeqCst), 1, "one registration proof at a time");
    assert!(daemon.registration_in_flight().is_some_and(|(_, q)| q >= 242), "{:?}", daemon.registration_in_flight());
    assert!(votes_during_slow_proof >= 5, "votes while the proof ran: {votes_during_slow_proof}");
    let f = fin(&mut rpc);
    assert!(f["final_slot"].as_u64().unwrap() >= ROOT + 1, "{f}");
    assert_eq!(f["mode"], json!("checkpoint"));

    // Stopping the daemon cancels the running proof (and releases the prover slot).
    drop(daemon);
    let t0 = Instant::now();
    while cancelled.load(Ordering::SeqCst) == 0 && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(&d).ok();
}

const WEEK3: u64 = 30_240;

/// A dev node with weekly keys from week 3 and a wallet with one 1k bond, at height 10,153.
fn weekly_setup(tag: &str) -> (PathBuf, Mutex<Node>, PathBuf, zeroize::Zeroizing<[u8; 32]>, [u8; 32]) {
    weekly_setup_at(tag, 10_080 + 2 + 70)
}

/// Like `weekly_setup`, with the bond made in the block after `height`.
fn weekly_setup_at(tag: &str, height: u64) -> (PathBuf, Mutex<Node>, PathBuf, zeroize::Zeroizing<[u8; 32]>, [u8; 32]) {
    let d = dir(tag);
    let mut p = params();
    p.finality.as_mut().unwrap().weekly_from = Some(WEEK3);
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    let node = Mutex::new(Node::open_test_fixture(&d.join("node"), p.clone(), p.chain(), rewards).unwrap().0);
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let chain = w.chain_id();
    mine(&node, &[RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount: D1000, serial: [0x24; 32], blinding: [0x5C; 32] }]);
    mine_to(&node, height);
    let mut rpc = Local(&node);
    let (mut w2, keys) = Wallet::open_with_keys(&wpath, PASS).unwrap();
    sync(&mut w2, &mut rpc).unwrap();
    stake::create_bond(&mut w2, &keys, &mut rpc, &wpath, D1000, 30, 0).unwrap();
    w2.save(&wpath).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    sync(&mut w2, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w2, &mut rpc, &wpath).unwrap();
    let key = stake::keystore_key(&mut w2).unwrap();
    w2.save(&wpath).unwrap();
    (d, node, wpath, key, chain)
}

/// Weekly keys from week 3 (height 30,240): online once in week 2, the wallet proves one
/// registration for the whole of week 3 against epoch 14 and votes with that key in every
/// period of the week, with no per-period keys. A second installation that missed the weekly
/// window falls back to per-period keys and says so.
#[test]
fn a_weekly_key_votes_all_week() {
    let (d, node, wpath, key, chain) = weekly_setup("weekly");
    let mut rpc = Local(&node);
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, cfg(), instant).unwrap();
    mine_to(&node, 20_160 + 70);
    let window = fin(&mut rpc)["weekly"]["registration"].clone();
    assert_eq!((window["week"].as_u64(), window["epoch"].as_u64(), window["first_period"].as_u64()), (Some(3), Some(14), Some(504)), "{window}");
    daemon.step(&mut rpc).unwrap();
    let queue = wpath.with_extension("registrations");
    let queued: Vec<Value> = serde_json::from_slice(&std::fs::read(&queue).unwrap()).unwrap();
    let weekly: Vec<&Value> = queued.iter().filter(|q| q["week"].as_u64() == Some(3)).collect();
    assert_eq!(weekly.len(), 1, "{queued:?}");
    assert_eq!((weekly[0]["period"].as_u64(), weekly[0]["deadline_height"].as_u64()), (Some(504), Some(WEEK3 - 1)));

    // The weekly key lands somewhere in week 2; nothing registers per period for week 3.
    while node.lock().unwrap().height() < WEEK3 + 300 {
        let h = node.lock().unwrap().height();
        if h + 400 >= WEEK3 || h % 25 == 0 {
            let r = daemon.step(&mut rpc).unwrap();
            assert!(!r.messages.iter().any(|m| m.contains("per-period")), "{r:?}");
        }
        mine(&node, &[]);
    }
    for q in [504, 505] {
        let k = rpc.call("getvotekeys", json!({"period": q})).unwrap();
        assert_eq!(k["week"].as_u64(), Some(3));
        let ks = k["keys"].as_array().unwrap();
        assert_eq!(ks.len(), 1, "{k}");
        assert_eq!(ks[0]["weekly"], json!(true));
    }
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 100, "{f}");
    assert!(f["weekly"]["stake_floor_met"].as_bool().unwrap(), "{f}");

    // Another installation of the same bond: its own weekly key is not on chain and the
    // window for week 3 is gone, so it registers per-period keys and votes with them.
    let other = d.join("second");
    std::fs::create_dir_all(&other).unwrap();
    let opath = other.join("wallet.json");
    for ext in ["json", "staking-keystore", "keystore"] {
        let src = wpath.with_extension(ext);
        if src.exists() {
            std::fs::copy(&src, opath.with_extension(ext)).unwrap();
        }
    }
    let _ = std::fs::copy(stake::keystore_path(&wpath), stake::keystore_path(&opath));
    let (mut second, _) = StakingDaemon::start_with_rng(&opath, key, chain, &mut rpc, cfg(), instant).unwrap();
    let mut notice = false;
    while node.lock().unwrap().height() < WEEK3 + 3 * 1440 + 200 {
        daemon.step(&mut rpc).unwrap();
        let r = second.step(&mut rpc).unwrap();
        notice |= r.messages.iter().any(|m| m.contains("per-period keys"));
        mine(&node, &[]);
    }
    assert!(notice, "no notice for per-period keys");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 3 * 1440, "{f}");
    // The bond's key for week 3 is on chain, so the second installation registered none.
    let q: Vec<Value> = std::fs::read(opath.with_extension("registrations")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    assert!(!q.iter().any(|i| i["week"].as_u64() == Some(3)), "{q:?}");
    std::fs::remove_dir_all(&d).ok();
}

/// A wallet first opened in the middle of week 3 (epoch 22) registers a key for week 3 itself
/// in the rest of that epoch and votes with it from epoch 23; until then it votes with
/// per-period keys, and from epoch 23 it registers none. The key for week 4 is registered as
/// usual. In the week's last epoch only week 4's window is open.
#[test]
fn a_wallet_opened_mid_week_votes_from_the_next_epoch() {
    let (d, node, wpath, key, chain) = weekly_setup("midweek");
    let mut rpc = Local(&node);
    mine_to(&node, 22 * 1440 + 70);
    let w = fin(&mut rpc)["weekly"].clone();
    let cur = &w["current_registration"];
    assert_eq!((cur["week"].as_u64(), cur["epoch"].as_u64(), cur["first_period"].as_u64(), cur["last_height"].as_u64()), (Some(3), Some(14), Some(552), Some(23 * 1440 - 1)), "{w}");
    assert_eq!(w["registration"]["week"].as_u64(), Some(4), "{w}");
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key, chain, &mut rpc, cfg(), instant).unwrap();
    daemon.step(&mut rpc).unwrap();
    daemon.step(&mut rpc).unwrap();
    let queue = wpath.with_extension("registrations");
    let queued: Vec<Value> = serde_json::from_slice(&std::fs::read(&queue).unwrap()).unwrap();
    let items: Vec<(Option<u64>, Option<u64>, Option<u64>)> = queued.iter().map(|q| (q["week"].as_u64(), q["period"].as_u64(), q["deadline_height"].as_u64())).collect();
    assert!(items.contains(&(Some(3), Some(552), Some(23 * 1440 - 1))), "{queued:?}");
    assert!(items.contains(&(Some(4), Some(672), Some(WEEK4 - 1))), "{queued:?}");
    let mut period_keys_used = false;
    while node.lock().unwrap().height() < 23 * 1440 + 300 {
        let h = node.lock().unwrap().height();
        if h % 25 == 0 || h + 100 >= 23 * 1440 {
            let r = daemon.step(&mut rpc).unwrap();
            let per_period = r.messages.iter().any(|m| m.contains("per-period"));
            assert!(!per_period || h < 23 * 1440, "{r:?}");
            period_keys_used |= per_period;
        }
        mine(&node, &[]);
    }
    assert!(period_keys_used, "epoch 22 is voted with per-period keys");
    let k = rpc.call("getvotekeys", json!({"period": 551})).unwrap();
    assert!(k["keys"].as_array().unwrap().iter().all(|k| k["weekly"] == json!(false)), "{k}");
    let k = rpc.call("getvotekeys", json!({"period": 552})).unwrap();
    let ks = k["keys"].as_array().unwrap();
    assert_eq!((ks.len(), ks[0]["weekly"].as_bool()), (1, Some(true)), "{k}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= 23 * 1440 + 100, "{f}");
    mine_to(&node, 27 * 1440 + 10);
    let w = fin(&mut rpc)["weekly"].clone();
    assert!(w["current_registration"].is_null(), "{w}");
    assert_eq!(w["registration"]["week"].as_u64(), Some(4), "{w}");
    std::fs::remove_dir_all(&d).ok();
}

/// A bond made in week 2, after the epoch week 3's keys are proven against, has no weekly key
/// in week 3: it votes with per-period keys, and its key for week 4 is registered. A
/// registration that fails does not hold up the others either and is tried again.
#[test]
fn a_bond_too_new_for_a_weekly_key_votes_with_period_keys() {
    let (d, node, wpath, key, chain) = weekly_setup_at("new-bond", 16 * L + 70);
    let mut rpc = Local(&node);
    mine_to(&node, 22 * L + 70);
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key, chain, &mut rpc, cfg(), instant).unwrap();
    let week4 = z0_stake::week_key_duty_id(4);
    let tries = Arc::new(AtomicUsize::new(0));
    let counted = tries.clone();
    daemon.set_registration_prover(Some(Arc::new(move |transport: &[u8], duty: &[u8; 32], _: &AtomicBool| {
        if *duty == week4 && counted.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(WalletError::Format("no proof".into()));
        }
        Ok((transport.to_vec(), DEFAULT_STAKE_PROOF_SUITE))
    })));
    let queue = wpath.with_extension("registrations");
    let queued = || -> Vec<(Option<u64>, Option<u64>)> {
        let items: Vec<Value> = std::fs::read(&queue).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        items.iter().map(|q| (q["week"].as_u64(), q["period"].as_u64())).collect()
    };
    let mut periods_first = false;
    while node.lock().unwrap().height() < 23 * L + 300 {
        let r = daemon.step(&mut rpc).unwrap();
        assert!(!r.messages.iter().any(|m| m.contains("created later")), "{r:?}");
        let q = queued();
        assert!(!q.iter().any(|(week, _)| *week == Some(3)), "{q:?}");
        periods_first |= tries.load(Ordering::SeqCst) < 3 && q.iter().any(|(week, _)| week.is_none());
        std::thread::sleep(Duration::from_millis(2));
        mine(&node, &[]);
    }
    assert!(periods_first, "per-period keys wait for the weekly key");
    assert_eq!(tries.load(Ordering::SeqCst), 3);
    let k = rpc.call("getvotekeys", json!({"period": 23 * L / K + 1})).unwrap();
    let ks = k["keys"].as_array().unwrap();
    assert_eq!((ks.len(), ks[0]["weekly"].as_bool()), (1, Some(false)), "{k}");
    let w = fin(&mut rpc)["weekly"]["registration"].clone();
    assert_eq!((w["week"].as_u64(), w["registered"].as_u64()), (Some(4), Some(1)), "{w}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= 23 * L + 100, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

/// A paired z0-voter holds the weekly key: the wallet fetches its public key over the voter's
/// key server, registers it, and the voter votes all week; the wallet has no key to vote with.
#[test]
fn a_paired_voter_votes_with_its_own_weekly_key() {
    let (d, node, wpath, key, chain) = weekly_setup("voter");
    let mut rpc = Local(&node);
    let vdir = d.join("voter");
    std::fs::create_dir_all(&vdir).unwrap();
    VoterKey::create(&vdir.join("voter.key")).unwrap();
    let voter = Arc::new(Mutex::new(Voter::open(&vdir, Some(chain)).unwrap()));
    let next_week = Arc::new(AtomicU64::new(0));
    let at = voter::serve("127.0.0.1:0", voter.clone(), next_week.clone()).unwrap();
    let (fp, secret) = {
        let v = voter.lock().unwrap();
        (v.key().fingerprint().unwrap(), v.key().pairing(&at))
    };
    pair(&wpath, &PairingCode { address: at, fingerprint: fp, secret });

    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key, chain, &mut rpc, cfg(), instant).unwrap();
    mine_to(&node, 20_160 + 70);
    // The voter's node is not registering weekly keys yet: it refuses, the wallet waits.
    let r = daemon.step(&mut rpc).unwrap();
    assert!(r.messages.iter().any(|m| m.contains("voter at")), "{r:?}");
    let week = fin(&mut rpc)["weekly"]["registration"]["week"].as_u64().unwrap();
    next_week.store(week, Ordering::Relaxed);
    daemon.step(&mut rpc).unwrap();
    let theirs = pairing(&wpath).key(3, 0).expect("the voter's key for week 3");

    let mut voted = 0;
    while node.lock().unwrap().height() < WEEK3 + 300 {
        let h = node.lock().unwrap().height();
        if h + 400 >= WEEK3 || h % 25 == 0 {
            daemon.step(&mut rpc).unwrap();
        }
        if h >= WEEK3 {
            voted += voter.lock().unwrap().step(&mut rpc).unwrap().iter().filter(|(_, s)| s == "voted").count();
        }
        mine(&node, &[]);
    }
    let k = rpc.call("getvotekeys", json!({"period": 505, "public_keys": true})).unwrap();
    let ks = k["keys"].as_array().unwrap();
    assert_eq!(ks.len(), 1, "{k}");
    assert_eq!(ks[0]["public_key"].as_str().unwrap(), hex::encode(&theirs));
    assert!(voted >= 20, "votes by the voter: {voted}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 100, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

const WEEK4: u64 = 40_320;
const K: u64 = 60;

/// The registration statement of the weekly key `key_id` for week `week`, from its block.
fn weekly_registration(node: &Mutex<Node>, height: u64, week: u64) -> Vec<u8> {
    let (_, b) = node.lock().unwrap().best_block_at(height).unwrap();
    let (_, stake) = z0_ledger::decode_block_body(&b.body).unwrap();
    stake
        .into_iter()
        .find(|t| z0_stake::AttestationStatement::from_bytes(&t.statement).is_ok_and(|s| s.duty_id == z0_stake::week_key_duty_id(week)))
        .expect("the weekly registration in its block")
        .statement
}

/// The paired voter's weekly key for week 3 double-votes and is ejected in the middle of the
/// week. Within a key period the wallet votes with per-period keys of its own and says so; the
/// next week it is back on the voter's weekly key alone, with nothing done by the user.
#[test]
fn an_ejected_weekly_key_falls_back_to_period_keys_for_the_rest_of_its_week() {
    let (d, node, wpath, key, chain) = weekly_setup("ejected");
    let mut rpc = Local(&node);
    let vdir = d.join("voter");
    std::fs::create_dir_all(&vdir).unwrap();
    let vkey = VoterKey::create(&vdir.join("voter.key")).unwrap();
    let voter = Arc::new(Mutex::new(Voter::open(&vdir, Some(chain)).unwrap()));
    let next_week = Arc::new(AtomicU64::new(0));
    let at = voter::serve("127.0.0.1:0", voter.clone(), next_week.clone()).unwrap();
    let fp = vkey.fingerprint().unwrap();
    pair(&wpath, &PairingCode { address: at.clone(), fingerprint: fp, secret: vkey.pairing(&at) });
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key, chain, &mut rpc, cfg(), instant).unwrap();

    let mut step = |rpc: &mut Local, every: u64| -> Vec<String> {
        let h = node.lock().unwrap().height();
        let w = fin(rpc)["weekly"]["registration"]["week"].as_u64().unwrap_or(0);
        next_week.store(w, Ordering::Relaxed);
        let mut messages = vec![];
        if h % every == 0 {
            messages = daemon.step(rpc).unwrap().messages;
        }
        if h >= WEEK3 {
            voter.lock().unwrap().step(rpc).unwrap();
        }
        mine(&node, &[]);
        messages
    };
    mine_to(&node, 20_160 + 70);
    while node.lock().unwrap().height() < WEEK3 + 300 {
        step(&mut rpc, 25);
    }
    let theirs = pairing(&wpath).key(3, 0).expect("the voter's key for week 3");
    let q = node.lock().unwrap().chain().ledger().finality_params().unwrap().period_of(WEEK3 + 301);
    let k = rpc.call("getvotekeys", json!({"period": q, "public_keys": true})).unwrap();
    assert_eq!(k["keys"].as_array().unwrap().len(), 1, "{k}");
    assert_eq!(k["keys"][0]["public_key"].as_str().unwrap(), hex::encode(&theirs));

    // A double vote by the voter's key: the evidence ejects it.
    let issued: Value = serde_json::from_slice(&std::fs::read(vdir.join("voter.json")).unwrap()).unwrap();
    let bond: [u8; 32] = issued["issued"].as_array().unwrap().iter().find(|i| i[1] == json!(3)).map(|i| hex::decode(i[0].as_str().unwrap()).unwrap().try_into().unwrap()).unwrap();
    let signer = VoteSigner::from_seed(&vkey.session_seed(&chain, &bond, 3));
    assert_eq!(signer.public_key(), theirs);
    let t = rpc.call("getvotetarget", json!({})).unwrap();
    let first = VoteLink::from_bytes(&hex::decode(t["link_hex"].as_str().unwrap()).unwrap()).unwrap();
    // A weekly key is judged by slots: the same target slot from another source is a double vote.
    let other_source = if first.source_slot > 0 { first.source_slot - 1 } else { first.source_slot + 1 };
    let second = VoteLink { source_slot: other_source, source_id: [0xEE; 64], target_id: [0xEE; 64], ..first };
    let registration = weekly_registration(&node, k["keys"][0]["height"].as_u64().unwrap(), 3);
    let ev = VoteEvidence { first: (first, signer.sign(&chain, &first).unwrap()), second: (second, signer.sign(&chain, &second).unwrap()), registration, second_registration: None };
    let tx = ev.to_tx(vec![]);
    rpc.call("submitvoteevidence", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": ""})).unwrap();
    mine(&node, &[]);
    let ejected_at = node.lock().unwrap().height();
    let k = rpc.call("getvotekeys", json!({"period": first.period})).unwrap();
    assert_eq!(k["keys"][0]["ejected"], json!(true), "{k}");

    // Per-period keys of the wallet vote within one key period, and the wallet says so.
    let (mut notice, mut voted_at) = (false, None);
    while node.lock().unwrap().height() < ejected_at + 3 * K {
        notice |= step(&mut rpc, 1).iter().any(|m| m.contains("weekly key for week 3 was ejected"));
        let h = node.lock().unwrap().height();
        let p = node.lock().unwrap().chain().ledger().finality_params().unwrap().period_of(h);
        let k = rpc.call("getvotekeys", json!({"period": p})).unwrap();
        let own_voted = k["keys"].as_array().unwrap().iter().any(|k| k["weekly"] == json!(false) && !k["links"].as_array().unwrap().is_empty());
        if own_voted && voted_at.is_none() {
            voted_at = Some(h);
        }
    }
    assert!(notice, "no notice for the fallback");
    let voted_at = voted_at.expect("a per-period key voted");
    let period_start = (ejected_at / K + 1) * K;
    assert!(voted_at <= period_start + K, "ejected at {ejected_at}, first per-period vote at {voted_at}");

    // The rest of week 3 on per-period keys, then week 4 on the voter's new weekly key only.
    while node.lock().unwrap().height() < WEEK4 + 300 {
        let h = node.lock().unwrap().height();
        step(&mut rpc, if h + 1500 >= WEEK4 { 5 } else { 20 });
    }
    let p4 = WEEK4 / K;
    let week4 = pairing(&wpath).key(4, 0).expect("the voter's key for week 4");
    for q in [p4, p4 + 1, p4 + 4] {
        let k = rpc.call("getvotekeys", json!({"period": q, "public_keys": true})).unwrap();
        let ks = k["keys"].as_array().unwrap();
        assert_eq!(ks.len(), 1, "period {q}: {k}");
        assert_eq!((ks[0]["weekly"].clone(), ks[0]["public_key"].as_str().unwrap()), (json!(true), hex::encode(&week4).as_str()));
    }
    let k = rpc.call("getvotekeys", json!({"period": p4 + 1})).unwrap();
    assert!(!k["keys"][0]["links"].as_array().unwrap().is_empty(), "the voter votes in week 4: {k}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK4 + 100, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

/// Wallet files restored from one phrase (one per computer) on a note version 3 chain with
/// weekly keys from week 3, funded with `notes` notes of 1000 Z0, at height 10,152.
fn weekly_files(tag: &str, files: usize, notes: u8) -> (PathBuf, Mutex<Node>, Vec<PathBuf>, [u8; 32]) {
    let d = dir(tag);
    let mut p = params();
    p.note_version = Some(3);
    let mut p = p.with_dev_development();
    p.finality.as_mut().unwrap().weekly_from = Some(WEEK3);
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    let node = Mutex::new(Node::open_test_fixture(&d.join("node"), p.clone(), p.chain(), rewards).unwrap().0);
    let paths: Vec<PathBuf> = (0..files).map(|i| d.join(format!("wallet{i}.json"))).collect();
    let (first, phrase) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
    first.save_new(&paths[0]).unwrap();
    for path in &paths[1..] {
        Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::V3(None)).unwrap().save_new(path).unwrap();
    }
    let note = |s: u8| RewardOpening { role: RewardRole::Miner, capability: first.capability().to_vec(), amount: D1000, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    mine(&node, &(0..notes).map(|i| note(0x60 + i)).collect::<Vec<_>>());
    mine_to(&node, 10_080 + 2 + 70);
    (d, node, paths, first.chain_id())
}

/// What the wallet does at every start: sync, then take in the bonds these keys made from
/// another file and rebuild the keystore with them.
fn find_bonds(w: &mut Wallet, keys: &z0_relation::WalletKeys, rpc: &mut Local, path: &Path) {
    sync(w, rpc).unwrap();
    receive(w, keys, rpc).unwrap();
    if stake::recover_bonds(w, keys, rpc, path).unwrap() > 0 {
        stake::rebuild_keystore(w, keys, path).unwrap();
        w.scan_mut().reset();
        sync(w, rpc).unwrap();
        receive(w, keys, rpc).unwrap();
    }
    stake::refresh_bonds(w, rpc, path).unwrap();
    w.save(path).unwrap();
}

/// Bond 1000 Z0 from the file at `path`; returns the bond index.
fn bond_from(node: &Mutex<Node>, path: &Path) -> u32 {
    let mut rpc = Local(node);
    let (mut w, keys) = Wallet::open_with_keys(path, PASS).unwrap();
    find_bonds(&mut w, &keys, &mut rpc, path);
    let index = stake::create_bond(&mut w, &keys, &mut rpc, path, D1000, 0, 0).unwrap().index;
    w.save(path).unwrap();
    assert_eq!(mine(node, &[]).stake.len(), 1);
    index
}

/// Start auto attest on the file at `path`; returns the daemon and the file's bond indices.
fn auto_attest(node: &Mutex<Node>, path: &Path, chain: [u8; 32]) -> (StakingDaemon, Vec<u32>) {
    let mut rpc = Local(node);
    let (mut w, keys) = Wallet::open_with_keys(path, PASS).unwrap();
    find_bonds(&mut w, &keys, &mut rpc, path);
    let key = stake::keystore_key(&mut w).unwrap();
    w.save(path).unwrap();
    let indices = w.staking().bonds.iter().map(|b| b.index).collect();
    (StakingDaemon::start_with_rng(path, key, chain, &mut rpc, cfg(), instant).unwrap().0, indices)
}

/// Pair the wallet file at `path` with the voter of `code`, as `voter-pair` does.
fn pair(path: &Path, code: &PairingCode) {
    let mut w = Wallet::open(path, PASS).unwrap();
    let key = stake::keystore_key(&mut w).unwrap();
    w.save(path).unwrap();
    Pairing::new(code).save(path, &key).unwrap();
}

/// The pairing of the wallet file at `path`.
fn pairing(path: &Path) -> Pairing {
    let mut w = Wallet::open(path, PASS).unwrap();
    Pairing::load(path, &stake::keystore_key(&mut w).unwrap()).unwrap().expect("a pairing")
}

/// A voter in `dir` with its key server, and the pairing code it prints.
fn start_voter(dir: &Path, chain: [u8; 32], next_week: &Arc<AtomicU64>) -> (Arc<Mutex<Voter>>, PairingCode) {
    std::fs::create_dir_all(dir).unwrap();
    let key = VoterKey::create(&dir.join("voter.key")).unwrap();
    let voter = Arc::new(Mutex::new(Voter::open(dir, Some(chain)).unwrap()));
    let at = voter::serve("127.0.0.1:0", voter.clone(), next_week.clone()).unwrap();
    let code = PairingCode { address: at.clone(), fingerprint: key.fingerprint().unwrap(), secret: key.pairing(&at) };
    (voter, PairingCode::parse(&code.to_string()).unwrap())
}

/// The keys registered for key period `q`: (public key, weekly, ejected).
fn period_keys(rpc: &mut Local, q: u64) -> Vec<(String, bool, bool)> {
    let k = rpc.call("getvotekeys", json!({"period": q, "public_keys": true})).unwrap();
    let keys = k["keys"].as_array().unwrap();
    keys.iter().map(|k| (k["public_key"].as_str().unwrap().to_string(), k["weekly"] == json!(true), k["ejected"] == json!(true))).collect()
}

/// One phrase on two computers, both paired with one voter (the code `z0d --voter` prints,
/// entered on each Stake page). The second file finds the first one's bond without a restore
/// and bonds on the next index. The voter gives both files the same weekly key per bond: two
/// keys are registered for week 3 and the voter votes with both all week. Both daemons attest
/// both bonds and say that another computer does too; no key is ejected and nothing slashed.
#[test]
fn two_wallet_files_paired_with_one_voter_share_its_weekly_keys() {
    let (d, node, files, chain) = weekly_files("pairtwo", 2, 2);
    let mut rpc = Local(&node);
    let next_week = Arc::new(AtomicU64::new(0));
    let (voter, code) = start_voter(&d.join("voter"), chain, &next_week);
    pair(&files[0], &code);
    assert_eq!(bond_from(&node, &files[0]), 0);
    pair(&files[1], &code);
    assert_eq!(bond_from(&node, &files[1]), 1, "the other file's bond is taken in first");
    let (mut da, ia) = auto_attest(&node, &files[0], chain);
    let (mut db, ib) = auto_attest(&node, &files[1], chain);
    assert_eq!((ia, ib), (vec![0, 1], vec![0, 1]));

    let (mut elsewhere, mut voted) = ([BTreeSet::new(), BTreeSet::new()], BTreeSet::new());
    while node.lock().unwrap().height() < WEEK3 + 300 {
        let h = node.lock().unwrap().height();
        next_week.store(fin(&mut rpc)["weekly"]["registration"]["week"].as_u64().unwrap_or(0), Ordering::Relaxed);
        if h % 25 == 0 {
            elsewhere[0].extend(da.step(&mut rpc).unwrap().elsewhere);
        }
        if h % 25 == 12 {
            elsewhere[1].extend(db.step(&mut rpc).unwrap().elsewhere);
        }
        if h >= WEEK3 {
            voted.extend(voter.lock().unwrap().step(&mut rpc).unwrap().into_iter().filter(|(_, s)| s == "voted").map(|(k, _)| k));
        }
        mine(&node, &[]);
    }
    let (pa, pb) = (pairing(&files[0]), pairing(&files[1]));
    let theirs: Vec<Vec<u8>> = (0..2).map(|i| pa.key(3, i).expect("the voter's key")).collect();
    assert_eq!(theirs, (0..2).map(|i| pb.key(3, i).unwrap()).collect::<Vec<_>>(), "one key per bond for both files");
    assert_ne!(theirs[0], theirs[1]);
    let issued: Value = serde_json::from_slice(&std::fs::read(d.join("voter").join("voter.json")).unwrap()).unwrap();
    assert_eq!(issued["issued"].as_array().unwrap().iter().filter(|i| i[1] == json!(3)).count(), 2);
    let want: BTreeSet<(String, bool, bool)> = theirs.iter().map(|k| (hex::encode(k), true, false)).collect();
    for q in [504, 505, (WEEK3 + 250) / 60] {
        assert_eq!(period_keys(&mut rpc, q).into_iter().collect::<BTreeSet<_>>(), want, "period {q}");
    }
    assert_eq!(voted.len(), 2, "the voter votes with both keys: {voted:?}");
    assert_eq!(elsewhere, [BTreeSet::from([0, 1]), BTreeSet::from([0, 1])]);
    assert_eq!(rpc.call("getstakinginfo", json!({})).unwrap()["slashed"], json!(0));
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 100, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

/// One bond attested from three computers: two paired with a voter of their own (two
/// `z0d --voter`), one with auto attest alone. One weekly key of the bond reaches the chain
/// for week 3 and one key per period at most; only the holder of the weekly key votes with
/// it, no key is ejected and nothing is slashed, and the daemons say that another computer
/// attests the bond.
#[test]
fn two_voters_and_auto_attest_on_one_bond_register_one_key_per_term() {
    let (d, node, files, chain) = weekly_files("pairmany", 3, 1);
    let mut rpc = Local(&node);
    let next_week = Arc::new(AtomicU64::new(0));
    let voters: Vec<(Arc<Mutex<Voter>>, PairingCode)> = (0..2).map(|i| start_voter(&d.join(format!("voter{i}")), chain, &next_week)).collect();
    for (path, (_, code)) in files.iter().zip(&voters) {
        pair(path, code);
    }
    assert_eq!(bond_from(&node, &files[0]), 0);
    let mut daemons = vec![];
    for path in &files {
        let (daemon, indices) = auto_attest(&node, path, chain);
        assert_eq!(indices, vec![0]);
        daemons.push(daemon);
    }

    let mut elsewhere = vec![BTreeSet::new(); 3];
    let mut voted = [BTreeSet::new(), BTreeSet::new()];
    while node.lock().unwrap().height() < WEEK3 + 300 {
        let h = node.lock().unwrap().height();
        next_week.store(fin(&mut rpc)["weekly"]["registration"]["week"].as_u64().unwrap_or(0), Ordering::Relaxed);
        for (i, daemon) in daemons.iter_mut().enumerate() {
            if h % 24 == 8 * i as u64 {
                elsewhere[i].extend(daemon.step(&mut rpc).unwrap().elsewhere);
            }
        }
        if h >= WEEK3 {
            for (i, (v, _)) in voters.iter().enumerate() {
                voted[i].extend(v.lock().unwrap().step(&mut rpc).unwrap().into_iter().filter(|(_, s)| s == "voted").map(|(k, _)| k));
            }
        }
        mine(&node, &[]);
    }
    let theirs: Vec<String> = files[..2].iter().map(|f| hex::encode(pairing(f).key(3, 0).expect("each voter's key"))).collect();
    assert_ne!(theirs[0], theirs[1]);
    let mut weekly = BTreeSet::new();
    for q in (504..WEEK3 / 60 + 5).chain([(WEEK3 + 250) / 60]) {
        let keys = period_keys(&mut rpc, q);
        assert!(keys.iter().all(|(_, _, ejected)| !ejected), "period {q}: {keys:?}");
        assert!(keys.iter().filter(|(_, w, _)| *w).count() <= 1 && keys.iter().filter(|(_, w, _)| !*w).count() <= 1, "period {q}: {keys:?}");
        weekly.extend(keys.into_iter().filter(|(_, w, _)| *w).map(|(k, _, _)| k));
    }
    assert_eq!(weekly.len(), 1, "{weekly:?}");
    let winner = weekly.into_iter().next().unwrap();
    for i in 0..2 {
        assert_eq!(voted[i].is_empty(), theirs[i] != winner, "voter {i}: {:?}", voted[i]);
    }
    assert!(elsewhere.iter().filter(|e| e.contains(&0)).count() >= 2, "{elsewhere:?}");
    assert_eq!(rpc.call("getstakinginfo", json!({})).unwrap()["slashed"], json!(0));
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 100, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

/// Half the stake unstakes once its weekly key for week 3 is registered. The key stays in the
/// voter set and the bond in the week's quorum denominator until the week ends, so the daemon
/// keeps voting with it after the bond ended, and checkpoints still become final all week.
#[test]
fn an_unstaked_bond_votes_with_its_weekly_key_until_the_week_ends() {
    let (d, node, files, chain) = weekly_files("unstaked", 1, 2);
    let path = &files[0];
    assert_eq!(bond_from(&node, path), 0);
    assert_eq!(bond_from(&node, path), 1);
    let (mut daemon, _) = auto_attest(&node, path, chain);
    let mut rpc = Local(&node);
    let mut unstaked = None;
    while node.lock().unwrap().height() < WEEK3 + 1000 {
        let h = node.lock().unwrap().height();
        if h % 5 == 0 {
            daemon.step(&mut rpc).unwrap();
        }
        if unstaked.is_none() && h % 5 == 0 && period_keys(&mut rpc, 504).len() == 2 {
            let (mut w, keys) = Wallet::open_with_keys(path, PASS).unwrap();
            sync(&mut w, &mut rpc).unwrap();
            stake::refresh_bonds(&mut w, &mut rpc, path).unwrap();
            let req = stake::request_unstake(&mut w, &keys, &mut rpc, path, stake::UnstakeTarget::Bond(0), None, &stake::StakeTiming::default(), &mut |_| {}, &mut |_| {}).unwrap();
            w.save(path).unwrap();
            unstaked = Some(req[0].request_epoch);
        }
        mine(&node, &[]);
    }
    let ended = unstaked.expect("both weekly keys registered") + 1;
    assert!(ended * 1440 < WEEK3, "the bond ended before week 3 (epoch {ended})");
    assert_eq!(rpc.call("getstakinginfo", json!({})).unwrap()["eligible_weight"].as_u64(), Some(D1000));
    let q = (WEEK3 + 900) / 60;
    let k = rpc.call("getvotekeys", json!({"period": q})).unwrap();
    let keys = k["keys"].as_array().unwrap();
    assert_eq!((keys.len(), k["weekly_denominator"].as_u64()), (2, Some(2 * D1000)), "{k}");
    assert!(keys.iter().all(|k| k["weekly"] == json!(true) && !k["links"].as_array().unwrap().is_empty()), "both weekly keys vote: {k}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 800, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

/// A node that never shows a daemon the weekly registration window: its bonds vote with
/// per-period keys only, as on a computer that was off for the whole window.
struct NoWeekly<'a>(&'a Mutex<Node>);

impl NodeRpc for NoWeekly<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        let mut v = Local(self.0).call(method, params)?;
        if method == "getfinality" && v["weekly"].is_object() {
            v["weekly"]["registration"] = Value::Null;
            v["weekly"]["current_registration"] = Value::Null;
        }
        Ok(v)
    }
}

/// Week 3 with half the stake on a weekly key and half on per-period keys: neither tally is a
/// quorum alone and the two are never added. While the week's weekly keys are short of a
/// quorum the bond with the weekly key registers per-period keys as well, so the per-period
/// tally holds all the stake and checkpoints keep finalizing through the week.
#[test]
fn a_week_whose_weekly_keys_are_short_of_a_quorum_still_finalizes() {
    let d = dir("split");
    let mut p = params();
    p.note_version = Some(3);
    let mut p = p.with_dev_development();
    p.finality.as_mut().unwrap().weekly_from = Some(WEEK3);
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    let node = Mutex::new(Node::open_test_fixture(&d.join("node"), p.clone(), p.chain(), rewards).unwrap().0);
    let paths = [d.join("weekly.json"), d.join("periods.json")];
    let wallets: Vec<Wallet> = paths
        .iter()
        .map(|path| {
            let w = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0;
            w.save_new(path).unwrap();
            w
        })
        .collect();
    let chain = wallets[0].chain_id();
    let note = |i: u8| RewardOpening { role: RewardRole::Miner, capability: wallets[usize::from(i)].capability().to_vec(), amount: D1000, serial: [0x30 + i; 32], blinding: [0x6A + i; 32] };
    mine(&node, &[note(0), note(1)]);
    mine_to(&node, 10_080 + 2 + 70);
    for path in &paths {
        bond_from(&node, path);
    }
    let mut rpc = Local(&node);
    let (mut weekly, _) = auto_attest(&node, &paths[0], chain);
    let (mut periods, _) = auto_attest(&node, &paths[1], chain);
    let mut hidden = NoWeekly(&node);

    while node.lock().unwrap().height() < WEEK3 + 1440 + 300 {
        let h = node.lock().unwrap().height();
        if h % 10 == 0 {
            weekly.step(&mut rpc).unwrap();
        }
        if h % 10 == 5 {
            periods.step(&mut hidden).unwrap();
        }
        mine(&node, &[]);
    }
    // The last whole period: the node keeps the per-period keys of recent periods only.
    let q = node.lock().unwrap().height() / K - 1;
    let k = rpc.call("getvotekeys", json!({"period": q})).unwrap();
    let keys = k["keys"].as_array().unwrap();
    assert_eq!((k["week"].as_u64(), k["weekly_denominator"].as_u64()), (Some(3), Some(2 * D1000)), "{k}");
    assert_eq!(keys.iter().filter(|k| k["weekly"] == json!(true)).count(), 1, "one weekly key: {k}");
    assert_eq!(keys.iter().filter(|k| k["weekly"] == json!(false)).count(), 2, "both bonds hold a key of the period: {k}");
    let f = fin(&mut rpc);
    assert!(f["finalized_height"].as_u64().unwrap() >= WEEK3 + 1440, "{f}");
    std::fs::remove_dir_all(&d).ok();
}

const L: u64 = 1440;

fn open_weighted(d: &std::path::Path, resume: bool) -> (Node, z0_node::node::OpenReport) {
    let mut p = params();
    p.finality.as_mut().unwrap().weekly_from = Some(WEEK3);
    p.dev_duty_weighted_claims = true;
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    let open = if resume { Node::resume_test_fixture } else { Node::open_test_fixture };
    open(&d.join("node"), p.clone(), p.chain(), rewards).unwrap()
}

/// Like `weekly_setup`, with duty-weighted claims from epoch 22 (`dev_duty_weighted_claims`)
/// and a second wallet of its own: two files, two 1k bonds, at height 10,153.
fn weighted_setup(tag: &str) -> (PathBuf, Mutex<Node>, Vec<PathBuf>, Vec<zeroize::Zeroizing<[u8; 32]>>, [u8; 32]) {
    let d = dir(tag);
    let node = Mutex::new(open_weighted(&d, false).0);
    let paths: Vec<PathBuf> = (0..2).map(|i| d.join(format!("wallet{i}.json"))).collect();
    let wallets: Vec<Wallet> = paths
        .iter()
        .map(|p| {
            let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
            w.save_new(p).unwrap();
            w
        })
        .collect();
    let chain = wallets[0].chain_id();
    let notes: Vec<RewardOpening> = wallets.iter().enumerate().map(|(i, w)| RewardOpening { role: RewardRole::Miner, capability: w.capability().to_vec(), amount: D1000, serial: [0x26 + i as u8; 32], blinding: [0x5E + i as u8; 32] }).collect();
    mine(&node, &notes);
    mine_to(&node, 10_080 + 2 + 70);
    let mut rpc = Local(&node);
    let mut keys = vec![];
    for path in &paths {
        let (mut w, wk) = Wallet::open_with_keys(path, PASS).unwrap();
        sync(&mut w, &mut rpc).unwrap();
        stake::create_bond(&mut w, &wk, &mut rpc, path, D1000, 30, 0).unwrap();
        w.save(path).unwrap();
        assert_eq!(mine(&node, &[]).stake.len(), 1);
        sync(&mut w, &mut rpc).unwrap();
        stake::refresh_bonds(&mut w, &mut rpc, path).unwrap();
        keys.push(stake::keystore_key(&mut w).unwrap());
        w.save(path).unwrap();
    }
    (d, node, paths, keys, chain)
}

/// The key periods of staking epoch `epoch` the key with `public_key` voted in.
fn voted(rpc: &mut Local, epoch: u64, public_key: &[u8]) -> u64 {
    let id = hex::encode(z0_ledger::finality::key_id(public_key));
    rpc.call("getparticipation", json!({"epoch": epoch, "key_id": id})).unwrap()["voted"].as_u64().unwrap()
}

/// floor(D * B * voted / (W * periods)) for a 1k bond from the node's current context.
fn share(rpc: &mut Local, voted: u64) -> u64 {
    let i = rpc.call("getstakinginfo", json!({})).unwrap();
    assert_eq!(i["duty_weighted"], json!(true), "{i}");
    let c = &i["attestation_context"];
    assert!(c.is_object(), "inside the attestation window: {i}");
    let a = |k: &str| z0_core::Amount::from_atomic(c[k].as_u64().unwrap());
    z0_stake::claim_share(z0_core::Amount::from_atomic(D1000), a("reward_budget"), a("eligible_weight"), voted, i["vote_periods"].as_u64().unwrap()).unwrap().atomic()
}

/// Steps `daemon` on every block until it submits a claim for `epoch` (at most `limit`
/// blocks); returns the claim amount and the step's messages.
fn claim_of(node: &Mutex<Node>, daemon: &mut StakingDaemon, epoch: u64, limit: u64) -> Option<(u64, Vec<String>)> {
    let mut rpc = Local(node);
    let until = node.lock().unwrap().height() + limit;
    while node.lock().unwrap().height() < until {
        let r = daemon.step(&mut rpc).unwrap();
        if let Some(s) = r.submitted.iter().find(|s| s.1 == epoch) {
            return Some((s.2, r.messages));
        }
        if r.messages.iter().any(|m| m.contains(&format!("epoch {epoch}:")) && m.contains("no reward to claim")) {
            return Some((0, r.messages));
        }
        mine(node, &[]);
    }
    None
}

/// Duty-weighted claims from epoch 22: wallet A votes with its own weekly key in the first
/// twelve key periods of epoch 21 and then goes quiet; wallet B is paired with a voter that
/// votes in the first six. In epoch 22 each claim names its key and is paid for the periods it
/// voted, B's with the voter signing over the network. In epoch 23 A, whose key voted once
/// in epoch 22 while it claimed, gets one period's share, and B, whose voter was offline all
/// of epoch 22, has nothing to claim and the daemon says so once.
#[test]
fn claims_after_the_upgrade_follow_the_keys_votes() {
    let (d, node, paths, keys, chain) = weighted_setup("weighted");
    let mut rpc = Local(&node);
    let next_week = Arc::new(AtomicU64::new(0));
    let (voter, code) = start_voter(&d.join("voter"), chain, &next_week);
    pair(&paths[1], &code);
    let (mut a, _) = StakingDaemon::start_with_rng(&paths[0], keys[0].clone(), chain, &mut rpc, cfg(), instant).unwrap();
    let (mut b, _) = StakingDaemon::start_with_rng(&paths[1], keys[1].clone(), chain, &mut rpc, cfg(), instant).unwrap();
    let i = rpc.call("getstakinginfo", json!({})).unwrap();
    assert_eq!((i["duty_weighted_from"].as_u64(), i["duty_weighted"].as_bool(), i["vote_periods"].as_u64()), (Some(22 * L), Some(false), Some(24)), "{i}");

    // Week 3's registration window: A's own weekly key, the voter's key for B.
    mine_to(&node, 20_160 + 70);
    next_week.store(3, Ordering::Relaxed);
    while node.lock().unwrap().height() < WEEK3 {
        let h = node.lock().unwrap().height();
        if h + 400 >= WEEK3 || h % 25 == 0 {
            a.step(&mut rpc).unwrap();
            b.step(&mut rpc).unwrap();
        }
        mine(&node, &[]);
    }
    let theirs = pairing(&paths[1]).key(3, 0).expect("the voter's key for week 3");
    let ks = period_keys(&mut rpc, 504);
    assert_eq!(ks.len(), 2, "{ks:?}");
    let ours = hex::decode(&ks.iter().find(|k| k.0 != hex::encode(&theirs)).unwrap().0).unwrap();

    // Epoch 21: A votes for twelve periods, the voter for six, then nobody.
    while node.lock().unwrap().height() < WEEK3 + L {
        let h = node.lock().unwrap().height();
        if h < WEEK3 + 12 * K {
            a.step(&mut rpc).unwrap();
        }
        if h < WEEK3 + 6 * K {
            voter.lock().unwrap().step(&mut rpc).unwrap();
        }
        mine(&node, &[]);
    }
    let (va, vb) = (voted(&mut rpc, 21, &ours), voted(&mut rpc, 21, &theirs));
    assert!((11..=12).contains(&va) && (5..=6).contains(&vb), "voted: {va} {vb}");

    // Epoch 22: each claim is the key's share of the full reward.
    mine_to(&node, 22 * L + 60);
    let (claim_a, _) = claim_of(&node, &mut a, 22, 200).expect("A's claim for epoch 22");
    assert_eq!(claim_a, share(&mut rpc, va));
    let (claim_b, _) = claim_of(&node, &mut b, 22, 200).expect("B's claim for epoch 22");
    assert_eq!(claim_b, share(&mut rpc, vb));
    assert!(claim_b < claim_a && claim_a < share(&mut rpc, 24));
    mine(&node, &[]);
    let p = rpc.call("getparticipation", json!({"epoch": 21, "key_id": hex::encode(z0_ledger::finality::key_id(&theirs))})).unwrap();
    assert_eq!((p["known"].as_bool(), p["claimed"].as_bool()), (Some(true), Some(true)), "{p}");
    // an epoch whose key periods do not fit a u64 is answered, not a stop of the node
    let id = hex::encode(z0_ledger::finality::key_id(&theirs));
    assert!(rpc.call("getparticipation", json!({"epoch": u64::MAX, "key_id": id})).is_err());
    assert_eq!(rpc.call("getparticipation", json!({"epoch": u64::MAX - 1, "key_id": id})).unwrap()["voted"], 0);

    // Epoch 23: A's key voted in epoch 22 while A claimed; the voter did not vote at all.
    let va2 = voted(&mut rpc, 22, &ours);
    assert!((1..=3).contains(&va2), "{va2}");
    assert_eq!(voted(&mut rpc, 22, &theirs), 0);
    mine_to(&node, 23 * L + 60);
    let (claim_a, _) = claim_of(&node, &mut a, 23, 200).expect("A's claim for epoch 23");
    assert_eq!(claim_a, share(&mut rpc, va2));
    // Built again before it is mined, as after a restart: the same claim, which the journal
    // signs again.
    drop(a);
    let again = DaemonConfig { resubmit_after_blocks: 0, ..cfg() };
    let (mut a, _) = StakingDaemon::start_with_rng(&paths[0], keys[0].clone(), chain, &mut rpc, again, instant).unwrap();
    let r = a.step(&mut rpc).unwrap();
    assert!(r.submitted.iter().any(|s| s.1 == 23 && s.2 == claim_a), "{r:?}");
    drop(a);
    let (claim_b, msgs) = claim_of(&node, &mut b, 23, 200).expect("B's answer for epoch 23");
    assert_eq!(claim_b, 0, "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("no finality vote in epoch 22")), "{msgs:?}");
    // said once: the next steps are quiet about it
    for _ in 0..3 {
        let r = b.step(&mut rpc).unwrap();
        assert!(!r.messages.iter().any(|m| m.contains("no reward to claim")), "{r:?}");
        mine(&node, &[]);
    }
    let log = z0_wallet::stake_daemon::read_daemon_log(&paths[1], &keys[1], &chain).unwrap();
    assert_eq!(log.events.iter().filter(|e| e.status == "unpaid").count(), 1);

    // The budgets of the last seven epochs are open: the checkpoint written at the stop holds
    // them, and the next start takes it.
    let mut node = node.into_inner().unwrap();
    let height = node.height();
    assert!(node.chain().ledger().epoch_supply().open_epochs().count() > 2);
    assert_eq!(node.checkpoint_at_stop(), Ok(true));
    drop(node);
    let (node, report) = open_weighted(&d, true);
    assert_eq!((node.height(), report.checkpoint, report.replayed), (height, Some(height), 0));
    drop(node);
    std::fs::remove_dir_all(&d).ok();
}

/// A wallet closed for an update in the middle of a week, over the end of a day, goes on with
/// the files it has: the same journal and weekly key, no second registration. It collects the
/// day it was away for, and only the key periods without a vote are missing from the reward.
#[test]
fn a_wallet_closed_for_an_update_keeps_its_key_and_its_rewards() {
    let (d, node, paths, keys, chain) = weighted_setup("update");
    let mut rpc = Local(&node);
    let start = |rpc: &mut Local| StakingDaemon::start_with_rng(&paths[0], keys[0].clone(), chain, rpc, cfg(), instant).unwrap();
    let run_to = |daemon: &mut StakingDaemon, height: u64| {
        let mut claims = vec![];
        while node.lock().unwrap().height() < height {
            claims.extend(daemon.step(&mut Local(&node)).unwrap().submitted.iter().map(|s| (s.1, s.2)));
            mine(&node, &[]);
        }
        claims
    };
    let (mut daemon, report) = start(&mut rpc);
    assert!(report.new_journal);
    mine_to(&node, 20_160 + 70);
    run_to(&mut daemon, 20_160 + 200);
    mine_to(&node, WEEK3 - 400);
    run_to(&mut daemon, WEEK3);
    // The other bond is idle: short of a quorum, this one has per-period keys as well.
    let weekly = |rpc: &mut Local, q: u64| period_keys(rpc, q).into_iter().filter(|k| k.1).map(|k| hex::decode(k.0).unwrap()).collect::<Vec<_>>();
    let ks = weekly(&mut rpc, WEEK3 / K);
    assert_eq!(ks.len(), 1);
    let ours = ks[0].clone();

    // Closed for three key periods in the day, then again over the end of it.
    run_to(&mut daemon, WEEK3 + 8 * K);
    drop(daemon);
    mine_to(&node, WEEK3 + 11 * K);
    let (mut daemon, report) = start(&mut rpc);
    assert!(!report.new_journal, "{}", report.note);
    run_to(&mut daemon, 22 * L - 2 * K);
    drop(daemon);
    mine_to(&node, 23 * L + 2 * K);
    let votes = voted(&mut rpc, 21, &ours);
    assert!((18..=20).contains(&votes), "{votes}");

    let (mut daemon, report) = start(&mut rpc);
    assert!(!report.new_journal, "{}", report.note);
    let claims = run_to(&mut daemon, 23 * L + 6 * K);
    assert_eq!(claims.iter().filter(|c| c.0 == 22).count(), 1, "{claims:?}");
    assert!(claims.iter().any(|c| c.0 == 22 && c.1 > 0), "{claims:?}");
    assert!(weekly(&mut rpc, 23 * L / K + 5) == ks, "one weekly key all week");

    // Open all day: the next claim is for the whole day.
    run_to(&mut daemon, 25 * L);
    assert_eq!(voted(&mut rpc, 24, &ours), 24);
    let claims = run_to(&mut daemon, 25 * L + 3 * K);
    let full = share(&mut rpc, 24);
    assert!(claims.contains(&(25, full)), "{claims:?} {full}");
    std::fs::remove_dir_all(&d).ok();
}
