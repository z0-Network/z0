//! Timing of stake proofs and the first journal's barrier, on an embedded z0d with fake PoW
//! (dev-native stake verification):
//!
//! * near the end of an epoch a bond creation waits for the next epoch and is made for it (the
//!   ledger mines a creation only in the epoch of its reference block + 1);
//! * a proof whose reference height left the window (the chain moved on while proving) is
//!   rebuilt and proven again before it is submitted;
//! * the staking daemon's first journal does not skip the first epoch of a bond `stake` made in
//!   this installation, even when the node's tip looks old (the old clock rule raised the
//!   barrier to the bond's activation); a rebuilt (restored) keystore keeps the strict barrier.

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
#[allow(dead_code)]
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
use z0_node::{rpc, NetworkParams, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::stake::{self, StakeTiming};
use z0_wallet::stake_daemon::{DaemonConfig, StakingDaemon};
use z0_wallet::{receive, sync, KdfParams, NodeRpc, Wallet, WalletError};

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;
const PASS: &[u8] = b"stake timing passphrase";

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0-stake-timing-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open_node(d: &Path) -> Node {
    let p = params();
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(&d.join("node"), p.clone(), p.chain(), rewards).unwrap().0
}

fn mine(node: &Mutex<Node>, openings: &[RewardOpening]) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1);
    let c = n.params().chain();
    let outs = openings.iter().map(|o| o.commitment(c.chain_id, c.protocol_version).unwrap()).collect();
    let opens = openings.iter().map(|o| o.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

fn mine_to(node: &Mutex<Node>, height: u64) {
    while node.lock().unwrap().height() < height {
        mine(node, &[]);
    }
}

/// The node's RPC in-process. `mine_on_count`: every `getblockcount` first mines a block (the
/// chain moves while the wallet waits). `mine_after_witness`: the next `getblockcount` after a
/// `getspendwitness` first mines that many blocks (the chain moved on while proving).
/// `old_tip`: `getblocks` reports blocks three hours old (a node that looks behind).
struct Tap<'a> {
    node: &'a Mutex<Node>,
    mine_on_count: bool,
    mine_after_witness: Option<u64>,
    armed: bool,
    old_tip: bool,
    witnesses: usize,
}

impl<'a> Tap<'a> {
    fn new(node: &'a Mutex<Node>) -> Self {
        Self { node, mine_on_count: false, mine_after_witness: None, armed: false, old_tip: false, witnesses: 0 }
    }
}

impl NodeRpc for Tap<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        if method == "getspendwitness" {
            self.witnesses += 1;
            self.armed = self.mine_after_witness.is_some();
        }
        if method == "getblockcount" {
            if self.mine_on_count {
                mine(self.node, &[]);
            }
            if self.armed {
                self.armed = false;
                let n = self.mine_after_witness.take().unwrap();
                for _ in 0..n {
                    mine(self.node, &[]);
                }
            }
        }
        let mut v = unwrap_response(rpc::handle(self.node, &json!({"method": method, "params": params})))?;
        if method == "getblocks" && self.old_tip {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            if let Some(bs) = v.get_mut("blocks").and_then(Value::as_array_mut) {
                for b in bs {
                    b["time"] = json!(now - 3 * 3600);
                }
            }
        }
        Ok(v)
    }
}

fn fast() -> StakeTiming {
    StakeTiming { epoch_margin: 30, window_margin: 60, attempts: 3, poll_secs: 0, stall_secs: 60 }
}

#[test]
fn bond_waits_for_the_next_epoch_and_stale_proofs_are_rebuilt_and_first_journal_keeps_the_first_epoch() {
    let d = dir("all");
    let node = Mutex::new(open_node(&d));
    let wpath = d.join("wallet.json");
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(&wpath).unwrap();
    let note = |cap: &[u8], s| RewardOpening { role: RewardRole::Miner, capability: cap.to_vec(), amount: D1000, serial: [s; 32], blinding: [s ^ 0x5A; 32] };
    mine(&node, &[note(w.capability(), 0x11), note(w.capability(), 0x22)]);
    drop(w);

    // 1. Near the end of epoch 7 (margin 30, 12 blocks left): the wallet waits for epoch 8 and
    //    makes the bond for it; it is mined in epoch 8.
    mine_to(&node, 8 * L - 12);
    let mut rpc = Tap::new(&node);
    let (mut w, keys) = Wallet::open_with_keys(&wpath, PASS).unwrap();
    sync(&mut w, &mut rpc).unwrap();
    receive(&mut w, &keys, &mut rpc).unwrap();
    assert_eq!(w.scan().maturity(), 10_080, "the dev schedule, learned at sync");
    rpc.mine_on_count = true;
    let mut notices = Vec::new();
    let created = stake::create_bond_timed(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0, None, &fast(), &mut |_| {}, &mut |m| notices.push(m.to_string())).unwrap();
    rpc.mine_on_count = false;
    w.save(&wpath).unwrap();
    assert!(notices.iter().any(|m| m.contains("waits for epoch 8")), "{notices:?}");
    assert_eq!((created.creation_epoch, created.activation_epoch), (8, 10));
    let t = mine(&node, &[]);
    assert_eq!(t.stake.len(), 1, "the creation is mined in epoch 8");
    assert_eq!(node.lock().unwrap().height() / L, 8);

    // 2. Early in epoch 8: the chain moves 200 blocks while "proving" (window 240, margin 60):
    //    the wallet builds a new witness and proves again, then submits; mined in epoch 8.
    mine_to(&node, 8 * L + 20);
    sync(&mut w, &mut rpc).unwrap();
    let before = rpc.witnesses;
    rpc.mine_after_witness = Some(200);
    let mut notices = Vec::new();
    let second = stake::create_bond_timed(&mut w, &keys, &mut rpc, &wpath, D1000, 30, 0, None, &fast(), &mut |_| {}, &mut |m| notices.push(m.to_string())).unwrap();
    w.save(&wpath).unwrap();
    assert_eq!(rpc.witnesses - before, 2, "a second witness was built");
    assert!(notices.iter().any(|m| m.contains("blocks old") && m.contains("proving again")), "{notices:?}");
    assert_eq!(second.creation_epoch, 8);
    assert_eq!(mine(&node, &[]).stake.len(), 1, "the rebuilt creation is accepted");
    sync(&mut w, &mut rpc).unwrap();
    stake::refresh_bonds(&mut w, &mut rpc, &wpath).unwrap();
    assert!(w.staking().bonds.iter().all(|b| b.registered_height.is_some()), "both bonds registered");

    // A proof that is already too old after every attempt is refused, never submitted stale.
    assert!(stake::check_fresh(100, 100 + 200, 240, 60, None).unwrap_err().contains("200 blocks old"));
    assert!(stake::check_fresh(100, 200, 240, 60, Some((0, L))).is_ok());
    assert!(stake::check_fresh(L - 5, L + 1, 240, 60, Some((0, L))).unwrap_err().contains("epoch 1"));

    // 3. The daemon's first journal, in epoch 9 with a tip that looks 3 hours old (the clock
    //    rule raises the barrier to 10 = both bonds' activation): bonds made here keep epoch 10.
    mine_to(&node, 10 * L - 100);
    let key = stake::keystore_key(&mut w).unwrap();
    let chain = w.chain_id();
    let ks = stake::read_keystore(&wpath, &key, &chain).unwrap();
    assert!(ks.bonds.iter().all(|b| b.created_here));
    rpc.old_tip = true;
    let cfg = DaemonConfig { window_fraction: 0.0, ..Default::default() };
    {
        let (_daemon, start) = StakingDaemon::start(&wpath, key.clone(), chain, &mut rpc, cfg.clone()).unwrap();
        assert!(start.new_journal);
        assert_eq!(start.barrier, Some(9), "first journal: just below the activation of bonds made here");
    }
    // A restored installation (keystore rebuilt from the wallet, no journal, no daemon log):
    // the strict barrier (epoch 10 skipped: these keys may have signed elsewhere).
    for p in [stake::journal_path(&wpath), stake::daemon_log_path(&wpath), stake::keystore_path(&wpath)] {
        std::fs::remove_file(p).unwrap();
    }
    stake::rebuild_keystore(&mut w, &keys, &wpath).unwrap();
    let (_daemon, start) = StakingDaemon::start(&wpath, key, chain, &mut rpc, cfg).unwrap();
    assert_eq!(start.barrier, Some(10), "restore: the barrier follows the node, raised by the old tip");
}

/// Main and test run 2880-block epochs, a 20,160-block reward maturity and 30 s blocks: the
/// wallet follows the node's epoch length everywhere (bond timing, the daemon's snapshot anchor
/// height, the restore barrier, note maturity).
#[test]
fn main_profile_epochs_maturity_and_block_time() {
    use stake::BondStart;
    use z0_wallet::stake_daemon::{barrier_from_tip, snapshot_height};
    let main = z0_wallet::ChainTiming::for_epoch_blocks(2880);
    let week = if z0_core::ONE_DAY { 2880 } else { 20_160 };
    assert_eq!((main.epoch_blocks, main.reward_maturity, main.block_seconds), (2880, week, 30));
    assert_eq!(snapshot_height(10, 2880), 28_800);
    assert_eq!(snapshot_height(10, 1440), 14_400);
    assert_eq!(stake::bond_start(5 * 2880 - 11, 2880, 30), BondStart::Wait { epoch: 5, tip_height: 5 * 2880 - 1 });
    assert_eq!(stake::bond_start(5 * 2880 - 100, 2880, 30), BondStart::Now { creation_epoch: 4 });
    assert_eq!(stake::bond_start(5 * 2880 - 100, 1440, 30), BondStart::Now { creation_epoch: 9 });
    assert!(stake::check_fresh(4 * 2880, 4 * 2880 + 1500, 480, 40, Some((4, 2880))).unwrap_err().contains("blocks old"));
    assert!(stake::check_fresh(5 * 2880 - 10, 5 * 2880 + 5, 480, 40, Some((4, 2880))).unwrap_err().contains("epoch 5"));
    // A tip three hours old is 360 main blocks: raised only near the end of the epoch.
    let behind = 3 * 3600 / main.block_seconds;
    assert_eq!(barrier_from_tip(4, 4 * 2880 + 10, behind, 2880), 4);
    assert_eq!(barrier_from_tip(4, 5 * 2880 - 100, behind, 2880), 5);
    let mut s = z0_wallet::ScanState::default();
    assert_eq!(s.maturity(), 10_080);
    s.reward_maturity = main.reward_maturity;
    assert_eq!(s.maturity(), week);
    assert!(!z0_wallet::is_mature_after(100, 100 + week - 1, s.maturity()));
    assert!(z0_wallet::is_mature_after(100, 100 + week, s.maturity()));
}
