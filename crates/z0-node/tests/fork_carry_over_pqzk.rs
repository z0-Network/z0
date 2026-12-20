//! A wallet with funds and an active bond across the payment suite fork, with REAL proofs under
//! the pinned mainnet key packages: suite 2 (`pa2-d2-pqzk`) from genesis, suite 3
//! (`pa2-d2g-pqzk`) from `ACTIVATION`, suite 2 retired from `RETIREMENT`. The chain is a dev
//! network with mainnet rules (epoch 2880, reward maturity 20,160, note version 3).
//!
//! The wallet makes its bond before the fork (`sa2-prover`), attests with the staking daemon
//! before, during and after the overlap, and pays with the suite the node accepts
//! (`z0_wallet::follow_node`). Its balance and its bond are the same on both sides of the
//! fork: nothing is asked of the user.
//!
//! Ignored by default (it needs the prover builds and the key packages):
//!   Z0_PA2_KEYS=<PA2-MAIN package>  Z0_PA2G_KEYS=<PA2-MAIN-D2G package>  Z0_SA2_KEYS=<SA2-MAIN package>
//!   Z0_PA2_PROVER=<pa2-prover of the pqzk build>  Z0_SA2_PROVER=<sa2-prover of the pqzk build>
//!   cargo test --release -p z0-node --features pqzk --test fork_carry_over_pqzk -- --include-ignored --nocapture
#![cfg(feature = "pqzk")]

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use stake_fixtures::{use_epoch_blocks, use_note_version_3, COIN, FEE};
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted};
use z0_node::anchoring::{approved_registry, AnchoringPins, ID_DOGE};
use z0_node::node::TemplateInfo;
use z0_node::params::{dev_capability_for, PaymentSuiteFork, PaymentSuitePins, PQZK_PARAMS_ID};
use z0_node::profile::{self, rules, GenesisOptions, Profile};
use z0_node::{rpc, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::sa2_prover::Sa2Config;
use z0_wallet::stake::{self as wallet_stake, BondStatus, StakeTiming};
use z0_wallet::stake_daemon::{DaemonConfig, StakingDaemon};
use z0_wallet::stake_prover::StakeProver;
use z0_wallet::{
    follow_node, prepare_send, prove, receive, record_pending, submit_suite, sync, CapabilityForm, KdfParams, NodeRpc, OwnerBinder, Pa2Config, ProverConfig,
    SendRequest, Wallet, WalletError,
};

const T0: u64 = 1_900_000_000;
const SPACING: u64 = 90;
const L: u64 = 2880;
const ACTIVATION: u64 = 3 * L + 20;
const PASS: &[u8] = b"fork carry over";

struct InProcess<'a>(&'a Mutex<Node>);

impl NodeRpc for InProcess<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(self.0, &json!({"method": method, "params": params})))
    }
}

fn var(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("set {name} (see the module docs)")))
}

fn pin(dir: &Path) -> String {
    hex::encode(Sha3_512::digest(std::fs::read(dir.join("manifest.txt")).unwrap_or_else(|e| panic!("{}/manifest.txt: {e}", dir.display()))))
}

fn mine(node: &Mutex<Node>, payout: &str) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + SPACING * (n.height() + 1);
    let t = n.template(ProofFamily::QuantusQpow, payout, time).unwrap();
    let header = z0_qpow::test_header(t.height as u8, TreasuryParams::dev().quantus_rewards_preimage);
    let seal = Seal::Qpow(z0_qpow::mine(header, t.commitment, &t.target_be, 1 << 26).expect("qpow seal"));
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

fn mine_to(node: &Mutex<Node>, height: u64, payout: &str) {
    while node.lock().unwrap().height() < height {
        mine(node, payout);
    }
}

fn cfg(exe: &Path, suite: u16, kind: &str, keys: &Path, cache: &Path, work: &Path) -> ProverConfig {
    let p = Pa2Config { exe: exe.into(), suite, kind: kind.into(), keys: keys.into(), manifest_sha3_512: pin(keys), cache: cache.into() };
    ProverConfig { nice: None, work_dir: Some(work.into()), device: Some("cpu".into()), ..ProverConfig::pa2(p) }
}

struct Ctx<'a> {
    node: &'a Mutex<Node>,
    wpath: PathBuf,
    payout: String,
    launch: ProverConfig,
    fork: Pa2Config,
}

impl Ctx<'_> {
    /// The wallet pays itself `amount` with the suite the node accepts for it (`follow_node`
    /// from the launch configuration), or with the launch suite when `launch_only`.
    fn pay(&self, w: &mut Wallet, amount: u64, launch_only: bool) -> u16 {
        let keys = w.unlock(PASS).unwrap();
        let req = SendRequest { recipient: w.capability().to_vec(), label: "self".into(), amount, fee: FEE };
        let p = prepare_send(w, &keys, &mut InProcess(self.node), &req).unwrap();
        let mut cfg = self.launch.clone();
        if !launch_only {
            let mut alt = Some(self.fork.clone());
            follow_node(&mut cfg, &mut alt, &mut InProcess(self.node)).unwrap();
        }
        z0_wallet::check_suite(&cfg, &mut InProcess(self.node)).expect("the wallet's suite is the node's");
        let out = prove(&cfg, &p.prover_input, &mut |_| {}, &AtomicBool::new(false)).unwrap();
        z0_wallet::prover::stop_pa2_server();
        let s = submit_suite(&mut InProcess(self.node), &p, &out.proof, out.proof_suite).unwrap_or_else(|e| panic!("suite {}: {e}", out.proof_suite));
        record_pending(w, &p, &s, 0);
        w.save(&self.wpath).unwrap();
        let m = mine(self.node, &self.payout);
        assert_eq!(m.body.payments.len(), 1, "the block carries the payment");
        eprintln!("suite {} payment of {} bytes mined at {}", out.proof_suite, out.proof.len(), m.height);
        mine_to(self.node, m.height + rules::FINALITY_DEPTH + 1, &self.payout);
        sync(w, &mut InProcess(self.node)).unwrap();
        receive(w, &keys, &mut InProcess(self.node)).unwrap();
        sync(w, &mut InProcess(self.node)).unwrap();
        out.proof_suite
    }
}

#[test]
#[ignore = "real payment and stake proofs across the fork (see the module docs)"]
fn a_wallet_with_funds_and_a_bond_crosses_the_fork() {
    let (pa2_keys, pa2g_keys, sa2_keys) = (var("Z0_PA2_KEYS"), var("Z0_PA2G_KEYS"), var("Z0_SA2_KEYS"));
    assert_eq!(pin(&pa2_keys), rules::PA2_MAIN.manifest_sha3_512, "Z0_PA2_KEYS is not the PA2-MAIN package this build pins");
    assert_eq!(pin(&pa2g_keys), rules::PA2_MAIN_D2G.manifest_sha3_512, "Z0_PA2G_KEYS is not the PA2-MAIN-D2G package this build pins");
    assert_eq!(pin(&sa2_keys), rules::SA2_MAIN.manifest_sha3_512, "Z0_SA2_KEYS is not the SA2-MAIN package this build pins");
    let (exe, sa2_exe) = (var("Z0_PA2_PROVER"), var("Z0_SA2_PROVER"));
    let tmp = std::env::temp_dir().join(format!("z0node-fork-carry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let (d, work) = (tmp.join("node"), tmp.join("work"));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::create_dir_all(&work).unwrap();

    let binding = |pk: &[u8]| payment_air_zk::prover::owner_binding(payment_air_zk::payment::KeyMode::D2, pk).map_err(WalletError::Format);
    let wpath = work.join("wallet.json");
    let (mut w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(Some((rules::PAYMENT_SUITE.1, &binding)))).unwrap();
    w.save_new(&wpath).unwrap();
    w.set_owner_binder(OwnerBinder::prover(exe.clone(), rules::PAYMENT_SUITE.1.into()));

    let mut chains = approved_registry(0);
    chains.retain(|c| c.id == ID_DOGE);
    let o = GenesisOptions {
        genesis_time: T0,
        premine: w.capability_hex().to_string(),
        anchoring: Some(AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains }),
        dev_options: vec!["no-quantus-anchor".into(), "regtest-parents".into()],
        pa2_keys: Some(pa2_keys.display().to_string()),
        sa2_keys: Some(sa2_keys.display().to_string()),
        target_bits: Some(255),
        ..GenesisOptions::default()
    };
    let mut p = profile::genesis_params(Profile::Dev, &o).unwrap();
    let retirement = ACTIVATION + p.payment_window;
    p.payment_forks = vec![PaymentSuiteFork {
        suite: PaymentSuitePins {
            suite: 3,
            name: rules::PA2_MAIN_D2G.name.into(),
            kind: "pa2-d2g-pqzk".into(),
            protocol_version: None,
            activation_height: ACTIVATION,
            sunset_height: None,
            keys: pa2g_keys.display().to_string(),
            manifest_sha3_512: pin(&pa2g_keys),
            params_id: PQZK_PARAMS_ID.into(),
        },
        retires: 2,
        retirement_height: Some(retirement),
    }];
    std::fs::write(d.join(Profile::Dev.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    let node = Mutex::new(Node::open(&d, T0).unwrap().0);
    let chain = {
        let n = node.lock().unwrap();
        assert!(n.payments_enabled() && n.stake_enabled());
        n.params().chain().chain_id
    };
    let payout = hex::encode(dev_capability_for(chain, "miner", rules::NOTE_VERSION));
    use_note_version_3();
    use_epoch_blocks(L);
    let cache = work.join("cache");
    let launch = cfg(&exe, 2, "pa2-d2-pqzk", &pa2_keys, &cache.join("pa2"), &work);
    let fork = Pa2Config { suite: 3, kind: "pa2-d2g-pqzk".into(), keys: pa2g_keys.clone(), manifest_sha3_512: pin(&pa2g_keys), cache: cache.join("pa2g"), ..launch.pa2.clone().unwrap() };
    let ctx = Ctx { node: &node, wpath: wpath.clone(), payout: payout.clone(), launch, fork };

    // Before the fork: an exact note for the bond, the bond itself, and the daemon.
    let d100 = 100 * COIN;
    mine_to(&node, 5, &payout);
    sync(&mut w, &mut InProcess(&node)).unwrap();
    assert_eq!(ctx.pay(&mut w, d100 + FEE, true), 2);
    let sp = StakeProver::sa2(Sa2Config {
        exe: sa2_exe,
        suite: rules::STAKE_SUITE.0,
        keys: sa2_keys.clone(),
        manifest_sha3_512: pin(&sa2_keys),
        cache: cache.join("sa2"),
        nice: None,
        work_dir: Some(work.clone()),
    });
    let keys = w.unlock(PASS).unwrap();
    let timing = StakeTiming { epoch_margin: 30, window_margin: 0, attempts: 1, ..StakeTiming::default() };
    let created = wallet_stake::create_bond_timed(&mut w, &keys, &mut InProcess(&node), &wpath, d100, 0, FEE, Some(&sp), &timing, &mut |_| {}, &mut |m| eprintln!("{m}"))
        .unwrap_or_else(|e| panic!("the wallet's bond: {e}"));
    w.save(&wpath).unwrap();
    assert_eq!(mine(&node, &payout).stake.len(), 1, "the block carries the bond");
    assert!(created.activation_epoch <= 2, "the bond is active in epoch 2: {}", created.activation_epoch);
    let key = wallet_stake::keystore_key(&mut w).unwrap();
    let before = w.balance();
    drop(keys);
    let dcfg = DaemonConfig { window_fraction: 0.0, resubmit_after_blocks: 5, ..Default::default() };
    let mut rpc = InProcess(&node);
    let (mut daemon, _) = StakingDaemon::start_with_rng(&wpath, key.clone(), chain, &mut rpc, dcfg, || 0.0).unwrap();
    daemon.set_prover(Some(sp));
    let attest = |daemon: &mut StakingDaemon, epoch: u64| {
        mine_to(&node, epoch * L + 59, &payout);
        let mut rpc = InProcess(&node);
        let r = daemon.step(&mut rpc).unwrap();
        assert_eq!(r.submitted.len(), 1, "epoch {epoch}: {r:?}");
        assert_eq!(mine(&node, &payout).stake.len(), 1, "epoch {epoch}: the block carries the attestation");
        daemon.step(&mut rpc).unwrap();
        eprintln!("epoch {epoch} attested at height {}", node.lock().unwrap().height());
    };

    // Epoch 2, before the activation height.
    attest(&mut daemon, 2);
    // The overlap: the wallet follows the node to suite 3, and suite 2 is still accepted.
    mine_to(&node, ACTIVATION - 1, &payout);
    sync(&mut w, &mut InProcess(&node)).unwrap();
    assert_eq!(ctx.pay(&mut w, COIN, false), 3, "the wallet proves with the new suite");
    assert_eq!(ctx.pay(&mut w, COIN, true), 2, "launch proofs are accepted until the retirement height");
    // Epoch 3 and 4: the bond keeps attesting while the fork passes.
    attest(&mut daemon, 3);
    mine_to(&node, retirement - 1, &payout);
    sync(&mut w, &mut InProcess(&node)).unwrap();
    let keys = w.unlock(PASS).unwrap();
    let req = SendRequest { recipient: w.capability().to_vec(), label: "self".into(), amount: COIN, fee: FEE };
    let p = prepare_send(&w, &keys, &mut InProcess(&node), &req).unwrap();
    let old = prove(&ctx.launch, &p.prover_input, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    z0_wallet::prover::stop_pa2_server();
    assert!(submit_suite(&mut InProcess(&node), &p, &old.proof, 2).is_err(), "suite 2 is refused from its retirement height");
    drop(keys);
    assert_eq!(ctx.pay(&mut w, COIN, false), 3, "after the retirement the wallet pays with suite 3");
    attest(&mut daemon, 4);
    drop(daemon);

    // The same wallet, the same bond: funds are spendable, claims arrived, nothing was asked.
    let (mut w, keys) = Wallet::open_with_keys(&wpath, PASS).unwrap();
    sync(&mut w, &mut InProcess(&node)).unwrap();
    wallet_stake::refresh_bonds(&mut w, &mut InProcess(&node), &wpath).unwrap();
    let after = w.balance();
    assert!(after.staking > 0, "claims of the attested epochs");
    let funds = |b: &z0_wallet::Balance| b.total - b.staking;
    let paid = funds(&before) - funds(&after);
    assert!(paid < COIN / 10, "only network fees left the wallet, {paid} atoms: {before:?} {after:?}");
    let views = wallet_stake::bond_views(&w, &wallet_stake::staking_info(&mut InProcess(&node)).unwrap());
    assert_eq!(views[0].status, BondStatus::Active, "the bond is active after the fork");
    assert!(views[0].claims >= 3, "claims of epochs 2, 3 and 4: {:?}", views[0].claims);
    drop(keys);
    let _ = std::fs::remove_dir_all(&tmp);
}
