//! Network profiles (`z0_node::profile`).
//!
//! * Main (and test): mainnet rules from a `genesis.json` that `z0d genesis` writes and the node
//!   checks at every start (emission v2 with a genesis premine, 30 s blocks with 90 s per
//!   family, the approved anchor set from genesis, the PA2 and SA2 suites only, profile
//!   finality). Every genesis value is required; nothing a dev network may do is accepted.
//! * Dev: `network.json`. Without a `profile` block the dev rules; with one, mainnet rules
//!   under a `z0-dev...` name, with the listed dev options.

use std::path::{Path, PathBuf};

use serde_json::json;
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted};
use z0_node::anchoring::{approved_registry, AnchoringPins};
use z0_node::params::{dev_capability as dev_capability_v2, dev_capability_for};
use z0_node::profile::{self, rules, GenesisOptions, Profile, GENESIS_FILE, NETWORK_FILE};
use z0_node::{rpc, NetworkParams, Node};

const T0: u64 = 1_800_000_000;

/// A deterministic capability of the note version of mainnet rules (3).
fn dev_capability(chain: [u8; 32], label: &str) -> Vec<u8> {
    dev_capability_for(chain, label, rules::NOTE_VERSION)
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-profile-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn chain_of(name: &str) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..name.len()].copy_from_slice(name.as_bytes());
    c
}

fn dev_chain() -> [u8; 32] {
    chain_of("z0-dev")
}

/// A dev genesis with mainnet rules: a test premine, the approved registry with unset
/// checkpoints and QPoW without Quantus anchors, and the given dev options.
fn options(dev_options: &[&str]) -> GenesisOptions {
    GenesisOptions {
        genesis_time: T0,
        premine: hex::encode(dev_capability(dev_chain(), "test-wallet")),
        anchoring: Some(AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains: approved_registry(0) }),
        dev_options: dev_options.iter().map(|s| s.to_string()).collect(),
        ..GenesisOptions::default()
    }
}

/// Main's reward maturity in this build: 20,160, or 2,880 with the `one-day` feature.
const MAIN_MATURITY: u64 = if z0_ledger::z0_core::ONE_DAY { 2_880 } else { 20_160 };

const DEV_OPTIONS: [&str; 2] = ["no-quantus-anchor", "no-proof-suites"];

/// Key directories with manifests only (the genesis tool pins the manifest, it loads no key).
fn key_dirs(d: &Path) -> (String, String, String) {
    let (pa2, sa2_dev, sa2_main) = (d.join("pa2"), d.join("sa2-v1"), d.join("sa2-main"));
    let m = MAIN_MATURITY;
    for (k, text) in [
        (&pa2, format!("maturity {m}\nnote 3\n1 1 00 a.vk\n")),
        (&pa2_dev_dir(d), "1 1 00 a.vk\n".into()),
        (&d.join("pa2-main-note2"), format!("maturity {m}\n1 1 00 a.vk\n")),
        (&sa2_dev, "attest 00 attest.vk\n".into()),
        (&sa2_main, format!("params 2880 {m} 3\nattest 00 attest.vk\n")),
        (&d.join("sa2-main-note2"), format!("params 2880 {m}\nattest 00 attest.vk\n")),
    ] {
        std::fs::create_dir_all(k).unwrap();
        std::fs::write(k.join("manifest.txt"), text).unwrap();
    }
    (pa2.display().to_string(), sa2_dev.display().to_string(), sa2_main.display().to_string())
}

/// Stand-ins for the test network's packages (reward maturity 2,880).
fn test_key_dirs(d: &Path) -> (String, String) {
    let (pa2, sa2) = (d.join("pa2-test"), d.join("sa2-test"));
    for (k, text) in [
        (&pa2, "maturity 2880\nnote 3\n1 1 00 a.vk\n"),
        (&sa2, "params 2880 2880 3\nattest 00 attest.vk\n"),
        (&d.join("pa2-test-note2"), "maturity 2880\n1 1 00 a.vk\n"),
        (&d.join("sa2-test-note2"), "params 2880 2880\nattest 00 attest.vk\n"),
    ] {
        std::fs::create_dir_all(k).unwrap();
        std::fs::write(k.join("manifest.txt"), text).unwrap();
    }
    (pa2.display().to_string(), sa2.display().to_string())
}

/// The payment keys of dev rules (maturity 10,080: no `maturity` line), written by [`key_dirs`].
fn pa2_dev_dir(d: &Path) -> std::path::PathBuf {
    d.join("pa2-v1")
}

/// The approved registry with a (synthetic) checkpoint on every chain, as release tooling
/// fills it from the chains' headers.
fn anchoring_with_checkpoints() -> AnchoringPins {
    let mut a = AnchoringPins { required_from: 0, dev_qpow_unanchored: false, chains: approved_registry(0) };
    for (i, c) in a.chains.iter_mut().enumerate() {
        c.checkpoint.hash = format!("{:02x}", 0x11 * (i as u8 + 1)).repeat(32);
        c.checkpoint.height = 1_000_000;
        c.checkpoint.time = T0 - 600;
        c.checkpoint.chainwork = "0100000000".into();
    }
    a.chains[2].checkpoint.next_difficulty = Some("020000".into());
    a
}

/// A stand-in owner treasury for the SHA256d and Scrypt parents (P2SH, test value).
const AUX_TREASURY: &str = "a914000102030405060708090a0b0c0d0e0f1011121387";

/// Every genesis value of main (or test), with wallet-style capabilities for that chain.
fn main_options(profile: Profile, d: &Path) -> GenesisOptions {
    let chain = chain_of(profile.default_network());
    let cap = |label: &str| Some(hex::encode(dev_capability(chain, label)));
    let (pa2, _, sa2_main) = key_dirs(d);
    let (pa2, sa2_main) = if profile == Profile::Test { test_key_dirs(d) } else { (pa2, sa2_main) };
    GenesisOptions {
        genesis_time: T0,
        premine: cap("launch-reserve-wallet").unwrap(),
        founders: [cap("founder-wallet-1"), cap("founder-wallet-2")],
        development: cap("development-wallet"),
        pa2_keys: Some(pa2),
        sa2_keys: Some(sa2_main),
        anchoring: Some(anchoring_with_checkpoints()),
        governance_keys: owner_keys(),
        aux_treasury: Some(AUX_TREASURY.into()),
        initial_hashrate: [Some(1e15), Some(1e6), Some(4e12)],
        ..GenesisOptions::default()
    }
}

#[test]
fn dev_defaults() {
    let p = NetworkParams::dev(T0);
    assert_eq!(p.network, "z0-dev");
    assert_eq!(Profile::of(&p), Ok(Profile::Dev));
    assert!(profile::check(&p).unwrap().is_empty());
    assert!(!profile::mainnet_rules(&p));
    assert_eq!(p.emission().name, "dev");
    let w = p.work();
    assert_eq!((w.block_spacing, w.family_spacing()), (60, 180));
    // No `profile` key in a dev network.json with dev rules.
    let json = serde_json::to_value(&p).unwrap();
    assert!(json.get("profile").is_none());
    let back: NetworkParams = serde_json::from_value(json).unwrap();
    assert_eq!(back, p);
    // Any other name is a dev network too, except the names of main and test.
    let mut other = NetworkParams::dev(T0);
    other.network = "my-net".into();
    assert_eq!(Profile::of(&other), Ok(Profile::Dev));
    assert!(profile::check(&other).is_ok());
    for reserved in ["z0-main", "z0-test"] {
        other.network = reserved.into();
        assert!(profile::check(&other).unwrap_err().contains("reserved"));
    }
    // The dev genesis: an empty genesis body.
    let chain = z0_node::node::genesis_chain(&p, p.chain(), Box::new(NoPay), Box::new(z0_ledger::NoIssuance)).unwrap();
    assert!(chain.ledger().genesis_body().reward_outputs.is_empty());
}

struct NoPay;
impl z0_ledger::PaymentProofVerifier for NoPay {
    fn verify(&self, _: &[u8], _: &[u8], _: &z0_relation::TransportContext) -> Result<(), String> {
        Err("none".into())
    }
}

#[test]
fn main_genesis_needs_every_value_and_is_checked() {
    let d = dir("main-genesis");
    for (profile, name, aux) in [(Profile::Main, "z0-main", 0x7A30), (Profile::Test, "z0-test", 0x7A31)] {
        let o = main_options(profile, &d);
        let p = profile::genesis_params(profile, &o).unwrap();
        assert_eq!(Profile::of(&p), Ok(profile));
        assert_eq!((p.network.as_str(), p.aux_chain_id), (name, aux));
        assert!(profile::mainnet_rules(&p));
        assert!(profile::check(&p).unwrap().is_empty(), "no notices on {name}");
        // The stand-in key directories are not the packages this build pins (z0d genesis and
        // every start refuse them; tests/main_suites.rs takes the real ones).
        let (pa2, sa2) = profile::suite_packages(profile).unwrap();
        assert!(profile::check_packages(&p).unwrap_err().contains(pa2.name), "{name}");
        assert_eq!((p.payment_suites[0].name.as_str(), p.stake_suites[0].name.as_str()), (pa2.name, sa2.name));
        let w = p.work();
        assert_eq!((w.block_spacing, w.family_spacing(), w.families.len()), (30, 90, 3));
        assert_eq!((p.anchor_window, p.payment_window, p.finality_depth), (1440, 480, Some(20)));
        // Checkpoint finality from the first epoch boundary; the stake floor starts it.
        assert_eq!(p.finality.unwrap().activation_height, 2_880);
        assert_eq!(p.finality.unwrap().min_stake_bonds, Some(rules::MIN_STAKE_BONDS));
        assert_eq!(p.finality.unwrap().key_period_blocks, 360);
        // A checkpoint every 5 blocks, and none justified below a tenth of the supply at stake.
        assert_eq!((p.finality.unwrap().checkpoint_interval, p.finality.unwrap().min_stake_share), (5, Some([1, 10])));
        // R: one main epoch (2,880 blocks) of 360-block periods, not the dev 1,440.
        assert_eq!(p.finality.unwrap().registration_lead_periods, Some(8));
        let mut r4 = p.clone();
        r4.finality.as_mut().unwrap().registration_lead_periods = Some(4);
        assert!(profile::check(&r4).is_err(), "the dev-epoch R is refused");
        // The dedicated circuits only, from genesis, with the mainnet relation parameters.
        // The zero-knowledge PQ128 suites only.
        assert_eq!((p.payment_suites.len(), p.payment_suites[0].suite, p.payment_suites[0].kind.as_str()), (1, 2, "pa2-d2-pqzk"));
        assert_eq!((p.stake_suites.len(), p.stake_suites[0].suite, p.stake_suites[0].name.as_str()), (1, 2, sa2.name));
        assert_eq!(p.stake_suites[0].kind, "sa2-pqzk");
        assert_eq!((p.payment_suites[0].params_id.as_str(), p.stake_suites[0].params_id.as_str()), ("fork-pq128-zk-m5pre-k2-list4", "fork-pq128-zk-m5pre-k2-list4"));
        // Main and test refuse the upstream (non-zero-knowledge) kinds.
        let mut up = p.clone();
        up.payment_suites[0].kind = "pa2-v1".into();
        up.payment_suites[0].params_id = "upstream-100bit-ls20".into();
        assert!(profile::check(&up).is_err(), "{name}: upstream payment kind refused");
        let mut up = p.clone();
        up.stake_suites[0].kind = "sa2-v1".into();
        up.stake_suites[0].params_id = "upstream-100bit-ls20".into();
        assert!(profile::check(&up).is_err(), "{name}: upstream stake kind refused");
        assert!(p.payments.is_none() && p.staking_proofs.is_none() && !p.dev_stake_native);
        // Note version 3 with the address registry: 0.01 Z0 burned per registration, 32 a block.
        assert_eq!((p.note_version, p.registry), (Some(3), Some(rules::REGISTRY)));
        assert_eq!((rules::REGISTRY.activation_height, rules::REGISTRY.burn, rules::REGISTRY.max_per_block), (0, 1_000_000, 32));
        // The fee floor (0.001 Z0 + 0.001 Z0 per input and output) and reward accounts with the
        // reward maturity, from genesis; nothing else and not without them.
        assert_eq!((p.fee_floor, p.reward_accounts), (Some(rules::FEE_FLOOR_PINS), Some(rules::reward_account_pins(p.emission()))));
        assert_eq!((rules::FEE_FLOOR.base, rules::FEE_FLOOR.per_item), (100_000, 100_000));
        let maturity = if profile == Profile::Main { MAIN_MATURITY } else { 2_880 };
        assert_eq!((p.emission().reward_maturity_blocks, p.reward_accounts.unwrap().maturity_blocks), (maturity, maturity));
        let staking = (p.emission().staking_activation_epochs, p.emission().staking_unlock_lag_epochs);
        assert_eq!(staking, if profile == Profile::Main && !z0_ledger::z0_core::ONE_DAY { (1, 7) } else { (1, 1) });
        for floor in [None, Some(z0_node::params::FeeFloorPins { base: 0, per_item: 0 }), Some(z0_node::params::FeeFloorPins { base: 100_000, per_item: 1 })] {
            let mut q = p.clone();
            q.fee_floor = floor;
            assert!(profile::check(&q).unwrap_err().contains("fee_floor"), "{floor:?}");
        }
        for accounts in [None, Some(z0_node::params::RewardAccountPins { maturity_blocks: 1 })] {
            let mut q = p.clone();
            q.reward_accounts = accounts;
            assert!(profile::check(&q).unwrap_err().contains("reward_accounts"), "{accounts:?}");
        }
        // Both are in the genesis state.
        let mut bare = p.clone();
        (bare.fee_floor, bare.reward_accounts) = (None, None);
        let digest = |p: &z0_node::NetworkParams| {
            let policy = z0_node::node::Issuance::for_params(p).unwrap().into_policy();
            z0_node::node::genesis_chain(p, p.chain(), Box::new(NoPay), policy).unwrap().ledger().state_digest()
        };
        assert_ne!(digest(&p), digest(&bare));
        // The approved anchor set with the owner's treasuries, required from genesis.
        let a = p.anchoring.as_ref().unwrap();
        assert_eq!((a.required_from, a.dev_qpow_unanchored, a.chains.len()), (0, false, 4));
        // The genesis id is fixed by the values and binds the premine recipient.
        let id = z0_node::node::genesis_id(&p).unwrap();
        let mut other = o.clone();
        other.premine = hex::encode(dev_capability(chain_of(name), "someone-else"));
        assert_ne!(z0_node::node::genesis_id(&profile::genesis_params(profile, &other).unwrap()).unwrap(), id);

        // Every genesis value is required.
        let missing = |change: &dyn Fn(&mut GenesisOptions), what: &str| {
            let mut m = o.clone();
            change(&mut m);
            let e = profile::genesis_params(profile, &m).unwrap_err();
            assert!(e.contains(what), "{what}: {e}");
        };
        missing(&|m| m.premine.clear(), "--premine");
        missing(&|m| m.founders[0] = None, "--founder1");
        missing(&|m| m.founders[1] = None, "--founder2");
        missing(&|m| m.development = None, "--development");
        missing(&|m| m.pa2_keys = None, "--pa2-keys");
        missing(&|m| m.sa2_keys = None, "--sa2-keys");
        missing(&|m| m.anchoring = None, "--anchoring");
        missing(&|m| m.governance_keys.clear(), "--governance-key");
        missing(&|m| m.governance_keys = z0_node::params::GovernancePins::dev().keys, "dev key");
        missing(&|m| m.genesis_time = 0, "--genesis-time");
        missing(&|m| m.aux_treasury = None, "--aux-treasury");
        // Nothing a dev network may do.
        missing(&|m| m.dev_options.push("no-proof-suites".into()), "dev networks");
        missing(&|m| m.name = Some("z0-main2".into()), "--name");
        missing(&|m| m.sa2_keys = Some(key_dirs(&d).1), "--sa2-keys");
        missing(&|m| m.development = Some(hex::encode(dev_capability(chain_of(name), "development"))), "deterministic dev capability");
        // Version 2 capabilities and key packages of note version 2 are refused.
        missing(&|m| m.premine = hex::encode(dev_capability_v2(chain_of(name), "launch-reserve-wallet")), "version 2 capability");
        missing(&|m| m.founders[1] = Some(hex::encode(dev_capability_v2(chain_of(name), "founder-wallet-2"))), "version 2 capability");
        let net = if profile == Profile::Test { "test" } else { "main" };
        missing(&|m| m.pa2_keys = Some(d.join(format!("pa2-{net}-note2")).display().to_string()), "note version 2");
        missing(&|m| m.sa2_keys = Some(d.join(format!("sa2-{net}-note2")).display().to_string()), "note version 2");
        missing(&|m| m.premine = hex::encode(dev_capability(dev_chain(), "launch-reserve-wallet")), "premine");
        missing(&|m| m.anchoring.as_mut().unwrap().chains[0].checkpoint.hash = "00".repeat(32), "no checkpoint");
        missing(&|m| m.anchoring.as_mut().unwrap().dev_qpow_unanchored = true, "dev");
        missing(&|m| m.anchoring.as_mut().unwrap().chains.pop().map(|_| ()).unwrap(), "DigiByte");
        missing(&|m| m.anchoring.as_mut().unwrap().chains[1].treasury.address = Some("D8ZEVbgf4yPs3MK8dMJJ7PpSyBKsbd66TX".into()), "treasury");

        // The check at every start refuses any change of a value the profile fixes.
        let bad = |change: &dyn Fn(&mut NetworkParams)| {
            let mut q = p.clone();
            change(&mut q);
            profile::check(&q).unwrap_err()
        };
        bad(&|q| q.payment_window = 240);
        bad(&|q| q.finality_depth = Some(60));
        bad(&|q| q.aux_chain_id = 0x7A32);
        bad(&|q| q.scrypt_target_bits = None);
        bad(&|q| q.network = "z0-dev".into());
        bad(&|q| q.finality = None);
        bad(&|q| q.finality.as_mut().unwrap().activation_height = 28_800);
        bad(&|q| q.finality.as_mut().unwrap().min_stake_bonds = None);
        bad(&|q| q.finality.as_mut().unwrap().checkpoint_interval = 10);
        bad(&|q| q.finality.as_mut().unwrap().min_stake_share = None);
        bad(&|q| q.anchoring = None);
        bad(&|q| q.anchoring.as_mut().unwrap().required_from = 10);
        bad(&|q| q.dev_stake_native = true);
        bad(&|q| q.payment_suites.clear());
        bad(&|q| q.stake_suites.clear());
        bad(&|q| q.payment_suites[0].suite = 3);
        bad(&|q| q.note_version = None);
        bad(&|q| q.registry = None);
        bad(&|q| q.registry.as_mut().unwrap().burn = 1);
        bad(&|q| q.registry.as_mut().unwrap().max_per_block = 8);
        bad(&|q| q.profile.as_mut().unwrap().founders[0] = hex::encode(dev_capability_v2(chain_of(name), "founder-wallet-1")));
        bad(&|q| q.profile.as_mut().unwrap().dev_options.push("no-proof-suites".into()));
        bad(&|q| q.profile.as_mut().unwrap().dev_options.push("native-stake".into()));
        bad(&|q| q.profile.as_mut().unwrap().launch_reserve = "not a capability".into());
        bad(&|q| q.profile = None);
        // Governance: required, the one-week delay, never a dev key.
        assert_eq!(p.governance.as_ref().unwrap().delay, 20_160);
        assert_eq!(p.governance.as_ref().unwrap().threshold, 2);
        bad(&|q| q.governance = None);
        bad(&|q| q.governance.as_mut().unwrap().delay = 20);
        bad(&|q| q.governance = Some(z0_node::params::GovernancePins { delay: 20_160, ..z0_node::params::GovernancePins::dev() }));
        bad(&|q| q.governance.as_mut().unwrap().threshold = 4);
        // Difficulty: the 10 min ASERT half-life, the 5 min future limit and the 45 s family
        // minimum spacing; initial targets 2^bits unless measured hashrate is given, then one
        // block per 90 s at that rate.
        assert_eq!((p.asert_half_life, w.half_life), (Some(600), 600));
        assert_eq!((p.future_limit, w.future_limit), (Some(300), 300));
        assert_eq!((p.family_min_spacing, w.family_min_spacing), (Some(45), 45));
        assert!(p.initial_targets.is_some(), "main and test start from measured hashrate");
        bad(&|q| q.initial_targets = None);
        bad(&|q| q.asert_half_life = None);
        bad(&|q| q.asert_half_life = Some(172_800));
        bad(&|q| q.future_limit = None);
        bad(&|q| q.future_limit = Some(7_200));
        bad(&|q| q.family_min_spacing = None);
        bad(&|q| q.family_min_spacing = Some(10));
        // The network-wide Quantus preimage is the owner's treasury inner hash.
        assert_eq!(hex::encode(w.treasury.quantus_rewards_preimage), z0_node::anchoring::QTC_TREASURY_INNER_HASH);
        bad(&|q| q.quantus_rewards_preimage = None);
        bad(&|q| q.quantus_rewards_preimage = Some("10".repeat(32)));
        // Without --initial-hashrate every family starts from the launch hashrate.
        let mut l = o.clone();
        l.initial_hashrate = [None, Some(1e6), None];
        let wl = profile::genesis_params(profile, &l).unwrap().work();
        let want = |h: f64| z0_node::params::target_for_hashrate(h, rules::FAMILY_SPACING_SECONDS).unwrap();
        let got: Vec<_> = wl.families.iter().map(|f| f.initial_target).collect();
        assert_eq!(got, vec![want(rules::LAUNCH_HASHRATE[0]), want(1e6), want(rules::LAUNCH_HASHRATE[2])]);
        let mut h = o.clone();
        h.initial_hashrate = [Some(1e15), Some(1e6), Some(4e12)];
        let ph = profile::genesis_params(profile, &h).unwrap();
        assert!(profile::check(&ph).unwrap().is_empty());
        let wh = ph.work();
        // 2^256 / (1e15 x 90) is about 2^256 / 2^56.32.
        let t = wh.families[0].initial_target;
        assert!(t < z0_mining::U320::pow2(200) && t > z0_mining::U320::pow2(199), "sha256d target {}", t.to_be_hex());
        assert!(wh.families[1].initial_target > z0_mining::U320::pow2(228) && wh.families[1].initial_target < z0_mining::U320::pow2(230));
        assert!(wh.families[2].initial_target > t, "less scrypt hashrate, easier target");
        let mut h2 = o.clone();
        h2.initial_hashrate[0] = Some(2e15);
        assert_ne!(z0_node::node::genesis_id(&profile::genesis_params(profile, &h2).unwrap()).unwrap(), id);
        let back: NetworkParams = serde_json::from_str(&serde_json::to_string(&ph).unwrap()).unwrap();
        assert_eq!(back.work().families[0].initial_target, t);
        let bad_h = |change: &dyn Fn(&mut NetworkParams)| {
            let mut q = ph.clone();
            change(&mut q);
            profile::check(&q).unwrap_err()
        };
        bad_h(&|q| q.initial_targets.as_mut().unwrap().qpow = "00".repeat(32));
        bad_h(&|q| q.initial_targets.as_mut().unwrap().qpow = "ff".repeat(32));
        bad_h(&|q| q.initial_targets.as_mut().unwrap().scrypt = None);
        h.initial_hashrate[0] = Some(-1.0);
        assert!(profile::genesis_params(profile, &h).unwrap_err().contains("hashrate"));
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Main and test pin every parent chain's own rules to `approved_registry`; dev does not.
#[test]
fn main_and_test_pin_the_parent_chain_rules() {
    use z0_node::anchoring::{AnchorChainPins, DifficultyPins, MinDifficultyPins, SubsidyPins, ID_DGB, ID_DOGE, ID_LTC, ID_QTC};
    let d = dir("parent-rules");
    type Tamper = (u8, Box<dyn Fn(&mut AnchorChainPins)>);
    fn t(id: u8, f: impl Fn(&mut AnchorChainPins) + 'static) -> Tamper {
        (id, Box::new(f))
    }
    let tampers: Vec<Tamper> = vec![
        t(ID_LTC, |c| c.difficulty = DifficultyPins::Retarget { interval: 2016, timespan: 302_400, pow_limit: "1e0fffff".into(), litecoin: false }),
        t(ID_LTC, |c| c.difficulty = DifficultyPins::Retarget { interval: 2015, timespan: 302_400, pow_limit: "1e0fffff".into(), litecoin: true }),
        t(ID_LTC, |c| c.difficulty = DifficultyPins::Retarget { interval: 2016, timespan: 302_400, pow_limit: "1d00ffff".into(), litecoin: true }),
        t(ID_LTC, |c| c.treasury.subsidy = Some(SubsidyPins { initial: 5_000_000_000, halving_interval: 210_000, tail: 0 })),
        t(ID_LTC, |c| c.treasury.subsidy = None),
        t(ID_LTC, |c| c.bip34 = false),
        t(ID_LTC, |c| c.cochild_aux_chain_id = Some(0x30)),
        t(ID_DOGE, |c| c.difficulty = DifficultyPins::Digishield { timespan: 240, pow_limit: "1e0fffff".into(), min_difficulty: None }),
        t(ID_DOGE, |c| c.difficulty = DifficultyPins::Digishield { timespan: 60, pow_limit: "1e0fffff".into(), min_difficulty: Some(MinDifficultyPins { from_height: 157_500, after_seconds: 120 }) }),
        t(ID_DOGE, |c| c.cochild_aux_chain_id = None),
        t(ID_DOGE, |c| c.treasury.subsidy = None),
        t(ID_DGB, |c| {
            if let DifficultyPins::Multishield { averaging_interval, .. } = &mut c.difficulty {
                *averaging_interval = 11;
            }
        }),
        t(ID_DGB, |c| c.odo_shapechange_interval = Some(432_000)),
        t(ID_DGB, |c| c.bip34 = false),
        t(ID_QTC, |c| c.difficulty = DifficultyPins::QuantusStorageProof { min_difficulty: 2 }),
    ];
    for profile in [Profile::Main, Profile::Test] {
        let good = profile::genesis_params(profile, &main_options(profile, &d)).unwrap();
        assert!(profile::check(&good).is_ok());
        for (i, (id, tamper)) in tampers.iter().enumerate() {
            let mut q = good.clone();
            tamper(q.anchoring.as_mut().unwrap().chains.iter_mut().find(|c| c.id == *id).unwrap());
            assert_ne!(q.anchoring, good.anchoring, "tamper {i} changes the file");
            let e = profile::check(&q).unwrap_err();
            assert!(e.contains(&format!("anchor chain {id}")) && e.contains("difficulty rule"), "tamper {i}: {e}");
            let mut o = main_options(profile, &d);
            tamper(o.anchoring.as_mut().unwrap().chains.iter_mut().find(|c| c.id == *id).unwrap());
            assert!(profile::genesis_params(profile, &o).is_err(), "genesis refuses tamper {i}");
        }
    }
    // Dev with mainnet rules keeps its freedom.
    let mut o = options(&DEV_OPTIONS);
    for (id, tamper) in &tampers {
        if *id == ID_LTC {
            tamper(o.anchoring.as_mut().unwrap().chains.iter_mut().find(|c| c.id == *id).unwrap());
        }
    }
    let p = profile::genesis_params(Profile::Dev, &o).unwrap();
    assert!(profile::check(&p).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn hashrate_to_target() {
    use z0_mining::U320;
    use z0_node::params::{target_for_hashrate, target_from_hex};
    // 2^16 H/s at 2^10 s per block is 2^26 hashes per block: target 2^230.
    assert_eq!(target_for_hashrate(65_536.0, 1_024).unwrap(), U320::pow2(230));
    // Never easier than 2^255.
    assert_eq!(target_for_hashrate(2.0, 1).unwrap(), U320::pow2(255));
    // 3 hashes per block: floor(2^256 / 3) to 64-bit precision.
    let t = target_for_hashrate(3.0, 1).unwrap();
    assert!(t < U320::pow2(255) && t > U320::pow2(254));
    assert!(target_for_hashrate(0.0, 90).is_err() && target_for_hashrate(f64::NAN, 90).is_err());
    let hex = format!("{}{}", "00".repeat(4), "ff".repeat(28));
    assert_eq!(target_from_hex(&hex).unwrap(), U320::pow2(224).checked_sub(U320::from_u64(1)).unwrap());
    assert!(target_from_hex("00").is_err());
}

#[test]
fn dev_keeps_the_two_day_half_life() {
    let p = profile::genesis_params(Profile::Dev, &options(&DEV_OPTIONS)).unwrap();
    assert_eq!((p.asert_half_life, p.work().half_life), (None, 172_800));
    assert_eq!((p.future_limit, p.work().future_limit), (None, 7_200));
    assert_eq!((p.family_min_spacing, p.work().family_min_spacing), (None, 0));
    assert_eq!(NetworkParams::dev(T0).work().half_life, 172_800);
}

/// Main runs from genesis.json: written once, loaded and checked at every start, never
/// created by the node. A directory holds one network, in the file of its profile.
#[test]
fn a_main_node_runs_from_genesis_json() {
    let d = dir("main-node");
    let keys = dir("main-node-keys");
    let p = profile::genesis_params(Profile::Main, &main_options(Profile::Main, &keys)).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    // Nothing initialised: the node does not invent a main genesis.
    assert!(NetworkParams::load(&d).unwrap().is_none());
    assert!(Node::open_existing(&d).is_err());
    assert!(!d.join(GENESIS_FILE).exists() && !d.join(NETWORK_FILE).exists());
    // `z0d genesis --network main` writes genesis.json.
    std::fs::write(d.join(Profile::Main.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    assert!(d.join(GENESIS_FILE).exists());
    assert_eq!(NetworkParams::load(&d).unwrap().unwrap(), p);
    // Existing parameters win over any initial value, and no network.json appears.
    assert_eq!(NetworkParams::load_or_create(&d, T0).unwrap(), p);
    assert!(!d.join(NETWORK_FILE).exists());
    // The chain it defines: main's genesis, with the premine.
    let chain = z0_node::node::genesis_chain(&p, p.chain(), Box::new(NoPay), z0_node::node::Issuance::for_params(&p).unwrap().into_policy()).unwrap();
    assert_eq!(chain.ledger().genesis_id(), z0_node::node::genesis_id(&p).unwrap());
    assert_eq!(chain.ledger().total_issued(), 189_000_000_000_000);
    assert_eq!(chain.ledger().emission().name, "main");
    // A changed genesis.json is refused at start (the profile check runs before anything else).
    let mut changed = p.clone();
    changed.payment_window = 240;
    std::fs::write(d.join(GENESIS_FILE), serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
    let e = format!("{:?}", Node::open_existing(&d).err().expect("refused"));
    assert!(e.contains("genesis.json (profile main)"), "{e}");
    // Main parameters in network.json, or dev parameters in genesis.json, are refused.
    std::fs::remove_file(d.join(GENESIS_FILE)).unwrap();
    std::fs::write(d.join(NETWORK_FILE), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    assert!(NetworkParams::load(&d).unwrap_err().to_string().contains("stored in genesis.json"));
    std::fs::remove_file(d.join(NETWORK_FILE)).unwrap();
    std::fs::write(d.join(GENESIS_FILE), serde_json::to_vec_pretty(&NetworkParams::dev(T0)).unwrap()).unwrap();
    assert!(NetworkParams::load(&d).unwrap_err().to_string().contains("stored in network.json"));
    // Both files: refused.
    std::fs::write(d.join(GENESIS_FILE), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    std::fs::write(d.join(NETWORK_FILE), serde_json::to_vec_pretty(&NetworkParams::dev(T0)).unwrap()).unwrap();
    assert!(NetworkParams::load(&d).unwrap_err().to_string().contains("both"));
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&keys);
}

#[test]
fn dev_genesis_with_mainnet_rules() {
    let p = profile::genesis_params(Profile::Dev, &options(&DEV_OPTIONS)).unwrap();
    assert_eq!(Profile::of(&p), Ok(Profile::Dev));
    assert!(profile::mainnet_rules(&p));
    assert_eq!(profile::relay_proof_limits(&p), Some((4 << 20, 12 << 20)));
    assert_eq!(profile::relay_proof_limits(&NetworkParams::dev(T0)), None);
    assert_eq!((p.network.as_str(), p.aux_chain_id), ("z0-dev", 0x7A32));
    assert_eq!(p.emission().name, "main");
    assert_eq!(profile::check(&p).unwrap().len(), 2, "one notice per dev option");
    let w = p.work();
    assert_eq!((w.block_spacing, w.family_spacing(), w.families.len()), (30, 90, 3));
    assert_eq!(p.finality.unwrap().key_period_blocks, 360);
    assert_eq!((p.anchor_window, p.payment_window, p.finality_depth), (1440, 480, Some(20)));
    // Every profile starts at the first epoch boundary, whatever the reward maturity; only main
    // and test wait for the stake floor.
    assert_eq!(p.finality.unwrap().activation_height, 2_880);
    assert_eq!(p.finality.unwrap().min_stake_share, None);
    let main = z0_ledger::z0_core::EmissionParams::main();
    let day = z0_ledger::z0_core::EmissionParams { reward_maturity_blocks: 2_880, ..*main };
    for e in [main, &day] {
        let f = profile::finality(Profile::Main, e);
        assert_eq!((f.activation_height, f.min_stake_share, f.min_stake_bonds), (2_880, Some([1, 10]), Some(16)));
        assert!(f.params().validate_for(e.staking_epoch_blocks).is_ok());
    }
    // No bond forfeiture at launch: a double vote ejects the session key only.
    for profile in [Profile::Main, Profile::Test, Profile::Dev] {
        assert!(!profile::finality(profile, main).bond_forfeit);
    }
    // The genesis id is fixed by the values and binds the premine recipient.
    let id = z0_node::node::genesis_id(&p).unwrap();
    assert_eq!(z0_node::node::genesis_id(&p).unwrap(), id);
    let mut other = options(&DEV_OPTIONS);
    other.premine = hex::encode(dev_capability(dev_chain(), "someone-else"));
    assert_ne!(z0_node::node::genesis_id(&profile::genesis_params(Profile::Dev, &other).unwrap()).unwrap(), id);
    // Another dev name is another chain.
    let mut named = options(&DEV_OPTIONS);
    named.name = Some("z0-dev2".into());
    named.premine = hex::encode(dev_capability(chain_of("z0-dev2"), "test-wallet"));
    assert_ne!(profile::genesis_params(Profile::Dev, &named).unwrap().chain().chain_id, p.chain().chain_id);
}

/// A dev network with mainnet rules takes main's zero-knowledge kinds; with `upstream-suites`
/// it takes the upstream (100-bit, non-zero-knowledge) kinds instead, and only those.
#[test]
fn dev_suite_kinds_follow_upstream_suites() {
    let d = dir("dev-kinds");
    // Mainnet rules: the keys of mainnet maturity and relation parameters (stand-in manifests).
    let (pa2, _, sa2) = key_dirs(&d);
    let with = |opts: &[&str]| {
        let mut o = options(opts);
        o.pa2_keys = Some(pa2.clone());
        o.sa2_keys = Some(sa2.clone());
        profile::genesis_params(Profile::Dev, &o).unwrap()
    };
    let zk = with(&["no-quantus-anchor"]);
    assert_eq!((zk.payment_suites[0].kind.as_str(), zk.payment_suites[0].params_id.as_str()), ("pa2-d2-pqzk", "fork-pq128-zk-m5pre-k2-list4"));
    assert_eq!((zk.stake_suites[0].kind.as_str(), zk.stake_suites[0].params_id.as_str()), ("sa2-pqzk", "fork-pq128-zk-m5pre-k2-list4"));
    profile::check(&zk).unwrap();
    let up = with(&["no-quantus-anchor", "upstream-suites"]);
    assert_eq!((up.payment_suites[0].kind.as_str(), up.payment_suites[0].params_id.as_str()), ("pa2-v1", "upstream-100bit-ls20"));
    assert_eq!((up.stake_suites[0].kind.as_str(), up.stake_suites[0].params_id.as_str()), ("sa2-v1", "upstream-100bit-ls20"));
    profile::check(&up).unwrap();
    // pa2-d2 is the other upstream kind; the zero-knowledge kinds are refused with the option.
    let mut d2 = up.clone();
    d2.payment_suites[0].kind = "pa2-d2".into();
    profile::check(&d2).unwrap();
    let mut mixed = up.clone();
    mixed.payment_suites[0].kind = "pa2-d2-pqzk".into();
    assert!(profile::check(&mixed).is_err());
    // Without the option the upstream kinds are refused.
    let mut mixed = zk.clone();
    mixed.stake_suites[0].kind = "sa2-v1".into();
    assert!(profile::check(&mixed).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn dev_with_mainnet_rules_refuses_consensus_changes() {
    let good = profile::genesis_params(Profile::Dev, &options(&DEV_OPTIONS)).unwrap();
    let bad = |change: &dyn Fn(&mut NetworkParams)| {
        let mut p = good.clone();
        change(&mut p);
        profile::check(&p).unwrap_err()
    };
    bad(&|p| p.payment_window = 240);
    bad(&|p| p.finality_depth = Some(60));
    bad(&|p| p.aux_chain_id = 0x7A30);
    bad(&|p| p.scrypt_target_bits = None);
    bad(&|p| p.network = "my-net".into());
    bad(&|p| p.finality = None);
    bad(&|p| p.anchoring = None);
    bad(&|p| p.anchoring.as_mut().unwrap().required_from = 10);
    bad(&|p| p.anchoring.as_mut().unwrap().chains.pop().map(|_| ()).unwrap());
    bad(&|p| p.anchoring.as_mut().unwrap().chains[1].treasury.address = Some("D8ZEVbgf4yPs3MK8dMJJ7PpSyBKsbd66TX".into()));
    bad(&|p| p.dev_stake_native = true);
    bad(&|p| p.profile.as_mut().unwrap().dev_options.push("faster-blocks".into()));
    bad(&|p| p.profile.as_mut().unwrap().launch_reserve = "not a capability".into());
    // The same values under the name of main are not main: main takes no dev option.
    bad(&|p| p.profile.as_mut().unwrap().name = "main".into());
    // Without the options, unanchored QPoW and missing suites are refused.
    bad(&|p| p.profile.as_mut().unwrap().dev_options.retain(|s| s != "no-quantus-anchor"));
    bad(&|p| p.profile.as_mut().unwrap().dev_options.retain(|s| s != "no-proof-suites"));
    // A premine capability made for another chain is refused by the genesis tool.
    let mut o = options(&DEV_OPTIONS);
    o.premine = hex::encode(dev_capability(chain_of("z0-main"), "test-wallet"));
    assert!(profile::genesis_params(Profile::Dev, &o).unwrap_err().contains("premine"));
}

fn mine_qpow(node: &mut Node, time: u64) -> Submitted {
    mine_qpow_paying(node, time, TreasuryParams::dev().quantus_rewards_preimage).unwrap()
}

/// A QPoW block whose Quantus header pays `preimage`.
fn mine_qpow_paying(node: &mut Node, time: u64, preimage: [u8; 32]) -> Result<Submitted, String> {
    let t = node.template(ProofFamily::QuantusQpow, &hex::encode(dev_capability(dev_chain(), "miner")), time).unwrap();
    let seal = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(t.height as u8, preimage), t.commitment, &t.target_be, 1 << 24).expect("qpow seal"));
    node.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).map_err(|e| format!("{e:?}"))
}

/// A signed registry update cannot move a treasury: the node refuses it at submission.
#[test]
fn a_registry_update_cannot_change_a_treasury() {
    use z0_ledger::governance::{dev_key, ActionKind, RegistryUpdate, DEV_DELAY};
    use z0_mining::governance::{encode_set_treasury, TreasuryTarget};
    let d = dir("dev-governance");
    let mut o = options(&["no-quantus-anchor", "no-proof-suites", "regtest-parents"]);
    o.anchoring.as_mut().unwrap().chains.retain(|c| c.id == z0_node::anchoring::ID_DOGE);
    o.genesis_time = rpc::now() - 7200;
    let p = profile::genesis_params(Profile::Dev, &o).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(Profile::Dev.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    let (node, _) = Node::open(&d, rpc::now()).unwrap();
    let ctx = node.chain().ledger().governance_context();
    let mut u = RegistryUpdate::new(0, 1 + DEV_DELAY, ActionKind::SetTreasury, encode_set_treasury(TreasuryTarget::Quantus, &[0x6B; 32]));
    for i in [0u8, 2] {
        u.add_signature(i, dev_key(i).sign(&ctx, &u.signing_bytes()).unwrap());
    }
    let shared = std::sync::Mutex::new(node);
    let r = rpc::handle(&shared, &json!({"method": "submitregistryupdate", "params": {"update_hex": hex::encode(u.to_bytes())}}));
    assert!(r["error"].to_string().contains("hard fork"), "{r}");
    let reg = rpc::handle(&shared, &json!({"method": "getregistry"}))["result"].clone();
    assert_eq!(reg["pending"], json!([]));
    assert_eq!(reg["treasury"]["quantus_rewards_preimage"], json!(hex::encode(TreasuryParams::dev().quantus_rewards_preimage)));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_dev_node_with_mainnet_rules_mines_v2_blocks_and_replays_them() {
    let d = dir("dev-v2");
    // Dogecoin only (regtest-parents): the node test does not depend on which anchor verifiers exist.
    let mut o = options(&["no-quantus-anchor", "no-proof-suites", "regtest-parents"]);
    o.anchoring.as_mut().unwrap().chains.retain(|c| c.id == z0_node::anchoring::ID_DOGE);
    o.genesis_time = rpc::now() - 3600;
    let p = profile::genesis_params(Profile::Dev, &o).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(Profile::Dev.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    let (mut node, _) = Node::open(&d, rpc::now()).unwrap();
    assert_eq!(node.chain().ledger().genesis_id(), z0_node::node::genesis_id(&p).unwrap());
    assert_eq!(node.chain().ledger().total_issued(), 189_000_000_000_000);
    for i in 1..=3u64 {
        assert_eq!(mine_qpow(&mut node, o.genesis_time + 30 * i), Submitted::Extended);
    }
    let (_, stored) = node.best_block_at(1).unwrap();
    let (body, _) = z0_ledger::decode_block_body(&stored.body).unwrap();
    // Note version 3: the block carries compact openings (fixed recipients implied).
    let full = node.chain().ledger().expand_reward_openings(&body.reward_openings).unwrap();
    assert!(body.reward_openings.iter().map(Vec::len).sum::<usize>() < full.iter().map(Vec::len).sum::<usize>());
    let roles: Vec<(RewardRole, u64)> = full.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).map(|o| (o.role, o.amount)).collect();
    assert_eq!(
        roles,
        vec![(RewardRole::Miner, 802_602_997), (RewardRole::Development, 133_767_166), (RewardRole::Founder, 39_954_338), (RewardRole::Founder, 39_954_338)]
    );
    let shared = std::sync::Mutex::new(node);
    let supply = rpc::handle(&shared, &json!({"method": "getsupply"}))["result"].clone();
    assert_eq!(supply["premine"], json!(189_000_000_000_000u64));
    assert_eq!(supply["founders"]["each"], json!(3 * 39_954_338u64));
    assert_eq!(supply["issued_by"]["staking_claims"], json!(0));
    assert_eq!(supply["emission"], json!("main"));
    assert_eq!(supply["burned"], json!(0));
    let info = rpc::handle(&shared, &json!({"method": "getinfo"}))["result"].clone();
    assert_eq!(info["profile"], json!("dev"));
    assert_eq!(info["family_names"].as_array().unwrap().len(), info["family_blocks"].as_array().unwrap().len());
    let epoch_blocks = shared.lock().unwrap().chain().ledger().stake_epoch_blocks();
    assert_eq!(epoch_blocks, 2880);
    let staking = rpc::handle(&shared, &json!({"method": "getstakinginfo"}))["result"].clone();
    assert_eq!((staking["epoch_blocks"].clone(), staking["attestation_window"]["last_height"].clone()), (json!(2880), json!(2879)));
    assert_eq!(rpc::handle(&shared, &json!({"method": "getepochinfo"}))["result"]["epoch_blocks"], json!(2880));
    let genesis = rpc::handle(&shared, &json!({"method": "getblocks", "params": {"from": 0, "count": 1}}))["result"].clone();
    assert_eq!(genesis["blocks"][0]["reward_openings"].as_array().unwrap().len(), 1);
    let node = shared.into_inner().unwrap();
    // The witness index holds the premine note.
    let premine = node.chain().ledger().genesis_body().reward_outputs[0];
    assert_eq!(node.leaves().unwrap().find(node.chain().ledger(), &premine), Some(0));
    // Unlocked premine: an ordinary origin, so no reward maturity.
    let path = node.leaves().unwrap().origin_path(node.chain().ledger(), &premine, 3).unwrap();
    assert!(!path.leaf.reward);
    let (tip, digest) = (node.chain().ledger().tip_id(), node.chain().ledger().state_digest());
    drop(node);
    let (node, report) = Node::open(&d, rpc::now()).unwrap();
    assert_eq!(report.replayed, 3);
    assert_eq!((node.chain().ledger().tip_id(), node.chain().ledger().state_digest()), (tip, digest));
    let _ = std::fs::remove_dir_all(&d);
}

/// Payout names (deterministic dev capabilities) exist only on `z0-dev...` networks.
#[test]
fn payout_names_are_dev_only() {
    let d = dir("payout");
    let (node, _) = Node::open(&d, rpc::now()).unwrap();
    assert!(node.payout_capability("pool-a").is_ok());
    let _ = std::fs::remove_dir_all(&d);
    let mut other = NetworkParams::dev(rpc::now());
    other.network = "my-net".into();
    let other = other.with_dev_development();
    let (node, _) = Node::open_with(&d, other).unwrap();
    assert!(node.payout_capability("pool-a").is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// The stake relation takes the profile parameters: dev-native staking (a dev option) runs
/// 2880 / 20,160 under mainnet rules, and the genesis tool takes only an sa2-main manifest.
#[test]
fn mainnet_rules_stake_with_main_relation_parameters() {
    let main = z0_stake::StakeParams { epoch_blocks: 2880, reward_maturity_blocks: MAIN_MATURITY, note_version: 3 };
    let mut p = profile::genesis_params(Profile::Dev, &options(&["no-quantus-anchor", "no-proof-suites", "native-stake"])).unwrap();
    p.dev_stake_native = true;
    profile::check(&p).unwrap();
    let v = z0_node::stake_verifier::configured_stake_verifier(&p, Path::new(".")).unwrap().expect("dev-native");
    assert_eq!(v.relation_params(), main);
    // Without the option dev-native staking is refused.
    let mut q = profile::genesis_params(Profile::Dev, &options(&["no-quantus-anchor", "no-proof-suites"])).unwrap();
    q.dev_stake_native = true;
    assert!(profile::check(&q).is_err());
    // Suite keys: the SA2-V1 manifest of dev rules is refused, the sa2-main one (params line) taken.
    let d = dir("sa2");
    let (pa2, sa2_dev, sa2_main) = key_dirs(&d);
    let with = |sa2: &str| {
        let mut o = options(&["no-quantus-anchor"]);
        o.pa2_keys = Some(pa2.clone());
        o.sa2_keys = Some(sa2.to_string());
        profile::genesis_params(Profile::Dev, &o)
    };
    assert!(with(&sa2_dev).unwrap_err().contains("sa2-main"));
    let ok = with(&sa2_main).unwrap();
    assert_eq!(ok.stake_suites[0].name, "SA2-MAIN");
    assert_eq!(ok.payment_suites[0].name, "PA2-MAIN");
    // The payment manifest of dev rules (maturity 10,080) is refused under mainnet rules.
    let mut o = options(&["no-quantus-anchor"]);
    o.pa2_keys = Some(pa2_dev_dir(&d).display().to_string());
    o.sa2_keys = Some(sa2_main.clone());
    assert!(profile::genesis_params(Profile::Dev, &o).unwrap_err().contains("pa2-main"));
    assert_eq!(ok.finality.unwrap().activation_height, 2_880);
    let _ = std::fs::remove_dir_all(&d);
}

/// Three governance keys that are not the deterministic dev keys (seeds 0x51..0x53).
fn owner_keys() -> Vec<String> {
    (0x51..=0x53u8).map(|i| hex::encode(z0_crypto::AuthorizationKey::from_backup_seed(zeroize::Zeroizing::new([i; 32])).unwrap().public_key())).collect()
}

/// Main and test take the network-wide SHA256d and Scrypt treasury from genesis.json
/// (a launch input), 100% with no reduced share, and never fall back to the dev placeholder.
#[test]
fn main_never_uses_the_dev_treasury() {
    let d = dir("main-treasury");
    let dev = TreasuryParams::dev();
    for profile in [Profile::Main, Profile::Test] {
        let p = profile::genesis_params(profile, &main_options(profile, &d)).unwrap();
        let t = p.treasury().unwrap();
        assert_eq!(hex::encode(&t.sha256d_script), AUX_TREASURY);
        assert_ne!(t.sha256d_script, dev.sha256d_script);
        assert_ne!(t.quantus_rewards_preimage, dev.quantus_rewards_preimage);
        assert_eq!((t.sha256d_default_ppm, t.sha256d_reduced.len()), (1_000_000, 0), "SOAP: 100%, no eCash reduced share");
        // The chain's work parameters carry exactly these values.
        assert_eq!(p.work().treasury, t);
        assert_eq!(hex::encode(t.quantus_rewards_preimage), z0_node::anchoring::QTC_TREASURY_INNER_HASH);
        // Address form: kind:address gives the same output script as its hex.
        let mut o = main_options(profile, &d);
        o.aux_treasury = Some("doge:DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj".into());
        let q = profile::genesis_params(profile, &o).unwrap();
        assert!(q.aux_treasury_script.as_deref().unwrap().starts_with("76a914"));
        o.aux_treasury = Some("qtc:qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD".into());
        assert!(profile::genesis_params(profile, &o).unwrap_err().contains("--aux-treasury"));
    }
    // Dev networks keep the dev placeholder (and its eCash profile) unless they name a script.
    assert_eq!(NetworkParams::dev(T0).work().treasury, dev);
    let _ = std::fs::remove_dir_all(&d);
}

/// A main genesis.json with a missing or placeholder launch input is
/// refused by the profile check, so the node refuses to start, with the reason.
#[test]
fn main_with_a_placeholder_refuses_to_start() {
    let d = dir("main-placeholder");
    let keys = dir("main-placeholder-keys");
    let good = profile::genesis_params(Profile::Main, &main_options(Profile::Main, &keys)).unwrap();
    let dev_script = hex::encode(TreasuryParams::dev().sha256d_script);
    let refused = |change: &dyn Fn(&mut NetworkParams), want: &str| {
        let mut q = good.clone();
        change(&mut q);
        let e = profile::check(&q).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
        // Without the check, the work parameters carry an unset treasury that no chain accepts.
        assert!(q.treasury().is_err());
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(GENESIS_FILE), serde_json::to_vec_pretty(&q).unwrap()).unwrap();
        let e = format!("{:?}", Node::open_existing(&d).err().expect("a main node with a placeholder must not start"));
        assert!(e.contains(want), "{want}: {e}");
    };
    refused(&|q| q.aux_treasury_script = None, "aux_treasury_script");
    refused(&|q| q.aux_treasury_script = Some(dev_script.clone()), "placeholder");
    refused(&|q| q.aux_treasury_script = Some(format!("a914{}87", "00".repeat(20))), "placeholder");
    refused(&|q| q.aux_treasury_script = Some("OWNER_INPUT_REQUIRED".into()), "not hex");
    refused(&|q| q.aux_treasury_script = Some(hex::encode(z0_mining::treasury::ECASH_MINER_FUND_SCRIPT)), "eCash");
    refused(&|q| q.aux_treasury_script = Some("6a".into()), "P2PKH");
    // The unset treasury cannot build a chain either (second layer).
    let mut q = good.clone();
    q.aux_treasury_script = None;
    assert!(z0_node::node::genesis_chain(&q, q.chain(), Box::new(NoPay), Box::new(z0_ledger::NoIssuance)).is_err());
    // Other placeholders: dev capabilities, dev governance keys, unset checkpoints and the
    // default initial targets are refused the same way.
    let mut q = good.clone();
    q.initial_targets = None;
    assert!(profile::check(&q).unwrap_err().contains("initial_targets"));
    let mut q = good.clone();
    q.governance = Some(z0_node::params::GovernancePins { delay: z0_ledger::governance::MAINNET_DELAY, ..z0_node::params::GovernancePins::dev() });
    assert!(profile::check(&q).unwrap_err().contains("dev key"));
    let mut q = good.clone();
    q.anchoring.as_mut().unwrap().chains[0].checkpoint = approved_registry(0)[0].checkpoint.clone();
    assert!(profile::check(&q).is_err(), "unset checkpoint");
    let mut q = good.clone();
    q.development_capability = hex::encode(dev_capability(chain_of("z0-main"), "development"));
    assert!(profile::check(&q).unwrap_err().contains("deterministic dev capability"));
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&keys);
}

/// Main and test take aggregation from the release only: a genesis file carrying it is refused.
#[test]
fn main_and_test_refuse_aggregation_in_their_genesis_file() {
    for p in [Profile::Main, Profile::Test] {
        let keys = dir(&format!("aggregation-keys-{}", p.name()));
        let good = profile::genesis_params(p, &main_options(p, &keys)).unwrap();
        profile::check(&good).unwrap();
        let mut q = good.clone();
        q.aggregation = Some(z0_node::params::AggregationPins {
            root_suite: 9,
            name: "ROOT".into(),
            kind: "root".into(),
            activation_height: profile::rules::FORK_FLOOR + 1,
            sunset_height: None,
            max_root_proof_bytes: 1 << 20,
            leaves: vec![2],
            keys: "root".into(),
            manifest_sha3_512: "cd".repeat(64),
        });
        let e = profile::check(&q).unwrap_err();
        assert!(e.contains("aggregation"), "{e}");
    }
}

/// The aux lock of main and test is compiled into the release: a genesis file carrying one is
/// refused, and the lock is left out of the validation tag.
#[test]
fn main_and_test_take_the_aux_lock_from_the_release() {
    for p in [Profile::Main, Profile::Test] {
        let keys = dir(&format!("aux-lock-keys-{}", p.name()));
        let good = profile::genesis_params(p, &main_options(p, &keys)).unwrap();
        assert_eq!(good.aux_lock_pins().unwrap(), profile::aux_lock_pins());
        assert!(!profile::rules::AUX_LOCK_FREE_PARENTS, "a co-child alone stays refused");
        let mut q = good.clone();
        q.aux_lock = Some(z0_node::params::AuxLockPins { height: profile::rules::FORK_FLOOR + 1, free_parents: true });
        assert_eq!(q.validation_tag(), good.validation_tag());
        let e = profile::check(&q).unwrap_err();
        assert!(e.contains("aux_lock"), "{e}");
        let _ = std::fs::remove_dir_all(&keys);
    }
}
