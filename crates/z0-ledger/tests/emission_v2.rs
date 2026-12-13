//! Emission v2 through the ledger (`issuance::EmissionIssuance`, `Ledger::set_genesis_emission`).
//!
//! * The genesis premine and the first blocks are real blocks: the ledger's cumulative issuance
//!   plus the reserved staking budget equals the reference model's `total_through` at every
//!   height (`research/emission/golden_vectors_v2.csv`).
//! * Every golden vector height: the ledger's epoch-model budget at that height (restored as if
//!   every earlier staking budget had been claimed, as in `z0-core/tests/emission_v2.rs`) yields
//!   template notes with exactly the vector's miner, development and founder amounts, which the
//!   policy accepts and reports as the vector's block issuance minus the staking share.
//! * Misdirected, missing, reordered or extra founder/premine notes are refused; the dev rule
//!   refuses the new roles; a v2 profile refuses stake transactions whose verifier enforces
//!   other relation parameters (epoch length, maturity) than its own.

use z0_core::{Amount, EmissionParams, EpochSupplyState};
use z0_crypto::{AuthorizationKey, RecipientKey};
use z0_ledger::issuance::{EmissionIssuance, RewardOpening, RewardRole, SplitIssuance};
use z0_ledger::stake::{StakeKind, StakeTx};
use z0_ledger::{BlockBody, ChainParams, Ledger, LedgerError, PaymentProofVerifier, RewardPolicy, StakeReject, DEFAULT_STAKE_PROOF_SUITE};
use z0_relation::{Digest64, TransportContext, NullifierSecret, RecipientCapability};

const V2: &str = include_str!("../../../research/emission/golden_vectors_v2.csv");
const CHAIN: [u8; 32] = *b"z0-dev-test\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const HEADER: [u8; 64] = [0x5A; 64];

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

fn capability() -> Vec<u8> {
    let owner = AuthorizationKey::generate().unwrap();
    let kem = RecipientKey::generate().unwrap();
    let secret = NullifierSecret::generate().unwrap();
    RecipientCapability::new(CHAIN, &owner.public_key(), &kem.public_key(), &secret).unwrap().to_bytes()
}

fn params() -> ChainParams {
    ChainParams { chain_id: CHAIN, protocol_version: 1, validation_tag: [0x30; 32], anchor_window: 1440, payment_window: 480 }
}

struct Caps {
    dev: Vec<u8>,
    founders: [Vec<u8>; 2],
    reserve: Vec<u8>,
}

fn caps() -> Caps {
    Caps { dev: capability(), founders: [capability(), capability()], reserve: capability() }
}

fn rule(c: &Caps, emission: &'static EmissionParams) -> EmissionIssuance {
    EmissionIssuance {
        split: SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: c.dev.clone() },
        emission,
        founders: c.founders.clone(),
        launch_reserve: c.reserve.clone(),
    }
}

fn v2_ledger(c: &Caps, emission: &'static EmissionParams) -> Ledger {
    let mut l = Ledger::new(params(), HEADER, Box::new(NoPayments), Box::new(rule(c, emission)));
    let (outs, opens) = rule(c, emission).genesis_rewards(&HEADER).unwrap();
    l.set_genesis_emission(emission, outs, opens).unwrap();
    l
}

struct Row {
    id: String,
    height: u64,
    values: std::collections::HashMap<String, u64>,
}

fn rows() -> Vec<Row> {
    let mut lines = V2.lines();
    let columns: Vec<&str> = lines.next().unwrap().split(',').collect();
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split(',').collect();
            let mut values = std::collections::HashMap::new();
            for (c, f) in columns.iter().zip(&fields) {
                if let Ok(v) = f.parse::<u64>() {
                    values.insert(c.to_string(), v);
                }
            }
            Row { id: fields[0].to_string(), height: fields[1].parse().unwrap(), values }
        })
        .collect()
}

fn openings(body: &BlockBody) -> Vec<RewardOpening> {
    body.reward_openings.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).collect()
}

/// Mine `count` blocks on the tip with template rewards (miner capability `miner`).
fn mine(l: &mut Ledger, r: &EmissionIssuance, miner: &[u8], count: u64) {
    for _ in 0..count {
        let height = l.tip_height() + 1;
        let budget = l.next_block_budget().unwrap();
        let tip = l.tip_id();
        let (reward_outputs, reward_openings) = r.rewards_for_budget_with_fees(height, &budget, 0, miner, &tip).unwrap();
        let body = BlockBody { header_commitment: [height as u8; 64], reward_outputs, payments: vec![], reward_openings, aggregate: None };
        l.accept_block(tip, body).unwrap();
    }
}

#[test]
fn genesis_premine_and_first_blocks_replay_the_reference_totals() {
    let c = caps();
    let main = EmissionParams::main();
    let r = rule(&c, main);
    let mut l = v2_ledger(&c, main);
    let dev_genesis = Ledger::new(params(), HEADER, Box::new(NoPayments), Box::new(rule(&c, main))).genesis_id();
    assert_ne!(l.genesis_id(), dev_genesis, "the genesis id binds the premine note");
    assert_eq!(l.emission().name, "main");
    let g = openings(l.genesis_body());
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].role, g[0].amount, &g[0].capability), (RewardRole::LaunchReserve, 189_000_000_000_000, &c.reserve));
    assert_eq!(l.note_count(), 1, "the premine note is in the note tree at genesis");
    assert!(l.has_commitment(&l.genesis_body().reward_outputs[0]));
    let vectors = rows();
    let through = |h: u64| vectors.iter().find(|v| v.height == h).map(|v| v.values["total_through_atoms"]);
    assert_eq!(Some(l.total_issued()), through(0));
    let miner = capability();
    // Block 1 pays miner, development, founder 1, founder 2 (vector `first_paid`).
    let budget1 = l.next_block_budget().unwrap();
    let (_, opens1) = r.rewards_for_budget_with_fees(1, &budget1, 0, &miner, &l.tip_id()).unwrap();
    let b1: Vec<(RewardRole, u64)> = opens1.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).map(|o| (o.role, o.amount)).collect();
    assert_eq!(
        b1,
        vec![(RewardRole::Miner, 802_602_997), (RewardRole::Development, 133_767_166), (RewardRole::Founder, 39_954_338), (RewardRole::Founder, 39_954_338)]
    );
    mine(&mut l, &r, &miner, 2);
    for h in 1..=2 {
        let s = l.epoch_supply_at(h).unwrap();
        assert_eq!(Some(s.cumulative_issued().atomic() + s.reserved_staking().atomic()), through(h), "height {h}");
    }
    // Mine through the first staking epoch boundary of the profile (2880) is too slow for a
    // unit test; 300 blocks keep issued + reserved on the schedule.
    mine(&mut l, &r, &miner, 298);
    let s = l.epoch_supply();
    assert_eq!(
        Amount::from_atomic(s.cumulative_issued().atomic() + s.reserved_staking().atomic()),
        main.scheduled_issuance_through(300).total()
    );
    // A second genesis emission is refused.
    assert!(l.set_genesis_emission(main, vec![], vec![]).is_err());
}

#[test]
fn every_golden_vector_height_pays_the_reference_amounts() {
    let c = caps();
    let main = EmissionParams::main();
    let r = rule(&c, main);
    let miner = capability();
    let mut checked = 0;
    for row in rows() {
        let v = |k: &str| row.values[k];
        if row.height == 0 {
            let (outs, opens) = r.genesis_rewards(&HEADER).unwrap();
            let mut state = EpochSupplyState::genesis_for(main);
            let issue = state.issue_block(0, Amount::ZERO).unwrap();
            assert_eq!(r.check_budget(0, 0, &issue.budget(), &HEADER, &outs, &opens), Ok(v("premine_atoms")));
            continue;
        }
        // The state after height - 1 with every staking budget claimed (core test convention).
        let before = v("total_through_atoms") - v("block_total_atoms");
        let state = EpochSupplyState::new_for(main, Amount::from_atomic(before), Amount::ZERO, main.staking_epoch(row.height - 1), &[]).unwrap();
        let budget = state.block_budget(row.height).unwrap();
        let (outs, opens) = r.rewards_for_budget_with_fees(row.height, &budget, 0, &miner, b"seed").unwrap();
        let paid: Vec<(RewardRole, u64)> = opens.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).map(|o| (o.role, o.amount)).collect();
        let want: Vec<(RewardRole, u64)> = [
            (RewardRole::Miner, v("miner_atoms")),
            (RewardRole::Development, v("development_atoms")),
            (RewardRole::Founder, v("founder_1_atoms")),
            (RewardRole::Founder, v("founder_2_atoms")),
        ]
        .into_iter()
        .filter(|(_, a)| *a > 0)
        .collect();
        assert_eq!(paid, want, "vector {}", row.id);
        let issued = r.check_budget(row.height, before, &budget, &HEADER, &outs, &opens).unwrap();
        assert_eq!(issued, v("block_total_atoms") - v("staking_budget_atoms"), "vector {}", row.id);
        r.check_fees(&budget, 0, &opens).unwrap();
        checked += 1;
    }
    assert!(checked >= 20, "checked {checked} vectors");
}

#[test]
fn misdirected_missing_or_extra_v2_notes_are_refused() {
    let c = caps();
    let main = EmissionParams::main();
    let r = rule(&c, main);
    let miner = capability();
    let mut state = EpochSupplyState::genesis_for(main);
    state.issue_block(0, Amount::ZERO).unwrap();
    let budget = state.block_budget(5).unwrap();
    let (outs, opens) = r.rewards_for_budget_with_fees(5, &budget, 0, &miner, b"tip").unwrap();
    assert_eq!(outs.len(), 4);
    let check = |o: &[Digest64], p: &[Vec<u8>]| r.check_budget(5, 0, &budget, &HEADER, o, p);
    assert!(check(&outs, &opens).is_ok());
    let forged = |i: usize, change: &dyn Fn(&mut RewardOpening)| {
        let mut o = RewardOpening::from_bytes(&opens[i]).unwrap();
        change(&mut o);
        let mut outs2 = outs.clone();
        let mut opens2 = opens.clone();
        outs2[i] = o.commitment(CHAIN, 1).unwrap();
        opens2[i] = o.to_bytes();
        (outs2, opens2)
    };
    // Founder 1's reward to someone else, or one atom more.
    let (o, p) = forged(2, &|o| o.capability = capability());
    assert!(check(&o, &p).is_err());
    let (o, p) = forged(3, &|o| o.amount += 1);
    assert!(check(&o, &p).is_err());
    // Founders swapped (order is part of the rule).
    let (o, p) = (vec![outs[0], outs[1], outs[3], outs[2]], vec![opens[0].clone(), opens[1].clone(), opens[3].clone(), opens[2].clone()]);
    assert!(check(&o, &p).is_err());
    // A founder note missing.
    assert!(check(&outs[..3], &opens[..3]).is_err());
    // A premine note after genesis.
    let (o, p) = forged(3, &|o| o.role = RewardRole::LaunchReserve);
    assert!(check(&o, &p).is_err());
    // Genesis: no premine, or the premine to another capability, is refused.
    let mut g = EpochSupplyState::genesis_for(main);
    let gb = g.issue_block(0, Amount::ZERO).unwrap().budget();
    assert!(r.check_budget(0, 0, &gb, &HEADER, &[], &[]).is_err());
    let other = EmissionIssuance { launch_reserve: capability(), ..rule(&c, main) };
    let (go, gp) = other.genesis_rewards(&HEADER).unwrap();
    assert!(r.check_budget(0, 0, &gb, &HEADER, &go, &gp).is_err());
    let mut l = Ledger::new(params(), HEADER, Box::new(NoPayments), Box::new(rule(&c, main)));
    assert!(l.set_genesis_emission(main, go, gp).is_err());
    // The dev rule refuses the v2 roles.
    let dev_net = SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: c.dev.clone() };
    let dev_budget = z0_core::SupplyState::genesis().block_budget(5);
    assert!(dev_net.check_budget(5, 0, &dev_budget, &HEADER, &outs, &opens).is_err());
    // Fees still go to the miner exactly.
    let (fo, fp) = r.rewards_for_budget_with_fees(5, &budget, 77, &miner, b"tip").unwrap();
    assert!(check(&fo, &fp).is_ok());
    r.check_fees(&budget, 77, &fp).unwrap();
    assert!(r.check_fees(&budget, 0, &fp).is_err());
}

/// Stake transactions need a verifier that enforces the profile's relation parameters (epoch
/// length, maturity: `Ledger::stake_params`). A dev-parameter verifier (1440 / 10,080) on a
/// 2880 / 20,160 ledger is refused (`WrongEpoch`); the same verifier kind built for the
/// profile's parameters is not.
#[test]
fn stake_transactions_need_a_verifier_for_the_profiles_relation_parameters() {
    use z0_ledger::{NativeStakeVerifier, NativeStakeVerifierFor, StakeParams, StakeProofVerifier};
    let c = caps();
    let tx = StakeTx { kind: StakeKind::Attestation, statement: vec![], proof: vec![], reference_height: 0, proof_suite: DEFAULT_STAKE_PROOF_SUITE };
    let main = StakeParams::from_emission(EmissionParams::main());
    assert_eq!((main.epoch_blocks, main.reward_maturity_blocks), (2880, if z0_ledger::z0_core::ONE_DAY { 2880 } else { 20_160 }));
    let cases: [(&'static EmissionParams, Box<dyn StakeProofVerifier>, bool); 2] = [
        (EmissionParams::main(), Box::new(NativeStakeVerifier), true),
        (EmissionParams::main(), Box::new(NativeStakeVerifierFor(main)), false),
    ];
    for (emission, verifier, refused) in cases {
        let r = rule(&c, emission);
        let mut l = v2_ledger(&c, emission);
        l.set_stake_verifier(verifier).unwrap();
        assert_eq!(l.stake_params(), StakeParams::from_emission(emission));
        let budget = l.next_block_budget().unwrap();
        let tip = l.tip_id();
        let (reward_outputs, reward_openings) = r.rewards_for_budget_with_fees(1, &budget, 0, &capability(), &tip).unwrap();
        let body = BlockBody { header_commitment: [1; 64], reward_outputs, payments: vec![], reward_openings, aggregate: None };
        let err = l.accept_block_full(tip, body, vec![tx.clone()]).unwrap_err();
        let wrong_epoch = matches!(err, LedgerError::Stake { index: 0, reason: StakeReject::WrongEpoch });
        assert_eq!(wrong_epoch, refused, "{}: {err:?}", emission.name);
    }
}

#[test]
fn the_dev_genesis_is_unchanged() {
    let c = caps();
    let dev_net = SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: c.dev.clone() };
    let l = Ledger::new(params(), HEADER, Box::new(NoPayments), Box::new(dev_net));
    assert_eq!(l.emission(), EmissionParams::dev());
    assert_eq!(l.epoch_supply(), EpochSupplyState::genesis());
    assert!(l.genesis_body().reward_outputs.is_empty());
    assert_eq!(l.genesis_id(), z0_ledger::block_id(&z0_ledger::NO_PARENT, 0, l.genesis_body()));
    assert_eq!(l.total_issued(), 0);
}

/// Note version 3 with emission v2: the premine, development and founder openings carry no
/// capability (75 bytes each), the notes are the template's, and the full forms are refused.
#[test]
fn version_3_chain_implies_the_fixed_reward_recipients() {
    use z0_ledger::issuance::{CompactRewardOpening, IMPLIED_REWARD_OPENING_BYTES};
    let kem = RecipientKey::generate().unwrap();
    let v3 = |n: u8| RecipientCapability::new_v3(CHAIN, [n; 64], &kem.public_key(), &NullifierSecret::from_bytes([n; 32])).unwrap().to_bytes();
    let c = Caps { dev: v3(1), founders: [v3(2), v3(3)], reserve: v3(4) };
    let main = EmissionParams::main();
    let r = rule(&c, main);
    let mut l = Ledger::new(params(), HEADER, Box::new(NoPayments), Box::new(rule(&c, main)));
    l.set_note_version(3).unwrap();
    let (outs, full) = r.genesis_rewards(&HEADER).unwrap();
    // The full premine opening is refused; the implied one is the same note.
    assert!(matches!(l.set_genesis_emission(main, outs.clone(), full.clone()), Err(LedgerError::Rewards(_))));
    let compact = l.compact_reward_openings(full.clone());
    assert_eq!(compact.iter().map(Vec::len).collect::<Vec<_>>(), vec![IMPLIED_REWARD_OPENING_BYTES]);
    l.set_genesis_emission(main, outs, compact.clone()).unwrap();
    assert_eq!(l.genesis_body().reward_openings, compact);
    assert_eq!(l.expand_reward_openings(&compact).unwrap(), full);

    // Block 1: miner (not registered: full), development, founder 1, founder 2.
    let miner = v3(9);
    let budget = l.next_block_budget().unwrap();
    let tip = l.tip_id();
    let (reward_outputs, full) = r.rewards_for_budget_with_fees(1, &budget, 0, &miner, &tip).unwrap();
    assert_eq!(full.len(), 4);
    let compact = l.compact_reward_openings(full.clone());
    assert_eq!(compact[0], full[0]);
    assert!(compact[1..].iter().all(|o| o.len() == IMPLIED_REWARD_OPENING_BYTES));
    let slots: Vec<u8> = compact[1..]
        .iter()
        .map(|o| match CompactRewardOpening::from_bytes(o).unwrap() {
            CompactRewardOpening::Implied { slot, .. } => slot,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(slots, vec![0, 1, 2]);
    assert_eq!(l.expand_reward_openings(&compact).unwrap(), full);
    let block = |openings: Vec<Vec<u8>>, n: u8| BlockBody { header_commitment: [n; 64], reward_outputs: reward_outputs.clone(), payments: vec![], reward_openings: openings, aggregate: None };
    // Full fixed openings, and the two founders' slots swapped, are refused.
    assert!(matches!(l.accept_block(tip, block(full.clone(), 1)), Err(LedgerError::Rewards(_))));
    let mut swapped = compact.clone();
    swapped[2][2] = 2;
    swapped[3][2] = 1;
    assert!(matches!(l.accept_block(tip, block(swapped, 2)), Err(LedgerError::Rewards(_))));
    l.accept_block(tip, block(compact.clone(), 3)).unwrap();
    assert_eq!(compact.iter().map(Vec::len).sum::<usize>(), full[0].len() + 3 * IMPLIED_REWARD_OPENING_BYTES);
}
