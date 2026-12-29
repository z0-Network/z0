//! Weekly session keys next to per-period keys (`FinalityParams::weekly_from`), with the
//! dev-native stake verifier (revealed P1 witnesses, NOT private).
//!
//! Dev epoch L = 1440, K = 60, N = 10, a week is 7 epochs (10,080 blocks). Four bonds of 1k are
//! created at 10081 (epoch 7, active from 9); finality starts at 14400 and weekly keys at 30240
//! (week 3). A weekly key for week 3 proves against epoch 14 and is mined in week 2 from 20220;
//! a per-period key for period 504 (the first of week 3) proves against epoch 20 and is mined
//! from 28860. Both kinds vote in period 504: the per-period keys first, then the weekly ones.

mod stake_fixtures;

use stake_fixtures::*;
use z0_core::STAKING_EPOCH_BLOCKS as L;
use z0_ledger::finality::{key_id, FinalityParams, VoteBatch, VoteEvidence, VoteLink, VoteReject, VoteSigner, SIG_SUITE_ML_DSA_87};
use z0_ledger::paths::note_path;
use z0_ledger::stake::stake_leaf;
use z0_ledger::{Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, NativeStakeVerifier, PaymentProofVerifier, StakeReject, StakeTx};
use z0_relation::{Digest64, OriginKindClaim, OriginRecord, TransportContext, RECIPIENT_NOTE_VERSION};
use z0_stake::{AttestationStatement, TransportAttestationContext};
use zeroize::Zeroizing;

const NET: Net = Net { chain: [0x37; 32], protocol: 1, tag: [0x48; 32] };
const DEPTH: u64 = 60;
const K: u64 = 60;
const A: u64 = 10 * L;
const ROOT: u64 = A / 10;
const WEEK: u64 = 7 * L;
const WEEKLY: u64 = 3 * WEEK;
const P: u64 = WEEKLY / K;
/// The first slot of week 3 (height 30240) and the next one.
const S0: u64 = WEEKLY / 10;

fn params() -> ChainParams {
    ChainParams { chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag, anchor_window: 720, payment_window: 240 }
}

fn finality() -> FinalityParams {
    FinalityParams { weekly_from: Some(WEEKLY), ..FinalityParams::dev(A) }
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

fn bond(i: usize) -> Bond {
    Bond { seed: 0x40 + 0x10 * i as u8, denomination: D1000, creation_epoch: 7, term: 30 }
}

fn weekly_seed(i: usize) -> u8 {
    0x80 + 4 * i as u8
}

fn period_seed(i: usize) -> u8 {
    0xC0 + 4 * i as u8
}

fn key(seed: u8) -> VoteSigner {
    VoteSigner::from_seed(&Zeroizing::new([seed; 32]))
}

fn stake_error(r: Result<BlockId, LedgerError>) -> StakeReject {
    match r {
        Err(LedgerError::Stake { reason, .. }) => reason,
        other => panic!("expected a stake refusal, got {other:?}"),
    }
}

struct H {
    l: Ledger,
    leaves: Vec<(Digest64, u64, bool)>,
    counts: Vec<usize>,
    bonds: Vec<Bond>,
}

impl H {
    /// Four bonds of 1k, the chain mined to the first block where weekly keys for week 3 may land.
    fn new(f: FinalityParams) -> Self {
        let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
        l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
        l.set_finality(f).unwrap();
        l.set_finality_depth(Some(DEPTH)).unwrap();
        let mut h = H { l, leaves: vec![], counts: vec![0], bonds: (0..4).map(bond).collect() };
        let coins: Vec<Coin> = (0..4).map(|i| Coin::new(NET.chain, 0x20 + i as u8, D1000 + FEE)).collect();
        h.block(&coins.iter().collect::<Vec<_>>(), vec![]).unwrap();
        h.mine_to(10_080);
        let creates = h.bonds.iter().zip(&coins).map(|(b, c)| h.create(b, c, 10_080)).collect();
        h.block(&[], creates).unwrap();
        h.mine_to(2 * WEEK + 60 - 1);
        h
    }

    fn tip(&self) -> u64 {
        self.l.tip_height()
    }

    fn block(&mut self, coins: &[&Coin], stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
        let height = self.tip() + 1;
        let mut header_commitment = [0xAB; 64];
        header_commitment[..8].copy_from_slice(&height.to_be_bytes());
        let body = BlockBody {
            header_commitment,
            reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
            payments: vec![],
            reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
            aggregate: None,
        };
        let (id, how) = self.l.accept_block_full(self.l.tip_id(), body, stake.clone())?;
        assert_eq!(how, Accepted::Connected);
        for c in coins {
            self.leaves.push((c.commitment(NET.chain, NET.protocol), height, true));
        }
        for tx in &stake {
            if let Some((c, reward, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push((c, height, reward));
            }
        }
        self.counts.push(self.leaves.len());
        if height > DEPTH && height - DEPTH > self.l.finalized_height() {
            self.l.finalize(height - DEPTH).unwrap();
        }
        Ok(id)
    }

    fn mine_to(&mut self, height: u64) {
        while self.tip() < height {
            self.block(&[], vec![]).unwrap();
        }
    }

    fn note_path(&self, c: &Digest64, at: u64) -> (u64, Vec<Digest64>) {
        let all: Vec<Digest64> = self.leaves[..self.counts[at as usize]].iter().map(|l| l.0).collect();
        let i = self.leaves.iter().position(|l| l.0 == *c).unwrap();
        (i as u64, note_path(&NET.chain, &all, i).unwrap().1)
    }

    fn create(&self, bond: &Bond, coin: &Coin, r: u64) -> StakeTx {
        let a = self.l.branch_final_height(self.tip()).min(r);
        let c = coin.commitment(NET.chain, NET.protocol);
        let (leaf_index, siblings) = self.note_path(&c, a);
        let (count, _) = self.l.origin_snapshot_at(r).unwrap();
        let records: Vec<Digest64> = self.leaves[..count as usize]
            .iter()
            .map(|(c, h, reward)| {
                let kind = if *reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
                OriginRecord::new(NET.chain, *c, RECIPIENT_NOTE_VERSION, NET.protocol, NET.tag, *h, kind).commitment()
            })
            .collect();
        let i = self.leaves.iter().position(|l| l.0 == c).unwrap();
        let (_, origin_siblings) = z0_ledger::paths::origin_path(&NET.chain, &records, i).unwrap();
        let context = self.l.bond_create_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        let input = Input { coin, leaf_index, siblings, origin_height: self.leaves[i].1, origin_index: i as u64, origin_siblings };
        bond_create(&NET, bond, &[input], &context, FEE)
    }

    fn with_duty(&self, i: usize, ctx: &TransportAttestationContext, seed: u8, duty: [u8; 32]) -> (StakeTx, AttestationStatement) {
        let b = &self.bonds[i];
        let (leaf_index, siblings) = self.note_path(&b.commitment(&NET), ctx.epoch * L);
        attest_duty(&NET, b, leaf_index, siblings, ctx, seed, duty)
    }

    /// Bond `i`'s weekly key for week 3, proven against epoch 14.
    fn weekly(&self, i: usize, seed: u8) -> (StakeTx, AttestationStatement) {
        let ctx = self.l.week_registration_context(3).expect("epoch 14 is on the chain");
        self.with_duty(i, &ctx, seed, z0_stake::week_key_duty_id(3))
    }

    /// Bond `i`'s key for period P, proven against the context of the next block (epoch 20).
    fn per_period(&self, i: usize, seed: u8) -> (StakeTx, AttestationStatement) {
        let ctx = self.l.attestation_context().unwrap();
        assert_eq!(ctx.epoch, 20);
        self.with_duty(i, &ctx, seed, z0_stake::session_key_duty_id(P))
    }

    /// Weekly keys for `weekly`, then per-period keys for `periodic`, mined at the latest
    /// heights each kind allows; the chain ends just before week 3.
    fn register(&mut self, weekly: &[usize], periodic: &[usize]) {
        let txs = weekly.iter().map(|i| self.weekly(*i, weekly_seed(*i)).0).collect();
        self.block(&[], txs).unwrap();
        self.mine_to(28_860 - 1);
        let txs = periodic.iter().map(|i| self.per_period(*i, period_seed(*i)).0).collect();
        self.block(&[], txs).unwrap();
        self.mine_to(WEEKLY - 1);
    }

    fn link(&self, s: u64, t: u64) -> VoteLink {
        VoteLink {
            sig_suite: SIG_SUITE_ML_DSA_87,
            period: t * 10 / K,
            source_slot: s,
            source_id: self.l.slot_checkpoint_id(s).unwrap(),
            target_slot: t,
            target_id: self.l.slot_checkpoint_id(t).unwrap(),
        }
    }

    /// Every key of `link`'s period signs it; key seeds come from the voter list.
    fn all_vote(&self, link: &VoteLink) -> StakeTx {
        let keys = self.l.vote_keys(link.period);
        let mut entries = vec![];
        for k in &keys {
            let seed = (0..4).flat_map(|i| [weekly_seed(i), period_seed(i)]).find(|s| key(*s).public_key() == k.public_key).unwrap();
            entries.push((k.index, key(seed).sign(&NET.chain, link).unwrap()));
        }
        VoteBatch { link: *link, entries }.to_tx()
    }
}

#[test]
fn weekly_parameters_are_checked() {
    let p = finality();
    assert!(p.validate().is_ok());
    for bad in [Some(WEEKLY + L), Some(WEEK), Some(0)] {
        assert!(FinalityParams { weekly_from: bad, ..p }.validate().is_err(), "{bad:?}");
    }
    assert!(FinalityParams { weekly_from: Some(WEEKLY), deactivation_height: Some(WEEKLY), ..p }.validate().is_err());
    // Only weeks from weekly_from have weekly keys, proven against the first epoch of the week
    // before; the duty names the week.
    assert!(!p.weekly_week(2, L) && p.weekly_week(3, L) && !FinalityParams::dev(A).weekly_week(3, L));
    assert_eq!(p.week_registration_epoch(3), Some(14));
    let duty = z0_stake::week_key_duty_id(3);
    assert_eq!(p.weekly_registration_week(&duty, 2 * WEEK + 60, L), Some(3));
    assert_eq!(p.weekly_registration_week(&duty, 2 * WEEK + 59, L), None, "before the attestation window of epoch 14");
    assert_eq!(p.weekly_registration_week(&duty, WEEKLY, L), Some(3), "the week itself, for a key that votes from its second epoch");
    assert_eq!(p.weekly_registration_week(&duty, 27 * L - 1, L), Some(3));
    assert_eq!(p.weekly_registration_week(&duty, 27 * L, L), None, "the last epoch of the week registers the next week only");
    assert_eq!(p.weekly_registration_week(&z0_stake::week_key_duty_id(4), 27 * L, L), Some(4));
    assert_eq!(p.weekly_registration_week(&z0_stake::week_key_duty_id(2), WEEK + 60, L), None, "before weekly_from");
    assert_eq!(p.weekly_registration_week(&z0_stake::week_key_duty_id(2), 2 * WEEK + 60, L), None, "the week before weekly_from has no key for itself");
    // A key registered in week 3 itself votes from the epoch after its block.
    assert_eq!(p.weekly_active_below(22 * 24, L), 22 * L);
    assert_eq!(p.weekly_active_below(22 * 24 + 23, L), 22 * L);
    assert_ne!(duty, z0_stake::session_key_duty_id(3));
}

#[test]
fn weekly_keys_alone_justify_and_finalize() {
    let mut h = H::new(finality());
    h.register(&[0, 1, 2, 3], &[]);
    let keys = h.l.vote_keys(P);
    assert_eq!(keys.len(), 4);
    assert!(keys.iter().all(|k| k.weekly));
    assert_eq!(h.l.vote_keys(P + 167).len(), 4, "the last period of the week has the same keys");
    assert_eq!(h.l.vote_keys(P + 168).len(), 0, "the next week has none");
    assert_eq!((h.l.weekly_denominator(P), h.l.vote_denominator(P)), (4 * D1000, 4 * D1000));
    h.mine_to(WEEKLY + 20);
    let l1 = h.link(ROOT, S0 + 1);
    let mut b = VoteBatch::from_bytes(&h.all_vote(&l1).statement).unwrap();
    b.entries.truncate(3);
    h.block(&[], vec![b.to_tx()]).unwrap();
    let t = h.l.link_tally(ROOT, S0 + 1);
    assert_eq!((t.weight, t.weekly_weight, t.weekly_count), (0, 3 * D1000, 3));
    assert_eq!(h.l.justified_slot(), Some(S0 + 1));
    let l2 = h.link(S0 + 1, S0 + 2);
    h.block(&[], vec![h.all_vote(&l2)]).unwrap();
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(S0 + 2), Some(S0 + 1)));
}

#[test]
fn a_bond_registered_both_ways_never_counts_twice() {
    let mut h = H::new(finality());
    // A second weekly key of the same bond and week has the same vote nullifier.
    let first = h.weekly(0, weekly_seed(0)).0;
    let again = h.weekly(0, 0x7F).0;
    assert_eq!(stake_error(h.block(&[], vec![first.clone(), again])), StakeReject::VoteNullifierUsed);
    // Bond 0 holds both kinds, bond 1 a weekly key, bond 2 a per-period key, bond 3 none.
    h.register(&[0, 1], &[0, 2]);
    let keys = h.l.vote_keys(P);
    assert_eq!(keys.iter().map(|k| k.weekly).collect::<Vec<_>>(), vec![false, false, true, true]);
    h.mine_to(WEEKLY + 20);
    let l1 = h.link(ROOT, S0 + 1);
    h.block(&[], vec![h.all_vote(&l1)]).unwrap();
    let t = h.l.link_tally(ROOT, S0 + 1);
    // Four keys voted 4k, but each tally holds one key per bond: 2k each, below 2/3 of 4k.
    assert_eq!((t.weight, t.count, t.weekly_weight, t.weekly_count), (2 * D1000, 2, 2 * D1000, 2));
    assert!(t.weight + t.weekly_weight >= 3 * D1000, "summed, the double-registered bond would justify");
    assert_eq!(h.l.justified_slot(), Some(ROOT), "neither tally reaches the quorum");
    // A repeated vote by the same keys adds nothing.
    assert_eq!(h.l.check_vote(&VoteBatch::from_bytes(&h.all_vote(&l1).statement).unwrap()), Err(VoteReject::AlreadyCounted));
    // Bond 3 joins with a weekly key on a fresh chain: weekly 3k of 4k reaches the quorum, while
    // the per-period tally stays at 2k.
    let mut h = H::new(finality());
    h.register(&[0, 1, 3], &[0, 2]);
    h.mine_to(WEEKLY + 20);
    let l1 = h.link(ROOT, S0 + 1);
    h.block(&[], vec![h.all_vote(&l1)]).unwrap();
    let t = h.l.link_tally(ROOT, S0 + 1);
    assert_eq!((t.weight, t.weekly_weight), (2 * D1000, 3 * D1000));
    assert_eq!(h.l.justified_slot(), Some(S0 + 1));
}

#[test]
fn an_even_split_stalls_and_never_justifies() {
    let mut h = H::new(finality());
    h.register(&[0, 1], &[2, 3]);
    h.mine_to(WEEKLY + 40);
    let mut last = ROOT;
    for t in [S0 + 1, S0 + 2, S0 + 3, S0 + 4] {
        let l = h.link(ROOT, t);
        if h.l.check_vote(&VoteBatch::from_bytes(&h.all_vote(&l).statement).unwrap()).is_ok() {
            h.block(&[], vec![h.all_vote(&l)]).unwrap();
            last = t;
        }
    }
    assert!(last > ROOT, "the keys voted");
    let t = h.l.link_tally(ROOT, last);
    assert_eq!((t.weight, t.weekly_weight), (2 * D1000, 2 * D1000));
    assert_eq!((h.l.justified_slot(), h.l.final_slot(), h.l.checkpoint_final_height()), (Some(ROOT), None, None));
}

#[test]
fn weekly_registrations_outside_their_window_are_refused() {
    let mut h = H::new(FinalityParams { weekly_from: Some(4 * WEEK), ..FinalityParams::dev(A) });
    // Week 3 has no weekly keys on this chain.
    let ctx = h.l.attestation_context().unwrap();
    let tx = h.with_duty(0, &ctx, 0x90, z0_stake::week_key_duty_id(3)).0;
    assert_eq!(stake_error(h.block(&[], vec![tx])), StakeReject::WrongDuty);
    // Without weekly keys at all the duty is unknown.
    let mut h = H::new(FinalityParams::dev(A));
    let ctx = h.l.attestation_context().unwrap();
    let tx = h.with_duty(0, &ctx, 0x90, z0_stake::week_key_duty_id(3)).0;
    assert_eq!(stake_error(h.block(&[], vec![tx])), StakeReject::WrongDuty);
    assert!(h.l.week_registration_context(3).is_none());
    // In the last epoch of the week its weekly keys are closed: a proof of epoch 14 in epoch 27.
    let mut h = H::new(finality());
    let late = h.weekly(0, 0x90).0;
    h.mine_to(27 * L - 1);
    assert_eq!(stake_error(h.block(&[], vec![late])), StakeReject::OutsideAttestationWindow);
}

/// From the first week with weekly keys a bond can also register a key for the week it is in.
/// Included in epoch e, the key votes from the first period of epoch e + 1 to the end of the
/// week; a second key of the bond for the same week has the same nullifier and is refused.
/// Bonds 0 and 1 registered in week 2; bond 3 registers in epoch 22, the second of week 3.
#[test]
fn a_key_registered_in_the_current_week_votes_from_the_next_epoch() {
    let mut h = H::new(finality());
    h.register(&[0, 1], &[]);
    h.mine_to(22 * L + 100);
    h.block(&[], vec![h.weekly(3, weekly_seed(3)).0]).unwrap();
    assert_eq!(h.l.weekly_key_count(3), 3);
    assert_eq!(stake_error(h.block(&[], vec![h.weekly(3, 0x7F).0])), StakeReject::VoteNullifierUsed);
    let weekly_in = |l: &Ledger, q: u64| l.vote_keys(q).iter().filter(|k| k.weekly).count();
    assert_eq!((weekly_in(&h.l, 23 * 24 - 1), weekly_in(&h.l, 23 * 24), weekly_in(&h.l, 28 * 24 - 1), weekly_in(&h.l, 28 * 24)), (2, 3, 3, 0));
    // In the rest of epoch 22 the new key is no voter: an entry at its would-be index is unknown.
    h.mine_to(22 * L + 130);
    let early = h.link(ROOT, (22 * L + 120) / 10);
    let b = VoteBatch { link: early, entries: vec![(2, key(weekly_seed(3)).sign(&NET.chain, &early).unwrap())] };
    assert_eq!(h.l.check_vote(&b), Err(VoteReject::UnknownKey));
    // The two older keys alone hold 2k of 4k: no quorum until the third votes in epoch 23.
    h.block(&[], vec![h.all_vote(&early)]).unwrap();
    assert_eq!(h.l.link_tally(ROOT, early.target_slot).weekly_count, 2);
    assert_eq!(h.l.justified_slot(), Some(ROOT));
    h.mine_to(23 * L + 20);
    let s = (23 * L + 10) / 10;
    let l1 = h.link(ROOT, s);
    h.block(&[], vec![h.all_vote(&l1)]).unwrap();
    let t = h.l.link_tally(ROOT, s);
    assert_eq!((t.weight, t.weekly_weight, t.weekly_count), (0, 3 * D1000, 3));
    assert_eq!(h.l.justified_slot(), Some(s));
    let (w, r) = h.l.weekly_registration(&h.weekly(3, weekly_seed(3)).1.vote_nullifier).expect("the registration by its nullifier");
    assert_eq!((w, r.height), (3, 22 * L + 101));
}

/// In the last epoch of a week only the next week's key can be registered: a key for the
/// week itself would never get to vote.
#[test]
fn the_last_epoch_of_a_week_registers_the_next_week_only() {
    let mut h = H::new(finality());
    h.register(&[0, 1], &[]);
    h.mine_to(27 * L + 100);
    assert_eq!(stake_error(h.block(&[], vec![h.weekly(2, weekly_seed(2)).0])), StakeReject::OutsideAttestationWindow);
    let ctx = h.l.week_registration_context(4).unwrap();
    assert_eq!(ctx.epoch, 21);
    h.block(&[], vec![h.with_duty(2, &ctx, 0x91, z0_stake::week_key_duty_id(4)).0]).unwrap();
    assert_eq!((h.l.weekly_key_count(4), h.l.vote_keys(28 * 24 - 1).len(), h.l.vote_keys(28 * 24).len()), (1, 2, 1));
}

#[test]
fn a_weekly_key_is_one_key_for_evidence_across_its_week() {
    let mut h = H::new(finality());
    h.register(&[0, 1, 2, 3], &[]);
    h.mine_to(WEEKLY + 80);
    // Key 0 signs root -> slot S0+7 (period P+1) and, on another branch, S0+2 -> S0+3 (period
    // P): a surround across two periods of one week, provable with its one registration.
    let k = key(weekly_seed(0));
    let outer = h.link(ROOT, S0 + 7);
    let inner = VoteLink { source_slot: S0 + 2, target_slot: S0 + 3, period: P, source_id: [0xD1; 64], target_id: [0xD2; 64], ..outer };
    assert_eq!(outer.period, P + 1);
    assert_eq!(h.l.vote_keys(P)[0].public_key, k.public_key());
    let reg = h.weekly(0, weekly_seed(0)).0.statement;
    let ev = VoteEvidence { first: (outer, k.sign(&NET.chain, &outer).unwrap()), second: (inner, k.sign(&NET.chain, &inner).unwrap()), registration: reg, second_registration: None };
    h.block(&[], vec![ev.to_tx(vec![])]).unwrap();
    assert!(h.l.is_ejected(&key_id(&k.public_key())));
    assert!(h.l.vote_keys(P + 1)[0].ejected, "ejected in every period of the week");
}

#[test]
fn a_weekly_key_that_votes_two_checkpoints_of_one_slot_is_ejected() {
    let mut h = H::new(finality());
    h.register(&[0, 1, 2, 3], &[]);
    h.mine_to(WEEKLY + 40);
    // Key 0 signs root -> S0+3 on this branch and the same slots for the checkpoints of another.
    let k = key(weekly_seed(0));
    let here = h.link(ROOT, S0 + 3);
    let there = VoteLink { target_id: [0xD3; 64], ..here };
    let reg = h.weekly(0, weekly_seed(0)).0.statement;
    let signed = |l: &VoteLink| (*l, k.sign(&NET.chain, l).unwrap());
    let same = VoteEvidence { first: signed(&here), second: signed(&here), registration: reg.clone(), second_registration: None };
    assert_eq!(stake_error(h.block(&[], vec![same.to_tx(vec![])])), StakeReject::Vote(VoteReject::NotAnOffence));
    let ev = VoteEvidence { first: signed(&here), second: signed(&there), registration: reg, second_registration: None };
    h.block(&[], vec![ev.to_tx(vec![])]).unwrap();
    assert!(h.l.is_ejected(&key_id(&k.public_key())));
}

/// A bond removed from staking loses its own places, the weekly one as well. A key it
/// registered that another bond holds too keeps that bond's place.
#[test]
fn a_removed_bond_loses_its_places_and_no_key() {
    let mut h = H::new(finality());
    let txs = (0..4).map(|i| h.weekly(i, weekly_seed(i)).0).collect();
    h.block(&[], txs).unwrap();
    h.mine_to(28_860 - 1);
    // Bond 3 names bond 0's weekly key as its own key for period P.
    h.block(&[], vec![h.per_period(3, weekly_seed(0)).0]).unwrap();
    h.mine_to(WEEKLY + 60);
    let ids: Vec<Digest64> = h.l.vote_keys(P).iter().map(|k| k.key_id).collect();
    assert_eq!(ids.len(), 5);
    assert_eq!(ids[0], ids[1], "bond 3's own key is bond 0's weekly key");

    let ctx = h.l.attestation_context().unwrap();
    let (leaf, siblings) = h.note_path(&h.bonds[3].commitment(&NET), ctx.epoch * L);
    let att = attest(&NET, &h.bonds[3], leaf, siblings.clone(), &ctx, 0x31).0;
    h.block(&[], vec![att.clone()]).unwrap();
    let fork = TransportAttestationContext { checkpoint_id: [0xEE; 64], ..ctx };
    let att_fork = attest(&NET, &h.bonds[3], leaf, siblings, &fork, 0x32).0;
    h.block(&[], vec![evidence(&att, &att_fork)]).unwrap();
    assert!(h.l.is_slashed(&h.bonds[3].exit_tag(&NET)));
    assert!(h.l.ejected_keys().is_empty(), "no key is ejected for a removed bond");
    let gone: Vec<bool> = h.l.vote_keys(P).iter().map(|k| k.ejected).collect();
    assert_eq!(gone, [true, false, false, false, true], "bond 3's places, per-period and weekly");

    let link = h.link(ROOT, S0 + 1);
    assert_eq!(link.period, P);
    let sign = |i: usize| key(weekly_seed(i)).sign(&NET.chain, &link).unwrap();
    assert_eq!(h.l.check_vote(&VoteBatch::single(link, 0, sign(0))), Err(VoteReject::KeyEjected));
    assert_eq!(h.l.check_vote(&VoteBatch::single(link, 4, sign(3))), Err(VoteReject::KeyEjected));
    let batch = VoteBatch { link, entries: vec![(0, sign(0)), (1, sign(0)), (2, sign(1)), (4, sign(3))] };
    h.block(&[], vec![batch.to_tx()]).unwrap();
    let tally = h.l.link_tally(ROOT, S0 + 1);
    assert_eq!((tally.count, tally.weekly_count, tally.weekly_weight), (0, 2, 2 * D1000), "bond 0's key still votes for bond 0");
}
