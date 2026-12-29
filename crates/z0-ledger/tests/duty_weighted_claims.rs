//! Duty-weighted staking claims (`EmissionParams::duty_weighted_claims_from`) with the
//! dev-native stake verifier (revealed P1 witnesses, NOT private).
//!
//! The dev upgrade rehearsal: finality from 14,400, weekly keys from week 3 (30,240) and
//! weighted claims from epoch 22 (31,680). Four bonds of 1k: bonds 0, 1 and 2 hold weekly keys
//! for week 3 and bond 3 a per-period key for period 504. In epoch 21 bond 0 votes in all 24
//! key periods, bond 1 in six, bond 3 in its one and bond 2 never; their claims for epoch 22
//! follow from that.
mod stake_fixtures;

use stake_fixtures::*;
use z0_core::{Amount, EmissionParams, STAKING_EPOCH_BLOCKS as L};
use z0_ledger::finality::{key_id, FinalityParams, VoteBatch, VoteLink, VoteSigner, SIG_SUITE_ML_DSA_87};
use z0_ledger::paths::note_path;
use z0_ledger::stake::stake_leaf;
use z0_ledger::{Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, NativeStakeVerifier, PaymentProofVerifier, StakeReject, StakeTx};
use z0_relation::{Digest64, OriginKindClaim, OriginRecord, TransportContext, RECIPIENT_NOTE_VERSION};
use z0_stake::{checkpoint_duty_id, claim_amount, claim_share, voter_binding_message, AttestationStatement, TransportAttestationContext, VoterBinding};
use zeroize::Zeroizing;

const NET: Net = Net { chain: [0x3B; 32], protocol: 1, tag: [0x4A; 32] };
const DEPTH: u64 = 60;
const K: u64 = 60;
const A: u64 = 10 * L;
const ROOT: u64 = A / 10;
const WEEK: u64 = 7 * L;
const WEEKLY: u64 = 3 * WEEK;
/// The first key period of week 3 and the periods of an epoch.
const P: u64 = WEEKLY / K;
const PERIODS: u64 = L / K;
/// The first epoch with weighted claims (`EmissionParams::dev_upgrade_rehearsal`).
const WEIGHTED: u64 = 22;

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

fn kid(seed: u8) -> Digest64 {
    key_id(&key(seed).public_key())
}

fn stake_error(r: Result<BlockId, LedgerError>) -> StakeReject {
    match r {
        Err(LedgerError::Stake { reason, .. }) => reason,
        other => panic!("expected a stake refusal, got {other:?}"),
    }
}

fn claim_refusal(r: Result<BlockId, LedgerError>, words: &str) {
    match stake_error(r) {
        StakeReject::BadClaim(m) if m.contains(words) => {}
        other => panic!("expected a claim refusal about {words:?}, got {other:?}"),
    }
}

struct H {
    l: Ledger,
    leaves: Vec<(Digest64, u64, bool)>,
    counts: Vec<usize>,
    ids: Vec<BlockId>,
    bonds: Vec<Bond>,
}

impl H {
    /// Four bonds of 1k, the chain mined to the first block where weekly keys for week 3 may land.
    fn new() -> Self {
        Self::with([D1000; 4])
    }

    /// As [`Self::new`], bond `i` of `denominations[i]`.
    fn with(denominations: [u64; 4]) -> Self {
        let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
        l.set_emission(EmissionParams::dev_upgrade_rehearsal()).unwrap();
        l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
        l.set_finality(finality()).unwrap();
        l.set_finality_depth(Some(DEPTH)).unwrap();
        let ids = vec![l.tip_id()];
        let bonds = (0..4).map(|i| Bond { denomination: denominations[i], ..bond(i) }).collect();
        let mut h = H { l, leaves: vec![], counts: vec![0], ids, bonds };
        let coins: Vec<Coin> = (0..4).map(|i| Coin::new(NET.chain, 0x20 + i as u8, denominations[i] + FEE)).collect();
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
        self.ids.push(id);
        if height > DEPTH && height - DEPTH > self.l.finalized_height() {
            self.l.finalize(height - DEPTH).unwrap();
        }
        Ok(id)
    }

    /// An empty block on `parent` (a branch of its own), marked `tag`.
    fn block_on(&mut self, parent: BlockId, tag: u8) -> BlockId {
        let mut header_commitment = [tag; 64];
        header_commitment[..8].copy_from_slice(&(self.tip() + 7).to_be_bytes());
        let body = BlockBody { header_commitment, reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        self.l.accept_block_full(parent, body, vec![]).unwrap().0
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

    /// Bond `i`'s checkpoint attestation for the next block's epoch, naming `voter` and
    /// claiming `amount` (atoms) instead of the full share.
    fn attest(&self, i: usize, seed: u8, voter: Option<VoterBinding>, amount: Option<u64>) -> (StakeTx, AttestationStatement) {
        let ctx = self.l.attestation_context().unwrap();
        let b = &self.bonds[i];
        let (leaf_index, siblings) = self.note_path(&b.commitment(&NET), ctx.epoch * L);
        attest_with_voter(&NET, b, leaf_index, siblings, &ctx, seed, checkpoint_duty_id(), None, None, voter, amount.map(Amount::from_atomic))
    }

    /// The key of `key_seed` backing bond `i`'s claim for `epoch`.
    fn binding(&self, i: usize, key_seed: u8, epoch: u64) -> VoterBinding {
        let signer = key(key_seed);
        let id = key_id(&signer.public_key());
        let n = self.bonds[i].secret().vote_nullifier(&NET.chain, epoch, &checkpoint_duty_id());
        VoterBinding { key_id: id, signature: signer.sign_binding(&voter_binding_message(&NET.chain, epoch, &n, &id)).unwrap() }
    }

    /// Weekly keys for week 3 of `weekly`, then per-period keys for period 504 of `periodic`,
    /// mined at the latest heights each kind allows; the chain ends just before week 3.
    fn register(&mut self, weekly: &[usize], periodic: &[usize]) {
        let ctx = self.l.week_registration_context(3).expect("epoch 14 is on the chain");
        let txs = weekly.iter().map(|i| self.with_duty(*i, &ctx, weekly_seed(*i), z0_stake::week_key_duty_id(3)).0).collect();
        self.block(&[], txs).unwrap();
        self.mine_to(28_860 - 1);
        let ctx = self.l.attestation_context().unwrap();
        assert_eq!(ctx.epoch, 20);
        let txs = periodic.iter().map(|i| self.with_duty(*i, &ctx, period_seed(*i), z0_stake::session_key_duty_id(P)).0).collect();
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

    /// The keys of `seeds` (voters of the link's period) sign `link`.
    fn vote(&self, link: &VoteLink, seeds: &[u8]) -> StakeTx {
        let keys = self.l.vote_keys(link.period);
        let mut entries: Vec<(u32, Vec<u8>)> = seeds
            .iter()
            .map(|s| {
                let k = keys.iter().find(|k| k.public_key == key(*s).public_key()).expect("a registered key");
                (k.index, key(*s).sign(&NET.chain, link).unwrap())
            })
            .collect();
        entries.sort_by_key(|e| e.0);
        VoteBatch { link: *link, entries }.to_tx()
    }

    /// One vote of `seeds` in key period `q`: a link from the root to the period's third slot,
    /// mined in the block after that slot. Returns the block before the vote.
    fn vote_in_period(&mut self, q: u64, seeds: &[u8]) -> BlockId {
        let t = q * (K / 10) + 2;
        self.mine_to(t * 10);
        let parent = self.l.tip_id();
        let tx = self.vote(&self.link(ROOT, t), seeds);
        let n = tx.statement.len();
        self.block(&[], vec![tx]).unwrap_or_else(|e| panic!("period {q} at {}: {e:?} ({n} bytes, {} voters)", self.tip() + 1, seeds.len()));
        parent
    }
}

#[test]
fn claims_after_the_upgrade_pay_for_the_periods_the_voting_key_voted() {
    let mut h = H::new();
    h.register(&[0, 1, 2], &[3]);
    assert_eq!((h.l.duty_weighted(WEIGHTED - 1), h.l.duty_weighted(WEIGHTED), h.l.vote_periods()), (false, true, PERIODS));

    // Epoch 21, the last before weighted claims: a claim that names a key is not taken yet.
    h.mine_to(WEEKLY + 60 - 1);
    claim_refusal(h.block(&[], vec![h.attest(2, 0x92, Some(h.binding(2, weekly_seed(2), 21)), None).0]), "not accepted here");
    let (plain, st) = h.attest(2, 0x92, None, None);
    h.block(&[], vec![plain]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, st.claim.amount.atomic());

    // The votes of epoch 21: bond 0 every period, bond 1 the first six, bond 3 its one period.
    for q in P..P + PERIODS {
        let mut seeds = vec![weekly_seed(0)];
        if q < P + 6 {
            seeds.push(weekly_seed(1));
        }
        if q == P {
            seeds.push(period_seed(3));
        }
        h.vote_in_period(q, &seeds);
    }
    for (seed, voted) in [(weekly_seed(0), PERIODS), (weekly_seed(1), 6), (weekly_seed(2), 0), (period_seed(3), 1)] {
        assert_eq!(h.l.voted_periods(WEIGHTED - 1, &kid(seed)), voted, "key {seed:#x}");
    }
    assert!(h.l.voter_key(&kid(weekly_seed(0))).is_some_and(|k| k == key(weekly_seed(0)).public_key()));
    assert!(h.l.voter_key(&kid(weekly_seed(2))).is_none(), "a key that never voted is not kept");

    // Epoch 22: claims name their key and are paid by its periods.
    h.mine_to(WEIGHTED * L + 60 - 1);
    let ctx = h.l.attestation_context().unwrap();
    assert_eq!(ctx.epoch, WEIGHTED);
    let (d, b, w) = (Amount::from_atomic(D1000), ctx.reward_budget, ctx.eligible_weight);
    assert_eq!(w.atomic(), 4 * D1000);
    let full = claim_amount(d, b, w).unwrap();
    let share = |voted: u64| claim_share(d, b, w, voted, PERIODS).unwrap().atomic();
    assert!(share(6) < full.atomic() && share(1) > 0);

    // Bond 0 voted all period: the full share.
    let (tx, st) = h.attest(0, 0xA0, Some(h.binding(0, weekly_seed(0), WEIGHTED)), None);
    assert_eq!(st.claim.amount, full);
    h.block(&[], vec![tx]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, full.atomic());
    assert!(h.l.key_claimed(WEIGHTED, &kid(weekly_seed(0))));

    // Bond 1 voted six periods: one atom over its share is refused, less than it is paid.
    let b1 = h.binding(1, weekly_seed(1), WEIGHTED);
    claim_refusal(h.block(&[], vec![h.attest(1, 0xA1, Some(b1.clone()), Some(share(6) + 1)).0]), "at most");
    claim_refusal(h.block(&[], vec![h.attest(1, 0xA1, Some(b1.clone()), None).0]), "at most");
    let (tx, st) = h.attest(1, 0xA1, Some(b1), Some(share(6) - 1));
    h.block(&[], vec![tx]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, share(6) - 1);

    // Bond 2 never voted: nothing to claim, with its own key, without a key, with bond 0's key
    // (already behind a claim) or with bond 1's key and a signature over another epoch.
    claim_refusal(h.block(&[], vec![h.attest(2, 0xA2, Some(h.binding(2, weekly_seed(2), WEIGHTED)), Some(1)).0]), "no counted vote");
    claim_refusal(h.block(&[], vec![h.attest(2, 0xA2, None, None).0]), "name the bond's finality voting key");
    claim_refusal(h.block(&[], vec![h.attest(2, 0xA2, Some(h.binding(2, weekly_seed(0), WEIGHTED)), None).0]), "already backs a claim");
    let stale = h.binding(2, weekly_seed(1), WEIGHTED - 1);
    claim_refusal(h.block(&[], vec![h.attest(2, 0xA2, Some(stale), Some(1)).0]), "does not verify");
    let mut other = h.binding(2, weekly_seed(1), WEIGHTED);
    other.signature = h.binding(2, weekly_seed(2), WEIGHTED).signature;
    claim_refusal(h.block(&[], vec![h.attest(2, 0xA2, Some(other), Some(1)).0]), "does not verify");

    // A registration never names a key.
    let ctx4 = h.l.week_registration_context(4).unwrap();
    let (leaf_index, siblings) = h.note_path(&h.bonds[2].commitment(&NET), ctx4.epoch * L);
    let reg = attest_with_voter(&NET, &h.bonds[2], leaf_index, siblings, &ctx4, 0x93, z0_stake::week_key_duty_id(4), None, None, Some(h.binding(2, weekly_seed(2), ctx4.epoch)), None).0;
    claim_refusal(h.block(&[], vec![reg]), "not accepted here");

    // Bond 3 voted one period with a per-period key: one twenty-fourth.
    let before = h.l.tip_id();
    let (tx, st) = h.attest(3, 0xA3, Some(h.binding(3, period_seed(3), WEIGHTED)), Some(share(1)));
    h.block(&[], vec![tx]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, share(1));
    assert!(h.l.key_claimed(WEIGHTED, &kid(period_seed(3))));

    // Bond 0's key votes on in epoch 22; a reorganisation below that vote and bond 3's claim
    // takes both back, and the claim is accepted again on the new branch.
    h.vote_in_period(P + PERIODS, &[weekly_seed(0)]);
    assert_eq!(h.l.voted_periods(WEIGHTED, &kid(weekly_seed(0))), 1);
    let tip = h.tip();
    let mut parent = before;
    for tag in [0xC1, 0xC2, 0xC3] {
        parent = h.block_on(parent, tag);
    }
    h.l.reorganize_to(parent).unwrap();
    assert_eq!(h.tip(), tip + 1, "the longer branch is the chain");
    assert_eq!(h.l.voted_periods(WEIGHTED, &kid(weekly_seed(0))), 0);
    assert!(!h.l.key_claimed(WEIGHTED, &kid(period_seed(3))));
    assert_eq!(h.l.voted_periods(WEIGHTED - 1, &kid(weekly_seed(0))), PERIODS, "the votes of epoch 21 are deeper");
    // the new branch carries no notes: the leaf bookkeeping of the old one holds
    h.counts.truncate(tip as usize);
    h.counts.resize(h.tip() as usize + 1, *h.counts.last().unwrap());
    let (tx, st) = h.attest(3, 0xA3, Some(h.binding(3, period_seed(3), WEIGHTED)), Some(share(1)));
    h.block(&[], vec![tx]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, share(1));
}

/// A claim names a key registered for a bond of its own denomination: the key of a larger
/// bond does not back the claim of a smaller one, nor the other way round.
#[test]
fn a_claim_names_a_key_of_its_own_denomination() {
    let large = 10 * D1000;
    let mut h = H::with([D1000, D1000, D1000, large]);
    h.register(&[0, 3], &[]);
    h.vote_in_period(P, &[weekly_seed(0), weekly_seed(3)]);
    h.mine_to(WEIGHTED * L + 60 - 1);
    let ctx = h.l.attestation_context().unwrap();
    assert_eq!((ctx.epoch, ctx.eligible_weight.atomic()), (WEIGHTED, 3 * D1000 + large));
    let share = |d: u64| claim_share(Amount::from_atomic(d), ctx.reward_budget, ctx.eligible_weight, 1, PERIODS).unwrap().atomic();
    assert!(share(D1000) > 0 && share(D1000) < share(large));

    let words = "of this denomination";
    claim_refusal(h.block(&[], vec![h.attest(0, 0xA0, Some(h.binding(0, weekly_seed(3), WEIGHTED)), Some(share(D1000))).0]), words);
    claim_refusal(h.block(&[], vec![h.attest(3, 0xA3, Some(h.binding(3, weekly_seed(0), WEIGHTED)), Some(share(D1000))).0]), words);
    for (i, d) in [(0, D1000), (3, large)] {
        let (tx, st) = h.attest(i, 0xA0 + i as u8, Some(h.binding(i, weekly_seed(i), WEIGHTED)), Some(share(d)));
        h.block(&[], vec![tx]).unwrap();
        assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, share(d));
    }
}

/// A key two bonds registered counts for each of them by the place it voted at: its votes
/// for the larger bond back no claim of the smaller one.
#[test]
fn a_key_of_two_bonds_counts_by_the_place_it_voted_at() {
    let large = 10 * D1000;
    let mut h = H::with([D1000, D1000, D1000, large]);
    let shared = weekly_seed(0);
    let ctx = h.l.week_registration_context(3).expect("epoch 14 is on the chain");
    let tx = h.with_duty(0, &ctx, shared, z0_stake::week_key_duty_id(3)).0;
    h.block(&[], vec![tx]).unwrap();
    h.mine_to(28_860 - 1);
    let ctx = h.l.attestation_context().unwrap();
    let tx = h.with_duty(3, &ctx, shared, z0_stake::session_key_duty_id(P)).0;
    h.block(&[], vec![tx]).unwrap();
    h.mine_to(WEEKLY - 1);

    let t = P * (K / 10) + 2;
    h.mine_to(t * 10);
    let link = h.link(ROOT, t);
    let places: Vec<_> = h.l.vote_keys(P).into_iter().filter(|k| k.public_key == key(shared).public_key()).collect();
    assert_eq!(places.len(), 2, "the key is listed for both bonds");
    let place = places.iter().find(|k| k.denomination == large).unwrap();
    let batch = VoteBatch { link, entries: vec![(place.index, key(shared).sign(&NET.chain, &link).unwrap())] };
    h.block(&[], vec![batch.to_tx()]).unwrap();
    let id = kid(shared);
    assert_eq!((h.l.voted_periods_for(WEIGHTED - 1, &id, large), h.l.voted_periods_for(WEIGHTED - 1, &id, D1000)), (1, 0));
    assert_eq!(h.l.voted_periods(WEIGHTED - 1, &id), 1);

    h.mine_to(WEIGHTED * L + 60 - 1);
    let ctx = h.l.attestation_context().unwrap();
    let share = |d: u64| claim_share(Amount::from_atomic(d), ctx.reward_budget, ctx.eligible_weight, 1, PERIODS).unwrap().atomic();
    claim_refusal(h.block(&[], vec![h.attest(0, 0xA0, Some(h.binding(0, shared, WEIGHTED)), Some(share(D1000))).0]), "of this denomination");
    let (tx, st) = h.attest(3, 0xA3, Some(h.binding(3, shared, WEIGHTED)), Some(share(large)));
    h.block(&[], vec![tx]).unwrap();
    assert_eq!(h.l.vote(&st.vote_nullifier).unwrap().claim_amount, share(large));
}
