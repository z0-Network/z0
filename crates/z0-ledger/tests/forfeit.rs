//! Bond forfeiture for finality offences and the stake floor that starts checkpoints, on a chain
//! with open-ended bonds (note version 3) and the dev-native stake verifier (revealed P1
//! witnesses). With `FinalityParams::bond_forfeit` registrations name their bond; without it
//! a double attestation only removes the bond from staking.
//!
//! Dev epoch L = 1440, K = 60, N = 10. Epoch e registers the key periods 24e + 2 ..= 24e + 25;
//! period 24e + 25 starts at (e + 1) * L + 60 and its registrations may land anywhere in the
//! attestation window of epoch e.

mod stake_fixtures;

use stake_fixtures::*;
use z0_core::STAKING_EPOCH_BLOCKS as L;
use z0_ledger::finality::{key_id, FinalityParams, VoteBatch, VoteEvidence, VoteLink, VoteReject, VoteSigner, SIG_SUITE_ML_DSA_87};
use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::stake::stake_leaf;
use z0_ledger::{
    Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, NativeStakeVerifierFor, PaymentProofVerifier, StakeParams, StakeReject,
    StakeTx,
};
use z0_relation::{Digest64, OriginKindClaim, OriginRecord, TransportContext, TAGGED_NOTE_VERSION};
use z0_stake::{AttestationStatement, TransportAttestationContext};
use zeroize::Zeroizing;

const NET: Net = Net { chain: [0x35; 32], protocol: 1, tag: [0x46; 32] };
const DEPTH: u64 = 60;
const K: u64 = 60;
const A: u64 = 10 * L;
const ROOT: u64 = A / 10;
const P0: u64 = A / K;

fn params() -> ChainParams {
    ChainParams { chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag, anchor_window: 720, payment_window: 240 }
}

fn forfeit(activation: u64) -> FinalityParams {
    FinalityParams { bond_forfeit: true, ..FinalityParams::dev(activation) }
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

struct Leaf {
    commitment: Digest64,
    height: u64,
    reward: bool,
}

struct H {
    l: Ledger,
    leaves: Vec<Leaf>,
    counts: Vec<usize>,
    coins: Vec<Coin>,
}

impl H {
    /// Coins of 1k for `n` bonds at height 1, the first `early` of them bonded at 10081
    /// (epoch 7, active from 9).
    fn new(f: FinalityParams, n: usize, early: usize) -> (Self, Vec<Bond>) {
        use_note_version_3();
        let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
        l.set_note_version(TAGGED_NOTE_VERSION).unwrap();
        l.set_stake_verifier(Box::new(NativeStakeVerifierFor(StakeParams::DEV.with_note_version(TAGGED_NOTE_VERSION)))).unwrap();
        l.set_finality(f).unwrap();
        l.set_finality_depth(Some(DEPTH)).unwrap();
        let coins: Vec<Coin> = (0..n).map(|i| Coin::new(NET.chain, 0x20 + i as u8, D1000 + FEE)).collect();
        let mut h = H { l, leaves: vec![], counts: vec![0], coins: vec![] };
        h.block(&coins.iter().collect::<Vec<_>>(), vec![]).unwrap();
        h.coins = coins;
        h.mine_to(10_080);
        let bonds: Vec<Bond> = (0..early).map(|i| bond(i, 7)).collect();
        let txs = bonds.iter().enumerate().map(|(i, b)| h.create(b, i)).collect();
        h.block(&[], txs).unwrap();
        (h, bonds)
    }

    fn tip(&self) -> u64 {
        self.l.tip_height()
    }

    fn block(&mut self, coins: &[&Coin], stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
        let height = self.tip() + 1;
        let body = BlockBody {
            header_commitment: header(height),
            reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
            payments: vec![],
            reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
            aggregate: None,
        };
        let parent = self.l.tip_id();
        let (id, how) = self.l.accept_block_full(parent, body, stake.clone())?;
        assert_eq!(how, Accepted::Connected);
        for c in coins {
            self.leaves.push(Leaf { commitment: c.commitment(NET.chain, NET.protocol), height, reward: true });
        }
        for tx in &stake {
            if let Some((commitment, reward, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push(Leaf { commitment, height, reward });
            }
        }
        self.counts.push(self.leaves.len());
        if height > DEPTH {
            self.l.finalize(height - DEPTH).unwrap();
        }
        Ok(id)
    }

    fn mine_to(&mut self, height: u64) {
        while self.tip() < height {
            self.block(&[], vec![]).unwrap();
        }
    }

    fn index(&self, c: &Digest64) -> usize {
        self.leaves.iter().position(|l| l.commitment == *c).expect("leaf")
    }

    fn note_path(&self, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
        let count = self.counts[anchor_height as usize];
        let commitments: Vec<Digest64> = self.leaves[..count].iter().map(|l| l.commitment).collect();
        let index = self.index(c);
        (index as u64, note_path(&NET.chain, &commitments, index).unwrap().1)
    }

    fn anchor_height(&self, r: u64) -> u64 {
        self.l.branch_final_height(self.l.tip_height()).min(r)
    }

    /// Bond `b` from coin `i`, proven at the tip.
    fn create(&self, b: &Bond, i: usize) -> StakeTx {
        let r = self.tip();
        let a = self.anchor_height(r);
        let coin = &self.coins[i];
        let c = coin.commitment(NET.chain, NET.protocol);
        let (leaf_index, siblings) = self.note_path(&c, a);
        let (count, _) = self.l.origin_snapshot_at(r).unwrap();
        let records: Vec<Digest64> = self.leaves[..count as usize]
            .iter()
            .map(|l| {
                let kind = if l.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
                OriginRecord::new(NET.chain, l.commitment, TAGGED_NOTE_VERSION, NET.protocol, NET.tag, l.height, kind).commitment()
            })
            .collect();
        let index = self.index(&c);
        let (_, origin_siblings) = origin_path(&NET.chain, &records, index).unwrap();
        let context = self.l.bond_create_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        let input = Input { coin, leaf_index, siblings, origin_height: self.leaves[index].height, origin_index: index as u64, origin_siblings };
        bond_create(&NET, b, &[input], &context, FEE)
    }

    fn unbond(&self, b: &Bond) -> StakeTx {
        let r = self.tip();
        let a = self.anchor_height(r);
        let (leaf_index, siblings) = self.note_path(&b.commitment(&NET), a);
        let context = self.l.unbond_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        unbond(&NET, b, leaf_index, siblings, &context)
    }

    fn exit(&self, b: &Bond) -> StakeTx {
        let r = self.tip();
        let a = self.anchor_height(r);
        let (leaf_index, siblings) = self.note_path(&b.commitment(&NET), a);
        let context = self.l.bond_exit_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        bond_exit(&NET, b, leaf_index, siblings, &context, FEE).0
    }

    /// Mine to the attestation window of epoch `e` and return its context.
    fn to_window(&mut self, e: u64) -> TransportAttestationContext {
        self.mine_to(e * L + 59);
        self.l.attestation_context().unwrap()
    }

    fn register(&self, b: &Bond, ctx: &TransportAttestationContext, fresh: u8, period: u64) -> (StakeTx, AttestationStatement) {
        let (leaf_index, siblings) = self.note_path(&b.commitment(&NET), ctx.epoch * L);
        register_bond(&NET, b, leaf_index, siblings, ctx, fresh, period)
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
}

fn header(height: u64) -> [u8; 64] {
    let mut h = [0xAB; 64];
    h[..8].copy_from_slice(&height.to_be_bytes());
    h
}

fn bond(i: usize, creation_epoch: u64) -> Bond {
    Bond { seed: 0x40 + 0x10 * i as u8, denomination: D1000, creation_epoch, term: 0 }
}

/// Session key seed of bond `i` for registration epoch `e`.
fn fresh(i: usize, e: u64) -> u8 {
    0x80 + 0x10 * i as u8 + (e % 16) as u8
}

fn signer(seed: u8) -> VoteSigner {
    VoteSigner::from_seed(&Zeroizing::new([seed; 32]))
}

/// Votes of `voters` = (key index, session key seed).
fn batch(link: &VoteLink, voters: &[(u32, u8)]) -> StakeTx {
    let mut entries: Vec<(u32, Vec<u8>)> = voters.iter().map(|(i, s)| (*i, signer(*s).sign(&NET.chain, link).unwrap())).collect();
    entries.sort_by_key(|e| e.0);
    VoteBatch { link: *link, entries }.to_tx()
}

fn evidence(seed: u8, a: &VoteLink, b: &VoteLink, reg: &(StakeTx, AttestationStatement), proof: bool) -> StakeTx {
    let k = signer(seed);
    let ev = VoteEvidence { first: (*a, k.sign(&NET.chain, a).unwrap()), second: (*b, k.sign(&NET.chain, b).unwrap()), registration: reg.0.statement.clone(), second_registration: None };
    ev.to_tx(if proof { reg.0.proof.clone() } else { vec![] })
}

fn vote_error(r: Result<BlockId, LedgerError>) -> VoteReject {
    match r {
        Err(LedgerError::Stake { reason: StakeReject::Vote(v), .. }) => v,
        other => panic!("expected a vote refusal, got {other:?}"),
    }
}

fn stake_error(r: Result<BlockId, LedgerError>) -> StakeReject {
    match r {
        Err(LedgerError::Stake { reason, .. }) => reason,
        other => panic!("expected a stake refusal, got {other:?}"),
    }
}

/// Register `bonds` for P0 in epoch 9 and mine to A + 30. Returns the registrations.
fn registered(h: &mut H, bonds: &[Bond]) -> Vec<(StakeTx, AttestationStatement)> {
    let ctx = h.to_window(9);
    let regs: Vec<_> = bonds.iter().enumerate().map(|(i, b)| h.register(b, &ctx, fresh(i, 9), P0)).collect();
    h.block(&[], regs.iter().map(|r| r.0.clone()).collect()).unwrap();
    h.mine_to(A + 30);
    regs
}

/// Voting, staying offline and leaving are never punished: three keys justify and finalize,
/// the fourth bond never registers, and both an active voter and the offline bond unbond and
/// exit on time.
#[test]
fn honest_stakers_are_never_slashed() {
    let (mut h, bonds) = H::new(forfeit(A), 4, 4);
    let regs = registered(&mut h, &bonds[..3]);
    assert!(regs.iter().zip(&bonds).all(|(r, b)| r.1.checkpoint_id == b.exit_tag(&NET)), "a registration names its bond");
    let keys: Vec<(u32, u8)> = (0..3).map(|i| (i as u32, fresh(i, 9))).collect();
    h.block(&[], vec![batch(&h.link(ROOT, ROOT + 1), &keys)]).unwrap();
    h.block(&[], vec![batch(&h.link(ROOT + 1, ROOT + 2), &keys)]).unwrap();
    h.block(&[], vec![batch(&h.link(ROOT + 2, ROOT + 3), &keys)]).unwrap();
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT + 3), Some(ROOT + 2)));
    assert!(h.l.slashes().is_empty() && h.l.ejected_keys().is_empty());
    // Bond 0 voted, bond 3 never did: both leave normally.
    h.mine_to(11 * L + 100);
    h.block(&[], vec![h.unbond(&bonds[0]), h.unbond(&bonds[3])]).unwrap();
    assert_eq!(h.l.eligible_weight(12), 2 * D1000);
    h.mine_to(19 * L - 1);
    h.block(&[], vec![h.exit(&bonds[0]), h.exit(&bonds[3])]).unwrap();
    assert!(h.l.is_exited(&bonds[0].exit_tag(&NET)) && h.l.is_exited(&bonds[3].exit_tag(&NET)));
    assert!(h.l.slashes().is_empty());
}

/// A double vote and a surround vote each forfeit their bond: the key is ejected, the exit tag
/// is slashed (no unbond, exit, attestation or registration ever again) and the weight leaves
/// W_elig from the next epoch. Replayed evidence changes nothing.
#[test]
fn double_and_surround_votes_forfeit_the_bond() {
    let (mut h, bonds) = H::new(forfeit(A), 4, 4);
    let regs = registered(&mut h, &bonds);
    let k = |i: usize| (i as u32, fresh(i, 9));
    let l01 = h.link(ROOT, ROOT + 1);
    let l02 = h.link(ROOT, ROOT + 2);
    let l12 = h.link(ROOT + 1, ROOT + 2);
    let l03 = h.link(ROOT, ROOT + 3);
    h.block(&[], vec![batch(&l01, &[k(1), k(2), k(3)])]).unwrap();
    h.block(&[], vec![batch(&l02, &[k(0)]), batch(&l12, &[k(1), k(2), k(3)])]).unwrap();
    assert_eq!(h.l.justified_slot(), Some(ROOT + 2));

    // Double: key 0 also signs 1441 -> 1442 of another branch.
    let other = VoteLink { target_id: [0xEE; 64], ..l12 };
    let double = evidence(fresh(0, 9), &l02, &other, &regs[0], false);
    assert_eq!(h.l.eligible_weight(11), 4 * D1000);
    h.block(&[], vec![double.clone()]).unwrap();
    let t0 = bonds[0].exit_tag(&NET);
    assert!(h.l.is_ejected(&key_id(&regs[0].1.session_public_key)) && h.l.is_slashed(&t0));
    assert_eq!((h.l.eligible_weight(10), h.l.eligible_weight(11), h.l.eligible_weight(500)), (4 * D1000, 3 * D1000, 3 * D1000));
    assert_eq!((h.l.eligible_bonds(10), h.l.eligible_bonds(11)), (4, 3));
    assert!(h.l.ended_tags(11).contains(&t0) && !h.l.ended_tags(10).contains(&t0));

    // Surround: key 1 signs root -> 1443 around its 1441 -> 1442.
    let surround = evidence(fresh(1, 9), &l03, &l12, &regs[1], false);
    h.block(&[], vec![surround.clone()]).unwrap();
    assert!(h.l.is_slashed(&bonds[1].exit_tag(&NET)));
    assert_eq!(h.l.eligible_weight(11), 2 * D1000);

    // Replays: refused, nothing slashed twice.
    assert_eq!(vote_error(h.block(&[], vec![double])), VoteReject::AlreadyEjected);
    assert_eq!(vote_error(h.block(&[], vec![surround])), VoteReject::AlreadyEjected);
    assert_eq!((h.l.slashes().len(), h.l.eligible_weight(11)), (2, 2 * D1000));

    // The forfeited bond can do nothing any more.
    assert_eq!(h.l.precheck_stake_tx(&h.unbond(&bonds[0])), Err(StakeReject::ExitTagSlashed));
    assert_eq!(h.l.precheck_stake_tx(&h.exit(&bonds[0])), Err(StakeReject::ExitTagSlashed));
    let ctx = h.to_window(11);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 11 * L);
    let att = attest_open(&NET, &bonds[0], li, sibs, &ctx, 0xF0, &[]).0;
    assert_eq!(h.l.precheck_stake_tx(&att), Err(StakeReject::BondEnded));
    let q = 24 * 11 + 25;
    assert_eq!(h.l.precheck_stake_tx(&h.register(&bonds[0], &ctx, 0xF1, q).0), Err(StakeReject::ExitTagSlashed));
    // The honest bonds still register.
    let ok = h.register(&bonds[2], &ctx, 0xF2, q).0;
    h.block(&[], vec![ok]).unwrap();
}

/// The evidence window covers the unbonding wait: evidence lands before the exit opens and
/// forfeits a bond that already asked to leave. Evidence after the exit ejects the key and
/// takes nothing; evidence past the window is refused.
#[test]
fn evidence_against_leaving_and_exited_bonds() {
    let (mut h, bonds) = H::new(forfeit(A), 3, 3);
    let ctx = h.to_window(9);
    let regs: Vec<_> = bonds.iter().enumerate().map(|(i, b)| h.register(b, &ctx, fresh(i, 9), P0)).collect();
    h.block(&[], regs.iter().map(|r| r.0.clone()).collect()).unwrap();
    // Bonds 0 and 1 request in epoch 9, after registering: their exits open at 17.
    h.mine_to(9 * L + 200);
    h.block(&[], vec![h.unbond(&bonds[0]), h.unbond(&bonds[1])]).unwrap();
    h.mine_to(A + 30);
    let (l01, l02) = (h.link(ROOT, ROOT + 1), h.link(ROOT, ROOT + 2));
    let x01 = VoteLink { target_id: [0xEE; 64], ..l01 };
    let x02 = VoteLink { target_id: [0xED; 64], ..l02 };

    // Bond 1 is caught in its unlock wait (epoch 16, the last before its exit): forfeited.
    h.mine_to(16 * L);
    h.block(&[], vec![evidence(fresh(1, 9), &l01, &x01, &regs[1], true)]).unwrap();
    assert!(h.l.is_slashed(&bonds[1].exit_tag(&NET)));
    let s = h.l.slashes().iter().find(|s| s.exit_tag == bonds[1].exit_tag(&NET)).unwrap().clone();
    assert!(s.weight_from >= s.weight_until, "it already left W_elig at its leave epoch");

    // Bond 0 exits first; evidence after that ejects the key and takes nothing.
    h.mine_to(17 * L - 1);
    assert_eq!(stake_error(h.block(&[], vec![h.exit(&bonds[1])])), StakeReject::ExitTagSlashed);
    h.block(&[], vec![h.exit(&bonds[0])]).unwrap();
    h.block(&[], vec![evidence(fresh(0, 9), &l01, &x01, &regs[0], true)]).unwrap();
    assert!(h.l.is_ejected(&key_id(&regs[0].1.session_public_key)));
    assert!(!h.l.is_slashed(&bonds[0].exit_tag(&NET)) && h.l.is_exited(&bonds[0].exit_tag(&NET)));

    // Past epoch 10 + 7 the offence of period P0 can no longer be proven.
    h.mine_to(18 * L);
    assert_eq!(vote_error(h.block(&[], vec![evidence(fresh(2, 9), &l02, &x02, &regs[2], true)])), VoteReject::EvidenceExpired);
    assert!(!h.l.is_slashed(&bonds[2].exit_tag(&NET)));
}

/// Nobody can make a key speak for someone else's bond: a registration naming another bond's
/// tag has no valid proof, an unpinned registration is refused, and evidence built on a
/// registration that does not pin its checkpoint id convicts nothing.
#[test]
fn a_registration_cannot_frame_another_bond() {
    let (mut h, bonds) = H::new(forfeit(A), 2, 2);
    let ctx = h.to_window(9);
    let (li, sibs) = h.note_path(&bonds[1].commitment(&NET), 9 * L);
    let lie = register_bond_as(&NET, &bonds[1], li, sibs.clone(), &ctx, 0x90, P0, bonds[0].exit_tag(&NET));
    assert!(h.l.precheck_stake_tx(&lie.0).is_err());
    let plain = attest_duty_ended(&NET, &bonds[1], li, sibs, &ctx, 0x91, z0_stake::session_key_duty_id(P0), Some(&[]));
    assert_eq!(h.l.precheck_stake_tx(&plain.0), Err(StakeReject::WrongCheckpoint));
    h.mine_to(A + 30);
    let l01 = h.link(ROOT, ROOT + 1);
    let x01 = VoteLink { target_id: [0xEE; 64], ..l01 };
    assert_eq!(vote_error(h.block(&[], vec![evidence(0x91, &l01, &x01, &plain, true)])), VoteReject::BadRegistration);
    assert!(h.l.slashes().is_empty());
}

/// Evidence pairing two keys: `a` signed with session key seed `a.1` (registration `ra`), `b`
/// with `b.1` (registration `rb`), the proofs carried or not.
fn pair(a: (&VoteLink, u8), b: (&VoteLink, u8), ra: &(StakeTx, AttestationStatement), rb: &(StakeTx, AttestationStatement), proofs: bool) -> StakeTx {
    let ev = VoteEvidence {
        first: (*a.0, signer(a.1).sign(&NET.chain, a.0).unwrap()),
        second: (*b.0, signer(b.1).sign(&NET.chain, b.0).unwrap()),
        registration: ra.0.statement.clone(),
        second_registration: Some(rb.0.statement.clone()),
    };
    ev.to_tx(if proofs { VoteEvidence::pair_proof(&ra.0.proof, &rb.0.proof) } else { vec![] })
}

/// A surround across a key-period boundary: the outer link is signed with the bond's key of the
/// later period, the inner one with its key of the earlier period. The votes alone show nothing
/// (two keys), but both registrations name the bond: evidence pairing them ejects both keys and
/// every later key of the bond, and forfeits it. Pairs of two bonds, or links that do not
/// surround, prove nothing.
#[test]
fn a_surround_across_key_periods_is_proven_by_the_named_bond() {
    let (mut h, bonds) = H::new(forfeit(A), 4, 4);
    let ctx = h.to_window(9);
    let reg240: Vec<_> = bonds.iter().enumerate().map(|(i, b)| h.register(b, &ctx, fresh(i, 9), P0)).collect();
    let reg241: Vec<_> = bonds.iter().enumerate().map(|(i, b)| h.register(b, &ctx, 0xC0 + i as u8, P0 + 1)).collect();
    h.block(&[], reg240.iter().chain(&reg241).map(|r| r.0.clone()).collect()).unwrap();
    h.mine_to(A + 20);
    let k = |i: usize| (i as u32, fresh(i, 9));
    let (l01, l12) = (h.link(ROOT, ROOT + 1), h.link(ROOT + 1, ROOT + 2));
    h.block(&[], vec![batch(&l01, &[k(1), k(2), k(3)])]).unwrap();
    h.block(&[], vec![batch(&l12, &[k(0), k(1), k(2), k(3)])]).unwrap();
    assert_eq!(h.l.final_slot(), Some(ROOT + 1));
    let ctx10 = h.to_window(10);
    let reg242: Vec<_> = (0..2).map(|i| h.register(&bonds[i], &ctx10, 0xD0 + i as u8, P0 + 2)).collect();
    h.block(&[], reg242.iter().map(|r| r.0.clone()).collect()).unwrap();

    // Bond 0's period-241 key votes root -> 1446 around its own 1441 -> 1442 of period 240.
    let outer = h.link(ROOT, ROOT + 6);
    assert_eq!((outer.period, l12.period), (P0 + 1, P0));
    h.block(&[], vec![batch(&outer, &[(0, 0xC0)])]).unwrap();
    assert_eq!(h.l.link_tally(ROOT, ROOT + 6).count, 1, "two keys: the votes alone show nothing");

    let id = |r: &(StakeTx, AttestationStatement)| key_id(&r.1.session_public_key);
    let not_around = h.link(ROOT + 2, ROOT + 6);
    let refused = [
        pair((&outer, 0xC0), (&l12, fresh(1, 9)), &reg241[0], &reg240[1], false),
        pair((&not_around, 0xC0), (&l12, fresh(0, 9)), &reg241[0], &reg240[0], false),
        pair((&outer, 0xC0), (&l01, fresh(1, 9)), &reg241[0], &reg240[1], false),
    ];
    for tx in refused {
        assert_eq!(vote_error(h.block(&[], vec![tx])), VoteReject::NotAnOffence);
    }
    assert!(h.l.ejected_keys().is_empty() && h.l.slashes().is_empty());

    let caught = pair((&outer, 0xC0), (&l12, fresh(0, 9)), &reg241[0], &reg240[0], false);
    h.block(&[], vec![caught.clone()]).unwrap();
    for r in [&reg240[0], &reg241[0], &reg242[0]] {
        assert!(h.l.is_ejected(&id(r)), "the bond's keys from period 240 on");
    }
    assert!(!h.l.is_ejected(&id(&reg242[1])) && !h.l.is_ejected(&id(&reg240[1])));
    assert!(h.l.is_slashed(&bonds[0].exit_tag(&NET)));
    assert_eq!(vote_error(h.block(&[], vec![caught])), VoteReject::AlreadyEjected);

    // Bond 1 does the same off chain; the evidence carries both registration proofs.
    h.mine_to(A + 70);
    let outer1 = h.link(ROOT, ROOT + 7);
    let both = pair((&l12, fresh(1, 9)), (&outer1, 0xC1), &reg240[1], &reg241[1], true);
    h.block(&[], vec![both]).unwrap();
    assert!(h.l.is_slashed(&bonds[1].exit_tag(&NET)) && h.l.is_ejected(&id(&reg242[1])));
    assert_eq!(h.l.slashes().len(), 2);
}

/// Without bond forfeiture registrations do not name their bond: two keys cannot be tied to
/// one voter, so a pair of them proves nothing (the voter's own journal refuses such a pair).
#[test]
fn unnamed_registrations_cannot_be_paired() {
    let (mut h, bonds) = H::new(FinalityParams::dev(A), 3, 3);
    let ctx = h.to_window(9);
    let ended = h.l.ended_tags(9);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 9 * L);
    let reg = |fresh: u8, q: u64| attest_duty_ended(&NET, &bonds[0], li, sibs.clone(), &ctx, fresh, z0_stake::session_key_duty_id(q), Some(&ended));
    let (r240, r241) = (reg(0x90, P0), reg(0x91, P0 + 1));
    h.block(&[], vec![r240.0.clone(), r241.0.clone()]).unwrap();
    h.mine_to(A + 70);
    let (inner, outer) = (h.link(ROOT + 1, ROOT + 2), h.link(ROOT, ROOT + 6));
    assert_eq!(vote_error(h.block(&[], vec![pair((&outer, 0x91), (&inner, 0x90), &r241, &r240, false)])), VoteReject::NotAnOffence);
    assert_eq!(vote_error(h.block(&[], vec![pair((&outer, 0x91), (&inner, 0x90), &r241, &r240, true)])), VoteReject::NotAnOffence);
    assert!(h.l.ejected_keys().is_empty());
}

/// Without `bond_forfeit` (main, test and dev) vote evidence never names a bond and never
/// takes coins: a registration that names its bond is refused, a double vote ejects the one
/// key that signed it, and the bond keeps its other keys, its weight and its exit.
#[test]
fn without_forfeiture_vote_evidence_takes_no_bond() {
    let (mut h, bonds) = H::new(FinalityParams::dev(A), 3, 3);
    assert!(!h.l.finality_params().unwrap().bond_forfeit);
    let ctx = h.to_window(9);
    let named = h.register(&bonds[1], &ctx, 0xA1, P0);
    assert_eq!(h.l.precheck_stake_tx(&named.0), Err(StakeReject::WrongCheckpoint));
    let ended = h.l.ended_tags(9);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 9 * L);
    let reg = |fresh: u8, q: u64| attest_duty_ended(&NET, &bonds[0], li, sibs.clone(), &ctx, fresh, z0_stake::session_key_duty_id(q), Some(&ended));
    let (r240, r241) = (reg(0x90, P0), reg(0x91, P0 + 1));
    h.block(&[], vec![r240.0.clone(), r241.0.clone()]).unwrap();
    h.mine_to(A + 30);
    let l12 = h.link(ROOT + 1, ROOT + 2);
    let x12 = VoteLink { target_id: [0xEE; 64], ..l12 };
    h.block(&[], vec![evidence(0x90, &l12, &x12, &r240, false)]).unwrap();
    let tag = bonds[0].exit_tag(&NET);
    assert!(h.l.is_ejected(&key_id(&r240.1.session_public_key)));
    assert!(!h.l.is_ejected(&key_id(&r241.1.session_public_key)), "no bond named: its next key stays");
    assert!(h.l.slashes().is_empty() && !h.l.is_slashed(&tag) && !h.l.is_forfeited(&tag));
    assert_eq!(h.l.eligible_weight(11), 3 * D1000);
    h.block(&[], vec![h.unbond(&bonds[0])]).unwrap();
    h.mine_to(18 * L - 1);
    h.block(&[], vec![h.exit(&bonds[0])]).unwrap();
    assert!(h.l.is_exited(&tag), "it exits with its coins");
}

/// Without bond forfeiture a double attestation removes the bond from staking and nothing more:
/// its session keys are ejected, it neither attests nor registers again, and its weight leaves
/// W_elig from the next epoch, once (its unbond request does not subtract it twice). It unbonds
/// and exits as usual, and the wallet bonds again with a fresh secret.
#[test]
fn a_double_attestation_without_forfeiture_returns_the_coins() {
    let (mut h, bonds) = H::new(FinalityParams::dev(A), 4, 3);
    assert!(!h.l.finality_params().unwrap().bond_forfeit);
    let ctx = h.to_window(9);
    let ended = h.l.ended_tags(9);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 9 * L);
    let reg = attest_duty_ended(&NET, &bonds[0], li, sibs.clone(), &ctx, 0x90, z0_stake::session_key_duty_id(P0), Some(&ended));
    let att = attest_open(&NET, &bonds[0], li, sibs.clone(), &ctx, 0x91, &ended).0;
    h.block(&[], vec![reg.0.clone(), att.clone()]).unwrap();
    let fork = TransportAttestationContext { checkpoint_id: [0xEE; 64], ..ctx.clone() };
    let att_fork = attest_open(&NET, &bonds[0], li, sibs, &fork, 0x92, &ended).0;
    let double = stake_fixtures::evidence(&att, &att_fork);
    h.block(&[], vec![double.clone()]).unwrap();
    let t0 = bonds[0].exit_tag(&NET);
    assert!(h.l.is_slashed(&t0) && !h.l.is_forfeited(&t0));
    assert!(h.l.is_ejected(&key_id(&reg.1.session_public_key)), "the session key it registered ahead");
    assert_eq!(stake_error(h.block(&[], vec![double])), StakeReject::AlreadySlashed);
    assert_eq!((h.l.eligible_weight(9), h.l.eligible_weight(10), h.l.eligible_bonds(10)), (3 * D1000, 2 * D1000, 2));

    // It no longer attests or registers.
    let ctx10 = h.to_window(10);
    let ended = h.l.ended_tags(10);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 10 * L);
    let att10 = attest_open(&NET, &bonds[0], li, sibs.clone(), &ctx10, 0x93, &ended).0;
    assert_eq!(h.l.precheck_stake_tx(&att10), Err(StakeReject::VoteNullifierSlashed));
    let reg10 = attest_duty_ended(&NET, &bonds[0], li, sibs, &ctx10, 0x94, z0_stake::session_key_duty_id(24 * 10 + 25), Some(&ended)).0;
    assert_eq!(h.l.precheck_stake_tx(&reg10), Err(StakeReject::VoteNullifierSlashed));

    // It unbonds in epoch 10 and exits at 18 with its coins.
    h.block(&[], vec![h.unbond(&bonds[0])]).unwrap();
    assert_eq!((h.l.eligible_weight(11), h.l.eligible_bonds(11), h.l.eligible_weight(500)), (2 * D1000, 2, 2 * D1000));
    h.mine_to(18 * L - 2);
    assert_eq!(stake_error(h.block(&[], vec![h.exit(&bonds[0])])), StakeReject::ExitTooEarly);
    h.mine_to(18 * L - 1);
    h.block(&[], vec![h.exit(&bonds[0])]).unwrap();
    assert!(h.l.is_exited(&t0));

    // The same wallet bonds again with a fresh secret, and the new bond attests.
    let again = bond(3, 18);
    h.block(&[], vec![h.create(&again, 3)]).unwrap();
    let ctx20 = h.to_window(20);
    let (li, sibs) = h.note_path(&again.commitment(&NET), 20 * L);
    let att20 = attest_open(&NET, &again, li, sibs, &ctx20, 0x95, &h.l.ended_tags(20)).0;
    h.block(&[], vec![att20]).unwrap();
    assert_eq!((h.l.eligible_weight(20), h.l.tally(20).count), (3 * D1000, 1));
}

/// With bond forfeiture the same double attestation keeps its old result: the bond can never
/// request or exit.
#[test]
fn a_double_attestation_with_forfeiture_takes_the_bond() {
    let (mut h, bonds) = H::new(forfeit(A), 3, 3);
    let ctx = h.to_window(9);
    let ended = h.l.ended_tags(9);
    let (li, sibs) = h.note_path(&bonds[0].commitment(&NET), 9 * L);
    let att = attest_open(&NET, &bonds[0], li, sibs.clone(), &ctx, 0x91, &ended).0;
    h.block(&[], vec![att.clone()]).unwrap();
    let fork = TransportAttestationContext { checkpoint_id: [0xEE; 64], ..ctx.clone() };
    let att_fork = attest_open(&NET, &bonds[0], li, sibs, &fork, 0x92, &ended).0;
    h.block(&[], vec![stake_fixtures::evidence(&att, &att_fork)]).unwrap();
    let t0 = bonds[0].exit_tag(&NET);
    assert!(h.l.is_slashed(&t0) && h.l.is_forfeited(&t0));
    assert_eq!(h.l.eligible_weight(10), 2 * D1000);
    h.mine_to(10 * L + 100);
    assert_eq!(h.l.precheck_stake_tx(&h.unbond(&bonds[0])), Err(StakeReject::ExitTagSlashed));
    assert_eq!(h.l.precheck_stake_tx(&h.exit(&bonds[0])), Err(StakeReject::ExitTagSlashed));
}

/// Floor parameters with checkpoints from the first epoch boundary.
fn early(bonds: u64, num: u64, den: u64) -> FinalityParams {
    FinalityParams { stake_floor_bonds: bonds, stake_floor_numerator: num, stake_floor_denominator: den, ..forfeit(L) }
}

/// Register `bonds` (key index = position) in epoch `e` for its last period q = 24e + 25 and
/// return (q, the voters).
fn register_epoch(h: &mut H, bonds: &[(usize, &Bond)], e: u64) -> (u64, Vec<(u32, u8)>) {
    let q = 24 * e + 25;
    let ctx = h.to_window(e);
    let regs = bonds.iter().map(|(i, b)| h.register(b, &ctx, fresh(*i, e), q).0).collect();
    h.block(&[], regs).unwrap();
    (q, bonds.iter().enumerate().map(|(k, (i, _))| (k as u32, fresh(*i, e))).collect())
}

/// The first two slots of period q.
fn slots(q: u64) -> (u64, u64) {
    (q * K / 10 + 1, q * K / 10 + 2)
}

/// No start height: the rules are on from the first epoch boundary, nothing is justified while
/// no bond is active, and the first period whose registration epoch has the floor justifies and
/// finalizes. Until then no checkpoint is final.
#[test]
fn checkpoints_start_as_soon_as_the_stake_floor_is_met() {
    let (mut h, bonds) = H::new(early(3, 1, 2), 3, 3);
    let root = L / 10;
    assert!(h.l.finality_active() && h.l.justified_slot() == Some(root));
    assert!(!h.l.stake_floor_met(30) && !h.l.stake_floor_met(24 * 8 + 25), "no active bond before epoch 9");
    assert_eq!((h.l.final_slot(), h.l.finalized_height()), (None, h.tip() - DEPTH), "only the harness finalizes");
    let all: Vec<(usize, &Bond)> = bonds.iter().enumerate().collect();
    let (q, keys) = register_epoch(&mut h, &all, 9);
    assert!(h.l.stake_floor_met(q));
    let (t, u) = slots(q);
    h.mine_to(t * 10 + 1);
    h.block(&[], vec![batch(&h.link(root, t), &keys)]).unwrap();
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(t), None), "a long link justifies, it does not finalize");
    h.mine_to(u * 10 + 1);
    h.block(&[], vec![batch(&h.link(t, u), &keys)]).unwrap();
    assert_eq!(h.l.checkpoint_final_height(), Some(t * 10));
    assert_eq!(q * K, 10 * L + 60, "final within the first hour of epoch 10");
}

/// Below the floor the votes count and justify nothing, by bond count or by share of supply.
#[test]
fn stake_below_the_floor_justifies_nothing() {
    for (f, met) in [(early(4, 1, 2), false), (early(3, 4, 5), false), (early(3, 1, 2), true)] {
        let (mut h, bonds) = H::new(f, 4, 3);
        let all: Vec<(usize, &Bond)> = bonds.iter().enumerate().collect();
        let (q, keys) = register_epoch(&mut h, &all, 9);
        assert_eq!(h.l.stake_floor_met(q), met, "{f:?}");
        let (t, _) = slots(q);
        h.mine_to(t * 10 + 1);
        h.block(&[], vec![batch(&h.link(L / 10, t), &keys)]).unwrap();
        assert_eq!(h.l.link_tally(L / 10, t).weight, 3 * D1000);
        assert_eq!(h.l.justified_slot() == Some(t), met, "{f:?}");
    }
}

/// The floor is per key period: finality starts when a third bond is active, stops when one
/// leaves (no new final checkpoint, the last one stays final), and resumes from the last
/// justified checkpoint when a new bond joins.
#[test]
fn stake_rising_and_falling_around_the_floor() {
    let (mut h, bonds) = H::new(early(3, 0, 1), 4, 2);
    let root = L / 10;
    let (c, d) = (bond(2, 9), bond(3, 13));

    // Epoch 9: two bonds, below the floor. Bond C joins (active from 11).
    let (q9, keys) = register_epoch(&mut h, &[(0, &bonds[0]), (1, &bonds[1])], 9);
    h.block(&[], vec![h.create(&c, 2)]).unwrap();
    let (t, _) = slots(q9);
    h.mine_to(t * 10 + 1);
    h.block(&[], vec![batch(&h.link(root, t), &keys)]).unwrap();
    assert_eq!((h.l.stake_floor_met(q9), h.l.justified_slot()), (false, Some(root)));

    // Epoch 11: three bonds, final. Bond A asks to leave in 12 (gone from 13).
    let (q11, keys) = register_epoch(&mut h, &[(0, &bonds[0]), (1, &bonds[1]), (2, &c)], 11);
    assert!(h.l.stake_floor_met(q11));
    let (t, u) = slots(q11);
    h.mine_to(t * 10 + 1);
    h.block(&[], vec![batch(&h.link(root, t), &keys)]).unwrap();
    h.mine_to(u * 10 + 1);
    h.block(&[], vec![batch(&h.link(t, u), &keys)]).unwrap();
    let final_11 = h.l.checkpoint_final_height().unwrap();
    assert_eq!(final_11, t * 10);
    h.mine_to(12 * L + 100);
    h.block(&[], vec![h.unbond(&bonds[0])]).unwrap();

    // Epoch 13: two bonds again. Votes count, nothing new is justified.
    let ctx = h.to_window(13);
    assert_eq!(h.l.precheck_stake_tx(&h.register(&bonds[0], &ctx, 0xF3, 24 * 13 + 25).0), Err(StakeReject::BondEnded));
    let (q13, keys) = register_epoch(&mut h, &[(1, &bonds[1]), (2, &c)], 13);
    assert_eq!((h.l.eligible_bonds(13), h.l.stake_floor_met(q13)), (2, false));
    h.block(&[], vec![h.create(&d, 3)]).unwrap();
    let (t13, _) = slots(q13);
    h.mine_to(t13 * 10 + 1);
    h.block(&[], vec![batch(&h.link(u, t13), &keys)]).unwrap();
    assert_eq!(h.l.link_tally(u, t13).count, 2);
    assert_eq!((h.l.justified_slot(), h.l.checkpoint_final_height()), (Some(u), Some(final_11)));
    assert_eq!(h.l.finalized_height(), h.tip() - DEPTH);

    // Epoch 15: D is active, three bonds: finality resumes from the last justified slot.
    let (q15, keys) = register_epoch(&mut h, &[(1, &bonds[1]), (2, &c), (3, &d)], 15);
    assert!(h.l.stake_floor_met(q15));
    let (t, u2) = slots(q15);
    h.mine_to(t * 10 + 1);
    h.block(&[], vec![batch(&h.link(u, t), &keys)]).unwrap();
    h.mine_to(u2 * 10 + 1);
    h.block(&[], vec![batch(&h.link(t, u2), &keys)]).unwrap();
    assert_eq!(h.l.checkpoint_final_height(), Some(t * 10));
    assert!(h.l.slashes().is_empty());
}
