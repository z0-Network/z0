//! Staking-checkpoint finality S2a in the ledger (`z0_ledger::finality`), with the DEV-NATIVE
//! stake verifier (revealed P1 witnesses, NOT private). No PoW (see z0-node/tests/finality.rs).
//!
//! Every test builds the same kind of chain: coins at height 1, bonds created at 10081 (epoch 7,
//! active from 9), one session-key registration per bond at 14300 (key period 240 = heights
//! 14400..14460, K = 60), and finality activated at 10*1440 = 14400 with N = 10, K = 60, d = 1,
//! V = 120, 2/3. The activation root is slot 1440; slot 1441 is the block at 14410.

mod stake_fixtures;

use stake_fixtures::*;
use z0_core::STAKING_EPOCH_BLOCKS as L;
use z0_ledger::finality::{offence, FinalityParams, Offence, VoteBatch, VoteEvidence, VoteLink, VoteReject, VoteSigner, SIG_SUITE_ML_DSA_87};
use z0_ledger::paths::note_path;
use z0_ledger::stake::stake_leaf;
use z0_ledger::{
    Accepted, BlockBody, BlockId, ChainParams, DurableLedger, NativeStakeVerifier, Ledger, LedgerError, PaymentProofVerifier, StakeReject,
    StakeTx,
};
use z0_relation::{Digest64, TransportContext, OriginKindClaim, OriginRecord, RECIPIENT_NOTE_VERSION};
use z0_stake::TransportAttestationContext;
use zeroize::Zeroizing;

const NET: Net = Net { chain: [0x31; 32], protocol: 1, tag: [0x42; 32] };
const DEPTH: u64 = 60;
const A: u64 = 10 * L; // activation height 14400
const ROOT: u64 = A / 10; // slot 1440
const K: u64 = 60;
const P0: u64 = A / K; // key period 240

fn params() -> ChainParams {
    ChainParams { chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag, anchor_window: 720, payment_window: 240 }
}

fn finality() -> FinalityParams {
    FinalityParams::dev(A)
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

fn new_ledger(f: Option<FinalityParams>) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
    l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
    if let Some(f) = f {
        l.set_finality(f).unwrap();
    }
    l.set_finality_depth(Some(DEPTH)).unwrap();
    l
}

fn header(height: u64, tag: u8) -> [u8; 64] {
    let mut h = [tag; 64];
    h[..8].copy_from_slice(&height.to_be_bytes());
    h
}

fn body(height: u64, tag: u8, coins: &[&Coin]) -> BlockBody {
    BlockBody {
        header_commitment: header(height, tag),
        reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
        payments: vec![],
        reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
        aggregate: None,
    }
}

enum Op {
    Accept(BlockId, BlockBody, Vec<StakeTx>),
    Finalize(u64),
}

/// The ledger plus the best-chain leaves (for bond paths) up to the attestations, the epoch-9
/// attestations and their context, and a log of every operation (for journal replays).
struct H {
    l: Ledger,
    leaves: Vec<(Digest64, u64, bool)>,
    counts: Vec<usize>,
    depth: Option<u64>,
    atts: Vec<(StakeTx, z0_stake::AttestationStatement)>,
    ctx9: Option<TransportAttestationContext>,
    log: Vec<Op>,
}

impl H {
    fn tip(&self) -> u64 {
        self.l.tip_height()
    }

    fn try_block(&mut self, stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
        let height = self.tip() + 1;
        let parent = self.l.tip_id();
        let (id, how) = self.l.accept_block_full(parent, body(height, 0xAB, &[]), stake.clone())?;
        assert_eq!(how, Accepted::Connected);
        self.log.push(Op::Accept(parent, body(height, 0xAB, &[]), stake));
        self.after(height);
        Ok(id)
    }

    fn block(&mut self, stake: Vec<StakeTx>) -> BlockId {
        self.try_block(stake).unwrap()
    }

    fn after(&mut self, height: u64) {
        if let Some(d) = self.depth {
            if height > d && height - d > self.l.finalized_height() {
                self.l.finalize(height - d).unwrap();
                self.log.push(Op::Finalize(height - d));
            }
        }
    }

    fn mine_to(&mut self, h: u64) {
        while self.tip() < h {
            self.block(vec![]);
        }
    }

    fn note_path(&self, c: &Digest64, at: u64) -> (u64, Vec<Digest64>) {
        let all: Vec<Digest64> = self.leaves[..self.counts[at as usize]].iter().map(|l| l.0).collect();
        let i = self.leaves.iter().position(|l| l.0 == *c).unwrap();
        (i as u64, note_path(&NET.chain, &all, i).unwrap().1)
    }

    fn track(&mut self, height: u64, coins: &[&Coin], stake: &[StakeTx]) {
        for c in coins {
            self.leaves.push((c.commitment(NET.chain, NET.protocol), height, true));
        }
        for tx in stake {
            if let Some((c, reward, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push((c, height, reward));
            }
        }
        while self.counts.len() <= height as usize {
            self.counts.push(self.leaves.len());
        }
        *self.counts.last_mut().unwrap() = self.leaves.len();
    }

    fn tracked(&mut self, coins: &[&Coin], stake: Vec<StakeTx>) {
        let height = self.tip() + 1;
        let parent = self.l.tip_id();
        self.l.accept_block_full(parent, body(height, 0xAB, coins), stake.clone()).unwrap();
        self.log.push(Op::Accept(parent, body(height, 0xAB, coins), stake.clone()));
        self.track(height, coins, &stake);
        self.after(height);
    }

    fn tracked_to(&mut self, h: u64) {
        while self.tip() < h {
            self.tracked(&[], vec![]);
        }
    }

    fn create(&self, bond: &Bond, coin: &Coin, r: u64) -> StakeTx {
        let a = self.l.branch_final_height(self.l.tip_height()).min(r);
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

    fn attest(&self, bond: &Bond, ctx: &TransportAttestationContext, fresh: u8) -> (StakeTx, z0_stake::AttestationStatement) {
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), ctx.epoch * L);
        attest(&NET, bond, leaf_index, siblings, ctx, fresh)
    }

    fn register(&self, bond: &Bond, ctx: &TransportAttestationContext, fresh: u8, period: u64) -> (StakeTx, z0_stake::AttestationStatement) {
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), ctx.epoch * L);
        register(&NET, bond, leaf_index, siblings, ctx, fresh, period)
    }

    /// The link `s -> t` of this branch.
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

fn bond(i: usize, d: u64) -> Bond {
    Bond { seed: 0x40 + 0x10 * i as u8, denomination: d, creation_epoch: 7, term: 30 }
}

fn fresh(i: usize) -> u8 {
    0x80 + 4 * i as u8
}

/// Session key of voter `i` (the attestation fixture uses `auth(fresh)` as session key).
fn signer(i: usize) -> VoteSigner {
    VoteSigner::from_seed(&Zeroizing::new([fresh(i); 32]))
}

fn batch(link: &VoteLink, voters: &[usize]) -> StakeTx {
    batch_by(link, &voters.iter().map(|i| (*i as u32, signer(*i))).collect::<Vec<_>>())
}

fn batch_by(link: &VoteLink, voters: &[(u32, VoteSigner)]) -> StakeTx {
    let mut entries: Vec<(u32, Vec<u8>)> = voters.iter().map(|(i, k)| (*i, k.sign(&NET.chain, link).unwrap())).collect();
    entries.sort_by_key(|e| e.0);
    VoteBatch { link: *link, entries }.to_tx()
}

fn vote_error(r: Result<BlockId, LedgerError>) -> VoteReject {
    match r {
        Err(LedgerError::Stake { reason: StakeReject::Vote(v), .. }) => v,
        other => panic!("expected a vote refusal, got {other:?}"),
    }
}

/// The chain up to height 14399 with bonds of `denoms`, all registered for key period 240.
fn setup_with(denoms: &[u64], f: Option<FinalityParams>) -> H {
    setup_full(denoms, f, true)
}

fn setup_full(denoms: &[u64], f: Option<FinalityParams>, registrations: bool) -> H {
    let mut h = H { l: new_ledger(f), leaves: vec![], counts: vec![0], depth: Some(DEPTH), atts: vec![], ctx9: None, log: vec![] };
    let coins: Vec<Coin> = denoms.iter().enumerate().map(|(i, d)| Coin::new(NET.chain, 0x20 + i as u8, d + FEE)).collect();
    h.tracked(&coins.iter().collect::<Vec<_>>(), vec![]);
    h.tracked_to(10_080);
    let bonds: Vec<Bond> = denoms.iter().enumerate().map(|(i, d)| bond(i, *d)).collect();
    let creates = bonds.iter().zip(&coins).map(|(b, c)| h.create(b, c, 10_080)).collect();
    h.tracked(&[], creates);
    h.tracked_to(9 * L + 59);
    let ctx = h.l.attestation_context().unwrap();
    // The epoch-9 checkpoint attestations (claims) register nothing.
    let atts: Vec<StakeTx> = bonds.iter().enumerate().map(|(i, b)| h.attest(b, &ctx, 0x10 + fresh(i)).0).collect();
    h.tracked(&[], atts);
    h.ctx9 = Some(ctx.clone());
    h.tracked_to(A - 101);
    if registrations {
        h.atts = bonds.iter().enumerate().map(|(i, b)| h.register(b, &ctx, fresh(i), P0)).collect();
        let regs = h.atts.iter().map(|a| a.0.clone()).collect();
        h.tracked(&[], regs);
    }
    h.mine_to(A - 1);
    h
}

fn setup(denoms: &[u64]) -> H {
    setup_with(denoms, Some(finality()))
}

#[test]
fn quorum_is_two_thirds_of_the_full_eligible_weight() {
    let p = finality();
    assert!(p.is_quorum(2, 3), "3w = 2W passes");
    assert!(!p.is_quorum(3, 5), "3w = 2W - 1 fails");
    assert!(p.is_quorum(4, 5) && !p.is_quorum(0, 0));
    assert!(p.validate().is_ok());
    for bad in [
        FinalityParams { activation_height: A + 10, ..p },
        FinalityParams { checkpoint_interval: 7, ..p },
        FinalityParams { vote_delay: 0, ..p },
        FinalityParams { quorum_numerator: 1, quorum_denominator: 2, ..p },
        FinalityParams { deactivation_height: Some(A), ..p },
        FinalityParams { version: 2, ..p },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }

    // Three bonds of 1k: W_elig(9) = 3k. One vote (1k) is short, the second (3*2k = 2*3k) is
    // exactly the quorum: slot 1441 is justified and, as the direct child of the root, the
    // root becomes final.
    let mut h = setup(&[D1000, D1000, D1000]);
    assert_eq!(h.l.vote_denominator(P0), 3 * D1000);
    assert_eq!(h.l.vote_keys(P0).len(), 3);
    assert_eq!(h.l.vote_target(), None, "the next block (14400) is the root itself");
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    assert_eq!(h.l.vote_target(), Some(l), "honest rule: justified root -> newest checkpoint");
    h.block(vec![batch(&l, &[0])]);
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1).weight, D1000);
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT), None));
    h.block(vec![batch(&l, &[1])]);
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT + 1), Some(ROOT)));
    assert_eq!(h.l.checkpoint_final_height(), Some(A));

    // Denominations: 1k + 1k + 1k + 10k = 13k. The three 1k bonds (3k) are far short; the
    // 10k bond alone (3*10k >= 2*13k) is a quorum.
    let mut h = setup(&[D1000, D1000, D1000, 10 * D1000]);
    assert_eq!(h.l.vote_denominator(P0), 13 * D1000);
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l, &[0, 1, 2])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT));
    h.block(vec![batch(&l, &[3])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT + 1));
}

#[test]
fn justification_chains_skip_slots_and_finality_needs_a_direct_child_link() {
    let mut h = setup(&[D1000, D1000, D1000]);
    h.mine_to(A + 20);
    // root -> 1442 skips 1441: 1442 is justified, nothing is final.
    let skip = h.link(ROOT, ROOT + 2);
    assert_eq!(h.l.vote_target(), Some(skip));
    h.block(vec![batch(&skip, &[0, 1, 2])]);
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT + 2), None));
    // A batch whose source is justified by an earlier batch of the same block is valid.
    h.mine_to(A + 30);
    let next = h.link(ROOT + 2, ROOT + 3);
    h.mine_to(A + 40);
    let after = h.link(ROOT + 3, ROOT + 4);
    h.block(vec![batch(&next, &[0, 1]), batch(&after, &[0, 1])]);
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT + 4), Some(ROOT + 3)));
    assert_eq!(h.l.checkpoint_final_height(), Some(A + 30));
    // The reverse order in a block is refused: the source is not justified yet.
    let mut h = setup(&[D1000, D1000, D1000]);
    h.mine_to(A + 20);
    let (a, b) = (h.link(ROOT, ROOT + 1), h.link(ROOT + 1, ROOT + 2));
    assert_eq!(vote_error(h.try_block(vec![batch(&b, &[0, 1]), batch(&a, &[0, 1])])), VoteReject::SourceNotJustified);
}

#[test]
fn votes_outside_the_rules_are_refused() {
    let mut h = setup(&[D1000, D1000, D1000]);
    // Before activation (block 14400 itself may carry votes; 14399 may not).
    let mut early = setup_full(&[D1000, D1000, D1000], Some(FinalityParams { activation_height: 11 * L, ..finality() }), false);
    early.mine_to(A + 10);
    let l = early.link(ROOT, ROOT + 1);
    assert_eq!(vote_error(early.try_block(vec![batch(&l, &[0])])), VoteReject::NotActive);
    let mut none = setup_full(&[D1000], None, false);
    none.mine_to(A + 10);
    let l = VoteLink { sig_suite: 1, period: P0, source_slot: ROOT, source_id: [0; 64], target_slot: ROOT + 1, target_id: [0; 64] };
    assert_eq!(vote_error(none.try_block(vec![batch(&l, &[0])])), VoteReject::NotActive);

    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    let bad = |f: &dyn Fn(&mut VoteLink)| {
        let mut x = l;
        f(&mut x);
        x
    };
    assert_eq!(vote_error(h.try_block(vec![batch(&l, &[7])])), VoteReject::UnknownKey);
    assert_eq!(vote_error(h.try_block(vec![batch(&bad(&|x| x.period = P0 + 1), &[0])])), VoteReject::WrongPeriod);
    assert_eq!(vote_error(h.try_block(vec![batch(&bad(&|x| x.target_id[0] ^= 1), &[0])])), VoteReject::WrongCheckpoint);
    assert_eq!(vote_error(h.try_block(vec![batch(&bad(&|x| x.sig_suite = 2), &[0])])), VoteReject::UnknownSigSuite);
    assert_eq!(vote_error(h.try_block(vec![batch(&bad(&|x| x.source_slot = ROOT - 1), &[0])])), VoteReject::BadLink);
    // A signature by another key, or over another message.
    let mut forged = VoteBatch::from_bytes(&batch(&l, &[0]).statement).unwrap();
    forged.entries[0].1 = signer(1).sign(&NET.chain, &l).unwrap();
    assert_eq!(vote_error(h.try_block(vec![forged.to_tx()])), VoteReject::BadSignature);
    // Source not justified.
    h.mine_to(A + 20);
    let b = h.link(ROOT + 1, ROOT + 2);
    assert_eq!(vote_error(h.try_block(vec![batch(&b, &[0])])), VoteReject::SourceNotJustified);
    // Window: votes for 1441 (height 14410) are valid up to 14530.
    h.mine_to(A + 10 + 119);
    h.block(vec![batch(&l, &[0])]);
    assert_eq!(vote_error(h.try_block(vec![batch(&l, &[1])])), VoteReject::OutsideWindow);
    // Non-canonical batches: unsorted or repeated indices, a proof, a reference height.
    let mut raw = VoteBatch { link: l, entries: vec![(1, vec![0; 4627]), (0, vec![0; 4627])] }.to_bytes();
    assert!(VoteBatch::from_bytes(&raw).is_none());
    raw.truncate(raw.len() - 1);
    assert!(VoteBatch::from_bytes(&raw).is_none());
    let tx = StakeTx { reference_height: 1, ..batch(&l, &[0]) };
    assert_eq!(vote_error(h.try_block(vec![tx])), VoteReject::BadLink);
}

#[test]
fn deduplication_compares_messages_not_signatures() {
    let mut h = setup(&[D1000, D1000, D1000, D1000]);
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    let (s1, s2) = (signer(0).sign(&NET.chain, &l).unwrap(), signer(0).sign(&NET.chain, &l).unwrap());
    assert_ne!(s1, s2, "hedged ML-DSA: two signatures on one message differ");
    h.block(vec![VoteBatch::single(l, 0, s1).to_tx(), VoteBatch::single(l, 0, s2.clone()).to_tx()]);
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1).count, 1, "the second signature of the same message counts nothing");
    assert_eq!(h.l.check_vote(&VoteBatch::single(l, 0, s2.clone())), Err(VoteReject::AlreadyCounted));
    h.block(vec![VoteBatch::single(l, 0, s2).to_tx()]);
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1), z0_ledger::finality::LinkTally { weight: D1000, count: 1, ..Default::default() });
    assert_eq!(h.l.check_vote(&VoteBatch::single(l, 1, signer(1).sign(&NET.chain, &l).unwrap())), Ok(D1000));
}

#[test]
fn double_and_surround_votes_on_chain_and_as_evidence() {
    let mut h = setup(&[D1000, D1000, D1000, D1000]);
    h.mine_to(A + 20);
    // Justify 1441 with keys 1, 2 and 3 (3k of 4k).
    let l01 = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l01, &[1, 2, 3])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT + 1));
    // Key 0 votes root -> 1442; then 1441 -> 1442 is a double vote (same target slot).
    let l02 = h.link(ROOT, ROOT + 2);
    let l12 = h.link(ROOT + 1, ROOT + 2);
    h.block(vec![batch(&l02, &[0])]);
    assert_eq!(vote_error(h.try_block(vec![batch(&l12, &[0])])), VoteReject::DoubleVote);
    assert_eq!(h.l.check_vote(&VoteBatch::single(l12, 0, signer(0).sign(&NET.chain, &l12).unwrap())), Err(VoteReject::DoubleVote));
    // Key 1 voted root -> 1441; after 1441 -> 1442, root -> 1443 surrounds it.
    h.block(vec![batch(&l12, &[1, 2, 3])]);
    h.mine_to(A + 30);
    let l03 = h.link(ROOT, ROOT + 3);
    assert_eq!(vote_error(h.try_block(vec![batch(&l03, &[1])])), VoteReject::SurroundVote);
    assert_eq!(offence(&l03, &l12), Some(Offence::Surround));
    assert_eq!(offence(&l02, &l12), Some(Offence::Double));
    assert_eq!(offence(&l01, &l12), None, "consecutive links are honest");

    // Evidence: key 0 signs a link of ANOTHER branch (an unknown target id) for slot 1442. Its
    // registration is bond 0's attestation on this chain (the statement carries the session key).
    let registration = |i: usize| -> Vec<u8> {
        assert_eq!(h.l.vote_keys(P0)[i].public_key, signer(i).public_key());
        h.atts[i].0.statement.clone()
    };
    let other = VoteLink { target_id: [0xEE; 64], ..l12 };
    let sig_a = signer(0).sign(&NET.chain, &l02).unwrap();
    let sig_b = signer(0).sign(&NET.chain, &other).unwrap();
    let ev = VoteEvidence { first: (l02, sig_a.clone()), second: (other, sig_b.clone()), registration: registration(0), second_registration: None };
    // Not an offence: the same link twice (two signatures of one message).
    let same = VoteEvidence { second: (l02, signer(0).sign(&NET.chain, &l02).unwrap()), ..ev.clone() };
    assert_eq!(vote_error(h.try_block(vec![same.to_tx(vec![])])), VoteReject::NotAnOffence);
    // Signed by another key.
    let wrong = VoteEvidence { second: (other, signer(1).sign(&NET.chain, &other).unwrap()), ..ev.clone() };
    assert_eq!(vote_error(h.try_block(vec![wrong.to_tx(vec![])])), VoteReject::BadSignature);
    h.block(vec![ev.to_tx(vec![])]);
    let id0 = h.l.vote_keys(P0)[0].key_id;
    assert!(h.l.is_ejected(&id0) && h.l.vote_keys(P0)[0].ejected);
    assert_eq!(vote_error(h.try_block(vec![ev.to_tx(vec![])])), VoteReject::AlreadyEjected);
    // The ejected key's later votes are ignored (block valid, no weight) and refused by pools.
    h.mine_to(A + 31);
    let l23 = h.link(ROOT + 2, ROOT + 3);
    h.block(vec![batch(&l23, &[0])]);
    assert_eq!(h.l.link_tally(ROOT + 2, ROOT + 3).count, 0);
    assert_eq!(h.l.check_vote(&VoteBatch::single(l23, 0, signer(0).sign(&NET.chain, &l23).unwrap())), Err(VoteReject::KeyEjected));
    // Its weight stays in the denominator: keys 1..3 (3k of 4k) still reach 2/3.
    h.block(vec![batch(&l23, &[1, 2, 3])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT + 3));

    // Evidence whose registration is from another branch (a session key never registered here)
    // needs the registration's proof, checked against the context its fields describe.
    let ctx = h.ctx9.clone().unwrap();
    let (att, st) = h.register(&bond(1, D1000), &ctx, 0xA0, P0);
    let k = VoteSigner::from_seed(&Zeroizing::new([0xA0; 32]));
    assert_eq!(k.public_key(), st.session_public_key);
    let x = VoteLink { target_id: [0xDD; 64], ..l23 };
    let ev2 = VoteEvidence {
        first: (l23, k.sign(&NET.chain, &l23).unwrap()),
        second: (VoteLink { source_slot: ROOT + 1, ..x }, k.sign(&NET.chain, &VoteLink { source_slot: ROOT + 1, ..x }).unwrap()),
        registration: att.statement.clone(),
        second_registration: None,
    };
    assert_eq!(vote_error(h.try_block(vec![ev2.to_tx(vec![])])), VoteReject::BadRegistration, "no proof for a foreign registration");
    h.block(vec![ev2.to_tx(att.proof.clone())]);
    assert!(h.l.is_ejected(&z0_ledger::finality::key_id(&st.session_public_key)));
}

#[test]
fn reorg_reverts_justification_and_votes_but_never_finalization() {
    let mut h = setup(&[D1000, D1000, D1000]);
    h.depth = None;
    h.l.finalize(A - DEPTH).unwrap();
    h.mine_to(A + 10);
    let fork = h.l.tip_id();
    let l = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l, &[0, 1])]);
    assert_eq!(h.l.checkpoint_final_height(), Some(A));
    // The node finalizes max(F_ckpt, tip - depth) = 14400.
    h.l.finalize(A).unwrap();
    let digest_x = h.l.state_digest();
    // A competing branch from 14410 without votes, longer: the ledger can switch to it (it
    // forks above the final height); justification and tallies revert, finality does not.
    let mut parent = fork;
    for height in A + 11..=A + 13 {
        let (id, how) = h.l.accept_block_full(parent, body(height, 0xCD, &[]), vec![]).unwrap();
        assert_eq!(how, Accepted::StoredSideBranch);
        parent = id;
    }
    h.l.reorganize_to(parent).unwrap();
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT), None));
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1).count, 0);
    assert!(h.l.key_links(P0, 0).is_empty());
    assert_eq!(h.l.finalized_height(), A, "finalization is permanent");
    assert_ne!(h.l.state_digest(), digest_x);
    // Votes for 1441 are valid again on this branch (same checkpoint: the fork is above it).
    h.block(vec![batch(&l, &[0, 1])]);
    assert_eq!(h.l.final_slot(), Some(ROOT));
    // A block at or below the final height is refused.
    let below = h.l.block_at(A - 1).unwrap();
    assert!(matches!(h.l.accept_block_full(below, body(A, 0xEE, &[]), vec![]), Err(LedgerError::AtOrBelowFinalized)));
}

#[test]
fn state_digest_is_v4_until_activation_and_journals_replay() {
    // The same blocks (attestation signatures are hedged, so they are replayed, not rebuilt),
    // with and without finality configured: equal digests below activation. (Registrations are
    // refused without finality: a chain with them is a fork from activation - R*K.)
    let mut with = setup_full(&[D1000, D1000, D1000], Some(finality()), false);
    let mut without = new_ledger(None);
    let replay = |l: &mut Ledger, log: &[Op]| {
        for op in log {
            match op {
                Op::Accept(parent, b, stake) => {
                    l.accept_block_full(*parent, b.clone(), stake.clone()).unwrap();
                }
                Op::Finalize(height) => l.finalize(*height).unwrap(),
            }
        }
    };
    replay(&mut without, &with.log);
    assert_eq!(with.l.tip_id(), without.tip_id());
    assert_eq!(with.l.state_digest(), without.state_digest(), "v4 below activation");
    assert!(!with.l.finality_active());
    let n = with.log.len();
    with.mine_to(A + 10);
    replay(&mut without, &with.log[n..]);
    assert!(with.l.finality_active());
    assert_eq!(with.l.tip_id(), without.tip_id(), "no vote yet: same block ids");
    assert_ne!(with.l.state_digest(), without.state_digest(), "v5 from the activation height on");
    let mut refused = new_ledger(None);
    let regs = setup(&[D1000]);
    assert!(regs.log.iter().any(|op| matches!(op, Op::Accept(_, _, st) if st.iter().any(|t| t.statement == regs.atts[0].0.statement))));
    let mut ok = true;
    for op in &regs.log {
        if let Op::Accept(parent, b, stake) = op {
            if refused.accept_block_full(*parent, b.clone(), stake.clone()).is_err() {
                ok = false;
                break;
            }
        }
    }
    assert!(!ok, "a ledger without finality refuses session-key registrations");
    let mut with = setup(&[D1000, D1000, D1000]);
    with.mine_to(A + 10);
    let before = with.l.state_digest();
    let l = with.link(ROOT, ROOT + 1);
    with.block(vec![batch(&l, &[0, 1])]);
    with.mine_to(A + 12);
    assert_ne!(with.l.state_digest(), before);

    // The same operations through a durable journal replay to the same state after a restart.
    let dir = std::env::temp_dir().join(format!("z0-finality-journal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.journal");
    let _ = std::fs::remove_file(&path);
    let open = |p: &std::path::Path| {
        DurableLedger::open_configured(p, new_ledger(Some(finality()))).unwrap().0
    };
    let mut dl = open(&path);
    for op in &with.log {
        match op {
            Op::Accept(parent, b, stake) => {
                dl.accept_block_full(*parent, b.clone(), stake.clone()).unwrap();
            }
            Op::Finalize(height) => dl.finalize(*height).unwrap(),
        }
    }
    assert_eq!(dl.ledger().state_digest(), with.l.state_digest());
    assert_eq!(dl.ledger().checkpoint_final_height(), Some(A));
    dl.finalize(A).unwrap();
    let digest = dl.ledger().state_digest();
    drop(dl);
    let dl = open(&path);
    assert_eq!(dl.ledger().state_digest(), digest, "restart replay: same finality state");
    assert_eq!((dl.ledger().checkpoint_final_height(), dl.ledger().finalized_height()), (Some(A), A));
    std::fs::remove_dir_all(&dir).ok();
}


#[test]
fn hourly_key_periods_registrations_offline_bonds_and_pruning() {
    let p = finality();
    assert_eq!((p.key_period_blocks, p.registration_lead()), (60, 24), "a day of registrations ahead");
    assert_eq!((z0_ledger::finality::min_registration_lead(60), z0_ledger::finality::default_registration_lead(1440)), (2, 2));
    for r in [1, 27] {
        assert!(FinalityParams { registration_lead_periods: r, ..p }.validate().is_err(), "R = {r}");
    }
    assert!(FinalityParams { registration_lead_periods: 2, ..p }.validate().is_ok());
    for k in [20, 120, 1440] {
        assert!(FinalityParams { key_period_blocks: k, registration_lead_periods: z0_ledger::finality::default_registration_lead(k), ..p }.validate().is_ok(), "K = {k}");
    }
    for k in [0, 7, 15, 50, 2880] {
        assert!(FinalityParams { key_period_blocks: k, registration_lead_periods: z0_ledger::finality::default_registration_lead(k), ..p }.validate().is_err(), "K = {k}");
    }
    let mut h = setup(&[D1000, D1000, D1000]);
    assert_eq!(h.l.vote_keys(P0).len(), 3);
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l, &[0, 1, 2])]);
    assert_eq!(h.l.final_slot(), Some(ROOT));
    // Period 242 (14520..14580) registers in 14400..14520, from 14460 (the first 60 blocks of
    // epoch 10 wait for its checkpoint to be depth-final). Bonds 0 and 1 register with epoch
    // 10's context; bond 2 is offline.
    h.tracked_to(A + 59);
    let ctx10 = h.l.attestation_context().unwrap();
    assert_eq!(ctx10.epoch, 10);
    let reg = |h: &H, i: usize, fresh: u8, q: u64| {
        let b = bond(i, D1000);
        let (leaf_index, siblings) = h.note_path(&b.commitment(&NET), 10 * L);
        register(&NET, &b, leaf_index, siblings, &ctx10, fresh, q).0
    };
    // A registration pays no claim: it mints no note.
    let notes = h.l.note_count();
    let tx = reg(&h, 0, 0xB4, P0 + 2);
    h.block(vec![tx]);
    assert_eq!(h.l.note_count(), notes, "no claim note");
    assert_eq!(h.l.vote_keys(P0 + 2).len(), 1);
    // A second registration of bond 0 for the same period: same vote nullifier.
    let refused = h.try_block(vec![reg(&h, 0, 0xB0, P0 + 2)]);
    assert!(matches!(refused, Err(LedgerError::Stake { reason: StakeReject::VoteNullifierUsed, .. })), "{refused:?}");
    // Proven ahead: a registration for period 264 (15840.., epoch 11) is accepted in period
    // 241 with epoch 10's context (R = 24); one for 266 is too early. Still one per bond and
    // period: a second one for 264 is refused.
    let tx = reg(&h, 2, 0xD8, P0 + 24);
    h.block(vec![tx]);
    assert_eq!(h.l.vote_keys(P0 + 24).len(), 1);
    assert_eq!(h.l.vote_denominator(P0 + 24), 3 * D1000, "W_elig(10), its registration epoch");
    let refused = h.try_block(vec![reg(&h, 2, 0xD9, P0 + 24)]);
    assert!(matches!(refused, Err(LedgerError::Stake { reason: StakeReject::VoteNullifierUsed, .. })), "{refused:?}");
    let refused = h.try_block(vec![reg(&h, 1, 0xB0, P0 + 26)]);
    assert!(matches!(refused, Err(LedgerError::Stake { reason: StakeReject::WrongDuty, .. })), "{refused:?}");
    let tx = reg(&h, 1, 0xC4, P0 + 2);
    h.block(vec![tx]);
    assert_eq!(h.l.vote_keys(P0 + 2).len(), 2);
    assert_eq!(h.l.vote_denominator(P0 + 2), 3 * D1000);
    // Being offline is no offence: 2k of W_elig = 3k is still a quorum.
    h.mine_to(A + 121);
    let l = h.link(ROOT + 1, ROOT + 12);
    assert_eq!(l.period, P0 + 2);
    // Period-240 keys cannot vote in period 242 (index 2 does not exist there).
    assert_eq!(vote_error(h.try_block(vec![batch(&l, &[2])])), VoteReject::UnknownKey);
    let keys: Vec<(u32, VoteSigner)> = [0xB4u8, 0xC4].iter().enumerate().map(|(i, f)| (i as u32, VoteSigner::from_seed(&Zeroizing::new([*f; 32])))).collect();
    h.block(vec![batch_by(&l, &keys)]);
    assert_eq!(h.l.justified_slot(), Some(ROOT + 12));

    // Pruning: once F = 14640 (tip 14700, depth 60), periods below (14640 - 120)/60 - 1 = 241
    // are dropped: the voter set of 240 is gone, 242's stays.
    h.mine_to(A + 300);
    assert!(h.l.vote_keys(P0).is_empty());
    assert_eq!(h.l.vote_keys(P0 + 24).len(), 1, "future periods are kept");
    assert_eq!(h.l.vote_keys(P0 + 2).len(), 2);
}

/// Tallies, per-key links and registrations stay bounded over a long run: each is pruned once
/// it is below the finalized height and can no longer take a vote. A restart from the journal
/// gives the same state, a reorg above the final height still votes, and evidence against a
/// pruned registration inside the evidence window is accepted with the registration's proof.
#[test]
fn vote_state_stays_bounded_over_a_long_run() {
    let mut h = setup(&[D1000, D1000, D1000]);
    let seed = |i: usize, q: u64| if q == P0 { fresh(i) } else { 0xA0 + 24 * i as u8 + q.saturating_sub(P0 + 2) as u8 };
    let end = (P0 + 25) * K + 20;
    let (mut most_tallies, mut most_keys) = (0, 0);
    let mut ctx10 = None;
    while h.tip() < end {
        let next = h.tip() + 1;
        let mut txs = vec![];
        if next == A + 60 {
            ctx10 = Some(h.l.attestation_context().unwrap());
        }
        if let (Some(ctx), true) = (&ctx10, (A + 60..A + 84).contains(&next)) {
            let q = P0 + 2 + next - (A + 60);
            for i in 0..3 {
                let (li, sibs) = h.note_path(&bond(i, D1000).commitment(&NET), 10 * L);
                txs.push(register(&NET, &bond(i, D1000), li, sibs, ctx, seed(i, q), q).0);
            }
        }
        if next % 10 == 1 {
            if let Some(l) = h.l.vote_target() {
                let keys = h.l.vote_keys(l.period);
                let own: Vec<(u32, VoteSigner)> = (0..3)
                    .map(|i| VoteSigner::from_seed(&Zeroizing::new([seed(i, l.period); 32])))
                    .filter_map(|s| keys.iter().find(|k| k.key_id == z0_ledger::finality::key_id(&s.public_key())).map(|k| (k.index, s)))
                    .collect();
                if !own.is_empty() {
                    txs.push(batch_by(&l, &own));
                }
            }
        }
        h.tracked(&[], txs);
        most_tallies = most_tallies.max(h.l.link_tallies().len());
        most_keys = most_keys.max((P0..=P0 + 26).map(|q| h.l.vote_keys(q).len()).sum::<usize>());
    }
    let justified = h.l.justified_slots().len();
    assert!(justified > 120, "{justified} justified slots");
    assert!(h.l.final_slot().unwrap() >= end / 10 - 2);
    assert!(most_tallies <= 20, "at most (depth + V)/N + 2 tallies, not one per slot: {most_tallies}");
    assert!(most_keys <= 3 * 24 + 3, "{most_keys}");
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1).count, 0, "pruned");
    assert!(h.l.justified_slots().iter().any(|(s, _)| *s == ROOT + 1), "justification stays");
    assert!(h.l.vote_keys(P0 + 2).is_empty() && h.l.key_links(P0 + 2, 0).is_empty());
    assert_eq!(h.l.vote_keys(P0 + 25).len(), 3);

    // A restart: the journal replays the pruning with the finalizations.
    let dir = std::env::temp_dir().join(format!("z0-finality-prune-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.journal");
    let _ = std::fs::remove_file(&path);
    let open = |p: &std::path::Path| DurableLedger::open_configured(p, new_ledger(Some(finality()))).unwrap().0;
    let mut dl = open(&path);
    for op in &h.log {
        match op {
            Op::Accept(parent, b, stake) => {
                dl.accept_block_full(*parent, b.clone(), stake.clone()).unwrap();
            }
            Op::Finalize(height) => dl.finalize(*height).unwrap(),
        }
    }
    assert_eq!(dl.ledger().state_digest(), h.l.state_digest());
    drop(dl);
    let dl = open(&path);
    let l = dl.ledger();
    assert_eq!((l.state_digest(), l.link_tallies(), l.justified_slots()), (h.l.state_digest(), h.l.link_tallies(), h.l.justified_slots()));
    assert_eq!((l.final_slot(), l.finalized_height()), (h.l.final_slot(), h.l.finalized_height()));
    drop(dl);
    std::fs::remove_dir_all(&dir).ok();

    // A reorg above the final height: the newer slots revert and are voted again.
    let fork = h.l.block_at(end - 5).unwrap();
    let mut parent = fork;
    for height in end - 4..=end + 2 {
        parent = h.l.accept_block_full(parent, body(height, 0xCD, &[]), vec![]).unwrap().0;
    }
    h.l.reorganize_to(parent).unwrap();
    assert_eq!(h.l.justified_slot(), Some(end / 10 - 1));
    let l = h.l.vote_target().unwrap();
    assert_eq!((l.source_slot, l.target_slot), (end / 10 - 1, end / 10));
    let keys: Vec<(u32, VoteSigner)> = (0..3).map(|i| (i as u32, VoteSigner::from_seed(&Zeroizing::new([seed(i, l.period); 32])))).collect();
    h.block(vec![batch_by(&l, &keys)]);
    assert_eq!(h.l.final_slot(), Some(end / 10 - 1));

    // Evidence for period 240 (epoch 10) in epoch 11: its registration is pruned, so the
    // evidence carries the proof.
    let l01 = VoteLink {
        sig_suite: SIG_SUITE_ML_DSA_87,
        period: P0,
        source_slot: ROOT,
        source_id: h.l.slot_checkpoint_id(ROOT).unwrap(),
        target_slot: ROOT + 1,
        target_id: h.l.slot_checkpoint_id(ROOT + 1).unwrap(),
    };
    let other = VoteLink { target_id: [0xEE; 64], ..l01 };
    let ev = VoteEvidence {
        first: (l01, signer(0).sign(&NET.chain, &l01).unwrap()),
        second: (other, signer(0).sign(&NET.chain, &other).unwrap()),
        registration: h.atts[0].0.statement.clone(),
        second_registration: None,
    };
    assert_eq!(vote_error(h.try_block(vec![ev.to_tx(vec![])])), VoteReject::BadRegistration);
    h.block(vec![ev.to_tx(h.atts[0].0.proof.clone())]);
    assert!(h.l.is_ejected(&z0_ledger::finality::key_id(&signer(0).public_key())));
}

/// Vote verification cost of a full block for a node that verifies but does not stake. Run:
/// `cargo test --release -p z0-ledger --test finality bench -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_vote_verification_per_block() {
    let link = VoteLink { sig_suite: 1, period: P0, source_slot: ROOT, source_id: [1; 64], target_slot: ROOT + 1, target_id: [2; 64] };
    let per_block = z0_ledger::finality::MAX_BLOCK_VOTE_BYTES / z0_ledger::finality::VOTE_ENTRY_BYTES;
    let keys: Vec<VoteSigner> = (0..per_block).map(|i| VoteSigner::from_seed(&Zeroizing::new([i as u8; 32]))).collect();
    let sigs: Vec<(Vec<u8>, Vec<u8>)> = keys.iter().map(|k| (k.public_key(), k.sign(&NET.chain, &link).unwrap())).collect();
    let n = 5u32;
    let t = std::time::Instant::now();
    for _ in 0..n {
        for (pk, sig) in &sigs {
            assert!(z0_ledger::finality::verify_vote(pk, &NET.chain, &link, sig));
        }
    }
    let per = t.elapsed() / (n * per_block as u32);
    let t = std::time::Instant::now();
    for k in keys.iter().take(16) {
        k.sign(&NET.chain, &link).unwrap();
    }
    let sign = t.elapsed() / 16;
    println!("BENCH votes/block={per_block} verify/sig={per:?} verify/full-block={:?} sign={sign:?}", per * per_block as u32);
}

/// A key period takes registrations from one staking epoch only, so a bond that is eligible in
/// two consecutive epochs still has one session key and one weight in the period.
#[test]
fn one_bond_has_one_key_per_period_across_an_epoch_boundary() {
    let mut h = setup(&[D1000, D1000, D1000]);
    // Period 266 (15960..16020): its lead of 24 periods starts at 14520, in epoch 10, and ends
    // in epoch 11.
    let q = P0 + 26;
    let b0 = bond(0, D1000);
    h.tracked_to(A + 119);
    let ctx10 = h.l.attestation_context().unwrap();
    assert_eq!(ctx10.epoch, 10);
    let early = h.register(&b0, &ctx10, 0xB4, q).0;
    let early = h.try_block(vec![early]);
    h.tracked_to(11 * L + 59);
    let ctx11 = h.l.attestation_context().unwrap();
    assert_eq!(ctx11.epoch, 11);
    let late = h.register(&b0, &ctx11, 0xB8, q).0;
    let late = h.try_block(vec![late]);
    // Bond 0 votes with every key it got into the period: 1k of W_elig = 3k is no quorum.
    h.mine_to(q * K + 11);
    let justified = h.l.justified_slot().unwrap();
    let t = q * K / 10 + 1;
    let l = h.link(justified, t);
    assert_eq!(l.period, q);
    let keys = h.l.vote_keys(q);
    let own: Vec<(u32, VoteSigner)> = [0xB4u8, 0xB8]
        .iter()
        .filter_map(|f| {
            let s = VoteSigner::from_seed(&Zeroizing::new([*f; 32]));
            let id = z0_ledger::finality::key_id(&s.public_key());
            keys.iter().find(|k| k.key_id == id).map(|k| (k.index, s))
        })
        .collect();
    h.block(vec![batch_by(&l, &own)]);
    assert_eq!(h.l.justified_slot(), Some(justified), "one 1k bond justified a checkpoint against W_elig = 3k");
    assert_eq!(h.l.link_tally(justified, t).weight, D1000);
    assert_eq!(keys.len(), 1);
    // Epoch 11 registers for period 266; epoch 10 does not, although its blocks are in the lead.
    assert!(matches!(early, Err(LedgerError::Stake { reason: StakeReject::WrongDuty, .. })), "{early:?}");
    assert!(late.is_ok(), "{late:?}");
    assert_eq!(h.l.vote_denominator(q), 3 * D1000);
    let again = h.register(&b0, &ctx11, 0xBC, q + 1).0;
    h.block(vec![again]);
    assert_eq!(h.l.vote_keys(q + 1).len(), 1, "the next period is registered while 266 runs");
}

/// Over the accepted parameter sets: the blocks that take a registration for a period are
/// exactly `registration_heights_for`, all in the period's one registration epoch, and every
/// voting period past the first epoch has at least min(K, L - 60) of them.
#[test]
fn every_period_registers_in_exactly_one_epoch() {
    use z0_ledger::finality::{default_registration_lead_for, min_registration_lead, session_key_duty_id};
    use z0_ledger::stake::ATTESTATION_START_OFFSET as OFFSET;
    // The ledger's rule for a registration of period q in a block at height h (epoch length l).
    let accepts = |p: &FinalityParams, q: u64, h: u64, l: u64| h / l > 0 && h % l >= OFFSET && p.registration_period(&session_key_duty_id(q), h, l) == Some(q);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |below: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % below
    };
    let (mut sets, mut periods) = (0, 0);
    for l in [120, 360, 1440, 2880, 10_080] {
        for n in [1, 10, 60] {
            let mut ks = vec![n, 20, 60, 90, 120, 360, 720, 1440, l];
            ks.sort_unstable();
            ks.dedup();
            for k in ks.into_iter().filter(|k| l % k == 0 && l / k <= 48) {
                let min = min_registration_lead(k);
                let mut rs = vec![min, min + 1, default_registration_lead_for(k, l), l / k + min];
                rs.sort_unstable();
                rs.dedup();
                for (r, a) in rs.into_iter().flat_map(|r| [l, 2 * l, 5 * l].map(|a| (r, a))) {
                    let p = FinalityParams { checkpoint_interval: n, key_period_blocks: k, registration_lead_periods: r, ..FinalityParams::dev(a) };
                    if p.validate_for(l).is_err() {
                        continue;
                    }
                    sets += 1;
                    for q in 1..=(a + 3 * l) / k {
                        let epoch = p.registration_epoch_for(q, l);
                        let heights = p.registration_heights_for(q, l);
                        let inside = |h: u64| heights.is_some_and(|(first, last)| first <= h && h <= last);
                        let (lead_first, lead_end) = (q.saturating_sub(r) * k, q * k);
                        if let Some((first, last)) = heights {
                            periods += 1;
                            assert!(lead_first <= first && last < lead_end, "{p:?} L {l} q {q}");
                            assert_eq!((Some(first / l), Some(last / l)), (epoch, epoch), "{p:?} L {l} q {q}");
                            assert!(first % l >= OFFSET && last + 1 - first >= k.min(l - OFFSET), "{p:?} L {l} q {q}");
                        }
                        // Every voting period that starts K + 60 blocks into epoch 1 or later
                        // can be registered.
                        if p.period_votes(q) && (q - 1) * k >= l + OFFSET {
                            assert!(heights.is_some(), "{p:?} L {l} q {q}");
                        }
                        // Probes: the ends of the lead in each epoch it touches, the ends of
                        // the registration heights and their neighbours, and random heights.
                        let mut probes = vec![lead_first.saturating_sub(1), lead_first, lead_end - 1, lead_end];
                        for e in lead_first / l..=(lead_end - 1) / l {
                            probes.extend([e * l, e * l + OFFSET - 1, e * l + OFFSET, (e + 1) * l - 1]);
                        }
                        if let Some((first, last)) = heights {
                            probes.extend([first - 1, first, last, last + 1]);
                        }
                        probes.extend((0..8).map(|_| lead_first + random(lead_end - lead_first)));
                        for h in probes {
                            assert_eq!(accepts(&p, q, h, l), inside(h), "{p:?} L {l} q {q} h {h}");
                        }
                    }
                }
            }
        }
    }
    assert!(sets > 100 && periods > 10_000, "{sets} parameter sets, {periods} periods");
    // Main: K = 360, L = 2880, R = 8. Epoch E registers the 8 periods 8E + 2 ..= 8E + 9.
    let main = FinalityParams { key_period_blocks: 360, registration_lead_periods: default_registration_lead_for(360, 2880), ..FinalityParams::dev(10 * 2880) };
    main.validate_for(2880).unwrap();
    assert_eq!(main.registration_lead(), 8);
    assert_eq!(main.registration_heights_for(79, 2880), None, "no vote before activation");
    assert_eq!(main.registration_heights_for(80, 2880), Some((9 * 2880 + 60, 10 * 2880 - 1)));
    assert_eq!(main.registration_heights_for(81, 2880), Some((9 * 2880 + 360, 10 * 2880 - 1)));
    assert_eq!(main.registration_heights_for(82, 2880), Some((10 * 2880 + 60, 82 * 360 - 1)));
    assert_eq!(main.registration_heights_for(88, 2880), Some((10 * 2880 + 60, 88 * 360 - 1)));
    assert_eq!(main.registration_heights_for(89, 2880), Some((10 * 2880 + 360, 11 * 2880 - 1)));
    assert_eq!(main.registration_heights_for(90, 2880), Some((11 * 2880 + 60, 90 * 360 - 1)));
}

/// A quorum of a stake that is small against the supply justifies nothing: with a floor the
/// votes are counted, but no checkpoint is justified or final until enough stake is eligible.
#[test]
fn a_quorum_below_the_stake_floor_justifies_nothing() {
    let floor = |num, den| FinalityParams { stake_floor_numerator: num, stake_floor_denominator: den, ..finality() };
    assert!(floor(1, 10).validate().is_ok() && floor(0, 1).validate().is_ok());
    assert!(floor(2, 1).validate().is_err() && floor(1, 0).validate().is_err());

    // Three 1k bonds are nearly all that was issued (the rest is fees): above 9/10 of the
    // supply, below all of it.
    let mut h = setup_with(&[D1000, D1000, D1000], Some(floor(1, 1)));
    let issued = h.l.issued_at(9 * L).unwrap();
    assert!(3 * D1000 < issued && 10 * 3 * D1000 > 9 * issued, "{issued}");
    assert!(!h.l.stake_floor_met(P0));
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l, &[0, 1, 2])]);
    assert_eq!(h.l.link_tally(ROOT, ROOT + 1).weight, 3 * D1000, "the votes are valid and counted");
    assert_eq!((h.l.justified_slot(), h.l.final_slot(), h.l.checkpoint_final_height()), (Some(ROOT), None, None));

    // The same votes with the floor met.
    let mut h = setup_with(&[D1000, D1000, D1000], Some(floor(9, 10)));
    assert!(h.l.stake_floor_met(P0));
    h.mine_to(A + 10);
    let l = h.link(ROOT, ROOT + 1);
    h.block(vec![batch(&l, &[0, 1, 2])]);
    assert_eq!((h.l.justified_slot(), h.l.final_slot(), h.l.checkpoint_final_height()), (Some(ROOT + 1), Some(ROOT), Some(A)));
}

/// Two blocks at one checkpoint height. Both gather a quorum only if a key votes for both, and
/// those two votes are the evidence that ejects it. Once one of them is final its rival's
/// branch is refused, whatever its length.
#[test]
fn conflicting_checkpoints_need_a_double_vote_and_the_final_one_stands() {
    let mut h = setup(&[D1000, D1000, D1000]);
    h.depth = None;
    h.mine_to(A + 9);
    let fork = h.l.tip_id();
    // Branch X: its block at the checkpoint height, justified by keys 0 and 1.
    h.mine_to(A + 10);
    let x = h.link(ROOT, ROOT + 1);
    let x_tip = h.block(vec![batch(&x, &[0, 1])]);
    assert_eq!((h.l.justified_slot(), h.l.final_slot()), (Some(ROOT + 1), Some(ROOT)));

    // Branch Y from below the checkpoint: another block at the same height.
    let mut parent = fork;
    for height in A + 10..=A + 12 {
        parent = h.l.accept_block_full(parent, body(height, 0xCD, &[]), vec![]).unwrap().0;
    }
    h.l.reorganize_to(parent).unwrap();
    let y = h.link(ROOT, ROOT + 1);
    assert_eq!((x.source_id, x.target_slot), (y.source_id, y.target_slot));
    assert_ne!(x.target_id, y.target_id);
    // The one key that did not vote for X is no quorum.
    h.block(vec![batch(&y, &[2])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT));
    // Key 1 signs the rival as well. This branch has not seen its first vote and counts it.
    h.block(vec![batch(&y, &[1])]);
    assert_eq!(h.l.justified_slot(), Some(ROOT + 1));
    // The two signatures are the evidence, valid on either branch.
    let ev = VoteEvidence {
        first: (x, signer(1).sign(&NET.chain, &x).unwrap()),
        second: (y, signer(1).sign(&NET.chain, &y).unwrap()),
        registration: h.atts[1].0.statement.clone(),
        second_registration: None,
    };
    assert_eq!(offence(&x, &y), Some(Offence::Double));
    h.block(vec![ev.to_tx(vec![])]);
    let y_tip = h.l.tip_id();
    assert!(h.l.is_ejected(&h.l.vote_keys(P0)[1].key_id));
    assert_eq!(h.l.ejected_keys().len(), 1);

    // X goes on and finalizes its checkpoint. The node finalizes that height.
    h.l.reorganize_to(x_tip).unwrap();
    assert!(h.l.ejected_keys().is_empty(), "the evidence was on the other branch");
    h.block(vec![ev.to_tx(vec![])]);
    h.mine_to(A + 20);
    let next = h.link(ROOT + 1, ROOT + 2);
    h.block(vec![batch(&next, &[0, 2])]);
    assert_eq!(h.l.checkpoint_final_height(), Some(A + 10));
    h.l.finalize(A + 10).unwrap();
    let tip = h.l.tip_id();

    // The rival checkpoint is below the final height: its branch is gone for this node.
    assert!(matches!(h.l.reorganize_to(y_tip), Err(LedgerError::UnknownBlock | LedgerError::AtOrBelowFinalized)));
    assert!(matches!(h.l.accept_block_full(fork, body(A + 10, 0xCD, &[]), vec![]), Err(LedgerError::AtOrBelowFinalized)));
    assert_eq!((h.l.tip_id(), h.l.finalized_height()), (tip, A + 10));
}

/// A checkpoint every 5 blocks: a block is final 6 to 10 blocks after it, and a checkpoint
/// that got no quorum costs one interval.
#[test]
fn five_block_checkpoints_are_final_within_ten_blocks() {
    let mut h = setup_with(&[D1000, D1000, D1000], Some(FinalityParams { checkpoint_interval: 5, ..finality() }));
    let r = A / 5;
    // `H::link` assumes ten blocks per slot; the key period of slot t here is t * 5 / K.
    let link = |h: &H, s: u64, t: u64| VoteLink { period: t * 5 / K, ..h.link(s, t) };
    // Blocks A+1 ..= A+5 belong to checkpoint r+1 at height A+5.
    h.mine_to(A + 5);
    h.block(vec![batch(&link(&h, r, r + 1), &[0, 1, 2])]);
    assert_eq!((h.l.justified_slot(), h.l.checkpoint_final_height()), (Some(r + 1), Some(A)));
    h.mine_to(A + 10);
    h.block(vec![batch(&link(&h, r + 1, r + 2), &[0, 1, 2])]);
    // At height A+11 the block A+1 is final after 10 blocks, the block A+5 after 6.
    assert_eq!((h.tip(), h.l.checkpoint_final_height()), (A + 11, Some(A + 5)));

    // Checkpoint r+3 gets no vote at all. The honest link skips it and finality goes on.
    h.mine_to(A + 20);
    let skip = link(&h, r + 2, r + 4);
    assert_eq!(h.l.vote_target(), Some(skip));
    h.block(vec![batch(&skip, &[0, 1, 2])]);
    assert_eq!((h.l.justified_slot(), h.l.checkpoint_final_height()), (Some(r + 4), Some(A + 5)));
    h.mine_to(A + 25);
    h.block(vec![batch(&link(&h, r + 4, r + 5), &[0, 1, 2])]);
    assert_eq!((h.tip(), h.l.checkpoint_final_height()), (A + 26, Some(A + 20)));
}

/// Vote sizes behind the block limit: one vote is 4,631 bytes, a batch header 153.
#[test]
fn vote_bytes_per_checkpoint() {
    use z0_ledger::finality::{MAX_BLOCK_VOTE_BYTES, VOTE_ENTRY_BYTES, VOTE_HEADER_BYTES};
    assert_eq!((VOTE_ENTRY_BYTES, VOTE_HEADER_BYTES, MAX_BLOCK_VOTE_BYTES), (4631, 153, 1 << 20));
    assert_eq!((MAX_BLOCK_VOTE_BYTES - VOTE_HEADER_BYTES) / VOTE_ENTRY_BYTES, 226);
    // Bytes on chain for one checkpoint when every key votes (2/3 justify it, the rest follow).
    for (keys, bytes) in [(10usize, 46_467usize), (100, 463_257), (300, 1_389_457)] {
        assert_eq!(VoteBatch::encoded_len(keys), bytes);
    }
}
