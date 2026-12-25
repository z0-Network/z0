//! Staking P4 in the ledger, with the DEV-NATIVE stake verifier (feature `dev-stake-native`,
//! enabled for this crate's tests only). Every stake "proof" is a revealed P1 private witness;
//! the ledger derives every context itself. No PoW here (see z0-node/tests/staking.rs).

mod stake_fixtures;

use std::collections::HashSet;

use stake_fixtures::*;
use z0_core::{unverified_reward_blocks_remaining, Amount, STAKING_EPOCH_BLOCKS as L};
use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::stake::{stake_leaf, within_block_limits, MAX_BLOCK_ATTESTATIONS};
use z0_ledger::{
    block_id, block_id_full, decode_block_body, decode_body, encode_block_body, encode_body, Accepted, BlockBody, BlockId,
    ChainParams, DurableLedger, NativeStakeVerifier, Ledger, LedgerError, PaymentProofVerifier, StakeKind, StakeReject,
    StakeTx,
};
use z0_relation::{Digest64, TransportContext, OriginKindClaim, OriginRecord, RECIPIENT_NOTE_VERSION};
use z0_stake::TransportAttestationContext;

const NET: Net = Net { chain: [0x31; 32], protocol: 1, tag: [0x42; 32] };
const DEPTH: u64 = 60;

fn params() -> ChainParams {
    ChainParams { chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag, anchor_window: 720, payment_window: 240 }
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

fn new_ledger(stake: bool) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
    if stake {
        l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
    }
    l.set_finality_depth(Some(DEPTH)).unwrap();
    l
}

fn header(height: u64, tag: u8) -> [u8; 64] {
    let mut h = [tag; 64];
    h[..8].copy_from_slice(&height.to_be_bytes());
    h
}

#[derive(Clone)]
struct Leaf {
    commitment: Digest64,
    height: u64,
    reward: bool,
}

enum Op {
    Accept(BlockId, BlockBody, Vec<StakeTx>),
    Finalize(u64),
}

/// The ledger plus the best-chain leaves (like the node's leaf index) and an op log.
struct H {
    l: Ledger,
    leaves: Vec<Leaf>,
    counts: Vec<usize>,
    finality: bool,
    log: Vec<Op>,
}

impl H {
    fn new() -> Self {
        H { l: new_ledger(true), leaves: vec![], counts: vec![0], finality: true, log: vec![] }
    }

    fn tip(&self) -> u64 {
        self.l.tip_height()
    }

    fn body(&self, coins: &[&Coin]) -> BlockBody {
        let height = self.tip() + 1;
        BlockBody {
            header_commitment: header(height, 0xAB),
            reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
            payments: vec![],
            reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
            aggregate: None,
        }
    }

    fn block(&mut self, coins: &[&Coin], stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
        let height = self.tip() + 1;
        let body = self.body(coins);
        let parent = self.l.tip_id();
        let (id, how) = self.l.accept_block_full(parent, body.clone(), stake.clone())?;
        assert_eq!(how, Accepted::Connected);
        self.log.push(Op::Accept(parent, body, stake.clone()));
        for c in coins {
            self.leaves.push(Leaf { commitment: c.commitment(NET.chain, NET.protocol), height, reward: true });
        }
        for tx in &stake {
            if let Some((commitment, reward, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push(Leaf { commitment, height, reward });
            }
        }
        self.counts.push(self.leaves.len());
        assert_eq!(self.leaves.len() as u64, self.l.note_count());
        if self.finality && height > DEPTH {
            self.l.finalize(height - DEPTH).unwrap();
            self.log.push(Op::Finalize(height - DEPTH));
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

    /// Note-tree path of `c` under the root after `anchor_height`.
    fn note_path(&self, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
        let count = self.counts[anchor_height as usize];
        let commitments: Vec<Digest64> = self.leaves[..count].iter().map(|l| l.commitment).collect();
        let index = self.index(c);
        let (root, siblings) = note_path(&NET.chain, &commitments, index).unwrap();
        assert_eq!(Some(root), self.l.note_root_at(anchor_height));
        (index as u64, siblings)
    }

    fn origin_record(&self, leaf: &Leaf) -> OriginRecord {
        let kind = if leaf.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
        OriginRecord::new(NET.chain, leaf.commitment, RECIPIENT_NOTE_VERSION, NET.protocol, NET.tag, leaf.height, kind)
    }

    /// Origin index and path of `c` in the origin snapshot at `r`.
    fn origin_path(&self, c: &Digest64, r: u64) -> (u64, Vec<Digest64>, u64) {
        let (count, root) = self.l.origin_snapshot_at(r).unwrap();
        let records: Vec<Digest64> = self.leaves[..count as usize].iter().map(|l| self.origin_record(l).commitment()).collect();
        let index = self.index(c);
        let (got, siblings) = origin_path(&NET.chain, &records, index).unwrap();
        assert_eq!(got, root);
        (index as u64, siblings, self.leaves[index].height)
    }

    /// Anchor height for a proof at reference `r`: the newest root at or below r that is final
    /// on the branch for the next block.
    fn anchor_height(&self, r: u64) -> u64 {
        self.l.branch_final_height(self.l.tip_height()).min(r)
    }

    fn create(&self, bond: &Bond, coin: &Coin, r: u64) -> StakeTx {
        let a = self.anchor_height(r);
        let c = coin.commitment(NET.chain, NET.protocol);
        let (leaf_index, siblings) = self.note_path(&c, a);
        let (origin_index, origin_siblings, origin_height) = self.origin_path(&c, r);
        let context = self.l.bond_create_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        let input = Input { coin, leaf_index, siblings, origin_height, origin_index, origin_siblings };
        bond_create(&NET, bond, &[input], &context, FEE)
    }

    fn exit(&self, bond: &Bond, r: u64) -> (StakeTx, Digest64) {
        let a = self.anchor_height(r);
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), a);
        let context = self.l.bond_exit_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        bond_exit(&NET, bond, leaf_index, siblings, &context, FEE)
    }

    fn attest(&self, bond: &Bond, context: &TransportAttestationContext, fresh: u8) -> (StakeTx, z0_stake::AttestationStatement) {
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), context.epoch * L);
        attest(&NET, bond, leaf_index, siblings, context, fresh)
    }
}

fn stake_error(r: Result<BlockId, LedgerError>) -> StakeReject {
    match r {
        Err(LedgerError::Stake { reason, .. }) => reason,
        other => panic!("expected a stake refusal, got {other:?}"),
    }
}

fn proof_error(r: Result<BlockId, LedgerError>, needle: &str) {
    match stake_error(r) {
        StakeReject::Proof(e) => assert!(e.contains(needle), "{e}"),
        other => panic!("expected a proof refusal containing {needle}, got {other:?}"),
    }
}

fn coin_a() -> Coin {
    Coin::new(NET.chain, 0x20, D1000 + FEE)
}
fn coin_b() -> Coin {
    Coin::new(NET.chain, 0x21, D1000 + FEE)
}
fn bond_a() -> Bond {
    Bond { seed: 0x40, denomination: D1000, creation_epoch: 7, term: 30 }
}
fn bond_b() -> Bond {
    Bond { seed: 0x50, denomination: D1000, creation_epoch: 7, term: 30 }
}

/// Mint two coins at height 1, mature them (10080 blocks), create bonds A and B at height
/// 10081 (epoch 7: activation 9, unlock 39). Returns the harness at tip 10081.
fn bonded(finality_after_create: bool) -> (H, BlockId, Digest64) {
    let mut h = H::new();
    let (ca, cb) = (coin_a(), coin_b());
    h.block(&[&ca, &cb], vec![]).unwrap();
    // r = 10079: the reward origin (height 1) is 10079 blocks old at r + 1 -> immature.
    h.mine_to(10_079);
    let early = h.create(&bond_a(), &ca, 10_079);
    assert!(matches!(h.l.precheck_stake_tx(&early), Err(StakeReject::Proof(e)) if e.contains("ImmatureReward")));
    h.mine_to(10_080);
    let fork = (h.l.tip_id(), h.l.state_digest());
    h.finality = finality_after_create;
    let (ta, tb) = (h.create(&bond_a(), &ca, 10_080), h.create(&bond_b(), &cb, 10_080));
    assert_eq!(h.l.precheck_stake_tx(&ta).unwrap().kind, StakeKind::BondCreate);
    h.block(&[], vec![ta, tb]).unwrap();
    (h, fork.0, fork.1)
}

#[test]
fn stake_section_encoding_and_block_ids_are_unchanged_without_stake() {
    let body = BlockBody { header_commitment: [7; 64], reward_outputs: vec![[1; 64]], payments: vec![], reward_openings: vec![vec![1, 2, 3]], aggregate: None };
    assert_eq!(encode_block_body(&body, &[]), encode_body(&body));
    assert_eq!(block_id_full(&[9; 64], 5, &body, &[]), block_id(&[9; 64], 5, &body));
    let tx = StakeTx { kind: StakeKind::Attestation, statement: vec![1; 10], proof: vec![2; 20], reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
    let bytes = encode_block_body(&body, std::slice::from_ref(&tx));
    assert_eq!(decode_block_body(&bytes), Some((body.clone(), vec![tx.clone()])));
    assert_eq!(decode_body(&bytes), None, "decode_body refuses a stake section rather than dropping it");
    assert_eq!(decode_block_body(&encode_body(&body)), Some((body.clone(), vec![])));
    assert_ne!(block_id_full(&[9; 64], 5, &body, std::slice::from_ref(&tx)), block_id(&[9; 64], 5, &body));
    // An empty stake section is not canonical; trailing bytes and unknown kinds are refused.
    let mut empty = encode_body(&body);
    empty.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(decode_block_body(&empty), None);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode_block_body(&trailing), None);
    let mut kind = encode_body(&body);
    kind.extend_from_slice(&1u32.to_be_bytes());
    kind.push(9);
    assert_eq!(decode_block_body(&kind), None);
    // Per-kind limits are separate from MAX_BLOCK_PAYMENTS.
    assert!(within_block_limits(&vec![tx.clone(); MAX_BLOCK_ATTESTATIONS]));
    assert!(!within_block_limits(&vec![tx; MAX_BLOCK_ATTESTATIONS + 1]));
}

/// AG-1: suite 1 is encoded nowhere; another suite adds a trailing section to the body bytes,
/// the block id and the body root, round-trips canonically, and is refused by the ledger.
#[test]
fn stake_proof_suites_encode_only_when_not_default() {
    let body = BlockBody { header_commitment: [7; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
    let a = StakeTx::new(StakeKind::Attestation, vec![1; 10], vec![2; 20], 0);
    let b = StakeTx { proof_suite: 2, ..a.clone() };
    let one = encode_block_body(&body, &[a.clone(), a.clone()]);
    let two = encode_block_body(&body, &[a.clone(), b.clone()]);
    assert_eq!(two.len(), one.len() + 4 + 4 + 6, "marker, count, one (index, suite)");
    assert_eq!(&two[..one.len()], &one[..], "the default-suite prefix is unchanged");
    assert_eq!(decode_block_body(&two), Some((body.clone(), vec![a.clone(), b.clone()])));
    assert_ne!(block_id_full(&[9; 64], 5, &body, &[a.clone(), b.clone()]), block_id_full(&[9; 64], 5, &body, &[a.clone(), StakeTx { proof_suite: 1, ..b.clone() }]));
    // A section that lists a default suite, or an index out of range, is not canonical.
    let mut bad = one.clone();
    bad.extend_from_slice(&(u32::MAX - 1).to_be_bytes());
    bad.extend_from_slice(&1u32.to_be_bytes());
    bad.extend_from_slice(&0u32.to_be_bytes());
    bad.extend_from_slice(&1u16.to_be_bytes());
    assert_eq!(decode_block_body(&bad), None);
    let mut bad = one;
    bad.extend_from_slice(&(u32::MAX - 1).to_be_bytes());
    bad.extend_from_slice(&1u32.to_be_bytes());
    bad.extend_from_slice(&2u32.to_be_bytes());
    bad.extend_from_slice(&2u16.to_be_bytes());
    assert_eq!(decode_block_body(&bad), None);
    let l = new_ledger(true);
    assert_eq!(l.precheck_stake_tx(&b), Err(StakeReject::UnknownProofSuite));
}

/// Stake proof suites >= 2 (AG-1): a registered suite verifies its own transactions inside its
/// window, suite 1 is unchanged, vote kinds stay suite 1, and the registry is fixed before the
/// first block. The dev-native verifier stands in for a second proof system here.
#[test]
fn registered_stake_suites_verify_their_transactions() {
    use z0_ledger::StakeSuite;
    let mut h = H::new();
    let suite = |suite: u16, activation_height: u64, sunset_height: Option<u64>| StakeSuite {
        suite,
        protocol_version: NET.protocol,
        activation_height,
        sunset_height,
        verifier: Box::new(NativeStakeVerifier),
    };
    for bad in [vec![suite(1, 0, None)], vec![suite(2, 5, Some(5))], vec![suite(2, 0, None), suite(2, 1, None)]] {
        assert!(matches!(h.l.set_stake_suites(bad), Err(LedgerError::InvalidStakeSuites(_))));
    }
    h.l.set_stake_suites(vec![suite(2, 10_081, Some(10_082)), suite(3, 20_000, None)]).unwrap();
    assert_eq!(h.l.stake_suites(), vec![(2, NET.protocol, 10_081, Some(10_082)), (3, NET.protocol, 20_000, None)]);
    let (ca, cb) = (coin_a(), coin_b());
    h.block(&[&ca, &cb], vec![]).unwrap();
    assert_eq!(h.l.set_stake_suites(vec![]), Err(LedgerError::StakeSuitesLocked));
    h.mine_to(10_080);
    // next block 10081: suite 2 active, suite 3 not yet, suite 9 unknown
    let ta = StakeTx { proof_suite: 2, ..h.create(&bond_a(), &ca, 10_080) };
    assert_eq!(h.l.precheck_stake_tx(&ta).unwrap().kind, StakeKind::BondCreate);
    let tb = h.create(&bond_b(), &cb, 10_080);
    for s in [3, 9] {
        assert_eq!(h.l.precheck_stake_tx(&StakeTx { proof_suite: s, ..tb.clone() }), Err(StakeReject::UnknownProofSuite), "suite {s}");
    }
    // vote batches carry no proof: suite 1 only; vote evidence names the suite of the
    // registration proof it carries (an active one)
    let v = StakeTx { kind: StakeKind::VoteBatch, statement: vec![], proof: vec![], reference_height: 0, proof_suite: 2 };
    assert_eq!(h.l.precheck_stake_tx(&v), Err(StakeReject::UnknownProofSuite));
    let e = StakeTx { kind: StakeKind::VoteEvidence, statement: vec![], proof: vec![], reference_height: 0, proof_suite: 3 };
    assert_eq!(h.l.precheck_stake_tx(&e), Err(StakeReject::UnknownProofSuite), "suite 3 not active");
    assert_ne!(h.l.precheck_stake_tx(&StakeTx { proof_suite: 2, ..e }), Err(StakeReject::UnknownProofSuite), "suite 2 is active");
    h.block(&[], vec![ta.clone()]).unwrap();
    assert!(h.l.bond(&bond_a().commitment(&NET)).is_some());
    // block 10082: suite 2 has its sunset; the same transaction under suite 1 is still valid
    let tb = h.create(&bond_b(), &cb, 10_081);
    assert_eq!(h.l.precheck_stake_tx(&StakeTx { proof_suite: 2, ..tb.clone() }), Err(StakeReject::UnknownProofSuite), "after sunset");
    assert_eq!(h.l.precheck_stake_tx(&tb).unwrap().kind, StakeKind::BondCreate);
    // the suite-2 block round-trips through the block encoding (its trailing suite section)
    let body = h.body(&[]);
    assert_eq!(decode_block_body(&encode_block_body(&body, &[ta.clone()])), Some((body, vec![ta])));
}

#[test]
fn stake_transactions_are_refused_without_a_stake_verifier() {
    let mut l = new_ledger(false);
    assert!(!l.stake_enabled());
    let tx = StakeTx { kind: StakeKind::BondCreate, statement: vec![1], proof: vec![], reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
    let body = BlockBody { header_commitment: [1; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
    let r = l.accept_block_full(l.genesis_id(), body.clone(), vec![tx]);
    assert!(matches!(r, Err(LedgerError::Stake { index: 0, .. })), "{r:?}");
    l.accept_block(l.genesis_id(), body).unwrap();
    assert_eq!(l.set_stake_verifier(Box::new(NativeStakeVerifier)), Err(LedgerError::StakeVerifierLocked));
}

#[test]
fn dev_native_staking_lifecycle() {
    let (mut h, _, _) = bonded(true);
    let (a, b) = (bond_a(), bond_b());
    // Registry: public denomination and terms, W_elig from active cohorts.
    let ra = h.l.bond(&a.commitment(&NET)).unwrap().clone();
    assert_eq!((ra.denomination, ra.term_epochs, ra.creation_epoch, ra.activation_epoch, ra.unlock_epoch, ra.height), (D1000, 30, 7, 9, 39, 10_081));
    assert_eq!(h.l.bonds().len(), 2);
    assert_eq!((h.l.eligible_weight(8), h.l.eligible_weight(9), h.l.eligible_weight(38), h.l.eligible_weight(39)), (0, 2 * D1000, 2 * D1000, 0));
    assert_eq!(h.l.total_fees(), 2 * u128::from(FEE));
    // The creation inputs are spent: a second creation from coin A is refused.
    let again = h.create(&Bond { seed: 0x70, ..bond_a() }, &coin_a(), 10_080);
    assert!(matches!(h.l.precheck_stake_tx(&again), Err(StakeReject::NullifierSpent | StakeReject::ReferenceOutOfWindow | StakeReject::WrongEpoch)));

    // ---- Epoch 9: attestation window opens at 9*1440 + 60 = 13020.
    h.mine_to(9 * L + 58);
    assert!(h.l.attestation_context().is_none(), "next block 13019 is before the +60 start");
    let b8 = h.l.epoch_supply().epoch_budget(8).unwrap().budget();
    assert_eq!(b8.atomic(), L * 480_000_000, "B_8 = 1440 blocks x 4.8 Z0");
    let early = TransportAttestationContext {
        chain_id: NET.chain,
        protocol_version: NET.protocol,
        validation_tag: NET.tag,
        snapshot_anchor: h.l.snapshot_anchor(9).unwrap(),
        epoch: 9,
        checkpoint_id: h.l.checkpoint_id(9).unwrap(),
        reward_budget: b8,
        eligible_weight: Amount::from_atomic(h.l.eligible_weight(9)),
    };
    let (ta, sa) = h.attest(&a, &early, 0x80);
    assert_eq!(stake_error(h.block(&[], vec![ta.clone()])), StakeReject::OutsideAttestationWindow);
    h.mine_to(9 * L + 59);
    let ctx9 = h.l.attestation_context().unwrap();
    assert_eq!(ctx9, early);
    let issued = h.l.total_issued();
    h.block(&[], vec![ta]).unwrap();
    let claim = sa.claim.amount.atomic();
    assert_eq!(u128::from(claim), u128::from(b8.atomic()) * u128::from(D1000) / u128::from(2 * D1000), "floor(D * B_8 / W_elig(9))");
    assert_eq!(h.l.total_issued(), issued + claim, "the claim is issued; the coinbase pays no staking");
    assert_eq!(h.l.epoch_supply().epoch_budget(8).unwrap().claimed().atomic(), claim);
    let tally = h.l.tally(9);
    assert_eq!((tally.count, tally.weight), (1, D1000));
    let vote = h.l.vote(&a.vote_nullifier(&NET, 9)).unwrap().clone();
    assert_eq!((vote.epoch, vote.claim_amount, vote.height), (9, claim, 9 * L + 60));
    // The claim note is a reward-class leaf (10080-block maturity) with a Staking opening.
    let claim_leaf = h.leaves[h.index(&claim_commitment(&sa))].clone();
    assert!(claim_leaf.reward);
    assert_eq!(claim_leaf.height, 9 * L + 60);

    // ---- Double attestation (same bond, same epoch, fresh claim) is refused.
    let (twice, _) = h.attest(&a, &ctx9, 0x90);
    assert_eq!(h.l.precheck_stake_tx(&twice), Err(StakeReject::VoteNullifierUsed));
    assert_eq!(stake_error(h.block(&[], vec![twice])), StakeReject::VoteNullifierUsed);
    // A wrong claim amount, checkpoint or W_elig is refused before any proof work.
    let mut wrong = ctx9.clone();
    wrong.eligible_weight = Amount::from_atomic(3 * D1000);
    assert_eq!(h.l.precheck_stake_tx(&h.attest(&b, &wrong, 0x81).0), Err(StakeReject::WrongRewardInputs));

    // ---- Bond B attests C_9, then equivocates with a fork checkpoint.
    let ctx9 = h.l.attestation_context().unwrap();
    let (tb, _) = h.attest(&b, &ctx9, 0xA0);
    h.block(&[], vec![tb.clone()]).unwrap();
    assert_eq!(h.l.epoch_supply().claimable(8).atomic(), 0, "two claims of B_8 / 2 use all of B_8");
    let mut fork = ctx9.clone();
    fork.checkpoint_id = [0xEE; 64];
    let (tb_fork, _) = h.attest(&b, &fork, 0xA4);
    assert_eq!(h.l.precheck_stake_tx(&tb_fork), Err(StakeReject::WrongCheckpoint));
    // Evidence for a vote this branch never accepted is refused (before any proof work).
    let ghost = Bond { seed: 0x60, ..bond_a() };
    let (g1, _) = attest(&NET, &ghost, 0, vec![[0; 64]; 32], &ctx9, 0xB0);
    let (g2, _) = attest(&NET, &ghost, 0, vec![[0; 64]; 32], &fork, 0xB4);
    assert_eq!(h.l.precheck_stake_tx(&evidence(&g1, &g2)), Err(StakeReject::EvidenceVoteUnknown));
    // Two attestations of the same checkpoint are not equivocation.
    let (tb_same, _) = h.attest(&b, &ctx9, 0xA8);
    assert!(matches!(h.l.precheck_stake_tx(&evidence(&tb, &tb_same)), Err(StakeReject::NotEquivocation(_))));
    let w10_before = h.l.eligible_weight(10);
    let proof = evidence(&tb, &tb_fork);
    h.block(&[], vec![proof.clone()]).unwrap();
    assert!(h.l.is_slashed(&b.exit_tag(&NET)));
    let slash = h.l.slashes()[0].clone();
    assert_eq!((slash.equivocation_epoch, slash.denomination, slash.weight_from, slash.weight_until), (9, D1000, 10, 39));
    assert_eq!(w10_before, 2 * D1000);
    assert_eq!((h.l.eligible_weight(9), h.l.eligible_weight(10), h.l.eligible_weight(38)), (2 * D1000, D1000, D1000));
    assert_eq!(h.l.precheck_stake_tx(&proof), Err(StakeReject::AlreadySlashed));

    // ---- Epoch 10: A is paid the whole B_9 (W_elig(10) = 1000 Z0); B's future votes are refused.
    h.mine_to(10 * L + 59);
    let ctx10 = h.l.attestation_context().unwrap();
    assert_eq!(ctx10.eligible_weight.atomic(), D1000);
    let (b_late, _) = h.attest(&b, &ctx10, 0xC0);
    assert_eq!(h.l.precheck_stake_tx(&b_late), Err(StakeReject::VoteNullifierSlashed));
    let (a10, s10) = h.attest(&a, &ctx10, 0xC4);
    h.block(&[], vec![a10]).unwrap();
    assert_eq!(s10.claim.amount, ctx10.reward_budget);

    // ---- Epoch 11: nobody attests. B_10 expires with the first block of epoch 12, never issued.
    h.mine_to(11 * L + 59);
    let ctx11 = h.l.attestation_context().unwrap();
    let (late, _) = h.attest(&a, &ctx11, 0xD0);
    h.mine_to(12 * L - 1);
    let b10 = h.l.epoch_supply().epoch_budget(10).unwrap();
    assert_eq!(b10.claimed().atomic(), 0);
    let issued = h.l.total_issued();
    h.block(&[], vec![]).unwrap();
    assert!(h.l.epoch_supply().epoch_budget(10).is_none(), "the claim window of epoch 10 closed");
    assert_eq!(h.l.total_issued(), issued, "expired budget is never issued");
    assert_eq!(h.l.precheck_stake_tx(&late), Err(StakeReject::OutsideAttestationWindow), "an epoch-11 attestation in epoch 12");
    let claims: u64 = [9u64, 10].iter().map(|e| h.l.tally(*e).weight).sum::<u64>();
    assert_eq!(claims, 3 * D1000);
    assert_eq!(h.l.total_issued(), 2 * (D1000 + FEE) + b8.atomic() + ctx10.reward_budget.atomic(), "coins + B_8 + B_9, nothing else");

    // ---- The claim note matures after 10080 blocks (reward origin at its block height).
    let (_, _, origin_height) = h.origin_path(&claim_commitment(&sa), h.tip());
    assert_eq!(origin_height, 9 * L + 60);
    assert_eq!(unverified_reward_blocks_remaining(origin_height + 10_078, origin_height), Ok(1));
    assert_eq!(unverified_reward_blocks_remaining(origin_height + 10_079, origin_height), Ok(0));

    // ---- Exit: A unlocks at 39, exits from epoch 46 = unlock + 7. B is forfeited.
    h.mine_to(45 * L - 1);
    let (too_early, _) = h.exit(&a, 45 * L - 1);
    proof_error(h.block(&[], vec![too_early]), "ExitBeforeUnlock");
    h.mine_to(46 * L - 1);
    let (exit_b, _) = h.exit(&b, 46 * L - 1);
    assert_eq!(h.l.precheck_stake_tx(&exit_b), Err(StakeReject::ExitTagSlashed));
    let (exit_a, output) = h.exit(&a, 46 * L - 1);
    let fees = h.l.total_fees();
    h.block(&[], vec![exit_a.clone()]).unwrap();
    assert!(!h.leaves[h.index(&output)].reward, "the principal returns as an ordinary note (no new maturity)");
    assert_eq!(h.l.total_fees(), fees + u128::from(FEE));
    assert_eq!(h.l.precheck_stake_tx(&exit_a), Err(StakeReject::NullifierSpent));
    assert_eq!(stake_error(h.block(&[], vec![exit_b])), StakeReject::ExitTagSlashed);
}

#[test]
fn reorg_reverts_all_staking_state() {
    let (mut h, fork_id, fork_digest) = bonded(false);
    let (a, b) = (bond_a(), bond_b());
    h.mine_to(9 * L + 59);
    let ctx = h.l.attestation_context().unwrap();
    let (ta, _) = h.attest(&a, &ctx, 0x80);
    let (tb, _) = h.attest(&b, &ctx, 0x84);
    let mut fork = ctx.clone();
    fork.checkpoint_id = [0xEE; 64];
    let (tb_fork, _) = h.attest(&b, &fork, 0x88);
    h.block(&[], vec![ta, tb.clone()]).unwrap();
    h.block(&[], vec![evidence(&tb, &tb_fork)]).unwrap();
    let main_tip = h.l.tip_id();
    let main_digest = h.l.state_digest();
    let main_issued = h.l.total_issued();
    assert_eq!((h.l.bonds().len(), h.l.slashes().len(), h.l.tally(9).count), (2, 1, 2));

    // A longer empty branch from height 10080 (before the bonds) wins.
    let mut parent = fork_id;
    for height in 10_081..=h.tip() + 1 {
        let body = BlockBody { header_commitment: header(height, 0x5B), reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        let (id, how) = h.l.accept_block(parent, body).unwrap();
        assert_eq!(how, Accepted::StoredSideBranch);
        parent = id;
    }
    h.l.reorganize_to(parent).unwrap();
    assert!(h.l.bonds().is_empty() && h.l.slashes().is_empty() && h.l.tallies().is_empty());
    assert!(h.l.vote(&a.vote_nullifier(&NET, 9)).is_none());
    assert!(!h.l.is_slashed(&b.exit_tag(&NET)));
    assert_eq!(h.l.eligible_weight(9), 0);
    assert_eq!(h.l.total_issued(), 2 * (D1000 + FEE), "no claims on the empty branch");
    assert_eq!(h.l.epoch_supply().epoch_budget(8).unwrap().claimed().atomic(), 0);
    let input = coin_a().note(NET.chain, NET.protocol).nullifier(&nf(0x20)).unwrap();
    assert!(!h.l.is_spent(&input), "bond creation inputs are released");
    // Back to the staking branch: identical state, slash and all.
    h.l.reorganize_to(main_tip).unwrap();
    assert_eq!((h.l.state_digest(), h.l.total_issued()), (main_digest, main_issued));
    assert!(h.l.is_slashed(&b.exit_tag(&NET)) && h.l.is_spent(&input));
    // And to the fork point: exactly the state before any stake transaction.
    h.l.reorganize_to(fork_id).unwrap();
    assert_eq!(h.l.state_digest(), fork_digest);
}

#[test]
fn durable_journal_replays_staking_state() {
    let (mut h, _, _) = bonded(true);
    h.mine_to(9 * L + 59);
    let ctx = h.l.attestation_context().unwrap();
    let (ta, _) = h.attest(&bond_a(), &ctx, 0x80);
    h.block(&[], vec![ta]).unwrap();
    let digest = h.l.state_digest();
    // tmpfs where available: thousands of fsynced records.
    let base = if std::path::Path::new("/dev/shm").is_dir() { std::path::PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let path = base.join(format!("z0-ledger-staking-{}.journal", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let open = |p: &std::path::Path| DurableLedger::open_configured(p, new_ledger(true));
    {
        let (mut d, _) = open(&path).unwrap();
        for op in h.log.drain(..) {
            match op {
                Op::Accept(parent, body, stake) => {
                    d.accept_block_full(parent, body, stake).unwrap();
                }
                Op::Finalize(height) => d.finalize(height).unwrap(),
            }
        }
        assert_eq!(d.ledger().state_digest(), digest);
    }
    let (d, report) = open(&path).unwrap();
    assert!(report.records_replayed > 9 * L);
    assert_eq!(d.ledger().state_digest(), digest);
    assert_eq!(d.ledger().tally(9).count, 1);
    assert_eq!(d.ledger().bonds().len(), 2);
    // Replaying without the stake verifier refuses (the journal holds stake transactions).
    let refused = DurableLedger::open(&path, params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
    assert!(refused.is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn template_selection_keeps_valid_stake_transactions_only() {
    let (mut h, _, _) = bonded(true);
    h.mine_to(9 * L + 59);
    let ctx = h.l.attestation_context().unwrap();
    let (ta, _) = h.attest(&bond_a(), &ctx, 0x80);
    let (ta2, _) = h.attest(&bond_a(), &ctx, 0x84);
    let (tb, _) = h.attest(&bond_b(), &ctx, 0x88);
    // ta2 repeats ta's vote nullifier: dropped. Order is kept.
    let picked = h.l.select_stake_txs(&[ta.clone(), ta2, tb.clone()], &HashSet::new());
    assert_eq!(picked, vec![ta, tb]);
    h.block(&[], picked).unwrap();
    assert_eq!(h.l.tally(9).count, 2);
}

#[test]
fn a_recording_ledger_keeps_the_bond_creations_epoch_roots_attest() {
    use sha3::{Digest, Sha3_512};
    use z0_ledger::epoch::EpochEntry;
    let mut h = H::new();
    h.l.record_epochs(true);
    let (ca, cb) = (coin_a(), coin_b());
    h.block(&[&ca, &cb], vec![]).unwrap();
    h.mine_to(10_080);
    let (ta, tb) = (h.create(&bond_a(), &ca, 10_080), h.create(&bond_b(), &cb, 10_080));
    h.block(&[], vec![ta.clone(), tb.clone()]).unwrap();
    let blocks = h.l.epoch_blocks(10_080, 10_082).unwrap();
    assert!(blocks[0].entries.is_empty());
    let entries = &blocks[1].entries;
    let digest = |t: &StakeTx| -> Digest64 { Sha3_512::digest(&t.statement).into() };
    let shape = |e: &EpochEntry| (e.kind, e.suite, e.statement);
    assert_eq!(entries.iter().map(shape).collect::<Vec<_>>(), vec![(StakeKind::BondCreate as u8, 1, digest(&ta)), (StakeKind::BondCreate as u8, 1, digest(&tb))]);
    assert!(!entries[0].context.is_empty());
    assert_eq!(entries[0].context, entries[1].context, "same anchor and reference height");
}

/// The dev rules with the long claim window from epoch 21, as main has it from height 60,480.
fn long_window_harness() -> H {
    let params: &'static z0_core::EmissionParams =
        Box::leak(Box::new(z0_core::EmissionParams { long_claim_window_from: Some(21 * L), ..*z0_core::EmissionParams::dev() }));
    let mut h = H::new();
    h.l.set_emission(params).unwrap();
    h
}

/// Across the activation of the long window: the budget whose one-epoch window closed before
/// it expires as before; the one still open at the activation, and every later one, takes
/// attestations for seven epochs, at any height, each bond once per epoch.
#[test]
fn late_attestations_are_accepted_while_the_long_window_is_open() {
    let mut h = long_window_harness();
    assert_eq!(h.l.emission().long_claim_window_from, Some(21 * L));
    let (ca, cb) = (coin_a(), coin_b());
    h.block(&[&ca, &cb], vec![]).unwrap();
    h.mine_to(10_080);
    let (ta, tb) = (h.create(&bond_a(), &ca, 10_080), h.create(&bond_b(), &cb, 10_080));
    h.block(&[], vec![ta, tb]).unwrap();
    let (a, b) = (bond_a(), bond_b());

    // Epoch 19 as before: A attests, B does not. Its budget (B_18) expires with epoch 20.
    h.mine_to(19 * L + 59);
    let ctx19 = h.l.attestation_context().unwrap();
    assert!(h.l.late_attestation_epochs().is_empty());
    h.block(&[], vec![h.attest(&a, &ctx19, 0x80).0]).unwrap();
    // Epoch 20: nobody attests. Its budget B_19 has the one-epoch window: closed at 60,480.
    h.mine_to(20 * L + 59);
    let ctx20 = h.l.attestation_context().unwrap();
    let (late20, _) = h.attest(&a, &ctx20, 0x81);
    h.mine_to(21 * L - 1);
    assert!(h.l.epoch_supply().epoch_budget(18).is_none() && h.l.epoch_supply().epoch_budget(19).is_some());
    let issued = h.l.total_issued();
    h.block(&[], vec![]).unwrap();
    assert!(h.l.epoch_supply().epoch_budget(19).is_none(), "B_19 expired with the first block of epoch 21");
    assert_eq!(h.l.total_issued(), issued);
    assert_eq!(h.l.precheck_stake_tx(&late20), Err(StakeReject::OutsideAttestationWindow));
    assert!(h.l.late_attestation_epochs().is_empty());

    // Epoch 21: B_20 has the long window (open through epoch 27). Nobody attests in 21.
    h.mine_to(21 * L + 59);
    let ctx21 = h.l.attestation_context().unwrap();
    assert_eq!(ctx21.epoch, 21);
    let (b21_early, _) = h.attest(&b, &ctx21, 0x90);
    // Epoch 22: A attests 22 at once; both still owe 21.
    h.mine_to(22 * L + 59);
    assert_eq!(h.l.late_attestation_epochs(), vec![21]);
    assert_eq!(h.l.attestation_context_for(21).unwrap(), ctx21);
    assert_eq!(h.l.attestation_context_for(22), h.l.attestation_context());
    assert_eq!(h.l.attestation_context_for(23), None);
    let ctx22 = h.l.attestation_context().unwrap();
    h.block(&[], vec![h.attest(&a, &ctx22, 0xa0).0]).unwrap();
    // Epoch 24, before the +60 offset: A and B attest epoch 21 late; B also attests 22 late.
    h.mine_to(24 * L + 4);
    assert_eq!(h.l.late_attestation_epochs(), vec![21, 22, 23]);
    assert!(h.l.attestation_context().is_none(), "the current epoch is not open yet");
    let (a21, sa21) = h.attest(&a, &ctx21, 0xb0);
    assert_eq!(h.l.precheck_stake_tx(&a21).unwrap().kind, StakeKind::Attestation);
    let b20 = h.l.epoch_supply().epoch_budget(20).unwrap().budget();
    assert_eq!(sa21.claim.amount.atomic(), b20.atomic() / 2, "floor(D * B_20 / W_elig(21)), W = 2000 Z0");
    let (b22, sb22) = h.attest(&b, &ctx22, 0xb4);
    let issued = h.l.total_issued();
    h.block(&[], vec![a21, b21_early, b22]).unwrap();
    assert_eq!(h.l.total_issued(), issued + sa21.claim.amount.atomic() * 2 + sb22.claim.amount.atomic());
    assert_eq!(h.l.epoch_supply().epoch_budget(20).unwrap().claimed(), b20, "B_20 fully claimed, late");
    let va = h.l.vote(&a.vote_nullifier(&NET, 21)).unwrap().clone();
    assert_eq!((va.epoch, va.height), (21, 24 * L + 5));
    assert_eq!(h.l.tally(21).count, 2);
    // Once per bond and epoch, late or not.
    assert_eq!(h.l.precheck_stake_tx(&h.attest(&a, &ctx21, 0xb8).0), Err(StakeReject::VoteNullifierUsed));
    // Epoch 28: B_20 is gone, B_21 (epoch 22) and later still open. A's late 22 is too late.
    h.mine_to(27 * L + 59);
    assert_eq!(h.l.late_attestation_epochs(), vec![21, 22, 23, 24, 25, 26]);
    let (a_fake21, _) = h.attest(&a, &ctx21, 0xc0);
    h.mine_to(28 * L - 1);
    let left = h.l.epoch_supply().epoch_budget(20).map(|b| b.unclaimed()).unwrap();
    assert_eq!(left, Amount::ZERO);
    h.block(&[], vec![]).unwrap();
    assert!(h.l.epoch_supply().epoch_budget(20).is_none());
    assert_eq!(h.l.late_attestation_epochs(), vec![22, 23, 24, 25, 26, 27]);
    assert_eq!(h.l.precheck_stake_tx(&a_fake21), Err(StakeReject::OutsideAttestationWindow));
    // A still claims epoch 23 (B_22) at the last moment, in epoch 29.
    h.mine_to(29 * L + 100);
    let ctx23 = h.l.attestation_context_for(23).unwrap();
    assert_eq!(ctx23.epoch, 23);
    let (a23, sa23) = h.attest(&a, &ctx23, 0xd0);
    h.block(&[], vec![a23]).unwrap();
    assert_eq!(h.l.epoch_supply().epoch_budget(22).unwrap().claimed().atomic(), sa23.claim.amount.atomic());
    h.mine_to(30 * L);
    assert!(h.l.epoch_supply().epoch_budget(22).is_none(), "B_22 expired after epoch 29");
    assert_eq!(h.l.attestation_context_for(23), None);
    // The supply restores from the open counters with the same totals.
    let s = h.l.epoch_supply();
    let open: Vec<_> = s.open_epochs().collect();
    assert_eq!(open.len(), 8);
    assert_eq!(z0_core::EpochSupplyState::new_for(h.l.emission(), s.cumulative_issued(), s.cumulative_burned(), s.current_epoch(), &open).unwrap(), s);
}
