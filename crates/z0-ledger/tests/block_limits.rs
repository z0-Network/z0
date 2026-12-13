//! Consensus size limits: the block byte limit and the proof
//! byte limit per suite, each at the limit (accepted) and one byte over (refused).

#[path = "suite_fixture/mod.rs"]
mod suite_fixture;

use suite_fixture::*;
use z0_ledger::stake::{StakeKind, StakeReject, StakeTx};
use z0_ledger::{
    encode_block_body, BlockBody, BlockLimits, Ledger, LedgerError, PaymentReject, PaymentTx, DEFAULT_PROOF_SUITE, DEFAULT_STAKE_PROOF_SUITE,
};

fn ledger(limits: BlockLimits) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    l.set_block_limits(limits).unwrap();
    l.set_finality_depth(Some(0)).unwrap();
    l
}

/// Funded ledger (block 1 with rewards, finalized) and its anchor.
fn funded(limits: BlockLimits) -> (Ledger, [u8; 64]) {
    let mut l = ledger(limits);
    let g = l.genesis_id();
    l.accept_block(g, BlockBody { header_commitment: header(1), reward_outputs: vec![[1; 64], [2; 64]], payments: vec![], reward_openings: vec![], aggregate: None }).unwrap();
    l.finalize(1).unwrap();
    let a = l.note_root_at(1).unwrap();
    (l, a)
}

fn pay(l: &Ledger, anchor: [u8; 64]) -> PaymentTx {
    let st = statement(anchor, &[nul(1)], &[[9; 64]], 3);
    let proof = bound_proof(SUITE1_TAG, &st, &l.expected_context(anchor));
    PaymentTx { statement: st, proof, reference_height: l.tip_height(), proof_suite: DEFAULT_PROOF_SUITE }
}

fn block(payments: Vec<PaymentTx>) -> BlockBody {
    BlockBody { header_commitment: header(2), reward_outputs: vec![], payments, reward_openings: vec![], aggregate: None }
}

#[test]
fn block_byte_limit_at_the_limit_and_one_over() {
    let (probe, anchor) = funded(BlockLimits::default());
    let size = encode_block_body(&block(vec![pay(&probe, anchor)]), &[]).len();
    let with = |max: usize| BlockLimits { max_block_bytes: Some(max), ..Default::default() };

    let (mut l, anchor) = funded(with(size));
    let tip = l.tip_id();
    let tx = pay(&l, anchor);
    assert!(l.accept_block(tip, block(vec![tx])).is_ok(), "a block of exactly the limit is valid");

    let (mut l, anchor) = funded(with(size - 1));
    let tip = l.tip_id();
    let tx = pay(&l, anchor);
    assert_eq!(l.accept_block(tip, block(vec![tx])).err(), Some(LedgerError::BlockLimits), "one byte over");
}

#[test]
fn payment_proof_limit_per_suite_at_the_limit_and_one_over() {
    let (probe, anchor) = funded(BlockLimits::default());
    let proof = pay(&probe, anchor).proof.len();
    let with = |n: usize| BlockLimits { payment_proof_bytes: vec![(DEFAULT_PROOF_SUITE, n)], ..Default::default() };

    let (mut l, anchor) = funded(with(proof));
    assert_eq!(l.block_limits().payment_proof_limit(DEFAULT_PROOF_SUITE), proof);
    let tip = l.tip_id();
    let tx = pay(&l, anchor);
    assert!(l.accept_block(tip, block(vec![tx])).is_ok(), "a proof of exactly the limit is valid");

    let (mut l, anchor) = funded(with(proof - 1));
    let tip = l.tip_id();
    let tx = pay(&l, anchor);
    assert_eq!(l.accept_block(tip, block(vec![tx])).err(), Some(LedgerError::Payment { index: 0, reason: PaymentReject::ProofTooLarge }));
    // Another suite's limit does not apply to suite 1.
    let other = BlockLimits { payment_proof_bytes: vec![(2, 1)], ..Default::default() };
    assert_eq!(other.payment_proof_limit(DEFAULT_PROOF_SUITE), z0_ledger::DEFAULT_PROOF_LIMIT);
}

#[test]
fn stake_proof_limit_per_suite_at_the_limit_and_one_over() {
    let limit = 1000;
    let l = ledger(BlockLimits { stake_proof_bytes: vec![(DEFAULT_STAKE_PROOF_SUITE, limit)], ..Default::default() });
    let tx = |n: usize| StakeTx { kind: StakeKind::BondCreate, statement: vec![1; 16], proof: vec![0; n], reference_height: 0, proof_suite: DEFAULT_STAKE_PROOF_SUITE };
    // At the limit the proof size passes and the (garbage) statement is what fails.
    assert_ne!(l.precheck_stake_tx(&tx(limit)).err(), Some(StakeReject::ProofTooLarge));
    assert_eq!(l.precheck_stake_tx(&tx(limit + 1)).err(), Some(StakeReject::ProofTooLarge));
}

#[test]
fn limits_are_set_before_the_first_block_only() {
    let (mut l, _) = funded(BlockLimits::default());
    assert_eq!(l.set_block_limits(BlockLimits { max_block_bytes: Some(1 << 20), ..Default::default() }).err(), Some(LedgerError::RulesLocked));
    let mut fresh = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    assert!(matches!(fresh.set_block_limits(BlockLimits { max_block_bytes: Some(0), ..Default::default() }), Err(LedgerError::InvalidRules(_))));
}
