//! Ledger tests. The test verifier accepts a proof only if it equals
//! SHA3-512(statement || encode_context(ledger-derived context)), so every accepted payment shows the
//! ledger handed the verifier exactly the context the prover was told to use. It is a TEST DOUBLE
//! for context binding, not a proof system. Reward outputs use a test-only accept-all policy.

use super::*;
use std::sync::OnceLock;
use z0_core::Amount;
use z0_crypto::seal;
use z0_relation::{output_encryption_context, PaymentOutput, WalletKeys};

const CHAIN: ChainId = [0x31; 32];
const TAG: [u8; 32] = [0x42; 32];
const PROTOCOL: u32 = 1;

pub(crate) fn params() -> ChainParams {
    ChainParams { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor_window: 100, payment_window: 100 }
}

pub(crate) struct ContextBoundTestVerifier;

pub(crate) fn test_proof(statement: &[u8], context: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.ledger.test-proof");
    h.update(statement);
    h.update(encode_context(context));
    h.finalize().to_vec()
}

impl PaymentProofVerifier for ContextBoundTestVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
        if proof == test_proof(statement, context).as_slice() {
            Ok(())
        } else {
            Err("proof not bound to ledger context".into())
        }
    }
}

pub(crate) struct TestRewards;

impl RewardPolicy for TestRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

/// Test ledger with finality depth 0: a note root is final for anchors as soon as its block is
/// the parent. Tests of the finality bound set their own depth.
pub(crate) fn ledger() -> Ledger {
    ledger_with_depth(Some(0))
}

pub(crate) fn ledger_with_depth(depth: Option<u64>) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(TestRewards));
    l.set_finality_depth(depth).unwrap();
    l
}

pub(crate) fn header(n: u64) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[8] = 0xAB;
    h
}

pub(crate) fn commit(n: u8) -> Digest64 {
    [n; 64]
}

pub(crate) fn nul(n: u8) -> Digest64 {
    let mut d = [0xF0; 64];
    d[0] = n;
    d
}

fn recipient_key() -> &'static Vec<u8> {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec())
}

/// A canonical payment statement with real sealed envelopes.
pub(crate) fn statement(anchor: Digest64, nullifiers: &[Digest64], outputs: &[Digest64], fee: u64) -> Vec<u8> {
    let outputs = outputs
        .iter()
        .enumerate()
        .map(|(j, c)| {
            let ctx = output_encryption_context(CHAIN, PROTOCOL, TAG, j as u32, c).unwrap();
            PaymentOutput { commitment: *c, envelope: seal(recipient_key(), &ctx, &[7u8; 410]).unwrap() }
        })
        .collect();
    PaymentStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: nullifiers.to_vec(),
        outputs,
        native_fee: Amount::from_atomic(fee),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap()
}

/// Build a payment proven against the context the ledger will derive for its next block.
pub(crate) fn pay(l: &Ledger, anchor: Digest64, nullifiers: &[Digest64], outputs: &[Digest64]) -> PaymentTx {
    let statement = statement(anchor, nullifiers, outputs, 3);
    let proof = test_proof(&statement, &l.expected_context(anchor));
    PaymentTx { statement, proof, reference_height: l.tip_height(), proof_suite: crate::DEFAULT_PROOF_SUITE }
}

pub(crate) fn block(n: u64, rewards: &[Digest64], payments: Vec<PaymentTx>) -> BlockBody {
    BlockBody { header_commitment: header(n), reward_outputs: rewards.to_vec(), payments, reward_openings: vec![], aggregate: None }
}

/// Genesis -> block 1 with four reward notes, finalized at 1. Returns the spendable anchor.
fn funded() -> (Ledger, Digest64) {
    let mut l = ledger();
    let g = l.genesis_id();
    l.accept_block(g, block(1, &[commit(1), commit(2), commit(3), commit(4)], vec![])).unwrap();
    l.finalize(1).unwrap();
    let anchor = l.note_root_at(1).unwrap();
    (l, anchor)
}

fn payment_error(r: Result<(BlockId, Accepted), LedgerError>) -> PaymentReject {
    match r {
        Err(LedgerError::Payment { reason, .. }) => reason,
        other => panic!("expected payment rejection, got {other:?}"),
    }
}

#[test]
fn genesis_is_final_and_empty() {
    let l = ledger();
    assert_eq!(l.tip_height(), 0);
    assert_eq!(l.finalized_height(), 0);
    assert_eq!(l.note_count(), 0);
    assert_eq!(l.origin_snapshot_at(0).unwrap().0, 0);
}

#[test]
fn rewards_create_notes_and_reward_origins() {
    let (l, _) = funded();
    assert_eq!(l.note_count(), 4);
    assert_eq!(l.origin_snapshot_at(1).unwrap().0, 4);
}

#[test]
fn no_issuance_policy_refuses_rewards() {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(NoIssuance));
    l.set_finality_depth(Some(0)).unwrap();
    let g = l.genesis_id();
    let r = l.accept_block(g, block(1, &[commit(1)], vec![]));
    assert!(matches!(r, Err(LedgerError::Rewards(_))), "{r:?}");
    assert_eq!(l.tip_height(), 0);
    l.accept_block(g, block(1, &[], vec![])).unwrap();
}

#[test]
fn payment_spends_nullifiers_and_appends_outputs_with_origins() {
    let (mut l, anchor) = funded();
    let tx = pay(&l, anchor, &[nul(1), nul(2)], &[commit(10), commit(11), commit(12)]);
    let before = l.state_digest();
    let (_, how) = l.accept_block(l.tip_id(), block(2, &[], vec![tx])).unwrap();
    assert_eq!(how, Accepted::Connected);
    assert!(l.is_spent(&nul(1)) && l.is_spent(&nul(2)));
    assert_eq!(l.note_count(), 7);
    assert_eq!(l.origin_snapshot_at(2).unwrap().0, 7);
    assert_eq!(l.total_fees(), 3);
    assert_ne!(l.state_digest(), before);
}

#[test]
fn replayed_nullifier_is_rejected_in_later_block() {
    let (mut l, anchor) = funded();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(l.tip_id(), block(2, &[], vec![tx])).unwrap();
    let digest = l.state_digest();
    let replay = pay(&l, anchor, &[nul(1)], &[commit(11)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(3, &[], vec![replay]))), PaymentReject::NullifierSpent);
    assert_eq!(l.state_digest(), digest, "rejected block changed state");
}

#[test]
fn same_nullifier_twice_in_one_block_rejects_whole_block() {
    let (mut l, anchor) = funded();
    let a = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    let b = pay(&l, anchor, &[nul(1)], &[commit(11)]);
    let digest = l.state_digest();
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![a, b]))), PaymentReject::NullifierRepeated);
    assert_eq!(l.state_digest(), digest);
    assert!(!l.is_spent(&nul(1)));
}

#[test]
fn unfinalized_anchor_is_not_eligible() {
    // Depth 1: the root after block h is final for blocks on top of h + 1.
    let mut l = ledger_with_depth(Some(1));
    l.accept_block(l.genesis_id(), block(1, &[commit(1), commit(2)], vec![])).unwrap();
    let anchor = l.note_root_at(1).unwrap();
    let early = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![early]))), PaymentReject::AnchorNotEligible);
    l.accept_block(l.tip_id(), block(2, &[], vec![])).unwrap();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(l.tip_id(), block(3, &[], vec![tx])).unwrap();
    let fresh = l.note_root_at(3).unwrap();
    let spend_new = pay(&l, fresh, &[nul(2)], &[commit(20)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(4, &[], vec![spend_new]))), PaymentReject::AnchorNotEligible);
    // Finalizing locally changes nothing: eligibility follows the branch, not the node.
    l.finalize(3).unwrap();
    let spend_new = pay(&l, fresh, &[nul(2)], &[commit(20)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(14, &[], vec![spend_new]))), PaymentReject::AnchorNotEligible);
    l.accept_block(l.tip_id(), block(4, &[commit(3)], vec![])).unwrap();
    let spend_new = pay(&l, fresh, &[nul(2)], &[commit(20)]);
    l.accept_block(l.tip_id(), block(5, &[], vec![spend_new])).unwrap();
}

/// Two nodes on the same chain with different local finalized heights (one saw a
/// longer branch that later lost, the other never did) reach the same verdict on every block,
/// and neither marks a valid block invalid. Anchor eligibility is a function of the block's
/// own ancestry only.
#[test]
fn nodes_with_different_local_finality_agree_on_anchor_validity() {
    let build = || {
        let mut l = ledger_with_depth(Some(2));
        l.accept_block(l.genesis_id(), block(1, &[commit(1), commit(2)], vec![])).unwrap();
        for n in 2..=4u8 {
            l.accept_block(l.tip_id(), block(u64::from(n), &[commit(n + 1)], vec![])).unwrap();
        }
        l
    };
    let mut a = build();
    let mut b = build();
    assert_eq!(a.tip_id(), b.tip_id());
    // Node A finalized further than the depth rule (as after seeing a longer, losing branch).
    a.finalize(4).unwrap();
    assert_eq!((a.finalized_height(), b.finalized_height()), (4, 0));
    assert_eq!(a.branch_final_height(4), 2);
    assert_eq!(b.branch_final_height(4), 2);

    // Anchors at heights 3 and 4: final on A's local view, not on the branch. Both refuse.
    // Anchor at height 2: final on the branch. Both accept, with the same block id.
    for (h, ok) in [(4u64, false), (3, false), (2, true)] {
        let anchor = a.note_root_at(h).unwrap();
        assert_eq!(anchor, b.note_root_at(h).unwrap());
        let tx = pay(&a, anchor, &[nul(1)], &[commit(20)]);
        let body = block(5, &[], vec![tx]);
        let (ra, rb) = (a.accept_block(a.tip_id(), body.clone()), b.accept_block(b.tip_id(), body));
        if ok {
            assert_eq!(ra.unwrap(), rb.unwrap());
        } else {
            assert_eq!(payment_error(ra), PaymentReject::AnchorNotEligible);
            assert_eq!(payment_error(rb), PaymentReject::AnchorNotEligible);
        }
    }
    assert_eq!(a.tip_id(), b.tip_id());
    assert_eq!(a.note_root_at(5), b.note_root_at(5));
}

/// A refusal that depends on the node (its finalized height) never marks a block invalid; a
/// refusal that is the block's own fault does.
#[test]
fn only_block_faults_are_remembered_as_invalid() {
    assert!(!LedgerError::AtOrBelowFinalized.is_block_fault());
    assert!(!LedgerError::UnknownParent.is_block_fault());
    assert!(!LedgerError::Internal("x").is_block_fault());
    assert!(LedgerError::Payment { index: 0, reason: PaymentReject::AnchorNotEligible }.is_block_fault());

    // A side block refused at reorg time because it is below this node's finality can be
    // connected by another node; it is not cached here as invalid, only refused.
    let mut l = ledger_with_depth(Some(0));
    let g = l.genesis_id();
    let (a1, _) = l.accept_block(g, block(1, &[commit(1)], vec![])).unwrap();
    l.accept_block(a1, block(2, &[commit(2)], vec![])).unwrap();
    let (side, _) = l.accept_block(g, block(11, &[commit(11)], vec![])).unwrap();
    l.finalize(1).unwrap();
    assert_eq!(l.reorganize_to(side), Err(LedgerError::UnknownBlock));
    assert_eq!(l.accept_block(g, block(11, &[commit(11)], vec![])), Err(LedgerError::AtOrBelowFinalized));
    // A block that is invalid on its own branch is remembered.
    let bad = pay(&l, [0x99; 64], &[nul(1)], &[commit(30)]);
    let tip = l.tip_id();
    let body = block(3, &[], vec![bad]);
    assert_eq!(payment_error(l.accept_block(tip, body.clone())), PaymentReject::AnchorNotEligible);
    assert_eq!(l.accept_block(tip, body.clone()), Err(LedgerError::KnownInvalid));
    // Operator reconsider: the mark goes, the block is validated again (and refused).
    assert_eq!(l.invalid_blocks().len(), 1);
    let id = l.invalid_blocks()[0];
    assert!(l.reconsider_block(&id));
    assert!(!l.reconsider_block(&id));
    assert_eq!(payment_error(l.accept_block(tip, body)), PaymentReject::AnchorNotEligible);
    assert_eq!(l.reconsider_all(), 1);
    assert!(l.invalid_blocks().is_empty());
}

#[test]
fn anchor_outside_window_or_foreign_is_rejected() {
    let mut p = params();
    p.anchor_window = 2;
    let mut l = Ledger::new(p, [0; 64], Box::new(ContextBoundTestVerifier), Box::new(TestRewards));
    l.set_finality_depth(Some(0)).unwrap();
    l.accept_block(l.genesis_id(), block(1, &[commit(1)], vec![])).unwrap();
    let anchor = l.note_root_at(1).unwrap();
    // Each block adds a note so the root actually changes (an unchanged root stays a current anchor).
    for n in 2..=4 {
        l.accept_block(l.tip_id(), block(n, &[commit(n as u8 + 1)], vec![])).unwrap();
    }
    l.finalize(4).unwrap();
    // parent height 4, anchor at height 1: age 3 > window 2
    let old = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(5, &[], vec![old]))), PaymentReject::AnchorNotEligible);
    let foreign = pay(&l, [0x99; 64], &[nul(1)], &[commit(10)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(5, &[], vec![foreign]))), PaymentReject::AnchorNotEligible);
}

#[test]
fn proof_for_wrong_context_is_rejected() {
    let (mut l, anchor) = funded();
    let statement = statement(anchor, &[nul(1)], &[commit(10)], 3);
    let mut ctx = l.expected_context(anchor);
    ctx.parent_height += 1;
    let tx = PaymentTx { proof: test_proof(&statement, &ctx), statement: statement.clone(), reference_height: l.tip_height(), proof_suite: crate::DEFAULT_PROOF_SUITE };
    assert!(matches!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![tx]))), PaymentReject::Proof(_)));
    let mut ctx = l.expected_context(anchor);
    ctx.origin_count += 1;
    let tx = PaymentTx { proof: test_proof(&statement, &ctx), statement, reference_height: l.tip_height(), proof_suite: crate::DEFAULT_PROOF_SUITE };
    assert!(matches!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![tx]))), PaymentReject::Proof(_)));
}

#[test]
fn malformed_and_foreign_statements_are_rejected() {
    let (mut l, anchor) = funded();
    let mut tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    tx.statement.push(0);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![tx]))), PaymentReject::StatementDecode);
    let mut st = PaymentStatement::from_bytes(&statement(anchor, &[nul(1)], &[commit(10)], 3)).unwrap();
    st.chain_id = [0x77; 32];
    let bytes = st.canonical_bytes().unwrap();
    let tx = PaymentTx { proof: test_proof(&bytes, &l.expected_context(anchor)), statement: bytes, reference_height: l.tip_height(), proof_suite: crate::DEFAULT_PROOF_SUITE };
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(2, &[], vec![tx]))), PaymentReject::WrongChain);
}

#[test]
fn reorg_restores_ancestor_state_and_replays_winner() {
    let (mut l, anchor) = funded();
    let base = l.tip_id();
    let base_digest = l.state_digest();
    // Branch A: spends nul(1) at height 2.
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    let (a2, _) = l.accept_block(base, block(2, &[], vec![tx])).unwrap();
    let a_digest = l.state_digest();
    assert!(l.is_spent(&nul(1)));
    // Branch B: two empty blocks from the same base, stored as side branch.
    let (b2, how) = l.accept_block(base, block(102, &[], vec![])).unwrap();
    assert_eq!(how, Accepted::StoredSideBranch);
    let (b3, _) = l.accept_block(b2, block(103, &[], vec![])).unwrap();
    l.reorganize_to(b3).unwrap();
    assert_eq!(l.tip_id(), b3);
    assert!(!l.is_spent(&nul(1)), "losing branch nullifier must be released");
    assert_eq!(l.note_count(), 4);
    // Back to A: identical state to before.
    l.reorganize_to(a2).unwrap();
    assert_eq!(l.state_digest(), a_digest);
    // And to the common ancestor.
    l.reorganize_to(base).unwrap();
    assert_eq!(l.state_digest(), base_digest);
}

#[test]
fn reorg_into_invalid_branch_changes_nothing() {
    let (mut l, anchor) = funded();
    let base = l.tip_id();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(base, block(2, &[], vec![tx])).unwrap();
    let digest = l.state_digest();
    // Side branch whose second block re-spends a nullifier spent in its first block.
    let s1 = pay(&l, anchor, &[nul(5)], &[commit(50)]);
    let (b2, _) = l.accept_block(base, block(202, &[], vec![])).unwrap();
    let _ = s1;
    let (b3, _) = l.accept_block(b2, block(203, &[], vec![PaymentTx { statement: vec![1, 2, 3], proof: vec![], reference_height: 0, proof_suite: crate::DEFAULT_PROOF_SUITE }])).unwrap();
    assert!(l.reorganize_to(b3).is_err());
    assert_eq!(l.state_digest(), digest, "failed reorg must restore the previous branch exactly");
    assert_eq!(l.reorganize_to(b3), Err(LedgerError::KnownInvalid));
}

/// A policy that accepts anything and reports a fixed issuance, to test the ledger's own cap check.
struct FixedIssue(u64);

impl RewardPolicy for FixedIssue {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(self.0)
    }
}

#[test]
fn ledger_refuses_issuance_above_cap_whatever_the_policy_says() {
    let cap = z0_core::ISSUANCE_CAP_ATOMIC;
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(FixedIssue(cap / 2 + 1)));
    l.set_finality_depth(Some(0)).unwrap();
    l.accept_block(l.genesis_id(), block(1, &[], vec![])).unwrap();
    assert_eq!(l.total_issued(), cap / 2 + 1);
    let digest = l.state_digest();
    let r = l.accept_block(l.tip_id(), block(2, &[], vec![]));
    assert!(matches!(r, Err(LedgerError::Rewards(_))), "{r:?}");
    assert_eq!((l.tip_height(), l.total_issued(), l.state_digest()), (1, cap / 2 + 1, digest));
}

mod cap {
    use super::*;
    use crate::issuance::{RewardOpening, RewardRole, SplitIssuance};
    use z0_core::{EpochSupplyState, ISSUANCE_CAP_ATOMIC as CAP};
    use z0_crypto::{AuthorizationKey, RecipientKey};
    use z0_relation::{NullifierSecret, RecipientCapability};

    fn capability() -> Vec<u8> {
        let owner = AuthorizationKey::generate().unwrap();
        let kem = RecipientKey::generate().unwrap();
        RecipientCapability::new(CHAIN, &owner.public_key(), &kem.public_key(), &NullifierSecret::generate().unwrap()).unwrap().to_bytes()
    }

    fn rule(dev: &[u8]) -> SplitIssuance {
        SplitIssuance { chain_id: CHAIN, protocol_version: PROTOCOL, development_capability: dev.to_vec() }
    }

    /// A ledger running the real 60/30/10 rule whose genesis pretends `issued` atoms exist.
    fn near_cap(issued: u64) -> (Ledger, SplitIssuance) {
        let dev = capability();
        let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule(&dev)));
        l.set_finality_depth(Some(0)).unwrap();
        l.set_genesis_issued_for_test(issued);
        (l, rule(&dev))
    }

    /// Extend `parent` (at `height - 1`, with epoch-model supply `state` on its branch) with a
    /// template-built block; `state` is advanced as the ledger will advance it (no claims).
    fn extend(l: &mut Ledger, r: &SplitIssuance, parent: BlockId, height: u64, state: &mut EpochSupplyState, miner: &[u8], tag: u64) -> Result<(BlockId, Accepted), LedgerError> {
        let budget = state.block_budget(height).unwrap();
        let (outs, opens) = r.rewards_for_budget(height, &budget, miner, &tag.to_be_bytes()).unwrap();
        let mut b = block(tag, &outs, vec![]);
        // The form this chain's blocks carry (unchanged on a note version 2 chain).
        b.reward_openings = l.compact_reward_openings(opens);
        let out = l.accept_block(parent, b);
        if out.is_ok() {
            state.issue_block(height, Amount::ZERO).unwrap();
        }
        out
    }

    fn reserved(l: &Ledger) -> u64 {
        l.epoch_supply().reserved_staking().atomic()
    }

    /// On a note version 3 chain the development opening is implied (no capability in the block)
    /// and a registered miner is named by handle; the notes are the same notes.
    #[test]
    fn version_3_chain_carries_compact_reward_openings() {
        use crate::issuance::{CompactRewardOpening, RewardOpening, HANDLE_REWARD_OPENING_BYTES, IMPLIED_REWARD_OPENING_BYTES};
        let kem = RecipientKey::generate().unwrap();
        let v3 = |n: u8| RecipientCapability::new_v3(CHAIN, [n; 64], &kem.public_key(), &NullifierSecret::from_bytes([n; 32])).unwrap();
        let (dev, miner) = (v3(1).to_bytes(), v3(2));
        let r = rule(&dev);
        let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule(&dev)));
        l.set_finality_depth(Some(0)).unwrap();
        l.set_note_version(3).unwrap();
        let g = l.genesis_id();
        let mut state = l.epoch_supply();
        let budget = state.block_budget(1).unwrap();
        let (outs, full) = r.rewards_for_budget(1, &budget, &miner.to_bytes(), b"one").unwrap();
        let compact = l.compact_reward_openings(full.clone());
        // The miner is not registered: its opening stays full. The development one is implied.
        assert_eq!(compact[0], full[0]);
        assert_eq!(compact[1].len(), IMPLIED_REWARD_OPENING_BYTES);
        assert_eq!(l.expand_reward_openings(&compact).unwrap(), full);
        // A full development opening is refused on this chain, and so is an implied miner.
        let try_block = |l: &mut Ledger, openings: Vec<Vec<u8>>, tag: u64| {
            let mut b = block(tag, &outs, vec![]);
            b.reward_openings = openings;
            l.accept_block(g, b)
        };
        let refused = try_block(&mut l, full.clone(), 1);
        assert!(matches!(refused, Err(LedgerError::Rewards(ref e)) if e.contains("implied")), "{refused:?}");
        let m = RewardOpening::from_bytes(&full[0]).unwrap();
        let implied_miner = CompactRewardOpening::Implied { role: m.role, slot: 0, amount: m.amount, serial: m.serial, blinding: m.blinding }.to_bytes();
        assert!(matches!(try_block(&mut l, vec![implied_miner, compact[1].clone()], 2), Err(LedgerError::Rewards(_))));
        // A handle that is not registered names nobody.
        let by_handle = CompactRewardOpening::ByHandle { handle: miner.registry_handle(), amount: m.amount, serial: m.serial, blinding: m.blinding }.to_bytes();
        assert_eq!(by_handle.len(), HANDLE_REWARD_OPENING_BYTES);
        let refused = try_block(&mut l, vec![by_handle, compact[1].clone()], 3);
        assert!(matches!(refused, Err(LedgerError::Rewards(ref e)) if e.contains("not registered")), "{refused:?}");
        // Another amount in the implied opening is another note: the output does not match.
        let d = RewardOpening::from_bytes(&full[1]).unwrap();
        let other = CompactRewardOpening::Implied { role: d.role, slot: 0, amount: d.amount + 1, serial: d.serial, blinding: d.blinding }.to_bytes();
        assert!(matches!(try_block(&mut l, vec![compact[0].clone(), other], 4), Err(LedgerError::Rewards(_))));
        // The compact block is accepted.
        try_block(&mut l, compact, 5).unwrap();
        state.issue_block(1, Amount::ZERO).unwrap();
        // A version 2 chain keeps the full openings and refuses the compact forms.
        let dev2 = capability();
        let r2 = rule(&dev2);
        let mut l2 = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule(&dev2)));
        l2.set_finality_depth(Some(0)).unwrap();
        let budget = l2.epoch_supply().block_budget(1).unwrap();
        let (outs2, full2) = r2.rewards_for_budget(1, &budget, &capability(), b"two").unwrap();
        assert_eq!(l2.compact_reward_openings(full2.clone()), full2);
        let d = RewardOpening::from_bytes(&full2[1]).unwrap();
        let implied = CompactRewardOpening::Implied { role: d.role, slot: 0, amount: d.amount, serial: d.serial, blinding: d.blinding }.to_bytes();
        let mut b = block(6, &outs2, vec![]);
        b.reward_openings = vec![full2[0].clone(), implied];
        let g2 = l2.genesis_id();
        assert!(matches!(l2.accept_block(g2, b), Err(LedgerError::Rewards(_))));
    }

    /// On a note version 3 chain a coinbase pays version 3 capabilities only (miner and
    /// development fund), and the notes it creates are version 3 notes.
    #[test]
    fn version_3_chain_pays_rewards_to_version_3_capabilities() {
        let kem = RecipientKey::generate().unwrap();
        let v3 = |n: u8| RecipientCapability::new_v3(CHAIN, [n; 64], &kem.public_key(), &NullifierSecret::from_bytes([n; 32])).unwrap().to_bytes();
        let (dev2, dev3, miner2, miner3) = (capability(), v3(1), capability(), v3(2));
        let chain = |dev: &[u8]| {
            let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule(dev)));
            l.set_finality_depth(Some(0)).unwrap();
            l.set_note_version(3).unwrap();
            l
        };
        let mut l = chain(&dev3);
        let g = l.genesis_id();
        let mut state = l.epoch_supply();
        let refused = extend(&mut l, &rule(&dev3), g, 1, &mut state, &miner2, 1);
        assert!(matches!(refused, Err(LedgerError::Rewards(ref e)) if e.contains("version 3")), "{refused:?}");
        let (b1, _) = extend(&mut l, &rule(&dev3), g, 1, &mut state, &miner3, 2).unwrap();
        assert_eq!(l.tip_id(), b1);
        // A version 2 development capability on such a chain: no block can be built.
        let mut l = chain(&dev2);
        let g = l.genesis_id();
        let mut state = l.epoch_supply();
        assert!(matches!(extend(&mut l, &rule(&dev2), g, 1, &mut state, &miner3, 3), Err(LedgerError::Rewards(_))));
        // A version 2 chain is not checked: it keeps paying version 2 capabilities.
        let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule(&dev2)));
        l.set_finality_depth(Some(0)).unwrap();
        let g = l.genesis_id();
        let mut state = l.epoch_supply();
        extend(&mut l, &rule(&dev2), g, 1, &mut state, &miner2, 4).unwrap();
    }

    fn amounts(l: &Ledger, id: BlockId) -> Vec<(RewardRole, u64)> {
        l.blocks[&id].body().reward_openings.iter().map(|o| RewardOpening::from_bytes(o).unwrap()).map(|o| (o.role, o.amount)).collect()
    }

    /// Epoch model (staking P3/P4): the staking share of every block is reserved in B_e until its
    /// claim window closes, so a block's subsidy is clipped to `CAP - issued - reserved`.
    #[test]
    fn subsidy_is_clipped_to_the_cap_reaches_it_exactly_then_stops() {
        let start = CAP - 1_000_000_007; // less than one 16 Z0 subsidy left
        let (mut l, r) = near_cap(start);
        let mut state = l.epoch_supply();
        let miner = capability();
        // Height 1: capped subsidy 1_000_000_007 -> miner 600_000_005, staking 300_000_002 (reserved
        // in B_0), dev 100_000_000.
        let parent = l.genesis_id();
        let (id, _) = extend(&mut l, &r, parent, 1, &mut state, &miner, 1).unwrap();
        assert_eq!(amounts(&l, id), vec![(RewardRole::Miner, 600_000_005), (RewardRole::Development, 100_000_000)]);
        assert_eq!(l.total_issued(), start + 700_000_005);
        assert_eq!(reserved(&l), 300_000_002);
        // Keep mining. Within an epoch the reservations grow and the clipped subsidies shrink until
        // nothing is left: issued + reserved == CAP, issued < CAP. When a claim window closes
        // (no claims here), the expired budget releases capacity to later blocks' own subsidies
        // (never to anyone directly). Eventually the cap is reached exactly.
        let mut saw_miner_only = false;
        let mut saw_exhausted = false;
        let mut height = 1;
        while l.total_issued() < CAP {
            height += 1;
            let before = l.total_issued();
            let budget = l.next_block_budget().unwrap();
            let parent = l.tip_id();
            let (id, _) = extend(&mut l, &r, parent, height, &mut state, &miner, height).unwrap();
            let (m, d) = (budget.miner().atomic(), budget.development_maintenance().atomic());
            assert_eq!(l.total_issued(), before + m + d);
            assert_eq!(l.epoch_supply(), state);
            assert!(l.total_issued() + reserved(&l) <= CAP);
            if budget.capped().atomic() == 0 {
                assert!(amounts(&l, id).is_empty(), "no capacity, no notes");
                assert_eq!(l.total_issued() + reserved(&l), CAP);
                saw_exhausted = true;
            } else if d == 0 && m > 0 {
                assert_eq!(amounts(&l, id), vec![(RewardRole::Miner, m)], "zero development share has no note");
                saw_miner_only = true;
            }
            assert!(height < 80 * z0_core::STAKING_EPOCH_BLOCKS, "cap never reached");
        }
        assert!(saw_miner_only && saw_exhausted);
        assert_eq!(l.total_issued(), CAP, "the cap is reached exactly");
        // After the cap: no reward outputs at all, and any note is refused (even amount 0).
        height += 1;
        let budget = l.next_block_budget().unwrap();
        let (outs, opens) = r.rewards_for_budget(height, &budget, &miner, b"after").unwrap();
        assert!(outs.is_empty() && opens.is_empty());
        let zero = RewardOpening { role: RewardRole::Miner, capability: miner.clone(), amount: 0, serial: [1; 32], blinding: [2; 32] };
        let mut b = block(height, &[zero.commitment(CHAIN, PROTOCOL).unwrap()], vec![]);
        b.reward_openings = vec![zero.to_bytes()];
        assert!(matches!(l.accept_block(l.tip_id(), b), Err(LedgerError::Rewards(_))));
        let parent = l.tip_id();
        extend(&mut l, &r, parent, height, &mut state, &miner, height).unwrap();
        assert_eq!((l.tip_height(), l.total_issued()), (height, CAP));
    }

    #[test]
    fn coinbase_staking_is_refused_even_within_budget() {
        let dev = capability();
        let r = rule(&dev);
        let budget = EpochSupplyState::genesis().block_budget(1).unwrap();
        let (outs, opens) = r.rewards_for_budget(1, &budget, &capability(), b"s").unwrap();
        r.check_budget(1, 0, &budget, &[0; 64], &outs, &opens).unwrap();
        let staking = RewardOpening { role: RewardRole::Staking, capability: capability(), amount: 1, serial: [5; 32], blinding: [6; 32] };
        let o = vec![outs[0], outs[1], staking.commitment(CHAIN, PROTOCOL).unwrap()];
        let p = vec![opens[0].clone(), opens[1].clone(), staking.to_bytes()];
        let e = r.check_budget(1, 0, &budget, &[0; 64], &o, &p).unwrap_err();
        assert!(e.contains("never pays staking"), "{e}");
    }

    #[test]
    fn zero_shares_must_not_have_notes() {
        let dev = capability();
        let r = rule(&dev);
        let miner = capability();
        // 9 atoms left: capped 9 -> staking 2 (unearned), dev 0, miner 7.
        assert_eq!(crate::issuance::block_split(3, CAP - 9).unwrap(), (7, 2, 0));
        let (outs, opens) = r.rewards_for(3, CAP - 9, &miner, b"s").unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!(r.check(3, CAP - 9, &[0; 64], &outs, &opens), Ok(7));
        // Adding a development note (amount 0 or 1) is refused.
        for amount in [0, 1] {
            let d = RewardOpening { role: RewardRole::Development, capability: dev.clone(), amount, serial: [3; 32], blinding: [4; 32] };
            let o = vec![outs[0], d.commitment(CHAIN, PROTOCOL).unwrap()];
            let p = vec![opens[0].clone(), d.to_bytes()];
            assert!(r.check(3, CAP - 9, &[0; 64], &o, &p).is_err());
        }
        // 2 atoms left: everything goes to the miner, the cap is then reached exactly.
        assert_eq!(crate::issuance::block_split(3, CAP - 2).unwrap(), (2, 0, 0));
        // Cap reached: no notes, nothing issued.
        assert_eq!(r.check(3, CAP, &[0; 64], &[], &[]), Ok(0));
        assert_eq!(crate::issuance::block_split(3, CAP).unwrap(), (0, 0, 0));
        // An impossible counter is an error, not a silent zero.
        assert!(r.check(3, CAP + 1, &[0; 64], &[], &[]).is_err());
        assert!(r.rewards_for(3, CAP + 1, &miner, b"s").is_err());
    }

    #[test]
    fn reorg_reverts_the_issued_counter() {
        let start = CAP - 5_000_000_000;
        let (mut l, r) = near_cap(start);
        let (a, b) = (capability(), capability());
        let mut sa = l.epoch_supply();
        let parent = l.genesis_id();
        let (a1, _) = extend(&mut l, &r, parent, 1, &mut sa, &a, 1).unwrap();
        let after1 = l.total_issued();
        let s1 = sa;
        let (a2, _) = extend(&mut l, &r, a1, 2, &mut sa, &a, 2).unwrap();
        let after2 = l.total_issued();
        let a_digest = l.state_digest();
        assert!(after2 > after1 && after1 > start);
        // Competing branch from a1, three blocks, paid to another miner.
        let mut sb = s1;
        let (b2, how) = extend(&mut l, &r, a1, 2, &mut sb, &b, 102).unwrap();
        assert_eq!(how, Accepted::StoredSideBranch);
        let (b3, _) = extend(&mut l, &r, b2, 3, &mut sb, &b, 103).unwrap();
        let (b4, _) = extend(&mut l, &r, b3, 4, &mut sb, &b, 104).unwrap();
        l.reorganize_to(b4).unwrap();
        assert_eq!(l.epoch_supply(), sb);
        assert_eq!(l.total_issued(), sb.cumulative_issued().atomic());
        assert!(l.total_issued() > after2);
        // Back to A, then to the common ancestor.
        l.reorganize_to(a2).unwrap();
        assert_eq!((l.total_issued(), l.state_digest(), l.epoch_supply()), (after2, a_digest, sa));
        l.reorganize_to(a1).unwrap();
        assert_eq!((l.total_issued(), l.epoch_supply()), (after1, s1));
        // A block built for the wrong counter (as if on the longer branch) is refused here.
        let mut wrong = sb;
        let r2 = extend(&mut l, &r, a1, 2, &mut wrong, &b, 202);
        assert!(matches!(r2, Err(LedgerError::Rewards(_))), "{r2:?}");
    }

    #[test]
    fn issued_counter_is_part_of_the_state_digest() {
        let (l0, _) = near_cap(0);
        let (l1, _) = near_cap(1);
        assert_eq!(l0.total_issued(), 0);
        assert_ne!(l0.state_digest(), l1.state_digest());
    }
}

#[test]
fn finalized_history_cannot_be_reverted() {
    let (mut l, anchor) = funded();
    let base = l.tip_id();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(base, block(2, &[], vec![tx])).unwrap();
    let (side, _) = l.accept_block(base, block(302, &[], vec![])).unwrap();
    l.finalize(2).unwrap();
    // The side block at height 2 was pruned at finalization.
    assert_eq!(l.reorganize_to(side), Err(LedgerError::UnknownBlock));
    assert_eq!(l.accept_block(base, block(303, &[], vec![])), Err(LedgerError::AtOrBelowFinalized));
    assert_eq!(l.finalize(1), Err(LedgerError::FinalizeOutOfRange));
}

#[test]
fn duplicate_and_unknown_parent_blocks_are_refused() {
    let mut l = ledger();
    let g = l.genesis_id();
    l.accept_block(g, block(1, &[], vec![])).unwrap();
    assert_eq!(l.accept_block(g, block(1, &[], vec![])), Err(LedgerError::DuplicateBlock));
    assert_eq!(l.accept_block([5; 64], block(1, &[], vec![])), Err(LedgerError::UnknownParent));
}

#[test]
fn spent_reward_origin_is_recorded_with_kind_and_height() {
    // The origin root must equal an independent frontier built from the expected records, so the
    // proof's origin/maturity checks run against exactly what the ledger appended.
    let (l, _) = funded();
    let mut reference = OriginFrontier::new(CHAIN);
    let records: Vec<OriginRecord> = (1..=4)
        .map(|n| OriginRecord::new(CHAIN, commit(n), RECIPIENT_NOTE_VERSION, PROTOCOL, TAG, 1, OriginKindClaim::Reward))
        .collect();
    let snapshot = reference.append_batch(&records).unwrap();
    assert_eq!(l.origin_snapshot_at(1).unwrap(), (snapshot.leaf_count(), snapshot.root()));
}

#[test]
fn note_version_and_registry_rules_are_set_once_and_enter_the_digest() {
    let rules = RegistryParams { activation_height: 0, burn: 1_000_000, max_per_block: 32 };
    let plain = ledger().state_digest();
    let mut l = ledger();
    assert_eq!(l.note_version(), 2);
    // The registry holds version 3 capabilities: it needs note version 3.
    assert!(matches!(l.set_registry(rules), Err(LedgerError::InvalidRules(_))));
    assert!(matches!(l.set_note_version(4), Err(LedgerError::InvalidRules(_))));
    assert!(matches!(l.set_note_version(1), Err(LedgerError::InvalidRules(_))));
    // Version 2 and no registry: exactly the digest of a ledger that knows neither.
    l.set_note_version(2).unwrap();
    assert_eq!(l.state_digest(), plain);
    l.set_note_version(3).unwrap();
    let v3 = l.state_digest();
    assert_ne!(v3, plain);
    for bad in [0, 33] {
        assert!(matches!(l.set_registry(RegistryParams { max_per_block: bad, ..rules }), Err(LedgerError::InvalidRules(_))));
    }
    l.set_registry(rules).unwrap();
    assert_eq!(l.registry_params(), Some(&rules));
    let with_registry = l.state_digest();
    assert_ne!(with_registry, v3);
    for other in [RegistryParams { burn: 2, ..rules }, RegistryParams { activation_height: 9, ..rules }, RegistryParams { max_per_block: 31, ..rules }] {
        let mut m = ledger();
        m.set_note_version(3).unwrap();
        m.set_registry(other).unwrap();
        assert_ne!(m.state_digest(), with_registry);
    }
    assert_eq!(l.registry_snapshot().0, 0);
    assert!(l.registered(&[0; 32]).is_none() && l.registry_bucket(0).is_empty());
    assert_eq!(l.total_burned(), 0);

    // The origin records of a version 3 chain say 3; those of the default chain say 2.
    let g = l.genesis_id();
    l.accept_block(g, block(1, &[commit(1), commit(2)], vec![])).unwrap();
    let mut old = ledger();
    old.accept_block(old.genesis_id(), block(1, &[commit(1), commit(2)], vec![])).unwrap();
    for (ledger, version) in [(&l, 3u16), (&old, 2u16)] {
        let mut reference = OriginFrontier::new(CHAIN);
        let records: Vec<OriginRecord> =
            (1..=2).map(|n| OriginRecord::new(CHAIN, commit(n), version, PROTOCOL, TAG, 1, OriginKindClaim::Reward)).collect();
        let snapshot = reference.append_batch(&records).unwrap();
        assert_eq!(ledger.origin_snapshot_at(1).unwrap(), (snapshot.leaf_count(), snapshot.root()));
    }
    assert_eq!(l.note_root_at(1), old.note_root_at(1));
    assert_ne!(l.state_digest(), old.state_digest());

    // Rules are part of what a replay must reproduce: locked once a block exists.
    assert_eq!(l.set_note_version(2), Err(LedgerError::RulesLocked));
    assert_eq!(l.set_registry(rules), Err(LedgerError::RulesLocked));
    // Disconnecting and reconnecting gives the same digest.
    let tip = l.state_digest();
    let other = l.accept_block(g, block(7, &[commit(9)], vec![])).unwrap().0;
    let _ = other;
    assert_eq!(l.state_digest(), tip);
}

/// Reports a fixed issuance per block, so that the supply has coins a test can burn.
struct Issuing;

impl RewardPolicy for Issuing {
    fn check(&self, height: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(if height == 0 { 0 } else { 1_000_000 })
    }
}

/// As `pay`, with a fee and the statement's attachment field.
fn pay_attached(l: &Ledger, anchor: Digest64, nullifiers: &[Digest64], outputs: &[Digest64], fee: u64, attachment: Option<Vec<u8>>) -> PaymentTx {
    let mut st = PaymentStatement::from_bytes(&statement(anchor, nullifiers, outputs, fee)).unwrap();
    st.attachment = attachment;
    let statement = st.canonical_bytes().unwrap();
    let proof = test_proof(&statement, &l.expected_context(anchor));
    PaymentTx { statement, proof, reference_height: l.tip_height(), proof_suite: crate::DEFAULT_PROOF_SUITE }
}

#[test]
fn burns_and_registrations_through_blocks() {
    use z0_relation::{AttachmentEntry, BurnOpening, NullifierSecret, PaymentAttachment, RecipientCapability};
    let rules = RegistryParams { activation_height: 0, burn: 1_000, max_per_block: 32 };
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(Issuing));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_note_version(3).unwrap();
    l.set_registry(rules).unwrap();
    let g = l.genesis_id();
    let (b1, _) = l.accept_block(g, block(1, &[commit(1), commit(2), commit(3), commit(4)], vec![])).unwrap();
    l.finalize(1).unwrap();
    let anchor = l.note_root_at(1).unwrap();
    let issued = l.total_issued();
    let att = |entries: Vec<AttachmentEntry>| Some(PaymentAttachment::new(CHAIN, entries).unwrap().to_bytes());

    // One statement form per chain: version 3 chains take the attachment field (empty or
    // not), version 2 chains the original statement.
    assert_eq!(payment_error(l.accept_block(b1, block(2, &[], vec![pay(&l, anchor, &[nul(1)], &[commit(10)])]))), PaymentReject::StatementVersion);
    let (mut old, old_anchor) = funded();
    let old_tip = old.tip_id();
    let attached = pay_attached(&old, old_anchor, &[nul(1)], &[commit(10)], 3, Some(vec![]));
    assert_eq!(payment_error(old.accept_block(old_tip, block(2, &[], vec![attached]))), PaymentReject::StatementVersion);

    let burn = BurnOpening { output_index: 1, amount: 700, serial: [1; 32], blinding: [2; 32] };
    let burn_note = burn.commitment(CHAIN, PROTOCOL).unwrap();
    let cap = RecipientCapability::new_v3(CHAIN, [5; 64], recipient_key(), &NullifierSecret::from_bytes([5; 32])).unwrap();
    let outputs = [commit(10), burn_note];

    // A burn whose opening does not give the output's commitment: another amount, or an
    // output that is a note to some other capability.
    for (entry, index) in [(BurnOpening { amount: 701, ..burn }, 1u8), (BurnOpening { output_index: 0, ..burn }, 0u8)] {
        let tx = pay_attached(&l, anchor, &[nul(1)], &outputs, 3, att(vec![AttachmentEntry::Burn(entry)]));
        assert_eq!(payment_error(l.accept_block(b1, block(2, &[], vec![tx]))), PaymentReject::Registration(RegistryReject::BurnMismatch(index)));
    }
    // A burn of an output the payment does not have; a registration whose burn the fee does not cover; junk.
    let tx = pay_attached(&l, anchor, &[nul(1)], &outputs, 3, att(vec![AttachmentEntry::Burn(BurnOpening { output_index: 2, ..burn })]));
    assert_eq!(payment_error(l.accept_block(b1, block(2, &[], vec![tx]))), PaymentReject::Registration(RegistryReject::BurnOutputMissing(2)));
    let tx = pay_attached(&l, anchor, &[nul(1)], &outputs, 999, att(vec![AttachmentEntry::Registration(cap.clone())]));
    assert_eq!(
        payment_error(l.accept_block(b1, block(2, &[], vec![tx]))),
        PaymentReject::Registration(RegistryReject::BurnNotCovered { needed: 1_000, fee: 999 })
    );
    let tx = pay_attached(&l, anchor, &[nul(1)], &outputs, 3, Some(vec![9, 9, 9]));
    assert_eq!(payment_error(l.accept_block(b1, block(2, &[], vec![tx]))), PaymentReject::Registration(RegistryReject::Decode));
    assert_eq!((l.tip_height(), l.total_burned(), l.burns().len()), (1, 0, 0));

    // A payment that registers a capability and burns an output; a second one with an empty
    // attachment in the same block.
    let before = l.state_digest();
    let fees_before = l.total_fees();
    let tx = pay_attached(&l, anchor, &[nul(1)], &outputs, 1_003, att(vec![AttachmentEntry::Registration(cap.clone()), AttachmentEntry::Burn(burn)]));
    let id = payment_id(&tx);
    let plain = pay_attached(&l, anchor, &[nul(2)], &[commit(11)], 4, Some(vec![]));
    let (b2, _) = l.accept_block(b1, block(2, &[], vec![tx, plain])).unwrap();
    assert_eq!(l.total_burned(), 1_700);
    assert_eq!(l.epoch_supply().cumulative_burned().atomic(), 1_700);
    assert_eq!(
        l.burns(),
        [
            BurnRecord { height: 2, payment: id, kind: BurnKind::Registration, amount: 1_000 },
            BurnRecord { height: 2, payment: id, kind: BurnKind::Output, amount: 700 },
        ]
    );
    assert_eq!(l.burns().iter().map(|b| b.amount).sum::<u64>(), l.total_burned());
    // The registration burn does not reach the miner: fees are 1,003 - 1,000 + 4.
    assert_eq!(l.total_fees(), fees_before + 7);
    // Burned coins leave circulation and never restore issuance capacity.
    let supply = l.epoch_supply();
    assert_eq!(supply.cumulative_issued().atomic(), issued + 1_000_000);
    // The burn output is a note in the tree like any other (no one can spend it).
    assert!(l.has_commitment(&burn_note));
    let handle = cap.registry_handle();
    let entry = l.registered(&handle).unwrap();
    assert_eq!((entry.capability.clone(), entry.height, entry.index), (cap.to_bytes(), 2, 0));
    assert_eq!(l.registry_snapshot().0, 1);
    let bucket = u16::from(handle[0]) << 4 | u16::from(handle[1] >> 4);
    assert_eq!(l.registry_bucket(bucket), vec![(handle, entry.clone())]);
    assert!(l.registry_bucket(bucket ^ 1).is_empty());
    let after = l.state_digest();
    assert_ne!(after, before);

    // The handle is taken for ever on this branch.
    let again = pay_attached(&l, anchor, &[nul(3)], &[commit(12)], 5_000, att(vec![AttachmentEntry::Registration(cap.clone())]));
    assert_eq!(
        payment_error(l.accept_block(b2, block(3, &[], vec![again]))),
        PaymentReject::Registration(RegistryReject::AlreadyRegistered(handle))
    );

    // Reorg to a branch without that block: burn, record and registration are gone, and the
    // same capability can be registered there under the same handle.
    let (c2, _) = l.accept_block(b1, block(20, &[], vec![])).unwrap();
    let (c3, _) = l.accept_block(c2, block(21, &[], vec![])).unwrap();
    if l.tip_id() != c3 {
        l.reorganize_to(c3).unwrap();
    }
    assert_eq!((l.tip_height(), l.total_burned(), l.burns().len(), l.registry_snapshot().0), (3, 0, 0, 0));
    assert!(l.registered(&handle).is_none() && !l.has_commitment(&burn_note));
    let again = pay_attached(&l, anchor, &[nul(1)], &[commit(12)], 1_000, att(vec![AttachmentEntry::Registration(cap.clone())]));
    l.accept_block(c3, block(22, &[], vec![again])).unwrap();
    assert_eq!((l.registered(&handle).unwrap().height, l.total_burned(), l.burns().len()), (4, 1_000, 1));

    // Without registry rules a version 3 chain still burns, and refuses registrations.
    let mut m = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(Issuing));
    m.set_finality_depth(Some(0)).unwrap();
    m.set_note_version(3).unwrap();
    let mg = m.genesis_id();
    let (m1, _) = m.accept_block(mg, block(1, &[commit(1), commit(2)], vec![])).unwrap();
    m.finalize(1).unwrap();
    let m_anchor = m.note_root_at(1).unwrap();
    let tx = pay_attached(&m, m_anchor, &[nul(1)], &outputs, 5_000, att(vec![AttachmentEntry::Registration(cap.clone())]));
    assert_eq!(payment_error(m.accept_block(m1, block(2, &[], vec![tx]))), PaymentReject::Registration(RegistryReject::NotActive));
    let tx = pay_attached(&m, m_anchor, &[nul(1)], &outputs, 3, att(vec![AttachmentEntry::Burn(burn)]));
    m.accept_block(m1, block(2, &[], vec![tx])).unwrap();
    assert_eq!((m.total_burned(), m.burns().len()), (700, 1));
}

mod journal_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("z0-ledger-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.journal")
    }

    fn open(path: &std::path::Path) -> Result<(DurableLedger, RecoveryReport), JournalError> {
        DurableLedger::open_configured(path, ledger())
    }

    fn populate(path: &std::path::Path) -> (Digest64, u64) {
        let (mut d, _) = open(path).unwrap();
        let g = d.ledger().genesis_id();
        d.accept_block(g, block(1, &[commit(1), commit(2)], vec![])).unwrap();
        d.finalize(1).unwrap();
        let anchor = d.ledger().note_root_at(1).unwrap();
        let tx = pay(d.ledger(), anchor, &[nul(1)], &[commit(10)]);
        let base = d.ledger().tip_id();
        d.accept_block(base, block(2, &[], vec![tx])).unwrap();
        let (b2, _) = d.accept_block(base, block(402, &[], vec![])).unwrap();
        let (b3, _) = d.accept_block(b2, block(403, &[], vec![])).unwrap();
        d.reorganize_to(b3).unwrap();
        (d.ledger().state_digest(), fs::metadata(path).unwrap().len())
    }

    #[test]
    fn reopen_replays_burns_and_refuses_other_rules() {
        use z0_relation::{AttachmentEntry, BurnOpening, PaymentAttachment};
        let path = temp("rules");
        let rules = RegistryParams { activation_height: 0, burn: 1_000, max_per_block: 32 };
        let open = |version: u16, registry: Option<RegistryParams>| -> Result<(DurableLedger, RecoveryReport), JournalError> {
            let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(Issuing));
            l.set_finality_depth(Some(0)).map_err(JournalError::Ledger)?;
            if version != crate::RECIPIENT_NOTE_VERSION {
                l.set_note_version(version).map_err(JournalError::Ledger)?;
            }
            if let Some(r) = registry {
                l.set_registry(r).map_err(JournalError::Ledger)?;
            }
            DurableLedger::open_configured(&path, l)
        };
        let (mut d, _) = open(3, Some(rules)).unwrap();
        let g = d.ledger().genesis_id();
        let (b1, _) = d.accept_block(g, block(1, &[commit(1), commit(2)], vec![])).unwrap();
        d.finalize(1).unwrap();
        let anchor = d.ledger().note_root_at(1).unwrap();
        let burn = BurnOpening { output_index: 0, amount: 700, serial: [1; 32], blinding: [2; 32] };
        let attachment = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Burn(burn)]).unwrap().to_bytes();
        let tx = pay_attached(d.ledger(), anchor, &[nul(1)], &[burn.commitment(CHAIN, PROTOCOL).unwrap()], 3, Some(attachment));
        d.accept_block(b1, block(2, &[], vec![tx])).unwrap();
        let digest = d.ledger().state_digest();
        assert_eq!(d.ledger().total_burned(), 700);
        drop(d);
        let (d, report) = open(3, Some(rules)).unwrap();
        assert_eq!((report.records_replayed, d.ledger().state_digest(), d.ledger().total_burned(), d.ledger().burns().len()), (3, digest, 700, 1));
        drop(d);
        // Other rules than the journal was written with: the replay does not reach its digests.
        assert!(open(3, None).is_err());
        assert!(open(2, None).is_err());
    }

    #[test]
    fn reopen_replays_to_identical_state() {
        let path = temp("reopen");
        let (digest, _) = populate(&path);
        let (d, report) = open(&path).unwrap();
        assert_eq!(report.records_replayed, 6);
        assert_eq!(report.truncated_tail_bytes, 0);
        assert_eq!(d.ledger().state_digest(), digest);
        assert!(!d.ledger().is_spent(&nul(1)));
    }

    #[test]
    fn interrupted_final_append_is_truncated() {
        let path = temp("torn");
        let (digest, len) = populate(&path);
        // Simulate a crash mid-append: half of a new record.
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 200, 1, 2, 3]);
        fs::write(&path, &bytes).unwrap();
        let (d, report) = open(&path).unwrap();
        assert_eq!(report.truncated_tail_bytes, 11);
        assert_eq!(d.ledger().state_digest(), digest);
        assert_eq!(fs::metadata(&path).unwrap().len(), len);
        // Damaged (not just short) final record is also an interrupted append.
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        let (d, report) = open(&path).unwrap();
        assert!(report.truncated_tail_bytes > 0);
        assert_eq!(report.records_replayed, 5);
        assert_ne!(d.ledger().state_digest(), digest);
    }

    #[test]
    fn damage_before_the_last_record_refuses_to_open() {
        let path = temp("corrupt");
        populate(&path);
        let mut bytes = fs::read(&path).unwrap();
        bytes[24 + 8 + 10] ^= 1; // inside the first record body
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(open(&path), Err(JournalError::Corrupt { .. })));
    }

    #[test]
    fn wrong_header_refuses() {
        let path = temp("header");
        fs::write(&path, b"not a journal").unwrap();
        assert!(matches!(open(&path), Err(JournalError::BadHeader)));
    }

    #[test]
    fn replay_with_a_different_verifier_refuses() {
        struct RejectAll;
        impl PaymentProofVerifier for RejectAll {
            fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
                Err("different build".into())
            }
        }
        let path = temp("verifier");
        populate(&path);
        let r = DurableLedger::open(&path, params(), [0; 64], Box::new(RejectAll), Box::new(TestRewards));
        assert!(matches!(r, Err(JournalError::Replay { .. })));
    }

    #[test]
    fn refused_operations_are_not_journaled() {
        let path = temp("refused");
        let (mut d, _) = open(&path).unwrap();
        let g = d.ledger().genesis_id();
        let len = fs::metadata(&path).unwrap().len();
        assert!(d.accept_block([9; 64], block(1, &[], vec![])).is_err());
        assert!(d.finalize(5).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), len);
        d.accept_block(g, block(1, &[], vec![])).unwrap();
        assert!(fs::metadata(&path).unwrap().len() > len);
    }
}

/// Ledger with `payment_window` = `window`, four reward notes at height 1, finalized at 1.
fn funded_window(window: u64) -> (Ledger, Digest64) {
    let mut p = params();
    p.payment_window = window;
    let mut l = Ledger::new(p, [0; 64], Box::new(ContextBoundTestVerifier), Box::new(TestRewards));
    l.set_finality_depth(Some(0)).unwrap();
    l.accept_block(l.genesis_id(), block(1, &[commit(1), commit(2), commit(3), commit(4)], vec![])).unwrap();
    l.finalize(1).unwrap();
    let anchor = l.note_root_at(1).unwrap();
    (l, anchor)
}

/// A payment proven against the context at `reference` (its origin snapshot, parent height r).
fn pay_at(l: &Ledger, anchor: Digest64, reference: u64, nullifiers: &[Digest64], out: &[Digest64]) -> PaymentTx {
    let statement = statement(anchor, nullifiers, out, 3);
    let proof = test_proof(&statement, &l.context_at(anchor, reference).unwrap());
    PaymentTx { statement, proof, reference_height: reference, proof_suite: crate::DEFAULT_PROOF_SUITE }
}

#[test]
fn payment_proven_at_r_is_accepted_within_the_window_and_refused_after() {
    const W: u64 = 3;
    for delay in 0..=W + 1 {
        let (mut l, anchor) = funded_window(W);
        let tx = pay_at(&l, anchor, 1, &[nul(1)], &[commit(10)]);
        // Blocks between r and inclusion, each creating a note (origin tree and root move on).
        for n in 0..delay {
            l.accept_block(l.tip_id(), block(100 + n, &[commit(50 + n as u8)], vec![])).unwrap();
        }
        let r = l.accept_block(l.tip_id(), block(200, &[], vec![tx]));
        if delay <= W {
            r.unwrap_or_else(|e| panic!("delay {delay}: {e:?}"));
            assert!(l.is_spent(&nul(1)));
        } else {
            assert_eq!(payment_error(r), PaymentReject::ReferenceOutOfWindow);
        }
    }
}

#[test]
fn reference_must_match_the_origin_snapshot_and_not_exceed_the_parent() {
    let (mut l, anchor) = funded_window(10);
    l.accept_block(l.tip_id(), block(2, &[commit(9)], vec![])).unwrap();
    // Proven with the snapshot at 1 but claiming reference 2 (a different origin snapshot).
    let mut tx = pay_at(&l, anchor, 1, &[nul(1)], &[commit(10)]);
    tx.reference_height = 2;
    assert!(matches!(payment_error(l.accept_block(l.tip_id(), block(3, &[], vec![tx]))), PaymentReject::Proof(_)));
    // Proven with parent height 1 but the origin snapshot of height 2.
    let statement = statement(anchor, &[nul(1)], &[commit(10)], 3);
    let mut ctx = l.context_at(anchor, 1).unwrap();
    let at2 = l.context_at(anchor, 2).unwrap();
    (ctx.origin_count, ctx.origin_root) = (at2.origin_count, at2.origin_root);
    let tx = PaymentTx { proof: test_proof(&statement, &ctx), statement, reference_height: 1, proof_suite: crate::DEFAULT_PROOF_SUITE };
    assert!(matches!(payment_error(l.accept_block(l.tip_id(), block(3, &[], vec![tx]))), PaymentReject::Proof(_)));
    // Reference above the parent.
    let mut tx = pay_at(&l, anchor, 2, &[nul(1)], &[commit(10)]);
    tx.reference_height = 3;
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(3, &[], vec![tx]))), PaymentReject::ReferenceOutOfWindow);
    // The honest one at reference 1 still connects at parent 2.
    let tx = pay_at(&l, anchor, 1, &[nul(1)], &[commit(10)]);
    l.accept_block(l.tip_id(), block(3, &[], vec![tx])).unwrap();
}

#[test]
fn anchor_must_be_final_at_or_below_the_reference_height() {
    let (mut l, _) = funded_window(10);
    l.accept_block(l.tip_id(), block(2, &[commit(9)], vec![])).unwrap();
    l.accept_block(l.tip_id(), block(3, &[], vec![])).unwrap();
    l.finalize(2).unwrap();
    let newer = l.note_root_at(2).unwrap();
    // Anchor at height 2 is final, but a payment referencing height 1 cannot use it.
    let tx = pay_at(&l, newer, 1, &[nul(1)], &[commit(10)]);
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(4, &[], vec![tx]))), PaymentReject::AnchorNotEligible);
    let tx = pay_at(&l, newer, 2, &[nul(1)], &[commit(10)]);
    l.accept_block(l.tip_id(), block(4, &[], vec![tx])).unwrap();
}

#[test]
fn spent_between_reference_and_inclusion_is_refused() {
    let (mut l, anchor) = funded_window(10);
    let a = pay_at(&l, anchor, 1, &[nul(1)], &[commit(10)]);
    let b = pay_at(&l, anchor, 1, &[nul(1)], &[commit(11)]);
    l.accept_block(l.tip_id(), block(2, &[], vec![a])).unwrap();
    assert_eq!(payment_error(l.accept_block(l.tip_id(), block(3, &[], vec![b]))), PaymentReject::NullifierSpent);
}

// ---------------------------------------------------------------------------------------------
// Duplicate-commitment rule (burning attack)
// ---------------------------------------------------------------------------------------------

fn duplicate_error(r: Result<(BlockId, Accepted), LedgerError>) -> Digest64 {
    match r {
        Err(LedgerError::DuplicateCommitment(c)) => c,
        other => panic!("expected a duplicate-commitment refusal, got {other:?}"),
    }
}

#[test]
fn output_equal_to_an_existing_note_is_refused() {
    let (mut l, anchor) = funded();
    let digest = l.state_digest();
    assert!(l.has_commitment(&commit(2)));
    // A payment output re-creating reward note 2.
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10), commit(2)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(2, &[], vec![tx]))), commit(2));
    // A reward output re-creating it.
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(3, &[commit(2)], vec![]))), commit(2));
    assert_eq!(l.state_digest(), digest, "refused block changed state");
    assert!(!l.is_spent(&nul(1)));
    assert_eq!(l.note_count(), 4);
    assert!(!l.has_commitment(&commit(10)));
}

#[test]
fn output_equal_to_a_note_created_blocks_earlier_is_refused() {
    let (mut l, anchor) = funded();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(l.tip_id(), block(2, &[], vec![tx])).unwrap();
    assert!(l.has_commitment(&commit(10)));
    let again = pay(&l, anchor, &[nul(2)], &[commit(10)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(3, &[], vec![again]))), commit(10));
}

#[test]
fn duplicate_inside_one_block_is_refused() {
    let (mut l, anchor) = funded();
    let digest = l.state_digest();
    // Two equal reward outputs.
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(2, &[commit(5), commit(5)], vec![]))), commit(5));
    // Two equal outputs in one payment.
    let tx = pay(&l, anchor, &[nul(1)], &[commit(6), commit(6)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(3, &[], vec![tx]))), commit(6));
    // The same output in two payments of one block.
    let a = pay(&l, anchor, &[nul(1)], &[commit(7)]);
    let b = pay(&l, anchor, &[nul(2)], &[commit(7)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(4, &[], vec![a, b]))), commit(7));
    // A reward output equal to a payment output of the same block.
    let c = pay(&l, anchor, &[nul(3)], &[commit(8)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(5, &[commit(8)], vec![c]))), commit(8));
    assert_eq!(l.state_digest(), digest);
    assert_eq!(l.note_count(), 4);
    for n in 5..=8 {
        assert!(!l.has_commitment(&commit(n)));
    }
}

#[test]
fn reorg_releases_commitments_of_the_losing_branch() {
    let (mut l, anchor) = funded();
    let base = l.tip_id();
    // Branch A creates note 9; branch B creates the same commitment (same opening re-sent on a
    // competing branch: on any one branch it exists once).
    let tx = pay(&l, anchor, &[nul(1)], &[commit(9)]);
    let (a2, _) = l.accept_block(base, block(2, &[], vec![tx])).unwrap();
    let a_digest = l.state_digest();
    let (b2, how) = l.accept_block(base, block(502, &[commit(9)], vec![])).unwrap();
    assert_eq!(how, Accepted::StoredSideBranch);
    let (b3, _) = l.accept_block(b2, block(503, &[commit(11)], vec![])).unwrap();
    l.reorganize_to(b3).unwrap();
    assert!(l.has_commitment(&commit(9)) && l.has_commitment(&commit(11)));
    assert!(!l.is_spent(&nul(1)));
    // On B, note 9 exists: a payment re-creating it is refused, a fresh one is accepted.
    let dup = pay(&l, anchor, &[nul(1)], &[commit(9)]);
    assert_eq!(duplicate_error(l.accept_block(l.tip_id(), block(504, &[], vec![dup]))), commit(9));
    // Back to A: B's commitment 11 is released, 9 belongs to A again.
    l.reorganize_to(a2).unwrap();
    assert_eq!(l.state_digest(), a_digest);
    assert!(l.has_commitment(&commit(9)) && !l.has_commitment(&commit(11)));
    l.reorganize_to(base).unwrap();
    assert!(!l.has_commitment(&commit(9)));
    // A block on the base may create 9 again now.
    l.accept_block(base, block(505, &[commit(9)], vec![])).unwrap();
}

#[test]
fn failed_reorg_into_a_duplicate_restores_the_previous_branch() {
    let (mut l, anchor) = funded();
    let base = l.tip_id();
    let tx = pay(&l, anchor, &[nul(1)], &[commit(10)]);
    l.accept_block(base, block(2, &[], vec![tx])).unwrap();
    let digest = l.state_digest();
    // Side branch: block 2 creates 12, block 3 creates 12 again (invalid on that branch).
    let (b2, _) = l.accept_block(base, block(602, &[commit(12)], vec![])).unwrap();
    let (b3, _) = l.accept_block(b2, block(603, &[commit(12)], vec![])).unwrap();
    assert_eq!(l.reorganize_to(b3), Err(LedgerError::DuplicateCommitment(commit(12))));
    assert_eq!(l.state_digest(), digest);
    assert!(l.has_commitment(&commit(10)) && !l.has_commitment(&commit(12)));
}

#[test]
fn duplicate_rule_survives_journal_replay() {
    let dir = std::env::temp_dir().join(format!("z0-ledger-test-{}-dup-replay", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.journal");
    let open = || DurableLedger::open_configured(&path, ledger());
    {
        let (mut d, _) = open().unwrap();
        let g = d.ledger().genesis_id();
        d.accept_block(g, block(1, &[commit(1)], vec![])).unwrap();
    }
    let (mut d, _) = open().unwrap();
    assert!(d.ledger().has_commitment(&commit(1)));
    let tip = d.ledger().tip_id();
    assert!(matches!(
        d.accept_block(tip, block(2, &[commit(1)], vec![])),
        Err(JournalError::Ledger(LedgerError::DuplicateCommitment(_)))
    ));
}

/// The fact caches are bounded to two generations; a fact used again survives.
#[test]
fn fact_cache_is_bounded_and_keeps_recently_used_facts() {
    let fact = |i: u64| {
        let mut d = [0u8; 64];
        d[..8].copy_from_slice(&i.to_le_bytes());
        Digest64::from(d)
    };
    let mut c = crate::FactCache::default();
    let n = crate::FACT_CACHE_GENERATION as u64;
    for i in 0..3 * n {
        c.insert(fact(i));
        if i % 1000 == 0 {
            assert!(c.contains(&fact(0)), "a fact in use is kept");
        }
    }
    assert!(c.len() <= 2 * crate::FACT_CACHE_GENERATION);
    assert!(c.contains(&fact(0)));
    assert!(!c.contains(&fact(1)), "an unused old fact is dropped");
}

/// A proof suite without its own limit is bounded by the block byte limit, not the 1 GiB cap.
#[test]
fn unlisted_proof_suites_are_bounded_by_the_block_limit() {
    let open = BlockLimits::default();
    assert_eq!(open.payment_proof_limit(1), DEFAULT_PROOF_LIMIT, "no huge default");
    assert_eq!(open.stake_proof_limit(1), DEFAULT_PROOF_LIMIT);
    assert_eq!(BlockLimits::legacy_dev().payment_proof_limit(1), MAX_PROOF_BYTES, "only when stated");
    let limits = BlockLimits { max_block_bytes: Some(1 << 20), payment_proof_bytes: vec![(1, 4096)], stake_proof_bytes: vec![] };
    assert_eq!(limits.payment_proof_limit(1), 4096);
    assert_eq!(limits.payment_proof_limit(9), 1 << 20);
    assert_eq!(limits.stake_proof_limit(9), 1 << 20);
}

/// Dropping reorg data bounds memory and finalizes nothing: a fork above the base still
/// wins, a fork below it is out of reach of this node only.
#[test]
fn pruned_reorg_data_is_not_finality() {
    assert!(!LedgerError::BelowReorgHorizon.is_block_fault());
    let mut l = ledger_with_depth(Some(0));
    let g = l.genesis_id();
    let mut ids = vec![g];
    for h in 1..=5u8 {
        let (id, _) = l.accept_block(*ids.last().unwrap(), block(h as u64, &[commit(h)], vec![])).unwrap();
        ids.push(id);
    }
    let (low, _) = l.accept_block(ids[1], block(21, &[commit(21)], vec![])).unwrap();
    let (high, _) = l.accept_block(ids[3], block(22, &[commit(22)], vec![])).unwrap();
    l.prune_reorg_data(3);
    assert_eq!((l.finalized_height(), l.reorg_base()), (0, 3));
    assert!(l.has_block(&low), "side bodies are kept until prune_side_blocks");
    assert_eq!(l.reorganize_to(low), Err(LedgerError::BelowReorgHorizon));
    assert!(l.invalid_blocks().is_empty());
    assert_eq!(l.tip_id(), ids[5]);
    l.reorganize_to(high).unwrap();
    assert_eq!((l.tip_id(), l.tip_height()), (high, 4));
    assert_eq!(l.disconnect_tip().map(|_| l.tip_height()), Ok(3));
    assert_eq!(l.disconnect_tip().err(), Some(LedgerError::BelowReorgHorizon));

    // Side bodies go by height; the active chain keeps all of its own.
    l.prune_side_blocks(2);
    assert!(!l.has_block(&low) && l.has_block(&ids[2]) && l.has_block(&high));
    // The base never moves back and never passes the tip.
    l.prune_reorg_data(1);
    l.prune_reorg_data(99);
    assert_eq!((l.finalized_height(), l.reorg_base(), l.tip_height()), (0, 3, 3));
    // A final checkpoint above the base takes over.
    let (t4, _) = l.accept_block(l.tip_id(), block(31, &[commit(31)], vec![])).unwrap();
    l.finalize(4).unwrap();
    assert_eq!((l.finalized_height(), l.reorg_base(), l.tip_id()), (4, 4, t4));
}

/// Blocks that leave the active chain in a reorganization are side blocks from then on, even
/// below a height that was pruned while they were active.
#[test]
fn disconnected_blocks_are_pruned_as_side_blocks() {
    let mut l = ledger_with_depth(Some(0));
    let mut ids = vec![l.genesis_id()];
    for h in 1..=5u8 {
        let (id, _) = l.accept_block(*ids.last().unwrap(), block(h as u64, &[commit(h)], vec![])).unwrap();
        ids.push(id);
    }
    l.prune_side_blocks(4);
    assert!(ids.iter().all(|id| l.has_block(id)));
    let mut fork = vec![ids[2]];
    for h in 3..=6u8 {
        let (id, _) = l.accept_block(*fork.last().unwrap(), block(h as u64, &[commit(40 + h)], vec![])).unwrap();
        fork.push(id);
    }
    l.reorganize_to(fork[4]).unwrap();
    assert_eq!((l.tip_id(), l.tip_height()), (fork[4], 6));
    l.prune_side_blocks(4);
    assert!(!l.has_block(&ids[3]) && !l.has_block(&ids[4]) && l.has_block(&ids[5]));
    assert!(fork.iter().all(|id| l.has_block(id)));
    l.prune_side_blocks(5);
    assert!(!l.has_block(&ids[5]) && ids[..=2].iter().all(|id| l.has_block(id)));
    assert!(fork.iter().all(|id| l.has_block(id)));
}

/// Every accepted body by id, as a block store would hold them; `.1` fails every read.
#[derive(Clone, Default)]
struct Shelf(std::sync::Arc<std::sync::Mutex<(HashMap<BlockId, BlockBody>, bool)>>);

impl BodySource for Shelf {
    fn load(&self, id: &BlockId) -> Option<(BlockBody, Vec<StakeTx>)> {
        let s = self.0.lock().unwrap();
        if s.1 {
            return None;
        }
        s.0.get(id).cloned().map(|b| (b, vec![]))
    }
}

/// Two ledgers fed the same blocks: one holds every body, the other only the tip's.
struct Pair {
    full: Ledger,
    lean: Ledger,
    shelf: Shelf,
}

impl Pair {
    fn new() -> Self {
        let shelf = Shelf::default();
        let mut lean = ledger();
        lean.set_body_source(Box::new(shelf.clone()), 1);
        Self { full: ledger(), lean, shelf }
    }

    fn accept(&mut self, parent: BlockId, body: BlockBody) -> BlockId {
        let (id, how) = self.full.accept_block(parent, body.clone()).unwrap();
        assert_eq!(self.lean.accept_block(parent, body.clone()).unwrap(), (id, how));
        self.shelf.0.lock().unwrap().0.insert(id, body);
        id
    }

    fn reorganize_to(&mut self, id: BlockId) {
        self.full.reorganize_to(id).unwrap();
        self.lean.reorganize_to(id).unwrap();
        assert_eq!(self.lean.state_digest(), self.full.state_digest());
        assert_eq!(self.lean.tip_id(), id);
    }
}

#[test]
fn bodies_dropped_from_memory_are_read_back_for_reorganizations() {
    let mut p = Pair::new();
    let g = p.full.genesis_id();
    let base = p.accept(g, block(1, &[commit(1), commit(2), commit(3), commit(4)], vec![]));
    let anchor = p.full.note_root_at(1).unwrap();
    let mut a = base;
    for h in 2..=7u8 {
        let tx = pay(&p.full, anchor, &[nul(h)], &[commit(10 + h)]);
        a = p.accept(a, block(h.into(), &[commit(30 + h)], vec![tx]));
    }
    let a_digest = p.full.state_digest();
    assert_eq!(p.lean.state_digest(), a_digest);
    let m = p.lean.memory();
    assert_eq!((m.blocks, m.bodies_held), (8, 2), "genesis and the tip");
    assert_eq!(p.full.memory().bodies_held, 8);
    // A longer branch from block 1: the dropped bodies of the old branch are read back.
    let mut b = base;
    for h in 2..=9u8 {
        b = p.accept(b, block(100 + u64::from(h), &[commit(60 + h)], vec![]));
    }
    p.reorganize_to(b);
    assert!(!p.lean.is_spent(&nul(3)));
    p.reorganize_to(a);
    assert_eq!(p.lean.state_digest(), a_digest);
    assert!(p.lean.memory().bodies_held < p.full.memory().bodies_held);
    // Once the chain is past it, the branch left behind holds no bodies either.
    for h in 8..=10u8 {
        a = p.accept(a, block(h.into(), &[commit(30 + h)], vec![]));
    }
    assert_eq!(p.lean.memory().bodies_held, 2);
    p.reorganize_to(base);
    p.reorganize_to(b);
}

#[test]
fn a_body_that_cannot_be_read_back_refuses_the_reorganization_and_marks_nothing() {
    let mut p = Pair::new();
    let g = p.full.genesis_id();
    let base = p.accept(g, block(1, &[commit(1)], vec![]));
    let mut a = base;
    for h in 2..=5u8 {
        a = p.accept(a, block(h.into(), &[commit(10 + h)], vec![]));
    }
    let (mut b, digest) = (base, p.lean.state_digest());
    for h in 2..=6u8 {
        b = p.accept(b, block(100 + u64::from(h), &[commit(40 + h)], vec![]));
    }
    p.shelf.0.lock().unwrap().1 = true;
    assert_eq!(p.lean.reorganize_to(b), Err(LedgerError::Internal("block body not available")));
    assert_eq!((p.lean.tip_id(), p.lean.state_digest()), (a, digest));
    assert!(p.lean.invalid_blocks().is_empty());
    // A body that does not hash to its id is refused the same way.
    p.shelf.0.lock().unwrap().1 = false;
    let third = p.lean.block_at(3).unwrap();
    p.shelf.0.lock().unwrap().0.insert(third, block(99, &[commit(99)], vec![]));
    assert_eq!(p.lean.reorganize_to(b), Err(LedgerError::Internal("block body read back does not match its id")));
    assert_eq!((p.lean.tip_id(), p.lean.state_digest()), (a, digest));
    assert!(p.lean.invalid_blocks().is_empty());
    p.shelf.0.lock().unwrap().0.insert(third, block(3, &[commit(13)], vec![]));
    p.reorganize_to(b);
    p.reorganize_to(a);
    assert_eq!(p.lean.state_digest(), digest);
}

#[test]
fn deep_reorganizations_rebuild_the_tree_frontiers_from_compact_undo() {
    let leaf = |h: u64, i: u8| {
        let mut d = [0x5A; 64];
        d[..8].copy_from_slice(&h.to_be_bytes());
        d[8] = i;
        d
    };
    let body = |h: u64| block(h, &[leaf(h, 1), leaf(h, 2), leaf(h, 3)], vec![]);
    let (mut l, mut fresh) = (ledger(), ledger());
    let mut ids = vec![l.genesis_id()];
    for h in 1..=100u64 {
        ids.push(l.accept_block(*ids.last().unwrap(), body(h)).unwrap().0);
        if h <= 38 {
            fresh.accept_block(fresh.tip_id(), body(h)).unwrap();
        }
    }
    let at_100 = l.state_digest();
    l.prune_reorg_data(37);
    assert!(l.memory().undo < 63 * 4096, "{} bytes of undo for 63 blocks", l.memory().undo);
    let mut b = ids[40];
    for h in 41..=101u64 {
        b = l.accept_block(b, body(1000 + h)).unwrap().0;
    }
    l.reorganize_to(b).unwrap();
    l.reorganize_to(ids[100]).unwrap();
    assert_eq!(l.state_digest(), at_100);
    l.reorganize_to(ids[38]).unwrap();
    assert_eq!(l.state_digest(), fresh.state_digest());
    assert_eq!(l.reorganize_to(ids[36]), Err(LedgerError::BelowReorgHorizon));
    // The rebuilt frontiers take new leaves exactly as frontiers that were never rewound.
    for h in 2000..2045u64 {
        l.accept_block(l.tip_id(), body(h)).unwrap();
        fresh.accept_block(fresh.tip_id(), body(h)).unwrap();
        assert_eq!(l.state_digest(), fresh.state_digest());
    }
    assert_eq!(l.note_root_at(l.tip_height()), fresh.note_root_at(fresh.tip_height()));
}

mod fee_floor;
mod free_registration;
mod miner_registration;
mod reward_accounts;
mod split_coinbase;
mod archive_tests;
mod commitments;
