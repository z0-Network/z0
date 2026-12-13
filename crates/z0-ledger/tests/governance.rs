//! Signed registry updates: signatures, threshold, delay,
//! cancel, key rotation, sequence, reorg and the state digest.

#[path = "suite_fixture/mod.rs"]
mod suite_fixture;

use suite_fixture::*;
use z0_crypto::AuthorizationKey;
use z0_ledger::governance::{
    encode_key_set, ActionKind, AnyPayload, GovernanceParams, GovernanceReject, GovernanceState, RegistryUpdate,
};
use z0_ledger::stake::{StakeReject, StakeTx};
use z0_ledger::{BlockBody, BlockId, Ledger, LedgerError};

const DELAY: u64 = 3;

fn key(i: u8) -> AuthorizationKey {
    AuthorizationKey::from_backup_seed(zeroize::Zeroizing::new([i; 32])).unwrap()
}

fn gov_params(keys: &[AuthorizationKey], threshold: u8) -> GovernanceParams {
    GovernanceParams { keys: keys.iter().map(|k| k.public_key()).collect(), threshold, delay: DELAY }
}

fn ledger_with(keys: &[AuthorizationKey], threshold: u8) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    l.set_governance(gov_params(keys, threshold), Box::new(AnyPayload)).unwrap();
    l
}

fn keys3() -> Vec<AuthorizationKey> {
    vec![key(1), key(2), key(3)]
}

fn signed(l: &Ledger, mut u: RegistryUpdate, signers: &[(u8, &AuthorizationKey)]) -> StakeTx {
    let ctx = l.governance_context();
    for (i, k) in signers {
        u.add_signature(*i, k.sign(&ctx, &u.signing_bytes()).unwrap());
    }
    u.to_stake_tx()
}

fn treasury(seq: u64, activation: u64) -> RegistryUpdate {
    RegistryUpdate::new(seq, activation, ActionKind::SetTreasury, b"script".to_vec())
}

fn body(n: u64) -> BlockBody {
    BlockBody { header_commitment: header(n), reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None }
}

fn extend(l: &mut Ledger, salt: u64, stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
    let tip = l.tip_id();
    let n = l.tip_height() + 1 + salt * 1000;
    l.accept_block_full(tip, body(n), stake).map(|(id, _)| id)
}

fn empty_to(l: &mut Ledger, height: u64) {
    while l.tip_height() < height {
        extend(l, 0, vec![]).unwrap();
    }
}

fn refused(r: Result<BlockId, LedgerError>) -> GovernanceReject {
    match r {
        Err(LedgerError::Stake { reason: StakeReject::Governance(g), .. }) => g,
        other => panic!("expected a governance refusal, got {other:?}"),
    }
}

#[test]
fn two_of_three_update_pending_then_applied() {
    let k = keys3();
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (2, &k[2])]);
    extend(&mut l, 0, vec![tx]).unwrap();
    let s = l.governance_state();
    assert_eq!(s.next_sequence(), 1);
    assert_eq!(s.pending_at(l.tip_height()).count(), 1);
    assert_eq!(s.applied_at(l.tip_height()).count(), 0);
    empty_to(&mut l, h + DELAY - 1);
    assert_eq!(l.governance_state().applied_at(l.tip_height()).count(), 0, "old value until activation");
    empty_to(&mut l, h + DELAY);
    let s = l.governance_state();
    assert_eq!(s.applied_at(l.tip_height()).map(|u| u.payload.clone()).collect::<Vec<_>>(), vec![b"script".to_vec()]);
    assert_eq!(s.pending_at(l.tip_height()).count(), 0);
}

#[test]
fn wrong_signer_and_below_threshold() {
    let k = keys3();
    let outsider = key(9);
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    // A key outside the set signing under a member's index.
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &outsider)]);
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::BadSignature);
    // An index beyond the set.
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (3, &outsider)]);
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::BadSigner);
    // One signature of two.
    let tx = signed(&l, treasury(0, h + DELAY), &[(1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::BelowThreshold);
    // A signature over another update (activation changed after signing).
    let mut tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    let mut u = RegistryUpdate::from_bytes(&tx.statement).unwrap();
    u.activation_height += 1;
    tx.statement = u.to_bytes();
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::BadSignature);
    // Signed for another chain (validation tag).
    let mut other = params();
    other.validation_tag[0] ^= 1;
    let o = Ledger::new(other, [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    let ctx = o.governance_context();
    let mut u = treasury(0, h + DELAY);
    for i in 0..2u8 {
        u.add_signature(i, k[i as usize].sign(&ctx, &u.signing_bytes()).unwrap());
    }
    assert_eq!(refused(extend(&mut l, 0, vec![u.to_stake_tx()])), GovernanceReject::BadSignature);
    assert_eq!(l.tip_height(), 0);
}

#[test]
fn activation_too_early_and_too_late() {
    let k = keys3();
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    let tx = signed(&l, treasury(0, h + DELAY - 1), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::ActivationTooEarly);
    let far = h + DELAY + z0_ledger::governance::MAX_ACTIVATION_HORIZON + 1;
    let tx = signed(&l, treasury(0, far), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::ActivationTooLate);
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![tx]).unwrap();
}

#[test]
fn sequence_is_strict_and_replays_fail() {
    let k = keys3();
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    let skip = signed(&l, treasury(1, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![skip])), GovernanceReject::Sequence { expected: 0, got: 1 });
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![tx.clone()]).unwrap();
    assert_eq!(refused(extend(&mut l, 0, vec![tx])), GovernanceReject::Sequence { expected: 1, got: 0 });
    // Two in one block, in order.
    let h = l.tip_height() + 1;
    let a = signed(&l, treasury(1, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    let b = signed(&l, treasury(2, h + DELAY), &[(1, &k[1]), (2, &k[2])]);
    extend(&mut l, 0, vec![a, b]).unwrap();
    assert_eq!(l.governance_state().next_sequence(), 3);
}

#[test]
fn cancel_before_activation_only() {
    let k = keys3();
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![tx]).unwrap();
    let h2 = l.tip_height() + 1;
    // A cancel needs the threshold too.
    let weak = signed(&l, RegistryUpdate::cancel(1, h2, 0), &[(2, &k[2])]);
    assert_eq!(refused(extend(&mut l, 0, vec![weak])), GovernanceReject::BelowThreshold);
    let cancel = signed(&l, RegistryUpdate::cancel(1, h2, 0), &[(1, &k[1]), (2, &k[2])]);
    extend(&mut l, 0, vec![cancel]).unwrap();
    empty_to(&mut l, h + DELAY + 1);
    let s = l.governance_state();
    assert_eq!(s.applied_at(l.tip_height()).count(), 0, "a cancelled update never applies");
    assert_eq!(s.updates()[0].cancelled_at, Some(h2));

    // After activation, a cancel is refused.
    let h3 = l.tip_height() + 1;
    let tx = signed(&l, treasury(2, h3 + DELAY), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![tx]).unwrap();
    empty_to(&mut l, h3 + DELAY);
    let h4 = l.tip_height() + 1;
    let late = signed(&l, RegistryUpdate::cancel(3, h4, 2), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![late])), GovernanceReject::CancelTarget);
    // A cancel of a cancel, or of an unknown sequence, is refused too.
    let of_cancel = signed(&l, RegistryUpdate::cancel(3, h4, 1), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![of_cancel])), GovernanceReject::CancelTarget);
    let unknown = signed(&l, RegistryUpdate::cancel(3, h4, 9), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![unknown])), GovernanceReject::CancelTarget);
}

#[test]
fn rotation_replaces_the_key_set_at_activation() {
    let k = keys3();
    let new = [key(4), key(5)];
    let mut l = ledger_with(&k, 2);
    let h = l.tip_height() + 1;
    let payload = encode_key_set(&new.iter().map(|k| k.public_key()).collect::<Vec<_>>(), 1);
    let rot = signed(&l, RegistryUpdate::new(0, h + DELAY, ActionKind::RotateKeys, payload), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![rot]).unwrap();
    empty_to(&mut l, h + DELAY - 2);
    // In a block below the activation height the old set signs.
    let h2 = l.tip_height() + 1;
    let by_new = signed(&l, treasury(1, h2 + DELAY), &[(0, &new[0])]);
    assert_eq!(refused(extend(&mut l, 0, vec![by_new])), GovernanceReject::BelowThreshold);
    empty_to(&mut l, h + DELAY - 1);
    let h3 = l.tip_height() + 1;
    assert_eq!(h3, h + DELAY, "the block at the activation height uses the new set");
    let by_old = signed(&l, treasury(1, h3 + DELAY), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut l, 0, vec![by_old])), GovernanceReject::BadSignature);
    let by_new = signed(&l, treasury(1, h3 + DELAY), &[(1, &new[1])]);
    extend(&mut l, 0, vec![by_new]).unwrap();
    // A bad key set is refused.
    let h4 = l.tip_height() + 1;
    let bad = signed(&l, RegistryUpdate::new(2, h4 + DELAY, ActionKind::RotateKeys, vec![3, 1, 0]), &[(0, &new[0])]);
    assert_eq!(refused(extend(&mut l, 0, vec![bad])), GovernanceReject::BadKeySet);
}

#[test]
fn reorg_across_activation_restores_state_and_digest() {
    let k = keys3();
    let mut l = ledger_with(&k, 2);
    let base = l.tip_id();
    let before = l.state_digest();
    let h = l.tip_height() + 1;
    let tx = signed(&l, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    extend(&mut l, 0, vec![tx]).unwrap();
    empty_to(&mut l, h + DELAY + 1);
    assert_eq!(l.governance_state().applied_at(l.tip_height()).count(), 1);
    let applied_tip = l.tip_id();

    // A longer branch from genesis without the update.
    let mut parent = base;
    let mut ids = vec![];
    for n in 1..=h + DELAY + 2 {
        let (id, _) = l.accept_block_full(parent, body(n + 5000), vec![]).unwrap();
        ids.push(id);
        parent = id;
    }
    l.reorganize_to(parent).unwrap();
    assert_eq!(l.governance_state(), &GovernanceState::default());
    assert_eq!(l.governance_state().applied_at(l.tip_height()).count(), 0, "old treasury on the other branch");

    // Back to the first branch: the update is in force again.
    l.reorganize_to(applied_tip).unwrap();
    assert_eq!(l.governance_state().applied_at(l.tip_height()).count(), 1);
    // Back to genesis height through the other branch's first block: digest as before.
    l.reorganize_to(ids[0]).unwrap();
    let mut fresh = ledger_with(&k, 2);
    fresh.accept_block_full(fresh.tip_id(), body(1 + 5000), vec![]).unwrap();
    assert_eq!(l.state_digest(), fresh.state_digest());
    l.reorganize_to(base).ok();
    assert!(l.tip_height() == 1 || l.state_digest() == before);
}

#[test]
fn digest_binds_governance_and_ledgers_without_it_refuse() {
    let k = keys3();
    let plain = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    let with = ledger_with(&k, 2);
    assert_ne!(plain.state_digest(), with.state_digest(), "v7 only with a key set");
    let other = ledger_with(&k, 3);
    assert_ne!(with.state_digest(), other.state_digest(), "the threshold is bound");

    let mut plain = plain;
    let h = plain.tip_height() + 1;
    let tx = signed(&with, treasury(0, h + DELAY), &[(0, &k[0]), (1, &k[1])]);
    assert_eq!(refused(extend(&mut plain, 0, vec![tx.clone()])), GovernanceReject::NotEnabled);

    // Transport: no proof, reference height 0, suite 1.
    let mut l = ledger_with(&k, 2);
    let mut bad = tx.clone();
    bad.proof = vec![1];
    assert_eq!(refused(extend(&mut l, 0, vec![bad])), GovernanceReject::Transport);
    let mut bad = tx;
    bad.reference_height = 1;
    assert_eq!(refused(extend(&mut l, 0, vec![bad])), GovernanceReject::Transport);
}

#[test]
fn genesis_key_set_rules() {
    let k: Vec<_> = (1..=6).map(key).collect();
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    assert!(matches!(l.set_governance(gov_params(&k, 2), Box::new(AnyPayload)), Err(LedgerError::InvalidRules(_))), "at most 5 keys");
    assert!(matches!(l.set_governance(gov_params(&k[..3], 4), Box::new(AnyPayload)), Err(LedgerError::InvalidRules(_))));
    assert!(matches!(l.set_governance(gov_params(&k[..3], 0), Box::new(AnyPayload)), Err(LedgerError::InvalidRules(_))));
    let dup = GovernanceParams { keys: vec![k[0].public_key(), k[0].public_key()], threshold: 1, delay: 1 };
    assert!(matches!(l.set_governance(dup, Box::new(AnyPayload)), Err(LedgerError::InvalidRules(_))));
    l.set_governance(gov_params(&k[..5], 3), Box::new(AnyPayload)).unwrap();
    extend(&mut l, 0, vec![]).unwrap();
    assert_eq!(l.set_governance(gov_params(&k[..3], 2), Box::new(AnyPayload)).err(), Some(LedgerError::RulesLocked));
}

#[test]
fn encoding_is_canonical() {
    let k = keys3();
    let l = ledger_with(&k, 2);
    let tx = signed(&l, treasury(0, 9), &[(0, &k[0]), (1, &k[1])]);
    let u = RegistryUpdate::from_bytes(&tx.statement).unwrap();
    assert_eq!(u.to_bytes(), tx.statement);
    let mut longer = tx.statement.clone();
    longer.push(0);
    assert!(RegistryUpdate::from_bytes(&longer).is_none());
    // Signatures out of order.
    let mut swapped = u.clone();
    swapped.signatures.swap(0, 1);
    assert!(RegistryUpdate::from_bytes(&swapped.to_bytes()).is_none());
    // Round trip through the block body.
    let b = z0_ledger::encode_block_body(&body(1), &[tx.clone()]);
    assert_eq!(z0_ledger::decode_block_body(&b).unwrap().1, vec![tx]);
}
