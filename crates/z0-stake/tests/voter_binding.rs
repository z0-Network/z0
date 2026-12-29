//! Stake statement v4: an attestation that names the finality voting key its claim is
//! weighted by, and the share it may claim.
mod common;

use common::{attest, AttestSpec};
use z0_core::Amount;
use z0_stake::{claim_amount, claim_share, AttestationStatement, StakeError, VoterBinding, VOTER_SIGNATURE_BYTES};

fn binding(seed: u8) -> VoterBinding {
    VoterBinding { key_id: [seed; 64], signature: vec![seed.wrapping_add(1); VOTER_SIGNATURE_BYTES] }
}

#[test]
fn a_statement_that_names_its_voting_key_round_trips() {
    let built = attest(&AttestSpec::default());
    for ended in [None, Some([0x44; 64])] {
        let s = AttestationStatement { ended_root: ended, voter: Some(binding(9)), ..built.statement.clone() };
        let bytes = s.canonical_bytes().unwrap();
        assert!(s.is_v4());
        assert_eq!(s.is_v3(), ended.is_some());
        assert_eq!(&bytes[4..4 + 33], b"z0.stake.attestation-statement.v4");
        let back = AttestationStatement::from_bytes(&bytes).unwrap();
        assert_eq!(back, s);
        // the same statement without the key is another, shorter statement
        let plain = AttestationStatement { voter: None, ..s.clone() };
        let plain_bytes = plain.canonical_bytes().unwrap();
        assert!(plain_bytes.len() + VOTER_SIGNATURE_BYTES < bytes.len());
        assert_eq!(AttestationStatement::from_bytes(&plain_bytes).unwrap(), plain);
    }
}

#[test]
fn a_binding_signature_of_another_length_is_refused() {
    let built = attest(&AttestSpec::default());
    let mut s = AttestationStatement { voter: Some(binding(3)), ..built.statement.clone() };
    let ok = s.canonical_bytes().unwrap();
    s.voter.as_mut().unwrap().signature.pop();
    assert_eq!(s.canonical_bytes(), Err(StakeError::InvalidEncoding));
    // the decoder checks the length too: the key id frame followed by a short signature
    let mut cut = ok.clone();
    let at = cut.len() - VOTER_SIGNATURE_BYTES - 4;
    let short = &ok[at + 4..ok.len() - 1];
    cut.truncate(at);
    cut.extend_from_slice(&(short.len() as u32).to_be_bytes());
    cut.extend_from_slice(short);
    assert_eq!(AttestationStatement::from_bytes(&cut), Err(StakeError::InvalidEncoding));
    // the ended-root flag takes 0 or 1 only
    let flag = ok.windows(5).position(|w| w == [0, 0, 0, 1, 0]).unwrap();
    let mut bad = ok.clone();
    bad[flag + 4] = 2;
    assert_eq!(AttestationStatement::from_bytes(&bad), Err(StakeError::InvalidEncoding));
}

#[test]
fn the_share_follows_the_periods_voted() {
    let (d, b, w) = (Amount::from_atomic(1_000 * 100_000_000), Amount::from_atomic(6_912 * 100_000_000), Amount::from_atomic(123_456 * 100_000_000));
    let full = claim_amount(d, b, w).unwrap();
    assert_eq!(claim_share(d, b, w, 24, 24).unwrap(), full);
    assert_eq!(claim_share(d, b, w, 48, 48).unwrap(), full);
    assert_eq!(claim_share(d, b, w, 0, 24).unwrap(), Amount::ZERO);
    let mut last = Amount::ZERO;
    for voted in 1..=24 {
        let share = claim_share(d, b, w, voted, 24).unwrap();
        assert!(share > last && share <= full, "voted {voted}");
        // never more than the rounded full share per period, never below its floor
        let expected = u128::from(d.atomic()) * u128::from(b.atomic()) * u128::from(voted) / (u128::from(w.atomic()) * 24);
        assert_eq!(u128::from(share.atomic()), expected);
        last = share;
    }
    assert_eq!(claim_share(d, b, w, 25, 24), Err(StakeError::InvalidRewardInputs));
    assert_eq!(claim_share(d, b, w, 1, 0), Err(StakeError::InvalidRewardInputs));
    assert_eq!(claim_share(w, b, d, 1, 24), Err(StakeError::InvalidRewardInputs), "a bond above the eligible weight");
    let most = Amount::from_atomic(u64::MAX);
    assert_eq!(claim_share(most, most, most, 1, 1), Ok(most));
    assert_eq!(claim_share(most, most, most, 2, 2), Err(StakeError::AmountOverflow));
}

#[test]
fn a_named_key_claims_at_most_the_full_share_and_never_nothing() {
    let full = attest(&AttestSpec::default()).statement.claim.amount;
    for (amount, ok) in [(full, true), (Amount::from_atomic(full.atomic() / 3), true), (Amount::from_atomic(1), true), (Amount::ZERO, false), (Amount::from_atomic(full.atomic() + 1), false)] {
        let mut built = attest(&AttestSpec::default());
        built.statement.voter = Some(binding(5));
        built.statement.claim.amount = amount;
        built.sign();
        let r = built.check();
        assert_eq!(r.is_ok(), ok, "amount {amount:?}: {r:?}");
        if !ok {
            assert_eq!(r.unwrap_err(), StakeError::ClaimAmountMismatch);
        }
    }
    // without a key the claim is the full share exactly
    let mut built = attest(&AttestSpec::default());
    built.statement.claim.amount = Amount::from_atomic(full.atomic() - 1);
    built.sign();
    assert_eq!(built.check(), Err(StakeError::ClaimAmountMismatch));
}
