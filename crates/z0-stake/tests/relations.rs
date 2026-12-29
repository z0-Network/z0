//! Native relation tests for staking relation v2 with real ML-DSA-87, ML-KEM-1024, SHA3 and
//! AES-256-GCM. A passing test is checker evidence only. It is not a proof.

mod common;

use std::collections::BTreeSet;

use common::*;
use z0_core::Amount;
use z0_relation::{
    check_payment, BondPolicy, Digest64, InputWitness, NoteOpening, NoteParameters, NotePolicy,
    PaymentContext, PaymentStatement, PaymentWitness, RelationError, NATIVE_ASSET_ID,
};
use z0_stake::*;

// Parameters

#[test]
fn approved_parameters() {
    assert_eq!(EPOCH_BLOCKS, 1440);
    assert_eq!(ACTIVATION_DELAY_EPOCHS, 2);
    assert_eq!(StakeParams::DEV.activation_delay_epochs(), 2);
    assert_eq!((DAY_EPOCH_BLOCKS, activation_delay_for(DAY_EPOCH_BLOCKS)), (2880, 1));
    assert_eq!(UNLOCK_LAG_EPOCHS, 7);
    assert_eq!(UNLOCK_LAG_EPOCHS * EPOCH_BLOCKS, 10_080);
    assert_eq!(TERM_MENU_EPOCHS, [30, 90, 180, 360]);
    assert_eq!(
        DENOMINATIONS.map(Amount::atomic),
        [1_000 * COIN, 10_000 * COIN, 100_000 * COIN]
    );
    assert_eq!(epoch_of_height(CREATE_PARENT + 1), CREATION_EPOCH);
    assert_eq!(epoch_of_height(exit_parent(EXIT_EPOCH) + 1), EXIT_EPOCH);
    assert_ne!(checkpoint_duty_id(), [0; 32]);
}

#[test]
fn claim_amount_is_floor_of_pro_rata_share() {
    let d = d1000();
    let r = claim_amount(d, Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE)).unwrap();
    let exact = u128::from(d.atomic()) * u128::from(BUDGET) / u128::from(ELIGIBLE);
    assert_eq!(u128::from(r.atomic()), exact);
    // The fraction is not integral, so the floor is strictly below the real share.
    assert_ne!(u128::from(d.atomic()) * u128::from(BUDGET) % u128::from(ELIGIBLE), 0);
    // Sole eligible bond takes the whole budget; never more.
    assert_eq!(claim_amount(d, Amount::from_atomic(BUDGET), d).unwrap().atomic(), BUDGET);
    assert_eq!(
        claim_amount(d, Amount::from_atomic(u64::MAX), d).unwrap().atomic(),
        u64::MAX
    );
    assert_eq!(
        claim_amount(d, Amount::from_atomic(BUDGET), Amount::ZERO),
        Err(StakeError::InvalidRewardInputs)
    );
    assert_eq!(
        claim_amount(d, Amount::from_atomic(BUDGET), Amount::from_atomic(d.atomic() - 1)),
        Err(StakeError::InvalidRewardInputs)
    );
}

// Bond creation

#[test]
fn bond_creation_accepts_exact_inputs_into_one_bond() {
    let built = create(&CreateSpec::default());
    assert_eq!(built.check(), Ok(()));
    assert_eq!(built.statement.activation_epoch(&StakeParams::DEV), Ok(ACTIVATION));
    assert_eq!(built.statement.unlock_epoch(&StakeParams::DEV), Ok(UNLOCK));
    for term in TERM_MENU_EPOCHS {
        let spec = CreateSpec {
            term,
            bond: BondSpec { unlock: ACTIVATION + term, ..BondSpec::default() },
            ..CreateSpec::default()
        };
        assert_eq!(create(&spec).check(), Ok(()), "term {term}");
    }
    for denomination in DENOMINATIONS {
        let spec = CreateSpec {
            amounts: vec![denomination.atomic() + FEE],
            statement_denomination: denomination,
            bond: BondSpec { denomination, ..BondSpec::default() },
            ..CreateSpec::default()
        };
        assert_eq!(create(&spec).check(), Ok(()));
    }
}

#[test]
fn bond_creation_refuses_wrong_denomination() {
    // Not in the menu, even with matching bond and conservation.
    let odd = Amount::from_atomic(500 * COIN);
    let spec = CreateSpec {
        amounts: vec![500 * COIN + FEE],
        statement_denomination: odd,
        bond: BondSpec { denomination: odd, ..BondSpec::default() },
        ..CreateSpec::default()
    };
    assert_eq!(create(&spec).check(), Err(StakeError::WrongDenomination));
    // Public denomination differs from the hidden bond amount.
    let spec = CreateSpec {
        statement_denomination: DENOMINATIONS[1],
        amounts: vec![10_000 * COIN + FEE],
        ..CreateSpec::default()
    };
    assert_eq!(create(&spec).check(), Err(StakeError::WrongDenomination));
}

#[test]
fn bond_creation_refuses_term_not_in_menu() {
    let spec = CreateSpec {
        term: 31,
        bond: BondSpec { unlock: ACTIVATION + 31, ..BondSpec::default() },
        ..CreateSpec::default()
    };
    assert_eq!(create(&spec).check(), Err(StakeError::TermNotInMenu));
    // Menu term in public, another term hidden in the policy.
    let spec = CreateSpec {
        bond: BondSpec { unlock: ACTIVATION + 90, ..BondSpec::default() },
        ..CreateSpec::default()
    };
    assert_eq!(create(&spec).check(), Err(StakeError::TermNotInMenu));
}

#[test]
fn bond_creation_refuses_early_or_late_activation() {
    for activation in [CREATION_EPOCH, CREATION_EPOCH + 1, ACTIVATION + 1] {
        let spec = CreateSpec {
            bond: BondSpec { activation, unlock: activation + TERM, ..BondSpec::default() },
            ..CreateSpec::default()
        };
        assert_eq!(create(&spec).check(), Err(StakeError::ActivationMismatch));
    }
}

#[test]
fn bond_creation_refuses_tampering() {
    let mut built = create(&CreateSpec::default());
    built.statement.native_fee = Amount::from_atomic(FEE + 1);
    assert!(matches!(built.check(), Err(StakeError::Crypto(_))), "fee changed after signing");
    built.sign();
    assert_eq!(built.check(), Err(StakeError::ConservationFailed));

    let mut built = create(&CreateSpec::default());
    built.statement.creation_epoch += 1;
    assert_eq!(built.check(), Err(StakeError::WrongEpoch));

    let mut built = create(&CreateSpec::default());
    built.statement.bond_commitment[0] ^= 1;
    built.sign();
    assert_eq!(built.check(), Err(StakeError::CommitmentMismatch));

    let mut built = create(&CreateSpec::default());
    built.statement.input_nullifiers[1] = built.statement.input_nullifiers[0];
    built.sign();
    assert_eq!(built.check(), Err(StakeError::DuplicateNullifier));

    let mut built = create(&CreateSpec::default());
    built.witness.inputs[1].owner_public_key = auth(0x7f).public_key();
    assert_eq!(built.check(), Err(StakeError::OwnerKeyMismatch));
}

#[test]
fn bond_creation_refuses_a_bond_note_as_input() {
    // A legacy dev bond note (NotePolicy::Bond) is not an ordinary payment input.
    let mut built = create(&CreateSpec::default());
    let owner = auth(0x20);
    let policy = BondPolicy::new(&auth(0x21).public_key(), 1, 2, 3).unwrap();
    let opening = NoteOpening::new(
        NoteParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            asset_id: NATIVE_ASSET_ID,
            amount: Amount::from_atomic(600 * COIN),
            serial: [0x99; 32],
            policy: NotePolicy::Bond(policy),
        },
        &owner.public_key(),
        &nf(0x38),
        [0x98; 32],
    )
    .unwrap();
    built.witness.inputs[0] = InputWitness {
        opening,
        nullifier_secret: nf(0x38),
        membership: z0_relation::MerklePath::new(0, vec![]).unwrap(),
        owner_public_key: owner.public_key(),
        authorization: vec![],
    };
    built.statement.input_nullifiers[0] = built.witness.inputs[0].opening.nullifier(&nf(0x38)).unwrap();
    built.sign();
    assert_eq!(built.check(), Err(StakeError::NotOrdinaryInput));
}

#[test]
fn bond_note_encoding_round_trips_and_keeps_keys_distinct() {
    let note = bond(&BondSpec::default());
    let bytes = note.private_opening_bytes();
    assert_eq!(bytes.len(), BOND_OPENING_BYTES);
    let parsed = BondNote::from_private_bytes(&bytes).unwrap();
    assert_eq!(parsed.commitment(), note.commitment());
    let mut tampered = bytes.to_vec();
    tampered[BOND_OPENING_BYTES - 1] ^= 1;
    assert_ne!(BondNote::from_private_bytes(&tampered).unwrap().commitment(), note.commitment());
    assert_eq!(BondNote::from_private_bytes(&bytes[1..]).err(), Some(StakeError::InvalidEncoding));
    let same_key = BondNote::new(
        BondParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            denomination: d1000(),
            activation_epoch: ACTIVATION,
            unlock_epoch: UNLOCK,
            serial: [1; 32],
        },
        &auth(0x10).public_key(),
        &auth(0x10).public_key(),
        &nf(0x12),
        &stake_secret(0x13),
        [2; 32],
    );
    assert_eq!(same_key.err(), Some(StakeError::RestrictedKeyNotDistinct));
    assert_eq!(note.vote_nullifier(&stake_secret(0x14), 30, &checkpoint_duty_id()).err(), Some(StakeError::StakeSecretMismatch));
    assert_eq!(note.nullifier(&nf(0x13)).err(), Some(StakeError::NullifierSecretMismatch));
}

#[test]
fn statements_round_trip_canonically() {
    let create = create(&CreateSpec::default());
    let bytes = create.statement.canonical_bytes().unwrap();
    assert_eq!(BondCreateStatement::from_bytes(&bytes).unwrap(), create.statement);
    assert_eq!(BondCreateStatement::from_bytes(&bytes[..bytes.len() - 1]), Err(StakeError::InvalidEncoding));
    let exit = exit(EXIT_EPOCH, &BondSpec::default());
    let bytes = exit.statement.canonical_bytes().unwrap();
    assert_eq!(BondExitStatement::from_bytes(&bytes).unwrap(), exit.statement);
    let attest = attest(&AttestSpec::default());
    let bytes = attest.statement.canonical_bytes().unwrap();
    assert_eq!(AttestationStatement::from_bytes(&bytes).unwrap(), attest.statement);
    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(AttestationStatement::from_bytes(&extra), Err(StakeError::InvalidEncoding));
}

// Bond exit

#[test]
fn bond_exit_accepted_from_unlock_plus_lag() {
    assert_eq!(exit(EXIT_EPOCH, &BondSpec::default()).check(), Ok(()));
    assert_eq!(exit(EXIT_EPOCH + 100, &BondSpec::default()).check(), Ok(()));
}

#[test]
fn bond_exit_refused_before_unlock_plus_lag() {
    for epoch in [ACTIVATION, UNLOCK - 1, UNLOCK, EXIT_EPOCH - 1] {
        assert_eq!(
            exit(epoch, &BondSpec::default()).check(),
            Err(StakeError::ExitBeforeUnlock),
            "epoch {epoch}"
        );
    }
}

#[test]
fn bond_exit_refuses_tampering() {
    let mut built = exit(EXIT_EPOCH, &BondSpec::default());
    built.statement.native_fee = Amount::from_atomic(FEE + 1);
    built.sign();
    assert_eq!(built.check(), Err(StakeError::CommitmentMismatch));

    let mut built = exit(EXIT_EPOCH, &BondSpec::default());
    built.statement.exit_tag[0] ^= 1;
    built.sign();
    assert_eq!(built.check(), Err(StakeError::ExitTagMismatch));

    let mut built = exit(EXIT_EPOCH, &BondSpec::default());
    built.witness.owner_public_key = auth(0x11).public_key(); // the voting key cannot exit
    assert_eq!(built.check(), Err(StakeError::OwnerKeyMismatch));

    let mut built = exit(EXIT_EPOCH, &BondSpec::default());
    built.statement.denomination = DENOMINATIONS[1];
    built.sign();
    assert_eq!(built.check(), Err(StakeError::WrongDenomination));

    let built = exit(EXIT_EPOCH, &BondSpec::default());
    let spent = BTreeSet::from([built.statement.bond_nullifier]);
    let anchors = BTreeSet::from([built.statement.anchor]);
    let result = check_bond_exit(
        &built.statement,
        &built.witness,
        &BondExitContext {
            chain_id: CHAIN,
            protocol_version: PROTOCOL,
            validation_tag: TAG,
            exit_epoch: EXIT_EPOCH,
            accepted_anchors: &anchors,
            spent_nullifiers: &spent,
            slashed_exit_tags: &BTreeSet::new(),
            params: StakeParams::DEV,
        },
    );
    assert_eq!(result, Err(StakeError::AlreadySpent));
}

#[test]
fn payment_relation_still_refuses_bond_spends() {
    // The original payment checker is unchanged: a (legacy dev) bond input is refused with
    // BondSpendUnsupported. The new exit path does not alter that.
    let owner = auth(0x20);
    let policy = BondPolicy::new(&auth(0x21).public_key(), 1, 2, 3).unwrap();
    let opening = NoteOpening::new(
        NoteParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            asset_id: NATIVE_ASSET_ID,
            amount: Amount::from_atomic(5),
            serial: [0x91; 32],
            policy: NotePolicy::Bond(policy),
        },
        &owner.public_key(),
        &nf(0x92),
        [0x93; 32],
    )
    .unwrap();
    let (anchor, mut paths) = membership_tree(&[opening.commitment()]);
    let output = exit(EXIT_EPOCH, &BondSpec::default()).statement.output;
    let statement = PaymentStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: vec![opening.nullifier(&nf(0x92)).unwrap()],
        outputs: vec![output],
        native_fee: Amount::ZERO,
        attachment: None,
    };
    let witness = PaymentWitness {
        inputs: vec![InputWitness {
            opening,
            nullifier_secret: nf(0x92),
            membership: paths.remove(0),
            owner_public_key: owner.public_key(),
            authorization: vec![],
        }],
        outputs: vec![],
    };
    let anchors = BTreeSet::from([anchor]);
    let spent = BTreeSet::new();
    let context = PaymentContext {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        accepted_anchors: &anchors,
        spent_nullifiers: &spent,
    };
    // Witness output count differs, so give one dummy output by reusing the exit fixture.
    let exit_fixture = exit(EXIT_EPOCH, &BondSpec::default());
    let amount = Amount::from_atomic(d1000().atomic() - FEE);
    let note = exit_fixture.witness.output.note(PROTOCOL, amount).unwrap();
    let witness = PaymentWitness {
        inputs: witness.inputs,
        outputs: vec![z0_relation::OutputWitness {
            opening: note,
            recipient_public_key: exit_fixture.witness.output.capability.recipient_public_key().to_vec(),
            encryption: exit_fixture.witness.output.encryption,
        }],
    };
    assert_eq!(
        check_payment(&statement, &witness, &context),
        Err(RelationError::BondSpendUnsupported)
    );
}

// Attestation and claim

#[test]
fn attestation_accepts_active_bond_and_mints_exact_claim() {
    let built = attest(&AttestSpec::default());
    let outcome = built.check().unwrap();
    assert_eq!(outcome.weight, d1000());
    assert_eq!(
        outcome.claim_amount,
        claim_amount(d1000(), Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE)).unwrap()
    );
    assert_eq!(outcome.claim_commitment, built.statement.claim_commitment().unwrap());
    // First and last eligible epochs.
    for epoch in [ACTIVATION, UNLOCK - 1] {
        assert!(attest(&AttestSpec { epoch, ..AttestSpec::default() }).check().is_ok(), "epoch {epoch}");
    }
}

#[test]
fn claim_before_activation_is_refused() {
    for epoch in [CREATION_EPOCH, ACTIVATION - 1] {
        assert_eq!(
            attest(&AttestSpec { epoch, ..AttestSpec::default() }).check(),
            Err(StakeError::NotActive)
        );
    }
}

#[test]
fn attestation_after_term_is_refused() {
    for epoch in [UNLOCK, EXIT_EPOCH] {
        assert_eq!(
            attest(&AttestSpec { epoch, ..AttestSpec::default() }).check(),
            Err(StakeError::BondExpired)
        );
    }
}

#[test]
fn attestation_refuses_wrong_denomination() {
    let mut built = attest(&AttestSpec::default());
    built.statement.denomination = Amount::from_atomic(500 * COIN);
    built.sign();
    assert_eq!(built.check(), Err(StakeError::WrongDenomination));

    // Claiming a larger denomination than the hidden bond holds.
    let mut built = attest(&AttestSpec::default());
    built.statement.denomination = DENOMINATIONS[2];
    built.statement.claim.amount =
        claim_amount(DENOMINATIONS[2], Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE)).unwrap();
    built.sign();
    assert_eq!(built.check(), Err(StakeError::WrongDenomination));
}

#[test]
fn claim_amount_off_by_one_is_refused() {
    for delta in [1i64, -1] {
        let mut built = attest(&AttestSpec::default());
        let amount = built.statement.claim.amount.atomic() as i64 + delta;
        built.statement.claim.amount = Amount::from_atomic(amount as u64);
        built.sign();
        assert_eq!(built.check(), Err(StakeError::ClaimAmountMismatch), "delta {delta}");
    }
}

#[test]
fn reward_inputs_must_match_context() {
    let mut built = attest(&AttestSpec::default());
    built.statement.eligible_weight = Amount::from_atomic(ELIGIBLE - 1);
    built.sign();
    let used = BTreeSet::new();
    let result = check_attestation(
        &built.statement,
        &built.witness,
        &AttestationContext {
            chain_id: CHAIN,
            protocol_version: PROTOCOL,
            validation_tag: TAG,
            snapshot_anchor: built.context.snapshot_anchor,
            epoch: ATTEST_EPOCH,
            checkpoint_id: built.statement.checkpoint_id,
            reward_budget: Amount::from_atomic(BUDGET),
            eligible_weight: Amount::from_atomic(ELIGIBLE),
            duty_id: z0_stake::checkpoint_duty_id(),
            used_vote_nullifiers: &used,
        },
    );
    assert_eq!(result, Err(StakeError::ContextMismatch));
}

#[test]
fn double_attestation_in_one_epoch_repeats_the_vote_nullifier() {
    let first = attest(&AttestSpec::default());
    assert!(first.check().is_ok());
    let used = BTreeSet::from([first.statement.vote_nullifier]);
    // Same bond, same epoch, same checkpoint, different session key and claim recipient.
    let second = attest(&AttestSpec { fresh: 0x90, ..AttestSpec::default() });
    assert_eq!(second.statement.vote_nullifier, first.statement.vote_nullifier);
    assert_eq!(second.check_with(&used), Err(StakeError::VoteAlreadyUsed));
    // A different epoch is a different nullifier.
    let next = attest(&AttestSpec { epoch: ATTEST_EPOCH + 1, ..AttestSpec::default() });
    assert!(next.check_with(&used).is_ok());
}

#[test]
fn attestation_refuses_wrong_witness_or_keys() {
    let mut built = attest(&AttestSpec::default());
    built.statement.equivocation_tag[31] ^= 1;
    built.sign();
    assert!(matches!(built.check(), Err(StakeError::EquivocationTagMismatch | StakeError::InvalidEncoding)));

    let mut built = attest(&AttestSpec::default());
    built.statement.vote_nullifier[0] ^= 1;
    built.sign();
    assert_eq!(built.check(), Err(StakeError::VoteNullifierMismatch));

    let mut built = attest(&AttestSpec::default());
    built.witness.stake_secret = stake_secret(0x55);
    assert_eq!(built.check(), Err(StakeError::StakeSecretMismatch));

    let mut built = attest(&AttestSpec::default());
    built.sign_with(&auth(0x10)); // owner key signature is not a vote
    assert!(matches!(built.check(), Err(StakeError::Crypto(_))));

    let mut built = attest(&AttestSpec::default());
    built.witness.voting_public_key = auth(0x10).public_key();
    assert_eq!(built.check(), Err(StakeError::RestrictedKeyNotDistinct));

    let mut built = attest(&AttestSpec::default());
    built.statement.session_public_key = auth(0x11).public_key();
    built.sign();
    assert_eq!(built.check(), Err(StakeError::SessionKeyNotDistinct));

    let mut built = attest(&AttestSpec::default());
    built.statement.claim.capability = capability(&auth(0x10), &kem(0x14), &nf(0x15)).to_bytes();
    built.sign();
    assert_eq!(built.check(), Err(StakeError::ClaimRecipientLinkable));

    let mut built = attest(&AttestSpec::default());
    built.statement.duty_id = [0x33; 32];
    built.sign();
    assert_eq!(built.check(), Err(StakeError::WrongDuty));

    let mut built = attest(&AttestSpec::default());
    built.witness.membership = z0_relation::MerklePath::new(0, vec![[0; 64]]).unwrap();
    assert_eq!(built.check(), Err(StakeError::MembershipFailed));
}

#[test]
fn claim_opening_matches_the_ledger_reward_opening_codec() {
    let built = attest(&AttestSpec::default());
    let bytes = built.statement.claim.to_bytes().unwrap();
    let ledger = z0_ledger::issuance::RewardOpening::from_bytes(&bytes).unwrap();
    assert_eq!(ledger.role, z0_ledger::issuance::RewardRole::Staking);
    assert_eq!(ledger.amount, built.statement.claim.amount.atomic());
    assert_eq!(ledger.to_bytes(), bytes);
    assert_eq!(
        ledger.commitment(CHAIN, PROTOCOL).unwrap(),
        built.statement.claim_commitment().unwrap()
    );
    let mut miner = bytes.clone();
    miner[1] = 0;
    assert_eq!(ClaimOpening::from_bytes(&miner), Err(StakeError::UnsupportedEncoding));
}

// Equivocation

#[test]
fn equivocation_on_two_checkpoints_reveals_the_stake_secret() {
    let honest = attest(&AttestSpec::default());
    let conflicting = attest(&AttestSpec { checkpoint: [0xC1; 64], fresh: 0x90, ..AttestSpec::default() });
    // Both are individually valid proofs-to-be; they share the vote nullifier.
    assert!(honest.check().is_ok());
    assert!(conflicting.check().is_ok());
    assert_eq!(honest.statement.vote_nullifier, conflicting.statement.vote_nullifier);

    let evidence = extract_equivocation_key(&honest.statement, &conflicting.statement).unwrap();
    assert_eq!(
        evidence.stake_secret().export_backup().as_ref(),
        stake_secret(0x13).export_backup().as_ref()
    );
    // Order does not matter.
    let reversed = extract_equivocation_key(&conflicting.statement, &honest.statement).unwrap();
    assert_eq!(reversed.exit_tag(), evidence.exit_tag());

    // Nodes can now blacklist future votes and refuse the bond's exit and claims.
    let duty = checkpoint_duty_id();
    let next = attest(&AttestSpec { epoch: ATTEST_EPOCH + 1, ..AttestSpec::default() });
    assert_eq!(evidence.vote_nullifier(ATTEST_EPOCH + 1, &duty), next.statement.vote_nullifier);
    let blacklist = BTreeSet::from([evidence.vote_nullifier(ATTEST_EPOCH + 1, &duty)]);
    assert_eq!(next.check_with(&blacklist), Err(StakeError::VoteAlreadyUsed));

    let exit = exit(EXIT_EPOCH, &BondSpec::default());
    assert_eq!(evidence.exit_tag(), exit.statement.exit_tag);
    assert_eq!(exit.check_with(&BTreeSet::from([evidence.exit_tag()])), Err(StakeError::Slashed));
}

#[test]
fn equivocation_extraction_refuses_non_evidence() {
    let a = attest(&AttestSpec::default());
    // Same checkpoint twice (honest rebroadcast) reveals nothing.
    let same = attest(&AttestSpec { fresh: 0x90, ..AttestSpec::default() });
    assert_eq!(same.statement.equivocation_tag, a.statement.equivocation_tag);
    assert_eq!(
        extract_equivocation_key(&a.statement, &same.statement).err(),
        Some(StakeError::NotEquivocation)
    );
    // Different epochs are not equivocation.
    let later = attest(&AttestSpec { epoch: ATTEST_EPOCH + 1, checkpoint: [0xC1; 64], ..AttestSpec::default() });
    assert_eq!(
        extract_equivocation_key(&a.statement, &later.statement).err(),
        Some(StakeError::NotEquivocation)
    );
    // Two different bonds cannot be framed with a forged shared nullifier.
    let mut forged = attest(&AttestSpec { checkpoint: [0xC1; 64], ..AttestSpec::default() });
    forged.statement.equivocation_tag = [0x01; 32];
    assert_eq!(
        extract_equivocation_key(&a.statement, &forged.statement).err(),
        Some(StakeError::EvidenceInvalid)
    );
}

// Linkage

/// Every public field of an attestation statement, by name.
fn public_fields(statement: &AttestationStatement) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("chain_id", statement.chain_id.to_vec()),
        ("protocol_version", statement.protocol_version.to_be_bytes().to_vec()),
        ("validation_tag", statement.validation_tag.to_vec()),
        ("snapshot_anchor", statement.snapshot_anchor.to_vec()),
        ("epoch", statement.epoch.to_be_bytes().to_vec()),
        ("duty_id", statement.duty_id.to_vec()),
        ("checkpoint_id", statement.checkpoint_id.to_vec()),
        ("denomination", statement.denomination.atomic().to_be_bytes().to_vec()),
        ("reward_budget", statement.reward_budget.atomic().to_be_bytes().to_vec()),
        ("eligible_weight", statement.eligible_weight.atomic().to_be_bytes().to_vec()),
        ("vote_nullifier", statement.vote_nullifier.to_vec()),
        ("equivocation_tag", statement.equivocation_tag.to_vec()),
        ("session_public_key", statement.session_public_key.clone()),
        ("claim", statement.claim.to_bytes().unwrap()),
    ]
}

fn shared(a: &AttestationStatement, b: &AttestationStatement) -> Vec<&'static str> {
    public_fields(a)
        .into_iter()
        .zip(public_fields(b))
        .filter(|(x, y)| x.1 == y.1)
        .map(|(x, _)| x.0)
        .collect()
}

/// Longest common substring of two byte strings, bounded for the test sizes here.
fn longest_common_run(a: &[u8], b: &[u8]) -> usize {
    let mut best = 0;
    let mut previous = vec![0usize; b.len() + 1];
    for x in a {
        let mut current = vec![0usize; b.len() + 1];
        for (j, y) in b.iter().enumerate() {
            if x == y {
                current[j + 1] = previous[j] + 1;
                best = best.max(current[j + 1]);
            }
        }
        previous = current;
    }
    best
}

#[test]
fn two_attestations_of_one_bond_in_different_epochs_share_no_public_field() {
    // Same bond, epochs 30 and 31, different checkpoints, fresh session key and claim.
    let snapshot_a = attest(&AttestSpec::default());
    let mut snapshot_b = attest(&AttestSpec {
        epoch: ATTEST_EPOCH + 1,
        checkpoint: [0xC1; 64],
        fresh: 0x90,
        ..AttestSpec::default()
    });
    // A second, unrelated bond of the same denomination at epoch 31, same snapshot.
    let mut other = attest(&AttestSpec {
        epoch: ATTEST_EPOCH + 1,
        checkpoint: [0xC1; 64],
        fresh: 0xA0,
        bond: BondSpec { seed: 0x41, secret: 0x42, ..BondSpec::default() },
    });
    // Each epoch has its own snapshot root in practice; model that for both epoch-31 items.
    snapshot_b.statement.snapshot_anchor = [0x31; 64];
    other.statement.snapshot_anchor = [0x31; 64];
    let a = &snapshot_a.statement;
    let b = &snapshot_b.statement;

    // Only chain-wide or cohort constants are equal. None is bond-specific.
    let common = shared(a, b);
    assert_eq!(
        common,
        ["chain_id", "protocol_version", "validation_tag", "duty_id", "denomination", "reward_budget", "eligible_weight"]
    );
    // An unrelated bond of the same denomination shares exactly the same set with `a`,
    // so the shared fields cannot distinguish "same bond" from "other bond".
    assert_eq!(shared(a, &other.statement), common);

    // No bond-derived field leaks a recognisable fragment across epochs.
    let bond_specific = [
        "vote_nullifier",
        "equivocation_tag",
        "session_public_key",
        "claim",
        "snapshot_anchor",
        "checkpoint_id",
        "epoch",
    ];
    let fa = public_fields(a);
    let fb = public_fields(b);
    for name in ["vote_nullifier", "equivocation_tag", "session_public_key"] {
        let x = &fa.iter().find(|f| f.0 == name).unwrap().1;
        for (other_name, y) in &fb {
            if bond_specific.contains(other_name) {
                assert!(
                    longest_common_run(x, y) < 8,
                    "{name} of epoch 30 shares an 8-byte run with {other_name} of epoch 31"
                );
            }
        }
    }
    // The claim capabilities are fresh: no shared key binding or KEM key.
    let cap_a = a.claim.capability(CHAIN).unwrap();
    let cap_b = b.claim.capability(CHAIN).unwrap();
    assert_ne!(cap_a.owner_key_binding(), cap_b.owner_key_binding());
    assert_ne!(cap_a.nullifier_secret_binding(), cap_b.nullifier_secret_binding());
    assert_ne!(cap_a.recipient_public_key(), cap_b.recipient_public_key());
    // The voting key binding of the bond appears nowhere in either statement.
    let voting = z0_relation::key_binding(&auth(0x11).public_key()).unwrap();
    for statement in [a, b] {
        let bytes = statement.canonical_bytes().unwrap();
        assert!(longest_common_run(&bytes, &voting) < 8);
        assert!(longest_common_run(&bytes, &snapshot_a.witness.bond.commitment()) < 8);
    }
}

#[test]
fn bond_commitments_do_not_open_as_payment_notes() {
    // Distinct opening and commitment domains: the bond commitment is not the commitment of
    // any payment opening built from the same bytes.
    let note = bond(&BondSpec::default());
    let bytes = note.private_opening_bytes();
    let as_payment_domain = framed_hash(b"z0.relation.note-commitment.v2", &[&bytes]);
    assert_ne!(as_payment_domain, note.commitment());
    let _: Digest64 = note.commitment();
}
