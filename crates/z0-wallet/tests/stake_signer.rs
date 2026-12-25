//! Source tests for the restricted signing coordinator with real ML-DSA-87 keys.
//! Fixed seeds are synthetic fixtures. Actual signing uses the existing hedged signer.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use z0_core::Amount;
use z0_crypto::{verify_authorization, AuthorizationKey, RecipientKey};
use z0_relation::{MerklePath, NullifierSecret, RecipientCapability};
use z0_stake::{
    check_attestation, check_attestation_before_signing, checkpoint_duty_id, claim_amount,
    AttestationContext, AttestationStatement, AttestationWitness, BondNote, BondParameters,
    ClaimOpening, StakeSecret, DENOMINATIONS,
};
use z0_wallet::stake_history::{HistoryError, HistoryTip};
use z0_wallet::stake_signer::{
    RestrictedStakeSigner, SigningError, TrustedAnchorDirectory, ANCHOR_FILE_NAME,
};
use zeroize::Zeroizing;

const CHAIN: [u8; 32] = [0x51; 32];
const CHECKPOINT: [u8; 64] = [0xc0; 64];
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn auth(seed: u8) -> AuthorizationKey {
    AuthorizationKey::from_backup_seed(Zeroizing::new([seed; 32])).unwrap()
}

struct Setup {
    root: PathBuf,
    history: PathBuf,
    anchor_directory: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let id = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("z0-stake-signer-{}-{id}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let wallet_directory = root.join("wallet");
        let anchor_directory = root.join("independent-anchor");
        DirBuilder::new().mode(0o700).create(&wallet_directory).unwrap();
        DirBuilder::new().mode(0o700).create(&anchor_directory).unwrap();
        Self { history: wallet_directory.join("history"), root, anchor_directory }
    }

    fn trusted(&self) -> TrustedAnchorDirectory {
        TrustedAnchorDirectory::open_independently_trusted(&self.anchor_directory).unwrap()
    }

    fn create(&self) -> RestrictedStakeSigner {
        RestrictedStakeSigner::create_new(&self.history, &self.trusted(), auth(2)).unwrap()
    }

    fn anchor(&self) -> PathBuf {
        self.anchor_directory.join(ANCHOR_FILE_NAME)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn fixture(checkpoint: [u8; 64], bond_serial: u8) -> (AttestationStatement, AttestationWitness) {
    let owner = auth(1);
    let voting = auth(2);
    let session = auth(3);
    let claim_owner = auth(4);
    let recipient = RecipientKey::from_backup_seed(Zeroizing::new([5; 64])).unwrap();
    let nullifier_secret = NullifierSecret::from_bytes([6; 32]);
    let secret = StakeSecret::from_backup(Zeroizing::new([1; 32])).unwrap();
    let bond = BondNote::new(
        BondParameters {
            chain_id: CHAIN,
            creation_version: 1,
            denomination: DENOMINATIONS[0],
            activation_epoch: 22,
            unlock_epoch: 52,
            serial: [bond_serial; 32],
        },
        &owner.public_key(), &voting.public_key(), &nullifier_secret, &secret, [11; 32],
    ).unwrap();
    let membership = MerklePath::new(0, vec![[12; 64]]).unwrap();
    let snapshot_anchor = membership.root(&CHAIN, &bond.commitment());
    let capability = RecipientCapability::new(
        CHAIN, &claim_owner.public_key(), &recipient.public_key(), &nullifier_secret,
    ).unwrap();
    let epoch = 30;
    let duty_id = checkpoint_duty_id();
    let reward_budget = Amount::from_atomic(6_912 * 100_000_000);
    let eligible_weight = Amount::from_atomic(123_456 * 100_000_000);
    let statement = AttestationStatement {
        ended_root: None,
        chain_id: CHAIN,
        protocol_version: 1,
        validation_tag: [0x71; 32],
        snapshot_anchor,
        epoch,
        duty_id,
        checkpoint_id: checkpoint,
        denomination: bond.denomination(),
        reward_budget,
        eligible_weight,
        vote_nullifier: bond.vote_nullifier(&secret, epoch, &duty_id).unwrap(),
        equivocation_tag: secret.equivocation_tag(&CHAIN, epoch, &duty_id, &checkpoint),
        session_public_key: session.public_key(),
        claim: ClaimOpening {
            capability: capability.to_bytes(),
            amount: claim_amount(bond.denomination(), reward_budget, eligible_weight).unwrap(),
            serial: [20; 32],
            blinding: [21; 32],
        },
        voter: None,
    };
    let witness = AttestationWitness {
        ended: None,
        bond, stake_secret: secret, membership,
        voting_public_key: voting.public_key(), authorization: vec![],
    };
    (statement, witness)
}

fn context<'a>(
    statement: &AttestationStatement,
    used: &'a BTreeSet<[u8; 64]>,
) -> AttestationContext<'a> {
    AttestationContext {
        chain_id: statement.chain_id,
        protocol_version: statement.protocol_version,
        validation_tag: statement.validation_tag,
        snapshot_anchor: statement.snapshot_anchor,
        epoch: statement.epoch,
        checkpoint_id: statement.checkpoint_id,
        reward_budget: statement.reward_budget,
        eligible_weight: statement.eligible_weight,
        duty_id: statement.duty_id,
        used_vote_nullifiers: used,
    }
}

#[test]
fn concrete_anchor_acknowledgement_precedes_a_real_verified_signature_and_recovery() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let empty_anchor = fs::read(setup.anchor()).unwrap();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let context = context(&statement, &used);
    let reserved = signer.reserve(statement, witness, &context).unwrap();
    let tip = reserved.tip();
    assert_eq!(fs::read(setup.anchor()).unwrap(), empty_anchor);
    let persisted = reserved.persist_anchor().unwrap();
    assert!(fs::metadata(setup.anchor()).unwrap().len() > empty_anchor.len() as u64);
    let signed = persisted.sign().unwrap();
    verify_authorization(
        &auth(2).public_key(),
        &signed.statement.authorization_context().unwrap(),
        &signed.statement.authorization_message().unwrap(),
        &signed.authorization,
    ).unwrap();
    assert!(!signed.authorization.is_empty());
    drop(signer);
    let reopened = RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)).unwrap();
    assert_eq!(reopened.history_tip(), tip);
}

#[test]
fn conflicting_checkpoint_or_claim_never_reaches_anchor_or_signature_phase() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    drop(signer.reserve(statement, witness, &expected).unwrap());
    let anchor = fs::read(setup.anchor()).unwrap();

    let (statement, witness) = fixture([0xc1; 64], 10);
    let changed = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &changed),
        Err(SigningError::History(HistoryError::Conflict))
    ));
    let (mut statement, witness) = fixture(CHECKPOINT, 10);
    statement.claim.serial[0] ^= 1;
    let changed = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &changed),
        Err(SigningError::History(HistoryError::Conflict))
    ));
    assert_eq!(fs::read(setup.anchor()).unwrap(), anchor);
}

#[test]
fn shared_original_stake_secret_cannot_sign_through_another_bond() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let first = context(&statement, &used);
    drop(signer.reserve(statement, witness, &first).unwrap());
    let (statement, witness) = fixture([0xc1; 64], 22);
    let second = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &second),
        Err(SigningError::History(HistoryError::AliasConflict))
    ));
}

#[test]
fn concrete_anchor_failure_consumes_reservation_without_signing_authority() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    let reserved = signer.reserve(statement, witness, &expected).unwrap();
    let displaced = setup.anchor_directory.join("displaced-anchor");
    fs::rename(setup.anchor(), &displaced).unwrap();
    assert!(matches!(reserved.persist_anchor(), Err(SigningError::AnchorUnavailable)));
    fs::rename(&displaced, setup.anchor()).unwrap();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let retry = context(&statement, &used);
    let reserved = signer.reserve(statement, witness, &retry).unwrap();
    assert!(matches!(reserved.persist_anchor(), Err(SigningError::AnchorPoisoned)));
}

#[test]
fn anchor_loss_after_acknowledgement_still_refuses_actual_signing() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    let persisted = signer.reserve(statement, witness, &expected).unwrap().persist_anchor().unwrap();
    fs::rename(setup.anchor(), setup.anchor_directory.join("displaced-anchor")).unwrap();
    assert!(matches!(persisted.sign(), Err(SigningError::AnchorUnavailable)));
}

#[test]
fn wrong_key_and_changed_original_bond_secret_refuse_before_reservation() {
    let setup = Setup::new();
    let trusted = setup.trusted();
    let mut signer = RestrictedStakeSigner::create_new(&setup.history, &trusted, auth(9)).unwrap();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &expected),
        Err(SigningError::WrongRestrictedKey)
    ));
    assert_eq!(signer.history_tip(), HistoryTip::empty());

    let (statement, mut witness) = fixture(CHECKPOINT, 10);
    witness.voting_public_key = auth(9).public_key();
    let expected = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &expected),
        Err(SigningError::InvalidInputs)
    ));
    drop(signer);
    let mut signer = RestrictedStakeSigner::open(&setup.history, Some(&trusted), auth(2)).unwrap();
    let (statement, mut witness) = fixture(CHECKPOINT, 10);
    witness.stake_secret = StakeSecret::from_backup(Zeroizing::new([2; 32])).unwrap();
    let expected = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &expected),
        Err(SigningError::InvalidInputs)
    ));
    assert_eq!(signer.history_tip(), HistoryTip::empty());
}

#[test]
fn precheck_success_does_not_bypass_full_signature_verification() {
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    check_attestation_before_signing(&statement, &witness, &expected).unwrap();
    assert!(check_attestation(&statement, &witness, &expected).is_err());
    let mut wrong_context = context(&statement, &used);
    wrong_context.checkpoint_id[0] ^= 1;
    assert!(check_attestation_before_signing(&statement, &witness, &wrong_context).is_err());
}

#[test]
fn fabricated_vote_nullifier_and_used_vote_refuse_before_reservation() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (mut statement, witness) = fixture(CHECKPOINT, 10);
    statement.vote_nullifier[0] ^= 1;
    let expected = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &expected),
        Err(SigningError::InvalidInputs)
    ));
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let used = BTreeSet::from([statement.vote_nullifier]);
    let expected = context(&statement, &used);
    assert!(matches!(
        signer.reserve(statement, witness, &expected),
        Err(SigningError::InvalidInputs)
    ));
    assert_eq!(signer.history_tip(), HistoryTip::empty());
}

#[test]
fn recovery_requires_trusted_freshness_and_retains_unsigned_crash_reservations() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    let reserved = signer.reserve(statement, witness, &expected).unwrap();
    let tip = reserved.tip();
    drop(reserved);
    drop(signer);
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, None, auth(2)),
        Err(SigningError::FreshnessRequired)
    ));
    let trusted = setup.trusted();
    let mut reopened = RestrictedStakeSigner::open(&setup.history, Some(&trusted), auth(2)).unwrap();
    assert_eq!(reopened.history_tip(), tip);
    let (statement, witness) = fixture([0xc1; 64], 10);
    let changed = context(&statement, &used);
    assert!(matches!(
        reopened.reserve(statement, witness, &changed),
        Err(SigningError::History(HistoryError::Conflict))
    ));
}

#[test]
fn newest_anchor_detects_whole_record_journal_rollback() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let original_history = fs::read(&setup.history).unwrap();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    drop(signer.reserve(statement, witness, &expected).unwrap().persist_anchor().unwrap());
    drop(signer);
    fs::write(&setup.history, original_history).unwrap();
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
        Err(SigningError::History(HistoryError::FreshnessMismatch))
    ));
}

#[test]
fn damaged_or_missing_anchor_never_gets_recreated_during_recovery() {
    let setup = Setup::new();
    let mut signer = setup.create();
    let used = BTreeSet::new();
    let (statement, witness) = fixture(CHECKPOINT, 10);
    let expected = context(&statement, &used);
    drop(signer.reserve(statement, witness, &expected).unwrap().persist_anchor().unwrap());
    drop(signer);
    let original = fs::read(setup.anchor()).unwrap();
    for length in [0, 1, original.len() - 1] {
        fs::write(setup.anchor(), &original[..length]).unwrap();
        assert!(matches!(
            RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
            Err(SigningError::AnchorCorrupt)
        ));
        assert_eq!(fs::read(setup.anchor()).unwrap(), original[..length]);
    }
    let mut damaged = original;
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(setup.anchor(), &damaged).unwrap();
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
        Err(SigningError::AnchorCorrupt)
    ));
    fs::remove_file(setup.anchor()).unwrap();
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
        Err(SigningError::AnchorUnavailable)
    ));
    assert!(!setup.anchor().exists());
}

#[test]
fn directory_trust_path_binding_and_exclusive_anchor_ownership_are_concrete() {
    let setup = Setup::new();
    let signer = setup.create();
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
        Err(SigningError::AnchorBusy)
    ));
    drop(signer);
    let copy = setup.history.with_file_name("different-history");
    fs::copy(&setup.history, &copy).unwrap();
    assert!(matches!(
        RestrictedStakeSigner::open(&copy, Some(&setup.trusted()), auth(2)),
        Err(SigningError::AnchorCorrupt)
    ));
    let same_directory = TrustedAnchorDirectory::open_independently_trusted(
        setup.history.parent().unwrap(),
    ).unwrap();
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&same_directory), auth(2)),
        Err(SigningError::UntrustedDirectory)
    ));
    let symlink = setup.root.join("anchor-symlink");
    std::os::unix::fs::symlink(&setup.anchor_directory, &symlink).unwrap();
    assert!(matches!(
        TrustedAnchorDirectory::open_independently_trusted(&symlink),
        Err(SigningError::UntrustedDirectory)
    ));
    let file = OpenOptions::new().write(true).open(setup.anchor()).unwrap();
    file.set_len(64 * 1024 * 1024).unwrap();
    drop(file);
    assert!(matches!(
        RestrictedStakeSigner::open(&setup.history, Some(&setup.trusted()), auth(2)),
        Err(SigningError::AnchorCorrupt)
    ));
}
