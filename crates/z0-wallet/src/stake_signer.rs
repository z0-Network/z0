//! Restricted attestation signing coordinator.
//!
//! This module does not authenticate node state or produce a private staking proof.
//! The caller must authenticate AttestationContext from its own node state. Existing
//! bond, secret, membership, key and statement checks run before any reservation.
//!
//! Signing has three phases: reserve the exact canonical message, fsync a concrete
//! anchor in an explicitly trusted separate private directory, then sign and run the
//! full native attestation checker. There is no callback or boolean that can authorize
//! signing. Tokens own their unsigned inputs and hold exclusive coordinator access.
//!
//! Recovery requires the newest independently trusted anchor directory. Directory
//! permissions, path separation and fsync cannot establish its external provenance.
//! Restoring the journal and anchor together can conceal rollback. Deployments without
//! independent freshness assurance must leave recovery and signing disabled.
//!
//! The anchor and journal paths must remain stable in trusted directories. Locks cover
//! cooperating processes, not malicious file writers or copied active signers. Hardware
//! and filesystem fsync guarantees are assumed.
//!
//! **Wallet daemon mode (P6).** The wallet's staking daemon signs for several bonds, each
//! with its own voting key, through ONE journal: [`RestrictedStakeSigner::from_history`]
//! wraps a journal the daemon opened (and gave a restore barrier, see `stake_history`), with
//! an optional independent anchor, and [`RestrictedStakeSigner::reserve_with_key`] takes the
//! bond's voting key per call. The phases are the same: reserve (fsynced) -> anchor (if any)
//! -> sign -> full native check. Without an anchor the journal's own fsync is the durable
//! acknowledgement, and rollback protection comes from the daemon's recorded tip, the restore
//! barrier and the on-chain vote check instead (docs/wallet.md, "Staking").

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha3::{Digest, Sha3_256};
use z0_crypto::{AuthorizationKey, Context};
use z0_relation::Digest64;
use z0_stake::{
    check_attestation, check_attestation_before_signing, AttestationContext,
    AttestationStatement, AttestationWitness,
};

use crate::stake_history::{
    HistoryError, HistoryTip, ReservationKey, SigningReservation, StakeHistory,
    MAX_HISTORY_ENTRIES,
};

/// One anchor owner per independently trusted directory.
pub const ANCHOR_FILE_NAME: &str = "stake-signing.anchor";
const ANCHOR_HEADER: &[u8] = b"Z0-STAKE-SIGNING-ANCHOR-v1\n";
const PREFIX_BYTES: usize = ANCHOR_HEADER.len() + 32;
const ANCHOR_PAYLOAD_BYTES: usize = 8 + 32;
const ANCHOR_RECORD_BYTES: usize = ANCHOR_PAYLOAD_BYTES + 32;

/// Opening this directory is an explicit deployment trust decision. The caller must
/// establish that its contents are the newest independent state, including on recovery.
/// This type checks local privacy and separation. It cannot establish that provenance.
pub struct TrustedAnchorDirectory {
    path: PathBuf,
}

impl TrustedAnchorDirectory {
    pub fn open_independently_trusted(path: &Path) -> Result<Self, SigningError> {
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(SigningError::UnsupportedPlatform)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::symlink_metadata(path).map_err(|_| SigningError::AnchorUnavailable)?;
            if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(SigningError::UntrustedDirectory);
            }
            let path = fs::canonicalize(path).map_err(|_| SigningError::AnchorUnavailable)?;
            Ok(Self { path })
        }
    }
}

#[derive(Debug)]
pub enum SigningError {
    History(HistoryError),
    FreshnessRequired,
    UntrustedDirectory,
    AnchorUnavailable,
    AnchorCorrupt,
    AnchorBusy,
    AnchorPoisoned,
    WrongRestrictedKey,
    ExistingAuthorization,
    InvalidInputs,
    SignatureFailed,
    UnsupportedPlatform,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::History(_) => "staking signing history refused the operation",
            Self::FreshnessRequired => "newest independently trusted signing anchor is required",
            Self::UntrustedDirectory => "signing anchor requires a separate private directory",
            Self::AnchorUnavailable => "signing anchor persistence is unavailable",
            Self::AnchorCorrupt => "signing anchor is inconsistent or damaged",
            Self::AnchorBusy => "signing anchor already owned",
            Self::AnchorPoisoned => "signing anchor requires recovery after a persistence failure",
            Self::WrongRestrictedKey => "restricted signing key does not match the original bond witness",
            Self::ExistingAuthorization => "signing requires an unsigned original attestation witness",
            Self::InvalidInputs => "original attestation inputs failed validation",
            Self::SignatureFailed => "restricted attestation signing or verification failed",
            Self::UnsupportedPlatform => "restricted staking signing is supported only on unix",
        })
    }
}

impl std::error::Error for SigningError {}

impl From<HistoryError> for SigningError {
    fn from(error: HistoryError) -> Self {
        Self::History(error)
    }
}

/// Owns only a restricted voting key, the journal and the concrete anchor. It has no
/// wallet owner key or payment signing interface. Secret-bearing types have no Debug.
pub struct RestrictedStakeSigner {
    /// The single restricted key of the original constructors; `None` in daemon mode, where
    /// each reservation names its bond's voting key.
    key: Option<AuthorizationKey>,
    history: StakeHistory,
    anchor: Option<DurableAnchor>,
}

impl RestrictedStakeSigner {
    /// Provision only when this signing identity has never signed previously.
    /// Neither file is silently overwritten or recreated after a partial failure.
    pub fn create_new(
        history_path: &Path,
        trusted_directory: &TrustedAnchorDirectory,
        restricted_key: AuthorizationKey,
    ) -> Result<Self, SigningError> {
        separate_directories(history_path, trusted_directory)?;
        let history = StakeHistory::create_new(history_path)?;
        let anchor = DurableAnchor::create_new(history_path, trusted_directory)?;
        Ok(Self { key: Some(restricted_key), history, anchor: Some(anchor) })
    }

    /// Daemon mode: wrap an already opened journal (the caller decided its freshness and
    /// restore barrier) for several bonds without an independent anchor. Keys are given per
    /// reservation ([`reserve_with_key`](Self::reserve_with_key)).
    pub fn from_history(history: StakeHistory) -> Self {
        Self { key: None, history, anchor: None }
    }

    /// The journal (barrier, existing reservations).
    pub fn history(&self) -> &StakeHistory {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut StakeHistory {
        &mut self.history
    }

    /// Recovery requires the newest independently trusted concrete anchor. Passing None
    /// refuses before journal access. This is not a local proof against backup rollback.
    pub fn open(
        history_path: &Path,
        trusted_directory: Option<&TrustedAnchorDirectory>,
        restricted_key: AuthorizationKey,
    ) -> Result<Self, SigningError> {
        let directory = trusted_directory.ok_or(SigningError::FreshnessRequired)?;
        separate_directories(history_path, directory)?;
        let anchor = DurableAnchor::open(history_path, directory)?;
        let history = StakeHistory::open(history_path, Some(anchor.tip))?;
        Ok(Self { key: Some(restricted_key), history, anchor: Some(anchor) })
    }

    pub fn history_tip(&self) -> HistoryTip {
        self.history.tip()
    }

    /// Validate original inputs and durably reserve their derived identities. Context
    /// authenticity is the caller's node-state responsibility, never a supplied boolean.
    pub fn reserve<'a>(
        &'a mut self,
        statement: AttestationStatement,
        witness: AttestationWitness,
        context: &'a AttestationContext<'a>,
    ) -> Result<ReservedAttestation<'a>, SigningError> {
        self.reserve_inner(None, statement, witness, context, false)
    }

    /// As [`reserve`](Self::reserve) with the bond's own voting key (daemon mode).
    pub fn reserve_with_key<'a>(
        &'a mut self,
        key: &'a AuthorizationKey,
        statement: AttestationStatement,
        witness: AttestationWitness,
        context: &'a AttestationContext<'a>,
    ) -> Result<ReservedAttestation<'a>, SigningError> {
        self.reserve_inner(Some(key), statement, witness, context, false)
    }

    /// As [`reserve_with_key`](Self::reserve_with_key) for an epoch at or below the journal's
    /// restore barrier ([`StakeHistory::reserve_after_restore`]).
    pub fn reserve_with_key_after_restore<'a>(
        &'a mut self,
        key: &'a AuthorizationKey,
        statement: AttestationStatement,
        witness: AttestationWitness,
        context: &'a AttestationContext<'a>,
    ) -> Result<ReservedAttestation<'a>, SigningError> {
        self.reserve_inner(Some(key), statement, witness, context, true)
    }

    fn reserve_inner<'a>(
        &'a mut self,
        external: Option<&'a AuthorizationKey>,
        statement: AttestationStatement,
        witness: AttestationWitness,
        context: &'a AttestationContext<'a>,
        past_barrier: bool,
    ) -> Result<ReservedAttestation<'a>, SigningError> {
        if !witness.authorization.is_empty() {
            return Err(SigningError::ExistingAuthorization);
        }
        let public = match (external, &self.key) {
            (Some(k), _) | (None, Some(k)) => k.public_key(),
            (None, None) => return Err(SigningError::WrongRestrictedKey),
        };
        if public != witness.voting_public_key {
            return Err(SigningError::WrongRestrictedKey);
        }
        check_attestation_before_signing(&statement, &witness, context)
            .map_err(|_| SigningError::InvalidInputs)?;
        let vote_nullifier = witness.bond.vote_nullifier(
            &witness.stake_secret, statement.epoch, &statement.duty_id,
        ).map_err(|_| SigningError::InvalidInputs)?;
        let message = statement.authorization_message().map_err(|_| SigningError::InvalidInputs)?;
        let crypto_context = statement.authorization_context().map_err(|_| SigningError::InvalidInputs)?;
        let key = ReservationKey {
            chain_id: statement.chain_id,
            duty_id: statement.duty_id,
            epoch: statement.epoch,
            bond_commitment: witness.bond.commitment(),
        };
        let reservation = if past_barrier {
            self.history.reserve_after_restore(key, vote_nullifier, statement.checkpoint_id, message)?
        } else {
            self.history.reserve(key, vote_nullifier, statement.checkpoint_id, message)?
        };
        Ok(ReservedAttestation {
            signer: self, external, statement, witness, context, reservation, crypto_context, message,
        })
    }
}

/// The journal reservation exists, but this type has no signing method.
pub struct ReservedAttestation<'a> {
    signer: &'a mut RestrictedStakeSigner,
    external: Option<&'a AuthorizationKey>,
    statement: AttestationStatement,
    witness: AttestationWitness,
    context: &'a AttestationContext<'a>,
    reservation: SigningReservation,
    crypto_context: Context,
    message: Digest64,
}

impl<'a> ReservedAttestation<'a> {
    pub fn tip(&self) -> HistoryTip {
        self.reservation.tip()
    }

    /// Acknowledge only after the concrete independent anchor file and its directory
    /// have been fsynced. Failure consumes the token and returns no signing authority.
    pub fn persist_anchor(self) -> Result<PersistedAttestation<'a>, SigningError> {
        // Daemon mode without an anchor: the journal record was fsynced by the reservation.
        if let Some(anchor) = self.signer.anchor.as_mut() {
            anchor.persist(self.reservation.tip())?;
        }
        Ok(PersistedAttestation { reserved: self })
    }
}

/// Constructible only by a successful concrete anchor persistence operation.
pub struct PersistedAttestation<'a> {
    reserved: ReservedAttestation<'a>,
}

/// Public signature output. The private bond witness and stake secret are dropped.
pub struct AuthorizedAttestation {
    pub statement: AttestationStatement,
    pub authorization: Vec<u8>,
}

impl PersistedAttestation<'_> {
    /// Invoke the actual hedged ML-DSA signer only after concrete durable acknowledgement.
    /// The existing full native relation must accept before any signature is returned.
    pub fn sign(mut self) -> Result<AuthorizedAttestation, SigningError> {
        if let Some(anchor) = self.reserved.signer.anchor.as_ref() {
            anchor.require_tip(self.reserved.reservation.tip())?;
        }
        let key = match (self.reserved.external, self.reserved.signer.key.as_ref()) {
            (Some(k), _) | (None, Some(k)) => k,
            (None, None) => return Err(SigningError::WrongRestrictedKey),
        };
        let signature = key.sign(
            &self.reserved.crypto_context, &self.reserved.message,
        ).map_err(|_| SigningError::SignatureFailed)?;
        self.reserved.witness.authorization = signature;
        check_attestation(
            &self.reserved.statement, &self.reserved.witness, self.reserved.context,
        ).map_err(|_| SigningError::SignatureFailed)?;
        Ok(AuthorizedAttestation {
            statement: self.reserved.statement,
            authorization: std::mem::take(&mut self.reserved.witness.authorization),
        })
    }
}

fn separate_directories(
    history_path: &Path,
    directory: &TrustedAnchorDirectory,
) -> Result<(), SigningError> {
    let parent = history_path.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(|_| SigningError::UntrustedDirectory)?;
    if directory.path.starts_with(&parent) || parent.starts_with(&directory.path) {
        return Err(SigningError::UntrustedDirectory);
    }
    Ok(())
}

fn history_identity(path: &Path) -> Result<[u8; 32], SigningError> {
    let canonical = fs::canonicalize(path).map_err(|_| SigningError::AnchorUnavailable)?;
    let mut hash = Sha3_256::new();
    hash.update(b"z0.wallet.stake-anchor-journal-path.v1");
    hash.update(canonical.as_os_str().as_encoded_bytes());
    Ok(hash.finalize().into())
}

struct DurableAnchor {
    file: File,
    directory_file: File,
    path: PathBuf,
    directory: PathBuf,
    tip: HistoryTip,
    check: [u8; 32],
    records: u64,
    poisoned: bool,
}

impl DurableAnchor {
    fn create_new(history_path: &Path, directory: &TrustedAnchorDirectory) -> Result<Self, SigningError> {
        let identity = history_identity(history_path)?;
        let path = directory.path.join(ANCHOR_FILE_NAME);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|_| SigningError::AnchorUnavailable)?;
        anchor_lock(&file)?;
        let directory_file = File::open(&directory.path).map_err(|_| SigningError::AnchorUnavailable)?;
        file.write_all(ANCHOR_HEADER).and_then(|_| file.write_all(&identity))
            .and_then(|_| file.sync_all()).and_then(|_| directory_file.sync_all())
            .map_err(|_| SigningError::AnchorUnavailable)?;
        Ok(Self {
            file, directory_file, path, directory: directory.path.clone(),
            tip: HistoryTip::empty(), check: initial_check(identity), records: 0, poisoned: false,
        })
    }

    fn open(history_path: &Path, directory: &TrustedAnchorDirectory) -> Result<Self, SigningError> {
        let identity = history_identity(history_path)?;
        let path = directory.path.join(ANCHOR_FILE_NAME);
        let metadata = fs::symlink_metadata(&path).map_err(|_| SigningError::AnchorUnavailable)?;
        if !metadata.is_file() {
            return Err(SigningError::AnchorCorrupt);
        }
        let mut file = OpenOptions::new().read(true).write(true).open(&path)
            .map_err(|_| SigningError::AnchorUnavailable)?;
        anchor_lock(&file)?;
        let length = file.metadata().map_err(|_| SigningError::AnchorUnavailable)?.len();
        if length < PREFIX_BYTES as u64
            || length > PREFIX_BYTES as u64 + ANCHOR_RECORD_BYTES as u64 * MAX_HISTORY_ENTRIES as u64
            || (length - PREFIX_BYTES as u64) % ANCHOR_RECORD_BYTES as u64 != 0
        {
            return Err(SigningError::AnchorCorrupt);
        }
        let mut prefix = [0u8; PREFIX_BYTES];
        file.read_exact(&mut prefix).map_err(|_| SigningError::AnchorCorrupt)?;
        if &prefix[..ANCHOR_HEADER.len()] != ANCHOR_HEADER || prefix[ANCHOR_HEADER.len()..] != identity {
            return Err(SigningError::AnchorCorrupt);
        }
        let records = (length - PREFIX_BYTES as u64) / ANCHOR_RECORD_BYTES as u64;
        let mut tip = HistoryTip::empty();
        let mut check = initial_check(identity);
        for _ in 0..records {
            let mut record = [0u8; ANCHOR_RECORD_BYTES];
            file.read_exact(&mut record).map_err(|_| SigningError::AnchorCorrupt)?;
            let payload: &[u8; ANCHOR_PAYLOAD_BYTES] = record[..ANCHOR_PAYLOAD_BYTES]
                .try_into().map_err(|_| SigningError::AnchorCorrupt)?;
            let next_check = anchor_check(check, payload);
            let mut entries = [0; 8];
            entries.copy_from_slice(&payload[..8]);
            let next_entries = u64::from_be_bytes(entries);
            if record[ANCHOR_PAYLOAD_BYTES..] != next_check || next_entries <= tip.entries
                || next_entries > MAX_HISTORY_ENTRIES as u64
            {
                return Err(SigningError::AnchorCorrupt);
            }
            tip.entries = next_entries;
            tip.digest.copy_from_slice(&payload[8..]);
            check = next_check;
        }
        let directory_file = File::open(&directory.path).map_err(|_| SigningError::AnchorUnavailable)?;
        file.sync_all().and_then(|_| directory_file.sync_all()).map_err(|_| SigningError::AnchorUnavailable)?;
        Ok(Self {
            file, directory_file, path, directory: directory.path.clone(),
            tip, check, records, poisoned: false,
        })
    }

    fn check_live(&self) -> Result<(), SigningError> {
        if self.poisoned {
            return Err(SigningError::AnchorPoisoned);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current = fs::symlink_metadata(&self.path).map_err(|_| SigningError::AnchorUnavailable)?;
            let held = self.file.metadata().map_err(|_| SigningError::AnchorUnavailable)?;
            let directory = fs::symlink_metadata(&self.directory).map_err(|_| SigningError::AnchorUnavailable)?;
            let held_directory = self.directory_file.metadata().map_err(|_| SigningError::AnchorUnavailable)?;
            if !current.is_file() || current.dev() != held.dev() || current.ino() != held.ino()
                || current.len() != PREFIX_BYTES as u64 + self.records * ANCHOR_RECORD_BYTES as u64
                || !directory.is_dir() || directory.dev() != held_directory.dev()
                || directory.ino() != held_directory.ino()
            {
                return Err(SigningError::AnchorCorrupt);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        Err(SigningError::UnsupportedPlatform)
    }

    fn persist(&mut self, tip: HistoryTip) -> Result<(), SigningError> {
        let result = self.persist_inner(tip);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn persist_inner(&mut self, tip: HistoryTip) -> Result<(), SigningError> {
        self.check_live()?;
        if tip == self.tip {
            return Ok(());
        }
        if tip.entries <= self.tip.entries || tip.entries > MAX_HISTORY_ENTRIES as u64 {
            return Err(SigningError::AnchorCorrupt);
        }
        let mut payload = [0u8; ANCHOR_PAYLOAD_BYTES];
        payload[..8].copy_from_slice(&tip.entries.to_be_bytes());
        payload[8..].copy_from_slice(&tip.digest);
        let check = anchor_check(self.check, &payload);
        let mut record = [0u8; ANCHOR_RECORD_BYTES];
        record[..ANCHOR_PAYLOAD_BYTES].copy_from_slice(&payload);
        record[ANCHOR_PAYLOAD_BYTES..].copy_from_slice(&check);
        self.file.write_all(&record).and_then(|_| self.file.sync_all())
            .and_then(|_| self.directory_file.sync_all())
            .map_err(|_| SigningError::AnchorUnavailable)?;
        self.tip = tip;
        self.check = check;
        self.records += 1;
        Ok(())
    }

    fn require_tip(&self, tip: HistoryTip) -> Result<(), SigningError> {
        self.check_live()?;
        if tip != self.tip {
            return Err(SigningError::AnchorCorrupt);
        }
        Ok(())
    }
}

fn anchor_lock(file: &File) -> Result<(), SigningError> {
    match crate::file_lock::try_lock(file) {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(SigningError::AnchorBusy),
        Err(TryLockError::Error(_)) => Err(SigningError::AnchorUnavailable),
    }
}

fn initial_check(identity: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(ANCHOR_HEADER);
    hash.update(identity);
    hash.finalize().into()
}

fn anchor_check(previous: [u8; 32], payload: &[u8; ANCHOR_PAYLOAD_BYTES]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"z0.wallet.stake-anchor-record.v1");
    hash.update(previous);
    hash.update(payload);
    hash.finalize().into()
}
