//! Durable local signing reservations for future wallet staking.
//!
//! This module neither signs nor authenticates a checkpoint. A caller must obtain the
//! canonical checkpoint and bond commitment from authenticated staking state, derive the
//! actual vote nullifier from the original bond secret, and compute the full canonical
//! AttestationStatement::authorization_message digest. Random or replacement identifiers
//! must never substitute for those values.
//! Reservations survive reorgs and are never deleted or pruned.
//!
//! The journal detects accidental corruption, including a partial final record. It never
//! repairs or truncates damage. Checksums are not authentication against a file writer.
//! Local files cannot detect an arbitrary backup rollback. Before signing, an integration
//! must retain the returned tip in independently trusted durable state and supply the newest
//! such tip on reopen. A tip restored together with the journal provides no rollback defense.
//! If that external freshness cannot be established, opening must remain disabled.
//!
//! Exclusive file locks coordinate cooperating processes using the same inode. The journal
//! must live in a trusted private directory and must not be renamed, replaced, edited or
//! copied into a second active signer. Filesystem and hardware fsync guarantees are assumed.
//!
//! **Restore barrier (P6).** A journal can also hold barrier records: "refuse every new
//! reservation at or below epoch E on this chain". The staking daemon writes one whenever it
//! has to start a new journal (first use, restore from backup, a missing, damaged or rolled
//! back journal) at the epoch the chain is in, because an attestation for epoch E is only valid
//! inside epoch E's window: whatever an older copy of these keys may have signed for an epoch
//! at or below the barrier can then never be contradicted from here. Barrier records use a
//! reserved duty id ([`BARRIER_DUTY`]) that no real duty can have.
//!
//! **Platforms.** On unix the file is created 0600 and its directory entry is fsynced. On
//! Windows the record itself is flushed (`FlushFileBuffers` through `sync_all`), but there is
//! no directory fsync; NTFS journals the metadata. File locks work on both.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha3::{Digest, Sha3_256};
use z0_relation::{ChainId, Digest64};

const HEADER: &[u8] = b"Z0-STAKE-HISTORY-v1\n";
const PAYLOAD_BYTES: usize = 32 + 32 + 8 + 64 + 64 + 64 + 64;
const RECORD_BYTES: usize = PAYLOAD_BYTES + 32;
/// Storage bound. Reaching it refuses new reservations, never evicts old ones.
pub const MAX_HISTORY_ENTRIES: usize = 65_536;
/// Reserved duty id of restore-barrier records (all 0xFF; real duty ids are SHA3 outputs).
pub const BARRIER_DUTY: [u8; 32] = [0xFF; 32];
const MAX_FILE_BYTES: u64 = HEADER.len() as u64 + RECORD_BYTES as u64 * MAX_HISTORY_ENTRIES as u64;

/// Identity of one bond's duty. No protocol version is included: upgrading must not
/// permit a conflicting checkpoint for the same chain, duty, epoch and bond.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReservationKey {
    pub chain_id: ChainId,
    pub duty_id: [u8; 32],
    pub epoch: u64,
    /// The actual BondNote commitment, not a wallet label or a key fingerprint.
    pub bond_commitment: Digest64,
}

/// An external freshness anchor. Its origin and freshness must be established by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryTip {
    pub entries: u64,
    pub digest: [u8; 32],
}

impl HistoryTip {
    /// Valid only for a newly provisioned signing history with no prior signatures.
    pub fn empty() -> Self {
        Self { entries: 0, digest: Sha3_256::digest(HEADER).into() }
    }
}

/// A reservation persisted and fsynced before it is returned. This is not checkpoint
/// validation or proof that the required external freshness step has happened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningReservation {
    key: ReservationKey,
    binding: SigningBinding,
    tip: HistoryTip,
}

impl SigningReservation {
    pub fn key(&self) -> ReservationKey {
        self.key
    }

    pub fn checkpoint_id(&self) -> Digest64 {
        self.binding.checkpoint_id
    }

    pub fn vote_nullifier(&self) -> Digest64 {
        self.binding.vote_nullifier
    }

    pub fn authorization_message(&self) -> Digest64 {
        self.binding.authorization_message
    }

    /// Retain this in independent durable state before using the reservation to sign.
    pub fn tip(&self) -> HistoryTip {
        self.tip
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SigningBinding {
    vote_nullifier: Digest64,
    checkpoint_id: Digest64,
    authorization_message: Digest64,
}

type VoteIdentity = (ChainId, [u8; 32], u64, Digest64);

#[derive(Debug)]
pub enum HistoryError {
    Io(io::Error),
    Busy,
    Corrupt,
    Conflict,
    AliasConflict,
    LimitExceeded,
    /// The epoch is at or below a restore barrier of this journal.
    BelowBarrier,
    FreshnessRequired,
    FreshnessMismatch,
    Poisoned,
    UnsupportedPlatform,
}

impl std::fmt::Display for HistoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "staking history i/o failure",
            Self::Busy => "staking history already owned",
            Self::Corrupt => "staking history is malformed or damaged",
            Self::Conflict => "staking signing message conflicts with an existing reservation",
            Self::AliasConflict => "staking vote nullifier is already bound to another bond",
            Self::LimitExceeded => "staking history storage bound exceeded",
            Self::BelowBarrier => "staking history refuses this epoch: it is at or below the restore barrier (this key may have signed it elsewhere)",
            Self::FreshnessRequired => "independently trusted staking history freshness is required",
            Self::FreshnessMismatch => "staking history does not contain the trusted freshness anchor",
            Self::Poisoned => "staking history failed a write and requires recovery",
            Self::UnsupportedPlatform => "staking history durability is supported only on unix",
        })
    }
}

impl std::error::Error for HistoryError {}

impl From<io::Error> for HistoryError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// An append-only reservation owner. The file lock lasts until this value is dropped.
/// A failed write poisons the owner. Recovery requires a fresh open and a trusted tip.
pub struct StakeHistory {
    file: File,
    reservations: BTreeMap<ReservationKey, SigningBinding>,
    votes: BTreeMap<VoteIdentity, ReservationKey>,
    /// Highest restore barrier per chain.
    barriers: BTreeMap<ChainId, u64>,
    tip: HistoryTip,
    poisoned: bool,
}

impl StakeHistory {
    /// Provision a new history. This refuses any existing path and is not a recovery API.
    /// The caller must establish that this signing identity has never signed previously.
    /// A failed creation leaves its file in place for explicit recovery or investigation.
    pub fn create_new(path: &Path) -> Result<Self, HistoryError> {
        supported()?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        lock(&file)?;
        file.write_all(HEADER)?;
        file.sync_all()?;
        sync_parent(path)?;
        Ok(Self {
            file,
            reservations: BTreeMap::new(),
            votes: BTreeMap::new(),
            barriers: BTreeMap::new(),
            tip: HistoryTip::empty(),
            poisoned: false,
        })
    }

    /// Open an existing journal WITHOUT an independently trusted tip ("self-anchored"): every
    /// complete record is checked and kept, damage is refused exactly as in [`open`](Self::open),
    /// but a rollback to an older complete copy of the file cannot be detected here. The wallet
    /// staking daemon uses it only when it has no recorded tip of its own; it then relies on the
    /// restore barrier and the on-chain vote check (docs/wallet.md, "Staking").
    pub fn open_self_anchored(path: &Path) -> Result<Self, HistoryError> {
        Self::open_inner(path, None)
    }

    /// Open only an existing journal containing the independently trusted tip as a prefix.
    /// Later complete records are retained, covering a crash after fsync but before return.
    /// Unknown freshness, missing files, all damaged tails and rolled back anchors are refused.
    pub fn open(path: &Path, trusted_tip: Option<HistoryTip>) -> Result<Self, HistoryError> {
        let trusted_tip = trusted_tip.ok_or(HistoryError::FreshnessRequired)?;
        Self::open_inner(path, Some(trusted_tip))
    }

    fn open_inner(path: &Path, trusted_tip: Option<HistoryTip>) -> Result<Self, HistoryError> {
        supported()?;
        if !fs::symlink_metadata(path)?.file_type().is_file() {
            return Err(HistoryError::Corrupt);
        }
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        lock(&file)?;
        let length = file.metadata()?.len();
        if length > MAX_FILE_BYTES {
            return Err(HistoryError::LimitExceeded);
        }
        if length < HEADER.len() as u64
            || (length - HEADER.len() as u64) % RECORD_BYTES as u64 != 0
        {
            return Err(HistoryError::Corrupt);
        }
        let count = (length - HEADER.len() as u64) / RECORD_BYTES as u64;
        if trusted_tip.is_some_and(|t| t.entries > count) {
            return Err(HistoryError::FreshnessMismatch);
        }
        let mut header = [0u8; HEADER.len()];
        file.read_exact(&mut header)?;
        if header.as_slice() != HEADER {
            return Err(HistoryError::Corrupt);
        }
        let mut tip = HistoryTip::empty();
        let mut found_anchor = trusted_tip.is_none_or(|t| t == tip);
        let mut reservations = BTreeMap::new();
        let mut votes = BTreeMap::new();
        let mut barriers: BTreeMap<ChainId, u64> = BTreeMap::new();
        for _ in 0..count {
            let mut record = [0u8; RECORD_BYTES];
            file.read_exact(&mut record)?;
            let payload: &[u8; PAYLOAD_BYTES] = record[..PAYLOAD_BYTES].try_into().map_err(|_| HistoryError::Corrupt)?;
            let next = advance(tip, payload);
            if record[PAYLOAD_BYTES..] != next.digest {
                return Err(HistoryError::Corrupt);
            }
            let (key, binding) = decode(payload);
            // Idempotent requests never append. Any duplicate on disk is noncanonical.
            if reservations.insert(key, binding).is_some()
                || votes.insert(vote_identity(key, binding.vote_nullifier), key).is_some()
            {
                return Err(HistoryError::Corrupt);
            }
            if key.duty_id == BARRIER_DUTY {
                let b = barriers.entry(key.chain_id).or_insert(0);
                *b = (*b).max(key.epoch);
            }
            tip = next;
            found_anchor |= trusted_tip == Some(tip);
        }
        if !found_anchor {
            return Err(HistoryError::FreshnessMismatch);
        }
        // Even a complete record left by an interrupted writer is durable before reuse.
        file.sync_all()?;
        sync_parent(path)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Self { file, reservations, votes, barriers, tip, poisoned: false })
    }

    pub fn tip(&self) -> HistoryTip {
        self.tip
    }

    /// The restore barrier of `chain`: no new reservation at or below this epoch.
    pub fn barrier(&self, chain: &ChainId) -> Option<u64> {
        self.barriers.get(chain).copied()
    }

    /// The reservation for this bond duty, if any (its checkpoint and vote nullifier).
    pub fn reservation(&self, key: &ReservationKey) -> Option<SigningReservation> {
        self.reservations.get(key).map(|binding| SigningReservation { key: *key, binding: *binding, tip: self.tip })
    }

    /// Number of records (reservations and barriers).
    pub fn len(&self) -> usize {
        self.reservations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reservations.is_empty()
    }

    /// Durably refuse every future reservation at or below `epoch` on `chain` (fsynced before
    /// returning). A barrier never decreases; a lower or equal one is a no-op.
    pub fn add_barrier(&mut self, chain: ChainId, epoch: u64) -> Result<HistoryTip, HistoryError> {
        if self.barrier(&chain).is_some_and(|b| b >= epoch) {
            return Ok(self.tip);
        }
        let key = ReservationKey { chain_id: chain, duty_id: BARRIER_DUTY, epoch, bond_commitment: [0; 64] };
        let binding = SigningBinding { vote_nullifier: barrier_marker(&chain, epoch), checkpoint_id: [0; 64], authorization_message: [0; 64] };
        self.append(key, binding)?;
        self.barriers.insert(chain, epoch);
        Ok(self.tip)
    }

    /// Reserve an exact canonical signing message before invoking any signer.
    ///
    /// The caller must derive vote_nullifier with BondNote::vote_nullifier using the
    /// original bond secret and compute authorization_message from the full canonical
    /// AttestationStatement. This module checks consistency, not those derivations.
    /// A repeated identical request is idempotent. A different message, checkpoint or
    /// nullifier for an existing bond duty is refused, even at the same checkpoint.
    /// A vote nullifier cannot be reused by another bond, including at the same checkpoint.
    pub fn reserve(
        &mut self,
        key: ReservationKey,
        vote_nullifier: Digest64,
        expected_checkpoint: Digest64,
        authorization_message: Digest64,
    ) -> Result<SigningReservation, HistoryError> {
        self.reserve_inner(key, vote_nullifier, expected_checkpoint, authorization_message, false)
    }

    /// [`Self::reserve`] for an epoch at or below the restore barrier, once the caller has
    /// looked the bond's vote up on chain and found none. Everything else is checked as usual:
    /// an existing reservation with another checkpoint is still a conflict.
    pub fn reserve_after_restore(
        &mut self,
        key: ReservationKey,
        vote_nullifier: Digest64,
        expected_checkpoint: Digest64,
        authorization_message: Digest64,
    ) -> Result<SigningReservation, HistoryError> {
        self.reserve_inner(key, vote_nullifier, expected_checkpoint, authorization_message, true)
    }

    fn reserve_inner(
        &mut self,
        key: ReservationKey,
        vote_nullifier: Digest64,
        expected_checkpoint: Digest64,
        authorization_message: Digest64,
        past_barrier: bool,
    ) -> Result<SigningReservation, HistoryError> {
        if self.poisoned {
            return Err(HistoryError::Poisoned);
        }
        let binding = SigningBinding {
            vote_nullifier,
            checkpoint_id: expected_checkpoint,
            authorization_message,
        };
        if key.duty_id == BARRIER_DUTY {
            return Err(HistoryError::Conflict);
        }
        if let Some(existing) = self.reservations.get(&key) {
            if existing != &binding {
                return Err(HistoryError::Conflict);
            }
            return Ok(SigningReservation { key, binding, tip: self.tip });
        }
        if !past_barrier && self.barrier(&key.chain_id).is_some_and(|b| key.epoch <= b) {
            return Err(HistoryError::BelowBarrier);
        }
        if self.votes.contains_key(&vote_identity(key, vote_nullifier)) {
            return Err(HistoryError::AliasConflict);
        }
        self.append(key, binding)?;
        Ok(SigningReservation { key, binding, tip: self.tip })
    }

    /// Append one record (fsynced before returning) and index it.
    fn append(&mut self, key: ReservationKey, binding: SigningBinding) -> Result<(), HistoryError> {
        if self.poisoned {
            return Err(HistoryError::Poisoned);
        }
        if self.reservations.len() == MAX_HISTORY_ENTRIES {
            return Err(HistoryError::LimitExceeded);
        }
        let vote = vote_identity(key, binding.vote_nullifier);
        let payload = encode(key, binding);
        let next = advance(self.tip, &payload);
        let mut record = [0u8; RECORD_BYTES];
        record[..PAYLOAD_BYTES].copy_from_slice(&payload);
        record[PAYLOAD_BYTES..].copy_from_slice(&next.digest);
        if let Err(error) = self.file.write_all(&record).and_then(|_| self.file.sync_all()) {
            self.poisoned = true;
            return Err(HistoryError::Io(error));
        }
        self.reservations.insert(key, binding);
        self.votes.insert(vote, key);
        self.tip = next;
        Ok(())
    }
}

/// The vote-nullifier slot of a barrier record: a fixed tag that no real nullifier equals.
fn barrier_marker(chain: &ChainId, epoch: u64) -> Digest64 {
    let mut out = [0xFF; 64];
    out[..32].copy_from_slice(chain);
    out[32..40].copy_from_slice(&epoch.to_be_bytes());
    out
}

fn supported() -> Result<(), HistoryError> {
    if cfg!(any(unix, windows)) { Ok(()) } else { Err(HistoryError::UnsupportedPlatform) }
}

fn lock(file: &File) -> Result<(), HistoryError> {
    match crate::file_lock::try_lock(file) {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(HistoryError::Busy),
        Err(TryLockError::Error(error)) => Err(HistoryError::Io(error)),
    }
}

fn sync_parent(path: &Path) -> Result<(), HistoryError> {
    // Windows cannot open a directory as a file to flush it; NTFS journals the entry.
    #[cfg(unix)]
    {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn encode(key: ReservationKey, binding: SigningBinding) -> [u8; PAYLOAD_BYTES] {
    let mut payload = [0u8; PAYLOAD_BYTES];
    payload[..32].copy_from_slice(&key.chain_id);
    payload[32..64].copy_from_slice(&key.duty_id);
    payload[64..72].copy_from_slice(&key.epoch.to_be_bytes());
    payload[72..136].copy_from_slice(&key.bond_commitment);
    payload[136..200].copy_from_slice(&binding.vote_nullifier);
    payload[200..264].copy_from_slice(&binding.checkpoint_id);
    payload[264..328].copy_from_slice(&binding.authorization_message);
    payload
}

fn decode(payload: &[u8; PAYLOAD_BYTES]) -> (ReservationKey, SigningBinding) {
    let mut key = ReservationKey {
        chain_id: [0; 32],
        duty_id: [0; 32],
        epoch: 0,
        bond_commitment: [0; 64],
    };
    key.chain_id.copy_from_slice(&payload[..32]);
    key.duty_id.copy_from_slice(&payload[32..64]);
    let mut epoch = [0u8; 8];
    epoch.copy_from_slice(&payload[64..72]);
    key.epoch = u64::from_be_bytes(epoch);
    key.bond_commitment.copy_from_slice(&payload[72..136]);
    let mut binding = SigningBinding {
        vote_nullifier: [0; 64],
        checkpoint_id: [0; 64],
        authorization_message: [0; 64],
    };
    binding.vote_nullifier.copy_from_slice(&payload[136..200]);
    binding.checkpoint_id.copy_from_slice(&payload[200..264]);
    binding.authorization_message.copy_from_slice(&payload[264..328]);
    (key, binding)
}

fn vote_identity(key: ReservationKey, vote_nullifier: Digest64) -> VoteIdentity {
    (key.chain_id, key.duty_id, key.epoch, vote_nullifier)
}

fn advance(previous: HistoryTip, payload: &[u8; PAYLOAD_BYTES]) -> HistoryTip {
    let entries = previous.entries + 1; // Bounded by MAX_HISTORY_ENTRIES on all call paths.
    let mut hash = Sha3_256::new();
    hash.update(b"z0.wallet.stake-history-record.v1");
    hash.update(previous.digest);
    hash.update(entries.to_be_bytes());
    hash.update(payload);
    HistoryTip { entries, digest: hash.finalize().into() }
}
