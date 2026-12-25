//! Append-only durable journal for the ledger.
//!
//! File: 24-byte header (`Z0-LEDGER-JOURNAL-v1\n` + 3 zero bytes), then records:
//!
//!   len: u64 BE  (= 1 + payload.len() + 64)
//!   kind: u8     (1 accept block, 2 reorganize, 3 finalize)
//!   payload
//!   post_state: [u8; 64]   ledger state digest after applying the record
//!   check: [u8; 64]        SHA3-512 over len || kind || payload || post_state
//!
//! Every operation is applied in memory first; only a successful operation is appended and
//! fsynced. If the append fails the ledger is poisoned and refuses further work until reopened
//! (the disk then decides which state is real).
//!
//! Accept payload: `parent | encode_block_body(body, stake)`. A body without stake transactions
//! encodes exactly as it did before staking existed; a stake section is appended after the reward
//! openings only when it is nonempty:
//!
//!   stake count: u32 BE (1..=MAX_BLOCK_STAKE_TXS)
//!   per tx: kind u8 | statement len u64 BE | statement | proof len u64 BE | proof |
//!           reference_height u64 BE
//!
//! Two optional trailing sections follow, each only when nonempty (AG-1 proof suites): the
//! payment-suite section (marker 0xFFFFFFFF) and the stake-suite section (marker 0xFFFFFFFE),
//! each `count u32 BE | (index u32 BE | suite u16 BE)*` for the transactions whose suite is not 1.
//!
//! Recovery replays every record through the normal validation path (proofs are re-verified) and
//! requires the post-state digest to match. An incomplete or checksum-failing FINAL record is an
//! interrupted append: it is truncated and reported. Any other damage, or a digest mismatch,
//! refuses to open. This detects accidental corruption only; it is not authentication against
//! someone who can rewrite the file.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha3::{Digest, Sha3_512};
use z0_relation::Digest64;

use crate::stake::{StakeKind, StakeProofVerifier, StakeTx, MAX_ANY_STAKE_STATEMENT_BYTES, MAX_BLOCK_STAKE_TXS, MAX_STAKE_PROOF_BYTES};
use crate::{
    Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, PaymentProofVerifier, PaymentTx, RewardPolicy,
    MAX_BLOCK_PAYMENTS, MAX_BLOCK_REWARD_OUTPUTS, MAX_PROOF_BYTES,
};

const HEADER: &[u8; 24] = b"Z0-LEDGER-JOURNAL-v1\n\0\0\0";
const KIND_ACCEPT: u8 = 1;
const KIND_REORG: u8 = 2;
const KIND_FINALIZE: u8 = 3;
/// Upper bound on one record, checked before allocating.
const MAX_RECORD_BYTES: u64 = 1 + 64 + 64 + 4 + 64 * crate::MAX_BLOCK_REWARD_COMMITMENTS as u64
    + 4 + MAX_BLOCK_PAYMENTS as u64 * (8 + 65_536 + 8 + MAX_PROOF_BYTES as u64 + 8)
    + 4 + MAX_BLOCK_REWARD_OUTPUTS as u64 * (4 + crate::issuance::MAX_REWARD_OPENING_BYTES as u64)
    + (crate::MAX_BLOCK_REWARD_OPENINGS - MAX_BLOCK_REWARD_OUTPUTS) as u64 * (4 + crate::issuance::CLAIM_OPENING_BYTES as u64)
    + 4 + MAX_BLOCK_STAKE_TXS as u64 * (1 + 8 + MAX_ANY_STAKE_STATEMENT_BYTES as u64 + 8 + MAX_STAKE_PROOF_BYTES as u64 + 8)
    + 2 * (8 + 6 * MAX_BLOCK_STAKE_TXS as u64)
    + 4 + crate::aggregate::SECTION_OVERHEAD as u64 + crate::aggregate::MAX_ROOT_PROOF_BYTES as u64
    + 64;

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    BadHeader,
    /// A record before the last one is damaged, or a record has an impossible length/kind.
    Corrupt { offset: u64 },
    /// Replaying a record produced a different state than was recorded.
    Diverged { offset: u64 },
    /// A recorded operation no longer applies (for example a different verifier build).
    Replay { offset: u64, error: LedgerError },
    Ledger(LedgerError),
    /// A previous append failed; reopen the journal.
    Poisoned,
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for JournalError {}

impl From<io::Error> for JournalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub records_replayed: u64,
    /// Bytes of an interrupted final append that were removed.
    pub truncated_tail_bytes: u64,
}

pub struct DurableLedger {
    ledger: Ledger,
    file: File,
    poisoned: bool,
}

impl DurableLedger {
    /// Open (or create) the journal at `path` and rebuild the ledger by replaying it.
    pub fn open(
        path: &Path,
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        Self::open_with_stake(path, params, genesis_header, verifier, rewards, Box::new(crate::NoStakeVerifier))
    }

    /// As `open`, verifying stake transactions with `stake` (must match the verifier the journal
    /// was written with, or replay refuses).
    pub fn open_with_stake(
        path: &Path,
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
        stake: Box<dyn StakeProofVerifier>,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        Self::open_with_finality(path, params, genesis_header, verifier, rewards, stake, None)
    }

    /// As `open_with_stake`, with staking-checkpoint finality rules (`Ledger::set_finality`).
    pub fn open_with_finality(
        path: &Path,
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
        stake: Box<dyn StakeProofVerifier>,
        finality: Option<crate::finality::FinalityParams>,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        Self::open_with_rules(path, params, genesis_header, verifier, rewards, stake, finality, crate::RECIPIENT_NOTE_VERSION, None)
    }

    /// As `open_with_finality`, with the chain's note version (`Ledger::set_note_version`) and
    /// address registry rules (`Ledger::set_registry`). They must be the ones the journal was
    /// written with, or replay refuses (`Diverged`: they are in the state digest).
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_rules(
        path: &Path,
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
        stake: Box<dyn StakeProofVerifier>,
        finality: Option<crate::finality::FinalityParams>,
        note_version: u16,
        registry: Option<crate::RegistryParams>,
    ) -> Result<(Self, RecoveryReport), JournalError> {
        let mut ledger = Ledger::new(params, genesis_header, verifier, rewards);
        ledger.set_stake_verifier(stake).map_err(JournalError::Ledger)?;
        if let Some(f) = finality {
            ledger.set_finality(f).map_err(JournalError::Ledger)?;
        }
        if note_version != crate::RECIPIENT_NOTE_VERSION {
            ledger.set_note_version(note_version).map_err(JournalError::Ledger)?;
        }
        if let Some(r) = registry {
            ledger.set_registry(r).map_err(JournalError::Ledger)?;
        }
        Self::open_configured(path, ledger)
    }

    /// Open (or create) the journal at `path` and replay it into `ledger`, a new ledger (genesis
    /// only) already given every rule it needs (`set_finality_depth`, `set_finality`,
    /// `set_block_limits`, ...). The rules must be the ones the journal was written with.
    pub fn open_configured(path: &Path, ledger: Ledger) -> Result<(Self, RecoveryReport), JournalError> {
        if ledger.tip_height() != 0 {
            return Err(JournalError::Ledger(LedgerError::RulesLocked));
        }
        let mut ledger = ledger;
        let mut report = RecoveryReport::default();
        let created = !path.exists();
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        if created || file.metadata()?.len() == 0 {
            file.write_all(HEADER)?;
            file.sync_all()?;
            sync_parent(path)?;
            return Ok((Self { ledger, file, poisoned: false }, report));
        }
        let file_len = file.metadata()?.len();
        let mut header = [0u8; 24];
        file.seek(SeekFrom::Start(0))?;
        if file.read_exact(&mut header).is_err() || &header != HEADER {
            return Err(JournalError::BadHeader);
        }
        let mut offset = HEADER.len() as u64;
        while offset < file_len {
            let remaining = file_len - offset;
            let mut len_bytes = [0u8; 8];
            if remaining < 8 {
                report.truncated_tail_bytes = truncate(&mut file, offset, file_len)?;
                break;
            }
            file.read_exact(&mut len_bytes)?;
            let len = u64::from_be_bytes(len_bytes);
            if !(1 + 64..=MAX_RECORD_BYTES).contains(&len) {
                return Err(JournalError::Corrupt { offset });
            }
            let total = 8 + len + 64;
            if remaining < total {
                // Only possible for the final record: an interrupted append.
                report.truncated_tail_bytes = truncate(&mut file, offset, file_len)?;
                break;
            }
            let mut body = vec![0u8; len as usize];
            file.read_exact(&mut body)?;
            let mut check = [0u8; 64];
            file.read_exact(&mut check)?;
            if checksum(&len_bytes, &body) != check {
                if offset + total == file_len {
                    report.truncated_tail_bytes = truncate(&mut file, offset, file_len)?;
                    break;
                }
                return Err(JournalError::Corrupt { offset });
            }
            let kind = body[0];
            let payload = &body[1..body.len() - 64];
            let mut post = [0u8; 64];
            post.copy_from_slice(&body[body.len() - 64..]);
            apply_record(&mut ledger, kind, payload).map_err(|e| match e {
                ApplyError::Format => JournalError::Corrupt { offset },
                ApplyError::Ledger(error) => JournalError::Replay { offset, error },
            })?;
            if ledger.state_digest() != post {
                return Err(JournalError::Diverged { offset });
            }
            report.records_replayed += 1;
            offset += total;
        }
        file.seek(SeekFrom::End(0))?;
        Ok((Self { ledger, file, poisoned: false }, report))
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn accept_block(&mut self, parent: BlockId, body: BlockBody) -> Result<(BlockId, Accepted), JournalError> {
        self.accept_block_full(parent, body, vec![])
    }

    pub fn accept_block_full(&mut self, parent: BlockId, body: BlockBody, stake: Vec<StakeTx>) -> Result<(BlockId, Accepted), JournalError> {
        self.check_poison()?;
        let payload = encode_accept(&parent, &body, &stake);
        let result = self.ledger.accept_block_full(parent, body, stake).map_err(JournalError::Ledger)?;
        self.append(KIND_ACCEPT, &payload)?;
        Ok(result)
    }

    pub fn reorganize_to(&mut self, target: BlockId) -> Result<(), JournalError> {
        self.check_poison()?;
        self.ledger.reorganize_to(target).map_err(JournalError::Ledger)?;
        self.append(KIND_REORG, &target)
    }

    pub fn finalize(&mut self, height: u64) -> Result<(), JournalError> {
        self.check_poison()?;
        self.ledger.finalize(height).map_err(JournalError::Ledger)?;
        self.append(KIND_FINALIZE, &height.to_be_bytes())
    }

    fn check_poison(&self) -> Result<(), JournalError> {
        if self.poisoned {
            Err(JournalError::Poisoned)
        } else {
            Ok(())
        }
    }

    fn append(&mut self, kind: u8, payload: &[u8]) -> Result<(), JournalError> {
        let mut body = Vec::with_capacity(1 + payload.len() + 64);
        body.push(kind);
        body.extend_from_slice(payload);
        body.extend_from_slice(&self.ledger.state_digest());
        let len_bytes = (body.len() as u64).to_be_bytes();
        let check = checksum(&len_bytes, &body);
        let mut record = Vec::with_capacity(8 + body.len() + 64);
        record.extend_from_slice(&len_bytes);
        record.extend_from_slice(&body);
        record.extend_from_slice(&check);
        let written = self.file.write_all(&record).and_then(|_| self.file.sync_data());
        if let Err(e) = written {
            self.poisoned = true;
            return Err(JournalError::Io(e));
        }
        Ok(())
    }
}

enum ApplyError {
    Format,
    Ledger(LedgerError),
}

fn apply_record(ledger: &mut Ledger, kind: u8, payload: &[u8]) -> Result<(), ApplyError> {
    match kind {
        KIND_ACCEPT => {
            let (parent, body, stake) = decode_accept(payload).ok_or(ApplyError::Format)?;
            ledger.accept_block_full(parent, body, stake).map(|_| ()).map_err(ApplyError::Ledger)
        }
        KIND_REORG => {
            let target: BlockId = payload.try_into().map_err(|_| ApplyError::Format)?;
            ledger.reorganize_to(target).map_err(ApplyError::Ledger)
        }
        KIND_FINALIZE => {
            let height = u64::from_be_bytes(payload.try_into().map_err(|_| ApplyError::Format)?);
            ledger.finalize(height).map_err(ApplyError::Ledger)
        }
        _ => Err(ApplyError::Format),
    }
}

fn encode_accept(parent: &BlockId, body: &BlockBody, stake: &[StakeTx]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(parent);
    write_head(&mut out, body);
    write_payments(&mut out, &body.payments);
    write_openings(&mut out, body);
    write_tail(&mut out, &body.payments, stake, body.aggregate.as_ref());
    out
}

/// The body encoding in the parts a producer handles apart: the reward parts differ per payout,
/// the others are the same for every block with these transactions. [`encode_block_body`] is
/// `head || payments || openings || tail`.
pub fn encode_reward_parts(body: &BlockBody) -> (Vec<u8>, Vec<u8>) {
    let (mut head, mut openings) = (Vec::new(), Vec::new());
    write_head(&mut head, body);
    write_openings(&mut openings, body);
    (head, openings)
}

/// The `payments` and `tail` parts of the body encoding, see [`encode_reward_parts`].
pub fn encode_transaction_parts(payments: &[PaymentTx], stake: &[StakeTx], aggregate: Option<&crate::aggregate::AggregateSection>) -> (Vec<u8>, Vec<u8>) {
    let (mut list, mut tail) = (Vec::new(), Vec::new());
    list.reserve_exact(4 + payments.iter().map(|t| 24 + t.statement.len() + t.proof.len()).sum::<usize>());
    write_payments(&mut list, payments);
    write_tail(&mut tail, payments, stake, aggregate);
    (list, tail)
}

fn write_head(out: &mut Vec<u8>, body: &BlockBody) {
    out.extend_from_slice(&body.header_commitment);
    out.extend_from_slice(&(body.reward_outputs.len() as u32).to_be_bytes());
    for c in &body.reward_outputs {
        out.extend_from_slice(c);
    }
}

fn write_payments(out: &mut Vec<u8>, payments: &[PaymentTx]) {
    out.extend_from_slice(&(payments.len() as u32).to_be_bytes());
    for tx in payments {
        out.extend_from_slice(&(tx.statement.len() as u64).to_be_bytes());
        out.extend_from_slice(&tx.statement);
        out.extend_from_slice(&(tx.proof.len() as u64).to_be_bytes());
        out.extend_from_slice(&tx.proof);
        out.extend_from_slice(&tx.reference_height.to_be_bytes());
    }
}

fn write_openings(out: &mut Vec<u8>, body: &BlockBody) {
    out.extend_from_slice(&(body.reward_openings.len() as u32).to_be_bytes());
    for o in &body.reward_openings {
        out.extend_from_slice(&(o.len() as u32).to_be_bytes());
        out.extend_from_slice(o);
    }
}

fn write_tail(out: &mut Vec<u8>, payments: &[PaymentTx], stake: &[StakeTx], aggregate: Option<&crate::aggregate::AggregateSection>) {
    if !stake.is_empty() {
        out.extend_from_slice(&(stake.len() as u32).to_be_bytes());
        for tx in stake {
            out.push(tx.kind as u8);
            out.extend_from_slice(&(tx.statement.len() as u64).to_be_bytes());
            out.extend_from_slice(&tx.statement);
            out.extend_from_slice(&(tx.proof.len() as u64).to_be_bytes());
            out.extend_from_slice(&tx.proof);
            out.extend_from_slice(&tx.reference_height.to_be_bytes());
        }
    }
    // Optional payment-suite section (AG-1): present only when a payment is not suite 1, so
    // every pre-suite body keeps its exact bytes. Marker 0xFFFFFFFF (never a stake count).
    let suites = crate::non_default_suites(payments);
    if !suites.is_empty() {
        out.extend_from_slice(&SUITES_MARKER.to_be_bytes());
        out.extend_from_slice(&(suites.len() as u32).to_be_bytes());
        for (index, suite) in suites {
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&suite.to_be_bytes());
        }
    }
    // Optional stake-suite section (AG-1): present only when a stake transaction is not suite 1.
    // Marker 0xFFFFFFFE (never a stake count), after the payment-suite section.
    let stake_suites = crate::stake::non_default_stake_suites(stake);
    if !stake_suites.is_empty() {
        out.extend_from_slice(&STAKE_SUITES_MARKER.to_be_bytes());
        out.extend_from_slice(&(stake_suites.len() as u32).to_be_bytes());
        for (index, suite) in stake_suites {
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&suite.to_be_bytes());
        }
    }
    // Optional aggregate section, last. Marker 0xFFFFFFFD (never a stake count).
    if let Some(a) = aggregate {
        out.extend_from_slice(&AGGREGATE_MARKER.to_be_bytes());
        a.encode_into(out);
    }
}

const SUITES_MARKER: u32 = u32::MAX;
const STAKE_SUITES_MARKER: u32 = u32::MAX - 1;
const AGGREGATE_MARKER: u32 = u32::MAX - 2;

/// Reads the aggregate section (canonical: known version, a count equal to the number of
/// aggregated payments, a nonempty root proof within the decoding cap).
fn read_aggregate(r: &mut Reader<'_>, payments: &[PaymentTx]) -> Option<crate::aggregate::AggregateSection> {
    let version = r.take(1)?[0];
    if version != crate::aggregate::SECTION_VERSION {
        return None;
    }
    let root_suite = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
    let count = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
    let flagged = payments.iter().filter(|t| crate::aggregate::is_aggregated(t.proof_suite)).count();
    if count == 0 || count as usize != flagged {
        return None;
    }
    let len = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if len == 0 || len > crate::aggregate::MAX_ROOT_PROOF_BYTES {
        return None;
    }
    Some(crate::aggregate::AggregateSection { version, root_suite, count, root_proof: r.take(len)?.to_vec() })
}

/// Reads the optional stake-suite section into `stake` (canonical: nonempty, strictly
/// increasing indices in range, no default suite).
fn read_stake_suites(r: &mut Reader<'_>, stake: &mut [StakeTx]) -> Option<()> {
    let n = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if n == 0 || n > stake.len() {
        return None;
    }
    let mut last: Option<u32> = None;
    for _ in 0..n {
        let index = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
        let suite = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
        if last.is_some_and(|l| index <= l) || index as usize >= stake.len() || suite == crate::stake::DEFAULT_STAKE_PROOF_SUITE {
            return None;
        }
        stake[index as usize].proof_suite = suite;
        last = Some(index);
    }
    Some(())
}

/// Reads the optional payment-suite section into `payments` (canonical: nonempty, strictly
/// increasing indices in range, no default suite).
fn read_suites(r: &mut Reader<'_>, payments: &mut [PaymentTx]) -> Option<()> {
    let n = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if n == 0 || n > payments.len() {
        return None;
    }
    let mut last: Option<u32> = None;
    for _ in 0..n {
        let index = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
        let suite = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
        if last.is_some_and(|l| index <= l) || index as usize >= payments.len() || suite == crate::DEFAULT_PROOF_SUITE {
            return None;
        }
        payments[index as usize].proof_suite = suite;
        last = Some(index);
    }
    Some(())
}

fn peek_u32(r: &Reader<'_>) -> Option<u32> {
    Some(u32::from_be_bytes(r.bytes.get(r.at..r.at + 4)?.try_into().ok()?))
}

fn decode_accept(bytes: &[u8]) -> Option<(BlockId, BlockBody, Vec<StakeTx>)> {
    let mut r = Reader { bytes, at: 0 };
    let parent: BlockId = r.take(64)?.try_into().ok()?;
    let header_commitment: [u8; 64] = r.take(64)?.try_into().ok()?;
    let n_rewards = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if n_rewards > crate::MAX_BLOCK_REWARD_COMMITMENTS {
        return None;
    }
    let mut reward_outputs = Vec::with_capacity(n_rewards);
    for _ in 0..n_rewards {
        reward_outputs.push(<Digest64>::try_from(r.take(64)?).ok()?);
    }
    let n_payments = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if n_payments > MAX_BLOCK_PAYMENTS {
        return None;
    }
    let mut payments = Vec::with_capacity(n_payments);
    for _ in 0..n_payments {
        let statement_len = u64::from_be_bytes(r.take(8)?.try_into().ok()?) as usize;
        let statement = r.take(statement_len)?.to_vec();
        let proof_len = u64::from_be_bytes(r.take(8)?.try_into().ok()?) as usize;
        let proof = r.take(proof_len)?.to_vec();
        let reference_height = u64::from_be_bytes(r.take(8)?.try_into().ok()?);
        payments.push(PaymentTx::new(statement, proof, reference_height));
    }
    let n_openings = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
    if n_openings > crate::MAX_BLOCK_REWARD_OPENINGS {
        return None;
    }
    let mut reward_openings = Vec::with_capacity(n_openings);
    for _ in 0..n_openings {
        let len = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
        if len > crate::issuance::MAX_REWARD_OPENING_BYTES {
            return None;
        }
        reward_openings.push(r.take(len)?.to_vec());
    }
    let mut stake = Vec::new();
    if r.at != bytes.len() && !matches!(peek_u32(&r), Some(SUITES_MARKER | STAKE_SUITES_MARKER | AGGREGATE_MARKER)) {
        // Optional stake section: present only when nonempty (canonical encoding).
        let n = u32::from_be_bytes(r.take(4)?.try_into().ok()?) as usize;
        if n == 0 || n > MAX_BLOCK_STAKE_TXS {
            return None;
        }
        for _ in 0..n {
            let kind = StakeKind::from_byte(r.take(1)?[0])?;
            let statement_len = u64::from_be_bytes(r.take(8)?.try_into().ok()?);
            if statement_len > MAX_ANY_STAKE_STATEMENT_BYTES as u64 {
                return None;
            }
            let statement = r.take(statement_len as usize)?.to_vec();
            let proof_len = u64::from_be_bytes(r.take(8)?.try_into().ok()?);
            if proof_len > MAX_STAKE_PROOF_BYTES as u64 {
                return None;
            }
            let proof = r.take(proof_len as usize)?.to_vec();
            let reference_height = u64::from_be_bytes(r.take(8)?.try_into().ok()?);
            stake.push(StakeTx::new(kind, statement, proof, reference_height));
        }
    }
    if r.at != bytes.len() && peek_u32(&r) == Some(SUITES_MARKER) {
        r.take(4)?;
        read_suites(&mut r, &mut payments)?;
    }
    if r.at != bytes.len() && peek_u32(&r) == Some(STAKE_SUITES_MARKER) {
        r.take(4)?;
        read_stake_suites(&mut r, &mut stake)?;
    }
    let mut aggregate = None;
    if r.at != bytes.len() && peek_u32(&r) == Some(AGGREGATE_MARKER) {
        r.take(4)?;
        aggregate = Some(read_aggregate(&mut r, &payments)?);
    }
    if r.at != bytes.len() {
        return None;
    }
    Some((parent, BlockBody { header_commitment, reward_outputs, payments, reward_openings, aggregate }, stake))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let out = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(out)
    }
}

fn checksum(len_bytes: &[u8; 8], body: &[u8]) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(b"z0.ledger.journal-record.v1");
    h.update(len_bytes);
    h.update(body);
    h.finalize().into()
}

fn truncate(file: &mut File, offset: u64, file_len: u64) -> io::Result<u64> {
    file.set_len(offset)?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(offset))?;
    Ok(file_len - offset)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
            File::open(dir)?.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Canonical block body bytes (the journal's accept payload without the parent id), for a
/// block without stake transactions.
pub fn encode_body(body: &BlockBody) -> Vec<u8> {
    encode_block_body(body, &[])
}

/// Canonical bytes of a body with its stake section (identical to `encode_body` when `stake`
/// is empty).
pub fn encode_block_body(body: &BlockBody, stake: &[StakeTx]) -> Vec<u8> {
    encode_accept(&[0u8; 64], body, stake)[64..].to_vec()
}

/// Inverse of [`encode_body`]: exact consumption and the ledger's count limits. Refuses a body
/// that carries a stake section (use [`decode_block_body`]), so a caller that ignores stake
/// transactions never silently misses their notes.
pub fn decode_body(bytes: &[u8]) -> Option<BlockBody> {
    decode_block_body(bytes).filter(|(_, stake)| stake.is_empty()).map(|(body, _)| body)
}

/// Inverse of [`encode_block_body`].
pub fn decode_block_body(bytes: &[u8]) -> Option<(BlockBody, Vec<StakeTx>)> {
    let mut framed = vec![0u8; 64];
    framed.extend_from_slice(bytes);
    decode_accept(&framed).map(|(_, body, stake)| (body, stake))
}
