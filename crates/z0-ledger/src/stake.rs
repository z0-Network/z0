//! Staking in the ledger (stage S1: attestations are counted and paid, they do not finalize
//! anything).
//!
//! # Transactions
//!
//! A block may carry a stake section after its payments: a list of [`StakeTx`], each a
//! (kind, canonical public statement, proof, reference height). The statements are the P1
//! formats of `z0-stake`:
//!
//! | kind | statement | reference height |
//! |---|---|---|
//! | 1 `BondCreate` | `BondCreateStatement` | r, like a payment (anchor and origin snapshot at r) |
//! | 2 `BondExit` | `BondExitStatement` | r, like a payment (anchor at r) |
//! | 3 `Attestation` | `AttestationStatement` (attest + claim) | must be 0 |
//! | 4 `Evidence` | [`EvidenceStatement`]: two attestation statements | must be 0 |
//! | 5 `VoteBatch` | `finality::VoteBatch` (S2a; proof empty) | must be 0 |
//! | 6 `VoteEvidence` | `finality::VoteEvidence` (S2a; proof = registration proof or proofs) | must be 0 |
//!
//! | 8 `Unbond` | `UnbondStatement` (stake statement v3) | r, like an exit (anchor at r) |
//!
//! Kind 8 exists only on chains with open-ended bonds (`StakeParams::open_bonds`, note version
//! 3); see "Open-ended bonds" below.
//!
//! Kinds 5 and 6 are refused unless staking-checkpoint finality is configured and the block is
//! at or above its activation height (`crate::finality`).
//!
//! Each proof is checked by a [`StakeProofVerifier`] against a context the ledger derives
//! itself (the P1 `TransportBondCreateContext`, `TransportBondExitContext`, `TransportAttestationContext`).
//! The only verifier shipped is [`NoStakeVerifier`] (refuses every stake transaction). The
//! feature `dev-stake-native` adds [`NativeStakeVerifier`], which runs the P1 native
//! relation on a REVEALED private witness: it is NOT private and exists only until the P2
//! guests exist. Never enable it on a real network.
//!
//! # Rules (S1)
//!
//! * Epoch `e` is heights `[e*L, (e+1)*L)`, `L = 1440`.
//! * **Bond creation** in a block at height h: `creation_epoch = epoch(h)` and the proof's
//!   consuming epoch `epoch(r + 1)` must be the same epoch (a creation proven late in an
//!   epoch must be re-proven if it misses the epoch). Inputs are spent like payment inputs.
//!   The bond commitment enters the note tree (P1 proves bond membership against a note-tree
//!   root) and, to keep leaf i of the note and origin trees the same note, the origin tree
//!   gets an `Ordinary` record for it that can never be used: a payment opening cannot have a
//!   bond commitment (separate SHA3-512 domains). The public registry records denomination,
//!   term, activation (`creation +` the activation delay: 2 on the dev, 1 on main and test) and
//!   unlock (`activation + term`).
//! * **W_elig(e)** = sum denominations of registry bonds with `activation <= e < unlock`, minus
//!   the weight of slashed bonds (see evidence). Bonds active in e were created by epoch
//!   e - 1, so W_elig(e) is fixed before epoch e starts.
//! * **Attestation + claim** for epoch E is accepted only in blocks of epoch E at heights
//!   `>= E*L + 60` (the checkpoint is depth-final), E >= 1. The ledger requires: duty =
//!   `checkpoint_duty_id()`; `checkpoint_id = checkpoint_id(E)`; `snapshot_anchor` = the
//!   note-tree root after the checkpoint block E*L; `B = B_{E-1}` (the completed epoch);
//!   `W_elig = W_elig(E)`; the vote nullifier unused on this branch and not derived from a
//!   slashed stake secret; claim `= floor(D*B/W_elig)` (checked again here). The claim
//!   opening is a `RewardOpening` with role `Staking`; its note enters both trees as a reward
//!   note (10080-block maturity) and is issued through `EpochSupplyState::issue_staking_claim`
//!   (sum claims(E-1) <= B_{E-1}). The block's checkpoint tally gains one attestation of weight D.
//! * **Bond exit**: `exit_epoch = epoch(r + 1)`; the relation proves `exit_epoch >= unlock + 7`.
//!   The bond nullifier joins the spent set; the exit tag must not be slashed. The output is
//!   an ordinary note (no new maturity).
//! * **Equivocation evidence**: two attestation statements with the same vote nullifier and
//!   different checkpoints. `extract_equivocation_key` (P1) yields the stake secret k and
//!   checks it against the shared vote nullifier. The vote nullifier must have been accepted
//!   on this branch (that attestation is the bond's on-chain record: its denomination and
//!   epoch). Both statements' proofs are verified against the contexts their own public
//!   fields describe. Effects: every future vote nullifier of k is refused (no attestation or
//!   registration); and D is removed from W_elig(e) for `epoch(evidence) < e < u_min`, where u_min
//!   is the smallest unlock epoch of the registry cohorts (denomination D, active in the
//!   equivocation epoch) that could hold the bond. Beyond u_min the ledger cannot know
//!   whether the bond is still active (the registry entry is private), so it stops
//!   subtracting rather than risk under-counting W_elig. With `FinalityParams::bond_forfeit`
//!   (or no finality rules) the exit tag `H(chain, k)` is refused forever: the whole bond is
//!   forfeited. Without it the bond is only removed from staking: the session keys it
//!   registered for this and later key periods are ejected, and it unbonds and exits as usual
//!   (k alone cannot: the exit and the request need the bond opening and the owner's
//!   signature). An unbond request ends the subtraction at its leave epoch.
//! * The coinbase never pays staking: `SplitIssuance` keeps refusing `Staking` openings.
//! * Limits per block: [`MAX_BLOCK_ATTESTATIONS`], [`MAX_BLOCK_BOND_TXS`],
//!   [`MAX_BLOCK_EVIDENCE`], separate from `MAX_BLOCK_PAYMENTS`.
//!
//! # Open-ended bonds (stake statement v3, chains with note version 3)
//!
//! See `docs/wallet.md` "Staking on main". A creation names term 0 and the
//! v3 menu (100 / 1k / 10k / 100k); the registry records the unlock epoch `u64::MAX`.
//!
//! * **Unbond request** (kind 8) mined in epoch `E`: proven for `E` (`epoch(r + 1) = E`, as a
//!   creation); its end tag (the bond's exit tag) must be neither requested before nor slashed.
//!   No fee (nothing is spent). The ledger records (end tag, D, E, leave epoch).
//! * **Ended set**: the end tags of the requests mined in epochs `< e` form the ended set of
//!   epoch `e`; every attestation and session-key registration of epoch `e` names its root
//!   (statement v3 `ended_root`) and proves its bond's tag is not in it. So the attestation of
//!   `E` stays valid and the bond is done from `E + 1`.
//! * **W_elig(e)** = sum D of active cohorts - sum D of requests with `leave_epoch <= e` - slashed
//!   weight (`leave_epoch = max(E + 1, activation)`, proven by the request).
//! * **Exit** of an open bond: the exit tag must have a request record with the same D, the exit
//!   epoch must be `>= E + 1 + U` (the unlock lag), and each tag exits once.
//! * **Slash** of an ended bond removes its weight only until its `leave_epoch`.
//!
//! Every piece of stake state (registry, cohorts, vote nullifiers, slashes, tallies, epoch
//! counters, unbond requests and exited tags) is per branch: it is undone with its block on
//! reorg, and bound into `state_digest` v4 (the requests also into v6).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

use z0_core::{Amount, EpochSupplyState};
use z0_relation::{ChainId, Digest64, OriginKindClaim, MAX_STATEMENT_BYTES};
pub use z0_stake::StakeParams;
use z0_stake::{
    AttestationStatement, BondCreateStatement, BondExitStatement, EndedSet, TransportAttestationContext,
    TransportBondCreateContext, TransportBondExitContext, TransportUnbondContext, StakeSecret, UnbondStatement,
    OPEN_TERM_EPOCHS, TERM_MENU_EPOCHS,
};
/// Epoch length L in blocks (D3), shared with  and .
pub use z0_stake::EPOCH_BLOCKS;
use zeroize::Zeroizing;

use crate::issuance::{RewardOpening, RewardRole};
use crate::{TxDigest, MAX_PROOF_BYTES};

// The two crates must agree on the epoch length.
const _: () = assert!(EPOCH_BLOCKS == z0_core::STAKING_EPOCH_BLOCKS);

/// First height offset inside epoch E at which attestations for E are accepted (section 2.1:
/// the checkpoint block E*L is then depth-final, so honest nodes agree on the target).
pub const ATTESTATION_START_OFFSET: u64 = 60;
/// Most attestations (attest + claim) per block.
pub const MAX_BLOCK_ATTESTATIONS: usize = 128;
/// Most bond creations plus bond exits per block.
pub const MAX_BLOCK_BOND_TXS: usize = 32;
/// Most equivocation evidence transactions per block.
pub const MAX_BLOCK_EVIDENCE: usize = 16;
/// Most stake transactions per block.
pub const MAX_BLOCK_STAKE_TXS: usize = MAX_BLOCK_ATTESTATIONS
    + MAX_BLOCK_BOND_TXS
    + MAX_BLOCK_EVIDENCE
    + crate::finality::MAX_BLOCK_VOTE_BATCHES
    + crate::finality::MAX_BLOCK_VOTE_EVIDENCE
    + crate::governance::MAX_BLOCK_GOVERNANCE_UPDATES;
/// Largest statement of kinds 1 to 4 (an evidence statement holds two attestation statements).
pub const MAX_STAKE_STATEMENT_BYTES: usize = 2 * MAX_STATEMENT_BYTES + 8;
/// Largest statement of any kind (kinds 5, 6 and 7 have their own bounds).
pub const MAX_ANY_STAKE_STATEMENT_BYTES: usize =
    max_usize(max_usize(crate::finality::MAX_VOTE_STATEMENT_BYTES, MAX_STAKE_STATEMENT_BYTES), crate::governance::MAX_GOVERNANCE_STATEMENT_BYTES);

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}
/// Largest stake proof (evidence carries two).
pub const MAX_STAKE_PROOF_BYTES: usize = MAX_PROOF_BYTES;

const CHECKPOINT_DOMAIN: &[u8] = b"z0.ledger.checkpoint.v1";

/// Kind byte of a stake transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StakeKind {
    BondCreate = 1,
    BondExit = 2,
    Attestation = 3,
    Evidence = 4,
    /// Finality votes (S2a).
    VoteBatch = 5,
    /// Session-key double or surround vote evidence (S2a).
    VoteEvidence = 6,
    /// Owner-signed registry update (`crate::governance`).
    RegistryUpdate = 7,
    /// Unbond request of an open-ended bond (stake statement v3).
    Unbond = 8,
    /// Address registration paid with proof of work (`crate::freereg`).
    FreeRegistration = 9,
}

impl StakeKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::BondCreate),
            2 => Some(Self::BondExit),
            3 => Some(Self::Attestation),
            4 => Some(Self::Evidence),
            5 => Some(Self::VoteBatch),
            6 => Some(Self::VoteEvidence),
            7 => Some(Self::RegistryUpdate),
            8 => Some(Self::Unbond),
            9 => Some(Self::FreeRegistration),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::BondCreate => "bond_create",
            Self::BondExit => "bond_exit",
            Self::Attestation => "attestation",
            Self::Evidence => "evidence",
            Self::VoteBatch => "vote_batch",
            Self::VoteEvidence => "vote_evidence",
            Self::RegistryUpdate => "registry_update",
            Self::Unbond => "unbond_request",
            Self::FreeRegistration => "free_registration",
        }
    }
}

/// One stake transaction as carried in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeTx {
    pub kind: StakeKind,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    /// Bond create/exit: the height the proof's context was taken at. Attestation and
    /// evidence: 0 (their context is fixed by the epoch).
    pub reference_height: u64,
    /// Proof system of the proof (AG-1, the same rule as `PaymentTx::proof_suite`).
    /// [`DEFAULT_STAKE_PROOF_SUITE`] (today's `staking_proofs` pins, or the dev-native verifier)
    /// is encoded nowhere, so stake sections written before this field existed keep their exact
    /// bytes, block ids and body roots. Any other suite adds a trailing stake-suite section. The
    /// vote kinds (5, 6) carry no proof of their own and must use the default; their signature
    /// suite is the `sig_suite` byte of the vote header.
    pub proof_suite: u16,
}

/// Suite 1: the stake verifier configured today (network.json `staking_proofs`, or dev-native).
pub const DEFAULT_STAKE_PROOF_SUITE: u16 = 1;

/// One registered stake proof suite beyond suite 1 (AG-1, as [`crate::PaymentSuite`]): the
/// verifier for `(protocol_version, suite)` and the block heights it is valid at
/// (`activation_height <= h`, and `h < sunset_height` if set). Suite 1 is always the ledger's
/// `stake_verifier` (`set_stake_verifier`), active at every height.
pub struct StakeSuite {
    pub suite: u16,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
    pub verifier: Box<dyn StakeProofVerifier>,
}

impl StakeSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

impl StakeTx {
    /// A stake transaction for the default proof suite.
    pub fn new(kind: StakeKind, statement: Vec<u8>, proof: Vec<u8>, reference_height: u64) -> Self {
        Self { kind, statement, proof, reference_height, proof_suite: DEFAULT_STAKE_PROOF_SUITE }
    }
}

/// `(index, suite)` of every stake transaction whose suite is not the default, in order.
pub fn non_default_stake_suites(txs: &[StakeTx]) -> Vec<(u32, u16)> {
    txs.iter()
        .enumerate()
        .filter(|(_, t)| t.proof_suite != DEFAULT_STAKE_PROOF_SUITE)
        .map(|(i, t)| (i as u32, t.proof_suite))
        .collect()
}

/// Two attestation statements that share a vote nullifier but name different checkpoints.
///
/// Encoding: `u32 BE length | first canonical statement | u32 BE length | second`.
/// The matching proof is the same framing of the two proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceStatement {
    pub first: AttestationStatement,
    pub second: AttestationStatement,
}

/// Frame two byte strings (`u32 BE length` each). Used for evidence statements and proofs.
pub fn frame_pair(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + first.len() + second.len());
    out.extend_from_slice(&(first.len() as u32).to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(&(second.len() as u32).to_be_bytes());
    out.extend_from_slice(second);
    out
}

/// Inverse of [`frame_pair`] with exact consumption.
pub fn split_pair(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let take = |at: usize| -> Option<(&[u8], usize)> {
        let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        let end = at.checked_add(4)?.checked_add(len)?;
        Some((bytes.get(at + 4..end)?, end))
    };
    let (first, at) = take(0)?;
    let (second, end) = take(at)?;
    (end == bytes.len()).then_some((first, second))
}

impl EvidenceStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let a = self.first.canonical_bytes().map_err(|e| format!("{e}"))?;
        let b = self.second.canonical_bytes().map_err(|e| format!("{e}"))?;
        Ok(frame_pair(&a, &b))
    }

    /// Strict decode: both statements canonical, exact consumption.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (a, b) = split_pair(bytes)?;
        let first = AttestationStatement::from_bytes(a).ok()?;
        let second = AttestationStatement::from_bytes(b).ok()?;
        let s = Self { first, second };
        (s.canonical_bytes().ok()?.as_slice() == bytes).then_some(s)
    }
}

/// Verifies one stake proof against the context derived by the ledger. Implementations must
/// pin their own program/key material; the ledger never accepts a submitted verdict.
pub trait StakeProofVerifier: Send + Sync {
    fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &TransportBondCreateContext) -> Result<(), String>;
    fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &TransportBondExitContext) -> Result<(), String>;
    fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext) -> Result<(), String>;
    /// A finality session-key registration: the attestation relation with duty `duty`
    /// (`session_key_duty_id(q)`, derived by the ledger) instead of the checkpoint duty, and no
    /// claim paid. A proof system without that duty refuses it (the default).
    fn verify_session_registration(&self, _statement: &[u8], _proof: &[u8], _context: &TransportAttestationContext, _duty: &[u8; 32]) -> Result<(), String> {
        Err("this stake proof system has no session-key registration duty".into())
    }
    /// An unbond request of an open-ended bond (stake statement v3). A proof system without the
    /// request program refuses it (the default).
    fn verify_unbond(&self, _statement: &[u8], _proof: &[u8], _context: &TransportUnbondContext) -> Result<(), String> {
        Err("this stake proof system has no unbond request".into())
    }
    /// False for a verifier that refuses everything (nodes use it to refuse early).
    fn enabled(&self) -> bool {
        true
    }
    /// The relation parameters this verifier's programs or keys enforce (epoch length, reward
    /// maturity). The ledger refuses a proof-carrying stake transaction when they differ from
    /// its profile's (`Ledger::stake_params`). Default: the dev values, which every verifier
    /// enforced before the parameters existed (the OpenVM guests still do).
    fn relation_params(&self) -> StakeParams {
        StakeParams::DEV
    }
    /// The public values a proof of `statement` of `kind` carries against `context`, flattened in
    /// key order as canonical field values: the leaf input of a proof that verifies stake proofs.
    fn public_values(&self, kind: StakeKind, statement: &[u8], context: &StakeContext) -> Result<Vec<u32>, String> {
        let _ = (kind, statement, context);
        Err("this stake verifier has no public values".into())
    }
}

/// The context of a stake proof as an epoch entry carries it (`crate::epoch::EpochEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakeContext {
    Create(TransportBondCreateContext),
    Exit(TransportBondExitContext),
    Unbond(TransportUnbondContext),
    /// An attestation, with the duty of a session-key registration.
    Attestation(TransportAttestationContext, Option<[u8; 32]>),
}

/// The context bytes the ledger binds into the proof fact of a stake transaction of `kind`,
/// decoded; `None` for a kind without a proof or bytes of another length.
pub fn decode_stake_context(kind: StakeKind, bytes: &[u8]) -> Option<StakeContext> {
    let mut r = Fields(bytes);
    let out = match kind {
        StakeKind::BondCreate => StakeContext::Create(TransportBondCreateContext {
            chain_id: r.take()?,
            protocol_version: u32::from_be_bytes(r.take()?),
            validation_tag: r.take()?,
            anchor: r.take()?,
            origin_count: u64::from_be_bytes(r.take()?),
            origin_root: r.take()?,
            parent_height: u64::from_be_bytes(r.take()?),
        }),
        StakeKind::BondExit => StakeContext::Exit(TransportBondExitContext {
            chain_id: r.take()?,
            protocol_version: u32::from_be_bytes(r.take()?),
            validation_tag: r.take()?,
            anchor: r.take()?,
            parent_height: u64::from_be_bytes(r.take()?),
        }),
        StakeKind::Unbond => {
            (r.take::<6>()? == *b"unbond").then_some(())?;
            StakeContext::Unbond(TransportUnbondContext {
                chain_id: r.take()?,
                protocol_version: u32::from_be_bytes(r.take()?),
                validation_tag: r.take()?,
                anchor: r.take()?,
                parent_height: u64::from_be_bytes(r.take()?),
            })
        }
        StakeKind::Attestation => {
            let context = TransportAttestationContext {
                chain_id: r.take()?,
                protocol_version: u32::from_be_bytes(r.take()?),
                validation_tag: r.take()?,
                snapshot_anchor: r.take()?,
                epoch: u64::from_be_bytes(r.take()?),
                checkpoint_id: r.take()?,
                reward_budget: Amount::from_atomic(u64::from_be_bytes(r.take()?)),
                eligible_weight: Amount::from_atomic(u64::from_be_bytes(r.take()?)),
            };
            let duty = if r.0.is_empty() { None } else { Some(r.take()?) };
            StakeContext::Attestation(context, duty)
        }
        _ => return None,
    };
    r.0.is_empty().then_some(out)
}

struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }
}

/// Refuses every stake transaction. The default: no stake proof system is pinned yet (P2).
pub struct NoStakeVerifier;

const NO_STAKE: &str = "stake transactions are refused: no stake proof verifier (the P2 guests do not exist yet; dev-stake-native is a dev-only feature)";

impl StakeProofVerifier for NoStakeVerifier {
    fn verify_bond_create(&self, _: &[u8], _: &[u8], _: &TransportBondCreateContext) -> Result<(), String> {
        Err(NO_STAKE.into())
    }
    fn verify_bond_exit(&self, _: &[u8], _: &[u8], _: &TransportBondExitContext) -> Result<(), String> {
        Err(NO_STAKE.into())
    }
    fn verify_attestation(&self, _: &[u8], _: &[u8], _: &TransportAttestationContext) -> Result<(), String> {
        Err(NO_STAKE.into())
    }
    fn enabled(&self) -> bool {
        false
    }
}

/// DEV ONLY, NOT PRIVATE. The "proof" is the P1 private prover transport: the
/// complete private witness (bond opening, stake secret k, keys, signatures, paths). This
/// verifier decodes it, requires its statement to be the transaction's statement, runs the
/// original P1 native relation against the ledger's context and requires the public output
/// the verifier reconstructs from public data. Anyone who sees such a transaction learns the
/// staker's secrets (k links every epoch of the bond). It exists only until the P2 guests
/// exist. Never enable `dev-stake-native` on a real network.
#[cfg(feature = "dev-stake-native")]
pub struct NativeStakeVerifier;

/// [`NativeStakeVerifier`] under another profile's relation parameters (e.g. the mainnet
/// rules' 2880-block epoch and 20,160-block maturity on a dev network). Same DEV ONLY warning.
#[cfg(feature = "dev-stake-native")]
pub struct NativeStakeVerifierFor(pub StakeParams);

#[cfg(feature = "dev-stake-native")]
impl StakeProofVerifier for NativeStakeVerifier {
    fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &TransportBondCreateContext) -> Result<(), String> {
        NativeStakeVerifierFor(StakeParams::DEV).verify_bond_create(statement, proof, context)
    }
    fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &TransportBondExitContext) -> Result<(), String> {
        NativeStakeVerifierFor(StakeParams::DEV).verify_bond_exit(statement, proof, context)
    }
    fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext) -> Result<(), String> {
        NativeStakeVerifierFor(StakeParams::DEV).verify_attestation(statement, proof, context)
    }
    fn verify_session_registration(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext, duty: &[u8; 32]) -> Result<(), String> {
        NativeStakeVerifierFor(StakeParams::DEV).verify_session_registration(statement, proof, context, duty)
    }
    fn verify_unbond(&self, statement: &[u8], proof: &[u8], context: &TransportUnbondContext) -> Result<(), String> {
        NativeStakeVerifierFor(StakeParams::DEV).verify_unbond(statement, proof, context)
    }
}

#[cfg(feature = "dev-stake-native")]
impl StakeProofVerifier for NativeStakeVerifierFor {
    fn relation_params(&self) -> StakeParams {
        self.0
    }

    fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &TransportBondCreateContext) -> Result<(), String> {
        use z0_stake::{check_transport_bond_create_with, decode_transport_bond_create_input, expected_transport_bond_create_output_with};
        let input = decode_transport_bond_create_input(proof).map_err(|e| format!("transport bond create input: {e:?}"))?;
        let carried = input.statement().canonical_bytes().map_err(|e| format!("{e}"))?;
        if carried != statement {
            return Err("transport input carries a different statement".into());
        }
        let passed = check_transport_bond_create_with(&input, context, &self.0).map_err(|e| format!("transport bond create: {e:?}"))?;
        let expected = expected_transport_bond_create_output_with(statement, context, &self.0).map_err(|e| format!("{e:?}"))?;
        if passed.public_output() != expected.as_slice() {
            return Err("transport public output mismatch".into());
        }
        Ok(())
    }

    fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &TransportBondExitContext) -> Result<(), String> {
        use z0_stake::{check_transport_bond_exit_with, decode_transport_bond_exit_input, expected_transport_bond_exit_output_with};
        let input = decode_transport_bond_exit_input(proof).map_err(|e| format!("transport bond exit input: {e:?}"))?;
        let carried = input.statement().canonical_bytes().map_err(|e| format!("{e}"))?;
        if carried != statement {
            return Err("transport input carries a different statement".into());
        }
        let passed = check_transport_bond_exit_with(&input, context, &self.0).map_err(|e| format!("transport bond exit: {e:?}"))?;
        let expected = expected_transport_bond_exit_output_with(statement, context, &self.0).map_err(|e| format!("{e:?}"))?;
        if passed.public_output() != expected.as_slice() {
            return Err("transport public output mismatch".into());
        }
        Ok(())
    }

    fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext) -> Result<(), String> {
        use z0_stake::{check_transport_attestation, decode_transport_attestation_input, expected_transport_attestation_output};
        let input = decode_transport_attestation_input(proof).map_err(|e| format!("transport attestation input: {e:?}"))?;
        let carried = input.statement().canonical_bytes().map_err(|e| format!("{e}"))?;
        if carried != statement {
            return Err("transport input carries a different statement".into());
        }
        let passed = check_transport_attestation(&input, context).map_err(|e| format!("transport attestation: {e:?}"))?;
        let expected = expected_transport_attestation_output(statement, context).map_err(|e| format!("{e:?}"))?;
        if passed.public_output() != expected.as_slice() {
            return Err("transport public output mismatch".into());
        }
        Ok(())
    }

    fn verify_session_registration(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext, duty: &[u8; 32]) -> Result<(), String> {
        use z0_stake::{check_transport_attestation_for_duty, decode_transport_attestation_input, expected_transport_attestation_output_for_duty};
        let input = decode_transport_attestation_input(proof).map_err(|e| format!("transport registration input: {e:?}"))?;
        let carried = input.statement().canonical_bytes().map_err(|e| format!("{e}"))?;
        if carried != statement {
            return Err("transport input carries a different statement".into());
        }
        let passed = check_transport_attestation_for_duty(&input, context, duty).map_err(|e| format!("transport registration: {e:?}"))?;
        let expected = expected_transport_attestation_output_for_duty(statement, context, duty).map_err(|e| format!("{e:?}"))?;
        if passed.public_output() != expected.as_slice() {
            return Err("transport public output mismatch".into());
        }
        Ok(())
    }

    fn verify_unbond(&self, statement: &[u8], proof: &[u8], context: &TransportUnbondContext) -> Result<(), String> {
        use z0_stake::{check_transport_unbond, decode_transport_unbond_input, expected_transport_unbond_output};
        let input = decode_transport_unbond_input(proof).map_err(|e| format!("transport unbond input: {e:?}"))?;
        let carried = input.statement().canonical_bytes().map_err(|e| format!("{e}"))?;
        if carried != statement {
            return Err("transport input carries a different statement".into());
        }
        let passed = check_transport_unbond(&input, context, &self.0).map_err(|e| format!("transport unbond: {e:?}"))?;
        let expected = expected_transport_unbond_output(statement, context, &self.0).map_err(|e| format!("{e:?}"))?;
        if passed.public_output() != expected.as_slice() {
            return Err("transport public output mismatch".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakeReject {
    StatementTooLarge,
    ProofTooLarge,
    StatementDecode,
    NotCanonical,
    WrongChain,
    /// Attestations and evidence must have reference height 0.
    BadReferenceHeight,
    ReferenceOutOfWindow,
    AnchorNotEligible,
    /// Bond creation epoch is not the including block's epoch, or exit epoch is not `epoch(r+1)`.
    WrongEpoch,
    NullifierSpent,
    NullifierRepeated,
    DuplicateBond,
    BadDenomination,
    BadTerm,
    /// Attestation outside `[E*L + 60, (E+1)*L)` of its epoch E, or E = 0.
    OutsideAttestationWindow,
    WrongDuty,
    WrongCheckpoint,
    WrongSnapshot,
    /// `B` or `W_elig` differ from the ledger's values.
    WrongRewardInputs,
    VoteNullifierUsed,
    VoteNullifierSlashed,
    BadClaim(String),
    Claim(String),
    ExitTagSlashed,
    NotEquivocation(String),
    /// The shared vote nullifier was never accepted on this branch.
    EvidenceVoteUnknown,
    AlreadySlashed,
    /// No stake proof suite with this id is registered and active at the block height (or a
    /// vote batch names a suite other than 1).
    UnknownProofSuite,
    Proof(String),
    /// A finality vote batch or vote evidence was refused (`crate::finality`).
    Vote(crate::finality::VoteReject),
    /// A registry update was refused (`crate::governance`).
    Governance(crate::governance::GovernanceReject),
    /// A free registration was refused (`crate::freereg`).
    FreeRegistration(crate::freereg::FreeRegReject),
    /// An unbond request on a chain without open-ended bonds (note version 2), or a fixed-term
    /// creation on a chain with them.
    NoOpenBonds,
    /// The end tag was already requested (the bond has ended), or the attestation names
    /// another ended-set root than its epoch's (or none on a chain with open-ended bonds).
    BondEnded,
    /// The exit of an open-ended bond without an unbond request record of its tag and size.
    NotUnbonded,
    /// The exit of an open-ended bond before `request epoch + 1 + U` (the unlock lag).
    ExitTooEarly,
    /// The exit tag of an open-ended bond already exited on this branch.
    AlreadyExited,
}

impl fmt::Display for StakeReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Public registry entry of one bond (D11: denomination and terms are public, the owner is not).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondRecord {
    pub commitment: Digest64,
    pub denomination: u64,
    pub term_epochs: u64,
    pub creation_epoch: u64,
    pub activation_epoch: u64,
    /// Exclusive: the bond attests epochs `[activation, unlock)`.
    pub unlock_epoch: u64,
    /// Block height that created the bond.
    pub height: u64,
}

impl BondRecord {
    /// First epoch at which the exit relation accepts the bond.
    pub fn exit_epoch(&self, params: &StakeParams) -> u64 {
        self.unlock_epoch.saturating_add(params.unlock_lag_epochs())
    }
}

/// The public record of an unbond request (stake statement v3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondRecord {
    /// The bond's end tag (its exit tag).
    pub end_tag: Digest64,
    pub denomination: u64,
    /// Epoch `E` the request was mined in: the bond is in the ended set from `E + 1`.
    pub request_epoch: u64,
    /// First epoch whose `W_elig` no longer counts the bond.
    pub leave_epoch: u64,
    pub height: u64,
}

impl UnbondRecord {
    /// First epoch at which the ledger accepts the bond's exit (`E + 1 + U`).
    pub fn exit_epoch(&self, params: &StakeParams) -> u64 {
        self.request_epoch.saturating_add(1).saturating_add(params.unlock_lag_epochs())
    }

    fn accumulate(&self, previous: &Digest64) -> Digest64 {
        crate::hash(
            b"z0.ledger.unbond-acc.v1",
            &[previous, &self.end_tag, &self.denomination.to_be_bytes(), &self.request_epoch.to_be_bytes(), &self.leave_epoch.to_be_bytes()],
        )
    }
}

/// An accepted attestation, keyed by its vote nullifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteRecord {
    pub epoch: u64,
    pub denomination: u64,
    pub checkpoint_id: Digest64,
    pub claim_amount: u64,
    pub claim_commitment: Digest64,
    pub height: u64,
}

/// A slashed bond: by its revealed stake secret (two attestations, kind 4), or by its exit tag
/// alone (a double or surround finality vote of a registration that names the bond, kind 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlashRecord {
    pub exit_tag: Digest64,
    /// The revealed stake secret k (public once equivocation is proven); `None` for a bond
    /// forfeited by a finality offence, which reveals only the tag.
    pub stake_secret: Option<[u8; 32]>,
    /// Epoch of the offence (the attestations' epoch, or the voting period's).
    pub equivocation_epoch: u64,
    pub denomination: u64,
    /// W_elig(e) excludes the bond for `weight_from <= e < weight_until`.
    pub weight_from: u64,
    pub weight_until: u64,
    pub height: u64,
}

impl SlashRecord {
    fn vote_nullifier(&self, chain: &ChainId, epoch: u64, duty: &[u8; 32]) -> Option<Digest64> {
        let secret = StakeSecret::from_backup(Zeroizing::new(self.stake_secret?)).ok()?;
        Some(secret.vote_nullifier(chain, epoch, duty))
    }

    /// A forfeit known by its tag only: the bond is in the ended set from `weight_from`, so it
    /// neither attests nor registers again.
    fn ends_bond_at(&self, epoch: u64) -> bool {
        self.stake_secret.is_none() && self.weight_from <= epoch
    }
}

/// Attestations included for one epoch's checkpoint (S1: information only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub count: u64,
    pub weight: u64,
}

/// Per-branch stake state of the active chain.
#[derive(Default)]
pub(crate) struct StakeState {
    pub(crate) bonds: Vec<BondRecord>,
    bond_index: HashMap<Digest64, usize>,
    /// (denomination, activation, unlock) -> number of bonds.
    cohorts: BTreeMap<(u64, u64, u64), u64>,
    pub(crate) votes: HashMap<Digest64, VoteRecord>,
    pub(crate) slashes: Vec<SlashRecord>,
    slash_index: HashMap<Digest64, usize>,
    pub(crate) tallies: BTreeMap<u64, Tally>,
    /// Unbond requests in block order (so their epochs never decrease).
    pub(crate) unbonds: Vec<UnbondRecord>,
    unbond_index: HashMap<Digest64, usize>,
    /// `unbond_acc[i]`: running digest of the first `i` requests (`[0; 64]` for none).
    unbond_acc: Vec<Digest64>,
    /// End tags of open-ended bonds that exited.
    pub(crate) exited: HashSet<Digest64>,
    /// Ended-set roots by the running digest of their prefix of requests (any branch).
    ended_roots: Mutex<HashMap<Digest64, Digest64>>,
}

/// What one block added to the stake state (to undo it).
#[derive(Default)]
pub(crate) struct StakeUndo {
    bonds: usize,
    votes: Vec<Digest64>,
    slashes: usize,
    tallies: Vec<(u64, u64)>,
    unbonds: usize,
    exited: Vec<Digest64>,
}

impl StakeState {
    pub(crate) fn bond(&self, commitment: &Digest64) -> Option<&BondRecord> {
        self.bond_index.get(commitment).map(|i| &self.bonds[*i])
    }

    pub(crate) fn slash(&self, exit_tag: &Digest64) -> Option<&SlashRecord> {
        self.slash_index.get(exit_tag).map(|i| &self.slashes[*i])
    }

    /// W_elig(e): active registry weight minus provably active slashed weight.
    pub(crate) fn eligible_weight(&self, epoch: u64) -> u64 {
        let mut total: u128 = 0;
        for ((d, a, u), n) in &self.cohorts {
            if *a <= epoch && epoch < *u {
                total += u128::from(*d) * u128::from(*n);
            }
        }
        for u in &self.unbonds {
            if u.leave_epoch <= epoch {
                total = total.saturating_sub(u128::from(u.denomination));
            }
        }
        for s in &self.slashes {
            if s.weight_from <= epoch && epoch < self.slash_until(s) {
                total = total.saturating_sub(u128::from(s.denomination));
            }
        }
        // Bounded by outstanding supply in practice; saturate rather than wrap.
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    /// Number of bonds behind `eligible_weight(epoch)`.
    pub(crate) fn eligible_bonds(&self, epoch: u64) -> u64 {
        let active: u64 = self.cohorts.iter().filter(|((_, a, u), _)| *a <= epoch && epoch < *u).map(|(_, n)| *n).sum();
        let left = self.unbonds.iter().filter(|u| u.leave_epoch <= epoch).count() as u64;
        let slashed = self.slashes.iter().filter(|s| s.weight_from <= epoch && epoch < self.slash_until(s)).count() as u64;
        active.saturating_sub(left).saturating_sub(slashed)
    }

    /// End of a slash's subtraction: an unbond request made after it removes the weight
    /// from its leave epoch instead.
    fn slash_until(&self, s: &SlashRecord) -> u64 {
        self.unbond(&s.exit_tag).map_or(s.weight_until, |u| s.weight_until.min(u.leave_epoch))
    }

    /// Smallest unlock epoch among cohorts of denomination `d` active at `epoch`.
    fn min_unlock(&self, d: u64, epoch: u64) -> Option<u64> {
        self.cohorts
            .iter()
            .filter(|((cd, a, u), n)| *cd == d && *a <= epoch && epoch < *u && **n > 0)
            .map(|((_, _, u), _)| *u)
            .min()
    }

    /// Whether `vote_nullifier` for `epoch` derives from a slashed stake secret.
    fn is_slashed_vote(&self, chain: &ChainId, epoch: u64, duty: &[u8; 32], vote_nullifier: &Digest64) -> bool {
        self.slashes.iter().any(|s| s.vote_nullifier(chain, epoch, duty).as_ref() == Some(vote_nullifier))
    }

    pub(crate) fn unbond(&self, tag: &Digest64) -> Option<&UnbondRecord> {
        self.unbond_index.get(tag).map(|i| &self.unbonds[*i])
    }

    /// Running digest of all requests.
    pub(crate) fn unbond_digest(&self) -> Digest64 {
        self.unbond_acc.last().copied().unwrap_or([0; 64])
    }

    /// Number of requests mined in epochs `< epoch` (a prefix: epochs never decrease).
    fn ended_count(&self, epoch: u64) -> usize {
        self.unbonds.partition_point(|u| u.request_epoch < epoch)
    }

    /// Tags forfeited by finality offences in epochs `< epoch`, in block order.
    fn forfeited_before(&self, epoch: u64) -> impl Iterator<Item = &Digest64> {
        self.slashes.iter().filter(move |s| s.ends_bond_at(epoch)).map(|s| &s.exit_tag)
    }

    /// The ended set of `epoch`: end tags of the requests mined in epochs `< epoch`, and the
    /// tags of bonds forfeited in those epochs.
    pub(crate) fn ended_set(&self, epoch: u64) -> EndedSet {
        EndedSet::from_tags(self.unbonds[..self.ended_count(epoch)].iter().map(|u| &u.end_tag).chain(self.forfeited_before(epoch)))
    }

    /// The ended-set root of `epoch` on `chain` (cached by the prefix digest).
    pub(crate) fn ended_root(&self, chain: &ChainId, epoch: u64) -> Digest64 {
        let n = self.ended_count(epoch);
        let mut key = if n == 0 { [0; 64] } else { self.unbond_acc[n] };
        let forfeited: Vec<u8> = self.forfeited_before(epoch).flatten().copied().collect();
        if !forfeited.is_empty() {
            key = crate::hash(b"z0.ledger.ended-key.v1", &[&key, &forfeited]);
        }
        if let Some(root) = self.ended_roots.lock().ok().and_then(|c| c.get(&key).copied()) {
            return root;
        }
        let root = self.ended_set(epoch).root(chain);
        if let Ok(mut cache) = self.ended_roots.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(key, root);
        }
        root
    }

    pub(crate) fn apply(&mut self, stage: StakeStage) -> StakeUndo {
        let mut undo = StakeUndo {
            bonds: self.bonds.len(),
            slashes: self.slashes.len(),
            unbonds: self.unbonds.len(),
            ..StakeUndo::default()
        };
        if self.unbond_acc.is_empty() {
            self.unbond_acc.push([0; 64]);
        }
        for u in stage.unbonds {
            let acc = u.accumulate(&self.unbond_digest());
            self.unbond_acc.push(acc);
            self.unbond_index.insert(u.end_tag, self.unbonds.len());
            self.unbonds.push(u);
        }
        for t in stage.exited {
            if self.exited.insert(t) {
                undo.exited.push(t);
            }
        }
        for b in stage.bonds {
            *self.cohorts.entry((b.denomination, b.activation_epoch, b.unlock_epoch)).or_insert(0) += 1;
            self.bond_index.insert(b.commitment, self.bonds.len());
            self.bonds.push(b);
        }
        for (n, v) in stage.votes {
            let t = self.tallies.entry(v.epoch).or_default();
            t.count += 1;
            t.weight += v.denomination;
            undo.tallies.push((v.epoch, v.denomination));
            self.votes.insert(n, v);
            undo.votes.push(n);
        }
        for s in stage.slashes {
            self.slash_index.insert(s.exit_tag, self.slashes.len());
            self.slashes.push(s);
        }
        undo
    }

    pub(crate) fn revert(&mut self, undo: StakeUndo) {
        while self.bonds.len() > undo.bonds {
            let b = self.bonds.pop().expect("length checked");
            self.bond_index.remove(&b.commitment);
            let key = (b.denomination, b.activation_epoch, b.unlock_epoch);
            if let Some(n) = self.cohorts.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    self.cohorts.remove(&key);
                }
            }
        }
        for n in undo.votes {
            self.votes.remove(&n);
        }
        for (epoch, weight) in undo.tallies {
            if let Some(t) = self.tallies.get_mut(&epoch) {
                t.count -= 1;
                t.weight -= weight;
                if t.count == 0 {
                    self.tallies.remove(&epoch);
                }
            }
        }
        while self.slashes.len() > undo.slashes {
            let s = self.slashes.pop().expect("length checked");
            self.slash_index.remove(&s.exit_tag);
        }
        while self.unbonds.len() > undo.unbonds {
            let u = self.unbonds.pop().expect("length checked");
            self.unbond_index.remove(&u.end_tag);
            self.unbond_acc.pop();
        }
        for t in undo.exited {
            self.exited.remove(&t);
        }
    }
}

/// Block-local staged stake effects, checked against the committed state plus the stage.
#[derive(Clone)]
pub(crate) struct StakeStage {
    pub(crate) supply: EpochSupplyState,
    pub(crate) bonds: Vec<BondRecord>,
    pub(crate) votes: Vec<(Digest64, VoteRecord)>,
    pub(crate) slashes: Vec<SlashRecord>,
    /// New tree leaves in block order: (commitment, creation protocol, origin kind).
    pub(crate) leaves: Vec<(Digest64, u32, OriginKindClaim)>,
    pub(crate) nullifiers: Vec<Digest64>,
    pub(crate) fees: u128,
    /// Finality effects (registrations, votes, justification, ejections).
    pub(crate) finality: crate::finality::FinalityStage,
    /// Registry updates of the block, in order.
    pub(crate) governance: Vec<crate::governance::UpdateRecord>,
    /// Unbond requests of the block, in order.
    pub(crate) unbonds: Vec<UnbondRecord>,
    /// End tags of the open-ended bonds the block's exits release.
    pub(crate) exited: Vec<Digest64>,
    /// Free registrations of the block, in order: (handle, capability bytes).
    pub(crate) free_registrations: Vec<(z0_relation::RegistryHandle, Vec<u8>)>,
}

impl StakeStage {
    pub(crate) fn new(supply: EpochSupplyState) -> Self {
        Self {
            supply,
            bonds: vec![],
            votes: vec![],
            slashes: vec![],
            leaves: vec![],
            nullifiers: vec![],
            fees: 0,
            finality: Default::default(),
            governance: vec![],
            unbonds: vec![],
            exited: vec![],
            free_registrations: vec![],
        }
    }
}

/// What a stake transaction would do, for pools (dedupe keys and display).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeSummary {
    pub kind: StakeKind,
    /// Spent nullifiers (bond creation inputs, the bond nullifier of an exit).
    pub nullifiers: Vec<Digest64>,
    /// Attestation vote nullifier, or the shared one of evidence.
    pub vote_nullifier: Option<Digest64>,
    /// Exit tag published by an exit, or revealed (slashed) by evidence.
    pub exit_tag: Option<Digest64>,
    pub bond_commitment: Option<Digest64>,
    pub epoch: Option<u64>,
    pub denomination: u64,
    pub claim_amount: u64,
    pub fee: u64,
}

/// Whether `atoms` is in the menu of a chain with (`open`) or without open-ended bonds.
pub(crate) fn is_denomination(open: bool, atoms: u64) -> bool {
    z0_stake::denominations_for(open).iter().any(|d| d.atomic() == atoms)
}

/// A creation's term: 0 exactly on a chain with open-ended bonds, else the fixed menu.
pub(crate) fn is_term(open: bool, term: u64) -> bool {
    if open {
        term == OPEN_TERM_EPOCHS
    } else {
        TERM_MENU_EPOCHS.contains(&term)
    }
}

/// The dev staking epoch of a height ([`EPOCH_BLOCKS`]). A ledger's own rules use
/// `Ledger::stake_epoch_of`, which follows its emission profile.
pub fn epoch_of(height: u64) -> u64 {
    height / EPOCH_BLOCKS
}

impl crate::Ledger {
    /// The stake relation parameters of this chain: its emission profile's epoch length and
    /// reward maturity (`StakeParams::DEV` on the dev network, 2880 / 20,160 under emission v2
    /// main) and its note version. Stake keys made for another note version are refused like
    /// keys made for another epoch length.
    pub fn stake_params(&self) -> StakeParams {
        StakeParams::from_emission(self.emission()).with_note_version(self.note_version())
    }

    /// The staking epoch length of this chain (`EmissionParams::staking_epoch_blocks`).
    pub fn stake_epoch_blocks(&self) -> u64 {
        self.emission().staking_epoch_blocks
    }

    /// The staking epoch of a height on this chain.
    pub fn stake_epoch_of(&self, height: u64) -> u64 {
        height / self.stake_epoch_blocks()
    }
}

/// Checkpoint id of epoch `e >= 1` (proposal section 2.1):
/// `H("z0.ledger.checkpoint.v1", chain_id, e, block_id(e*L), block_id((e-1)*L))`.
pub fn checkpoint_id(chain: &ChainId, epoch: u64, block: &Digest64, previous: &Digest64) -> Digest64 {
    crate::hash(CHECKPOINT_DOMAIN, &[chain, &epoch.to_be_bytes(), block, previous])
}

pub(crate) fn claim_reward_opening(statement: &AttestationStatement) -> Result<RewardOpening, String> {
    let bytes = statement.claim.to_bytes().map_err(|e| format!("{e}"))?;
    let o = RewardOpening::from_bytes(&bytes)?;
    if o.role != RewardRole::Staking {
        return Err("claim opening role is not Staking".into());
    }
    Ok(o)
}


fn amount(atoms: u64) -> Amount {
    Amount::from_atomic(atoms)
}

/// Exact `floor(D*B/W)`; `None` if W is 0 or below D.
fn expected_claim(d: u64, b: u64, w: u64) -> Option<u64> {
    z0_stake::claim_amount(amount(d), amount(b), amount(w)).ok().map(Amount::atomic)
}

/// Per-kind and total stake limits of one block.
pub fn within_block_limits(stake: &[StakeTx]) -> bool {
    let mut counts = [0usize; 7];
    let mut vote_bytes = 0usize;
    for tx in stake {
        counts[limit_class(tx.kind)] += 1;
        if tx.kind == StakeKind::VoteBatch {
            vote_bytes = vote_bytes.saturating_add(tx.statement.len());
        }
    }
    stake.len() <= MAX_BLOCK_STAKE_TXS
        && counts[0] <= MAX_BLOCK_BOND_TXS
        && counts[1] <= MAX_BLOCK_ATTESTATIONS
        && counts[2] <= MAX_BLOCK_EVIDENCE
        && counts[3] <= crate::finality::MAX_BLOCK_VOTE_BATCHES
        && counts[4] <= crate::finality::MAX_BLOCK_VOTE_EVIDENCE
        && counts[5] <= crate::governance::MAX_BLOCK_GOVERNANCE_UPDATES
        && counts[6] <= crate::freereg::MAX_BLOCK_FREE_REGISTRATIONS
        && vote_bytes <= crate::finality::MAX_BLOCK_VOTE_BYTES
}

fn limit_class(kind: StakeKind) -> usize {
    match kind {
        StakeKind::BondCreate | StakeKind::BondExit | StakeKind::Unbond => 0,
        StakeKind::Attestation => 1,
        StakeKind::Evidence => 2,
        StakeKind::VoteBatch => 3,
        StakeKind::VoteEvidence => 4,
        StakeKind::RegistryUpdate => 5,
        StakeKind::FreeRegistration => 6,
    }
}

/// The note-tree leaf a stake transaction creates, as (commitment, reward origin, creation
/// protocol), in the order the ledger appends it (after the block's payment outputs): bond
/// creation -> the bond commitment (ordinary placeholder origin), exit -> its output
/// (ordinary), attestation -> its claim note (reward), evidence -> none. For node leaf
/// indexes; the statement must have been accepted by the ledger.
pub fn stake_leaf(tx: &StakeTx) -> Result<Option<(Digest64, bool, u32)>, String> {
    match tx.kind {
        StakeKind::BondCreate => {
            let s = BondCreateStatement::from_bytes(&tx.statement).map_err(|e| format!("{e}"))?;
            Ok(Some((s.bond_commitment, false, s.protocol_version)))
        }
        StakeKind::BondExit => {
            let s = BondExitStatement::from_bytes(&tx.statement).map_err(|e| format!("{e}"))?;
            Ok(Some((s.output.commitment, false, s.protocol_version)))
        }
        StakeKind::Attestation => {
            let s = AttestationStatement::from_bytes(&tx.statement).map_err(|e| format!("{e}"))?;
            if s.duty_id != z0_stake::checkpoint_duty_id() {
                // A finality session-key registration: its claim is never paid, no leaf.
                return Ok(None);
            }
            Ok(Some((s.claim_commitment().map_err(|e| format!("{e}"))?, true, s.protocol_version)))
        }
        StakeKind::Evidence | StakeKind::VoteBatch | StakeKind::VoteEvidence | StakeKind::RegistryUpdate | StakeKind::Unbond | StakeKind::FreeRegistration => Ok(None),
    }
}

fn encode_create_context(c: &TransportBondCreateContext) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.anchor);
    out.extend_from_slice(&c.origin_count.to_be_bytes());
    out.extend_from_slice(&c.origin_root);
    out.extend_from_slice(&c.parent_height.to_be_bytes());
    out
}

fn encode_exit_context(c: &TransportBondExitContext) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.anchor);
    out.extend_from_slice(&c.parent_height.to_be_bytes());
    out
}

fn encode_unbond_context(c: &TransportUnbondContext) -> Vec<u8> {
    let mut out = b"unbond".to_vec();
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.anchor);
    out.extend_from_slice(&c.parent_height.to_be_bytes());
    out
}

fn encode_attestation_context(c: &TransportAttestationContext) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.snapshot_anchor);
    out.extend_from_slice(&c.epoch.to_be_bytes());
    out.extend_from_slice(&c.checkpoint_id);
    out.extend_from_slice(&c.reward_budget.atomic().to_be_bytes());
    out.extend_from_slice(&c.eligible_weight.atomic().to_be_bytes());
    out
}

/// The context an attestation statement's own public fields describe (evidence: the
/// conflicting statement comes from another branch, whose state this ledger does not have).
fn carried_attestation_context(s: &AttestationStatement) -> TransportAttestationContext {
    TransportAttestationContext {
        chain_id: s.chain_id,
        protocol_version: s.protocol_version,
        validation_tag: s.validation_tag,
        snapshot_anchor: s.snapshot_anchor,
        epoch: s.epoch,
        checkpoint_id: s.checkpoint_id,
        reward_budget: s.reward_budget,
        eligible_weight: s.eligible_weight,
    }
}

impl crate::Ledger {
    // ------------------------------------------------------------------------------------
    // Read access (RPC, wallets, stakers)
    // ------------------------------------------------------------------------------------

    /// Registry entry of a bond commitment on the active branch.
    pub fn bond(&self, commitment: &Digest64) -> Option<&BondRecord> {
        self.stake.bond(commitment)
    }

    /// Every registry entry on the active branch, in creation order.
    pub fn bonds(&self) -> &[BondRecord] {
        &self.stake.bonds
    }

    /// `W_elig(epoch)` on the active branch (fixed once epoch - 1 has started).
    pub fn eligible_weight(&self, epoch: u64) -> u64 {
        self.stake.eligible_weight(epoch)
    }

    /// Number of bonds eligible in `epoch`.
    pub fn eligible_bonds(&self, epoch: u64) -> u64 {
        self.stake.eligible_bonds(epoch)
    }

    /// The accepted attestation with this vote nullifier, if any.
    pub fn vote(&self, vote_nullifier: &Digest64) -> Option<&VoteRecord> {
        self.stake.votes.get(vote_nullifier)
    }

    pub fn slashes(&self) -> &[SlashRecord] {
        &self.stake.slashes
    }

    pub fn is_slashed(&self, exit_tag: &Digest64) -> bool {
        self.stake.slash(exit_tag).is_some()
    }

    /// Whether the slashed bond `exit_tag` lost its coins (its exit is refused). A bond ejected
    /// for double attesting without `bond_forfeit` is slashed but not forfeited.
    pub fn is_forfeited(&self, exit_tag: &Digest64) -> bool {
        self.stake.slash(exit_tag).is_some_and(|s| self.takes_bond(s))
    }

    /// Slashes take the bond with `bond_forfeit`, or on a chain without finality rules.
    fn takes_bond(&self, s: &SlashRecord) -> bool {
        s.stake_secret.is_none() || self.finality_params().is_none_or(|p| p.bond_forfeit)
    }

    /// Every unbond request on the active branch, in block order (stake statement v3).
    pub fn unbonds(&self) -> &[UnbondRecord] {
        &self.stake.unbonds
    }

    /// The unbond request of end tag `tag` on the active branch.
    pub fn unbond_request(&self, tag: &Digest64) -> Option<&UnbondRecord> {
        self.stake.unbond(tag)
    }

    /// Whether the open-ended bond with exit tag `tag` already exited on the active branch.
    pub fn is_exited(&self, tag: &Digest64) -> bool {
        self.stake.exited.contains(tag)
    }

    /// The ended set of epoch `epoch` (the end tags of the requests mined in earlier epochs and
    /// of the bonds forfeited in them), sorted: what an attestation of `epoch` proves
    /// non-membership in.
    pub fn ended_tags(&self, epoch: u64) -> Vec<Digest64> {
        let mut tags: Vec<Digest64> = self.stake.unbonds.iter().take_while(|u| u.request_epoch < epoch).map(|u| u.end_tag).collect();
        tags.extend(self.stake.forfeited_before(epoch).copied());
        tags.sort_unstable();
        tags.dedup();
        tags
    }

    /// The ended-set root an attestation or registration of epoch `epoch` must name (chains
    /// with open-ended bonds).
    pub fn ended_root(&self, epoch: u64) -> Digest64 {
        self.stake.ended_root(&self.params.chain_id, epoch)
    }

    /// Per request epoch: (epoch, number of requests, sum D), ascending.
    pub fn unbond_totals(&self) -> Vec<(u64, u64, u64)> {
        let mut out: Vec<(u64, u64, u64)> = Vec::new();
        for u in &self.stake.unbonds {
            match out.last_mut() {
                Some(last) if last.0 == u.request_epoch => {
                    last.1 += 1;
                    last.2 = last.2.saturating_add(u.denomination);
                }
                _ => out.push((u.request_epoch, 1, u.denomination)),
            }
        }
        out
    }

    /// Attestations included for epoch `epoch`'s checkpoint (S1: information only).
    pub fn tally(&self, epoch: u64) -> Tally {
        self.stake.tallies.get(&epoch).copied().unwrap_or_default()
    }

    /// Every nonempty tally, ascending by epoch.
    pub fn tallies(&self) -> Vec<(u64, Tally)> {
        self.stake.tallies.iter().map(|(e, t)| (*e, *t)).collect()
    }

    /// Checkpoint id of epoch `epoch >= 1` on the active branch, once its block `epoch*L` exists.
    pub fn checkpoint_id(&self, epoch: u64) -> Option<Digest64> {
        if epoch == 0 {
            return None;
        }
        let l = self.stake_epoch_blocks();
        let block = self.block_at(epoch.checked_mul(l)?)?;
        let previous = self.block_at((epoch - 1) * l)?;
        Some(checkpoint_id(&self.params.chain_id, epoch, &block, &previous))
    }

    /// Snapshot anchor of epoch `epoch`: the note-tree root after the checkpoint block `epoch*L`.
    pub fn snapshot_anchor(&self, epoch: u64) -> Option<Digest64> {
        self.note_root_at(epoch.checked_mul(self.stake_epoch_blocks())?)
    }

    /// `B` a registration proving against epoch `epoch` names: the staking budget of the epoch
    /// before, as it stood once `epoch` began.
    pub(crate) fn registration_budget(&self, epoch: u64) -> Option<u64> {
        let start = epoch.checked_mul(self.stake_epoch_blocks())?;
        Some(self.entry(start)?.supply.epoch_budget(epoch.checked_sub(1)?)?.budget().atomic())
    }

    /// The context a weekly registration for `week` is proven against (its epoch is the first
    /// of the week before); `None` until that epoch's first block is on the active chain.
    pub fn week_registration_context(&self, week: u64) -> Option<TransportAttestationContext> {
        let p = self.finality_params()?;
        let epoch = p.week_registration_epoch(week).filter(|_| p.weekly_week(week, self.stake_epoch_blocks()))?;
        Some(TransportAttestationContext {
            chain_id: self.params.chain_id,
            protocol_version: self.params.protocol_version,
            validation_tag: self.params.validation_tag,
            snapshot_anchor: self.snapshot_anchor(epoch)?,
            epoch,
            checkpoint_id: self.checkpoint_id(epoch)?,
            reward_budget: amount(self.registration_budget(epoch)?),
            eligible_weight: amount(self.eligible_weight(epoch)),
        })
    }

    /// The exact context an attestation is verified against when it is included in the next
    /// block (tip + 1): `None` unless that block is in an epoch E >= 1 at or after `E*L + 60`.
    pub fn attestation_context(&self) -> Option<TransportAttestationContext> {
        let height = self.tip_height().checked_add(1)?;
        let epoch = self.stake_epoch_of(height);
        if epoch == 0 || height - epoch * self.stake_epoch_blocks() < ATTESTATION_START_OFFSET {
            return None;
        }
        self.attestation_context_for(epoch)
    }

    /// Epochs before the next block's whose attestations the next block still accepts: their
    /// claim window (the budget of the epoch before each) is open. Ascending.
    pub fn late_attestation_epochs(&self) -> Vec<u64> {
        let Some(height) = self.tip_height().checked_add(1) else { return vec![] };
        let current = self.stake_epoch_of(height);
        let mut supply = self.epoch_supply();
        if supply.issue_block(height, Amount::ZERO).is_err() {
            return vec![];
        }
        (1..current).filter(|e| supply.epoch_budget(e - 1).is_some()).collect()
    }

    /// The context of an attestation for `epoch` included in the next block: the next block's
    /// own epoch, or an earlier one from [`Self::late_attestation_epochs`].
    pub fn attestation_context_for(&self, epoch: u64) -> Option<TransportAttestationContext> {
        let height = self.tip_height().checked_add(1)?;
        if epoch == 0 || epoch > self.stake_epoch_of(height) {
            return None;
        }
        let mut supply = self.epoch_supply();
        supply.issue_block(height, Amount::ZERO).ok()?;
        let budget = supply.epoch_budget(epoch - 1)?.budget();
        Some(TransportAttestationContext {
            chain_id: self.params.chain_id,
            protocol_version: self.params.protocol_version,
            validation_tag: self.params.validation_tag,
            snapshot_anchor: self.snapshot_anchor(epoch)?,
            epoch,
            checkpoint_id: self.checkpoint_id(epoch)?,
            reward_budget: budget,
            eligible_weight: amount(self.eligible_weight(epoch)),
        })
    }

    /// The context a bond creation with `anchor` proven at reference height `r` is verified
    /// against (`None` above the tip).
    pub fn bond_create_context(&self, anchor: Digest64, reference_height: u64) -> Option<TransportBondCreateContext> {
        let c = self.context_at(anchor, reference_height)?;
        Some(TransportBondCreateContext {
            chain_id: c.chain_id,
            protocol_version: c.protocol_version,
            validation_tag: c.validation_tag,
            anchor: c.anchor,
            origin_count: c.origin_count,
            origin_root: c.origin_root,
            parent_height: c.parent_height,
        })
    }

    /// The context an unbond request with `anchor` proven at reference height `r` is verified
    /// against.
    pub fn unbond_context(&self, anchor: Digest64, reference_height: u64) -> Option<TransportUnbondContext> {
        let c = self.context_at(anchor, reference_height)?;
        Some(TransportUnbondContext {
            chain_id: c.chain_id,
            protocol_version: c.protocol_version,
            validation_tag: c.validation_tag,
            anchor: c.anchor,
            parent_height: c.parent_height,
        })
    }

    /// The context a bond exit with `anchor` proven at reference height `r` is verified against.
    pub fn bond_exit_context(&self, anchor: Digest64, reference_height: u64) -> Option<TransportBondExitContext> {
        let c = self.context_at(anchor, reference_height)?;
        Some(TransportBondExitContext {
            chain_id: c.chain_id,
            protocol_version: c.protocol_version,
            validation_tag: c.validation_tag,
            anchor: c.anchor,
            parent_height: c.parent_height,
        })
    }

    // ------------------------------------------------------------------------------------
    // Admission and template selection (no state change)
    // ------------------------------------------------------------------------------------

    fn next_stage(&self) -> Result<(u64, StakeStage), StakeReject> {
        let height = self.tip_height() + 1;
        let mut supply = self.epoch_supply();
        supply.issue_block(height, Amount::ZERO).map_err(|e| StakeReject::Claim(format!("{e:?}")))?;
        Ok((height, StakeStage::new(supply)))
    }

    /// Check one stake transaction as if it were the only one in the next block (height
    /// tip + 1), including its proof. Changes nothing.
    pub fn precheck_stake_tx(&self, tx: &StakeTx) -> Result<StakeSummary, StakeReject> {
        let (height, mut stage) = self.next_stage()?;
        self.stage_stake_tx(height, tx, None, &mut stage, &mut HashSet::new())
    }

    /// Greedy selection for the next block: keep, in order, every transaction that is still
    /// valid together with the ones kept before it, within the per-block limits, skipping any
    /// that spends one of `taken` (nullifiers of the block's payments). Proofs are re-verified
    /// only if their (statement, proof, context) fact is not cached.
    pub fn select_stake_txs(&self, txs: &[StakeTx], taken: &HashSet<Digest64>) -> Vec<StakeTx> {
        let Ok((height, mut stage)) = self.next_stage() else { return vec![] };
        let mut seen = taken.clone();
        let mut out: Vec<StakeTx> = Vec::new();
        for tx in txs {
            out.push(tx.clone());
            if !within_block_limits(&out) {
                out.pop();
                continue;
            }
            let (mut s, mut n) = (stage.clone(), seen.clone());
            if self.stage_stake_tx(height, tx, None, &mut s, &mut n).is_ok() {
                stage = s;
                seen = n;
            } else {
                out.pop();
            }
        }
        out
    }

    /// Stage the stake section of a block on the tip as connecting it would, so that the stake
    /// verifiers see the proof checks the block will need. A transaction that fails is skipped
    /// and the next one is staged without it. Changes nothing but the proof fact cache. For
    /// callers that verify proofs before `accept_block`; the verdict is the one at connect.
    /// `digests`: the stake part of the block's `BodyDigest`.
    pub fn stage_block_stake(&self, stake: &[StakeTx], digests: &[TxDigest]) {
        let Ok((height, mut stage)) = self.next_stage() else { return };
        let mut seen = HashSet::new();
        for (tx, d) in stake.iter().zip(digests) {
            if matches!(tx.kind, StakeKind::VoteBatch | StakeKind::RegistryUpdate) {
                continue;
            }
            let (mut s, mut n) = (stage.clone(), seen.clone());
            if self.stage_stake_tx(height, tx, Some(d), &mut s, &mut n).is_ok() {
                stage = s;
                seen = n;
            }
        }
    }

    /// The verifier of stake proof suite `suite` for a block at `height`: suite 1 is the
    /// configured `stake_verifier`; any other must be registered for this chain's protocol
    /// version and active at `height` (`set_stake_suites`).
    pub(crate) fn stake_verifier_for(&self, suite: u16, height: u64) -> Result<&dyn StakeProofVerifier, StakeReject> {
        if suite == DEFAULT_STAKE_PROOF_SUITE {
            return Ok(self.stake_verifier.as_ref());
        }
        self.stake_suites
            .iter()
            .find(|s| s.suite == suite && s.protocol_version == self.params.protocol_version && s.active_at(height))
            .map(|s| s.verifier.as_ref())
            .ok_or(StakeReject::UnknownProofSuite)
    }

    fn verify_stake_fact(
        &self,
        kind: StakeKind,
        suite: u16,
        (statement, proof): (&[u8], &[u8]),
        digests: Option<&TxDigest>,
        context: &[u8],
        verify: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), StakeReject> {
        use sha3::{Digest, Sha3_512};
        // `digests`, when given, were computed from exactly these bytes (the block's body digest)
        let (s, p): (Digest64, Digest64) = match digests {
            Some(d) => (d.statement, d.proof),
            None => (Sha3_512::digest(statement).into(), Sha3_512::digest(proof).into()),
        };
        if digests.is_some() && crate::epoch::attested(kind) {
            self.trace_epoch_entry(|| crate::epoch::EpochEntry { kind: kind as u8, suite, statement: s, context: context.to_vec() });
        }
        // suite 1 facts keep their pre-suite key; another suite is part of the fact (the same
        // bytes verified by one suite say nothing about another)
        let (k, sb) = ([kind as u8], suite.to_be_bytes());
        let mut fields: Vec<&[u8]> = vec![&k, &s, &p, context];
        if suite != DEFAULT_STAKE_PROOF_SUITE {
            fields.push(&sb);
        }
        let fact = crate::hash(b"z0.ledger.stake-proof-fact.v1", &fields);
        if self.stake_facts.lock().map(|mut f| f.contains(&fact)).unwrap_or(false) {
            return Ok(());
        }
        verify().map_err(StakeReject::Proof)?;
        if let Ok(mut f) = self.stake_facts.lock() {
            f.insert(fact);
        }
        Ok(())
    }

    /// Verify an attestation proof against the context its own public fields describe (evidence:
    /// the statement may come from another branch, whose state this ledger does not have).
    /// Suite 1 (see [`Self::verify_carried_attestation_suite`]).
    #[allow(dead_code)]
    pub(crate) fn verify_carried_attestation(&self, bytes: &[u8], proof: &[u8], s: &AttestationStatement) -> Result<(), StakeReject> {
        self.verify_carried_attestation_suite(bytes, proof, s, DEFAULT_STAKE_PROOF_SUITE, 0)
    }

    /// As [`Self::verify_carried_attestation`] for stake proof suite `suite`: the evidence
    /// transaction's, every carried proof is of that suite, which must be active at the evidence
    /// block's `height`.
    pub(crate) fn verify_carried_attestation_suite(
        &self,
        bytes: &[u8],
        proof: &[u8],
        s: &AttestationStatement,
        suite: u16,
        height: u64,
    ) -> Result<(), StakeReject> {
        self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
        let verifier = self.stake_verifier_for(suite, height)?;
        let context = carried_attestation_context(s);
        if s.duty_id == z0_stake::checkpoint_duty_id() {
            return self.verify_stake_fact(StakeKind::Attestation, suite, (bytes, proof), None, &encode_attestation_context(&context), || {
                verifier.verify_attestation(bytes, proof, &context)
            });
        }
        // A session-key registration (of any branch): its duty must be one of its epoch's.
        if self.carried_registration_period(s).is_none() && self.carried_registration_week(s).is_none() {
            return Err(StakeReject::WrongDuty);
        }
        let mut bound = encode_attestation_context(&context);
        bound.extend_from_slice(&s.duty_id);
        self.verify_stake_fact(StakeKind::Attestation, suite, (bytes, proof), None, &bound, || {
            verifier.verify_session_registration(bytes, proof, &context, &s.duty_id)
        })
    }

    fn check_chain(&self, chain: &ChainId, protocol: u32, tag: &[u8; 32]) -> Result<(), StakeReject> {
        let p = &self.params;
        if *chain != p.chain_id || protocol != p.protocol_version || *tag != p.validation_tag {
            return Err(StakeReject::WrongChain);
        }
        Ok(())
    }

    fn spend(&self, n: &Digest64, seen: &mut HashSet<Digest64>) -> Result<(), StakeReject> {
        if self.is_spent(n) {
            return Err(StakeReject::NullifierSpent);
        }
        if !seen.insert(*n) {
            return Err(StakeReject::NullifierRepeated);
        }
        Ok(())
    }

    fn tag_slashed(&self, stage: &StakeStage, tag: &Digest64) -> bool {
        self.stake.slash(tag).is_some() || stage.slashes.iter().any(|s| s.exit_tag == *tag)
    }

    /// Whether `tag` may not request or exit: a slash that takes the bond.
    fn exit_refused(&self, stage: &StakeStage, tag: &Digest64) -> bool {
        self.stake.slash(tag).is_some_and(|s| self.takes_bond(s)) || stage.slashes.iter().any(|s| s.exit_tag == *tag && self.takes_bond(s))
    }

    /// Forfeit the bond with exit tag `tag` for a proven finality offence of epoch `offence_epoch`
    /// (kind 6 in a block at `height`). The tag can never request or exit, joins the ended set
    /// from the next epoch and its weight leaves `W_elig` from then; an unbond request already
    /// made removes it at its leave epoch anyway. Returns false when there is nothing to take:
    /// the bond is already slashed or has exited.
    pub(crate) fn stage_forfeit(&self, height: u64, tag: &Digest64, denomination: u64, offence_epoch: u64, stage: &mut StakeStage) -> bool {
        if self.tag_slashed(stage, tag) || self.stake.exited.contains(tag) || stage.exited.contains(tag) {
            return false;
        }
        let weight_from = self.stake_epoch_of(height) + 1;
        let weight_until = self.unbond_record(stage, tag).map_or(u64::MAX, |u| u.leave_epoch).max(weight_from);
        stage.slashes.push(SlashRecord {
            exit_tag: *tag,
            stake_secret: None,
            equivocation_epoch: offence_epoch,
            denomination,
            weight_from,
            weight_until,
            height,
        });
        true
    }

    /// The unbond request of `tag` on this branch or earlier in the block.
    fn unbond_record(&self, stage: &StakeStage, tag: &Digest64) -> Option<UnbondRecord> {
        self.stake.unbond(tag).cloned().or_else(|| stage.unbonds.iter().find(|u| u.end_tag == *tag).cloned())
    }

    /// Validate one stake transaction of a block at `height` (whose parent is the tip) against
    /// the tip state plus `stage`, and stage its effects. On error `stage` and `seen` may be
    /// partly changed: callers drop them (block) or work on copies (selection).
    pub(crate) fn stage_stake_tx(
        &self,
        height: u64,
        tx: &StakeTx,
        digests: Option<&TxDigest>,
        stage: &mut StakeStage,
        seen: &mut HashSet<Digest64>,
    ) -> Result<StakeSummary, StakeReject> {
        if tx.kind == StakeKind::FreeRegistration {
            // Proof of work only, no stake verifier: allowed on chains without staking.
            if !tx.proof.is_empty() || tx.reference_height != 0 || tx.proof_suite != DEFAULT_STAKE_PROOF_SUITE || tx.statement.len() > MAX_STAKE_STATEMENT_BYTES {
                return Err(StakeReject::FreeRegistration(crate::freereg::FreeRegReject::Decode));
            }
            let entry = self.stage_free_registration(height, &tx.statement, &stage.free_registrations).map_err(StakeReject::FreeRegistration)?;
            stage.free_registrations.push(entry);
            return Ok(StakeSummary {
                kind: tx.kind,
                nullifiers: vec![],
                vote_nullifier: None,
                exit_tag: None,
                bond_commitment: None,
                epoch: None,
                denomination: 0,
                claim_amount: 0,
                fee: 0,
            });
        }
        if tx.kind == StakeKind::RegistryUpdate {
            // Signatures only, no stake verifier: allowed on chains without staking.
            let record = self.stage_governance(height, tx, &stage.governance).map_err(StakeReject::Governance)?;
            stage.governance.push(record);
            return Ok(StakeSummary {
                kind: tx.kind,
                nullifiers: vec![],
                vote_nullifier: None,
                exit_tag: None,
                bond_commitment: None,
                epoch: None,
                denomination: 0,
                claim_amount: 0,
                fee: 0,
            });
        }
        let bound = match tx.kind {
            StakeKind::VoteBatch | StakeKind::VoteEvidence => crate::finality::MAX_VOTE_STATEMENT_BYTES,
            _ => MAX_STAKE_STATEMENT_BYTES,
        };
        if tx.statement.len() > bound {
            return Err(StakeReject::StatementTooLarge);
        }
        if tx.proof.len() > self.block_limits().stake_proof_limit(tx.proof_suite) {
            return Err(StakeReject::ProofTooLarge);
        }
        // Vote batches carry signatures, no proof: suite 1 only. Every other kind's proof (vote
        // evidence: the carried registration's proof, if any) is checked by its suite's verifier
        // (suite 1, or a registered suite active at `height`).
        if tx.kind == StakeKind::VoteBatch && tx.proof_suite != DEFAULT_STAKE_PROOF_SUITE {
            return Err(StakeReject::UnknownProofSuite);
        }
        let suite = tx.proof_suite;
        let verifier = self.stake_verifier_for(suite, height)?;
        // A proof-carrying transaction's verifier must enforce this chain's relation parameters
        // (epoch length, reward maturity): suite keys and verifiers are fixed per parameter set.
        if tx.kind != StakeKind::VoteBatch && verifier.enabled() && verifier.relation_params() != self.stake_params() {
            return Err(StakeReject::WrongEpoch);
        }
        let parent_height = height - 1;
        let epoch = self.stake_epoch_of(height);
        let r = tx.reference_height;
        let open = self.stake_params().open_bonds();
        match tx.kind {
            StakeKind::RegistryUpdate => Err(StakeReject::Governance(crate::governance::GovernanceReject::Transport)),
            StakeKind::FreeRegistration => Err(StakeReject::FreeRegistration(crate::freereg::FreeRegReject::Decode)),
            StakeKind::VoteBatch => self.stage_vote_batch(height, tx, stage, false),
            StakeKind::VoteEvidence => self.stage_vote_evidence(height, tx, stage),
            StakeKind::BondCreate => {
                let s = BondCreateStatement::from_bytes(&tx.statement).map_err(|_| StakeReject::StatementDecode)?;
                if s.canonical_bytes().map_err(|_| StakeReject::StatementDecode)? != tx.statement {
                    return Err(StakeReject::NotCanonical);
                }
                self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
                if !is_denomination(open, s.denomination.atomic()) {
                    return Err(StakeReject::BadDenomination);
                }
                if !is_term(open, s.term_epochs) {
                    return Err(StakeReject::BadTerm);
                }
                if !self.reference_in_window(parent_height, r) {
                    return Err(StakeReject::ReferenceOutOfWindow);
                }
                // The transport derives the creation epoch from r + 1; it must be this block's.
                if s.creation_epoch != epoch || self.stake_epoch_of(r + 1) != epoch {
                    return Err(StakeReject::WrongEpoch);
                }
                if !self.is_eligible_anchor_at(&s.anchor, parent_height, r) {
                    return Err(StakeReject::AnchorNotEligible);
                }
                for n in &s.input_nullifiers {
                    self.spend(n, seen)?;
                }
                if self.stake.bond(&s.bond_commitment).is_some() || stage.bonds.iter().any(|b| b.commitment == s.bond_commitment) {
                    return Err(StakeReject::DuplicateBond);
                }
                let params = self.stake_params();
                let activation = s.activation_epoch(&params).map_err(|_| StakeReject::BadTerm)?;
                let unlock = s.unlock_epoch(&params).map_err(|_| StakeReject::BadTerm)?;
                let context = self.bond_create_context(s.anchor, r).ok_or(StakeReject::ReferenceOutOfWindow)?;
                self.verify_stake_fact(tx.kind, suite, (&tx.statement, &tx.proof), digests, &encode_create_context(&context), || {
                    verifier.verify_bond_create(&tx.statement, &tx.proof, &context)
                })?;
                stage.nullifiers.extend_from_slice(&s.input_nullifiers);
                stage.fees += u128::from(s.native_fee.atomic());
                stage.leaves.push((s.bond_commitment, s.protocol_version, OriginKindClaim::Ordinary));
                stage.bonds.push(BondRecord {
                    commitment: s.bond_commitment,
                    denomination: s.denomination.atomic(),
                    term_epochs: s.term_epochs,
                    creation_epoch: s.creation_epoch,
                    activation_epoch: activation,
                    unlock_epoch: unlock,
                    height,
                });
                Ok(StakeSummary {
                    kind: tx.kind,
                    nullifiers: s.input_nullifiers.clone(),
                    vote_nullifier: None,
                    exit_tag: None,
                    bond_commitment: Some(s.bond_commitment),
                    epoch: Some(s.creation_epoch),
                    denomination: s.denomination.atomic(),
                    claim_amount: 0,
                    fee: s.native_fee.atomic(),
                })
            }
            StakeKind::BondExit => {
                let s = BondExitStatement::from_bytes(&tx.statement).map_err(|_| StakeReject::StatementDecode)?;
                if s.canonical_bytes().map_err(|_| StakeReject::StatementDecode)? != tx.statement {
                    return Err(StakeReject::NotCanonical);
                }
                self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
                if !is_denomination(open, s.denomination.atomic()) {
                    return Err(StakeReject::BadDenomination);
                }
                if !self.reference_in_window(parent_height, r) {
                    return Err(StakeReject::ReferenceOutOfWindow);
                }
                if s.exit_epoch != self.stake_epoch_of(r + 1) {
                    return Err(StakeReject::WrongEpoch);
                }
                if !self.is_eligible_anchor_at(&s.anchor, parent_height, r) {
                    return Err(StakeReject::AnchorNotEligible);
                }
                self.spend(&s.bond_nullifier, seen)?;
                if self.exit_refused(stage, &s.exit_tag) {
                    return Err(StakeReject::ExitTagSlashed);
                }
                if open {
                    // An open-ended bond exits against its public request record: the same size,
                    // from E + 1 + U, once per tag (the hidden unlock epoch is u64::MAX).
                    let record = self.unbond_record(stage, &s.exit_tag).ok_or(StakeReject::NotUnbonded)?;
                    if record.denomination != s.denomination.atomic() {
                        return Err(StakeReject::NotUnbonded);
                    }
                    let exit = record.exit_epoch(&self.stake_params());
                    if s.exit_epoch < exit || epoch < exit {
                        return Err(StakeReject::ExitTooEarly);
                    }
                    if self.stake.exited.contains(&s.exit_tag) || stage.exited.contains(&s.exit_tag) {
                        return Err(StakeReject::AlreadyExited);
                    }
                }
                let context = self.bond_exit_context(s.anchor, r).ok_or(StakeReject::ReferenceOutOfWindow)?;
                self.verify_stake_fact(tx.kind, suite, (&tx.statement, &tx.proof), digests, &encode_exit_context(&context), || {
                    verifier.verify_bond_exit(&tx.statement, &tx.proof, &context)
                })?;
                stage.nullifiers.push(s.bond_nullifier);
                if open {
                    stage.exited.push(s.exit_tag);
                }
                stage.fees += u128::from(s.native_fee.atomic());
                stage.leaves.push((s.output.commitment, s.protocol_version, OriginKindClaim::Ordinary));
                Ok(StakeSummary {
                    kind: tx.kind,
                    nullifiers: vec![s.bond_nullifier],
                    vote_nullifier: None,
                    exit_tag: Some(s.exit_tag),
                    bond_commitment: None,
                    epoch: Some(s.exit_epoch),
                    denomination: s.denomination.atomic(),
                    claim_amount: 0,
                    fee: s.native_fee.atomic(),
                })
            }
            StakeKind::Attestation => {
                if r != 0 {
                    return Err(StakeReject::BadReferenceHeight);
                }
                let s = AttestationStatement::from_bytes(&tx.statement).map_err(|_| StakeReject::StatementDecode)?;
                if s.canonical_bytes().map_err(|_| StakeReject::StatementDecode)? != tx.statement {
                    return Err(StakeReject::NotCanonical);
                }
                self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
                // A weekly registration proves against the first epoch of the week before its
                // week and may be mined anywhere from there to the end of that week.
                let checkpoint = s.duty_id == z0_stake::checkpoint_duty_id();
                let week = (!checkpoint).then(|| self.weekly_registration_week(&s.duty_id, height)).flatten();
                let (epoch, budget_epoch) = match week {
                    Some(w) => {
                        let e = self.finality_params().and_then(|p| p.week_registration_epoch(w)).ok_or(StakeReject::WrongDuty)?;
                        (e, Some(e))
                    }
                    // A checkpoint attestation for an earlier epoch is accepted at any height
                    // while the claim window of that epoch's budget is open (the long window).
                    None if checkpoint && (1..epoch).contains(&s.epoch) && stage.supply.epoch_budget(s.epoch - 1).is_some() => (s.epoch, None),
                    None => (epoch, None),
                };
                if epoch == 0 || height.saturating_sub(epoch * self.stake_epoch_blocks()) < ATTESTATION_START_OFFSET || s.epoch != epoch {
                    return Err(StakeReject::OutsideAttestationWindow);
                }
                // The checkpoint duty (with its claim), a finality session-key registration for
                // key period q, accepted in the R periods before q in blocks of the period's
                // registration epoch (`FinalityParams::registration_epoch_for`), or a weekly one.
                let session_period = if s.duty_id == z0_stake::checkpoint_duty_id() || week.is_some() {
                    None
                } else {
                    Some(self.session_registration_period(&s.duty_id, height).ok_or(StakeReject::WrongDuty)?)
                };
                let registers = session_period.is_some() || week.is_some();
                if Some(s.snapshot_anchor) != self.snapshot_anchor(epoch) {
                    return Err(StakeReject::WrongSnapshot);
                }
                // A registration that names its bond (`FinalityParams::bond_forfeit`): the
                // checkpoint id is the bond's exit tag and the ended root pins it, so the proof
                // shows the tag; the ledger checks that tag against the ended set itself.
                let named = registers && self.finality_params().is_some_and(|p| p.bond_forfeit);
                let bond = if named {
                    let tag = s.checkpoint_id;
                    if !open || s.ended_root.is_none() || s.ended_root != z0_stake::pinned_ended_root(&self.params.chain_id, &tag) {
                        return Err(StakeReject::WrongCheckpoint);
                    }
                    if self.tag_slashed(stage, &tag) {
                        return Err(StakeReject::ExitTagSlashed);
                    }
                    if self.unbond_record(stage, &tag).is_some_and(|u| u.request_epoch < epoch) || self.stake.exited.contains(&tag) {
                        return Err(StakeReject::BondEnded);
                    }
                    Some(tag)
                } else {
                    if Some(s.checkpoint_id) != self.checkpoint_id(epoch) {
                        return Err(StakeReject::WrongCheckpoint);
                    }
                    // Statement v3 exactly on a chain with open-ended bonds, naming this epoch's
                    // ended-set root (the requests of earlier epochs).
                    let ended = if open { Some(self.ended_root(epoch)) } else { None };
                    if s.ended_root != ended {
                        return Err(StakeReject::BondEnded);
                    }
                    None
                };
                let budget = match budget_epoch {
                    Some(e) => self.registration_budget(e).ok_or(StakeReject::OutsideAttestationWindow)?,
                    None => stage.supply.epoch_budget(epoch - 1).ok_or(StakeReject::OutsideAttestationWindow)?.budget().atomic(),
                };
                let weight = self.stake.eligible_weight(epoch);
                if s.reward_budget.atomic() != budget || s.eligible_weight.atomic() != weight {
                    return Err(StakeReject::WrongRewardInputs);
                }
                let d = s.denomination.atomic();
                if !is_denomination(open, d) {
                    return Err(StakeReject::BadDenomination);
                }
                let claim = expected_claim(d, budget, weight).ok_or(StakeReject::WrongRewardInputs)?;
                if claim == 0 {
                    return Err(StakeReject::BadClaim("claim rounds down to zero".into()));
                }
                let n = s.vote_nullifier;
                // From `duty_weighted_claims_from` a checkpoint attestation names a finality voting
                // key and claims at most the share of the key periods that key voted in the epoch
                // before. A registration, and every attestation before that, claims the full share.
                let paid = s.claim.amount.atomic();
                let backed = match (&s.voter, !registers && self.duty_weighted(epoch)) {
                    (Some(v), true) => {
                        // a key votes with the weight of the bond it was registered for: only
                        // its votes for a bond of this denomination count
                        let per = self.vote_periods().max(1);
                        let staged: std::collections::BTreeSet<u64> = stage.finality.voted.iter().filter(|(q, k, x)| *k == v.key_id && *x == d && q / per == epoch - 1).map(|(q, _, _)| *q).collect();
                        let voted = self.voted_periods_for(epoch - 1, &v.key_id, d) + staged.len() as u64;
                        let Some(key) = self.staged_voter_key(&stage.finality, &v.key_id).filter(|_| voted > 0) else {
                            return Err(StakeReject::BadClaim(format!("the voting key cast no counted vote for a bond of this denomination in epoch {}: nothing to claim", epoch - 1)));
                        };
                        if !crate::finality::verify_binding(key, &z0_stake::voter_binding_message(&self.params.chain_id, epoch, &n, &v.key_id), &v.signature) {
                            return Err(StakeReject::BadClaim("the voting key's signature does not verify".into()));
                        }
                        if self.key_claimed(epoch, &v.key_id) || stage.finality.claimed.contains(&(epoch, v.key_id)) {
                            return Err(StakeReject::BadClaim(format!("the voting key already backs a claim for epoch {epoch}")));
                        }
                        let periods = self.vote_periods();
                        let cap = z0_stake::claim_share(amount(d), amount(budget), amount(weight), voted, periods).map(Amount::atomic).map_err(|e| StakeReject::BadClaim(format!("{e:?}")))?;
                        if cap == 0 {
                            return Err(StakeReject::BadClaim(format!("the claim rounds down to zero for {voted} of {periods} key periods")));
                        }
                        if paid == 0 || paid > cap {
                            return Err(StakeReject::BadClaim(format!("claim must be at most floor(D*B*voted/(W_elig*periods)) = {cap} atoms ({voted} of {periods} key periods voted)")));
                        }
                        Some(v.key_id)
                    }
                    (None, true) => return Err(StakeReject::BadClaim(format!("claims for epoch {epoch} name the bond's finality voting key"))),
                    (Some(_), false) => return Err(StakeReject::BadClaim("a voting key binding is not accepted here".into())),
                    (None, false) => {
                        if paid != claim {
                            return Err(StakeReject::BadClaim(format!("claim must be floor(D*B/W_elig) = {claim} atoms")));
                        }
                        None
                    }
                };
                let used = match (session_period, week) {
                    (Some(q), _) => self.session_nullifier_used(q, &n) || stage.finality.registrations.iter().any(|(p, r)| *p == q && r.vote_nullifier == n),
                    (None, Some(w)) => self.week_nullifier_used(w, &n) || stage.finality.weekly.iter().any(|(x, r)| *x == w && r.vote_nullifier == n),
                    (None, None) => self.stake.votes.contains_key(&n) || stage.votes.iter().any(|(v, _)| *v == n),
                };
                if used {
                    return Err(StakeReject::VoteNullifierUsed);
                }
                let chain = self.params.chain_id;
                if self.stake.is_slashed_vote(&chain, epoch, &s.duty_id, &n)
                    || stage.slashes.iter().any(|x| x.vote_nullifier(&chain, epoch, &s.duty_id).as_ref() == Some(&n))
                {
                    return Err(StakeReject::VoteNullifierSlashed);
                }
                let opening = claim_reward_opening(&s).map_err(StakeReject::BadClaim)?;
                let commitment = opening.commitment(chain, s.protocol_version).map_err(StakeReject::BadClaim)?;
                if Ok(commitment) != s.claim_commitment() {
                    return Err(StakeReject::BadClaim("claim commitment mismatch".into()));
                }
                // A paid claim is a reward note: on a chain with note version 3 it must be a
                // version 3 note, as every reward note (`Ledger::check_reward_note_versions`),
                // or it could never be spent. A registration's claim is never paid.
                if !registers && self.note_version() == z0_relation::TAGGED_NOTE_VERSION {
                    let cap = z0_relation::RecipientCapability::from_bytes(&opening.capability, chain).map_err(|e| StakeReject::BadClaim(format!("claim capability: {e:?}")))?;
                    if cap.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
                        return Err(StakeReject::BadClaim("this chain pays claims to version 3 capabilities only".into()));
                    }
                }
                let context = TransportAttestationContext {
                    chain_id: chain,
                    protocol_version: self.params.protocol_version,
                    validation_tag: self.params.validation_tag,
                    snapshot_anchor: s.snapshot_anchor,
                    epoch,
                    checkpoint_id: s.checkpoint_id,
                    reward_budget: amount(budget),
                    eligible_weight: amount(weight),
                };
                if registers {
                    let mut bound = encode_attestation_context(&context);
                    bound.extend_from_slice(&s.duty_id);
                    self.verify_stake_fact(tx.kind, suite, (&tx.statement, &tx.proof), digests, &bound, || {
                        verifier.verify_session_registration(&tx.statement, &tx.proof, &context, &s.duty_id)
                    })?;
                    // A registration pays no claim and is not an epoch checkpoint vote: it only
                    // adds the session key to the voter set of key period q (or of every period of
                    // a week) on this branch.
                    let r = crate::finality::Registration {
                        key_id: crate::finality::key_id(&s.session_public_key),
                        public_key: s.session_public_key.clone(),
                        denomination: d,
                        height,
                        epoch,
                        vote_nullifier: n,
                        bond,
                    };
                    match (session_period, week) {
                        (Some(q), _) => stage.finality.registrations.push((q, r)),
                        (None, Some(w)) => stage.finality.weekly.push((w, r)),
                        (None, None) => unreachable!("registers"),
                    }
                    return Ok(StakeSummary {
                        kind: tx.kind,
                        nullifiers: vec![],
                        vote_nullifier: Some(n),
                        exit_tag: None,
                        bond_commitment: None,
                        epoch: Some(epoch),
                        denomination: d,
                        claim_amount: 0,
                        fee: 0,
                    });
                }
                self.verify_stake_fact(tx.kind, suite, (&tx.statement, &tx.proof), digests, &encode_attestation_context(&context), || {
                    verifier.verify_attestation(&tx.statement, &tx.proof, &context)
                })?;
                stage.supply.issue_staking_claim(epoch - 1, amount(paid)).map_err(|e| StakeReject::Claim(format!("{e:?}")))?;
                stage.leaves.push((commitment, s.protocol_version, OriginKindClaim::Reward));
                stage.votes.push((
                    n,
                    VoteRecord { epoch, denomination: d, checkpoint_id: s.checkpoint_id, claim_amount: paid, claim_commitment: commitment, height },
                ));
                if let Some(k) = backed {
                    stage.finality.claimed.push((epoch, k));
                }
                Ok(StakeSummary {
                    kind: tx.kind,
                    nullifiers: vec![],
                    vote_nullifier: Some(n),
                    exit_tag: None,
                    bond_commitment: None,
                    epoch: Some(epoch),
                    denomination: d,
                    claim_amount: paid,
                    fee: 0,
                })
            }
            StakeKind::Evidence => {
                if r != 0 {
                    return Err(StakeReject::BadReferenceHeight);
                }
                let (a, b) = split_pair(&tx.statement).ok_or(StakeReject::StatementDecode)?;
                let first = AttestationStatement::from_bytes(a).map_err(|_| StakeReject::StatementDecode)?;
                let second = AttestationStatement::from_bytes(b).map_err(|_| StakeReject::StatementDecode)?;
                let evidence = EvidenceStatement { first, second };
                if evidence.canonical_bytes().map_err(|_| StakeReject::StatementDecode)? != tx.statement {
                    return Err(StakeReject::NotCanonical);
                }
                for s in [&evidence.first, &evidence.second] {
                    // a statement names a voting key only where claims do
                    if s.voter.is_some() && !self.duty_weighted(s.epoch) {
                        return Err(StakeReject::StatementDecode);
                    }
                    self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
                }
                let (pa, pb) = split_pair(&tx.proof).ok_or_else(|| StakeReject::Proof("evidence proof framing".into()))?;
                let key = z0_stake::extract_equivocation_key(&evidence.first, &evidence.second)
                    .map_err(|e| StakeReject::NotEquivocation(e.to_string()))?;
                let n = evidence.first.vote_nullifier;
                let record = self
                    .stake
                    .votes
                    .get(&n)
                    .or_else(|| stage.votes.iter().find(|(v, _)| *v == n).map(|(_, r)| r))
                    .cloned()
                    .or_else(|| self.session_registration_record(height, &n, stage))
                    .ok_or(StakeReject::EvidenceVoteUnknown)?;
                let tag = key.exit_tag();
                if self.tag_slashed(stage, &tag) {
                    return Err(StakeReject::AlreadySlashed);
                }
                for (s, p, bytes) in [(&evidence.first, pa, a), (&evidence.second, pb, b)] {
                    self.verify_carried_attestation_suite(bytes, p, s, suite, height)?;
                }
                let weight_from = epoch + 1;
                let mut weight_until = self.stake.min_unlock(record.denomination, record.epoch).unwrap_or(weight_from).max(weight_from);
                // An ended bond already leaves W_elig at its request's leave epoch.
                if let Some(u) = self.unbond_record(stage, &tag) {
                    weight_until = weight_until.min(u.leave_epoch).max(weight_from);
                }
                stage.slashes.push(SlashRecord {
                    exit_tag: tag,
                    stake_secret: Some(*key.stake_secret().export_backup()),
                    equivocation_epoch: record.epoch,
                    denomination: record.denomination,
                    weight_from,
                    weight_until,
                    height,
                });
                if self.finality_params().is_some_and(|p| !p.bond_forfeit) {
                    self.stage_eject_bond_keys(height, key.stake_secret(), stage);
                }
                Ok(StakeSummary {
                    kind: tx.kind,
                    nullifiers: vec![],
                    vote_nullifier: Some(n),
                    exit_tag: Some(tag),
                    bond_commitment: None,
                    epoch: Some(record.epoch),
                    denomination: record.denomination,
                    claim_amount: 0,
                    fee: 0,
                })
            }
            StakeKind::Unbond => {
                if !open {
                    return Err(StakeReject::NoOpenBonds);
                }
                let s = UnbondStatement::from_bytes(&tx.statement).map_err(|_| StakeReject::StatementDecode)?;
                if s.canonical_bytes().map_err(|_| StakeReject::StatementDecode)? != tx.statement {
                    return Err(StakeReject::NotCanonical);
                }
                self.check_chain(&s.chain_id, s.protocol_version, &s.validation_tag)?;
                if !is_denomination(open, s.denomination.atomic()) {
                    return Err(StakeReject::BadDenomination);
                }
                if !self.reference_in_window(parent_height, r) {
                    return Err(StakeReject::ReferenceOutOfWindow);
                }
                // Proven for this block's epoch (a request that misses its epoch is proven again).
                if s.request_epoch != epoch || self.stake_epoch_of(r + 1) != epoch || !z0_stake::leave_epoch_in_range(&self.stake_params(), epoch, s.leave_epoch) {
                    return Err(StakeReject::WrongEpoch);
                }
                if !self.is_eligible_anchor_at(&s.anchor, parent_height, r) {
                    return Err(StakeReject::AnchorNotEligible);
                }
                if self.exit_refused(stage, &s.end_tag) {
                    return Err(StakeReject::ExitTagSlashed);
                }
                if self.unbond_record(stage, &s.end_tag).is_some() {
                    return Err(StakeReject::BondEnded);
                }
                let context = self.unbond_context(s.anchor, r).ok_or(StakeReject::ReferenceOutOfWindow)?;
                self.verify_stake_fact(tx.kind, suite, (&tx.statement, &tx.proof), digests, &encode_unbond_context(&context), || {
                    verifier.verify_unbond(&tx.statement, &tx.proof, &context)
                })?;
                stage.unbonds.push(UnbondRecord {
                    end_tag: s.end_tag,
                    denomination: s.denomination.atomic(),
                    request_epoch: epoch,
                    leave_epoch: s.leave_epoch,
                    height,
                });
                Ok(StakeSummary {
                    kind: tx.kind,
                    nullifiers: vec![],
                    vote_nullifier: None,
                    exit_tag: Some(s.end_tag),
                    bond_commitment: None,
                    epoch: Some(epoch),
                    denomination: s.denomination.atomic(),
                    claim_amount: 0,
                    fee: 0,
                })
            }
        }
    }
}

/// Declared fees of bond creation and exit transactions (attestations and evidence carry none).
pub fn stake_fees(txs: &[StakeTx]) -> u128 {
    let mut total: u128 = 0;
    for tx in txs {
        match tx.kind {
            StakeKind::BondCreate => {
                if let Ok(s) = BondCreateStatement::from_bytes(&tx.statement) {
                    total += u128::from(s.native_fee.atomic());
                }
            }
            StakeKind::BondExit => {
                if let Ok(s) = BondExitStatement::from_bytes(&tx.statement) {
                    total += u128::from(s.native_fee.atomic());
                }
            }
            StakeKind::Attestation
            | StakeKind::Evidence
            | StakeKind::VoteBatch
            | StakeKind::VoteEvidence
            | StakeKind::RegistryUpdate
            | StakeKind::Unbond
            | StakeKind::FreeRegistration => {}
        }
    }
    total
}
crate::snap_struct!(StakeState { bonds, bond_index, cohorts, votes, slashes, slash_index, tallies, unbonds, unbond_index, unbond_acc, exited } default { ended_roots });
crate::snap_struct!(StakeUndo { bonds, votes, slashes, tallies, unbonds, exited });
crate::snap_struct!(BondRecord { commitment, denomination, term_epochs, creation_epoch, activation_epoch, unlock_epoch, height });
crate::snap_struct!(UnbondRecord { end_tag, denomination, request_epoch, leave_epoch, height });
crate::snap_struct!(VoteRecord { epoch, denomination, checkpoint_id, claim_amount, claim_commitment, height });
crate::snap_struct!(SlashRecord { exit_tag, stake_secret, equivocation_epoch, denomination, weight_from, weight_until, height });
crate::snap_struct!(Tally { count, weight });

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stake_contexts_decode_to_what_the_ledger_binds() {
        let create = TransportBondCreateContext {
            chain_id: [1; 32],
            protocol_version: 7,
            validation_tag: [2; 32],
            anchor: [3; 64],
            origin_count: 9,
            origin_root: [4; 64],
            parent_height: 11,
        };
        let exit = TransportBondExitContext { chain_id: [1; 32], protocol_version: 7, validation_tag: [2; 32], anchor: [5; 64], parent_height: 12 };
        let unbond = TransportUnbondContext { chain_id: [1; 32], protocol_version: 7, validation_tag: [2; 32], anchor: [6; 64], parent_height: 13 };
        let attest = TransportAttestationContext {
            chain_id: [1; 32],
            protocol_version: 7,
            validation_tag: [2; 32],
            snapshot_anchor: [7; 64],
            epoch: 3,
            checkpoint_id: [8; 64],
            reward_budget: Amount::from_atomic(100),
            eligible_weight: Amount::from_atomic(200),
        };
        let mut bound = encode_attestation_context(&attest);
        bound.extend_from_slice(&[9; 32]);
        let cases = [
            (StakeKind::BondCreate, encode_create_context(&create), StakeContext::Create(create)),
            (StakeKind::BondExit, encode_exit_context(&exit), StakeContext::Exit(exit.clone())),
            (StakeKind::Unbond, encode_unbond_context(&unbond), StakeContext::Unbond(unbond)),
            (StakeKind::Attestation, encode_attestation_context(&attest), StakeContext::Attestation(attest.clone(), None)),
            (StakeKind::Attestation, bound, StakeContext::Attestation(attest, Some([9; 32]))),
        ];
        for (kind, bytes, want) in cases {
            assert_eq!(decode_stake_context(kind, &bytes), Some(want));
            assert_eq!(decode_stake_context(kind, &bytes[..bytes.len() - 1]), None);
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(decode_stake_context(kind, &longer), None);
        }
        assert_eq!(decode_stake_context(StakeKind::Unbond, &encode_exit_context(&exit)), None);
        assert_eq!(decode_stake_context(StakeKind::Evidence, &[]), None);
    }
}
